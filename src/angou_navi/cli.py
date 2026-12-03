"""コマンドラインの入り口。

使い方:
    angou-navi scan cbom.json                       # 判定してMarkdownを表示
    angou-navi scan cbom.json -f html -o report.html
    angou-navi scan cbom.json --profile jp-finance --profile us-federal --fail-on migrate
    angou-navi rules                                # 判定ルールと根拠の一覧
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import sys
from pathlib import Path

from . import __version__
from .cbom import CbomError, extract, load
from .engine import PROFILES, Context, RuleBook, evaluate
from .model import SEVERITY_LABEL, SEVERITY_ORDER
from .report import to_html, to_json, to_markdown


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="angou-navi", description="CBOMを日本の規制と期限に照らして判定し、暗号移行レポートを作ります。")
    p.add_argument("--version", action="version", version=f"angou-navi {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="CBOMを判定してレポートを出力する")
    s.add_argument("cbom", help="CycloneDX形式のCBOM(JSON)")
    s.add_argument("-p", "--profile", action="append", choices=sorted(PROFILES),
                   help="適用する規制のまとまり。複数指定可(既定: jp-gov)")
    s.add_argument("-f", "--format", choices=["md", "html", "json"], default=None,
                   help="出力形式(既定: 出力ファイルの拡張子から判断。なければmd)")
    s.add_argument("-o", "--output", help="出力先ファイル(省略時は標準出力)")
    s.add_argument("--as-of", help="判定日(YYYY-MM-DD。既定: 今日)")
    s.add_argument("--operation-end-year", type=int, help="システムの想定運用終了年(例: 2045)")
    s.add_argument("--fail-on", choices=["review", "migrate", "prohibited"],
                   help="この判定以上の暗号があれば終了コード1で終わる(CIで使う)")

    sub.add_parser("rules", help="判定ルールと根拠の一覧を表示する")
    sub.add_parser("profiles", help="プロファイルの一覧を表示する")
    return p


def _scan(args: argparse.Namespace) -> int:
    rb = RuleBook.load()
    profiles = args.profile or ["jp-gov"]
    as_of = dt.date.fromisoformat(args.as_of) if args.as_of else dt.date.today()
    ctx = Context(as_of=as_of, profiles=profiles, operation_end_year=args.operation_end_year)
    try:
        bom = load(args.cbom)
    except (OSError, CbomError) as e:
        print(f"エラー: {e}", file=sys.stderr)
        return 2
    assets, protocols = extract(bom)
    if not assets:
        print("警告: CBOMに判定できる暗号資産(cryptographic-asset)が見つかりませんでした。", file=sys.stderr)
    results = evaluate(assets, rb, ctx)

    fmt = args.format
    if not fmt and args.output:
        ext = Path(args.output).suffix.lower()
        fmt = {".html": "html", ".htm": "html", ".json": "json"}.get(ext, "md")
    fmt = fmt or "md"
    target = os.path.basename(args.cbom)
    text = {"md": to_markdown, "html": to_html, "json": to_json}[fmt](results, protocols, rb, ctx, target)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"レポートを書き出しました: {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text + "\n")

    # GitHub Actions のジョブ概要にも書き出す
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path and os.environ.get("ANGOU_NAVI_STEP_SUMMARY", "1") == "1":
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(to_markdown(results, protocols, rb, ctx, target) + "\n")

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        hits = [r for r in results if SEVERITY_ORDER[r.verdict] >= threshold]
        if hits:
            print(f"{SEVERITY_LABEL[args.fail_on]}以上の判定が{len(hits)}件あります。", file=sys.stderr)
            return 1
    return 0


def _rules() -> int:
    rb = RuleBook.load()
    for r in rb.rules:
        src = rb.sources[r["source"]]
        print(f"{r['id']}  [{','.join(r['profiles'])}]")
        print(f"  {r['title']}")
        print(f"  根拠: {src.title}({src.date}) — {r.get('section', '')}")
        print(f"  {src.url}")
        print()
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "scan":
        return _scan(args)
    if args.command == "rules":
        return _rules()
    if args.command == "profiles":
        for k, v in PROFILES.items():
            print(f"{k}: {v}")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
