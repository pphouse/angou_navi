"""コマンドラインの入り口。

入口は4つ。どれも同じ形式のレポートを出し、--cbom-out でCycloneDX形式のCBOMも書き出せる。

    angou-navi survey new -o 調査票.xlsx              # 委託先・各部署に配る調査票を作る
    angou-navi survey read 回答*.xlsx -o report.html   # 回答を読み込んで判定する
    angou-navi tls www.example.co.jp -o report.html    # 自社サーバーのTLSと証明書を調べる
    angou-navi code ./src -o report.html               # ソースコード・設定・鍵ファイルを走査する
    angou-navi scan cbom.json -o report.html           # 既存のCBOMを判定する
    angou-navi rules                                   # 判定ルールと根拠の一覧
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import sys
from pathlib import Path

from . import __version__
from .model import SEVERITY_LABEL, SEVERITY_ORDER, Asset
from .engine import PROFILES, Context, RuleBook, evaluate
from .report import to_html, to_json, to_markdown


def _add_report_args(s: argparse.ArgumentParser) -> None:
    s.add_argument("-p", "--profile", action="append", choices=sorted(PROFILES),
                   help="適用する規則のまとまり。複数指定可(既定: jp-gov)")
    s.add_argument("-f", "--format", choices=["md", "html", "json"], default=None,
                   help="出力形式(既定: 出力ファイルの拡張子から判断。なければmd)")
    s.add_argument("-o", "--output", help="レポートの出力先(省略時は標準出力)")
    s.add_argument("--cbom-out", help="見つけた暗号の利用箇所を、CycloneDX形式のCBOMとして書き出す")
    s.add_argument("--as-of", help="判定日(YYYY-MM-DD。既定: 今日)")
    s.add_argument("--operation-end-year", type=int, help="システムの想定運用終了年(例: 2045)")
    s.add_argument("--fail-on", choices=["review", "migrate", "prohibited"],
                   help="この判定以上があれば終了コード1で終わる(CIで使う)")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="angou-navi",
                                description="暗号の利用箇所を洗い出し、日本の規制と期限に照らして移行レポートを作ります。")
    p.add_argument("--version", action="version", version=f"angou-navi {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="既存のCBOM(CycloneDX)を判定する")
    s.add_argument("cbom", help="CycloneDX形式のCBOM(JSON)")
    _add_report_args(s)

    sv = sub.add_parser("survey", help="委託先・各部署に配る調査票(Excel)を作る/回答を判定する")
    svs = sv.add_subparsers(dest="survey_command", required=True)
    new = svs.add_parser("new", help="記入用の調査票を作る")
    new.add_argument("-o", "--output", default="暗号の利用状況調査票.xlsx", help="出力先(既定: 暗号の利用状況調査票.xlsx)")
    rd = svs.add_parser("read", help="記入済みの調査票を読み込んで判定する(複数可)")
    rd.add_argument("files", nargs="+", help="記入済みの調査票(.xlsx)")
    _add_report_args(rd)

    t = sub.add_parser("tls", help="自社サーバーのTLS設定と証明書を調べて判定する")
    t.add_argument("targets", nargs="+", help="ホスト名(例: www.example.co.jp、example.co.jp:8443)")
    t.add_argument("--timeout", type=float, default=5.0, help="接続のタイムアウト(秒)")
    _add_report_args(t)

    c = sub.add_parser("code", help="ソースコード・設定ファイル・鍵ファイルを走査して判定する")
    c.add_argument("directory", help="走査するディレクトリ")
    _add_report_args(c)

    st = sub.add_parser("study", help="複数の公開Webサイトをまとめて測定し、社名を伏せた調査レポートを作る")
    sts = st.add_subparsers(dest="study_command", required=True)
    ss = sts.add_parser("scan", help="対象一覧(1行に「社名,ドメイン」)を順に測定して結果をJSONに保存する")
    ss.add_argument("targets", help="対象一覧のファイル(CSVまたはテキスト)")
    ss.add_argument("-o", "--output", default="study-results.json", help="結果の保存先(既定: study-results.json)")
    ss.add_argument("--delay", type=float, default=2.0, help="1社ごとに空ける秒数(既定: 2)")
    ss.add_argument("--pause", type=float, default=0.3, help="同じサーバーへの接続ごとに空ける秒数(既定: 0.3)")
    ss.add_argument("--timeout", type=float, default=8.0, help="接続のタイムアウト(秒)")
    sr = sts.add_parser("report", help="測定結果から、社名を伏せた調査レポートを作る")
    sr.add_argument("results", help="study scan の結果(JSON)")
    sr.add_argument("-o", "--output", help="調査レポートの出力先(.md または .html。省略時は標準出力)")
    sr.add_argument("--population", default="時価総額上位100社", help="対象の呼び方(既定: 時価総額上位100社)")
    sr.add_argument("--internal", help="社名つきの一覧をCSVで書き出す(社内用。公開しないこと)")

    sub.add_parser("rules", help="判定ルールと根拠の一覧を表示する")
    sub.add_parser("profiles", help="プロファイルの一覧を表示する")
    return p


def _emit(assets: list[Asset], protocols: list[dict], target: str, args: argparse.Namespace) -> int:
    rb = RuleBook.load()
    profiles = args.profile or ["jp-gov"]
    as_of = dt.date.fromisoformat(args.as_of) if args.as_of else dt.date.today()
    ctx = Context(as_of=as_of, profiles=profiles, operation_end_year=args.operation_end_year)
    if not assets:
        print("警告: 判定できる暗号の利用箇所が見つかりませんでした。", file=sys.stderr)
    results = evaluate(assets, rb, ctx)

    if args.cbom_out:
        from .adapters import dump_cbom
        Path(args.cbom_out).write_text(dump_cbom(assets, target), encoding="utf-8")
        print(f"CBOMを書き出しました: {args.cbom_out}", file=sys.stderr)

    fmt = args.format
    if not fmt and args.output:
        fmt = {".html": "html", ".htm": "html", ".json": "json"}.get(Path(args.output).suffix.lower(), "md")
    fmt = fmt or "md"
    text = {"md": to_markdown, "html": to_html, "json": to_json}[fmt](results, protocols, rb, ctx, target)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"レポートを書き出しました: {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text + "\n")

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path and os.environ.get("ANGOU_NAVI_STEP_SUMMARY", "1") == "1":
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(to_markdown(results, protocols, rb, ctx, target) + "\n")

    if args.fail_on:
        hits = [r for r in results if SEVERITY_ORDER[r.verdict] >= SEVERITY_ORDER[args.fail_on]]
        if hits:
            print(f"{SEVERITY_LABEL[args.fail_on]}以上の判定が{len(hits)}件あります。", file=sys.stderr)
            return 1
    return 0


def _cmd_scan(args) -> int:
    from .cbom import CbomError, extract, load
    try:
        bom = load(args.cbom)
    except (OSError, CbomError) as e:
        print(f"エラー: {e}", file=sys.stderr)
        return 2
    assets, protocols = extract(bom)
    return _emit(assets, protocols, os.path.basename(args.cbom), args)


def _cmd_survey(args) -> int:
    from . import survey
    if args.survey_command == "new":
        survey.write_template(args.output)
        print(f"調査票を作りました: {args.output}", file=sys.stderr)
        print("委託先・各部署に配り、「回答」シートに記入してもらってください。", file=sys.stderr)
        return 0
    assets: list[Asset] = []
    for f in args.files:
        try:
            got = survey.read_answers(f)
        except (OSError, ValueError, KeyError) as e:
            print(f"エラー: {f}: {e}", file=sys.stderr)
            return 2
        print(f"{f}: {len(got)}件を読み込みました", file=sys.stderr)
        assets.extend(got)
    target = ", ".join(os.path.basename(f) for f in args.files)
    return _emit(assets, [], f"調査票({target})", args)


def _split_target(t: str) -> tuple[str, int]:
    if t.count(":") == 1:
        host, port = t.split(":")
        if port.isdigit():
            return host, int(port)
    return t, 443


def _cmd_tls(args) -> int:
    from . import tls
    print("注意: 調べてよいのは、自分が管理しているか、調査の許可を得たサーバーだけです。", file=sys.stderr)
    assets: list[Asset] = []
    for t in args.targets:
        host, port = _split_target(t)
        print(f"{host}:{port} を調べています…", file=sys.stderr)
        rep = tls.scan(host, port, timeout=args.timeout)
        for err in rep.errors:
            print(f"  {err}", file=sys.stderr)
        got = tls.to_assets(rep)
        print(f"  {len(got)}件の利用箇所が見つかりました", file=sys.stderr)
        assets.extend(got)
    return _emit(assets, [], "TLS調査(" + ", ".join(args.targets) + ")", args)


def _cmd_code(args) -> int:
    from . import codescan
    root = Path(args.directory)
    if not root.is_dir():
        print(f"エラー: ディレクトリが見つかりません: {root}", file=sys.stderr)
        return 2
    res = codescan.scan_dir(root)
    assets = codescan.to_assets(res)
    print(f"{res.files_scanned}ファイルを走査し、{len(assets)}件の利用箇所が見つかりました", file=sys.stderr)
    if res.private_keys:
        print(f"注意: 秘密鍵らしいファイルが{len(res.private_keys)}件あります: " + ", ".join(res.private_keys[:5]), file=sys.stderr)
    return _emit(assets, [], f"ソースコード({root.resolve().name})", args)


def _cmd_study(args) -> int:
    from . import study
    if args.study_command == "scan":
        targets = study.read_targets(args.targets)
        if not targets:
            print("エラー: 対象が1件もありません。", file=sys.stderr)
            return 2
        print("注意: 通常のHTTPS接続と同じTLSハンドシェイクだけを、間隔をあけて行います。", file=sys.stderr)
        data = study.scan_all(targets, delay=args.delay, pause=args.pause, timeout=args.timeout)
        study.save(data, args.output)
        ok = sum(1 for r in data["records"] if r.get("versions") and any(r["versions"].values()))
        print(f"{ok}/{len(targets)}件を測定し、{args.output} に保存しました。", file=sys.stderr)
        return 0
    data = study.load(args.results)
    md = study.article_markdown(data, args.population)
    if args.output:
        text = study.article_html(md) if Path(args.output).suffix.lower() in (".html", ".htm") else md
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"調査レポートを書き出しました: {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(md + "\n")
    if args.internal:
        Path(args.internal).write_text(study.internal_csv(data), encoding="utf-8-sig")
        print(f"社名つきの一覧を書き出しました(社内用。公開しないでください): {args.internal}", file=sys.stderr)
    return 0


def _cmd_rules() -> int:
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
        return _cmd_scan(args)
    if args.command == "survey":
        return _cmd_survey(args)
    if args.command == "tls":
        return _cmd_tls(args)
    if args.command == "code":
        return _cmd_code(args)
    if args.command == "study":
        return _cmd_study(args)
    if args.command == "rules":
        return _cmd_rules()
    if args.command == "profiles":
        for k, v in PROFILES.items():
            print(f"{k}: {v}")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
