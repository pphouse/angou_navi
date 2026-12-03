"""判定結果を日本語のレポートにする(Markdown / HTML / JSON)。"""

from __future__ import annotations

import html
import json
from collections import Counter
from dataclasses import asdict

from . import __version__
from .engine import PROFILES, Context, RuleBook, deadline_sort_key
from .model import SEVERITY_LABEL, SEVERITY_ORDER, Result

KIND_LABEL = {
    "signature": "署名", "pke": "公開鍵暗号(暗号化)", "key-agree": "鍵共有", "kem": "鍵カプセル化(KEM)",
    "public-key": "公開鍵暗号(用途不明)", "block-cipher": "ブロック暗号", "ae": "認証付き暗号",
    "stream-cipher": "ストリーム暗号", "hash": "ハッシュ関数", "mac": "メッセージ認証コード",
    "kdf": "鍵導出", "drbg": "乱数生成", "xof": "XOF", "combiner": "組み合わせ", "protocol": "通信プロトコル",
}
CRYPTREC_LABEL = {
    "e_gov": "電子政府推奨暗号(表1)", "pqc": "PQCリスト(表2)", "candidate": "推奨候補暗号",
    "monitored": "運用監視暗号", "unlisted": "掲載なし", "ambiguous": "表1または運用監視(要確認)",
}
ORIGIN_LABEL = {"cbom": "CBOM", "survey": "調査票の回答", "tls": "TLS調査", "code": "ソースコードの走査"}

DISCLAIMER = (
    "このレポートは、公開されている規制文書に基づいて機械的に判定した結果であり、法的な助言ではありません。"
    "CBOMに含まれない暗号は判定されません。最終的な判断は、根拠文書の原文を確認のうえ、各組織の責任で行ってください。"
)


def _summary(results: list[Result]) -> dict:
    counts = Counter(r.verdict for r in results)
    qv = sum(1 for r in results if r.asset.quantum_vulnerable)
    deadlines = sorted((r.deadline for r in results if r.deadline), key=deadline_sort_key)
    return {
        "counts": {k: counts.get(k, 0) for k in sorted(SEVERITY_ORDER, key=lambda s: -SEVERITY_ORDER[s])},
        "quantum_vulnerable": qv,
        "earliest_deadline": deadlines[0] if deadlines else None,
        "total": len(results),
    }


def _spec(r: Result, rb: RuleBook) -> str:
    a = r.asset
    parts = []
    if a.family == "TLS":
        return f"TLS {a.param_set}"
    if a.family:
        parts.append(a.family + (f" ({a.param_set})" if a.param_set else ""))
    if a.kind:
        parts.append(KIND_LABEL.get(a.kind, a.kind))
    if a.key_bits and a.family not in {"ChaCha20-Poly1305", "ChaCha20", "KCipher-2", "DES", "3DES"}:
        parts.append(f"鍵長{a.key_bits}ビット")
    if a.curve:
        parts.append(f"曲線{a.curve}")
    if a.hash_bits and a.family in {"SHA-2", "SHA-3"}:
        parts.append(f"出力{a.hash_bits}ビット")
    if a.mode:
        parts.append(f"{a.mode.upper()}モード")
    if a.sig_hash:
        parts.append(f"ハッシュ{a.sig_hash}")
    return "、".join(parts) or "不明"


def to_markdown(results: list[Result], protocols: list[dict], rb: RuleBook, ctx: Context, target: str) -> str:
    s = _summary(results)
    L: list[str] = []
    L.append("# 暗号移行レポート")
    L.append("")
    L.append(f"- 対象: `{target}`")
    L.append(f"- 判定日: {ctx.as_of.isoformat()}")
    L.append("- プロファイル: " + " / ".join(f"{p}({PROFILES.get(p, p)})" for p in ctx.profiles))
    if ctx.operation_end_year:
        L.append(f"- 想定運用終了年: {ctx.operation_end_year}年")
    L.append(f"- 判定ツール: 暗号移行ナビ v{__version__}")
    L.append("")
    L.append("## 概要")
    L.append("")
    L.append("| 判定 | 件数 |")
    L.append("| --- | ---: |")
    for k, v in s["counts"].items():
        L.append(f"| {SEVERITY_LABEL[k]} | {v} |")
    L.append("")
    L.append(f"- 判定した暗号の利用箇所: {s['total']}件")
    L.append(f"- 量子計算機に弱い公開鍵暗号: {s['quantum_vulnerable']}件")
    if s["earliest_deadline"]:
        L.append(f"- もっとも早い移行期限: {s['earliest_deadline']}")
    L.append("")

    todo = [r for r in results if SEVERITY_ORDER[r.verdict] >= SEVERITY_ORDER["review"]]
    L.append("## 移行の優先順位")
    L.append("")
    if todo:
        L.append("判定が重く、期限が早いものから並べています。")
        L.append("")
        L.append("| # | 判定 | 利用箇所 | 場所 | 期限 | 推奨する移行先 |")
        L.append("| ---: | --- | --- | --- | --- | --- |")
        for i, r in enumerate(todo, 1):
            L.append(f"| {i} | {SEVERITY_LABEL[r.verdict]} | {_md(r.asset.name)} | {_md(r.asset.location or '—')} | {r.deadline or '—'} | {_md(r.recommendation or '—')} |")
    else:
        L.append("対応が必要な暗号の利用箇所は見つかりませんでした。")
    L.append("")

    L.append("## 暗号の利用箇所ごとの判定")
    L.append("")
    for i, r in enumerate(results, 1):
        a = r.asset
        L.append(f"### {i}. {a.name} — {SEVERITY_LABEL[r.verdict]}")
        L.append("")
        L.append(f"- 内容: {_spec(r, rb)}")
        if a.strength is not None:
            L.append(f"- セキュリティ強度(古典計算機に対して): {a.strength}ビット")
        L.append(f"- 量子計算機に弱い公開鍵暗号: {'はい' if a.quantum_vulnerable else 'いいえ'}")
        cat = rb.cryptrec_category(a)
        if cat and set(ctx.profiles) & {"jp-gov", "jp-finance"}:
            L.append(f"- CRYPTREC暗号リスト: {CRYPTREC_LABEL[cat]}")
        if a.location:
            L.append(f"- 場所: {a.location}")
        L.append(f"- 見つけた方法: {ORIGIN_LABEL.get(a.origin, a.origin)}")
        if a.evidence:
            L.append(f"- 見つけた根拠: `{a.evidence}`")
        if a.retention_years is not None:
            L.append(f"- 守るデータの保存期間: {a.retention_years}年")
        if a.op_end_year:
            L.append(f"- 想定運用終了年: {a.op_end_year}年")
        if r.recommendation:
            L.append(f"- 推奨する移行先: {r.recommendation}")
        L.append("")
        for f in r.findings:
            src = rb.sources.get(f.source_id)
            L.append(f"**[{SEVERITY_LABEL[f.severity]}] {f.title}**" + (f"(期限: {f.deadline})" if f.deadline else ""))
            L.append("")
            L.append(f"{f.message}")
            L.append("")
            if src:
                L.append(f"根拠: [{src.title}]({src.url})" + (f" — {f.section}" if f.section else "") + f"(ルール `{f.rule_id}`)")
                L.append("")
        for n in a.notes:
            L.append(f"> 補足: {n}")
            L.append("")

    if protocols:
        L.append("## CBOMに含まれていたプロトコル")
        L.append("")
        L.append("TLSの版は上で判定しています。暗号スイートに含まれるアルゴリズムも、CBOMに載っていれば上で個別に判定しています。")
        L.append("")
        for p in protocols:
            suites = "、".join(p["cipherSuites"][:5]) or "—"
            L.append(f"- {p['name']}(種類: {p.get('type') or '不明'}、版: {p.get('version') or '不明'}、暗号スイート: {suites})")
        L.append("")

    used = sorted({f.source_id for r in results for f in r.findings if f.source_id})
    if used:
        L.append("## 根拠文書")
        L.append("")
        for sid in used:
            src = rb.sources[sid]
            L.append(f"- [{src.title}]({src.url})({src.publisher}、{src.date})" + (f" — {src.note}" if src.note else ""))
        L.append("")
    L.append("## 注意事項")
    L.append("")
    L.append(DISCLAIMER)
    L.append("")
    return "\n".join(L)


def _md(s: str) -> str:
    return s.replace("|", "\\|")


def to_json(results: list[Result], protocols: list[dict], rb: RuleBook, ctx: Context, target: str) -> str:
    out = {
        "tool": {"name": "angou-navi", "version": __version__},
        "target": target,
        "as_of": ctx.as_of.isoformat(),
        "profiles": ctx.profiles,
        "operation_end_year": ctx.operation_end_year,
        "summary": _summary(results),
        "results": [
            {
                "asset": asdict(r.asset),
                "cryptrec_category": rb.cryptrec_category(r.asset),
                "verdict": r.verdict,
                "deadline": r.deadline,
                "recommendation": r.recommendation,
                "findings": [
                    {**asdict(f), "source": asdict(rb.sources[f.source_id]) if f.source_id in rb.sources else None}
                    for f in r.findings
                ],
            }
            for r in results
        ],
        "protocols": protocols,
        "disclaimer": DISCLAIMER,
    }
    return json.dumps(out, ensure_ascii=False, indent=2)


_CSS = """
body{font-family:-apple-system,BlinkMacSystemFont,"Hiragino Sans","Noto Sans JP",Meiryo,sans-serif;color:#1d2330;max-width:960px;margin:32px auto;padding:0 20px;line-height:1.75}
h1{font-size:26px}h2{font-size:20px;border-top:1px solid #e3e6ec;padding-top:16px;margin-top:36px}h3{font-size:16px;margin-top:28px}
table{border-collapse:collapse;width:100%;font-size:14px;margin:12px 0}th,td{border:1px solid #e3e6ec;padding:6px 10px;text-align:left;vertical-align:top}th{background:#f5f7fa}
.sev{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.sev-prohibited{background:#fbe3e3;color:#9b1c1c}.sev-migrate{background:#fdecd5;color:#8a4b00}.sev-review{background:#fff6d6;color:#7a5d00}.sev-info{background:#e8f0fb;color:#1f4f99}.sev-ok{background:#e3f4e6;color:#1d6b2f}
.finding{border-left:3px solid #e3e6ec;padding:4px 12px;margin:10px 0}.src{font-size:13px;color:#4a5263}.note{font-size:13px;color:#4a5263}
.meta{color:#4a5263;font-size:14px}.disclaimer{background:#f5f7fa;padding:12px 16px;border-radius:8px;font-size:13px}
@media print{body{margin:0}h2{page-break-after:avoid}}
"""


def _sev(s: str) -> str:
    return f'<span class="sev sev-{s}">{SEVERITY_LABEL[s]}</span>'


def to_html(results: list[Result], protocols: list[dict], rb: RuleBook, ctx: Context, target: str) -> str:
    e = html.escape
    s = _summary(results)
    H: list[str] = [
        "<!DOCTYPE html><html lang='ja'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width, initial-scale=1'>",
        f"<title>暗号移行レポート — {e(target)}</title><style>{_CSS}</style></head><body>",
        "<h1>暗号移行レポート</h1>",
        "<p class='meta'>"
        f"対象: <code>{e(target)}</code><br>判定日: {ctx.as_of.isoformat()}<br>"
        "プロファイル: " + " / ".join(e(f"{p}({PROFILES.get(p, p)})") for p in ctx.profiles) + "<br>"
        + (f"想定運用終了年: {ctx.operation_end_year}年<br>" if ctx.operation_end_year else "")
        + f"判定ツール: 暗号移行ナビ v{__version__}</p>",
        "<h2>概要</h2><table><tr><th>判定</th><th>件数</th></tr>",
    ]
    for k, v in s["counts"].items():
        H.append(f"<tr><td>{_sev(k)}</td><td>{v}</td></tr>")
    H.append("</table>")
    H.append(f"<p>判定した暗号の利用箇所: {s['total']}件 ・ 量子計算機に弱い公開鍵暗号: {s['quantum_vulnerable']}件"
             + (f" ・ もっとも早い移行期限: {e(s['earliest_deadline'])}" if s["earliest_deadline"] else "") + "</p>")

    todo = [r for r in results if SEVERITY_ORDER[r.verdict] >= SEVERITY_ORDER["review"]]
    H.append("<h2>移行の優先順位</h2>")
    if todo:
        H.append("<table><tr><th>#</th><th>判定</th><th>利用箇所</th><th>場所</th><th>期限</th><th>推奨する移行先</th></tr>")
        for i, r in enumerate(todo, 1):
            H.append(f"<tr><td>{i}</td><td>{_sev(r.verdict)}</td><td><a href='#a{i}'>{e(r.asset.name)}</a></td>"
                     f"<td>{e(r.asset.location or '—')}</td><td>{e(r.deadline or '—')}</td><td>{e(r.recommendation or '—')}</td></tr>")
        H.append("</table>")
    else:
        H.append("<p>対応が必要な暗号の利用箇所は見つかりませんでした。</p>")

    H.append("<h2>暗号の利用箇所ごとの判定</h2>")
    idx = {id(r): i for i, r in enumerate(todo, 1)}
    for i, r in enumerate(results, 1):
        a = r.asset
        anchor = f" id='a{idx[id(r)]}'" if id(r) in idx else ""
        H.append(f"<h3{anchor}>{i}. {e(a.name)} {_sev(r.verdict)}</h3><ul>")
        H.append(f"<li>内容: {e(_spec(r, rb))}</li>")
        if a.strength is not None:
            H.append(f"<li>セキュリティ強度(古典計算機に対して): {a.strength}ビット</li>")
        H.append(f"<li>量子計算機に弱い公開鍵暗号: {'はい' if a.quantum_vulnerable else 'いいえ'}</li>")
        cat = rb.cryptrec_category(a)
        if cat and set(ctx.profiles) & {"jp-gov", "jp-finance"}:
            H.append(f"<li>CRYPTREC暗号リスト: {CRYPTREC_LABEL[cat]}</li>")
        if a.location:
            H.append(f"<li>場所: {e(a.location)}</li>")
        H.append(f"<li>見つけた方法: {e(ORIGIN_LABEL.get(a.origin, a.origin))}</li>")
        if a.evidence:
            H.append(f"<li>見つけた根拠: <code>{e(a.evidence)}</code></li>")
        if a.retention_years is not None:
            H.append(f"<li>守るデータの保存期間: {a.retention_years}年</li>")
        if a.op_end_year:
            H.append(f"<li>想定運用終了年: {a.op_end_year}年</li>")
        if r.recommendation:
            H.append(f"<li>推奨する移行先: {e(r.recommendation)}</li>")
        H.append("</ul>")
        for f in r.findings:
            src = rb.sources.get(f.source_id)
            H.append("<div class='finding'>"
                     f"<p>{_sev(f.severity)} <strong>{e(f.title)}</strong>" + (f"(期限: {e(f.deadline)})" if f.deadline else "") + "</p>"
                     f"<p>{e(f.message)}</p>")
            if src:
                H.append(f"<p class='src'>根拠: <a href='{e(src.url)}'>{e(src.title)}</a>" + (f" — {e(f.section)}" if f.section else "")
                         + f"(ルール <code>{e(f.rule_id)}</code>)</p>")
            H.append("</div>")
        for n in a.notes:
            H.append(f"<p class='note'>補足: {e(n)}</p>")

    if protocols:
        H.append("<h2>CBOMに含まれていたプロトコル</h2><p>TLSの版は上で判定しています。暗号スイートに含まれるアルゴリズムも、CBOMに載っていれば上で個別に判定しています。</p><ul>")
        for p in protocols:
            H.append(f"<li>{e(p['name'])}(種類: {e(p.get('type') or '不明')}、版: {e(p.get('version') or '不明')})</li>")
        H.append("</ul>")
    used = sorted({f.source_id for r in results for f in r.findings if f.source_id})
    if used:
        H.append("<h2>根拠文書</h2><ul>")
        for sid in used:
            src = rb.sources[sid]
            H.append(f"<li><a href='{e(src.url)}'>{e(src.title)}</a>({e(src.publisher)}、{e(src.date)})" + (f" — {e(src.note)}" if src.note else "") + "</li>")
        H.append("</ul>")
    H.append(f"<h2>注意事項</h2><p class='disclaimer'>{e(DISCLAIMER)}</p></body></html>")
    return "\n".join(H)
