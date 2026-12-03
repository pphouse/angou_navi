"""複数の組織の公開Webサイトをまとめて測定し、社名を伏せた集計(調査レポート)を作る。

    angou-navi study scan 対象一覧.csv -o results.json     # 測定(間隔をあけて1社ずつ)
    angou-navi study report results.json -o 調査レポート.md  # 社名を伏せた集計記事
    angou-navi study report results.json --internal 社内用一覧.csv  # 社名つきの一覧(公開しない)

対象一覧は1行に1社。「社名,ドメイン」または「ドメイン」だけでもよい。# で始まる行は無視する。

測定するのは、通常のHTTPS接続と同じTLSハンドシェイクだけ。1社あたり20回程度の接続を、間隔をあけて行う。
"""

from __future__ import annotations

import csv
import datetime as dt
import html
import io
import json
import sys
import time
from collections import Counter
from pathlib import Path

from . import __version__, tls
from .x509 import parse_certificate


def read_targets(path: str | Path) -> list[tuple[str, str, int]]:
    out = []
    for raw in Path(path).read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [x.strip() for x in line.replace("\t", ",").split(",") if x.strip()]
        if len(parts) >= 2:
            label, target = parts[0], parts[1]
        else:
            label, target = parts[0], parts[0]
        if label in ("社名", "会社名", "name") and target in ("ドメイン", "domain"):
            continue  # 見出し行
        target = target.replace("https://", "").replace("http://", "").split("/")[0]
        host, port = target, 443
        if target.count(":") == 1 and target.split(":")[1].isdigit():
            host, port = target.split(":")[0], int(target.split(":")[1])
        out.append((label, host, port))
    return out


def _cert_summary(der: bytes | None) -> dict | None:
    if not der:
        return None
    try:
        c = parse_certificate(der)
    except Exception:
        return None
    return {"subject": c.subject, "signature": c.signature_algorithm, "key": c.public_key.label(), "not_after": c.not_after}


def scan_all(targets, *, delay: float = 2.0, pause: float = 0.3, timeout: float = 8.0, log=sys.stderr) -> dict:
    records = []
    for i, (label, host, port) in enumerate(targets, 1):
        print(f"[{i}/{len(targets)}] {label}({host}:{port})", file=log)
        started = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rep = tls.scan(host, port, timeout=timeout, pause=pause)
        records.append({
            "label": label, "host": host, "port": port, "measured_at": started,
            "reachable": not rep.errors or bool(rep.versions),
            "versions": rep.versions, "cipher": rep.cipher, "negotiated_version": rep.negotiated_version,
            "static_rsa": rep.static_rsa, "static_rsa_cipher": rep.static_rsa_cipher,
            "groups": rep.groups, "groups_probed": rep.groups_probed,
            "pqc_hybrid": any("MLKEM" in g for g in rep.groups),
            "cert": _cert_summary(rep.cert_der), "errors": rep.errors,
        })
        if rep.errors and not rep.versions:
            print(f"    測定できませんでした: {rep.errors[0]}", file=log)
        if i < len(targets):
            time.sleep(delay)
    return {"tool": f"angou-navi {__version__}", "created_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "records": records}


# ---------------------------------------------------------------------------
# 集計
# ---------------------------------------------------------------------------
def tier(r: dict) -> str:
    v = r.get("versions") or {}
    if v.get("1.0") or v.get("1.1"):
        return "高"
    if r.get("static_rsa"):
        return "中"
    return "低"


def aggregate(data: dict) -> dict:
    rs = [r for r in data["records"] if r.get("versions") and any(r["versions"].values())]
    n = len(rs)

    def cnt(pred):
        return sum(1 for r in rs if pred(r))

    key_types = Counter((r.get("cert") or {}).get("key", "不明") for r in rs)
    sig_types = Counter((r.get("cert") or {}).get("signature", "不明") for r in rs)
    dates = sorted(r["measured_at"][:10] for r in rs)
    return {
        "targets": len(data["records"]),
        "measured": n,
        "period": (dates[0], dates[-1]) if dates else None,
        "tls13": cnt(lambda r: r["versions"].get("1.3")),
        "tls10": cnt(lambda r: r["versions"].get("1.0")),
        "tls11": cnt(lambda r: r["versions"].get("1.1")),
        "old_any": cnt(lambda r: r["versions"].get("1.0") or r["versions"].get("1.1")),
        "static_rsa": cnt(lambda r: r.get("static_rsa")),
        "pqc_hybrid": cnt(lambda r: r.get("pqc_hybrid")),
        "tls13_no_pqc": cnt(lambda r: r["versions"].get("1.3") and not r.get("pqc_hybrid")),
        "tiers": Counter(tier(r) for r in rs),
        "cert_keys": key_types.most_common(),
        "cert_sigs": sig_types.most_common(),
        "cert_quantum_vulnerable": cnt(lambda r: (r.get("cert") or {}).get("key", "").split("-")[0].split(" ")[0] in ("RSA", "EC", "DSA", "Ed25519", "Ed448")),
    }


def _pct(x: int, n: int) -> str:
    return f"{x}社({x / n * 100:.0f}%)" if n else f"{x}社"


def internal_csv(data: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["優先度", "社名", "ドメイン", "測定日時(UTC)", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3", "静的RSA",
                "PQCハイブリッド", "鍵交換グループ", "証明書の鍵", "証明書の署名", "エラー"])
    for r in sorted(data["records"], key=lambda r: ({"高": 0, "中": 1, "低": 2}.get(tier(r), 3), r["label"])):
        v = r.get("versions") or {}
        ok = r.get("versions") and any(v.values())
        c = r.get("cert") or {}
        yn = lambda b: "○" if b else ("×" if b is False else "")
        w.writerow([tier(r) if ok else "測定不可", r["label"], r["host"], r["measured_at"],
                    yn(v.get("1.0")), yn(v.get("1.1")), yn(v.get("1.2")), yn(v.get("1.3")),
                    yn(r.get("static_rsa")), yn(r.get("pqc_hybrid")) if r.get("groups_probed") else "",
                    " ".join(r.get("groups") or []), c.get("key", ""), c.get("signature", ""), "; ".join(r.get("errors") or [])])
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 社名を伏せた調査レポート
# ---------------------------------------------------------------------------
REFS = [
    ("RFC 8996: Deprecating TLS 1.0 and TLS 1.1(IETF、2021年)", "https://www.rfc-editor.org/rfc/rfc8996"),
    ("RFC 9325 (BCP 195): Recommendations for Secure Use of TLS and DTLS(IETF、2022年)", "https://www.rfc-editor.org/rfc/rfc9325"),
    ("Cloudflare「Is your domain using post-quantum encryption?」", "https://blog.cloudflare.com/post-quantum-visibility/"),
    ("Cloudflare「Automatic Key Exchange: faster, post-quantum secure origin handshakes」", "https://blog.cloudflare.com/automatic-key-exchange-for-origins/"),
    ("Cloudflare Radar「Post-Quantum Encryption」", "https://radar.cloudflare.com/post-quantum"),
]


def article_markdown(data: dict, population: str) -> str:
    a = aggregate(data)
    n = a["measured"]
    period = a["period"]
    when = f"{period[0]}" + (f"〜{period[1]}" if period and period[1] != period[0] else "") if period else "—"
    L = []
    title = f"{population}の公開Webサイト、PQC(耐量子計算機暗号)の鍵交換に対応していたのは{a['pqc_hybrid']}社"
    L += [f"# {title}", "", f"測定: {when}(協定世界時) ・ 対象: {population}の代表的な公開Webサイト ・ 測定できた数: {n}社", ""]
    L += ["## 要点", ""]
    L += [f"- 量子計算機に備えたハイブリッド鍵交換(X25519MLKEM768など)に対応していたのは{_pct(a['pqc_hybrid'], n)}。",
          (f"- TLS 1.3には{_pct(a['tls13'], n)}が対応していたが、そのうち{a['tls13_no_pqc']}社はPQCの鍵交換には未対応だった。"
           if a["tls13_no_pqc"] else f"- TLS 1.3には{_pct(a['tls13'], n)}が対応しており、そのすべてがPQCの鍵交換にも対応していた。"),
          f"- 2021年に廃止されたTLS 1.0またはTLS 1.1で接続できたのは{_pct(a['old_any'], n)}。",
          f"- 前方秘匿性のない静的RSA鍵交換が成立したのは{_pct(a['static_rsa'], n)}。",
          f"- サーバー証明書は{_pct(a['cert_quantum_vulnerable'], n)}が、量子計算機に弱い公開鍵暗号(RSA・楕円曲線)を使っていた。証明書のPQC化は、認証局やブラウザの対応を待つ段階にある。", ""]
    L += ["## なぜ調べたのか", "",
          "量子計算機が実用化されると、今のインターネットの暗号通信で使われているRSAや楕円曲線暗号は破られると考えられています。"
          "今の通信を記録しておき、将来解読する攻撃(Harvest Now, Decrypt Later)に備えるため、主要なブラウザはすでにPQCのハイブリッド鍵交換を標準で使っています。"
          "Cloudflareによると、同社に届くブラウザからの通信の約7割はすでにこの方式で守られています。一方、サーバー側の対応は遅れています。", ""]
    L += ["## 結果", "", "| 項目 | 社数 |", "| --- | ---: |",
          f"| 測定できた | {n}社(対象{a['targets']}社) |",
          f"| TLS 1.3に対応 | {_pct(a['tls13'], n)} |",
          f"| PQCハイブリッド鍵交換に対応 | {_pct(a['pqc_hybrid'], n)} |",
          f"| TLS 1.0で接続できた | {_pct(a['tls10'], n)} |",
          f"| TLS 1.1で接続できた | {_pct(a['tls11'], n)} |",
          f"| 静的RSA鍵交換が成立した | {_pct(a['static_rsa'], n)} |", ""]
    L += ["### サーバー証明書の公開鍵", "", "| 公開鍵 | 社数 |", "| --- | ---: |"]
    L += [f"| {k} | {v}社 |" for k, v in a["cert_keys"]] + [""]
    L += ["## それぞれの意味", "",
          "- **PQCハイブリッド鍵交換:** 従来の鍵交換(X25519など)とML-KEMを組み合わせた方式です。ブラウザが対応していれば、サーバー側を対応させるだけで、記録された通信が将来解読されるリスクを下げられます。OpenSSL 3.5以降など、最近のソフトウェアでは標準で有効です。",
          "- **TLS 1.0・1.1:** RFC 8996で廃止され、使ってはならないとされています。",
          "- **静的RSA鍵交換:** 前方秘匿性がないため、RFC 9325は使うべきでないとしています。サーバーの秘密鍵が漏えいしたり、将来RSAが解読されたりすると、記録されていた過去の通信がまとめて復号されます。", ""]
    L += ["## 測定の方法", "",
          f"- 各社の代表的な公開Webサイト1ドメインに対し、通常のHTTPS接続と同じTLSハンドシェイクを行いました(1社あたり20回程度、間隔をあけて実施)。",
          "- TLSの版ごと、静的RSAの暗号スイートだけ、TLS 1.3の鍵交換グループごとに、接続が成立するかを確かめました。",
          "- 測定したのは公開Webサイトの入口(CDNなどを含む)だけで、各社の社内システムや基幹システムの状態を表すものではありません。",
          "- 測定結果は測定時点のもので、その後の設定変更は反映していません。個別の社名は公表していません。",
          f"- 測定にはオープンソースの[暗号移行ナビ](https://github.com/pphouse/angou_navi)({data.get('tool', '')})を使いました。同じ方法で、自社サイトの状態を誰でも確かめられます。", ""]
    L += ["## 自社サイトを確かめるには", "", "```sh",
          'pip install "angou-navi @ git+https://github.com/pphouse/angou_navi"',
          "angou-navi tls www.example.co.jp -o report.html", "```", "",
          "測定してよいのは、自社が管理しているか、許可を得たサーバーだけです。", ""]
    L += ["## 出典", ""] + [f"- [{t}]({u})" for t, u in REFS] + [""]
    return "\n".join(L)


def article_html(md: str, base: str = "../../") -> str:
    """サイトの記事ページと同じ見た目のHTMLにする(簡易変換)。"""
    lines = md.splitlines()
    title = lines[0].lstrip("# ").strip()
    body: list[str] = []
    in_list = in_table = in_code = False
    for ln in lines[1:]:
        if ln.startswith("```"):
            if in_code:
                body.append("</code></pre>")
            else:
                body.append("<pre><code>")
            in_code = not in_code
            continue
        if in_code:
            body.append(html.escape(ln))
            continue
        if in_list and not ln.startswith("- "):
            body.append("</ul>")
            in_list = False
        if in_table and not ln.startswith("|"):
            body.append("</table></div>")
            in_table = False
        if ln.startswith("## "):
            body.append(f"<h2>{_inline(ln[3:])}</h2>")
        elif ln.startswith("### "):
            body.append(f"<h3>{_inline(ln[4:])}</h3>")
        elif ln.startswith("- "):
            if not in_list:
                body.append("<ul>")
                in_list = True
            body.append(f"<li>{_inline(ln[2:])}</li>")
        elif ln.startswith("|"):
            cells = [c.strip() for c in ln.strip("|").split("|")]
            if all(set(c) <= set("-: ") for c in cells):
                continue
            if not in_table:
                body.append("<div class='table-wrap'><table>")
                in_table = True
                body.append("<tr>" + "".join(f"<th>{_inline(c)}</th>" for c in cells) + "</tr>")
            else:
                body.append("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in cells) + "</tr>")
        elif ln.strip():
            cls = " class='meta'" if ln.startswith("測定:") else ""
            body.append(f"<p{cls}>{_inline(ln)}</p>")
    if in_list:
        body.append("</ul>")
    if in_table:
        body.append("</table></div>")
    return f"""<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} | 暗号移行ナビ</title>
<meta name="description" content="{html.escape(title)}。TLS 1.0・1.1、静的RSA鍵交換、PQCハイブリッド鍵交換(X25519MLKEM768)への対応状況を測定しました。">
<link rel="stylesheet" href="{base}assets/style.css"></head><body>
<header class="site"><div class="wide"><a class="logo" href="{base}">暗号移行<span>ナビ</span></a>
<nav class="site"><a href="{base}articles/">解説記事</a><a href="{base}about.html">運営について</a></nav></div></header>
<main class="wrap"><article><h1>{html.escape(title)}</h1>
{chr(10).join(body)}
</article></main></body></html>"""


def _inline(s: str) -> str:
    import re
    s = html.escape(s)
    s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"\[(.+?)\]\((https?://[^)]+)\)", r'<a href="\2">\1</a>', s)
    s = re.sub(r"`(.+?)`", r"<code>\1</code>", s)
    return s


def save(data: dict, path: str | Path) -> None:
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def load(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))
