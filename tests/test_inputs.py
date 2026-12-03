"""調査票・TLS調査・コード走査の3つの入口のテスト。"""

import datetime as dt
import shutil
import socket
import ssl
import subprocess
import threading
from pathlib import Path

import pytest

from angou_navi import codescan, survey, tls
from angou_navi.adapters import to_cbom
from angou_navi.cbom import extract
from angou_navi.cli import main
from angou_navi.engine import Context, RuleBook, evaluate

FIX = Path(__file__).parent / "fixtures"
RB = RuleBook.load()
CTX = Context(as_of=dt.date(2026, 12, 4), profiles=["jp-gov"])


def judge(assets, ctx=CTX):
    return {r.asset.name: r for r in evaluate(assets, RB, ctx)}


def rules_of(r):
    return {f.rule_id for f in r.findings}


# ---------------------------------------------------------------- 調査票
openpyxl = pytest.importorskip("openpyxl")

ANSWERS = [
    ["1", "A社", "会員サイト", "通信の暗号化(TLS・VPNなど)", "TLS 1.0", "", "Apache", "www", 1, 2030, ""],
    ["2", "A社", "会員サイト", "電子署名・証明書", "RSA", "2048", "証明書", "www", 1, 2030, ""],
    ["3", "情シス", "顧客DB", "保存データの暗号化", "AES", "128ビット CBC", "pgcrypto", "db", 10, 2045, ""],
    ["4", "B社", "勘定系連携", "鍵交換", "ECDH(X25519など)", "P-256", "", "GW", 15, 2040, ""],
    ["5", "B社", "バッチ", "ハッシュ(パスワード保存・改ざん検知など)", "MD5", "", "", "batch", 3, 2030, ""],
    ["6", "B社", "不明なもの", "その他・不明", "不明", "", "", "", None, None, ""],
    ["7", "C社", "新基盤", "鍵交換", "X25519MLKEM768(ハイブリッド)", "", "", "LB", 10, 2045, ""],
]


@pytest.fixture
def answered(tmp_path):
    p = tmp_path / "調査票.xlsx"
    survey.write_template(p)
    wb = openpyxl.load_workbook(p)
    ws = wb["回答"]
    for i, row in enumerate(ANSWERS):
        for j, v in enumerate(row):
            ws.cell(row=len(survey.EXAMPLES) + 2 + i, column=j + 1, value=v)
    out = tmp_path / "回答_A社.xlsx"
    wb.save(out)
    return out


def test_template_has_dropdowns_and_examples(tmp_path):
    p = tmp_path / "t.xlsx"
    survey.write_template(p)
    wb = openpyxl.load_workbook(p)
    assert wb.sheetnames == ["記入方法", "回答", "選択肢"]
    ws = wb["回答"]
    assert [c.value for c in ws[1]][:5] == ["番号", "委託先・担当部署", "システム名", "用途", "暗号方式"]
    assert len(ws.data_validations.dataValidation) == 2
    assert ws["A2"].value.startswith("例")


def test_examples_are_ignored(tmp_path):
    p = tmp_path / "t.xlsx"
    survey.write_template(p)
    assert survey.read_answers(p) == []


def test_survey_answers_are_judged(answered):
    assets = survey.read_answers(answered)
    assert len(assets) == len(ANSWERS)
    res = judge(assets)
    by_sys = {r.asset.system: r for r in res.values()}
    assert by_sys["会員サイト"] is not None
    tls10 = next(r for r in res.values() if r.asset.family == "TLS")
    assert tls10.verdict == "prohibited" and "TLS-OLD-VERSION" in rules_of(tls10)
    md5 = next(r for r in res.values() if r.asset.family == "MD5")
    assert md5.verdict == "prohibited"
    ecdh = next(r for r in res.values() if r.asset.family == "ECDH")
    assert "JP-NCO-LONG-TERM" in rules_of(ecdh)  # 15年保存 → 前倒し
    assert ecdh.asset.retention_years == 15
    aes = next(r for r in res.values() if r.asset.family == "AES")
    assert "JP-LS0003-128-LONG" in rules_of(aes)  # 行ごとの運用終了年2045が効く
    unknown = next(r for r in res.values() if r.asset.family is None)
    assert unknown.verdict == "review"
    hybrid = next(r for r in res.values() if r.asset.pqc)
    assert hybrid.verdict == "ok"
    assert all(r.asset.origin == "survey" and r.asset.evidence for r in res.values())


def test_survey_cli_and_cbom_roundtrip(answered, tmp_path, capsys):
    cbom = tmp_path / "out.cbom.json"
    report = tmp_path / "r.html"
    assert main(["survey", "read", str(answered), "-o", str(report), "--cbom-out", str(cbom), "--as-of", "2026-12-04"]) == 0
    assert "調査票の回答" in report.read_text(encoding="utf-8")
    # 書き出したCBOMを読み直しても、保存期間などが残り、同じ判定になる
    import json
    assets, _ = extract(json.loads(cbom.read_text(encoding="utf-8")))
    again = judge(assets)
    ecdh = next(r for r in again.values() if r.asset.family == "ECDH")
    assert ecdh.asset.retention_years == 15 and "JP-NCO-LONG-TERM" in rules_of(ecdh)
    assert main(["survey", "new", "-o", str(tmp_path / "new.xlsx")]) == 0


def test_survey_rejects_wrong_sheet(tmp_path, capsys):
    p = tmp_path / "x.xlsx"
    wb = openpyxl.Workbook()
    wb.active["A1"] = "何か"
    wb.save(p)
    assert main(["survey", "read", str(p)]) == 2


# ---------------------------------------------------------------- TLS調査
def _make_cert(tmp: Path, kind: str) -> tuple[Path, Path]:
    if not shutil.which("openssl"):
        pytest.skip("openssl コマンドがありません")
    key, cert = tmp / f"{kind}.key", tmp / f"{kind}.crt"
    newkey = ["-newkey", "rsa:2048"] if kind == "rsa" else ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
    subprocess.run(["openssl", "req", "-x509", *newkey, "-sha256", "-days", "30", "-nodes", "-keyout", str(key),
                    "-out", str(cert), "-subj", f"/CN={kind}.test"], check=True, capture_output=True)
    return cert, key


def _serve(cert: Path, key: Path, allow_old: bool = False) -> int:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    if allow_old:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(50)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return

            def handle(c=c):
                try:
                    s = ctx.wrap_socket(c, server_side=True)
                    s.recv(1)
                    s.close()
                except Exception:
                    c.close()
            threading.Thread(target=handle, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1]


def test_tls_scan_modern_server(tmp_path):
    cert, key = _make_cert(tmp_path, "rsa")
    port = _serve(cert, key)
    rep = tls.scan("127.0.0.1", port, timeout=3)
    assert not rep.errors
    assert rep.versions["1.3"] and rep.versions["1.2"]
    assert not rep.versions["1.0"] and not rep.versions["1.1"]
    assets = tls.to_assets(rep)
    res = judge(assets)
    names = list(res)
    sig = next(r for n, r in res.items() if n.startswith("証明書の署名"))
    assert sig.asset.family == "RSA" and sig.asset.key_bits == 2048 and sig.asset.sig_hash == "SHA-256"
    if ssl.OPENSSL_VERSION_INFO >= (3, 5):
        assert "X25519MLKEM768" in rep.groups  # OpenSSL 3.5以降はPQCハイブリッドが既定で有効
        hyb = next(r for n, r in res.items() if "X25519MLKEM768" in n)
        assert hyb.verdict == "ok"
    x = next(r for n, r in res.items() if n.startswith("鍵交換: X25519("))
    assert x.verdict == "migrate" and x.asset.notes
    assert any(n.startswith("暗号スイート") for n in names)


def test_tls_scan_old_versions_detected(tmp_path):
    cert, key = _make_cert(tmp_path, "ec")
    port = _serve(cert, key, allow_old=True)
    rep = tls.scan("127.0.0.1", port, timeout=3)
    if not rep.versions.get("1.0"):
        pytest.skip("この環境のOpenSSLではTLS 1.0を使えません")
    res = judge(tls.to_assets(rep))
    old = [r for r in res.values() if r.asset.family == "TLS" and r.asset.param_set in ("1.0", "1.1")]
    assert old and all(r.verdict == "prohibited" for r in old)
    key_r = next(r for n, r in res.items() if n.startswith("証明書の公開鍵"))
    assert key_r.asset.curve == "P-256"


def test_tls_unreachable_reports_error():
    rep = tls.scan("127.0.0.1", 1, timeout=1)
    assert rep.errors and tls.to_assets(rep) == []


# ---------------------------------------------------------------- コード走査
@pytest.fixture
def code_dir(tmp_path):
    d = tmp_path / "proj"
    shutil.copytree(FIX / "code_sample", d)
    if shutil.which("openssl"):
        subprocess.run(["openssl", "genrsa", "-out", str(d / "keys" / "old.key"), "1024"], check=True, capture_output=True)
    return d


def test_code_scan_detects_across_languages(code_dir):
    res = codescan.scan_dir(code_dir)
    assets = codescan.to_assets(res)
    by = judge(assets)
    loc = {n: r.asset.location for n, r in by.items()}
    assert "py/app.py:6" in loc["MD5"] and "go/main.go:4" in loc["MD5"]  # 言語をまたいでまとまる
    assert "java/Crypto.java:5" in loc["SHA-1"] and "js/index.ts:2" in loc["SHA-1"]
    assert by["MD5"].verdict == "prohibited"
    # Java の Cipher.getInstance("AES") は既定でECBになる
    ecb = by["AES-ECB"]
    assert "java/Crypto.java:3" in ecb.asset.location and "JP-CRYPTREC-MODE" in rules_of(ecb)
    # 鍵生成の鍵長を近くの行から拾う
    assert by["RSA-3072"].asset.key_bits == 3072
    assert by["RSA-2048"].asset.location.count(":") == 2  # Python と JS
    # 設定ファイル
    assert by["TLS 1.1(設定)"].verdict == "prohibited"
    assert by["DH-1024"].verdict == "prohibited"
    assert by["ML-KEM-768"].verdict == "ok"
    # node_modules は走査しない
    assert all("node_modules" not in (r.asset.location or "") for r in by.values())
    # 証明書ファイル
    assert any(n.startswith("証明書の署名") for n in by)


def test_code_scan_flags_private_keys(code_dir):
    if not (code_dir / "keys" / "old.key").exists():
        pytest.skip("openssl コマンドがありません")
    res = codescan.scan_dir(code_dir)
    assert "keys/old.key" in res.private_keys
    by = judge(codescan.to_assets(res))
    k = by["秘密鍵: RSA-1024"]
    assert k.verdict == "prohibited" and any("秘密鍵" in n for n in k.asset.notes)


def test_code_cli(code_dir, tmp_path, capsys):
    out = tmp_path / "r.md"
    assert main(["code", str(code_dir), "-o", str(out), "--as-of", "2026-12-04"]) == 0
    text = out.read_text(encoding="utf-8")
    assert "ソースコードの走査" in text and "見つけた根拠" in text
    assert main(["code", str(tmp_path / "none")]) == 2


def test_cbom_writer_is_valid_cyclonedx(code_dir):
    assets = codescan.to_assets(codescan.scan_dir(code_dir))
    bom = to_cbom(assets, "proj")
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert all(c["type"] == "cryptographic-asset" for c in bom["components"])
    again, _ = extract(bom)
    assert len(again) == len(assets)


# ---------------------------------------------------------------- 静的RSA・一括測定
def _serve_static_rsa(cert: Path, key: Path) -> int:
    """TLS 1.0〜1.2を許可し、静的RSA(RSA鍵輸送)の暗号スイートも受け付けるサーバー。"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(50)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return

            def handle(c=c):
                try:
                    s = ctx.wrap_socket(c, server_side=True)
                    s.recv(1)
                    s.close()
                except Exception:
                    c.close()
            threading.Thread(target=handle, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1]


def test_static_rsa_detected(tmp_path):
    cert, key = _make_cert(tmp_path, "rsa")
    port = _serve_static_rsa(cert, key)
    rep = tls.scan("127.0.0.1", port, timeout=3)
    assert rep.static_rsa is True and rep.static_rsa_cipher
    res = judge(tls.to_assets(rep))
    r = next(r for n, r in res.items() if "静的RSA" in n)
    assert "TLS-STATIC-RSA" in rules_of(r) and r.verdict == "migrate"
    assert "TLS_RSA_WITH_*" in r.recommendation


def test_static_rsa_not_detected_on_modern_server(tmp_path):
    cert, key = _make_cert(tmp_path, "rsa")
    port = _serve(cert, key)  # Pythonの既定の暗号スイートは静的RSAを含まない
    rep = tls.scan("127.0.0.1", port, timeout=3)
    assert rep.static_rsa is False


def test_study_scan_and_report(tmp_path):
    from angou_navi import study
    cert, key = _make_cert(tmp_path, "rsa")
    modern = _serve(cert, key)
    legacy = _serve_static_rsa(cert, key)
    targets = tmp_path / "targets.csv"
    targets.write_text(f"社名,ドメイン\nA社,127.0.0.1:{modern}\nB社,https://127.0.0.1:{legacy}/\n# コメント\nC社,127.0.0.1:1\n",
                       encoding="utf-8")
    assert [t[0] for t in study.read_targets(targets)] == ["A社", "B社", "C社"]
    out = tmp_path / "results.json"
    assert main(["study", "scan", str(targets), "-o", str(out), "--delay", "0", "--pause", "0", "--timeout", "2"]) == 0
    data = study.load(out)
    agg = study.aggregate(data)
    assert agg["targets"] == 3 and agg["measured"] == 2
    assert agg["static_rsa"] == 1 and agg["old_any"] >= 1
    assert agg["tiers"]["高"] + agg["tiers"]["中"] == 1 and agg["tiers"]["低"] == 1

    md_path, html_path, csv_path = tmp_path / "r.md", tmp_path / "r.html", tmp_path / "in.csv"
    assert main(["study", "report", str(out), "-o", str(md_path), "--internal", str(csv_path)]) == 0
    assert main(["study", "report", str(out), "-o", str(html_path)]) == 0
    md = md_path.read_text(encoding="utf-8")
    # 公開用レポートに社名・ドメインを出さない
    for secret in ["A社", "B社", "C社", "127.0.0.1"]:
        assert secret not in md
        assert secret not in html_path.read_text(encoding="utf-8")
    assert "静的RSA鍵交換が成立した | 1社(50%)" in md
    assert "<h1>" in html_path.read_text(encoding="utf-8")
    # 社内用一覧には社名と優先度が入る
    rows = csv_path.read_text(encoding="utf-8-sig").splitlines()
    assert rows[0].startswith("優先度,社名") and any("B社" in r for r in rows) and any(r.startswith("測定不可") for r in rows)
