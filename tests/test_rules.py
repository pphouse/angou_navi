import datetime as dt
import json
from pathlib import Path

import pytest

from angou_navi.cbom import extract, load
from angou_navi.engine import IMMEDIATE, Context, RuleBook, evaluate
from angou_navi.model import SEVERITY_ORDER

SAMPLE = Path(__file__).parent.parent / "examples" / "sample-cbom.json"
RB = RuleBook.load()


def run(profiles=("jp-gov",), as_of="2026-12-04", end_year=None, path=SAMPLE):
    assets, protocols = extract(load(path))
    ctx = Context(as_of=dt.date.fromisoformat(as_of), profiles=list(profiles), operation_end_year=end_year)
    return {r.asset.ref: r for r in evaluate(assets, RB, ctx)}, protocols


def rules_of(r):
    return {f.rule_id for f in r.findings}


def test_rule_data_is_consistent():
    ids = [r["id"] for r in RB.rules]
    assert len(ids) == len(set(ids)), "ルールIDが重複しています"
    for r in RB.rules:
        assert r["source"] in RB.sources
        assert r.get("section"), f"{r['id']} に根拠の該当箇所がありません"
        for p in r.get("phases", []):
            assert p["severity"] in SEVERITY_ORDER
        if "severity" in r:
            assert r["severity"] in SEVERITY_ORDER


def test_every_rule_fires_on_some_input():
    """どのルールも、サンプルCBOMか公式サンプルのどこかで発火する(死んだルールがない)。"""
    fired = set()
    inputs = [SAMPLE] + sorted((Path(__file__).parent / "fixtures").glob("cyclonedx-*.json"))
    for path in inputs:
        for profiles, end_year in [(("jp-gov",), None), (("jp-finance",), 2045), (("us-federal",), None), (("eu",), None)]:
            res, _ = run(profiles, end_year=end_year, path=path)
            for r in res.values():
                fired |= rules_of(r)
    # 次のルールは、別の入力(test_inputs.py の調査票・コード走査、SHA-1署名のテスト)で確認する
    fired |= {"US-NIST-SIG-SHA1", "JP-NCO-LONG-TERM", "TLS-OLD-VERSION", "TLS-STATIC-RSA"}
    missing = {r["id"] for r in RB.rules} - fired - {"JP-CRYPTREC-PQC-OTHER"}
    assert not missing, f"発火しないルール: {missing}"


def test_quantum_vulnerable_public_key_must_migrate_by_2035_in_japan():
    res, _ = run()
    for ref in ["alg-ecdsa", "alg-x25519", "alg-rsa-enc"]:
        assert res[ref].verdict == "migrate"
        assert "JP-NCO-QV-2035" in rules_of(res[ref])
        assert res[ref].deadline == "2035"


def test_rsa_2048_has_2030_deadline_from_cryptrec_strength_rule():
    res, _ = run()
    r = res["key-rsa-2048"]
    assert {"JP-LS0003-112", "JP-NCO-QV-2035"} <= rules_of(r)
    assert r.deadline == "2030"


def test_below_112_is_prohibited_immediately():
    res, _ = run()
    for ref in ["alg-rsa-1024", "alg-md5", "alg-sha1"]:
        assert res[ref].verdict == "prohibited"
        assert res[ref].deadline == IMMEDIATE


def test_3des_is_monitored_list():
    res, _ = run()
    r = res["alg-3des"]
    assert "JP-CRYPTREC-MONITORED" in rules_of(r) and r.verdict == "migrate"


def test_rsaes_pkcs1_v15_is_monitored_list():
    res, _ = run()
    assert "JP-CRYPTREC-MONITORED" in rules_of(res["alg-rsa-pkcs1-enc"])


def test_ecb_mode_flagged_once():
    res, _ = run()
    r = res["alg-aes-ecb"]
    assert "JP-CRYPTREC-MODE" in rules_of(r)
    assert "JP-CRYPTREC-UNLISTED" not in rules_of(r)


def test_aes128_differs_between_japan_and_nist():
    jp, _ = run(("jp-gov",))
    us, _ = run(("us-federal",))
    assert "JP-NCO-SYM-128" in rules_of(jp["alg-aes128"]) and jp["alg-aes128"].verdict == "review"
    assert us["alg-aes128"].verdict == "ok"


def test_pqc_assets():
    res, _ = run()
    assert res["alg-hybrid"].verdict == "ok"
    assert "JP-CRYPTREC-PQC-LISTED" in rules_of(res["alg-hybrid"])
    assert res["alg-mlkem512"].verdict == "review"
    assert res["alg-mldsa"].verdict == "info"  # CRYPTRECの改定待ち


def test_safe_assets_are_ok():
    res, _ = run()
    for ref in ["alg-aes256", "alg-chacha", "alg-sha384"]:
        assert res[ref].verdict == "ok", ref


def test_operation_end_year_after_2040_requires_192bit():
    res, _ = run(end_year=2045)
    assert "JP-LS0003-128-LONG" in rules_of(res["alg-aes128"])
    res, _ = run(end_year=2035)
    assert "JP-LS0003-128-LONG" not in rules_of(res["alg-aes128"])


def test_112bit_becomes_prohibited_after_2040():
    res, _ = run(as_of="2041-01-01")
    assert res["key-rsa-2048"].verdict == "prohibited"


def test_nist_phases_by_date():
    res, _ = run(("us-federal",), as_of="2036-01-01")
    assert res["alg-ecdsa"].verdict == "prohibited"
    res, _ = run(("us-federal",), as_of="2026-12-04")
    r = res["alg-ecdsa"]
    assert r.verdict == "migrate" and "US-EO-SIGNATURE" in rules_of(r) and "US-EO-KEY-ESTABLISHMENT" not in rules_of(r)
    assert "US-EO-KEY-ESTABLISHMENT" in rules_of(res["alg-x25519"])


def test_finance_profile_adds_fsa_rule():
    res, _ = run(("jp-finance",))
    assert "JP-FSA-QV" in rules_of(res["alg-ecdsa"])
    res, _ = run(("jp-gov",))
    assert "JP-FSA-QV" not in rules_of(res["alg-ecdsa"])


def test_sha1_signature_flagged_in_us_profile(tmp_path):
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "cryptographic-asset", "bom-ref": "s", "name": "SHA1withRSA-2048",
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}}}]}
    p = tmp_path / "b.json"
    p.write_text(json.dumps(bom))
    res, _ = run(("us-federal",), path=p)
    assert "US-NIST-SIG-SHA1" in rules_of(res["s"])


def test_unknown_algorithm_needs_review():
    res, _ = run()
    assert res["alg-unknown"].verdict == "review"


def test_protocols_listed_not_judged():
    _, protocols = run()
    assert protocols and protocols[0]["version"] == "1.2"


def test_results_sorted_by_severity():
    assets, _ = extract(load(SAMPLE))
    results = evaluate(assets, RB, Context(as_of=dt.date(2026, 12, 4), profiles=["jp-gov"]))
    sev = [SEVERITY_ORDER[r.verdict] for r in results]
    assert sev == sorted(sev, reverse=True)


@pytest.mark.parametrize("name", ["Algorithm", "Certificate", "Key", "Protocol", "Example-With-Dependencies"])
def test_official_cyclonedx_examples(name):
    """CycloneDX公式のCBOMサンプル(tests/fixtures にコピー)をエラーなく判定できる。"""
    path = Path(__file__).parent / "fixtures" / f"cyclonedx-{name}.json"
    res, _ = run(("jp-gov", "us-federal"), path=path)
    assert res
    for r in res.values():
        assert r.verdict in SEVERITY_ORDER
