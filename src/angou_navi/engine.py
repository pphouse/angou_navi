"""ルールを読み込み、資産ごとに判定する。"""

from __future__ import annotations

import datetime as dt
import tomllib
from dataclasses import dataclass
from importlib import resources

from .model import SEVERITY_ORDER, Asset, Finding, Result, Source
from .normalize import pqc_table_name

PROFILES = {
    "jp-gov": "日本・政府機関等(CRYPTREC暗号リスト、強度要件、政府のPQC移行方針)",
    "jp-finance": "日本・金融機関(jp-gov + 金融庁 検討会報告書)",
    "us-federal": "米国・連邦政府調達(NIST IR 8547、大統領令14412)",
    "eu": "EU(協調実施ロードマップ)",
}


def _load(name: str) -> dict:
    return tomllib.loads(resources.files("angou_navi.data").joinpath(name).read_text(encoding="utf-8"))


@dataclass
class RuleBook:
    rules: list[dict]
    sources: dict[str, Source]
    cryptrec: dict[str, list[str]]

    @classmethod
    def load(cls) -> "RuleBook":
        rules = _load("rules.toml")["rule"]
        sources = {s["id"]: Source(**s) for s in _load("sources.toml")["source"]}
        cryptrec = _load("cryptrec.toml")
        for r in rules:
            if r["source"] not in sources:
                raise ValueError(f"ルール {r['id']} の根拠 {r['source']} が sources.toml にありません")
        return cls(rules, sources, cryptrec)

    # --- CRYPTREC暗号リスト上の区分 ---
    def cryptrec_category(self, asset: Asset) -> str | None:
        """資産の区分を返す。複数の名前があれば、いちばん扱いが厳しいもの。"""
        if not asset.cryptrec_names:
            return None
        order = ["e_gov", "pqc", "candidate", "ambiguous", "monitored", "unlisted"]
        worst = "e_gov"
        for n in asset.cryptrec_names:
            if n in self.cryptrec["e_gov"]:
                cat = "e_gov"
            elif n in self.cryptrec["pqc"]:
                cat = "pqc"
            elif n in self.cryptrec["candidate"]:
                cat = "candidate"
            elif n in self.cryptrec["monitored"]:
                cat = "monitored"
            elif n in self.cryptrec["ambiguous_e_gov"]:
                cat = "ambiguous"
            else:
                cat = "unlisted"
            if order.index(cat) > order.index(worst):
                worst = cat
        return worst

    def mode_unlisted(self, asset: Asset) -> bool:
        if not asset.mode or asset.family not in {"AES", "Camellia"}:
            return False
        return asset.mode.upper() not in self.cryptrec["e_gov"]


@dataclass
class Context:
    as_of: dt.date
    profiles: list[str]
    operation_end_year: int | None = None


def _matches(rb: RuleBook, ctx: Context, a: Asset, when: dict) -> bool:
    for key, want in when.items():
        if key == "quantum_vulnerable" and a.quantum_vulnerable != want:
            return False
        if key == "pqc" and a.pqc != want:
            return False
        if key == "family_in" and a.family not in want:
            return False
        if key == "kind_in" and a.kind not in want:
            return False
        if key == "param_set_in" and a.param_set not in want:
            return False
        if key == "sig_hash_in" and a.sig_hash not in want:
            return False
        if key == "strength_lt" and not (a.strength is not None and a.strength < want):
            return False
        if key == "strength_eq" and a.strength != want:
            return False
        if key == "strength_ge" and not (a.strength is not None and a.strength >= want):
            return False
        if key == "strength_unknown" and (a.strength is None) != want:
            return False
        if key == "cryptrec_in" and rb.cryptrec_category(a) not in want:
            return False
        if key == "pqc_table":
            name = pqc_table_name(a)
            if a.family not in {"AES", "SHA-2", "SHA-3", "ML-KEM"}:
                return False
            if a.family != "ML-KEM" and name is None:
                return False
            if (name in rb.cryptrec["pqc"]) != want:
                return False
        if key == "mode_unlisted" and rb.mode_unlisted(a) != want:
            return False
        end_year = a.op_end_year or ctx.operation_end_year
        if key == "op_end_year_gt" and not (end_year and end_year > want):
            return False
        if key == "op_end_year_le_or_none" and end_year and end_year > want:
            return False
        if key == "retention_years_ge" and not (a.retention_years is not None and a.retention_years >= want):
            return False
        if key == "static_rsa" and a.static_rsa != want:
            return False
        if key == "protocol_version_in" and not (a.family == "TLS" and a.param_set in want):
            return False
    return True


def _severity(rule: dict, ctx: Context) -> tuple[str, str]:
    phases = rule.get("phases")
    if not phases:
        return rule["severity"], ""
    for p in phases:
        until = p.get("until")
        if until is None or ctx.as_of <= dt.date.fromisoformat(until):
            return p["severity"], p.get("note", "")
    return phases[-1]["severity"], phases[-1].get("note", "")


def _recommend(a: Asset) -> str | None:
    fam, kind = a.family, a.kind
    if a.static_rsa:
        return "ECDHE(TLS 1.2)またはTLS 1.3の鍵交換に限定し、RSA鍵輸送の暗号スイート(TLS_RSA_WITH_*)を無効にする。あわせてX25519MLKEM768に対応する"
    if a.quantum_vulnerable:
        if kind == "signature":
            return "ML-DSA(FIPS 204)またはSLH-DSA(FIPS 205)。移行期間は従来の署名との併用も検討"
        if kind in ("key-agree", "kem", "pke"):
            return "ML-KEM-768/1024(CRYPTREC表2)。移行期間はX25519MLKEM768などのハイブリッド鍵交換"
        return "署名ならML-DSA/SLH-DSA、鍵交換・暗号化ならML-KEM-768/1024"
    if fam in {"SHA-1", "MD5", "MD4", "RIPEMD-160"}:
        return "SHA-256以上(長期の保護にはSHA-384/512)"
    if a.sig_hash in {"SHA-1", "MD5"}:
        return "SHA-256以上のハッシュを使う署名方式"
    if fam in {"DES", "3DES", "RC4", "Blowfish"}:
        return "AES-256(GCMなどの認証付き暗号モード)"
    if fam in {"AES", "Camellia"} and a.mode == "ecb":
        return "GCMやCCMなどの認証付き暗号モード"
    if fam in {"AES", "Camellia"} and a.key_bits == 128:
        return "AES-256(長期の保護や政府方針への対応)"
    if fam in {"SHA-2", "SHA-3"} and a.hash_bits in (224, 256):
        return "SHA-384/512またはSHA3-384/512(長期の保護)"
    if fam == "ML-KEM" and a.param_set == "ML-KEM-512":
        return "ML-KEM-768以上"
    if fam == "TLS" and a.param_set in ("1.0", "1.1"):
        return "TLS 1.2以上(できればTLS 1.3)のみを有効にする"
    return None


def evaluate(assets: list[Asset], rb: RuleBook, ctx: Context) -> list[Result]:
    results = []
    for a in assets:
        findings: list[Finding] = []
        for rule in rb.rules:
            if not set(rule["profiles"]) & set(ctx.profiles):
                continue
            if not _matches(rb, ctx, a, rule.get("when", {})):
                continue
            sev, note = _severity(rule, ctx)
            msg = rule["message"] + (f" 判定日時点: {note}" if note else "")
            findings.append(Finding(
                rule_id=rule["id"], severity=sev, title=rule["title"], message=msg,
                source_id=rule["source"], section=rule.get("section", ""), deadline=rule.get("deadline"),
            ))
        findings.sort(key=lambda f: -SEVERITY_ORDER[f.severity])
        verdict = findings[0].severity if findings else ("ok" if a.family else "review")
        if not findings and not a.family:
            findings.append(Finding(
                rule_id="UNKNOWN-ALGORITHM", severity="review", title="アルゴリズムを特定できない",
                message="CBOMの名前と属性から、どの暗号か特定できませんでした。実際の方式を確認してください。",
                source_id="", section="",
            ))
        if verdict == "prohibited":
            deadline = IMMEDIATE
        else:
            deadlines = sorted(f.deadline for f in findings if f.deadline and SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER["migrate"])
            deadline = deadlines[0] if deadlines else None
        results.append(Result(asset=a, findings=findings, verdict=verdict,
                              deadline=deadline, recommendation=_recommend(a)))
    # 同じ判定・期限なら、長く守るデータを扱うもの(後から解読される攻撃の影響が大きい)を先に
    results.sort(key=lambda r: (
        -SEVERITY_ORDER[r.verdict],
        deadline_sort_key(r.deadline),
        -(r.asset.retention_years or 0),
        r.asset.name,
    ))
    return results


IMMEDIATE = "即時"


def deadline_sort_key(d: str | None) -> str:
    if d == IMMEDIATE:
        return "0000"
    return d or "9999"
