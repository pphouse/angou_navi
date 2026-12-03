"""調査票・TLS調査・コード走査など、CBOM以外の入力を Asset にそろえる共通処理と、
Asset を CycloneDX 形式のCBOMとして書き出す処理。"""

from __future__ import annotations

import datetime as dt
import json
import uuid

from . import __version__
from .model import Asset
from .normalize import normalize_algorithm
from .x509 import CertInfo, KeyInfo


def from_name(name: str, *, ref: str, origin: str, primitive: str | None = None, location: str | None = None,
              system: str | None = None, evidence: str | None = None, key_size: int | None = None,
              display_name: str | None = None) -> Asset:
    """「AES-128-GCM」「SHA1withRSA」のような名前から Asset を作る。"""
    a = Asset(ref=ref, name=name, asset_type="algorithm", location=location)
    props = {"primitive": primitive} if primitive else {}
    normalize_algorithm(a, props, key_size=key_size)
    a.origin, a.system, a.evidence = origin, system, evidence
    if display_name:
        a.name = display_name
    return a


def _key_name(k: KeyInfo) -> tuple[str, int | None]:
    if k.algorithm == "EC":
        return f"EC {k.curve or ''}", None
    if k.algorithm in ("RSA", "DSA"):
        return k.algorithm, k.bits
    return k.algorithm, None


def from_key(k: KeyInfo, *, ref: str, origin: str, location: str | None = None, system: str | None = None,
             label: str = "鍵", primitive: str | None = None) -> Asset:
    name, size = _key_name(k)
    if k.algorithm == "EC" and primitive is None:
        primitive = "signature"  # 証明書・秘密鍵のEC鍵はほとんどがECDSA
        name = f"ECDSA {k.curve or ''}"
    a = from_name(name, ref=ref, origin=origin, primitive=primitive, location=location, system=system,
                  key_size=size, display_name=f"{label}: {k.label()}")
    return a


def from_cert(c: CertInfo, *, ref: str, origin: str, location: str | None = None, system: str | None = None) -> list[Asset]:
    """証明書1枚から「署名」と「公開鍵」の2つの利用箇所を作る。"""
    key_name, key_size = _key_name(c.public_key)
    sig = from_name(f"{c.signature_algorithm} {key_name}", ref=f"{ref}-sig", origin=origin, primitive="signature",
                    location=location, system=system, key_size=key_size,
                    display_name=f"証明書の署名: {c.signature_algorithm}({c.subject or '主体不明'})")
    if c.not_after:
        sig.notes.append(f"証明書の有効期限: {c.not_after}")
    key = from_key(c.public_key, ref=f"{ref}-key", origin=origin, location=location, system=system,
                   label=f"証明書の公開鍵({c.subject or '主体不明'})")
    return [sig, key]


# ---------------------------------------------------------------------------
# CycloneDX CBOM への書き出し
# ---------------------------------------------------------------------------
_PRIMITIVE = {
    "signature": "signature", "pke": "pke", "key-agree": "key-agree", "kem": "kem", "block-cipher": "block-cipher",
    "ae": "ae", "stream-cipher": "stream-cipher", "hash": "hash", "mac": "mac", "kdf": "kdf", "drbg": "drbg",
}


def to_cbom(assets: list[Asset], component_name: str) -> dict:
    comps = []
    for a in assets:
        if a.family == "TLS":
            comps.append({
                "type": "cryptographic-asset", "bom-ref": a.ref, "name": a.name,
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": a.param_set}},
                **({"evidence": {"occurrences": [{"location": a.location}]}} if a.location else {}),
            })
            continue
        props: dict = {}
        if a.kind in _PRIMITIVE:
            props["primitive"] = _PRIMITIVE[a.kind]
        if a.family:
            props["algorithmFamily"] = a.family
        if a.param_set:
            props["parameterSetIdentifier"] = a.param_set
        elif a.key_bits:
            props["parameterSetIdentifier"] = str(a.key_bits)
        elif a.hash_bits:
            props["parameterSetIdentifier"] = str(a.hash_bits)
        if a.curve:
            props["curve"] = a.curve
        if a.mode:
            props["mode"] = a.mode
        if a.strength is not None:
            props["classicalSecurityLevel"] = a.strength
        comp = {
            "type": "cryptographic-asset", "bom-ref": a.ref, "name": a.name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
        }
        if a.location:
            comp["evidence"] = {"occurrences": [{"location": a.location}]}
        extra = [{"name": "angou-navi:origin", "value": a.origin}]
        if a.system:
            extra.append({"name": "angou-navi:system", "value": a.system})
        if a.evidence:
            extra.append({"name": "angou-navi:evidence", "value": a.evidence[:500]})
        if a.op_end_year:
            extra.append({"name": "angou-navi:operation-end-year", "value": str(a.op_end_year)})
        if a.retention_years is not None:
            extra.append({"name": "angou-navi:retention-years", "value": str(a.retention_years)})
        if a.static_rsa:
            extra.append({"name": "angou-navi:tls-static-rsa", "value": "true"})
        comp["properties"] = extra
        comps.append(comp)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "angou-navi", "version": __version__}]},
            "component": {"type": "application", "name": component_name},
        },
        "components": comps,
    }


def dump_cbom(assets: list[Asset], component_name: str) -> str:
    return json.dumps(to_cbom(assets, component_name), ensure_ascii=False, indent=2)
