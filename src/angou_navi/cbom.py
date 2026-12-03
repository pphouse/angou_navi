"""CycloneDX形式のCBOMを読み込み、判定対象の暗号の利用箇所を取り出す。

対応する種類(cryptoProperties.assetType):
- algorithm: アルゴリズムそのもの
- related-crypto-material: 鍵など(algorithmRef と size から判定)
- certificate: 証明書(signatureAlgorithmRef と subjectPublicKeyRef から判定)
- protocol: TLSなどのプロトコル(一覧に載せるだけで判定はしない)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

from .model import Asset
from .normalize import normalize_algorithm


class CbomError(ValueError):
    pass


def _walk(components: list[dict]) -> Iterator[dict]:
    for c in components or []:
        yield c
        yield from _walk(c.get("components", []))


def _location(c: dict) -> str | None:
    occ = (c.get("evidence") or {}).get("occurrences") or []
    locs = []
    for o in occ[:3]:
        loc = o.get("location")
        if not loc:
            continue
        if o.get("line"):
            loc = f"{loc}:{o['line']}"
        locs.append(loc)
    if len(occ) > 3:
        locs.append(f"ほか{len(occ) - 3}か所")
    return ", ".join(locs) if locs else None


def _apply_properties(a: Asset, c: dict) -> None:
    """angou-navi が書き出したCBOMを読み直したときに、調査票などの情報を戻す。"""
    for p in c.get("properties") or []:
        n, v = p.get("name"), p.get("value")
        if n == "angou-navi:origin":
            a.origin = v
        elif n == "angou-navi:system":
            a.system = v
        elif n == "angou-navi:evidence":
            a.evidence = v
        elif n == "angou-navi:operation-end-year" and str(v).isdigit():
            a.op_end_year = int(v)
        elif n == "angou-navi:retention-years" and str(v).isdigit():
            a.retention_years = int(v)
        elif n == "angou-navi:tls-static-rsa" and v == "true":
            a.static_rsa = True


def load(path: str | Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise CbomError(f"JSONとして読めませんでした: {e}") from e
    if data.get("bomFormat") != "CycloneDX":
        raise CbomError("CycloneDX形式のCBOMではないようです(bomFormat が CycloneDX ではありません)。")
    return data


def extract(bom: dict[str, Any]) -> tuple[list[Asset], list[dict]]:
    """判定対象の利用箇所と、判定しなかったプロトコルの一覧を返す。"""
    comps = [c for c in _walk(bom.get("components", [])) if c.get("type") == "cryptographic-asset"]
    by_ref = {c.get("bom-ref"): c for c in comps if c.get("bom-ref")}
    assets: list[Asset] = []
    protocols: list[dict] = []

    for i, c in enumerate(comps):
        cp = c.get("cryptoProperties") or {}
        atype = cp.get("assetType")
        ref = c.get("bom-ref") or f"asset-{i + 1}"
        name = c.get("name") or ""
        loc = _location(c)
        oid = cp.get("oid") or c.get("oid")

        if atype == "algorithm":
            a = Asset(ref=ref, name=name, asset_type="algorithm", location=loc)
            normalize_algorithm(a, cp.get("algorithmProperties") or {}, oid)
            _apply_properties(a, c)
            assets.append(a)

        elif atype == "related-crypto-material":
            rp = cp.get("relatedCryptoMaterialProperties") or {}
            mtype = rp.get("type") or "key"
            if mtype not in ("public-key", "private-key", "secret-key", "key", "shared-secret"):
                continue
            alg = by_ref.get(rp.get("algorithmRef"), {})
            alg_cp = alg.get("cryptoProperties") or {}
            a = Asset(ref=ref, name=f"鍵: {name}", asset_type="key", location=loc)
            # 鍵の名前と、参照先アルゴリズムの名前の両方を手がかりにする
            a_name = " ".join(x for x in [alg.get("name"), name] if x)
            tmp = Asset(ref=ref, name=a_name, asset_type="key", location=loc)
            normalize_algorithm(tmp, alg_cp.get("algorithmProperties") or {}, alg_cp.get("oid"), key_size=rp.get("size"))
            tmp.name, tmp.ref, tmp.asset_type = a.name, a.ref, "key"
            assets.append(tmp)

        elif atype == "certificate":
            cert = cp.get("certificateProperties") or {}
            sig = by_ref.get(cert.get("signatureAlgorithmRef"), {})
            pub = by_ref.get(cert.get("subjectPublicKeyRef"), {})
            pub_rp = (pub.get("cryptoProperties") or {}).get("relatedCryptoMaterialProperties") or {}
            pub_alg = by_ref.get(pub_rp.get("algorithmRef"), {})
            hint = " ".join(x for x in [sig.get("name"), pub_alg.get("name"), pub.get("name")] if x)
            if not hint:
                continue
            sig_cp = sig.get("cryptoProperties") or {}
            a = Asset(ref=ref, name=hint, asset_type="certificate", location=loc)
            props = dict(sig_cp.get("algorithmProperties") or {})
            props.setdefault("primitive", "signature")
            normalize_algorithm(a, props, sig_cp.get("oid"), key_size=pub_rp.get("size"))
            subject = cert.get("subjectName") or name
            a.name = f"証明書: {subject}"
            if cert.get("notValidAfter"):
                a.notes.append(f"証明書の有効期限: {cert['notValidAfter'][:10]}")
            assets.append(a)

        elif atype == "protocol":
            pp = cp.get("protocolProperties") or {}
            if (pp.get("type") or "").lower() == "tls" and pp.get("version"):
                ver = str(pp["version"]).lower().replace("tlsv", "").replace("tls", "").strip()
                t = Asset(ref=ref, name=name or f"TLS {ver}", asset_type="protocol", location=loc,
                          family="TLS", kind="protocol", param_set=ver)
                _apply_properties(t, c)
                assets.append(t)
            protocols.append({
                "name": name,
                "type": pp.get("type"),
                "version": pp.get("version"),
                "cipherSuites": [s.get("name") for s in pp.get("cipherSuites", []) if s.get("name")],
                "location": loc,
            })

    return assets, protocols
