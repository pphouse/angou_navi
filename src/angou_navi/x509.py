"""証明書・鍵ファイル(DER/PEM)から、判定に必要な情報だけを読み取る最小限のASN.1パーサー。

外部ライブラリを使わずに、次の項目を取り出す:
- 証明書: 署名アルゴリズム、公開鍵の種類と長さ(または曲線)、有効期限、サブジェクト
- 秘密鍵: 種類と長さ(または曲線)。鍵の中身そのものは扱わない
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass

# --- OID ---------------------------------------------------------------
SIG_ALGS = {
    "1.2.840.113549.1.1.4": "MD5withRSA",
    "1.2.840.113549.1.1.5": "SHA1withRSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "SHA256withRSA",
    "1.2.840.113549.1.1.12": "SHA384withRSA",
    "1.2.840.113549.1.1.13": "SHA512withRSA",
    "1.2.840.10045.4.1": "SHA1withECDSA",
    "1.2.840.10045.4.3.2": "SHA256withECDSA",
    "1.2.840.10045.4.3.3": "SHA384withECDSA",
    "1.2.840.10045.4.3.4": "SHA512withECDSA",
    "1.2.840.10040.4.3": "SHA1withDSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
for _i, _n in enumerate(["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
                         "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]):
    SIG_ALGS[f"2.16.840.1.101.3.4.3.{20 + _i}"] = f"SLH-DSA-{_n}"

KEY_ALGS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
CURVES = {
    "1.2.840.10045.3.1.1": "P-192",
    "1.3.132.0.33": "P-224",
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1",
    "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
}


# --- ASN.1 DER ---------------------------------------------------------
class DerError(ValueError):
    pass


@dataclass
class Tlv:
    tag: int
    data: bytes

    def children(self) -> list["Tlv"]:
        return parse_all(self.data)


def _read(buf: bytes, pos: int) -> tuple[Tlv, int]:
    if pos + 2 > len(buf):
        raise DerError("短すぎるデータ")
    tag = buf[pos]
    pos += 1
    ln = buf[pos]
    pos += 1
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or pos + n > len(buf):
            raise DerError("長さが不正")
        ln = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    if pos + ln > len(buf):
        raise DerError("長さがデータを超えている")
    return Tlv(tag, buf[pos:pos + ln]), pos + ln


def parse_all(buf: bytes) -> list[Tlv]:
    out, pos = [], 0
    while pos < len(buf):
        t, pos = _read(buf, pos)
        out.append(t)
    return out


def parse_one(buf: bytes) -> Tlv:
    return _read(buf, 0)[0]


def oid(data: bytes) -> str:
    if not data:
        return ""
    parts = [data[0] // 40, data[0] % 40]
    v = 0
    for b in data[1:]:
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(v)
            v = 0
    return ".".join(str(p) for p in parts)


def _int_bits(data: bytes) -> int:
    data = data.lstrip(b"\x00")
    return (len(data) - 1) * 8 + data[0].bit_length() if data else 0


# --- 公開鍵情報 --------------------------------------------------------
@dataclass
class KeyInfo:
    algorithm: str            # RSA / EC / Ed25519 / ML-KEM-768 など
    bits: int | None = None   # RSA・DSAの鍵長
    curve: str | None = None  # 楕円曲線

    def label(self) -> str:
        if self.algorithm == "RSA" and self.bits:
            return f"RSA-{self.bits}"
        if self.algorithm == "DSA" and self.bits:
            return f"DSA-{self.bits}"
        if self.algorithm == "EC":
            return f"EC {self.curve or '曲線不明'}"
        return self.algorithm


def _spki(spki: Tlv) -> KeyInfo:
    alg_seq, bitstr = spki.children()[:2]
    alg = alg_seq.children()
    alg_oid = oid(alg[0].data)
    name = KEY_ALGS.get(alg_oid, alg_oid)
    info = KeyInfo(algorithm=name)
    if name == "RSA":
        try:
            rsa = parse_one(bitstr.data[1:]).children()
            info.bits = _int_bits(rsa[0].data)
        except (DerError, IndexError):
            pass
    elif name == "EC" and len(alg) > 1 and alg[1].tag == 0x06:
        info.curve = CURVES.get(oid(alg[1].data), oid(alg[1].data))
    elif name == "DSA" and len(alg) > 1 and alg[1].tag == 0x30:
        try:
            info.bits = _int_bits(alg[1].children()[0].data)
        except (DerError, IndexError):
            pass
    return info


@dataclass
class CertInfo:
    subject: str
    signature_algorithm: str
    public_key: KeyInfo
    not_after: str | None


def _name(seq: Tlv) -> str:
    out = []
    labels = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.6": "C"}
    try:
        for rdn in seq.children():
            for atv in rdn.children():
                k, v = atv.children()[:2]
                lab = labels.get(oid(k.data))
                if lab:
                    out.append(f"{lab}={v.data.decode('utf-8', 'replace')}")
    except DerError:
        pass
    return ", ".join(out)


def _time(t: Tlv) -> str | None:
    s = t.data.decode("ascii", "replace")
    if t.tag == 0x17 and len(s) >= 6:  # UTCTime YYMMDD
        y = int(s[:2])
        return f"{2000 + y if y < 50 else 1900 + y}-{s[2:4]}-{s[4:6]}"
    if t.tag == 0x18 and len(s) >= 8:  # GeneralizedTime YYYYMMDD
        return f"{s[:4]}-{s[4:6]}-{s[6:8]}"
    return None


def parse_certificate(der: bytes) -> CertInfo:
    cert = parse_one(der).children()
    tbs = cert[0].children()
    i = 1 if tbs[0].tag == 0xA0 else 0  # version があれば飛ばす
    sig_oid = oid(tbs[i + 1].children()[0].data)
    issuer, validity, subject, spki = tbs[i + 2], tbs[i + 3], tbs[i + 4], tbs[i + 5]
    vt = validity.children()
    return CertInfo(
        subject=_name(subject) or _name(issuer),
        signature_algorithm=SIG_ALGS.get(sig_oid, sig_oid),
        public_key=_spki(spki),
        not_after=_time(vt[1]) if len(vt) > 1 else None,
    )


def parse_private_key(kind: str, der: bytes) -> KeyInfo | None:
    """PEMの見出し(RSA PRIVATE KEY など)とDERから、鍵の種類と長さを読む。"""
    try:
        seq = parse_one(der).children()
        if kind == "RSA PRIVATE KEY":
            return KeyInfo("RSA", bits=_int_bits(seq[1].data))
        if kind == "EC PRIVATE KEY":
            for c in seq:
                if c.tag == 0xA0:
                    return KeyInfo("EC", curve=CURVES.get(oid(c.children()[0].data)))
            return KeyInfo("EC")
        if kind == "PRIVATE KEY":  # PKCS#8
            alg = seq[1].children()
            name = KEY_ALGS.get(oid(alg[0].data), oid(alg[0].data))
            info = KeyInfo(name)
            if name == "RSA":
                info.bits = _int_bits(parse_one(seq[2].data).children()[1].data)
            elif name == "EC" and len(alg) > 1:
                info.curve = CURVES.get(oid(alg[1].data))
            return info
        if kind in ("PUBLIC KEY",):
            return _spki(parse_one(der))
    except (DerError, IndexError):
        return None
    return None


PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)\s*-----END \1-----", re.S)


def pem_blocks(text: str) -> list[tuple[str, bytes]]:
    out = []
    for m in PEM_RE.finditer(text):
        body = re.sub(r"[^A-Za-z0-9+/=]", "", m.group(2).split("\n\n")[-1])
        try:
            out.append((m.group(1), base64.b64decode(body)))
        except ValueError:
            continue
    return out
