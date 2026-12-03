"""CBOM上のばらばらな名前を、判定できる形にそろえる。

CBOMを作るツールによって、同じ暗号でも名前の付け方が違う
(例: "SHA256withRSA"、"RSA-PKCS1-1.5-SHA512-2048"、"rsa-2048")。
ここでは名前と cryptoProperties の両方を見て、アルゴリズムの種類・鍵長・曲線などを推定する。

セキュリティ強度(古典計算機に対するビット数)の対応は、
CRYPTREC LS-0003「暗号強度要件(アルゴリズム及び鍵長選択)に関する設定基準」の表2〜表4に従う。
"""

from __future__ import annotations

import re

from .model import Asset

# ---------------------------------------------------------------------------
# アルゴリズムの種類の判定(上から順に照合する。公開鍵暗号をハッシュより先に見る)
# ---------------------------------------------------------------------------

_HYBRID = re.compile(r"(x25519|x448|secp256r1|secp384r1|p-?256|p-?384).{0,3}ml-?kem|ml-?kem.{0,6}(x25519|x448|secp256r1|secp384r1|p-?256|p-?384)")

# (正規表現, family, 既定のkind)
_FAMILIES: list[tuple[re.Pattern[str], str, str | None]] = [
    (re.compile(r"ml-?kem|kyber"), "ML-KEM", "kem"),
    (re.compile(r"ml-?dsa|dilithium"), "ML-DSA", "signature"),
    (re.compile(r"slh-?dsa|sphincs"), "SLH-DSA", "signature"),
    (re.compile(r"fn-?dsa|falcon"), "FN-DSA", "signature"),
    (re.compile(r"\bxmss"), "XMSS", "signature"),
    (re.compile(r"\b(lms|hss)\b"), "LMS", "signature"),
    (re.compile(r"\bhqc"), "HQC", "kem"),
    (re.compile(r"ed25519|ed448|eddsa"), "EdDSA", "signature"),
    (re.compile(r"x25519|x448|curve25519|curve448"), "ECDH", "key-agree"),
    (re.compile(r"ecdsa"), "ECDSA", "signature"),
    (re.compile(r"ecmqv|\bmqv"), "MQV", "key-agree"),
    (re.compile(r"ecdhe?|ecc-?cdh"), "ECDH", "key-agree"),
    (re.compile(r"(^|[^a-z])dsa\b|withdsa"), "DSA", "signature"),
    (re.compile(r"ffdhe|\bdhe?\b|diffie|^dh-|-dh-"), "DH", "key-agree"),
    (re.compile(r"rsa"), "RSA", None),
    (re.compile(r"psec-?kem"), "PSEC-KEM", "kem"),
    (re.compile(r"chacha20.?poly1305"), "ChaCha20-Poly1305", "ae"),
    (re.compile(r"chacha20"), "ChaCha20", "stream-cipher"),
    (re.compile(r"cbc-?mac"), "CBC-MAC", "mac"),
    (re.compile(r"hmac"), "HMAC", "mac"),
    (re.compile(r"cmac"), "CMAC", "mac"),
    (re.compile(r"poly1305"), "Poly1305", "mac"),
    (re.compile(r"aes"), "AES", "block-cipher"),
    (re.compile(r"camellia"), "Camellia", "block-cipher"),
    (re.compile(r"3des|tdea|triple.?des|des-?ede3?|desede"), "3DES", "block-cipher"),
    (re.compile(r"(^|[^a-z0-9])des([^a-z]|$)"), "DES", "block-cipher"),
    (re.compile(r"rc4|arcfour"), "RC4", "stream-cipher"),
    (re.compile(r"blowfish"), "Blowfish", "block-cipher"),
    (re.compile(r"kcipher"), "KCipher-2", "stream-cipher"),
    (re.compile(r"shake128|shake-128"), "SHAKE128", "hash"),
    (re.compile(r"shake256|shake-256"), "SHAKE256", "hash"),
    (re.compile(r"sha-?3(?![0-9]{2})"), "SHA-3", "hash"),  # "sha-384" を SHA-3 と誤認しない
    (re.compile(r"sha-?1\b|sha1|sha-1"), "SHA-1", "hash"),
    (re.compile(r"sha-?(224|256|384|512)|sha-?2\b|sha2"), "SHA-2", "hash"),
    (re.compile(r"md5"), "MD5", "hash"),
    (re.compile(r"md4"), "MD4", "hash"),
    (re.compile(r"ripemd"), "RIPEMD-160", "hash"),
    (re.compile(r"pbkdf2|hkdf|scrypt|argon2|bcrypt|kdf"), "KDF", "kdf"),
    (re.compile(r"drbg|prng|random"), "DRBG", "drbg"),
]

# 名前がないときだけ使う、主なOID
_OIDS = {
    "1.2.840.113549.1.1.1": "rsa",
    "1.2.840.113549.1.1.5": "sha1withrsa",
    "1.2.840.113549.1.1.10": "rsa-pss",
    "1.2.840.113549.1.1.11": "sha256withrsa",
    "1.2.840.113549.1.1.12": "sha384withrsa",
    "1.2.840.113549.1.1.13": "sha512withrsa",
    "1.2.840.10045.2.1": "ec",
    "1.2.840.10045.4.3.2": "sha256withecdsa",
    "1.2.840.10045.4.3.3": "sha384withecdsa",
    "1.3.101.110": "x25519",
    "1.3.101.111": "x448",
    "1.3.101.112": "ed25519",
    "1.3.101.113": "ed448",
    "1.3.14.3.2.26": "sha-1",
    "2.16.840.1.101.3.4.2.1": "sha-256",
    "2.16.840.1.101.3.4.2.2": "sha-384",
    "2.16.840.1.101.3.4.2.3": "sha-512",
    "2.16.840.1.101.3.4.1.2": "aes-128-cbc",
    "2.16.840.1.101.3.4.1.6": "aes-128-gcm",
    "2.16.840.1.101.3.4.1.42": "aes-256-cbc",
    "2.16.840.1.101.3.4.1.46": "aes-256-gcm",
}

_PRIMITIVES = {
    "signature", "pke", "key-agree", "kem", "block-cipher", "stream-cipher", "ae",
    "hash", "mac", "xof", "kdf", "drbg", "combiner",
}

_MODES = ["gcm", "ccm", "cbc", "ctr", "cfb", "ofb", "xts", "ecb", "ocb", "siv", "kw"]

# ---------------------------------------------------------------------------
# 楕円曲線(CRYPTREC LS-0003 表2)
# ---------------------------------------------------------------------------
_CURVES: list[tuple[re.Pattern[str], str, int]] = [
    (re.compile(r"25519"), "25519", 128),
    (re.compile(r"448"), "448", 192),
    (re.compile(r"secp256k1"), "secp256k1", 128),
    (re.compile(r"brainpoolp256"), "brainpoolP256r1", 128),
    (re.compile(r"brainpoolp384"), "brainpoolP384r1", 192),
    (re.compile(r"brainpoolp512"), "brainpoolP512r1", 256),
    (re.compile(r"p-?521|secp521|nistp521"), "P-521", 256),
    (re.compile(r"p-?384|secp384|nistp384"), "P-384", 192),
    (re.compile(r"p-?256|secp256r1|prime256v1|nistp256"), "P-256", 128),
    (re.compile(r"p-?224|secp224|nistp224"), "P-224", 112),
    (re.compile(r"p-?192|secp192|prime192|nistp192"), "P-192", 96),
    (re.compile(r"[bk]-?571|sect571"), "B/K-571", 256),
    (re.compile(r"[bk]-?409|sect409"), "B/K-409", 192),
    (re.compile(r"[bk]-?283|sect283"), "B/K-283", 128),
    (re.compile(r"[bk]-?233|sect233"), "B/K-233", 112),
]

# ハッシュ関数の衝突困難性(CRYPTREC LS-0003 表4)
_HASH_STRENGTH = {
    ("SHA-1", None): 80,
    ("MD5", None): 64,
    ("MD4", None): 0,
    ("RIPEMD-160", None): 80,
    ("SHA-2", 224): 112,
    ("SHA-2", 256): 128,
    ("SHA-2", 384): 192,
    ("SHA-2", 512): 256,
    ("SHA-3", 224): 112,
    ("SHA-3", 256): 128,
    ("SHA-3", 384): 192,
    ("SHA-3", 512): 256,
    ("SHAKE128", None): 128,
    ("SHAKE256", None): 128,  # 出力長256ビットとみなす(保守的な見積もり)
}

QUANTUM_VULNERABLE = {"RSA", "DSA", "DH", "ECDH", "ECDSA", "EdDSA", "MQV", "PSEC-KEM"}
PQC_FAMILIES = {"ML-KEM", "ML-DSA", "SLH-DSA", "FN-DSA", "XMSS", "LMS", "HQC"}


def _modulus_strength(bits: int) -> int:
    """RSA・DSA・DHの法の長さ → セキュリティ強度(LS-0003 表2)。"""
    if bits >= 15360:
        return 256
    if bits >= 7680:
        return 192
    if bits >= 3072:
        return 128
    if bits >= 2048:
        return 112
    return 80 if bits >= 1024 else 56


def _text(name: str, props: dict, oid: str | None) -> str:
    parts = [name or ""]
    for key in ("algorithmFamily", "parameterSetIdentifier", "ellipticCurve", "curve", "mode", "padding"):
        v = props.get(key)
        if v:
            parts.append(str(v))
    t = " ".join(parts).lower().replace("_", "-")
    if (not name) and oid and oid in _OIDS:
        t = _OIDS[oid] + " " + t
    return t


def _ints(text: str) -> list[int]:
    return [int(x) for x in re.findall(r"\d+", text) if len(x) <= 5]


def normalize_algorithm(asset: Asset, props: dict, oid: str | None = None, key_size: int | None = None) -> Asset:
    """algorithmProperties と名前から、asset の各項目を埋める。"""
    t = _text(asset.name, props, oid)
    primitive = (props.get("primitive") or "").lower()
    functions = [f.lower() for f in props.get("cryptoFunctions", []) or []]

    # --- 種類 ---
    if _HYBRID.search(t):
        asset.family = "ML-KEM"
        asset.kind = "kem"
        asset.pqc = True
        asset.notes.append("古典暗号(ECDH)とML-KEMのハイブリッド鍵交換として扱いました。")
        m = re.search(r"ml-?kem-?(512|768|1024)", t)
        if m:
            asset.param_set = f"ML-KEM-{m.group(1)}"
    else:
        for pat, fam, kind in _FAMILIES:
            if pat.search(t):
                asset.family = fam
                asset.kind = kind
                break

    if primitive in _PRIMITIVES and primitive != "combiner":
        asset.kind = primitive
    elif primitive == "combiner" and not asset.family:
        asset.family = "combiner"
        asset.kind = "combiner"

    fam = asset.family

    # --- RSA の用途とパディング ---
    if fam == "RSA":
        if "pss" in t:
            asset.padding = "pss"
        elif "oaep" in t:
            asset.padding = "oaep"
        elif re.search(r"pkcs-?1|pkcs1|v1[-.]?5|1\.5", t):
            asset.padding = "pkcs1v15"
        if asset.kind is None:
            if "with" in t or asset.padding == "pss" or "sign" in functions or "verify" in functions or "ssa" in t:
                asset.kind = "signature"
            elif asset.padding == "oaep" or "encrypt" in functions or "encapsulate" in functions or "es-" in t:
                asset.kind = "pke"
            else:
                asset.kind = "public-key"
                asset.notes.append("RSAの用途(署名か暗号化か)をCBOMから判別できませんでした。")

    # --- 署名と組み合わせたハッシュ ---
    if asset.kind == "signature" and fam in {"RSA", "ECDSA", "DSA"}:
        m = re.search(r"sha-?(1|224|256|384|512)(?!\d)|md5", t)
        if m:
            asset.sig_hash = "MD5" if m.group(0) == "md5" else ("SHA-1" if m.group(1) == "1" else f"SHA-{m.group(1)}")

    # --- 鍵長・曲線・パラメータ ---
    if fam in {"RSA", "DSA", "DH"}:
        # 1024未満の数字はハッシュ長(SHA-512の512など)と区別できないので使わない
        cands = [n for n in _ints(t) if n >= 1024]
        if key_size:
            asset.key_bits = key_size
        elif cands:
            asset.key_bits = max(cands)
        if asset.key_bits:
            asset.strength = _modulus_strength(asset.key_bits)
        else:
            asset.notes.append("鍵長をCBOMから判別できませんでした。")

    if fam in {"ECDSA", "ECDH", "EdDSA", "MQV", "PSEC-KEM"}:
        for pat, curve, strength in _CURVES:
            if pat.search(t):
                asset.curve = curve
                asset.strength = strength
                break
        if asset.curve is None and key_size:
            asset.curve = f"{key_size}ビット曲線"
            asset.strength = 256 if key_size >= 512 else 192 if key_size >= 384 else 128 if key_size >= 256 else 112 if key_size >= 224 else 96
        if asset.curve is None:
            asset.notes.append("楕円曲線の種類をCBOMから判別できませんでした。")

    if fam in {"AES", "Camellia"}:
        sizes = [n for n in _ints(t) if n in (128, 192, 256)]
        if key_size in (128, 192, 256):
            asset.key_bits = key_size
        elif sizes:
            asset.key_bits = sizes[0]
        if asset.key_bits:
            asset.strength = asset.key_bits
        else:
            asset.notes.append("鍵長をCBOMから判別できませんでした。")

    if fam == "3DES":
        asset.key_bits = 168
        asset.strength = 112
        # Javaの "DESede" は通常3-key。OpenSSLの "des-ede-cbc" などは2-key
        if re.search(r"2-?key|2tdea|(^|[^a-z])des-ede(-(cbc|ecb|cfb|ofb))?([^0-9a-z-]|$)", t):
            asset.strength = 80
            asset.notes.append("2-key Triple DESとして扱いました。")
    if fam == "DES":
        asset.key_bits, asset.strength = 56, 56
    if fam in {"ChaCha20-Poly1305", "ChaCha20"}:
        asset.key_bits, asset.strength = 256, 256
    if fam == "KCipher-2":
        asset.key_bits, asset.strength = 128, 128

    if fam in {"SHA-2", "SHA-3"}:
        m = re.search(r"sha-?3-?(224|256|384|512)", t) if fam == "SHA-3" else re.search(r"sha-?(512/256|224|256|384|512)", t)
        if m:
            g = m.group(1)
            asset.hash_bits = 256 if g == "512/256" else int(g)
            if g == "512/256":
                asset.notes.append("SHA-512/256として扱いました。")
        else:
            ps = props.get("parameterSetIdentifier")
            if ps and str(ps).isdigit() and int(ps) in (224, 256, 384, 512):
                asset.hash_bits = int(ps)
        if asset.hash_bits:
            asset.strength = _HASH_STRENGTH.get((fam, asset.hash_bits))
        else:
            asset.notes.append("ハッシュ長をCBOMから判別できませんでした。")
    elif fam in {"SHA-1", "MD5", "MD4", "RIPEMD-160", "SHAKE128", "SHAKE256"}:
        asset.strength = _HASH_STRENGTH.get((fam, None))
        asset.hash_bits = {"SHA-1": 160, "MD5": 128, "MD4": 128, "RIPEMD-160": 160}.get(fam)
        if fam in {"SHA-1", "MD5", "MD4", "RIPEMD-160"}:
            asset.notes.append(
                "ハッシュ関数の強度は、署名などで必要な衝突困難性で評価しています。"
                "キャッシュのキーやチェックサムなど、セキュリティに関わらない用途なら対象外の場合があります。"
            )

    if fam == "HMAC":
        # HMACは原像計算困難性で評価する(LS-0003 表4)。SHA-1/RIPEMD-160は128ビット扱い。
        if re.search(r"md5", t):
            asset.sig_hash = "MD5"
            asset.strength = None
            asset.notes.append("HMAC-MD5はCRYPTREC LS-0003の強度表にありません。")
        elif re.search(r"sha-?1\b|sha1(?!\d)", t):
            asset.sig_hash = "SHA-1"
            asset.strength = 128
        else:
            m = re.search(r"sha-?3?-?(224|256|384|512)", t)
            asset.sig_hash = f"SHA-{m.group(1)}" if m else None
            asset.strength = 256 if m else None

    if fam in {"ML-KEM", "ML-DSA", "SLH-DSA", "FN-DSA"} and not asset.param_set:
        if fam == "ML-KEM":
            m = re.search(r"(512|768|1024)", t)
            if m:
                asset.param_set = f"ML-KEM-{m.group(1)}"
        elif fam == "ML-DSA":
            m = re.search(r"ml-?dsa-?(44|65|87)", t) or re.search(r"dilithium-?(2|3|5)", t)
            if m:
                g = {"2": "44", "3": "65", "5": "87"}.get(m.group(1), m.group(1))
                asset.param_set = f"ML-DSA-{g}"
        elif fam == "SLH-DSA":
            m = re.search(r"slh-?dsa-?((sha2|shake)-?(128|192|256)[sf]?)", t)
            if m:
                asset.param_set = "SLH-DSA-" + m.group(1).upper().replace("SHAKE", "SHAKE-").replace("--", "-")

    # --- 利用モード ---
    mode = (props.get("mode") or "").lower()
    if not mode and fam in {"AES", "Camellia", "3DES", "DES", "Blowfish"}:
        for md in _MODES:
            if re.search(rf"(^|[^a-z]){md}([^a-z]|$)", t):
                mode = md
                break
    if mode and mode not in ("other", "unknown"):
        asset.mode = mode
        if mode in ("gcm", "ccm", "ocb", "siv"):
            asset.kind = "ae"

    # --- 量子計算機に対する性質 ---
    if fam in QUANTUM_VULNERABLE and not asset.pqc:
        asset.quantum_vulnerable = True
    if fam in PQC_FAMILIES:
        asset.pqc = True
        asset.quantum_vulnerable = False

    asset.cryptrec_names = cryptrec_names(asset)
    return asset


def cryptrec_names(a: Asset) -> list[str]:
    """CRYPTREC暗号リストで照合するための名前の組を返す。"""
    fam = a.family
    names: list[str] = []
    if fam == "RSA":
        if a.kind == "signature":
            names.append("RSA-PSS" if a.padding == "pss" else "RSASSA-PKCS1-v1_5" if a.padding == "pkcs1v15" else "RSA署名")
        elif a.kind in ("pke", "kem"):
            names.append("RSA-OAEP" if a.padding == "oaep" else "RSAES-PKCS1-v1_5" if a.padding == "pkcs1v15" else "RSA暗号化")
        else:
            names.append("RSA")
    elif fam in {"DSA", "ECDSA", "EdDSA", "DH", "ECDH", "PSEC-KEM", "Camellia", "KCipher-2", "CMAC", "HMAC",
                 "ChaCha20-Poly1305", "SHA-1", "RIPEMD-160", "CBC-MAC", "SHAKE128", "SHAKE256"}:
        names.append(fam)
    elif fam == "AES":
        names.append("AES")
    elif fam == "3DES":
        names.append("3-key Triple DES" if a.strength == 112 else "2-key Triple DES")
    elif fam == "SHA-2" and a.hash_bits:
        names.append("SHA-512/256" if "SHA-512/256として" in " ".join(a.notes) else f"SHA-{a.hash_bits}")
    elif fam == "SHA-3" and a.hash_bits:
        names.append(f"SHA3-{a.hash_bits}")
    elif fam == "ML-KEM":
        names.append(a.param_set or "ML-KEM")
    elif fam:
        names.append(fam)
    # 利用モードは JP-CRYPTREC-MODE ルールで別に判定するので、ここには含めない
    return names


def pqc_table_name(a: Asset) -> str | None:
    """CRYPTREC暗号リスト 表2(PQCリスト)と照合するための名前。"""
    if a.family == "ML-KEM":
        return a.param_set
    if a.family == "AES" and a.key_bits:
        return f"AES-{a.key_bits}"
    if a.family == "SHA-2" and a.hash_bits:
        return f"SHA-{a.hash_bits}"
    if a.family == "SHA-3" and a.hash_bits:
        return f"SHA3-{a.hash_bits}"
    return None
