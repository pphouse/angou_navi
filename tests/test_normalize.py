import pytest

from angou_navi.model import Asset
from angou_navi.normalize import normalize_algorithm


def norm(name, props=None, key_size=None):
    return normalize_algorithm(Asset(ref="x", name=name, asset_type="algorithm"), props or {}, key_size=key_size)


@pytest.mark.parametrize("name,family,bits,strength", [
    ("RSA-2048", "RSA", 2048, 112),
    ("rsa-3072", "RSA", 3072, 128),
    ("RSA-4096", "RSA", 4096, 128),
    ("RSA-1024", "RSA", 1024, 80),
    ("RSA-7680", "RSA", 7680, 192),
    # parameterSetIdentifier や名前の 512 はハッシュ長。鍵長と取り違えない
    ("RSA-PKCS1-1.5-SHA512-2048", "RSA", 2048, 112),
])
def test_rsa_key_size(name, family, bits, strength):
    a = norm(name, {"parameterSetIdentifier": "512"})
    assert (a.family, a.key_bits, a.strength) == (family, bits, strength)
    assert a.quantum_vulnerable


def test_rsa_without_size_is_unknown():
    a = norm("SHA512withRSA")
    assert a.family == "RSA" and a.kind == "signature" and a.key_bits is None and a.strength is None
    assert a.sig_hash == "SHA-512"


def test_rsa_size_from_key_material():
    a = norm("SHA256withRSA", key_size=3072)
    assert a.key_bits == 3072 and a.strength == 128


@pytest.mark.parametrize("name,props,curve,strength", [
    ("ECDSA-P256-SHA256", {}, "P-256", 128),
    ("ECDH", {"curve": "secp224r1"}, "P-224", 112),
    ("ECDH-secp521r1", {"ellipticCurve": "secg/secp521r1"}, "P-521", 256),
    ("X25519", {}, "25519", 128),
    ("Ed448", {}, "448", 192),
    ("ECDSA", {"curve": "prime192v1"}, "P-192", 96),
])
def test_curves(name, props, curve, strength):
    a = norm(name, props)
    assert (a.curve, a.strength) == (curve, strength)
    assert a.quantum_vulnerable


@pytest.mark.parametrize("name,props,family,hash_bits,strength", [
    ("SHA-256", {}, "SHA-2", 256, 128),
    ("SHA-384", {"algorithmFamily": "SHA-2", "parameterSetIdentifier": "384"}, "SHA-2", 384, 192),  # SHA-3と誤認しない
    ("SHA3-512", {}, "SHA-3", 512, 256),
    ("SHA-512/256", {}, "SHA-2", 256, 128),
    ("SHA-1", {}, "SHA-1", 160, 80),
    ("MD5", {}, "MD5", 128, 64),
])
def test_hashes(name, props, family, hash_bits, strength):
    a = norm(name, props)
    assert (a.family, a.hash_bits, a.strength) == (family, hash_bits, strength)


@pytest.mark.parametrize("name,props,family,bits,mode,strength", [
    ("AES-128-GCM", {}, "AES", 128, "gcm", 128),
    ("AES-128-GCM-128-12", {"algorithmFamily": "AES", "mode": "gcm"}, "AES", 128, "gcm", 128),
    ("aes256", {}, "AES", 256, None, 256),
    ("AES-256-ECB", {}, "AES", 256, "ecb", 256),
    ("DESede/CBC/PKCS5Padding", {}, "3DES", 168, "cbc", 112),
    ("des-ede-cbc", {}, "3DES", 168, "cbc", 80),  # OpenSSLの2-key Triple DES
    ("DES", {}, "DES", 56, None, 56),
    ("ChaCha20-Poly1305", {}, "ChaCha20-Poly1305", 256, None, 256),
])
def test_symmetric(name, props, family, bits, mode, strength):
    a = norm(name, props)
    assert (a.family, a.key_bits, a.mode, a.strength) == (family, bits, mode, strength)
    assert not a.quantum_vulnerable


@pytest.mark.parametrize("name,family,param", [
    ("ML-KEM-768", "ML-KEM", "ML-KEM-768"),
    ("ML-KEM-1024", "ML-KEM", "ML-KEM-1024"),
    ("Kyber512", "ML-KEM", "ML-KEM-512"),
    ("ML-DSA-65", "ML-DSA", "ML-DSA-65"),
    ("SLH-DSA-SHA2-128s", "SLH-DSA", "SLH-DSA-SHA2-128S"),
])
def test_pqc(name, family, param):
    a = norm(name)
    assert (a.family, a.param_set, a.pqc, a.quantum_vulnerable) == (family, param, True, False)


@pytest.mark.parametrize("name", ["X25519MLKEM768", "SecP256r1MLKEM768", "x25519_mlkem768"])
def test_hybrid_is_pqc(name):
    a = norm(name)
    assert a.family == "ML-KEM" and a.pqc and not a.quantum_vulnerable and a.param_set == "ML-KEM-768"


def test_rsa_padding():
    assert norm("RSA-OAEP-3072", {"primitive": "pke"}).cryptrec_names == ["RSA-OAEP"]
    assert norm("RSAES-PKCS1-v1_5-2048", {"primitive": "pke"}).cryptrec_names == ["RSAES-PKCS1-v1_5"]
    assert norm("RSA-PSS-3072", {"primitive": "signature"}).cryptrec_names == ["RSA-PSS"]
    assert norm("RSA-2048", {"cryptoFunctions": ["encapsulate"]}).cryptrec_names == ["RSA暗号化"]


def test_hmac_sha1_uses_preimage_strength():
    a = norm("HMAC-SHA1")
    assert a.family == "HMAC" and a.strength == 128


def test_oid_used_when_no_name():
    a = normalize_algorithm(Asset(ref="x", name="", asset_type="algorithm"), {}, oid="1.3.101.112")
    assert a.family == "EdDSA" and a.curve == "25519"


def test_unknown():
    a = norm("CustomCipherX")
    assert a.family is None
