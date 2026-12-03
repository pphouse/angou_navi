"""ソースコード・設定ファイル・鍵ファイルから、暗号の利用箇所を見つける。

外部ツール(CBOMkitなど)を入れなくても、ディレクトリを指定するだけで主な暗号の利用を洗い出せるようにする。
正規表現による検出なので、見落としや誤検出があり得る。レポートには検出した行をそのまま載せ、
利用者が確かめられるようにしている。

対応: Python / Java・Kotlin / JavaScript・TypeScript / Go / C・C++(OpenSSL) /
      nginx・Apache の TLS 設定 / OpenSSH の鍵交換設定 / PEM形式の証明書・鍵
"""

from __future__ import annotations

import os
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path

from .adapters import from_cert, from_key, from_name
from .model import Asset
from .x509 import parse_certificate, parse_private_key, pem_blocks

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".tox", ".mypy_cache",
             "target", ".gradle", ".idea", ".next", "vendor", "third_party", "site-packages"}
CODE_EXT = {".py", ".java", ".kt", ".kts", ".scala", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".c", ".h",
            ".cc", ".cpp", ".hpp", ".cs", ".rb", ".php", ".rs", ".swift"}
CONF_EXT = {".conf", ".cfg", ".ini", ".yaml", ".yml", ".properties", ".toml", ".xml", ".json", ".env"}
PEM_EXT = {".pem", ".crt", ".cer", ".key", ".pub", ".csr"}
CONF_NAMES = {"sshd_config", "ssh_config", "nginx.conf", "httpd.conf", "ssl.conf"}
MAX_BYTES = 2_000_000


@dataclass
class Hit:
    name: str                 # normalize に渡す名前
    primitive: str | None
    location: str
    line: str
    note: str | None = None


@dataclass
class _Rule:
    pattern: re.Pattern[str]
    build: callable
    exts: set[str] | None = None  # None ならコードと設定の両方


def _r(p: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(p, flags)


def _hash(n: str) -> str:
    n = n.lower().replace("_", "-")
    return {"sha3-256": "SHA3-256", "sha3-384": "SHA3-384", "sha3-512": "SHA3-512"}.get(n, n.upper())


# 各ルールは (正規表現, (match, 行全体) -> [(名前, primitive, 補足)]) の組
RULES: list[_Rule] = [
    # ---------------- Python ----------------
    _Rule(_r(r"hashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_256|sha3_384|sha3_512)\s*\("),
          lambda m, l: [(_hash(m.group(1)), "hash", None)], {".py"}),
    _Rule(_r(r"hashlib\.new\(\s*['\"]([\w-]+)['\"]"), lambda m, l: [(_hash(m.group(1)), "hash", None)], {".py"}),
    _Rule(_r(r"hashes\.(SHA1|SHA224|SHA256|SHA384|SHA512|MD5|SHA3_256|SHA3_384|SHA3_512)\s*\("),
          lambda m, l: [(_hash(m.group(1)), "hash", None)] if "hmac" not in l.lower() else [], {".py"}),
    _Rule(_r(r"hmac\.new\(.*?(md5|sha1|sha256|sha384|sha512)", re.I),
          lambda m, l: [(f"HMAC-{_hash(m.group(1))}", "mac", None)], {".py"}),
    _Rule(_r(r"rsa\.generate_private_key\([^)]*key_size\s*=\s*(\d+)"),
          lambda m, l: [(f"RSA-{m.group(1)}", None, None)], {".py"}),
    _Rule(_r(r"\bec\.(SECP256R1|SECP384R1|SECP521R1|SECP224R1|SECP192R1|SECP256K1)\s*\("),
          lambda m, l: [(f"{'ECDH' if 'ECDH' in l else 'ECDSA'} {m.group(1).lower()}", None,
                         None if ("ECDH" in l or "ECDSA" in l) else "署名用か鍵共有用かは、コードの前後を確認してください。")], {".py"}),
    _Rule(_r(r"\b(Ed25519|Ed448|X25519|X448)Private(Key)?"), lambda m, l: [(m.group(1), None, None)], {".py"}),
    _Rule(_r(r"algorithms\.(AES|TripleDES|Camellia|ChaCha20|Blowfish|ARC4|CAST5|IDEA|SEED)\b"),
          lambda m, l: [(_py_cipher(m.group(1), l), None, None)], {".py"}),
    _Rule(_r(r"\b(AES|DES3|DES|ARC4|Blowfish|ChaCha20_Poly1305|ChaCha20)\.new\("),
          lambda m, l: [(_pycrypto_cipher(m.group(1), l), None, None)], {".py"}),
    _Rule(_r(r"\b(MD5|SHA1|SHA256|SHA384|SHA512)\.new\("), lambda m, l: [(_hash(m.group(1)), "hash", None)], {".py"}),
    _Rule(_r(r"\bRSA\.generate\(\s*(\d+)"), lambda m, l: [(f"RSA-{m.group(1)}", None, None)], {".py"}),

    # ---------------- Java / Kotlin ----------------
    _Rule(_r(r"Cipher\.getInstance\(\s*\"([^\"]+)\""), lambda m, l: [_java_cipher(m.group(1))], {".java", ".kt", ".kts", ".scala"}),
    _Rule(_r(r"MessageDigest\.getInstance\(\s*\"([^\"]+)\""), lambda m, l: [(m.group(1), "hash", None)], {".java", ".kt", ".kts", ".scala"}),
    _Rule(_r(r"Signature\.getInstance\(\s*\"([^\"]+)\""), lambda m, l: [(m.group(1), "signature", None)], {".java", ".kt", ".kts", ".scala"}),
    _Rule(_r(r"Mac\.getInstance\(\s*\"([^\"]+)\""), lambda m, l: [(m.group(1), "mac", None)], {".java", ".kt", ".kts", ".scala"}),
    _Rule(_r(r"KeyAgreement\.getInstance\(\s*\"([^\"]+)\""), lambda m, l: [(m.group(1), "key-agree", None)], {".java", ".kt", ".kts", ".scala"}),
    _Rule(_r(r"KeyPairGenerator\.getInstance\(\s*\"([^\"]+)\""), lambda m, l: [(m.group(1), None, "KEYGEN")], {".java", ".kt", ".kts", ".scala"}),
    _Rule(_r(r"ECGenParameterSpec\(\s*\"([^\"]+)\""), lambda m, l: [(f"ECDSA {m.group(1)}", None, "署名用か鍵共有用かは、コードの前後を確認してください。")], {".java", ".kt", ".kts", ".scala"}),

    # ---------------- JavaScript / TypeScript ----------------
    _Rule(_r(r"createHash\(\s*['\"`]([\w-]+)['\"`]"), lambda m, l: [(_hash(m.group(1)), "hash", None)], {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}),
    _Rule(_r(r"createHmac\(\s*['\"`]([\w-]+)['\"`]"), lambda m, l: [(f"HMAC-{_hash(m.group(1))}", "mac", None)], {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}),
    _Rule(_r(r"create(?:Cipheriv|Decipheriv|Cipher|Decipher)\(\s*['\"`]([\w-]+)['\"`]"), lambda m, l: [(m.group(1), None, None)], {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}),
    _Rule(_r(r"generateKeyPair(?:Sync)?\(\s*['\"`](rsa|rsa-pss|ec|ed25519|ed448|x25519|x448|dsa|dh)['\"`]"),
          lambda m, l: [(m.group(1), None, "KEYGEN")], {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}),
    _Rule(_r(r"name\s*:\s*['\"`](RSASSA-PKCS1-v1_5|RSA-PSS|RSA-OAEP|ECDSA|ECDH|AES-GCM|AES-CBC|AES-CTR|AES-KW|Ed25519|X25519)['\"`]"),
          lambda m, l: [(_webcrypto(m.group(1), l), None, None)], {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}),

    # ---------------- Go ----------------
    _Rule(_r(r"\"crypto/(md5|sha1|des|rc4|dsa)\""), lambda m, l: [({"des": "DES", "rc4": "RC4", "dsa": "DSA"}.get(m.group(1), _hash(m.group(1))), None,
                                                                   "パッケージを読み込んでいます。実際の使い方を確認してください。")], {".go"}),
    _Rule(_r(r"rsa\.GenerateKey\([^,]+,\s*(\d+)"), lambda m, l: [(f"RSA-{m.group(1)}", None, None)], {".go"}),
    _Rule(_r(r"elliptic\.(P224|P256|P384|P521)\(\)"), lambda m, l: [(f"ECDSA {m.group(1)}", None, "署名用か鍵共有用かは、コードの前後を確認してください。")], {".go"}),
    _Rule(_r(r"ecdh\.(X25519|P256|P384|P521)\(\)"), lambda m, l: [(f"ECDH {m.group(1)}" if m.group(1) != "X25519" else "X25519", "key-agree", None)], {".go"}),
    _Rule(_r(r"ed25519\.(GenerateKey|Sign|NewKeyFromSeed)"), lambda m, l: [("Ed25519", "signature", None)], {".go"}),
    _Rule(_r(r"mlkem\.(GenerateKey|NewDecapsulationKey|NewEncapsulationKey)(768|1024)"), lambda m, l: [(f"ML-KEM-{m.group(2)}", "kem", None)], {".go"}),
    _Rule(_r(r"tls\.(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)"), lambda m, l: [(m.group(1), "kem", None)], {".go"}),
    _Rule(_r(r"(MinVersion|MaxVersion)\s*:\s*tls\.VersionTLS1([01])"), lambda m, l: [(f"TLS 1.{m.group(2)}", "protocol", None)], {".go"}),

    # ---------------- C / C++ (OpenSSL) ----------------
    _Rule(_r(r"EVP_(md5|sha1|sha224|sha256|sha384|sha512|sha3_256|sha3_384|sha3_512)\s*\("), lambda m, l: [(_hash(m.group(1)), "hash", None)], {".c", ".h", ".cc", ".cpp", ".hpp"}),
    _Rule(_r(r"EVP_(aes_(?:128|192|256)_(?:ecb|cbc|gcm|ctr|cfb|ofb|ccm)|des_ede3_cbc|des_ede_cbc|des_cbc|rc4|chacha20_poly1305|bf_cbc)\s*\("),
          lambda m, l: [(m.group(1).replace("_", "-"), None, None)], {".c", ".h", ".cc", ".cpp", ".hpp"}),
    _Rule(_r(r"RSA_generate_key(?:_ex)?\([^,]*,\s*(\d+)"), lambda m, l: [(f"RSA-{m.group(1)}", None, None)], {".c", ".h", ".cc", ".cpp", ".hpp"}),
    _Rule(_r(r"NID_(X9_62_prime256v1|secp384r1|secp521r1|secp224r1|X9_62_prime192v1)"),
          lambda m, l: [(f"ECDSA {m.group(1).replace('X9_62_', '')}", None, "署名用か鍵共有用かは、コードの前後を確認してください。")], {".c", ".h", ".cc", ".cpp", ".hpp"}),
    _Rule(_r(r"EVP_PKEY_(X25519|ED25519|X448|ED448)\b"), lambda m, l: [(m.group(1).title().replace("Ed", "Ed"), None, None)], {".c", ".h", ".cc", ".cpp", ".hpp"}),

    # ---------------- 設定ファイル ----------------
    _Rule(_r(r"^\s*ssl_protocols\s+([^;]+);"), lambda m, l: _tls_tokens(m.group(1), minus_disables=False), CONF_EXT | {""}),
    _Rule(_r(r"^\s*SSLProtocol\s+(.+)$", re.I), lambda m, l: _tls_tokens(m.group(1), minus_disables=True), CONF_EXT | {""}),
    _Rule(_r(r"^\s*KexAlgorithms\s+(\S+)", re.I), lambda m, l: _ssh_kex(m.group(1)), CONF_EXT | {""}),
]


def _py_cipher(alg: str, line: str) -> str:
    alg = {"TripleDES": "3DES", "ARC4": "RC4"}.get(alg, alg)
    mode = re.search(r"modes\.(ECB|CBC|GCM|CTR|CFB|OFB|XTS|CCM)", line)
    return f"{alg}-{mode.group(1)}" if mode else alg


def _pycrypto_cipher(alg: str, line: str) -> str:
    alg = {"DES3": "3DES", "ARC4": "RC4", "ChaCha20_Poly1305": "ChaCha20-Poly1305"}.get(alg, alg)
    mode = re.search(r"MODE_(ECB|CBC|GCM|CTR|CFB|OFB|CCM|EAX|SIV|OCB)", line)
    return f"{alg}-{mode.group(1)}" if mode else alg


def _java_cipher(t: str) -> tuple[str, str | None, str | None]:
    parts = t.split("/")
    alg = parts[0].upper()
    if alg in ("AES", "DES", "DESEDE", "BLOWFISH") and len(parts) == 1:
        return (f"{parts[0]}-ECB", None, f"Cipher.getInstance(\"{t}\") はモードを省略しているため、多くの環境で既定のECBモードになります。")
    if alg.startswith("RSA"):
        pad = parts[2] if len(parts) > 2 else ""
        return (f"RSA {pad}", "pke", None if pad else "パディング方式が省略されています(既定はPKCS1Paddingの場合が多い)。")
    return (t.replace("/", "-"), None, None)


def _webcrypto(name: str, line: str) -> str:
    size = re.search(r"modulusLength\s*:\s*(\d+)", line)
    curve = re.search(r"namedCurve\s*:\s*['\"`]([\w-]+)['\"`]", line)
    length = re.search(r"length\s*:\s*(128|192|256)", line)
    out = name
    if size:
        out += f"-{size.group(1)}"
    if curve:
        out += f" {curve.group(1)}"
    if length and name.startswith("AES"):
        out = out.replace("AES-", f"AES-{length.group(1)}-")
    return out


def _tls_tokens(s: str, minus_disables: bool) -> list[tuple[str, str, str | None]]:
    out = []
    toks = s.split()
    for v, label in [("TLSv1", "1.0"), ("TLSv1.1", "1.1")]:
        enabled = any(t.lstrip("+") == v for t in toks)
        if minus_disables and "all" in [t.lower() for t in toks] and f"-{v}" not in toks:
            enabled = True
        if enabled and not (minus_disables and f"-{v}" in toks):
            out.append((f"TLS {label}", "protocol", None))
    return out


def _ssh_kex(s: str) -> list[tuple[str, str, str | None]]:
    out = []
    for k in s.lstrip("+-^").split(","):
        k = k.strip()
        if not k:
            continue
        if "mlkem" in k or "sntrup" in k:
            name = "X25519MLKEM768" if "mlkem768x25519" in k else k
            out.append((name, "kem", "OpenSSHのPQCハイブリッド鍵交換です。" if "sntrup" in k else None))
        elif k.startswith("curve25519"):
            out.append(("X25519", "key-agree", None))
        elif k.startswith("ecdh-sha2-nistp"):
            out.append((f"ECDH P-{k[-3:]}", "key-agree", None))
        elif "group1-" in k:
            out.append(("DH-1024", "key-agree", None))
        elif "group14" in k:
            out.append(("DH-2048", "key-agree", None))
        elif "group16" in k:
            out.append(("DH-4096", "key-agree", None))
        elif "group18" in k:
            out.append(("DH-8192", "key-agree", None))
        elif "group-exchange" in k:
            out.append(("DH", "key-agree", "鍵長はサーバーの設定(moduli)によります。"))
    return out


_KEYGEN_SIZE = re.compile(r"(?:initialize|modulusLength\s*:|key_size\s*=)\s*\(?\s*(\d{3,5})")
_KEYGEN_CURVE = re.compile(r"(?:namedCurve\s*:\s*['\"`]|ECGenParameterSpec\(\s*\")([\w-]+)")


@dataclass
class ScanResult:
    hits: list[Hit] = field(default_factory=list)
    files_scanned: int = 0
    pem_assets: list[Asset] = field(default_factory=list)
    private_keys: list[str] = field(default_factory=list)


def _iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for f in filenames:
            yield Path(dirpath) / f


def scan_dir(root: str | Path) -> ScanResult:
    root = Path(root)
    res = ScanResult()
    for path in _iter_files(root):
        ext = path.suffix.lower()
        is_conf_name = path.name in CONF_NAMES
        if ext not in CODE_EXT | CONF_EXT | PEM_EXT and not is_conf_name:
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        res.files_scanned += 1
        rel = str(path.relative_to(root))
        if "-----BEGIN" in text:
            _scan_pem(text, rel, res)
        if ext in PEM_EXT:
            continue
        lines = text.splitlines()
        for i, line in enumerate(lines, 1):
            if len(line) > 1000:
                continue
            for rule in RULES:
                if rule.exts is not None and ext not in rule.exts and not (is_conf_name and "" in rule.exts):
                    continue
                for m in rule.pattern.finditer(line):
                    for name, prim, note in rule.build(m, line):
                        if note == "KEYGEN":  # 鍵生成: 近くの行から鍵長・曲線を探す
                            window = " ".join(lines[i - 1:i + 5])
                            size = _KEYGEN_SIZE.search(window)
                            curve = _KEYGEN_CURVE.search(window)
                            base = name.lower()
                            if base in ("rsa", "rsa-pss", "dsa", "dh") and size:
                                name = f"{name}-{size.group(1)}"
                            elif base in ("ec",) or name.upper() == "EC":
                                name = f"ECDSA {curve.group(1)}" if curve else "ECDSA"
                                note = "署名用か鍵共有用かは、コードの前後を確認してください。"
                            if note == "KEYGEN":
                                note = None
                        res.hits.append(Hit(name=name, primitive=prim, location=f"{rel}:{i}", line=line.strip()[:200], note=note))
    return res


def _scan_pem(text: str, rel: str, res: ScanResult) -> None:
    for n, (kind, der) in enumerate(pem_blocks(text), 1):
        ref = f"pem-{rel}-{n}"
        try:
            if kind in ("CERTIFICATE", "TRUSTED CERTIFICATE"):
                res.pem_assets.extend(from_cert(parse_certificate(der), ref=ref, origin="code", location=rel))
            elif kind in ("RSA PRIVATE KEY", "EC PRIVATE KEY", "PRIVATE KEY", "PUBLIC KEY"):
                info = parse_private_key(kind, der)
                if info:
                    label = "秘密鍵" if "PRIVATE" in kind else "公開鍵"
                    a = from_key(info, ref=ref, origin="code", location=rel, label=label)
                    if "PRIVATE" in kind:
                        a.notes.append("秘密鍵のファイルがソースコードと一緒に置かれています。漏えいしていないか、保管場所が適切か確認してください。")
                        res.private_keys.append(rel)
                    res.pem_assets.append(a)
            elif kind in ("ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY"):
                res.private_keys.append(rel)
        except Exception:
            continue
    for m in re.finditer(r"^(ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-dss)\s", text, re.M):
        name = {"ssh-rsa": "RSA", "ssh-ed25519": "Ed25519", "ssh-dss": "DSA"}.get(m.group(1), f"ECDSA P-{m.group(2)}")
        res.hits.append(Hit(name=name, primitive="signature", location=rel, line=m.group(1) + " …",
                            note="SSHの公開鍵です。RSAの鍵長はこのファイルからは判定していません。" if name == "RSA" else None))


def _hit_asset(h: Hit, ref: str) -> Asset:
    if h.primitive == "protocol" and h.name.startswith("TLS"):
        ver = h.name.split()[1]
        a = Asset(ref=ref, name=f"{h.name}(設定)", asset_type="protocol", family="TLS", kind="protocol", param_set=ver)
        a.origin = "code"
        return a
    return from_name(h.name, ref=ref, origin="code", primitive=h.primitive, display_name=h.name)


def _same_key(a: Asset) -> tuple:
    """表記が違っても同じ暗号なら同じになるキー(例: "SHA1" と "SHA-1")。"""
    if not a.family:
        return ("?", a.name.lower())
    return (a.family, a.kind, a.key_bits, a.curve, a.hash_bits, a.mode, a.param_set, a.padding, a.sig_hash)


def to_assets(res: ScanResult) -> list[Asset]:
    """同じ暗号の検出をまとめて、1つの利用箇所(複数の場所)にする。"""
    groups: "OrderedDict[tuple, tuple[Asset, list[Hit]]]" = OrderedDict()
    for n, h in enumerate(res.hits, 1):
        a = _hit_asset(h, f"code-{n}")
        key = _same_key(a)
        if key in groups:
            groups[key][1].append(h)
        else:
            groups[key] = (a, [h])
    out: list[Asset] = []
    for n, (a, hits) in enumerate(groups.values(), 1):
        a.ref = f"code-{n}"
        locs = list(dict.fromkeys(h.location for h in hits))
        a.location = ", ".join(locs[:3]) + (f" ほか{len(locs) - 3}か所" if len(locs) > 3 else "")
        a.evidence = " / ".join(f"{h.location}: {h.line}" for h in hits[:3])
        for note in dict.fromkeys(h.note for h in hits if h.note):
            if note not in a.notes:
                a.notes.append(note)
        out.append(a)
    out.extend(res.pem_assets)
    return out
