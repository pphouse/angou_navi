"""自社のサーバーに接続し、TLSの設定と証明書から暗号の利用箇所を調べる。

調べること:
- 対応しているTLSの版(1.0 / 1.1 / 1.2 / 1.3)
- 実際に使われる暗号スイート
- TLS 1.3の鍵交換グループ(X25519MLKEM768 などのPQCハイブリッドに対応しているか)
- サーバー証明書の署名アルゴリズム・公開鍵・有効期限

鍵交換グループは、鍵共有の値を空にしたClientHelloを送り、サーバーが返すHelloRetryRequestで
選んだグループを確かめる方法で調べる(鍵の値は送らない)。

注意: 調べてよいのは、自分が管理している、または調査の許可を得たサーバーだけです。
"""

from __future__ import annotations

import os
import socket
import ssl
import struct
from dataclasses import dataclass, field

from .adapters import from_cert, from_name
from .model import Asset
from .x509 import parse_certificate

# TLS 1.3 の鍵交換グループ(IANA TLS Supported Groups)
GROUPS = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x001D: "X25519",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001E: "X448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
}
# 判定用の名前(normalize が理解できる表記)
GROUP_ALG = {
    "X25519MLKEM768": "X25519MLKEM768",
    "SecP256r1MLKEM768": "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024": "SecP384r1MLKEM1024",
    "X25519": "X25519",
    "secp256r1": "ECDH secp256r1",
    "secp384r1": "ECDH secp384r1",
    "secp521r1": "ECDH secp521r1",
    "X448": "X448",
    "ffdhe2048": "DH-2048",
    "ffdhe3072": "DH-3072",
    "ffdhe4096": "DH-4096",
}

_HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
_SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0808, 0x0904, 0x0905, 0x0906]


@dataclass
class TlsReport:
    host: str
    port: int
    versions: dict[str, bool] = field(default_factory=dict)
    cipher: str | None = None
    negotiated_version: str | None = None
    groups: list[str] = field(default_factory=list)
    groups_probed: bool = False
    static_rsa: bool | None = None
    static_rsa_cipher: str | None = None
    cert_der: bytes | None = None
    errors: list[str] = field(default_factory=list)


def _ext(t: int, body: bytes) -> bytes:
    return struct.pack("!HH", t, len(body)) + body


def _client_hello(host: str, group: int) -> bytes:
    exts = b""
    try:
        socket.inet_aton(host)
        is_ip = True
    except OSError:
        is_ip = ":" in host
    if not is_ip:
        name = host.encode("idna")
        sni = struct.pack("!BH", 0, len(name)) + name
        exts += _ext(0x0000, struct.pack("!H", len(sni)) + sni)
    exts += _ext(0x002B, b"\x02\x03\x04")                                    # supported_versions: TLS 1.3
    exts += _ext(0x000A, struct.pack("!HH", 2, group))                       # supported_groups: 1つだけ
    exts += _ext(0x0033, struct.pack("!H", 0))                               # key_share: 空
    sigs = b"".join(struct.pack("!H", s) for s in _SIG_ALGS)
    exts += _ext(0x000D, struct.pack("!H", len(sigs)) + sigs)                # signature_algorithms
    exts += _ext(0x002D, b"\x01\x01")                                        # psk_key_exchange_modes
    suites = b"".join(struct.pack("!H", s) for s in (0x1301, 0x1302, 0x1303))
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
            + struct.pack("!H", len(suites)) + suites + b"\x01\x00"
            + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("接続が閉じられました")
        buf += chunk
    return buf


def probe_group(host: str, port: int, group: int, timeout: float = 5.0) -> bool:
    """そのグループだけを提示したとき、サーバーがTLS 1.3で受け入れるか。"""
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(_client_hello(host, group))
        head = _recv_exact(s, 5)
        rtype, _, length = head[0], head[1:3], struct.unpack("!H", head[3:5])[0]
        data = _recv_exact(s, length)
    if rtype != 0x16 or not data or data[0] != 0x02:
        return False  # アラートなど
    body = data[4:]
    server_random = body[2:34]
    sid_len = body[34]
    p = 35 + sid_len + 2 + 1  # cipher_suite, compression
    ext_len = struct.unpack("!H", body[p:p + 2])[0]
    p += 2
    end = p + ext_len
    selected = None
    while p + 4 <= end:
        et, el = struct.unpack("!HH", body[p:p + 4])
        ev = body[p + 4:p + 4 + el]
        if et == 0x0033 and len(ev) >= 2:
            selected = struct.unpack("!H", ev[:2])[0]
        p += 4 + el
    if server_random == _HRR_RANDOM or selected is not None:
        return selected == group
    return False


def _handshake(host: str, port: int, version: ssl.TLSVersion | None, timeout: float,
               ciphers: str | None = None) -> tuple[str, str, bytes | None]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # 調査のため検証はしない(証明書の中身だけを見る)
    if version is not None:
        ctx.minimum_version = version
        ctx.maximum_version = version
        if version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            ctx.set_ciphers("ALL:@SECLEVEL=0")
    if ciphers:
        ctx.set_ciphers(ciphers)
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            return s.version() or "", (s.cipher() or ("",))[0], s.getpeercert(binary_form=True)


def scan(host: str, port: int = 443, timeout: float = 5.0, pause: float = 0.0) -> TlsReport:
    """pause: 接続と接続の間に空ける秒数(相手のサーバーに負担をかけないため)。"""
    import time
    rep = TlsReport(host=host, port=port)
    try:
        rep.negotiated_version, rep.cipher, rep.cert_der = _handshake(host, port, None, timeout)
    except (OSError, ssl.SSLError) as e:
        rep.errors.append(f"接続できませんでした: {e}")
        return rep
    for label, v in [("1.0", ssl.TLSVersion.TLSv1), ("1.1", ssl.TLSVersion.TLSv1_1),
                     ("1.2", ssl.TLSVersion.TLSv1_2), ("1.3", ssl.TLSVersion.TLSv1_3)]:
        time.sleep(pause)
        try:
            _handshake(host, port, v, timeout)
            rep.versions[label] = True
        except (OSError, ssl.SSLError, ValueError):
            rep.versions[label] = False
    if rep.versions.get("1.2") or rep.versions.get("1.1") or rep.versions.get("1.0"):
        # 静的RSA(RSA鍵輸送)の暗号スイートだけを提示して、成立するかを見る
        time.sleep(pause)
        try:
            _, cipher, _ = _handshake(host, port, ssl.TLSVersion.TLSv1_2, timeout, ciphers="kRSA:@SECLEVEL=0")
            rep.static_rsa, rep.static_rsa_cipher = True, cipher
        except (OSError, ssl.SSLError, ValueError):
            rep.static_rsa = False
    if rep.versions.get("1.3"):
        rep.groups_probed = True
        for gid, gname in GROUPS.items():
            time.sleep(pause)
            try:
                if probe_group(host, port, gid, timeout):
                    rep.groups.append(gname)
            except (OSError, ConnectionError, struct.error, IndexError):
                continue
    return rep


def _cipher_alg(name: str) -> str | None:
    n = name.upper().replace("_", "-")
    for pat, alg in [("AES-256-GCM", "AES-256-GCM"), ("AES256-GCM", "AES-256-GCM"), ("AES-128-GCM", "AES-128-GCM"),
                     ("AES128-GCM", "AES-128-GCM"), ("CHACHA20", "ChaCha20-Poly1305"), ("AES-256-CBC", "AES-256-CBC"),
                     ("AES256-SHA", "AES-256-CBC"), ("AES-128-CBC", "AES-128-CBC"), ("AES128-SHA", "AES-128-CBC"),
                     ("AES-128-CCM", "AES-128-CCM"), ("3DES", "3DES-EDE-CBC"), ("DES-CBC3", "3DES-EDE-CBC"), ("RC4", "RC4")]:
        if pat in n:
            return alg
    return None


def to_assets(rep: TlsReport) -> list[Asset]:
    target = f"{rep.host}:{rep.port}"
    out: list[Asset] = []
    for ver, ok in rep.versions.items():
        if ok:
            a = Asset(ref=f"tls-{rep.host}-v{ver}", name=f"TLS {ver}({target})", asset_type="protocol",
                      location=target, family="TLS", kind="protocol", param_set=ver)
            a.origin, a.system = "tls", rep.host
            a.evidence = f"{target} にTLS {ver}だけを指定して接続できました。"
            out.append(a)
    if rep.static_rsa:
        a = from_name("RSA", ref=f"tls-{rep.host}-static-rsa", origin="tls", primitive="pke", location=target,
                      system=rep.host, display_name=f"鍵交換: 静的RSA(TLS 1.2、{target})",
                      evidence=f"RSA鍵輸送の暗号スイートだけを提示して接続でき、{rep.static_rsa_cipher} が選ばれました。")
        a.static_rsa = True
        a.notes.append("静的RSAでは、サーバーの秘密鍵が将来漏えいしたり解読されたりすると、記録されていた過去の通信もまとめて復号されます(前方秘匿性がない)。")
        out.append(a)
    if rep.cipher:
        alg = _cipher_alg(rep.cipher)
        if alg:
            out.append(from_name(alg, ref=f"tls-{rep.host}-cipher", origin="tls", location=target, system=rep.host,
                                 evidence=f"既定の設定で接続したときの暗号スイート: {rep.cipher}",
                                 display_name=f"暗号スイート: {rep.cipher}({target})"))
    for g in rep.groups:
        a = from_name(GROUP_ALG[g], ref=f"tls-{rep.host}-group-{g}", origin="tls", primitive="key-agree",
                      location=target, system=rep.host, evidence=f"TLS 1.3で鍵交換グループ {g} のみを提示し、サーバーが受け入れました。",
                      display_name=f"鍵交換: {g}(TLS 1.3、{target})")
        if a.family == "ML-KEM":
            a.kind = "kem"
        out.append(a)
    hybrid = any("MLKEM" in g for g in rep.groups)
    for a in out:
        if a.ref.startswith(f"tls-{rep.host}-group-") and a.quantum_vulnerable:
            if hybrid:
                a.notes.append("このサーバーはPQCハイブリッド鍵交換にも対応しています。この従来方式は、PQCに未対応の相手との互換性のために残っているものです。"
                               "対応する相手が増えたら無効にすることを検討してください。")
            else:
                a.notes.append("このサーバーは、TLS 1.3でPQCハイブリッド鍵交換(X25519MLKEM768など)に対応していません。"
                               "OpenSSL 3.5以降などに更新すると、多くの場合は設定だけで対応できます。")
    if rep.cert_der:
        try:
            cert = parse_certificate(rep.cert_der)
            out.extend(from_cert(cert, ref=f"tls-{rep.host}-cert", origin="tls", location=target, system=rep.host))
        except Exception as e:  # 証明書が読めなくても他の結果は返す
            rep.errors.append(f"証明書を読み取れませんでした: {e}")
    return out
