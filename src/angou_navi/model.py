"""判定に使うデータ構造。"""

from __future__ import annotations

from dataclasses import dataclass, field

# 判定の重さ。数字が大きいほど深刻。
SEVERITY_ORDER = {
    "ok": 0,          # 問題なし
    "info": 1,        # 情報(対応不要)
    "review": 2,      # 要確認
    "migrate": 3,     # 要移行
    "prohibited": 4,  # 利用不可
}

SEVERITY_LABEL = {
    "ok": "問題なし",
    "info": "情報",
    "review": "要確認",
    "migrate": "要移行",
    "prohibited": "利用不可",
}


@dataclass
class Asset:
    """CBOMなどから取り出した1つの暗号の利用箇所を、判定しやすい形にしたもの。"""

    ref: str                      # bom-ref(なければ連番)
    name: str                     # CBOM上の名前
    asset_type: str               # algorithm / key / certificate / protocol
    location: str | None = None   # 使われている場所(ファイル:行など)
    family: str | None = None     # 正規化したアルゴリズム名(RSA, AES, ML-KEM など)
    kind: str | None = None       # signature / key-agree / kem / pke / block-cipher / ae / hash / mac ...
    key_bits: int | None = None   # 鍵長(RSA/DSA/DHの法の長さ、AESの鍵長など)
    curve: str | None = None      # 楕円曲線(P-256, 25519 など)
    hash_bits: int | None = None  # ハッシュ関数の出力長
    param_set: str | None = None  # PQCのパラメータセット(ML-KEM-768 など)
    mode: str | None = None       # ブロック暗号の利用モード(gcm, cbc など)
    padding: str | None = None    # RSAのパディング(pss, oaep, pkcs1v15)
    sig_hash: str | None = None   # 署名と組み合わせているハッシュ関数(SHA-1 など)
    strength: int | None = None   # 古典計算機に対するセキュリティ強度(ビット)
    quantum_vulnerable: bool = False  # 量子計算機に弱い公開鍵暗号か
    pqc: bool = False             # 耐量子計算機暗号(ハイブリッドを含む)か
    cryptrec_names: list[str] = field(default_factory=list)  # CRYPTREC暗号リスト上の名前
    notes: list[str] = field(default_factory=list)  # 正規化の過程で気づいたこと
    origin: str = "cbom"          # どこから見つけたか(cbom / survey / tls / code)
    evidence: str | None = None   # 見つけた根拠(調査票の記入内容、コードの該当行など)
    system: str | None = None     # システム名(調査票・TLS調査で分かる場合)
    op_end_year: int | None = None      # この利用箇所の想定運用終了年(調査票で個別に分かる場合)
    retention_years: int | None = None  # 守るデータの保存期間(年)
    static_rsa: bool = False      # TLSの静的RSA鍵交換(前方秘匿性なし)として見つかったもの


@dataclass
class Source:
    id: str
    title: str
    publisher: str
    date: str
    url: str
    note: str = ""


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    message: str
    source_id: str
    section: str = ""
    deadline: str | None = None


@dataclass
class Result:
    asset: Asset
    findings: list[Finding]
    verdict: str
    deadline: str | None
    recommendation: str | None
