"""委託先・各部署に配る「暗号の利用状況 調査票」(Excel)を作り、回答を読み込む。

ソースコードが手元にない組織でも、委託先に記入してもらえば判定できるようにするための入口。
Excelの読み書きには openpyxl を使う(pip install "angou-navi[excel]")。
"""

from __future__ import annotations

from pathlib import Path

from .adapters import from_name
from .model import Asset

COLUMNS = [
    ("番号", 6),
    ("委託先・担当部署", 18),
    ("システム名", 20),
    ("用途", 24),
    ("暗号方式", 22),
    ("鍵長・曲線・パラメータ", 22),
    ("使っている製品・ライブラリ", 24),
    ("使っている場所(サーバー・機能など)", 28),
    ("守るデータの保存期間(年)", 14),
    ("システムの想定運用終了年", 14),
    ("備考", 30),
]

USES = [
    "通信の暗号化(TLS・VPNなど)",
    "保存データの暗号化",
    "電子署名・証明書",
    "鍵交換",
    "ハッシュ(パスワード保存・改ざん検知など)",
    "メッセージ認証(MAC)",
    "その他・不明",
]
USE_PRIMITIVE = {
    "電子署名・証明書": "signature",
    "鍵交換": "key-agree",
    "ハッシュ(パスワード保存・改ざん検知など)": "hash",
    "メッセージ認証(MAC)": "mac",
}

METHODS = [
    "RSA", "ECDSA", "EdDSA(Ed25519など)", "ECDH(X25519など)", "DH", "DSA",
    "ML-KEM", "ML-DSA", "SLH-DSA", "X25519MLKEM768(ハイブリッド)",
    "AES", "Camellia", "ChaCha20-Poly1305", "Triple DES", "DES", "RC4",
    "SHA-256", "SHA-384", "SHA-512", "SHA-3", "SHA-1", "MD5", "HMAC",
    "TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0",
    "不明",
]

EXAMPLES = [
    ["例1", "○○システムズ", "会員サイト", "通信の暗号化(TLS・VPNなど)", "TLS 1.2", "", "nginx 1.24", "www.example.co.jp", 1, 2032, ""],
    ["例2", "○○システムズ", "会員サイト", "電子署名・証明書", "RSA", "2048", "サーバー証明書", "www.example.co.jp", 1, 2032, ""],
    ["例3", "情報システム部", "顧客DB", "保存データの暗号化", "AES", "256ビット GCM", "PostgreSQL pgcrypto", "DBサーバー", 10, 2040, "顧客情報を10年保存"],
]

GUIDE = [
    "暗号の利用状況 調査票 記入方法",
    "",
    "この調査票は、システムで使っている暗号を洗い出し、耐量子計算機暗号(PQC)への移行計画を立てるためのものです。",
    "暗号の専門知識がなくても記入できるように作っています。分からない項目は空欄か「不明」で構いません。",
    "",
    "1. 「回答」シートに、暗号を使っている箇所を1行に1つずつ書いてください。",
    "   例: Webサイトの通信(TLS)、サーバー証明書、データベースの暗号化、パスワードの保存方式、VPN、電子署名など。",
    "2. 「用途」と「暗号方式」は、セルを選ぶと出てくる一覧から選べます。一覧にない場合は直接入力してください。",
    "3. 「鍵長・曲線・パラメータ」には、分かる範囲で書いてください。",
    "   例: 2048(RSAの鍵長)、P-256(楕円曲線)、128ビット GCM(AESの鍵長とモード)、ML-KEM-768",
    "4. 「守るデータの保存期間」は、その暗号で守っているデータを何年保管するかです。長いほど優先して移行します。",
    "5. 「例」で始まる行は記入例です。消しても残しても構いません(読み込み時は無視されます)。",
    "",
    "調べ方のヒント:",
    "- Webサイトの通信: ブラウザのアドレスバーの鍵マークから証明書を開くと、署名アルゴリズムと公開鍵が分かります。",
    "- サーバー証明書: 証明書の発行元(認証局)の管理画面でも確認できます。",
    "- 製品やライブラリ: 製品の仕様書・管理画面の「暗号設定」「セキュリティ設定」などを確認してください。",
    "",
    "記入した調査票は、依頼元にそのまま返送してください。",
]


def _require_openpyxl():
    try:
        import openpyxl  # noqa: F401
    except ImportError as e:  # pragma: no cover
        raise SystemExit('調査票の機能には openpyxl が必要です。 pip install "angou-navi[excel]" を実行してください。') from e
    import openpyxl
    return openpyxl


def write_template(path: str | Path, rows: int = 200) -> None:
    openpyxl = _require_openpyxl()
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.worksheet.datavalidation import DataValidation

    wb = openpyxl.Workbook()
    g = wb.active
    g.title = "記入方法"
    for i, line in enumerate(GUIDE, 1):
        g.cell(row=i, column=1, value=line)
    g["A1"].font = Font(bold=True, size=14)
    g.column_dimensions["A"].width = 110

    ws = wb.create_sheet("回答")
    head_fill = PatternFill("solid", fgColor="1F5FBF")
    ex_fill = PatternFill("solid", fgColor="EEEEEE")
    for col, (title, width) in enumerate(COLUMNS, 1):
        c = ws.cell(row=1, column=col, value=title)
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = head_fill
        c.alignment = Alignment(wrap_text=True, vertical="center")
        ws.column_dimensions[openpyxl.utils.get_column_letter(col)].width = width
    ws.row_dimensions[1].height = 36
    for r, ex in enumerate(EXAMPLES, 2):
        for col, v in enumerate(ex, 1):
            c = ws.cell(row=r, column=col, value=v)
            c.fill = ex_fill
            c.font = Font(color="666666")
    start = len(EXAMPLES) + 2
    for i in range(rows):
        ws.cell(row=start + i, column=1, value=i + 1)
    ws.freeze_panes = "A2"

    opts = wb.create_sheet("選択肢")
    for i, u in enumerate(USES, 1):
        opts.cell(row=i, column=1, value=u)
    for i, m in enumerate(METHODS, 1):
        opts.cell(row=i, column=2, value=m)
    opts.sheet_state = "hidden"

    last = start + rows
    dv_use = DataValidation(type="list", formula1=f"=選択肢!$A$1:$A${len(USES)}", allow_blank=True, showErrorMessage=False)
    dv_method = DataValidation(type="list", formula1=f"=選択肢!$B$1:$B${len(METHODS)}", allow_blank=True, showErrorMessage=False)
    dv_use.add(f"D2:D{last}")
    dv_method.add(f"E2:E{last}")
    ws.add_data_validation(dv_use)
    ws.add_data_validation(dv_method)
    wb.active = 1
    wb.save(path)


def _int(v) -> int | None:
    if v is None:
        return None
    s = str(v).strip().replace("年", "")
    try:
        return int(float(s))
    except ValueError:
        return None


def read_answers(path: str | Path) -> list[Asset]:
    openpyxl = _require_openpyxl()
    wb = openpyxl.load_workbook(path, data_only=True, read_only=True)
    ws = wb["回答"] if "回答" in wb.sheetnames else wb.worksheets[0]
    rows = list(ws.iter_rows(values_only=True))
    if not rows:
        return []
    header = [str(h or "").strip() for h in rows[0]]
    idx = {name: header.index(name) for name, _ in COLUMNS if name in header}
    if "暗号方式" not in idx:
        raise ValueError(f"{path}: 「回答」シートに「暗号方式」の列が見つかりません。調査票の形式を確認してください。")

    def get(row, name):
        i = idx.get(name)
        v = row[i] if i is not None and i < len(row) else None
        return str(v).strip() if v is not None and str(v).strip() else None

    assets: list[Asset] = []
    stem = Path(path).stem
    for n, row in enumerate(rows[1:], 2):
        no = get(row, "番号") or ""
        if no.startswith("例"):
            continue
        method = get(row, "暗号方式")
        param = get(row, "鍵長・曲線・パラメータ")
        use = get(row, "用途")
        if not (method or param):
            continue
        vendor = get(row, "委託先・担当部署")
        system = get(row, "システム名")
        place = get(row, "使っている場所(サーバー・機能など)")
        product = get(row, "使っている製品・ライブラリ")
        loc = " / ".join(x for x in [system, place] if x) or None
        evidence = f"{Path(path).name} {n}行目: " + "、".join(
            f"{k}={v}" for k, v in [("用途", use), ("暗号方式", method), ("鍵長等", param), ("製品", product), ("回答者", vendor)] if v)
        ref = f"survey-{stem}-{n}"

        method_clean = (method or "").replace("(ハイブリッド)", "").replace("(Ed25519など)", " Ed25519").replace("(X25519など)", "")
        if method_clean.upper().startswith("TLS"):
            ver = method_clean.upper().replace("TLS", "").strip()
            a = Asset(ref=ref, name=f"TLS {ver}" + (f"({system})" if system else ""), asset_type="protocol",
                      location=loc, family="TLS", kind="protocol", param_set=ver)
            a.origin, a.system, a.evidence = "survey", system, evidence
        else:
            if method_clean in ("", "不明"):
                method_clean = ""
            name = " ".join(x for x in [method_clean, param or ""] if x).strip()
            label = " ".join(x for x in [method or "不明", param or ""] if x).strip()
            a = from_name(name, ref=ref, origin="survey", primitive=USE_PRIMITIVE.get(use or ""), location=loc,
                          system=system, evidence=evidence, display_name=label + (f"({system})" if system else ""))
            if not method or method == "不明":
                a.notes.append("暗号方式が「不明」または未記入です。委託先に確認してください。")
        a.retention_years = _int(get(row, "守るデータの保存期間(年)"))
        a.op_end_year = _int(get(row, "システムの想定運用終了年"))
        if vendor:
            a.notes.append(f"回答者: {vendor}")
        assets.append(a)
    wb.close()
    return assets
