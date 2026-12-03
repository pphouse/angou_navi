# 暗号移行ナビ(angou-navi)

CBOM(暗号部品表)を読み込み、**日本の規制と期限**に照らして判定し、耐量子計算機暗号(PQC)への**移行計画レポート**を日本語で作るツールです。

- **データを外に出さない:** 手元やCIの中だけで動きます。外部と通信しません。
- **暗号そのものには触れない:** 鍵や暗号処理は扱いません。判定と根拠の提示だけを行います。
- **根拠をすべて示す:** すべての判定に、根拠文書と該当箇所を付けます。判定ルールは [docs/RULES.md](docs/RULES.md) で公開しています。
- **依存パッケージなし:** Python 3.11以上の標準ライブラリだけで動きます。

> 判定結果は、公開されている規制文書に基づく判断の補助であり、法的な助言ではありません。

公式サイト: https://pphouse.github.io/angou-ikou-navi/

## 何が分かるか

| 判定 | 意味 |
| --- | --- |
| 利用不可 | 今すぐ置き換えが必要(例: RSA-1024、MD5、SHA-1の署名用途) |
| 要移行 | 期限までに置き換えが必要(例: RSA・楕円曲線暗号は原則2035年まで) |
| 要確認 | 設定や用途の確認が必要(例: AES-128、パディング不明のRSA暗号化) |
| 情報 | 対応は不要だが知っておくべきこと |
| 問題なし | 現時点の規則では問題なし |

レポートには、優先順位つきの移行リスト(期限・推奨する移行先)と、資産ごとの判定・根拠が入ります。例: [examples/sample-report.md](examples/sample-report.md)

## 対応している規則

| プロファイル | 内容 |
| --- | --- |
| `jp-gov`(既定) | CRYPTREC暗号リスト(2026年3月改定のPQCリストを含む)、CRYPTREC 暗号強度要件の設定基準、政府機関等のPQC移行方針(原則2035年) |
| `jp-finance` | `jp-gov` に加えて、金融庁の検討会報告書(優先システムは2030年代半ばが目安) |
| `us-federal` | NIST IR 8547最終版(2030年に非推奨、2035年に使用不可)、大統領令14412 |
| `eu` | EUのPQC協調実施ロードマップ(高リスク用途は2030年末まで) |

## 使い方

### インストール

```sh
pip install git+https://github.com/pphouse/angou-navi
```

### 1. CBOMを作る

既存のオープンソースツールで、CycloneDX形式のCBOMを作ります。

- [CBOMkit](https://github.com/IBM/cbomkit)(Java・Python・Goのソースコード、コンテナイメージ)
- [cdxgen](https://github.com/cdxgen/cdxgen)(Javaのキーストアや証明書など)

### 2. 判定する

```sh
# Markdownで表示
angou-navi scan cbom.json

# HTMLレポート(ブラウザで開いて印刷すればPDFにできます)
angou-navi scan cbom.json -o report.html

# 金融機関向け + 米国の規則も確認。システムは2045年まで使う想定
angou-navi scan cbom.json -p jp-finance -p us-federal --operation-end-year 2045 -o report.html

# 機械処理用のJSON
angou-navi scan cbom.json -o report.json

# 判定ルールと根拠の一覧
angou-navi rules
```

主なオプション:

| オプション | 説明 |
| --- | --- |
| `-p`, `--profile` | 適用する規則のまとまり。複数指定できます(既定: `jp-gov`) |
| `-o`, `--output` | 出力先。拡張子(`.md` / `.html` / `.json`)で形式を決めます |
| `--operation-end-year` | システムの想定運用終了年。2041年以降なら192ビット以上の強度を求めます |
| `--as-of` | 判定日(既定: 今日)。将来の時点で何が使えなくなるかを確認できます |
| `--fail-on` | `review` / `migrate` / `prohibited` 以上の判定があれば終了コード1(CI向け) |

### 3. CIに組み込む(GitHub Actions)

```yaml
- uses: pphouse/angou-navi@v0
  with:
    cbom: cbom.json
    profile: jp-gov
    fail-on: prohibited
```

判定結果はジョブの概要(Summary)に表示され、HTMLレポートは成果物(artifact)として保存されます。

## 判定の仕組み

1. CBOMの名前と属性から、アルゴリズム・鍵長・曲線・パラメータを推定します(ツールによって名前の付け方が違うため、正規化します)。
2. CRYPTREC 暗号強度要件の設定基準の対応表に従い、古典計算機に対するセキュリティ強度を求めます。
3. [判定ルール](docs/RULES.md)を順に当てはめ、もっとも重い判定と、もっとも早い期限を採用します。

判定できなかった項目(鍵長が不明など)は「要確認」として、その理由をレポートに書きます。

## 誤りを見つけたら

判定やルールの誤りは、Issueか dazhong7010@gmail.com までお知らせください。ルールの変更には根拠文書と該当箇所が必要です。

## 開発

```sh
pip install -e . pytest
pytest
python scripts/gen_rules_doc.py   # ルールを変えたら docs/RULES.md を作り直す
```

ルールは [src/angou_navi/data/rules.toml](src/angou_navi/data/rules.toml)、根拠文書は [sources.toml](src/angou_navi/data/sources.toml)、CRYPTREC暗号リストの掲載状況は [cryptrec.toml](src/angou_navi/data/cryptrec.toml) にあります。

## ライセンス

Apache License 2.0
