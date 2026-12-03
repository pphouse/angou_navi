# 暗号移行ナビ(angou-navi)

システムのどこでどの暗号を使っているかを洗い出し、**日本の規制と期限**に照らして判定して、耐量子計算機暗号(PQC)への**移行計画レポート**を日本語で作るツールです。

暗号の専門知識や、特別な準備は要りません。手元にあるものから始められます。

| 手元にあるもの | 使うコマンド | 分かること |
| --- | --- | --- |
| 何もない(開発は委託先) | `angou-navi survey` | 委託先・各部署に配る**Excelの調査票**を作り、回答を読み込んで判定 |
| 自社のWebサイト・サーバー | `angou-navi tls` | **ドメインを入れるだけ**で、TLSの版・鍵交換(PQC対応の有無)・証明書を判定 |
| ソースコード | `angou-navi code` | Python・Java・JavaScript・Go・C、nginx・Apache・SSHの設定、証明書・鍵ファイルを**走査**して判定 |
| CBOM(暗号部品表) | `angou-navi scan` | CycloneDX形式のCBOMを判定 |

- **データを外に出さない:** 手元やCIの中だけで動きます。`tls` コマンドが指定したサーバーに接続する以外、外部と通信しません。
- **暗号そのものには触れない:** 鍵や暗号処理は扱いません。判定と根拠の提示だけを行います。
- **根拠をすべて示す:** すべての判定に、根拠文書と該当箇所を付けます。判定ルールは [docs/RULES.md](docs/RULES.md) で公開しています。

> 判定結果は、公開されている規制文書に基づく判断の補助であり、法的な助言ではありません。

公式サイト: https://pphouse.github.io/angou-ikou-navi/

## インストール

```sh
pip install "angou-navi[excel] @ git+https://github.com/pphouse/angou_navi"
```

Python 3.11以上で動きます。調査票(Excel)を使わないなら `[excel]` は不要で、その場合は追加のパッケージなしで動きます。

## 使い方

### 委託先・各部署への調査票(ソースコードが手元になくても使える)

```sh
# 1. 調査票を作る(記入方法・記入例・選択肢つき)
angou-navi survey new -o 暗号の利用状況調査票.xlsx

# 2. 委託先・各部署に配り、「回答」シートに記入してもらう

# 3. 返ってきた調査票をまとめて読み込み、レポートを作る
angou-navi survey read 回答_A社.xlsx 回答_B社.xlsx 回答_情報システム部.xlsx -o report.html
```

調査票では、暗号方式や用途を一覧から選べます。分からない項目は「不明」のままで構いません。「守るデータの保存期間」が10年以上の利用箇所は、後から解読される攻撃(Harvest Now, Decrypt Later)の影響を受けやすいため、優先度を上げて判定します。

### 自社サーバーのTLS・証明書

```sh
angou-navi tls www.example.co.jp api.example.co.jp:8443 -o report.html
```

対応しているTLSの版、TLS 1.3の鍵交換グループ(X25519MLKEM768などのPQCハイブリッドに対応しているか)、証明書の署名・公開鍵を調べます。

> 調べてよいのは、自分が管理しているか、調査の許可を得たサーバーだけです。

### ソースコード・設定ファイル・鍵ファイル

```sh
angou-navi code ./my-project -o report.html
```

検出した行をレポートにそのまま載せるので、正しいかどうかをその場で確かめられます。正規表現による検出のため、見落としや誤検出があり得ます。`node_modules` や `vendor` などは走査しません。

### 複数の公開Webサイトをまとめて調べる(調査レポート)

```sh
# 対象一覧(1行に「社名,ドメイン」)を、間隔をあけて1社ずつ測定する
angou-navi study scan 対象一覧.csv -o results.json

# 社名を伏せた調査レポート(Markdown または HTML)と、社内用の社名つき一覧(CSV)を作る
angou-navi study report results.json -o 調査レポート.html --internal 社内用一覧.csv
```

TLSの版(1.0/1.1が残っていないか)、静的RSA鍵交換(前方秘匿性なし)、PQCハイブリッド鍵交換への対応、証明書の鍵を集計します。公開用のレポートには社名やドメインを載せません。

### CBOM(CycloneDX)

```sh
angou-navi scan cbom.json -o report.html
```

[CBOMkit](https://github.com/IBM/cbomkit) や [cdxgen](https://github.com/cdxgen/cdxgen) で作ったCBOMを判定できます。逆に、ほかのコマンドに `--cbom-out cbom.json` を付けると、見つけた利用箇所をCycloneDX形式のCBOMとして書き出せます。

### 共通のオプション

| オプション | 説明 |
| --- | --- |
| `-p`, `--profile` | 適用する規則のまとまり。複数指定できます(既定: `jp-gov`) |
| `-o`, `--output` | レポートの出力先。拡張子(`.md` / `.html` / `.json`)で形式を決めます。HTMLはブラウザで印刷すればPDFになります |
| `--cbom-out` | 見つけた利用箇所をCycloneDX形式のCBOMとして書き出す |
| `--operation-end-year` | システムの想定運用終了年。2041年以降なら192ビット以上の強度を求めます |
| `--as-of` | 判定日(既定: 今日)。将来の時点で何が使えなくなるかを確認できます |
| `--fail-on` | `review` / `migrate` / `prohibited` 以上の判定があれば終了コード1(CI向け) |

## 判定の結果

| 判定 | 意味 |
| --- | --- |
| 利用不可 | 今すぐ置き換えが必要(例: RSA-1024、MD5、TLS 1.0) |
| 要移行 | 期限までに置き換えが必要(例: RSA・楕円曲線暗号は原則2035年まで) |
| 要確認 | 設定や用途の確認が必要(例: AES-128、ECBモード、鍵長が分からないもの) |
| 情報 | 対応は不要だが知っておくべきこと |
| 問題なし | 現時点の規則では問題なし |

レポートには、優先順位つきの移行リスト(期限・推奨する移行先)と、利用箇所ごとの判定・根拠・見つけた場所が入ります。例: [examples/sample-report.md](examples/sample-report.md)

## 対応している規則

| プロファイル | 内容 |
| --- | --- |
| `jp-gov`(既定) | CRYPTREC暗号リスト(2026年3月改定のPQCリストを含む)、CRYPTREC 暗号強度要件の設定基準、政府機関等のPQC移行方針(原則2035年) |
| `jp-finance` | `jp-gov` に加えて、金融庁の検討会報告書(優先システムは2030年代半ばが目安) |
| `us-federal` | NIST IR 8547最終版(2030年に非推奨、2035年に使用不可)、大統領令14412 |
| `eu` | EUのPQC協調実施ロードマップ(高リスク用途は2030年末まで) |

TLS 1.0 / 1.1(RFC 8996で廃止)は、すべてのプロファイルで判定します。

## CIに組み込む(GitHub Actions)

```yaml
- uses: pphouse/angou_navi@main
  with:
    code: .              # ソースコードを走査する(CBOMがあるなら cbom: cbom.json)
    profile: jp-gov
    fail-on: prohibited  # 利用不可の暗号が入ったらジョブを失敗させる
```

判定結果はジョブの概要(Summary)に表示され、HTMLレポートは成果物(artifact)として保存されます。

## 判定の仕組み

1. 入力(調査票・TLS・コード・CBOM)から、暗号の利用箇所を取り出します。
2. 名前と属性から、アルゴリズム・鍵長・曲線・パラメータを推定します(書き方の違いをそろえます)。
3. CRYPTREC 暗号強度要件の設定基準の対応表に従い、古典計算機に対するセキュリティ強度を求めます。
4. [判定ルール](docs/RULES.md)を順に当てはめ、もっとも重い判定と、もっとも早い期限を採用します。

判定できなかった項目(鍵長が不明など)は「要確認」として、その理由をレポートに書きます。

## 誤りを見つけたら

判定やルールの誤りは、Issueか dazhong7010@gmail.com までお知らせください。ルールの変更には根拠文書と該当箇所が必要です。

## 開発

```sh
pip install -e ".[excel]" pytest
pytest
python scripts/gen_rules_doc.py   # ルールを変えたら docs/RULES.md を作り直す
```

ルールは [src/angou_navi/data/rules.toml](src/angou_navi/data/rules.toml)、根拠文書は [sources.toml](src/angou_navi/data/sources.toml)、CRYPTREC暗号リストの掲載状況は [cryptrec.toml](src/angou_navi/data/cryptrec.toml) にあります。

## ライセンス

Apache License 2.0
