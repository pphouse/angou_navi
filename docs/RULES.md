# 判定ルール一覧

このファイルは `python scripts/gen_rules_doc.py` で自動生成しています。直接編集しないでください。

## プロファイル

- `jp-gov`: 日本・政府機関等(CRYPTREC暗号リスト、強度要件、政府のPQC移行方針)
- `jp-finance`: 日本・金融機関(jp-gov + 金融庁 検討会報告書)
- `us-federal`: 米国・連邦政府調達(NIST IR 8547、大統領令14412)
- `eu`: EU(協調実施ロードマップ)

## ルール

### `JP-CRYPTREC-MONITORED`

**CRYPTREC運用監視暗号リストに掲載**

- 判定: 要移行
- プロファイル: jp-gov, jp-finance
- 条件: `{'cryptrec_in': ['monitored']}`
- 根拠: [電子政府における調達のために参照すべき暗号のリスト(CRYPTREC暗号リスト)LS-0001-2022R2](https://www.cryptrec.go.jp/list/cryptrec-ls-0001-2022r2.pdf)(デジタル庁・総務省・経済産業省、2026-03-30)— 運用監視暗号リスト

運用監視暗号リストの暗号は、互換性維持のための継続利用のみ容認されています。代わりの暗号があれば速やかに対応し、新しいデータから順に切り替えてください(LS-0003「移行の考え方」)。

### `JP-CRYPTREC-UNLISTED`

**CRYPTREC暗号リストに掲載なし**

- 判定: 要確認
- プロファイル: jp-gov, jp-finance
- 条件: `{'cryptrec_in': ['unlisted'], 'pqc': False}`
- 根拠: [電子政府における調達のために参照すべき暗号のリスト(CRYPTREC暗号リスト)LS-0001-2022R2](https://www.cryptrec.go.jp/list/cryptrec-ls-0001-2022r2.pdf)(デジタル庁・総務省・経済産業省、2026-03-30)— 電子政府推奨暗号リスト・推奨候補暗号リスト・運用監視暗号リスト

CRYPTREC暗号リストのどのリストにも掲載されていない暗号です。政府調達で参照すべき暗号には当たりません。掲載されている暗号への置き換えを検討してください。

### `JP-CRYPTREC-AMBIGUOUS-RSA`

**RSAのパディング方式が不明**

- 判定: 要確認
- プロファイル: jp-gov, jp-finance
- 条件: `{'cryptrec_in': ['ambiguous']}`
- 根拠: [電子政府における調達のために参照すべき暗号のリスト(CRYPTREC暗号リスト)LS-0001-2022R2](https://www.cryptrec.go.jp/list/cryptrec-ls-0001-2022r2.pdf)(デジタル庁・総務省・経済産業省、2026-03-30)— 表1 現行暗号リスト(公開鍵暗号)、運用監視暗号リスト

RSAのパディング方式がCBOMから分かりません。暗号化の場合、RSA-OAEPは表1に、RSAES-PKCS1-v1_5は運用監視暗号リストに掲載されており、扱いが異なります。実際の方式を確認してください。

### `JP-CRYPTREC-MODE`

**暗号利用モードが掲載なし**

- 判定: 要確認
- プロファイル: jp-gov, jp-finance
- 条件: `{'mode_unlisted': True}`
- 根拠: [電子政府における調達のために参照すべき暗号のリスト(CRYPTREC暗号リスト)LS-0001-2022R2](https://www.cryptrec.go.jp/list/cryptrec-ls-0001-2022r2.pdf)(デジタル庁・総務省・経済産業省、2026-03-30)— 表1 現行暗号リスト(暗号利用モード)

この暗号利用モードはCRYPTREC暗号リストに掲載されていません(掲載はCBC・CFB・CTR・OFB・XTS・CCM・GCM)。ECBモードは同じ平文から同じ暗号文ができるため、特に注意が必要です。

### `JP-CRYPTREC-PQC-LISTED`

**CRYPTREC PQCリスト(表2)に掲載**

- 判定: 問題なし
- プロファイル: jp-gov, jp-finance
- 条件: `{'family_in': ['ML-KEM'], 'pqc_table': True}`
- 根拠: [電子政府における調達のために参照すべき暗号のリスト(CRYPTREC暗号リスト)LS-0001-2022R2](https://www.cryptrec.go.jp/list/cryptrec-ls-0001-2022r2.pdf)(デジタル庁・総務省・経済産業省、2026-03-30)— 表2 耐量子計算機暗号(PQC)リスト

2026年3月の改定で追加された、表2 耐量子計算機暗号(PQC)リストに掲載されている方式です。

### `JP-CRYPTREC-PQC-MLKEM512`

**ML-KEMのパラメータが表2にない**

- 判定: 要確認
- プロファイル: jp-gov, jp-finance
- 条件: `{'family_in': ['ML-KEM'], 'pqc_table': False}`
- 根拠: [電子政府における調達のために参照すべき暗号のリスト(CRYPTREC暗号リスト)LS-0001-2022R2](https://www.cryptrec.go.jp/list/cryptrec-ls-0001-2022r2.pdf)(デジタル庁・総務省・経済産業省、2026-03-30)— 表2 耐量子計算機暗号(PQC)リスト

表2に掲載されているML-KEMはML-KEM-768(Category 3)とML-KEM-1024(Category 5)です。それ以外のパラメータ(ML-KEM-512など)、またはパラメータが不明な場合は確認してください。

### `JP-CRYPTREC-PQC-SIG-PENDING`

**PQC署名はCRYPTREC暗号リストの改定待ち**

- 判定: 情報
- プロファイル: jp-gov, jp-finance
- 条件: `{'family_in': ['ML-DSA', 'SLH-DSA']}`
- 根拠: [CRYPTREC暗号リストの改定(PQC対応)に対する意見募集](https://www.soumu.go.jp/menu_news/s-news/01cyber01_02000001_00308.html)(総務省・デジタル庁・経済産業省、2026-10-27)— CRYPTREC暗号リスト改定案(PQC対応)

2026年3月時点の表2では、署名は「該当なし」です。ML-DSA・SLH-DSAなどを加える改定案が2026年10〜11月に意見募集されており、改定が確定したらこのルールを更新します。

### `JP-CRYPTREC-PQC-OTHER`

**CRYPTREC暗号リストに未掲載のPQC**

- 判定: 情報
- プロファイル: jp-gov, jp-finance
- 条件: `{'family_in': ['FN-DSA', 'LMS', 'XMSS', 'HQC']}`
- 根拠: [電子政府における調達のために参照すべき暗号のリスト(CRYPTREC暗号リスト)LS-0001-2022R2](https://www.cryptrec.go.jp/list/cryptrec-ls-0001-2022r2.pdf)(デジタル庁・総務省・経済産業省、2026-03-30)— 表2 耐量子計算機暗号(PQC)リスト

耐量子計算機暗号ですが、2026年3月時点のCRYPTREC暗号リストには掲載されていません。

### `JP-CRYPTREC-PQC-SYM`

**量子計算機を考慮した推奨(表2)には含まれない鍵長・出力長**

- 判定: 情報
- プロファイル: jp-gov, jp-finance
- 条件: `{'family_in': ['AES', 'SHA-2', 'SHA-3'], 'pqc_table': False, 'strength_ge': 112}`
- 根拠: [電子政府における調達のために参照すべき暗号のリスト(CRYPTREC暗号リスト)LS-0001-2022R2](https://www.cryptrec.go.jp/list/cryptrec-ls-0001-2022r2.pdf)(デジタル庁・総務省・経済産業省、2026-03-30)— 表2 耐量子計算機暗号(PQC)リスト(共通鍵暗号・ハッシュ関数)

表2(PQCリスト)に掲載されている共通鍵暗号・ハッシュ関数は、AES-192/256、SHA-384/512、SHA3-384/512です。長期間守るデータには、これらへの切り替えを検討してください。

### `JP-LS0003-BELOW-112`

**セキュリティ強度が112ビット未満**

- 判定: 利用不可
- プロファイル: jp-gov, jp-finance
- 条件: `{'strength_lt': 112}`
- 根拠: [暗号強度要件(アルゴリズム及び鍵長選択)に関する設定基準 LS-0003-2022R1](https://www.cryptrec.go.jp/list/cryptrec-ls-0003-2022r1.pdf)(CRYPTREC、2022-03)— 表2〜表4(強度の対応)、表5(新規生成の利用期間)

セキュリティ強度が112ビットに満たないため、新規の暗号化・署名には使えません。RSAなら3072ビット以上、楕円曲線ならP-256以上、ブロック暗号ならAESなどへ移行してください。

### `JP-LS0003-112`

**セキュリティ強度112ビット(2030年まで限定的に許容)**

- 判定: 要移行(〜2030-12-31) → 要移行(〜2040-12-31) → 利用不可(期限: 2030)
- プロファイル: jp-gov, jp-finance
- 条件: `{'strength_eq': 112}`
- 根拠: [暗号強度要件(アルゴリズム及び鍵長選択)に関する設定基準 LS-0003-2022R1](https://www.cryptrec.go.jp/list/cryptrec-ls-0003-2022r1.pdf)(CRYPTREC、2022-03)— 表5 新規生成の利用期間(112ビット)

112ビット強度(RSA-2048、P-224、3-key Triple DESなど)は、2030年までは互換性維持などに限って許容され、2031年以降は移行完遂期間、2041年以降は利用不可です。新規の保護には128ビット以上を選んでください。

### `JP-LS0003-128-LONG`

**運用が2041年以降に及ぶのに128ビット強度**

- 判定: 要移行(期限: 2040)
- プロファイル: jp-gov, jp-finance
- 条件: `{'strength_eq': 128, 'op_end_year_gt': 2040}`
- 根拠: [暗号強度要件(アルゴリズム及び鍵長選択)に関する設定基準 LS-0003-2022R1](https://www.cryptrec.go.jp/list/cryptrec-ls-0003-2022r1.pdf)(CRYPTREC、2022-03)— 表5 新規生成の利用期間(128ビット)、運用寿命の考え方

想定運用終了年が2041年以降のシステムは、192ビット以上の強度をサポートする必要があります。128ビット強度は2040年まで利用可です。

### `JP-LS0003-128`

**128ビット強度は2040年まで利用可**

- 判定: 情報
- プロファイル: jp-gov, jp-finance
- 条件: `{'strength_eq': 128, 'op_end_year_le_or_none': 2040, 'quantum_vulnerable': False}`
- 根拠: [暗号強度要件(アルゴリズム及び鍵長選択)に関する設定基準 LS-0003-2022R1](https://www.cryptrec.go.jp/list/cryptrec-ls-0003-2022r1.pdf)(CRYPTREC、2022-03)— 表5 新規生成の利用期間(128ビット)

128ビット強度は2040年まで新規の保護に使えます。システムを2041年以降も使う場合は、192ビット以上が必要です(--operation-end-year で運用終了年を指定すると判定に反映されます)。

### `JP-LS0003-UNKNOWN`

**鍵長などが分からず強度を判定できない**

- 判定: 要確認
- プロファイル: jp-gov, jp-finance
- 条件: `{'strength_unknown': True, 'pqc': False, 'kind_in': ['signature', 'pke', 'key-agree', 'public-key', 'block-cipher', 'ae', 'stream-cipher', 'hash']}`
- 根拠: [暗号強度要件(アルゴリズム及び鍵長選択)に関する設定基準 LS-0003-2022R1](https://www.cryptrec.go.jp/list/cryptrec-ls-0003-2022r1.pdf)(CRYPTREC、2022-03)— 表2〜表4(アルゴリズムと鍵長の対応)

CBOMに鍵長・曲線・出力長の情報がないため、セキュリティ強度を判定できませんでした。実際の設定を確認してください。

### `JP-NCO-QV-2035`

**量子計算機に弱い公開鍵暗号(政府方針: 原則2035年までに移行)**

- 判定: 要移行(期限: 2035)
- プロファイル: jp-gov, jp-finance
- 条件: `{'quantum_vulnerable': True}`
- 根拠: [政府機関等における耐量子計算機暗号(PQC)への移行について(中間とりまとめ)](https://atmarkit.itmedia.co.jp/ait/articles/2512/08/news045.html)(内閣官房国家サイバー統括室、2025-11-20)— 移行の目標時期・優先順位

政府機関等は原則2035年までに耐量子計算機暗号(PQC)へ移行する方針です。機微な情報や長期間の保護が必要な情報を扱うシステムは、より早い移行を検討するとされています。工程表は2026年度に策定されます。

### `JP-NCO-LONG-TERM`

**長期間守るデータに量子計算機に弱い公開鍵暗号(前倒しを検討)**

- 判定: 要移行
- プロファイル: jp-gov, jp-finance
- 条件: `{'quantum_vulnerable': True, 'retention_years_ge': 10}`
- 根拠: [政府機関等における耐量子計算機暗号(PQC)への移行について(中間とりまとめ)](https://atmarkit.itmedia.co.jp/ait/articles/2512/08/news045.html)(内閣官房国家サイバー統括室、2025-11-20)— 優先順位の考え方(機微な情報・長期の保護が必要な情報)

保存期間が10年以上のデータを、量子計算機に弱い公開鍵暗号で守っています。今の通信を保存しておき、将来の量子計算機で解読する攻撃(Harvest Now, Decrypt Later)の影響を受けやすいため、政府の中間とりまとめは2035年より早い移行を検討するよう求めています。

### `JP-NCO-SYM-128`

**128ビット相当の共通鍵暗号・ハッシュ関数(より強い鍵長を検討)**

- 判定: 要確認
- プロファイル: jp-gov, jp-finance
- 条件: `{'strength_eq': 128, 'kind_in': ['block-cipher', 'ae', 'stream-cipher', 'hash']}`
- 根拠: [政府機関等における耐量子計算機暗号(PQC)への移行について(中間とりまとめ)](https://atmarkit.itmedia.co.jp/ait/articles/2512/08/news045.html)(内閣官房国家サイバー統括室、2025-11-20)— 共通鍵暗号・ハッシュ関数の扱い

量子計算機による探索の効率化(Groverのアルゴリズムなど)を踏まえ、政府の中間とりまとめは128ビット相当の鍵長について、より強度の高い鍵長への変更を検討するよう求めています。米国NISTはAES-128を引き続き承認しており、日本の方針とは異なる点に注意してください。

### `JP-FSA-QV`

**量子計算機に弱い公開鍵暗号(金融: 2030年代半ばが目安)**

- 判定: 要移行(期限: 2035)
- プロファイル: jp-finance
- 条件: `{'quantum_vulnerable': True}`
- 根拠: [預金取扱金融機関の耐量子計算機暗号への対応に関する検討会 報告書](https://www.fsa.go.jp/singi/pqc/houkokusyo.pdf)(金融庁、2024-11-26)— 対応時期の目安(報告書 p.9, p.48)

金融庁の検討会報告書は、各組織内の優先度の高いシステムについて、2030年代半ばを目安にPQCのアルゴリズムを利用可能な状態にすることが望ましいとしています。情報資産を洗い出し、重要性に応じて優先順位を付けてください。

### `US-NIST-QV`

**量子計算機に弱い公開鍵暗号(NIST: 2030年に非推奨、2035年に使用不可)**

- 判定: 要移行(〜2030-12-31) → 要移行(〜2035-12-31) → 利用不可(期限: 2030)
- プロファイル: us-federal
- 条件: `{'quantum_vulnerable': True}`
- 根拠: [NIST IR 8547 Transition to Post-Quantum Cryptography Standards(最終版)](https://postquantum.com/security-pqc/nist-ir-8547-final/)(NIST、2026-10-27)— 量子計算機に弱い公開鍵暗号の非推奨・使用不可の時期

NIST IR 8547最終版では、RSA・ECDSA・EdDSA・DH・ECDHなど量子計算機に弱い公開鍵暗号は、鍵長にかかわらず2030年より後に非推奨、2035年より後に使用不可となります。

### `US-NIST-SHA1`

**SHA-1(FIPS検証済みモジュールでは2030年より後に使用不可)**

- 判定: 要移行(期限: 2030)
- プロファイル: us-federal
- 条件: `{'family_in': ['SHA-1']}`
- 根拠: [NIST IR 8547 Final: PQC Transition(SHA-1の扱いを含む解説)](https://www.encryptionconsulting.com/nist-ir-8547-final-pqc-transition/)(Encryption Consulting、2026-10)— SHA-1の扱い

SHA-1は、FIPS検証済みの暗号モジュールでは2030年より後に使用不可とされています。SHA-256以上へ移行してください。

### `US-NIST-SIG-SHA1`

**署名にSHA-1またはMD5を使用**

- 判定: 要移行(期限: 2030)
- プロファイル: us-federal
- 条件: `{'sig_hash_in': ['SHA-1', 'MD5']}`
- 根拠: [NIST IR 8547 Final: PQC Transition(SHA-1の扱いを含む解説)](https://www.encryptionconsulting.com/nist-ir-8547-final-pqc-transition/)(Encryption Consulting、2026-10)— SHA-1の扱い

署名で使っているハッシュ関数がSHA-1またはMD5です。SHA-256以上へ移行してください。

### `US-EO-KEY-ESTABLISHMENT`

**鍵確立(大統領令14412: 重要な連邦システムは2030年末までにPQC)**

- 判定: 要移行(期限: 2030-12-31)
- プロファイル: us-federal
- 条件: `{'quantum_vulnerable': True, 'kind_in': ['key-agree', 'kem', 'pke', 'public-key']}`
- 根拠: [大統領令14412(Securing the Nation Against Advanced Cryptographic Attacks)](https://postquantum.com/security-pqc/nist-ir-8547-final/)(米国ホワイトハウス、2026-06-22)— 重要な連邦システムの期限(鍵確立)

大統領令14412は、重要な連邦システムに対し、2030年12月31日までにPQCによる鍵確立を導入するよう求めています。米国政府やその請負業者に納める製品では、この期限が適用される可能性があります。

### `US-EO-SIGNATURE`

**署名(大統領令14412: 重要な連邦システムは2031年末までにPQC)**

- 判定: 要移行(期限: 2031-12-31)
- プロファイル: us-federal
- 条件: `{'quantum_vulnerable': True, 'kind_in': ['signature', 'public-key']}`
- 根拠: [大統領令14412(Securing the Nation Against Advanced Cryptographic Attacks)](https://postquantum.com/security-pqc/nist-ir-8547-final/)(米国ホワイトハウス、2026-06-22)— 重要な連邦システムの期限(署名)

大統領令14412は、重要な連邦システムに対し、2031年12月31日までにPQCによる署名を導入するよう求めています。

### `US-NIST-PQC-OK`

**NISTが標準化した耐量子計算機暗号**

- 判定: 問題なし
- プロファイル: us-federal
- 条件: `{'family_in': ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'LMS', 'XMSS']}`
- 根拠: [NIST IR 8547 Transition to Post-Quantum Cryptography Standards(最終版)](https://postquantum.com/security-pqc/nist-ir-8547-final/)(NIST、2026-10-27)— 代替となる標準(FIPS 203/204/205、SP 800-208)

NISTが標準化した耐量子計算機暗号です(ML-KEM: FIPS 203、ML-DSA: FIPS 204、SLH-DSA: FIPS 205、LMS・XMSS: ファームウェア署名向け)。ML-KEMは768が既定の推奨パラメータです。

### `TLS-OLD-VERSION`

**TLS 1.0 / TLS 1.1 が有効**

- 判定: 利用不可
- プロファイル: jp-gov, jp-finance, us-federal, eu
- 条件: `{'protocol_version_in': ['1.0', '1.1']}`
- 根拠: [RFC 8996: Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996)(IETF、2021-03)— Section 1(TLS 1.0・1.1の廃止)

TLS 1.0とTLS 1.1は、RFC 8996で廃止され、使ってはならないとされています。サーバーの設定で無効にし、TLS 1.2以上(できればTLS 1.3)のみを有効にしてください。

### `TLS-STATIC-RSA`

**TLSで静的RSA鍵交換が成立する(前方秘匿性なし)**

- 判定: 要移行
- プロファイル: jp-gov, jp-finance, us-federal, eu
- 条件: `{'static_rsa': True}`
- 根拠: [RFC 9325 (BCP 195): Recommendations for Secure Use of TLS and DTLS](https://www.rfc-editor.org/rfc/rfc9325)(IETF、2022-11)— Section 4.1(General Guidelines)

RSA鍵輸送(静的RSA)の暗号スイートは前方秘匿性がないため、RFC 9325は使うべきでないとしています。サーバーの秘密鍵が漏えいしたり、将来の量子計算機でRSAが解読されたりすると、記録されていた過去の通信もまとめて復号されます。ECDHEまたはTLS 1.3の鍵交換に限定してください。

### `EU-QV`

**量子計算機に弱い公開鍵暗号(EU: 高リスク用途は2030年末まで)**

- 判定: 要移行(期限: 2030-12-31)
- プロファイル: eu
- 条件: `{'quantum_vulnerable': True}`
- 根拠: [A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography)(EU加盟国・欧州委員会(NIS協力グループ)、2025-06-23)— Timeline(2026年末・2030年末・2035年)

EUのロードマップでは、重要インフラなど高リスク用途は2030年末までにPQCへ移行し、中・低リスク用途の多くも2035年までに移行するとされています。

## 根拠文書

- **cryptrec-ls0001**: [電子政府における調達のために参照すべき暗号のリスト(CRYPTREC暗号リスト)LS-0001-2022R2](https://www.cryptrec.go.jp/list/cryptrec-ls-0001-2022r2.pdf)(デジタル庁・総務省・経済産業省、2026-03-30) — 2026年3月30日の改定で、電子政府推奨暗号リストに「表2 耐量子計算機暗号(PQC)リスト」が追加された。
- **cryptrec-ls0003**: [暗号強度要件(アルゴリズム及び鍵長選択)に関する設定基準 LS-0003-2022R1](https://www.cryptrec.go.jp/list/cryptrec-ls-0003-2022r1.pdf)(CRYPTREC、2022-03) — セキュリティ強度ごとの利用期間と、アルゴリズム・鍵長と強度の対応を定めた基準。量子計算機の影響は強度評価に含めていない。
- **cryptrec-pqc-2026-pc**: [CRYPTREC暗号リストの改定(PQC対応)に対する意見募集](https://www.soumu.go.jp/menu_news/s-news/01cyber01_02000001_00308.html)(総務省・デジタル庁・経済産業省、2026-10-27) — 意見募集は2026年11月11日まで。改定案にはML-DSA・SLH-DSAなどの署名方式が含まれる。2026年12月時点で改定は未確定。
- **nco-2025**: [政府機関等における耐量子計算機暗号(PQC)への移行について(中間とりまとめ)](https://atmarkit.itmedia.co.jp/ait/articles/2512/08/news045.html)(内閣官房国家サイバー統括室、2025-11-20) — URLは@ITによる解説記事。原則2035年までに移行、2026年度に工程表を策定。
- **fsa-2024**: [預金取扱金融機関の耐量子計算機暗号への対応に関する検討会 報告書](https://www.fsa.go.jp/singi/pqc/houkokusyo.pdf)(金融庁、2024-11-26) — 法令に基づく審議会の成果物ではなく、業界の参考資料。
- **nist-ir8547**: [NIST IR 8547 Transition to Post-Quantum Cryptography Standards(最終版)](https://postquantum.com/security-pqc/nist-ir-8547-final/)(NIST、2026-10-27) — URLはPostQuantum.comによる最終版の解説。
- **nist-ir8547-sha1**: [NIST IR 8547 Final: PQC Transition(SHA-1の扱いを含む解説)](https://www.encryptionconsulting.com/nist-ir-8547-final-pqc-transition/)(Encryption Consulting、2026-10) — SHA-1はFIPS検証済みモジュールでは2030年より後に使用不可とされている。
- **us-eo-14412**: [大統領令14412(Securing the Nation Against Advanced Cryptographic Attacks)](https://postquantum.com/security-pqc/nist-ir-8547-final/)(米国ホワイトハウス、2026-06-22) — URLは大統領令の期限をまとめた解説。重要な連邦システムが対象。
- **rfc8996**: [RFC 8996: Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996)(IETF、2021-03) — TLS 1.0とTLS 1.1を廃止し、使ってはならない(MUST NOT)とした。
- **rfc9325**: [RFC 9325 (BCP 195): Recommendations for Secure Use of TLS and DTLS](https://www.rfc-editor.org/rfc/rfc9325)(IETF、2022-11) — Section 4.1で、RSA鍵輸送(静的RSA)の暗号スイートは前方秘匿性がないため、使うべきでない(SHOULD NOT)とした。
- **eu-roadmap-2025**: [A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography)(EU加盟国・欧州委員会(NIS協力グループ)、2025-06-23) — 2026年末までに各国が計画、2030年末までに高リスク用途を移行、2035年までに中・低リスク用途の多くを移行。
