# A2 報告：ZAP・Nikto の詳細診断の検証（2026-12-12）

担当：A2（ZAP・Nikto）。所有：src/normalize/zap.mjs、src/normalize/nikto.mjs、zap/plan-lab.template.yaml、test/normalize-zap-nikto.test.mjs。
この報告は、A2 の最終メッセージを、メインが research/ に保存したもの（A2 は .md を作らなかったため）。

## 1. 要点

- ZAP 2.17.1 は 127.0.0.1:3000 にだけ通信し、単独実行で 66 秒、終了コード 0、報告 6 件を正規化できた。
- Nikto 2.6.1（現行 2349b）は 40 秒、終了コード 0、23 件。ただし 2349b は README の規則「管理画面・非公開ファイルは探索しない」と矛盾し、実行でも該当 9 件が出た。既定から外す（メインが反映済み）。
- 正規化は、FAIL（接続失敗）を指摘から分けて別に返すよう直した。Nikto の統合キーは、旧キー（検査 ID とパス）では 013587 の 3 件が 1 件に統合されて 2 件が消えていたため、文面を加えた（23 件すべて残る）。

## 2. 変更したファイル（所有分）

- src/normalize/zap.mjs：信頼度 0（ZAP 自身が誤検知と判定）は指摘にしない。信頼度 1〜4 は文言（低・中・高・利用者が確認）を証拠に添える。solution などの HTML を除く。
- src/normalize/nikto.mjs：FAIL は指摘にせず niktoErrors() で別に返す。統合キーに文面を加えた。
- zap/plan-lab.template.yaml：置換値を 5 個に揃えた（__SEED_1__・__SEED_2__ を追加）。ルール ID の根拠を書いた。計画本体は変えていない。
- test/normalize-zap-nikto.test.mjs（新規、9 件）。
- 出力は新規ディレクトリだけ（out/_a2-zap/、out/_a2-nikto/）。既存の出力は変えていない。

## 3. 実行した検査

- ZAP：ロックを取得して、zap.sh -silent -dir out/_a2-zap/zap-home -cmd -autorun で 1 回実行。66 秒、終了コード 0、stderr は空、「Automation plan succeeded!」。
  - spider は 50・15・34 URL を発見。passiveScan-wait 26 秒、activeScan 15 秒。
  - lsof を 21 回採取。リモート宛先は 127.0.0.1:3000 だけ。
  - LISTEN：java が 127.0.0.1:8080、127.0.0.1:64839、*:64840（全インターフェース）。**64840 の用途は未確認**（zap.sh に JMX・RMI の設定は無い）。要調査。
- Nikto：ロックを取得し、modes.mjs と同じ引数で 1 回実行（-Tuning 2349b -maxtime 300s）。40 秒、終了コード 0、stderr は空、外部通信なし。標準出力は「3608 requests: 1 error and 23 items」。

## 4. ZAP の仕様確認と結果

- AF の仕様（同梱ヘルプで確認）：defaultThreshold は Off/Low/Medium/High。"off" は引用符が必要（YAML の off は偽になる）。spider の parse 系、passiveScan-wait、report（template、reportDir、reportFile、reportTitle、reportDescription）、env の failOnError は同梱ヘルプと一致。
- ルール ID：公式ページでは 40003、40012、40014、40016、40017、40018〜40024 が載る。ただし 40024（SQLite）は同梱の ascanrules-release-84 にクラスが無い。計画の 40018〜40022 は正しい。README の「40018〜40024」は誤りだったため直した。
- 報告 6 件：SQL Injection（高、信頼度 低）、CSP Failure to Define Directive（中、高）、CSP Header Not Set（中、高、5 件）、Cross-Domain Misconfiguration（中、中）、Application Error Disclosure（低、中）、Modern Web Application（情報、中）。
- activeScan は 15 秒で、XSS 系の検出は 0 件。網羅性は未確認。

## 5. Nikto の Tuning と結果

- 選択規則（nikto_core.plugin:3518–3543）：テストの Tuning 字のいずれか 1 文字が指定に含まれれば選ばれる（OR）。
- db_tests（7135 件、解析不能 105 行）の内訳：
  - 2349b：2380 件を選ぶ。うち管理画面・非公開らしい URI 427 件（代理判定）。
  - 49b：1172 件。うち URI 188 件、タグ e 107 件（複合タグで混入）。
  - 4・9・b のみ：476 件。うち URI 66 件、タグ e は 0 件。
- 実行結果：管理画面・非公開らしい URI が 9 件（/.htpasswd、/.bash_history、/.mysql_history、/.sh_history、/login.json、/PasswordsData.json、/users.json、/accounts.json、/JAMonAdmin.jsp）。
- 提案：
  - 案 A（採用）：既定の詳細診断から Nikto を外す。探索の大半が既定ファイル・管理画面・非公開ファイルで、ZAP・Nuclei・Wapiti と重なるため。
  - 案 B：-Tuning 49b と -config（SKIPIDS）で除外する。除外すると 410 件が残る。実行での検証は未実施。
  - どちらでも -nocheck を付ける（更新確認は cache が切れると外部へ通信するため）。

## 6. 残件（未修正）

- Nikto の severity は全件 info。.htpasswd などの露出も info になり、過小評価になる。重み付けは方針判断。
- Nikto の分類：JAMon の文面の「XSS」で xss に分類される（誤分類、低）。
- ZAP の統合は（分類、パス）で行う（設計どおり）。同じ分類・パスの別名は 1 件にまとまり、統合元の名前は残らない。
- ZAP の信頼度 0（誤検知）の除外は方針判断。除外件数は記録していない。

## 7. 未確認・残件

- *:64840 の用途（ZAP の実行中にだけ観測）。loopback に限る方法を要確認。
- Nikto の update 確認が cache 失効時に外部へ通信するか（コード読解のみ、未実測）。-nocheck で止める方針。
- 案 B（SKIPIDS）の実行による検証。
- 公式オンライン AF ドキュメントの spider ページは取得できず（リダイレクトのみ）。同梱ヘルプで代替確認した。
- ZAP の網羅性と、Nikto の 1 件の要求エラーの中身。
