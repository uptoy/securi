# S4 報告（r2）：SSL・TLS 詳細診断・証明書失効確認

担当：S4。作業ディレクトリ：securi/poc。ライブ実行なし（testssl・ネットワーク・Juice Shop いずれも未実行）。

## 1. 変更ファイル一覧

| 区分 | ファイル | 内容 |
|---|---|---|
| 新規 | src/web-tls.mjs（735 行） | testssl.sh の JSON（--jsonfile のフラット配列）から TLS の詳細判定を作る純粋関数。通信しない |
| 新規 | test/web-tls.test.mjs（564 行、20 テスト） | 実データ形の見本（インライン）と合成ケースで判定を確認 |
| 変更 | なし | 共有ファイル・他担当のファイルは編集していない（src/normalize/ は読み取りと import のみ） |

一時ファイル（scratchpad、秘密情報なし。削除は禁止事項のため残置）：
- /private/tmp/claude-501/s/959253705656/scratchpad/s4-real-like-rows.txt（実出力から抜き出した項目。ホスト名は置換済み）
- /private/tmp/claude-501/s/959253705656/scratchpad/s4-npm-test-1.txt、s4-npm-test-2.txt（npm test のログ）

## 2. 実装内容（完成指示との対応）

公開関数（src/web-tls.mjs）：
- `assessTestssl(raw, { host, now, scannedAt, maxAgeMs, inputError })`：解析と判定の結果を返す。
- `tlsDetailChecks(assessment, { version })`：Web 簡易診断と同じ形のチェック 6 件を返す。
- `evaluateTestsslTls(raw, options)`：上の 2 つをまとめて実行する。
- `parseTestsslDate`、`parseCipherLine`：testssl の日付と暗号行を読む。
- `testsslArgs({ script, openssl, outputFile, host, phoneOut })`：引数を組み立てる。phoneOut を省略した場合は現行の runTls と同じ並び。
- 定数：`TLS_DETAIL_IDS`、`TLS_DETAIL_MAX_AGE_MS`。

チェックの形は web-passive の tlsChecks と同じ（id、category: 'tls'、title、status、priority、field、source、sourceUrl、observedValue、evidence、criterion、recommendation、verify）。
- status は observed（確認済み）、review（要確認）、unverified（未確認）の 3 つだけを使う。新しい状態は作っていない。
- 全チェックを `scoreable: false` にした（§5 参照）。
- 失効確認だけ、任意の項目 `result` と `resultLabel` を追加した。

| 完成指示の項目 | チェック id | 判定（testssl.sh 3.3dev のソースで文言と重大度を確認済み） |
|---|---|---|
| 対応する TLS バージョン・非推奨プロトコル | tls-protocols | 判定文で分類し、重大度は使わない（TLS1 の "not offered" は INFO のため）。SSL 2.0・3.0 の提供は P1、TLS 1.0・1.1 は P2。TLS 1.2・1.3 がどちらもない場合は P1。TLS 1.3 がない場合、"likely not offered"、応答の異常（版の非互換など）は P3。WARN または結果なしは、その版を未確認とし、「非推奨の版はない」とは判定しない |
| 暗号スイートの詳細・非推奨の暗号方式 | tls-cipher-suites | 区分（cipherlist_NULL・aNULL・EXPORT・LOW・3DES_IDEA・OBSOLETED。旧名 AVERAGE も読む）と、個別の暗号行（cipher-<版>_x…）で判定する。重大度は get_cipher_quality の区分（CRITICAL・HIGH は P1、MEDIUM は P2、LOW〔CBC〕は P3）。静的 RSA・静的 DH の鍵交換は RFC 9325 により P3、前方秘匿性なしは P2。暗号行は鍵交換が 1 語か 2 語かに左右されずに読む。区分が判定不能なら未確認 |
| 証明書チェーン | tls-cert-chain | cert_chain_of_trust：passed は確認済み。全面失敗と自己署名は P1、一部の信頼ストアだけの失敗は P2、中間証明書の badOCSP と順序の問題は P3。結果なしは未確認 |
| 有効期限 | tls-cert-expiry | サーバー証明書と中間証明書の両方を見る。日付は UTC で読み（TZ に依存しない）、存在しない日付は読まない。閾値は簡易診断と同じ evaluateCert（60 日以上で問題なし。30〜59 日は P3、30 日未満は P2、期限切れは P1）。有効期間の開始前（testssl は確認しない）も P1 |
| ホスト名 | tls-cert-hostname | cert_trust の SNI ありの判定文（先頭）だけで判定する。不一致は P1、CN だけの一致は P2。IP を指定した実行は未確認。cert_trust_wildcard は SNI なしの証明書によるものなので、判定に使わない |
| OCSP・CRL による失効確認 | tls-revocation | 結果は 5 種類：失効あり（要確認 P1）、失効なし（確認済み）、照会に失敗（未確認）、未照会（未確認）、配布先なし（要確認 P2）。cert_crlRevoked・cert_ocspRevoked が同じ id で複数あっても扱う。stapling 経由の OCSP は外部照会なしで確認済みにできる。must-staple があるのに stapling がない場合は P2。testssl が照会を省く条件（全ストアでのチェーン検証の失敗〔GOOD_CA_BUNDLE が空〕・期限切れ）のときだけ、その理由を書く。一部のストアだけの失敗や順序の問題では、testssl は照会するので書かない。OCSP の URL がない証明書では、stapling の不在を不備として書かず「OCSP（stapling を含む）は対象外」と書く。中間証明書の失効は確認していないと常に明記する。--phone-out の有無は pwnedkeys の項目の有無で判断する |

取り違えと欠落への防御（未確認を「安全」と扱わない）：
- 次の場合は全項目を未確認にし、理由を書く：入力が配列でない、`--jsonfile-pretty` 形式、出力ファイルの読み込み失敗（inputError）、別のホストの出力（ip 欄のホスト名が診断対象と違う）。
- 次の場合は、確認済みだけを未確認に下げる。見つかった要確認は残す：走査の未完了（中断・完了の印なし・空）、不正な項目、7 日を超える古い結果、実行時刻が判定時刻より後。
- 走査の状態は出力全体で判断する。理由は、testssl の fileout_json_footer が scanTime を 1 回の実行につき 1 件だけ（最後の IP の項目として）出すため。
- 複数の IP（接続先）：接続先ごとに判定し、最も悪い結果を代表にする。
- 複数のサーバー証明書（`<hostCert#N>`）：証明書ごとに判定し、最も悪い結果を代表にする。
- 文言に見込み先向けの禁止語（「脆弱性がある」「危険」など 6 語）を含めない。テストで確認した。

実出力での確認（ローカルのファイルを読んだだけで、通信はしていない）：out/tls-aigent-ace.com_-20261212-184814/tool-outputs/testssl.json に now=2026-12-12T12:00Z で適用した。
- バージョン：確認済み（TLS 1.2・1.3 のみ）
- 暗号：要確認 P3（37 件中、CBC 12 件・静的 RSA 12 件）
- チェーン・ホスト名：確認済み
- 期限：確認済み（残り 79 日）
- 失効：未確認（未照会）
  - 証明書に OCSP の URL がない（cert_ocspURL "--"）。stapling もない。CRL 配布点はある。

## 3. 実行したテストと結果

| コマンド | 結果 |
|---|---|
| `node --test test/web-tls.test.mjs` | 20 件中 20 件合格、失敗 0、todo 0 |
| `node --check src/web-tls.mjs` | 構文エラーなし |
| `npm test`（全体、2 回目・最終） | 415 件中 410 件合格、失敗 5、todo 0 |

- 着手前の基準は 344 件中 344 件合格、todo 0。
- 全体の失敗 5 件はすべて他担当の作業中のファイル：test/web-dns.test.mjs が 4 件、test/web-mail.test.mjs が 1 件。
  - src/web-dns.mjs は 23:32、src/web-mail.mjs は 23:35 に更新されている。テスト側は 21:10〜21:28 のまま。
  - どちらも web-tls を import していない。
  - S4 の分の失敗は 0。

主なテスト（20 件）：
- 実データ形の完了出力（6 項目）
- 非推奨の版の提供（P1・P2）
- WARN・欠落による未確認
- "likely"、TLS 1.3 なし、版の非互換
- 暗号の区分・3DES・前方秘匿性なし・区分の判定不能・問題のない構成
- 暗号行の書式（1 語・2 語の鍵交換、EXPORT、RFC 名なし）
- 走査の中断と未完了
- 失効：失効なし・失効あり・取得失敗・成功と失敗の混在・proxy・stapling
- 配布先なし、must-staple、チェーン失敗・期限切れによる照会の省略
- チェーン（一部の信頼ストア、自己署名、結果なし）
- 期限（P1・P2・P3、開始前、中間証明書、読めない日付）
- 日付の TZ 依存がないこと（Asia/Tokyo・LA・UTC）
- ホスト名（不一致、CN だけ、IP 指定、別のホストの出力、大文字・末尾の点）
- 複数の証明書の失効
- 複数の IP（完了の印が最後の IP だけにある場合を含む）
- 入力の不備（配列でない・pretty・空・不正な項目・古い・未来・読み込みの失敗・明示的な未実行）
- Web 簡易診断と合わせても等級・分母が変わらず id が重複しないこと（HTML と PDF の生成を含む）
- 禁止語
- testssl の引数

## 4. 未確認・未実装・残件

1. **自社サイト（Let's Encrypt の証明書）の失効確認は、現行の承認の範囲では常に未確認になる。**
   - 技術的な理由：
     - 18:48 の出力では、証明書に OCSP の URL がなく（"--"）、stapling もない。確認手段は CRL だけ。
     - CRL を取得すると、CA（例：yr1.c.lencr.org）への通信、つまり第三者への能動的な通信になる。
     - testssl の `--phone-out` は CRL・OCSP に加え、pwnedkeys.com（公開鍵の指紋）と hstspreload.org（ドメイン）にも照会する（testssl.sh の check_pwnedkeys・check_hsts_preloadlist_match。公式文書にもプライバシーの注意がある）。
   - 費用：0 円。
   - 安全性：対象由来の情報が第三者 3 か所へ送られる。現行の「対象の情報は送らない」に反する。
   - 代替案：
     - (a) 人が 1 回だけ `--phone-out` を承認する。testsslArgs の `phoneOut: true` で実装済み。既定は無効。
     - (b) Node で CRL だけを確認する機能を追加する。証明書に書かれた CRL 配布点へ GET を 1 回送り、testssl 出力の中間証明書で CRL の署名・発行者・有効期間・パーティション（IDP）を検証し、シリアルを照合する。新しい依存は不要で、約 200 行とテスト。CA への通信の承認は必要。pwnedkeys と hstspreload へは送らない。
     - (c) 人が承認のうえ、openssl で手作業で確認する。
     - (d) 未確認のまま表示する（現状）。
   - 推奨：(d) を既定とし、必要になった時点で (b) か (a) を人が判断する。
2. **中間証明書の失効**：testssl も確認しない。常に未確認と明記している。代替は 1 の (b) の拡張。
3. **ライブでの検証は未実施**（禁止事項のため）。既存の 18:48 の実出力と合成データでだけ確認した。主担当が直列で行う TLS の再実行（承認済み）の出力で、§2 の結果が出ることを確認してほしい。
4. **`--jsonfile-pretty` 形式には未対応**。未確認として扱う。runTls はフラット形式なので影響はない。
5. **複数の IP の実データは未検証**。aigent-ace.com は IP が 1 つ。testssl のソースから出力の形（IP ごとの項目、scanTime は 1 件）を確認し、合成データでテストした。
6. **TLS の既知の脆弱性**（Heartbleed、ROBOT、LUCKY13 など）は、6 項目のチェックにはまとめていない。normalizeTestssl の findings.json には従来どおり残る。必要なら 7 件目として追加できる。
7. **判定の基準で人の判断が要る点**：
   - CBC と静的 RSA を要確認（P3）にした。根拠は RFC 9325（BCP 195）の SHOULD NOT。この結果、自社サイトでは暗号が新たに要確認と表示される。
   - "likely not offered" は P3 にした。
   - 期限の閾値は evaluateCert の 60 日に揃えた。§5-E の懸念がある。
   - 保存済みの結果の鮮度の上限 `TLS_DETAIL_MAX_AGE_MS = 7 日` は、brief の「鮮度条件」を S4 が具体化した値。主担当の確認が必要。
     - 期間を超えた結果では、確認済みを未確認に下げる。
     - 呼び出し側は scannedAt（testssl の実行時刻）を渡す。
8. **採点への組み込み**は主担当の判断（§5-D）。現状は scoreable: false なので、総合等級は変わらない（テストで確認済み）。

## 5. 主担当への依頼（差分案）

**A. src/modes.mjs runTls**：判定の配線。testsslArgs を使っても引数は今と同じ。

```diff
+import { evaluateTestsslTls, testsslArgs } from './web-tls.mjs';
 export async function runTls({ target, runDir }) {
   …
+  const scannedAt = new Date();
   const run = await runTool({
     label: 'testssl',
     command: TOOLS.bash5,
-    args: [TOOLS.testssl, '--quiet', '--color', '0', '--warnings', 'batch', '--openssl', TOOLS.openssl3, '--jsonfile', outputFile, `${targetInfo.host}:443`],
+    args: testsslArgs({ script: TOOLS.testssl, openssl: TOOLS.openssl3, outputFile, host: targetInfo.host }),
   …
+  const checks = evaluateTestsslTls(entries, {
+    host: targetInfo.host, scannedAt, now: new Date(), inputError: outputError ?? undefined, version: 'testssl.sh 3.3dev',
+  });
-  return { findings, run: { ...run, failed, failure }, entries: … };
+  return { findings, checks, run: { ...run, failed, failure }, entries: … };
```

**B. bin/diagnose.mjs の tls の分岐**：`tls-checks.json` を保存し、報告書に表示する。推奨は案 1。

- 案 1（推奨）：render.mjs の renderFindingsReport に、引数 `checks` を受けて「TLS の判定（6 項目）」の表を出す部分を足す。
  - 列は判定、優先度、観測値、根拠、基準、改善方法。状態の名前は web-report の STATUS と同じ対応にする。
  - TLS モードの PDF は同じ HTML を Chrome で印刷して作るので、HTML と PDF が同じ関数になる。
- 案 2：render.mjs を変えずに、web-report.mjs の `renderAuditHtml` と `renderAuditPdf` を `{ target, observedAt, checks }` に適用し、tls-detail.html と tls-detail.pdf を出す。
  - HTML と PDF は同じ関数になる。
  - ただし TLS だけの報告では総合評価の欄が「保留」と表示される。

**C. src/web-audit.mjs（任意）**：Cloud Run 版で TLS の詳細を明示的に未確認として表示する場合は、`...tlsDetailChecks({ blocker: 'TLS の詳細診断（testssl.sh）は Web 簡易診断では実行していません。' })` を足す。
- id は tls-certificate・tls-negotiated と重複しない。
- scoreable: false なので等級は変わらない（テストで確認済み）。
- 本番のリビジョンの変更は人の承認の後。

**D. 採点（src/web-score.mjs の所有者）**：詳細の結果を等級に入れる場合の案。
- 現状の仕組みでは、必須の tls 分野に採点対象の未確認が 1 件でも入ると、総合等級が保留になる。
- 推奨：必須でない分野 'tls-detail' を GROUPS に追加し、失効確認だけ scoreable: false のままにする。
- その場合、web-tls.mjs の category を変える。変更は S4 が行うので、指示してほしい。

**E. src/evaluate.mjs evaluateCert（所有者に回す。要判断）**：残り 60 日未満を要確認とする基準の問題。
- Let's Encrypt の 90 日の証明書では、更新（certbot の既定は残り 30 日）までの約 30 日間、要確認が続く。
- web-passive の tls-certificate は採点対象なので、自社サイトの総合点も一時的に下がる。
- 有効期間がさらに短い証明書では、もっと強く影響する：
  - Let's Encrypt の短期証明書（6 日のプロファイル）は、60 日基準では**常に** P2 になる。
  - 今後予定される 45 日の証明書は、常に要確認になる。
  - testssl は cert_expirationStatus で "short-lived" を特別扱いしているが、web-tls は判定を揃えるためにこの項目を使っていない。
- 案：有効期間の長さに応じた閾値にする（例：有効期間 100 日以下なら 30 日未満、または残りが有効期間の 1/3 未満を要確認）。
- REPORT_DESIGN.md の規則の変更になるため、人が判断する。
- web-tls の期限の判定は evaluateCert を import しているので、変更すれば自動で揃う。

**F. src/normalize/testssl.mjs warningReasons（任意）**：失効照会の失敗を「判定不能」ではなく「診断処理の問題」に分ける。

```diff
     const httpRequestFailed = entry.id === 'HTTP_status_code' && entry.finding === 'HTTP header request failed';
-    const kind = isLocalWarning(entry) || httpRequestFailed ? '診断処理の問題' : '判定不能';
+    // 失効の照会（CRL の取得・OCSP の問い合わせ）の失敗は、対象の設定ではなく照会処理の問題（testssl.sh の check_revocation_*）。
+    const revocationQueryFailed = /^cert_(?:crl|ocsp)Revoked(?: <hostCert#\d+>)?$/.test(entry.id);
+    const kind = isLocalWarning(entry) || httpRequestFailed || revocationQueryFailed ? '診断処理の問題' : '判定不能';
```

**G. src/web-passive.mjs（S5、任意・後回し可）**：TLS の判定を集約する場合の案。
- tlsObservation と tlsChecks を web-tls.mjs へ移し、web-passive は import にする。
- 今回は並行編集による衝突を避けるため、web-tls.mjs への複製はしていない。

**H. 契約**：
- 状態は既存の 3 つ（observed・review・unverified）だけを使う。
- 追加したのは任意の項目 `result`・`resultLabel`（失効確認のみ）だけ。描画側は無視するので互換性は保たれる。
- finding の形（findings.json）は変えていない。

**I. 文書（README.md・DESIGN.md・RESUME.md）**：
- TLS モードの 6 項目の判定と、失効確認の既定（未照会・未確認）を追記する。
- 次の記述は古い：
  - DESIGN §7.4・README §11 の「testssl の WARN は未決、todo 1」：着手前の実測は todo 0。
  - RESUME の「249 件中 248 件」：着手前の実測は 344 件中 344 件。

## 6. 外部・本番に影響する操作の自己申告

なし。
- 通信なし：aigent-ace.com、第三者、127.0.0.1:3000 のいずれにも接続していない。
- testssl・Juice Shop は実行していない。
- Cloud Run・gcloud・Cloudflare の操作なし。
- git の操作なし。ファイルの削除・移動なし。
- 外部の AI サービスへの送信なし。
- 読み取りだけ行ったもの：既存のローカル出力 out/tls-aigent-ace.com_-20261212-184814/tool-outputs/testssl.json、および securi/tools/testssl.sh のソース。
- 書き込んだもの：所有の新規 2 ファイルと、scratchpad の一時ファイルだけ。
- 認証情報・秘密鍵はテストと報告に含めていない。証明書の PEM も含めていない。
