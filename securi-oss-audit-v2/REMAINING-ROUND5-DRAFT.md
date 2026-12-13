# REMAINING 第5ラウンド草案（第4ラウンド統合後の差分・2026-12-13）

- 状態: 草案のみ。本ファイルは [REMAINING-2026-12-13.md](/Users/m1/Desktop/securi/REMAINING-2026-12-13.md) への統合前の下書きです。同ファイルは編集していません。
- 基準: [REMAINING-2026-12-13.md](/Users/m1/Desktop/securi/REMAINING-2026-12-13.md) 第3ラウンドと第4ラウンド草案（[REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md)、統合済みの前提）からの差分だけを扱います。差分のない項目は「未解決（UNRESOLVED）」に据え置きとして明記します。
- 方法: 読み取り専用の確認のみ（文書、コード、`poc/deploy/**`、Dockerイメージ一覧と `inspect`、`/tmp` のquiet実行ログとprobeスクリプト）。新規スキャンは実行していません。親セッションから報告された項目（W3-273、amd64 SIGILL）は「親報告」と明記し、ツリー内の根拠と区別します。
- 注意: 数値とハッシュは改訂時点のスナップショットです。統合時に再確認してください。未検証の項目は検証済みに昇格させません。

## 検証済みの差分（第4ラウンド統合後）

1. **`/healthz` と `HEALTHCHECK` が portfolio 系イメージと web-check に入った。ただし「全イメージ」ではない。** アプリ側は未認証の `GET`/`HEAD /healthz`（`ok` を返し、認証器の前に処理）が `poc/bin/portfolio.mjs:202` にあります（非GET/HEADは405）。`HEALTHCHECK` は `poc/deploy/cloud-run/Dockerfile.basic:24-25`、`Dockerfile.engine:53-54`、`Dockerfile:19-20`（IAP版）と `web-check/Dockerfile:76` にあります。ポートフォリオ系のプローブは slim イメージにHTTPクライアントが無いため node 自身で `/healthz` を引く形で、web-check は同梱の `healthcheck.js` です。欠落が残るのは `Dockerfile.dnssec`、`Dockerfile.trivy-config`（3ステージとも、ただし各サービスは8080で待ち受ける）、`Dockerfile.tls-fixture`、`browser-replay/Dockerfile`、`crypto-tools/Dockerfile`、`retire-tools/Dockerfile` です。統合時は「全イメージ完了」と書かず、導入済みと未導入を分けて記載してください。根拠: [DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) Status update 表 M6。

2. **`EXPOSE` は basic／engine と web-check にある。IAP版（`Dockerfile`）にはまだ無い。** `EXPOSE 8080` が `Dockerfile.basic:26` と `Dockerfile.engine:55`、`EXPOSE 3000` が `web-check/Dockerfile:59` にあります。`Dockerfile`（IAP版）には `HEALTHCHECK` はありますが `EXPOSE` はありません。M7 はこの範囲で部分解消です（根拠: 上記の各Dockerfile。第4ラウンド草案の「ヘルスチェックとEXPOSEの欠落（M6・M7）」はこの形に置き換えます）。

3. **M1（`PORT=8080`）・M2（Web-Checkポート）・M3（`PORTFOLIO_WEB_CHECK`）・M9（起動時エラーメッセージ）がツリーで修正済み。** M1は `ENV PORT=8080` が `Dockerfile.basic:7`、`Dockerfile.engine:40`、`Dockerfile:6` に入りました（Cloud Runが注入する `PORT` が実行時に優先します。IAP版の検証は同表でPENDINGのままです）。M2はブリッジ既定が `http://127.0.0.1:3000` になりサーバー既定と一致しました（`poc/src/web-check-bridge.mjs:22`。旧3001は解消）。M3は `PORTFOLIO_WEB_CHECK=0` と空の `PORTFOLIO_WEB_CHECK_BASE_URL` が8つのデプロイファイルに明示され（`Dockerfile.basic:12-13`、`Dockerfile.engine:48-49`、`Dockerfile:11-12`、`Dockerfile.dnssec:19-20`、さくらのinstall系2件、plist例、unitの注記）、機能はオプトインのまま明示的既定オフになりました。サイドカーは依然としてデプロイされていません。M9は起動時エラーがモード-awareになり、cloud-run時は `PORT`、それ以外は `PORTFOLIO_PORT` と表示します（`poc/bin/portfolio.mjs:339`）。根拠: [DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) Status update 表 M1・M2・M3・M9。

4. **compose はローカルビルドになり、M4／M5（非root・メモリ上限）もツリーで修正済み。ただし効果はイメージ再ビルド後。** `web-check/docker-compose.yml` は `build: .` と `image: securi-web-check:local` でローカルビルドを設定し、ホスト側は `${WEB_CHECK_PORT_BIND:-127.0.0.1:3000}:3000` のループバック既定、`mem_limit: 512m`、`WEB_CHECK_BIND=0.0.0.0`（コンテナ内）、`logging` json-file 10m×3 を持ちます。`web-check/Dockerfile` には `USER node` があります（M4）。[DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) のM4／M5行にある「composeは上流イメージをpullする（`:5`）」という注記は現行composeに対して古くなっています（置き換えてください）。ただし `USER node` の効果は再ビルドしたイメージでのみ有効で、amd64再ビルドは未了です（項目13のSIGILLブロッカー、追跡 W3-208）。M10（composeのコンテナ側ポート固定とサーバー `PORT` 上書きの不整合）は残ります。根拠: `web-check/docker-compose.yml`、`web-check/Dockerfile`、[DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) Status update 表 M4／M5。

5. **さくらのreadiness probeが `/healthz` を引くようになった。** `poc/deploy/sakura/securi-public-ready:4` は `http://127.0.0.1:18789/healthz` を最大20回（1秒間隔）引き、本文が `ok` になったら成功します。`install-public-egress.sh:47` も同じプローブを使い、その後に認証なし `/` が401であることも確認します（`:52`）。[DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) M6行の「`securi-public-ready` は依然として `/report.pdf` の401を引く」という注記は現行ツリーに対して古くなっています（置き換えてください）。

6. **journald上限はドラフトとしてツリーに入った。インストールはされていない。** `poc/deploy/sakura/journald-securi-limits.conf` は `SystemMaxUse=500M`、`SystemKeepFree=1G`、`LogRateLimitIntervalSec=30s`、`LogRateLimitBurst=1000` のdrop-inドラフトで、冒頭に「DRAFT — do not install without approval」と明記されています。背景は [VPS-LIMITS-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-LIMITS-AUDIT.md) のL2（ツリー内にjournald設定が無く既定値がUNKNOWNだった空白）です。インストールは G3（本番変更ゲート）の承認が必要で、承認前の前提確認としてVPSルートファイルシステムの空き（`df -h /`）がファイル内に記録されています。ドラフトの存在であり、適用ではありません。

7. **さくら側コンテナのログ上限（log opts）が入った。** `--log-driver json-file --log-opt max-size=10m --log-opt max-file=3` が `poc/deploy/sakura/install-public-egress.sh:40`、`install-public-replay.sh:32` と `:70`、`inspect-approved-tls.sh:20`、`run-trivy-advisories.sh:13`、`replay-broker.mjs:195` にあります。compose側の `logging`（項目4）と同値10m×3です（追跡 W3-211／W3-222）。根拠: [DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) Status update 表「Log rotation」。

8. **unitの停止タイムアウトが3件とも入った。** `TimeoutStopSec=30s` が `poc/deploy/sakura/securi-egress.service:15`、`securi-public.service:23`、`securi-replay.service:21` にあります（追跡 W3-212／W3-224、検証済みと同表）。`RuntimeMaxSec` を意図的に未設定とする注記と、`MemoryMax` は `docker start --attach` クライアント側にしか効かない（M8の意味論）という注記もunit内に明記されています。M8自体は未解決のままです。根拠: [DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) Status update 表「systemd stop timeouts」。

9. **秘密情報スキャンは候補ゾーンでクリーンだった（REAL-SECRET 0件）。** [SECRET-SCAN.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/SECRET-SCAN.md) の判定は、候補ファイル19,552件で REAL-SECRET=0、TEST-FIXTURE=795、PLACEHOLDER=255、第一者ゾーン55件でもREAL-SECRET=0です。除外ゾーン（`.gitignore` 対象の `poc/out/`）には既知の1件（`poc/out/_a7/osslcheck/key.pem`）が残り、削除は承認 (c) のまま未実施です。「クリーン」は候補ゾーンについての記述として統合してください。

10. **Semgrep 1.189.0 が導入された（venv内。PATHには無い）。** `poc/tools/semgrep-venv/bin/semgrep --version` は `1.189.0` を返します（Python 3.11.14 の専用venv、約330MB、`.gitignore` 対象で同梱されません）。`command -v semgrep` は依然として空で、PATHへ前置しない限りランナーは従来どおり `not-installed` に倒れます（明示パス指定が最優先）。実Labスキャン（evalフィクスチャに対してローカルルール1件で1所見、`status: ok`）と `lab-semgrep-runner.test.mjs` 25/25 の記録が [LAB-BINARIES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/LAB-BINARIES.md) 末尾の追補節にあります。第4ラウンド草案の「バイナリ自体は未導入」はこの形に置き換えます。ただし導入はlab-only・自前ルール限定の条件付き利用であり、エンジンとRegistryルールのライセンス判断は [README-semgrep.md](/Users/m1/Desktop/securi/poc/tools/lab/README-semgrep.md) §2 のとおり未完了のままです。本番SAST利用の承認ではありません。

11. **失効検証のオフラインCRL配線が実装された。ただし固定検証器での統合試験はskip中（W3-273で修正中）。** `poc/src/modes.mjs:20` が `verifyCrlRevocation` を取り込み、`loadOfflineCrlRevocation`（`:606`〜）がmanifestのローカルファイルだけから証明書と保存CRLを検証します（既定検証器は `/usr/local/bin/verify-crl-offline`）。`runTls` は `offlineManifest` が渡され出力エラーが無いときだけこれを呼び、`evaluateTestsslTls` へ `offlineCrl` を渡します（`modes.mjs:665-678`）。判定側は `poc/src/web-tls.mjs:478` 〜でオフライン結果を統合し、失効はtestsslの `not-revoked` より優先して要確認（P1）になり、検証済みの `good` は照会なしでも「失効なし（確認済み）」になります（`poc/test/web-tls.test.mjs:441` 〜の3テスト）。`offlineCrl` を省略・null・undefined のいずれにしても従来判定と同一です（`modes.mjs:665` の分岐と `web-tls.mjs:480` のnull処理で確認。既定オフは維持）。一方、実バイナリ統合試験「統合: 固定検証器バイナリで実際のファイルを検証する」（`poc/test/modes-offline-revocation.test.mjs:227`）は固定検証器が無い環境でskipされ、その逆の試験（`:218`）も対でskipされます。親報告ではskip理由は検証器パスとフィクスチャのAKI／時刻で、W3-273で修正中です（W3-273とAKIの文字列は現行ツリーの文書・テストにまだ記載がないため、統合時に根拠を付してください）。[REVOCATION-WIRING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVOCATION-WIRING.md) の「本番importなし・設計のみ」は古くなっています（置き換えてください）。ライブCA／OCSP取得は従来どおり承認ゲートの外で、オフラインのみです。

12. **正規表現の二次時間（quadratic DoS）の根本原因が特定された。修正は実装中（ソースのみ、生成物は未更新）。** 対象は `maskSecrets`（`poc/src/web-assets.mjs`）と `findPossibleSecrets`（`poc/src/web-js-analysis.mjs`）の秘密代入パターンです。`poc/src/web-assets.mts` の新しい `maskSecretAssignments` は、旧来の `*keyword*` 分割regexがキーワード密集入力で二次時間になることを明記し（同ファイルのコメント、`SECRET_KEYWORD` は `:136`）、トークン走査（上限64文字）とキーワード判定への置換を線形時間として実装しています。ただし生成物の `poc/src/web-assets.mjs:29` は旧 `SECRET_ASSIGNMENT` regexのままで、`build:ts` は未実施です。また `web-js-analysis.mjs:608` の `assignmentRe` はregex形式のままで、修正の適用範囲は未確認です。計測用probe `/tmp/securi-regex-probe.mjs` が用意されています（`token` 10万字、終端なしバッククォート19万字、512KB全'a'等のケース）が、結果の記録はツリー内にまだありません（親報告では根本原因の特定まで完了、修正はin flight）。第4ラウンド時点の [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) §16「word-boundary anchorで二次バックトラッキングを回避（W3-166）」だけではカバーしきれないケースがある、という位置づけで統合してください。本項目は検証済みに昇格させません。

13. **TypeScript移行は46／73で確定した。型チェックはexit 0。** [TYPESCRIPT.md](/Users/m1/Desktop/securi/poc/TYPESCRIPT.md) の実測は `.mts` 46件、`.mts` の無い `.mjs` 27件、論理モジュール73件中46件（約63%）です。第4ラウンド草案の「39–42／73（再集計待ち、W3-194）」はこの確定値に置き換えます。`npx tsc --noEmit -p tsconfig.json` はexit 0で、生成物は46件すべて配置済みと同書に記録されています（`/tmp/securi-quiet-typecheck2.log` も空の成功ログです）。

14. **web系スイートは788/788（W3-166時点、区切り実行）。** 根拠は [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) §16 です（`web-assets.test` 19/19を337msで含む）。これはweb系部分集合の数値であり、全体スイートの数値ではありません（「未解決」のquiet項目参照）。

15. **イメージは rebuild7／staged7（amd64）と bindfix2（arm64）まで進んだ。bindfix2のamd64版はSIGILLで止まっている。** 現行 `docker images` と `inspect` で確認した最新は、`securi-poc-basic:rebuild7-20261213-amd64`（`73b789a6f2d1`、amd64）、`securi-engine:staged7-20261213-amd64`（`7b333973999e`、amd64）、`securi-web-check:bindfix2-20261213` と `:bindfix2-20261213-arm64`（同一ID `42ca3c7b56fa`、`Architecture` はarm64）です。bindfix2のamd64タグは存在しません。親報告ではamd64版はSIGILL（不正命令）でブロックされていますが、ツリー内にその根拠成果物（失敗ログ等）はまだ特定できていません（統合時に添付してください）。スモーク用スクリプト `/tmp/securi-rebuild7-smoke.sh`（`/healthz` を含む）と `/tmp/securi-smoke-engine-staged7.sh` は存在しますが、結果は本草案では引用しません。第4ラウンド草案の「rebuild5／staged5」はこの形に置き換えます。本番イメージは引き続き `securi-portfolio:sakura-display-crawl3` で、本草案の範囲では本番反映の証拠はありません。在庫の経緯は [IMAGE-INVENTORY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/IMAGE-INVENTORY.md)（21:20 JST更新まで。rebuild7／staged7はそれ以降のビルドです）。

## 未解決（UNRESOLVED）

- **quietな全体スイート確認が保留中。** `/tmp/securi-quiet-full.log` の末尾は tests 1572／pass 1571／fail 0／skipped 1で、2回の実行メタ（21:24:55終了、21:28:30終了）はいずれも `FULL_EXIT=0` です（[TYPESCRIPT.md](/Users/m1/Desktop/securi/poc/TYPESCRIPT.md) の「1572件中1571 PASS・0 FAIL・1 SKIP」とも一致します）。ただし実行窓の前後にツリー変更が続いており（`/tmp/securi-quiet-changes.log`、snapshot群 `/tmp/securi-quiet-snapshot-*.txt`）、親報告ではquiet freezeとしての受入は保留中です。第4ラウンドのW3-191（静止再実行）とW3-137（射影2件失敗）はこの1項目に置き換えます。freezeした状態での再実行が揃うまで、クリーンな証拠として扱わないでください。skip 1件は固定検証器の統合試験（項目11）である可能性が高いですが、推定であり確定ではありません。
- **失効検証の統合試験がskip中（W3-273）。** 実装自体は項目11のとおりツリーにありますが、固定検証器バイナリでの実ファイル検証は未確認です。フィクスチャのAKI／時刻の問題を含む修正完了と、skipでない実行結果の添付が必要です。
- **正規表現DoSの修正が未完了。** 項目12のとおり、修正は `.mts` ソースに入った段階で、生成物 `web-assets.mjs` は旧regexのまま、`web-js-analysis` 側の適用は未確認、probe結果の記録もありません。`build:ts` と回帰テスト、probe結果の添付が揃うまで保留です。
- **bindfix2のamd64版がSIGILLでブロックされている。** arm64版（項目15）は存在しますが、本番（さくらVPS）向けのamd64候補にはなっていません。`USER node`（M4）とcomposeのローカルビルドの効果もamd64再ビルドまでは本番候補に反映されません（W3-208）。SIGILLの根拠成果物の添付が必要です。
- **M7の残り、M8、M10が未解決。** IAP版 `Dockerfile` の `EXPOSE` 欠落（項目2）、sidecar／fixture系イメージの `HEALTHCHECK` 欠落（項目1）、unitの `MemoryMax` がコンテナを縛らない意味論（M8、unit内に注記あり）、composeのコンテナ側ポート固定とサーバー `PORT` 上書きの不整合（M10）は従来どおりです。根拠: [DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) M7・M8・M10。
- **第4ラウンドから据え置き（本ラウンドで新規証拠なし。統合時に再確認してください）。** PDFフォント埋め込みはライセンス判断待ち（[PDF-CHECK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/PDF-CHECK.md) §6、承認 (l)）、競合との同等性は未証明（[PARITY-PROTOCOL.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/PARITY-PROTOCOL.md) 付録C.4、ゲート (g)）、testssl 121件の成果物パスは未特定、同意の424ゲートの根拠箇所（ファイル・行）は未特定です。

## 承認ポインタ（OPEN approvals）

- 承認は全て保留中のままです。最新の確認先は [APPROVALS-PENDING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVALS-PENDING.md)（(a)〜(l) の12項目）と [DEPLOY-GATES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-GATES.md) ゲート (a)〜(h) です。本草案の差分（`HEALTHCHECK`、M1〜M3・M9の修正、journaldドラフト、Semgrep導入、失効配線）は1件も承認を意味しません。
- 特に次の3件は、それぞれ別の判断が必要です。journaldドラフトのインストール（項目6）は (b)／G3の本番変更承認に含まれません。Semgrepの本番利用（項目10）はエンジンとRegistryルールのライセンス判断が別途必要で、(a)〜(l)のいずれの承認でも代替されません。bindfix2（項目15）の本番反映は (b) の候補確定とamd64再ビルドが前提になります。

## 第4ラウンドからの置き換え（統合時の注意）

- 「デプロイの不整合 M1–M10 が未解決」は、M1・M2・M3・M9とM4／M5のツリー修正、M6の大部分（IAP版とsidecar系を除く）、M7の部分解消（basic／engineとweb-check）に置き換えます。M8とM10は未解決として残します。[DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) Status update 表の「composeは上流イメージをpullする」「`securi-public-ready` は依然 `/report.pdf` を引く」という2注記は現行ツリーに対して古いため、統合時に合わせて直してください。
- 「失効検証は休止中のまま（設計のみ完了）」は、オフラインCRL配線の実装完了（統合試験skip中、W3-273）に置き換えます。[REVOCATION-WIRING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVOCATION-WIRING.md) の「本番importなし」は置き換えてください。
- Semgrepの「バイナリは未導入」は「1.189.0をvenvに導入済み（PATH外、lab-only、ライセンス判断は未完了）」に置き換えます。
- TypeScriptの「39–42／73（再集計待ち）」は「46／73（確定、型チェックexit 0）」に置き換えます。
- 「全体スイートの静止再実行（W3-191）未実施」と「射影2件失敗（W3-137）」は、「exit 0の実行記録はあるがquiet freeze受入が保留中」の1項目に置き換えます。
- 「イメージはrebuild5／staged5」は「rebuild7／staged7（amd64）、bindfix2（arm64のみ、amd64はSIGILLブロッカー）」に置き換えます。本番未反映は維持します。
- 新規に、秘密情報スキャンクリーンの判定（候補ゾーン、REAL-SECRET 0件）を追加します。除外ゾーンの既知鍵1件は承認 (c) のままです。

## 統合前チェックリスト

証拠が揃った項目は閉じ、残りは保留として正直に残します。

- [ ] quiet freeze状態での全体スイート再実行を実施し、結果（1572件系列の確定値とskip内訳）を添付する。現行のexit 0記録は `/tmp` ログであり、凍結受入までは保留です。
- [ ] W3-273の修正（検証器パス、フィクスチャのAKI／時刻）を完了し、固定検証器での統合試験がskipなしで通った実行結果を添付する。
- [ ] 正規表現DoS修正について、`build:ts` 後の生成物と回帰テスト、`web-js-analysis` 側の適用有無、probe（`/tmp/securi-regex-probe.mjs`）結果を添付する。
- [ ] bindfix2 amd64版のSIGILLブロッカーについて、失敗ログ等の根拠成果物を特定して添付する。
- [ ] IAP版 `Dockerfile` の `EXPOSE` を追加するか、追加しない判断を記録する。sidecar／fixture系イメージの `HEALTHCHECK` 要否も合わせて判断してください。
- [ ] journaldドラフトは未インストールのまま維持し、インストールする場合は (b)／G3の承認と `df -h /` の前提確認を別途取得する。
- [ ] （据え置き）testssl 121件の成果物パス、同意424ゲートの根拠箇所を特定して添付する。
