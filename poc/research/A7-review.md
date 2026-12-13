# A7 レビュー報告：診断ツールの安全性・例外処理・テスト・性能

- 作成日：2026-12-12　担当：A7　対象：securi/poc（作業ツリー）
- 状態：コミット・push・デプロイはしていない。securi/ は親リポジトリで git 除外。
- 凡例：重大度は 高（結果の誤り、または安全境界の破れ）、中（誤検出・取りこぼし・運用の詰まり）、低（保守性・軽微）、情報。

## 0. 作業の範囲と遵守事項

- 対象（Juice Shop の 127.0.0.1:3000、aigent-ace.com）へは接続していない。テストは 127.0.0.1 のポート 0 のテスト用サーバーと、予約済みの .invalid 名だけを使った。
- detail・simple・tls・internal のモードは実行していない。ZAP・Wapiti・Nuclei・Nikto・Chrome（PDF）・testssl・Trivy も実行していない（外部へ通信しうるため）。
- 既存の成果物（securi/results/2026-12-12/、out/ の既存の実行結果）は変更・削除していない。計測と検査の出力は out/_a7/ に限った。
- 所有外のファイル（bin/diagnose.mjs、src/modes.mjs、src/evaluate.mjs、src/render.mjs、src/normalize/*）は読むだけ。改善案は §8 に修正前後の差分として書いた。
- 読み取った版：bin/diagnose.mjs と src/modes.mjs は 2026-12-12 18:15 の版（作業中に main が更新している。行番号はこの版）。

## 1. 要点

1. 所有する 3 モジュール（src/policy.mjs、src/probe.mjs、src/exec.mjs）の安全性と例外処理を修正した。修正前の挙動はテストで再現し（50 件中 17 件が失敗）、修正後は 54 件すべて合格。
2. 主な修正：認証情報付き URL の受理、自社の非既定ポートの受理、別ホストへの転送、親の終了後も子が残る問題、タイムアウト時の停止漏れ、lsof の失敗を「通信なし」と誤認する問題、fetchScripts の 1 件の転送による全体の中止。
3. テスト：変更した 3 ファイル（policy 21、probe 14、exec 19、計 54 件）はすべて合格。npm test 全体は 227 件中 226 件合格、失敗 0 件、todo 1 件（A3 待ち）。報告の作成中、既存の失敗（test/normalize-zap-nikto.test.mjs:95、A7 の対象外）は他の担当の変更で合格になっていた（A7 は触れていない）。
4. 既存の出力と設定から見つかった、main が直すべき問題（詳細は §6・§8）：
   - 高：detail の ZAP が起動に失敗（計画の YAML エラー、終了コード 1）したのに、検出 0 件・成功として記録されている（modes.mjs:265-266）。計画テンプレートは現在、構文が正しい（PyYAML で確認）。ZAP の再実行は未確認。
   - 高：Nikto の既定設定は外部（telemetry.hack.llc）へ更新確認を送る。17:38:03 のバックグラウンドの Wapiti・Nikto 実行（out/_samples/bg-wapiti-nikto.log の時刻と一致）でキャッシュが更新されており、外部への更新確認が成功したと判断した。現行の modes.mjs:275 は -nocheck で解消済み。README の例は未修正。
   - 中：PDF 工程（Chrome）の通信が egress.json に記録されない（diagnose.mjs:182・185）。
5. 性能：正規化と描画は、いずれも 1 ミリ秒前後。プロセス全体では Node の起動（約 40 ms）が支配的。採取 1 回（ps と lsof）は約 46 ms（§9）。
6. 契約の変更（main が実行前に把握すること）：
   - fetchPage は、www と apex の間の転送も拒否する（旧版のコメントは「許可の範囲の中の転送」を追うとしていた）。README §2 は www を simple の対象に挙げている。www が apex へ転送するサイトなら、`--target https://www.aigent-ace.com/` は中止する。対象へ接続せずには確かめられない。現行の aigent-ace.com は転送しない（request-log で確認）。採否は main が決める。
   - probeCert と probeDns の既定の allowKinds は ['own']。
   - DKIM セレクタの形式が不正なら、問い合わせの前に例外にする（旧版は問い合わせていた）。
   - runTool は timeoutMs（正の数）を必須とする。未指定は例外（旧版は即時に停止させた）。
   - 子プロセスは独自のプロセスグループで起動する。端末の Ctrl-C は子へ届かなくなる。SIGINT の処理を持たない親では子が残る（実測：§7）。diagnose.mjs の SIGINT・SIGTERM の処理（process.exit）では止まる。
   - fetchScripts は、転送（302）を例外にせず、その URL を飛ばして続行する（旧版は 1 件の転送で全体が止まった）。
   - runTool の結果に forced・sampling・killError・streamError が加わる。modes.mjs は既存の項目（exitCode、timedOut、egress、durationMs）だけを使うため、影響はない。

## 2. 変更したファイル

| ファイル | 種別 | 内容 |
|---|---|---|
| src/policy.mjs | 修正 | 認証情報（ユーザー名・パスワード）付き URL を拒否。自社は既定ポート（80・443）だけを扱う。redactUrl を追加（表示と例外の文言から認証情報を除く）。見込み文の検査を NFKC 正規化と空白類の除去の後に行い、KEV の言及を検出する。 |
| src/probe.mjs | 修正 | 転送は、最初と同じホスト（ポートを含む）の中だけ追う。readLimited は truncated を返す。fetchScripts は URL ごとの失敗を通信ログに残して続行（転送は追わない）。probeCert は検証範囲のガードとポート指定を持ち、IP アドレスでは servername を付けない。probeDns は問い合わせの前に範囲と DKIM セレクタの形式を検査する。証明書の検証は外していない。 |
| src/exec.mjs | 修正（大きい） | 子を独自のプロセスグループで起動する（detached）。タイムアウトは、グループ全体へ SIGTERM、猶予（既定 5 秒）の後に SIGKILL、さらに 2 秒で閉じなければ forced: true で返す。親の exit で全グループを同期的に SIGKILL する。採取の失敗を数える（sampling）。lsof の「該当なし」と「失敗」を区別する。parseEstablished はヘッダに依存しない。isLoopback は IPv4 射影を内側とみなす。timeoutMs を検証する。出力ストリームのエラーで落ちず、streamError に残す。 |
| test/policy.test.mjs | 更新 | 既存 11 件を維持し、10 件を追加（計 21）。 |
| test/exec.test.mjs | 更新 | 既存 3 件を維持し、16 件を追加（計 19）。 |
| test/probe.test.mjs | 新規 | 14 件。 |
| research/A7-review.md | 新規 | 本報告。 |
| out/_a7/ | 作成 | 計測スクリプト（bench.mjs、summarize-bench.mjs）と結果（bench-summary.tsv、bench-runs/）、検査の出力（*-run.txt）、ZAP 計画の構文検査（zap-plan-check.*）、テストの一時ファイル（test-tmp は各テストが後始末）。 |

## 3. 修正の内容と根拠

### 3.1 対象の制限（policy.mjs）

- 旧版は `https://user:secret@aigent-ace.com/` を own と判定した（RED で確認）。新版は refused で、理由は「認証情報を含む URL は扱いません」。結果オブジェクトにも値を残さない（テストで確認）。
- 旧版は `https://aigent-ace.com:8443/` を own と判定した。probeCert は 443 固定のため、指定と実際の接続先がずれる。新版は refused（自社は既定ポートのみ）。`https://aigent-ace.com:80/` も同じく拒否。
- 旧版で正しく判定されていたもの（テストで固定）：大文字の自社名は own（`AIGENT-ACE.COM`）、末尾ドット（`aigent-ace.com.`、`localhost.`）は refused、`[::1]` と `[::ffff:127.0.0.1]` は refused、キリル文字の偽装（xn--igent-ace-zyh.com）は refused。
- 見込み文の検査は、旧版では全角（ＣＶＳＳ）・空白（危 険）・ゼロ幅文字（危＋U+200B＋険）で回避でき、KEV は検査していなかった（RED）。新版は、正規化した文字列と、空白類を除いた文字列の両方で検査する。

### 3.2 通信（probe.mjs）

- fetchPage は旧版で、同じ 127.0.0.1 の別名（localhost）への 302 を追った（RED で、要求が出ていることを確認）。新版は、ホスト名とポートが同じ転送だけを追う。違えば要求の前に拒否する。
- fetchPage の本文上限：旧版は上限で打ち切ったかを返さなかった（RED）。新版は truncated を返す。上限 +1 バイトまでしか読まない。
- 本文の読み取り中のタイムアウトは、旧版でも効いていた（ゆっくり流す応答のテストは旧版でも合格）。既存の挙動として固定した。
- fetchScripts：旧版は、1 件の転送（302）で `unexpected redirect` の例外となり、残りの URL の取得と、既に保存した結果の返却が止まった（RED で確認）。新版は、転送・404・通信の失敗を通信ログに 1 件ずつ残して続行する。範囲外の URL は従来どおり要求の前に例外で止める（方針違反は黙って飛ばさない）。
- probeCert：旧版には範囲のガードがなかった。IP アドレスのホストでは、servername の設定で例外（ERR_INVALID_ARG_VALUE）になった（RED で確認）。新版はガードを入れ、IP では servername を付けず、ポートを指定できる（テスト用）。
- probeDns：範囲のガードと DKIM セレクタの形式検査を、問い合わせの前に行う（テストは、問い合わせが出ない入力で確認）。

### 3.3 子プロセス（exec.mjs）

旧版の挙動（RED または コード読解）と、新版の対応：

| 状況 | 旧版 | 新版 | 確認 |
|---|---|---|---|
| 親（sh）が生きている間の孫 | タイムアウトで停止できた | 同じ（グループ全体へ送る） | tree テスト：旧版でも合格 |
| 親が先に終了し、孫が出力を握る | runTool が返らない（テストは 15 秒で打ち切り）。停止の探索が親の PID から木をたどるため、親の終了後の孫を見つけられなかった | グループ全体へ送るので孫を止め、807 ms で返る | RED → GREEN |
| Node の親が終了する | 子（sleep）が残った | exit フックで同期的に SIGKILL。856 ms で子が止まる | RED → GREEN |
| 子が SIGTERM を無視する | SIGKILL へ進まない（コード読解） | 猶予（graceMs、既定 5 秒）の後に SIGKILL。620 ms（テストは graceMs 300 ms で確認） | 修正後に追加（RED の記録なし） |
| グループの外へ出た子（setsid）が出力を握る | 返らない（コード読解） | SIGKILL の後、2 秒で出力を閉じて forced: true で返る（2.6 s） | 修正後に追加（RED の記録なし） |
| kill の途中で ESRCH | 残りを送らない（コード読解） | 1 件ごとに握りつぶして続行。ps が使えない時は killError に残す | コード読解（テストは未作成） |
| timeoutMs 未指定 | 即時に停止させた | 起動前に TypeError | RED → GREEN |
| 出力ファイルを開けない | 'error' が未処理で落ちうる（コード読解） | streamError に記録して続行 | コード読解（テストは未作成） |

- 新版の停止は、グループ全体への信号（SIGTERM → 猶予 → SIGKILL）と、ps で見つけた PID への個別の信号を併用する。グループは、親より先に終了した孤児をまとめて含むため。
- 親が生きている間は木の探索を使い、親が終わった後はグループのメンバーだけを対象にする（終了した PID の再利用を避けるため）。
- 出力は、ストリームの 'finish' を待ってから返す。旧版はファイルの書き込み完了を待たずに返していた（コード読解）。
- Promise の二重解決（依頼の項目）：
  - 旧 runTool（コード読解）：'error' と 'close' の両方が、resolve・reject を呼びうる。Promise は一度しか解決されないので、結果への影響はない（テスト：存在しないコマンドは、旧版でも ENOENT で reject して合格）。ただし 'error' の経路では、出力ストリームを閉じていなかった（ファイルのハンドルが残る）。
  - 旧 probeCert（コード読解）：finish が done で一度だけ解決する。影響なし。
  - 新 runTool（コード読解）：wrapUp が state.wrapping で一度だけ実行され、'error' の経路も出力を閉じてから reject する。テストは、存在しないコマンド、タイムアウト、強制終了の各経路で合格（証拠は間接的）。

### 3.4 採取（egress）の失敗と限界

- lsof の終了コードは、該当なし（標準エラー 0 バイト）も、誤り（標準エラーあり。例：不正なオプションで 505 バイト）も、どちらも 1 だった（実測）。旧版は両方を「通信なし」（空）として扱っていた（RED で確認）。新版は標準エラーの有無で区別し、失敗は sampling.failed と lastError に残す。
- 採取の標本の限界（報告書の表示にも書くべき）：1 秒間隔、最初の標本は 1 秒後、TCP の ESTABLISHED だけ（UDP と DNS は見えない）、短い接続は取り逃がす。よって egress の 0 件は「観測されなかった」であり、「通信しなかった」の証拠ではない。AC1 の証拠としては弱い。
- ZAP の結果が egress 空だったのは、ZAP が計画の読込で失敗し、通信する前に終了したため（§6 D-01）。空の値は、通信がなかったことを意味しない。

### 3.5 解析（parseEstablished・isLoopback）

- 旧版の parseEstablished は、1 行目をヘッダと決め打ちしていた。ヘッダのない出力では先頭の接続行が落ちた（RED）。新版はヘッダに依存せず、ESTABLISHED の接続行だけを読む。
- isLoopback：旧版は IPv4 射影（`[::ffff:127.0.0.1]:3000`）を外と判定した（RED）。新版は内とみなす。`1270.0.0.1` は、旧版も新版も外。

### 3.6 決定事項（main の判断が必要なもの）

- (a) 検証環境（lab）のポートは限定しない。安全境界は、ホストが 127.0.0.1（または localhost）であること。テスト用サーバーがポート 0 のため。Juice Shop の既定 3000 だけに限るなら、policy に LAB_PORTS を足し、テストの前提（ポート 0）を変える。
- (b) 自社内の別名（apex と www）の転送は拒否する（「別のホスト」の要求どおり）。現行サイトは転送しない（request-log：http://aigent-ace.com/ は 301 で https://aigent-ace.com/ へ、同じホスト）。apex と www の転送を許すなら、許可するホストの組を明示する設計にする。
- (c) 証明書の検証は外さない。期限日を読むために rejectUnauthorized: false とする案は、検証を外すため採らなかった（セキュリティ上の懸念。作業中のフック警告と同じ理由）。期限切れや信頼されない証明書は、validTo が null で、error に理由（例：CERT_HAS_EXPIRED、DEPTH_ZERO_SELF_SIGNED_CERT）が入る。evaluate.mjs は error を D 判定にする（既存の挙動）。
- (d) detached の子プロセス：ターミナルの Ctrl-C は子へ届かなくなる。diagnose.mjs の SIGINT・SIGTERM の処理は process.exit を呼ぶので、exec の exit フックが子を止める（単体テストで exit の経路を確認。CLI 全体での実機確認は未実施）。親が SIGKILL で終わると、子は残る（残存リスク、§7）。実測では、SIGINT の処理を持たない親も子を残した（§7）。diagnose.mjs の処理がある限り CLI では止まるが、runTool を直接使う呼び出し元は止まらない。

## 4. テスト

### 4.1 結果の要約

| ファイル | 件数 | 修正前（RED） | 修正後 |
|---|---|---|---|
| test/policy.test.mjs | 21 | 16 合格、5 失敗 | 21 合格 |
| test/probe.test.mjs | 14 | 7 合格、5 失敗（RED 時点の 12 件中） | 14 合格 |
| test/exec.test.mjs | 19 | 10 合格、7 失敗（RED 時点の 17 件中） | 19 合格 |
| 合計 | 54 | 50 件中 33 合格、17 失敗 | 54 合格 |

- RED の時点では 50 件（修正後に、probeDns の 2 件、SIGKILL と forced の 2 件を追加した）。
- 修正前に合格していた 33 件は、既存の挙動の固定と境界の固定（通常取得、同一ホスト転送、転送の上限、範囲外の転送の拒否、本文読み取り中のタイムアウト、probeHttpRedirect、fetchScripts の範囲外の拒否、parse の基本、exit コード、欠落コマンド、sleep のタイムアウト、孫の停止、lsof 出力の基本、descendantPids、大文字の自社名、末尾ドット、IPv6、IDN、ポート（lab）、CRLF と IPv6 の parse、ESTABLISHED 以外の除外、遠端のない行など）。

### 4.2 修正前に失敗した 17 件（RED）

- policy（5）：認証情報付き URL、自社の既定ポート、redactUrl（関数なし）、見込み文の回避（空白・ゼロ幅・全角）、KEV の言及。
- probe（5）：別ホスト名への転送、本文上限の truncated、fetchScripts の転送後の続行、probeCert のガード、probeCert の検証（IP の servername 例外）。
- exec（7）：ヘッダのない出力、IPv4 射影の loopback、lsof の失敗、timeoutMs 未指定、親が先に終了して孫が出力を握る（15 秒で打ち切り）、Node の親の終了後の子、採取の失敗の計数。

### 4.3 期待値の変更（透明性のため）

- 「信頼されない証明書の期限を読む」テストは、当初 rejectUnauthorized: false を前提に期限日を期待していた。検証を外さない方針（§3.6 c）に変えたため、期待を「期限日は null、理由に SELF_SIGNED を含む」に書き換えた。RED の失敗理由は servername の例外で、期待値の変更とは別の問題。期待値を弱めて合格させたのではなく、正しい挙動（検証に失敗した証明書は期限日を確認済みとして返さない）に合わせた。

### 4.4 テストの安全策

- テスト用サーバーは 127.0.0.1 のポート 0、接続は closeAllConnections で閉じる。第三者の名前は .invalid のみ（予約済み）。
- 転送の要求は、範囲外の URL では出ないことを、サーバー側の記録（hits）で確認している。
- 子プロセス（sleep など）は t.after で止める。待ちはすべて timeout 付き。一時ファイルは out/_a7/test-tmp（各テストが後始末）。
- 安定性：3 ファイルの実行を 3 回（最初の GREEN、安定性の確認 2 回）、追加 4 件を含む最終の 3 ファイル（54 件、out/_a7/final-three-files.txt）、全体の npm test（out/_a7/final-suite-run-2.txt）で、いずれも合格。

### 4.5 テストの限界

- 実際のツール（ZAP・Wapiti・Nuclei・Nikto）と CLI は対象外（対象への接続を避けるため）。
- TLS テストは、ローカルの openssl で生成した捨て証明書を使う（openssl が無い環境では skip）。
- タイムアウトと sleep に依存するテストは、負荷の高い環境で不安定になりうる（余裕は持たせた）。

## 5. 実行したコマンドと結果

| コマンド（securi/poc で実行） | 目的 | 結果 |
|---|---|---|
| node --test test/*.test.mjs（修正前） | 基準 | 既存の 1 件が失敗（normalize-zap-nikto.test.mjs:95）。他は合格（out/_a7/baseline-test.txt） |
| node --test test/policy.test.mjs test/probe.test.mjs test/exec.test.mjs（RED） | 新テストの失敗確認 | 50 件中 17 件失敗（out/_a7/red-run.txt） |
| 同（GREEN） | 修正後 | 50 件合格（out/_a7/green-run.txt）。安定性の確認 2 回も 50 件合格（stability-run-1.txt、stability-run-2.txt） |
| node --test --test-name-pattern=... test/exec.test.mjs | 追加の 2 件（SIGKILL、forced） | 2 件合格（out/_a7/escalation-run.txt） |
| node --test test/probe.test.mjs | probeDns の 2 件を追加 | 14 件合格（out/_a7/probe-dns-run.txt） |
| node --test test/policy.test.mjs test/probe.test.mjs test/exec.test.mjs（最終） | 変更した 3 ファイルの最終確認 | 54 件合格（out/_a7/final-three-files.txt） |
| npm test（最終） | 全体 | 227 件：226 合格、0 失敗、1 todo（A3 待ち）、終了コード 0（out/_a7/final-suite-run-2.txt）。途中の run（217 件、out/_a7/final-suite-run.txt）では既存の失敗 1 件（normalize-zap-nikto.test.mjs:95）があったが、最終には解消していた |
| node out/_a7/zap-plan-check.mjs と python3 の yaml.safe_load | 現行テンプレートから作る ZAP 計画の構文 | 構文は合格（トップレベルは env と jobs）。ZAP 自体は実行していない |
| grep と stat（読み取り） | 版、設定、キャッシュの時刻 | 本文の各所で引用 |
| /usr/bin/time -l node out/_a7/bench.mjs &lt;step&gt; ×3、node -e '' ×3 | 処理時間とメモリ（工程ごと） | §9（out/_a7/bench-runs/、bench-summary.tsv） |
| node out/_a7/bench.mjs &lt;step&gt; 30 | 定常の中央値 | §9 |
| /usr/bin/openssl req … | 捨ての自己署名証明書（TLS テスト用） | 生成は成功（out/_a7/osslcheck/。§6 I-03 で削除を依頼） |

- 実行していない（対象への接続を避けたため）：detail・simple・tls・internal の各モード、ZAP・Wapiti・Nuclei・Nikto の本実行、Chrome の PDF 生成、testssl、Trivy。

## 6. 見つけた問題（重大度つき）

| ID | 重大度 | 場所 | 内容（根拠） | 状態 |
|---|---|---|---|---|
| D-01 | 高 | src/modes.mjs:265-266（zap） | 旧 detail の ZAP は、計画の YAML エラーで終了コード 1、報告書なし。それでも検出 0 件・成功として記録された（timings.json の zap の exitCode は 1、zap.stderr に YAML エラー）。run の合計は成功表示。計画テンプレートは現在、テンプレート（plan-lab.template.yaml:14）が単一引用符で正しく、生成した計画は PyYAML で構文 OK。ZAP の再実行は未確認。 | 報告（§8.1）。ZAP の再実行は未確認 |
| D-02 | 高 | src/modes.mjs:275（nikto）、tools/nikto/program/plugins/nikto_core.plugin:3732-3760、nikto.conf.default:36 | Nikto の既定は、起動時に VERSION_API（既定 https://telemetry.hack.llc/products.json）へ更新確認を送る（-nocheck を付けたときだけ止まる。6 時間の成功キャッシュ）。17:38:03 のバックグラウンドの Wapiti・Nikto 実行で、キャッシュ .last_update_check が書かれ（checked_at=1797064683、remote_version=2.6.1）、外部への更新確認が成功したことを示す（bg-wapiti-nikto.log の最終更新と同じ秒）。旧 detail の本実行（17:53〜17:58）はキャッシュの有効期間内のため、要求は出なかったと推定（未確認）。現行は -nocheck で解消（modes.mjs:275）。README §8 の例は -nocheck がなく、未修正。 | 現行コードは解消。README と、旧サンプルの記録は要修正（§8.6） |
| E-01 | 高 | src/exec.mjs（旧）timeout | 親の終了後に孫がパイプを握ると runTool が返らない（RED：15 秒超）。SIGTERM だけで SIGKILL へ進まない（コード読解）。 | 修正済み（テスト：孫、孤児、SIGKILL、forced） |
| E-02 | 高 | src/exec.mjs（旧）runTool | timeoutMs 未指定で即時に停止させた（RED）。 | 修正済み |
| E-03 | 高 | src/exec.mjs（旧）sampleEstablished | lsof の失敗（終了コード 1、標準エラーあり）を「通信なし」として返した（RED）。egress の 0 件が採取の失敗を隠す。 | 修正済み（採取の失敗を数える） |
| E-04 | 高 | src/exec.mjs（旧）runTool | Node の親が終了すると子が残る（RED）。 | 修正済み（exit フック） |
| D-03 | 中 | bin/diagnose.mjs:182・185 | PDF 工程（Chrome）の通信は egress.json に入らない（書き出しが toPdf の前）。 | 報告（§8.2） |
| D-04 | 中 | bin/diagnose.mjs:63-76（assertLoopbackOnly） | 待ち受けの中身（Juice Shop か）を確かめない。任意のローカルの待ち受けが通る。空の出力は拒否する（fail closed）。権限不足で他ユーザーの待ち受けが見えない場合も、空の出力として拒否される（開く経路ではない。コード読解）。 | 報告（§8.3） |
| D-05 | 中 | bin/diagnose.mjs:191-225（withTargetLock） | 異常終了（SIGKILL など）で古いロックが残ると、無期限に待つ。PID の検査と上限がない。 | 報告（§8.4） |
| D-06 | 中 | bin/diagnose.mjs:212-219（SIGINT・SIGTERM） | 子は exit フックで止まる（process.exit 経由）。SIGKILL では止まらない。 | 部分的に緩和（単体テスト）。CLI の実機は未確認 |
| D-07 | 中 | bin/diagnose.mjs:78-86（assertRepoPath） | `..` で始まる名前（例：..foo）を securi 配下と判定しない（rel.startsWith('..')）。シンボリックリンクを解決しない。`/` を受理する（全体のスキャンになる）。 | 報告（§8.7） |
| D-08 | 中 | src/probe.mjs（lookup）→ src/evaluate.mjs | DNS の一時的な失敗（ETIMEOUT など）を「記録なし」（空配列）として返す。評価は「未設定」と判定しうる（偽陽性）。 | 報告（§8.5）。evaluate 側の変更が必要 |
| D-09 | 中 | README.md §8、src/modes.mjs:203・226・275 | 設定の不一致：Wapiti（README 120・90・30、コード 300・240・40）、Nuclei（README は tech,misconfig、コードは misconfig,tech,cve,xss,sqli）、Nikto（README 2349b・120s、コード 49b・-nocheck・300s）、Node（README v26.7.0、実行環境 v26.9.0）。AC3 の記録が README と一致しない。 | 報告（§8.6） |
| D-10 | 中 | src/render.mjs:119-123（egress 表） | 「外部宛て」の判定は標本に基づくが、0 件を「通信なし」と読める。 | 報告（§8.8） |
| D-11 | 中 | out/detail-127.0.0.1_3000_-20261212-175333/ | 既存の報告書は旧版のコードで生成された。同じ生データから現行の normalize は 35 件（統合後）を出す。既存の findings.json は 28 件。報告書の再生成が必要。 | 報告 |
| P-01 | 中 | src/policy.mjs（旧）、src/probe.mjs（旧）fetchPage | 認証情報付き URL の受理、非既定ポートの受理、見込み文の回避、別名への転送（RED）。 | 修正済み |
| P-02 | 中 | src/probe.mjs（旧）fetchScripts | 1 件の転送で全体が中止し、結果も失う（RED）。 | 修正済み |
| P-03 | 中 | src/probe.mjs（旧）probeCert | 範囲のガードがなく、IP で例外（RED）。 | 修正済み |
| P-04 | 低 | src/probe.mjs（旧）probeDns | 範囲のガードとセレクタの形式検査がない。 | 修正済み |
| X-01 | 低 | src/exec.mjs（旧）parseEstablished・isLoopback | ヘッダを決め打ち（先頭行を落とす）。IPv4 射影を外と判定（RED）。 | 修正済み |
| X-02 | 低 | src/exec.mjs（旧）createWriteStream | 出力ファイルの 'error' を処理しない（コード読解：プロセスが落ちうる）。 | 修正済み（streamError） |
| L-01 | 低 | src/modes.mjs:206・229、src/probe.mjs:9（USER_AGENT） | User-Agent に会社名（aigent-ace）。外部への取得で会社名を含めない、というグローバル規則の趣旨に反しうる。ただし送信先は自社サイトで、ドメインは既に含まれる。 | 報告（中立な名前を推奨。main の判断） |
| L-02 | 低 | src/modes.mjs:174-186（runDetailLab） | 未知のツール名は、先のツールを実行した後に検出する。 | 報告（§8.6 の差分） |
| L-03 | 低 | bin/diagnose.mjs:22-30・136・149・169、src/modes.mjs:159・213・236・266・283 | 版の文字列を複数箇所に手書き。実際のバイナリの版は確認していない（AC6 の記録が正確かどうか不明）。 | 報告（§10） |
| L-04 | 低 | src/exec.mjs（runTool の env） | 子は親の環境変数を全て受け取る（秘密を含みうる）。 | 報告（許可リスト案） |
| L-05 | 低 | src/probe.mjs（fetchPage） | https から http への同一ホスト転送を許す（読み取りのみ。影響は小さい）。 | 報告 |
| L-06 | 低 | src/html.mjs | 正規表現の走査で、modulepreload や動的 import を取り逃がす。同一オリジン JS の件数は下限。 | 報告 |
| L-07 | 低 | src/exec.mjs（正常終了後） | 正常終了の後に残る孤児（パイプを握らないもの）は止めない。 | 報告 |
| L-08 | 低 | src/modes.mjs:97-123（Retire.js） | Retire.js の DB を取得時に検証しない（固定もしない）。cachedir はリポジトリ内（securi/poc/cache）。 | 報告 |
| L-09 | 低 | src/evaluate.mjs:192-201 | 期限切れは「検証に失敗: CERT_HAS_EXPIRED」と表示される。「期限切れ」と書く方が分かりやすい。 | 報告 |
| L-10 | 低 | src/policy.mjs（GRADE_TOKEN） | 「B2B」などが等級の記号として検出される（偽陽性）。見込み文の表現に注意。 | 報告 |
| L-11 | 低 | bin/diagnose.mjs:185-186 | PDF 工程の終了コードを見ない（表示するだけ）。run の成否に入らない。 | 報告 |
| I-01 | 情報 | test/normalize-zap-nikto.test.mjs:95 | 作業中は既存の失敗 1 件（期待する順序の違い）。A7 の対象外。最終の npm test では合格（他の担当の変更による）。 | 解消（確認済み） |
| I-02 | 情報 | test/normalize-common.test.mjs:300 | todo（A3 の修正待ち）。 | 報告 |
| I-03 | 情報 | out/_a7/osslcheck/ | テストの捨て証明書の鍵（自己署名、127.0.0.1、有効 2 日）を含む。削除を試みたが、権限の判定で拒否されたため残っている。main が削除すること。 | 未了 |
| I-04 | 情報 | 環境 | Node は v26.9.0（README §3 は v26.7.0 で確認）。Juice Shop の sqlite の再ビルドの前提（README §3）を再確認すること。 | 報告 |

## 7. 未修正の課題と優先度（main 向け）

- P1（すぐ）：
  1. D-01：ZAP の失敗を成功にしない（§8.1）。ZAP を再実行し、終了コードと報告書の両方を確かめる。
  2. D-02：README の Nikto の例に -nocheck を入れる（コードは対応済み）。17:38:03 の旧バックグラウンド実行の外部通信を、報告書の注記として残す。
  3. D-03：PDF 工程の通信を egress に記録する（§8.2）。
- P2（次）：
  4. D-04、D-05、D-07：assertLoopbackOnly の同一性の確認（§8.3）、ロックの古い持ち主の解放（§8.4）、assertRepoPath（§8.7）。
  5. D-08：DNS の一時的な失敗を「未確認」として扱う（§8.5。evaluate と連動）。
  6. D-09：README と code を揃える（§8.6。AC3 の記録に直結）。
  7. D-10：egress の表示文言（標本の限界、§8.8）。
- P3（整理）：
  8. L-01（UA）、L-02（ツール名の検証）、L-03（版の単一管理）、L-04（環境変数の許可リスト）、§10 の modes.mjs の分割。
  9. §11 の未確認事項の検証（ZAP の実行、PDF の通信、CLI の SIGINT）。

- 残存リスク（修正の限界）：
  - 親（Node）が SIGKILL で終わると、exit フックは動かず、子（プロセスグループ）は残る。
  - SIGINT の実測（out/_a7/sigint-check.mjs。sleep 30 を runTool で起動し、親に SIGINT を送る）：
    - SIGINT の処理を持たない親（既定の動作で終了）：親は signal SIGINT で終わり、子の sleep は生きたまま残った（sleepAliveAfterSigint: true。実行後、残りは止めた）。Node は既定の動作による終了では 'exit' を発火しないため、exit フックが動かないことによる。
    - process.exit を呼ぶ SIGINT の処理を持つ親（diagnose.mjs と同じ形）：終了コード 130 で終わり、子は止まった（sleepAliveAfterSigint: false）。
    - 旧版（子をグループに分けない）は、端末の SIGINT が子にも届いていた。したがって、SIGINT の処理を持たない呼び出し元（bench.mjs や個別のスクリプト、将来の利用者）では、Ctrl-C で子が残るという回帰が新たに生じた。CLI は影響を受けない。対策案：exec.mjs で SIGINT・SIGTERM の処理を入れ、グループを止めてから既定の終了を行う。main が採否を決める（本作業では未実施）。
  - グループから出た子は forced の経路で返るが、子自体は止まらない。

## 8. メインへの依頼（改善案の差分、修正前後）

差分は 2026-12-12 18:15 時点の版に対するもの。main の作業で行番号がずれている場合は、該当部分を読み直すこと。

### 8.1 src/modes.mjs：runLabTool の zap 分岐（D-01）

修正前（265〜266 行付近）：

```js
    const report = await readJsonOrNull(join(reportDir, 'zap-report.json'));
    return { run, findings: report ? normalizeZap(report, { mode: 'detail', version: 'zap 2.17.1', target }) : [] };
```

修正後：

```js
    const report = await readJsonOrNull(join(reportDir, 'zap-report.json'));
    const ok = run.exitCode === 0 && report !== null;
    return {
      run: { ...run, failed: !ok, failure: ok ? null : `ZAP 終了コード ${run.exitCode}、報告書 ${report ? 'あり' : 'なし'}` },
      findings: report ? normalizeZap(report, { mode: 'detail', version: 'zap 2.17.1', target }) : [],
    };
```

bin/diagnose.mjs の detail 分岐には、報告書の書き出しの後に `if (result.runs.some((r) => r.failed)) process.exitCode = 1;` を追加し、報告書の実行表に失敗の行（failure の文）を出す。

### 8.2 bin/diagnose.mjs：PDF 工程の通信を記録する（D-03）

修正前（182・185 行付近）：

```js
  await writeFile(join(runDir, 'egress.json'), JSON.stringify(egress, null, 2));
  timings.push({ label: 'run（合計）', version: '', durationMs: Math.round(performance.now() - started), exitCode: 0 });
  await writeFile(join(runDir, 'timings.json'), JSON.stringify(timings.map(({ egress, ...rest }) => rest), null, 2));
  const pdf = await toPdf(htmlFile, join(runDir, 'report.pdf'), runDir);
```

修正後：

```js
  timings.push({ label: 'run（合計）', version: '', durationMs: Math.round(performance.now() - started), exitCode: 0 });
  await writeFile(join(runDir, 'timings.json'), JSON.stringify(timings.map(({ egress, ...rest }) => rest), null, 2));
  const pdf = await toPdf(htmlFile, join(runDir, 'report.pdf'), runDir);
  egress.push({ label: 'chrome-pdf', egress: pdf.egress });
  await writeFile(join(runDir, 'egress.json'), JSON.stringify(egress, null, 2));
```

### 8.3 bin/diagnose.mjs：assertLoopbackOnly の判定（D-04）

修正前（70〜71 行付近）：

```js
  const exposed = lines.filter((l) => !/127\.0\.0\.1:|\[::1\]:/.test(l));
```

修正後：

```js
  // 待ち受けアドレス（NAME 列。最後から 2 番目）を、完全一致で見る。行全体の部分一致はしない。
  const allowed = new Set([`127.0.0.1:${port}`, `[::1]:${port}`]);
  const exposed = lines.filter((l) => !allowed.has(l.trim().split(/\s+/).at(-2)));
```

同一性の確認（未確認。実機で確かめること）：待ち受けが Juice Shop であることを、`GET http://127.0.0.1:${port}/rest/admin/application-version` の応答（版の JSON）で確かめる。この要求は、検証環境（loopback）への GET だけ。

### 8.4 bin/diagnose.mjs：古いロックの解放（D-05）

修正前（191〜204 行付近）：

```js
  for (;;) {
    try {
      await mkdir(lockDir);
      break;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      console.error('ロックを待っています（別の診断が実行中）…');
      await new Promise((resolveWait) => setTimeout(resolveWait, 20000));
    }
  }
```

修正後：

```js
  for (;;) {
    try {
      await mkdir(lockDir);
      await writeFile(join(lockDir, 'pid'), String(process.pid));
      break;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      const holder = Number((await readFile(join(lockDir, 'pid'), 'utf8').catch(() => '')).trim());
      if (!isProcessAlive(holder)) {   // 持ち主が既に無い（古いロック）。解放して取り直す。
        await rm(lockDir, { recursive: true, force: true });
        continue;
      }
      console.error('ロックを待っています（別の診断が実行中）…');
      await new Promise((resolveWait) => setTimeout(resolveWait, 20000));
    }
  }
```

import に readFile と rm を追加する（現在は mkdir・writeFile・access のみ）。解放の関数（release）は、lockDir の pid ファイルも一緒に消す。isProcessAlive(pid)：`Number.isInteger(pid) && pid > 0` のときだけ `process.kill(pid, 0)` を試し、成功なら true、EPERM は true、それ以外は false。待ち時間に上限（例：2 時間）を置き、超えたら中止する。

### 8.5 src/probe.mjs と src/evaluate.mjs：DNS の一時的な失敗（D-08）

probe.mjs（lookup の catch）：

```js
  } catch (error) {
    log.push(logEntry('dns', kind, name, error.code ?? 'error', 0, started));
    return error.code === 'ENODATA' || error.code === 'ENOTFOUND' ? [] : null;   // null は「確認できなかった」
  }
```

probeDns は、null を受けて `?? null` で返す（.map を呼ばない）。evaluate.mjs の SPF・DMARC・CAA の判定は、null を「未確認」として扱う。

### 8.6 README.md §8 と src/modes.mjs：設定の一致と未知のツール名（D-09、L-02）

README（コードに合わせる。どちらを正とするかは main が決める）：

- Wapiti：`--max-scan-time 300 --max-attack-time 240 --max-links-per-page 40`。
- Nuclei：`-tags misconfig,tech,cve,xss,sqli`。能動的なテンプレート（xss・sqli）を含むことを明記する。
- Nikto：`-Tuning 49b -nocheck -maxtime 300s`。

modes.mjs（未知のツール名を実行前に検出）：

修正前（174〜178 行付近）：

```js
export async function runDetailLab({ target, runDir, tools = ['nuclei', 'wapiti', 'zap'] }) {
  const targetInfo = classifyTarget(target);
  assertModeAllowed('detail', targetInfo);
  const results = [];
```

修正後：

```js
export async function runDetailLab({ target, runDir, tools = ['nuclei', 'wapiti', 'zap'] }) {
  const targetInfo = classifyTarget(target);
  assertModeAllowed('detail', targetInfo);
  const unknown = tools.filter((t) => !['nuclei', 'wapiti', 'zap', 'nikto'].includes(t));
  if (unknown.length > 0) throw new Error(`未知のツールです: ${unknown.join(', ')}`);
  const results = [];
```

### 8.7 bin/diagnose.mjs：assertRepoPath（D-07）

修正前（78〜86 行）：

```js
async function assertRepoPath(repo) {
  const abs = resolve(repo);
  const rel = relative(SECURI_ROOT, abs);
  if (!rel.startsWith('..') && !isAbsolute(rel)) {
    throw new Error('内部診断の対象に securi/ 配下は指定できません（OSS とツールの複製を避ける）。');
  }
  await access(abs);
  return abs;
}
```

修正後：

```js
import { realpath, stat } from 'node:fs/promises';   // 既存の import に追加
import { sep } from 'node:path';                     // 既存の import に追加

async function assertRepoPath(repo) {
  const abs = await realpath(resolve(repo));          // シンボリックリンクを解決してから判定する
  const rel = relative(await realpath(SECURI_ROOT), abs);
  const inside = rel === '' || (!isAbsolute(rel) && rel !== '..' && !rel.startsWith(`..${sep}`));
  if (inside) {
    throw new Error('内部診断の対象に securi/ 配下は指定できません（OSS とツールの複製を避ける）。');
  }
  await stat(join(abs, '.git')).catch(() => {
    throw new Error('リポジトリのルートを指定してください（.git が見つかりません）。');
  });
  return abs;
}
```

### 8.8 src/render.mjs：egress の表示（D-10）

render.mjs:123 付近の「外部宛て」の判定を、次のように表示する。外部宛てが観測されたときは「観測された外部宛て（1 秒間隔の標本、TCP のみ）」と書く。0 件のときは「観測なし（標本の限界があり、通信しなかったことの証明ではない）」と書く。README の AC1 の文言（§5）も、「観測された外部宛てが 0 件」に改める。

## 9. 性能の測定

- 方法：既存の out/ の出力（detail の nuclei.jsonl 135 KB、wapiti.json、nikto.json、simple の items.json・findings.json・request-log.json・timings.json・egress.json）を読み、normalize と render を実行する（通信なし、既存の出力は変更しない）。
- 計測は、同じ機の macOS 26.7.1、Node v26.9.0。/usr/bin/time -l の出力は、実時間と CPU が 10 ms 単位、最大 RSS は byte（表は MiB）。
- 定常の処理時間は、同じ工程を 30 回繰り返した中央値（プロセスの起動を含まない）。プロセス全体は 3 回の中央値。

| 工程 | 定常（処理のみ、30 回中央値） | 1 プロセス：実時間 | CPU | 最大 RSS（MiB） | ピーク footprint（MiB） |
|---|---|---|---|---|---|
| node -e ''（基準） | — | 0.04 s | 0.03 s | 48.4 | 12.2 |
| findings（normalize と dedupe、36 件 → 35 件） | 0.87 ms | 0.06 s | 0.06 s | 61.0 | 18.2 |
| render-detail（報告書、17.5 KB） | 1.21 ms | 0.06 s | 0.06 s | 61.2 | 18.4 |
| render-simple（報告書と見込み文） | 0.57 ms | 0.05 s | 0.05 s | 60.1 | 17.5 |
| all（上の全部） | 1.97 ms | 0.06 s | 0.06 s | 61.7 | 18.8 |
| sample-tick（採取 1 回：ps と lsof） | 45.7 ms | 0.10 s | 0.10 s | 61.4 | 19.2 |

- 採取の負荷：採取は 1 秒ごとに行うため、実行中は CPU の約 4〜5 %（1 コア比）を使う。計測は採取の対象が 2 プロセスの状態。実際の実行では、ps の表と lsof の対象が大きくなり、この値より増える。
- 結論：正規化と描画は、診断の時間（分の単位）に対して無視できる。支配的なのは外部ツールと通信。
- 限界：ツールの実行そのもの（ZAP 等）は含まない。計測は一台のみ、対象のツールを本当に動かしていない。

## 10. 保守性・拡張性の評価

- 責務の分け方：
  - policy.mjs は「範囲の判定」と「見込み文の検査（lintProspectText）」を持つ。後者は別の検査モジュールへ移す（責務が違う）。
  - probe.mjs は HTTP・TLS・DNS・同一オリジン JS を持つ。どれも「読み取り」で、範囲のガードと通信ログを共有しているため、まとまりは妥当。
  - exec.mjs は「プロセスの管理（木とグループ、信号）」と「採取（ps・lsof の解析）」を併せ持つ。`proc.mjs`（停止・グループ）と `egress.mjs`（採取と解析）に分けると、テストが別々になる。
  - modes.mjs（約 320 行）は、ツールごとの引数の組み立て、実行、解析、報告の材料を一つの関数の中に持つ。runLabTool は `if (tool === ...)` の連鎖で、ツールを足すたびに同じ形（mkdir、logs、runTool、readJsonOrNull、normalize）を書き写す。ツールごとのアダプタ（id、version、buildArgs(ctx)、parse(report, meta)）にすれば、追加は 1 箇所で済み、引数の組み立てを単体テストできる。
  - bin/diagnose.mjs は、CLI の解析、ロック、検証環境の確認、PDF、モードごとの報告の組み立てを持つ（約 230 行）。ロック（lock.mjs）、検証環境の確認（lab-guard.mjs）、PDF（pdf.mjs）に分けると、テストできる。
- 重複：
  - `readJsonOrNull`・`readText`（modes.mjs）と、`execFileAsync` の作り方（exec.mjs、diagnose.mjs）。
  - `classifyTarget` と `assertModeAllowed` の組（CLI、runSimple、runTls、runDetailLab の 4 箇所）。防御のための再検査は妥当だが、一つの関数（authorize(mode, url)）にまとめる。
  - ツールの版：TOOL_VERSIONS（diagnose.mjs）と、modes.mjs・diagnose.mjs に書かれた版の文字列。単一の表にし、実際のバイナリの版を取得して記録する（AC6）。
  - slug、stamp（diagnose.mjs）は、ユーティリティとして分ける。
- テストの偏り：normalize と render と evaluate には多くのテストがある。modes.mjs と bin/diagnose.mjs にはテストがない。引数の組み立て（純粋関数）、assertRepoPath、assertLoopbackOnly（lsof の出力を注入）、ロックの解放は、実際のツールなしでテストできる。
- 拡張性：新しいツールを足すには、現在 4 箇所（modes.mjs の runLabTool、diagnose.mjs の TOOL_VERSIONS と timings、render.mjs の表示、normalize の関数）の編集が要る。アダプタの表にすると 1 箇所で済む。
- 改善の順序：(1) 版の単一管理とツール未知の検証、(2) ツールのアダプタ化（引数の組み立ての単体テストを含む）、(3) exec.mjs の分割（proc と egress）、(4) diagnose.mjs の分割（lock、lab-guard、pdf）。

## 11. 未確認事項（明示。確認していないものを確認済みとしない）

1. ZAP の実行（計画の修正後）。ZAP 自身の更新確認の通信の有無（config.xml の設定キーは未確認。推測で書かない）。
2. PDF（Chrome）工程の通信の有無（egress の欠落の影響の大きさ）。
3. 旧 detail 本実行（17:53〜17:58）で、Nikto が VERSION_API へ要求したかどうか。キャッシュの有効期間（6 時間）からの推定で、未確認。
4. Wapiti の wappalyzer の取得先（raw.githubusercontent.com）の呼び出し条件。wapiti.py の wapp・update の分岐（95・185 行付近）を読んだが、呼び出し元の確認は未了。ping は --internal-endpoint のときだけ呼ばれる（main/wapiti.py:341-348）。本ツールは指定しないため、未使用（コード読解）。--no-bugreport は、例外時の bug report を止める（controller/wapiti.py:191・474 行、main/wapiti.py:290 行。コード読解で確認、実行はしていない）。
5. testssl の失効確認（CRL・OCSP）が既定で CA へ問い合わせるか（未確認。オプションの既定を確かめる）。
6. Nuclei の telemetry の設定（-duc と -ni 以外）。未確認。
7. 検証環境（Juice Shop）の同一性の確認（§8.3 の経路）。未実装。
8. lsof と ps の権限（root でない場合に、他ユーザーのプロセスが見えないことの確認）。未確認。
9. CLI の SIGINT・SIGTERM の実機（exit フックの経路は単体で確認。CLI 全体では未確認）。
10. 期限切れの証明書の実機（期限切れの証明書は用意していない。信頼されない自己署名で代替）。
11. 採取の取り逃がし率（短い接続の割合）。未測定。
12. 計測の再現性（同一機・同一時期の値）。
13. 旧版の出力と現行版の件数の差（findings 28 件と 35 件）の原因（normalize の変更時期）。未確認。
14. 変更後のテストの安定性は、同一の機で 5 回（最初の GREEN 1 回、安定性確認 2 回、最終の 3 ファイル 1 回、全体の npm test 1 回）。他の環境では未確認。

## 12. 合格条件の検証結果

依頼文には数値の合格基準がなかったため、依頼の作業 1〜5 と禁止事項を基準にした。

| 項目 | 判定 | 根拠 |
|---|---|---|
| 作業 1：精査（対象の制限、リダイレクト、タイムアウト・サイズ上限、子の停止、lsof の失敗、例外、Promise） | 合格 | §3・§6。修正前の再現は RED の 17 件。 |
| 作業 2：テストの追加（policy の拒否、probe のリダイレクト・上限・サイズ、exec の停止・終了コード・parse の境界） | 合格 | §4。54 件合格。probe の別ホスト、上限、サイズは RED を経て合格。 |
| 作業 3：CPU・メモリの測定（/usr/bin/time -l、既存の出力を使ったオフライン処理） | 合格 | §9。対象へのアクセスなし。ツールの本実行の性能は未計測（§11）。 |
| 作業 4：bin/diagnose.mjs と src/modes.mjs の安全上の確認（assertLoopbackOnly、Retire の cachedir、ZAP の -dir、Nuclei の -H、Wapiti の --no-bugreport） | 合格（報告のみ） | §6（D-01〜D-11、L-01〜L-03）、§8。Retire の cachedir は L-08、ZAP の -dir は D-01 と §11-1、Nuclei の UA は L-01、Wapiti の bugreport は §11-4 で確認。 |
| 作業 5：保守性・拡張性の評価 | 合格 | §10。 |
| 禁止事項：対象への接続 | 合格 | §0。テスト用の 127.0.0.1 と .invalid のみ。 |
| 禁止事項：既存の成果物の変更・削除 | 合格 | §0。out/_a7 以外に書いていない。 |
| 禁止事項：コミット・push・デプロイ | 合格 | 実行していない。 |
| 禁止事項：秘密情報の表示 | 要確認 | out/_a7/osslcheck/ に捨て証明書の鍵が残る（I-03）。削除は main に依頼。 |
| 「未確認」を完了扱いにしない | 合格 | §11 に列挙。 |
