# 承認待ちリスト — Securi（ユーザ向け統合版）

- 状態: この文書は承認一覧です。**この文書を作成したこと自体は何も承認せず、何も実行していません。** 各項目は個別の明示承認が必要です。1つを承認しても別の項目は承認されません。沈黙は承認ではありません。
- 基準日: 2026-12-13（証拠は現在のワークツリーと在庫記録のみ。ツリーにないものは「未確認（要記入）」と明記します）
- 根拠文書: [DEPLOY-GATES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-GATES.md)（ゲート (a)〜(h)）、[IMAGE-INVENTORY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/IMAGE-INVENTORY.md)、[TS-NEXT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/TS-NEXT.md)、[REPORT_DESIGN.md](/Users/m1/Desktop/securi/REPORT_DESIGN.md)、[PARITY-PROTOCOL.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/PARITY-PROTOCOL.md)、[LICENSE-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/LICENSE-AUDIT.md)、[REMAINING-2026-12-13.md](/Users/m1/Desktop/securi/REMAINING-2026-12-13.md)
- 共通ルール: 無断の容量増強、秘密情報の変更、外部送信はしません。VPS作業は共有診断ロックの下で直列に行います。承認は各項目に書かれた承認行をそのままコピーし、〈…〉の部分を埋めて返信する形で示してください。

## 一覧

| # | 項目 | 承認すれば起きること | 判断を先送りした場合の主な影響 |
|---|---|---|---|
| 1 | (a) Git初期化とGitHub非公開リポジトリ作成・初回push | バージョン管理の開始 | 履歴なし。誤ってコミットするリスクが残る |
| 2 | (b) 再構築イメージの本番反映 | VPS本番へ新候補を切り替え | 本番は旧イメージのまま。Phase 2配線が未反映 |
| 3 | (c) テスト用秘密鍵の削除 | `poc/out/_a7/osslcheck/` を削除 | 使い捨て秘密鍵がディスクに残り続ける |
| 4 | (d) Basic認証パスワードの強化 | 推測されやすい現行パスワードを交換 | 弱いパスワードが残り続ける |
| 5 | (e) LICENSE（CC0本文とルートLICENSE） | KEV同梱の確定と自社コードの権利表示 | 権利が未表示。公開時の根拠が弱い |
| 6 | (f) REPORT_DESIGNの等級・閾値・文言 | 等級とレーダー表示を実装可能に | 新しい表示は有効化できない |
| 7 | (g) 競合サービスへの提出（Mediowl / coremeo） | 同等性測定を開始可能に | 同等性は「未測定」のまま |
| 8 | (h) Cloud Run Artifact Registry（約664MB）の削除 | 旧イメージ74版を削除 | 保管料が不明なまま残る |
| 9 | (i) 陳腐化したDockerイメージの削除 | 旧タグ5件を削除（回収は約5MB） | ディスクを圧迫し続ける（影響は小さい） |
| 10 | (j) `probe` / `evaluate` のTypeScript移行の延期解除 | 型付き移行を開始可能に | 安全経路の型が未整備のまま |
| 11 | (k) 外部CA / OSVへの問い合わせ | 失効確認や脆弱性照合を外部連携に切り替え可 | 失効は未確認、データ鮮度は手作業 |
| 12 | (l) PDFフォント埋め込み | 日本語フォントをPDFに埋め込むか決定 | 表示は閲覧側の標準フォントに依存 |

---

## 1. (a) Git初期化、GitHub非公開リポジトリ作成、初回push — vendor か submodule か

**何が:** ルートに `.git` はなく、入れ子のチェックアウト8件（`http-observatory/`、`retire.js/`、`web-check/`、`WhatWeb/`、`tools/nikto/`、`tools/testssl.sh/`、`tools/juice-shop/`、`tools/nuclei-templates/`）がそれぞれ公開originを持ち、`tools/httpobs/` だけ `.git` がありません。`.gitignore` にも「decide submodule-vs-vendor before the first commit」と未決定事項として残っています。`tools/fetch-vendored.sh` は固定版4ツール（nuclei-templates `b26700f`、juice-shop `9fdb1f8`、testssl.sh `f14f661`、nikto `312645d`）の再取得に対応済みですが、残りの入れ子は未対応です。

**なぜ:** 履歴がないため、変更の保存、復旧、レビューができません。入れ子の扱いを決める前にpushすると、初回コミットに埋め込みリポジトリの誤りが混ざり、直すには履歴の書き換えが必要になります。

**正確な手順と承認内容:**

1. 入れ子8件と `tools/httpobs/` の扱いを1つ選びます（混在も可能。その場合はディレクトリ単位で指定してください）。
   - `vendor`: 各入れ子の `.git` を削除し、通常のソースとして追跡します。履歴は単純ですが、上流コピー全体を抱え、更新は手作業の差分確認になります。
   - `submodule`: `.git` を残し、現在チェックアウト中のコミットでサブモジュール登録します。リポジトリは小さいですが、クローン時に `git submodule update --init` が必要です。
   - `exclude + fetch`: チェックアウトを追跡対象外にし、`tools/fetch-vendored.sh` を8件すべてに対応させて固定版を取得します。リポジトリは最小ですが、取得するまでツール本体がなく、オフライン再構築はできません。
2. GitHubの宛先を確定します: アカウントまたは組織〈未確認（要記入）〉、リポジトリ名〈未確認（要記入）〉、可視性は**非公開（private）**必須、既定ブランチ〈未確認。`main` を推奨〉。
3. 非公開リポジトリを自分で作成してURLを伝えるか、親セッションに作成を委ねるか選びます。委ねる場合は、`gh` がこのホストで認証済みか確認してから次を実行可能にします（未確認）:

```bash
gh repo create <組織またはアカウント>/<リポジトリ名> --private
```

4. 次の承認行を〈…〉を埋めて返信します:

```text
Approve (a): disposition = 〈vendor|submodule|exclude+fetch。混在時はディレクトリ単位で指定〉, repo = 〈URL または "parent creates private"〉, first push of 〈ブランチ名〉 approved.
```

承認後の実施手順は、選択した配置の適用 → `git init` → 明示パス一覧でステージング → ステージ済み一覧を表示して秘密情報と埋め込みリポジトリを検査 → 初回コミット → `origin` 追加と承認ブランチのみpush → 一時ディレクトリでの新規クローン確認、の順です。承認されていないブランチ（親テーマの未マージ11本など）はpushしません。

**先送りした場合のリスク:** 履歴がなく保全コミットもpushもできません。秘密情報は `.gitignore`（`.env*`、`*.pem`/`*.key`、`results/`、`poc/out/` など）で除外予定ですが、初回 `git add -A` は必ずファイル一覧で確認してください。非公開リポジトリを後で公開に転じると、vendoredなGPLコピーを含む全ソースが露出します（第5項のLICENSE判断と合わせて考えてください）。

---

## 2. (b) 再構築イメージの本番反映（rebuild5 / staged系最新候補）

**何が:** 本番はさくらVPSの `https://securi.aigent-works.com/`（Caddy + Basic認証、アプリはループバック `127.0.0.1:18789` のみ、コンテナ `securi-works-candidate`、メモリ512m・CPU1・PID128）です。現行本番イメージは `securi-portfolio:sakura-display-crawl4`（`sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b`、2026-12-13切替済み）です。旧本番 `securi-portfolio:sakura-display-crawl3`（`sha256:220c20199662adaf707c83a0dd5b369b0a5c80789de0a3273514d006897b526f`）はロールバック用に停止状態の `securi-crawl3-rollback-20261213` として保全されています（証拠: RESUME.md:354-356）。ローカルのPhase 2配線（資産取得の診断組み入れ）はツリーに接続済みであり、crawl4に含まれる範囲（正規表現の二次時間対策、失敗時閉鎖マスキング、TLS過大表示の修正、TypeScript移行分。`web-dns`移行前）は本番反映済みですが、残りは本番未反映です（`BLOCKED-APPROVAL`）。ローカル候補として `securi-poc-basic:rebuild5-20261213-amd64`（イメージID `4e153a5e618f`）と `securi-engine:staged4-20261213-amd64`（イメージID `9cc8220cf52b`）が在庫表（2026-12-13 21:10 JST）で最新です。親セッションでは staged の後継候補を staged6 と呼んでいますが、在庫表の時点では staged4 が最新でした。**承認前に実機で `docker images` を再確認し、対象のタグとdigestを確定してください。** 本番イメージは上記3候補のいずれでもありません。旧Cloud Run `portfolio` は2026-12-13に削除済みで、反映先ではありません（第8項）。

**なぜ:** 切り替えは唯一の公開入口を置き換えます。過去の切り替え手順は「現行イメージ保全 → 候補検証 → 承認取得 → 本番切り替え → 正規URL確認 → ロールバック確認」の順で固定されています（ゲート区分では G0恒常確認 → G1オフライン検証 → G2承認対象への実測 → **G3本番変更** → G4ビルド／取得 → G5再起動確認 → G6能動検査〔未承認〕）。

**正確な手順と承認内容:**

1. 変更内容を1つに特定します: 候補digestへのイメージ切り替え、コンテナ上限の変更、またはunit変更。G3には「正確な変更への明示承認」「ロールバック用イメージ／コンテナの記録」「直近10分間のログに活動がないこと」が必要です。
2. 候補がまだ存在しない場合は、ビルド自体を別に承認します（G4）。M1での linux/amd64 ビルドか、VPSでのビルドかを選びます。VPS側ビルドのピークメモリとディスク使用量は未確認（未測定）のため、VPS側ビルドは測定結果を報告してから承認してください。新規イメージ取得もdigestまたはビルド入力を指定して承認します。
3. 静かな時間帯を選びます。コンテナ交換でメモリ内結果（保持30分）が消えます。
4. 次の承認行を返信します:

```text
Approve (b): deploy 〈候補digest または "build from current tree on M1, then deploy"〉 to securi.aigent-works.com, rollback = 〈現行イメージ／コンテナ名〉, window 〈日時〉 approved.
```

承認後の実施手順は、(0) G0: 固定したSSHホスト鍵指紋 `SHA256:nzfmwxw9r38vMDWkYphYuqmoyVwsWnLYRhpBVwZ312E` との照合（この指紋が自分の固定したものか確認してください。未確認の間は停止）、読み取り専用在庫、匿名401とループバック待ち受けの確認 → (1) 現行digestを記録し現行コンテナを停止ロールバックとして保全 → (2) 候補のビルドと検証（M1の linux/amd64 ビルド、ネットワーク無効な新規コンテナでのオフライン合成実行、共有ロック下で直列化）→ (3) G2実測: `aigent-ace.com` への簡易診断と詳細診断を各3回以上、§5基準を満たすこと（上限変更のないイメージ切替でも認証付きのWeb／HTML／PDF一致確認が必要）→ (4) 承認時間帯に10分静止後に切り替え、匿名401・認証付き診断・HTML／PDF一致・別Origin 403・未登録ドメインの扱いを確認 → (5) ロールバックコンテナの存在を確認し、digest・ピーク値・証拠パスを記録。再起動確認（G5）は別承認です。

**先送りした場合のリスク:** 本番は旧イメージのままとなり、Phase 2の資産配線と第6項の表示変更は反映されません。逆に、悪い候補を切り替えると唯一の公開入口が停止または露出します（健全な状態は匿名401のみ。G0の停止条件）。ロールバック用コンテナはディスクを圧迫するため、ビルド後と保全合計で空き10GiB以上かつ20%以上を維持してください。薄い層の候補はベースイメージのサイズだけで判断できません。

---

## 3. (c) テスト用秘密鍵の削除 — `poc/out/_a7/osslcheck/`

**何が:** `poc/out/_a7/osslcheck/` に `key.pem`（570バイト）、`cert.pem`（806バイト）、`err.txt`（98バイト）が残っています（2026-12-12作成）。手作業のOpenSSL確認の残置物で、テストは一時ディレクトリで鍵を作って削除するため、何も依存していません。過去に自動削除が権限判定で拒否されたため、記録上の手順は人間が実行する形になっています。`poc/out/` は `.gitignore` 対象のため第1項のコミットには混ざりませんが、秘密鍵がディスクに残り続けます。

**なぜ:** 使い捨てのテスト鍵とはいえ、秘密鍵を放置しないためです。

**正確な手順:**

```bash
rm -r /Users/m1/Desktop/securi/poc/out/_a7/osslcheck
```

実行後に次を返信してください:

```text
Done (c): poc/out/_a7/osslcheck removed.
```

親セッションに実行を委ねる場合は次を返信します（権限判定で再び拒否される可能性があります。上記の手作業コマンドが確実です）:

```text
Approve (c): parent may rm -r poc/out/_a7/osslcheck only.
```

対象は上記の3ファイルのみです。`_a7/` 全体（ベンチスクリプトと実行ログを含む）や `poc/out/` 全体に広げないでください。確認後は、パス不在の確認、`osslcheck` への参照がツリーに残っていないことの検索、関連テストsubsetの実行、残タスク一覧への記録を行います。

**先送りした場合のリスク:** 機能上のリスクはほぼありません。残るのは「不要な秘密鍵がディスクに残る」ことだけです。削除は取り消せませんが、内容は再生成可能な使い捨て材料です。保持したい場合は先に別場所へ複製してください。

---

## 4. (d) Basic認証パスワードの強化（現行パスワードは推測されやすい）

**何が:** 本番入口は Caddy + HTTP Basic認証です。現行パスワードは推測されやすく、意図的に未変更のまま残っています（SSHは鍵のみでパスワード／rootログイン無効済みのため、この項目はWeb認証のみが対象です）。記録上の変更手順は、長く一意なランダム値をパスワードマネージャーで生成し、保護された運用端末で招待者ごとのscryptハッシュを作成し、候補環境で新資格情報の成功と旧資格情報の拒否を確認してから本番を切り替える、という流れです。資格情報はチャット、リポジトリ、作業ログに一切書いてはいけません。

**なぜ:** 公開入口の唯一の認証が弱いためです。

**正確な手順と承認内容:**

1. 範囲を選びます: (i) 共有パスワード1件を長ランダム値に交換する、または (ii) 招待者ごとの資格情報に移行する（記録上の最終形）。(ii) は手間が増えますが、1人だけ失効できます。
2. 新しい秘密情報はパスワードマネージャーで自分で生成してください。パスワードもそのハッシュもチャットで送らないでください。
3. 切り替え時間帯と招待者リスト（人数または氏名。ツリーにはありません＝未確認）を決め、次を返信します:

```text
Approve (d): scope = 〈rotate|per-invitee〉, invitees = 〈人数／氏名〉, window = 〈日時〉. I will provision secrets via 〈方法〉; parent performs hash install + candidate verification + production switch.
```

承認後は、新しいscryptハッシュで候補設定を準備（平文は親セッションに渡りません）→ 候補で `/`、`/results/:id`、HTML、PDFへの新資格情報の成功と、旧資格情報・匿名の401を確認 → 第2項のG3規律（ロールバック保全、10分静止）で本番切り替え → 正規URLで匿名401と認証付き診断とWeb／HTML／PDF一致を再確認 → 全招待者の保管を確認して旧ハッシュを破棄、の順に実施します。

**先送りした場合のリスク:** 弱いパスワードが残り続けます。逆に切り替えを誤ると、正当な招待者を締め出すか、本番に到達できなくなります（または弱いまま据え置きで現状維持）。ロールバックは旧ハッシュを検証完了まで未使用で保持している間だけ可能で、検証後は旧秘密を破棄する運用が推奨です。

---

## 5. (e) LICENSE — CISA KEVのCC0本文とルートLICENSEの選択

**何が:** 2つの判断があります。

- (e1) CISA KEVのCC0本文: `LICENSE-CISA-KEV.txt` は当初どこにもなく、`feeds`／`engine` イメージの必須ビルド入力（`poc/bin/stage-engine.mjs`、`Dockerfile.basic` の `feeds` 段、`Dockerfile.engine` が隣接を要求）でした。現在は `poc/data/kev/LICENSE-CISA-KEV.txt`（7,592バイト）がローカルに同梱され、Retire／KEV／EOL射影とともにステージ済みイメージ内に含まれるため、ローカルの配置上のブロッカーは解消しています。KEVデータ自体はCC0 1.0で、公式ミラーとバイト一致、CISAロゴ／DHS印なし、推奨の暗示なしを確認済みです（CC0には帰属義務がないため、これは法的な違反ではなく同梱上の問題でした）。
- (e2) ルートLICENSE: ルートにも `poc/` にも `LICENSE`／`COPYING`／`NOTICE` がなく、`poc/package.json` は `"private": true` で `license` フィールドもありません。そのためSecuri自体のコードの権利は未表示（既定では all-rights-reserved）です。ツリーには GPL-2.0-only（testssl.sh）、GPL-3.0-onlyコード＋制限付きDB（Nikto）、MPL-2.0（HTTP Observatory）、Apache-2.0（Retire.js、Trivy、ZAP）、MIT（複数）が同梱または隣接しており、それぞれの条件はそのまま維持されます。

**なぜ:** (e1) はビルド可能性と出典表示のためです。(e2) は権利の帰属を明確にするためで、公開（第1項で将来公開にする場合）や配布の前提になります。

**正確な手順と承認内容:**

1. KEV本文の扱いを確定します: ローカル同梱済みのCC0本文（正本は CISA公式カタログからリンクされた `cisa.gov` の `license.txt`）を正式採用する、またはKEV射影を全イメージから外してKEVを「未確認」表示に留める、のどちらかです。
2. Securi自体のコードのLICENSEを選びます: 〈MIT／Apache-2.0／非公開のまま（proprietary-keep-private）／その他＝未確認、要決定〉。著作権者名〈未確認（要記入）〉も決めてください。緩やかなルートLICENSEを選んでも同梱コンポーネントの条件は変わりません。一方、`private: true` のままLICENSEなしで公開しても何も許諾されません。
3. 次の承認行を返信します:

```text
Approve (e1): vendor CC0 text | keep KEV unconfirmed.
Approve (e2): root LICENSE = 〈選択〉, copyright holder = 〈氏名〉.
```

承認後は、CC0本文の入手元（URL、取得日、SHA-256）を記録して配置し、ステージング一式（射影、RetireのLICENSE／NOTICEコピー、デモ報告書）を再生成して `verify-release-feeds.mjs` と `stage-engine.mjs` を通し、ルート `LICENSE` を追加（`private` 解除と `license` フィールド追加も承認範囲内のみ）し、古くなった「KEV／EOL条件未確認」の記述を3文書で直します。この項目だけではイメージのビルドや本番反映はしません（第2項とG4が別途必要です）。

**先送りした場合のリスク:** (e1) はローカルでは解消済みのため、正式採用を明示しないままビルドすると出典記録が曖昧になります。非公式ミラーから本文を取る、要約文を本文の代わりにする、といった誤りは読者を誤導します。(e2) を先送りすると権利が未表示のまま残ります。緩やかなLICENSEは配布したコピーについて取り消せません。コプレフト要素（将来イメージに同梱する場合）はソース提供義務を伴います。商用公開前の法務確認は推奨ですが、実施済みかどうかは未確認です。なお射影3点の鮮度は45日規則で2027年1月下旬に期限を迎えます（手作業更新のみ。現在は未確定のまま）。

---

## 6. (f) REPORT_DESIGNの承認 — 等級、閾値、文言

**何が:** [REPORT_DESIGN.md](/Users/m1/Desktop/securi/REPORT_DESIGN.md) は草案で、冒頭に「承認前の実装はしない」と明記されています。人の指示で既に決まっている事項は、総合評価S〜D、項目別はS＝推奨水準、A＝問題の兆候なし・推奨未満、B＝軽微な注意、C＝見直し必要、D＝「該当の可能性があり人の確認が必要」（脆弱性の断定ではない）、未確認＝取得可能だが未取得（等級なし）、参考＝総合に含めない、という意味付けです。3段階規則は「項目等級 → 分野等級は最低値 → 総合等級は分野の最低値」で、未確認が1件でもあればA上限、総合Sは全分野Sかつ未確認なしのときだけです。表示はレーダーチャート（最大12軸、Sが外側・Dが内側、未確認は欠損描画で0点にしない）＋項目表で、数値0〜100点は禁止です。等級の横の必須文言「今回確認した範囲の設定評価であり、安全性を保証するものではない」、許容語は「注意／要確認／未確認」のみ（「脆弱性がある／危険／攻撃されやすい」は禁止）、項目ごとの情報源と取得日時、等級はプログラム規則で決めAIは説明文のみ、までが草案の骨格です。現在は `BLOCKED-APPROVAL` で、表示の有効化はこの決定が前提です。

**なぜ:** 等級は安全の印象を与えやすく、閾値は顧客向け報告書にそのまま載るproprietaryな基準です。決めずに実装すると、後から基準を変えたときに発行済み報告書との整合が取れません。

**正確な手順と承認内容:** 草案§7の未確定行ごとに承認または修正を指示してください。

1. 見込み先資料への等級利用: 資料にも等級を使うか、内部／顧客報告書に限るか。現在は「未確定（別途承認）」です。
2. 閾値（§3）: SPF／DMARC／DKIM、証明書残日数60／30日、HSTS 1年／6か月、CSP、Cookie、ソフトウェア版の等級規則を草案どおり承認するか、修正を指示するか。外部評価基準を使う場合は、その利用条件を先に確認してください。
3. 暫定決定（§9。「all承認」を受けて採用し見直し可）: CSPで `style-src` のみの `unsafe-inline` をAとする（`script-src`／`default-src` の場合はB）、SRIを参考（等級なし）とする。各項目を確定、修正、巻き戻しのいずれかで指示してください。
4. 「確認できなかったこと」の文言: §6の許容語を上限として承認するか、追加表現を指定してください（正確な文言は実結果を見てから決める旨が§8にあります）。
5. 次の承認行を返信します:

```text
Approve (f): prospect-facing grades = 〈yes|no〉, thresholds §3 = 〈as-is|修正内容〉, §9 CSP-A = 〈confirm|revert〉, §9 SRI-reference = 〈confirm|revert〉, wording ceiling §6 = 〈accept|追加表現〉. Implementation of REPORT_DESIGN approved.
```

承認後は、`REPORT_DESIGN.md` の状態を草案から承認済み（日付と修正内容つき）に更新し、承認行のみを実装して、交差検証用fixtures（`securi/results/2026-12-12/http-observatory-aigent-ace.json`、`retire-aigent-ace.json`）と `aigent-ace.com` でのWeb／HTML／PDF一致で検証します。本番反映は第2項（G1→G2→G3）経由です。一部だけ承認された場合は、承認行だけを実装し、残りは未実装と明記します。

**先送りした場合のリスク:** 新しい等級／レーダー表示だけが止まります。現行本番の採点（A／90点方式の記録）は影響を受けません。ただし草案どおり承認するとproprietary基準が顧客向けに固定され、等級が安全保証と誤読されると責任問題になります。発行済み報告書は後から再等級しない扱いが前提で、閾値変更後は黙って書き換えず訂正の伝達が必要です。

---

## 7. (g) 競合サービスへの提出による同等性測定（Mediowl / coremeo）— 実施する場合のみ

**何が:** 同等性は**未測定**で、競合への提出は実施も承認もされていません。対象は Mediowl（`https://diagnosis.mediowl.co.jp/`）と coremeo-check（`https://mintspark.co.jp/security-check/`、運営は mintspark）です。現在の規約では仕様を読むことだけが許可されています。同等性を証明できるのは Track P（公開受動診断）だけです。競合は自社ネットワークから公開URLを診断するため、ループバック対象（Juice Shopなど）は提出できません。Track P用の公開ベンチサイトはまだ存在しません。Track L（Lab能動能力）はSecuri単独の証拠であり、競合との同等性として提示してはいけません。目標値（事前登録）は Precision 95%、Recall 90%以上（適用カテゴリ）、重大所見の証拠添付100%です。

**なぜ:** 未測定のまま「同等」と言わないためです。同じURL・同じ時間帯・同じ正解データ・同じ採点器で測る設計を固定し、それ未満の証拠で主張しないためのゲートです。

**正確な手順と承認内容（3つの別承認。相互に含意しません）:**

1. サービスごとの提出承認: 提出する正確なベンチURLと送信データ種別（URL、取得元IPと時刻、UIで必須のメールアドレス等）を指定します。Mediowlとcoremeo-checkは別々に承認してください。一方を承認しても他方は承認されません。
2. 利用条件・プライバシーの確認結果: 自動問い合わせが条件に抵触しないか、URLと報告書の保持期間などを確認し、OSSライセンス台帳と同じ形式で記録します。
3. 公開ベンチホスティングの承認: ドメイン、証明書、DNSを提出承認とは別項目として承認します。
4. 次の承認行をサービスごとに返信します:

```text
Approve (g): Mediowl submission of 〈URL〉 approved, terms check = 〈done|parent to record〉, bench hosting = 〈domain/approved|deferred〉. coremeo-check = 〈同様の項目|not approved〉.
```

承認後は、競合の公開仕様を再確認して条件所見を記録 → 競合報告書を見る前に正解データ、カテゴリ対応表、範囲シート、閾値と同等性マージン、ツール版とDB固定を凍結してハッシュ化 → 同時間帯にSecuriも同一URLで実行し、生出力と正規化出力を保持 → 競合へ同一URL文字列で1回だけ提出（誘導入力なし、失敗も結果として保持し成功まで再試行しない）→ 凍結した正解データで盲検採点し、§9の証拠基準で维度ごとに判定、の順に実施します。

**先送りした場合のリスク:** 同等性は「未測定」のままです。逆に承認なしに提出すると自己の規則と競合の利用条件に抵触しかねず、自動ベンチマークが規約違反や制限の対象になる可能性があります（サービスごとの条件はG0確認まで未確認）。提出は取り消せず、競合側の保持期間も確認まで未確認です。凍結手順を守らない同等性主張（「equivalent」等の無範囲な表現）はプロトコルで禁止されています。

---

## 8. (h) Cloud Run Artifact Registry の削除（旧 `portfolio`、約664MB）

**何が:** 旧Cloud Runの始末はほぼ完了しています。2026-12-13に承認の上で asia-northeast1 の `portfolio` サービスと補助8件（`portfolio-browser-runtime`、`portfolio-crypto-fixture`、`portfolio-retire-archive`、`portfolio-sandbox-canary`、`portfolio-tls-protocol-fixture`、`portfolio-trivy-advisories`、`portfolio-trivy-config`、`portfolio-trivy-sbom`）が削除され、消失とVPS正規URLの401継続が確認済みです。残っているのは Artifact Registry リポジトリ `portfolio`（8パッケージ・74イメージ版、約664MB）、停止中（PAUSED）のスケジューラ2件（`portfolio-morning-resume`、`portfolio-midnight-stop`）、予算／支出上限設定です。最終実請求額は未確認です（読み取り可能なBigQueryデータセットに標準の請求エクスポートがなく、別プロジェクトのエクスポートは未確認）。

**なぜ:** 旧イメージ74版の保管を続けるか、削除して保管料を止めるかの判断です。現行本番（第2項のVPS）とは無関係のため、混同しないでください。

**正確な手順と承認内容:** 「残りを整理」のような包括承認ではなく、リポジトリ削除自体を名指しで判断してください。

```text
Approve (h): delete Artifact Registry portfolio repo (8 packages/74 versions, ~664 MB) = 〈yes|no, keep as archive〉; paused scheduler jobs = 〈delete|keep paused〉; budget/spend-cap settings = 〈delete|keep〉. Actual-charge check = 〈parent to attempt via billing export you identify|skip〉.
```

承認後は、削除前の読み取り専用在庫（パッケージ／版／digestの一覧、Cloud Runサービス／ジョブがリポジトリを参照していないこと、VPS正規URLの401継続）を確認し、在庫を記録してから、名指しされた項目だけを削除し、API読み取りで消失とVPS 401を再確認して報告します。VPSリソースには触れません。削除コマンドはプロジェクトとロケーションを在庫確認で確定してから実行します（例: `gcloud artifacts repositories delete portfolio --project=〈project〉 --location=〈location〉`。ロケーションは未確認のため、実行前に `gcloud artifacts repositories list` で確定してください）。

**先送りした場合のリスク:** 保管料が不明なまま残ります（実請求額は未確認）。逆に削除すると74版の最後のコピーが失われ、未発見のサービスやジョブがdigestを参照していれば次回実行で壊れます（削除後の在庫ではサービス消失とジョブ0件が確認済みですが、停止中ジョブの実行状態はPAUSED以外未確認）。予算／支出上限を消すと、再デプロイ時の支出ガードがなくなります。レジストリ削除は**不可逆**です（同一digestの再ビルドでしか戻せず、現状は第5項の理由で一部イメージを再ビルドできません）。保持は随時変更できますが、削除は戻せません。

---

## 9. (i) 陳腐化したDockerイメージの削除（在庫表の削除候補）

**何が:** Colima `securi` プロファイルの在庫（2026-12-13 21:10 JST、読み取り専用）では、`securi-*` が15タグ・14イメージIDです。最新は `securi-poc-basic:rebuild5-20261213-amd64` と `securi-engine:staged4-20261213-amd64` で、これらは保持対象です。削除候補として指示された旧タグは5件です: `securi-poc-basic:rebuild-20261213-amd64`（rebuild1相当、ID `e32d2a4acdfc`）、`securi-poc-basic:rebuild2-20261213-amd64`（rebuild2、ID `00abf73b6b75`）、`securi-engine:staged-20261213-amd64`（staged1相当、ID `61b0e226b66a`）、`securi-engine:staged2-20261213-amd64`（ID `e416f171ac37`）、`securi-engine:staged3-20261213-amd64`（ID `29b7ae81a571`）。いずれも使用中コンテナは0件です。まだ何も削除されていません。

**なぜ:** 旧候補が残ると、次回のビルドや在庫確認で「どれが最新か」が曖昧になります。ただし共通層が多いため、回収できるのは固有分のみで、合計約5MBです（公称328MB／381MBではありません）。大きな回収元はイメージではなくビルドキャッシュ（14.31GB、回収可能7.387GB）と dangling イメージとボリューム（2.002GB）ですが、それらはこの項目の対象外です。別途承認しない限り `docker prune` 系は実行しません。

**正確な手順と承認内容:** 承認後に次のコマンドを実行します（在庫表に記載された提案コマンドであり、まだ実行されていません）:

```bash
export DOCKER_HOST=unix:///Users/m1/.colima/securi/docker.sock
docker rmi securi-poc-basic:rebuild-20261213-amd64
docker rmi securi-poc-basic:rebuild2-20261213-amd64 securi-poc-basic:rebuild3-20261213-amd64
docker rmi securi-engine:staged-20261213-amd64 securi-engine:staged2-20261213-amd64 securi-engine:staged3-20261213-amd64
```

注意: `rebuild3-20261213-amd64` は `rebuild2` と同じイメージIDを共有します。`rebuild2` タグだけを消してもイメージは残るため、両タグをセットで判断してください。`staged2` と `staged3` はサイズと作成時刻が同一で、ほぼ重複するタグと見られます。承認行は次を返信してください:

```text
Approve (i): delete stale tags 〈rebuild-20261213-amd64、rebuild2／rebuild3、staged-20261213-amd64、staged2、staged3 のうち承認するもの〉. Keep rebuild5 and staged系最新.
```

**先送りした場合のリスク:** 影響は小さいです。固有分約5MBが残るだけです。逆に削除すると旧候補への巻き戻しができなくなりますが、現行の rebuild5／staged最新は保持されるため、本番候補への影響はありません。

---

## 10. (j) `probe` / `evaluate` のTypeScript移行の延期解除（sign-off）

**何が:** `poc/src/` は `.mts` 39件と `.mjs` のみの34件（合計73件）です。`probe.mjs`（356行）と `evaluate.mjs`（475行）はまだ `.mjs` のみです。`TS-NEXT.md` の順位では、`probe` が第1位（名前付き高価値ファイルで、未移行依存ゼロ、取込元は `modes.mjs` のみ）、`evaluate` が第5位（依存ゼロの葉で、6つのsrcモジュールへ供給する最大の梃子）です。ただしハウスルールでは、判定・表示グループ（`web-score`、`web-report`、`web-ui`、`render`、`evaluate`、`modes`、`web-signals`、`web-audit`、`web-tls`）と通信グループ（`web-passive`、`web-audit-routes`、`web-dynamic`、`exec`、`probe`）は、表示リワークとクロール拡張が settle するまで同時変更を避けるため延期されています。`probe` と `evaluate` はその延期グループに属するため、着手には所有者のsign-offとインターフェース凍結が必要です。特に `evaluate` は22件のexportを先に凍結してください。並行作業で既に移行されたファイルがないか、着手直前に `.mts` の有無を再確認してください（`web-abort` は監査中に移行完了しました）。

**なぜ:** 型なしの安全経路（`probe` は対象制限と通信ログ、`evaluate` は判定関数群）が残ると、表示リワークや第6項の等級実装で型の保護が効かず、変更の衝突が起きやすくなります。一方で、延期中に同時変更するとリワークと競合します。

**正確な手順と承認内容:**

1. 延期解除の範囲を決めます: `probe` のみ、`evaluate` のみ、両方、または延期継続（代替は `tls-reference.mjs` 53行、`carpathian-projection.mjs` 86行、`target-lock.mjs` 87行の順）のいずれかです。
2. 移行時はハウスルールに従います: 新規 `.mts` と生成済み `.mjs` を同一の `src/` 層に同梱（`build:ts`）、`tsc --noEmit` が終了コード0、`any`／`@ts-ignore`／`@ts-expect-error`／`@ts-nocheck` は禁止、外部データは `unknown` から実行時ガードで絞り込む、共有型は `src/web-types.mts` のみ、`node:` モジュールは文字列指定子の動的import＋絞り込みパターン（`probe` は dns／fs／http／https／net／path／tls の7モジュールでコスト集中）です。`.mts` だけではVPSイメージに載りません（生成 `.mjs` のみがコピーされます）。
3. 安全経路は振る舞い変更ゼロで移行し、専用テストでゲートします: `probe` は `probe.test.mjs` と `modes` テスト、`evaluate` はその11件の取込元（src 6件＋テスト5件）の署名凍結と関連テストです。
4. 次の承認行を返信します:

```text
Approve (j): lift deferral for 〈probe|evaluate|both|neither〉, interface freeze = 〈probe: policy boundary unchanged | evaluate: 22 exports frozen〉 agreed.
```

**先送りした場合のリスク:** 型の債務が残り、第6項の表示リワークと同時に触ると衝突します。延期を解除してすぐ着手すると、並行作業中のファイル（監査中も `web-advisories.mjs` と `web-audit.mjs` が変化しました）と競合する可能性があります。数値は21:09 JST時点のスナップショットです。着手前に再計測してください。

---

## 11. (k) 外部CA / OSVへの問い合わせ（ライブ失効確認とオンライン脆弱性照合）

**何が:** 現在、本番の失効確認はライブCA問い合わせを行いません。`web-tls.mjs` の失効判定は、ステープル済み応答がある場合にのみ到達し、`--phone-out` は決して渡されません。testssl経路も失効は検証せず表示に留まり、中間証明書の失効は明示的に確認しません（`:508`）。`poc/src/web-revocation.mjs`（`verifyCrlRevocation` `:331`、`verifyOcspRevocation` `:550`）は失敗時閉鎖（fail-closed）の検証器として存在しますが、`poc/src` のどこからも import されておらず、休眠中です。署名済みOCSP応答の実物も存在しません（葉にOCSP応答器がないため）。オフラインCRL配線の設計（アダプタ、失敗時閉鎖のマージ、テスト計画）は [REVOCATION-WIRING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVOCATION-WIRING.md) にあるだけで、実装は未了です。OSV側も同様で、オンラインOSV APIは意図的に不使用です。Retire.jsの `--includeOsv` はライブラリ名と版を外部のOSV／deps.dev APIへ送るため、既定でオフに固定されています。Labのオフライン照合器（`poc/tools/lab/osv-offline-matcher.mjs`）だけが、提供された依存情報とローカルOSVエクスポートに対して動作します。

**なぜ:** 外部送信は、証明書情報や依存情報を外部に渡す行為です。共通ルールで「無断の外部送信」を禁じているため、ライブCAへのOCSP／CRL取得やOSVオンライン照合へ切り替えるには、送信内容と送信先の明示承認が必要です。

**正確な手順と承認内容:** 3つの選択肢から選びます。

- (i) 現状維持（オフラインのみ）: 失効は保存済み証拠までは表示し、取得できない場合は「未確認」に落とします。OSVはオフライン照合器のみとし、`--includeOsv` はオフのままにします。
- (ii) オフラインCRLの実装承認: `REVOCATION-WIRING.md` の設計どおり、証明書とCRLをオフラインで検証する配線を実装します。外部送信は増えませんが、実装の承認が必要です。
- (iii) ライブCA／オンラインOSVの承認: SSRF対策、サイズ上限、時間上限を備えた実CRL／OCSP取得器を `web-audit`／`portfolio` に配線し、`--phone-out` ゲートを厳格に運用する、またはRetire.jsで `--includeOsv` を有効化してライブラリ名と版をOSV／deps.devへ送る。送信先、送信フィールド、頻度、失敗時の扱い（未確認に落とす）を承認行に明記してください。

```text
Approve (k): mode = 〈(i) keep offline | (ii) implement offline CRL wiring | (iii) enable live CA/OSV〉, destinations = 〈具体的な送信先〉, fields sent = 〈証明書情報／依存名と版 等〉.
```

**先送りした場合のリスク:** 失効は「未確認」のまま残ります（中間証明書の失効も含む）。詳細TLS（testssl自動実行）の統合も未統合のままです。OSVの鮮度は手作業更新に依存し、射影3点は2027年1月下旬に期限を迎えます。逆にライブ化を承認すると、外部への情報送信、応答器の可用性と鮮度への依存、SSRF面の追加といった新しいリスクが生じます。現状（i）のままでは、誤判定を「未確認」として正直に落とすため、安全性の主張はしません。

---

## 12. (l) PDFフォント埋め込みの判断（DEPLOY-GATES付記の未決事項）

**何が:** 手書きPDFの日本語フォントF1は定義済みCIDフォントのままで、`/FontFile` 埋め込みはありません（閲覧側が代用します）。`/ToUnicode` の作業は文字抽出と検索だけを直し、グリフを埋め込みません。埋め込みフォントの選定、ライセンス確認、部分集合化（subsetting）の判断は人の所有物として残っています。

**なぜ:** 埋め込みフォントはライセンスと配布条件を伴います。閲覧環境によって表示が崩れる可能性と、ライセンス違反の可能性を天秤にかける判断です。

**正確な手順と承認内容:** 埋め込み可否を決めます。埋め込む場合は、フォント名（例: OFLの Noto Sans JP 等）、ライセンス本文の入手と同梱可否、部分集合化の範囲、生成後の確認方法（`/FontFile*` の有無、表示確認）を承認行に明記してください。埋め込まない場合は、現行の代用表示を正式に受け入れる旨を記録します。

```text
Approve (l): embed font = 〈フォント名とライセンス確認方法|do not embed, accept substitution〉.
```

**先送りした場合のリスク:** 表示は閲覧側の標準フォントに依存し続けます。逆にライセンス確認なしに埋め込むと、配布条件に抵触する可能性があります。

---

## 承認チェックリスト（項目ごとに返信してください）

| # | 返信に含めるもの | 承認後に行うこと |
|---|---|---|
| 1 (a) | 入れ子の配置、非公開リポジトリURLまたは「parent creates private」、ブランチ | 初期化＋初回コミット＋承認ブランチの初回push |
| 2 (b) | 候補digestまたはビルド指示、ロールバック、時間帯 | G0→G3の順で本番切り替え |
| 3 (c) | 手作業 `rm -r` 完了、または「parent may rm … only」 | 不在確認＋参照検索＋関連テスト |
| 4 (d) | 範囲、招待者、時間帯、秘密情報の渡し方（秘密自体は含めない） | 候補検証→本番切り替え→旧ハッシュ破棄 |
| 5 (e) | (e1) CC0採用またはKEV未確認、(e2) ルートLICENSEと著作権者 | 本文の同梱確定、ステージ再生成、ルートLICENSE追加、陳腐記述の修正 |
| 6 (f) | 見込み先への等級、閾値、§9の2決定、文言上限 | 承認行のみ実装。本番反映は第2項経由 |
| 7 (g) | サービスごとの提出可否、条件確認、ベンチホスティング | 凍結シート→Track P実行→盲検採点 |
| 8 (h) | レジストリ削除／保持、ジョブ、予算設定、実請求確認の可否 | 在庫→名指し項目の削除→VPS 401確認 |
| 9 (i) | 削除する旧タグの明示（rebuild5とstaged最新は保持） | `docker rmi` のみ。pruneはしない |
| 10 (j) | 延期解除の範囲（probe／evaluate／両方／どちらもなし）、インターフェース凍結 | `.mts`＋生成 `.mjs` 同梱、型検査と専用テスト |
| 11 (k) | 方式（オフライン維持／オフラインCRL実装／ライブCA・OSV）、送信先と項目 | 選んだ方式の配線または現状維持の記録 |
| 12 (l) | フォント埋め込みの可否とライセンス確認方法 | 決定の記録と、埋め込む場合の選定・同梱・確認 |

各項目で「未確認（要記入）」と記したものは、その項目の承認の中で解消するか、その項目で許可された読み取り専用計測で解消してから実施してください。1つの項目の承認が他の項目の未確認を免除することはありません。

---

## 照合メモ — [DEPLOY-GATES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-GATES.md)（ゲート (a)〜(h)＋Refresh 2026-12-13）との対応

- 基準日: 2026-12-13。このメモは文書間の対応確認のみです。何も承認せず、何も実行していません。各項目の承認は従来どおり個別に行ってください。
- 結論: DEPLOY-GATESの番号ゲート (a)〜(h) はすべて本書の (a)〜(h) に対応します。番号ゲートのレベルでは未対応（GAP）はありません。APPROVALSのみの項目と、Refresh由来で本書に独立項目がない事実は下記のとおりです。

### DEPLOY-GATESゲート → APPROVALS項目

| DEPLOY-GATES | APPROVALS | 状態 |
|---|---|---|
| (a) git初期化・非公開リポジトリ・初回push | (a) 第1項 | 1対1で対応。入れ子の配置・宛先・ブランチの承認行も一致 |
| (b) 本番反映（さくらVPS） | (b) 第2項 | 1対1で対応。候補の世代は時点差あり（下記）。本番イメージと未反映の事実は一致 |
| (c) テスト用秘密鍵の削除 | (c) 第3項 | 1対1で対応 |
| (d) Basic認証パスワードの強化 | (d) 第4項 | 1対1で対応 |
| (e) KEVのCC0本文＋ルートLICENSE（e1／e2） | (e) 第5項（e1／e2） | 1対1で対応。ただし(e1)の前提はRefreshで解消済み（下記） |
| (f) REPORT_DESIGNの等級・閾値・文言 | (f) 第6項 | 1対1で対応 |
| (g) 競合サービスへの提出（同等性測定） | (g) 第7項 | 1対1で対応。Refreshでも「未測定（UNPROVEN）」で不変 |
| (h) Cloud Run Artifact Registryの削除 | (h) 第8項 | 1対1で対応 |
| Refresh「Font embedding」段落 | (l) 第12項 | 番号ゲートには対応なし。Refresh段落のみが出典（下記） |

### APPROVALSにのみある項目（DEPLOY-GATESの番号ゲート／Refreshに対応なし）

- (i) 陳腐化したDockerイメージの削除（第9項）: DEPLOY-GATESに対応ゲートはありません。(b)のディスク空き維持や(h)のCloud Run削除は、ローカルイメージの `docker rmi` を承認しません。Refreshはローカルイメージを列挙するのみで、削除の承認行はありません。
- (j) `probe`／`evaluate` のTypeScript移行の延期解除（第10項）: DEPLOY-GATESに対応ゲートはありません。(b)のビルド承認や(f)の表示実装承認は、延期解除とインターフェース凍結を代替しません。
- (k) 外部CA／OSVへの問い合わせ（第11項）: DEPLOY-GATESに対応ゲートはありません。常時ルールの「無断の外部送信の禁止」や(g)の競合提出、(e)のKEV同梱は、ライブCA／オンラインOSVの承認行を代替しません。Refreshにも該当段落はありません。
- (l) PDFフォント埋め込み（第12項）: 番号ゲート (a)〜(h) にはありません。対応はRefreshの「Font embedding」段落のみです（埋め込みなし・ライセンス判断は人の所有物として未決、という事実認識は両者で一致）。

### Refreshにのみある事実（本書に独立項目・承認行なし — GAP）

- `web-consent-watch.mjs` の不在: Refreshは、ステージ済みエンジン39モジュール（`bin/` 2件＋`src/` 37件）に同モジュールが含まれず、`Dockerfile.basic` の `COPY` 一覧にもなく、W3-155のCOPY修正待ちであることを記します。本書にこの修正を承認する項目はありません。(b)の候補検証に含めるかは未定です。
- 全体スイートの未確定な証拠: Refreshは1494 pass／6 failの報告スナップショットと、静かな状態での再実行待ちを記します。本書に再実行を承認・完了条件とする独立項目はありません。(b)のG1／G2や(j)のテスト証拠として使う前に、再実行結果の要否を確認してください。
- `securi-web-check:bindfix-20261213` 候補: Refreshのみが列挙します。本書(b)はrebuild5／staged系最新候補、(i)は旧タグ5件を扱い、bindfixイメージの保持・削除・反映の扱いは記されていません。

### 時点差と内部不整合のメモ（矛盾ではなく要確認事項）

- 候補イメージの世代: Refreshの列挙（rebuild2／staged2、rebuild4／staged3、web-check bindfix）は確認時点のものです。本書(b)と(i)の在庫（2026-12-13 21:10 JST）はrebuild5とstaged4最新（親セッションでは後継をstaged6と呼称）です。本番イメージ `securi-portfolio:sakura-display-crawl3` が未反映である点は両者で一致します。実施前に実機で対象タグとdigestを再確認してください（本書第2項の注意書きどおり）。
- ゲート(e1)の前提: DEPLOY-GATES本文は `LICENSE-CISA-KEV.txt` が存在しないと記しますが、同書Refreshで `poc/data/kev/LICENSE-CISA-KEV.txt`（7,592バイト）がローカルに存在しステージ済みイメージに含まれることを確認済みと訂正されています。本書(e)はRefresh後の状態に合わせて書かれています。残るのは正式採用の承認判断のみです。
- (i)のタグ数: 本書(i)の本文は削除候補旧タグ5件を挙げますが、手順コマンドは `rebuild3-20261213-amd64` を含む6件のタグ文字列を削除します。`rebuild3` は `rebuild2` と同じイメージIDを共有するため、本文注意書きのとおりセットで判断してください。

---

## Refresh — 2026-12-13（第2回、証拠更新のみ；何も承認せず何も実行していません）

- 本節は追記です。上部の一覧・第1項〜第12項・照合メモは書き換えていません。(a)〜(l) の照合結論は不変です。新しい承認項目は (m)(n) として本節に追加します。
- 基準: 2026-12-13 夜（JST）。digest・arch・hashは実機で確認した値です。SIGILLの項だけは親セッションの報告として明記します。

### (b)更新: healthz候補イメージ（承認行は第2項のまま。反映は別途 (b) 承認が必要）

| 候補 | digest | arch | HEALTHCHECK |
|---|---|---|---|
| `securi-poc-basic:rebuild7-20261213-amd64` | `sha256:73b789a6f2d11c91ed905b5aec70c3ecc6d561171e7d03933ef63ba4755fb97a` | amd64 | あり |
| `securi-engine:staged7-20261213-amd64` | `sha256:7b333973999e3f47b7784f30b8af578a195f8163aa61cbfaa3078e0861891430` | amd64 | あり |
| `securi-web-check:bindfix2-20261213`（`= :bindfix2-20261213-arm64`、同一ID） | `sha256:42ca3c7b56faa2c3e53a2df0f44688df720545af636ca882d7c62f9409ea20cf` | **arm64のみ** | あり（`node healthcheck.js`） |

- basic／engineの `HEALTHCHECK` は `GET /healthz`（認証前に `ok` を返す）を確認する形で、[Dockerfile.basic](/Users/m1/Desktop/securi/poc/deploy/cloud-run/Dockerfile.basic:24)と[Dockerfile.engine](/Users/m1/Desktop/securi/poc/deploy/cloud-run/Dockerfile.engine:53)にあります。アプリ側の入口は [portfolio.mjs](/Users/m1/Desktop/securi/poc/bin/portfolio.mjs:202) です。さくらの就緒確認（`securi-public-ready`）がまだ `/report.pdf` の401をpollしている点は未変更です（[DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md)のM6残件）。
- web-check bindfix2はarm64のみで、amd64版は存在しません。amd64実行はSIGILLでblockedという親報告があり、本書では未再現の報告として扱います。amd64のさくらVPSには反映できません。arm64検証環境でのみ使えます。
- 存在は反映ではありません。本番は `securi-portfolio:sakura-display-crawl4`（`sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b`、2026-12-13切替済み）であり、旧本番 `securi-portfolio:sakura-display-crawl3`（`sha256:220c20199662adaf707c83a0dd5b369b0a5c80789de0a3273514d006897b526f`）はロールバック `securi-crawl3-rollback-20261213` として保全済みです。今後の切り替えには第2項の (b) 承認（G0→G3）とロールバック保全が必要です。候補イメージの世代については、本節の表を含め実施前に実機のタグとdigestを再確認してください（第2項の世代表記は時点の在庫記録であり、現行候補を保証しません）。

### 完了メモ（承認不要）: regex修正とquiet suite

- regex／S7系の不具合: 修正済みと記録されています（[TYPESCRIPT.md](/Users/m1/Desktop/securi/poc/TYPESCRIPT.md:18)「S7系の不具合は修正済みである」）。この修正に新たな承認項目はありません。
- quiet suite: 全1572件中1571 PASS・0 FAIL・1 SKIPでした（`web-feodo-cache.mts` 移行時の再実行、型検査exit 0、生成46モジュール配置済み、[TYPESCRIPT.md](/Users/m1/Desktop/securi/poc/TYPESCRIPT.md:18)）。照合メモの「1494 pass／6 fail・再実行待ち」はこの結果で置き換わります。再実行自体を承認する項目ではありません。

---

## 13. (m) オフラインCRL検証器のインストール — `sudo install`

**何が:** `/tmp/verify-crl-offline`（39,840バイト、2026-12-13 21:27）を、固定パス `/usr/local/bin/verify-crl-offline` にインストールする項目です。宛先は [revocation-process.mjs](/Users/m1/Desktop/securi/poc/bin/revocation-process.mjs:5) が固定し、配線設計は [REVOCATION-WIRING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVOCATION-WIRING.md)にあります。宛先ファイルは現時点で不存在を確認済みです。SHA-256はバイナリ実体で確認しました: `49d181ebbb9c402a2ff62b063c9706095d6813e3ce5a47efcfd4fa06f2be737a`（[REVOCATION-WIRING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVOCATION-WIRING.md)自体は宛先パスを固定しますが、このdigestはまだ載っていません。本節が正本として記録します）。

**なぜ:** `/tmp` は再起動で消えます。固定パスがないと、オフライン検証の実行系が検証器を見つけられません。

**正確な手順と承認内容:**

```bash
shasum -a 256 /tmp/verify-crl-offline
# 49d181ebbb9c402a2ff62b063c9706095d6813e3ce5a47efcfd4fa06f2be737a と一致しない場合は停止してください。
sudo install -m 0555 /tmp/verify-crl-offline /usr/local/bin/verify-crl-offline
shasum -a 256 /usr/local/bin/verify-crl-offline
```

`0555` は全ユーザ読取・実行可、書込不可です。導入後は宛先のhash一致と、検証器の終了コード規約（0＝未失効確認、1＝失効確認、2＝未確認）を確認します。巻き戻しは、実行中の検証ジョブがないことを確認してから `sudo rm /usr/local/bin/verify-crl-offline` です。

```text
Approve (m): install verify-crl-offline sha256:49d181ebbb9c402a2ff62b063c9706095d6813e3ce5a47efcfd4fa06f2be737a to /usr/local/bin/verify-crl-offline on 〈M1|VPS〉 approved.
```

この項目はバイナリの配置のみです。(k)の方式(ii)オフラインCRL配線の実装と、(b)の本番反映は別承認です。配置だけでは本番経路に何も接続されません（本番の取込元はまだありません）。

**先送りした場合のリスク:** 検証器が `/tmp` のみに残り、再起動で失われます。逆にhash不一致のバイナリを固定パスへ入れた場合は停止してください。

---

## 14. (n) journald制限のインストール — 草案conf の反映

**何が:** [journald-securi-limits.conf](/Users/m1/Desktop/securi/poc/deploy/sakura/journald-securi-limits.conf)は草案で、どこにもインストールされていません。中身は `SystemMaxUse=500M`、`SystemKeepFree=1G`、`LogRateLimitIntervalSec=30s`、`LogRateLimitBurst=1000` です。目的は、2GBメモリのさくらVPSでjournalが肥大化してディスクを埋めないことです（VPS-LIMITS-AUDITのL2）。

**正確な手順と承認内容:** VPS上でのみ、rootで、G3規律（本番変更の明示承認と巻き戻し記録）で実施します。

```bash
df -h /
install -m 0644 journald-securi-limits.conf /etc/systemd/journald.conf.d/securi-limits.conf
journalctl --rotate
systemctl restart systemd-journald
journalctl --disk-usage
systemd-analyze cat-config systemd/journald.conf
```

前提: インストール前に `df -h /` で空きを確認してください。ディスクサイズは監査時点でUNKNOWNのため、1Gの空き確保＋500M上限を支えられることを確認してから承認してください。巻き戻しはdrop-inを削除し、`journalctl --rotate` と `systemctl restart systemd-journald` を繰り返します。

```text
Approve (n): install journald-securi-limits.conf on VPS (sakura, securi.aigent-works.com host), window = 〈日時〉 approved.
```

範囲は全unit共通のjournald既定です。unit別の上書きやコンテナログ制限は別承認です。(n)は (b) のイメージ反映を承認しません。

**先送りした場合のリスク:** journalの上限がなく、騒がしいサービスやクラッシュループでディスクが埋まる余地が残ります。逆に `SystemKeepFree=1G` は、空きが1Gを切ると古いログを積極的に消すため、ビルド中のログが早く消えます。

---

## 承認チェックリスト追記（(m)(n)）

| # | 返信に含めるもの | 承認後に行うこと |
|---|---|---|
| 13 (m) | 対象ホスト（M1／VPS）。digestは上記の固定値をそのまま使う | hash照合 → `sudo install -m 0555` → 宛先hash照合 |
| 14 (n) | VPSへの反映承認と時間帯 | `df -h /` 確認 → drop-in配置 → rotate＋再起動 → 使用量確認 |

### 照合メモ追記（(a)〜(l)は不変）

- (a)〜(l)・DEPLOY-GATES (a)〜(h) の対応は上記照合メモのとおり不変です。(m)は (k) の方式選択とは別に、検証器バイナリの配置だけを承認します。(n)は (b) とは別に、journald設定だけを承認します。
- Refresh GAPのうち、全体スイートの未確定証拠は quiet suite 1571/1572 の完了メモで解消しました。bindfix候補の扱いは bindfix2（arm64のみ、amd64はSIGILL blocker）として (b) 更新に記載しました。`web-consent-watch.mjs` の不在は本節でも新規証拠がないためGAPのままです。


