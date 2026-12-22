# GitHub Actions無料枠最適化・CI/CD継続性改善（2026-12-22）

前提: GitHub無料プランを維持し、有料契約はしない。必須セキュリティ検査は
削除・弱体化しない。ワークフロー改修はローカル実装・批評レビュー・是正を経てpush済み（2026-12-22承認）。

## 1. GitHub Actions停止原因の確定

- 2026-12-22 10:50Z頃から全リポジトリのジョブがランナー割当なしで失敗/滞留。
- ジョブ注記（APIで確認）: *"The job was not started because recent account payments
  have failed or your spending limit needs to be increased"*。
  **直接の停止原因は支払い/上限（spending limit）の失敗**であり、単純な
  無料2,000分の超過ではない（課金分換算は12/14に2,000を超えた後も12/22まで稼働）。
- 消費実績（12/1–12/22、課金換算 ceil分、サンプル集計）: 合計 約7,040分。
  内訳上位: theme QA 2,515 / demo quality 1,544 / theme lint 685 /
  securi security-policy 492（12/22の検証バースト）/ securi poc-checks 369 /
  securi nightly 333 / theme pipeline 292 / theme deploy-controlled 252。
  12/1–12/12は約243分と静かで、12/20–22の3日間で約4,531分を消費した。
- 参考: monitoringの `*/15` cronは実際に約5%しか配送されておらず
  （2880回/月ではなく約150回/月・約200分）、理論値での試算は過大である。

## 2. 無料枠内での継続見通し（試算）

前提を明示する。定期系（配送実績ベース）: monitoring 約210分/月、
securi nightly（日次→週次へ改修後）約170分/月、demo nightly 約150分/月、
demo-audit 約10分/月。合計 約540分/月。
イベント駆動系は開発ペース依存で、12/1–12/12の静かなペースでは全社で
約600分/月相当だった。改修後（§3）の1イベントあたりコスト低減（約4割減）と
合わせ、**静かなペースでは合計 約1,200分/月と無料枠内に収まる見通し**。
一方、12/20–22のようなバースト月は超過しうる（§5の警告と§4の緊急経路で対応）。

## 3. 実施した最適化（ローカル実装済み・push承認待ち）

| 対象 | 改修 | 効果の見込み |
|---|---|---|
| push/PR二重実行 | 非ゲートCI（theme qa/lint/pipeline/design-quality、demo quality）はpushを `main` のみに限定。PRは従来通り全対象 | ブランチpushとPRの重複実行を排除 |
| 重いE2E | theme qa `e2e` / demo `docker-e2e` を「push(main)/dispatch/PR→main」かつ差分フィルタ（写真・テンプレート・契約ファイル等を含む広い対象）に限定。dispatchは強制実行 | docsのみの変更等で数十分のE2Eを回避 |
| 定期実行 | securi mutation nightly: 日次→週次（月曜）、timeout 60→35分 | 約1,250→約170分/月（日次継続時比） |
| SBOM/全履歴スキャン | 頻度は維持（security-policy内の必須ゲートのため）。1回あたり数十秒〜2分で、削減対象ではない | 強制力を維持 |
| キャッシュ | 既存のsetup-node/setup-goキャッシュを維持（追加の最適化は不要と判断） | - |
| 枠の警告 | `actions-usage-check.yml` を3リポジトリに追加（週次）。過去30日のホスト実行分をAPI集計し、1,200分超で警告Issueを起票/更新 | 枯渇前の可視化 |

維持した強制力: security-policy（pushはmain/develop＋PR全対象）、secret-scan、
全履歴gitleaks、semgrep、SBOM、ポリシーチェッカー。E2Eと定期mutationは
ゲートではなく品質系であり、削減対象はそちらに限定した。

批評レビューで当初案の3点を是正した: (1) 緊急迂回は期限付き・理由分離に再設計
（§4）。(2) E2Eフィルタを初期案から全レンダリング対象へ拡大し、dispatch強制と
PR→main実行を許容。(3) monitoringのself-hosted移行は権限面の指摘を受けて撤回
（GitHub-hostedのまま。配送率は低いが費用も約200分/月と小さい）。

## 4. CI停止時の安全な緊急リリース経路（v2: 自己申告の廃止）

自己申告（dispatch時の表明値）に依存する設計は廃止した。緊急時も
**デプロイランナー自身が対象SHAを再検証**する:

1. 管理者が `vars.EMERGENCY_DEPLOY_APPROVED` に失効日（YYYY-MM-DD、7日以内）を設定し、
   `vars.EMERGENCY_CHECKER_SHA` に検証に使うsecuriのコミットSHAを固定する
2. dispatch（expected_shaによるSHA一致は従来通り必須。緊急理由は台帳に記録される）
3. ゲートがCI証跡の欠如を検出した場合のみ、ランナー上で対象ツリーに対し
   チェッカー4種＋回帰テスト＋gitleaks（ピン留めバイナリ、作業ツリー走査）
   ＋semgrep（ピン留めイメージ）を実行し、全て成功した場合のみ通過する
4. 通過時に **対象ツリーのtarハッシュ（sha256）・SHA・実行者・理由・各検査の
   終了コード** を記録し、`emergency-evidence` アーティファクトとして保存する
5. **一回限り**: サーバー側の台帳Issue（タイトルに失効日を含む）を起票して
   消費を記録し、同一窓での再利用を拒否する（ランナー上の消費ログも併用）。
   API自体のエラー時は迂回できない（失敗）
6. 復旧後、変数を削除する。同一アカウントの侵害者は台帳Issueの起票権限も
   持つため、完全な独立性は無料プランの範囲では得られない残存リスクとして明示する

運用者が従来どおり手元で単体テスト一式（PHPUnit等）を実施し、結果を
リリース記録に添付すること。ただしゲートの通過条件はランナー側の
再検証結果であり、申告だけでは通過しない。

## 4b. Actions停止時にも機能する利用量監視

- `scripts/security/actions-usage-local.py`（securi）: 開発Mac上で
  `gh` CLIのAPI読み取りにより3リポジトリのホスト実行分を30日分集計し、
  閾値超過時にmacOS通知を出す。Actionsが停止していても動作する。
- ハートビート: 実行のたびに `~/.cache/aigent-actions-usage/last-run.json`
  を更新し、前回実行から10日超が経過していたら「監視自体の停止」を通知する。
- 定期実行の雛形: `com.github.aigent.actions-usage.plist`（launchd用テンプレート）。
  インストール（`__HOME__`置換＋`launchctl bootstrap`）はマシン設定変更にあたるため承認事項。
- GitHub Actions側の週次ウォッチドッグ（`actions-usage-check.yml`）は併用するが、
  枠超過時は止まるため、ローカル版が正式な監視とする。

## 5. 無料枠回復後のクラウド再検証計画

1. 正常系: 各リポジトリのmainでsecurity-policy成功Runを取得（themeは未取得分）
2. 異常系（検証ブランチで実施しマージしない）: ダミー秘密→gitleaks失敗、
   privilegedなCompose→policy失敗、ゲートジョブ削除→WF-REQUIRED-GATE失敗
3. E2E差分フィルタの振る舞い: docsのみ変更のpushでE2Eがskipされ、PHP変更で
   実行されることを確認。`workflow_dispatch` での強制実行も確認
4. デプロイ拒否の模擬: 対象外refへのdispatchでジョブがskipされること、
   および変数なしの本番dispatchではCI証跡がない限り進まないこと（本番デプロイ自体は行わない）
5. 緊急経路の模擬（本番デプロイは行わない）: 証跡のないSHAへのdispatchが
   緊急窓なしでは拒否され、窓ありでもランナー再検証の結果に依存することを確認
6. 結果をCI_SECURITY_VERIFICATION.md §7へ追記

## 6. self-hostedランナーの権限最小化（現状と残課題）

- 現状: 本番デプロイのみが開発Mac上のself-hostedランナーを使用。
  チェッカーが許可リスト外のself-hosted利用とtimeoutなしのself-hosted
  ジョブをFAIL化済み（2026-12-22追加）。
- 実施可能な最小化（承認後に適用）: ランナー専用ユーザー（非管理者・sudoなし）
  への移行、ランナーの自動更新ポリシーの明示。どちらもマシン設定変更のため承認事項。
- 専用ユーザー移行手順（手順書のみ・実施は別途判断）:
  1. 管理者で新規標準ユーザー `aigent-runner` を作成（sudo権限なし）
  2. 旧ランナーを停止・登録解除し、新ユーザーでMacにランナーを再登録
     （対象リポジトリはthemeのみ、ラベルは現行と同一）
  3. デプロイに必要な到達性を確認（ネットワーク/Docker不要であること、
     SSH鍵は環境シークレット経由で従来通り注入）
  4. 旧ユーザー側のランナー関連プロセス・トークンを破棄
  5. 移行後もチェッカーの許可リスト（timeout必須含む）が有効であることを確認
- 残課題: 専用ランナーへの分離（前回提示の方式4）。無料枠の範囲では
  Mac現行が前提となるため、侵害時の到達リスクは残存リスクとして明示する。

## 7. 承認待ち項目（操作単位）

1. 上記ワークフロー改修一式のpush（securi/demo/theme。対象ファイルは
   承認提示時に列挙）。ロールバックは旧版への差し戻しコミット。
2. `vars.EMERGENCY_DEPLOY_APPROVED` の運用（失効日設定は緊急時のみ・7日以内）。
3. 利用量監視のlaunchd登録（マシン設定変更。雛形は同梱）。
4. ランナー専用ユーザーへの移行（マシン設定変更）。
5. spending limit/支払い失敗の解消（アカウント側の手続き。金額設定は課金判断にあたるため本書では扱わない）。

判定: ローカル検査基盤 Conditional GO / クラウドCI Conditional GO（枠回復後の
再検証が条件）/ CI/CD全体 NO-GO（マージ制御とランナー分離は未解消）。
