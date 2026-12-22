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

## 4. CI停止時の安全な緊急リリース経路

前提: `vars.EMERGENCY_DEPLOY_APPROVED` に**失効日（YYYY-MM-DD、7日以内）を設定**
し、dispatch時に `emergency_verified=true` を明示した場合のみ、CI成功証跡の
欠如（枠超過等）に対してゲートが警告付きで通過する。API自体のエラー時は
迂回できず失敗する。SHA一致と実行者記録（actor）は従来通り必須。

リリース前にローカルで以下を実施し、結果をリリース記録に添付すること:

1. 対象SHAを新規checkoutし、チェッカー4種＋回帰テストを実行（全通過）
2. gitleaksで全履歴を走査（0件）
3. semgrepで対象スコープを走査（0件）
4. 対象リポジトリの単体テスト一式（theme PHPUnit / demo Go / securi poc）
5. 記録: SHA、実施時刻、各コマンドの終了コード、実行者名
6. 管理者が失効日付き変数を設定 → dispatch（expected_sha必須照合）
7. 復旧後ただちに変数を削除する（設定しっぱなしにしない）

この経路でも本番認証情報は通常CIに渡らない（production環境スコープの維持）。

## 5. 無料枠回復後のクラウド再検証計画

1. 正常系: 各リポジトリのmainでsecurity-policy成功Runを取得（themeは未取得分）
2. 異常系（検証ブランチで実施しマージしない）: ダミー秘密→gitleaks失敗、
   privilegedなCompose→policy失敗、ゲートジョブ削除→WF-REQUIRED-GATE失敗
3. デプロイ拒否の模擬: 対象外refへのdispatchでジョブがskipされること、
   および変数なしの本番dispatchではCI証跡がない限り進まないこと（本番デプロイ自体は行わない）
4. 結果をCI_SECURITY_VERIFICATION.md §7へ追記

## 6. self-hostedランナーの権限最小化（現状と残課題）

- 現状: 本番デプロイのみが開発Mac上のself-hostedランナーを使用。
  チェッカーが許可リスト外のself-hosted利用をFAIL化済み。
- 残課題（承認事項）: 専用ランナーへの分離（前回提示の方式4）。無料枠の
  範囲ではMac現行が前提となるため、侵害時の到達リスクは残存リスクとして明示する。

## 7. 承認待ち項目（操作単位）

1. 上記ワークフロー改修一式のpush（securi/demo/theme。対象ファイルは
   承認提示時に列挙）。ロールバックは旧版への差し戻しコミット。
2. `vars.EMERGENCY_DEPLOY_APPROVED` の運用（失効日設定はリリース時のみ）。
3. spending limit/支払い失敗の解消（アカウント側の手続き。金額設定は課金判断にあたるため本書では扱わない）。

判定: ローカル検査基盤 Conditional GO / クラウドCI Conditional GO（枠回復後の
再検証が条件）/ CI/CD全体 NO-GO（マージ制御とランナー分離は未解消）。
