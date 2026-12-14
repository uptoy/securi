# METRICS（運用計測の分母定義）

Securi の利用状況計測は、サーバー側のプロセス内カウンタのみで構成する。外部解析サービスへの送信は行わない（別途承認なしに送信しない）。個人情報（IP・URL・ホスト名）はカウンタにもログにも含めない。方式名（`public-simple` / `public-detailed` / `public-honkaku` / 登録方式名 / `unspecified`）だけを区分キーにする。

実装: `poc/src/web-audit-routes.mts` の `bumpAuditMetric` / `auditMetricsSnapshot`。各イベントで stderr に `securi_metric event=<event> mode=<mode> count=<累計>` の1行を出す（失敗しても診断を壊さない）。カウンタはプロセス内メモリのため再起動で0に戻る。長期集計はこのログ行を収集して数えること（保存期間は運用側の運用ログ方針に従う）。

## イベントと分母

| イベント | 数える時点 | 分母の意味 |
| --- | --- | --- |
| `started` | 診断ジョブを受付けて台帳に登録した直後（検証・同意・受付制限を通過したものだけ） | 診断開始率の母数 |
| `completed` | 診断が完了しレポートを保持した時点 | 完了率 = completed ÷ started（同一プロセス内で見る） |
| `failed` | 診断が失敗として確定した時点（証明確認失敗・中断・同意喪失・確定的拒否・実行失敗） | 失敗率 = failed ÷ started |
| `pdf` | `report.pdf` を GET で正常に返した時点（HEADは数えない） | PDF取得率 = pdf ÷ completed |

注意:

- 完了率・失敗率・PDF取得率は同一プロセスのライフサイクル内での比である。再起動を跨ぐと分母がずれるため、長期比較には stderr ログの累計行から再集計する。
- 期限切れで結果が開けないケースは `failed` には数えない（維持期間切れは完了後の状態変化）。
- Web Vitals（表示速度の実測）はこの計測には含まれない。ブラウザ側計測の導入は beacon 送信先の承認が別途必要であり、本書の範囲外。
