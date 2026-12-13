# Feodo Tracker・PSBL の取得方法と利用条件

2026-12-13 JST に提供元の公開資料を確認した。フィード自体の取得、アカウント作成、規約への同意操作、問い合わせの送信、診断先や本番への接続は未実施。

## Feodo Tracker

- **データの利用**。abuse.ch の利用規約 §3.4 は Feodo Tracker を CC0 とし、商用・非商用の利用を認める。§4.1 が有料契約の可能性を示す 3 サービスに Feodo Tracker は含まれていない。提供元は正確性を保証していない。 [abuse.ch 利用規約](https://abuse.ch/terms-of-use/) [Feodo Tracker の説明](https://feodotracker.abuse.ch/about/)
- **推奨リストの取得**。公式案内は Plain-Text と JSON のダウンロードリンクを直接公開し、利用条件として abuse.ch の利用規約を参照している。規約 §2.1 はプラットフォームへのアクセスを認証済み利用者に限り、本文の対象一覧に Feodo Tracker を含める。§3.4 はデータ利用の例外を定めるが、推奨リストの静的ダウンロードを §2.1 から除外する記載は確認できなかった。 [推奨リスト案内](https://feodotracker.abuse.ch/blocklist/) [利用規約 §2 と §3](https://abuse.ch/terms-of-use/)
- **別の認証経路**。Spamhaus の abuse.ch API とリアルタイムフィードは認証を要求する個別サービス。リアルタイムフィードには Feodo Tracker が含まれるが、現在の静的 Plain-Text ダウンロードと同じデータ形式・提供条件は確認できなかった。 [Spamhaus API](https://abusech-docs.spamhaus.com/api-reference) [リアルタイムフィードの接続仕様](https://docs.spamhaus.com/real-time-feeds/docs/source/10-Protocol/400-Protocol.html)
- **鮮度と適用範囲**。公式案内は生成間隔を 5 分、更新間隔の目安を 5〜15 分とする。利用規約 §7.3 は大量自動取得を禁じる。公式 FAQ は、対象マルウェア群の活動停止により現在のデータセットが空になっていると説明する。この説明は今回の原本件数・配信時刻の実測を伴わない。 [公式案内](https://feodotracker.abuse.ch/blocklist/) [公式 FAQ](https://feodotracker.abuse.ch/faq/) [利用規約 §7.3](https://abuse.ch/terms-of-use/)

**運用判断**。供給元から「静的な推奨リストの認証なし取得が既存規約で許可される」と確認できるか、既存承認の範囲で使える認証済み経路を提示されるまで、実データの取得と更新ジョブは保留する。ローカル照合に使う場合は、許可された経路、取得日時、配信元の生成日時、原本 SHA-256、件数を記録する。空・期限切れ・未設定の入力は、現行実装どおり未照合として扱う。

## Passive Spam Block List（PSBL）

- **明示されている利用**。公式 How-To は誰でも使えると記載し、メールサーバーからの DNSBL 照会、SpamAssassin での利用、プレーンテキストの rsync 取得を案内する。PoC の端末内照合では、利用条件を確認済みの配布ファイルを使う。 [公式 How-To](https://psbl.org/howto/)
- **公開資料で未確認の範囲**。公式 How-To、About、FAQ には、ファイル再配布、商用の診断サービスにおける顧客への照合結果提供、取得・照会の上限、料金を個別に定めた記載を確認できなかった。FAQ が説明する Spamikaze のソフトウェアライセンスは、PSBL のデータや対象サービスの利用条件を確認する根拠には含めていない。 [公式 How-To](https://psbl.org/howto/) [公式 About](https://psbl.org/about/) [公式 FAQ](https://psbl.org/faq/)
- **観測の意味**。掲載は、主に該当 IP からスパムトラップにメールが届いた記録に基づく。公式 FAQ は誤検出や動的 IP における過去の利用者の影響を説明している。メール送信に使う IP の照合結果として扱う。 [公式 FAQ](https://psbl.org/faq/)

**運用判断**。認められた取得手段を用いた端末内照合は現行範囲に含む。Cloud Run への同梱・再配布、商用サービスの顧客向け結果表示、定期取得の具体的な上限は提供元確認まで保留する。必要な問い合わせ事項は、ファイルや派生一覧の複製範囲、個別照合結果の顧客提供、出典文言、取得・照会の上限、料金。

## 経路の選択

| 経路 | 提供元の案内 | 現行の扱い |
|---|---|---|
| Feodo の静的推奨リスト | 公式案内の Plain-Text は `/downloads/ipblocklist_recommended.txt`、JSON は `/downloads/ipblocklist_recommended.json` にリンクしている。確認したのは案内ページのリンク先のみ。 [公式案内](https://feodotracker.abuse.ch/blocklist/) | §2.1 が静的ファイルにどう適用されるか、利用可能な認証経路とともに提供元へ確認する。照合対象の IP を送る必要はない。 |
| Spamhaus の Feodo リアルタイムフィード | 認証付きのイベント配信。提供元には 30 日間の試用申込があり、商用の継続条件は別途確認が必要。 [接続仕様](https://docs.spamhaus.com/real-time-feeds/docs/source/10-Protocol/400-Protocol.html) [試用申込案内](https://portal.spamhaus.com/auth/account-setup?ps=abuse.ch_RT) | 購読条件の承認とイベントからスナップショットへの変換が必要。静的リストの代替入力としては保留する。 |
| PSBL の公開 rsync | `psbl-mirror.surriel.com::psbl/psbl.txt` を公開手順で案内している。 [公式 How-To](https://psbl.org/howto/) | 現行と同じ端末内利用の範囲で、配布ファイルを取得し、取得時刻と SHA-256 を添えて `PORTFOLIO_LOCAL_PSBL` で読む。ローダーの上限は 4 MiB、取得から 48 時間まで。 |
| PSBL の DNSBL | `psbl.surriel.com` への照会をメールサーバー向けに案内している。 [公式 How-To](https://psbl.org/howto/) | 診断に使うと照合対象の IP に由来する問い合わせが第三者に送られる。現行のローカル照合経路を使う。 |
