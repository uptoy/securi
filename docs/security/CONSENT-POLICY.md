# CONSENT-POLICY

現行の意図と既知の欠陥を分けて書く。欠陥を仕様として固定しない。

意図:
- 対象ホストの同意記録に基づき診断範囲 (passive/detailed等) を判定する (web-consent.mts/web-mode-policy.mts)
- 取消後は通信を止める。監視はweb-consent-watch.mts

同意ゲートの既定動作 (R09-01 / R09-02 修正済み):
- Web経路: 台帳ファイル (`PORTFOLIO_CONSENT_FILE`) が設定されれば、同意ゲートは既定で有効。`PORTFOLIO_CONSENT=1` は従来どおりファイル必須、`PORTFOLIO_CONSENT=0` だけが明示的な無効化。ゲート有効時は全診断モードで対象ホストと診断種別 (simple/public系は passive-check、detailed系は content-check) に有効な記録が必須で、送信時 (admission) と実行時 (run) の両方で確認し、実行中は記録を再読込して取消しで中断する。
- CLI経路 (`bin/diagnose.mjs` / `src/modes.mjs`): Web経路と同一の台帳ファイル・ストアで、simple / tls / detail の実行前に同じ確認を通す。台帳が設定されていなければ従来どおり (自社・検証環境の範囲強制は policy が担う)。`bin/diagnose-shared.mjs` も同じゲートを通す。
- 移行: 台帳ファイルだけを設定して `PORTFOLIO_CONSENT=1` を付けていなかった配信は、同意記録が無い対象で診断が拒否されるようになる。移行時は対象ホストの有効な同意記録を先に台帳へ登録するか、移行期間中だけ `PORTFOLIO_CONSENT=0` (ゲート無効) を明示する。台帳ファイルを未設定の配信は無変更。

修正済み (CODE-REVIEW-FINDINGS で RESOLVED):
- R09-03 並行書込みでの取消し復活 (AL11-F3): 台帳書込みにファイルロックを追加済み
- R09-04 取消し検出の盲目期間: 再検証間隔の短縮と非同期再検証で対処済み
- R09-05 中断後も裏で通信し得る工程 (R15-04同根): 中断信号の伝播と工程競合 (raceWithAbort) で対処済み。ただし transport 内部の競合については台帳に残留注記があるため、仕様として固定しない

新規コードで同意確認を迂回しないこと。consentRecord===undefined の扱いを変える場合はR09原簿の再現条件で検証する。
