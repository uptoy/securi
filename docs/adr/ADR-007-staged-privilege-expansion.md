# ADR-007 権限境界の段階的拡大（PoCの公開診断と正式サービスの権限確認）

- 状態: 採用中（PoC方針の追認。正式サービスでの権限確認の追加は将来の別承認）
- 対象範囲: 公開診断の受付（`poc/src/web-audit-routes.mts`）、同意台帳（`poc/src/web-consent.mts`、`poc/src/web-consent-store.mts`）、CLIの対象範囲強制（`poc/src/policy.mts`）

## 背景

Securi の権限境界は、初期の「自社サイトと検証環境だけ」という設計から、段階的に広がってきた。

- PoC の現行姿勢では、登録・DNS・ファイル認証なしで公開ドメインの受動診断を許可する構成がある。公開設定チェック（`PORTFOLIO_AUDIT_PUBLIC_LOOKUP=1`）を有効にした環境では、登録されていない公開ドメインにも HTTPS の証明書・ヘッダーと公開DNSの簡易チェックを実行できる（`poc/README.md` の本番公開版の節、`docs/specifications/API.md` の環境変数表）。公開診断の接続は、DNS解決→全件非公開検査→固定IP・ポート443・リダイレクト不追従の受動観測に限られる（`docs/security/SECURITY-POLICY.md` §1.1、`SECURITY-POLICY.md` の要約は `AGENTS.md`）。
- 能動的チェックは検証環境（Lab）と自社ホストに限られる。CLI入口の境界は Basic 認証ではなく対象の分類であり、`poc/src/policy.mts` の `classifyTarget` と `assertModeAllowed` が正本である（`docs/security/AUTHORIZATION.md` 冒頭）。Lab実行の接続状態は `docs/specifications/OSS-INTEGRATION.md` に従う。
- 同意台帳には受け皿（seam）が既にある。`createAuditRoutes` は `consentStore` を受け取り、受付時に `loadByHost` で確認し、実行時は `getById` の再読込ゲッターを診断へ渡す（`poc/src/web-audit-routes.mts`）。`poc/bin/portfolio.mjs` はゲート有効時に `buildConsentStore` のストアを診断設定へ渡す。CLI経路も同一台帳・ストアで確認を通す（`docs/security/CONSENT-POLICY.md`）。ただし本番配信での有効化は別承認であり、既定のインストーラは同意台帳を有効化しない。

## 問題

初期の禁止事項として書かれた境界と、段階的に広がった公開診断の実態が混ざっている。このままでは、将来の正式サービスで権限確認（登録・DNS・ファイル認証など）を足すときに、追加先と承認の要否が分からない。

## 比較した選択肢

### 選択肢 A: 段階的拡大を追認し、権限確認の受け皿を固定する（採用）

- PoCの現行姿勢（認証なしの公開受動診断、能動チェックはLabと自社のみ）を追認する。
- 将来、正式サービスで権限確認を追加する場合の受け皿は、Web経路の admission（`web-audit-routes` の `consentStore` 確認）と同意台帳ストアに固定する。追加は本ADRの再検討と別承認を要する。

### 選択肢 B: 初期の全面拒否へ戻す

- 登録済みホスト以外をすべて拒否する初期設計へ戻せば境界は単純になるが、公開診断の経路（公開検索の派生モードや固定IP接続）は既にコードにあり、戻す根拠は現時点で示されていない。

### 選択肢 C: 正式サービス前提で権限確認を即時必須化する

- 公開診断にも登録・DNS・ファイル認証を必須にすれば将来形へ早く寄せられるが、PoCの目的である公開設定チェックの検証が止まる。権限確認の方式（何を正とするか）も未決定である。

### 選択肢 D: 記録なしで運用を継続する

- 拡大の経緯をADRに残さなければ、禁止事項と現行実態の混線は解消しない。

## 採用方針

選択肢 A を採用する。本ADRの決定は「PoCの段階的拡大を追認し、将来の権限確認の受け皿を admission と同意台帳に固定する」ことであり、正式サービス化そのものも、本番での同意台帳の有効化も決めない。

- 公開診断は受動観測に限る。能動的チェックの対象拡大は本ADRに含めない。
- 権限確認の追加は、受付時の確認（admission）と実行時の再確認（ゲッター）の両方に掛け、確認を迂回する経路を作らない。
- 本番有効化の可否は [APPROVAL-REGISTRY](../operations/APPROVAL-REGISTRY.md) の別承認に従う。

## 採用理由

- 公開診断の受動観測は、固定IP・証明書検証・リダイレクト不追従というコード上の境界で守られており、認証なしでも対象への副作用がない範囲に限られている。
- 受け皿は既にコードにある。受付時と実行時の二重確認、実行中の再読込による取消し対応は、権限確認を追加するときの土台として使える。
- 段階を分けることで、PoCの検証結果を正式サービスの要件判断に使える。急いで必須化すると、検証自体が止まる。

## 不採用理由

- 選択肢 B は、既に存在する公開診断経路とその安全境界を捨てる判断であり、本ADRでは根拠が示されていない。
- 選択肢 C は、権限確認の方式が決まる前にPoCの検証範囲を狭める。
- 選択肢 D は、D19-10（権限境界の段階的拡大が記録されていない）の解消にならない。

## トレードオフ

- 認証なしで公開ドメインを診断できる間は、悪用時の説明責任の範囲を利用規約側で扱う必要がある。
- 権限確認を追加するときは、受付・実行・CLIの三経路への反映が必要になる。片方だけの確認は迂回路になる。
- 台帳なしでは同意検証が走らない経路が残る（台帳を設定した環境でのみ許可条件に届く）。この事実を利用者に誤認させない説明が要る。

## 影響範囲

- 認証・認可の記述: `docs/security/AUTHORIZATION.md` と `docs/security/SECURITY-POLICY.md` の同意ゲートの節、`docs/security/CONSENT-POLICY.md` を同時に訂正する変更を要する。
- 診断モードの語彙: `docs/specifications/DIAGNOSTIC-MODES.md` の Web/CLI の区別を崩さない。
- 運用: 同意台帳の本番有効化は別承認（[APPROVAL-REGISTRY](../operations/APPROVAL-REGISTRY.md)）。有効化の手順はコードと設定で確認し、本ADRは手順の正本ではない。

## 承認

- 本ADRは owner の PoC方針（2026-12-14、推奨承認）に従い、同意台帳の本番有効化を別承認として分離したうえで、段階的拡大の追認と受け皿の固定を正式化したものである。本番有効化の承認ではない（根拠は [APPROVAL-REGISTRY](../operations/APPROVAL-REGISTRY.md)）。

## 再検討条件

- 正式サービス化に伴い権限確認（登録・DNS・ファイル認証など）を追加するとき。
- 同意台帳の本番有効化が別承認されたとき。
- 公開診断の対象範囲（登録なしで許可する範囲）を変更するとき。

## 根拠（コードとの照合先）

- `poc/src/web-audit-routes.mts`（`CreateAuditRoutesOptions.consentStore`、受付時の `loadByHost`、実行時の `getById` ゲッター、`appendDenial`）
- `poc/bin/portfolio.mjs`（`isConsentGateEnabled`、`buildConsentStore`、診断設定への `consentStore` の受け渡し）
- `poc/src/policy.mts`（`classifyTarget`、`assertModeAllowed`）
- `docs/security/SECURITY-POLICY.md`（公開診断の接続先と同意ゲートの節）、`docs/security/AUTHORIZATION.md`、`docs/security/CONSENT-POLICY.md`
- `docs/specifications/DIAGNOSTIC-MODES.md`、`docs/specifications/API.md`（`PORTFOLIO_AUDIT_PUBLIC_LOOKUP`）、`docs/specifications/OSS-INTEGRATION.md`
- `docs/operations/APPROVAL-REGISTRY.md`（2026-12-14 の承認区分）
