# 公開 JavaScript の SBOM 照合

**現状は未照合。** 現行チェックアウトの Vite manifest は `assets/main-C9GSz7TK.js` を列挙し、そのローカルファイルの SHA-256 は `a4723aebddbf74c54f73a0af40cf930d99597c4b906816e60e5529bcead24f67`。Vite の出力と個別配信 JS は別に転送され、保存済みの現行診断には配信応答ごとの SHA-256 がない。デプロイ済みの成果物と構成部品を結び付ける SBOM も確認できなかった。したがって、このチェックアウトの package-lock、Vite ファイル名やローカル SHA-256 から配信中のバージョンは確定しない。

## 入力と照合

`node bin/verify-site-sbom.mjs deployment.json bom.cdx.json observation.json` はローカルの3ファイルを照合する。操作する管理者が出所を確認して承認した入力だけを用いる。

- `deployment.json` は `schema: "aigent-site-sbom/1"`、`releaseId`、UTC の `deployedAt`、`sbomSha256`、`artifacts: [{ url, sha256, componentRefs }]`。ビルドから配信する成果物そのものをハッシュ化し、そのファイルに含まれる構成部品の識別子だけを紐付ける。
- `bom.cdx.json` は CycloneDX JSON 1.5〜1.7。参照元は各部品の `bom-ref`、版は `version`。本体の SHA-256 が `sbomSha256` と一致する必要がある。 [CycloneDX JSON リファレンス](https://www.cyclonedx.org/docs/1.7/json/)
- `observation.json` は同じ `schema`、UTC の `observedAt`、`artifacts: [{ url, sha256 }]`。デプロイ後、別の承認済み工程で取得した配信応答に基づくこと。SHA-256 は HTTP の転送用圧縮を復号した JS 本文のバイト列を使う。改行、最小化、文字コードの正規化はしない。

HTTPS の登録済み自社ホストの JS を、クエリ文字列を含む URL と SHA-256 の両方で照合する。JSON 出力ではクエリを除き、`matched` の行だけに構成部品と版を出す。観測漏れ・ハッシュ不一致はそれぞれ `not-observed`・`digest-mismatch`、対応する出荷情報のない観測は件数にまとめる。照合では通信せず、入力元の署名や配信取得の正当性は別の工程で確認する。現行の Web 診断・採点・CVE・KEV・EOL 判定への反映は行わない。
