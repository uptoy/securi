# OSV オフライン照合モジュール（検証環境向け）

## 目的と適用範囲

- 本モジュールは検証環境（lab）向けのオフライン照合に限る。本番同梱・本番実行を前提としない。
- OSV のオンライン照会 API は、照会対象の依存情報を外部へ送信するため本番採用しない。本モジュールはネットワークにもファイルシステムにも一切アクセスしない（import なしの純粋関数のみ）。
- 利用者（検証環境側の呼び出しコード）が、事前にローカルへ配置した OSV エクスポート（JSON 群）を読んで構造として渡し、lockfile から抽出した依存一覧と突き合わせる。lockfile の解析と JSON ファイルの読み込み自体は呼び出し側の責任であり、本モジュールの範囲外である。

## ファイル

- `osv-offline-matcher.mjs` — 純粋関数のみの照合モジュール
- `../../test/lab-osv-matcher.test.mjs` — `node:test` によるテスト

## 入力

### 依存一覧

```js
[{ name: "lodash", version: "4.17.20", ecosystem: "npm" }]
```

- `name` / `version` / `ecosystem` を持つオブジェクトの配列。
- 名前照合は大文字小文字を区別しない。PyPI の名前は PEP 503 の規則（区切り文字を `-` に統一）で正規化する。
- ecosystem は小文字化して比較する（`pip` は `pypi`、`golang` は `go` とみなす）。

### 脆弱性レコード

OSV 形式のレコードを構造として受ける。

```js
[{
  id: "GHSA-xxxx-yyyy",
  aliases: ["CVE-2021-23337"],
  affected: [{
    package: { name: "lodash", ecosystem: "npm" },
    ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }],
  }],
}]
```

- `affected[].package.name` / `package.ecosystem` で対象パッケージを示す。簡略形として `affected: [{ name, ecosystem, range }]` も受け付ける。
- `id` が無いレコードは、先頭の alias を脆弱性 ID として使う（alias も無い場合は `(missing-id)`）。

## バージョン範囲の判定範囲

判定できるのは単純な不等式（`<`、`<=`、`>=`）のみである。それ以外は判定保留（undetermined）となり、安全とはみなさない。

| 入力 | 判定 |
| --- | --- |
| 文字列範囲 `">=1.0.0 <2.0.0"`、`"<4.17.21"`、`"<=1.0.0"` | 全制約を満たすかで判定 |
| OSV events の `introduced`（`"0"` 以外） | `>= introduced` |
| OSV events の `introduced: "0"` | 下限なし |
| OSV events の `fixed` | `< fixed` |
| OSV events の `last_affected` | `<= last_affected` |
| `versions` 明示リスト | バージョンがリスト内にあれば一致 |
| `>`、`=`、`^`、`~`、`||`、ワイルドカード等の複合範囲 | 判定保留 |
| OSV events の `limit`、未知の event キー | 判定保留 |
| range type が `ECOSYSTEM` / `SEMVER` 以外（例: `GIT`） | 判定保留 |
| 解釈できない依存バージョン（ドット区切りの数値以外） | 判定保留 |

- バージョン比較は先行する `v` と末尾の `+build` メタデータを無視し、不足セグメントは 0 とみなす。`-prerelease` は通常の semver 順序で扱う。
- 複数の range、および `versions` リストは和集合として扱う。どれか 1 つが一致すれば一致候補、一致が無く保留があれば保留、全て不一致なら対象外。

## 出力

`matchDependencies(dependencies, vulnerabilities)` は次を返す。

- `candidates`: 一致候補と判定保留の一覧（入力順）。各要素は脆弱性 ID（`vulnerabilityId`）、`aliases`、対象依存（`dependency`）、`package`、`status`（`"affected"` / `"undetermined"`）、範囲根拠（`rangeBasis`）、理由（`reason`）を持つ。
- `matches`: `candidates` のうち `status` が `"affected"` のもの。
- `undetermined`: `candidates` のうち `status` が `"undetermined"` のもの。判定保留は安全の意味ではない。
- `summary`: `{ dependencies, vulnerabilities, affected, undetermined }` の件数。

名前が一致しても ecosystem がどちらか一方で不明な場合は、黙って対象外にせず判定保留として出す。ecosystem が両側とも判明していて異なる場合のみ、一致候補に含めない。入力配列・入力オブジェクトは変更しない。

## 使い方

```js
import { matchDependencies } from "./osv-offline-matcher.mjs";

const result = matchDependencies(dependencies, vulnerabilityRecords);
for (const candidate of result.candidates) {
  // candidate.vulnerabilityId / candidate.dependency / candidate.rangeBasis
  // candidate.status === "undetermined" の場合は理由を確認すること
}
```

## 検証

```bash
cd poc
node --test test/lab-osv-matcher.test.mjs
```

ネットワークアクセスは不要であり、モジュールにもテストにも外部参照はない。

## 限界と注意

- エクスポートの鮮度と完全性は呼び出し側の責任である。本モジュールは古いエクスポートを理由に「安全」と判断しないが、そもそもレコードに含まれない脆弱性は検出できない。
- 対応する ecosystem の別名は上記の最小限のみである。lockfile 側の表記ゆれは呼び出し側で寄せること。
- `affected` を持たないレコードは照合対象が定まらないため候補に出ない。エクスポート検証は呼び出し側で行うこと。
- 本モジュールは検証環境専用であり、本番のテーマ・プラグインへの同梱や本番環境での実行を前提としない。
