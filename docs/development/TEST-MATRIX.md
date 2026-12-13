# TEST-MATRIX

機械生成の対応は docs/generated/MODULE-MAP.json の tests_direct を参照。本書は分類のみを置く。

- 直接テストなし6件 (generator実測): carpathian-projection / detect/fingerprints / normalize/wapiti / web-carpathian-feed / web-dnssec-unbound / web-feodo-cache — 間接経路があるため「未テスト」と断定しない (D16-04)。
- bin/*.mjs の多くはimportでなくsubprocess実行で担保される (D16-05)。import解析だけで無テストと判定しない。
- 低カバレッジのbin検証系と主CLI入口はR20-06参照。
