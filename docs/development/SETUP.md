# SETUP

前提: Node >=22 (poc/.nvmrc)。cwdは poc/。

```
cd poc && npm ci
SECURI_OWN_HOST=example.test npm test   # 単体実行も同形で環境変数を付ける
```

- vendored再取得は tools/fetch-vendored.sh (root4はFETCH_ROOT4=1ゲート、tools4はtree検証済)。fresh cloneの完全再現手順はD17-02で不足と指摘済みで、本書も完全ではない。
- Lab実ツール (nuclei/zap/trivy等) はPATH/固定パス依存。未導入でも単体テストはfakeで通る設計 (R20-04)。
