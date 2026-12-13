# DEPENDENCY-GRAPH

- 静的importは約200辺、循環0件 (R01)。動的読込は106箇所/31ファイル (R06-02) のため静的解析では辺が欠ける。
- 逆流: modes.mts→bin/revocation-process (R01-05/R02-05)
- barrel衝突: normalize.mts (ファイル) と normalize/ (ディレクトリ) の同名 (R02-03)
- 機械可読な辺は docs/generated/MODULE-MAP.json のimports/importers相当 (generatorはimportsのみ、逆引きはIDで辿る)
