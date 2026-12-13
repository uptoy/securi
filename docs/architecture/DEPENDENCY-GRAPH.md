# DEPENDENCY-GRAPH

- 静的importの辺は docs/generated/MODULE-MAP.json の imports から数える (辺数を転記しない)。循環の有無は R01 の結論を参照し、現行は同JSONで再計算する。動的読込は同JSONの静的解析に現れないため辺が欠ける (R06-02。動的読込の箇所数も転記しない)。
- 逆流: modes.mts→bin/revocation-process (R01-05/R02-05)
- barrel衝突: normalize.mts (ファイル) と normalize/ (ディレクトリ) の同名 (R02-03)
- 機械可読な辺は docs/generated/MODULE-MAP.json のimports/importers相当 (generatorはimportsのみ、逆引きはIDで辿る)
