# REPORT-SPEC

- Web画面/HTML/PDFは同一モデル buildAuditReportModel を共有 (R19で整合確認済みの骨格)。面ごとの差分はR19/D15原簿。
- 禁止語6語 (policy.mts BANNED_PHRASES) + 営業向け追加語。検査対象面と非対象面はD14-04参照。
- 免責文の正本はREPORT_DESIGN.md §必須文。面ごとの変形はD14-05。
- PDFは手書きエンジン (web-report.mts内、約922行 R06-07)。フォントは data/fonts NOTO subset。マスキングはSECRET-HANDLING.md。
- 既知の不整合 (未修正): 簡易PDFの情報欠落 (R19-01)、外部提示PDFへの等級理由混入 (R19-02/D15-05)。仕様として固定しない。
