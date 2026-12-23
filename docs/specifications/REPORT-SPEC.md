# REPORT-SPEC

- Web画面/HTML/PDFは同一モデル buildAuditReportModel を共有 (R19で整合確認済みの骨格)。面ごとの差分はR19/D15原簿。
- 禁止語 (正本は policy.mts BANNED_PHRASES。語数は転記しない) + 営業向け追加語。検査対象面と非対象面はD14-04参照。
- 免責文の正本はコード `REPORT_DISCLAIMER` (`poc/src/web-score.mts`)。草案 ([REPORT_DESIGN](../history/REPORT_DESIGN.md) §6) の末尾文言はコードと食い違うため正本にしない。面ごとの変形はD14-05。
- PDFは手書きエンジン (web-report.mts内。R06-07 で肥大指摘。行数は docs/generated/MODULE-MAP.json を参照し転記しない)。フォントは data/fonts NOTO subset。マスキングはSECRET-HANDLING.md。

## PDF 生成の二経路 (D15-03)

表示モデルは同一でも、PDF の生成方式は二経路ある。混同しない。

| 経路 | 入口 | 方式 |
|---|---|---|
| Web/共有診断のPDF | `web-report.mts` の `renderAuditPdf` | 手組みPDF。日本語は埋め込み Noto Sans JP サブセット (`poc/data/fonts/`、OFL)、ASCII は Courier。サブセットが読めない環境でのみ非埋め込みの HeiseiKakuGo CID フォールバック。Web画面、共有診断 (`diagnose-shared`)、見本生成が使う |
| 旧CLI専用のPDF | `poc/bin/diagnose.mjs` の `toPdf` | Chrome headless の `--print-to-pdf`（Skia）でHTMLから印刷する。外部接続はローカルプロキシで止める |
- 既知の不整合 (未修正): 簡易PDFの情報欠落 (R19-01)、外部提示PDFへの等級理由混入 (R19-02/D15-05)。仕様として固定しない。
