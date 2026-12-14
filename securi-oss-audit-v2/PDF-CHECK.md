# PDF check — poc generation paths (read-only)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Date: 2026-12-13. Scope: `poc/` PDF/HTML generation only. No code was edited.
One safe local synthetic render was run (offline fixture, `/tmp` output only).
No network, no production probe, no scan.

## Verdict

- The production portfolio PDF is a hand-built, uncompressed PDF 1.7 written
  by string concatenation in `poc/src/web-report.mjs`. It has **no embedded
  fonts** and **no link annotations**. URLs and internal jumps exist only as
  printed text.
- A second, legacy Chrome headless path (`bin/diagnose.mjs`,
  `bin/build-portfolio-demo.mjs`) prints HTML to PDF with Skia. That path
  embeds subset fonts. Docs describe this Chrome path as if it were the only
  one. That description is now wrong for the portfolio routes.
- Page count is dynamic input-dependent pagination. Docs page numbers are
  run snapshots, not code guarantees. The "deduplicated to 14 pages" claim
  (`RESUME.md:317`) holds only for full finding bodies. Summary repetition
  (cover priorities, item-score rows) is by design and still repeats titles.

## 1. Toolchain map — two paths

### 1a. Hand-built writer (portfolio / Cloud Run / offline / evidence)

| Fact | Evidence |
|---|---|
| Entry points | `renderAuditPdf` `poc/src/web-report.mjs:825-828`; `renderExecutionEvidencePdf` `poc/src/web-report.mjs:830-838` |
| Writer | `buildPdf(pages)` `poc/src/web-report.mjs:840-871` — builds catalog/pages/font objects as ASCII strings, xref table by byte offset (`:862-870`), returns `Buffer.from(pdf,'ascii')` |
| Version / size | `%PDF-1.7`, A4 `595x842` (`poc/src/web-report.mjs:855`), uncompressed content streams (`:856`) |
| Layout | `createPdfLayout` `:491-560`; cover `:497-504`; sections `pdfCover:579`, `pdfSummary:647`, `pdfCategories:661`, `pdfInventory:689`, `pdfFindings:720`, `pdfSimpleResults:742`, `pdfGaps:766`, `pdfModeComparison:617`; assembly `pdfPages:804-823` |
| Callers | `poc/src/web-audit-routes.mjs:239` (stores `record.pdf`), served `:266-268` as `application/pdf` attachment `diagnosis.pdf`; `poc/bin/diagnose-shared.mjs:20,24`; `poc/bin/diagnose-offline.mjs:142,149`; `poc/bin/render-engine-profile.mjs:512,516` (execution.pdf) |
| Dependencies | None. `poc/package.json` lists only `typescript` (dev). No PDF library is imported anywhere in `poc/src` |
| HTML twin | `renderAuditHtml` `poc/src/web-report.mjs:420-437` shares `buildAuditReportModel` (`poc/src/web-score.mjs`); CSP `default-src 'none'` (`:429`); links via `link()` `:96-98`, internal anchors via `anchorLink()` `:104-106` |

### 1b. Chrome headless print (legacy CLI diagnose + portfolio demo)

| Fact | Evidence |
|---|---|
| Diagnose path | `toPdf()` `poc/bin/diagnose.mjs:121-138` — Chrome `--headless=new --print-to-pdf`, proxy `127.0.0.1:9`, no header/footer; called `:279`; failure feeds exit code `:291-297` |
| Demo path | `printPdf()` `poc/bin/build-portfolio-demo.mjs:90-114` — `sandbox-exec` + Chrome, macOS only (`:91`), checks `%PDF-` header (`:107`) |
| Docs describing this path | `poc/DESIGN.md:106` (AC7: Chrome headless, confirm page count); `poc/README.md:110` ("PDF は Chrome headless"); `poc/README.md:203,215` |

A reader who follows `poc/README.md:110` will inspect the wrong files for
the live portfolio PDF. The live bytes come from §1a.

## 2. Synthetic render actually run

Method: offline Node script in `/tmp` importing `renderAuditPdf` with a
7-check synthetic report (`synthetic.example`, modeled on the `full`
fixture in `poc/test/web-report.test.mjs:22-64`). Output to `/tmp` only.
Inspected with Poppler 26.09.0 (`pdfinfo`, `pdffonts`, `pdftotext`).

| Output | Bytes | `/Count` | `/Type /Page` | Annots | URI | FontFile |
|---|---|---|---|---|---|---|
| simple | 46,404 | 4 | 4 | absent | absent | absent |
| detailed | 85,767 | 7 | 7 | absent | absent | absent |
| default (no mode) | 78,189 | 6 | 6 | absent | absent | absent |

- `pdfinfo`: Pages match `/Count`; page size `595 x 842 pts (A4)`; PDF 1.7;
  no Producer/Creator/Title metadata (writer emits none, `web-report.mjs:843`).
- `pdffonts` (both modes):

  ```
  HeiseiKakuGo-W5-UniJIS-UTF16-H  CID Type 0  UniJIS-UTF16-H  emb=no sub=no uni=no
  Courier                        Type 1      Standard        emb=no sub=no uni=no
  ```

- `pdftotext -layout` extracts Japanese correctly under Poppler (via the
  UniJIS CMap) but inserts line breaks inside long words (for example
  `未確 / 認`). `poc/bin/verify-cloud-run.mjs:97` already warns that PDF
  text extraction inserts whitespace in labels/URLs/decimals. Extraction
  in other viewers/tools is unverified (see §5).
- Same fixture as HTML: 39 `<a href=...>` anchors. PDF: 0 annotations.
  Every HTML link collapses to plain text in PDF.

Cross-check on pre-existing outputs (read-only):

- Hand-built sample `poc/out/mode-comparison-cover.okAPC8/simple.pdf`
  (20,541 bytes): PDF 1.7, A4, 3 pages, same two fonts `emb=no`;
  `strings` grep: `/Annots` 0, `/URI` 0, `FontFile` 0. Conclusive
  because hand-built streams are uncompressed.
- Chrome sample `poc/out/detail-127.0.0.1_3000_-20261213-200440-8d38/report.pdf`
  (363,078 bytes): Producer `Skia/PDF m158`, PDF 1.4, letter `612x792`,
  2 pages; `pdffonts` shows subset `HiraginoSans-W7` `emb=yes sub=yes`.
  Its `/Annots` count via `strings` is 0 but **inconclusive** — Chrome
  compresses object streams, so plain-text grep cannot prove absence.
  Do not cite the Chrome sample for or against link annotations.

Existing test coverage: `poc/test/web-report.test.mjs:187-207` checks
`%PDF-1.7`, `/Count [2-9]`, UTF-16BE evidence, xref offsets, stream
lengths. `:128-129` checks simple pages < detailed pages. `:71-79`
decodes PDF text by regex over `BT...Tj` runs. No test asserts fonts,
annotations, `/Info`, or visual rendering.

## 3. Implemented vs missing

### Implemented (hand-built path)

- Full report from one display model: cover with grade/coverage/priorities,
  summary cards, radar (vector paths, `pdfRadar:562-577`), item scores,
  product/CVE/EOL inventory, findings with evidence expanded, gaps
  appendix, scope, method, standards references, mode comparison.
  Assembly order: `pdfPages:804-823`.
- Correct xref/offset bookkeeping for the uncompressed file
  (`buildPdf:862-870`); `/Length` per stream (`:856`); footer
  `"<page> / <total>"` plus audience label appended after layout
  (`:821-822`; total is stable because layout is complete before mapping).
- Dynamic pagination: `ensure()`/`newPage()` (`:495-512`), heading
  keep-with-next sizing (`:524-530`, `:664`), findings row-height guard
  (`:730-731`). Long findings taller than one page are split by line
  (`write:513-523` falls through to per-line `ensure`).
- Text encoding discipline: ASCII runs in Courier hex, Japanese in
  UTF-16BE hex (`textLine:470-481`, `utf16Hex:466-468`); control/format
  chars replaced (`wrap:452`). Whole file is ASCII (`:861`), so byte
  offsets stay valid.
- External (sales) audience suppression is shared with HTML
  (`buildAuditReportModel` audience; test `web-report.test.mjs:302-313`).

### Missing — font embedding

- Japanese font F1 is a **predefined CID font**, not embedded:
  `HeiseiKakuGo-W5-UniJIS-UTF16-H` Type0 → CIDFontType0
  (`web-report.mjs:845-847`). The FontDescriptor (`:847`) has no
  `/FontFile`, `/FontFile2`, or `/FontFile3` key. Comment at `:841`
  states the intent: "lets a PDF viewer substitute its Japanese fonts."
  Rendering therefore depends on the viewer's Japan1 substitution.
- ASCII font F2 is standard-14 `/Courier` (`:848`), never embedded by
  definition. `pdffonts` reports `emb=no` for both (see §2).
- No `/ToUnicode` CMap is emitted (`uni=no`). Poppler still extracts via
  UniJIS; other extractors copy/search behaviour is unproven.
- This matches prior admissions: `RESUME.md:231` ("日本語CIDフォントは
  未埋め込み"), `securi-oss-audit-v2/WAVE1-DELTA.md:37` (item 24, grep
  0 hits, still open). It does **not** meet
  `securi-oss-audit-v2/24-UI-REPORT-QUALITY.md:2`, which requires
  verifying 日本語フォント埋込. Embedding needs a licence/dependency
  decision (WAVE1 item 24 suggests OFL Noto Sans JP with subsetting);
  that decision is human-owned and was not taken here.

### Missing — link annotations

- Zero `/Annots` arrays, zero `/Link` annotations, zero `/URI` actions,
  zero named destinations in the hand-built writer. Grep over
  `poc/src/web-report.mjs` and all of `poc/src` + `poc/bin`: 0 hits.
  Page objects carry only `/Type /Page /Parent /MediaBox /Resources
  /Contents` (`web-report.mjs:855`); there is no `/Annots` slot to fill.
- Consequences, each visible in code:
  - External references print as text: CVE href
    (`pdfInventory:703`), finding reference/source URLs
    (`findingLines:715-716`), standards URLs (`pdfMethod:800`),
    gap source URLs (`pdfGaps:774`). Clickable in no viewer; the reader
    must select/copy. Long URLs also wrap mid-token (`wrap:441-464`).
  - HTML internal jumps (`#rpt-findings`, `#check-*`, category evidence
    anchors — `web-report.mjs:104-106,187-188,205,239,252`) have no PDF
    equivalent. PDF prints contributor IDs as text (`pdfCategories:672`,
    `pdfInventory:694`). No GoTo actions, no outline/bookmarks either
    (catalog is one line, `:843`).
  - HTML keeps real `<a target=_blank rel=noopener>` (`:97`); PDF parity
    tests compare text content only (`web-report.test.mjs:241-257`),
    so link loss is invisible to the suite.
- Same open item: `WAVE1-DELTA.md:37`, spec requirement
  `24-UI-REPORT-QUALITY.md:2` (PDFリンクを検証).

### Missing — metadata and accessibility

- Catalog has `/Lang (ja-JP)` only (`:843`). No `/Info` (Title/Author/
  Creator), no `/Metadata` XMP, no `/StructTreeRoot`, no marked content.
  `pdfinfo` confirms: no Title/Producer, `Tagged: no`. Screen-reader
  support in PDF is therefore absent; the HTML twin is the accessible
  artifact. (Chrome path opposite: `Tagged: yes`.)

## 4. Page-count and duplicate claims vs code

Docs page numbers (all run-specific snapshots, input-dependent):

| Claim | Source | Code reality |
|---|---|---|
| 10-page PDF matches screen | `RESUME.md:67` | No fixed count in code; `Count` = `kids.length` (`web-report.mjs:859`) |
| Simple 20 pp / detailed 21 pp, visually checked | `RESUME.md:231,242` | Plausible for that input; not reproducible from code alone |
| Simple 4 pp / detailed 26 pp | `RESUME.md:265` | Same — different input (14-row comparison added) |
| 29 pp → 14 pp after dedup redesign | `RESUME.md:317` | See below |
| 18 pp, then 19 pp (example.com detailed) | `RESUME.md:320,329` | Same — crawl items added pages |

- Code sets no page-count target. Pagination emerges from `ensure()`
  thresholds (`web-report.mjs:510-512`) and content volume. Synthetic
  check (§2): 7-check fixture → simple 4 pp, detailed 7 pp, and the test
  invariant simple < detailed (`web-report.test.mjs:129`) holds.
- Duplicate-content claim (`RESUME.md:317`: gaps once, as appendix).
  Code check: `pdfFindings` renders only `verified`/`inferred` groups
  (`web-report.mjs:721`); `pdfGaps` renders `model.unconfirmed` +
  `model.notApplicable` (`:766-778`); `pdfSimpleResults` renders
  `observed/missing/review` then calls `pdfGaps` (`:744,763`). The model
  partitions by status (`web-score.mjs:879,965-968`; HTML partition
  `web-report.mjs:349-360`), so full finding bodies do not repeat across
  findings/gaps sections. **That part of the claim is supported.**
- What still repeats by design: cover priority actions repeat finding
  title + impact + recommendation (`web-report.mjs:605-614`, again in
  findings `:734-737`); item-score rows repeat titles (`:680-683`);
  category contributor IDs repeat finding IDs (`:672`). In the §2
  detailed render the token `CSP` occurs 7 times in extracted text.
  So "only once" is true for evidence bodies, false for titles/IDs if
  read literally. Any future page-count promise must state which layer
  it counts.
- Chrome-path page counts (AC7, `DESIGN.md:106`) measure a different
  renderer (letter vs A4, browser fonts). Do not mix Chrome page counts
  with hand-built counts in one claim.

## 5. Exact verification steps remaining

No further render is needed to prove §§2–3 for the hand-built path.
The following remain open, in order:

1. **Font-embedding decision (human).** Choose an embeddable Japanese
   font + licence + subsetting approach (WAVE1 item 24). Then:
   `pdffonts` must show `emb=yes` for every font, and a visual render
   on a system without Japanese fonts (for example a minimal Linux
   viewer) must still show glyphs, not blanks/tofu.
2. **Link annotations.** Add `/Annots` with `/Link` + `/URI` for each
   printed URL and GoTo/named destinations for internal jumps.
   Verify with a decompressing inspector (for example
   `mutool show`, `qpdf --qdf`, or `pdftk dump_data`) that annotation
   count equals printed-URL count, and click-test 3 external + 2
   internal links in two viewers. `strings` grep is sufficient only
   while streams stay uncompressed.
3. **Text extraction/search.** With `/ToUnicode` (or embedded subset
   widths), run `pdftotext -layout` and a second extractor; assert a
   long URL and a Japanese phrase round-trip without inserted spaces.
   Current Poppler output already breaks words across lines (§2).
4. **Visual page proof.** Render each page to PNG
   (`pdftoppm -r 110`) and eyeball: cover (no overflow past the dark
   band, `web-report.mjs:498-501`), radar/labels (`:562-577`), mode
   comparison table (`:617-645`), one split finding, footer totals.
   Repeat for simple and detailed, internal and external audiences.
   No PNG proof exists in this check; `RESUME.md` visual claims
   (§4 table) were not re-performed.
5. **Chrome-path annotations (if that path is kept).** Decompress one
   Chrome PDF (`qpdf --qdf`) before claiming link presence/absence.
   Decide whether `bin/diagnose.mjs` remains supported or is retired;
   then fix `poc/README.md:110` and `DESIGN.md:106` to name the live
   hand-built path (§1a).
6. **Regression tests to add with any fix:** font `emb=yes` assertion,
   annotation-count assertion, `/Count` equals `pdfinfo` Pages,
   simple-pages < detailed-pages (already at
   `web-report.test.mjs:129` — keep).

## Evidence index

- Writer: `poc/src/web-report.mjs:439-871` (fonts `:845-848`, catalog `:843`).
- Serving: `poc/src/web-audit-routes.mjs:239,266-268`.
- Chrome paths: `poc/bin/diagnose.mjs:121-138`, `poc/bin/build-portfolio-demo.mjs:90-114`.
- Tests: `poc/test/web-report.test.mjs:71-79,128-129,187-207,241-257`.
- Open-item record: `securi-oss-audit-v2/WAVE1-DELTA.md:37`;
  requirement: `securi-oss-audit-v2/24-UI-REPORT-QUALITY.md:2`.
- Synthetic artifacts from this check (regenerable, in `/tmp`):
  `pdf-check-simple.pdf`, `pdf-check-detailed.pdf`, `pdf-check-default.pdf`;
  generator script `/tmp/pdf-check-render.mjs`.

## 6. Update 2026-12-13 — W3-79 /ToUnicode CMap (appended; history above unchanged)

Result: the hand-built writer now emits a `/ToUnicode` CMap, so the earlier
`uni=no` finding in §§2–3 no longer applies to F1. Font embedding is unchanged
and still licence-blocked (see below).

- **Emission.** `buildPdf` in `poc/src/web-report.mjs` writes object 7 as the
  `/ToUnicode` stream (`<< /Length ... >> stream ... endstream`). The F1
  Type0 font object references it as `/ToUnicode 7 0 R`
  (`HeiseiKakuGo-W5-UniJIS-UTF16-H`, `/Encoding /UniJIS-UTF16-H`).
- **Mapping.** `pdfToUnicodeCMap` builds an identity mapping: each entry is
  `<XXXX> <XXXX>`, because under UniJIS-UTF16-H the character code is itself
  the UTF-16BE code unit. The character set is collected from the F1 text
  actually drawn per page (`pdfF1Characters`), sorted by code point, so only
  rendered characters are listed.
- **Structure.** Entries are emitted in `bfchar` blocks of at most 100
  (`beginbfchar` / `endbfchar`, chunk size 100), in an
  `/Adobe-Identity-UCS` CMap (`/CMapType 2`).
- **Verification (Poppler).** `pdffonts` now reports `uni=yes` for
  `HeiseiKakuGo-W5` (previously `uni=no` in §2). `pdftotext -layout` returns
  exact Japanese matches for the checked phrases.
- **Verification (second extractor).** `pypdf` extraction agrees with the
  Poppler result on the same Japanese text.
- **Astral exclusion.** Characters above the BMP (code point `> 0xFFFF`,
  including surrogate-pair emoji) are excluded from the CMap. Reason: Poppler
  rejects 4-byte surrogate `bfchar` entries and truncates the rest of the run
  at the emoji. BMP Japanese text is unaffected. Excluded characters fall back
  to the encoding-based extraction path in extractors.
- **Scope limit — embedding still blocked.** `/ToUnicode` changes copy-paste
  and search/extraction only (`uni=no` → `uni=yes`). It does not embed glyphs:
  F1 remains a predefined CID font with no `/FontFile*`, and rendering on a
  system without Japanese fonts still depends on viewer substitution. The
  font-embedding decision in §5 item 1 (licence plus subsetting) remains open
  and human-owned; W3-79 does not close it.

## 7. Final inventory 2026-12-13 — `poc/demo/report.pdf` (read-only)

Scope: read-only inventory of the existing file only. No regeneration, no
render, no code edit. Tools: Poppler 26.09.0 (`pdfinfo`, `pdffonts`,
`pdftotext`), `strings`, Python `pypdf` 7.1.0 for corroboration. `pdftk`,
`qpdf`, and `mutool` are not on this host's `PATH`; annotation counts below
therefore use `strings` plus byte-regex plus `pypdf`, which is conclusive
here because the file's content streams are uncompressed.

File: `poc/demo/report.pdf`, 127,978 bytes (125K), modified
2026-12-13 21:06:09 JST. MD5 `902ea65cfc680c2ad7e8d998bd7b33b9`;
SHA-256 `e127d2404621d7786c252de1a95e8092da1ac8ce888a9e725e76f97a70365a23`.
Header `%PDF-1.7`. The target shown in the report is
`https://synthetic.example/`, consistent with a demo fixture.

### `pdfinfo`

| Field | Value |
|---|---|
| Pages | 8 |
| PDF version | 1.7 |
| File size | 127,978 bytes |
| Page size | 595 x 842 pts (A4); MediaBox/CropBox/BleedBox/TrimBox/ArtBox all `0 0 595 842` |
| Page rot | 0 |
| Encrypted | no |
| Tagged | no |
| Metadata Stream / Custom Metadata | no / no |
| Form / JavaScript / UserProperties / Suspects | none / no / no / no |
| Optimized | no |
| Title/Author/Creator/Producer | none emitted (`pypdf` metadata is `None`) |

Raw `/Count 8` and the 8-entry `/Kids` list agree with `pdfinfo` Pages.
Catalog is `/Type /Catalog /Pages 2 0 R /Lang (ja-JP)` only: no `/Info`,
no `/Metadata`, no `/Outlines`.

### `pdffonts`

```
name                                 type              encoding         emb sub uni object ID
------------------------------------ ----------------- ---------------- --- --- --- ---------
HeiseiKakuGo-W5-UniJIS-UTF16-H       CID Type 0        UniJIS-UTF16-H   no  no  yes      3  0
Courier                              Type 1            Standard         no  no  no       6  0
```

- `HeiseiKakuGo-W5-UniJIS-UTF16-H`: `emb=no`, `sub=no`, `uni=yes`.
  The Type0 object carries `/ToUnicode 7 0 R` (object 7, 5 `bfchar`
  blocks of at most 100, `/Adobe-Identity-UCS` / `/CMapType 2`), so the
  §6 `uni=yes` state holds for this file. Glyphs are still not embedded.
- `Courier`: `emb=no`, `sub=no`, `uni=no` (standard-14 Type 1, never
  embedded by definition).
- `FontFile` / `FontFile2` / `FontFile3` count is 0 in the raw bytes.

### Annotations (`strings` + `pypdf`)

This file differs from the §2 synthetic renders, which had zero
annotations. `poc/demo/report.pdf` contains 41 link annotations, all
`/Type /Annot /Subtype /Link` with `/Border [0 0 0]` and an
`/A << /S /URI /URI (...) >>` action. There are no `/Dest` or `/GoTo`
internal destinations (count 0 each) and no outline/bookmarks.

| Page (1-based) | `/Annots` entries | Objects |
|---|---|---|
| 1 | 1 | 24 |
| 2 | 0 (no `/Annots` key) | — |
| 3 | 4 | 25–28 |
| 4 | 11 | 29–39 |
| 5 | 7 | 40–46 |
| 6 | 4 | 47–50 |
| 7 | 2 | 51–52 |
| 8 | 12 | 53–64 |
| Total | 41 | 7 `/Annots` arrays |

Three independent counts agree at 41: `strings` grep (7 `/Annots`
arrays, 41 `/Subtype /Link`, 41 `/URI`), raw-byte regex over the same
file, and `pypdf` page walk (1+0+4+11+7+4+2+12 = 41, `pypdf` outline
empty). Distinct URIs: 21. The set is: `https://synthetic.example/`;
`https://www.cve.org/CVERecord?id=CVE-2099-10001` and `...10002`;
`https://owasp.org/projects/secure-headers-project`;
`https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy`
and `.../Set-Cookie`;
`https://www.rfc-editor.org/rfc/rfc5280.html`, `rfc6376.html`,
`rfc6960.html`, `rfc7208.html`, `rfc7208.html#section-4.6.4`,
`rfc9110.html#section-10.2.2`, `rfc9325.html`, `rfc9325.html#section-3.1`,
`rfc9989.html`, `rfc9989.html#section-4.10`;
`https://www.w3.org/TR/2023/CRD-mixed-content-20230223/`;
`https://github.com/RetireJS/retire.js/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/repository/jsrepository-v6.json`;
`https://www.cisa.gov/known-exploited-vulnerabilities-catalog`;
`https://endoflife.date/jquery`; `https://psbl.org/howto/`.
URLs that appear twice (inventory row plus finding body) carry two
annotation objects with the same URI at different `/Rect`s.

### `pdftotext -layout` — Japanese sample lines (exact)

Poppler extraction returns the Japanese phrases intact (8/8 checked
phrases also present via `pypdf`). Verbatim layout lines include:

```
Web セキュリティ設定レポート
評価基準｜OWASPのHTTPヘッダー資料・IETF RFCなどを参考。配点はSecuri独自。
経営者向け要約
総合評価：B（72 / 100）
優先する改善
P2   コンテンツ読み込みの制限（CSP）（設定なし）
未確認の項目（3件）
```

Layout still breaks long lines mid-token, as in §2. For example the
cover line extracts as two lines, `診断結果 20 項目 ／ 判定済み 16 項目 ／ 未確認 3 項目 ／ 対象外 1 項目 ／ 診断カバー率 80`
followed by `.0%（判定済み ÷ 全項目）`, and long URLs split across lines.
`/ToUnicode` fixes character mapping; it does not fix line-break
insertion in `-layout` output.

### Bottom line for this file

8 pages, PDF 1.7, A4, 127,978 bytes. Japanese font `uni=yes` but
unembedded; Courier unembedded; zero `FontFile`. 41 external `/URI`
link annotations present, zero internal destinations, zero bookmarks,
no document metadata, untagged. Font embedding (§5 item 1) remains the
open decision; the earlier zero-annotation statement in §§2–3 no longer
describes this artifact.
