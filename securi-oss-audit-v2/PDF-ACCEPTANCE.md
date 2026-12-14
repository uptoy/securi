# PDF acceptance check — spec 08 layout conditions

Date: 2026-12-13 23:36–23:40 JST. Scope: `poc/` hand-built PDF writer
(`renderAuditPdf` in [web-report.mjs](../poc/src/web-report.mjs)) against
[08-report-and-scoring.md](../securi-spec-v3/securi-spec-v3/08-report-and-scoring.md)
PDF品質， plus the improved conditions: modeLabel and coverage on page 1,
gaps appendix after findings, masking, long-URL containment.
Prior inventory: [PDF-CHECK.md](PDF-CHECK.md) (its `/tmp/pdf-check-*`
artifacts predate the footer fix below; do not reuse them as current proof).

Method: fresh renders from the existing test fixture (`full`, 20 synthetic
checks in [web-report.test.mjs](../poc/test/web-report.test.mjs:21)),
simple via `selectModeChecks(..., 'simple')` + `auditMode:'simple'`,
detailed via `auditMode:'detailed'`. Harness (regenerable, throwaway):
`/tmp/pdf-acceptance/gen.mjs`, probe `/tmp/pdf-acceptance/probe.py`.
Tools already on PATH, nothing installed: Poppler 26.09.0
(`pdfinfo`/`pdffonts`/`pdftotext`/`pdftoppm`), `pypdf` 7.1.0 as second
extractor. Page images were rendered with `pdftoppm -r 110` and viewed:
simple p1, detailed p1 (before and after the fix), detailed p2 (cards and
radar), detailed p4 (findings), detailed p9 (comparison table), long-URL
p5. Other pages have text and geometry evidence only.

## Verdict summary

| Condition (spec 08 unless noted) | Verdict | Evidence below |
|---|---|---|
| A4 portrait | PASS | `595 x 842 pts` both modes |
| Page counts simple < detailed | PASS | simple 5 pp, detailed 9 pp (`pdfinfo` = `/Count` = page objects) |
| modeLabel + coverage on page 1 (improved) | PASS | visual + both extractors, both modes |
| Gaps after findings (improved) | PARTIAL | gaps precede scope/method; comparison table is last |
| Japanese text not garbled (/ToUnicode) | PASS | `uni=yes`; exact phrases in Poppler and `pypdf` |
| Japanese font embedded | FAIL | `emb=no`; viewer substitution, licence decision open |
| Long URL containment / fixed table columns | PASS | max drawn x = 543.6 pt < 550 pt margin; 244-char URL wraps |
| Evidence excerpt ≤ 5 lines | FAIL | detailed bodies print ~9–11 lines; no omission marker |
| Footer host/JST date/rule version/page on every page | PASS after fix in this check | was FAIL; fixed, tested, viewed |
| Masking identical on screen/PDF (09) | FAIL at model/PDF layer | 7/7 canaries plaintext; upstream masking exists |
| No external fetch during PDF generation | PASS | pure in-memory string build, no network imports |
| Same model for HTML/PDF (T10) | PASS | 58/58 tests in the two report test files pass |

## 1. Generation and page counts

Post-fix renders (footer fix changes no pagination: footer text is appended
after layout in `pdfPages`):

| PDF | Bytes | Pages (`pdfinfo`/`/Count`) | Link annots | Distinct URIs |
|---|---|---|---|---|
| simple | 78,026 | 5 | 28 | 17 |
| detailed | 141,427 | 9 | 41 | 21 |
| longurl stress (21 checks) | 150,241 | 9 | 50 | 22 |

`pdfinfo` agrees with `/Count` and the `/Type /Page` count in each file.
Simple < detailed holds, matching the invariant already asserted in
[web-report.test.mjs](../poc/test/web-report.test.mjs:136) and the hard
counts at lines 294–295 of the same file (simple 5, detailed 9) — those
expectations still pass unchanged after the footer fix.

## 2. Page 1: modeLabel and coverage (improved condition) — PASS

Viewed images of page 1 for both modes, and text from both extractors:

- Simple page 1 shows `診断モード　簡易診断` and
  `診断結果 20 項目 … 診断カバー率 89.5%（判定済み 17 ÷ 対象 19 項目）`.
- Detailed page 1 shows `診断モード　詳細診断` and
  `診断結果 21 項目 … 診断カバー率 85.0%（判定済み 17 ÷ 対象 20 項目）`.
- `pdftotext -layout -f 1 -l 1` and `pypdf` page-1 text both contain the
  label and the coverage line (whitespace-normalized).
- Legacy reports without `auditMode` also get `詳細診断` (model default in
  [web-score.mjs](../poc/src/web-score.mjs:920)); covered by the existing
  tier-label test, which passes.

> **Correction (AK87, 2026-12-14):** The coverage values in the first
> two bullets above are updated to current `full` fixture output
> (verified 2026-12-14 via `buildAuditReportModel` under
> `SECURI_OWN_HOST=example.test`): simple 89.5% (17 ÷ 19, 20 checks),
> detailed 85.0% (17 ÷ 20, 21 checks), grade B (75 / 100) in both modes (drafted §2 meaning: B = 軽微な注意。見直しを推奨する).
> Superseded values from the original 2026-12-13 run: simple 88.9%
> (16 ÷ 18, 19 checks), detailed 84.2% (16 ÷ 19, 20 checks). The PASS
> verdict is unchanged: the condition requires the mode label and
> coverage on page 1, not these exact percentages. §1 byte/page figures
> remain the original-run record and were not part of this correction.

Cover whitespace: the cover ends near mid-page and body sections start on
page 2 by design (`newPage` after `pdfCover`). Not a defect.

## 3. Japanese text and fonts

- `pdffonts` (both modes, post-fix): `HeiseiKakuGo-W5-UniJIS-UTF16-H`
  `emb=no sub=no uni=yes`; `Courier` `emb=no sub=no uni=no`.
- Extraction: checked phrases (`Webセキュリティ設定レポート`,
  `経営者向け要約`, `優先する改善`, `未確認の項目 3件`,
  `コンテンツ読み込みの制限`, detailed-only `有効期間を確認しました`)
  extract exactly under Poppler `pdftotext -layout` and under `pypdf`
  (whitespace-normalized). No garbling. Simple mode omits per-check
  evidence text by design, so the HSTS evidence phrase is detailed-only —
  that is content selection, not encoding loss.
- Caveat: `-layout` output still inserts line breaks inside long words and
  URLs because wrapping splits tokens. `/ToUnicode` fixes character
  mapping, not break insertion. Copy/search of a wrapped URL needs
  whitespace removal (see §4).
- Font embedding FAIL vs spec 08 (`日本語フォントを埋め込む`): F1 is a
  predefined CID font with no `/FontFile*`. Viewed renders show glyphs
  because Poppler substitutes locally; a viewer without Japanese fonts is
  unverified and expected to depend on substitution. This is the
  licence/subsetting decision already recorded open in
  [PDF-CHECK.md](PDF-CHECK.md) §5 item 1. Not fixable in this layout
  check; no font was embedded here.

## 4. Long URLs, table columns, margins — PASS with notes

Geometry was measured from content streams, not eyeballed: for every
`Tj` run, right edge = x + Σ char widths (F1: 1.0×size, F2 Courier:
0.6×size). Right text margin is x=550 on the 595 pt page.

- Simple: 712 runs, max right edge 543.6 pt, 0 runs past 550.
- Detailed: 1,399 runs, max 543.6 pt, 0 past 550.
- Stress PDF with a 244-character URL (evidence, observed value and
  `sourceUrl`): 1,439 runs, max 543.6 pt, 0 past 550. The URL wraps
  mid-token at the indented left edge (viewed p5) and the full URL
  reconstructs exactly in `pypdf` text after whitespace removal.
  Link fragments per wrapped piece point at the same URL (50 annots).
- Comparison table (viewed detailed p9): fixed columns 245/130/130,
  all cells inside the table, no clipping.
- Cards and radar (viewed detailed p2): card titles fit their boxes;
  no text crosses the radar panel.

Margin notes (spec 08 says 基準， baseline, not hard limits): left and
right margins are 45 pt = 15.9 mm (baseline 15 mm). Inner-page title
baseline at y=800 leaves 14.8 mm at top (baseline 20 mm); body content
stops at y≥58 pt = 20.5 mm from the bottom. Nothing clips visually.
Margin changes were not made: they would reflow pagination and break the
hard page-count expectations for a baseline-only deviation.

## 5. Evidence excerpt ≤ 5 lines — FAIL

Spec 08: `1項目の証拠抜粋は最大5行とし、超過分は省略記号付きで画面参照を促す`.
Detailed PDF prints the full detail list per finding. On viewed detailed
p4, the CSP finding body is title + 9 detail lines; SPf/DMARC bodies are
similar. No truncation and no omission marker exists in
`findingLines`/`pdfFindings`. Simple mode prints only summary, criterion,
reference and fix blocks, so its bodies are shorter, but wrapped lines
can still exceed five for long values (not separately counted).

Not fixed here: truncation would contradict the current detailed-PDF
contract asserted by the HTML/PDF parity test (every detail value must
appear in PDF). The spec wording targets an 抜粋 (excerpt); whether the
detailed full-evidence body is exempt needs a product decision, not a
layout tweak. Recorded as an open spec gap.

## 6. Footer — was FAIL, fixed in this check

Before the fix every page footer contained only `N / M` and the audience
label (visible on all viewed pages; confirmed per page in extraction:
pages 2+ tails end with e.g. `2 / 9内部用（CISA KEV の照合結果を含む）`).
Spec 08 requires target host, observed datetime in JST, rule version and
page number on every page footer.

Fix (only layout change made in this check):

- [web-report.mjs](../poc/src/web-report.mjs): `pdfFooterLine` builds
  `host / YYYY-MM-DD HH:mm JST / rule-version` (hostname only, so query
  strings never reach the footer; version from the model meta row, falling
  back to `WEB_SCORE_METHOD.version` for external reports; width-capped
  with a drop-version then truncate strategy). `pdfPages` draws it at
  x=198, y=34, size 8 between audience (left) and page number (right).
- New test in [web-report.test.mjs](../poc/test/web-report.test.mjs):
  asserts the JST string occurs exactly once per page in both modes, and
  host/version at least once per page.

Verification: `node --test test/web-report.test.mjs
test/web-report-diff.test.mjs` under `SECURI_OWN_HOST=example.test`:
58 pass, 0 fail. Post-fix extraction shows
`synthetic.example / 2026-12-12 10:02 JST / 公開設定評価 v2` in the tail
of all 5 simple and all 9 detailed pages. Post-fix detailed p1 image was
viewed: footer reads left-to-right audience, host/date/version, page
number with no collision. External-audience render (extra probe) also
carries the version via the fallback. The execution-evidence PDF
(`renderExecutionEvidencePdf`) has no footer by design and was not
changed; spec 08 footer text addresses the audit report.

mtime polling (parallel-edit guard): writer hash
`f98c51ad…` / test hash `d91aef98…` were identical at 23:36, 23:38 and
23:39 JST (files last touched 23:33 by a prior wave), so the edit window
was stable. Post-edit hashes: writer `b5bc0ad3…`, test `b8d985c3…`
(mtimes 23:39:23 / 23:39:30). No other file was edited by this check
except this document.

## 7. Gaps position (improved condition) — PARTIAL

Order in detailed PDF text (whitespace-normalized offsets):
`診断所見（判定根拠別）` at 3227, `詳細モードの追加診断` at 6960,
`未確認・対象外・診断範囲外` at 6984, `判定で参照する主な資料` at 9216,
`簡易診断と詳細診断の比較` at 9963 of 10378. Simple PDF: gaps heading at
2694 of 6009, comparison at 5594. So unconfirmed/not-applicable items are
collected once, after all findings, as an appendix — but scope, method
references and the mode-comparison table follow them, so gaps are not
literally the last section. This mirrors HTML section order and existing
tests assert only gaps-after-findings. Reordering was not attempted; if
"at end" means last-in-document, that is a deliberate-change decision.

## 8. Masking — FAIL at the model/PDF layer

Probe: a one-check report whose evidence fields contain canaries
(`Bearer …`, `api_key=…`, `session=…`, `Cookie: sid=…`, an e-mail address,
a PEM block) and whose target URL carries `?session=CANARYURLSESSIONVALUE`,
rendered directly through `renderAuditPdf`. Result (`pypdf` text,
whitespace-normalized): all 7 canaries present in plaintext; no
`[REDACTED]` or `********` anywhere. The target URL also appears as a
clickable `/URI` annotation including `session=CANARYURLSESSIONVALUE`
(page 1 annot). `findingView` in [web-score.mjs](../poc/src/web-score.mjs:704)
copies evidence values with no masking, and the PDF writer prints model
text verbatim. Spec 08/09 require the identical masking rule on screen,
in PDF and in logs; at this layer the rule is absent.

Mitigation that exists upstream (why this is defense-in-depth, not a
demonstrated production leak): same-origin asset bodies are masked at
fetch (`maskSecretValues` in [web-assets.mjs](../poc/src/web-assets.mjs) /
[web-js-analysis.mjs](../poc/src/web-js-analysis.mjs:300)), lab findings
pass `redactSecrets` ([web-lab-result.mjs](../poc/src/web-lab-result.mjs:118)),
URLs are stripped by `redactUrl` ([policy.mjs](../poc/src/policy.mjs:34)),
and credentialed input URLs are refused at intake. This probe bypasses
those producers by calling the renderer directly, so end-to-end leak
through the live audit path was not reproduced here — and not disproven
either: any future producer that puts a secret-shaped string into a
check field reaches HTML and PDF unmasked.

Not fixed here: masking is not a layout defect, and a correct fix needs
a model-layer design decision (which patterns, e-mail local-part rule
from spec 09, double-masking avoidance, test updates) rather than a
render tweak. Recommended follow-up: apply masking in
`buildAuditReportModel`/`findingView` for evidence-bearing fields and
`meta` target (hostname-only footer already avoids the query), with
canary tests like this probe. The footer fix incidentally keeps query
tokens out of the new footer line, but the meta target line and its link
annotation still carry them in this probe.

## 9. Remaining notes

- Document metadata: no `/Info` (Title/Author/Producer `None` via
  `pypdf`), untagged, no outline. Spec 08 does not require these; noted
  only. Catalog carries `/Lang (ja-JP)`.
- Link annotations: external `/URI` links exist for printed URLs
  (detailed 41 annots / 21 distinct URIs). Internal GoTo destinations do
  not exist; contributor IDs print as text. Matches [PDF-CHECK.md](PDF-CHECK.md) §7.
- Meta datetime still prints raw ISO (`2026-12-12T01:02:03.000Z`) on the
  cover while the footer now shows JST. Spec 08 only mandates JST in the
  footer; aligning the cover display is a separate copy decision.
- Visual coverage: viewed pages listed in the method paragraph. Simple
  p2–p5 and detailed p3, p5–p8 were not viewed as images; their verdict
  rests on extraction (both extractors agree on checked phrases),
  geometry (0 overflows), and the shared layout code paths with viewed
  pages. Mark those pages' visuals unverified.

## 10. Grade wording freeze (2026-12-14, AK290)

Freeze scope: (f) grade wording is frozen as drafted in
`REPORT_DESIGN.md` §§2–6 with §9 provisional, per AK244 §7 (f).
Canonical drafted text: S = 推奨水準を満たす（規則で定める）;
A = 問題の兆候はない。推奨水準には届かない;
B = 軽微な注意。見直しを推奨する;
C = 見直しが必要な設定。要対応として扱う;
D = 要確認。該当の可能性があり、人の確認が必要 (never an assertion
of vulnerability: D は「該当の可能性」であり、脆弱性があるという断定ではない);
未確認 = no grade, reason stated; 参考 = no grade, excluded from overall.
Composition (§4): item → field → overall, lowest wins; any 未確認 caps
field and overall at A; S only when every field is S with no 未確認.
Mandatory disclaimer beside grades (§6):
「今回確認した範囲の設定評価であり、安全性を保証するものではない」.
Wording ceiling (§6): only 注意 / 要確認 / 未確認; never
脆弱性がある / 危険 / 攻撃されやすい. §9 provisional:
CSP `style-src`-only unsafe-inline = A (script-src and default-src
must not allow it; script-chain weakness = B); SRI = reference-only,
ungraded. Drafted §3 per-item thresholds and §5 display rules
(radar max 12 axes, 未確認 = missing never 0, item table, numeric
0–100 prohibited) are frozen as drafted; prospect-facing grades
remain 未確定 in drafted §7 (owner (f) reply decides).

This document's only grade line (§2 AK87 correction, grade B at
75/100) was verified against code thresholds (B = 70–84) and now
carries the drafted §2 B meaning. The numeric form is fixture
evidence of current code headline output, not drafted issued-report
display. Code cross-check is report-only in
`/tmp/securi-wave/AK290-grades.md`; `web-score.mts` was not changed
under this freeze. Method anchor: footer evidence above shows
公開設定評価 v2, matching `WEB_SCORE_METHOD.version` in code.

## Reproduction

```sh
cd poc
SECURI_OWN_HOST=example.test node /tmp/pdf-acceptance/gen.mjs   # writes /tmp/pdf-acceptance/*.pdf
pdfinfo /tmp/pdf-acceptance/detailed.pdf
pdffonts /tmp/pdf-acceptance/detailed.pdf
pdftotext -layout -f 1 -l 1 /tmp/pdf-acceptance/detailed.pdf -
pdftoppm -png -r 110 -f 1 -l 1 /tmp/pdf-acceptance/detailed.pdf /tmp/pdf-acceptance/detailed-p1
SECURI_OWN_HOST=example.test node --test test/web-report.test.mjs test/web-report-diff.test.mjs
```

Artifacts from this check (regenerable): `/tmp/pdf-acceptance/simple.pdf`,
`detailed.pdf`, `longurl.pdf`, `maskprobe.pdf`, `external.pdf`, page PNGs,
`gen.mjs`, `probe.py`.
