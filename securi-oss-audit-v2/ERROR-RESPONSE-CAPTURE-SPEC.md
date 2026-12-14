# P0-2 error-response capture — implementation spec (spec-only handoff)

Status: **spec-only, no code changed by this task.** The reader must change
(§2), and `poc/src/web-passive.mjs` is under active parallel edit (W4-37):
a 180 s mtime poll (22:40:37–22:43:37, 15 s samples) saw
`web-passive.mjs` unchanged (hash `0a5a1fba9d4c…`) until 22:42:33, then
changed (hash `2c40963d957a…`); `web-signals.mjs` changed five times in the
same window (last 22:42:25). Editing either file now would collide.
Anchors below were re-grepped at 22:43; treat symbol names as authoritative
and line numbers as approximate. Source task:
`PASSIVE-COVERAGE-GAP.md` row #48 and P0-2 (lines 91, 136–141): capture a
bounded snippet of the *already received* error response, run header
detection plus a small signature set, candidate-only, `scoreable:false`,
zero extra requests.

## 1. Verdict

Implementing only in `web-audit.mjs` / `web-signals.mjs` is **not possible**
without a reader change in `web-passive.mjs`, for three independent reasons.
Any one of them forces the reader change; together they are conclusive.

1. **The body never reaches the audit layer.** On the root fetch,
   `captureHtml` (`web-passive.mjs:358`, gate at `:362`) returns `null` for
   every non-2xx status *before reading any bytes*; `requestRoot` (`:528`)
   then resolves and calls `response.destroy()` (`:569–573`), discarding
   the error body unread. `web-audit.mjs` receives only `markup = null`
   (via `onHtml`, `:379`) and `result.httpStatus`. There is no snippet,
   no truncated flag, nothing to scan.
2. **The error headers never reach the signals layer either.**
   `runPassiveAudit` (`web-passive.mjs:779`) forwards headers to
   `onSignalHeaders` only inside `if (isSuccessfulResponse(httpStatus))`
   (`:808–813`). So on a verbose 500, `detectServer` in `web-signals.mjs`
   (now `:568`) sees nothing: neither a versioned `Server` nor
   `X-Powered-By` is observable, and the `server-software` row degrades to
   unverified (`inspectPublicHtml` `:993`, `serverCheck`).
3. **No alternate reader can recover the body without editing the
   reader.** `createPinnedPageReader.fetchText/fetchPage` (`:472`,
   `:523–524`) use `captureText` (`:450`), which has the identical
   2xx gate (`:452`); the asset reader (`web-asset-reader.mjs:271–275`)
   *throws* on non-2xx and destroys the response. An extra fetch from
   `web-audit.mjs` would therefore add a request (violating P0-2's
   zero-extra-requests constraint) and still receive `text: null`.

A status-only row in `web-audit.mjs` (emit something whenever
`httpStatus` is non-2xx) is **not** an acceptable substitute: it cannot
distinguish a 500 with a stack trace from a plain 404, so it fails the
task's false-positive guard by construction, and it duplicates the
existing `head-response` unverified row (`evaluateHeaders`,
`web-passive.mjs:757`). Do not ship that.

## 2. Where non-2xx status/body are dropped (evidence map)

| Drop point | Location | Effect |
|---|---|---|
| `captureHtml` 2xx gate | `web-passive.mjs:362–366` | Non-2xx, non-HTML, gzip, non-UTF-8, or >512 KiB ⇒ `null`, body unread |
| `requestRoot` destroy | `web-passive.mjs:569–577` | `includeHtml` GET: resolves with `html: null` then `response.destroy()`; HEAD path never reads a body at all |
| `onSignalHeaders` 2xx gate | `web-passive.mjs:805–813` | Error-response headers (incl. `Server` version) never forwarded |
| `evaluateHeaders` collapse | `web-passive.mjs:757–768` | Non-2xx ⇒ single `head-response` unverified row; headers unevaluated |
| `captureText` 2xx gate | `web-passive.mjs:450–454` | Crawl/`fetchText` also blind to error bodies (status is returned at `:514–515`, text is `null`) |
| Audit consumption | `web-audit.mjs:379–383, 485` | `markup` stays `null`; `inspectPublicHtml(null, {headers: undefined})` ⇒ all HTML rows unverified (`NO_HTML`) |

Existing test pinning current behaviour:
`poc/test/web-passive.test.mjs:265–306` (`302` ⇒ `captured === null`, one
GET, no body leakage into the result). The change below must keep
`onHtml` semantics identical; error capture is a *separate* callback.
## 3. Reader change (owner: whoever holds `web-passive.mjs`; do not race W4-37)

Goal: capture a bounded snippet of the **already-received** root error
response during the existing `includeHtml` GET. Zero extra requests.
`captureHtml` is **not** modified; add a sibling capture and callback.

### 3.1 `captureErrorSnippet(response, signal)` — new helper next to `captureHtml`

```js
const MAX_ERROR_SNIPPET_BYTES = 8 * 1024;
// Returns string|null, plus truncation is signalled by length === cap.
async function captureErrorSnippet(response, signal) { /* rules below */ }
```

Rules (mirror `captureHtml` idioms so reviewers see one pattern):

- Eligible statuses: **400–599 only**. 3xx is excluded deliberately:
  a redirect stub body is legitimate, scanning it only adds FP surface,
  and `302 ⇒ onHtml null` stays pinned by the existing test.
- Eligible media types: `text/html`, `text/plain`, `application/json`
  (optional `; charset=…`; non-UTF-8 charset ⇒ `null`, same as
  `captureHtml:365`). Error JSON is in scope because API 500s commonly
  return `{"error": …, "stack": …}`; HTML-only would miss that class.
- `content-encoding` present and not `identity` ⇒ `null` (readers never
  inflate; same rule `captureHtml:364`).
- Read until the 8 KiB cap, then stop and destroy (do **not** reject the
  whole snippet for `content-length > cap` — `captureHtml` rejects
  oversized *documents*, but a snippet is truncated by design).
  Set `truncated: true` iff the cap was hit before EOF.
- Accept `signal.aborted === false` and (`response.complete` **or**
  cap-reached-cleanly). Fatal UTF-8 decode failure (`TextDecoder`
  `fatal: true`, same as `:376`) ⇒ `null`, never a lossy decode of an
  error body that may contain binary/login markup.
- Catch-all ⇒ `null`. This helper must never throw into `requestRoot`.

### 3.2 `requestRoot` (`:528`) — carry the snippet in the result

- Add result field `errorSnippet: null` by default.
- Only when `secure && includeHtml` **and** status is 400–599: await
  `captureErrorSnippet` instead of `captureHtml` in the `:569–573`
  branch. 2xx keeps the untouched `captureHtml` path; HEAD
  (`includeHtml: false`, the limited-scope public path) reads no body,
  unchanged — error capture is therefore main-path/`publicHtml` only
  in v1 (stated limitation, §6).
- Preserve the existing destroy-in-`finally` discipline and the
  certificate-evidence hook exactly as-is.

### 3.3 `runPassiveAudit` (`:779`, options destructuring `:782`)

- New option: `onErrorResponse = () => {}`.
- After `await onHtml(...)` (`:807`), when `httpStatus` is 400–599:
  `await onErrorResponse({ status: httpStatus, headers, body:
  errorSnippet, truncated })` where `headers` is filtered exactly like
  `onSignalHeaders` at `:810–812` — `RESPONSE_HEADER_NAMES`, plus
  `DETAILED_RESPONSE_HEADERS` when `detailedHeaders` — i.e. **only
  allow-listed signal header names leave the reader**. Raw `Server`
  strings are allowed through this existing filter because
  `detectServer` already consumes them on the 2xx path; nothing new is
  exposed (no `set-cookie` — it is already stripped at `:561`).
- Privacy invariant (matches the test at `web-passive.test.mjs:304`):
  the snippet **never** enters the returned report object. It flows
  only reader → callback → signals detector, and only marker *class
  names and counts* may enter a check row (§4.3). Bodies can contain
  credentials, tokens, internal paths; treat accordingly.

## 4. Signals layer (`web-signals.mjs`, no `.mts` twin exists)

### 4.1 New pure export

```js
export function inspectErrorResponse({ status, headers, body } = {}) // -> check[]
```

Pure, synchronous, no I/O. Called only with a 4xx/5xx error response
from §3.3. Returns `[]` or a single-row array (§4.4).

### 4.2 Marker classes (structural, not keyword-only)

Each class requires *structure*, so a help page about error handling
cannot fire. `>= 2 frames` may be satisfied across two different classes.

| Class | Structural signature (regex sketch) | Statuses |
|---|---|---|
| `js-stack` | `/(?:^|\n)\s*at\s+[\w$.<> ]*\([^()\n]*:\d+:\d+\)/` ≥2, or `/(?:^|\n)\s*at\s+\S+:\d+:\d+/` ≥2 | 500–599 |
| `python-traceback` | `/Traceback \(most recent call last\)/` + `/File "[^"]+", line \d+/` ≥1 | 500–599 |
| `java-stack` | `/^\s*at\s+[\w.$]+\([\w.$]+\.java:\d+\)/m` ≥2, or `/Caused by:\s*[\w.$]+(?:Exception\|Error)\b/` | 500–599 |
| `php-stack` | `/Fatal error:/` + `/Stack trace:/` (or `#\d+\s+\S+\s+.*\(\) called at`) | 500–599 |
| `ruby-backtrace` | `/:\d+:in\s+['"`]/` ≥2 lines | 500–599 |
| `debug-banner` | Django `DEBUG = True` technical page; Werkzeug/Flask debugger; Rails `Rails.application.routes` error page; Laravel/Symfony exception chrome; ASP.NET unhandled-exception yellow screen | 400–599 |
| `framework-footer` | Framework error footer *with version token*, e.g. Express default handler, Spring Whitelabel **plus** version/timestamp fields, Django version line on the technical 404 | 400–599, weak |

Status gating: stack classes fire only on 5xx (a 4xx page quoting a
trace in docs is not a disclosure *by this response* — the reader only
ever sees the root URL, so a traced 5xx root is the signal). Debug
banners fire on any 4xx/5xx (Django's technical 404 and Werkzeug's
404 debugger are real debug disclosures). Weak class alone never
fires on 4xx.

### 4.3 Verbose headers on the error response — reuse, do not duplicate

`detectServer` (`web-signals.mjs:568`, via `normalizeHeaders`) already
classifies versioned `Server` / `X-Powered-By` / product headers and
already feeds `server-software`. On the error path, run it on the §3.3
filtered headers **only** to annotate the disclosure row: if any
detection carries a version, append the boolean observation
「版表記のある製品ヘッダーあり」to `observedValue`. Never emit a second
`server-software` row, never put raw header values in `observedValue`
(detections already sanitise via `describeProduct`). Header-only hits
(no body markers) emit **no row** — that case is plain
`server-software` territory and stays with the (§3.3)-forwarded headers
consumed by `inspectPublicHtml` unchanged on 2xx.

### 4.4 Row shape and emission rule

Emit **at most one** row, only on a marker hit. No hit ⇒ `[]` (omit).
Rationale: `head-response` already records "non-2xx, unverified"; an
additional always-present unverified row adds denominator noise, and
omission is what keeps the healthy bench at FP0 (§7). This mirrors the
asset-secret row precedent (row only if something was masked,
`web-asset-checks.mts:390` per gap doc row #43).

Strong hit (any stack class, or `debug-banner`) ⇒ candidate review,
mirroring `wildcardCorsFinding` (`web-detailed-response.mjs:113–125`):

```js
{
  id: 'debug-error-disclosure', category: 'server', analysis: 'static',
  title: 'エラーページ・デバッグ情報の公開', scoreable: false,
  status: 'review', severity: 'high', confidence: 'candidate',
  evidenceLevel: 'inferred', candidateOnly: true,
  confirmedVulnerability: false,
  observedValue: `HTTP ${status} / ${classNames.join('、')}`,
  evidence: '…既に受信したエラーページ本文に、スタックトレース様式…',
  criterion: '…', recommendation: '…', verify: '…',
  source: '対象ホストの公開 HTTPS ルートのエラーページ本文（上限 8 KiB、本文は表示しません）',
}
```

Weak-only hit (`framework-footer` alone) ⇒ same row with
`severity: 'info'`. `observedValue` carries HTTP status + marker class
names (+ header boolean from §4.3) and **nothing else** — no body
excerpts, no file paths, no exception messages, no framework versions
extracted from the body. Criterion text must state the passive limit:
one root response, already-received body only, no bogus-path probing
(gap doc P2-4 stays out of scope).

## 5. Audit wiring (`web-audit.mjs`, no `.mts` twin exists)

Anchors re-grepped 22:39 version; re-verify after W4-37 lands.

1. Transport call (`:379–383`): add collector + callback next to
   `signalHeaders`:
   `let errorResponse;` … `onErrorResponse: (value) => { errorResponse ??= value; },`
   (first-wins mirrors `onAddress` at `:335`).
2. Reset `errorResponse = undefined` in the transport-failure catch
   (`:337–345`) alongside `markup`/`signalHeaders`.
3. Import `inspectErrorResponse` from `./web-signals.mjs` (extend the
   existing `:13` import).
4. Merge into the final `checks` array (`:608–624`) as
   `...inspectErrorResponse(errorResponse)` adjacent to `...signals`.
   Also include it in the `abortedNow()` partial-report paths that
   already spread `...signals` (`:455`, `:480`, `:571`, `:592`) so an
   abort after transport does not silently drop a captured hit —
   follow each site's existing pattern.
5. Mode projection: do **not** add the id to `SIMPLE_IDS`
   (`web-mode-policy.mjs:1–8`) and keep `scoreable: false`, so simple
   mode withholds it (counted in `withheldCounts`, never displayed,
   never scored). No change needed in `web-mode-projection.mjs`.
6. Limited-scope early return (`publicOnly && !publicHtml`, `:355–364`)
   does not get the row in v1: that path is HEAD-only (§3.2) and
   already excludes cookies/https categories by design. State this in
   the row's criterion via the wiring comment, not in user text.

## 6. Explicit non-goals / limitations to state in code comments

- No path probing (no forced 404, no directory probes) — P2-4.
- No `.map`/asset-body scanning on error pages — a 5xx root has no
  trustworthy asset references; `assetBudget` path stays gated on
  `markup` (`:498`) and is untouched.
- Subpage/crawl error bodies are out of scope: `fetchPage` keeps its
  2xx gate; only the root response is captured in v1.
- `truncated` snippets: detection on a truncated body is still valid
  (markers are prefix phenomena in practice); evidence text says
  「先頭部分のみ確認」when `truncated` is true. Pass `truncated`
  through `inspectErrorResponse` input for this wording only.

## 7. Tests (write these when implementing; none added by this spec task)

Follow the existing stub styles: passive tests mock `httpsRequest`
with an async-iterable body (`web-passive.test.mjs:283–295`); audit
tests stub `transport` and drive `onHtml` (`web-audit.test.mjs:243–248`).

Reader (`poc/test/web-passive.test.mjs`, extend the `:265` test family):

1. `500 text/html` + JS stack body, `includeHtml: true` ⇒
   `onErrorResponse` called once, `status 500`, body starts with the
   fixture, `onHtml` still `null`, exactly 1 request,
   `JSON.stringify(result)` contains no fixture body/path text.
2. `404 text/html` plain "Not Found" ⇒ callback fires (detection is
   the signals layer's job), `onHtml null`.
3. `302` ⇒ **no** callback; `200` ⇒ **no** callback (existing `:273`
   row keeps passing).
4. `500 application/json` `{"stack":"at …"}` ⇒ snippet forwarded.
5. `500` gzip `content-encoding` ⇒ callback with `body: null`.
6. Body > 8 KiB ⇒ snippet length 8192, `truncated: true`, no throw.
7. `includeHtml: false` (HEAD) + `500` ⇒ no callback, body never read.

Signals (extend existing `poc/test/web-signals.test.mjs`):

8. `500` + JS `at f (app.js:12:3)` ×3 ⇒ 1 row: `review/high/candidate`,
   `candidateOnly: true`, `confirmedVulnerability: false`,
   `scoreable: false`, `observedValue` has status + `js-stack` and
   contains no fixture path/message text.
9. `500` + Python traceback fixture ⇒ row (`python-traceback`).
10. `500` plain "Internal Server Error" ⇒ `[]`.
11. `404` plain "Not Found" ⇒ `[]` (the FP-guard case).
12. `404` Django technical page (`DEBUG = True` banner) ⇒ row.
13. `200` + stack-like body ⇒ `[]` (function gates on status itself).
14. `500`, body `null`, versioned `Server: nginx/1.24.0` ⇒ `[]`
    (headers alone never emit; §4.3 — no duplicate server row).
15. Benign prose ("…error handling… stack of cards…") on `500` ⇒ `[]`.
16. Weak-only `framework-footer` on `500` ⇒ row with `severity: 'info'`;
    same footer on `404` ⇒ `[]`.

Audit (`poc/test/web-audit.test.mjs`, stubbed transport):

17. Stub transport returning `httpStatus: 500`, checks `[head-response]`,
    invoking `onErrorResponse({status:500, body:<stack fixture>,…})`
    ⇒ report contains exactly one `debug-error-disclosure` candidate
    row; fixture body absent from `JSON.stringify(report)`.
18. Same stub with plain-404 body ⇒ no such row (healthy FP guard at
    audit level; complements case 11).
19. `200` stub ⇒ no such row.
20. Simple mode + case 17 ⇒ row absent from `displayed`, present in
    `modeProjection.total`/`withheldCounts` (invariant:
    displayed + withheld = total, `web-mode-projection.mjs`).

Bench regression: re-run the healthy synthetic bench and require
FP0 unchanged (`securi-oss-audit-v2/BENCHMARK.md:119` — healthy site
TN entries must gain no candidate rows; the row id is new, so any
hit there is by definition a false positive).

## 8. Landing order and rollback

1. Reader (§3) lands first, with reader tests 1–7. Until then the
   callback simply never fires in production; audit/signals changes
   must not land before it (dead-code rule — cf. how
   `onSignalHeaders` is gated today).
2. Signals detector (§4) + tests 8–16 (pure, lands independently).
3. Audit wiring (§5) + tests 17–20 + bench FP0 re-run.
Rollback at any step = remove the callback/wiring; the omit-on-no-hit
emission rule (§4.4) means removal cannot resurrect FP rows, and
`captureHtml`/`evaluateHeaders` behaviour is untouched throughout.
