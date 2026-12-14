# Regex performance record — secret-scan functions (REGEX-PERF-RECORD)

**Verdict: PASS.** No timed case exceeded 1000 ms and no leak-regression case
failed. Slowest case overall: `findPossibleSecrets` on match-dense 512K input,
median 19.29 ms (about 52x under the 1000 ms threshold). No code was tuned for
this record; the measurements only attach numbers to the guards that already
exist as committed tests.

## Scope and prior-record search

- Searched `securi-oss-audit-v2/` for `REGEX*` and `poc/` tests for regex
  perf records: **no prior `REGEX-PERF-RECORD.md` existed**. The performance
  guards live as timed assertions (< 1000 ms) inside
  `poc/test/web-assets.test.mjs` and `poc/test/web-js-analysis.test.mjs`
  (keyword-dense, unterminated-backtick, repeated-BEGIN, match-dense, and
  >64-char-key tests). This record attaches measured numbers to those guards.
- Code under measurement (read-only; unchanged by this task):
  - `poc/src/web-assets.mjs` — `maskSecrets(text)`
  - `poc/src/web-js-analysis.mjs` — `maskSecretValues(text)`,
    `findPossibleSecrets(content)`
- Method: each function called once as warmup, then timed 3 times with
  `performance.now()`; the **median** of the 3 runs is the headline number and
  every individual run is listed. Leak/shape checks ran on the warmup result.
  The throwaway harness was `/tmp/regex-perf-measure.mjs` (not committed);
  every input below is constructed exactly, so the run is reproducible from
  this record alone.

## Machine and run

| Item | Value |
|---|---|
| Date (UTC) | 2026-12-13T14:50:59Z |
| Machine | MacBook Air (MacBook Air), Apple M1, arm64, 8 cores, 16 GiB RAM |
| OS | Darwin 27.0.0 (arm64) |
| Node | v26.11.1 |
| Threshold | 1000 ms per call (same bound as the committed tests) |

All timings below are per single call, in milliseconds. "chars" counts
JavaScript string length (UTF-16 code units); "bytes" is UTF-8 length.

## 1. Keyword-dense separator-free input

Input: `"token"` repeated and sliced to size — one giant identifier token, no
separators. Expected: linear scan, no masking, no candidates.

| Case | Input chars (bytes) | Function | Runs ms | Median ms | Result |
|---|---|---|---|---|---|
| W1 | 100,000 (100,000) | `maskSecrets` | 0.17, 0.17, 0.16 | 0.17 | PASS (count 0, unchanged) |
| W1 | 100,000 (100,000) | `maskSecretValues` | 0.20, 0.19, 0.20 | 0.20 | PASS (unchanged) |
| W1 | 100,000 (100,000) | `findPossibleSecrets` | 0.49, 0.48, 0.48 | 0.48 | PASS (0 candidates) |
| W1b | 500,000 (500,000), `"token"` x100,000 reps | `maskSecrets` | 1.69, 1.18, 0.81 | 1.18 | PASS (count 0) |
| W1b | 500,000 (500,000) | `maskSecretValues` | 0.95, 1.00, 0.96 | 0.96 | PASS (unchanged) |
| W1b | 500,000 (500,000) | `findPossibleSecrets` | 6.66, 2.83, 2.32 | 2.83 | PASS (0 candidates) |
| W2 | 512,000 (512,000) | `maskSecrets` | 0.84, 1.12, 0.83 | 0.84 | PASS (count 0) |
| W2 | 512,000 (512,000) | `maskSecretValues` | 1.00, 1.22, 0.98 | 1.00 | PASS (unchanged) |
| W2 | 512,000 (512,000) | `findPossibleSecrets` | 4.14, 2.73, 2.27 | 2.73 | PASS (0 candidates) |

Many-token variant (keyword token per repetition, wide char between tokens)
is the slowest pure-scan shape because every token is keyword-tested:

| Case | Input chars (bytes) | Function | Runs ms | Median ms | Result |
|---|---|---|---|---|---|
| W3m | 524,286 (699,048), `"tokenあ"` reps | `maskSecrets` | 16.00, 12.99, 9.38 | 12.99 | PASS (count 0, unchanged) |
| W3m | 524,286 (699,048) | `maskSecretValues` | 7.41, 13.24, 14.21 | 13.24 | PASS (unchanged) |
| W3m | 524,286 (699,048) | `findPossibleSecrets` | 8.25, 9.95, 8.78 | 8.78 | PASS (0 candidates) |

## 2. Wide-char input (512K)

Pure wide char `あ` (U+3042, 3 UTF-8 bytes). Note: `maskSecrets` is measured
as a pure function; the fetch layer's byte caps (512 KiB per asset) are
enforced before masking in production and are not part of this measurement.

| Case | Input chars (bytes) | Function | Runs ms | Median ms | Result |
|---|---|---|---|---|---|
| W3 | 524,288 (1,572,864) | `maskSecrets` | 0.88, 0.87, 0.87 | 0.87 | PASS (count 0, unchanged) |
| W3 | 524,288 (1,572,864) | `maskSecretValues` | 1.55, 0.85, 0.85 | 0.85 | PASS (unchanged) |
| W3 | 524,288 (1,572,864) | `findPossibleSecrets` | 2.17, 5.26, 5.44 | 5.26 | PASS (0 candidates) |
| W4 | 174,763 (524,289, i.e. 512 KiB of bytes) | `maskSecrets` | 0.29, 0.29, 0.29 | 0.29 | timed, no leak shape |
| W4 | 174,763 (524,289) | `maskSecretValues` | 0.29, 0.29, 0.37 | 0.29 | timed, no leak shape |
| W4 | 174,763 (524,289) | `findPossibleSecrets` | 0.73, 0.99, 2.11 | 0.99 | timed, no leak shape |

## 3. Unterminated backtick value (190K)

| Case | Input | Function | Runs ms | Median ms | Leak check |
|---|---|---|---|---|---|
| B1 | `const token = \`` + `a` x190,000 (190,015 chars) | `maskSecrets` | 0.69, 1.40, 1.39 | 1.39 | **PASS** — output exactly `const token = \`[MASKED]\``, count 1 |
| B2 | `const testingPassword = \`` + `a1B2c3D4` x23,750 = 190,000 filler (190,025 chars) | `maskSecretValues` | 1.42, 0.89, 7.40 | 1.42 | **PASS** — output exactly ``const testingPassword = `********` `` |
| B2 | same (190,025 chars) | `findPossibleSecrets` | 1.66, 1.54, 1.68 | 1.66 | **PASS** — 1 candidate, `********[len=190000]` |
| B2 | same (190,025 chars) | `maskSecrets` (cross-check) | 0.53, 0.75, 0.86 | 0.75 | **PASS** — count 1, no filler leak |

## 4. >64-char key names (leak regression)

Each input: ``const <key> = "straddleSecretValue";`` — the secret value must
never appear in masked output or in serialized candidates, and
`findPossibleSecrets` must report the full long key (regression guard for the
old 64-char token cap). All six keys passed all four checks in both modules.

| Case | Key length | `maskSecrets` median ms | `maskSecretValues` median ms | `findPossibleSecrets` median ms | Leak verdict |
|---|---|---|---|---|---|
| K64 (`a`x56 + `password`) | 64 | 0.00 | 0.00 | 0.01 | PASS (all 4 checks) |
| K65 (`a`x57 + `password`) | 65 | 0.00 | 0.00 | 0.01 | PASS (all 4 checks) |
| K69 (`a`x61 + `password`, straddle) | 69 | 0.00 | 0.00 | 0.01 | PASS (all 4 checks) |
| K100 (`a`x92 + `password`) | 100 | 0.00 | 0.00 | 0.01 | PASS (all 4 checks) |
| K200 (`a`x192 + `password`) | 200 | 0.00 | 0.00 | 0.01 | PASS (all 4 checks) |
| K-prefix (`password` + `a`x100) | 108 | 0.00 | 0.00 | 0.01 | PASS (all 4 checks) |

Combined long-key + unterminated multiline backtick (69-char key, value
`canaryLine1Value\ncanaryLine2Value`, no closing backtick): **PASS** in both
modules — `maskSecrets` median 0.00 ms, `maskSecretValues` median 0.00 ms,
neither line's canary present in output.

## 5. Auxiliary dense shapes

| Case | Input | Function | Runs ms | Median ms | Result |
|---|---|---|---|---|---|
| P1 | `-----BEGIN [TYPE] PRIVATE KEY-----` x20,000, no END (540,000 chars) | `maskSecrets` | 0.39, 0.71, 0.39 | 0.39 | PASS — single fail-closed mask `[MASKED]`, count 1 |
| P1 | same (540,000 chars) | `maskSecretValues` | 0.39, 0.39, 0.38 | 0.39 | PASS — single `********[len=540000]` |
| P1 | same (540,000 chars) | `findPossibleSecrets` | 4.46, 4.55, 4.47 | 4.47 | PASS — 1 PEM candidate |
| P2 | `password="x` repeated to 512,006 chars (match-dense) | `maskSecrets` | 7.33, 6.34, 5.77 | 6.34 | PASS — count 23,273, no raw unit leak |
| P2 | same (512,006 chars) | `maskSecretValues` | 7.93, 9.60, 3.96 | 7.93 | timed (output len 465,460, same as `maskSecrets`) |
| P2 | same (512,006 chars) | `findPossibleSecrets` | 22.48, 18.77, 19.29 | 19.29 | timed (2 candidates after dedupe) — slowest case; still ~52x under threshold |

## 6. Correctness boundaries (no timing claim)

- Closing-quote cap (input `const password = "<x*N>";TAIL`): at N=1023 and
  N=1024 both modules mask the secret and keep `TAIL` (**PASS**); at N=1025
  both mask the secret **and** swallow `TAIL` to end of line (fail-closed
  behavior already asserted by the committed tests; secret itself masked in
  all three cases — **PASS**, no leak).
- Escaped quote (`const password = "ab\"cdSecret99";`): **PASS** — tail
  `cdSecret99` masked in both modules; the escaped quote does not end the
  value early.

## Findings

- **No case exceeded 1000 ms.** 48 timed function/case combinations; worst
  median 19.29 ms (P2 `findPossibleSecrets`), worst single run 22.48 ms.
- **No leak-regression case failed.** Every canary in sections 3, 4, and 6 was
  absent from masked output and from serialized candidates.
- Per task instruction, **no code was tuned**: this record is measurement
  only. The two implementations already scan tokens linearly (see the design
  comments in `poc/src/web-assets.mjs` `maskSecretAssignments` and
  `poc/src/web-js-analysis.mjs` `scanSecretAssignments`); the numbers above
  confirm linear behavior on this machine.

## Related tests (run with this record)

Command: `SECURI_OWN_HOST=example.test node --test poc/test/web-assets.test.mjs poc/test/web-js-analysis.test.mjs poc/test/safety-fixes.test.mjs`

Result: **72 pass, 0 fail, 0 skipped** (node:test, duration 225 ms), run
2026-12-13 on the machine above. The keyword-dense, unterminated-backtick,
repeated-BEGIN, match-dense, and >64-char tests in those files are the
committed regression guards for the shapes measured here.
