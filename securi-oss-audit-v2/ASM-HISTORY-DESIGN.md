# ASM History Design — Asset, SoftwareComponent, ScanHistory, Finding Lifecycle

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

- Status: design only. No code in `poc/src/` was changed for this document.
- Sources inspected: `poc/src/web-history-sink.mts`, `poc/src/web-report-diff.mts`,
  `poc/src/web-consent-store.mts`, `poc/src/web-consent.mts`, `poc/src/web-types.mts`,
  `poc/src/web-finding-types.mts`, `poc/src/web-finding-dedup.mts`, `poc/src/web-assets.mts`,
  `poc/src/web-asset-reader.mts`, `poc/src/web-audit.mjs`, `poc/src/web-audit-routes.mjs`,
  `poc/src/web-report.mjs`, plus `securi-oss-audit-v2/17-INTEGRATION-ENGINE.md`,
  `18-TYPESCRIPT-SCHEMA.md`, `19-FALSE-POSITIVE.md`.
- Line citations below refer to the `.mts` sources. The sibling `.mjs` files are build
  outputs of `tsc -p tsconfig.build.json` (see §6, Phase 0 note) and are not edited by hand.

## 0. Decision summary (read first)

1. There is **no asset registry and no scan-history store today**. Types exist
   (`Asset`, `Component`, `ScanJob` in `web-types.mts`), three history-shaped line/log
   formats exist, and none of them is wired into the diagnosis path (§1.6).
2. The minimal ASM model in §3 reuses those types instead of forking them, and adds exactly
   three durable records: **Asset** (registry row), **SoftwareComponent** (observed part per
   asset), **ScanHistoryRecord** (one immutable row per finished scan), plus a per-finding
   **lifecycle overlay** that carries the diff state (§4).
3. The six requested diff states — `new`, `continuing`, `fixed`, `recurred`, `unverified`,
   `false-positive` — are defined as a state machine over ordered scans per asset in §4.
   `false-positive` is an operator overlay, not a scan observation.
4. Six approval gates (§7) must be answered before implementation phases P2+ start.
   The two hard blockers are **G1 storage of evidence** and **G2 retention/erasure**.
   Nothing in this design stores raw evidence bodies by default.

## 1. Current state

### 1.1 `web-history-sink.mts` — append-only process-event log (exists, unwired)

- Purpose (header, `poc/src/web-history-sink.mts:2-16`): write one diagnosis execution as
  JSONL lines to an injected `appendLine` sink. The module performs **no real I/O itself**;
  persistence is entirely the caller's (`HistorySinkDeps.appendLine`,
  `web-history-sink.mts:43-47`).
- Entry shape `DiagnosisHistoryEntry` (`web-history-sink.mts:25-41`):
  `ts`, `kind` (`start|end|rejected`, `web-history-sink.mts:18-19`), `host` (bare host),
  `mode` (free token string), optional redacted `targetUrl`, optional `outcome`
  (`success|failure`, `web-history-sink.mts:21-22`), optional `reason` (required for
  `rejected`), optional `durationMs`. Fixed field allowlist at `web-history-sink.mts:91-100`;
  unknown fields are rejected.
- Redaction is the strongest asset of this module and must be inherited by any ASM store:
  credentials and query strings are replaced (`?[redacted]`), fragments dropped
  (`sanitizeTargetUrl`, `web-history-sink.mts:262-309`; `redactTargetUrl` at
  `web-history-sink.mts:316-320`), URLs inside `reason` are redacted too
  (`web-history-sink.mts:322-357`). Read-back is strict: a stored line that still contains
  an unredacted URL counts as invalid (`parseHistoryLine`, `web-history-sink.mts:513-531`).
- Write/verify API: `validateHistoryEntry` (`web-history-sink.mts:494-496`),
  `serializeHistoryEntry` (`web-history-sink.mts:499-507`, all-or-nothing: invalid input
  produces no line), `verifyHistoryLines`/`verifyHistoryText`
  (`web-history-sink.mts:537-582`, per-line errors with line numbers, never throws),
  `createHistorySink` with `recordStart/recordEnd/recordRejected` (`web-history-sink.mts:599-627`).
  A failed append returns `ok:false` instead of throwing, so history failure must not crash
  the diagnosis itself (`web-history-sink.mts:606-617`).
- Gaps for ASM: no `scanId`, no `assetId`, no findings/components/coverage payload, no
  ordering key beyond `ts`, no query API (verify-only). It records that a scan happened,
  never what it found.
- Stale comment: the header (`web-history-sink.mts:5-6`) says `web-audit-routes.mjs` and
  `DiagnosisAuditEntry` do not exist in this tree. Both exist now (§1.3, §1.6). Flagged for
  correction in Phase 4, not silently trusted.

### 1.2 `web-report-diff.mts` — stateless report-vs-report diff (exists, unwired)

- Pure functions over plain data `{ checks: [{ id, status, severity }] }`.
  Status vocabulary `observed|missing|review|unconfirmed|not-applicable`
  (`web-report-diff.mts:5-12`, identical to `WebCheckStatus` in `web-types.mts:4`);
  severity vocabulary `critical|high|medium|low|none` (`web-report-diff.mts:14-15`).
- `parseReport` (`web-report-diff.mts:100-120`) runtime-validates `unknown` input, rejects
  duplicate check ids, sorts by id, and deliberately drops every other field
  (observed values, detail text; comment at `web-report-diff.mts:99`).
- `diffReports(before, after)` (`web-report-diff.mts:165-232`) emits four change kinds
  (`web-report-diff.mts:27-31`): `added` (id only in after), `resolved` (id only in before),
  `status-change`, `severity-change`, plus before/after summaries and deltas
  (`summarize`, `web-report-diff.mts:134-155`).
- Limitations that the ASM lifecycle (§4) must fix, without breaking this module:
  - `resolved` means only "id disappeared". A check that was not evaluated in the later
    scan (partial/failed run, coverage gap) is reported as resolved. There is no coverage
    gate. This contradicts `17-INTEGRATION-ENGINE.md:9` ("unverified must not be shown as 0").
  - Two-report diff has **no memory**: it cannot express `continuing` vs `new` beyond
    added/not-added, and cannot express `recurred` at all (needs ≥3 scans / a prior
    `fixed` observation).
  - No asset identity, no finding fingerprint beyond check `id`, no false-positive concept.
- Keep `web-report-diff.mts` as the low-level primitive. The lifecycle differ (§6, P1)
  consumes its output shape but owns the state machine and coverage gating.

### 1.3 `web-consent-store.mts` + `web-consent.mts` — the pattern to copy, and a second log format

- `web-consent-store.mts` is a complete, tested storage layer and is the template for the
  ASM store in §6 P2:
  - Injected I/O only, no direct file access: whole-ledger `read/write`
    (`web-consent-store.mts:69-72`) plus optional append sinks (`web-consent-store.mts:75-85`).
  - On-disk format `{ schemaVersion: 1, records: ConsentRecord[] }` as one JSON document
    (`web-consent-store.mts:19-21`, `LEDGER_SCHEMA_VERSION` at `web-consent-store.mts:305`).
  - Atomicity by construction: the full next ledger is validated and serialized
    (`serializeConsentLedger`, `web-consent-store.mts:384-406`) and passed to `write` exactly
    once; invalid input writes nothing and preserves existing data. A corrupt stored ledger
    throws `invalid-ledger` and is never overwritten (`parseConsentLedgerText`,
    `web-consent-store.mts:314-376`; rationale `web-consent-store.mts:10-17`).
  - Mutations are serialized in-process through a promise queue (`web-consent-store.mts:457-467`);
    cross-process locking is explicitly the caller's job (`web-consent-store.mts:451-456`).
  - Fail-closed audit append: `appendAuditEntry` throws `sink-not-configured` when no sink
    was injected rather than silently dropping history
    (`appendAuditEntryLine`, `web-consent-store.mts:526-546`).
- Consent types live in `web-consent.mts`: `ConsentRecord` (`web-consent.mts:74`),
  `HostScopeEntry` (`web-consent.mts:68`), and the compliance audit line
  `DiagnosisAuditEntry` (`web-consent.mts:136-146`):
  `{ schemaVersion: 1, id, executedAt, consentRecordId, targetHost, diagnosisKind, tools, resultSummaryRef }`.
  Note `resultSummaryRef` is an opaque string — **nothing today dereferences it**; there is
  no summary store behind the reference. §3 makes `resultSummaryRef` point at a
  `ScanHistoryRecord.id`.
- Duplication warning: the tree now has **three** history-shaped records —
  `DiagnosisHistoryEntry` (history-sink), `DiagnosisAuditEntry` (consent), and in-memory
  route records (§1.6) — with overlapping fields (`ts`/`executedAt`, `host`/`targetHost`,
  `mode`/`diagnosisKind`) and no shared id. §2 rule R4 forbids a fourth format and defines
  how the three correlate.

### 1.4 Asset types exist; an asset registry does not

- `web-types.mts` already defines the P0 schema (additive-only section,
  `web-types.mts:99-112`, `DIAGNOSTIC_SCHEMA_VERSION = 1` at `web-types.mts:104`), matching
  `18-TYPESCRIPT-SCHEMA.md:3-8`:
  - `Asset { id, scopeId, origin, observedAt }` (`web-types.mts:107-112`),
    parser `parseAsset` (`web-types.mts:313-322`).
  - `Component { assetId, product, version: string | null, evidenceIds }`
    (`web-types.mts:115-120`), parser `parseComponent` (`web-types.mts:324-335`).
    This is the audit doc's `Component` (`18-TYPESCRIPT-SCHEMA.md:4`); §3 names the ASM
    record `SoftwareComponent` but reuses this shape rather than forking it.
  - `Scope { id, allowedHosts, allowedOrigins, mode }` (`web-types.mts:132-137`), structurally
    compatible with consent `HostScopeEntry`.
  - `Evidence { id, source, toolVersion, observedAt, digest, redactedSummary }`
    (`web-types.mts:140-147`) — evidence is already modeled as digest + redacted summary,
    which §7-G1 builds on.
  - `DiagnosticFinding { id, assetId, classification, confidence, evidenceIds, references, remediation }`
    (`web-types.mts:154-162`).
  - `Coverage { eligible, attempted, evaluated, unknown, excluded, reasons }`
    (`web-types.mts:165-172`) — the coverage gate in §4 reads this.
  - `ScanJob` discriminated union `queued|running|completed|partial|failed|cancelled`
    (`web-types.mts:174-245`, parser `web-types.mts:461-510`). §3 reuses it as the scan
    lifecycle instead of inventing a second state list.
- What is absent (verified by search over `poc/src/`): no `AssetStore`/registry module, no
  `ScanHistory` type, no `SoftwareComponent` type, no id-minting or upsert semantics
  (what makes two observations "the same asset"?), no query by host/origin/asset.
  The parsers above return frozen objects and drop unknown keys; they persist nothing.
- Finding identity partially exists elsewhere and must be reused, not reinvented:
  `web-finding-types.mts` defines the Goal3 draft `WebFinding`
  (`web-finding-types.mts:54-93`) with 8 classifications
  (`FINDING_CLASSIFICATIONS`, `web-finding-types.mts:17-26`: confirmed vulnerability,
  vulnerability candidate, misconfiguration, end-of-life, needs-review, recommendation,
  unverified, not-applicable) and severities `Critical|High|Medium|Low|Info`
  (`web-finding-types.mts:37`). `web-finding-dedup.mts` provides `deduplicateFindings`,
  `normalizeUrl`, `normalizeCve` (export outline at `web-finding-dedup.mts:192-631`).
  §3.5 defines the fingerprint on top of these. Note three severity vocabularies coexist
  (lowercase `none`, Titlecase `Info`, legacy `info` in `web-types.mts:30`) — gate G6.
- Legacy `Finding` (`web-types.mts:72-90`, output of `normalize/common.mts` `makeFinding`)
  is a fourth finding shape. The ASM model stores lifecycle rows keyed by fingerprint and
  references findings by id; it does not replace any of the four shapes in place (R2).

### 1.5 Naming collision: `web-assets.mts` is not ASM

- `web-assets.mts` fetches same-origin JS/CSS bodies: header contract at
  `web-assets.mts:1-11` ("no network in this module; injected pinned reader; no judgement;
  masked body in memory only"), `AssetKind = "script" | "stylesheet"` (`web-assets.mts:30`),
  `fetchSameOriginAssets` (`web-assets.mts:504`), secret masking via `maskSecrets`
  (`web-assets.mts:150`). `web-asset-reader.mts` is its pinned HTTPS reader
  (`createPinnedAssetReader`, `web-asset-reader.mts:540`).
- Consequence: new ASM files must not be named `web-asset-*`/`web-assets-*` (§6 uses
  `web-asm-*`), and "asset" in a review must always say which of the two meanings it uses.
  The useful reuse here is `maskSecrets` + the size/count caps, inherited by §7-G1.

### 1.6 Wiring gap: nothing durable is connected to a diagnosis

- Search over `poc/src/web-audit.mjs`, `web-audit-routes.mjs`, `web-report.mjs`,
  `web-score.mjs` finds **no import** of `web-history-sink`, `web-report-diff`, or
  `web-consent-store`. Each module is exercised only by its own test
  (`poc/test/web-history-sink.test.mjs`, `poc/test/web-report-diff.test.mjs`,
  `poc/test/web-consent-store.test.mjs`, `poc/test/web-types-schema.test.mjs`).
- The de-facto "history" today is the in-memory record map in the routes:
  `createAuditRoutes` (`web-audit-routes.mjs:110`) stores
  `record.{phase, report, pdf}` after `runAudit` (`web-audit-routes.mjs:226-247`) and serves
  it until process exit (`web-audit-routes.mjs:264-270`). Restart or redeploy loses every
  prior result; there is no cross-scan diff in the product surface (`renderAuditHtml`
  `web-report.mjs:420`, `renderAuditPdf` `web-report.mjs:825` render a single report only).
- There is also no durable store directory convention for ASM data:
  `poc/data/` holds only reference data (EOL/KEV), `poc/cache/` only the Retire cache, and
  `poc/out/` + `results/` are git-ignored generated evidence. Where the ASM ledger lives
  is gate G5 (§7); this design does not pick a path unilaterally.

### 1.7 Current-state verdict

| Capability | State | Evidence |
|---|---|---|
| Append-only redacted event log | Implemented, tested, unwired | §1.1 |
| Report-vs-report diff (4 kinds) | Implemented, tested, unwired, no coverage gate | §1.2 |
| Consent ledger store pattern | Implemented, tested (assumed unwired in diagnosis path) | §1.3, §1.6 |
| Asset/Component/Evidence/ScanJob types | Defined with parsers; no persistence | §1.4 |
| Asset registry / upsert / lookup | Absent | §1.4 |
| Scan history (what each scan found) | Absent; in-memory only | §1.6 |
| Finding lifecycle (fixed/recurred/FP) | Absent; `19-FALSE-POSITIVE.md:3` requires cancelled-FP history | §1.2, §4 |

## 2. Design principles

- **R1 Reuse the consent-store pattern.** Injected I/O, whole-document validate-then-write-once,
  `schemaVersion`, fail-closed on corrupt data, in-process mutation queue. The ASM store (§6-P2)
  is a sibling of `web-consent-store.mts`, not a new idiom.
- **R2 Additive schema only.** Follow `web-types.mts:99-100` ("追加のみで既存型は不変"):
  existing `Asset`/`Component`/`Finding` shapes are extended by new records that reference
  them, never edited in place. Bump `DIAGNOSTIC_SCHEMA_VERSION` only for exchange-format
  changes, with migration tests (`18-TYPESCRIPT-SCHEMA.md:9`).
- **R3 `unknown` in, validated frozen record out.** Every persisted row passes a `parse*`
  runtime validator (precedents: `parseAsset` `web-types.mts:314`, `parseReport`
  `web-report-diff.mts:100`). No `any`, no trust in caller-built objects.
- **R4 Exactly three log formats, correlated by `scanId`.** (a) process events:
  `DiagnosisHistoryEntry` (history-sink); (b) compliance: `DiagnosisAuditEntry` (consent),
  whose `resultSummaryRef` = `scanId`; (c) ASM ledger: `ScanHistoryRecord` (§3.3).
  No fourth format. History-sink gains only additive optional `scanId`/`assetId` fields (§6-P4).
- **R5 Redaction before persistence, always.** Inherit history-sink URL redaction
  (`web-history-sink.mts:262-309`) and `maskSecrets` (`web-assets.mts:150`). Raw bodies,
  raw headers with secrets, and query strings never enter the ledger (§7-G1).
- **R6 History failure never fails the diagnosis, but never lies either.** Follow
  `web-history-sink.mts:606-617` (`ok:false`, no throw into the scan path) **and**
  surface a visible "history not recorded" marker in the result instead of silently
  claiming continuity. A scan with no persisted predecessor is `new`-only (§4).
- **R7 Unverified is not zero, and disappearance is not fixed.** Coverage-gated
  transitions only (§4.2); aligns with `17-INTEGRATION-ENGINE.md:9` and `20-VULNERABILITY-DATABASE.md`.
- **R8 Consent gates persistence.** A scan-history row is written only for a consented,
  in-scope diagnosis; rejected attempts produce only a `rejected` history-sink line /
  denial log (precedents: `web-consent-store.mts:91-112`, `appendDenial`).
  Revocation handling is gate G2.

## 3. Minimal ASM data model

All types below are **proposed** for `web-types.mts` (additive P0b section) unless §6 says
otherwise. Field names reuse audit-doc vocabulary (`18-TYPESCRIPT-SCHEMA.md:3-8`,
`17-INTEGRATION-ENGINE.md:5`: Asset, Component, Scope, Finding, Evidence, Coverage,
Remediation) so the model stays traceable to the audit docs.

### 3.1 `Asset` (registry row) — extends `web-types.mts:107-112` by reference

```ts
export interface AssetRecord {           // proposed, poc/src/web-types.mts (additive)
  readonly schemaVersion: 1;
  readonly id: string;                   // minted by store; see identity rule below
  readonly scopeId: string;              // joins Scope.id / ConsentRecord scope
  readonly origin: string;               // normalized: scheme://host[:port], lowercase host
  readonly host: string;                 // bare host, history-sink validation rules
  readonly firstSeenAt: string;          // ISO 8601, set once at registration
  readonly lastSeenAt: string;           // ISO 8601, updated per completed scan
  readonly status: 'active' | 'retired'; // retired = operator-removed from scope; rows retained
}
```

Identity rule (new semantics; today none exists): the store key is
`(scopeId, normalizedOrigin)`. Re-observing the same origin in the same scope returns the
existing `id` and updates `lastSeenAt`; a new pair mints an `id`. `origin` normalization:
lowercase scheme/host, default port dropped, no path/query/fragment (history-sink
redaction rules are the precedent). `observedAt` from the existing `Asset` type is kept as
the per-observation timestamp inside scan records (§3.3), so no existing parser changes.

### 3.2 `SoftwareComponent` — the audit `Component`, named for ASM readers

```ts
export interface SoftwareComponent {     // proposed alias-plus, web-types.mts
  readonly id: string;                   // deterministic: hash(scopeId + origin + productKey)
  readonly assetId: string;              // -> AssetRecord.id
  readonly product: string;              // display name as observed
  readonly productKey: string;           // normalized dedupe key (lowercase, trimmed)
  readonly version: string | null;       // null = version unknown (never "" )
  readonly evidenceIds: readonly string[]; // -> Evidence.id (web-types.mts:140-147)
  readonly firstSeenAt: string;
  readonly lastSeenAt: string;
  readonly source: string;               // observing tool/check id that saw it
}
```

This is `Component` (`web-types.mts:115-120`) plus `id`, `productKey`, timestamps, `source`.
Do **not** edit `Component`; `SoftwareComponent` is a new record that a later migration may
make canonical. Version matching alone never concludes vulnerability
(`17-INTEGRATION-ENGINE.md:7`, `19-FALSE-POSITIVE.md:2`): the lifecycle row in §3.4, not the
component row, carries classification/confidence. Component upsert key:
`(assetId, productKey)`; a version change updates the same row and appends evidence,
because "same product, new version" is exactly the fixed-by-upgrade signal §4 needs.

### 3.3 `ScanHistoryRecord` (one immutable row per scan) — the missing center

```ts
export interface ScanHistoryRecord {     // proposed, web-types.mts (additive)
  readonly schemaVersion: 1;
  readonly id: string;                   // scanId; also consent resultSummaryRef target
  readonly assetId: string;
  readonly scopeId: string;
  readonly consentRecordId: string;      // -> ConsentRecord.id; may be "" only for public passive modes (gate G4)
  readonly mode: AuditMode;              // web-types.mts:6
  readonly job: ScanJob;                 // web-types.mts:239-245 (state + startedAt/endedAt/errorCode)
  readonly startedAt: string;            // denormalized from job for ordering; ISO 8601
  readonly endedAt: string | null;
  readonly coverage: Coverage;           // web-types.mts:165-172; gates §4 transitions
  readonly toolVersions: Readonly<Record<string, string>>; // per-tool version at scan time
  readonly findingFingerprints: readonly string[];          // §3.5, sorted, deduped
  readonly componentIds: readonly string[];                 // SoftwareComponent.id[] observed
  readonly evidenceIds: readonly string[];                 // Evidence.id[] (digest refs only, G1)
  readonly summary: ScanSummaryCounts;   // counts by lifecycle state, computed at write time
}
```

Invariants: rows are append-only and never edited (a correction is a new `false-positive`
overlay row, §3.4); `(assetId, startedAt)` ordering defines "previous scan"; a
`failed`/`cancelled` row records the attempt but produces no lifecycle transitions (§4.3).
`DiagnosisHistoryEntry` start/end lines and `DiagnosisAuditEntry` correlate by
`scanId = id` (R4). Retention of these rows is gate G2 — the type carries no retention
field; policy lives in the retention module (§6-P6), not in the record.

### 3.4 `FindingLifecycleRecord` (per asset × fingerprint) — carries the diff state

```ts
export type FindingLifecycleState =
  | 'new' | 'continuing' | 'fixed' | 'recurred' | 'unverified' | 'false-positive';

export interface FindingLifecycleRecord {  // proposed, web-types.mts (additive)
  readonly schemaVersion: 1;
  readonly assetId: string;
  readonly fingerprint: string;          // §3.5
  readonly itemId: string;               // check/finding id (report-diff id / WebFinding.itemId)
  readonly classification: string;       // snapshot; vocabulary: web-finding-types.mts:17-26
  readonly severity: string | null;      // snapshot, original vocabulary preserved (G6)
  readonly state: FindingLifecycleState; // state at last evaluated scan
  readonly firstSeenScanId: string;
  readonly lastSeenScanId: string | null;   // last scan where present (null if never present-evaluated)
  readonly lastEvaluatedScanId: string;     // last scan whose coverage included this check
  readonly fixedScanId: string | null;      // most recent scan that marked it fixed
  readonly recurrenceCount: number;         // 0-based count of fixed->present transitions
  readonly suppressed: FalsePositiveMark | null; // overlay, §3.6; non-null wins over scan state
}

export interface FalsePositiveMark {       // proposed; satisfies 19-FALSE-POSITIVE.md:3
  readonly reasonCode: string;           // controlled vocabulary, §4.4 (e.g. 'backported', 'not-applicable-version')
  readonly noteRef: string;              // operator note reference (redacted text ref, not raw body)
  readonly markedBy: string;             // operator id — authority is gate G3
  readonly markedAt: string;             // ISO 8601
}
```

`severity`/`status` changes between scans remain orthogonal attributes (as in
`web-report-diff.mts:30-31` `status-change`/`severity-change`): stored as
`previousSeverity`/`previousClassification` snapshots on transition, never as lifecycle
states. `19-FALSE-POSITIVE.md:3` ("save cancellation reason and history for false
positives") is met by keeping every mark/unmark as an append-only event (§3.6), not by
editing `state` in place.

### 3.5 Finding fingerprint (identity across scans)

Proposed canonical fingerprint (hash input, hex digest stored):
`assetId | itemId | normalizedLocation | cveId|"" | cweId|"" | productKey|""`.
Rules: `normalizedLocation` reuses `normalizeUrl` from `web-finding-dedup.mts` (query
stripped/redacted per R5 — a changed query string must never mint a "new" finding);
`itemId` prefers `WebFinding.itemId` (`web-finding-types.mts:56`), falling back to legacy
`dedupe_key` (`web-types.mts:66`); `productKey` joins §3.2 so a version-only change keeps
the fingerprint and can transition to `fixed`, while a product change is a different
finding. Title-only or tool-output-raw-string fingerprints are forbidden (they churn on
wording). §6-P3 places this in its own module reusing dedup helpers.

### 3.6 Storage sketch (physical layout — subject to gates G1/G2/G5)

Following R1, the store keeps one validated JSON ledger document plus append-only JSONL:

```text
{ schemaVersion: 1,
  assets:   AssetRecord[],
  components: SoftwareComponent[],
  lifecycle: FindingLifecycleRecord[],   // includes suppressed overlay snapshot
  suppressionEvents: SuppressionEvent[]  // append-only mark/unmark audit (§3.4)
}
```

plus a separate append-only scan-history JSONL (`ScanHistoryRecord` per line, history-sink
validation/redaction rules for any URL field), and the existing history-sink / denial-log
JSONL files unchanged in role. `Evidence` rows themselves (digest + redacted summary,
`web-types.mts:140-147`) are referenced by `evidenceIds` only; **where evidence rows live
beyond the ledger is gate G1** and this design assumes nothing stronger than
digest+redacted-summary until G1 is answered. Whole-ledger rewrite per mutation matches
the consent store (`web-consent-store.mts:384-406`) and is acceptable at PoC scale;
a per-asset sharding decision is explicitly deferred (non-goal, §8).

### 3.7 Suppression events

```ts
export interface SuppressionEvent {      // proposed, append-only (§6-P5)
  readonly schemaVersion: 1;
  readonly id: string;
  readonly assetId: string;
  readonly fingerprint: string;
  readonly action: 'mark' | 'unmark';
  readonly mark: FalsePositiveMark | null; // required iff action = 'mark'
  readonly recordedAt: string;
}
```

Unmarking restores the scan-derived state at the next evaluated scan; it never rewrites
history. Reports show suppressed findings in a separate count, never merged into open
counts and never deleted (`19-FALSE-POSITIVE.md:3`).

## 4. Diff states — finding lifecycle state machine

States are computed **per fingerprint per asset**, in scan order
(`ScanHistoryRecord.startedAt` ascending, `failed`/`cancelled` rows skipped as evidence
but retained as attempts). The differ is a pure function
`applyScan(lifecycle, evaluatedSnapshot, coverage) -> lifecycle'` (§6-P1); persistence
is the store's job (§6-P2). Mapping to today's `web-report-diff` kinds is shown for
traceability; the lifecycle states are strictly richer.

### 4.1 Definitions

| State | Meaning | Requires | Maps from `web-report-diff.mts:27-31` |
|---|---|---|---|
| `new` | Fingerprint present in current evaluated scan; never present in any prior evaluated scan for this asset | First occurrence ever (or first after retention purge — see G2 caveat) | `added` |
| `continuing` | Present in current evaluated scan and in the immediately preceding evaluated scan (was `new`/`continuing`/`recurred`/`unverified`-carried) | Present in previous evaluated scan | (no change — absent from diff output today) |
| `fixed` | Absent in current scan, present at last evaluated scan, **and** current coverage evaluated this check | Coverage gate passed (§4.2) | `resolved` (only when gate passes) |
| `recurred` | Present again after having been `fixed` at least once; `recurrenceCount` increments | Prior `fixedScanId != null` | (inexpressible today) |
| `unverified` | Current scan could not evaluate this check (check status `unconfirmed`/`review`, or scan `partial` with this check not evaluated, or coverage `unknown` for it) | Evaluation impossible; last confirmed state carried forward | (today: wrongly `resolved` if id vanishes, or silent) |
| `false-positive` | Operator-suppressed via §3.7, regardless of scan presence | Active `suppressed` mark (overlay wins) | (absent today) |

### 4.2 Coverage gate (the fix for §1.2's `resolved` flaw)

A fingerprint may transition to `fixed` only if the current scan's `Coverage`
(`web-types.mts:165-172`) evaluated its check: concretely `evaluated` includes the check
and the check is not in `unknown`/`excluded` with an evaluation-blocking reason. If the
check was not evaluated, the row becomes/stays `unverified` and keeps its last confirmed
state (`new`/`continuing`/`recurred`) for counting: reports must show
"n unverified (last confirmed: m open)" and must never decrement open counts for
unverified rows (`17-INTEGRATION-ENGINE.md:9`). A `partial` scan therefore fixes only the
checks it actually evaluated. `status-change`/`severity-change` (report-diff kinds) are
recorded as snapshot deltas on the lifecycle row in the same transition and do not change
the lifecycle state by themselves.

### 4.3 Transition table (per fingerprint, per evaluated scan)

| Prior state | Present now? | Evaluated now? | Suppressed? | Next state |
|---|---|---|---|---|
| (none) | yes | yes | — | `new` |
| (none) | yes | no (unconfirmed) | — | `unverified` (lastConfirmed = none; not counted open) |
| (none) | no | yes | — | (no row created) |
| `new` / `continuing` / `recurred` | yes | yes | no | `continuing` |
| `new` / `continuing` / `recurred` | yes | yes | yes | `false-positive` (seenAgain noted) |
| `new` / `continuing` / `recurred` | no | yes | — | `fixed` |
| `new` / `continuing` / `recurred` | no | no | — | `unverified` (carries prior confirmed state) |
| `fixed` | yes | yes | no | `recurred` (`recurrenceCount++`) |
| `fixed` | yes | yes | yes | `false-positive` (recurrence pending; unmark → `recurred`) |
| `fixed` | no | yes | — | `fixed` (unchanged) |
| `fixed` | no | no | — | `unverified` (carries `fixed`) |
| `unverified` (carried X) | yes | yes | no | X = `continuing` if X was present-class, `recurred` if X was `fixed` |
| `unverified` (carried X) | no | yes | no | `fixed` if X present-class, else stays `fixed` |
| any | — | — | mark/unmark event | `false-positive` / restore-at-next-scan |

Failed/cancelled scans cause no transitions at all (rows recorded, lifecycle untouched).
First-ever scan for an asset: every present finding is `new`; nothing can be `fixed` —
counters must not claim remediation on first contact.

Worked timeline (one fingerprint, scans S1..S6): present → `new` (S1) → present →
`continuing` (S2) → absent, evaluated → `fixed` (S3) → absent, not evaluated →
`unverified`/carried-`fixed` (S4) → present → `recurred`, count 1 (S5) → operator marks
false-positive → `false-positive` (S6, suppression event; scan presence still recorded).

### 4.4 False-positive reason codes (proposed controlled vocabulary)

`backported-fix`, `version-not-in-affected-range`, `not-applicable-configuration`,
`compensating-control-verified`, `duplicate-of-fingerprint` (with target ref in `noteRef`),
`vendor-confirmed-not-vulnerable`, `other` (requires `noteRef`). Free-text reasons alone
are rejected by the parser — this is what makes FP rates auditable
(`19-FALSE-POSITIVE.md:2-3`, acceptance metrics in `22-TEST-ACCEPTANCE.md`). Vocabulary
finalization is part of gate G3.

### 4.5 Counting rules for reports

Open count = `new + continuing + recurred` (confirmed-present only). `unverified` is
counted separately with its carried state; `fixed` is shown as "fixed since last scan /
total fixed"; `false-positive` is shown separately and excluded from open counts but
included in totals. These rules must be identical in HTML, PDF, and CLI aggregation
(`17-INTEGRATION-ENGINE.md:9`). Severity/classification subtotals follow the same rule
per state bucket. This section is the contract §6-P4 report rendering implements.

## 5. What this design deliberately does not decide

Storage location/permissions (G5), evidence retention depth (G1), retention periods and
erasure semantics incl. consent revocation vs. history retention (G2), who may suppress
findings (G3), public/passive-mode `consentRecordId` handling (G4), and severity
vocabulary unification (G6) are **approval gates** (§7), not defaults smuggled into code.
Phase P1 (types + pure differ) may proceed before G1/G2/G5 are answered because it
persists nothing; P2+ may not.

## 6. Phased implementation plan (exact files)

Conventions that make the file list exact: sources are `poc/src/*.mts`; `npm run build:ts`
(`tsc -p tsconfig.build.json`, `outDir: src`, `rootDir: src`) emits the sibling `.mjs` —
**never hand-edit `.mjs`**. Both tsconfigs glob `src/**/*.mts`, so new `.mts` files need no
config edit. Tests are `poc/test/*.test.mjs` importing the built `.mjs`
(`"test": "node --test test/*.test.mjs"`, `"typecheck": "tsc --noEmit -p tsconfig.json"`
in `poc/package.json`). Run gates per phase: `npm run typecheck`, `npm run build:ts`,
targeted `node --test test/<file>`, and full `npm test` before phase sign-off.

| Phase | Gate dependency | Create | Edit | Exit criteria |
|---|---|---|---|---|
| P0 Decisions | — | — (this doc is the P0 artifact) | — | G1–G6 answered or explicitly deferred with owners (§7); P1 may start on deferral, P2 may not |
| P1 Types + pure differ | none (persists nothing) | `poc/src/web-asm-diff.mts`; `poc/test/web-asm-diff.test.mjs` | `poc/src/web-types.mts` (additive P0b: §3 types + `parse*` + guards; no existing type changed) | §4 transition table fully covered by tests incl. partial-coverage `unverified`, 3-scan `recurred`, first-scan all-`new`; typecheck+build green |
| P2 ASM store | **G1, G2, G5** | `poc/src/web-asm-store.mts`; `poc/test/web-asm-store.test.mjs`; `poc/src/web-asm-store-file.mts` (real fs IO impl of injected interfaces, mirroring how consent IO would be supplied) | — | Consent-pattern semantics proven: corrupt ledger → `invalid-ledger` never overwritten; invalid row → zero writes; concurrent mutations serialized; upsert idempotence for asset/component keys §3.1–3.2 |
| P3 Fingerprints | none (pure) | `poc/src/web-finding-fingerprint.mts`; `poc/test/web-finding-fingerprint.test.mjs` | — (imports `normalizeUrl`/`normalizeCve` from `poc/src/web-finding-dedup.mts`; does not modify it) | Query-string churn, title-wording churn, and version-only change cases tested per §3.5 |
| P4 Wiring + reporting | G4, G6 (G1/G2/G5 via P2) | `poc/test/web-asm-wiring.test.mjs` | `poc/src/web-history-sink.mts` (optional `scanId`/`assetId` fields + clean stale header §1.1; additive, old lines still parse); `poc/src/web-audit.mjs` (emit snapshot: asset upsert, components, fingerprints, coverage at scan end); `poc/src/web-audit-routes.mjs` (construct store+sink, `recordStart/End`, persist before serving, attach lifecycle counts to record); `poc/src/web-report.mjs` (diff section per §4.5 in `renderAuditHtml`/`renderAuditPdf`); `poc/src/web-consent-store.mts` **only if** G4 requires `resultSummaryRef=scanId` plumbing (otherwise untouched) | End-to-end: two consecutive runs against a fixture target show `new` then `continuing`/`fixed`; partial second run shows `unverified` not `fixed`; history-write failure shows R6 marker and scan still succeeds; consent-rejected run writes no ASM row (R8) |
| P5 False-positive workflow | **G3** | `poc/src/web-false-positive.mts` (pure mark/unmark + reason-code parser §4.4); `poc/test/web-false-positive.test.mjs` | `poc/src/web-audit-routes.mjs` (suppress/un-suppress endpoint, operator identity from authenticated context only); `poc/src/web-asm-store.mts` (append `SuppressionEvent`, §3.7); `poc/src/web-ui.mjs` (suppress affordance + separate FP count) | Mark persists across restart, survives later scans (§4.3), unmark restores scan-derived state at next scan; every transition has an event row; unauthorized operator cannot mark |
| P6 Retention/erasure | **G1, G2, G5** | `poc/src/web-asm-retention.mts` (pure policy evaluation); `poc/tools/asm-retention-run.mjs` (CLI runner, dry-run default); `poc/test/web-asm-retention.test.mjs` | `.gitignore` (repo root) only if G5 puts ledger under a new ignored path | Purge is previewable (dry-run lists rows), consent-revoked assets handled per G2 decision, post-purge `new`-after-purge caveat (§4.1) visible in reports; no deletion path exists outside this module |

Sequencing notes: P1 and P3 are independent and may run in parallel. P2 depends on P1 types.
P4 is the first phase that touches the diagnosis path — review it as behavior change to
`web-audit.mjs`/`web-audit-routes.mjs`, not as "just wiring". `web-report-diff.mts` is not
edited in any phase; if P4 finds its `resolved` semantics leaking into rendering, fix at the
`web-asm-diff` layer (§4.2), preserving the tested primitive.

Test-data note: acceptance fixtures follow `22-TEST-ACCEPTANCE.md` (fixed-version,
version-unknown, contradictory-evidence, duplicate, expired-DB cases) and the existing
synthetic benches (`poc/tools/bench-synth/`); lifecycle tests use scripted scan sequences
(S1..S6 style, §4.3) rather than live targets.

## 7. Approval gates — decisions required before implementation

Each gate needs a named approver and a recorded answer. Defaults below are **proposals to
approve or replace**, not implemented behavior. P2+ must not start on an unanswered G1/G2/G5.

### G1 — Storage of evidence (BLOCKER for P2)

Question: what evidence may be persisted, where, and in what form?
Today `Evidence` (`web-types.mts:140-147`) is `{digest, redactedSummary}` and fetch code
keeps masked bodies in memory only (`web-assets.mts:1-11`, caps at `web-assets.mts:16-20`).
Proposal: persist **digest + redacted summary only**; never raw bodies, raw response
headers, cookies, authorization values, or URL query strings (R5; mask via
`maskSecrets` `web-assets.mts:150`, redact via `web-history-sink.mts:262-309`).
Decide: (a) is digest-only sufficient for later dispute/reproduction, or is encrypted
raw-evidence retention required (then: key management, access log, separate store)?
(b) max summary length and scrubber ownership; (c) evidence rows live inside the ASM
ledger (§3.6) or a sidecar keyed by `Evidence.id`?
Risk if skipped: the ledger becomes an inadvertent secret/PII store — the exact failure
history-sink's strict read-back (`web-history-sink.mts:513-531`) was built to prevent.

### G2 — Retention and erasure (BLOCKER for P2)

Question: how long are assets, scans, lifecycle rows, suppression events, and evidence
kept; what happens on consent expiry/revocation (`ConsentRecord.status`,
`web-consent.mts:53-54`) and on asset retirement?
Decide per record class: retention period, archive-vs-delete, and whether revocation
purges history or only stops new scans (R8 stops collection either way). Also decide the
§4.1 caveat: after purge, a returning fingerprint reads as `new` — acceptable, or must a
tombstone (fingerprint + `fixedScanId` only, no evidence) survive purge to preserve
`recurred` detection? Proposal: tombstones survive; evidence does not. Retention
enforcement mechanism is P6 (`web-asm-retention.mts`, dry-run CLI); no other module may
delete rows.

### G3 — False-positive authority (BLOCKER for P5)

Who may mark/unmark (§3.7): role, authentication source, and whether
confirmed-vulnerability classifications require expert confirmation before suppression
(cf. `19-FALSE-POSITIVE.md:3` "major findings await expert confirmation")? Approve the
§4.4 reason-code vocabulary or amend it. Proposal: operator identity comes only from the
authenticated request context (never a client-supplied string), and suppressing a
`確認された脆弱性` (confirmed vulnerability, `web-finding-types.mts:18`) requires a
second approver — decide explicitly.

### G4 — Consent correlation for non-consented modes

`ScanHistoryRecord.consentRecordId` (§3.3) is natural for consented modes but public/
passive modes (`AuditMode` `web-types.mts:6`: `public`, `public-simple`, `public-detailed`)
may have no `ConsentRecord`. Decide: empty string, a synthetic passive-scan consent id, or
store public-mode scans in a separate ledger partition? Also confirm
`DiagnosisAuditEntry.resultSummaryRef` (`web-consent.mts:145`) := `scanId` (R4) and whether
`web-consent-store.mts` needs the P4 plumbing edit or stays untouched.

### G5 — Ledger location, permissions, backup (BLOCKER for P2)

Where does the ASM ledger + JSONL live (path, filesystem permissions, ownership), is it
backed up, and how is corruption detected beyond `invalid-ledger` fail-closed reads
(consent precedent `web-consent-store.mts:314-376`)? Note `poc/out/` and `results/` are
git-ignored regenerable evidence — ASM history is **not** regenerable and must not be
placed there by default. Decide also: single-process PoC assumption (in-process queue,
`web-consent-store.mts:457-467`) vs. deployed multi-instance locking requirement
(cross-process lock is caller's job today, `web-consent-store.mts:451-456`).

### G6 — Severity vocabulary alignment

Three vocabularies coexist (§1.4): report-diff `critical|high|medium|low|none`
(`web-report-diff.mts:14`), Goal3 `Critical|High|Medium|Low|Info`
(`web-finding-types.mts:37`), legacy lowercase with `info` fallback (`web-types.mts:30`).
Proposal: lifecycle rows preserve the source vocabulary verbatim in `severity` (§3.4) and
carry a normalized `severityRank` for counting; no vocabulary is rewritten at rest.
Decide whether P4 rendering normalizes display to one vocabulary and which one. Severity
changes remain snapshot deltas (§4.2), never state transitions.

## 8. Risks and non-goals

- **Fourth-format creep.** Mitigated by R4 + P4's additive-only history-sink edit. Any PR
  adding a new history-like record shape is out of scope for this design.
- **False `fixed` from partial scans.** The §1.2 flaw; mitigated by §4.2 gate + P1 tests.
  Residual risk: coverage metadata quality from upstream checks — if `Coverage` is
  under-reported, `unverified` absorbs the error visibly instead of corrupting counts.
- **Fingerprint churn.** Mitigated by §3.5 + P3 tests; residual risk from `itemId` changes
  in upstream check definitions (a renamed check reads as fixed+new pair). Acceptable and
  detectable; renaming policy belongs to check-id governance, out of scope here.
- **Whole-ledger rewrite cost.** Consent-pattern ledger (§3.6) rewrites per mutation.
  Fine at PoC scale; sharding/indexing is a non-goal until row counts justify it.
- **Non-goals:** multi-asset correlation/graph views, alerting/webhooks on `recurred`,
  UI beyond the P4/P5 report sections, raw-evidence vault (needs G1 redesign if wanted),
  migration of legacy `Finding` (`web-types.mts:72-90`) into `DiagnosticFinding`, and any
  change to `web-report-diff.mts` semantics.

## Appendix A — File inventory inspected (this design changed none of them)

| File | Lines (`.mts`) | Role in this design |
|---|---|---|
| `poc/src/web-history-sink.mts` | 628 | R5 redaction + sink pattern; P4 additive edit |
| `poc/src/web-report-diff.mts` | 232 | Diff primitive; untouched, consumed by P1 differ |
| `poc/src/web-consent-store.mts` | 583 | Store pattern template (R1); P2 mirrors it |
| `poc/src/web-consent.mts` | — | `ConsentRecord`, `DiagnosisAuditEntry` (§1.3, G4) |
| `poc/src/web-types.mts` | 546 | P0 schema home; P1 additive edit |
| `poc/src/web-finding-types.mts` | 267 | `WebFinding` draft; classification/severity vocab source |
| `poc/src/web-finding-dedup.mts` | — | `normalizeUrl`/`normalizeCve` reuse (P3) |
| `poc/src/web-assets.mts` | 768 | Naming collision §1.5; `maskSecrets` reuse (G1) |
| `poc/src/web-asset-reader.mts` | 602 | Pinned reader; context only |
| `poc/src/web-audit.mjs` | — | P4 scan-end snapshot emission point |
| `poc/src/web-audit-routes.mjs` | — | P4/P5 wiring point; in-memory records today §1.6 |
| `poc/src/web-report.mjs` | — | P4 rendering point (§4.5 counts) |
| `poc/src/web-ui.mjs` | — | P5 suppression affordance |
| `securi-oss-audit-v2/17-INTEGRATION-ENGINE.md` | — | Common types, unverified≠0 (§3, §4.2) |
| `securi-oss-audit-v2/18-TYPESCRIPT-SCHEMA.md` | — | Type contract §3 is built on |
| `securi-oss-audit-v2/19-FALSE-POSITIVE.md` | — | FP history requirement (§3.4, §3.7, G3) |



