// Finding lifecycle state machine (ASM-HISTORY-DESIGN §4, P1: pure differ, persists nothing).
// States per fingerprint per asset across ordered scans:
//   new / continuing / fixed / recurred / unverified / false-positive.
// Coverage gate (§4.2, R7): a fingerprint may become `fixed` only when the current
// scan actually evaluated its check. Disappearance without evaluation evidence is
// `unverified` (last confirmed state carried), never `fixed`.
// Types are local to this module (web-types.mts is owned elsewhere and not edited
// here); `Coverage` / `ScanJobState` are imported read-only from web-types.mjs.
// Fingerprints are caller-supplied (§3.5 fingerprint module is separate P3 work);
// this module never hashes, guesses, or rewrites identity. No I/O, no storage:
// persistence is the gated P2 store.

import { isRecord, parseCoverage, SCAN_JOB_STATES, type Coverage, type ScanJobState } from './web-types.mjs';

export const FINDING_LIFECYCLE_STATES = [
  'new',
  'continuing',
  'fixed',
  'recurred',
  'unverified',
  'false-positive',
] as const;
export type FindingLifecycleState = (typeof FINDING_LIFECYCLE_STATES)[number];

/** Last scan-derived confirmed state, carried underneath `unverified` / the FP overlay. */
export type ConfirmedLifecycleState = 'new' | 'continuing' | 'fixed' | 'recurred';

/** Operator false-positive overlay (§3.6/§4.4). Reason-code vocabulary is gate G3. */
export interface FalsePositiveMark {
  readonly reasonCode: string;
  readonly noteRef: string;
  readonly markedBy: string;
  readonly markedAt: string;
}

export interface FindingLifecycleRecord {
  readonly assetId: string;
  readonly fingerprint: string;
  readonly itemId: string;
  readonly classification: string | null;
  readonly severity: string | null;
  readonly previousClassification: string | null;
  readonly previousSeverity: string | null;
  readonly state: FindingLifecycleState;
  readonly lastConfirmedState: ConfirmedLifecycleState | null;
  readonly firstSeenScanId: string;
  readonly lastSeenScanId: string | null;
  readonly lastEvaluatedScanId: string | null;
  readonly fixedScanId: string | null;
  readonly recurrenceCount: number;
  readonly suppressed: FalsePositiveMark | null;
}

/** One finding as observed in a scan. `evaluated: false` marks present-but-unconfirmed. */
export interface LifecycleObservation {
  readonly fingerprint: string;
  readonly itemId: string;
  readonly classification?: string | null;
  readonly severity?: string | null;
  readonly evaluated?: boolean;
}

export interface LifecycleSnapshot {
  readonly assetId: string;
  readonly scanId: string;
  /** queued/running/failed/cancelled snapshots cause no transitions (§4.3). */
  readonly jobState?: ScanJobState;
  readonly findings: readonly LifecycleObservation[];
  /** Fingerprints whose check was evaluated this scan (present or absent). */
  readonly evaluatedFingerprints?: readonly string[];
  /** Fingerprints explicitly not evaluated this scan. Wins over every other signal. */
  readonly unevaluatedFingerprints?: readonly string[];
  /** Aggregate coverage fallback for absent findings; see isCoverageComparable. */
  readonly coverage?: Coverage;
}

export interface LifecycleSummary {
  readonly total: number;
  readonly byState: Record<FindingLifecycleState, number>;
  /** §4.5: new + continuing + recurred (confirmed-present only). */
  readonly open: number;
  readonly fixed: number;
  readonly unverified: number;
  readonly falsePositive: number;
  /** Unverified rows whose carried confirmed state is present-class (still shown as last-confirmed open). */
  readonly unverifiedCarriedOpen: number;
  readonly unverifiedByCarriedState: Readonly<Record<string, number>>;
}

const STATE_SET: ReadonlySet<string> = new Set(FINDING_LIFECYCLE_STATES);
const CONFIRMED_SET: ReadonlySet<string> = new Set(['new', 'continuing', 'fixed', 'recurred']);
const JOB_STATE_SET: ReadonlySet<string> = new Set(SCAN_JOB_STATES);
const NO_OP_JOB_STATES: ReadonlySet<string> = new Set(['queued', 'running', 'failed', 'cancelled']);
const PRESENT_CLASS: ReadonlySet<string> = new Set(['new', 'continuing', 'recurred']);

function fail(reason: string): never {
  throw new TypeError(`web-finding-lifecycle: ${reason}`);
}

function requireId(value: unknown, label: string): string {
  if (typeof value !== 'string' || value.trim() === '') fail(`${label} must be a non-empty string`);
  if (value.trim() !== value) fail(`${label} must not have leading or trailing whitespace`);
  return value;
}

/** Render an untrusted value for an error message without default object stringification. */
function describeUnknown(value: unknown): string {
  if (typeof value === 'string') return value;
  if (value === null) return 'null';
  if (value === undefined) return 'undefined';
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
    return String(value);
  }
  return typeof value;
}

function freezeRecord(record: FindingLifecycleRecord): FindingLifecycleRecord {
  return Object.freeze({
    ...record,
    // Absent (undefined) defaults to no mark / no confirmed state, never a
    // truthy empty object from spreading a missing suppressed value.
    lastConfirmedState: record.lastConfirmedState ?? null,
    suppressed: record.suppressed == null ? null : requireMark(record.suppressed),
  });
}

function compareRecords(a: FindingLifecycleRecord, b: FindingLifecycleRecord): number {
  if (a.assetId !== b.assetId) return a.assetId < b.assetId ? -1 : 1;
  if (a.fingerprint !== b.fingerprint) return a.fingerprint < b.fingerprint ? -1 : 1;
  return 0;
}

function validateRecords(records: readonly FindingLifecycleRecord[]): void {
  // Check the array shape on an `unknown` alias: Array.isArray on the typed
  // parameter would narrow the iteration to `any[]` elements.
  const rawRecords: unknown = records;
  if (!Array.isArray(rawRecords)) fail('lifecycle records must be an array');
  const seen = new Set<string>();
  for (const rawRecord of rawRecords) {
    if (!isRecord(rawRecord)) fail('lifecycle record must be an object');
    const assetId = requireId(rawRecord['assetId'], 'record.assetId');
    const fingerprint = requireId(rawRecord['fingerprint'], 'record.fingerprint');
    requireId(rawRecord['itemId'], 'record.itemId');
    const state: unknown = rawRecord['state'];
    if (typeof state !== 'string' || !STATE_SET.has(state)) {
      fail(`record.state is unsupported: ${describeUnknown(state)}`);
    }
    const confirmed: unknown = rawRecord['lastConfirmedState'];
    if (
      confirmed !== null &&
      confirmed !== undefined &&
      (typeof confirmed !== 'string' || !CONFIRMED_SET.has(confirmed))
    ) {
      fail(`record.lastConfirmedState is unsupported: ${describeUnknown(confirmed)}`);
    }
    const suppressedValue: unknown = rawRecord['suppressed'];
    // A present mark must be a complete FalsePositiveMark record. Truthy
    // non-records and partial marks (including {}) are rejected, not
    // treated as suppression; absent/null defaults to no mark here.
    const normalizedMark =
      suppressedValue !== null && suppressedValue !== undefined ? requireMark(suppressedValue) : null;
    if ((state === 'false-positive') !== (normalizedMark !== null)) {
      fail(
        `record.state/suppressed mismatch for fingerprint ${fingerprint}: ` +
          `state '${state}' ${state === 'false-positive' ? 'requires' : 'must not have'} a false-positive mark`,
      );
    }
    const recurrenceCount: unknown = rawRecord['recurrenceCount'];
    if (
      typeof recurrenceCount !== 'number' ||
      !Number.isInteger(recurrenceCount) ||
      recurrenceCount < 0
    ) {
      fail(`record.recurrenceCount must be a finite non-negative integer: ${describeUnknown(recurrenceCount)}`);
    }
    const key = `${assetId}\0${fingerprint}`;
    if (seen.has(key)) fail(`duplicate lifecycle record for fingerprint ${fingerprint}`);
    seen.add(key);
  }
}

function validateSnapshot(snapshot: LifecycleSnapshot): void {
  requireId(snapshot.assetId, 'snapshot.assetId');
  requireId(snapshot.scanId, 'snapshot.scanId');
  if (snapshot.jobState !== undefined && !JOB_STATE_SET.has(snapshot.jobState)) {
    fail(`snapshot.jobState is unsupported: ${describeUnknown(snapshot.jobState)}`);
  }
  // Same `unknown` alias as validateRecords: keep findings elements untyped
  // until each is narrowed, instead of iterating an `any[]` narrowing.
  const rawFindings: unknown = snapshot.findings;
  if (!Array.isArray(rawFindings)) fail('snapshot.findings must be an array');
  const seen = new Set<string>();
  for (const rawObservation of rawFindings) {
    if (!isRecord(rawObservation)) fail('snapshot observation must be an object');
    const fingerprint = requireId(rawObservation['fingerprint'], 'observation.fingerprint');
    requireId(rawObservation['itemId'], 'observation.itemId');
    if (seen.has(fingerprint)) fail(`duplicate observation fingerprint ${fingerprint}`);
    seen.add(fingerprint);
  }
  for (const label of ['evaluatedFingerprints', 'unevaluatedFingerprints'] as const) {
    const list = snapshot[label];
    if (list === undefined) continue;
    if (!Array.isArray(list)) fail(`snapshot.${label} must be an array`);
    for (const fingerprint of list) requireId(fingerprint, `snapshot.${label} entry`);
  }
  if (snapshot.evaluatedFingerprints !== undefined && snapshot.unevaluatedFingerprints !== undefined) {
    const unevaluated = new Set(snapshot.unevaluatedFingerprints);
    for (const fingerprint of snapshot.evaluatedFingerprints) {
      if (unevaluated.has(fingerprint)) fail(`fingerprint ${fingerprint} is both evaluated and unevaluated`);
    }
  }
  if (snapshot.coverage !== undefined && parseCoverage(snapshot.coverage) === null) {
    fail('snapshot.coverage must be a valid Coverage (non-negative integer counts, string reasons)');
  }
}

/**
 * Aggregate coverage is comparable only when nothing is unknown and every
 * eligible check was evaluated. Counts alone cannot prove per-check evaluation;
 * prefer explicit evaluatedFingerprints when available.
 */
export function isCoverageComparable(coverage: Coverage | null | undefined): boolean {
  if (coverage === null || coverage === undefined) return false;
  // Garbage shapes are never comparable (fail-closed to unverified).
  if (parseCoverage(coverage) === null) return false;
  // Vacuous coverage (nothing eligible / evaluated) proves no check ran.
  return (
    coverage.eligible > 0 &&
    coverage.evaluated > 0 &&
    coverage.unknown === 0 &&
    coverage.evaluated >= coverage.eligible
  );
}

/** Whether this scan evaluated the fingerprint's check (coverage gate input). */
export function isEvaluatedInSnapshot(fingerprint: string, snapshot: LifecycleSnapshot): boolean {
  requireId(fingerprint, 'fingerprint');
  if (snapshot.jobState !== undefined && !JOB_STATE_SET.has(snapshot.jobState)) {
    fail(`snapshot.jobState is unsupported: ${describeUnknown(snapshot.jobState)}`);
  }
  if (snapshot.unevaluatedFingerprints?.includes(fingerprint) ?? false) return false;
  const observation = snapshot.findings.find((entry) => entry.fingerprint === fingerprint);
  if (observation !== undefined && observation.evaluated === false) return false;
  if (snapshot.evaluatedFingerprints !== undefined) {
    return snapshot.evaluatedFingerprints.includes(fingerprint);
  }
  if (observation !== undefined) return true;
  if (snapshot.jobState === 'partial') return false;
  return isCoverageComparable(snapshot.coverage);
}

function nextConfirmed(
  prior: ConfirmedLifecycleState | null,
  fixedScanId: string | null,
  present: boolean,
  scanId: string,
): { confirmed: ConfirmedLifecycleState; fixedScanId: string | null; recurredNow: boolean } {
  if (present) {
    if (prior === 'fixed' && fixedScanId !== null) {
      return { confirmed: 'recurred', fixedScanId, recurredNow: true };
    }
    if (prior !== null && PRESENT_CLASS.has(prior)) {
      return { confirmed: 'continuing', fixedScanId, recurredNow: false };
    }
    return { confirmed: 'new', fixedScanId, recurredNow: false };
  }
  if (prior !== null && PRESENT_CLASS.has(prior)) {
    return { confirmed: 'fixed', fixedScanId: scanId, recurredNow: false };
  }
  // Absent after only unverified sightings (or confirmed-fixed): fixed, but a
  // never-confirmed finding claims no fixedScanId and cannot `recur` later
  // (its next present sighting is `new`). summarizeLifecycle counts by
  // effective state, so such a row lands in the fixed bucket consistently.
  return { confirmed: 'fixed', fixedScanId, recurredNow: false };
}

function snapshotDelta(
  prior: FindingLifecycleRecord,
  observation: LifecycleObservation | undefined,
): { classification: string | null; severity: string | null; previousClassification: string | null; previousSeverity: string | null } {
  let classification = prior.classification;
  let severity = prior.severity;
  let previousClassification = prior.previousClassification;
  let previousSeverity = prior.previousSeverity;
  if (observation !== undefined) {
    if (observation.classification !== undefined && observation.classification !== classification) {
      previousClassification = classification;
      classification = observation.classification;
    }
    if (observation.severity !== undefined && observation.severity !== severity) {
      previousSeverity = severity;
      severity = observation.severity;
    }
  }
  return { classification, severity, previousClassification, previousSeverity };
}

/**
 * Apply one evaluated scan to lifecycle records for snapshot.assetId (§4.3).
 * Records of other assets pass through unchanged. Output is sorted by
 * (assetId, fingerprint) and frozen; inputs are never mutated.
 */
export function applyScan(
  records: readonly FindingLifecycleRecord[],
  snapshot: LifecycleSnapshot,
): FindingLifecycleRecord[] {
  validateRecords(records);
  validateSnapshot(snapshot);
  const sortedInput = [...records].sort(compareRecords).map(freezeRecord);
  if (snapshot.jobState !== undefined && NO_OP_JOB_STATES.has(snapshot.jobState)) {
    return Object.freeze(sortedInput) as FindingLifecycleRecord[];
  }

  const scanId = snapshot.scanId;
  const byFingerprint = new Map<string, LifecycleObservation>();
  for (const observation of snapshot.findings) byFingerprint.set(observation.fingerprint, observation);

  const output: FindingLifecycleRecord[] = [];
  const handled = new Set<string>();

  for (const prior of sortedInput) {
    if (prior.assetId !== snapshot.assetId) {
      output.push(prior);
      continue;
    }
    handled.add(prior.fingerprint);
    const fingerprint = prior.fingerprint;
    const observation = byFingerprint.get(fingerprint);
    const present = observation !== undefined;
    const evaluated = isEvaluatedInSnapshot(fingerprint, snapshot);
    const suppressed = prior.suppressed != null;

    if (!evaluated) {
      output.push(freezeRecord({
        ...prior,
        state: suppressed ? 'false-positive' : 'unverified',
        itemId: observation?.itemId ?? prior.itemId,
      }));
      continue;
    }

    const next = nextConfirmed(prior.lastConfirmedState, prior.fixedScanId, present, scanId);
    const delta = snapshotDelta(prior, present ? observation : undefined);
    output.push(freezeRecord({
      ...prior,
      ...delta,
      itemId: observation?.itemId ?? prior.itemId,
      state: suppressed ? 'false-positive' : next.confirmed,
      lastConfirmedState: next.confirmed,
      lastSeenScanId: present ? scanId : prior.lastSeenScanId,
      lastEvaluatedScanId: scanId,
      fixedScanId: next.fixedScanId,
      recurrenceCount: prior.recurrenceCount + (next.recurredNow ? 1 : 0),
    }));
  }

  for (const observation of snapshot.findings) {
    if (handled.has(observation.fingerprint)) continue;
    if (!isEvaluatedInSnapshot(observation.fingerprint, snapshot)) {
      output.push(freezeRecord({
        assetId: snapshot.assetId,
        fingerprint: observation.fingerprint,
        itemId: observation.itemId,
        classification: observation.classification ?? null,
        severity: observation.severity ?? null,
        previousClassification: null,
        previousSeverity: null,
        state: 'unverified',
        lastConfirmedState: null,
        firstSeenScanId: scanId,
        lastSeenScanId: null,
        lastEvaluatedScanId: null,
        fixedScanId: null,
        recurrenceCount: 0,
        suppressed: null,
      }));
      continue;
    }
    output.push(freezeRecord({
      assetId: snapshot.assetId,
      fingerprint: observation.fingerprint,
      itemId: observation.itemId,
      classification: observation.classification ?? null,
      severity: observation.severity ?? null,
      previousClassification: null,
      previousSeverity: null,
      state: 'new',
      lastConfirmedState: 'new',
      firstSeenScanId: scanId,
      lastSeenScanId: scanId,
      lastEvaluatedScanId: scanId,
      fixedScanId: null,
      recurrenceCount: 0,
      suppressed: null,
    }));
  }

  output.sort(compareRecords);
  return Object.freeze(output) as FindingLifecycleRecord[];
}

function requireMark(mark: unknown): FalsePositiveMark {
  if (!isRecord(mark)) fail('false-positive mark must be an object');
  return Object.freeze({
    reasonCode: requireId(mark['reasonCode'], 'mark.reasonCode'),
    noteRef: requireId(mark['noteRef'], 'mark.noteRef'),
    markedBy: requireId(mark['markedBy'], 'mark.markedBy'),
    markedAt: requireId(mark['markedAt'], 'mark.markedAt'),
  });
}

/**
 * Apply the false-positive overlay (§4.3): effective state becomes
 * `false-positive` regardless of scan presence; the confirmed state underneath
 * is preserved so later scans and unmarking stay correct.
 */
export function markFalsePositive(
  records: readonly FindingLifecycleRecord[],
  assetId: string,
  fingerprint: string,
  mark: FalsePositiveMark,
): FindingLifecycleRecord[] {
  validateRecords(records);
  requireId(assetId, 'assetId');
  requireId(fingerprint, 'fingerprint');
  const frozenMark = requireMark(mark);
  if (!records.some((record) => record.assetId === assetId && record.fingerprint === fingerprint)) {
    fail(`unknown fingerprint ${fingerprint} for asset ${assetId}`);
  }
  const output = records.map((record) =>
    record.assetId === assetId && record.fingerprint === fingerprint
      ? freezeRecord({ ...record, state: 'false-positive', suppressed: frozenMark })
      : freezeRecord(record),
  );
  output.sort(compareRecords);
  return Object.freeze(output) as FindingLifecycleRecord[];
}

/**
 * Clear the overlay. The scan-derived confirmed state is restored now and
 * recomputed at the next evaluated scan (§3.7); history is never rewritten.
 */
export function clearFalsePositiveMark(
  records: readonly FindingLifecycleRecord[],
  assetId: string,
  fingerprint: string,
): FindingLifecycleRecord[] {
  validateRecords(records);
  requireId(assetId, 'assetId');
  requireId(fingerprint, 'fingerprint');
  if (!records.some((record) => record.assetId === assetId && record.fingerprint === fingerprint)) {
    fail(`unknown fingerprint ${fingerprint} for asset ${assetId}`);
  }
  const output = records.map((record) => {
    if (record.assetId !== assetId || record.fingerprint !== fingerprint || record.suppressed == null) {
      return freezeRecord(record);
    }
    return freezeRecord({
      ...record,
      suppressed: null,
      state: record.lastConfirmedState ?? 'unverified',
    });
  });
  output.sort(compareRecords);
  return Object.freeze(output) as FindingLifecycleRecord[];
}

/** §4.5 counting: unverified never decrements open counts. */
export function summarizeLifecycle(records: readonly FindingLifecycleRecord[]): LifecycleSummary {
  validateRecords(records);
  const byState: Record<FindingLifecycleState, number> = {
    new: 0,
    continuing: 0,
    fixed: 0,
    recurred: 0,
    unverified: 0,
    'false-positive': 0,
  };
  const unverifiedByCarriedState: Record<string, number> = {};
  let unverifiedCarriedOpen = 0;
  for (const record of records) {
    byState[record.state] += 1;
    if (record.state === 'unverified') {
      const carried = record.lastConfirmedState ?? 'none';
      unverifiedByCarriedState[carried] = (unverifiedByCarriedState[carried] ?? 0) + 1;
      if (record.lastConfirmedState !== null && PRESENT_CLASS.has(record.lastConfirmedState)) {
        unverifiedCarriedOpen += 1;
      }
    }
  }
  return Object.freeze({
    total: records.length,
    byState: Object.freeze(byState),
    open: byState.new + byState.continuing + byState.recurred,
    fixed: byState.fixed,
    unverified: byState.unverified,
    falsePositive: byState['false-positive'],
    unverifiedCarriedOpen,
    unverifiedByCarriedState: Object.freeze(unverifiedByCarriedState),
  });
}
