import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  applyScan,
  clearFalsePositiveMark,
  isCoverageComparable,
  isEvaluatedInSnapshot,
  markFalsePositive,
  summarizeLifecycle,
} from '../src/web-finding-lifecycle.mjs';
import type {
  FalsePositiveMark,
  FindingLifecycleRecord,
  FindingLifecycleState,
  LifecycleObservation,
  LifecycleSnapshot,
  LifecycleSummary,
} from '../src/web-finding-lifecycle.mjs';
import type { ScanJobState } from '../src/web-types.mjs';
import { isRecord } from '../src/web-types.mjs';

const ASSET = 'asset-1';
const FP_A = 'fp-a';
const FP_B = 'fp-b';

// ---- 型境界の検証用ヘルパー（不正型の引数は unknown 経由で呼ぶ） ----

function callUnknown(fn: unknown, args: readonly unknown[]): unknown {
  if (typeof fn !== 'function') assert.fail('call target must be a function');
  const result: unknown = Reflect.apply(fn, undefined, [...args]);
  return result;
}

function isLifecycleRecord(value: unknown): value is FindingLifecycleRecord {
  return isRecord(value) && typeof value['fingerprint'] === 'string';
}

function isRecordArray(value: unknown): value is readonly FindingLifecycleRecord[] {
  return Array.isArray(value) && value.every((entry: unknown): boolean => isLifecycleRecord(entry));
}

function isLifecycleSummary(value: unknown): value is LifecycleSummary {
  return isRecord(value)
    && typeof value['total'] === 'number'
    && typeof value['open'] === 'number'
    && typeof value['fixed'] === 'number'
    && typeof value['unverified'] === 'number'
    && typeof value['falsePositive'] === 'number'
    && typeof value['unverifiedCarriedOpen'] === 'number'
    && isRecord(value['byState'])
    && isRecord(value['unverifiedByCarriedState']);
}

function applyScanUnknown(records: unknown, snapshot: unknown): readonly FindingLifecycleRecord[] {
  const result: unknown = callUnknown(applyScan, [records, snapshot]);
  if (!isRecordArray(result)) assert.fail('applyScan result must be lifecycle records');
  return result;
}

function summarizeUnknown(records: unknown): LifecycleSummary {
  const result: unknown = callUnknown(summarizeLifecycle, [records]);
  if (!isLifecycleSummary(result)) assert.fail('summarizeLifecycle result must be a summary');
  return result;
}

function markUnknown(records: unknown, assetId: unknown, fingerprint: unknown, mark: unknown): readonly FindingLifecycleRecord[] {
  const result: unknown = callUnknown(markFalsePositive, [records, assetId, fingerprint, mark]);
  if (!isRecordArray(result)) assert.fail('markFalsePositive result must be lifecycle records');
  return result;
}

function clearUnknown(records: unknown, assetId: unknown, fingerprint: unknown): readonly FindingLifecycleRecord[] {
  const result: unknown = callUnknown(clearFalsePositiveMark, [records, assetId, fingerprint]);
  if (!isRecordArray(result)) assert.fail('clearFalsePositiveMark result must be lifecycle records');
  return result;
}

function isCoverageUnknown(coverage: unknown): boolean {
  const result: unknown = callUnknown(isCoverageComparable, [coverage]);
  if (typeof result !== 'boolean') assert.fail('isCoverageComparable result must be a boolean');
  return result;
}

function isEvaluatedUnknown(fingerprint: unknown, snapshot: unknown): boolean {
  const result: unknown = callUnknown(isEvaluatedInSnapshot, [fingerprint, snapshot]);
  if (typeof result !== 'boolean') assert.fail('isEvaluatedInSnapshot result must be a boolean');
  return result;
}

const obs = (fingerprint: string, extra: Partial<LifecycleObservation> = {}): LifecycleObservation => ({
  fingerprint,
  itemId: `check:${fingerprint}`,
  classification: 'misconfiguration',
  severity: 'High',
  ...extra,
});

const snap = (
  scanId: string,
  findings: readonly LifecycleObservation[],
  extra: Partial<LifecycleSnapshot> = {},
): LifecycleSnapshot => ({
  assetId: ASSET,
  scanId,
  findings,
  ...extra,
});

const byFp = (records: readonly FindingLifecycleRecord[]): Map<string, FindingLifecycleRecord> => {
  const map = new Map<string, FindingLifecycleRecord>();
  for (const record of records) map.set(record.fingerprint, record);
  return map;
};

const stateOf = (records: readonly FindingLifecycleRecord[], fp: string): FindingLifecycleState | undefined =>
  byFp(records).get(fp)?.state;

const recordOf = (records: readonly FindingLifecycleRecord[], fp: string): FindingLifecycleRecord => {
  const record: FindingLifecycleRecord | undefined = byFp(records).get(fp);
  if (record === undefined) assert.fail('lifecycle record must exist');
  return record;
};

const firstRecord = (records: readonly FindingLifecycleRecord[]): FindingLifecycleRecord => {
  const record: FindingLifecycleRecord | undefined = records[0];
  if (record === undefined) assert.fail('lifecycle record must exist');
  return record;
};

test('worked timeline S1..S5: new -> continuing -> fixed -> unverified(carried fixed) -> recurred', () => {
  let records = applyScan([], snap('S1', [obs(FP_A)]));
  assert.equal(stateOf(records, FP_A), 'new');

  records = applyScan(records, snap('S2', [obs(FP_A)]));
  assert.equal(stateOf(records, FP_A), 'continuing');

  records = applyScan(records, snap('S3', [], { evaluatedFingerprints: [FP_A] }));
  let record = recordOf(records, FP_A);
  assert.equal(record.state, 'fixed');
  assert.equal(record.fixedScanId, 'S3');
  assert.equal(record.lastSeenScanId, 'S2');

  // Not evaluated in S4: unverified carrying fixed, never a second fixed claim.
  records = applyScan(records, snap('S4', [], { unevaluatedFingerprints: [FP_A] }));
  record = recordOf(records, FP_A);
  assert.equal(record.state, 'unverified');
  assert.equal(record.lastConfirmedState, 'fixed');
  assert.equal(record.fixedScanId, 'S3');

  records = applyScan(records, snap('S5', [obs(FP_A)]));
  record = recordOf(records, FP_A);
  assert.equal(record.state, 'recurred');
  assert.equal(record.recurrenceCount, 1);
});

test('coverage gate: disappearance without evaluation evidence is unverified, not fixed', () => {
  let records = applyScan([], snap('S1', [obs(FP_A), obs(FP_B)]));
  records = applyScan(records, snap('S2', [obs(FP_A), obs(FP_B)]));
  assert.equal(stateOf(records, FP_A), 'continuing');

  // No evaluated set and no coverage: fail-closed unverified for both absent fps.
  const gated = applyScan(records, snap('S3', []));
  assert.equal(stateOf(gated, FP_A), 'unverified');
  assert.equal(recordOf(gated, FP_A).lastConfirmedState, 'continuing');
  assert.equal(recordOf(gated, FP_A).fixedScanId, null);

  // Summary must not decrement open counts for unverified rows (§4.5).
  const summary = summarizeLifecycle(gated);
  assert.equal(summary.open, 0);
  assert.equal(summary.unverified, 2);
  assert.equal(summary.unverifiedCarriedOpen, 2);
  assert.deepEqual(summary.unverifiedByCarriedState, { continuing: 2 });
});

test('coverage gate: incomparable aggregate coverage blocks fixed; comparable allows it', () => {
  const records = applyScan([], snap('S1', [obs(FP_A)]));
  const unknownCoverage = { eligible: 4, attempted: 4, evaluated: 3, unknown: 1, excluded: 0, reasons: [] };
  const partial = applyScan(records, snap('S2', [], { coverage: unknownCoverage }));
  assert.equal(stateOf(partial, FP_A), 'unverified');

  const completeCoverage = { eligible: 4, attempted: 4, evaluated: 4, unknown: 0, excluded: 0, reasons: [] };
  const fixed = applyScan(records, snap('S2', [], { coverage: completeCoverage }));
  assert.equal(stateOf(fixed, FP_A), 'fixed');
  assert.equal(recordOf(fixed, FP_A).fixedScanId, 'S2');
});

test('partial scan fixes only explicitly evaluated checks', () => {
  const records = applyScan([], snap('S1', [obs(FP_A), obs(FP_B)]));
  const after = applyScan(records, snap('S2', [], {
    jobState: 'partial',
    evaluatedFingerprints: [FP_A],
  }));
  assert.equal(stateOf(after, FP_A), 'fixed');
  assert.equal(stateOf(after, FP_B), 'unverified');
  assert.equal(recordOf(after, FP_B).lastConfirmedState, 'new');
});

test('failed and cancelled scans cause no transitions', () => {
  const records = applyScan([], snap('S1', [obs(FP_A)]));
  const noOpJobStates: readonly ScanJobState[] = ['failed', 'cancelled', 'running', 'queued'];
  for (const jobState of noOpJobStates) {
    const after = applyScan(records, snap('S2', [], { jobState, evaluatedFingerprints: [FP_A] }));
    assert.equal(stateOf(after, FP_A), 'new', jobState);
  }
});

test('present but unevaluated first sighting is unverified (not counted open), then new', () => {
  let records = applyScan([], snap('S1', [obs(FP_A, { evaluated: false })]));
  const record = recordOf(records, FP_A);
  assert.equal(record.state, 'unverified');
  assert.equal(record.lastConfirmedState, null);
  assert.equal(record.lastSeenScanId, null);
  assert.equal(summarizeLifecycle(records).open, 0);

  records = applyScan(records, snap('S2', [obs(FP_A)]));
  assert.equal(stateOf(records, FP_A), 'new');
});

test('evaluated absent with no prior creates no row; unevaluated absent also creates none', () => {
  const evaluated = applyScan([], snap('S1', [], { evaluatedFingerprints: [FP_A] }));
  assert.deepEqual(evaluated, []);
  const unevaluated = applyScan([], snap('S1', [], { unevaluatedFingerprints: [FP_A] }));
  assert.deepEqual(unevaluated, []);
});

test('false-positive overlay wins across scans; unmark restores scan-derived state', () => {
  let records = applyScan([], snap('S1', [obs(FP_A)]));
  records = applyScan(records, snap('S2', [obs(FP_A)]));
  records = markFalsePositive(records, ASSET, FP_A, {
    reasonCode: 'backported-fix',
    noteRef: 'note-1',
    markedBy: 'operator-1',
    markedAt: '2026-12-13T00:00:00Z',
  });
  assert.equal(stateOf(records, FP_A), 'false-positive');
  assert.equal(recordOf(records, FP_A).lastConfirmedState, 'continuing');

  // Still present in the next scan: overlay wins, confirmed state advances underneath.
  records = applyScan(records, snap('S3', [obs(FP_A)]));
  assert.equal(stateOf(records, FP_A), 'false-positive');

  records = clearFalsePositiveMark(records, ASSET, FP_A);
  assert.equal(stateOf(records, FP_A), 'continuing');
  assert.equal(recordOf(records, FP_A).suppressed, null);

  records = applyScan(records, snap('S4', [], { evaluatedFingerprints: [FP_A] }));
  assert.equal(stateOf(records, FP_A), 'fixed');
});

test('false-positive over a fixed finding recurs underneath; unmark reveals recurred', () => {
  let records = applyScan([], snap('S1', [obs(FP_A)]));
  records = applyScan(records, snap('S2', [], { evaluatedFingerprints: [FP_A] }));
  records = markFalsePositive(records, ASSET, FP_A, {
    reasonCode: 'other',
    noteRef: 'note-2',
    markedBy: 'operator-1',
    markedAt: '2026-12-13T00:00:00Z',
  });
  records = applyScan(records, snap('S3', [obs(FP_A)]));
  assert.equal(stateOf(records, FP_A), 'false-positive');
  records = clearFalsePositiveMark(records, ASSET, FP_A);
  const record = recordOf(records, FP_A);
  assert.equal(record.state, 'recurred');
  assert.equal(record.recurrenceCount, 1);
});

test('severity/classification changes are snapshot deltas, not state transitions', () => {
  let records = applyScan([], snap('S1', [obs(FP_A, { severity: 'Low' })]));
  records = applyScan(records, snap('S2', [obs(FP_A, { severity: 'Critical', classification: 'confirmed-vulnerability' })]));
  const record = recordOf(records, FP_A);
  assert.equal(record.state, 'continuing');
  assert.equal(record.severity, 'Critical');
  assert.equal(record.previousSeverity, 'Low');
  assert.equal(record.classification, 'confirmed-vulnerability');
  assert.equal(record.previousClassification, 'misconfiguration');
});

test('other assets are untouched by a scan for one asset', () => {
  let records = applyScan([], snap('S1', [obs(FP_A)]));
  records = applyScan(records, {
    assetId: 'asset-2',
    scanId: 'S1',
    findings: [obs(FP_A)],
  });
  const after = applyScan(records, snap('S2', [], { evaluatedFingerprints: [FP_A] }));
  const assetRecord = after.find((r) => r.assetId === ASSET);
  if (assetRecord === undefined) assert.fail('asset record must exist');
  assert.equal(assetRecord.state, 'fixed');
  const otherRecord = after.find((r) => r.assetId === 'asset-2');
  if (otherRecord === undefined) assert.fail('other asset record must exist');
  assert.equal(otherRecord.state, 'new');
});

test('summarizeLifecycle counts follow §4.5 buckets', () => {
  let records = applyScan([], snap('S1', [obs(FP_A), obs(FP_B)]));
  records = applyScan(records, snap('S2', [obs(FP_A)], { evaluatedFingerprints: [FP_A, FP_B] }));
  records = markFalsePositive(records, ASSET, FP_A, {
    reasonCode: 'vendor-confirmed-not-vulnerable',
    noteRef: 'note-3',
    markedBy: 'operator-1',
    markedAt: '2026-12-13T00:00:00Z',
  });
  const summary = summarizeLifecycle(records);
  assert.equal(summary.total, 2);
  assert.equal(summary.open, 0);
  assert.equal(summary.fixed, 1);
  assert.equal(summary.falsePositive, 1);
  assert.equal(summary.unverified, 0);
});

test('isCoverageComparable and isEvaluatedInSnapshot gate semantics', () => {
  assert.equal(isCoverageComparable(undefined), false);
  assert.equal(isCoverageComparable(null), false);
  assert.equal(isCoverageComparable({ eligible: 2, attempted: 2, evaluated: 2, unknown: 0, excluded: 0, reasons: [] }), true);
  assert.equal(isCoverageComparable({ eligible: 2, attempted: 2, evaluated: 1, unknown: 0, excluded: 0, reasons: [] }), false);
  assert.equal(isCoverageComparable({ eligible: 2, attempted: 2, evaluated: 2, unknown: 1, excluded: 0, reasons: [] }), false);

  const snapshot = snap('S1', [obs(FP_A)], {
    evaluatedFingerprints: [FP_A, FP_B],
    unevaluatedFingerprints: ['fp-c'],
  });
  assert.equal(isEvaluatedInSnapshot(FP_A, snapshot), true);
  assert.equal(isEvaluatedInSnapshot(FP_B, snapshot), true);
  assert.equal(isEvaluatedInSnapshot('fp-c', snapshot), false);
  assert.equal(isEvaluatedInSnapshot('fp-absent', snapshot), false);
});

test('invalid inputs are rejected and inputs are not mutated', () => {
  const records = applyScan([], snap('S1', [obs(FP_A)]));
  assert.throws(
    () => applyScan(records, snap('S2', [obs(FP_A), obs(FP_A)])),
    TypeError,
  );
  assert.throws(
    () => applyScan(records, snap('S2', [], { evaluatedFingerprints: [FP_A], unevaluatedFingerprints: [FP_A] })),
    TypeError,
  );
  assert.throws(
    () => markFalsePositive(records, ASSET, 'fp-unknown', {
      reasonCode: 'other', noteRef: 'n', markedBy: 'op', markedAt: '2026-12-13T00:00:00Z',
    }),
    TypeError,
  );
  assert.throws(
    () => markFalsePositive(records, ASSET, FP_A, {
      reasonCode: '', noteRef: 'n', markedBy: 'op', markedAt: '2026-12-13T00:00:00Z',
    }),
    TypeError,
  );
  const snapshot = snap('S2', [obs(FP_A)]);
  const before = JSON.stringify(records);
  applyScan(records, snapshot);
  assert.equal(JSON.stringify(records), before);
  assert.equal(Object.isFrozen(firstRecord(records)), true);
});

test('vacuous coverage is not comparable and cannot fix an absent finding', () => {
  const vacuous = { eligible: 0, attempted: 0, evaluated: 0, unknown: 0, excluded: 0, reasons: [] };
  assert.equal(isCoverageComparable(vacuous), false);
  assert.equal(isCoverageComparable({ eligible: 0, attempted: 0, evaluated: 3, unknown: 0, excluded: 0, reasons: [] }), false);
  assert.equal(isCoverageComparable({ eligible: 2, attempted: 2, evaluated: 0, unknown: 0, excluded: 0, reasons: [] }), false);

  const records = applyScan([], snap('S1', [obs(FP_A)]));
  const after = applyScan(records, snap('S2', [], { coverage: vacuous }));
  assert.equal(stateOf(after, FP_A), 'unverified');
  assert.equal(recordOf(after, FP_A).fixedScanId, null);
  assert.equal(isEvaluatedInSnapshot(FP_A, snap('S2', [], { coverage: vacuous })), false);
});

test('validateRecords rejects invalid suppressed marks and lastConfirmedState values', () => {
  const base = firstRecord(applyScan([], snap('S1', [obs(FP_A)])));
  const badSuppressedValues: readonly unknown[] = [{}, true, 'yes', 1, [], { reasonCode: 'other' }, { reasonCode: '', noteRef: 'n', markedBy: 'op', markedAt: 't' }];
  for (const suppressed of badSuppressedValues) {
    const bad = { ...base, suppressed };
    assert.throws(() => applyScanUnknown([bad], snap('S2', [obs(FP_A)])), TypeError);
    assert.throws(() => summarizeUnknown([bad]), TypeError);
  }
  const badConfirmedValues: readonly unknown[] = ['unverified', 'false-positive', 'bogus', '', 42];
  for (const lastConfirmedState of badConfirmedValues) {
    const bad = { ...base, lastConfirmedState };
    assert.throws(() => applyScanUnknown([bad], snap('S2', [obs(FP_A)])), TypeError);
    assert.throws(() => summarizeUnknown([bad]), TypeError);
  }
  for (const lastConfirmedState of [null, 'new', 'continuing', 'fixed', 'recurred']) {
    assert.doesNotThrow(() => summarizeUnknown([{ ...base, lastConfirmedState }]));
  }
});

test('absent suppressed defaults to no mark (null), not a truthy empty object', () => {
  let records = applyScan([], snap('S1', [obs(FP_A)]));
  records = applyScan(records, snap('S2', [obs(FP_A)]));
  const withoutSuppressed: Record<string, unknown> = { ...firstRecord(records) };
  delete withoutSuppressed['suppressed'];
  assert.equal('suppressed' in withoutSuppressed, false);

  const after = applyScanUnknown([withoutSuppressed], snap('S3', [obs(FP_A)]));
  const record = recordOf(after, FP_A);
  assert.equal(record.state, 'continuing');
  assert.equal(record.suppressed, null);

  const unverifiedAbsent = { ...withoutSuppressed, state: 'unverified' };
  const cleared = clearUnknown([unverifiedAbsent], ASSET, FP_A);
  assert.equal(recordOf(cleared, FP_A).state, 'unverified');
  assert.equal(recordOf(cleared, FP_A).suppressed, null);
  assert.equal(summarizeUnknown([withoutSuppressed]).open, 1);
});

test('validateRecords enforces false-positive state/mark invariant', () => {
  const base = firstRecord(applyScan([], snap('S1', [obs(FP_A)])));
  const validMark: FalsePositiveMark = {
    reasonCode: 'other',
    noteRef: 'note-1',
    markedBy: 'operator-1',
    markedAt: '2026-12-13T00:00:00Z',
  };

  // False-positive without a mark is rejected (null and absent both count as no mark).
  const fpNull: FindingLifecycleRecord = { ...base, state: 'false-positive' };
  assert.equal(fpNull.suppressed, null);
  assert.throws(() => summarizeLifecycle([fpNull]), TypeError);
  assert.throws(() => applyScan([fpNull], snap('S2', [obs(FP_A)])), TypeError);
  const fpAbsent: Record<string, unknown> = { ...fpNull };
  delete fpAbsent['suppressed'];
  assert.equal('suppressed' in fpAbsent, false);
  assert.throws(() => summarizeUnknown([fpAbsent]), TypeError);
  assert.throws(() => applyScanUnknown([fpAbsent], snap('S2', [obs(FP_A)])), TypeError);

  // A mark without the false-positive state is rejected for every other state.
  for (const state of ['new', 'continuing', 'fixed', 'recurred', 'unverified']) {
    const bad = { ...base, state, suppressed: validMark };
    assert.throws(() => summarizeUnknown([bad]), TypeError, state);
    assert.throws(() => applyScanUnknown([bad], snap('S2', [obs(FP_A)])), TypeError, state);
  }

  // Concordant pairs stay valid (normal flows unchanged).
  assert.doesNotThrow(() => summarizeLifecycle([base]));
  assert.doesNotThrow(() => summarizeLifecycle([{ ...base, state: 'false-positive', suppressed: validMark }]));
});

test('padded identifiers and mark fields are rejected; extra mark keys are dropped on output', () => {
  const base = firstRecord(applyScan([], snap('S1', [obs(FP_A)])));
  const validMark: FalsePositiveMark = {
    reasonCode: 'other',
    noteRef: 'note-1',
    markedBy: 'operator-1',
    markedAt: '2026-12-13T00:00:00Z',
  };
  const marked = firstRecord(markFalsePositive([base], ASSET, FP_A, validMark));
  assert.equal(marked.state, 'false-positive');

  // Padded record identifiers.
  for (const bad of [
    { ...base, assetId: ' asset-1 ' },
    { ...base, assetId: 'asset-1 ' },
    { ...base, fingerprint: ' fp-a' },
    { ...base, fingerprint: 'fp-a ' },
    { ...base, itemId: ' check:fp-a ' },
  ]) {
    assert.throws(() => summarizeLifecycle([bad]), TypeError);
    assert.throws(() => applyScan([bad], snap('S2', [obs(FP_A)])), TypeError);
  }

  // Padded scan identifiers in the snapshot.
  assert.throws(() => applyScan([base], snap(' S2 ', [obs(FP_A)])), TypeError);
  assert.throws(() => applyScan([base], { assetId: ' asset-1', scanId: 'S2', findings: [obs(FP_A)] }), TypeError);
  assert.throws(() => applyScan([base], snap('S2', [obs(' fp-a')])), TypeError);

  // Padded mark fields (pre-existing record and fresh markFalsePositive call).
  const markFields: readonly (keyof FalsePositiveMark)[] = ['reasonCode', 'noteRef', 'markedBy', 'markedAt'];
  for (const field of markFields) {
    const paddedMark = { ...validMark, [field]: ` ${validMark[field]} ` };
    assert.throws(() => summarizeUnknown([{ ...marked, suppressed: paddedMark }]), TypeError, field);
    assert.throws(() => applyScanUnknown([{ ...marked, suppressed: paddedMark }], snap('S2', [obs(FP_A)])), TypeError, field);
    assert.throws(() => markUnknown([base], ASSET, FP_A, paddedMark), TypeError, field);
  }

  // Padded lookup identifiers.
  assert.throws(() => markFalsePositive([base], ' asset-1 ', FP_A, validMark), TypeError);
  assert.throws(() => markFalsePositive([base], ASSET, 'fp-a ', validMark), TypeError);
  assert.throws(() => clearFalsePositiveMark([marked], ' asset-1', FP_A), TypeError);
  assert.throws(() => clearFalsePositiveMark([marked], ASSET, ' fp-a'), TypeError);

  // Extra keys on a pre-existing mark are dropped by normalize-on-output (freezeRecord).
  const withExtra = { ...marked, suppressed: { ...validMark, extra: 'x' } };
  const after = applyScanUnknown([withExtra], snap('S2', [obs(FP_A)]));
  const record = recordOf(after, FP_A);
  assert.equal(record.state, 'false-positive');
  assert.deepEqual(record.suppressed, validMark);
  assert.equal('extra' in record.suppressed, false);
  assert.equal(Object.isFrozen(record.suppressed), true);
});

test('isEvaluatedInSnapshot rejects padded/empty/non-string direct fingerprint args', () => {
  const snapshot = snap('S1', [obs(FP_A)], { evaluatedFingerprints: [FP_A] });
  // Normal gate semantics unchanged.
  assert.equal(isEvaluatedInSnapshot(FP_A, snapshot), true);
  assert.equal(isEvaluatedInSnapshot(FP_B, snapshot), false);
  // Direct fingerprint arg gets requireId validation (was silent false).
  const badFingerprints: readonly unknown[] = [' fp-a ', 'fp-a ', ' fp-a', '', '   ', 42, null, undefined, {}, []];
  for (const bad of badFingerprints) {
    assert.throws(() => isEvaluatedUnknown(bad, snapshot), TypeError, String(bad));
  }
});

test('unknown jobState vocabulary is rejected (typo partail throws)', () => {
  const records = applyScan([], snap('S1', [obs(FP_A)]));
  assert.throws(() => applyScanUnknown(records, { assetId: ASSET, scanId: 'S2', findings: [], jobState: 'partail' }), TypeError);
  assert.throws(() => isEvaluatedUnknown(FP_A, { assetId: ASSET, scanId: 'S2', findings: [], jobState: 'partail' }), TypeError);
  const allJobStates: readonly ScanJobState[] = ['queued', 'running', 'completed', 'partial', 'failed', 'cancelled'];
  for (const jobState of allJobStates) {
    assert.doesNotThrow(() => applyScan(records, snap('S2', [obs(FP_A)], { jobState })));
  }
});

test('never-confirmed evaluated-absent: fixed without fixedScanId, summary counts consistent, next sighting is new', () => {
  let records = applyScan([], snap('S1', [obs(FP_A, { evaluated: false })]));
  assert.equal(stateOf(records, FP_A), 'unverified');
  assert.equal(recordOf(records, FP_A).lastConfirmedState, null);

  records = applyScan(records, snap('S2', [], { evaluatedFingerprints: [FP_A] }));
  const fixed = recordOf(records, FP_A);
  assert.equal(fixed.state, 'fixed');
  assert.equal(fixed.lastConfirmedState, 'fixed');
  assert.equal(fixed.fixedScanId, null);
  assert.equal(fixed.lastSeenScanId, null);

  const summary = summarizeLifecycle(records);
  assert.equal(summary.total, 1);
  assert.equal(summary.fixed, 1);
  assert.equal(summary.open, 0);
  assert.equal(summary.unverified, 0);
  assert.equal(summary.falsePositive, 0);
  assert.equal(Object.values(summary.byState).reduce((sum, n) => sum + n, 0), summary.total);
  assert.equal(summary.open + summary.fixed + summary.unverified + summary.falsePositive, summary.total);
  assert.deepEqual(summary.unverifiedByCarriedState, {});

  records = applyScan(records, snap('S3', [obs(FP_A)]));
  const back = recordOf(records, FP_A);
  assert.equal(back.state, 'new');
  assert.equal(back.recurrenceCount, 0);
});

test('validateSnapshot rejects invalid coverage shapes (fail-closed TypeError)', () => {
  const records = applyScan([], snap('S1', [obs(FP_A)]));
  const good = { eligible: 2, attempted: 2, evaluated: 2, unknown: 0, excluded: 0, reasons: [] };
  assert.doesNotThrow(() => applyScan(records, snap('S2', [], { coverage: good })));
  assert.doesNotThrow(() => applyScan(records, snap('S2', [])));

  const badCoverages: readonly unknown[] = [
    null,
    'complete',
    42,
    [],
    {},
    { eligible: 2, attempted: 2, evaluated: 2, unknown: 0, excluded: 0 },
    { attempted: 2, evaluated: 2, unknown: 0, excluded: 0, reasons: [] },
    { ...good, eligible: -1 },
    { ...good, evaluated: 1.5 },
    { ...good, unknown: Number.NaN },
    { ...good, attempted: Number.POSITIVE_INFINITY },
    { ...good, eligible: '2' },
    { ...good, reasons: 'none' },
    { ...good, reasons: [42] },
    { ...good, reasons: [''] },
  ];
  for (const coverage of badCoverages) {
    assert.throws(() => applyScanUnknown(records, { assetId: ASSET, scanId: 'S2', findings: [], coverage }), TypeError);
    assert.throws(() => applyScanUnknown([], { assetId: ASSET, scanId: 'S2', findings: [], coverage }), TypeError);
    assert.equal(isCoverageUnknown(coverage), false);
  }
  assert.equal(isCoverageComparable(good), true);
});

test('validateRecords rejects non-finite / negative / non-integer recurrenceCount', () => {
  const base = firstRecord(applyScan([], snap('S1', [obs(FP_A)])));
  assert.equal(base.recurrenceCount, 0);
  const badValues: readonly unknown[] = [
    undefined, null, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY,
    -1, 1.5, '2', true, {}, [],
  ];
  for (const recurrenceCount of badValues) {
    const bad = { ...base, recurrenceCount };
    assert.throws(() => applyScanUnknown([bad], snap('S2', [obs(FP_A)])), TypeError);
    assert.throws(() => summarizeUnknown([bad]), TypeError);
    assert.throws(
      () => markUnknown([bad], ASSET, FP_A, {
        reasonCode: 'other', noteRef: 'n', markedBy: 'op', markedAt: '2026-12-13T00:00:00Z',
      }),
      TypeError,
    );
  }
  const withoutCount: Record<string, unknown> = { ...base };
  delete withoutCount['recurrenceCount'];
  assert.equal('recurrenceCount' in withoutCount, false);
  assert.throws(() => summarizeUnknown([withoutCount]), TypeError);

  for (const recurrenceCount of [0, 1, 7]) {
    assert.doesNotThrow(() => summarizeLifecycle([{ ...base, recurrenceCount }]));
  }

  // Valid counts re-enter and increment normally (no NaN propagation).
  let records = applyScan([{ ...base, recurrenceCount: 2 }], snap('S2', [], { evaluatedFingerprints: [FP_A] }));
  assert.equal(stateOf(records, FP_A), 'fixed');
  assert.equal(recordOf(records, FP_A).recurrenceCount, 2);
  records = applyScan(records, snap('S3', [obs(FP_A)]));
  assert.equal(stateOf(records, FP_A), 'recurred');
  assert.equal(recordOf(records, FP_A).recurrenceCount, 3);
});
