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
import { isRecord, parseCoverage, SCAN_JOB_STATES } from './web-types.mjs';
export const FINDING_LIFECYCLE_STATES = [
    'new',
    'continuing',
    'fixed',
    'recurred',
    'unverified',
    'false-positive',
];
const STATE_SET = new Set(FINDING_LIFECYCLE_STATES);
const CONFIRMED_SET = new Set(['new', 'continuing', 'fixed', 'recurred']);
const JOB_STATE_SET = new Set(SCAN_JOB_STATES);
const NO_OP_JOB_STATES = new Set(['queued', 'running', 'failed', 'cancelled']);
const PRESENT_CLASS = new Set(['new', 'continuing', 'recurred']);
function fail(reason) {
    throw new TypeError(`web-finding-lifecycle: ${reason}`);
}
function requireId(value, label) {
    if (typeof value !== 'string' || value.trim() === '')
        fail(`${label} must be a non-empty string`);
    if (value.trim() !== value)
        fail(`${label} must not have leading or trailing whitespace`);
    return value;
}
/** Render an untrusted value for an error message without default object stringification. */
function describeUnknown(value) {
    if (typeof value === 'string')
        return value;
    if (value === null)
        return 'null';
    if (value === undefined)
        return 'undefined';
    if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
        return String(value);
    }
    return typeof value;
}
function freezeRecord(record) {
    return Object.freeze({
        ...record,
        // Absent (undefined) defaults to no mark / no confirmed state, never a
        // truthy empty object from spreading a missing suppressed value.
        lastConfirmedState: record.lastConfirmedState ?? null,
        suppressed: record.suppressed == null ? null : requireMark(record.suppressed),
    });
}
function compareRecords(a, b) {
    if (a.assetId !== b.assetId)
        return a.assetId < b.assetId ? -1 : 1;
    if (a.fingerprint !== b.fingerprint)
        return a.fingerprint < b.fingerprint ? -1 : 1;
    return 0;
}
function validateRecords(records) {
    // Check the array shape on an `unknown` alias: Array.isArray on the typed
    // parameter would narrow the iteration to `any[]` elements.
    const rawRecords = records;
    if (!Array.isArray(rawRecords))
        fail('lifecycle records must be an array');
    const seen = new Set();
    for (const rawRecord of rawRecords) {
        if (!isRecord(rawRecord))
            fail('lifecycle record must be an object');
        const assetId = requireId(rawRecord['assetId'], 'record.assetId');
        const fingerprint = requireId(rawRecord['fingerprint'], 'record.fingerprint');
        requireId(rawRecord['itemId'], 'record.itemId');
        const state = rawRecord['state'];
        if (typeof state !== 'string' || !STATE_SET.has(state)) {
            fail(`record.state is unsupported: ${describeUnknown(state)}`);
        }
        const confirmed = rawRecord['lastConfirmedState'];
        if (confirmed !== null &&
            confirmed !== undefined &&
            (typeof confirmed !== 'string' || !CONFIRMED_SET.has(confirmed))) {
            fail(`record.lastConfirmedState is unsupported: ${describeUnknown(confirmed)}`);
        }
        const suppressedValue = rawRecord['suppressed'];
        // A present mark must be a complete FalsePositiveMark record. Truthy
        // non-records and partial marks (including {}) are rejected, not
        // treated as suppression; absent/null defaults to no mark here.
        const normalizedMark = suppressedValue !== null && suppressedValue !== undefined ? requireMark(suppressedValue) : null;
        if ((state === 'false-positive') !== (normalizedMark !== null)) {
            fail(`record.state/suppressed mismatch for fingerprint ${fingerprint}: ` +
                `state '${state}' ${state === 'false-positive' ? 'requires' : 'must not have'} a false-positive mark`);
        }
        const recurrenceCount = rawRecord['recurrenceCount'];
        if (typeof recurrenceCount !== 'number' ||
            !Number.isInteger(recurrenceCount) ||
            recurrenceCount < 0) {
            fail(`record.recurrenceCount must be a finite non-negative integer: ${describeUnknown(recurrenceCount)}`);
        }
        const key = `${assetId}\0${fingerprint}`;
        if (seen.has(key))
            fail(`duplicate lifecycle record for fingerprint ${fingerprint}`);
        seen.add(key);
    }
}
function validateSnapshot(snapshot) {
    requireId(snapshot.assetId, 'snapshot.assetId');
    requireId(snapshot.scanId, 'snapshot.scanId');
    if (snapshot.jobState !== undefined && !JOB_STATE_SET.has(snapshot.jobState)) {
        fail(`snapshot.jobState is unsupported: ${describeUnknown(snapshot.jobState)}`);
    }
    // Same `unknown` alias as validateRecords: keep findings elements untyped
    // until each is narrowed, instead of iterating an `any[]` narrowing.
    const rawFindings = snapshot.findings;
    if (!Array.isArray(rawFindings))
        fail('snapshot.findings must be an array');
    const seen = new Set();
    for (const rawObservation of rawFindings) {
        if (!isRecord(rawObservation))
            fail('snapshot observation must be an object');
        const fingerprint = requireId(rawObservation['fingerprint'], 'observation.fingerprint');
        requireId(rawObservation['itemId'], 'observation.itemId');
        if (seen.has(fingerprint))
            fail(`duplicate observation fingerprint ${fingerprint}`);
        seen.add(fingerprint);
    }
    for (const label of ['evaluatedFingerprints', 'unevaluatedFingerprints']) {
        const list = snapshot[label];
        if (list === undefined)
            continue;
        if (!Array.isArray(list))
            fail(`snapshot.${label} must be an array`);
        for (const fingerprint of list)
            requireId(fingerprint, `snapshot.${label} entry`);
    }
    if (snapshot.evaluatedFingerprints !== undefined && snapshot.unevaluatedFingerprints !== undefined) {
        const unevaluated = new Set(snapshot.unevaluatedFingerprints);
        for (const fingerprint of snapshot.evaluatedFingerprints) {
            if (unevaluated.has(fingerprint))
                fail(`fingerprint ${fingerprint} is both evaluated and unevaluated`);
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
export function isCoverageComparable(coverage) {
    if (coverage === null || coverage === undefined)
        return false;
    // Garbage shapes are never comparable (fail-closed to unverified).
    if (parseCoverage(coverage) === null)
        return false;
    // Vacuous coverage (nothing eligible / evaluated) proves no check ran.
    return (coverage.eligible > 0 &&
        coverage.evaluated > 0 &&
        coverage.unknown === 0 &&
        coverage.evaluated >= coverage.eligible);
}
/** Whether this scan evaluated the fingerprint's check (coverage gate input). */
export function isEvaluatedInSnapshot(fingerprint, snapshot) {
    requireId(fingerprint, 'fingerprint');
    if (snapshot.jobState !== undefined && !JOB_STATE_SET.has(snapshot.jobState)) {
        fail(`snapshot.jobState is unsupported: ${describeUnknown(snapshot.jobState)}`);
    }
    if (snapshot.unevaluatedFingerprints?.includes(fingerprint) ?? false)
        return false;
    const observation = snapshot.findings.find((entry) => entry.fingerprint === fingerprint);
    if (observation !== undefined && observation.evaluated === false)
        return false;
    if (snapshot.evaluatedFingerprints !== undefined) {
        return snapshot.evaluatedFingerprints.includes(fingerprint);
    }
    if (observation !== undefined)
        return true;
    if (snapshot.jobState === 'partial')
        return false;
    return isCoverageComparable(snapshot.coverage);
}
function nextConfirmed(prior, fixedScanId, present, scanId) {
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
function snapshotDelta(prior, observation) {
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
export function applyScan(records, snapshot) {
    validateRecords(records);
    validateSnapshot(snapshot);
    const sortedInput = [...records].sort(compareRecords).map(freezeRecord);
    if (snapshot.jobState !== undefined && NO_OP_JOB_STATES.has(snapshot.jobState)) {
        return Object.freeze(sortedInput);
    }
    const scanId = snapshot.scanId;
    const byFingerprint = new Map();
    for (const observation of snapshot.findings)
        byFingerprint.set(observation.fingerprint, observation);
    const output = [];
    const handled = new Set();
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
        if (handled.has(observation.fingerprint))
            continue;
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
    return Object.freeze(output);
}
function requireMark(mark) {
    if (!isRecord(mark))
        fail('false-positive mark must be an object');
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
export function markFalsePositive(records, assetId, fingerprint, mark) {
    validateRecords(records);
    requireId(assetId, 'assetId');
    requireId(fingerprint, 'fingerprint');
    const frozenMark = requireMark(mark);
    if (!records.some((record) => record.assetId === assetId && record.fingerprint === fingerprint)) {
        fail(`unknown fingerprint ${fingerprint} for asset ${assetId}`);
    }
    const output = records.map((record) => record.assetId === assetId && record.fingerprint === fingerprint
        ? freezeRecord({ ...record, state: 'false-positive', suppressed: frozenMark })
        : freezeRecord(record));
    output.sort(compareRecords);
    return Object.freeze(output);
}
/**
 * Clear the overlay. The scan-derived confirmed state is restored now and
 * recomputed at the next evaluated scan (§3.7); history is never rewritten.
 */
export function clearFalsePositiveMark(records, assetId, fingerprint) {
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
    return Object.freeze(output);
}
/** §4.5 counting: unverified never decrements open counts. */
export function summarizeLifecycle(records) {
    validateRecords(records);
    const byState = {
        new: 0,
        continuing: 0,
        fixed: 0,
        recurred: 0,
        unverified: 0,
        'false-positive': 0,
    };
    const unverifiedByCarriedState = {};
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
