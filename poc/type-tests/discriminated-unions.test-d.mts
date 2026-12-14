// Negative type tests (discriminated unions + closest-to-branded cases):
// variant-specific properties require narrowing, wrong discriminant
// literals are rejected, and closed domain unions reject values from
// sibling unions. The expect-error directive is allowed ONLY in this
// directory (see eslint.config.mjs). All types are real exports of
// src/*.mts; narrowed positive controls carry no directive.
import type { ClassifyVersionResult } from '../src/web-advisories.mjs';
import type { ConsentCheckResult, ConsentRecord, ConsentStatus } from '../src/web-consent.mjs';
import type { Grade, GradeLabel } from '../src/evaluate.mjs';
import type { OwnTarget, PolicyMode } from '../src/policy.mjs';
import type { FeodoDatasetDescription } from '../src/web-reputation.mjs';
import type {
  Asset,
  AuditMode,
  CompletedScanJob,
  FailedScanJob,
  FindingSeverity,
  QueuedScanJob,
  ScanJob,
  ScanJobState,
  WebFindingSeverity,
} from '../src/web-types.mjs';

// --- variant-specific property access without narrowing must error ---
declare const consentResult: ConsentCheckResult;
// @ts-expect-error: ConsentCheckResult.host exists only on the ok:true variant; narrowing required
const consentHost: string = consentResult.host;

declare const versionResult: ClassifyVersionResult;
// @ts-expect-error: ClassifyVersionResult.version exists only on ClassifiedVersion; narrowing required
const versionText: string = versionResult.version;
// @ts-expect-error: ClassifyVersionResult.base exists only on ClassifiedVersion; narrowing required
const versionBase: string = versionResult.base;

declare const scanJob: ScanJob;
// @ts-expect-error: ScanJob.errorCode is string on FailedScanJob but null elsewhere; narrowing required
const scanError: string = scanJob.errorCode;
// @ts-expect-error: ScanJob.startedAt is null on QueuedScanJob; narrowing required
const scanStarted: string = scanJob.startedAt;

declare const feodoDescription: FeodoDatasetDescription;
// @ts-expect-error: FeodoDatasetDescription.evidence is undefined on the fresh variant; narrowing required
const feodoEvidence: string = feodoDescription.evidence;

// --- wrong-literal discriminant / wrong variant shape must error ---
// @ts-expect-error: QueuedScanJob.state must be the literal 'queued'
const badQueued: QueuedScanJob = { id: 'job-1', scopeId: 'scope-1', state: 'running', startedAt: null, endedAt: null, errorCode: null };
// @ts-expect-error: FailedScanJob.errorCode must be string, not null
const badFailed: FailedScanJob = { id: 'job-1', scopeId: 'scope-1', state: 'failed', startedAt: null, endedAt: null, errorCode: null };
// @ts-expect-error: CompletedScanJob.endedAt must be string, not null
const badCompleted: CompletedScanJob = { id: 'job-1', scopeId: 'scope-1', state: 'completed', startedAt: '2026-12-14T00:00:00Z', endedAt: null, errorCode: null };
// @ts-expect-error: ConsentCheckResult with ok:true requires reason 'valid'
const badConsent: ConsentCheckResult = { ok: true, reason: 'expired', host: 'example.test' };
// @ts-expect-error: InvalidVersion has no version property; kind 'invalid' admits no extra fields
const badVersion: ClassifyVersionResult = { kind: 'invalid', version: '1.2.3', base: '1.2.3' };
// @ts-expect-error: OwnTarget.kind must be the literal 'own'
const badTarget: OwnTarget = { kind: 'refused', host: 'example.test', protocol: 'https:', port: '443', reason: 'refused' };

// --- closest real equivalent to branded ids ---
// Absence note: src declares no branded/opaque id types (no `& { __brand }`
// or unique-symbol brands in src/*.mts). Id fields are plain string
// (Asset.id, ConsentRecord.id, WebFinding.itemId, Finding.id), proven by
// the positive control at the end of this block. The closed-union cases
// below are the nearest real interconversion traps exported from src.
declare const webFindingSeverity: WebFindingSeverity;
// @ts-expect-error: WebFindingSeverity ('Critical') is not FindingSeverity (lowercase 'critical')
const findingSeverity: FindingSeverity = webFindingSeverity;

declare const gradeLabel: GradeLabel;
// @ts-expect-error: GradeLabel includes non-grade labels ('未確認' etc.); not assignable to Grade
const gradeOnly: Grade = gradeLabel;

declare const policyMode: PolicyMode;
// @ts-expect-error: PolicyMode 'tls'/'detail' are not AuditMode values ('detailed' is)
const auditMode: AuditMode = policyMode;

declare const arbitraryText: string;
// @ts-expect-error: ScanJobState is a closed union derived from SCAN_JOB_STATES
const scanJobState: ScanJobState = arbitraryText;
// @ts-expect-error: ConsentStatus is a closed union derived from CONSENT_STATUSES
const consentStatus: ConsentStatus = arbitraryText;

// --- exactOptionalPropertyTypes: absent today, documented not faked ---
// tsconfig.json (and the type-tests tsconfig extending it) does not set
// exactOptionalPropertyTypes, so `prop?: T` accepts an explicit undefined
// (e.g. ConsentRecord.revokedAt?: string, web-consent.mts). An
// expect-error case here would be an unused directive and fail tsc.
// When the flag is enabled, add revokedAt: undefined cases against
// ConsentRecord here. The assignment below pins current behavior.
declare const consentRecord: ConsentRecord;
const revokedAtUndefined: ConsentRecord = { ...consentRecord, revokedAt: undefined };

// --- positive controls: narrowing and plain-string ids compile ---
if (consentResult.ok) {
  const narrowedHost: string = consentResult.host;
  void narrowedHost;
}
if (scanJob.state === 'failed') {
  const narrowedError: string = scanJob.errorCode;
  void narrowedError;
}
if (versionResult.kind !== 'invalid') {
  const narrowedVersion: string = versionResult.version;
  void narrowedVersion;
}
declare const asset: Asset;
const plainAssetId: string = asset.id;

void consentHost;
void versionText;
void versionBase;
void scanError;
void scanStarted;
void feodoEvidence;
void badQueued;
void badFailed;
void badCompleted;
void badConsent;
void badVersion;
void badTarget;
void findingSeverity;
void gradeOnly;
void auditMode;
void scanJobState;
void consentStatus;
void revokedAtUndefined;
void plainAssetId;
