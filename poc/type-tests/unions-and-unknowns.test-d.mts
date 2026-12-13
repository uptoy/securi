// Negative/positive type tests ラウンド2 (spec 08集約軸):
// domain unions, discriminated narrowing, readonly boundaries, unknown inputs.
// The expect-error directive is allowed ONLY in this directory.
// Imports are type-only plus pure validators so this file has no runtime cost
// beyond type-checking; functions are referenced, never invoked with bad data.
import type { DiagnosisKind, OwnershipVerificationMethod } from '../src/web-consent.mjs';
import { isPublicIPv4 } from '../src/nonpublic.mjs';
import type { WebCheckStatus } from '../src/web-types.mjs';
import { normalizeWebStatus } from '../src/web-score.mjs';

// --- closed domain unions reject arbitrary strings ---
declare const arbitraryString: string;
// @ts-expect-error: DiagnosisKind is a closed union from DIAGNOSIS_KINDS
const badKind: DiagnosisKind = arbitraryString;
// @ts-expect-error: OwnershipVerificationMethod is a closed union
const badMethod: OwnershipVerificationMethod = arbitraryString;
// @ts-expect-error: WebCheckStatus is a closed union
const badStatus: WebCheckStatus = arbitraryString;
const goodKind: DiagnosisKind = 'passive-check';
const goodStatus: WebCheckStatus = normalizeWebStatus(arbitraryString);

// --- unknown inputs stay unknown until narrowed ---
declare const unknownInput: unknown;
// @ts-expect-error: unknown cannot be assigned to string without narrowing
const unNarrowed: string = unknownInput;
const narrowed: string = typeof unknownInput === 'string' ? unknownInput : 'fallback';

// --- readonly boundaries: ConsentRecord arrays are readonly views ---
import type { ConsentRecord } from '../src/web-consent.mts';
declare const record: ConsentRecord;
// @ts-expect-error: allowedDiagnosisKinds is readonly; push is not available
record.allowedDiagnosisKinds.push('passive-check');
// @ts-expect-error: record fields are readonly
record.id = 'other-id';

void badKind;
void badMethod;
void badStatus;
void goodKind;
void goodStatus;
void unNarrowed;
void narrowed;
void isPublicIPv4;
