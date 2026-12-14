// Negative type tests (readonly collections):
// readonly arrays, readonly tuples, and readonly record views exported
// from src must reject mutation. The expect-error directive is allowed
// ONLY in this directory (see eslint.config.mjs).
// Every type/value below is a real export of src/*.mts; positive controls
// (no directive) pin the mutable views declared in src as mutable.
import { GRADE_RANK } from '../src/evaluate.mjs';
import type { KevCatalog } from '../src/kev.mjs';
import { LAB_TOOLS } from '../src/modes.mjs';
import { NONPUBLIC_CIDRS, NONPUBLIC_PREFIXES } from '../src/nonpublic.mjs';
import { LOOPBACK_HOSTS } from '../src/policy.mjs';
import type { TlsReferenceProtocols } from '../src/tls-reference.mjs';
import { WEB_STATUS_LABELS, WEB_STATUSES } from '../src/web-score.mjs';
import { CONFIDENCE_KEY_BY_LABEL, SCAN_JOB_STATES } from '../src/web-types.mjs';
import type { ConsentRecord } from '../src/web-consent.mjs';
import type { Component, Finding, Scope } from '../src/web-types.mjs';

// --- readonly string[]: mutators and element assignment are rejected ---
// NONPUBLIC_PREFIXES: readonly string[] (nonpublic.mts)
// @ts-expect-error: NONPUBLIC_PREFIXES is readonly string[]; push is unavailable
NONPUBLIC_PREFIXES.push('10.0.0.0/8');
// @ts-expect-error: NONPUBLIC_PREFIXES is readonly string[]; pop is unavailable
NONPUBLIC_PREFIXES.pop();
// @ts-expect-error: NONPUBLIC_PREFIXES elements cannot be assigned
NONPUBLIC_PREFIXES[0] = '0.0.0.0/8';

// LAB_TOOLS: readonly string[] (modes.mts)
// @ts-expect-error: LAB_TOOLS is readonly string[]; push is unavailable
LAB_TOOLS.push('ffuf');
// @ts-expect-error: LAB_TOOLS is readonly string[]; sort is unavailable
LAB_TOOLS.sort();

// LOOPBACK_HOSTS: readonly string[] (policy.mts)
// @ts-expect-error: LOOPBACK_HOSTS is readonly string[]; pop is unavailable
LOOPBACK_HOSTS.pop();

// WEB_STATUSES: readonly WebCheckStatus[] (web-score.mts)
// @ts-expect-error: WEB_STATUSES is readonly; push is unavailable even for a valid status
WEB_STATUSES.push('observed');

// --- readonly tuples: elements cannot be assigned ---
// NONPUBLIC_CIDRS: readonly (readonly [string, number])[] (nonpublic.mts)
declare const cidrEntry: (typeof NONPUBLIC_CIDRS)[number];
// @ts-expect-error: cidrEntry is a readonly tuple; element 0 cannot be assigned
cidrEntry[0] = '10.0.0.0';
// @ts-expect-error: cidrEntry is a readonly tuple; element 1 cannot be assigned
cidrEntry[1] = 24;
// @ts-expect-error: NONPUBLIC_CIDRS itself is a readonly array; push is unavailable
NONPUBLIC_CIDRS.push(['10.0.0.0', 8]);

// SCAN_JOB_STATES: as const tuple (web-types.mts), i.e. readonly ['queued', ...]
// @ts-expect-error: SCAN_JOB_STATES is a readonly tuple; index assignment is rejected
SCAN_JOB_STATES[0] = 'running';
// @ts-expect-error: SCAN_JOB_STATES is a readonly tuple; push is unavailable
SCAN_JOB_STATES.push('running');

// --- readonly arrays nested in exported interfaces ---
declare const consentRecord: ConsentRecord;
// @ts-expect-error: ConsentRecord.allowedDiagnosisKinds is readonly DiagnosisKind[]; pop is unavailable
consentRecord.allowedDiagnosisKinds.pop();
// @ts-expect-error: ConsentRecord.allowedDiagnosisKinds elements cannot be assigned
consentRecord.allowedDiagnosisKinds[0] = 'active-check';

declare const scope: Scope;
// @ts-expect-error: Scope.allowedOrigins is readonly string[]; push is unavailable
scope.allowedOrigins.push('https://example.test');
// @ts-expect-error: Scope fields are readonly
scope.mode = 'simple';

declare const component: Component;
// @ts-expect-error: Component.evidenceIds is readonly string[]; push is unavailable
component.evidenceIds.push('evidence-1');

// Finding (web-types.mts) declares sources readonly but cve mutable.
// The mutable case is the positive control at the end of this block.
declare const finding: Finding;
// @ts-expect-error: Finding.sources is readonly string[]; push is unavailable
finding.sources.push('nuclei');

// --- readonly record views: exported Readonly<Record<...>> values ---
// GRADE_RANK: Readonly<Record<Grade, number>> (evaluate.mts)
// @ts-expect-error: GRADE_RANK is a Readonly record view; property assignment is rejected
GRADE_RANK.S = 5;

// WEB_STATUS_LABELS: Readonly<Record<WebCheckStatus, string>> (web-score.mts)
// @ts-expect-error: WEB_STATUS_LABELS is a Readonly record view; property assignment is rejected
WEB_STATUS_LABELS.observed = 'observed';

// CONFIDENCE_KEY_BY_LABEL: Readonly<Record<string, ConfidenceKey>> (web-types.mts)
// @ts-expect-error: CONFIDENCE_KEY_BY_LABEL is a Readonly record view; index assignment is rejected
CONFIDENCE_KEY_BY_LABEL['確認済み'] = 'estimated';

// TlsReferenceProtocols: Readonly<Record<TlsProtocolId, TlsProtocolState>> (tls-reference.mts)
declare const tlsProtocols: TlsReferenceProtocols;
// @ts-expect-error: TlsReferenceProtocols is a Readonly record view; property assignment is rejected
tlsProtocols.TLS1_2 = 'offered';

// --- KevCatalog (kev.mts): the ids property is readonly, the Set is not ---
// KevCatalog declares `readonly ids: Set<string>`, a mutable Set behind a
// readonly property. Reassignment must error; .add correctly compiles
// (positive control below), so no .add negative case exists for this type.
declare const kevCatalog: KevCatalog;
// @ts-expect-error: KevCatalog.ids is a readonly property; reassignment is rejected
kevCatalog.ids = new Set<string>();

// Absence note (ReadonlyMap/ReadonlySet): src uses ReadonlyMap/ReadonlySet
// only in module-private types (e.g. web-report.mts PdfEmbeddedFont.widths,
// web-signals.mts MarkupAnalysis.markers, web-cms-bridge.mts helper params).
// No exported type or value carries ReadonlyMap/ReadonlySet, so a literal
// .set/.add negative test cannot be written against a real exported type
// without inventing one. The Readonly<Record<...>> cases above cover the
// readonly-view mutation rejection that src actually exports.

// --- positive controls: declared-mutable views stay mutable ---
finding.cve.push('CVE-2026-0001');
kevCatalog.ids.add('CVE-2026-0001');
const firstPrefix: string | undefined = NONPUBLIC_PREFIXES[0];
const firstState: (typeof SCAN_JOB_STATES)[number] = 'queued';

void firstPrefix;
void firstState;
