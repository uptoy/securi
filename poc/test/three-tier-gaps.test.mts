// Three-tier audit gap slices (G2/G7/G8/G10/G11/G12) — safe, default-off scope.
//
// Run: SECURI_OWN_HOST=example.test node --test test/three-tier-gaps.test.mjs
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';
import type { AuditRequestLike, AuditResponseLike, AuditRouteHandler } from '../src/web-audit-routes.mjs';
import { labFindingsToChecks } from '../src/web-active-findings.mjs';
import {
  DIAGNOSIS_KINDS, checkConsentForDiagnosis, createConsentRecord,
} from '../src/web-consent.mjs';
import type { DiagnosisKind } from '../src/web-consent.mjs';
import { createRecordConsentCheck, normalizeConsentCheckResult } from '../src/web-consent-watch.mjs';
import { MODE_COMPARISON_NOTE, MODE_COMPARISON_ROWS } from '../src/web-mode-comparison.mjs';
import { toTlsCheck } from '../src/web-tls-checks.mjs';

const ORIGIN = 'https://portfolio.example';
const NOW = Date.parse('2026-03-01T12:00:00.000Z');

/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined<T>(value: T | undefined, label: string): T {
  if (value === undefined) assert.fail(`${label} must be defined`);
  return value;
}

/** テスト用レスポンス。書込みヘッダと本文を保持する。 */
class MockResponse implements AuditResponseLike {
  status: number | null = null;
  headers: Readonly<Record<string, string>> | null = null;
  body: string | null = null;
  readonly sentHeaders: Record<string, string> = {};
  writeHead(status: number, headers?: Readonly<Record<string, string>>): void {
    this.status = status;
    this.headers = headers ?? null;
  }
  setHeader(name: string, value: string): void { this.sentHeaders[name] = value; }
  end(body?: string | Uint8Array): void {
    this.body = body === undefined ? '' : typeof body === 'string' ? body : Buffer.from(body).toString('utf8');
  }
}

function mockResponse(): MockResponse {
  return new MockResponse();
}

async function postDiagnosis(handler: AuditRouteHandler, fields: Readonly<Record<string, string>>): Promise<MockResponse> {
  const form = new URLSearchParams(fields);
  const request: AuditRequestLike = {
    url: '/diagnosis',
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: ORIGIN },
    headersDistinct: {
      'content-type': ['application/x-www-form-urlencoded'],
      origin: [ORIGIN],
    },
    async *[Symbol.asyncIterator](): AsyncGenerator<Uint8Array> { await Promise.resolve(); yield Buffer.from(form.toString()); },
  };
  const response = mockResponse();
  await handler(request, response, 'owner');
  return response;
}

// G12: active/lab 系の mode 値はルートで拒否され、監査コアへ到達しない。
// honkaku は承認済みの受動最大化方式として受理する（2026-12-14 条件付き承認）。
test('G12: active/lab mode values are rejected at POST; honkaku is admitted as passive tier', async () => {
  const calls: { target: string; options: unknown }[] = [];
  const audit = (target: string, options: unknown): Promise<unknown> => {
    calls.push({ target, options });
    return Promise.resolve({ target, observedAt: '2026-12-13T00:00:00Z', httpStatus: 200, checks: [] });
  };
  const handler = createAuditRoutes({ origin: ORIGIN, allowedHosts: [getOwnHost()], audit });
  for (const mode of ['本格', 'active', 'full', 'lab', 'detail', 'intensive']) {
    const response = await postDiagnosis(handler, { url: getOwnTarget(), mode });
    assert.equal(response.status, 400, `mode=${mode} must be rejected`);
  }
  assert.equal(calls.length, 0, 'audit core must never be called for rejected modes');
  const honkaku = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'honkaku' });
  assert.equal(honkaku.status, 303, 'mode=honkaku must be admitted as the passive tier');
  const locationHeader: string | undefined = honkaku.headers?.['Location'];
  if (locationHeader === undefined) assert.fail('Location header must be present');
  assert.ok(locationHeader.startsWith('/results/'));
});

function consentRecord(allowedDiagnosisKinds: readonly DiagnosisKind[]) {
  return createConsentRecord({
    id: 'consent-gaps-001',
    targetHosts: [{ host: 'example.com', includeSubdomains: false }],
    excludedHosts: [],
    consentedAt: '2026-01-01T00:00:00.000Z',
    expiresAt: '2026-07-01T00:00:00.000Z',
    consenterKind: 'site-owner',
    consenterId: 'owner-1',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds,
  });
}

// G2: 'active-check' は語彙として検証可能だが、許可されていない記録では拒否される。
test('G2: active-check kind exists in vocabulary and is denied when not granted', () => {
  assert.ok(DIAGNOSIS_KINDS.includes('active-check'));
  const passiveOnly = consentRecord(['passive-check']);
  assert.deepEqual(
    checkConsentForDiagnosis(passiveOnly, 'example.com', 'active-check', NOW),
    { ok: false, reason: 'diagnosis-kind-not-allowed' },
  );
  const granted = consentRecord(['passive-check', 'active-check']);
  assert.equal(checkConsentForDiagnosis(granted, 'example.com', 'active-check', NOW).ok, true);
});

// G2: Web 経路の watch は passive-check を要求する (web-audit.mjs が渡す種別)。
test('G2: consent watch check denies a record without passive-check', async () => {
  const headerOnly = consentRecord(['header-check']);
  const denied = createRecordConsentCheck({
    record: headerOnly, host: 'example.com', diagnosisKind: 'passive-check',
  });
  assert.deepEqual(await denied({ nowMs: NOW, attempt: 0, host: 'example.com' }), { ok: false, reason: 'diagnosis-kind-not-allowed' });

  const allowed = createRecordConsentCheck({
    record: consentRecord(['passive-check']), host: 'example.com', diagnosisKind: 'passive-check',
  });
  assert.equal(normalizeConsentCheckResult(await allowed({ nowMs: NOW, attempt: 0, host: 'example.com' })).ok, true);
});

// G7/G9: 既定で無効な詳細項目を○で主張しない。注記は未確認表示を明示する。
test('G7: gated detailed cells are conditional, not unconditional marks', () => {
  const byLabel = new Map(MODE_COMPARISON_ROWS.map(([label, , detailed]) => [label, detailed]));
  assert.equal(byLabel.get('暗号スイート検査'), '選択された暗号のみ');
  assert.equal(byLabel.get('OCSP・CRL失効確認'), '有効な証拠がある場合');
  assert.equal(byLabel.get('Playwright隔離再生'), '条件に合う場合のみ');
  assert.match(MODE_COMPARISON_NOTE, /確認できない項目は未確認と表示します/);
});

// G11: Web の推奨文は testssl.sh の再実行を主張しない (Web 詳細は in-process 確認)。
test('G11: TLS recommendation copy does not claim a testssl.sh re-run', async () => {
  const source = await readFile(new URL('../src/web-tls-checks.mjs', import.meta.url), 'utf8');
  assert.ok(!source.includes('詳細診断（testssl.sh）を再実行'));
  assert.ok(source.includes('TLS の詳細確認を再実行'));
});

// G8: CMS 橋・検出器は隔離 (NOT-WIRED) であり、本番経路から import されない。
test('G8: orphan CMS modules are quarantined and unreachable from production paths', async () => {
  for (const name of ['web-cms-bridge.mjs', 'web-cms-detect.mjs', 'web-wp-detect.mjs']) {
    const source = await readFile(new URL(`../src/${name}`, import.meta.url), 'utf8');
    assert.ok(source.includes('NOT-WIRED'), `${name} must carry the quarantine header`);
  }
  for (const name of ['web-audit.mjs', 'web-signals.mjs', 'web-audit-routes.mjs']) {
    const source = await readFile(new URL(`../src/${name}`, import.meta.url), 'utf8');
    assert.doesNotMatch(source, /from\s+['"][^'"]*web-(cms|wp-detect)/, `${name} must not import orphan CMS modules`);
  }
});

// G10: Lab 所見 → checks 変換。scoreable:false / 伏字化 / 重複排除 / fail-closed。
test('G10: lab findings map to non-scoreable checks with redaction and dedup', () => {
  const existing = [{ id: 'hsts', category: 'web', title: 'HSTS' }];
  const { checks, duplicates } = labFindingsToChecks([
    { id: 'f1', tool: 'nuclei', category: 'xss', title: 'Reflected XSS', severity: 'high', evidence: 'token=abc123secret', remediation: 'Escape output' },
    { id: 'f2', tool: 'zap', category: 'web', title: 'hsts', severity: 'info', evidence: 'dup' },
    { id: 'f3', tool: 'nuclei', category: 'xss', title: 'Reflected XSS', severity: 'low', evidence: 'dup2', dedupe_key: 'f1' },
  ], existing);
  assert.equal(checks.length, 1);
  const first = requireDefined(checks[0], 'first lab check');
  assert.equal(first.id, 'lab:nuclei:f1');
  assert.equal(first.status, 'review');
  assert.equal(first.scoreable, false);
  assert.ok(!first.evidence.includes('abc123secret'));
  assert.deepEqual(duplicates, ['f2', 'f3']);

  const info = labFindingsToChecks([{ id: 'f9', tool: 'zap', title: 'Info finding', severity: 'info' }]);
  assert.equal(requireDefined(info.checks[0], 'info lab check').status, 'unconfirmed');

  assert.throws(() => labFindingsToChecks('nope'), TypeError);
  assert.throws(() => labFindingsToChecks([{ id: 'fx' }]), TypeError);
});

// W6-14 (probe-C regressions): dedup key includes tool source. Cross-tool
// same-id findings are both retained; only same tool + id + evidence merges.
test('W6-14: cross-tool same-id findings are both retained', () => {
  const { checks, duplicates } = labFindingsToChecks([
    { id: 'x1', tool: 'nuclei', category: 'xss', title: 'Alpha XSS', severity: 'high', evidence: 'ev-a' },
    { id: 'x1', tool: 'zap', category: 'csrf', title: 'Beta CSRF', severity: 'high', evidence: 'ev-b' },
  ]);
  assert.deepEqual(checks.map((c) => c.id), ['lab:nuclei:x1', 'lab:zap:x1']);
  assert.deepEqual(duplicates, []);
});

test('W6-14: same tool and id merge only when evidence also matches', () => {
  const merged = labFindingsToChecks([
    { id: 'z1', tool: 'nuclei', category: 'xss', title: 'Epsilon One', severity: 'high', evidence: 'same-ev' },
    { id: 'z1', tool: 'nuclei', category: 'sqli', title: 'Zeta Two', severity: 'high', evidence: 'same-ev' },
  ]);
  assert.equal(merged.checks.length, 1);
  assert.deepEqual(merged.duplicates, ['z1']);

  const distinct = labFindingsToChecks([
    { id: 'y1', tool: 'nuclei', category: 'xss', title: 'Gamma One', severity: 'high', evidence: 'ev-1' },
    { id: 'y1', tool: 'nuclei', category: 'sqli', title: 'Delta Two', severity: 'high', evidence: 'ev-2' },
  ]);
  assert.equal(distinct.checks.length, 2);
  assert.deepEqual(distinct.duplicates, []);
});

// W6-14: same-batch (category, title) duplicates are suppressed.
test('W6-14: same-batch category and title duplicates are suppressed', () => {
  const { checks, duplicates } = labFindingsToChecks([
    { id: 'b1', tool: 'nuclei', category: 'xss', title: 'Same Title', severity: 'high', evidence: 'e1' },
    { id: 'b2', tool: 'zap', category: 'XSS', title: 'same title', severity: 'low', evidence: 'e2' },
  ]);
  assert.deepEqual(checks.map((c) => c.id), ['lab:nuclei:b1']);
  assert.deepEqual(duplicates, ['b2']);
});

// W6-14: existing-pair dedup matches category case-insensitively.
test('W6-14: existing-pair dedup ignores category case', () => {
  const { checks, duplicates } = labFindingsToChecks(
    [{ id: 'e9', tool: 'zap', category: 'web', title: 'HSTS', severity: 'low', evidence: 'e' }],
    [{ id: 'h1', category: 'Web', title: 'hsts' }],
  );
  assert.equal(checks.length, 0);
  assert.deepEqual(duplicates, ['e9']);
});

// W6-14: secrets are redacted in title and recommendation as well as evidence.
test('W6-14: title and recommendation secrets are redacted', () => {
  const { checks } = labFindingsToChecks([{
    id: 's1', tool: 'nuclei', category: 'xss',
    title: 'token=supersecretvalue found', severity: 'high',
    evidence: 'api_key=supersecretvalue',
    remediation: 'password=hunter2secret rotate it',
  }]);
  assert.equal(checks.length, 1);
  const redacted = requireDefined(checks[0], 'redacted lab check');
  assert.ok(!redacted.title.includes('supersecretvalue'));
  assert.ok(redacted.title.includes('[REDACTED]'));
  assert.ok(!redacted.recommendation.includes('hunter2secret'));
  assert.ok(redacted.recommendation.includes('[REDACTED]'));
  assert.ok(!redacted.evidence.includes('supersecretvalue'));
});

// W6-14: evidence excerpt is capped at 512 chars with a truncation marker.
test('W6-14: evidence is capped at 512 chars with a truncation marker', () => {
  const { checks } = labFindingsToChecks([
    { id: 'L1', tool: 'nuclei', category: 'xss', title: 'Long evidence', severity: 'high', evidence: 'A'.repeat(600) },
  ]);
  const capped = requireDefined(checks[0], 'capped-evidence lab check');
  assert.ok(capped.evidence.length <= 512);
  assert.ok(capped.evidence.endsWith('…[truncated]'));

  const short = labFindingsToChecks([
    { id: 'L2', tool: 'nuclei', category: 'xss', title: 'Short evidence', severity: 'high', evidence: 'brief' },
  ]);
  assert.ok(!requireDefined(short.checks[0], 'short-evidence lab check').evidence.includes('[truncated]'));
});

// W6-14: unknown severity is not silently downgraded. It maps to info with
// the original string preserved in rawSeverity and confidence low.
test('W6-14: unknown severity keeps rawSeverity and low confidence', () => {
  const { checks } = labFindingsToChecks([
    { id: 'u1', tool: 'nuclei', category: 'xss', title: 'Mystery sev', severity: 'severe', evidence: 'e' },
  ]);
  const unknownSeverity = requireDefined(checks[0], 'unknown-severity lab check');
  assert.equal(unknownSeverity.severity, 'info');
  assert.equal(unknownSeverity.status, 'unconfirmed');
  assert.equal(unknownSeverity.rawSeverity, 'severe');
  assert.equal(unknownSeverity.confidence, 'low');

  const known = labFindingsToChecks([
    { id: 'k1', tool: 'nuclei', category: 'xss', title: 'Known sev', severity: 'High', evidence: 'e' },
  ]);
  const knownCheck = requireDefined(known.checks[0], 'known-severity lab check');
  assert.equal(knownCheck.severity, 'high');
  assert.equal(knownCheck.status, 'review');
  assert.equal('rawSeverity' in knownCheck, false);
  assert.equal('confidence' in knownCheck, false);
});

// Z8 item 3: the detailed tls-cert-chain row (toTlsCheck via web-tls
// tlsDetailChecks) is judged from the testssl.sh --jsonfile output
// (cert_chain_of_trust in chainVerdict), not from a runtime HTTPS handshake.
// The passive row overrides this criterion in passiveTlsChecks; only the
// detailed CHECK_TEXT criterion names testssl as its source.
test('Z8: tls-cert-chain criterion names testssl jsonfile as source', () => {
  const check = toTlsCheck('tls-cert-chain', { status: 'observed', observed: 'x', evidence: ['e'] }, 'probe-src');
  assert.match(check.criterion, /testssl\.sh の JSON 出力（--jsonfile）/);
  assert.match(check.criterion, /cert_chain_of_trust/);
  assert.match(check.criterion, /testssl\.sh が同梱する信頼ストアのすべて/);
  assert.doesNotMatch(check.criterion, /authorized/);
  assert.doesNotMatch(check.criterion, /ハンドシェイク/);
});
