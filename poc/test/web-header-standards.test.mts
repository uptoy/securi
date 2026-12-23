import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { test } from 'node:test';
import { runPassiveAudit } from '../src/web-passive.mjs';
import type { PassiveAuditResult } from '../src/web-passive.mjs';
import type { WebCheck } from '../src/web-types.mjs';

class FakeRequest extends EventEmitter {
  readonly #respond: () => void;
  constructor(respond: () => void) {
    super();
    this.#respond = respond;
  }
  end(): void {
    this.#respond();
  }
}

function mustFind(checks: readonly WebCheck[], id: string): WebCheck {
  const check = checks.find((entry) => entry.id === id);
  if (check === undefined) assert.fail(`missing check: ${id}`);
  return check;
}

async function headersReport(headers: Record<string, string>): Promise<PassiveAuditResult> {
  return runPassiveAudit('https://owner.example/', {
    allowedHosts: ['owner.example'],
    observeHttpRedirect: false,
    makeResolver: () => ({ resolve4(): Promise<string[]> { return Promise.resolve(['8.8.8.8']); }, cancel(): void {} }),
    httpsRequest: (_options, respond) => new FakeRequest(() => {
      respond({
        statusCode: 200,
        headers,
        destroy(): void {},
        async *[Symbol.asyncIterator](): AsyncIterator<Buffer> {},
      });
    }),
  });
}

test('HSTS supports quoted max-age and withholds approval for duplicate or malformed directives', async () => {
  const cases: readonly (readonly [string, string])[] = [
    ['max-age="31536000"; includeSubDomains', 'observed'],
    ['max-age=31536000; Max-Age=0', 'review'],
    ['max-age=31536000; includeSubDomains; INCLUDEsubdomains', 'review'],
    ['max-age=31536000; includeSubDomains=yes', 'review'],
  ];
  for (const [header, expected] of cases) {
    const report = await headersReport({ 'strict-transport-security': header });
    const check = mustFind(report.checks, 'hsts');
    assert.equal(check.status, expected, header);
  }
});

test('Referrer-Policy fallback uses the final recognized value without returning an unknown token', async () => {
  const cases: readonly (readonly [string, string, string])[] = [
    ['unsafe-url, strict-origin, future-policy', 'strict-origin', 'observed'],
    ['strict-origin, unsafe-url', 'unsafe-url', 'review'],
    ['strict-origin', 'strict-origin', 'observed'],
    ['"unknown, no-referrer, token"', 'ヘッダーはありますが、既知のポリシーを確認できませんでした。', 'review'],
  ];
  for (const [header, policy, status] of cases) {
    const report = await headersReport({ 'referrer-policy': header });
    const check = mustFind(report.checks, 'referrer');
    assert.equal(check.status, status);
    assert.equal(check['observedValue'], policy);
  }
});

test('CSP weak effective script directives downgrade to review; legit policies stay observed', async () => {
  const cases: readonly (readonly [string, string])[] = [
    // Weakness in the effective script directive (incl. CSP3 fallback to default-src).
    ["script-src *", 'review'],
    ["default-src *", 'review'],
    ["script-src 'unsafe-inline'", 'review'],
    ["script-src 'unsafe-eval'", 'review'],
    ["default-src 'unsafe-inline'", 'review'],
    ["default-src 'unsafe-eval' http:", 'review'],
    ["script-src 'self'; script-src-elem 'unsafe-inline'", 'review'],
    ["script-src http://*", 'review'],
    ["script-src data:", 'review'],
    // Legitimate policies keep plain observed.
    ["default-src 'self'; script-src 'self'", 'observed'],
    ["script-src 'unsafe-inline' 'nonce-abc123+/=='", 'observed'],
    ["script-src 'unsafe-inline' 'sha256-AbC123+/=='", 'observed'],
    ["script-src *.example.com https://*.example.com", 'observed'],
    ["script-src 'self'; default-src 'unsafe-inline' *", 'observed'],
    ["default-src 'self'; style-src *", 'observed'],
    ["frame-ancestors 'none'", 'observed'],
  ];
  for (const [csp, status] of cases) {
    const report = await headersReport({ 'content-security-policy': csp });
    const check = mustFind(report.checks, 'csp');
    assert.equal(check.status, status, csp);
  }
});

test('frame embedding: X-Frame-Options or restrictive frame-ancestors suffices, otherwise review', async () => {
  const cases: readonly (readonly [Record<string, string>, string])[] = [
    [{}, 'review'],
    [{ 'x-frame-options': 'DENY' }, 'observed'],
    [{ 'x-frame-options': 'SAMEORIGIN' }, 'observed'],
    [{ 'x-frame-options': 'sameorigin' }, 'observed'],
    [{ 'content-security-policy': "frame-ancestors 'none'" }, 'observed'],
    [{ 'content-security-policy': "frame-ancestors 'self'" }, 'observed'],
    // AK305 deliberate change: frame-ancestors * supersedes XFO (CSP3), so DENY no longer rescues it.
    [{ 'x-frame-options': 'DENY', 'content-security-policy': 'frame-ancestors *' }, 'review'],
    // AK317 (AK316 R1): scheme sources and host wildcards supersede XFO the same way.
    [{ 'x-frame-options': 'DENY', 'content-security-policy': 'frame-ancestors https:' }, 'review'],
    [{ 'x-frame-options': 'DENY', 'content-security-policy': 'frame-ancestors http:' }, 'review'],
    [{ 'x-frame-options': 'DENY', 'content-security-policy': 'frame-ancestors https://*' }, 'review'],
    [{ 'content-security-policy': 'frame-ancestors https://example.com' }, 'observed'],
    [{ 'x-frame-options': 'ALLOW-FROM https://example.com/private-marker' }, 'review'],
    [{ 'x-frame-options': 'garbage!!' }, 'review'],
    [{ 'content-security-policy': 'frame-ancestors *' }, 'review'],
    [{ 'content-security-policy': "default-src 'self'" }, 'review'],
  ];
  for (const [headers, status] of cases) {
    const report = await headersReport(headers);
    const check = mustFind(report.checks, 'frame');
    assert.equal(check.status, status, JSON.stringify(headers));
    // Scored like the neighboring header rows (no scoreable:false opt-out).
    assert.equal(check.scoreable, undefined, JSON.stringify(headers));
    assert.doesNotMatch(JSON.stringify(check), /private-marker/);
  }
});

test('CSP prioritizes evidence of a known enforcement directive over header presence', async () => {
  const cases: readonly (readonly [Record<string, string>, string])[] = [
    [{ 'content-security-policy': "default-src 'self'; script-src 'self'" }, 'observed'],
    [{ 'content-security-policy': "report-to private-group; report-uri https://reports.example/secret" }, 'review'],
    [{ 'content-security-policy': 'invalid-policy' }, 'review'],
    [{ 'content-security-policy-report-only': "default-src 'self'" }, 'missing'],
  ];
  for (const [headers, status] of cases) {
    const report = await headersReport(headers);
    const check = mustFind(report.checks, 'csp');
    assert.equal(check.status, status);
    assert.doesNotMatch(JSON.stringify(check), /private-group|reports\.example/);
  }
});
