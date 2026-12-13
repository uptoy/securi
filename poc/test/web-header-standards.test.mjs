import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { test } from 'node:test';
import { runPassiveAudit } from '../src/web-passive.mjs';

async function headersReport(headers) {
  return runPassiveAudit('https://owner.example/', {
    allowedHosts: ['owner.example'],
    observeHttpRedirect: false,
    makeResolver: () => ({ async resolve4() { return ['8.8.8.8']; }, cancel() {} }),
    httpsRequest(_options, respond) {
      const request = new EventEmitter();
      request.end = () => respond({ statusCode: 200, headers, destroy() {} });
      return request;
    },
  });
}

test('HSTS supports quoted max-age and withholds approval for duplicate or malformed directives', async () => {
  for (const [header, expected] of [
    ['max-age="31536000"; includeSubDomains', 'observed'],
    ['max-age=31536000; Max-Age=0', 'review'],
    ['max-age=31536000; includeSubDomains; INCLUDEsubdomains', 'review'],
    ['max-age=31536000; includeSubDomains=yes', 'review'],
  ]) {
    const report = await headersReport({ 'strict-transport-security': header });
    const check = report.checks.find(({ id }) => id === 'hsts');
    assert.equal(check.status, expected, header);
  }
});

test('Referrer-Policy fallback uses the final recognized value without returning an unknown token', async () => {
  for (const [header, policy, status] of [
    ['unsafe-url, strict-origin, future-policy', 'strict-origin', 'observed'],
    ['strict-origin, unsafe-url', 'unsafe-url', 'review'],
    ['strict-origin', 'strict-origin', 'observed'],
    ['"unknown, no-referrer, token"', 'ヘッダーはありますが、既知のポリシーを確認できませんでした。', 'review'],
  ]) {
    const report = await headersReport({ 'referrer-policy': header });
    const check = report.checks.find(({ id }) => id === 'referrer');
    assert.equal(check.status, status);
    assert.equal(check.observedValue, policy);
  }
});

test('CSP prioritizes evidence of a known enforcement directive over header presence', async () => {
  for (const [headers, status] of [
    [{ 'content-security-policy': "default-src 'self'; script-src 'self'" }, 'observed'],
    [{ 'content-security-policy': "report-to private-group; report-uri https://reports.example/secret" }, 'review'],
    [{ 'content-security-policy': 'invalid-policy' }, 'review'],
    [{ 'content-security-policy-report-only': "default-src 'self'" }, 'missing'],
  ]) {
    const report = await headersReport(headers);
    const check = report.checks.find(({ id }) => id === 'csp');
    assert.equal(check.status, status);
    assert.doesNotMatch(JSON.stringify(check), /private-group|reports\.example/);
  }
});
