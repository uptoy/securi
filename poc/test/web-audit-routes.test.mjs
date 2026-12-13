import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';

const baseSettings = { origin: 'https://portfolio.example', allowedHosts: ['aigent-ace.com'] };
const fetchOk = async () => ({});

test('Web-Check options pass through createAuditRoutes into createWebAudit validation', () => {
  // fetchJson + baseUrl forwarded: a non-loopback base fails at startup.
  assert.throws(() => createAuditRoutes({
    ...baseSettings, inspectWebCheck: true, webCheckFetchJson: fetchOk, webCheckBaseUrl: 'https://example.com',
  }), TypeError);
  // timeoutMs and deadlineMs forwarded: invalid values fail at startup.
  assert.throws(() => createAuditRoutes({
    ...baseSettings, inspectWebCheck: true, webCheckFetchJson: fetchOk, webCheckTimeoutMs: 0,
  }), TypeError);
  assert.throws(() => createAuditRoutes({
    ...baseSettings, inspectWebCheck: true, webCheckFetchJson: fetchOk, webCheckDeadlineMs: 0,
  }), TypeError);
  // A prebuilt bridge is forwarded and shape-checked at startup.
  assert.throws(() => createAuditRoutes({ ...baseSettings, inspectWebCheck: true, webCheck: {} }), TypeError);
  // Valid configurations construct the routes without touching the network.
  assert.doesNotThrow(() => createAuditRoutes(baseSettings));
  assert.doesNotThrow(() => createAuditRoutes({ ...baseSettings, inspectWebCheck: true, webCheckFetchJson: fetchOk }));
  assert.doesNotThrow(() => createAuditRoutes({
    ...baseSettings, inspectWebCheck: true, webCheck: { fetchChecks: async () => [] },
  }));
});

test('an injected audit bypasses forwarded Web-Check options, like every other flag', () => {
  assert.doesNotThrow(() => createAuditRoutes({
    ...baseSettings,
    audit: async () => ({ checks: [] }),
    inspectWebCheck: true, webCheckFetchJson: fetchOk, webCheckBaseUrl: 'https://example.com',
  }));
});

test('routes without Web-Check options still serve the dashboard', async () => {
  const handler = createAuditRoutes(baseSettings);
  const response = {
    status: null,
    body: null,
    writeHead(status) { this.status = status; },
    end(body) { this.body = body; },
  };
  const handled = await handler(
    { url: '/', method: 'GET', headers: {}, headersDistinct: {} }, response, 'owner');
  assert.equal(handled, true);
  assert.equal(response.status, 200);
  assert.match(response.body, /<form/);
});

test('form input cannot set a Web-Check bridge address or enable the bridge', async () => {
  const handler = createAuditRoutes(baseSettings);
  const form = new URLSearchParams({
    url: 'https://aigent-ace.com/', mode: 'detailed',
    inspectWebCheck: '1', webCheckBaseUrl: 'https://evil.example', webCheckFetchJson: 'x',
  });
  const request = {
    url: '/diagnosis',
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://portfolio.example' },
    headersDistinct: {
      'content-type': ['application/x-www-form-urlencoded'],
      origin: ['https://portfolio.example'],
    },
    async *[Symbol.asyncIterator]() { yield Buffer.from(form.toString()); },
  };
  const response = {
    status: null,
    headers: null,
    writeHead(status, headers) { this.status = status; this.headers = headers; },
    setHeader() {},
    end() {},
  };
  const handled = await handler(request, response, 'owner');
  assert.equal(handled, true);
  assert.equal(response.status, 303);
  assert.match(response.headers.Location, /^\/results\/[0-9a-f-]{36}$/);
});
