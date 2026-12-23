import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inspectDetailedPublicResponse } from '../src/web-detailed-response.mjs';
import type { DetailedResponseCheck } from '../src/web-detailed-response.mjs';

function mustGet(map: ReadonlyMap<string, DetailedResponseCheck>, id: string): DetailedResponseCheck {
  const check = map.get(id);
  if (check === undefined) assert.fail(`missing detailed response check: ${id}`);
  return check;
}

function mustFind(checks: readonly DetailedResponseCheck[], id: string): DetailedResponseCheck {
  const check = checks.find((entry) => entry.id === id);
  if (check === undefined) assert.fail(`missing detailed response check: ${id}`);
  return check;
}

test('detailed response observations distinguish missing response, header absence and an unrecognized value', () => {
  assert.ok(inspectDetailedPublicResponse().every((check) => check.status === 'unverified'));
  const findings = inspectDetailedPublicResponse({
    'x-frame-options': 'DENY, SAMEORIGIN',
    'cross-origin-opener-policy': 'same-origin; report-to="private-endpoint"',
    'access-control-allow-origin': 'https://secret.example',
    'access-control-allow-credentials': 'true',
  });
  const byId = new Map(findings.map((check) => [check.id, check]));
  assert.equal(byId.size, findings.length);
  assert.equal(mustGet(byId, 'frame-options').status, 'unverified');
  assert.equal(mustGet(byId, 'cross-origin-opener').observedValue, 'same-origin');
  assert.equal(mustGet(byId, 'cross-origin-embedder').status, 'observed');
  assert.equal(mustGet(byId, 'declared-cors').observedValue, '単一の許可オリジン（値は非表示）、資格情報許可あり');
  assert.ok(findings.every((check) => !check.scoreable));
  assert.doesNotMatch(JSON.stringify(findings), /private-endpoint|secret\.example/);
});

test('cache and permissions summaries include directive names or counts without exposing values', () => {
  const findings = new Map(inspectDetailedPublicResponse({
    'cache-control': 'private="x-private,no-store", max-age=120, must-revalidate',
    'permissions-policy': 'camera=(), geolocation=(self "https://private.example")',
    'content-type': 'Text/HTML; charset=utf-8; custom="hidden-value"',
  }).map((check) => [check.id, check]));
  assert.equal(mustGet(findings, 'public-response-cache').observedValue, 'private、max-age、must-revalidate');
  assert.match(mustGet(findings, 'permissions-policy').observedValue, /宣言 2 件/);
  assert.equal(mustGet(findings, 'public-response-media-type').observedValue, 'text/html');
  assert.doesNotMatch(JSON.stringify([...findings.values()]), /120|private\.example|hidden-value/);
});

test('wildcard CORS without credentials is a candidate info finding, never confirmed', () => {
  const check = mustFind(inspectDetailedPublicResponse({
    'access-control-allow-origin': '*',
  }), 'declared-cors');
  assert.equal(check.status, 'review');
  assert.equal(check.severity, 'info');
  assert.equal(check.confidence, 'candidate');
  assert.equal(check.evidenceLevel, 'inferred');
  assert.equal(check.candidateOnly, true);
  assert.equal(check.confirmedVulnerability, false);
  assert.equal(check.scoreable, false);
  assert.equal(check.observedValue, '*、資格情報許可の宣言なし');
});

test('wildcard CORS with credentials is a candidate high finding, still never confirmed', () => {
  const check = mustFind(inspectDetailedPublicResponse({
    'access-control-allow-origin': '*',
    'access-control-allow-credentials': 'true',
  }), 'declared-cors');
  assert.equal(check.status, 'review');
  assert.equal(check.severity, 'high');
  assert.equal(check.confidence, 'candidate');
  assert.equal(check.evidenceLevel, 'inferred');
  assert.equal(check.candidateOnly, true);
  assert.equal(check.confirmedVulnerability, false);
  assert.match(check.observedValue, /資格情報付きの読み取りを許可しません/);
});

test('wildcard CORS with credentials not allowed stays candidate info', () => {
  const check = mustFind(inspectDetailedPublicResponse({
    'access-control-allow-origin': '*',
    'access-control-allow-credentials': 'false',
  }), 'declared-cors');
  assert.equal(check.status, 'review');
  assert.equal(check.severity, 'info');
  assert.equal(check.confidence, 'candidate');
});

test('a specific CORS origin is unchanged from a plain observation', () => {
  const check = mustFind(inspectDetailedPublicResponse({
    'access-control-allow-origin': 'https://secret.example',
    'access-control-allow-credentials': 'true',
  }), 'declared-cors');
  assert.equal(check.status, 'observed');
  assert.equal(check.severity, undefined);
  assert.equal(check.confidence, undefined);
  assert.equal(check.evidenceLevel, undefined);
  assert.equal(check.observedValue, '単一の許可オリジン（値は非表示）、資格情報許可あり');
});

test('malformed permission origins and cache durations are unverified, while wildcard CORS states its credential limit', () => {
  const findings = new Map(inspectDetailedPublicResponse({
    'permissions-policy': 'camera=(src "https://name:secret@example.com/path")',
    'cache-control': 'max-age=banana',
    'access-control-allow-origin': '*',
    'access-control-allow-credentials': 'true',
  }).map((check) => [check.id, check]));
  assert.equal(mustGet(findings, 'permissions-policy').status, 'unverified');
  assert.equal(mustGet(findings, 'public-response-cache').status, 'unverified');
  assert.match(mustGet(findings, 'declared-cors').observedValue, /資格情報付きの読み取りを許可しません/);
});
