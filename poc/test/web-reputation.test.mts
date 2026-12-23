import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import {
  describeFeodoSnapshot, inspectFeodoSnapshot, inspectLocalPsbl, prepareFeodoSnapshot, prepareLocalPsbl, recordFeodoFailure,
  validateReputationSnapshot,
} from '../src/web-reputation.mjs';

/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined<T>(value: T | undefined, label: string): T {
  if (value === undefined) assert.fail(`${label} must be defined`);
  return value;
}

test('optional PSBL snapshot is checked locally with provenance; no match or stale data does not imply general safety', () => {
  const data = Buffer.from('192.0.2.1\n');
  const collectedAt = '2026-12-12T00:00:00Z';
  const digest = createHash('sha256').update(data).digest('hex');
  assert.throws(() => prepareLocalPsbl(data, collectedAt, 'a'.repeat(64)), /provenance/);
  const local = prepareLocalPsbl(data, collectedAt, digest);
  const now = Date.parse('2026-12-12T01:00:00Z');
  assert.equal(inspectLocalPsbl('192.0.2.1', local, now).status, 'review');
  const unlisted = inspectLocalPsbl('192.0.2.2', local, now);
  assert.equal(unlisted.status, 'observed');
  assert.match(unlisted.evidence, /Webサイトの安全性.+評価していません/);
  assert.equal(inspectLocalPsbl('192.0.2.1', local, now + 172800000).status, 'unverified');
  assert.doesNotMatch(JSON.stringify(unlisted), /192\.0\.2\./);
});

interface FeodoFixture {
  readonly data: Buffer;
  readonly hash: string;
}

function feodoFixture(lines: readonly string[], size: number = lines.length): FeodoFixture {
  const data = Buffer.from([
    '# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (recommended)  #',
    '# Last updated: 2026-12-12 00:00:00 UTC #',
    ...lines, `# END ${String(size)} entries`,
  ].join('\n'));
  return { data, hash: createHash('sha256').update(data).digest('hex') };
}

test('Feodo coverage is limited to matched connection IP and publisher freshness', () => {
  const { data, hash } = feodoFixture(['192.0.2.1']);
  const snapshot = prepareFeodoSnapshot(data, '2026-12-12T00:14:00Z', hash);
  const now = Date.parse('2026-12-12T00:14:00Z');
  assert.equal(inspectFeodoSnapshot('192.0.2.1', snapshot, now).status, 'review');
  assert.equal(inspectFeodoSnapshot('192.0.2.2', snapshot, now).status, 'observed');
  assert.equal(inspectFeodoSnapshot('192.0.2.1', snapshot, now + 120000).status, 'unverified');
  assert.equal(inspectFeodoSnapshot(undefined, snapshot, now).status, 'unverified');
  assert.doesNotMatch(JSON.stringify(inspectFeodoSnapshot('192.0.2.1', snapshot, now)), /192\.0\.2\./);
});
test('Feodo rejects truncation and publishing gaps, and an empty list is unverified', () => {
  const empty = feodoFixture([]);
  const fetched = '2026-12-12T00:05:00Z';
  assert.equal(inspectFeodoSnapshot('192.0.2.1', prepareFeodoSnapshot(empty.data, fetched, empty.hash), Date.parse(fetched)).status, 'unverified');
  const cut = feodoFixture(['192.0.2.1'], 2);
  assert.throws(() => prepareFeodoSnapshot(cut.data, fetched, cut.hash), /Incomplete/);
  const impossibleDate = Buffer.from(feodoFixture(['192.0.2.1']).data.toString().replace('2026-12-12', '2026-11-31'));
  assert.throws(() => prepareFeodoSnapshot(impossibleDate, fetched, createHash('sha256').update(impossibleDate).digest('hex')), /Incomplete/);
  assert.throws(() => prepareFeodoSnapshot(empty.data, fetched, 'a'.repeat(64)), /provenance/);
});

test('PSBL distinguishes missing data, stale data, an unknown address, listed and not listed', () => {
  const data = Buffer.from('192.0.2.1\n');
  const local = prepareLocalPsbl(data, '2026-12-12T00:00:00Z', createHash('sha256').update(data).digest('hex'));
  const now = Date.parse('2026-12-12T01:00:00Z');
  const states = [
    inspectLocalPsbl('192.0.2.1', undefined, now), inspectLocalPsbl('192.0.2.1', local, now + 48 * 3600000),
    inspectLocalPsbl(undefined, local, now), inspectLocalPsbl('192.0.2.1', local, now), inspectLocalPsbl('192.0.2.2', local, now),
  ];
  assert.deepEqual(states.map(check => [check.status, check.lookupState]), [
    ['unverified', 'unavailable'], ['unverified', 'stale'], ['unverified', 'no-address'], ['review', 'listed'], ['observed', 'not-listed'],
  ]);
  assert.equal(new Set(states.map(check => check.observedValue)).size, 5);
  assert.match(requireDefined(states[3], 'listed PSBL state').source, /有効期限 2026-12-14T00:00:00\.000Z（取得から48時間）/);
});

test('Feodo dataset states are ordered: missing, failed or invalid cache, stale, empty, then the address check', () => {
  const { data, hash } = feodoFixture(['192.0.2.1']);
  const fresh = prepareFeodoSnapshot(data, '2026-12-12T00:01:00Z', hash);
  const now = Date.parse('2026-12-12T00:05:00Z');
  const failed = recordFeodoFailure({ attemptedAt: '2026-12-12T00:04:00Z', reason: 'timeout',
    previous: { collectedAt: '2026-12-12T00:01:00Z', publishedAt: '2026-12-12T00:00:00Z' } });
  validateReputationSnapshot(failed, 'feodo');
  assert.throws(() => recordFeodoFailure({ reason: 'raw error text' }), /Unknown Feodo failure/);
  assert.deepEqual([undefined, failed, recordFeodoFailure({ reason: 'cache-invalid' }), fresh].map(item => describeFeodoSnapshot(item, now).state),
    ['unavailable', 'fetch-failed', 'cache-invalid', 'fresh']);
  assert.equal(describeFeodoSnapshot(fresh, Date.parse('2026-12-12T00:15:01Z')).state, 'stale');
  assert.equal(describeFeodoSnapshot(fresh, Date.parse('2026-12-12T00:00:30Z')).state, 'stale', 'collected after now');
  assert.equal(inspectFeodoSnapshot('192.0.2.1', failed, now).lookupState, 'fetch-failed', 'a failure is not overridden by the address');
  assert.deepEqual(['192.0.2.1', '192.0.2.2', 'not-an-ip'].map(address => inspectFeodoSnapshot(address, fresh, now).lookupState),
    ['listed', 'not-listed', 'no-address']);
  assert.match(inspectFeodoSnapshot('192.0.2.1', failed, now).source, /取得失敗（2026-12-12T00:04:00\.000Z）/);
});
