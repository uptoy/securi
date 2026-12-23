import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import {
  FEODO_DATA_FILE, FEODO_FEED, FEODO_META_FILE, feodoCacheStatus, loadFeodoCache, runFeodoCommand, updateFeodoCache,
  type FeodoFeed, type FeodoFetchInitLike, type FeodoFetchLike,
} from '../src/web-reputation-feodo.mjs';
import { inspectFeodoSnapshot, validateReputationSnapshot, type FeodoFailureReason } from '../src/web-reputation.mjs';

interface FetchCall {
  readonly url: string;
  readonly options: FeodoFetchInitLike;
}

interface RespondFake {
  readonly fetch: FeodoFetchLike;
  readonly calls: FetchCall[];
}

interface FeodoMetaView extends Record<string, unknown> {
  source: FeodoFeed;
  freshnessWindowMinutes: number;
  lastAttempt: { at: string; outcome: string; reason?: string };
  lastSuccess: { collectedAt: string; publishedAt: string; expiresAt: string } | null;
}

function isRecordValue(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isFeodoMetaView(value: unknown): value is FeodoMetaView {
  if (!isRecordValue(value)) return false;
  const source: unknown = value['source'];
  if (!isRecordValue(source)) return false;
  if (typeof value['freshnessWindowMinutes'] !== 'number') return false;
  for (const key of ['url', 'page', 'terms', 'license', 'termsNote']) {
    if (typeof source[key] !== 'string') return false;
  }
  const lastAttempt: unknown = value['lastAttempt'];
  if (!isRecordValue(lastAttempt)) return false;
  if (typeof lastAttempt['at'] !== 'string' || typeof lastAttempt['outcome'] !== 'string') return false;
  if (lastAttempt['reason'] !== undefined && typeof lastAttempt['reason'] !== 'string') return false;
  const lastSuccess: unknown = value['lastSuccess'];
  if (lastSuccess === null) return true;
  if (!isRecordValue(lastSuccess)) return false;
  return typeof lastSuccess['collectedAt'] === 'string'
    && typeof lastSuccess['publishedAt'] === 'string'
    && typeof lastSuccess['expiresAt'] === 'string';
}

function parseFeodoMeta(text: string): FeodoMetaView {
  const parsed: unknown = JSON.parse(text);
  if (!isFeodoMetaView(parsed)) throw new Error('malformed feodo metadata');
  return parsed;
}

function must<T>(value: T | undefined, message: string): T {
  if (value === undefined) throw new Error(message);
  return value;
}

function outputState(output: readonly string[]): string {
  const text = must(output.at(-1), 'missing command output');
  const parsed: unknown = JSON.parse(text);
  if (!isRecordValue(parsed)) throw new Error('malformed command output');
  const state: unknown = parsed['state'];
  if (typeof state !== 'string') throw new Error('missing output state');
  return state;
}

const ADDRESS = '192.0.2.1';

// 提供元の推奨リストと同じ見出し・終端行の形（アドレスは RFC 5737 の文書用だけを使う）。
function feodoFile(publishedAt: string, ips: readonly string[]): Buffer {
  const [date = '', time = ''] = publishedAt.replace(/\.000Z$|Z$/, '').split('T');
  return Buffer.from([
    '################################################################',
    '# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (recommended)  #',
    `# Last updated: ${date} ${time} UTC                        #`,
    '#                                                              #',
    '# Terms Of Use: https://abuse.ch/terms-of-use/                 #',
    '################################################################',
    '#',
    '# DstIP',
    ...ips,
    `# END ${String(ips.length)} entries`,
  ].join('\n') + '\n');
}

function respond(body: Buffer | string | Error | null, init: ResponseInit = {}): RespondFake {
  const calls: FetchCall[] = [];
  const fetch: FeodoFetchLike = async (url: string, options: FeodoFetchInitLike) => {
    await Promise.resolve();
    calls.push({ url, options });
    if (body instanceof Error) throw body;
    if (typeof body === 'string') return new Response(body, { status: 200, ...init });
    if (body === null) return new Response(null, { status: 200, ...init });
    return new Response(Uint8Array.from(body), { status: 200, ...init });
  };
  return { fetch, calls };
}

async function cacheDir(t: TestContext): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'web-reputation-feodo-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

const clock = (iso: string): (() => number) => () => Date.parse(iso);

test('update fetches only the fixed URL without following redirects and records source, terms, times and expiry', async (t) => {
  const dir = await cacheDir(t);
  const { fetch, calls } = respond(feodoFile('2026-12-12T00:58:00Z', ['192.0.2.10']));
  const result = await updateFeodoCache({ dir, fetch, now: clock('2026-12-12T01:00:00Z') });
  assert.equal(calls.length, 1);
  const firstCall = must(calls[0], 'missing fetch call');
  assert.equal(firstCall.url, 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt');
  assert.equal(firstCall.options.redirect, 'manual');
  assert.ok(firstCall.options.signal instanceof AbortSignal);
  assert.equal(firstCall.options.headers['user-agent'], 'site-check-poc');
  if (result.outcome !== 'updated') assert.fail(`expected updated outcome, got ${result.outcome}`);
  assert.deepEqual([result.outcome, result.state, result.entries], ['updated', 'fresh', 1]);

  const meta = parseFeodoMeta(await readFile(join(dir, FEODO_META_FILE), 'utf8'));
  assert.deepEqual(meta.source, { ...FEODO_FEED });
  assert.match(meta.source.license, /CC0.*§3\.4/);
  assert.match(meta.source.termsNote, /§2\.1/);
  assert.deepEqual(meta.lastAttempt, { at: '2026-12-12T01:00:00.000Z', outcome: 'ok' });
  const lastSuccess = meta.lastSuccess;
  if (lastSuccess === null) assert.fail('expected lastSuccess after a successful update');
  assert.deepEqual([lastSuccess.collectedAt, lastSuccess.publishedAt, lastSuccess.expiresAt],
    ['2026-12-12T01:00:00.000Z', '2026-12-12T00:58:00Z', '2026-12-12T01:13:00.000Z']);
  assert.equal(meta.freshnessWindowMinutes, 15);

  const snapshot = await loadFeodoCache(dir);
  validateReputationSnapshot(snapshot, 'feodo');
  const check = inspectFeodoSnapshot(ADDRESS, snapshot, Date.parse('2026-12-12T01:01:00Z'));
  assert.match(check.source, /提供元の更新 2026-12-12T00:58:00Z ／ 取得 2026-12-12T01:00:00\.000Z ／ 有効期限 2026-12-12T01:13:00\.000Z/);
  const dataset = check.dataset;
  if (dataset === undefined || !('expiresAt' in dataset)) assert.fail('expected a snapshot dataset with expiresAt');
  assert.equal(dataset.expiresAt, '2026-12-12T01:13:00.000Z');
});

test('stale data, a failed fetch and a fresh unlisted result are three distinct outcomes for the same address', async (t) => {
  // 鮮度不足：2026-12-12 に取得した公式ファイルと同じく、提供元の更新が 2026-03-04 のデータ。
  const staleDir = await cacheDir(t);
  await updateFeodoCache({ dir: staleDir, fetch: respond(feodoFile('2026-03-04T14:28:39Z', ['192.0.2.10'])).fetch,
    now: clock('2026-12-12T03:00:00Z') });
  const stale = inspectFeodoSnapshot(ADDRESS, await loadFeodoCache(staleDir), Date.parse('2026-12-12T03:00:00Z'));

  // 取得失敗：新しいデータを一度取得した後、5分以上あけた次の取得が失敗した。以前のデータには戻らない。
  const failedDir = await cacheDir(t);
  await updateFeodoCache({ dir: failedDir, fetch: respond(feodoFile('2026-12-12T02:59:00Z', ['192.0.2.10'])).fetch,
    now: clock('2026-12-12T03:00:00Z') });
  await updateFeodoCache({ dir: failedDir, fetch: respond(new Error('connect ECONNREFUSED 203.0.113.9:443')).fetch,
    now: clock('2026-12-12T03:05:00Z') });
  const failed = inspectFeodoSnapshot(ADDRESS, await loadFeodoCache(failedDir), Date.parse('2026-12-12T03:06:00Z'));

  // 未掲載：提供元の更新から15分以内のデータで、接続先IPが載っていない。
  const freshDir = await cacheDir(t);
  await updateFeodoCache({ dir: freshDir, fetch: respond(feodoFile('2026-12-12T02:59:00Z', ['192.0.2.10'])).fetch,
    now: clock('2026-12-12T03:00:00Z') });
  const unlisted = inspectFeodoSnapshot(ADDRESS, await loadFeodoCache(freshDir), Date.parse('2026-12-12T03:01:00Z'));

  assert.deepEqual([stale, failed, unlisted].map(check => [check.status, check.lookupState, check.observedValue]), [
    ['unverified', 'stale', '未照合（鮮度不足）'],
    ['unverified', 'fetch-failed', '未照合（取得失敗）'],
    ['observed', 'not-listed', '照合した接続先IPv4はこのスナップショットに未掲載'],
  ]);
  assert.match(stale.evidence, /2026-03-04T14:28:39Z.*15分を超えています/);
  assert.match(stale.source, /有効期限 2026-03-04T14:43:39\.000Z/);
  assert.match(failed.evidence, /接続できず.*以前に取得したデータには戻らず/);
  assert.match(failed.source, /前回の取得 2026-12-12T03:00:00\.000Z/);
  assert.match(unlisted.evidence, /このスナップショット限り/);
  for (const check of [stale, failed, unlisted]) {
    assert.equal(check.scoreable, false);
    assert.doesNotMatch(JSON.stringify(check), /安全|問題なし|192\.0\.2\.|203\.0\.113|ECONNREFUSED/);
  }
});

test('every download failure is recorded by reason code only, and later loads stay unverified', async (t) => {
  const tooLarge = Buffer.alloc(2048, 0x23);
  const cases: readonly (readonly [FeodoFailureReason, RespondFake])[] = [
    ['network', respond(new Error('getaddrinfo ENOTFOUND feodotracker.abuse.ch'))],
    ['timeout', respond(Object.assign(new Error('The operation was aborted due to timeout'), { name: 'TimeoutError' }))],
    ['redirect', respond(null, { status: 302, headers: { location: 'https://203.0.113.9/elsewhere' } })],
    ['http-status', respond('unavailable', { status: 503 })],
    ['too-large', respond(tooLarge)],
    ['too-large', respond(tooLarge, { headers: { 'content-length': String(tooLarge.length) } })],
    ['format', respond('<html>login required</html>')],
    ['format', respond(feodoFile('2026-12-12T00:00:00Z', ['192.0.2.10']).toString().replace('# END 1 entries', '# END 2 entries'))],
  ];
  for (const [reason, { fetch }] of cases) {
    const dir = await cacheDir(t);
    const result = await updateFeodoCache({ dir, fetch, now: clock('2026-12-12T00:10:00Z'), maxBytes: 1024 });
    if (result.outcome !== 'failed') assert.fail(`expected failed outcome, got ${result.outcome}`);
    assert.deepEqual([result.outcome, result.reason, result.recorded], ['failed', reason, true], reason);
    const meta = await readFile(join(dir, FEODO_META_FILE), 'utf8');
    assert.deepEqual(parseFeodoMeta(meta).lastAttempt, { at: '2026-12-12T00:10:00.000Z', outcome: 'failed', reason });
    assert.doesNotMatch(meta + JSON.stringify(result), /ENOTFOUND|aborted|login required|203\.0\.113/);
    await assert.rejects(readFile(join(dir, FEODO_DATA_FILE)), { code: 'ENOENT' });
    const check = inspectFeodoSnapshot(ADDRESS, await loadFeodoCache(dir), Date.parse('2026-12-12T00:11:00Z'));
    assert.deepEqual([check.status, check.lookupState], ['unverified', 'fetch-failed'], reason);
  }
});

test('updates closer than five minutes are refused without contacting the provider', async (t) => {
  const dir = await cacheDir(t);
  const first = respond(new Error('offline'));
  await updateFeodoCache({ dir, fetch: first.fetch, now: clock('2026-12-12T00:00:00Z') });
  const second = respond(feodoFile('2026-12-12T00:03:00Z', ['192.0.2.10']));
  const skipped = await updateFeodoCache({ dir, fetch: second.fetch, now: clock('2026-12-12T00:04:59Z') });
  if (skipped.outcome !== 'skipped') assert.fail(`expected skipped outcome, got ${skipped.outcome}`);
  assert.deepEqual([skipped.outcome, skipped.nextAllowedAt, second.calls.length], ['skipped', '2026-12-12T00:05:00.000Z', 0]);
  const retried = await updateFeodoCache({ dir, fetch: second.fetch, now: clock('2026-12-12T00:05:00Z') });
  assert.deepEqual([retried.outcome, second.calls.length], ['updated', 1]);
});

test('a missing, tampered or unreadable cache is never used for matching', async (t) => {
  const none = await cacheDir(t);
  assert.equal(await loadFeodoCache(join(none, 'absent')), undefined);
  assert.equal(inspectFeodoSnapshot(ADDRESS, undefined).lookupState, 'unavailable');

  const dir = await cacheDir(t);
  const now = clock('2026-12-12T00:01:00Z');
  await updateFeodoCache({ dir, fetch: respond(feodoFile('2026-12-12T00:00:00Z', ['192.0.2.10'])).fetch, now });
  const meta = parseFeodoMeta(await readFile(join(dir, FEODO_META_FILE), 'utf8'));
  const falsified = structuredClone(meta);
  if (falsified.lastSuccess === null) assert.fail('expected lastSuccess after a successful update');
  falsified.lastSuccess.publishedAt = '2026-12-12T00:01:00Z';
  await writeFile(join(dir, FEODO_META_FILE), JSON.stringify(falsified));
  assert.equal(inspectFeodoSnapshot(ADDRESS, await loadFeodoCache(dir), now()).lookupState, 'cache-invalid');
  await writeFile(join(dir, FEODO_META_FILE), JSON.stringify(meta));
  await writeFile(join(dir, FEODO_DATA_FILE), feodoFile('2026-12-12T00:00:00Z', ['192.0.2.10', '192.0.2.11']));
  const tampered = inspectFeodoSnapshot('192.0.2.11', await loadFeodoCache(dir), now());
  assert.deepEqual([tampered.status, tampered.lookupState, tampered.observedValue], ['unverified', 'cache-invalid', '未照合（キャッシュ不整合）']);

  await writeFile(join(dir, FEODO_META_FILE), '{ not json');
  assert.equal(inspectFeodoSnapshot(ADDRESS, await loadFeodoCache(dir), now()).lookupState, 'cache-invalid');
  await writeFile(join(dir, FEODO_META_FILE), JSON.stringify({ format: 'feodo-cache/1', lastAttempt: { outcome: 'failed', reason: 'raw message' } }));
  assert.equal(inspectFeodoSnapshot(ADDRESS, await loadFeodoCache(dir), now()).lookupState, 'cache-invalid');
});

test('the status command reads the cache without network access and rejects unknown commands or options', async (t) => {
  const dir = await cacheDir(t);
  await updateFeodoCache({ dir, fetch: respond(feodoFile('2026-03-04T14:28:39Z', ['192.0.2.10'])).fetch,
    now: clock('2026-12-12T00:00:00Z') });
  const status = await feodoCacheStatus(dir, Date.parse('2026-12-12T00:01:00Z'));
  const statusDataset = status.dataset;
  if (statusDataset === null || !('publishedAt' in statusDataset)) assert.fail('expected a published dataset');
  assert.deepEqual([status.state, statusDataset.publishedAt], ['stale', '2026-03-04T14:28:39Z']);

  const output: string[] = [];
  const run = (...args: string[]) => runFeodoCommand(args, { log: (text: string) => { output.push(text); }, warn: (text: string) => { output.push(text); },
    now: clock('2026-12-12T00:01:00Z') });
  assert.equal(await run('status', '--dir', dir), 1, 'stale data is not usable');
  assert.equal(outputState(output), 'stale');
  assert.equal(await run('status', '--dir', join(dir, 'absent')), 1);
  assert.equal(outputState(output), 'unavailable');
  assert.equal(await run('download'), 2);
  assert.equal(await run('status', '--url', 'https://203.0.113.9/'), 2);
  assert.doesNotMatch(output.join('\n'), /192\.0\.2\./);
});
