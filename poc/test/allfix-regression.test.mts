// 回帰テスト: ALL FIX 第2波の挙動変更（判定不能への寄せ・入力検証強化）を固定する。
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import type { SpawnSyncReturns } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { evaluateDmarc, evaluateSpf, evaluateDkim, UNCONFIRMED } from '../src/evaluate.mjs';
import { makeFinding, CONFIDENCE } from '../src/normalize/common.mjs';
import { decodeHtmlEntities } from '../src/html.mjs';
import { getOwnHost } from '../src/own-host.mjs';
import { openAuditDatabaseIfAvailable } from '../src/web-db.mjs';
import type { AuditDatabase } from '../src/web-db.mjs';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';
import type { AuditRequestLike, AuditResponseLike } from '../src/web-audit-routes.mjs';

process.env['SECURI_CONSENT_INTEGRITY_KEY'] ??= 'securi-test-only-consent-integrity-key-not-for-production';

const SRC = fileURLToPath(new URL('../src/', import.meta.url));

/** null でないはずの値を表明付きで取り出す。 */
function requireNonNull<T>(value: T | null, label: string): T {
  if (value === null) assert.fail(`${label} must not be null`);
  return value;
}

test('DNS undefined (未照会) は設定なし(C)ではなく未確認になる', () => {
  assert.equal(evaluateDmarc(undefined).grade, UNCONFIRMED);
  assert.equal(evaluateSpf(undefined, { dmarcPolicy: null }).grade, UNCONFIRMED);
  assert.equal(evaluateDkim({ selector: 'sel1', records: undefined }).grade, UNCONFIRMED);
  // 照会済みでレコードなしは従来どおり C
  assert.equal(evaluateDmarc([]).grade, 'C');
  assert.equal(evaluateSpf([], { dmarcPolicy: null }).grade, 'C');
});

test('未知の確度ラベルは推定ではなく未確認に寄る', () => {
  const finding = makeFinding({ title: 'probe', confidence: 'bogus-label' });
  assert.equal(finding.confidence, CONFIDENCE.unverified);
  const known = makeFinding({ title: 'probe', severity: 'high', confidence: CONFIDENCE.confirmed });
  assert.equal(known.confidence, CONFIDENCE.confirmed);
});

test('HTML実体参照デコード: &amp; を先に外す従来順序を保つ', () => {
  assert.equal(decodeHtmlEntities('&amp;lt;'), '<');
  assert.equal(decodeHtmlEntities('&#39;'), "'");
  assert.equal(decodeHtmlEntities('&unknown;'), '&unknown;');
});

function runOwnHost(env: Readonly<Record<string, string>>): SpawnSyncReturns<string> {
  const code = `
    const ownHost = await import(${JSON.stringify(`${SRC}own-host.mjs`)});
    console.log('IMPORT_OK');
    try { console.log('HOST:' + ownHost.getOwnHost()); }
    catch (error) { console.log('THREW:', error.message); }
  `;
  return spawnSync(process.execPath, ['--input-type=module', '-e', code], {
    encoding: 'utf8', env: { ...process.env, ...env }, timeout: 30000,
  });
}

test('不正な SECURI_OWN_HOST は import 時でなく解決時に invalid で拒否される', () => {
  for (const bad of ['93.184.216.34', '[::1]', 'localhost', 'example.123', 'bad_host.example']) {
    const result = runOwnHost({ SECURI_OWN_HOST: bad });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^IMPORT_OK$/m, bad);
    assert.match(result.stdout, /THREW: SECURI_OWN_HOST is invalid/, bad);
  }
  const ok = runOwnHost({ SECURI_OWN_HOST: 'Example.Test' });
  assert.equal(ok.status, 0, ok.stderr);
  assert.ok(ok.stdout.includes('HOST:example.test'), ok.stdout);
});

test('拒否ログ: 不正JSONは例外となり行が挿入されない', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'securi-allfix-db-'));
  t.after(() => { rmSync(dir, { recursive: true, force: true }); });
  const db: AuditDatabase = requireNonNull(await openAuditDatabaseIfAvailable(join(dir, 'audit.db')), 'audit database');
  t.after(() => { db.close(); });
  db.appendConsentDenialText(JSON.stringify({ id: 'ok1', deniedAt: '2026-01-01T00:00:00Z' }));
  assert.throws(() => { db.appendConsentDenialText('not json'); });
  assert.throws(() => { db.appendConsentDenialText('[1,2]'); });
  assert.throws(() => { db.appendConsentDenialText('42'); });
  const rows = db.purgeConsentDenialsBefore('2999-01-01T00:00:00Z');
  assert.equal(rows, 1);
});

class FakeResponse implements AuditResponseLike {
  status: number | null = null;
  headers: Readonly<Record<string, string>> | null = null;
  body: string = '';
  writeHead(status: number, headers?: Readonly<Record<string, string>>): void {
    this.status = status;
    this.headers = headers ?? null;
  }
  setHeader(): void {}
  end(body?: string | Uint8Array): void {
    this.body = body === undefined ? '' : body.toString();
  }
}

function fakeResponse(): FakeResponse {
  return new FakeResponse();
}

test('CRM POST は Origin 不正で 403 になり、正しい Origin では従来どおり通る', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'securi-allfix-crm-'));
  t.after(() => { rmSync(dir, { recursive: true, force: true }); });
  const db: AuditDatabase = requireNonNull(await openAuditDatabaseIfAvailable(join(dir, 'audit.db')), 'audit database');
  t.after(() => { db.close(); });
  const handler = createAuditRoutes({
    origin: 'https://portfolio.example',
    allowedHosts: [getOwnHost()],
    audit: () => Promise.resolve({ checks: [] }),
    database: db,
    roleByOwner: { 'the-admin': 'admin' },
  });
  const call = async (origin: string | undefined): Promise<FakeResponse> => {
    const response = fakeResponse();
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    const headersDistinct: Record<string, readonly string[]> = { 'content-type': ['application/json'] };
    if (origin !== undefined) {
      headers['origin'] = origin;
      headersDistinct['origin'] = [origin];
    }
    const request: AuditRequestLike = {
      url: '/admin/crm/companies',
      method: 'POST',
      headers,
      headersDistinct,
      async *[Symbol.asyncIterator](): AsyncGenerator<Uint8Array> {
        await Promise.resolve();
        yield Buffer.from(JSON.stringify({ domain: 'acme.example', name: 'Acme' }));
      },
    };
    const handled = await handler(request, response, 'the-admin');
    assert.equal(handled, true);
    return response;
  };
  assert.equal((await call(undefined)).status, 403);
  assert.equal((await call('https://evil.example')).status, 403);
  const ok = await call('https://portfolio.example');
  assert.notEqual(ok.status, 403);
});
