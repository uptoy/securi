// 一般公開モード (PORTFOLIO_AUTH=none, 2026-12-14 承認) のE2E:
// ログインなしでトップ/3方式だった受動診断/PDFが利用でき、同意なしは拒否され、
// IP単位の受付制限が働き、社内向け表示に寄らないことを固定する。
import { getOwnHost } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { request, type IncomingHttpHeaders } from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { test, type TestContext } from 'node:test';
import { createPortfolioServer, loadPortfolioAuditSettings } from '../bin/portfolio.mjs';
import { createConsentStore } from '../src/web-consent-store.mjs';
import type { ConsentStore } from '../src/web-consent-store.mjs';

process.env['SECURI_CONSENT_INTEGRITY_KEY'] ??= 'securi-test-only-consent-integrity-key-not-for-production';
const ORIGIN = 'https://portfolio.example';
const htmlFixture = '<!doctype html><title>public fixture</title>';
const pdfFixture = '%PDF-1.7\n%%EOF\n';

/** 診断モックが受け取るオプションのうち本テストが読む形。 */
interface AuditCallOptions {
  readonly auditMode?: string | undefined;
  readonly publicOnly?: boolean | undefined;
}

interface AuditCall {
  readonly target: string;
  readonly options: AuditCallOptions;
}

interface HttpResult {
  readonly status: number | undefined;
  readonly headers: IncomingHttpHeaders;
  readonly body: string;
}

interface HttpOptions {
  readonly path?: string | undefined;
  readonly method?: string | undefined;
  readonly headers?: Record<string, string> | undefined;
  readonly body?: string | undefined;
}

/** 文字列でない値を表明付きで落とす。 */
function asString(value: unknown): string {
  if (typeof value !== 'string') throw new TypeError('Expected a string value.');
  return value;
}

/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined<T>(value: T | undefined, label: string): T {
  if (value === undefined) assert.fail(`${label} must be defined`);
  return value;
}

function okReport(target: string) {
  return {
    target,
    observedAt: '2026-12-14T00:00:00Z',
    httpStatus: 200,
    checks: [{ id: 'hsts', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' }],
  };
}

async function boot(
  t: TestContext,
  options: { readonly consentStore?: ConsentStore | undefined } = {},
): Promise<{ port: number; calls: AuditCall[] }> {
  const directory = await mkdtemp(join(tmpdir(), 'public-mode-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  await writeFile(join(directory, 'report.html'), htmlFixture);
  await writeFile(join(directory, 'report.pdf'), pdfFixture);
  const calls: AuditCall[] = [];
  const server = await createPortfolioServer({
    directory,
    auth: 'none',
    auditSettings: {
      allowedHosts: [getOwnHost()],
      origin: ORIGIN,
      allowPublicLookup: true,
      publicAccess: true,
      consentStore: options.consentStore ?? createConsentStore({
        ledger: { read() { return Promise.resolve(null); }, write() { return Promise.resolve(); } },
        denialLog: { appendLine() { return Promise.resolve(); } },
      }),
      audit: (target, options) => {
        calls.push({ target, options });
        return Promise.resolve(okReport(target));
      },
    },
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => new Promise<void>((resolve, reject) => {
    server.close((error) => {
      if (error !== undefined) {
        reject(error);
      } else {
        resolve();
      }
    });
  }));
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('Public mode test server did not bind a TCP port.');
  return { port: address.port, calls };
}

const cookieJars = new Map<string, string>();

function http(port: number, { path = '/', method = 'GET', headers = {}, body }: HttpOptions = {}): Promise<HttpResult> {
  return new Promise<HttpResult>((resolve, reject) => {
    // 公開モードは前段プロキシ経由が前提: 既定でクライアントIPを付ける。
    // サーバー発行CookieはIP毎のジャーに保持し、同一IPの別クライアントは
    // cookie を明示指定して区別する (NAT分離テスト参照)。
    const merged: Record<string, string> = { 'x-forwarded-for': '198.51.100.23', ...headers };
    const jarKey = merged['x-forwarded-for'] ?? '';
    // 明示Cookie指定は別クライアントとして扱い、既定ジャーを汚染しない。
    const explicitCookie = merged['cookie'] !== undefined;
    const jar = cookieJars.get(jarKey);
    if (!explicitCookie && jar !== undefined) {
      merged['cookie'] = jar;
    }
    const req = request({ host: '127.0.0.1', port, path, method, agent: false, headers: merged }, (res) => {
      const setCookie = res.headers['set-cookie']?.[0];
      if (setCookie !== undefined && !explicitCookie) cookieJars.set(jarKey, setCookie.split(';')[0] ?? '');
      const chunks: Buffer[] = [];
      res.on('data', (chunk: Buffer) => chunks.push(chunk));
      res.on('error', reject);
      res.on('end', () => {
        resolve({
          status: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        });
      });
    });
    req.on('error', reject);
    req.end(body);
  });
}

function postDiagnosis(
  port: number,
  fields: Readonly<Record<string, string>>,
  headers: Record<string, string> = {},
): Promise<HttpResult> {
  return http(port, {
    path: '/diagnosis',
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      origin: ORIGIN,
      ...headers,
    },
    body: new URLSearchParams(fields).toString(),
  });
}

const jobIdOf = (response: HttpResult): string => {
  const location = requireDefined(response.headers.location, 'job location header');
  return requireDefined(location.split('/').pop(), 'job id');
};

async function waitForPdf(port: number, id: string, headers: Record<string, string> = {}): Promise<HttpResult> {
  let last: HttpResult | undefined;
  // 後続ジョブは開始間隔 (10s) のため、完了まで最長で数十秒かかる。
  for (let attempt = 0; attempt < 2000; attempt += 1) {
    last = await http(port, { path: `/results/${id}/report.pdf`, headers });
    if (last.status === 200) return last;
    await new Promise<void>((resolve) => { setTimeout(resolve, 25); });
  }
  if (last === undefined) throw new Error('waitForPdf made no attempt.');
  return last;
}

test('public mode: anonymous landing, sample PDF, and 3 passive tiers need no login', async (t) => {
  const { port, calls } = await boot(t);
  const landing = await http(port, { path: '/' });
  assert.equal(landing.status, 200);
  assert.match(landing.body, /id="diagnosis"/, 'anonymous landing shows the diagnosis form');
  const samplePdf = await http(port, { path: '/report.pdf' });
  assert.equal(samplePdf.status, 200);
  assert.match(asString(samplePdf.headers['content-type']), /^application\/pdf/);

  for (const [mode] of [['simple', 'simple'], ['detailed', 'detailed'], ['honkaku', 'honkaku']] as const) {
    const created = await postDiagnosis(port, { url: `public-${mode}.example`, mode, consent: '1' });
    assert.equal(created.status, 303, `${mode} admitted anonymously`);
    const id = jobIdOf(created);
    const ran = await http(port, { path: `/results/${id}/run`, method: 'POST', headers: { origin: ORIGIN } });
    assert.equal(ran.status, 303, `${mode} run`);
    const pdf = await waitForPdf(port, id);
    assert.equal(pdf.status, 200, `${mode} job PDF downloadable without auth`);
    assert.match(asString(pdf.headers['content-type']), /^application\/pdf/);
  }
  assert.deepEqual(calls.map((c) => c.options.auditMode), ['simple', 'detailed', 'honkaku']);
  assert.ok(calls.every((c) => c.options.publicOnly === true), 'all public tiers stay passive-only');
});

test('public mode: another client IP cannot view a job result', async (t) => {
  const { port } = await boot(t);
  const created = await postDiagnosis(port, { url: 'iso-owner.example', mode: 'simple', consent: '1' }, { 'x-forwarded-for': '198.51.100.10' });
  assert.equal(created.status, 303);
  const id = jobIdOf(created);
  const other = await http(port, { path: `/results/${id}/report.pdf`, headers: { 'x-forwarded-for': '198.51.100.99' } });
  assert.equal(other.status, 404, 'different client IP must not read another client result');
  const own = await waitForPdf(port, id, { 'x-forwarded-for': '198.51.100.10' });
  assert.equal(own.status, 200, 'owning client IP can download');
});

test('public mode: per-IP retained job cap returns 429', async (t) => {
  const { port } = await boot(t);
  const forwarded: Record<string, string> = { 'x-forwarded-for': '192.0.2.55' };
  for (let i = 0; i < 4; i += 1) {
    const created = await postDiagnosis(port, { url: `cap-${String(i)}.example`, mode: 'simple', consent: '1' }, forwarded);
    assert.equal(created.status, 303, `admission ${String(i + 1)} within retained cap`);
  }
  const fifth = await postDiagnosis(port, { url: 'cap-5.example', mode: 'simple', consent: '1' }, forwarded);
  assert.equal(fifth.status, 429, 'fifth retained job for the same IP is limited');
});

test('public mode: unknown job id is 404 (capability URL isolation)', async (t) => {
  const { port } = await boot(t);
  const missing = await http(port, { path: `/results/${randomUUID()}/report.pdf` });
  assert.equal(missing.status, 404);
  const missingPage = await http(port, { path: `/results/${randomUUID()}` });
  assert.equal(missingPage.status, 404);
});

test('public mode with ledger: consent checkbox required, record created internally', async (t) => {
  let text: string | null = null;
  const consentStore = createConsentStore({
    ledger: {
      read() { return Promise.resolve(text); },
      write(value: string) { text = value; return Promise.resolve(); },
    },
    denialLog: { appendLine() { return Promise.resolve(); } },
  });
  const { port } = await boot(t, { consentStore });
  const denied = await postDiagnosis(port, { url: 'ledger-public.example', mode: 'simple' });
  assert.equal(denied.status, 400, 'no checkbox must be denied when the ledger is enabled');
  const admitted = await postDiagnosis(port, { url: 'ledger-public.example', mode: 'simple', consent: '1' }, { 'x-forwarded-for': '198.51.100.1' });
  assert.equal(admitted.status, 303);
  const records = await consentStore.loadByHost('ledger-public.example', Date.now());
  assert.equal(records.length, 1, 'internal passive record created without user burden');
  const record = requireDefined(records[0], 'consent record');
  assert.equal(record.ownershipVerificationMethod, 'manual-review');
  assert.deepEqual(record.allowedDiagnosisKinds, ['passive-check']);
  assert.match(record.consenterId, /^public:/, 'consent is scoped per client IP, not shared across anonymous users');
  // 別IPからは記録が共有されず、チェックなしでは通らない。
  const otherIp = await postDiagnosis(port, { url: 'ledger-public.example', mode: 'simple' }, { 'x-forwarded-for': '198.51.100.2' });
  assert.equal(otherIp.status, 400, 'a different client IP needs its own checkbox');
});

test('public mode: per-IP admission limit returns 429, other IPs unaffected', async (t) => {
  // 台帳有効時はチェックなし受付が拒否されジョブを作らないため、保持枠ではなく
  // 受付回数の制限だけを分離して検証できる (制限は同意判定より前に数える)。
  const consentStore = createConsentStore({
    ledger: { read() { return Promise.resolve(null); }, write() { return Promise.resolve(); } },
    denialLog: { appendLine() { return Promise.resolve(); } },
  });
  const { port } = await boot(t, { consentStore });
  const forwarded: Record<string, string> = { 'x-forwarded-for': '203.0.113.7' };
  for (let i = 0; i < 12; i += 1) {
    const attempt = await postDiagnosis(port, { url: 'rl.example', mode: 'simple' }, forwarded);
    assert.equal(attempt.status, 400, `denied attempt ${String(i + 1)} is counted but not limited yet`);
  }
  const limited = await postDiagnosis(port, { url: 'rl.example', mode: 'simple' }, forwarded);
  assert.equal(limited.status, 429, '13th admission attempt in a minute from the same IP is limited');
  const otherIp = await postDiagnosis(port, { url: 'rl.example', mode: 'simple' }, { 'x-forwarded-for': '203.0.113.8' });
  assert.equal(otherIp.status, 400, 'a different IP is not limited (reaches the consent gate)');
});

test('public mode settings force external audience (no internal views for anonymous users)', async () => {
  const settings = await loadPortfolioAuditSettings({
    PORTFOLIO_AUTH: 'none',
    PORTFOLIO_CONSENT: '1',
    PORTFOLIO_CONSENT_FILE: join(mkdtempSync(join(tmpdir(), 'securi-public-mode-settings-')), 'ledger.json'),
    PORTFOLIO_AUDIT_HOSTS: getOwnHost(),
    PORTFOLIO_AUDIT_ORIGIN: ORIGIN,
    PORTFOLIO_AUDIENCE: 'internal',
  });
  assert.ok(settings);
  assert.equal(settings.reportAudience, 'external');
  assert.ok(settings.consentStore !== undefined, 'public mode settings must carry the consent ledger');
});

test('public mode requires the consent ledger (settings and direct construction)', async () => {
  await assert.rejects(
    loadPortfolioAuditSettings({
      PORTFOLIO_AUTH: 'none',
      PORTFOLIO_AUDIT_HOSTS: getOwnHost(),
      PORTFOLIO_AUDIT_ORIGIN: ORIGIN,
    }),
    /Public mode.*requires the consent ledger/,
  );
  const reportDir = mkdtempSync(join(tmpdir(), 'securi-public-mode-direct-'));
  writeFileSync(join(reportDir, 'report.html'), 'x');
  writeFileSync(join(reportDir, 'report.pdf'), 'x');
  await assert.rejects(
    createPortfolioServer({ auth: 'none', directory: reportDir, auditSettings: { allowedHosts: [getOwnHost()] }, }),
    /requires the consent ledger/,
  );
});

test('public mode rejects direct connections without a trusted client IP (fail-closed)', async (t) => {
  const rig = await boot(t);
  const res = await postDiagnosis(rig.port, { url: 'direct.example', mode: 'simple', consent: '1' }, { 'x-forwarded-for': '' });
  assert.equal(res.status, 429, 'no trusted client IP must be rejected before consent recording');
});

test('public mode: same IP with no/invalid client token cannot read token-owner results (NAT isolation)', async (t) => {
  const { port } = await boot(t);
  const forwarded: Record<string, string> = { 'x-forwarded-for': '203.0.113.50' };
  const created = await postDiagnosis(port, { url: 'nat-owner.example', mode: 'simple', consent: '1' }, forwarded);
  assert.equal(created.status, 303);
  const id = jobIdOf(created);
  // Cookieなし (IPフォールバックowner) では、同一IPでもトークン所有者の結果を読めない。
  const stranger = await http(port, { path: `/results/${id}/report.pdf`, headers: { ...forwarded, cookie: '' } });
  assert.equal(stranger.status, 404, 'cookie-less same-IP client must not inherit token owner results');
  // 偽造Cookie (署名不正) もフォールバックownerに倒れ、読めない。
  const forged = await http(port, { path: `/results/${id}/report.pdf`, headers: { ...forwarded, cookie: 'securi_client=' + 'a'.repeat(32) + '.' + 'b'.repeat(64) } });
  assert.equal(forged.status, 404, 'forged client token must not match the token owner');
  const own = await waitForPdf(port, id, forwarded);
  assert.equal(own.status, 200, 'token owner can download its own PDF');
});
