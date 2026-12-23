// R09-01 / R09-02 regression tests: consent gate default-on for the web
// route and the CLI diagnose path, over the shared consent store.
// No live scans: audits, transports and tools are stubs; the only
// subprocess is bin/diagnose.mjs, denied before any output is created.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, rmSync } from 'node:fs';
import { chmod, mkdtemp as mkdtempAsync, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

import { runDetailLab, runSimple, runTls, resolveCliConsentRecord } from '../src/modes.mjs';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';
import type {
  AuditRequestLike,
  AuditResponseLike,
  AuditRouteHandler,
  ConsentStoreLike,
} from '../src/web-audit-routes.mjs';
import { createWebAudit } from '../src/web-audit.mjs';
import type { WebAuditFn } from '../src/web-audit.mjs';
import { createConsentRecord, revokeConsent } from '../src/web-consent.mjs';
import type {
  ConsentActorKind,
  ConsentRecord,
  ConsentTimeInput,
  DiagnosisKind,
  OwnershipVerificationMethod,
} from '../src/web-consent.mjs';
import { ConsentWatchError } from '../src/web-consent-watch.mjs';
import { createConsentStore } from '../src/web-consent-store.mjs';
import type { ConsentDenialLog, ConsentStore } from '../src/web-consent-store.mjs';
import { isRecord } from '../src/web-types.mjs';
import type { AssetReaderResult } from '../src/web-assets.mjs';
import type { DnsCheck } from '../src/web-dns.mjs';
import type { MailCheck } from '../src/web-mail.mjs';
import type { PassiveAuditResult, RunPassiveAuditOptions } from '../src/web-passive.mjs';

/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined<T>(value: T | undefined, label: string): T {
  if (value === undefined) assert.fail(`${label} must be defined`);
  return value;
}

function isListAllFn(value: unknown): value is () => Promise<readonly unknown[]> {
  return typeof value === 'function';
}

// bin/portfolio.mjs は未移行で型が無いため、動的読込の結果を unknown で受けて検証する。
interface PortfolioEnvLike {
  readonly PORTFOLIO_AUDIT_HOSTS?: string | undefined;
  readonly PORTFOLIO_AUDIT_ORIGIN?: string | undefined;
  readonly PORTFOLIO_CONSENT_FILE?: string | undefined;
  readonly PORTFOLIO_CONSENT?: string | undefined;
}

type LoadPortfolioAuditSettingsFn = (env: PortfolioEnvLike) => Promise<Record<string, unknown> | undefined>;

function isLoadSettingsFn(value: unknown): value is (env: PortfolioEnvLike) => Promise<unknown> {
  return typeof value === 'function';
}

const portfolioSpecifier: string = '../bin/portfolio.mjs';
const portfolioModule: unknown = await import(portfolioSpecifier);
const loadValue: unknown = isRecord(portfolioModule) ? portfolioModule['loadPortfolioAuditSettings'] : undefined;
if (!isLoadSettingsFn(loadValue)) {
  throw new TypeError('../bin/portfolio.mjs の loadPortfolioAuditSettings を取得できませんでした');
}
const loadPortfolioAuditSettingsRaw: (env: PortfolioEnvLike) => Promise<unknown> = loadValue;

const loadPortfolioAuditSettings: LoadPortfolioAuditSettingsFn = async (
  env: PortfolioEnvLike,
): Promise<Record<string, unknown> | undefined> => {
  const result: unknown = await loadPortfolioAuditSettingsRaw(env);
  if (result === undefined) return undefined;
  if (!isRecord(result)) throw new TypeError('loadPortfolioAuditSettings の結果がオブジェクトではありません');
  return result;
};

// This suite treats aigent-ace.com as the own host; force it before any
// own-host resolution (own-host resolves lazily on first use).
process.env['SECURI_OWN_HOST'] = 'aigent-ace.com';

const POC_ROOT = fileURLToPath(new URL('..', import.meta.url));
const ORIGIN = 'https://portfolio.example';

function memoryStore(): { store: ConsentStore; denials: string[] } {
  let text: string | null = null;
  const denials: string[] = [];
  const store = createConsentStore({
    ledger: {
      read: (): Promise<string | null> => Promise.resolve(text),
      write: (next: string): Promise<void> => {
        text = next;
        return Promise.resolve();
      },
    },
    denialLog: {
      appendLine: (line: string): Promise<void> => {
        denials.push(line);
        return Promise.resolve();
      },
    },
  });
  return { store, denials };
}

const RECORD_WINDOW: {
  readonly consentedAt: string;
  readonly expiresAt: string;
  readonly consenterKind: ConsentActorKind;
  readonly consenterId: string;
  readonly ownershipVerificationMethod: OwnershipVerificationMethod;
} = {
  consentedAt: '2020-01-01T00:00:00.000Z',
  expiresAt: '2099-01-01T00:00:00.000Z',
  consenterKind: 'site-owner',
  consenterId: 'owner-1',
  ownershipVerificationMethod: 'dns-txt',
};

interface AddRecordInput {
  readonly id: string;
  readonly host: string;
  readonly kinds: readonly DiagnosisKind[];
  readonly consenterId?: string | undefined;
  readonly ownershipVerificationMethod?: OwnershipVerificationMethod | undefined;
}

async function addRecord(store: ConsentStore, input: AddRecordInput): Promise<ConsentRecord> {
  const { id, host, kinds } = input;
  const consenterId: string = input.consenterId ?? RECORD_WINDOW.consenterId;
  const ownershipVerificationMethod: OwnershipVerificationMethod =
    input.ownershipVerificationMethod ?? RECORD_WINDOW.ownershipVerificationMethod;
  return store.addInput({
    id, targetHosts: [{ host, includeSubdomains: false }], ...RECORD_WINDOW, consenterId, ownershipVerificationMethod,
    allowedDiagnosisKinds: kinds,
  });
}

interface CountingConsentStore extends ConsentStoreLike {
  readonly counts: { loadByHost: number };
  readonly listAll: () => Promise<readonly ConsentRecord[]>;
}

function countingStore(store: ConsentStore): CountingConsentStore {
  const counts = { loadByHost: 0 };
  return {
    counts,
    loadByHost: (host: string, now: ConsentTimeInput): Promise<readonly ConsentRecord[]> => {
      counts.loadByHost += 1;
      return store.loadByHost(host, now);
    },
    listAll: (): Promise<readonly ConsentRecord[]> => store.listAll(),
    getById: (id: string): Promise<ConsentRecord | null> => store.getById(id),
    add: (record: ConsentRecord): Promise<ConsentRecord> => store.add(record),
    appendDenial: (log: ConsentDenialLog): Promise<ConsentDenialLog> => store.appendDenial(log),
  };
}

// ---- portfolio settings: ledger file configured => gate on by default ----

const settingsHostsEnv: PortfolioEnvLike = {
  PORTFOLIO_AUDIT_HOSTS: 'aigent-ace.com',
  PORTFOLIO_AUDIT_ORIGIN: ORIGIN,
};

test('settings enable the consent gate when only PORTFOLIO_CONSENT_FILE is set (R09-01)', async (t) => {
  const directory = await mkdtempAsync(join(tmpdir(), 'r09-settings-'));
  await chmod(directory, 0o700);
  t.after(() => rm(directory, { recursive: true, force: true }));
  const file = join(directory, 'consent.json');

  const byFileOnly = requireDefined(
    await loadPortfolioAuditSettings({ ...settingsHostsEnv, PORTFOLIO_CONSENT_FILE: file }),
    'settings by file only',
  );
  const fileConsentStore: unknown = byFileOnly['consentStore'];
  if (!isRecord(fileConsentStore)) assert.fail('consentStore must be present');
  const fileListAll: unknown = fileConsentStore['listAll'];
  assert.equal(typeof fileListAll, 'function');
  if (!isListAllFn(fileListAll)) assert.fail('consentStore.listAll must be a function');
  assert.deepEqual(await fileListAll(), []);

  const byLegacyTrue = requireDefined(
    await loadPortfolioAuditSettings({
      ...settingsHostsEnv, PORTFOLIO_CONSENT_FILE: file, PORTFOLIO_CONSENT: 'true',
    }),
    'settings by legacy true',
  );
  const legacyConsentStore: unknown = byLegacyTrue['consentStore'];
  if (!isRecord(legacyConsentStore)) assert.fail('consentStore must be present');
  assert.equal(typeof legacyConsentStore['listAll'], 'function');

  const optedOut = requireDefined(
    await loadPortfolioAuditSettings({
      ...settingsHostsEnv, PORTFOLIO_CONSENT_FILE: file, PORTFOLIO_CONSENT: '0',
    }),
    'settings opted out',
  );
  assert.equal('consentStore' in optedOut, false);

  const unconfigured = requireDefined(
    await loadPortfolioAuditSettings({ ...settingsHostsEnv }),
    'unconfigured settings',
  );
  assert.equal('consentStore' in unconfigured, false);
});

// ---- web routes: admission + run-time gate over the injected store ----

/** 診断実行モックが受け取るオプションのうち本テストが読む形。 */
interface AuditCallOptions {
  readonly consentRecord?: (() => Promise<ConsentRecord | null>) | undefined;
}

interface AuditCall {
  readonly target: string;
  readonly options: AuditCallOptions;
}

function routesHandler(store: ConsentStoreLike, auditCalls: AuditCall[]): AuditRouteHandler {
  return createAuditRoutes({
    origin: ORIGIN,
    allowedHosts: ['aigent-ace.com'],
    consentStore: store,
    audit: (target: string, options: AuditCallOptions): Promise<unknown> => {
      auditCalls.push({ target, options });
      return Promise.resolve({
        target, observedAt: '2026-12-12T00:00:00Z', httpStatus: 200,
        checks: [{ id: 'hsts', category: 'headers', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' }],
      });
    },
  });
}

/** テスト用レスポンス。書込みヘッダと本文を保持する。 */
class MockResponse implements AuditResponseLike {
  status: number | null = null;
  headers: Readonly<Record<string, string>> = {};
  body: string | Uint8Array | null = null;
  writeHead(status: number, headers?: Readonly<Record<string, string>>): void {
    this.status = status;
    this.headers = headers ?? {};
  }
  setHeader(_name: string, _value: string): void {
    // 本テストでは setHeader 経由のヘッダは読まない。
  }
  end(body?: string | Uint8Array): void {
    this.body = body ?? null;
  }
}

function mockResponse(): MockResponse {
  return new MockResponse();
}

/** テスト用リクエストを作る（本文バイト列を async iterator で流す）。 */
function makeRequest(
  url: string,
  method: string,
  headers: Readonly<Record<string, string>>,
  headersDistinct: Readonly<Record<string, readonly string[]>>,
  body?: Uint8Array,
): AuditRequestLike {
  return {
    url,
    method,
    headers,
    headersDistinct,
    async *[Symbol.asyncIterator](): AsyncGenerator<Uint8Array> {
      await Promise.resolve();
      if (body !== undefined) yield body;
    },
  };
}

async function postDiagnosis(
  handler: AuditRouteHandler,
  input: { readonly url: string; readonly mode?: string | undefined },
): Promise<MockResponse> {
  const { url, mode } = input;
  const form = new URLSearchParams(mode !== undefined && mode !== '' ? { url, mode } : { url });
  const request = makeRequest(
    '/diagnosis',
    'POST',
    { 'content-type': 'application/x-www-form-urlencoded', origin: ORIGIN },
    {
      'content-type': ['application/x-www-form-urlencoded'],
      origin: [ORIGIN],
    },
    Buffer.from(form.toString()),
  );
  const response = mockResponse();
  await handler(request, response, 'owner');
  return response;
}

test('routes deny a detailed diagnosis without consent and never call the audit (R09-01)', async () => {
  const { store, denials } = memoryStore();
  const auditCalls: AuditCall[] = [];
  const handler = routesHandler(countingStore(store), auditCalls);
  const response = await postDiagnosis(handler, { url: 'https://aigent-ace.com/', mode: 'detailed' });
  assert.equal(response.status, 400);
  assert.match(String(response.body), /同意記録/);
  assert.equal(auditCalls.length, 0);
  assert.equal(response.headers['Location'], undefined);
  assert.equal(denials.length, 1, 'denial is logged');
  assert.match(requireDefined(denials[0], 'denial log line'), /aigent-ace\.com/);
});

test('routes admit a detailed diagnosis with an owner-scoped passive+content-check record and pass a consent getter (R09-01)', async () => {
  const { store } = memoryStore();
  // Owner-scoped (T11/T03) and both kinds: runtime watch requires passive-check (G2), detailed stages require content-check scope.
  const record = await addRecord(store, { id: 'own-content', host: 'aigent-ace.com', kinds: ['passive-check', 'content-check'], consenterId: 'owner' });
  const auditCalls: AuditCall[] = [];
  const handler = routesHandler(countingStore(store), auditCalls);

  const admitted = await postDiagnosis(handler, { url: 'https://aigent-ace.com/', mode: 'detailed' });
  assert.equal(admitted.status, 303);
  const location = requireDefined(admitted.headers['Location'], 'Location header');
  assert.match(location, /^\/results\/[0-9a-f-]{36}$/);

  const runResponse = mockResponse();
  await handler(
    makeRequest(location + '/run', 'POST', { origin: ORIGIN }, { origin: [ORIGIN] }),
    runResponse,
    'owner',
  );
  assert.equal(runResponse.status, 303);
  assert.equal(auditCalls.length, 1);
  const auditCall = requireDefined(auditCalls[0], 'audit call');
  assert.equal(typeof auditCall.options.consentRecord, 'function');
  const consentGetter = requireDefined(auditCall.options.consentRecord, 'consentRecord getter');
  const current = await consentGetter();
  if (current === null) assert.fail('current consent record must be present');
  assert.equal(current.id, record.id);
});

test('routes deny detailed when the record only allows passive-check (kind mismatch)', async () => {
  const { store } = memoryStore();
  // Passive-only + non-proof method: detailed scope not reached (spec03 W4-67); simple tier still admitted below.
  await addRecord(store, { id: 'own-passive', host: 'aigent-ace.com', kinds: ['passive-check'], consenterId: 'owner', ownershipVerificationMethod: 'manual-review' });
  const auditCalls: AuditCall[] = [];
  const handler = routesHandler(countingStore(store), auditCalls);
  const denied = await postDiagnosis(handler, { url: 'https://aigent-ace.com/', mode: 'detailed' });
  assert.equal(denied.status, 400);
  assert.equal(auditCalls.length, 0);
  // The same record admits the passive simple tier.
  const admitted = await postDiagnosis(handler, { url: 'https://aigent-ace.com/', mode: 'simple' });
  assert.equal(admitted.status, 303);
});

/**
 * 型に合わない設定で createAuditRoutes を呼ぶための境界。
 * 実行時の起動時検証を固定するテスト専用で、不正な引数は unknown のまま渡す。
 */
function createRoutesWithUnknownOptions(options: unknown): unknown {
  const result: unknown = Reflect.apply(createAuditRoutes, undefined, [options]);
  return result;
}

test('routes reject a malformed consent store at startup', () => {
  assert.throws(() => {
    createRoutesWithUnknownOptions({
      origin: ORIGIN, allowedHosts: ['aigent-ace.com'], consentStore: {},
    });
  }, TypeError);
});

// ---- web-audit per-call consent override ----

function stubAudit(): { audit: WebAuditFn; counters: { transport: number } } {
  const counters = { transport: 0 };
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    dns: (): Promise<DnsCheck[]> => Promise.resolve([]),
    mail: (): Promise<MailCheck[]> => Promise.resolve([]),
    pinnedAssetReader: () => (): Promise<AssetReaderResult> =>
      Promise.resolve({ status: 200, contentType: 'application/javascript', bodyText: '' }),
    transport(raw: unknown, transportOptions: RunPassiveAuditOptions = {}): Promise<PassiveAuditResult> {
      counters.transport += 1;
      const url: string = typeof raw === 'string' ? raw : String(raw);
      transportOptions.onAddress?.('93.184.216.34');
      return Promise.resolve({
        target: url,
        observedAt: '2026-12-12T00:00:00.000Z',
        httpStatus: 200,
        checks: [],
      });
    },
  });
  return { audit, counters };
}

function makeRecord(host: string): ConsentRecord {
  return createConsentRecord({
    id: 'per-call-1', targetHosts: [{ host, includeSubdomains: false }], ...RECORD_WINDOW,
    allowedDiagnosisKinds: ['passive-check'],
  });
}

test('web-audit honors a per-call consentRecord and denies before transport', async () => {
  const { audit, counters } = stubAudit();
  const revoked = revokeConsent(makeRecord('owner.example'), { revokedAt: '2021-01-01T00:00:00.000Z' });
  await assert.rejects(
    audit('https://owner.example/', { consentRecord: revoked }),
    (err: unknown): boolean => err instanceof ConsentWatchError && err.code === 'CONSENT_LOST',
  );
  assert.equal(counters.transport, 0);

  const valid = makeRecord('owner.example');
  const report = await audit('https://owner.example/', { consentRecord: valid });
  assert.equal(report.httpStatus, 200);
  assert.equal(counters.transport, 1);
});

// ---- CLI modes: same store gate before network/tools (R09-02) ----

test('CLI modes consult the consent store and deny without a valid record (R09-02)', async (t) => {
  const { store } = memoryStore();
  const counting = countingStore(store);
  const runDir = await mkdtempAsync(join(tmpdir(), 'r09-modes-'));
  t.after(() => rm(runDir, { recursive: true, force: true }));

  await assert.rejects(
    runDetailLab({ target: 'http://127.0.0.1:3000/', runDir, tools: ['nuclei'], consentStore: counting }),
    /同意記録/,
  );
  await assert.rejects(
    runSimple({ target: 'https://aigent-ace.com/', runDir, consentStore: counting }),
    /同意記録/,
  );
  await assert.rejects(
    runTls({ target: 'https://aigent-ace.com/', runDir, consentStore: counting }),
    /同意記録/,
  );
  assert.ok(counting.counts.loadByHost >= 3, 'every CLI mode read the ledger');
});

test('CLI detail lab proceeds past the gate with a valid lab record (R09-02)', async (t) => {
  const { store } = memoryStore();
  await addRecord(store, { id: 'lab-content', host: '127.0.0.1', kinds: ['content-check'] });
  const runDir = await mkdtempAsync(join(tmpdir(), 'r09-modes-lab-'));
  t.after(() => rm(runDir, { recursive: true, force: true }));
  // runDetailLab starts `nuclei` through PATH. If a real nuclei is installed
  // (with templates), this would run a full scan and wait on it, so the
  // result would depend on the host. PATH is limited to a test-owned
  // directory holding a deterministic stub that records its launch and
  // exits non-zero: the tool stage is reached and recorded as a failed run,
  // whether or not nuclei is installed.
  const binDir = await mkdtempAsync(join(tmpdir(), 'r09-nuclei-stub-'));
  const invokedFile = join(binDir, 'nuclei.invoked');
  await writeFile(join(binDir, 'nuclei'), `#!/bin/sh\n: > '${invokedFile}'\nexit 2\n`, { mode: 0o755 });
  const originalPath = process.env['PATH'];
  process.env['PATH'] = binDir;
  t.after(async () => {
    if (originalPath === undefined) delete process.env['PATH'];
    else process.env['PATH'] = originalPath;
    await rm(binDir, { recursive: true, force: true });
  });
  const result = await runDetailLab({
    target: 'http://127.0.0.1:3000/', runDir, tools: ['nuclei'], consentStore: store,
  });
  assert.equal(result.runs.length, 1);
  const run = requireDefined(result.runs[0], 'nuclei run');
  assert.equal(run.label, 'nuclei');
  assert.equal(run.failed, true);
  assert.equal(existsSync(invokedFile), true, 'the nuclei stub was launched (tool stage reached)');
});

test('CLI consent helper is a no-op without a store (unchanged legacy behavior)', async () => {
  assert.equal(await resolveCliConsentRecord({ mode: 'simple', host: 'aigent-ace.com' }), null);
});

// ---- diagnose.mjs subprocess: ledger configured => denied before output ----

test('diagnose.mjs denies simple mode when the ledger has no record (R09-02)', async (t) => {
  const directory = await mkdtempAsync(join(tmpdir(), 'r09-cli-'));
  await chmod(directory, 0o700);
  const ledgerFile = join(directory, 'consent.json');
  const outDir = join(POC_ROOT, 'out');
  const outExisted = existsSync(outDir);
  if (!outExisted) mkdirSync(outDir, { mode: 0o700, recursive: true });
  const before = new Set(readdirSync(outDir));
  t.after(() => {
    for (const entry of readdirSync(outDir)) {
      if (!before.has(entry)) rmSync(join(outDir, entry), { recursive: true, force: true });
    }
    if (!outExisted) rmSync(outDir, { recursive: true, force: true });
    rm(directory, { recursive: true, force: true });
  });

  const env: NodeJS.ProcessEnv = { ...process.env, PORTFOLIO_CONSENT_FILE: ledgerFile };
  delete env['PORTFOLIO_CONSENT'];
  const run = spawnSync(
    process.execPath,
    ['bin/diagnose.mjs', '--mode', 'simple', '--target', 'https://aigent-ace.com/'],
    { cwd: POC_ROOT, env, encoding: 'utf8', timeout: 60_000 },
  );
  assert.equal(run.status, 1, run.stderr);
  assert.match(run.stderr, /同意記録/);
  const created = readdirSync(outDir).filter((entry) => !before.has(entry));
  assert.deepEqual(created, [], 'no run directory is created when consent is denied');
});
