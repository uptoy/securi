import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const SERVICE = 'portfolio-sandbox-canary';
const TEMPLATE = 'playwright-replay';
const FIXTURE = Buffer.from(JSON.stringify({
  html: '<!doctype html><title>Sandbox fixture</title><script src="/fixture.js"></script>',
  assets: [{ path: '/fixture.js', contentType: 'application/javascript', body: 'document.cookie = "sample=1; Secure; SameSite=Strict";' }],
}));
const SANDBOX_ENV = { PATH: '/usr/local/gcp/bin:/usr/local/bin:/usr/bin:/bin', LANG: 'C' };
const WORKER_FAILURES = new Set([
  'isolated-non-root-linux-required', 'restricted-process-required',
  'linux-required', 'non-root-required', 'loopback-only-network-required',
  'worker-deadline', 'browser-replay-failed',
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isUnknownArray(value: unknown): value is unknown[] {
  return Array.isArray(value);
}

function errorStdout(error: unknown): string {
  if (isRecord(error) && (typeof error['stdout'] === 'string' || Buffer.isBuffer(error['stdout']))) {
    return error['stdout'].toString();
  }
  return '';
}

export function checkSyntheticReplay({ env = process.env, execute = execFileSync, id = randomUUID }: { env?: NodeJS.ProcessEnv; execute?: typeof execFileSync; id?: () => string } = {}) {
  if (env['PORTFOLIO_SANDBOX_CANARY'] !== '1' || env['K_SERVICE'] !== SERVICE
      || !/^portfolio-sandbox-canary-[a-z0-9-]{1,48}$/.test(env['K_REVISION'] ?? '')) {
    throw new Error('This check requires the dedicated, opted-in Cloud Run canary.');
  }
  const nonce: string = id();
  if (!/^[a-f0-9-]{36}$/.test(nonce)) throw new Error('Unexpected sandbox identifier.');
  const session: string = 'replay-' + nonce;
  const options: { env: Record<string, string>; timeout: number; maxBuffer: number; stdio: ['pipe', 'pipe', 'ignore'] } = { env: SANDBOX_ENV, timeout: 20_000, maxBuffer: 64 * 1024, stdio: ['pipe', 'pipe', 'ignore'] };
  const started: number = performance.now();
  let value: unknown;
  try {
    const output: Buffer = execute('sandbox', ['do', '--template=' + TEMPLATE, '--write=false',
      '--sandbox-name=' + session, '--stderr=false', '--', 'node', '/replay/worker.mjs'], { ...options, input: FIXTURE });
    const parsed: unknown = JSON.parse(output.toString());
    value = parsed;
  } catch (error) {
    try {
      execute('sandbox', ['delete', '--force', session], { ...options, timeout: 4_000, stdio: 'ignore' });
    } catch {
      // do tears down uneventful sessions itself; a delete may find nothing.
    }
    let reason: string | undefined;
    try {
      const reportParsed: unknown = JSON.parse(errorStdout(error));
      const report: Record<string, unknown> | undefined = isRecord(reportParsed) ? reportParsed : undefined;
      const reportReason: unknown = report?.['reason'];
      if (report?.['status'] === 'unverified' && typeof reportReason === 'string' && WORKER_FAILURES.has(reportReason)) reason = reportReason;
    } catch {
      // The launcher can fail without worker output.
    }
    throw new Error(reason ?? 'Sandbox did not complete the fixed, read-only replay check.', { cause: error });
  }
  const record: Record<string, unknown> | undefined = isRecord(value) ? value : undefined;
  const requestsValue: unknown = record?.['requests'];
  const requests: Record<string, unknown> | undefined = isRecord(requestsValue) ? requestsValue : undefined;
  const cookiesValue: unknown = record?.['cookies'];
  const cookies: Record<string, unknown> | undefined = isRecord(cookiesValue) ? cookiesValue : undefined;
  const attributesValue: unknown = cookies?.['attributes'];
  const firstCookieValue: unknown = isUnknownArray(attributesValue) ? attributesValue[0] : undefined;
  const cookie: Record<string, unknown> | undefined = isRecord(firstCookieValue) ? firstCookieValue : undefined;
  const capabilitiesValue: unknown = record?.['capabilities'];
  const capabilities: Record<string, unknown> | undefined = isRecord(capabilitiesValue) ? capabilitiesValue : undefined;
  if (record?.['schemaVersion'] !== 1 || record['mode'] !== 'offline-fixture-replay' || record['status'] !== 'observed'
      || requests?.['document'] !== 1 || requests['asset'] !== 1 || requests['scripts'] !== 1
      || requests['overBudget'] !== false || cookies?.['total'] !== 1 || cookies['truncated'] !== false
      || !isUnknownArray(attributesValue) || attributesValue.length !== 1
      || cookie?.['secure'] !== true || cookie['httpOnly'] !== false || cookie['sameSite'] !== 'Strict' || cookie['persistent'] !== false
      || capabilities?.['processGuard'] !== 'non-root-capabilities-empty-no-new-privileges-seccomp-filter'
      || capabilities['networkGuard'] !== 'loopback-only-at-start') {
    throw new Error('Replay or startup isolation evidence did not match the synthetic fixture.');
  }
  const memoryValue: unknown = record['memory'];
  const memory: Record<string, unknown> | undefined = isRecord(memoryValue) ? memoryValue : undefined;
  const peakBytes: unknown = memory?.['peakBytes'];
  const limitBytes: unknown = memory?.['limitBytes'];
  const validMemory: boolean = memory?.['source'] === 'container-cgroup-v2'
    && typeof peakBytes === 'number' && Number.isSafeInteger(peakBytes) && peakBytes > 0
    && typeof limitBytes === 'number' && Number.isSafeInteger(limitBytes) && limitBytes >= peakBytes;
  return {
    scope: 'synthetic-fixture-characterization',
    revision: env['K_REVISION'],
    template: TEMPLATE,
    fixtureResult: 'observed',
    documentRequests: 1,
    servedScriptAssets: 1,
    cookieAttributeObservations: 1,
    elapsedMs: Math.round(performance.now() - started),
    workerMemory: validMemory ? { peakBytes, limitBytes } : null,
    independentCloudIsolation: 'unverified',
    releaseDecision: 'hold',
  };
}

const invokedPath: string | undefined = process.argv[1];
if (invokedPath !== undefined && pathToFileURL(resolve(invokedPath)).href === import.meta.url) {
  try {
    if (process.argv.length !== 2) throw new Error('This command takes no arguments.');
    console.log(JSON.stringify(checkSyntheticReplay()));
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
