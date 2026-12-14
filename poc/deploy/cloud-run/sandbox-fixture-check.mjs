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

export function checkSyntheticReplay({ env = process.env, execute = execFileSync, id = randomUUID } = {}) {
  if (env.PORTFOLIO_SANDBOX_CANARY !== '1' || env.K_SERVICE !== SERVICE
      || !/^portfolio-sandbox-canary-[a-z0-9-]{1,48}$/.test(env.K_REVISION ?? '')) {
    throw new Error('This check requires the dedicated, opted-in Cloud Run canary.');
  }
  const nonce = id();
  if (!/^[a-f0-9-]{36}$/.test(nonce)) throw new Error('Unexpected sandbox identifier.');
  const session = 'replay-' + nonce;
  const options = { env: SANDBOX_ENV, timeout: 20_000, maxBuffer: 64 * 1024, stdio: ['pipe', 'pipe', 'ignore'] };
  const started = performance.now();
  let value;
  try {
    const output = execute('sandbox', ['do', '--template=' + TEMPLATE, '--write=false',
      '--sandbox-name=' + session, '--stderr=false', '--', 'node', '/replay/worker.mjs'], { ...options, input: FIXTURE });
    value = JSON.parse(output);
  } catch (error) {
    try {
      execute('sandbox', ['delete', '--force', session], { ...options, timeout: 4_000, stdio: 'ignore' });
    } catch {
      // do tears down uneventful sessions itself; a delete may find nothing.
    }
    let reason;
    try {
      const report = JSON.parse(error.stdout ?? '');
      if (report?.status === 'unverified' && WORKER_FAILURES.has(report.reason)) reason = report.reason;
    } catch {
      // The launcher can fail without worker output.
    }
    throw new Error(reason ?? 'Sandbox did not complete the fixed, read-only replay check.', { cause: error });
  }
  const cookie = value?.cookies?.attributes?.[0];
  if (value?.schemaVersion !== 1 || value.mode !== 'offline-fixture-replay' || value.status !== 'observed'
      || value.requests?.document !== 1 || value.requests.asset !== 1 || value.requests.scripts !== 1
      || value.requests.overBudget !== false || value.cookies?.total !== 1 || value.cookies.truncated !== false
      || value.cookies.attributes?.length !== 1
      || cookie?.secure !== true || cookie.httpOnly !== false || cookie.sameSite !== 'Strict' || cookie.persistent !== false
      || value.capabilities?.processGuard !== 'non-root-capabilities-empty-no-new-privileges-seccomp-filter'
      || value.capabilities.networkGuard !== 'loopback-only-at-start') {
    throw new Error('Replay or startup isolation evidence did not match the synthetic fixture.');
  }
  const memory = value.memory;
  const validMemory = memory?.source === 'container-cgroup-v2'
    && Number.isSafeInteger(memory.peakBytes) && memory.peakBytes > 0
    && Number.isSafeInteger(memory.limitBytes) && memory.limitBytes >= memory.peakBytes;
  return {
    scope: 'synthetic-fixture-characterization',
    revision: env.K_REVISION,
    template: TEMPLATE,
    fixtureResult: 'observed',
    documentRequests: 1,
    servedScriptAssets: 1,
    cookieAttributeObservations: 1,
    elapsedMs: Math.round(performance.now() - started),
    workerMemory: validMemory ? { peakBytes: memory.peakBytes, limitBytes: memory.limitBytes } : null,
    independentCloudIsolation: 'unverified',
    releaseDecision: 'hold',
  };
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  try {
    if (process.argv.length !== 2) throw new Error('This command takes no arguments.');
    console.log(JSON.stringify(checkSyntheticReplay()));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
