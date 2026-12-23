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
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function isUnknownArray(value) {
    return Array.isArray(value);
}
function errorStdout(error) {
    if (isRecord(error) && (typeof error['stdout'] === 'string' || Buffer.isBuffer(error['stdout']))) {
        return error['stdout'].toString();
    }
    return '';
}
export function checkSyntheticReplay({ env = process.env, execute = execFileSync, id = randomUUID } = {}) {
    if (env['PORTFOLIO_SANDBOX_CANARY'] !== '1' || env['K_SERVICE'] !== SERVICE
        || !/^portfolio-sandbox-canary-[a-z0-9-]{1,48}$/.test(env['K_REVISION'] ?? '')) {
        throw new Error('This check requires the dedicated, opted-in Cloud Run canary.');
    }
    const nonce = id();
    if (!/^[a-f0-9-]{36}$/.test(nonce))
        throw new Error('Unexpected sandbox identifier.');
    const session = 'replay-' + nonce;
    const options = { env: SANDBOX_ENV, timeout: 20_000, maxBuffer: 64 * 1024, stdio: ['pipe', 'pipe', 'ignore'] };
    const started = performance.now();
    let value;
    try {
        const output = execute('sandbox', ['do', '--template=' + TEMPLATE, '--write=false',
            '--sandbox-name=' + session, '--stderr=false', '--', 'node', '/replay/worker.mjs'], { ...options, input: FIXTURE });
        const parsed = JSON.parse(output.toString());
        value = parsed;
    }
    catch (error) {
        try {
            execute('sandbox', ['delete', '--force', session], { ...options, timeout: 4_000, stdio: 'ignore' });
        }
        catch {
            // do tears down uneventful sessions itself; a delete may find nothing.
        }
        let reason;
        try {
            const reportParsed = JSON.parse(errorStdout(error));
            const report = isRecord(reportParsed) ? reportParsed : undefined;
            const reportReason = report?.['reason'];
            if (report?.['status'] === 'unverified' && typeof reportReason === 'string' && WORKER_FAILURES.has(reportReason))
                reason = reportReason;
        }
        catch {
            // The launcher can fail without worker output.
        }
        throw new Error(reason ?? 'Sandbox did not complete the fixed, read-only replay check.', { cause: error });
    }
    const record = isRecord(value) ? value : undefined;
    const requestsValue = record?.['requests'];
    const requests = isRecord(requestsValue) ? requestsValue : undefined;
    const cookiesValue = record?.['cookies'];
    const cookies = isRecord(cookiesValue) ? cookiesValue : undefined;
    const attributesValue = cookies?.['attributes'];
    const firstCookieValue = isUnknownArray(attributesValue) ? attributesValue[0] : undefined;
    const cookie = isRecord(firstCookieValue) ? firstCookieValue : undefined;
    const capabilitiesValue = record?.['capabilities'];
    const capabilities = isRecord(capabilitiesValue) ? capabilitiesValue : undefined;
    if (record?.['schemaVersion'] !== 1 || record['mode'] !== 'offline-fixture-replay' || record['status'] !== 'observed'
        || requests?.['document'] !== 1 || requests['asset'] !== 1 || requests['scripts'] !== 1
        || requests['overBudget'] !== false || cookies?.['total'] !== 1 || cookies['truncated'] !== false
        || !isUnknownArray(attributesValue) || attributesValue.length !== 1
        || cookie?.['secure'] !== true || cookie['httpOnly'] !== false || cookie['sameSite'] !== 'Strict' || cookie['persistent'] !== false
        || capabilities?.['processGuard'] !== 'non-root-capabilities-empty-no-new-privileges-seccomp-filter'
        || capabilities['networkGuard'] !== 'loopback-only-at-start') {
        throw new Error('Replay or startup isolation evidence did not match the synthetic fixture.');
    }
    const memoryValue = record['memory'];
    const memory = isRecord(memoryValue) ? memoryValue : undefined;
    const peakBytes = memory?.['peakBytes'];
    const limitBytes = memory?.['limitBytes'];
    const validMemory = memory?.['source'] === 'container-cgroup-v2'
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
const invokedPath = process.argv[1];
if (invokedPath !== undefined && pathToFileURL(resolve(invokedPath)).href === import.meta.url) {
    try {
        if (process.argv.length !== 2)
            throw new Error('This command takes no arguments.');
        console.log(JSON.stringify(checkSyntheticReplay()));
    }
    catch (error) {
        console.error(error instanceof Error ? error.message : String(error));
        process.exitCode = 1;
    }
}
