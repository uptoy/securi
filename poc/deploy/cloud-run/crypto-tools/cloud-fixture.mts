import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { createServer } from 'node:http';

function isProcessIdFn(value: unknown): value is () => number {
  return typeof value === 'function';
}

const getuid: unknown = process.getuid;
const fixtures = '/fixtures';
const cases: readonly (readonly [string, string, number, string])[] = [
  ['ocsp', 'good.ocsp.der', 0, 'verified-good'],
  ['ocsp', 'revoked.ocsp.der', 1, 'verified-revoked'],
  ['ocsp', 'bad.der', 2, 'unverified'],
  ['crl', 'good.crl.der', 0, 'verified-not-listed'],
  ['crl', 'revoked.crl.der', 1, 'verified-revoked'],
  ['crl', 'bad.der', 2, 'unverified'],
];

interface FixtureResult {
  readonly tool: string;
  readonly input: string;
  readonly passed: boolean;
  readonly exit: number | null;
  readonly status: string;
  readonly elapsedMs: number;
}

function stdoutText(execution: SpawnSyncReturns<string>): string | undefined {
  return execution.stdout;
}

function verifyFixtures(): FixtureResult[] {
  return cases.map(([tool, input, expectedExit, expectedStatus]) => {
    const started = performance.now();
    const execution = spawnSync(`/usr/local/bin/verify-${tool}-offline`, [
      `${fixtures}/leaf.pem`, `${fixtures}/issuer.pem`, `${fixtures}/root.pem`, `${fixtures}/${input}`,
    ], { encoding: 'utf8', timeout: 2000, maxBuffer: 2048, env: { LANG: 'C' } });
    const stdout: string | undefined = stdoutText(execution);
    const passed = execution.status === expectedExit && stdout?.trim() === expectedStatus;
    return { tool, input, passed, exit: execution.status, status: passed ? expectedStatus : 'unverified',
      elapsedMs: Math.round(performance.now() - started) };
  });
}

let report: FixtureResult[] | undefined;
createServer((request, response) => {
  if (request.method !== 'POST' || request.url !== '/fixture') {
    response.writeHead(404).end();
    return;
  }
  if (!isProcessIdFn(getuid) || getuid() === 0) {
    response.writeHead(503).end();
    return;
  }
  report ??= verifyFixtures();
  response.writeHead(report.every(row => row.passed) ? 200 : 503, { 'content-type': 'application/json' });
  response.end(JSON.stringify({ revision: process.env['K_REVISION'], scope: 'synthetic-fixture', cases: report }));
}).listen(Number(process.env['PORT'] ?? 8080), '0.0.0.0');
