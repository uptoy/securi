import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { TRIVY_INPUT, trivyEvidence, type TrivyEvidence } from './trivy-config-evidence.mjs';

/** 承認済みDockerfile設定検査の結果（検証済みの証跡、または未確認）。 */
interface ConfigAnalysis {
  scope: string;
  revision: string | undefined;
  evidence: TrivyEvidence | null;
  elapsedMs: number;
  exit: number | null;
}

const input = readFileSync(TRIVY_INPUT);
const inputHash = createHash('sha256').update(input).digest('hex');
if (process.getuid === undefined || process.getuid() === 0 || input.length === 0 || input.length > 128 * 1024
    || process.env['TRIVY_CONFIG_INPUT_SHA256'] !== inputHash) {
  throw new Error('Unapproved Trivy configuration input.');
}

let result: ConfigAnalysis | undefined;
createServer((request, response) => {
  if (request.method !== 'POST' || request.url !== '/approved-config') {
    response.writeHead(404).end();
    return;
  }
  if (!result) {
    const start = performance.now();
    const processResult = spawnSync('/usr/local/bin/trivy', [
      'config', '--disable-telemetry', '--skip-check-update', '--skip-version-check',
      '--misconfig-scanners', 'dockerfile', '--format', 'json', TRIVY_INPUT,
    ], { timeout: 25000, maxBuffer: 256 * 1024, env: { HOME: '/tmp', TRIVY_CACHE_DIR: '/tmp/trivy' } });
    result = {
      scope: 'approved-dockerfile-config',
      revision: process.env['K_REVISION'],
      evidence: processResult.status === 0 ? trivyEvidence([processResult.stdout], inputHash) : null,
      elapsedMs: Math.round(performance.now() - start),
      exit: processResult.status,
    };
  }
  response.writeHead(result.evidence !== null ? 200 : 503, { 'content-type': 'application/json' });
  response.end(JSON.stringify(result));
}).listen(Number(process.env['PORT'] ?? 8080), '0.0.0.0');
