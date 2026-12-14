import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { runRetireOffline } from './engine-retire.mjs';

const scope = 'approved-javascript-archive';
const manifest = JSON.parse(readFileSync('/approved/manifest.json', 'utf8'));
const { files, archive } = manifest;
if (process.getuid() === 0 || !process.allowedNodeEnvironmentFlags.has('--allow-net')
    || !new RegExp(`^simple-${(process.env.SECURI_OWN_HOST ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}_-\\d{8}-\\d{6}$`).test(archive ?? '')
    || !Array.isArray(files) || !files.length || files.length > 16
    || files.some(({ name, sha256 }) => !/^\d{2}\.js$/.test(name) || !/^[a-f0-9]{64}$/.test(sha256))) {
  throw new Error('Invalid approved Retire.js archive configuration.');
}

let pending;
async function analyze() {
  const start = performance.now();
  const result = await runRetireOffline(files.map(({ name }) => `/approved/scripts/${name}`));
  if (!result.tool.nodeNetworkDenied || result.inputs.length !== files.length
      || result.inputs.some(({ sha256 }, index) => sha256 !== files[index].sha256)) {
    throw new Error('Unexpected Retire.js execution provenance.');
  }
  return {
    scope, revision: process.env.K_REVISION, archive, version: result.version, repository: result.repository,
    nodeNetworkDenied: result.tool.nodeNetworkDenied, inputs: result.inputs,
    detectedInputs: result.detectedInputs, cves: [...new Set(
      [...result.confirmed, ...result.candidates, ...result.indeterminate].flatMap(row => row.cves),
    )].sort(), elapsedMs: Math.round(performance.now() - start),
  };
}

createServer(async (request, response) => {
  if (request.method !== 'POST' || request.url !== '/approved-scripts') {
    response.writeHead(404).end();
    return;
  }
  try {
    const result = await (pending ??= analyze());
    response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    response.end(JSON.stringify(result));
  } catch {
    response.writeHead(503, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    response.end(JSON.stringify({ scope, status: 'unverified' }));
  }
}).listen(Number(process.env.PORT ?? 8080), '0.0.0.0');
