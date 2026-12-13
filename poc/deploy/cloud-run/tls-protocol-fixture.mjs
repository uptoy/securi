import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer as createTlsServer } from 'node:tls';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const started = () => performance.now();
const env = { PATH: '/usr/bin:/bin', LANG: 'C' };
const startup = await mkdtemp(join(tmpdir(), 'tls-fixture-'));
const keyPath = join(startup, 'key.pem');
const certificatePath = join(startup, 'cert.pem');
let tls;
let receipt;
let phase = 'certificate';
try {
  await exec('/usr/bin/openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-keyout', keyPath, '-out', certificatePath,
  ], { env, timeout: 4000 });
  tls = createTlsServer({
    key: await readFile(keyPath), cert: await readFile(certificatePath),
    minVersion: 'TLSv1.2', maxVersion: 'TLSv1.3', handshakeTimeout: 2000,
  }, socket => socket.end('HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n'));
  phase = 'listener';
  await new Promise((resolve, reject) => {
    tls.once('error', reject);
    tls.listen(0, '127.0.0.1', resolve);
  });
  const outputFile = join(startup, 'protocols.json');
  const start = started();
  phase = 'testssl';
  try {
    await exec('/bin/bash', [
    '/opt/testssl/testssl.sh', '--protocols', '--ssl-native', '--nodns=none', '--warnings=batch',
    '--openssl=/usr/bin/openssl', '--socket-timeout=2', '--openssl-timeout=3',
    '--color=0', '--jsonfile', outputFile,
    `127.0.0.1:${tls.address().port}`,
    ], { env, timeout: 45000, maxBuffer: 128 * 1024 });
  } catch (error) {
    if (error.code !== 1 || error.signal || error.killed) throw error;
    // A local OpenSSL without all legacy protocols can return a test warning.
    // Verify the completed JSON and positive modern observations before accepting it.
  }
  const elapsedMs = Math.round(started() - start);
  phase = 'output';
  const raw = JSON.parse(await readFile(outputFile, 'utf8'));
  const protocols = Object.fromEntries(['TLS1_2', 'TLS1_3'].map(id => {
    const rows = raw.filter(row => row.id === id);
    return [id, rows.length === 1 && /^offered\b/i.test(rows[0].finding)];
  }));
  const times = raw.filter(row => row.id === 'scanTime');
  const scanCompleted = times.length === 1 && times[0].severity === 'INFO' && /^\d+$/.test(times[0].finding)
    && !raw.some(row => row.severity === 'FATAL' || row.id === 'scanProblem');
  receipt = { scope: 'fixed-loopback-tls-protocol-fixture', elapsedMs, protocols, scanCompleted,
    passed: scanCompleted && Object.values(protocols).every(Boolean) };
  if (!receipt.passed) {
    receipt.protocolEvidence = raw.filter(row => ['TLS1_2', 'TLS1_3'].includes(row.id))
      .map(({ id, severity, finding }) => ({ id, severity, finding: String(finding).slice(0, 160) }));
  }
} catch (error) {
  receipt = { scope: 'fixed-loopback-tls-protocol-fixture', passed: false, phase,
    exitCode: Number.isInteger(error.code) ? error.code : null };
} finally {
  tls?.close();
  await rm(startup, { recursive: true, force: true });
}

createServer((request, response) => {
  if (request.method !== 'GET' || request.url !== '/fixture') {
    response.writeHead(404).end();
    return;
  }
  response.writeHead(receipt.passed ? 200 : 503, { 'content-type': 'application/json' });
  response.end(JSON.stringify({ revision: process.env.K_REVISION, ...receipt }));
}).listen(Number(process.env.PORT ?? 8080), '0.0.0.0');
