import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer as createTlsServer, type Server as TlsServer } from 'node:tls';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const started = () => performance.now();
const env = { PATH: '/usr/bin:/bin', LANG: 'C' };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

interface ProtocolEvidence {
  readonly id: unknown;
  readonly severity: unknown;
  readonly finding: string;
}

interface ScanReceipt {
  readonly scope: 'fixed-loopback-tls-protocol-fixture';
  readonly elapsedMs: number;
  readonly protocols: Record<string, boolean>;
  readonly scanCompleted: boolean;
  readonly passed: boolean;
  protocolEvidence?: readonly ProtocolEvidence[];
}

interface FailureReceipt {
  readonly scope: 'fixed-loopback-tls-protocol-fixture';
  readonly passed: false;
  readonly phase: string;
  readonly exitCode: number | null;
  protocolEvidence?: readonly ProtocolEvidence[];
}

type FixtureReceipt = ScanReceipt | FailureReceipt;

const startup = await mkdtemp(join(tmpdir(), 'tls-fixture-'));
const keyPath = join(startup, 'key.pem');
const certificatePath = join(startup, 'cert.pem');
let tls: TlsServer | undefined;
let receipt: FixtureReceipt;
let phase = 'certificate';
try {
  await exec('/usr/bin/openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-keyout', keyPath, '-out', certificatePath,
  ], { env, timeout: 4000 });
  const server = createTlsServer({
    key: await readFile(keyPath), cert: await readFile(certificatePath),
    minVersion: 'TLSv1.2', maxVersion: 'TLSv1.3', handshakeTimeout: 2000,
  }, socket => socket.end('HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n'));
  tls = server;
  phase = 'listener';
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const outputFile = join(startup, 'protocols.json');
  const start = started();
  phase = 'testssl';
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('TLS fixture listener has no TCP address.');
  try {
    await exec('/bin/bash', [
    '/opt/testssl/testssl.sh', '--protocols', '--ssl-native', '--nodns=none', '--warnings=batch',
    '--openssl=/usr/bin/openssl', '--socket-timeout=2', '--openssl-timeout=3',
    '--color=0', '--jsonfile', outputFile,
    `127.0.0.1:${String(address.port)}`,
    ], { env, timeout: 45000, maxBuffer: 128 * 1024 });
  } catch (error) {
    if (!isRecord(error) || error['code'] !== 1 || Boolean(error['signal']) || Boolean(error['killed'])) throw error;
    // A local OpenSSL without all legacy protocols can return a test warning.
    // Verify the completed JSON and positive modern observations before accepting it.
  }
  const elapsedMs = Math.round(started() - start);
  phase = 'output';
  const parsed: unknown = JSON.parse(await readFile(outputFile, 'utf8'));
  if (!Array.isArray(parsed)) throw new Error('TLS fixture scan output is not an array.');
  const entries: readonly unknown[] = parsed;
  const raw: readonly Record<string, unknown>[] = entries.filter(isRecord);
  const protocols = Object.fromEntries(['TLS1_2', 'TLS1_3'].map((id): [string, boolean] => {
    const rows = raw.filter(row => row['id'] === id);
    const first = rows[0];
    return [id, rows.length === 1 && first !== undefined && /^offered\b/i.test(String(first['finding']))];
  }));
  const times = raw.filter(row => row['id'] === 'scanTime');
  const firstTime = times[0];
  const scanCompleted = times.length === 1 && firstTime !== undefined && firstTime['severity'] === 'INFO' && /^\d+$/.test(String(firstTime['finding']))
    && !raw.some(row => row['severity'] === 'FATAL' || row['id'] === 'scanProblem');
  receipt = { scope: 'fixed-loopback-tls-protocol-fixture', elapsedMs, protocols, scanCompleted,
    passed: scanCompleted && Object.values(protocols).every(Boolean) };
  if (!receipt.passed) {
    receipt.protocolEvidence = raw.filter(row => row['id'] === 'TLS1_2' || row['id'] === 'TLS1_3')
      .map(({ id, severity, finding }) => ({ id, severity, finding: String(finding).slice(0, 160) }));
  }
} catch (error) {
  const code: unknown = isRecord(error) ? error['code'] : undefined;
  receipt = { scope: 'fixed-loopback-tls-protocol-fixture', passed: false, phase,
    exitCode: typeof code === 'number' && Number.isInteger(code) ? code : null };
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
  response.end(JSON.stringify({ revision: process.env['K_REVISION'], ...receipt }));
}).listen(Number(process.env['PORT'] ?? 8080), '0.0.0.0');
