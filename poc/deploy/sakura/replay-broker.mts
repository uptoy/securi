import { getOwnOrigin } from '../../src/own-host.mjs';
import { spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { chmod, lstat, unlink } from 'node:fs/promises';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createConnection } from 'node:net';
import { createInterface } from 'node:readline';
import type { Readable } from 'node:stream';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const UID = 1000;
const RUNTIME = '/run/securi-replay';
const SOCKET = RUNTIME + '/worker.sock';
const STATE = '/home/ubuntu/.local/share/securi';
const LOCK = STATE + '/diagnostic.lock';
const IMAGE = 'sha256:99280d18b71e0b4aa1badc39599007b1d5aeffb17308ab59c5231f63c63f5c40';
const DOCKER = '/usr/bin/docker';
const ENV: { PATH: string; HOME: string; DOCKER_CONFIG: string; SECURI_OWN_HOST?: string | undefined } = {
  PATH: '/usr/bin:/bin', HOME: '/home/ubuntu', DOCKER_CONFIG: RUNTIME,
  // Only SECURI_OWN_HOST passes through: spawned broker children resolve the
  // own origin (getOwnOrigin) from it. Unset stays unset (fails closed there).
  ...(process.env['SECURI_OWN_HOST'] !== undefined ? { SECURI_OWN_HOST: process.env['SECURI_OWN_HOST'] } : {}),
};
const INPUT_LIMIT = 2 * 1024 * 1024;
const OUTPUT_LIMIT = 64 * 1024;
const LEASE_LIFETIME = 120_000;
const LEASE_HEADER = 'x-securi-lease';
const LEASE_ID = /^[a-f0-9]{64}$/;
const MEMORY = 512 * 1024 * 1024;
const ASSET_TYPES: ReadonlySet<string> = new Set(['application/javascript', 'text/javascript', 'text/css', 'application/json', 'text/plain']);
const REQUEST_FIELDS = [
  'document', 'asset', 'scripts', 'runtimeInitiatedScripts', 'crossOrigin',
  'missingAsset', 'method', 'navigation', 'webSocket', 'overBudget',
];
const CAPABILITIES = {
  chromiumSandbox: 'disabled',
  processGuard: 'non-root-capabilities-empty-no-new-privileges-seccomp-filter',
  networkGuard: 'loopback-only-at-start',
  httpPolicy: 'fixture-only',
  serviceWorkers: 'blocked',
  webSockets: 'closed',
};
const WORKER_FAILURES: ReadonlySet<string> = new Set([
  'linux-required', 'non-root-required', 'loopback-only-network-required', 'restricted-process-required',
  'fixture-too-large', 'invalid-fixture', 'invalid-fixture-origin', 'invalid-fixture-asset',
  'interception-failed', 'worker-deadline', 'browser-replay-failed',
]);
const BROKER_FAILURES: ReadonlySet<string> = new Set([
  'broker-busy', 'broker-unavailable', 'broker-deadline', 'broker-output-invalid', 'broker-cleanup-failed',
]);
const RESULT_FAILURES: ReadonlySet<string> = new Set([...WORKER_FAILURES, ...BROKER_FAILURES]);

class BrokerError extends Error {}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function keys(value: unknown, required: readonly string[], optional: readonly string[] = []): boolean {
  if (!isRecord(value)) return false;
  return required.every(key => Object.hasOwn(value, key))
    && Object.keys(value).every(key => required.includes(key) || optional.includes(key));
}

function count(value: unknown, max: number): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= max;
}

function validateFixture(value: unknown): Buffer {
  if (!isRecord(value) || !keys(value, ['origin', 'html', 'assets'])) throw new Error('invalid fixture');
  const { origin, html, assets } = value;
  if (origin !== getOwnOrigin()
      || typeof html !== 'string' || !html.length || Buffer.byteLength(html) > 512 * 1024
      || !Array.isArray(assets) || assets.length > 48) throw new Error('invalid fixture');
  const seen = new Set<string>();
  for (const asset of assets) {
    if (!isRecord(asset) || !keys(asset, ['path', 'contentType', 'body'])) throw new Error('invalid asset');
    const { path, contentType, body } = asset;
    if (typeof path !== 'string' || path.length > 2048
        || typeof contentType !== 'string' || !ASSET_TYPES.has(contentType) || typeof body !== 'string'
        || Buffer.byteLength(body) > 128 * 1024) throw new Error('invalid asset');
    const parsed = new URL(path, getOwnOrigin());
    if (parsed.origin !== getOwnOrigin() || parsed.username || parsed.password || parsed.hash || parsed.pathname === '/'
        || parsed.pathname + parsed.search !== path || seen.has(path)) throw new Error('invalid asset path');
    seen.add(path);
  }
  const encoded = Buffer.from(JSON.stringify(value));
  if (encoded.length > INPUT_LIMIT) throw new Error('fixture too large');
  return encoded;
}

interface UnverifiedResult {
  schemaVersion: 1;
  mode: 'offline-fixture-replay';
  status: 'unverified';
  reason: string;
}

interface ObservedResult {
  schemaVersion: 1;
  mode: 'offline-fixture-replay';
  status: 'observed';
  observedMsAfterCommit: 600;
  requestLimit: 100;
  requests: Record<string, unknown>;
  cookies: Record<string, unknown>;
  capabilities: Record<string, unknown>;
  memory?: { source: string; peakBytes: number; limitBytes: number } | undefined;
}

type BrokerResult = UnverifiedResult | ObservedResult;

function unavailable(reason: string): UnverifiedResult {
  return { schemaVersion: 1, mode: 'offline-fixture-replay', status: 'unverified', reason };
}

function validateResult(value: unknown, failures: ReadonlySet<string> = WORKER_FAILURES): value is BrokerResult {
  if (!isRecord(value) || value['schemaVersion'] !== 1 || value['mode'] !== 'offline-fixture-replay') return false;
  const common = ['schemaVersion', 'mode', 'status'];
  if (value['status'] === 'unverified') {
    return keys(value, [...common, 'reason']) && typeof value['reason'] === 'string' && failures.has(value['reason']);
  }
  if (value['status'] !== 'observed' || !keys(value, [
    ...common, 'observedMsAfterCommit', 'requestLimit', 'requests', 'cookies', 'capabilities',
  ], ['memory']) || value['observedMsAfterCommit'] !== 600 || value['requestLimit'] !== 100) return false;

  const { requests, cookies, capabilities, memory } = value;
  if (!isRecord(requests) || !keys(requests, REQUEST_FIELDS) || requests['document'] !== 1
      || !REQUEST_FIELDS.filter(key => key !== 'overBudget').every(key => count(requests[key], 100))
      || typeof requests['overBudget'] !== 'boolean') return false;
  if (!isRecord(cookies) || !keys(cookies, ['total', 'truncated', 'attributes'])) return false;
  const total = cookies['total'];
  const attributes = cookies['attributes'];
  if (!count(total, 1_000) || cookies['truncated'] !== (total > 32) || !Array.isArray(attributes)
      || attributes.length !== Math.min(total, 32)
      || !attributes.every(item => isRecord(item) && keys(item, ['secure', 'httpOnly', 'sameSite', 'persistent'])
        && ['secure', 'httpOnly', 'persistent'].every(key => typeof item[key] === 'boolean')
        && typeof item['sameSite'] === 'string' && ['Strict', 'Lax', 'None'].includes(item['sameSite']))) return false;
  if (!isRecord(capabilities) || !keys(capabilities, Object.keys(CAPABILITIES), ['chromiumVersion'])
      || Object.entries(CAPABILITIES).some(([key, expected]) => capabilities[key] !== expected)
      || (Object.hasOwn(capabilities, 'chromiumVersion')
        && (typeof capabilities['chromiumVersion'] !== 'string' || !/^\d{1,4}(?:\.\d{1,6}){3}$/.test(capabilities['chromiumVersion'])))) return false;
  return memory === undefined || (isRecord(memory) && keys(memory, ['source', 'peakBytes', 'limitBytes'])
    && memory['source'] === 'container-cgroup-v2' && memory['limitBytes'] === MEMORY
    && count(memory['peakBytes'], MEMORY));
}

interface ExecuteOptions {
  input?: string | Buffer | undefined;
  timeout?: number | undefined;
  maximum?: number | undefined;
}

interface ExecuteResult {
  code: number | null;
  text: string;
}

function execute(file: string, args: readonly string[], { input, timeout, maximum = OUTPUT_LIMIT }: ExecuteOptions = {}): Promise<ExecuteResult> {
  return new Promise<ExecuteResult>((resolve, reject) => {
    const child = spawn(file, args, { env: ENV, stdio: ['pipe', 'pipe', 'ignore'] });
    const chunks: Buffer[] = [];
    let bytes = 0;
    let failure: BrokerError | undefined;
    const fail = (reason: string): void => {
      failure ??= new BrokerError(reason);
      child.kill('SIGKILL');
    };
    const timer = setTimeout(() => { fail('broker-deadline'); }, timeout);
    child.stdout.on('data', (chunk: Buffer) => {
      bytes += chunk.length;
      if (bytes > maximum) fail('broker-output-invalid');
      else chunks.push(chunk);
    });
    child.once('error', () => { failure ??= new BrokerError('broker-unavailable'); });
    child.stdin.on('error', () => {});
    child.stdin.end(input);
    child.once('close', (code) => {
      clearTimeout(timer);
      if (failure) reject(failure);
      else resolve({ code, text: Buffer.concat(chunks).toString('utf8') });
    });
  });
}

function docker(args: readonly string[], options: ExecuteOptions): Promise<ExecuteResult> {
  return execute(DOCKER, ['--host', 'unix:///var/run/docker.sock', ...args], options);
}

async function readBody(stream: Readable, timeout: number, expectedLength?: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let bytes = 0;
  return new Promise<Buffer>((resolve, reject) => {
    let finished = false;
    const timer = setTimeout(() => { finish(new Error('input deadline')); }, timeout);
    function finish(error: Error | null): void {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      stream.off('data', collect);
      stream.off('end', ended);
      stream.off('error', finish);
      stream.off('aborted', aborted);
      if (error) {
        stream.on('error', () => {});
        stream.pause();
        reject(error);
      } else resolve(Buffer.concat(chunks, bytes));
    }
    function aborted(): void { finish(new Error('input aborted')); }
    function ended(): void {
      finish(bytes === 0 || (expectedLength !== undefined && bytes !== expectedLength) ? new Error('invalid length') : null);
    }
    function collect(chunk: Buffer): void {
      bytes += chunk.length;
      if (bytes > INPUT_LIMIT || (expectedLength !== undefined && bytes > expectedLength)) finish(new Error('input too large'));
      else chunks.push(chunk);
    }
    stream.on('data', collect);
    stream.once('end', ended);
    stream.once('error', finish);
    stream.once('aborted', aborted);
  });
}

// The host flock process holds the shared lock until this child finishes cleanup.
async function worker(input: Buffer): Promise<BrokerResult> {
  const container = 'securi-replay-' + randomUUID();
  let createAttempted = false;
  let result: BrokerResult;
  try {
    const inspect = await docker([
      'image', 'inspect', '--format', '{{.Id}} {{.Os}}/{{.Architecture}} {{.Config.User}} {{json .Config.Entrypoint}}', IMAGE,
    ], { timeout: 800, maximum: 512 });
    if (inspect.code !== 0 || inspect.text.trim() !== IMAGE + ' linux/amd64 1001:1001 ["node","/replay/worker.mjs"]') {
      throw new BrokerError('broker-unavailable');
    }
    createAttempted = true;
    const creation = await docker([
      'create', '--interactive', '--pull=never', '--platform', 'linux/amd64', '--name', container,
      '--init', '--network', 'none', '--user', '1001:1001', '--cap-drop', 'ALL',
      '--security-opt', 'no-new-privileges', '--read-only', '--tmpfs', '/tmp:rw,nosuid,nodev,size=96m',
      '--pids-limit', '128', '--memory', '512m', '--memory-swap', '512m', '--cpus', '1',
      '--log-driver', 'json-file', '--log-opt', 'max-size=10m', '--log-opt', 'max-file=3',
      ...(ENV.SECURI_OWN_HOST !== undefined ? ['-e', `SECURI_OWN_HOST=${ENV.SECURI_OWN_HOST}`] : []),
      IMAGE,
    ], { timeout: 1_100, maximum: 512 });
    if (creation.code !== 0 || !/^[a-f0-9]{64}$/.test(creation.text.trim())) {
      throw new BrokerError('broker-unavailable');
    }
    const execution = await docker(['start', '--attach', '--interactive', creation.text.trim()], { input, timeout: 11_500 });
    let parsed: unknown;
    try {
      parsed = JSON.parse(execution.text);
    } catch {
      throw new BrokerError('broker-output-invalid');
    }
    if (!validateResult(parsed) || execution.code !== (parsed.status === 'observed' ? 0 : 1)) {
      throw new BrokerError('broker-output-invalid');
    }
    result = parsed;
  } catch (error) {
    result = unavailable(error instanceof BrokerError ? error.message : 'broker-unavailable');
  } finally {
    if (createAttempted) {
      try {
        const cleanup = await docker(['rm', '--force', container], { timeout: 1_500, maximum: 512 });
        if (cleanup.code !== 0) result = unavailable('broker-cleanup-failed');
      } catch {
        result = unavailable('broker-cleanup-failed');
      }
    }
  }
  return result;
}

async function standaloneWorker(): Promise<BrokerResult> {
  let input: Buffer;
  try {
    input = validateFixture(JSON.parse((await readBody(process.stdin, 500)).toString('utf8')));
  } catch {
    return unavailable('broker-unavailable');
  }
  return worker(input);
}

async function holdLease(): Promise<void> {
  const expires = performance.now() + LEASE_LIFETIME;
  const commands = createInterface({ input: process.stdin, crlfDelay: Infinity, terminal: false });
  const timer = setTimeout(() => { commands.close(); }, LEASE_LIFETIME);
  let released = false;
  let replayed = false;
  let cleanupUncertain = false;
  process.stdout.on('error', () => {});
  console.log('ready');
  try {
    for await (const command of commands) {
      if (!command.length) {
        released = !cleanupUncertain;
        break;
      }
      if (replayed || performance.now() >= expires) break;
      replayed = true;
      let input: Buffer;
      try {
        if (Buffer.byteLength(command) > INPUT_LIMIT) throw new Error('invalid fixture');
        input = validateFixture(JSON.parse(command));
      } catch {
        console.log(JSON.stringify(unavailable('broker-unavailable')));
        continue;
      }
      const result = await worker(input);
      cleanupUncertain = result.status === 'unverified' && result.reason === 'broker-cleanup-failed';
      console.log(JSON.stringify(result));
    }
    // A disconnected parent may still have a public job running. Keep the lock
    // until expiration unless the parent explicitly released it.
    if (!released) await delay(Math.max(0, expires - performance.now()));
  } finally {
    clearTimeout(timer);
    commands.close();
    process.stdin.destroy();
  }
}

function send(response: ServerResponse, code: number, body: unknown): void {
  if (response.destroyed) return;
  const payload = JSON.stringify(body);
  response.writeHead(code, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(payload),
    'cache-control': 'no-store',
    connection: 'close',
  });
  response.end(payload);
}

async function lockedReplay(input: Buffer): Promise<BrokerResult> {
  const outcome = await execute('/usr/bin/flock', [
    '--nonblock', '--conflict-exit-code', '75', LOCK, process.execPath, fileURLToPath(import.meta.url), '--worker',
  ], { input, timeout: 15_900 });
  if (outcome.code === 75) return unavailable('broker-busy');
  if (outcome.code !== 0) return unavailable('broker-unavailable');
  const result: unknown = JSON.parse(outcome.text);
  return validateResult(result, RESULT_FAILURES) ? result : unavailable('broker-output-invalid');
}

interface Lease {
  id: string;
  granted: boolean;
  closing: boolean;
  replayed: boolean;
  close: () => Promise<void>;
  replay: (input: Buffer) => Promise<BrokerResult>;
}

function leaseIsClosing(lease: Lease): boolean {
  return lease.closing;
}

function leaseIsReplayed(lease: Lease): boolean {
  return lease.replayed;
}

function startLease(): { lease: Lease; ready: Promise<void>; done: Promise<void> } {
  const processChild = spawn('/usr/bin/flock', [
    '--nonblock', '--conflict-exit-code', '75', LOCK, process.execPath, fileURLToPath(import.meta.url), '--lease-holder',
  ], { env: ENV, stdio: ['pipe', 'pipe', 'ignore'] });
  const childStdin = processChild.stdin;
  const childStdout = processChild.stdout;
  childStdin.on('error', () => {});
  processChild.on('error', () => {});
  const lease: Lease = {
    id: randomBytes(32).toString('hex'),
    granted: false,
    closing: false,
    replayed: false,
    close: () => Promise.resolve(),
    replay: () => Promise.resolve(unavailable('broker-unavailable')),
  };
  let result: ((value: BrokerResult) => void) | undefined;
  let buffered = '';
  let resolveReady: () => void = () => {};
  let rejectReady: (error: Error) => void = () => {};
  let expiry: NodeJS.Timeout | undefined;
  const ready = new Promise<void>((resolve, reject) => { resolveReady = resolve; rejectReady = reject; });
  const readyTimer = setTimeout(() => {
    rejectReady(new BrokerError('broker-deadline'));
    lease.close().catch(() => {});
  }, 1_000);
  const done = new Promise<void>(resolve => {
    processChild.once('close', (code) => {
      clearTimeout(readyTimer);
      clearTimeout(expiry);
      rejectReady(new BrokerError(code === 75 ? 'broker-busy' : 'broker-unavailable'));
      result?.(unavailable('broker-unavailable'));
      resolve();
    });
  });
  lease.close = () => {
    if (!lease.closing) {
      lease.closing = true;
      childStdin.end('\n');
    }
    return done;
  };
  childStdout.setEncoding('utf8').on('data', (chunk: string) => {
      buffered += chunk;
      if (Buffer.byteLength(buffered) > OUTPUT_LIMIT) {
        result?.(unavailable('broker-output-invalid'));
        buffered = '';
        lease.close().catch(() => {});
        return;
      }
      let end: number;
      while ((end = buffered.indexOf('\n')) >= 0) {
        const line = buffered.slice(0, end);
        buffered = buffered.slice(end + 1);
        if (!lease.granted && !lease.closing && line === 'ready') {
          clearTimeout(readyTimer);
          lease.granted = true;
          expiry = setTimeout(() => { lease.close().catch(() => {}); }, LEASE_LIFETIME);
          resolveReady();
        } else if (result) {
          try {
            const record: unknown = JSON.parse(line);
            result(validateResult(record, RESULT_FAILURES) ? record : unavailable('broker-output-invalid'));
          } catch {
            result(unavailable('broker-output-invalid'));
          }
        } else {
          lease.close().catch(() => {});
        }
      }
    });
  lease.replay = (input) => {
    lease.replayed = true;
    return new Promise<BrokerResult>(resolve => {
      const timer = setTimeout(() => {
        result?.(unavailable('broker-deadline'));
        lease.close().catch(() => {});
      }, 15_000);
      result = (value) => {
        clearTimeout(timer);
        result = undefined;
        resolve(value);
      };
      childStdin.write(input);
      childStdin.write('\n');
    });
  };
  return { lease, ready, done };
}

function noBody(request: IncomingMessage): boolean {
  const lengths = request.headersDistinct['content-length'];
  return request.headers['transfer-encoding'] === undefined
    && (lengths === undefined || (lengths.length === 1 && lengths[0] === '0'));
}

async function prepareSocket(): Promise<void> {
  const directory = await lstat(RUNTIME);
  const stateDirectory = await lstat(STATE);
  const lock = await lstat(LOCK);
  if (!directory.isDirectory() || directory.uid !== UID || (directory.mode & 0o777) !== 0o700
      || !stateDirectory.isDirectory() || stateDirectory.uid !== UID || (stateDirectory.mode & 0o777) !== 0o700
      || !lock.isFile() || lock.uid !== UID) throw new Error('Invalid broker directories or lock.');
  const old = await lstat(SOCKET).catch((error: unknown) => {
    if (!isRecord(error) || error['code'] !== 'ENOENT') throw error;
    return null;
  });
  if (!old) return;
  if (!old.isSocket() || old.uid !== UID || (old.mode & 0o777) !== 0o600) throw new Error('Invalid existing broker socket.');
  const unused = await new Promise<boolean>(resolve => {
    const probe = createConnection({ path: SOCKET });
    const done = (available: boolean): void => { probe.destroy(); resolve(available); };
    probe.once('connect', () => { done(false); });
    probe.once('error', (error: NodeJS.ErrnoException) => { done(error.code === 'ECONNREFUSED'); });
    probe.setTimeout(200, () => { done(false); });
  });
  const current = await lstat(SOCKET);
  if (!unused || current.ino !== old.ino || current.dev !== old.dev) throw new Error('Broker socket is already active.');
  await unlink(SOCKET);
}

async function serve(): Promise<void> {
  await prepareSocket();
  let busy = false;
  let currentLease: Lease | undefined;
  const server = createServer({
    maxHeaderSize: 4096, headersTimeout: 2_000, requestTimeout: 3_000,
    connectionsCheckingInterval: 500, keepAliveTimeout: 500,
  }, (request, response) => { handleRequest(request, response).catch(() => { console.error('Replay broker request handler failed.'); }); });

async function handleRequest(request: IncomingMessage, response: ServerResponse): Promise<void> {
    if (request.method !== 'POST' || request.url === undefined || !['/lease', '/release', '/replay'].includes(request.url)) {
      send(response, 404, unavailable('broker-unavailable'));
      return;
    }
    const supplied = request.headersDistinct[LEASE_HEADER];
    const suppliedId = supplied !== undefined && supplied.length === 1 ? supplied[0] : undefined;
    const ownLease: Lease | null = suppliedId !== undefined && LEASE_ID.test(suppliedId)
      && currentLease !== undefined && currentLease.granted && currentLease.id === suppliedId ? currentLease : null;
    if (request.url === '/lease') {
      if (!noBody(request) || supplied !== undefined) {
        send(response, 400, unavailable('broker-unavailable'));
      } else if (currentLease) {
        response.setHeader('Retry-After', '10');
        send(response, 503, unavailable('broker-busy'));
      } else {
        const { lease, ready, done } = startLease();
        currentLease = lease;
        done.then(() => { if (currentLease === lease) currentLease = undefined; }).catch(() => {});
        try {
          await ready;
          if (response.destroyed) lease.close().catch(() => {});
          else send(response, 200, { lease: lease.id });
        } catch (error) {
          response.setHeader('Retry-After', '10');
          send(response, 503, unavailable(error instanceof BrokerError ? error.message : 'broker-unavailable'));
        }
      }
      return;
    }
    if (request.url === '/release' && ownLease === null) {
      send(response, 403, unavailable('broker-unavailable'));
      return;
    }
    if (request.url !== '/release' && supplied !== undefined && ownLease === null) {
      send(response, 403, unavailable('broker-unavailable'));
      return;
    }
    if (request.url === '/release') {
      if (!noBody(request)) send(response, 400, unavailable('broker-unavailable'));
      else if (ownLease !== null) {
        await ownLease.close();
        if (!response.destroyed) response.writeHead(204, { 'cache-control': 'no-store', connection: 'close' }).end();
      } else {
        send(response, 403, unavailable('broker-unavailable'));
      }
      return;
    }
    if (ownLease?.closing === true || ownLease?.replayed === true) {
      send(response, 403, unavailable('broker-unavailable'));
      return;
    }
    if (busy) {
      send(response, 503, unavailable('broker-busy'));
      return;
    }
    const lengths = request.headersDistinct['content-length'];
    const lengthHeader = lengths !== undefined && lengths.length === 1 ? lengths[0] : undefined;
    const length = lengthHeader !== undefined && /^[1-9]\d{0,6}$/.test(lengthHeader) ? Number(lengthHeader) : NaN;
    if (!count(length, INPUT_LIMIT) || Boolean(request.headers['transfer-encoding'])
        || !/^application\/json(?:;\s*charset=utf-8)?$/i.test(request.headers['content-type'] ?? '')) {
      send(response, Number.isFinite(length) && length > INPUT_LIMIT ? 413 : 400, unavailable('broker-unavailable'));
      return;
    }
    busy = true;
    try {
      let input: Buffer;
      try {
        input = validateFixture(JSON.parse((await readBody(request, 2_000, length)).toString('utf8')));
      } catch {
        send(response, 400, unavailable('broker-unavailable'));
        return;
      }
      if (ownLease && (ownLease !== currentLease || leaseIsClosing(ownLease) || leaseIsReplayed(ownLease))) {
        send(response, 403, unavailable('broker-unavailable'));
        return;
      }
      const result = await (ownLease ? ownLease.replay(input) : lockedReplay(input));
      send(response, result.status === 'unverified' && result.reason === 'broker-busy' ? 503 : 200, result);
    } catch (error) {
      send(response, 503, unavailable(error instanceof BrokerError ? error.message : 'broker-unavailable'));
    } finally {
      busy = false;
    }
}
  server.maxRequestsPerSocket = 1;
  server.maxConnections = 4;
  for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, () => server.close());
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(SOCKET, resolve);
  });
  try {
    await chmod(SOCKET, 0o600);
  } catch (error) {
    server.close();
    throw error;
  }
}

try {
  if (process.platform !== 'linux' || process.getuid?.() !== UID) throw new Error('Invalid broker process identity.');
  process.umask(0o177);
  if (process.argv.length === 3 && process.argv[2] === '--worker') console.log(JSON.stringify(await standaloneWorker()));
  else if (process.argv.length === 3 && process.argv[2] === '--lease-holder') await holdLease();
  else if (process.argv.length === 2) await serve();
  else throw new Error('Invalid broker arguments.');
} catch {
  console.error('Replay broker could not start.');
  process.exitCode = 1;
}
