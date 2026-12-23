import { getOwnOrigin } from '../../../src/own-host.mjs';
import { readFile, readdir } from 'node:fs/promises';
import { networkInterfaces } from 'node:os';
import { createConnection } from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';

const ORIGIN = 'https://replay.invalid';
const INPUT_LIMIT = 2 * 1024 * 1024;
const HTML_LIMIT = 512 * 1024;
const ASSET_LIMIT = 128 * 1024;
const REQUEST_LIMIT = 100;
const COOKIE_LIMIT = 32;
const OBSERVATION_MS = 600;
const ASSET_TYPES: ReadonlySet<string> = new Set(['application/javascript', 'text/javascript', 'text/css', 'application/json', 'text/plain']);
const PROCESS_CAPABILITIES: readonly string[] = ['CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'];
const SYNTHETIC = process.argv.length === 3 && process.argv[2] === '--synthetic-preflight';

interface ReplayAsset {
  contentType: string;
  body: string;
}

interface Fixture {
  html: string;
  assets: Map<string, ReplayAsset>;
  origin: string;
}

interface LaunchOptions {
  headless: boolean;
  chromiumSandbox: boolean;
  timeout: number;
  args: string[];
}

interface CookieLike {
  secure: boolean;
  httpOnly: boolean;
  sameSite?: string;
  expires: number;
}

interface PageLike {
  goto(url: string, options: { waitUntil: string; timeout: number }): Promise<unknown>;
  mainFrame(): unknown;
}

interface CdpRequestEvent {
  type: string;
  initiator?: { type: string };
}

interface CdpSessionLike {
  on(event: 'Network.requestWillBeSent', handler: (params: CdpRequestEvent) => void): void;
  send(method: 'Network.enable'): Promise<unknown>;
}

interface WebSocketRouteLike {
  close(options: { code: number; reason: string }): Promise<void>;
}

interface RequestLike {
  url(): string;
  method(): string;
  resourceType(): string;
  isNavigationRequest(): boolean;
  frame(): unknown;
}

interface FulfillOptions {
  status: number;
  contentType?: string;
  body?: string;
  headers: Record<string, string>;
}

interface RouteLike {
  request(): RequestLike;
  abort(): Promise<unknown>;
  fulfill(options: FulfillOptions): Promise<unknown>;
}

interface BrowserContextLike {
  newPage(): Promise<PageLike>;
  newCDPSession(page: PageLike): Promise<CdpSessionLike>;
  routeWebSocket(pattern: string, handler: (socket: WebSocketRouteLike) => Promise<void>): Promise<void>;
  route(pattern: string, handler: (route: RouteLike) => Promise<void>): Promise<void>;
  cookies(url: string): Promise<CookieLike[]>;
}

interface BrowserLike {
  newContext(options: { serviceWorkers: string; acceptDownloads: boolean }): Promise<BrowserContextLike>;
  version(): string;
  close(): Promise<void>;
}

interface ChromiumLike {
  launch(options: LaunchOptions): Promise<BrowserLike>;
}

interface ReplayCapabilities {
  chromiumVersion?: string;
  chromiumSandbox: string;
  processGuard?: string;
  networkGuard?: string;
  httpPolicy: string;
  serviceWorkers: string;
  webSockets: string;
  socketFilter?: string;
}

class ReplayError extends Error {}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isChromiumLike(value: unknown): value is ChromiumLike {
  return isRecord(value) && typeof value['launch'] === 'function';
}

function socketErrorCode(error: Error): string | undefined {
  if (!('code' in error)) return undefined;
  const code: unknown = error.code;
  return typeof code === 'string' ? code : undefined;
}

async function checkIsolation(): Promise<void> {
  if (process.platform !== 'linux') throw new ReplayError('linux-required');
  if (process.getuid?.() === 0) throw new ReplayError('non-root-required');
  const devices = await readdir('/sys/class/net', { withFileTypes: true }).catch((): never[] => []);
  const links = devices.filter((device) => device.isSymbolicLink()).map((device) => device.name);
  const interfaces = networkInterfaces();
  const hasExternalAddress = Object.keys(interfaces).some((name) => name !== 'lo');
  // Linux may expose built-in tunnel interfaces even in a network namespace with no link up.
  const flags = await Promise.all(links.filter((name) => name !== 'lo')
    .map((name) => readFile(`/sys/class/net/${name}/flags`, 'utf8').catch(() => '')));
  const hasExternalLink = flags.some((value) => !/^0x[0-9a-f]+$/i.test(value.trim()) || (Number(value) & 1) !== 0);
  if (!links.includes('lo') || (interfaces['lo']?.length ?? 0) === 0 || hasExternalAddress || hasExternalLink) {
    throw new ReplayError('loopback-only-network-required');
  }
  const status = await readFile('/proc/self/status', 'utf8').catch(() => '');
  const fields = new Map(Array.from(status.matchAll(/^([a-zA-Z]+):[ \t]+(\S+)$/gm), ([, key, value]) => [key, value]));
  if (fields.get('NoNewPrivs') !== '1' || fields.get('Seccomp') !== '2'
      || PROCESS_CAPABILITIES.some((key) => !/^0+$/.test(fields.get(key) ?? ''))) {
    throw new ReplayError('restricted-process-required');
  }
}

async function checkSyntheticSocketFilter(): Promise<void> {
  if (process.platform !== 'linux' || process.getuid?.() === 0) throw new ReplayError('non-root-linux-required');
  const status = await readFile('/proc/self/status', 'utf8');
  if (!/^NoNewPrivs:[ \t]+1$/m.test(status) || !/^Seccomp:[ \t]+2$/m.test(status)) {
    throw new ReplayError('restricted-process-required');
  }
  const result: string | undefined = await new Promise<string | undefined>((resolve) => {
    const socket = createConnection({ host: '127.0.0.1', port: 1 });
    socket.once('error', (error: Error) => { resolve(socketErrorCode(error)); });
    socket.once('connect', () => { socket.destroy(); resolve('connected'); });
    socket.setTimeout(300, () => { socket.destroy(); resolve('timeout'); });
  });
  if (result !== 'EACCES') throw new ReplayError('socket-filter-not-observed');
}

async function readFixture(): Promise<Fixture> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const chunkBuffer: unknown = chunk;
    if (!Buffer.isBuffer(chunkBuffer)) throw new Error('fixture chunk is not a Buffer');
    size += chunkBuffer.length;
    if (size > INPUT_LIMIT) throw new ReplayError('fixture-too-large');
    chunks.push(chunkBuffer);
  }
  let value: unknown;
  try {
    value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new ReplayError('invalid-fixture');
  }
  if (!isRecord(value)) throw new ReplayError('invalid-fixture');
  const html: unknown = value['html'];
  const rawAssets: unknown = value['assets'];
  if (typeof html !== 'string' || Buffer.byteLength(html) > HTML_LIMIT
      || (rawAssets !== undefined && !Array.isArray(rawAssets))
      || (Array.isArray(rawAssets) && rawAssets.length > 48)) {
    throw new ReplayError('invalid-fixture');
  }
  const rawOrigin: unknown = value['origin'];
  const origin: unknown = rawOrigin === undefined ? ORIGIN : rawOrigin;
  if (origin !== ORIGIN && origin !== getOwnOrigin()) throw new ReplayError('invalid-fixture-origin');
  const assets = new Map<string, ReplayAsset>();
  const assetList: unknown[] = Array.isArray(rawAssets) ? rawAssets : [];
  for (const asset of assetList) {
    if (!isRecord(asset)) throw new ReplayError('invalid-fixture-asset');
    const path: unknown = asset['path'];
    const contentType: unknown = asset['contentType'];
    const body: unknown = asset['body'];
    const url: URL | null = typeof path === 'string' && path.length <= 2048 ? URL.parse(path, origin) : null;
    if (typeof path !== 'string' || !url || url.origin !== origin || url.hash || url.username || url.password
        || url.pathname + url.search !== path || path === '/' || assets.has(path)
        || typeof contentType !== 'string' || !ASSET_TYPES.has(contentType) || typeof body !== 'string'
        || Buffer.byteLength(body) > ASSET_LIMIT) {
      throw new ReplayError('invalid-fixture-asset');
    }
    assets.set(path, { contentType, body });
  }
  return { html, assets, origin };
}

async function replay(chromium: ChromiumLike, fixture: Fixture) {
  const browser = await chromium.launch({
    // Chromium sandbox is enabled by default (R21-02). An explicit
    // CHROMIUM_SANDBOX=0 opt-out is recorded in the capabilities report.
    headless: true, chromiumSandbox: process.env['CHROMIUM_SANDBOX'] !== '0', timeout: 6_000,
    args: [
      '--disable-background-networking', '--disable-component-update', '--disable-sync', '--no-pings',
      '--proxy-server=http://127.0.0.1:9', '--host-resolver-rules=MAP * ~NOTFOUND',
      '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    ],
  });
  try {
    const context = await browser.newContext({ serviceWorkers: 'block', acceptDownloads: false });
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    const counts = {
      document: 0, asset: 0, scripts: 0, runtimeInitiatedScripts: 0, crossOrigin: 0,
      missingAsset: 0, method: 0, navigation: 0, webSocket: 0, overBudget: false,
    };
    let intercepted = 0;
    const interception = { failed: false };
    cdp.on('Network.requestWillBeSent', ({ type, initiator }) => {
      if (type === 'Script' && initiator?.type === 'script') {
        counts.runtimeInitiatedScripts = Math.min(REQUEST_LIMIT, counts.runtimeInitiatedScripts + 1);
      }
    });
    await cdp.send('Network.enable');
    await context.routeWebSocket('**/*', async (socket) => {
      counts.webSocket = Math.min(REQUEST_LIMIT, counts.webSocket + 1);
      try {
        await socket.close({ code: 1008, reason: 'Offline fixture replay' });
      } catch {
        interception.failed = true;
      }
    });
    const intercept = async (route: RouteLike): Promise<void> => {
      const request = route.request();
      if (intercepted >= REQUEST_LIMIT) {
        counts.overBudget = true;
        await route.abort();
        return;
      }
      intercepted += 1;
      const url = new URL(request.url());
      const method = request.method();
      const key = url.pathname + url.search;
      if (request.resourceType() === 'script') counts.scripts += 1;
      const fulfill = (response: ReplayAsset) => route.fulfill({
        status: 200, ...response, headers: { 'cache-control': 'no-store' },
        ...(method === 'HEAD' && { body: '' }),
      });
      if (url.origin !== fixture.origin) counts.crossOrigin += 1;
      else if (!['GET', 'HEAD'].includes(method)) counts.method += 1;
      else if (request.isNavigationRequest()) {
        if (!counts.document && key === '/' && request.frame() === page.mainFrame()) {
          counts.document += 1;
          await fulfill({ contentType: 'text/html; charset=utf-8', body: fixture.html });
          return;
        }
        counts.navigation += 1;
      } else {
        const asset = fixture.assets.get(key);
        if (asset !== undefined) {
          counts.asset += 1;
          await fulfill(asset);
          return;
        }
        counts.missingAsset += 1;
      }
      await route.abort();
    };
    await context.route('**/*', async (route) => {
      try {
        await intercept(route);
      } catch {
        interception.failed = true;
        await route.abort().catch(() => {});
      }
    });
    await page.goto(fixture.origin + '/', { waitUntil: 'commit', timeout: 4_000 });
    await delay(OBSERVATION_MS);
    const replayCookies = await context.cookies(fixture.origin);
    if (interception.failed) throw new ReplayError('interception-failed');
    const cookies = replayCookies.slice(0, COOKIE_LIMIT).map(({ secure, httpOnly, sameSite, expires }) => ({
      secure, httpOnly, sameSite, persistent: expires !== -1,
    }));
    const chromiumVersion = browser.version();
    const capabilities: ReplayCapabilities = {
      ...(/^\d{1,4}(?:\.\d{1,6}){3}$/.test(chromiumVersion) && { chromiumVersion }),
      chromiumSandbox: process.env['CHROMIUM_SANDBOX'] === '0' ? 'disabled-explicit-opt-out' : 'enabled',
      processGuard: 'non-root-capabilities-empty-no-new-privileges-seccomp-filter',
      networkGuard: 'loopback-only-at-start',
      httpPolicy: 'fixture-only',
      serviceWorkers: 'blocked',
      webSockets: 'closed',
    };
    return {
      observedMsAfterCommit: OBSERVATION_MS, requestLimit: REQUEST_LIMIT, requests: counts,
      cookies: { total: replayCookies.length, truncated: replayCookies.length > COOKIE_LIMIT, attributes: cookies },
      capabilities,
    };
  } finally {
    await browser.close();
  }
}

async function memoryMeasurement() {
  try {
    const directory = '/sys/fs/cgroup/';
    const [peak, limit] = await Promise.all([readFile(directory + 'memory.peak', 'utf8'), readFile(directory + 'memory.max', 'utf8')]);
    const peakBytes = Number(peak.trim());
    const limitBytes = limit.trim() === 'max' ? null : Number(limit.trim());
    return Number.isSafeInteger(peakBytes) && (limitBytes === null || Number.isSafeInteger(limitBytes))
      ? { source: 'container-cgroup-v2', peakBytes, limitBytes } : undefined;
  } catch {
    return undefined;
  }
}

const format = { schemaVersion: 1, mode: SYNTHETIC ? 'synthetic-socket-filter-preflight' : 'offline-fixture-replay' };
const watchdog = setTimeout(() => {
  console.log(JSON.stringify({ ...format, status: 'unverified', reason: 'worker-deadline' }));
  process.exit(1);
}, 15_000);
watchdog.unref();
try {
  if (SYNTHETIC) await checkSyntheticSocketFilter();
  else await checkIsolation();
  const fixture: Fixture = SYNTHETIC ? {
    origin: ORIGIN,
    html: '<!doctype html><script src="/fixture.js"></script>',
    assets: new Map([['/fixture.js', {
      contentType: 'application/javascript',
      body: 'document.cookie = "sample=1; Secure; SameSite=Strict";',
    }]]),
  } : await readFixture();
  // playwright-core is not a poc dependency; the Docker image provides it
  // under /replay/node_modules. Resolve it at runtime and narrow the
  // module shape at this boundary before use.
  const playwrightSpecifier: string = 'playwright-core';
  const playwrightModule: unknown = await import(playwrightSpecifier);
  const chromiumCandidate: unknown = isRecord(playwrightModule) ? playwrightModule['chromium'] : undefined;
  if (!isChromiumLike(chromiumCandidate)) throw new Error('playwright-core chromium export unavailable');
  const observation = await replay(chromiumCandidate, fixture);
  if (SYNTHETIC) {
    delete observation.capabilities.networkGuard;
    delete observation.capabilities.processGuard;
    observation.capabilities.socketFilter = 'ipv4-denied-in-worker';
  }
  console.log(JSON.stringify({ ...format, status: 'observed', ...observation, memory: await memoryMeasurement() }));
} catch (error) {
  console.log(JSON.stringify({ ...format, status: 'unverified', reason: error instanceof ReplayError ? error.message : 'browser-replay-failed' }));
  process.exitCode = 1;
} finally {
  clearTimeout(watchdog);
}
