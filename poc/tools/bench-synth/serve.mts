#!/usr/bin/env node
/**
 * serve.mjs — loopback-only HTTP server for the synthetic bench fixtures.
 *
 * Serves vulnerable/ and healthy/ (pages and assets) on 127.0.0.1 with an
 * ephemeral port, adding per-site response headers. This is the transport
 * layer that poc/src/web-passive.mjs cannot use directly: its target
 * validator only accepts public HTTPS hostnames and its pinned-address
 * check rejects loopback addresses (see run-loopback.mjs). The bench
 * runner therefore fetches bytes here over real loopback HTTP and hands
 * the captured response to the production passive pipeline through its
 * injected transport seams. No production code is changed.
 *
 * Header policy (the whole point of this server):
 *   vulnerable/  — no security headers at all. Only Content-Type (and the
 *                  framing Node adds). Every header the production checks
 *                  look for is absent, matching the planted defects.
 *                  One per-page exception: vulnerable/charset.html is
 *                  served with `Content-Type: text/html` and NO charset
 *                  parameter (see PAGE_CONTENT_TYPE_OVERRIDES). That page
 *                  also has no meta charset, so it is the bench's true
 *                  positive for CHARSET_MISSING under the amended
 *                  meta-or-header ground-truth definition. A second
 *                  per-page exception: vulnerable/bom.html is served
 *                  the same way (`text/html`, no charset parameter) but
 *                  its file starts with a UTF-8 BOM, the highest-priority
 *                  declaration source, so it scores absent. Every other
 *                  .html page keeps `text/html; charset=utf-8`, which is
 *                  itself a charset declaration (vulnerable/about.html
 *                  relies on the header alone).
 *   healthy/     — the same protections the healthy fixture simulates
 *                  with <meta> tags, now as real response headers:
 *                  Content-Security-Policy (with frame-ancestors 'none'
 *                  and upgrade-insecure-requests), Strict-Transport-
 *                  Security, X-Content-Type-Options: nosniff,
 *                  X-Frame-Options: DENY, Referrer-Policy:
 *                  strict-origin-when-cross-origin, plus
 *                  Permissions-Policy and Cross-Origin-Opener-Policy
 *                  for the detailed-response checks.
 *
 * Routes are an allowlist: /<site>/<relative path> with site in
 * {vulnerable, healthy}, no parent traversal, extension allowlist.
 * The server binds 127.0.0.1 only. Fixture URLs that point outside
 * (cdn.example.com etc.) are never fetched by anything in this bench.
 *
 * Usage as a library:
 *   import { startBenchServer } from './serve.mjs';
 *   const { origin, close } = await startBenchServer();
 *   ... fetch(`${origin}/vulnerable/index.html`) ...
 *   await close();
 *
 * Usage standalone (prints the origin and serves until Ctrl-C):
 *   node poc/tools/bench-synth/serve.mjs
 */
import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { readFile } from 'node:fs/promises';
import { dirname, extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

type BenchSite = 'vulnerable' | 'healthy';

interface BenchServer {
  host: string;
  port: number;
  origin: string;
  close: () => Promise<void>;
}

interface StartBenchServerOptions {
  host?: string;
  port?: number;
}

function isBenchSite(value: string | undefined): value is BenchSite {
  return value === 'vulnerable' || value === 'healthy';
}

const HERE = dirname(fileURLToPath(import.meta.url)); // poc/tools/bench-synth

const BENCH_SITES: readonly BenchSite[] = Object.freeze<BenchSite[]>(['vulnerable', 'healthy']);

const HEALTHY_CSP: string =
  "default-src 'self'; script-src 'self' https://cdn.example.com; " +
  "style-src 'self' https://cdn.example.com; img-src 'self' https:; " +
  "frame-ancestors 'none'; upgrade-insecure-requests";

// Real response headers per site. `vulnerable` intentionally sends none of
// the security headers; `healthy` sends the full set the fixture's meta
// tags simulate. Values mirror healthy/index.html's meta equivalents.
export const SITE_HEADERS: Readonly<Record<BenchSite, Readonly<Record<string, string>>>> = Object.freeze({
  vulnerable: Object.freeze({}),
  healthy: Object.freeze({
    'content-security-policy': HEALTHY_CSP,
    'strict-transport-security': 'max-age=31536000; includeSubDomains',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'permissions-policy': 'camera=(), microphone=(), geolocation=()',
    'cross-origin-opener-policy': 'same-origin',
  }),
});

const CONTENT_TYPES: ReadonlyMap<string, string> = new Map<string, string>([
  ['.html', 'text/html; charset=utf-8'],
  ['.js', 'text/javascript; charset=utf-8'],
  ['.css', 'text/css; charset=utf-8'],
  ['.svg', 'image/svg+xml'],
  ['.jpg', 'image/jpeg'],
  ['.png', 'image/png'],
]);

// Per-page Content-Type overrides, keyed `<site>/<relative path>`.
// vulnerable/charset.html deliberately omits the charset parameter: with
// no meta charset in the file either, it is the one bench page where a
// charset is declared by neither source. run.mjs (static, file-only)
// imports headerDeclaresCharset below so both runners score
// CHARSET_MISSING against the same transport contract.
// vulnerable/bom.html reuses the same override: no charset parameter and
// no meta charset, so its leading UTF-8 BOM (EF BB BF) is the only
// declaration — the highest-priority source in the WHATWG encoding
// determination, credited by production document-charset (W4-70).
const PAGE_CONTENT_TYPE_OVERRIDES: Readonly<Record<string, string>> = Object.freeze({
  'vulnerable/charset.html': 'text/html',
  'vulnerable/bom.html': 'text/html',
});

// Per-page response-header overrides for the Z5 adversarial negatives:
// each fixed-* page carries exactly one header fix and keeps every other
// body defect, so the added header must not smuggle in sibling fixes
// (fixed-csp.html omits frame-ancestors; fixed-frame-csp.html adds no
// X-Frame-Options). Values mirror the healthy site's headers.
const PAGE_HEADER_OVERRIDES: Readonly<Record<string, Readonly<Record<string, string>>>> = Object.freeze({
  'vulnerable/fixed-csp.html': Object.freeze({
    'content-security-policy':
      "default-src 'self'; script-src 'self' https://cdn.example.com; " +
      "style-src 'self' https://cdn.example.com; img-src 'self' https:; upgrade-insecure-requests",
  }),
  'vulnerable/fixed-frame-csp.html': Object.freeze({
    'content-security-policy': HEALTHY_CSP,
  }),
  'vulnerable/fixed-frame-xfo.html': Object.freeze({
    'x-frame-options': 'DENY',
  }),
  'vulnerable/fixed-nosniff.html': Object.freeze({
    'x-content-type-options': 'nosniff',
  }),
  'vulnerable/fixed-referrer.html': Object.freeze({
    'referrer-policy': 'strict-origin-when-cross-origin',
  }),
});

/** Content-Type this server sends for one fixture page. */
function benchContentType(site: string, relPath: string): string {
  return PAGE_CONTENT_TYPE_OVERRIDES[`${site}/${relPath}`]
    ?? CONTENT_TYPES.get(extname(relPath).toLowerCase())
    ?? 'application/octet-stream';
}

/** True when this server's Content-Type carries a charset parameter. */
export function headerDeclaresCharset(site: string, relPath: string): boolean {
  return /charset\s*=/i.test(benchContentType(site, relPath));
}

// /<site>/<relative-path> — site allowlist, no dot segments, no backslash.
const ROUTE = /^\/(vulnerable|healthy)\/((?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.[A-Za-z0-9]+)$/;

async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const siteHeaders = (pathnameSite: string | undefined): Readonly<Record<string, string>> =>
    (isBenchSite(pathnameSite) ? SITE_HEADERS[pathnameSite] : {});
  let pathname: string;
  try {
    pathname = decodeURIComponent(new URL(req.url ?? '', 'http://127.0.0.1').pathname);
  } catch {
    res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('bad request\n');
    return;
  }
  const match = ROUTE.exec(pathname);
  if (!match || (req.method !== 'GET' && req.method !== 'HEAD')) {
    const site = pathname.split('/')[1];
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', ...siteHeaders(site) });
    res.end('not found\n');
    return;
  }
  const [, site, relPath] = match;
  if (!isBenchSite(site) || relPath === undefined) {
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', ...siteHeaders(site) });
    res.end('not found\n');
    return;
  }
  const siteDir = resolve(join(HERE, site));
  const filePath = resolve(join(siteDir, normalize(relPath)));
  if (filePath !== siteDir && !filePath.startsWith(siteDir + sep)) {
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', ...siteHeaders(site) });
    res.end('not found\n');
    return;
  }
  let body: Buffer;
  try {
    body = await readFile(filePath);
  } catch {
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', ...siteHeaders(site) });
    res.end('not found\n');
    return;
  }
  const headers = {
    'content-type': benchContentType(site, relPath),
    'content-length': String(body.length),
    ...siteHeaders(site),
    ...(PAGE_HEADER_OVERRIDES[`${site}/${relPath}`] ?? {}),
  };
  res.writeHead(200, headers);
  res.end(req.method === 'HEAD' ? undefined : body);
}

/**
 * Start the bench server on 127.0.0.1. Port 0 (default) asks the OS for
 * an ephemeral port. Returns { origin, host, port, close }.
 */
export async function startBenchServer({ host = '127.0.0.1', port = 0 }: StartBenchServerOptions = {}): Promise<BenchServer> {
  if (host !== '127.0.0.1') {
    throw new Error(`bench server binds loopback only (got ${host})`);
  }
  const server = createServer((req, res) => {
    handleRequest(req, res).catch(() => {
      if (!res.headersSent) res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('bench server error\n');
    });
  });
  await new Promise<void>((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(port, host, () => { resolveListen(); });
  });
  const address = server.address();
  if (address === null || typeof address === 'string') {
    throw new Error('bench server has no TCP address');
  }
  return {
    host,
    port: address.port,
    origin: `http://${host}:${String(address.port)}`,
    close: () => new Promise<void>((resolveClose) => {
      server.closeAllConnections();
      server.close(() => { resolveClose(); });
    }),
  };
}

const argv1 = process.argv[1];
const isMain = argv1 !== undefined && import.meta.url === pathToFileURL(argv1).href;
if (isMain) {
  const bench = await startBenchServer();
  console.log(`[bench-serve] loopback origin: ${bench.origin}`);
  for (const site of BENCH_SITES) {
    console.log(`[bench-serve]   ${bench.origin}/${site}/index.html`);
    console.log(`[bench-serve]   ${bench.origin}/${site}/about.html`);
  }
  console.log(`[bench-serve]   ${bench.origin}/vulnerable/charset.html  (Content-Type without charset, per-page override)`);
  console.log(`[bench-serve]   ${bench.origin}/vulnerable/bom.html  (Content-Type without charset, per-page override; leading UTF-8 BOM declares)`);
  console.log('[bench-serve] serving until Ctrl-C (loopback only, no external network)');
  const stop = async (): Promise<void> => { await bench.close(); process.exit(0); };
  process.on('SIGINT', (): void => { stop().catch(() => { process.exit(1); }); });
  process.on('SIGTERM', (): void => { stop().catch(() => { process.exit(1); }); });
}
