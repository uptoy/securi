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
import { readFile } from 'node:fs/promises';
import { dirname, extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url)); // poc/tools/bench-synth

export const BENCH_SITES = Object.freeze(['vulnerable', 'healthy']);

// Real response headers per site. `vulnerable` intentionally sends none of
// the security headers; `healthy` sends the full set the fixture's meta
// tags simulate. Values mirror healthy/index.html's meta equivalents.
export const SITE_HEADERS = Object.freeze({
  vulnerable: Object.freeze({}),
  healthy: Object.freeze({
    'content-security-policy':
      "default-src 'self'; script-src 'self' https://cdn.example.com; " +
      "style-src 'self' https://cdn.example.com; img-src 'self' https:; " +
      "frame-ancestors 'none'; upgrade-insecure-requests",
    'strict-transport-security': 'max-age=31536000; includeSubDomains',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'permissions-policy': 'camera=(), microphone=(), geolocation=()',
    'cross-origin-opener-policy': 'same-origin',
  }),
});

const CONTENT_TYPES = new Map([
  ['.html', 'text/html; charset=utf-8'],
  ['.js', 'text/javascript; charset=utf-8'],
  ['.css', 'text/css; charset=utf-8'],
  ['.svg', 'image/svg+xml'],
  ['.jpg', 'image/jpeg'],
  ['.png', 'image/png'],
]);

// /<site>/<relative-path> — site allowlist, no dot segments, no backslash.
const ROUTE = /^\/(vulnerable|healthy)\/((?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.[A-Za-z0-9]+)$/;

async function handleRequest(req, res) {
  const siteHeaders = (pathnameSite) => SITE_HEADERS[pathnameSite] ?? {};
  let pathname;
  try {
    pathname = decodeURIComponent(new URL(req.url, 'http://127.0.0.1').pathname);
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
  const siteDir = resolve(join(HERE, site));
  const filePath = resolve(join(siteDir, normalize(relPath)));
  if (filePath !== siteDir && !filePath.startsWith(siteDir + sep)) {
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', ...siteHeaders(site) });
    res.end('not found\n');
    return;
  }
  let body;
  try {
    body = await readFile(filePath);
  } catch {
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', ...siteHeaders(site) });
    res.end('not found\n');
    return;
  }
  const headers = {
    'content-type': CONTENT_TYPES.get(extname(filePath).toLowerCase()) ?? 'application/octet-stream',
    'content-length': String(body.length),
    ...siteHeaders(site),
  };
  res.writeHead(200, headers);
  res.end(req.method === 'HEAD' ? undefined : body);
}

/**
 * Start the bench server on 127.0.0.1. Port 0 (default) asks the OS for
 * an ephemeral port. Returns { origin, host, port, close }.
 */
export async function startBenchServer({ host = '127.0.0.1', port = 0 } = {}) {
  if (host !== '127.0.0.1') {
    throw new Error(`bench server binds loopback only (got ${host})`);
  }
  const server = createServer((req, res) => {
    handleRequest(req, res).catch(() => {
      if (!res.headersSent) res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('bench server error\n');
    });
  });
  await new Promise((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(port, host, resolveListen);
  });
  const address = server.address();
  return {
    host,
    port: address.port,
    origin: `http://${host}:${address.port}`,
    close: () => new Promise((resolveClose) => {
      server.closeAllConnections?.();
      server.close(() => resolveClose());
    }),
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const bench = await startBenchServer();
  console.log(`[bench-serve] loopback origin: ${bench.origin}`);
  for (const site of BENCH_SITES) {
    console.log(`[bench-serve]   ${bench.origin}/${site}/index.html`);
    console.log(`[bench-serve]   ${bench.origin}/${site}/about.html`);
  }
  console.log('[bench-serve] serving until Ctrl-C (loopback only, no external network)');
  const stop = async () => { await bench.close(); process.exit(0); };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}
