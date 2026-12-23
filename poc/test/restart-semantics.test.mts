// T15: restart/recovery semantics for in-memory diagnosis jobs.
//
// A "restart" is simulated exactly as the objective specifies: close the
// first server and create a fresh createPortfolioServer() instance that
// shares nothing with it (new jobs Map, new authenticator, new routes
// closure) over the same on-disk report directory and the same Basic
// credentials. Whatever survives that boundary is on disk or re-derived
// from configuration; whatever lives only in the first instance's memory
// must come back as an indistinguishable 404, with no crash.
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Server } from 'node:http';
import { test, type TestContext } from 'node:test';
import { createPortfolioServer, type CreatePortfolioServerOptions } from '../bin/portfolio.mjs';

const ORIGIN = 'https://portfolio.example';
const OWNER = 'owner:' + 'a'.repeat(43);
const OTHER = 'other:' + 'b'.repeat(43);
const hashed = (value: string): string => createHash('sha256').update(value).digest('hex');
const BASIC_CREDENTIALS = JSON.stringify({ owner: hashed(OWNER), other: hashed(OTHER) });
const REPORT_HTML = '<!doctype html><title>Portfolio fixture</title>';
const REPORT_PDF = '%PDF-1.7\n%%EOF\n';
const NOT_FOUND_TEXT = '診断結果が見つかりません。';

const authorization = (credential: string): string => 'Basic ' + Buffer.from(credential).toString('base64');

function requiredHeader(response: Response, name: string): string {
  const value = response.headers.get(name);
  if (value === null) assert.fail('missing response header: ' + name);
  return value;
}

function locationOf(response: Response): string {
  return requiredHeader(response, 'location');
}

function jobIdFromLocation(location: string): string {
  const id = location.split('/').pop();
  if (id === undefined) assert.fail('Location must end with a job id');
  return id;
}

function closeServer(server: Server): Promise<void> {
  if (!server.listening) return Promise.resolve();
  return new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      server.closeAllConnections();
      resolve();
    }, 3000);
    server.close(() => {
      clearTimeout(timer);
      resolve();
    });
    server.closeIdleConnections();
  });
}

async function startServer(t: TestContext, config: CreatePortfolioServerOptions): Promise<{ server: Server; base: string }> {
  const server = await createPortfolioServer(config);
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => closeServer(server));
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('test server did not bind a TCP port');
  return { server, base: 'http://127.0.0.1:' + String(address.port) };
}

async function reportDirectory(t: TestContext): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), 'restart-semantics-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  await Promise.all([
    writeFile(join(directory, 'report.html'), REPORT_HTML),
    writeFile(join(directory, 'report.pdf'), REPORT_PDF),
  ]);
  return directory;
}

// A completed-report stub: immediate, network-free, shape-compatible with
// the reports the existing portfolio audit test returns.
type AuditStub = (target: string) => Promise<unknown>;

function immediateAudit(calls: string[]): AuditStub {
  return (target: string): Promise<unknown> => {
    calls.push(target);
    return Promise.resolve({
      target, observedAt: '2026-12-12T00:00:00Z', httpStatus: 200,
      checks: [{ id: 'hsts', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' }],
    });
  };
}

function basicConfig(directory: string, audit: AuditStub): CreatePortfolioServerOptions {
  return {
    directory, auth: 'basic', basicCredentials: BASIC_CREDENTIALS,
    auditSettings: { origin: ORIGIN, allowedHosts: ['site.example'], audit },
  };
}

const get = (base: string, path: string, credential: string | null = OWNER): Promise<Response> => fetch(base + path, {
  redirect: 'manual',
  headers: (credential !== null && credential !== '') ? { authorization: authorization(credential) } : {},
});

function postDiagnosis(base: string, values: Record<string, string> = { url: 'https://site.example/' }, credential: string = OWNER): Promise<Response> {
  return fetch(base + '/diagnosis', {
    method: 'POST', redirect: 'manual',
    headers: { origin: ORIGIN, authorization: authorization(credential) },
    body: new URLSearchParams(values),
  });
}

interface PostRunOptions {
  readonly credential?: string | undefined;
  readonly origin?: string | undefined;
}

const postRun = (base: string, route: string, { credential = OWNER, origin = ORIGIN }: PostRunOptions = {}): Promise<Response> => fetch(base + route + '/run', {
  method: 'POST', redirect: 'manual',
  headers: { origin, authorization: authorization(credential) },
});

async function statusOf(base: string, route: string, credential: string = OWNER): Promise<unknown> {
  const body: unknown = await (await get(base, route + '/status', credential)).json();
  return body;
}

function stateOf(status: unknown): string {
  if (typeof status !== 'object' || status === null || !('state' in status) || typeof status.state !== 'string') {
    throw new Error('status response must carry a string state');
  }
  return status.state;
}

// Every artifact route for an id the instance does not know must answer
// the same HTML 404 page: result, status, HTML report, PDF and both run
// verbs. Returns the result-page body so callers can prove the bytes are
// indistinguishable from other "not found" causes.
async function assertUnknownId(base: string, id: string, credential: string = OWNER): Promise<string> {
  const route = '/results/' + id;
  const result = await get(base, route, credential);
  assert.equal(result.status, 404, route);
  assert.match(requiredHeader(result, 'content-type'), /^text\/html/);
  assert.equal(result.headers.get('set-cookie'), null);
  const body = await result.text();
  assert.ok(body.includes(NOT_FOUND_TEXT), 'result page carries the not-found error');
  assert.doesNotMatch(body, /diagnosis\.pdf/, 'no report artifacts leak into the 404 page');

  for (const suffix of ['/status', '/report.html', '/report.pdf', '/run']) {
    const probe = await get(base, route + suffix, credential);
    assert.equal(probe.status, 404, route + suffix);
    assert.equal(await probe.text(), body, route + suffix + ' shares the not-found body');
  }

  // POST /run is existence-checked before the Origin check: even a
  // foreign Origin gets the same 404 (never 403, never a redirect),
  // so the endpoint is not an existence oracle for runnability either.
  for (const origin of [ORIGIN, 'https://foreign.example']) {
    const run = await postRun(base, route, { credential, origin });
    assert.equal(run.status, 404, 'POST run from ' + origin);
    assert.equal(run.headers.get('location'), null);
    assert.equal(await run.text(), body);
  }
  return body;
}

test('completed job artifacts are unreadable after restart, indistinguishable from never existed', async (t) => {
  const directory = await reportDirectory(t);
  const callsA: string[] = [];
  const a = await startServer(t, basicConfig(directory, immediateAudit(callsA)));

  const dashboard = await get(a.base, '/');
  assert.equal(dashboard.status, 200);
  assert.equal(dashboard.headers.get('set-cookie'), null, 'cookie-less Basic auth sets no cookie');
  assert.match(await dashboard.text(), /<form/);

  const created = await postDiagnosis(a.base);
  assert.equal(created.status, 303);
  const route = locationOf(created);
  const completedId = jobIdFromLocation(route);
  assert.match(completedId, /^[0-9a-f-]{36}$/);
  assert.ok(['queued', 'running', 'completed'].includes(stateOf(await statusOf(a.base, route))), 'auto-start may already have begun');

  // Pre-restart nuance: GET on /run for a KNOWN queued job falls through
  // the audit routes to the portfolio shell's plain-text 404, unlike the
  // HTML not-found page every unknown id gets. After a restart every id
  // is unknown, so this distinction disappears with the jobs.
  const getRunKnown = await get(a.base, route + '/run');
  assert.equal(getRunKnown.status, 404);
  assert.match(requiredHeader(getRunKnown, 'content-type'), /^text\/plain/);

  assert.equal((await postRun(a.base, route, { origin: 'https://foreign.example' })).status, 403);
  assert.equal((await postRun(a.base, route)).status, 303);
  assert.equal(stateOf(await statusOf(a.base, route)), 'completed');
  assert.deepEqual(callsA, ['https://site.example/']);

  const pdf = await get(a.base, route + '/report.pdf');
  assert.equal(pdf.status, 200);
  assert.equal(pdf.headers.get('content-type'), 'application/pdf');
  assert.equal(Buffer.from(await pdf.arrayBuffer()).subarray(0, 5).toString(), '%PDF-');
  assert.equal((await get(a.base, route + '/report.html')).status, 200);
  assert.match(await (await get(a.base, route)).text(), /HSTS/);

  // Wrong-owner access on the live instance: same 404 page, no oracle.
  const wrongOwner = await get(a.base, route, OTHER);
  assert.equal(wrongOwner.status, 404);
  const wrongOwnerBody = await wrongOwner.text();
  assert.ok(wrongOwnerBody.includes(NOT_FOUND_TEXT));

  // --- restart: fresh instance, same directory and credentials ---
  await closeServer(a.server);
  const callsB: string[] = [];
  const b = await startServer(t, basicConfig(directory, immediateAudit(callsB)));

  // No crash, auth still gates job routes, liveness needs no auth.
  assert.equal((await get(b.base, '/healthz', null)).status, 200);
  assert.equal((await get(b.base, route, null)).status, 401);

  // The file-backed static portfolio report is re-read from disk and
  // survives; cookie-less Basic auth is re-derived from configuration,
  // so the same Authorization header works immediately (no session to
  // lose, and none to revoke by restarting).
  const staticPdf = await get(b.base, '/report.pdf');
  assert.equal(staticPdf.status, 200);
  assert.equal(await staticPdf.text(), REPORT_PDF);
  const dashboardB = await get(b.base, '/');
  assert.equal(dashboardB.status, 200);
  assert.equal(dashboardB.headers.get('set-cookie'), null);

  const restartedBody = await assertUnknownId(b.base, completedId);
  assert.equal(restartedBody, wrongOwnerBody,
    'restart loss is byte-identical to the wrong-owner 404');

  const neverExisted = await get(b.base, '/results/' + randomUUID());
  assert.equal(neverExisted.status, 404);
  assert.equal(await neverExisted.text(), restartedBody,
    'restart loss is byte-identical to an id that never existed');
  assert.deepEqual(callsB, [], 'POST /run on the lost id must not start a scan');

  // The replacement instance is fully functional: a brand-new job can be
  // admitted immediately (the 10s inter-audit throttle and the 20-job
  // slots lived only in the old instance), completed and read back, its
  // owner is still enforced, and the pre-restart id stays lost.
  const createdB = await postDiagnosis(b.base);
  assert.equal(createdB.status, 303);
  const routeB = locationOf(createdB);
  assert.notEqual(routeB, route);
  assert.equal((await postRun(b.base, routeB)).status, 303);
  assert.equal(stateOf(await statusOf(b.base, routeB)), 'completed');
  assert.deepEqual(callsB, ['https://site.example/']);
  assert.equal((await get(b.base, routeB + '/report.pdf')).status, 200);
  assert.equal((await get(b.base, routeB, OTHER)).status, 404);
  assert.equal((await get(b.base, route)).status, 404,
    'pre-restart id stays 404 after a new job completes');
});

test('admitted job (auto-started server-side) is lost on restart and cannot be started afterwards', async (t) => {
  const directory = await reportDirectory(t);
  const callsA: string[] = [];
  const a = await startServer(t, basicConfig(directory, immediateAudit(callsA)));

  const created = await postDiagnosis(a.base);
  assert.equal(created.status, 303);
  const route = locationOf(created);
  const queuedId = jobIdFromLocation(route);
  // Auto-start may already have begun; admission alone must at least have
  // created a readable job in this instance.
  assert.ok(['queued', 'running', 'completed'].includes(stateOf(await statusOf(a.base, route))));
  assert.equal((await get(a.base, route)).status, 200, 'result page renders pre-restart');

  await closeServer(a.server);
  const callsB: string[] = [];
  const b = await startServer(t, basicConfig(directory, immediateAudit(callsB)));

  await assertUnknownId(b.base, queuedId);
  assert.deepEqual(callsB, [], 'a job cannot be resumed by POST /run after restart');
  assert.equal((await get(b.base, '/healthz', null)).status, 200);
});

test('running job is orphaned by a replacement instance: no resume, no scan, completion lands only in the old instance', async (t) => {
  const directory = await reportDirectory(t);
  const callsA: string[] = [];
  let entered: () => void = () => undefined;
  let release: () => void = () => undefined;
  const started = new Promise<void>((resolve) => { entered = (): void => { resolve(); }; });
  const hold = new Promise<void>((resolve) => { release = (): void => { resolve(); }; });
  const a = await startServer(t, basicConfig(directory, async (target) => {
    callsA.push(target);
    entered();
    await hold;
    return {
      target, observedAt: '2026-12-12T00:00:00Z', httpStatus: 200,
      checks: [{ id: 'hsts', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' }],
    };
  }));

  const created = await postDiagnosis(a.base);
  assert.equal(created.status, 303);
  const route = locationOf(created);
  const runningId = jobIdFromLocation(route);

  // The /run request stays in flight inside the audit stub. In a real
  // process restart that promise and its HTTP response die with the
  // process; here the replacement instance below must simply not know
  // the id, whatever the old instance later does.
  const pendingRun = postRun(a.base, route);
  try {
    await started;
    assert.equal(stateOf(await statusOf(a.base, route)), 'running');

    const callsB: string[] = [];
    const b = await startServer(t, basicConfig(directory, immediateAudit(callsB)));
    await assertUnknownId(b.base, runningId);
    assert.deepEqual(callsB, [], 'replacement instance must not resume the orphaned scan');
    assert.equal((await get(b.base, '/healthz', null)).status, 200);

    release();
    assert.equal((await pendingRun).status, 303);
    assert.equal(stateOf(await statusOf(a.base, route)), 'completed');
    assert.equal((await get(a.base, route + '/report.pdf')).status, 200,
      'completion is stored only in the old instance that ran it');

    assert.equal((await get(b.base, route)).status, 404,
      'orphaned completion never becomes visible on the replacement instance');
    assert.deepEqual(callsB, []);
  } finally {
    release();
  }
  await closeServer(a.server);
});

test('public DNS verification proof issued before restart does not verify after restart', async (t) => {
  // proofKey is random per routes instance when no proofSecret is
  // configured (web-audit-routes.mjs), so a challenge proof is only
  // valid against the instance that issued it. A restart rotates it.
  const directory = await reportDirectory(t);
  let servedProof: string = '';
  const publicConfig = (calls: string[]): CreatePortfolioServerOptions => ({
    directory, auth: 'basic', basicCredentials: BASIC_CREDENTIALS,
    auditSettings: {
      origin: ORIGIN, allowedHosts: ['site.example'], allowPublicChecks: true,
      makeProofResolver: () => ({
        resolveTxt: (): Promise<readonly (readonly string[])[]> => Promise.resolve([[servedProof]]),
        cancel: (): void => undefined,
      }),
      audit: immediateAudit(calls),
    },
  });

  const callsA: string[] = [];
  const a = await startServer(t, publicConfig(callsA));
  const challenge = await postDiagnosis(a.base, { url: 'https://new.example/', mode: 'challenge' });
  assert.equal(challenge.status, 200);
  const challengeBody = await challenge.text();
  const proofBeforeRestart = challengeBody.match(/securi=[a-f0-9]{64}/)?.[0];
  if (proofBeforeRestart === undefined) assert.fail('challenge page carries a proof value');
  assert.match(challengeBody, /_securi-verify\.new\.example/);

  await closeServer(a.server);
  const callsB: string[] = [];
  const b = await startServer(t, publicConfig(callsB));

  const challengeB = await postDiagnosis(b.base, { url: 'https://new.example/', mode: 'challenge' });
  const proofAfterRestart = (await challengeB.text()).match(/securi=[a-f0-9]{64}/)?.[0];
  if (proofAfterRestart === undefined) assert.fail('challenge page must carry a proof value');
  assert.notEqual(proofAfterRestart, proofBeforeRestart,
    'fresh instance issues a different proof value (ephemeral proof key)');

  // Even with the DNS TXT still serving the pre-restart proof, the new
  // instance recomputes the expected value under its own key and the
  // verified run fails without ever calling the audit.
  servedProof = proofBeforeRestart;
  const created = await postDiagnosis(b.base, { url: 'https://new.example/', mode: 'verified' });
  assert.equal(created.status, 303);
  const route = locationOf(created);
  assert.equal((await postRun(b.base, route)).status, 303);
  assert.equal(stateOf(await statusOf(b.base, route)), 'failed');
  assert.deepEqual(callsB, [], 'stale pre-restart proof must not reach the audit');
});
