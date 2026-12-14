// Tests for poc/tools/lab/nuclei-runner.mjs.
// Fake exec/resolver except for one capability-gated REAL smoke at the
// end of this file (R20-04): with SECURI_LAB_REAL_SMOKE=1, a resolvable
// nuclei binary, and the vendored apache-detect template present, it
// executes the real binary against a 127.0.0.1 port-0 server; otherwise
// that single test is skipped with the missing gate named (never a
// fake pass).
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  DEFAULT_EXEC_TIMEOUT_MS,
  DEFAULT_PER_REQUEST_TIMEOUT_MS,
  DEFAULT_TIMEOUT_MS,
  DEFAULT_TEMPLATES_DIR,
  NUCLEI_EXCLUDED_TAGS,
  PASSIVE_TEMPLATE_TREES,
  buildNucleiArgs,
  evaluateGate,
  findNucleiBinary,
  parseCliArgs,
  parseNucleiOutput,
  parseTargetHost,
  passiveTemplateDir,
  runNuclei,
  validateNucleiRecords,
  validatePassiveTrees,
  validateTemplateSelection,
} from '../tools/lab/nuclei-runner.mjs';

const execFileAsync = promisify(execFile);
const runnerPath = fileURLToPath(new URL('../tools/lab/nuclei-runner.mjs', import.meta.url));

const SAMPLE = {
  'template-id': 'example-template',
  host: 'http://127.0.0.1:8080/',
  'matched-at': 'http://127.0.0.1:8080/login',
  info: { name: 'Example', severity: 'medium' },
};
const jsonl = (...recs) => recs.map((r) => JSON.stringify(r)).join('\n') + '\n';

describe('parseTargetHost', () => {
  test('extracts host, explicit port, and origin from url with port and path', () => {
    assert.deepEqual(parseTargetHost('http://127.0.0.1:8080/login?x=1'),
      { host: '127.0.0.1', port: 8080, origin: 'http://127.0.0.1:8080' });
    assert.deepEqual(parseTargetHost('https://Example.COM:8443/a'),
      { host: 'example.com', port: 8443, origin: 'https://example.com:8443' });
  });
  test('bare host and trailing dot; port is null when none was written', () => {
    assert.deepEqual(parseTargetHost('localhost:3000'),
      { host: 'localhost', port: 3000, origin: 'http://localhost:3000' });
    assert.deepEqual(parseTargetHost('example.com.'),
      { host: 'example.com', port: null, origin: 'http://example.com' });
    assert.deepEqual(parseTargetHost('https://example.com/'),
      { host: 'example.com', port: null, origin: 'https://example.com' });
  });
  test('explicit default port is retained', () => {
    assert.equal(parseTargetHost('http://127.0.0.1:80/').port, 80);
    assert.equal(parseTargetHost('https://example.com:443/').port, 443);
  });
  test('ipv6 host', () => {
    assert.deepEqual(parseTargetHost('http://[::1]:8080/'),
      { host: '::1', port: 8080, origin: 'http://[::1]:8080' });
  });
  test('invalid inputs return null', () => {
    for (const bad of ['', '   ', 'exa mple.com', null, undefined, 42]) {
      assert.equal(parseTargetHost(bad), null);
    }
  });
  test('credential-bearing urls return null', () => {
    for (const bad of [
      'http://user:pass@127.0.0.1:8080/',
      'http://user@127.0.0.1/',
      'https://user:pass@example.com/',
      'user:pass@127.0.0.1:8080',
    ]) {
      assert.equal(parseTargetHost(bad), null, bad);
    }
  });
});

describe('evaluateGate', () => {
  test('allows exact allowlisted host', () => {
    const g = evaluateGate({ target: 'http://127.0.0.1:8080/', allowedHosts: ['127.0.0.1'] });
    assert.deepEqual(g, { allowed: true, host: '127.0.0.1', reason: 'allowed' });
  });
  test('denies non-allowlisted host', () => {
    const g = evaluateGate({ target: 'https://example.com/', allowedHosts: ['127.0.0.1'] });
    assert.equal(g.allowed, false);
    assert.equal(g.reason, 'non-loopback-host');
    assert.equal(g.host, 'example.com');
  });
  test('denies loopback host that is not allowlisted', () => {
    const g = evaluateGate({ target: 'http://127.0.0.1:8080/', allowedHosts: ['localhost'] });
    assert.equal(g.allowed, false);
    assert.equal(g.reason, 'host-not-allowed');
  });
  test('denies public host even when allowlisted (loopback only)', () => {
    assert.equal(
      evaluateGate({ target: 'https://example.com/', allowedHosts: ['example.com'] }).reason,
      'non-loopback-host',
    );
    assert.equal(
      evaluateGate({ target: 'http://10.0.0.5/', allowedHosts: ['10.0.0.5'] }).allowed,
      false,
    );
    // Lookalike subdomains and wildcard entries never satisfy the launch gate.
    assert.equal(
      evaluateGate({ target: 'http://sub.localhost:3000/', allowedHosts: ['sub.localhost'] }).allowed,
      false,
    );
    assert.equal(
      evaluateGate({ target: 'http://127.0.0.1:3000/', allowedHosts: ['*.localhost'] }).allowed,
      false,
    );
  });
  test('allows allowlisted localhost and ::1 loopback targets', () => {
    assert.equal(
      evaluateGate({ target: 'http://localhost:3000/', allowedHosts: ['localhost'] }).allowed,
      true,
    );
    assert.equal(
      evaluateGate({ target: 'http://[::1]:3000/', allowedHosts: ['http://[::1]:3000/'] }).allowed,
      true,
    );
  });
  test('denies when allowlist is empty or missing', () => {
    assert.equal(evaluateGate({ target: 'http://127.0.0.1/', allowedHosts: [] }).reason, 'allowlist-empty');
    assert.equal(evaluateGate({ target: 'http://127.0.0.1/' }).allowed, false);
  });
  test('denies invalid target', () => {
    assert.equal(evaluateGate({ target: '', allowedHosts: ['127.0.0.1'] }).reason, 'invalid-target');
  });
  test('subdomain is not implied by parent entry', () => {
    assert.equal(evaluateGate({ target: 'sub.example.com', allowedHosts: ['example.com'] }).allowed, false);
  });
  test('allowlist entry with a port requires the same target port', () => {
    assert.equal(evaluateGate({ target: 'http://127.0.0.1:8080/', allowedHosts: ['http://127.0.0.1:8080/'] }).allowed, true);
    const mismatch = evaluateGate({ target: 'http://127.0.0.1:9999/', allowedHosts: ['http://127.0.0.1:8080/'] });
    assert.equal(mismatch.allowed, false);
    assert.equal(mismatch.reason, 'port-not-allowed');
    assert.equal(mismatch.host, '127.0.0.1');
  });
  test('allowlist entry without a port matches any target port', () => {
    assert.equal(evaluateGate({ target: 'http://127.0.0.1:9999/', allowedHosts: ['127.0.0.1'] }).allowed, true);
  });
  test('explicit default port matches an implicit default-port target', () => {
    assert.equal(evaluateGate({ target: 'http://127.0.0.1/', allowedHosts: ['http://127.0.0.1:80/'] }).allowed, true);
    assert.equal(evaluateGate({ target: 'http://127.0.0.1:8080/', allowedHosts: ['http://127.0.0.1:80/'] }).allowed, false);
    assert.equal(evaluateGate({ target: 'https://127.0.0.1/', allowedHosts: ['https://127.0.0.1:443/'] }).allowed, true);
  });
  test('credential-bearing target url is denied', () => {
    const g = evaluateGate({ target: 'http://user:pass@127.0.0.1:8080/', allowedHosts: ['127.0.0.1'] });
    assert.equal(g.allowed, false);
    assert.equal(g.reason, 'invalid-target');
    assert.equal(g.host, null);
  });
  test('credential-bearing allowlist entries never match', () => {
    assert.equal(evaluateGate({ target: 'http://127.0.0.1/', allowedHosts: ['http://user:pass@127.0.0.1/'] }).allowed, false);
  });
});

describe('validateTemplateSelection', () => {
  test('tags only, ids only, and both are ok', () => {
    assert.equal(validateTemplateSelection({ tags: ['wordpress'] }).ok, true);
    assert.equal(validateTemplateSelection({ ids: ['example-id'] }).ok, true);
    assert.equal(validateTemplateSelection({ tags: 'a,b', ids: 'x' }).ok, true);
  });
  test('neither tag nor id is rejected (no all-templates default)', () => {
    const v = validateTemplateSelection({});
    assert.equal(v.ok, false);
    assert.equal(v.reason, 'no-template-selected');
    assert.equal(validateTemplateSelection({ tags: [], ids: [] }).ok, false);
  });
  test('wildcard and path tokens are rejected', () => {
    assert.equal(validateTemplateSelection({ tags: ['*'] }).reason, 'invalid-template-token');
    assert.equal(validateTemplateSelection({ ids: ['../evil'] }).ok, false);
    assert.equal(validateTemplateSelection({ ids: ['a/b'] }).ok, false);
  });
  test('comma lists are split, trimmed, and deduplicated', () => {
    const v = validateTemplateSelection({ tags: 'a, b ,a', ids: ['x', 'x', 'y'] });
    assert.deepEqual(v.tags, ['a', 'b']);
    assert.deepEqual(v.ids, ['x', 'y']);
  });
});

describe('buildNucleiArgs', () => {
  test('builds gated args with explicit tags/ids, jsonl out, serial flags', () => {
    const args = buildNucleiArgs({
      target: 'http://127.0.0.1:8080/', tags: ['wordpress'], ids: ['example-id'],
      outputPath: '/tmp/out.jsonl', timeoutMs: 1500, rateLimit: 5,
    });
    assert.deepEqual(args.slice(0, 2), ['-u', 'http://127.0.0.1:8080/']);
    assert.equal(args[args.indexOf('-id') + 1], 'example-id');
    assert.equal(args[args.indexOf('-tags') + 1], 'wordpress');
    assert.ok(args.includes('-jsonl'));
    assert.equal(args[args.indexOf('-o') + 1], '/tmp/out.jsonl');
    assert.equal(args[args.indexOf('-c') + 1], '1');
    assert.equal(args[args.indexOf('-rate-limit') + 1], '5');
    assert.equal(args[args.indexOf('-timeout') + 1], '2'); // legacy timeoutMs alias: ceil(1500ms / 1000)
    assert.ok(args.includes('-disable-update-check'));
    // Template dir goes via -t (http subset by default); nuclei v3.11.1
    // has no -templates-directory flag and rejects it as undefined.
    assert.ok(args.includes('-t'));
    assert.equal(args[args.indexOf('-t') + 1], DEFAULT_TEMPLATES_DIR);
    assert.ok(!args.includes('-templates-directory'));
  });
  test('no tags/ids throws instead of defaulting to all templates', () => {
    assert.throws(() => buildNucleiArgs({ target: 'http://127.0.0.1/' }),
      (e) => e.code === 'INVALID_TEMPLATE_SELECTION');
    assert.throws(() => buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['*'] }),
      (e) => e.code === 'INVALID_TEMPLATE_SELECTION');
  });
  test('missing target and bad rate-limit throw', () => {
    assert.throws(() => buildNucleiArgs({ tags: ['x'] }), (e) => e.code === 'INVALID_TARGET');
    assert.throws(() => buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['x'], rateLimit: 0 }),
      (e) => e.code === 'INVALID_RATE_LIMIT');
  });
  test('-u is rebuilt from the parsed url, not the raw input', () => {
    const withPath = buildNucleiArgs({ target: 'http://127.0.0.1:8080/login?x=1#frag', tags: ['wordpress'] });
    assert.equal(withPath[withPath.indexOf('-u') + 1], 'http://127.0.0.1:8080/login?x=1');
    const bare = buildNucleiArgs({ target: '127.0.0.1:8080', tags: ['wordpress'] });
    assert.equal(bare[bare.indexOf('-u') + 1], 'http://127.0.0.1:8080/');
    const upper = buildNucleiArgs({ target: 'https://Example.COM:8443/a', tags: ['wordpress'] });
    assert.equal(upper[upper.indexOf('-u') + 1], 'https://example.com:8443/a');
  });
  test('credential-bearing target throws instead of reaching argv', () => {
    assert.throws(
      () => buildNucleiArgs({ target: 'http://user:pass@127.0.0.1:8080/', tags: ['x'] }),
      (e) => e.code === 'INVALID_TARGET',
    );
  });
  test('NaN/Infinity/huge/non-integer timeouts throw INVALID_TIMEOUT', () => {
    for (const timeoutMs of [NaN, Infinity, -Infinity, 0, -1, 1.5, 1_800_001, Number.MAX_SAFE_INTEGER, '1500']) {
      assert.throws(
        () => buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['x'], timeoutMs }),
        (e) => e.code === 'INVALID_TIMEOUT',
        String(timeoutMs),
      );
    }
    assert.ok(buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['x'], timeoutMs: 1_800_000 }));
    assert.ok(buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['x'], timeoutMs: 1 }));
  });
  test('template dir is passed via -t, never -templates-directory', () => {
    const withDir = buildNucleiArgs({ target: 'http://127.0.0.1/', ids: ['x'], templatesDir: '/tmp/tpls' });
    assert.ok(withDir.includes('-t'));
    assert.equal(withDir[withDir.indexOf('-t') + 1], '/tmp/tpls');
    assert.ok(!withDir.includes('-templates-directory'));
    const without = buildNucleiArgs({ target: 'http://127.0.0.1/', ids: ['x'] });
    assert.ok(without.includes('-t'));
    assert.equal(without[without.indexOf('-t') + 1], DEFAULT_TEMPLATES_DIR);
    assert.match(DEFAULT_TEMPLATES_DIR, /tools[\\/]nuclei-templates[\\/]http$/);
    assert.ok(!without.includes('-templates-directory'));
  });
});

describe('separated timeouts (W5-02: per-request argv vs outer exec)', () => {
  const timeoutArg = (args) => (args.includes('-timeout') ? args[args.indexOf('-timeout') + 1] : null);

  test('defaults are distinct: per-request 10s argv, outer exec 300s', () => {
    assert.equal(DEFAULT_PER_REQUEST_TIMEOUT_MS, 10_000);
    assert.equal(DEFAULT_EXEC_TIMEOUT_MS, 300_000);
    assert.equal(DEFAULT_TIMEOUT_MS, 300_000);
    const args = buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['x'] });
    assert.equal(timeoutArg(args), '10');
  });

  test('perRequestTimeoutMs drives argv ceil-seconds and wins over legacy timeoutMs', () => {
    assert.equal(timeoutArg(buildNucleiArgs({
      target: 'http://127.0.0.1/', tags: ['x'], perRequestTimeoutMs: 2500,
    })), '3'); // ceil(2500ms / 1000)
    assert.equal(timeoutArg(buildNucleiArgs({
      target: 'http://127.0.0.1/', tags: ['x'], timeoutMs: 120_000, perRequestTimeoutMs: 2500,
    })), '3');
    // Legacy timeoutMs alone keeps its historical argv meaning here.
    assert.equal(timeoutArg(buildNucleiArgs({
      target: 'http://127.0.0.1/', tags: ['x'], timeoutMs: 120_000,
    })), '120');
  });

  test('explicit null per-request (or legacy) omits -timeout', () => {
    assert.equal(timeoutArg(buildNucleiArgs({
      target: 'http://127.0.0.1/', tags: ['x'], perRequestTimeoutMs: null,
    })), null);
    assert.equal(timeoutArg(buildNucleiArgs({
      target: 'http://127.0.0.1/', tags: ['x'], timeoutMs: null,
    })), null);
  });

  test('invalid perRequestTimeoutMs throws INVALID_PER_REQUEST_TIMEOUT; boundary ok', () => {
    for (const perRequestTimeoutMs of [NaN, Infinity, 0, -1, 1.5, 1_800_001, '1500']) {
      assert.throws(
        () => buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['x'], perRequestTimeoutMs }),
        (e) => e.code === 'INVALID_PER_REQUEST_TIMEOUT' && e.reason === 'invalid-per-request-timeout',
        String(perRequestTimeoutMs),
      );
    }
    assert.ok(buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['x'], perRequestTimeoutMs: 1_800_000 }));
  });

  test('runNuclei: both timeouts present and distinct by default', async () => {
    const calls = [];
    const r = await runNuclei(
      { target: 'http://127.0.0.1:8080/', allowedHosts: ['127.0.0.1'], tags: ['wordpress'] },
      {
        execFileFn: async (file, args, opts) => { calls.push({ args, opts }); return { stdout: jsonl(SAMPLE), stderr: '' }; },
        resolveBinary: () => 'fake-nuclei',
      },
    );
    assert.equal(r.status, 'ok');
    assert.equal(calls[0].opts.timeout, 300_000);
    assert.equal(calls[0].opts.shell, false);
    assert.equal(timeoutArg(calls[0].args), '10');
  });

  test('runNuclei: explicit exec and per-request timeouts stay distinct', async () => {
    const calls = [];
    const r = await runNuclei(
      {
        target: 'http://127.0.0.1:8080/', allowedHosts: ['127.0.0.1'], tags: ['wordpress'],
        execTimeoutMs: 240_000, perRequestTimeoutMs: 5000,
      },
      {
        execFileFn: async (file, args, opts) => { calls.push({ args, opts }); return { stdout: jsonl(SAMPLE), stderr: '' }; },
        resolveBinary: () => 'fake-nuclei',
      },
    );
    assert.equal(r.status, 'ok');
    assert.equal(calls[0].opts.timeout, 240_000);
    assert.equal(timeoutArg(calls[0].args), '5');
  });

  test('runNuclei W5-02 regression: legacy timeoutMs 120s is outer only, argv stays 10s', async () => {
    const calls = [];
    const r = await runNuclei(
      {
        target: 'http://127.0.0.1:8080/', allowedHosts: ['127.0.0.1'], tags: ['wordpress'],
        timeoutMs: 120_000,
      },
      {
        execFileFn: async (file, args, opts) => { calls.push({ args, opts }); return { stdout: jsonl(SAMPLE), stderr: '' }; },
        resolveBinary: () => 'fake-nuclei',
      },
    );
    assert.equal(r.status, 'ok');
    assert.equal(calls[0].opts.timeout, 120_000);
    assert.equal(timeoutArg(calls[0].args), '10'); // not '120'
  });

  test('runNuclei: execTimeoutMs wins over legacy timeoutMs for the outer kill', async () => {
    const calls = [];
    const r = await runNuclei(
      {
        target: 'http://127.0.0.1:8080/', allowedHosts: ['127.0.0.1'], tags: ['wordpress'],
        timeoutMs: 120_000, execTimeoutMs: 60_000,
      },
      {
        execFileFn: async (file, args, opts) => { calls.push({ args, opts }); return { stdout: jsonl(SAMPLE), stderr: '' }; },
        resolveBinary: () => 'fake-nuclei',
      },
    );
    assert.equal(r.status, 'ok');
    assert.equal(calls[0].opts.timeout, 60_000);
  });

  test('runNuclei: invalid per-request / exec timeouts are invalid before lookup or exec', async () => {
    for (const [opts, reason] of [
      [{ perRequestTimeoutMs: 0 }, 'invalid-per-request-timeout'],
      [{ perRequestTimeoutMs: NaN }, 'invalid-per-request-timeout'],
      [{ execTimeoutMs: 1_800_001 }, 'invalid-timeout'],
      [{ execTimeoutMs: 60_000, timeoutMs: NaN }, 'invalid-timeout'],
    ]) {
      let execCalls = 0; let resolveCalls = 0;
      const r = await runNuclei(
        { target: 'http://127.0.0.1:8080/', allowedHosts: ['127.0.0.1'], tags: ['wordpress'], ...opts },
        { execFileFn: async () => { execCalls++; }, resolveBinary: () => { resolveCalls++; return 'fake-nuclei'; } },
      );
      assert.equal(r.status, 'invalid', JSON.stringify(opts));
      assert.equal(r.reason, reason, JSON.stringify(opts));
      assert.equal(execCalls, 0, JSON.stringify(opts));
      assert.equal(resolveCalls, 0, JSON.stringify(opts));
    }
  });
});

describe('excluded-tag deny-list and passive trees (argv construction, no live scan)', () => {
  const tValues = (args) => args.flatMap((a, i) => (a === '-t' ? [args[i + 1]] : []));
  const MODES_EXCLUDED = [
    'dos', 'fuzz', 'intrusive', 'brute-force', 'default-login', 'token-spray', 'oast',
    'exposure', 'panel', 'ssrf', 'lfi', 'rce', 'file-upload',
  ];

  test('deny-list matches modes NUCLEI_EXCLUDED_TAGS exactly', () => {
    assert.deepEqual([...NUCLEI_EXCLUDED_TAGS], MODES_EXCLUDED);
  });

  test('validateTemplateSelection rejects every excluded tag, case-insensitively', () => {
    for (const tag of MODES_EXCLUDED) {
      const v = validateTemplateSelection({ tags: [tag] });
      assert.equal(v.ok, false, tag);
      assert.equal(v.reason, 'excluded-tag', tag);
      assert.equal(v.token, tag);
    }
    assert.equal(validateTemplateSelection({ tags: ['OAST'] }).reason, 'excluded-tag');
    assert.equal(validateTemplateSelection({ tags: ['Fuzz'] }).reason, 'excluded-tag');
    const mixed = validateTemplateSelection({ tags: ['tech', 'oast'] });
    assert.equal(mixed.ok, false);
    assert.equal(mixed.reason, 'excluded-tag');
    assert.equal(mixed.token, 'oast');
  });

  test('modes detail tags and id-only selection stay allowed', () => {
    assert.equal(validateTemplateSelection({ tags: ['misconfig', 'tech', 'cve', 'xss', 'sqli'] }).ok, true);
    // Ids are not deny-listed by string; -etags always emitted covers them.
    assert.equal(validateTemplateSelection({ ids: ['oast'] }).ok, true);
  });

  test('default argv adds -etags and -ni, keeps single http -t, no -passive', () => {
    const args = buildNucleiArgs({ target: 'http://127.0.0.1:8080/', tags: ['tech'] });
    assert.ok(args.includes('-ni'));
    assert.equal(args[args.indexOf('-etags') + 1], MODES_EXCLUDED.join(','));
    assert.deepEqual(tValues(args), [DEFAULT_TEMPLATES_DIR]);
    assert.ok(!args.includes('-passive'));
    assert.equal(args[args.indexOf('-c') + 1], '1');
  });

  test('excluded tag throws INVALID_TEMPLATE_SELECTION with excluded-tag reason', () => {
    assert.throws(
      () => buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['tech', 'ssrf'] }),
      (e) => e.code === 'INVALID_TEMPLATE_SELECTION' && e.reason === 'excluded-tag',
    );
  });

  test('passiveTrees are pinned to dns/ssl/javascript in canonical order', () => {
    assert.deepEqual([...PASSIVE_TEMPLATE_TREES], ['dns', 'ssl', 'javascript']);
    assert.deepEqual(validatePassiveTrees([]), { ok: true, reason: 'selected', trees: [] });
    assert.deepEqual(validatePassiveTrees('DNS,ssl').trees, ['dns', 'ssl']);
    assert.deepEqual(validatePassiveTrees(['ssl', 'dns', 'dns']).trees, ['dns', 'ssl']);
    assert.deepEqual(validatePassiveTrees(['network']),
      { ok: false, reason: 'invalid-passive-tree', token: 'network', trees: [] });
    assert.match(passiveTemplateDir('dns'), /tools[\\/]nuclei-templates[\\/]dns$/);
    assert.match(passiveTemplateDir('SSL'), /tools[\\/]nuclei-templates[\\/]ssl$/);
    assert.equal(passiveTemplateDir('http'), null);
    assert.equal(passiveTemplateDir('../dns'), null);
    assert.equal(passiveTemplateDir(null), null);
  });

  test('opt-in passiveTrees add -passive and one extra -t per tree', () => {
    const args = buildNucleiArgs({
      target: 'http://127.0.0.1:8080/', tags: ['tech'], passiveTrees: ['ssl', 'dns'],
    });
    assert.ok(args.includes('-passive'));
    assert.ok(args.includes('-ni'));
    assert.equal(args[args.indexOf('-etags') + 1], MODES_EXCLUDED.join(','));
    assert.deepEqual(tValues(args), [
      DEFAULT_TEMPLATES_DIR,
      passiveTemplateDir('dns'),
      passiveTemplateDir('ssl'),
    ]);
    const single = buildNucleiArgs({
      target: 'http://127.0.0.1:8080/', ids: ['x'], passiveTrees: 'javascript',
    });
    assert.deepEqual(tValues(single), [DEFAULT_TEMPLATES_DIR, passiveTemplateDir('javascript')]);
    // Custom primary dir stays first; passive dirs are the vendored ones.
    const custom = buildNucleiArgs({
      target: 'http://127.0.0.1:8080/', ids: ['x'], templatesDir: '/tmp/tpls', passiveTrees: ['dns'],
    });
    assert.deepEqual(tValues(custom), ['/tmp/tpls', passiveTemplateDir('dns')]);
  });

  test('non-passive trees throw INVALID_PASSIVE_TREES', () => {
    for (const bad of [['network'], ['http'], ['code'], ['../../evil'], ['headless']]) {
      assert.throws(
        () => buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['x'], passiveTrees: bad }),
        (e) => e.code === 'INVALID_PASSIVE_TREES' && e.reason === 'invalid-passive-tree',
        JSON.stringify(bad),
      );
    }
  });

  test('runNuclei rejects excluded tags and bad trees before lookup or exec', async () => {
    let execCalls = 0; let resolveCalls = 0;
    const deps = {
      execFileFn: async () => { execCalls++; return { stdout: '' }; },
      resolveBinary: () => { resolveCalls++; return 'fake-nuclei'; },
    };
    const base = { target: 'http://127.0.0.1:8080/', allowedHosts: ['127.0.0.1'] };
    const excluded = await runNuclei({ ...base, tags: ['oast'] }, deps);
    assert.equal(excluded.status, 'invalid');
    assert.equal(excluded.reason, 'excluded-tag');
    const badTree = await runNuclei({ ...base, tags: ['tech'], passiveTrees: ['network'] }, deps);
    assert.equal(badTree.status, 'invalid');
    assert.equal(badTree.reason, 'invalid-passive-tree');
    assert.equal(execCalls, 0);
    assert.equal(resolveCalls, 0);
  });

  test('runNuclei carries opt-in passive argv; allowlist gate still first', async () => {
    const calls = [];
    const execFileFn = async (file, args) => {
      calls.push(args);
      return { stdout: jsonl(SAMPLE), stderr: '' };
    };
    const ok = await runNuclei(
      {
        target: 'http://127.0.0.1:8080/', allowedHosts: ['127.0.0.1'],
        tags: ['tech'], passiveTrees: ['dns', 'ssl', 'javascript'],
      },
      { execFileFn, resolveBinary: () => 'fake-nuclei' },
    );
    assert.equal(ok.status, 'ok');
    assert.ok(calls[0].includes('-passive'));
    assert.ok(calls[0].includes('-ni'));
    assert.deepEqual(tValues(calls[0]), [
      DEFAULT_TEMPLATES_DIR,
      passiveTemplateDir('dns'),
      passiveTemplateDir('ssl'),
      passiveTemplateDir('javascript'),
    ]);
    const deniedCalls = [];
    const denied = await runNuclei(
      {
        target: 'https://example.com/', allowedHosts: ['127.0.0.1'],
        tags: ['tech'], passiveTrees: ['dns'],
      },
      {
        execFileFn: async (file, args) => { deniedCalls.push(args); return { stdout: '' }; },
        resolveBinary: () => 'fake-nuclei',
      },
    );
    assert.equal(denied.status, 'denied');
    assert.equal(deniedCalls.length, 0);
  });

  test('parseCliArgs passive flags accumulate and expand', () => {
    assert.deepEqual(parseCliArgs([]).passiveTrees, []);
    assert.deepEqual(
      parseCliArgs(['--passive-tree', 'dns', '--passive-tree', 'ssl,javascript']).passiveTrees,
      ['dns', 'ssl', 'javascript'],
    );
    assert.deepEqual(parseCliArgs(['--passive']).passiveTrees, ['dns', 'ssl', 'javascript']);
  });

  test('CLI dry-run plans passive argv and rejects excluded tag / bad tree', async () => {
    async function runCli(args) {
      try {
        const { stdout } = await execFileAsync(process.execPath, [runnerPath, ...args], { env: process.env });
        return { code: 0, stdout };
      } catch (e) {
        return { code: e.code, stdout: e.stdout ?? '' };
      }
    }
    const planned = await runCli([
      '--target', 'http://127.0.0.1:8080/', '--allow-host', '127.0.0.1',
      '--tag', 'tech', '--passive-tree', 'dns', '--dry-run',
    ]);
    assert.equal(planned.code, 0);
    const plannedArgs = JSON.parse(planned.stdout).argsList[0];
    assert.ok(plannedArgs.includes('-passive'));
    assert.ok(plannedArgs.includes('-ni'));
    assert.deepEqual(tValues(plannedArgs), [DEFAULT_TEMPLATES_DIR, passiveTemplateDir('dns')]);

    const excluded = await runCli([
      '--target', 'http://127.0.0.1:8080/', '--allow-host', '127.0.0.1',
      '--tag', 'oast', '--dry-run',
    ]);
    assert.equal(excluded.code, 2);
    assert.equal(JSON.parse(excluded.stdout).status, 'invalid');
    assert.equal(JSON.parse(excluded.stdout).reason, 'excluded-tag');

    const badTree = await runCli([
      '--target', 'http://127.0.0.1:8080/', '--allow-host', '127.0.0.1',
      '--tag', 'tech', '--passive-tree', 'network', '--dry-run',
    ]);
    assert.equal(badTree.code, 2);
    assert.equal(JSON.parse(badTree.stdout).status, 'invalid');
    assert.equal(JSON.parse(badTree.stdout).reason, 'invalid-passive-tree');
  });
});

describe('parseNucleiOutput / validateNucleiRecords', () => {
  test('parses JSONL and passes records through unchanged', () => {
    const r = parseNucleiOutput(jsonl(SAMPLE, { ...SAMPLE, 'template-id': 'second' }));
    assert.equal(r.ok, true);
    assert.equal(r.records.length, 2);
    assert.deepEqual(r.records[0], SAMPLE);
    assert.equal(r.records[0].info.severity, 'medium');
  });
  test('empty output is ok with zero records', () => {
    assert.deepEqual(parseNucleiOutput(''), { ok: true, records: [], errors: [] });
    assert.deepEqual(parseNucleiOutput('\n\n'), { ok: true, records: [], errors: [] });
  });
  test('invalid json line is reported and excluded, valid lines kept', () => {
    const r = parseNucleiOutput(jsonl(SAMPLE) + 'not-json\n');
    assert.equal(r.ok, false);
    assert.equal(r.records.length, 1);
    assert.equal(r.errors[0].reason, 'invalid-json');
    assert.equal(r.errors[0].line, 2);
  });
  test('record missing template-id or host is rejected', () => {
    const r = parseNucleiOutput(jsonl({ host: 'x' }, { 'template-id': 't' }));
    assert.equal(r.records.length, 0);
    assert.equal(r.errors.length, 2);
    assert.equal(r.errors[0].reason, 'missing-required-field');
  });
  test('validateNucleiRecords shape checks', () => {
    assert.equal(validateNucleiRecords([SAMPLE]).ok, true);
    assert.equal(validateNucleiRecords('nope').ok, false);
    assert.equal(validateNucleiRecords([null]).ok, false);
    assert.equal(validateNucleiRecords([{ templateID: 't', url: 'http://x/' }]).ok, true);
  });
});

describe('findNucleiBinary', () => {
  test('returns null when PATH is empty and nothing configured', () => {
    assert.equal(findNucleiBinary({ env: { PATH: '' } }), null);
  });
  test('finds executable via NUCLEI_BIN and via PATH dir; ignores non-executables', (t) => {
    const dir = mkdtempSync(path.join(tmpdir(), 'nuclei-fake-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const bin = path.join(dir, 'nuclei');
    writeFileSync(bin, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    assert.equal(findNucleiBinary({ explicitPath: bin, env: { PATH: '' } }), bin);
    assert.equal(findNucleiBinary({ env: { PATH: dir } }), bin);
    assert.equal(findNucleiBinary({ env: { NUCLEI_BIN: bin, PATH: '' } }), bin);
    const plain = path.join(dir, 'plain');
    writeFileSync(plain, 'x', { mode: 0o644 });
    chmodSync(plain, 0o644);
    assert.equal(findNucleiBinary({ explicitPath: plain, env: { PATH: '' } }), null);
  });
});

describe('runNuclei (fake exec only)', () => {
  const base = {
    target: 'http://127.0.0.1:8080/', allowedHosts: ['127.0.0.1'],
    tags: ['wordpress'], ids: ['example-id'],
  };
  const fakeOk = (calls) => async (file, args, opts) => {
    calls.push({ file, args, opts });
    return { stdout: jsonl(SAMPLE), stderr: '' };
  };

  test('denied target: nothing resolved or executed', async () => {
    let execCalls = 0; let resolveCalls = 0;
    const r = await runNuclei(
      { ...base, target: 'https://example.com/' },
      { execFileFn: async () => { execCalls++; }, resolveBinary: () => { resolveCalls++; return 'fake-nuclei'; } },
    );
    assert.equal(r.status, 'denied');
    assert.equal(r.reason, 'non-loopback-host');
    assert.equal(execCalls, 0);
    assert.equal(resolveCalls, 0);
  });

  test('public target denied even when allowlisted (loopback only)', async () => {
    let execCalls = 0; let resolveCalls = 0;
    const r = await runNuclei(
      { ...base, target: 'https://example.com/', allowedHosts: ['example.com'] },
      { execFileFn: async () => { execCalls++; }, resolveBinary: () => { resolveCalls++; return 'fake-nuclei'; } },
    );
    assert.equal(r.status, 'denied');
    assert.equal(r.reason, 'non-loopback-host');
    assert.equal(execCalls, 0);
    assert.equal(resolveCalls, 0);
  });

  test('one denied target in a list refuses the whole run', async () => {
    let execCalls = 0;
    const r = await runNuclei(
      { ...base, targets: ['http://127.0.0.1/', 'https://example.com/'] },
      { execFileFn: async () => { execCalls++; return { stdout: '' }; }, resolveBinary: () => 'fake-nuclei' },
    );
    assert.equal(r.status, 'denied');
    assert.equal(execCalls, 0);
  });

  test('no template selection: invalid, nothing executed', async () => {
    let execCalls = 0;
    const r = await runNuclei(
      { target: base.target, allowedHosts: base.allowedHosts },
      { execFileFn: async () => { execCalls++; }, resolveBinary: () => 'fake-nuclei' },
    );
    assert.equal(r.status, 'invalid');
    assert.equal(r.reason, 'no-template-selected');
    assert.equal(execCalls, 0);
  });

  test('not-installed: normal result, nothing executed, no fallback scan', async () => {
    let execCalls = 0;
    const r = await runNuclei(base, {
      execFileFn: async () => { execCalls++; },
      resolveBinary: () => null,
    });
    assert.equal(r.status, 'not-installed');
    assert.equal(r.binary, null);
    assert.deepEqual(r.records, []);
    assert.equal(execCalls, 0);
  });

  test('ok: fake exec receives gated args, stdout JSONL parsed to records', async () => {
    const calls = [];
    const r = await runNuclei(base, { execFileFn: fakeOk(calls), resolveBinary: () => 'fake-nuclei' });
    assert.equal(r.status, 'ok');
    assert.equal(calls.length, 1);
    assert.equal(calls[0].file, 'fake-nuclei');
    assert.ok(calls[0].args.includes('-tags'));
    assert.ok(calls[0].args.includes('-id'));
    assert.equal(calls[0].opts.timeout, 300_000);
    assert.deepEqual(r.records, [SAMPLE]);
    assert.equal(r.results[0].args, calls[0].args);
  });

  test('ok: exec args pass the template dir via -t, never -templates-directory', async () => {
    const calls = [];
    const withDir = await runNuclei(
      { ...base, templatesDir: '/tmp/tpls' },
      { execFileFn: fakeOk(calls), resolveBinary: () => 'fake-nuclei' },
    );
    assert.equal(withDir.status, 'ok');
    assert.ok(calls[0].args.includes('-t'));
    assert.equal(calls[0].args[calls[0].args.indexOf('-t') + 1], '/tmp/tpls');
    assert.ok(!calls[0].args.includes('-templates-directory'));
    // Safety gates still apply alongside -t: explicit tags/ids required.
    assert.ok(calls[0].args.includes('-tags'));
    assert.ok(calls[0].args.includes('-id'));
    const defaultCalls = [];
    const withDefault = await runNuclei(base, { execFileFn: fakeOk(defaultCalls), resolveBinary: () => 'fake-nuclei' });
    assert.equal(withDefault.status, 'ok');
    assert.equal(defaultCalls[0].args[defaultCalls[0].args.indexOf('-t') + 1], DEFAULT_TEMPLATES_DIR);
    assert.ok(!defaultCalls[0].args.includes('-templates-directory'));
  });

  test('ok: records are read from -o output file when present', async () => {
    const r = await runNuclei(
      { ...base, outputPath: '/tmp/lab-out.jsonl' },
      {
        execFileFn: async () => ({ stdout: '', stderr: '' }),
        resolveBinary: () => 'fake-nuclei',
        readOutputFile: async () => jsonl(SAMPLE),
      },
    );
    assert.equal(r.status, 'ok');
    assert.deepEqual(r.records, [SAMPLE]);
    assert.equal(r.results[0].outputPath, '/tmp/lab-out.jsonl');
  });

  test('multiple targets run serially in order', async () => {
    const order = [];
    let active = 0; let maxActive = 0;
    const execFileFn = async (file, args) => {
      active++; maxActive = Math.max(maxActive, active);
      await new Promise((res) => setTimeout(res, 10));
      order.push(args[args.indexOf('-u') + 1]);
      active--;
      return { stdout: jsonl(SAMPLE), stderr: '' };
    };
    const r = await runNuclei(
      { ...base, targets: ['http://127.0.0.1:8080/', 'http://127.0.0.1:9090/'] },
      { execFileFn, resolveBinary: () => 'fake-nuclei' },
    );
    assert.equal(r.status, 'ok');
    assert.deepEqual(order, ['http://127.0.0.1:8080/', 'http://127.0.0.1:9090/']);
    assert.equal(maxActive, 1);
    assert.equal(r.records.length, 2);
  });

  test('timeout: partial records kept, later targets not executed (fail-fast)', async () => {
    let execCalls = 0;
    const execFileFn = async () => {
      execCalls++;
      const e = new Error('timed out'); e.killed = true; e.code = 'ETIMEDOUT'; e.stdout = jsonl(SAMPLE);
      throw e;
    };
    const r = await runNuclei(
      { ...base, targets: ['http://127.0.0.1:8080/', 'http://127.0.0.1:9090/'] },
      { execFileFn, resolveBinary: () => 'fake-nuclei' },
    );
    assert.equal(r.status, 'timeout');
    assert.equal(execCalls, 1);
    assert.deepEqual(r.records, [SAMPLE]);
  });

  test('exec failure maps to failed; bad output maps to invalid-output', async () => {
    const failed = await runNuclei(base, {
      execFileFn: async () => { throw new Error('boom'); },
      resolveBinary: () => 'fake-nuclei',
    });
    assert.equal(failed.status, 'failed');
    const badOut = await runNuclei(base, {
      execFileFn: async () => ({ stdout: 'garbage\n', stderr: '' }),
      resolveBinary: () => 'fake-nuclei',
    });
    assert.equal(badOut.status, 'invalid-output');
    assert.equal(badOut.results[0].errors[0].reason, 'invalid-json');
  });

  test('injected normalizeFn receives pass-through records', async () => {
    const r = await runNuclei(base, {
      execFileFn: fakeOk([]),
      resolveBinary: () => 'fake-nuclei',
      normalizeFn: (recs) => recs.map((x) => x['template-id']),
    });
    assert.equal(r.status, 'ok');
    assert.deepEqual(r.results[0].normalized, ['example-template']);
  });
});

describe('runNuclei bounded timeouts / credentials / ports', () => {
  const base = {
    target: 'http://127.0.0.1:8080/', allowedHosts: ['127.0.0.1'],
    tags: ['wordpress'], ids: ['example-id'],
  };
  test('NaN/Infinity/huge timeouts are invalid before binary lookup or exec', async () => {
    for (const timeoutMs of [NaN, Infinity, -Infinity, 0, 1.5, 1_800_001, Number.MAX_SAFE_INTEGER]) {
      let execCalls = 0; let resolveCalls = 0;
      const r = await runNuclei(
        { ...base, timeoutMs },
        { execFileFn: async () => { execCalls++; }, resolveBinary: () => { resolveCalls++; return 'fake-nuclei'; } },
      );
      assert.equal(r.status, 'invalid', String(timeoutMs));
      assert.equal(r.reason, 'invalid-timeout', String(timeoutMs));
      assert.equal(execCalls, 0, String(timeoutMs));
      assert.equal(resolveCalls, 0, String(timeoutMs));
    }
  });
  test('boundary timeout 1800000 is accepted', async () => {
    const calls = [];
    const r = await runNuclei({ ...base, timeoutMs: 1_800_000 }, {
      execFileFn: async (file, args, opts) => { calls.push(opts); return { stdout: `${JSON.stringify(SAMPLE)}\n` }; },
      resolveBinary: () => 'fake-nuclei',
    });
    assert.equal(r.status, 'ok');
    assert.equal(calls[0].timeout, 1_800_000);
  });
  test('credential url is denied before anything executes', async () => {
    let execCalls = 0;
    const r = await runNuclei(
      { ...base, target: 'http://user:pass@127.0.0.1:8080/' },
      { execFileFn: async () => { execCalls++; }, resolveBinary: () => 'fake-nuclei' },
    );
    assert.equal(r.status, 'denied');
    assert.equal(r.reason, 'invalid-target');
    assert.equal(execCalls, 0);
  });
  test('port mismatch against a ported allowlist entry is denied', async () => {
    let execCalls = 0;
    const r = await runNuclei(
      { ...base, target: 'http://127.0.0.1:9999/', allowedHosts: ['http://127.0.0.1:8080/'] },
      { execFileFn: async () => { execCalls++; }, resolveBinary: () => 'fake-nuclei' },
    );
    assert.equal(r.status, 'denied');
    assert.equal(r.reason, 'port-not-allowed');
    assert.equal(execCalls, 0);
  });
});

describe('parseCliArgs bounded ints', () => {
  test('valid timeout and rate limit parse as integers', () => {
    const o = parseCliArgs(['--target', 'http://127.0.0.1/', '--timeout-ms', '1500', '--rate-limit', '5']);
    assert.equal(o.timeoutMs, 1500);
    assert.equal(o.rateLimit, 5);
  });
  test('separated timeout flags parse distinctly (W5-02)', () => {
    const o = parseCliArgs([
      '--target', 'http://127.0.0.1/',
      '--exec-timeout-ms', '240000', '--per-request-timeout-ms', '5000',
    ]);
    assert.equal(o.execTimeoutMs, 240000);
    assert.equal(o.perRequestTimeoutMs, 5000);
    assert.equal(o.timeoutMs, undefined);
    for (const v of ['abc', 'NaN', 'Infinity', '0', '-1', '1.5', '1800001']) {
      assert.throws(() => parseCliArgs(['--exec-timeout-ms', v]), (e) => e.code === 'INVALID_TIMEOUT', v);
      assert.throws(() => parseCliArgs(['--per-request-timeout-ms', v]),
        (e) => e.code === 'INVALID_PER_REQUEST_TIMEOUT', v);
    }
  });
  test('NaN/Infinity/huge timeouts are rejected', () => {
    for (const v of ['abc', 'NaN', 'Infinity', '-Infinity', '0', '-1', '1.5', '1800001', '999999999999']) {
      assert.throws(() => parseCliArgs(['--timeout-ms', v]), (e) => e.code === 'INVALID_TIMEOUT', v);
    }
  });
  test('NaN/Infinity rate limits are rejected', () => {
    for (const v of ['abc', 'Infinity', '0', '1.5']) {
      assert.throws(() => parseCliArgs(['--rate-limit', v]), (e) => e.code === 'INVALID_RATE_LIMIT', v);
    }
  });
});

describe('CLI (subprocess; denied / dry-run / not-installed only)', () => {
  async function runCli(args, env = {}) {
    const mergedEnv = { ...process.env, ...env };
    if (env.PATH === '') delete mergedEnv.NUCLEI_BIN;
    try {
      const { stdout } = await execFileAsync(process.execPath, [runnerPath, ...args], { env: mergedEnv });
      return { code: 0, stdout };
    } catch (e) {
      return { code: e.code, stdout: e.stdout ?? '' };
    }
  }

  test('denied exits 2 without scanning', async () => {
    const r = await runCli(['--target', 'https://example.com/', '--allow-host', '127.0.0.1', '--tag', 'wordpress']);
    assert.equal(r.code, 2);
    assert.equal(JSON.parse(r.stdout).status, 'denied');
  });

  test('dry-run with allowed host exits 0 and prints planned args', async () => {
    const r = await runCli(['--target', 'http://127.0.0.1:8080/', '--allow-host', '127.0.0.1', '--id', 'example-id', '--dry-run']);
    assert.equal(r.code, 0);
    const out = JSON.parse(r.stdout);
    assert.equal(out.status, 'dry-run');
    assert.ok(out.argsList[0].includes('-id'));
  });

  test('dry-run reports distinct default timeouts and argv -timeout 10', async () => {
    const r = await runCli(['--target', 'http://127.0.0.1:8080/', '--allow-host', '127.0.0.1', '--id', 'example-id', '--dry-run']);
    assert.equal(r.code, 0);
    const out = JSON.parse(r.stdout);
    assert.equal(out.execTimeoutMs, 300_000);
    assert.equal(out.perRequestTimeoutMs, 10_000);
    assert.equal(out.argsList[0][out.argsList[0].indexOf('-timeout') + 1], '10');
  });

  test('dry-run W5-02 regression: --timeout-ms 120000 is outer only, argv stays 10', async () => {
    const r = await runCli([
      '--target', 'http://127.0.0.1:8080/', '--allow-host', '127.0.0.1', '--id', 'example-id',
      '--timeout-ms', '120000', '--dry-run',
    ]);
    assert.equal(r.code, 0);
    const out = JSON.parse(r.stdout);
    assert.equal(out.execTimeoutMs, 120_000);
    assert.equal(out.perRequestTimeoutMs, 10_000);
    assert.equal(out.argsList[0][out.argsList[0].indexOf('-timeout') + 1], '10'); // not '120'
  });

  test('dry-run with separated flags plans distinct values', async () => {
    const r = await runCli([
      '--target', 'http://127.0.0.1:8080/', '--allow-host', '127.0.0.1', '--id', 'example-id',
      '--exec-timeout-ms', '240000', '--per-request-timeout-ms', '5000', '--dry-run',
    ]);
    assert.equal(r.code, 0);
    const out = JSON.parse(r.stdout);
    assert.equal(out.execTimeoutMs, 240_000);
    assert.equal(out.perRequestTimeoutMs, 5000);
    assert.equal(out.argsList[0][out.argsList[0].indexOf('-timeout') + 1], '5');
  });

  test('dry-run with --templates-dir plans -t, never -templates-directory', async () => {
    const r = await runCli(['--target', 'http://127.0.0.1:8080/', '--allow-host', '127.0.0.1', '--id', 'example-id', '--templates-dir', '/tmp/tpls', '--dry-run']);
    assert.equal(r.code, 0);
    const out = JSON.parse(r.stdout);
    assert.equal(out.status, 'dry-run');
    assert.ok(out.argsList[0].includes('-t'));
    assert.equal(out.argsList[0][out.argsList[0].indexOf('-t') + 1], '/tmp/tpls');
    assert.ok(!out.argsList[0].includes('-templates-directory'));
  });

  test('credential url exits 2 denied', async () => {
    const r = await runCli(['--target', 'http://user:pass@127.0.0.1:8080/', '--allow-host', '127.0.0.1', '--tag', 'wordpress']);
    assert.equal(r.code, 2);
    const out = JSON.parse(r.stdout);
    assert.equal(out.status, 'denied');
    assert.equal(out.reason, 'invalid-target');
  });

  test('port mismatch exits 2 denied', async () => {
    const r = await runCli(['--target', 'http://127.0.0.1:9999/', '--allow-host', 'http://127.0.0.1:8080/', '--tag', 'wordpress']);
    assert.equal(r.code, 2);
    const out = JSON.parse(r.stdout);
    assert.equal(out.status, 'denied');
    assert.equal(out.reason, 'port-not-allowed');
  });

  test('invalid --timeout-ms exits 2', async () => {
    for (const v of ['abc', 'Infinity', '999999999999']) {
      const r = await runCli(['--target', 'http://127.0.0.1/', '--allow-host', '127.0.0.1', '--tag', 'wordpress', '--timeout-ms', v]);
      assert.equal(r.code, 2, v);
    }
  });

  test('not-installed exits 0 when no binary is resolvable', async () => {
    const env = { PATH: '' };
    delete env.NUCLEI_BIN;
    const r = await runCli(
      ['--target', 'http://127.0.0.1:8080/', '--allow-host', '127.0.0.1', '--tag', 'wordpress'],
      env,
    );
    assert.equal(r.code, 0);
    const out = JSON.parse(r.stdout);
    assert.equal(out.status, 'not-installed');
    assert.match(out.message, /未導入/);
  });
});

// R20-04: REAL-runner smoke. Capability is probed without executing
// anything (findNucleiBinary only stat()s candidates; existsSync only
// stats the template), and execution additionally requires the explicit
// SECURI_LAB_REAL_SMOKE=1 opt-in: nuclei's startup behaviour is
// environment-dependent (in the CODE-3 verification environment the
// binary printed its banner and hung before the first request for
// >120 s despite -disable-update-check/-ni, so an unconditional scan
// assert would hang or fail there for reasons unrelated to this
// runner). Where the operator opts in, the test runs the real binary
// through the real runNuclei() gate (loopback + allowlist + template
// selection) against a 127.0.0.1 port-0 server that answers like
// Apache, selecting the single vendored apache-detect template by id
// with templatesDir pointed at that one file (loading the whole http
// tree is the production default but dominates smoke runtime). When
// any gate is absent the test is skipped with that reason; it never
// falls back to a fake exec.
describe('runNuclei REAL binary smoke (loopback, capability-gated)', () => {
  const realBinary = findNucleiBinary();
  const apacheTemplatePath = path.join(DEFAULT_TEMPLATES_DIR, 'technologies', 'apache', 'apache-detect.yaml');
  const missingReason = process.env.SECURI_LAB_REAL_SMOKE !== '1'
    ? 'real nuclei smoke requires SECURI_LAB_REAL_SMOKE=1 (binary startup is environment-dependent; see comment above)'
    : !realBinary
      ? 'nuclei binary not found (set NUCLEI_BIN or install nuclei on PATH)'
      : !existsSync(apacheTemplatePath)
        ? `nuclei template not found: ${apacheTemplatePath}`
        : null;

  test('executes the real nuclei binary against a loopback Apache-like server', { skip: missingReason }, async () => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', server: 'Apache/2.4.57' });
      res.end('<html><head><title>smoke</title></head><body>ok</body></html>');
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const { port } = server.address();
      const target = `http://127.0.0.1:${port}/`;
      const result = await runNuclei({
        targets: [target],
        allowedHosts: [`127.0.0.1:${port}`],
        ids: ['apache-detect'],
        templatesDir: apacheTemplatePath,
        execTimeoutMs: 300_000,
        perRequestTimeoutMs: 5_000,
      });
      assert.equal(result.gate[0].allowed, true);
      assert.equal(result.binary, realBinary);
      assert.equal(result.status, 'ok', JSON.stringify(result.results));
      assert.ok(result.records.length >= 1, 'expected at least one real nuclei finding');
      assert.ok(
        result.records.some((record) => record['template-id'] === 'apache-detect'),
        `expected apache-detect finding, got ${JSON.stringify(result.records.map((r) => r['template-id']))}`,
      );
    } finally {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  });
});
