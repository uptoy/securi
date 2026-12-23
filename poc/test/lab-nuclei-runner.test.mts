// Tests for poc/tools/lab/nuclei-runner.mjs.
// Fake exec/resolver only: the real nuclei binary is never executed
// and no scan is performed.
import assert from 'node:assert/strict';
import { execFile, type ExecFileException } from 'node:child_process';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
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
  type ExecFileFn,
  type ExecFileOptionsLike,
  type NucleiRecord,
} from '../tools/lab/nuclei-runner.mjs';

const runnerPath = fileURLToPath(new URL('../tools/lab/nuclei-runner.mjs', import.meta.url));

interface ExecCall {
  readonly file: string;
  readonly args: string[];
  readonly opts: ExecFileOptionsLike;
}

interface CliRunResult {
  readonly code: number;
  readonly stdout: string;
}

interface CliOutput {
  readonly status: string | undefined;
  readonly reason: string | undefined;
  readonly message: string | undefined;
  readonly argsList: string[][] | undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function errorCodeOf(err: unknown): unknown {
  return isRecord(err) ? err['code'] : undefined;
}

function errorReasonOf(err: unknown): unknown {
  return isRecord(err) ? err['reason'] : undefined;
}

function throwsCode(fn: () => unknown, code: string, message?: string): void {
  const validator = (err: unknown): boolean => err instanceof Error && errorCodeOf(err) === code;
  if (message === undefined) {
    assert.throws(fn, validator);
  } else {
    assert.throws(fn, validator, message);
  }
}

function throwsCodeReason(fn: () => unknown, code: string, reason: string, message?: string): void {
  const validator = (err: unknown): boolean => err instanceof Error && errorCodeOf(err) === code && errorReasonOf(err) === reason;
  if (message === undefined) {
    assert.throws(fn, validator);
  } else {
    assert.throws(fn, validator, message);
  }
}

function firstOf<T>(list: readonly T[]): T {
  const value: T | undefined = list[0];
  if (value === undefined) {
    throw new Error('expected a non-empty list');
  }
  return value;
}

function stringAt(list: readonly string[], index: number): string {
  const value: string | undefined = list[index];
  if (value === undefined) {
    throw new Error(`missing string element at index ${String(index)}`);
  }
  return value;
}

function mustString(value: string | undefined): string {
  if (value === undefined) {
    throw new Error('expected a string value');
  }
  return value;
}

function severityOf(record: unknown): unknown {
  if (!isRecord(record)) {
    return undefined;
  }
  const info: unknown = record['info'];
  return isRecord(info) ? info['severity'] : undefined;
}

function exitCodeOf(err: unknown): number {
  const code: unknown = errorCodeOf(err);
  if (typeof code === 'number') {
    return code;
  }
  if (typeof code === 'string') {
    const parsed: number = Number(code);
    return Number.isNaN(parsed) ? 1 : parsed;
  }
  return 1;
}

function stdoutOf(err: unknown): string {
  if (isRecord(err)) {
    const stdout: unknown = err['stdout'];
    if (typeof stdout === 'string') {
      return stdout;
    }
    if (Buffer.isBuffer(stdout)) {
      return stdout.toString('utf8');
    }
  }
  return '';
}

function execFileText(
  file: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(file, [...args], { env, encoding: 'utf8' }, (error: ExecFileException | null, stdout: string, stderr: string) => {
      if (error !== null) {
        Object.assign(error, { stdout, stderr });
        reject(error instanceof Error ? error : new Error('execFile failed'));
        return;
      }
      resolve({ stdout, stderr });
    });
  });
}

function stringProp(record: Record<string, unknown>, key: string): string | undefined {
  const value: unknown = record[key];
  return typeof value === 'string' ? value : undefined;
}

function isStringList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item: unknown): boolean => typeof item === 'string');
}

function stringListsProp(record: Record<string, unknown>, key: string): string[][] | undefined {
  const value: unknown = record[key];
  if (!Array.isArray(value)) {
    return undefined;
  }
  const out: string[][] = [];
  for (const item of value) {
    if (!isStringList(item)) {
      return undefined;
    }
    out.push(item);
  }
  return out;
}

function parseCliOutput(stdout: string): CliOutput {
  const parsed: unknown = JSON.parse(stdout);
  if (!isRecord(parsed)) {
    throw new Error('expected a JSON object from the CLI');
  }
  return {
    status: stringProp(parsed, 'status'),
    reason: stringProp(parsed, 'reason'),
    message: stringProp(parsed, 'message'),
    argsList: stringListsProp(parsed, 'argsList'),
  };
}

function firstArgsList(output: CliOutput): string[] {
  const argsList: string[][] | undefined = output.argsList;
  if (argsList === undefined) {
    throw new Error('expected argsList in CLI output');
  }
  return firstOf(argsList);
}

const SAMPLE: NucleiRecord = {
  'template-id': 'example-template',
  host: 'http://127.0.0.1:8080/',
  'matched-at': 'http://127.0.0.1:8080/login',
  info: { name: 'Example', severity: 'medium' },
};
const jsonl = (...recs: NucleiRecord[]): string => recs.map((r: NucleiRecord): string => JSON.stringify(r)).join('\n') + '\n';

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
    assert.equal(parseTargetHost('http://127.0.0.1:80/')?.port, 80);
    assert.equal(parseTargetHost('https://example.com:443/')?.port, 443);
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
    assert.equal(args[args.indexOf('-timeout') + 1], '2'); // ceil(1500ms / 1000)
    assert.ok(args.includes('-disable-update-check'));
    // Template dir goes via -t (http subset by default); nuclei v3.11.1
    // has no -templates-directory flag and rejects it as undefined.
    assert.ok(args.includes('-t'));
    assert.equal(args[args.indexOf('-t') + 1], DEFAULT_TEMPLATES_DIR);
    assert.ok(!args.includes('-templates-directory'));
  });
  test('no tags/ids throws instead of defaulting to all templates', () => {
    throwsCode(() => buildNucleiArgs({ target: 'http://127.0.0.1/' }),
      'INVALID_TEMPLATE_SELECTION');
    throwsCode(() => buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['*'] }),
      'INVALID_TEMPLATE_SELECTION');
  });
  test('missing target and bad rate-limit throw', () => {
    throwsCode(() => buildNucleiArgs({ tags: ['x'] }), 'INVALID_TARGET');
    throwsCode(() => buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['x'], rateLimit: 0 }),
      'INVALID_RATE_LIMIT');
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
    throwsCode(
      () => buildNucleiArgs({ target: 'http://user:pass@127.0.0.1:8080/', tags: ['x'] }),
      'INVALID_TARGET',
    );
  });
  test('NaN/Infinity/huge/non-integer timeouts throw INVALID_TIMEOUT', () => {
    for (const timeoutMs of [NaN, Infinity, -Infinity, 0, -1, 1.5, 1_800_001, Number.MAX_SAFE_INTEGER]) {
      throwsCode(
        () => buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['x'], timeoutMs }),
        'INVALID_TIMEOUT',
        String(timeoutMs),
      );
    }
    const stringTimeoutOptions: unknown = { target: 'http://127.0.0.1/', tags: ['x'], timeoutMs: '1500' };
    throwsCode(
      () => {
        const result: unknown = Reflect.apply(buildNucleiArgs, undefined, [stringTimeoutOptions]);
        return result;
      },
      'INVALID_TIMEOUT',
      '1500',
    );
    assert.ok(buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['x'], timeoutMs: 1_800_000 }).length > 0);
    assert.ok(buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['x'], timeoutMs: 1 }).length > 0);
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

describe('excluded-tag deny-list and passive trees (argv construction, no live scan)', () => {
  const tValues = (args: readonly string[]): string[] => args.flatMap(
    (a: string, i: number): string[] => {
      const next: string | undefined = args[i + 1];
      return a === '-t' && next !== undefined ? [next] : [];
    },
  );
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
    throwsCodeReason(
      () => buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['tech', 'ssrf'] }),
      'INVALID_TEMPLATE_SELECTION',
      'excluded-tag',
    );
  });

  test('passiveTrees are pinned to dns/ssl/javascript in canonical order', () => {
    assert.deepEqual([...PASSIVE_TEMPLATE_TREES], ['dns', 'ssl', 'javascript']);
    assert.deepEqual(validatePassiveTrees([]), { ok: true, reason: 'selected', trees: [] });
    assert.deepEqual(validatePassiveTrees('DNS,ssl').trees, ['dns', 'ssl']);
    assert.deepEqual(validatePassiveTrees(['ssl', 'dns', 'dns']).trees, ['dns', 'ssl']);
    assert.deepEqual(validatePassiveTrees(['network']),
      { ok: false, reason: 'invalid-passive-tree', token: 'network', trees: [] });
    assert.match(mustString(passiveTemplateDir('dns') ?? undefined), /tools[\\/]nuclei-templates[\\/]dns$/);
    assert.match(mustString(passiveTemplateDir('SSL') ?? undefined), /tools[\\/]nuclei-templates[\\/]ssl$/);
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
      throwsCodeReason(
        () => buildNucleiArgs({ target: 'http://127.0.0.1/', tags: ['x'], passiveTrees: bad }),
        'INVALID_PASSIVE_TREES',
        'invalid-passive-tree',
        JSON.stringify(bad),
      );
    }
  });

  test('runNuclei rejects excluded tags and bad trees before lookup or exec', async () => {
    let execCalls = 0; let resolveCalls = 0;
    const deps = {
      execFileFn: (): Promise<{ stdout: string }> => { execCalls++; return Promise.resolve({ stdout: '' }); },
      resolveBinary: (): string => { resolveCalls++; return 'fake-nuclei'; },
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
    const calls: string[][] = [];
    const execFileFn: ExecFileFn = (_file, args) => {
      calls.push(args);
      return Promise.resolve({ stdout: jsonl(SAMPLE), stderr: '' });
    };
    const ok = await runNuclei(
      {
        target: 'http://127.0.0.1:8080/', allowedHosts: ['127.0.0.1'],
        tags: ['tech'], passiveTrees: ['dns', 'ssl', 'javascript'],
      },
      { execFileFn, resolveBinary: () => 'fake-nuclei' },
    );
    assert.equal(ok.status, 'ok');
    assert.ok(firstOf(calls).includes('-passive'));
    assert.ok(firstOf(calls).includes('-ni'));
    assert.deepEqual(tValues(firstOf(calls)), [
      DEFAULT_TEMPLATES_DIR,
      passiveTemplateDir('dns'),
      passiveTemplateDir('ssl'),
      passiveTemplateDir('javascript'),
    ]);
    const deniedCalls: string[][] = [];
    const denied = await runNuclei(
      {
        target: 'https://example.com/', allowedHosts: ['127.0.0.1'],
        tags: ['tech'], passiveTrees: ['dns'],
      },
      {
        execFileFn: (_file, args) => { deniedCalls.push(args); return Promise.resolve({ stdout: '' }); },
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
    async function runCli(args: readonly string[]): Promise<CliRunResult> {
      try {
        const { stdout } = await execFileText(process.execPath, [runnerPath, ...args], process.env);
        return { code: 0, stdout };
      } catch (err) {
        return { code: exitCodeOf(err), stdout: stdoutOf(err) };
      }
    }
    const planned = await runCli([
      '--target', 'http://127.0.0.1:8080/', '--allow-host', '127.0.0.1',
      '--tag', 'tech', '--passive-tree', 'dns', '--dry-run',
    ]);
    assert.equal(planned.code, 0);
    const plannedArgs = firstArgsList(parseCliOutput(planned.stdout));
    assert.ok(plannedArgs.includes('-passive'));
    assert.ok(plannedArgs.includes('-ni'));
    assert.deepEqual(tValues(plannedArgs), [DEFAULT_TEMPLATES_DIR, passiveTemplateDir('dns')]);

    const excluded = await runCli([
      '--target', 'http://127.0.0.1:8080/', '--allow-host', '127.0.0.1',
      '--tag', 'oast', '--dry-run',
    ]);
    assert.equal(excluded.code, 2);
    assert.equal(parseCliOutput(excluded.stdout).status, 'invalid');
    assert.equal(parseCliOutput(excluded.stdout).reason, 'excluded-tag');

    const badTree = await runCli([
      '--target', 'http://127.0.0.1:8080/', '--allow-host', '127.0.0.1',
      '--tag', 'tech', '--passive-tree', 'network', '--dry-run',
    ]);
    assert.equal(badTree.code, 2);
    assert.equal(parseCliOutput(badTree.stdout).status, 'invalid');
    assert.equal(parseCliOutput(badTree.stdout).reason, 'invalid-passive-tree');
  });
});

describe('parseNucleiOutput / validateNucleiRecords', () => {
  test('parses JSONL and passes records through unchanged', () => {
    const r = parseNucleiOutput(jsonl(SAMPLE, { ...SAMPLE, 'template-id': 'second' }));
    assert.equal(r.ok, true);
    assert.equal(r.records.length, 2);
    assert.deepEqual(firstOf(r.records), SAMPLE);
    assert.equal(severityOf(firstOf(r.records)), 'medium');
  });
  test('empty output is ok with zero records', () => {
    assert.deepEqual(parseNucleiOutput(''), { ok: true, records: [], errors: [] });
    assert.deepEqual(parseNucleiOutput('\n\n'), { ok: true, records: [], errors: [] });
  });
  test('invalid json line is reported and excluded, valid lines kept', () => {
    const r = parseNucleiOutput(jsonl(SAMPLE) + 'not-json\n');
    assert.equal(r.ok, false);
    assert.equal(r.records.length, 1);
    assert.equal(firstOf(r.errors).reason, 'invalid-json');
    assert.equal(firstOf(r.errors).line, 2);
  });
  test('record missing template-id or host is rejected', () => {
    const r = parseNucleiOutput(jsonl({ host: 'x' }, { 'template-id': 't' }));
    assert.equal(r.records.length, 0);
    assert.equal(r.errors.length, 2);
    assert.equal(firstOf(r.errors).reason, 'missing-required-field');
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
    t.after(() => { rmSync(dir, { recursive: true, force: true }); });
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
  const fakeOk = (calls: ExecCall[]): ExecFileFn => (file, args, opts) => {
    calls.push({ file, args, opts });
    return Promise.resolve({ stdout: jsonl(SAMPLE), stderr: '' });
  };

  test('denied target: nothing resolved or executed', async () => {
    let execCalls = 0; let resolveCalls = 0;
    const r = await runNuclei(
      { ...base, target: 'https://example.com/' },
      { execFileFn: (): Promise<{ stdout: string }> => { execCalls++; return Promise.resolve({ stdout: '' }); }, resolveBinary: () => { resolveCalls++; return 'fake-nuclei'; } },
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
      { execFileFn: (): Promise<{ stdout: string }> => { execCalls++; return Promise.resolve({ stdout: '' }); }, resolveBinary: () => { resolveCalls++; return 'fake-nuclei'; } },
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
      { execFileFn: (): Promise<{ stdout: string }> => { execCalls++; return Promise.resolve({ stdout: '' }); }, resolveBinary: () => 'fake-nuclei' },
    );
    assert.equal(r.status, 'denied');
    assert.equal(execCalls, 0);
  });

  test('no template selection: invalid, nothing executed', async () => {
    let execCalls = 0;
    const r = await runNuclei(
      { target: base.target, allowedHosts: base.allowedHosts },
      { execFileFn: (): Promise<{ stdout: string }> => { execCalls++; return Promise.resolve({ stdout: '' }); }, resolveBinary: () => 'fake-nuclei' },
    );
    assert.equal(r.status, 'invalid');
    assert.equal(r.reason, 'no-template-selected');
    assert.equal(execCalls, 0);
  });

  test('not-installed: normal result, nothing executed, no fallback scan', async () => {
    let execCalls = 0;
    const r = await runNuclei(base, {
      execFileFn: (): Promise<{ stdout: string }> => { execCalls++; return Promise.resolve({ stdout: '' }); },
      resolveBinary: () => null,
    });
    assert.equal(r.status, 'not-installed');
    assert.equal(r.binary, null);
    assert.deepEqual(r.records, []);
    assert.equal(execCalls, 0);
  });

  test('ok: fake exec receives gated args, stdout JSONL parsed to records', async () => {
    const calls: ExecCall[] = [];
    const r = await runNuclei(base, { execFileFn: fakeOk(calls), resolveBinary: () => 'fake-nuclei' });
    assert.equal(r.status, 'ok');
    assert.equal(calls.length, 1);
    assert.equal(firstOf(calls).file, 'fake-nuclei');
    assert.ok(firstOf(calls).args.includes('-tags'));
    assert.ok(firstOf(calls).args.includes('-id'));
    assert.equal(firstOf(calls).opts.timeout, 180_000);
    assert.deepEqual(r.records, [SAMPLE]);
    assert.equal(firstOf(r.results).args, firstOf(calls).args);
  });

  test('ok: exec args pass the template dir via -t, never -templates-directory', async () => {
    const calls: ExecCall[] = [];
    const withDir = await runNuclei(
      { ...base, templatesDir: '/tmp/tpls' },
      { execFileFn: fakeOk(calls), resolveBinary: () => 'fake-nuclei' },
    );
    assert.equal(withDir.status, 'ok');
    assert.ok(firstOf(calls).args.includes('-t'));
    assert.equal(stringAt(firstOf(calls).args, firstOf(calls).args.indexOf('-t') + 1), '/tmp/tpls');
    assert.ok(!firstOf(calls).args.includes('-templates-directory'));
    // Safety gates still apply alongside -t: explicit tags/ids required.
    assert.ok(firstOf(calls).args.includes('-tags'));
    assert.ok(firstOf(calls).args.includes('-id'));
    const defaultCalls: ExecCall[] = [];
    const withDefault = await runNuclei(base, { execFileFn: fakeOk(defaultCalls), resolveBinary: () => 'fake-nuclei' });
    assert.equal(withDefault.status, 'ok');
    assert.equal(stringAt(firstOf(defaultCalls).args, firstOf(defaultCalls).args.indexOf('-t') + 1), DEFAULT_TEMPLATES_DIR);
    assert.ok(!firstOf(defaultCalls).args.includes('-templates-directory'));
  });

  test('ok: records are read from -o output file when present', async () => {
    const r = await runNuclei(
      { ...base, outputPath: '/tmp/lab-out.jsonl' },
      {
        execFileFn: (): Promise<{ stdout: string; stderr: string }> => Promise.resolve({ stdout: '', stderr: '' }),
        resolveBinary: () => 'fake-nuclei',
        readOutputFile: (): Promise<string> => Promise.resolve(jsonl(SAMPLE)),
      },
    );
    assert.equal(r.status, 'ok');
    assert.deepEqual(r.records, [SAMPLE]);
    assert.equal(firstOf(r.results).outputPath, '/tmp/lab-out.jsonl');
  });

  test('multiple targets run serially in order', async () => {
    const order: string[] = [];
    let active = 0; let maxActive = 0;
    const execFileFn: ExecFileFn = async (_file, args) => {
      active++; maxActive = Math.max(maxActive, active);
      await new Promise<void>((resolve) => { setTimeout(() => { resolve(); }, 10); });
      order.push(stringAt(args, args.indexOf('-u') + 1));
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
    const execFileFn: ExecFileFn = () => {
      execCalls++;
      const e = Object.assign(new Error('timed out'), { killed: true, code: 'ETIMEDOUT', stdout: jsonl(SAMPLE) });
      return Promise.reject(e);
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
      execFileFn: (): Promise<never> => Promise.reject(new Error('boom')),
      resolveBinary: () => 'fake-nuclei',
    });
    assert.equal(failed.status, 'failed');
    const badOut = await runNuclei(base, {
      execFileFn: (): Promise<{ stdout: string; stderr: string }> => Promise.resolve({ stdout: 'garbage\n', stderr: '' }),
      resolveBinary: () => 'fake-nuclei',
    });
    assert.equal(badOut.status, 'invalid-output');
    assert.equal(firstOf(firstOf(badOut.results).errors).reason, 'invalid-json');
  });

  test('injected normalizeFn receives pass-through records', async () => {
    const r = await runNuclei(base, {
      execFileFn: fakeOk([]),
      resolveBinary: () => 'fake-nuclei',
      normalizeFn: (recs) => recs.map((x) => x['template-id']),
    });
    assert.equal(r.status, 'ok');
    assert.deepEqual(firstOf(r.results).normalized, ['example-template']);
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
        { execFileFn: (): Promise<{ stdout: string }> => { execCalls++; return Promise.resolve({ stdout: '' }); }, resolveBinary: () => { resolveCalls++; return 'fake-nuclei'; } },
      );
      assert.equal(r.status, 'invalid', String(timeoutMs));
      assert.equal(r.reason, 'invalid-timeout', String(timeoutMs));
      assert.equal(execCalls, 0, String(timeoutMs));
      assert.equal(resolveCalls, 0, String(timeoutMs));
    }
  });
  test('boundary timeout 1800000 is accepted', async () => {
    const calls: ExecFileOptionsLike[] = [];
    const r = await runNuclei({ ...base, timeoutMs: 1_800_000 }, {
      execFileFn: (_file, _args, opts): Promise<{ stdout: string }> => { calls.push(opts); return Promise.resolve({ stdout: `${JSON.stringify(SAMPLE)}\n` }); },
      resolveBinary: () => 'fake-nuclei',
    });
    assert.equal(r.status, 'ok');
    assert.equal(firstOf(calls).timeout, 1_800_000);
  });
  test('credential url is denied before anything executes', async () => {
    let execCalls = 0;
    const r = await runNuclei(
      { ...base, target: 'http://user:pass@127.0.0.1:8080/' },
      { execFileFn: (): Promise<{ stdout: string }> => { execCalls++; return Promise.resolve({ stdout: '' }); }, resolveBinary: () => 'fake-nuclei' },
    );
    assert.equal(r.status, 'denied');
    assert.equal(r.reason, 'invalid-target');
    assert.equal(execCalls, 0);
  });
  test('port mismatch against a ported allowlist entry is denied', async () => {
    let execCalls = 0;
    const r = await runNuclei(
      { ...base, target: 'http://127.0.0.1:9999/', allowedHosts: ['http://127.0.0.1:8080/'] },
      { execFileFn: (): Promise<{ stdout: string }> => { execCalls++; return Promise.resolve({ stdout: '' }); }, resolveBinary: () => 'fake-nuclei' },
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
  test('NaN/Infinity/huge timeouts are rejected', () => {
    for (const v of ['abc', 'NaN', 'Infinity', '-Infinity', '0', '-1', '1.5', '1800001', '999999999999']) {
      throwsCode(() => parseCliArgs(['--timeout-ms', v]), 'INVALID_TIMEOUT', v);
    }
  });
  test('NaN/Infinity rate limits are rejected', () => {
    for (const v of ['abc', 'Infinity', '0', '1.5']) {
      throwsCode(() => parseCliArgs(['--rate-limit', v]), 'INVALID_RATE_LIMIT', v);
    }
  });
});

describe('CLI (subprocess; denied / dry-run / not-installed only)', () => {
  async function runCli(args: readonly string[], env: NodeJS.ProcessEnv = {}): Promise<CliRunResult> {
    const mergedEnv: NodeJS.ProcessEnv = { ...process.env, ...env };
    if (env['PATH'] === '') delete mergedEnv['NUCLEI_BIN'];
    try {
      const { stdout } = await execFileText(process.execPath, [runnerPath, ...args], mergedEnv);
      return { code: 0, stdout };
    } catch (err) {
      return { code: exitCodeOf(err), stdout: stdoutOf(err) };
    }
  }

  test('denied exits 2 without scanning', async () => {
    const r = await runCli(['--target', 'https://example.com/', '--allow-host', '127.0.0.1', '--tag', 'wordpress']);
    assert.equal(r.code, 2);
    assert.equal(parseCliOutput(r.stdout).status, 'denied');
  });

  test('dry-run with allowed host exits 0 and prints planned args', async () => {
    const r = await runCli(['--target', 'http://127.0.0.1:8080/', '--allow-host', '127.0.0.1', '--id', 'example-id', '--dry-run']);
    assert.equal(r.code, 0);
    const out = parseCliOutput(r.stdout);
    assert.equal(out.status, 'dry-run');
    assert.ok(firstArgsList(out).includes('-id'));
  });

  test('dry-run with --templates-dir plans -t, never -templates-directory', async () => {
    const r = await runCli(['--target', 'http://127.0.0.1:8080/', '--allow-host', '127.0.0.1', '--id', 'example-id', '--templates-dir', '/tmp/tpls', '--dry-run']);
    assert.equal(r.code, 0);
    const out = parseCliOutput(r.stdout);
    assert.equal(out.status, 'dry-run');
    assert.ok(firstArgsList(out).includes('-t'));
    assert.equal(stringAt(firstArgsList(out), firstArgsList(out).indexOf('-t') + 1), '/tmp/tpls');
    assert.ok(!firstArgsList(out).includes('-templates-directory'));
  });

  test('credential url exits 2 denied', async () => {
    const r = await runCli(['--target', 'http://user:pass@127.0.0.1:8080/', '--allow-host', '127.0.0.1', '--tag', 'wordpress']);
    assert.equal(r.code, 2);
    const out = parseCliOutput(r.stdout);
    assert.equal(out.status, 'denied');
    assert.equal(out.reason, 'invalid-target');
  });

  test('port mismatch exits 2 denied', async () => {
    const r = await runCli(['--target', 'http://127.0.0.1:9999/', '--allow-host', 'http://127.0.0.1:8080/', '--tag', 'wordpress']);
    assert.equal(r.code, 2);
    const out = parseCliOutput(r.stdout);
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
    const env: NodeJS.ProcessEnv = { PATH: '' };
    delete env['NUCLEI_BIN'];
    const r = await runCli(
      ['--target', 'http://127.0.0.1:8080/', '--allow-host', '127.0.0.1', '--tag', 'wordpress'],
      env,
    );
    assert.equal(r.code, 0);
    const out = parseCliOutput(r.stdout);
    assert.equal(out.status, 'not-installed');
    assert.match(mustString(out.message), /未導入/);
  });
});
