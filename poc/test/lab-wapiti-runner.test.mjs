// Wapiti 条件付きランナーのテスト。
// 実バイナリは一切実行しない。すべてフェイク exec で検証する。
// 実行: poc/ で `node --test test/lab-wapiti-runner.test.mjs`

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  READ_ONLY_MODULES,
  FORBIDDEN_MODULES,
  WapitiRunnerError,
  normalizeHost,
  isHostAllowed,
  parseTargetUrl,
  validateModules,
  validateExtraArgs,
  buildWapitiArgs,
  buildExecOptions,
  validateRunOptions,
  runWapiti,
  toNormalizeInput,
  parseCliArgs,
  main,
} from '../tools/lab/wapiti-runner.mjs';

const LAB_URL = 'http://lab.example.local:8080/scan?x=1#frag';
const LAB_HOST = 'lab.example.local';
// Launch-gate fixtures: lab runner は loopback 対象のみ起動する（§3.3）。
// LAB_* は純粋ヘルパー（normalizeHost / isHostAllowed / parseTargetUrl）の試験専用。
const LOOPBACK_URL = 'http://127.0.0.1:8080/scan?x=1#frag';
const LOOPBACK_HOST = '127.0.0.1';

function recordingExec(impl) {
  const calls = [];
  const fn = async (file, args, opts) => {
    calls.push({ file, args, opts });
    return impl(file, args, opts);
  };
  fn.calls = calls;
  return fn;
}

function enoentError() {
  const err = new Error('spawn wapiti ENOENT');
  err.code = 'ENOENT';
  return err;
}

test('normalizeHost は大文字・ポート・末尾ドット・URL 形式を吸収する', () => {
  assert.equal(normalizeHost('Lab.Example.LOCAL'), 'lab.example.local');
  assert.equal(normalizeHost('lab.example.local:8080'), 'lab.example.local');
  assert.equal(normalizeHost('lab.example.local.'), 'lab.example.local');
  assert.equal(normalizeHost('https://Lab.Example.Local:8443/path'), 'lab.example.local');
  assert.throws(() => normalizeHost(''), (e) => e.code === 'INVALID_OPTION');
});

test('isHostAllowed は完全一致とワイルドカード（サブドメイン）のみ許可する', () => {
  assert.equal(isHostAllowed(LAB_HOST, [LAB_HOST]), true);
  assert.equal(isHostAllowed(LAB_HOST, ['other.local']), false);
  assert.equal(isHostAllowed(LAB_HOST, []), false);
  assert.equal(isHostAllowed('a.lab.example.local', ['*.lab.example.local']), true);
  // ワイルドカードは頂点ドメイン自体を許可しない。
  assert.equal(isHostAllowed('lab.example.local', ['*.lab.example.local']), false);
  assert.equal(isHostAllowed('evillab.example.local', ['*.lab.example.local']), false);
  assert.equal(isHostAllowed(LAB_HOST, ['LAB.EXAMPLE.LOCAL']), true);
});

test('parseTargetUrl は http/https のみ許可し資格情報とフラグメントを除く', () => {
  const ok = parseTargetUrl(LAB_URL);
  assert.equal(ok.host, LAB_HOST);
  assert.equal(ok.url, 'http://lab.example.local:8080/scan?x=1');
  assert.throws(() => parseTargetUrl('ftp://lab.example.local/'), (e) => e.code === 'INVALID_URL');
  assert.throws(
    () => parseTargetUrl('http://user:pass@lab.example.local/'),
    (e) => e.code === 'INVALID_URL',
  );
  assert.throws(() => parseTargetUrl('not a url'), (e) => e.code === 'INVALID_URL');
});

test('validateModules は読み取り中心のみ許可し禁止・未知・空を拒否する', () => {
  assert.deepEqual(validateModules(undefined), [...READ_ONLY_MODULES]);
  assert.deepEqual(validateModules(['CSP', 'ssl']), ['csp', 'ssl']);
  for (const bad of ['xss', 'sql', 'all', 'upload', 'exec']) {
    assert.ok(FORBIDDEN_MODULES.includes(bad));
    assert.throws(
      () => validateModules([bad]),
      (e) => e instanceof WapitiRunnerError && e.code === 'FORBIDDEN_MODULE',
    );
  }
  assert.throws(() => validateModules(['nope_module']), (e) => e.code === 'UNKNOWN_MODULE');
  assert.throws(() => validateModules([]), (e) => e.code === 'INVALID_OPTION');
});

test('W-P0 モジュール http_headers/https_redirect/htp を許可する', () => {
  assert.deepEqual(
    validateModules(['http_headers', 'https_redirect', 'htp']),
    ['http_headers', 'https_redirect', 'htp'],
  );
  for (const m of ['http_headers', 'https_redirect', 'htp']) {
    assert.ok(READ_ONLY_MODULES.includes(m), m);
    assert.ok(!FORBIDDEN_MODULES.includes(m), m);
  }
});

test('validateExtraArgs は禁止モジュール有効化・レベル引き上げ・再指定を拒否する', () => {
  assert.deepEqual(validateExtraArgs(undefined), []);
  assert.deepEqual(validateExtraArgs(['--proxy', 'http://127.0.0.1:9000']), [
    '--proxy',
    'http://127.0.0.1:9000',
  ]);
  assert.throws(() => validateExtraArgs(['-m', 'xss']), (e) => e.code === 'FORBIDDEN_MODULE');
  assert.throws(() => validateExtraArgs(['--module=sql']), (e) => e.code === 'FORBIDDEN_MODULE');
  assert.throws(() => validateExtraArgs(['--module=all']), (e) => e.code === 'FORBIDDEN_MODULE');
  assert.throws(() => validateExtraArgs(['--level', '2']), (e) => e.code === 'FORBIDDEN_ARG');
  assert.throws(() => validateExtraArgs(['--level=2']), (e) => e.code === 'FORBIDDEN_ARG');
  assert.deepEqual(validateExtraArgs(['--level=1']), ['--level=1']);
  assert.throws(() => validateExtraArgs(['-u', 'http://other.local/']), (e) => e.code === 'FORBIDDEN_ARG');
  assert.throws(() => validateExtraArgs(['--']), (e) => e.code === 'FORBIDDEN_ARG');
  assert.throws(() => validateExtraArgs(['; rm -rf /']), (e) => e.code === 'FORBIDDEN_ARG');
});

test('buildWapitiArgs は読み取り中心設定を明示した argv 配列を返す', () => {
  const argv = buildWapitiArgs({
    targetUrl: 'http://lab.example.local:8080/scan?x=1',
    outputFile: 'out.json',
    modules: ['csp', 'ssl'],
  });
  assert.ok(Array.isArray(argv));
  assert.ok(argv.every((a) => typeof a === 'string'));
  const joined = argv.join(' ');
  assert.match(joined, /-m csp,ssl/);
  assert.match(joined, /--level 1/);
  assert.match(joined, /--scope url/);
  assert.match(joined, /--format json/);
  // URL は連結されず単一要素として保持される（シェル解釈の余地なし）。
  assert.ok(argv.includes('http://lab.example.local:8080/scan?x=1'));
});

test('buildExecOptions は shell 禁止とタイムアウトを固定する', () => {
  const opts = buildExecOptions(5000);
  assert.equal(opts.shell, false);
  assert.equal(opts.timeout, 5000);
  assert.throws(() => buildExecOptions(10), (e) => e.code === 'INVALID_OPTION');
});

test('validateRunOptions は許可リスト外ホストと空リストを fail-closed で拒否する', () => {
  assert.throws(
    () => validateRunOptions({ targetUrl: LOOPBACK_URL, allowlist: ['other.local'] }),
    (e) => e.code === 'HOST_NOT_ALLOWED',
  );
  assert.throws(
    () => validateRunOptions({ targetUrl: LOOPBACK_URL, allowlist: [] }),
    (e) => e.code === 'EMPTY_ALLOWLIST',
  );
  const ok = validateRunOptions({ targetUrl: LOOPBACK_URL, allowlist: [LOOPBACK_HOST] });
  assert.equal(ok.host, LOOPBACK_HOST);
  assert.deepEqual(ok.modules, [...READ_ONLY_MODULES]);
});

test('validateRunOptions は許可リスト内でも非 loopback 対象を拒否する', () => {
  assert.throws(
    () => validateRunOptions({ targetUrl: LAB_URL, allowlist: [LAB_HOST] }),
    (e) => e.code === 'NON_LOOPBACK_HOST',
  );
  assert.throws(
    () => validateRunOptions({
      targetUrl: 'http://host1.lab.example.local/',
      allowlist: ['*.lab.example.local'],
    }),
    (e) => e.code === 'NON_LOOPBACK_HOST',
  );
  assert.throws(
    () => validateRunOptions({
      targetUrl: 'http://sub.localhost:8080/',
      allowlist: ['sub.localhost'],
    }),
    (e) => e.code === 'NON_LOOPBACK_HOST',
  );
});

test('runWapiti 成功時は argv 実行と JSON 引き渡し形（data）を返す', async () => {
  const report = { target: LOOPBACK_URL, vulnerabilities: { XSS: [] } };
  const exec = recordingExec(async () => ({ stdout: 'done', stderr: '' }));
  const result = await runWapiti(
    { targetUrl: LOOPBACK_URL, allowlist: [LOOPBACK_HOST], outputFile: 'out.json' },
    { execFileFn: exec, readReport: async () => report },
  );
  assert.equal(result.status, 'ok');
  assert.deepEqual(result.data, report);
  assert.deepEqual(toNormalizeInput(result), report);
  assert.equal(exec.calls.length, 1);
  assert.equal(exec.calls[0].file, 'wapiti');
  assert.equal(exec.calls[0].opts.shell, false);
  assert.ok(Number.isInteger(exec.calls[0].opts.timeout));
  assert.ok(Array.isArray(exec.calls[0].args));
  assert.equal(result.tool, 'wapiti');
  assert.equal(result.outputFile, 'out.json');
});

test('runWapiti は未導入時に例外なく not-installed を返し代替スキャンしない', async () => {
  const exec = recordingExec(async () => { throw enoentError(); });
  const result = await runWapiti(
    { targetUrl: LOOPBACK_URL, allowlist: [LOOPBACK_HOST] },
    { execFileFn: exec, readReport: async () => { throw new Error('読まない'); } },
  );
  assert.equal(result.status, 'not-installed');
  assert.equal(result.data, null);
  assert.equal(toNormalizeInput(result), null);
  assert.match(result.reason, /見つかりません/);
});

test('runWapiti はタイムアウトと一般失敗を status で返し例外にしない', async () => {
  const timeoutErr = new Error('timed out');
  timeoutErr.code = 'ETIMEDOUT';
  timeoutErr.killed = true;
  const r1 = await runWapiti(
    { targetUrl: LOOPBACK_URL, allowlist: [LOOPBACK_HOST], timeoutMs: 5000 },
    { execFileFn: recordingExec(async () => { throw timeoutErr; }) },
  );
  assert.equal(r1.status, 'timeout');
  assert.equal(r1.timedOut, true);

  const failErr = new Error('boom');
  failErr.code = 3;
  failErr.stdout = 'o';
  failErr.stderr = 'e';
  const r2 = await runWapiti(
    { targetUrl: LOOPBACK_URL, allowlist: [LOOPBACK_HOST] },
    { execFileFn: recordingExec(async () => { throw failErr; }) },
  );
  assert.equal(r2.status, 'failed');
  assert.equal(r2.exitCode, 3);
  assert.equal(r2.stderr, 'e');
});

test('runWapiti はレポート欠落時も ok + data=null とし理由を保持する', async () => {
  const result = await runWapiti(
    { targetUrl: LOOPBACK_URL, allowlist: [LOOPBACK_HOST] },
    {
      execFileFn: recordingExec(async () => ({ stdout: '', stderr: '' })),
      readReport: async () => { throw new Error('ENOENT report'); },
    },
  );
  assert.equal(result.status, 'ok');
  assert.equal(result.data, null);
  assert.match(result.reportError, /ENOENT report/);
});

test('dry-run とゲート違反と禁止モジュールでは子プロセスを開始しない', async () => {
  const exec = recordingExec(async () => ({ stdout: '', stderr: '' }));

  const dry = await runWapiti(
    { targetUrl: LOOPBACK_URL, allowlist: [LOOPBACK_HOST], dryRun: true },
    { execFileFn: exec },
  );
  assert.equal(dry.status, 'dry-run');
  assert.match(dry.argv.join(' '), /--level 1/);

  await assert.rejects(
    runWapiti({ targetUrl: LOOPBACK_URL, allowlist: ['other.local'] }, { execFileFn: exec }),
    (e) => e.code === 'HOST_NOT_ALLOWED',
  );
  await assert.rejects(
    runWapiti(
      { targetUrl: LOOPBACK_URL, allowlist: [LOOPBACK_HOST], modules: ['xss'] },
      { execFileFn: exec },
    ),
    (e) => e.code === 'FORBIDDEN_MODULE',
  );
  await assert.rejects(
    runWapiti(
      { targetUrl: LAB_URL, allowlist: [LAB_HOST] },
      { execFileFn: exec },
    ),
    (e) => e.code === 'NON_LOOPBACK_HOST',
  );
  assert.equal(exec.calls.length, 0);
});

test('runWapiti は同時実行でも直列に実行される', async () => {
  let active = 0;
  let maxActive = 0;
  const order = [];
  const exec = recordingExec(async (file, args) => {
    active += 1;
    maxActive = Math.max(maxActive, active);
    order.push(args[1]);
    await new Promise((r) => setTimeout(r, 25));
    active -= 1;
    return { stdout: '', stderr: '' };
  });
  const opts = (n) => ({
    targetUrl: `http://127.0.0.1:${18080 + n}/`,
    allowlist: [LOOPBACK_HOST],
  });
  const [r1, r2] = await Promise.all([
    runWapiti(opts(1), { execFileFn: exec, readReport: async () => ({}) }),
    runWapiti(opts(2), { execFileFn: exec, readReport: async () => ({}) }),
  ]);
  assert.equal(r1.status, 'ok');
  assert.equal(r2.status, 'ok');
  assert.equal(maxActive, 1);
  assert.deepEqual(order, [
    'http://127.0.0.1:18081/',
    'http://127.0.0.1:18082/',
  ]);
});

test('runWapiti はワイルドカード許可でも非 loopback 対象を起動しない', async () => {
  const exec = recordingExec(async () => ({ stdout: '', stderr: '' }));
  await assert.rejects(
    runWapiti(
      { targetUrl: 'http://host1.lab.example.local/', allowlist: ['*.lab.example.local'] },
      { execFileFn: exec },
    ),
    (e) => e.code === 'NON_LOOPBACK_HOST',
  );
  assert.equal(exec.calls.length, 0);
});

test('parseCliArgs は繰り返し・カンマ区切りを集約し未知引数を拒否する', () => {
  const parsed = parseCliArgs([
    '--url', LAB_URL,
    '--allow-host', 'a.example.local',
    '--allow-host=b.example.local,c.example.local',
    '--modules', 'csp,ssl',
    '--timeout-ms', '30000',
    '--dry-run',
  ]);
  assert.equal(parsed.targetUrl, LAB_URL);
  assert.deepEqual(parsed.allowlist, ['a.example.local', 'b.example.local', 'c.example.local']);
  assert.deepEqual(parsed.modules, ['csp', 'ssl']);
  assert.equal(parsed.timeoutMs, 30000);
  assert.equal(parsed.dryRun, true);
  assert.throws(() => parseCliArgs(['--bogus']), (e) => e.code === 'INVALID_OPTION');
  assert.throws(() => parseCliArgs(['positional']), (e) => e.code === 'INVALID_OPTION');
  assert.throws(() => parseCliArgs(['--url']), (e) => e.code === 'INVALID_OPTION');
});

test('main はゲート違反で 2、dry-run と未導入で 0 を返す', async () => {
  const silent = { writeStdout: () => {}, writeStderr: () => {} };
  const exec = recordingExec(async () => ({ stdout: '', stderr: '' }));

  const denied = await main(
    ['--url', LOOPBACK_URL, '--allow-host', 'other.local'],
    { ...silent, execFileFn: exec },
  );
  assert.equal(denied, 2);
  assert.equal(exec.calls.length, 0);

  const publicDenied = await main(
    ['--url', LAB_URL, '--allow-host', LAB_HOST],
    { ...silent, execFileFn: exec },
  );
  assert.equal(publicDenied, 2);
  assert.equal(exec.calls.length, 0);

  const dry = await main(
    ['--url', LOOPBACK_URL, '--allow-host', LOOPBACK_HOST, '--dry-run'],
    { ...silent, execFileFn: exec },
  );
  assert.equal(dry, 0);
  assert.equal(exec.calls.length, 0);

  const notInstalled = await main(
    ['--url', LOOPBACK_URL, '--allow-host', LOOPBACK_HOST],
    {
      ...silent,
      execFileFn: recordingExec(async () => { throw enoentError(); }),
      readReport: async () => ({}),
    },
  );
  assert.equal(notInstalled, 0);
});

test('main は実行失敗で 1 を返し JSON 結果を標準出力へ出す', async () => {
  const lines = [];
  const failErr = new Error('boom');
  failErr.code = 1;
  const code = await main(
    ['--url', LOOPBACK_URL, '--allow-host', LOOPBACK_HOST],
    {
      writeStdout: (s) => lines.push(s),
      writeStderr: () => {},
      execFileFn: recordingExec(async () => { throw failErr; }),
    },
  );
  assert.equal(code, 1);
  const parsed = JSON.parse(lines.join(''));
  assert.equal(parsed.status, 'failed');
  assert.equal(parsed.tool, 'wapiti');
});
