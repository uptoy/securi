// Wapiti 条件付きランナーのテスト。
// 実バイナリは一切実行しない。すべてフェイク exec で検証する。
// 実行: poc/ で `node --test test/lab-wapiti-runner.test.mjs`

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  READ_ONLY_MODULES,
  READ_ONLY_SCOPES,
  DEFAULT_SCOPE,
  FORBIDDEN_MODULES,
  WapitiRunnerError,
  normalizeHost,
  isHostAllowed,
  parseTargetUrl,
  validateModules,
  validateScope,
  validateExtraArgs,
  buildWapitiArgs,
  buildExecOptions,
  validateRunOptions,
  runWapiti,
  toNormalizeInput,
  parseCliArgs,
  main,
} from '../tools/lab/wapiti-runner.mjs';
import { parseArgs as parseRunLabArgs, runLab } from '../tools/lab/run-lab.mjs';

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

test('AL08: validateScope は既定 url と opt-in page のみ許可し拡大範囲を拒否する', () => {
  assert.deepEqual([...READ_ONLY_SCOPES], ['url', 'page']);
  assert.equal(DEFAULT_SCOPE, 'url');
  assert.equal(validateScope(undefined), 'url');
  assert.equal(validateScope('url'), 'url');
  assert.equal(validateScope('page'), 'page');
  assert.equal(validateScope(' PAGE '), 'page');
  for (const bad of ['folder', 'subdomain', 'domain', 'punk', '', 123, null]) {
    assert.throws(() => validateScope(bad), (e) => e.code === 'INVALID_OPTION', String(bad));
  }
});

test('AL08: buildWapitiArgs は scope を1回だけ出し既定 argv は従来どおり url', () => {
  const base = { targetUrl: LOOPBACK_URL, outputFile: 'out.json', modules: ['csp', 'ssl'] };
  const def = buildWapitiArgs(base);
  assert.equal(def.filter((a) => a === '--scope').length, 1);
  assert.equal(def[def.indexOf('--scope') + 1], 'url');
  const page = buildWapitiArgs({ ...base, scope: 'page' });
  assert.equal(page.filter((a) => a === '--scope').length, 1);
  assert.equal(page[page.indexOf('--scope') + 1], 'page');
  assert.throws(() => buildWapitiArgs({ ...base, scope: 'punk' }), (e) => e.code === 'INVALID_OPTION');
});

test('AL08: extraArgs による --scope の再指定（範囲拡大の密輸）を拒否する', () => {
  assert.throws(() => validateExtraArgs(['--scope', 'punk']), (e) => e.code === 'FORBIDDEN_ARG');
  assert.throws(() => validateExtraArgs(['--scope=domain']), (e) => e.code === 'FORBIDDEN_ARG');
  assert.throws(() => validateExtraArgs(['--scope', 'url']), (e) => e.code === 'FORBIDDEN_ARG');
});

test('AL08: scope page でも loopback ゲートは不変で、拡大範囲は拒否される', () => {
  const ok = validateRunOptions({ targetUrl: LOOPBACK_URL, allowlist: [LOOPBACK_HOST], scope: 'page' });
  assert.equal(ok.scope, 'page');
  assert.throws(
    () => validateRunOptions({ targetUrl: LOOPBACK_URL, allowlist: [LOOPBACK_HOST], scope: 'folder' }),
    (e) => e.code === 'INVALID_OPTION',
  );
  assert.throws(
    () => validateRunOptions({ targetUrl: LAB_URL, allowlist: [LAB_HOST], scope: 'page' }),
    (e) => e.code === 'NON_LOOPBACK_HOST',
  );
});

test('AL08: runWapiti dry-run と CLI は scope page を配線し punk は起動前に拒否する', async () => {
  const dry = await runWapiti(
    { targetUrl: LOOPBACK_URL, allowlist: [LOOPBACK_HOST], scope: 'page', dryRun: true },
    {},
  );
  assert.equal(dry.status, 'dry-run');
  assert.equal(dry.scope, 'page');
  assert.equal(dry.argv.filter((a) => a === '--scope').length, 1);
  assert.equal(dry.argv[dry.argv.indexOf('--scope') + 1], 'page');

  const parsed = parseCliArgs(['--url', LOOPBACK_URL, '--allow-host', LOOPBACK_HOST, '--scope', 'page']);
  assert.equal(parsed.scope, 'page');

  const exec = recordingExec(async () => ({ stdout: '', stderr: '' }));
  const silent = { writeStdout: () => {}, writeStderr: () => {} };
  const okCode = await main(
    ['--url', LOOPBACK_URL, '--allow-host', LOOPBACK_HOST, '--scope', 'page', '--dry-run'],
    { ...silent, execFileFn: exec },
  );
  assert.equal(okCode, 0);
  assert.equal(exec.calls.length, 0);
  const badCode = await main(
    ['--url', LOOPBACK_URL, '--allow-host', LOOPBACK_HOST, '--scope', 'punk'],
    { ...silent, execFileFn: exec },
  );
  assert.equal(badCode, 2);
  assert.equal(exec.calls.length, 0);
});

// --- AL70: extraArgs 密輸の変形形（F1 シードURL / F2 長フラグ略記・大小 / F3 短フラグ添付値） ---

const EVIL_SEED_URL = 'http://169.254.169.254/latest';

test('AL70 F1: シードURL指定 -s/--start/--start-url を拒否する', () => {
  const cases = [
    ['-s', EVIL_SEED_URL],
    ['--start', EVIL_SEED_URL],
    [`--start=${EVIL_SEED_URL}`],
    ['--start-url', EVIL_SEED_URL],
    [`--start-url=${EVIL_SEED_URL}`],
    [`-s${EVIL_SEED_URL}`],
    [`-s=${EVIL_SEED_URL}`],
    ['-S', EVIL_SEED_URL],
    ['--START', EVIL_SEED_URL],
    [`--Start-Url=${EVIL_SEED_URL}`],
    ['--sta', EVIL_SEED_URL],
    ['--start-u', EVIL_SEED_URL],
    [`--start_url=${EVIL_SEED_URL}`],
    [`--starturl=${EVIL_SEED_URL}`],
  ];
  for (const args of cases) {
    assert.throws(
      () => validateExtraArgs(args),
      (e) => e.code === 'FORBIDDEN_ARG',
      JSON.stringify(args),
    );
  }
});

test('AL70 F2: 長フラグ略記・大小違い・空白付き変形を拒否し正準形は通す', () => {
  const cases = [
    ['--sco=punk'],
    ['--sco', 'punk'],
    ['--sc', 'domain'],
    ['--s', 'punk'],
    ['--sco=page'],
    ['--SCOPE=punk'],
    ['--Scope', 'punk'],
    ['--ScO=punk'],
    [' --scope', 'punk'],
    ['---scope=punk'],
    ['--ur', EVIL_SEED_URL],
    [`--url=${EVIL_SEED_URL}`],
    [`--URL=${EVIL_SEED_URL}`],
    ['--mod=xss'],
    ['--MODULE=csp'],
    ['--lev=2'],
    ['--lev', '2'],
    ['--LEVEL=2'],
    ['--Level', '2'],
    ['--for=xml'],
    ['--FORMAT=json'],
    ['--out=/tmp/evil.json'],
    ['--OUTPUT=/tmp/evil.json'],
  ];
  for (const args of cases) {
    assert.throws(
      () => validateExtraArgs(args),
      (e) => e.code === 'FORBIDDEN_ARG',
      JSON.stringify(args),
    );
  }
  // 正準形（許可された再指定）と値に埋め込まれた文字列は従来どおり通す。
  assert.deepEqual(validateExtraArgs(['--proxy', 'http://127.0.0.1:9000']), [
    '--proxy',
    'http://127.0.0.1:9000',
  ]);
  assert.deepEqual(validateExtraArgs(['--proxy=--scope=punk']), ['--proxy=--scope=punk']);
  assert.deepEqual(validateExtraArgs(['--level', '1']), ['--level', '1']);
  assert.deepEqual(validateExtraArgs(['--level=1']), ['--level=1']);
  assert.deepEqual(validateExtraArgs(['-m', 'csp,ssl']), ['-m', 'csp,ssl']);
  assert.deepEqual(validateExtraArgs(['--module=csp,ssl']), ['--module=csp,ssl']);
});

test('AL70 F3: 短フラグ添付値・束ね・大小違いを拒否する', () => {
  const cases = [
    ['-mxss'],
    ['-m=xss'],
    ['-mcsp'],
    ['-l', '2'],
    ['-l2'],
    ['-l=2'],
    ['-L2'],
    ['-L', '2'],
    [`-u${EVIL_SEED_URL}`],
    [`-u=${EVIL_SEED_URL}`],
    [`-U${EVIL_SEED_URL}`],
    ['-U', EVIL_SEED_URL],
    ['-fxml'],
    ['-f=json'],
    ['-o/tmp/evil.json'],
    [`-s${EVIL_SEED_URL}`],
    ['-M', 'xss'],
    ['-vmxss'],
    ['-vs', EVIL_SEED_URL],
    ['-scope', 'punk'],
    ['-level', '2'],
  ];
  for (const args of cases) {
    assert.throws(
      () => validateExtraArgs(args),
      (e) => e.code === 'FORBIDDEN_ARG',
      JSON.stringify(args),
    );
  }
  // 所有文字を含まない単ダッシュ形は従来どおり通す。
  assert.deepEqual(validateExtraArgs(['-v']), ['-v']);
});

test('AL70: F1〜F3 変形は build/validateRunOptions/runWapiti/run-lab の全経路で起動前に拒否される', async () => {
  const variants = [
    ['-s', EVIL_SEED_URL],
    ['--start-url', EVIL_SEED_URL],
    ['--sco=punk'],
    ['--SCOPE=punk'],
    ['--lev=2'],
    ['-mxss'],
    ['-l2'],
    [`-u${EVIL_SEED_URL}`],
  ];
  for (const extraArgs of variants) {
    assert.throws(
      () => buildWapitiArgs({ targetUrl: LOOPBACK_URL, outputFile: 'out.json', extraArgs }),
      (e) => e.code === 'FORBIDDEN_ARG',
      JSON.stringify(extraArgs),
    );
    assert.throws(
      () => validateRunOptions({ targetUrl: LOOPBACK_URL, allowlist: [LOOPBACK_HOST], extraArgs }),
      (e) => e.code === 'FORBIDDEN_ARG',
      JSON.stringify(extraArgs),
    );
    const exec = recordingExec(async () => ({ stdout: '', stderr: '' }));
    await assert.rejects(
      runWapiti(
        { targetUrl: LOOPBACK_URL, allowlist: [LOOPBACK_HOST], extraArgs },
        { execFileFn: exec, readReport: async () => ({}) },
      ),
      (e) => e.code === 'FORBIDDEN_ARG',
      JSON.stringify(extraArgs),
    );
    assert.equal(exec.calls.length, 0, JSON.stringify(extraArgs));
  }

  // run-lab 経路: --wapiti-extra-arg で受けた変形も実ランナーで拒否され起動しない。
  const exec = recordingExec(async () => ({ stdout: '', stderr: '' }));
  const parsed = parseRunLabArgs([
    '--host', '127.0.0.1',
    '--allow-host', '127.0.0.1',
    '--tool', 'wapiti',
    '--url', 'http://127.0.0.1:8080/scan?x=1',
    '--wapiti-extra-arg=--sco=punk',
  ]);
  assert.deepEqual(parsed.wapiti.extraArgs, ['--sco=punk']);
  const summary = await runLab({
    ...parsed,
    wapiti: { ...parsed.wapiti, execFileFn: exec, readReport: async () => ({}) },
  });
  assert.equal(summary.tools[0].status, 'rejected');
  assert.match(summary.tools[0].reason, /--sco=punk/);
  assert.equal(exec.calls.length, 0);

  const exec2 = recordingExec(async () => ({ stdout: '', stderr: '' }));
  const seedSummary = await runLab({
    host: '127.0.0.1',
    allowedHosts: ['127.0.0.1'],
    tools: ['wapiti'],
    targetUrl: 'http://127.0.0.1:8080/scan?x=1',
    wapiti: {
      extraArgs: ['-s', EVIL_SEED_URL],
      execFileFn: exec2,
      readReport: async () => ({}),
    },
  });
  assert.equal(seedSummary.tools[0].status, 'rejected');
  assert.equal(exec2.calls.length, 0);
});
