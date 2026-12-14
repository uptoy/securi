/**
 * lab-trivy-runner.test.mjs
 *
 * trivy-runner.mjs（tools/lab）の検証。フェイク実行が中心だが、
 * 末尾に能力ゲート付きの実Trivyスモークを1件置く（R20-04）: 実バイナリと
 * 新鮮なローカルDBがある環境でのみ実スキャンし、欠ける場合は理由付きで
 * スキップする（フェイク合格にはしない）。DBのダウンロードは行わない。
 * 実行: poc/ で `node --test test/lab-trivy-runner.test.mjs`
 */
import assert from 'node:assert/strict';
import { accessSync, constants } from 'node:fs';
import { mkdtemp, mkdir, readFile, rm, symlink, utimes, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';

import {
  TrivyGateError,
  assertCacheDirAllowed,
  buildTrivyArgs,
  checkDbFreshness,
  classifyDbFreshness,
  classifyTargetPath,
  defaultCacheDir,
  findDbFileCandidates,
  isRemoteTarget,
  main,
  parseCliArgs,
  parseTrivyJsonOutput,
  pickDbCandidate,
  resolveOutputPath,
  resolveTrivyCacheDir,
  runTrivyScan,
} from '../tools/lab/trivy-runner.mjs';

/** normalize/trivy.mjs が受け取る生 Trivy JSON の最小形（フェイク応答）。 */
const FAKE_TRIVY_JSON = {
  SchemaVersion: 2,
  ArtifactName: 'package-lock.json',
  ArtifactType: 'npm',
  Metadata: { Aliases: ['package-lock.json'] },
  Results: [
    {
      Target: 'package-lock.json',
      Class: 'lang-pkgs',
      Type: 'npm',
      Vulnerabilities: [
        {
          VulnerabilityID: 'CVE-0000-0001',
          PkgName: 'demo-pkg',
          InstalledVersion: '1.0.0',
          FixedVersion: '1.0.1',
          Severity: 'HIGH',
          Title: 'fake vulnerability for lab tests',
        },
      ],
    },
  ],
};

function enoentError() {
  const err = new Error('spawn trivy ENOENT');
  err.code = 'ENOENT';
  return err;
}

function timeoutError() {
  const err = new Error('Command timed out');
  err.code = 'ETIMEDOUT';
  err.killed = true;
  return err;
}

/**
 * フェイク実行実装。`--version` 導入確認と `fs` スキャンを区別して数え、
 * 呼び出し引数を記録する。実バイナリには一切触れない。
 */
function makeFakeExec({ onVersion, onScan } = {}) {
  const calls = [];
  const impl = async (file, args, opts) => {
    calls.push({ file, args: [...args], opts });
    if (args[0] === '--version') {
      if (onVersion) return onVersion();
      return { stdout: 'trivy 0.0.0-fake\n', stderr: '' };
    }
    if (onScan) return onScan(args, opts);
    return { stdout: JSON.stringify(FAKE_TRIVY_JSON), stderr: '' };
  };
  impl.calls = calls;
  impl.scanCalls = () => calls.filter((c) => c.args[0] === 'fs');
  impl.versionCalls = () => calls.filter((c) => c.args[0] === '--version');
  return impl;
}

/** 許可ルート（一時検証ディレクトリ）と対象ファイルを作る。 */
async function makeLabRoot(t) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'trivy-lab-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(path.join(root, 'package-lock.json'), '{"lockfileVersion":3}\n', 'utf8');
  await mkdir(path.join(root, 'sub'), { recursive: true });
  await writeFile(path.join(root, 'sub', 'composer.lock'), '{}\n', 'utf8');
  const cacheDir = path.join(root, 'cache');
  await mkdir(cacheDir, { recursive: true });
  return { root, cacheDir, target: path.join(root, 'package-lock.json') };
}

/** キャッシュ DB のフェイク（中身はダミー。鮮度は mtime で決める）。 */
async function writeFakeDb(cacheDir, mtimeMs) {
  const dbDir = path.join(cacheDir, 'db');
  await mkdir(dbDir, { recursive: true });
  const dbPath = path.join(dbDir, 'trivy.db');
  await writeFile(dbPath, 'fake-db-not-real-trivy-db', 'utf8');
  const d = new Date(mtimeMs);
  await utimes(dbPath, d, d);
  return dbPath;
}

describe('classifyTargetPath（純粋部・対象ゲート）', () => {
  test('許可ルート配下の lockfile を許可し、kind と相対パスを返す', async (t) => {
    const { root, target } = await makeLabRoot(t);
    const ok = classifyTargetPath('package-lock.json', { allowedRoot: root });
    assert.equal(ok.allowed, true);
    assert.equal(ok.kind, 'lockfile');
    assert.equal(ok.relativePath, 'package-lock.json');
    assert.equal(ok.absolutePath, target);

    const nested = classifyTargetPath('sub/composer.lock', { allowedRoot: root });
    assert.equal(nested.allowed, true);
    assert.equal(nested.relativePath, 'sub/composer.lock');

    const manifest = classifyTargetPath('package.json', { allowedRoot: root });
    assert.equal(manifest.allowed, true);
    assert.equal(manifest.kind, 'manifest');

    const req = classifyTargetPath('requirements-dev.txt', { allowedRoot: root });
    assert.equal(req.allowed, true);
    assert.equal(req.kind, 'manifest');
  });

  test('ルート外・トラバーサル・URL・ホスト・フラグ注入・非allowlist を拒否する', async (t) => {
    const { root } = await makeLabRoot(t);
    const cases = [
      ['/etc/package-lock.json', 'OUTSIDE_ALLOWED_ROOT'],
      ['../package-lock.json', 'PATH_TRAVERSAL'],
      ['sub/../../package-lock.json', 'PATH_TRAVERSAL'],
      ['https://example.com/package-lock.json', 'REMOTE_TARGET'],
      ['http://169.254.169.254/latest/meta-data', 'REMOTE_TARGET'],
      ['docker.io/library/alpine:latest', 'REMOTE_TARGET'],
      ['ghcr.io/example/image:1.0', 'REMOTE_TARGET'],
      ['//evil.example/package-lock.json', 'REMOTE_TARGET'],
      ['--server=http://127.0.0.1:4954', 'REMOTE_TARGET'],
      ['-package-lock.json', 'FLAG_LIKE_TARGET'],
      ['secret.txt', 'NOT_ALLOWED_FILE_TYPE'],
      ['.env', 'NOT_ALLOWED_FILE_TYPE'],
      ['', 'EMPTY_TARGET'],
    ];
    for (const [input, code] of cases) {
      const r = classifyTargetPath(input, { allowedRoot: root });
      assert.equal(r.allowed, false, `${input} should be rejected`);
      assert.equal(r.code, code, `${input} -> ${r.code}`);
    }
    assert.equal(isRemoteTarget('https://example.com/x'), true);
    assert.equal(isRemoteTarget('package-lock.json'), false);
    assert.equal(isRemoteTarget('sub/package-lock.json'), false);
  });
});

describe('buildTrivyArgs（純粋部・引数構築）', () => {
  test('依存関係スキャンとして固定の引数を組み立てる（DB更新なし・サーバーなし）', async (t) => {
    const { root, cacheDir, target } = await makeLabRoot(t);
    const args = buildTrivyArgs({
      targetPath: target,
      allowedRoot: root,
      cacheDir,
      timeoutMs: 60_000,
      severity: ['high', 'CRITICAL'],
      ignoreUnfixed: true,
    });
    assert.deepEqual(args, [
      'fs',
      '--scanners', 'vuln',
      '--format', 'json',
      '--no-progress',
      '--skip-db-update',
      '--skip-policy-update',
      '--cache-dir', cacheDir,
      '--timeout', '60s',
      '--severity', 'HIGH,CRITICAL',
      '--ignore-unfixed',
      target,
    ]);
    // 外向き・ダウンロード系のフラグが混ざらないこと
    for (const forbidden of ['--server', '--download-db-only', '--image', '--download-java-db-only']) {
      assert.equal(args.includes(forbidden), false, forbidden);
    }
    assert.equal(args.some((a) => a.includes('://')), false);
  });

  test('不正な severity / timeout / 対象はゲートエラーになる', async (t) => {
    const { root, cacheDir, target } = await makeLabRoot(t);
    assert.throws(
      () => buildTrivyArgs({ targetPath: target, allowedRoot: root, cacheDir, severity: 'SEVERE' }),
      (err) => err instanceof TrivyGateError && err.code === 'INVALID_SEVERITY',
    );
    assert.throws(
      () => buildTrivyArgs({ targetPath: target, allowedRoot: root, cacheDir, timeoutMs: 10 }),
      (err) => err instanceof TrivyGateError && err.code === 'INVALID_TIMEOUT',
    );
    assert.throws(
      () => buildTrivyArgs({ targetPath: 'https://example.com/package-lock.json', allowedRoot: root, cacheDir }),
      (err) => err instanceof TrivyGateError && err.code === 'REMOTE_TARGET',
    );
    assert.throws(
      () => buildTrivyArgs({ targetPath: 'secret.txt', allowedRoot: root, cacheDir }),
      (err) => err instanceof TrivyGateError && err.code === 'NOT_ALLOWED_FILE_TYPE',
    );
  });

  test('キャッシュ先が許可ルート外・既定キャッシュ外なら拒否する', async (t) => {
    const { root } = await makeLabRoot(t);
    assert.throws(
      () => assertCacheDirAllowed('/etc/trivy-cache', { allowedRoot: root, homedir: root }),
      (err) => err instanceof TrivyGateError && err.code === 'CACHE_DIR_OUTSIDE_ALLOWED',
    );
    assert.equal(
      assertCacheDirAllowed(path.join(root, 'cache'), { allowedRoot: root, homedir: root }),
      path.join(root, 'cache'),
    );
  });
});

describe('キャッシュ解決（TRIVY_CACHE_DIR 単一化）', () => {
  test('既定は全 OS で ~/.cache/trivy（macOS でも Library/Caches にしない）', () => {
    const fakeHome = path.resolve('/fake-home');
    const expected = path.join(fakeHome, '.cache', 'trivy');
    for (const platform of ['darwin', 'linux', 'win32']) {
      assert.equal(defaultCacheDir({ homedir: fakeHome, platform, env: {} }), expected, platform);
      assert.equal(resolveTrivyCacheDir({ homedir: fakeHome, env: {} }), expected, platform);
    }
  });

  test('TRIVY_CACHE_DIR があれば全 OS でそちらを優先し、空・空白なら既定に落とす', () => {
    const fakeHome = path.resolve('/fake-home');
    const override = path.resolve('/custom/trivy-cache');
    for (const platform of ['darwin', 'linux', 'win32']) {
      assert.equal(
        resolveTrivyCacheDir({ env: { TRIVY_CACHE_DIR: override }, homedir: fakeHome }),
        override,
        platform,
      );
      assert.equal(
        defaultCacheDir({ env: { TRIVY_CACHE_DIR: override }, homedir: fakeHome, platform }),
        override,
        platform,
      );
    }
    const expected = path.join(fakeHome, '.cache', 'trivy');
    assert.equal(resolveTrivyCacheDir({ env: { TRIVY_CACHE_DIR: '' }, homedir: fakeHome }), expected);
    assert.equal(resolveTrivyCacheDir({ env: { TRIVY_CACHE_DIR: '   ' }, homedir: fakeHome }), expected);
  });

  test('キャッシュゲートは運用者の TRIVY_CACHE_DIR を許可し、無関係なルート外は拒否し続ける', async (t) => {
    const { root } = await makeLabRoot(t);
    const envCache = path.resolve('/opt/trivy-cache');
    assert.equal(
      assertCacheDirAllowed(envCache, { allowedRoot: root, homedir: root, env: { TRIVY_CACHE_DIR: envCache } }),
      envCache,
    );
    assert.throws(
      () => assertCacheDirAllowed('/etc/trivy-cache', { allowedRoot: root, homedir: root, env: { TRIVY_CACHE_DIR: envCache } }),
      (err) => err instanceof TrivyGateError && err.code === 'CACHE_DIR_OUTSIDE_ALLOWED',
    );
  });

  test('buildTrivyArgs は cacheDir 省略時に TRIVY_CACHE_DIR を使い、無ければ ~/.cache/trivy を使う', async (t) => {
    const { root, target } = await makeLabRoot(t);
    const original = process.env.TRIVY_CACHE_DIR;
    try {
      const envCache = path.join(root, 'env-cache');
      process.env.TRIVY_CACHE_DIR = envCache;
      const withEnv = buildTrivyArgs({ targetPath: target, allowedRoot: root, timeoutMs: 60_000 });
      assert.equal(withEnv[withEnv.indexOf('--cache-dir') + 1], envCache);
      assert.equal(withEnv.includes('--skip-db-update'), true);
      assert.equal(withEnv.includes('--skip-policy-update'), true);

      delete process.env.TRIVY_CACHE_DIR;
      const withoutEnv = buildTrivyArgs({ targetPath: target, allowedRoot: root, timeoutMs: 60_000 });
      assert.equal(
        withoutEnv[withoutEnv.indexOf('--cache-dir') + 1],
        path.join(os.homedir(), '.cache', 'trivy'),
      );
    } finally {
      if (original === undefined) delete process.env.TRIVY_CACHE_DIR;
      else process.env.TRIVY_CACHE_DIR = original;
    }
  });

  test('相対 TRIVY_CACHE_DIR は無視して既定に落とす（cwd 相対にしない）', () => {
    const fakeHome = path.resolve('/fake-home');
    const expected = path.join(fakeHome, '.cache', 'trivy');
    for (const rel of ['relative/cache', './cache', 'cache', '../cache']) {
      assert.equal(resolveTrivyCacheDir({ env: { TRIVY_CACHE_DIR: rel }, homedir: fakeHome }), expected, rel);
      assert.equal(defaultCacheDir({ env: { TRIVY_CACHE_DIR: rel }, homedir: fakeHome }), expected, rel);
      assert.notEqual(resolveTrivyCacheDir({ env: { TRIVY_CACHE_DIR: rel }, homedir: fakeHome }), path.resolve(rel), rel);
    }
  });

  test('キャッシュゲートは symlink 経由のルート外脱出を拒否する', async (t) => {
    const { root, target } = await makeLabRoot(t);
    const outsideDir = await mkdtemp(path.join(os.tmpdir(), 'trivy-cache-outside-'));
    t.after(() => rm(outsideDir, { recursive: true, force: true }));
    const linkCache = path.join(root, 'link-cache');
    await symlink(outsideDir, linkCache);
    assert.throws(
      () => assertCacheDirAllowed(linkCache, { allowedRoot: root, homedir: root }),
      (err) => err instanceof TrivyGateError && err.code === 'CACHE_DIR_OUTSIDE_ALLOWED',
    );
    assert.throws(
      () => buildTrivyArgs({ targetPath: target, allowedRoot: root, cacheDir: linkCache, timeoutMs: 60_000 }),
      (err) => err instanceof TrivyGateError && err.code === 'CACHE_DIR_OUTSIDE_ALLOWED',
    );
    const exec = makeFakeExec();
    await assert.rejects(
      runTrivyScan({ targetPath: 'package-lock.json', allowedRoot: root, cacheDir: linkCache, execFileImpl: exec }),
      (err) => err instanceof TrivyGateError && err.code === 'CACHE_DIR_OUTSIDE_ALLOWED',
    );
    assert.equal(exec.calls.length, 0);
    // 実パスがルート内を指す symlink は許可する
    const insideLink = path.join(root, 'inside-cache-link');
    await symlink(path.join(root, 'cache'), insideLink);
    assert.equal(assertCacheDirAllowed(insideLink, { allowedRoot: root, homedir: root }), insideLink);
  });

  test('main の --check-db はキャッシュゲートを通らない先を stat 前に拒否する', async (t) => {
    const { root } = await makeLabRoot(t);
    const original = process.env.TRIVY_CACHE_DIR;
    delete process.env.TRIVY_CACHE_DIR;
    try {
      const out = [];
      const errOut = [];
      const code = await main(['--check-db', '--root', root, '--cache-dir', '/etc/trivy-cache'], {
        writeStdout: (s) => out.push(s),
        writeStderr: (s) => errOut.push(s),
      });
      assert.equal(code, 2);
      assert.equal(out.join(''), '');
      assert.equal(JSON.parse(errOut.join('')).status, 'rejected');
      assert.equal(JSON.parse(errOut.join('')).code, 'CACHE_DIR_OUTSIDE_ALLOWED');

      const outsideDir = await mkdtemp(path.join(os.tmpdir(), 'trivy-cache-outside-'));
      t.after(() => rm(outsideDir, { recursive: true, force: true }));
      const linkCache = path.join(root, 'link-cache');
      await symlink(outsideDir, linkCache);
      const out2 = [];
      const err2 = [];
      const code2 = await main(['--check-db', '--root', root, '--cache-dir', linkCache], {
        writeStdout: (s) => out2.push(s),
        writeStderr: (s) => err2.push(s),
      });
      assert.equal(code2, 2);
      assert.equal(out2.join(''), '');
      assert.equal(JSON.parse(err2.join('')).code, 'CACHE_DIR_OUTSIDE_ALLOWED');
    } finally {
      if (original === undefined) delete process.env.TRIVY_CACHE_DIR;
      else process.env.TRIVY_CACHE_DIR = original;
    }
  });

  test('main の --check-db は cacheDir 省略時に ~/.cache/trivy を報告する', async () => {
    const original = process.env.TRIVY_CACHE_DIR;
    delete process.env.TRIVY_CACHE_DIR;
    try {
      const out = [];
      const code = await main(['--check-db'], {
        writeStdout: (s) => out.push(s),
        writeStderr: () => {},
      });
      assert.equal(code, 0);
      const report = JSON.parse(out.join(''));
      assert.equal(report.dbFreshness.cacheDir, path.join(os.homedir(), '.cache', 'trivy'));
    } finally {
      if (original === undefined) delete process.env.TRIVY_CACHE_DIR;
      else process.env.TRIVY_CACHE_DIR = original;
    }
  });
});

describe('resolveOutputPath（純粋部・出力先ゲート）', () => {
  test('許可ルート配下の .json のみ許可する', async (t) => {
    const { root } = await makeLabRoot(t);
    assert.equal(
      resolveOutputPath('out/trivy.json', { allowedRoot: root }),
      path.join(root, 'out', 'trivy.json'),
    );
    assert.throws(
      () => resolveOutputPath('/tmp/trivy.json', { allowedRoot: root }),
      (err) => err instanceof TrivyGateError && err.code === 'OUTPUT_OUTSIDE_ALLOWED_ROOT',
    );
    assert.throws(
      () => resolveOutputPath('../trivy.json', { allowedRoot: root }),
      (err) => err instanceof TrivyGateError && err.code === 'PATH_TRAVERSAL',
    );
    assert.throws(
      () => resolveOutputPath('out/trivy.txt', { allowedRoot: root }),
      (err) => err instanceof TrivyGateError && err.code === 'INVALID_OUTPUT_PATH',
    );
  });
});

describe('DB 鮮度判定（純粋部 + 報告のみの実行部）', () => {
  test('missing / fresh / 境界（age==max は fresh）/ stale / 時計ずれ', () => {
    const now = Date.parse('2026-01-08T00:00:00.000Z');
    const day = 24 * 60 * 60 * 1000;
    assert.deepEqual(
      classifyDbFreshness({ mtimeMs: null, nowMs: now, maxAgeMs: 7 * day }),
      { status: 'missing', ageMs: null, maxAgeMs: 7 * day, clockSkew: false },
    );
    assert.equal(classifyDbFreshness({ mtimeMs: now - day, nowMs: now, maxAgeMs: 7 * day }).status, 'fresh');
    assert.equal(classifyDbFreshness({ mtimeMs: now - 7 * day, nowMs: now, maxAgeMs: 7 * day }).status, 'fresh');
    assert.equal(classifyDbFreshness({ mtimeMs: now - 7 * day - 1, nowMs: now, maxAgeMs: 7 * day }).status, 'stale');
    const skew = classifyDbFreshness({ mtimeMs: now + 60_000, nowMs: now, maxAgeMs: 7 * day });
    assert.equal(skew.status, 'fresh');
    assert.equal(skew.clockSkew, true);
    assert.throws(
      () => classifyDbFreshness({ mtimeMs: now, nowMs: now, maxAgeMs: 0 }),
      (err) => err instanceof TrivyGateError && err.code === 'INVALID_MAX_DB_AGE',
    );
  });

  test('候補パスと最新候補の選択', () => {
    const candidates = findDbFileCandidates('/tmp/cache');
    assert.equal(candidates[0], path.join('/tmp/cache', 'db', 'trivy.db'));
    assert.equal(pickDbCandidate([]), null);
    assert.equal(pickDbCandidate([{ path: 'a', mtimeMs: 1 }, { path: 'b', mtimeMs: 2 }]).path, 'b');
  });

  test('checkDbFreshness は所在と最終更新を報告するだけで、ダウンロードしない', async (t) => {
    const { cacheDir } = await makeLabRoot(t);
    const missing = await checkDbFreshness(cacheDir, { nowMs: Date.now() });
    assert.equal(missing.status, 'missing');
    assert.equal(missing.exists, false);
    assert.equal(missing.dbPath, null);
    assert.match(missing.note, /ダウンロードは自動実行しません/);

    const now = Date.now();
    const dbPath = await writeFakeDb(cacheDir, now - 30 * 24 * 60 * 60 * 1000);
    const stale = await checkDbFreshness(cacheDir, { nowMs: now, maxAgeMs: 7 * 24 * 60 * 60 * 1000 });
    assert.equal(stale.status, 'stale');
    assert.equal(stale.exists, true);
    assert.equal(stale.dbPath, dbPath);
    assert.equal(typeof stale.mtimeISO, 'string');
    assert.equal(stale.sizeBytes > 0, true);
  });
});

describe('parseTrivyJsonOutput（純粋部・正規化器へ渡す形）', () => {
  test('生 JSON をそのまま解釈し、警告行付きでも先頭オブジェクトを取る', () => {
    assert.deepEqual(parseTrivyJsonOutput(JSON.stringify(FAKE_TRIVY_JSON)), FAKE_TRIVY_JSON);
    assert.deepEqual(
      parseTrivyJsonOutput(`WARN something\n${JSON.stringify(FAKE_TRIVY_JSON)}\n`),
      FAKE_TRIVY_JSON,
    );
  });

  test('JSON でない出力・Results が配列でない出力はエラーにする', () => {
    assert.throws(() => parseTrivyJsonOutput('not json at all'), /JSON として解釈できません/);
    assert.throws(() => parseTrivyJsonOutput(''), /標準出力が空/);
    assert.throws(() => parseTrivyJsonOutput('{"Results": {}}'), /Results は配列/);
  });
});

describe('runTrivyScan（フェイク実行）', () => {
  test('成功: 導入確認→スキャンし、生 JSON を返却して指定先へ保存する', async (t) => {
    const { root, cacheDir, target } = await makeLabRoot(t);
    const exec = makeFakeExec();
    const result = await runTrivyScan({
      targetPath: 'package-lock.json',
      allowedRoot: root,
      cacheDir,
      outputPath: 'out/trivy.json',
      timeoutMs: 30_000,
      execFileImpl: exec,
    });
    assert.equal(result.status, 'scanned');
    assert.equal(result.ok, true);
    assert.deepEqual(result.trivyJson, FAKE_TRIVY_JSON);
    assert.equal(result.outputPath, path.join(root, 'out', 'trivy.json'));
    assert.deepEqual(JSON.parse(await readFile(result.outputPath, 'utf8')), FAKE_TRIVY_JSON);

    assert.equal(exec.versionCalls().length, 1);
    assert.equal(exec.calls[0].opts.shell, false);
    assert.equal(exec.scanCalls().length, 1);
    assert.equal(exec.scanCalls()[0].opts.shell, false);
    const scanArgs = exec.scanCalls()[0].args;
    assert.equal(scanArgs[0], 'fs');
    assert.equal(scanArgs.at(-1), target);
    assert.equal(scanArgs.includes('--skip-db-update'), true);
    assert.equal(scanArgs.includes('--server'), false);
    assert.equal(result.dbFreshness.status, 'missing');
    assert.equal(typeof result.durationMs, 'number');
  });

  test('未導入: ENOENT なら not-installed で返し、スキャンも保存もしない', async (t) => {
    const { root, cacheDir } = await makeLabRoot(t);
    const exec = makeFakeExec({
      onVersion: () => { throw enoentError(); },
    });
    const result = await runTrivyScan({
      targetPath: 'package-lock.json',
      allowedRoot: root,
      cacheDir,
      outputPath: 'out/trivy.json',
      execFileImpl: exec,
    });
    assert.equal(result.status, 'not-installed');
    assert.equal(result.ok, false);
    assert.equal(result.trivyJson, null);
    assert.match(result.message, /未導入/);
    assert.equal(exec.scanCalls().length, 0);
    await assert.rejects(readFile(path.join(root, 'out', 'trivy.json'), 'utf8'), /ENOENT/);
  });

  test('ゲート違反（URL・ルート外・出力先外・symlink脱出）は実行前に拒否し、フェイクも呼ばない', async (t) => {
    const { root, cacheDir } = await makeLabRoot(t);
    const exec = makeFakeExec();

    await assert.rejects(
      runTrivyScan({ targetPath: 'https://example.com/package-lock.json', allowedRoot: root, cacheDir, execFileImpl: exec }),
      (err) => err instanceof TrivyGateError && err.code === 'REMOTE_TARGET',
    );
    await assert.rejects(
      runTrivyScan({ targetPath: '/etc/package-lock.json', allowedRoot: root, cacheDir, execFileImpl: exec }),
      (err) => err instanceof TrivyGateError && err.code === 'OUTSIDE_ALLOWED_ROOT',
    );
    await assert.rejects(
      runTrivyScan({ targetPath: 'package-lock.json', allowedRoot: root, cacheDir, outputPath: '/tmp/evil.json', execFileImpl: exec }),
      (err) => err instanceof TrivyGateError && err.code === 'OUTPUT_OUTSIDE_ALLOWED_ROOT',
    );
    await assert.rejects(
      runTrivyScan({ targetPath: 'package-lock.json', allowedRoot: root, cacheDir, binary: '/usr/bin/curl', execFileImpl: exec }),
      (err) => err instanceof TrivyGateError && err.code === 'INVALID_BINARY',
    );

    // symlink 経由でルート外を指す lockfile 名は、実パスで拒否する
    const outsideDir = await mkdtemp(path.join(os.tmpdir(), 'trivy-outside-'));
    t.after(() => rm(outsideDir, { recursive: true, force: true }));
    const outsideFile = path.join(outsideDir, 'package-lock.json');
    await writeFile(outsideFile, '{}\n', 'utf8');
    await symlink(outsideFile, path.join(root, 'link-lock.json'));
    // link 名自体は allowlist 外だが、先に実パスの検証が効くことを確かめるため
    // allowlist 名の symlink で置き換えて検証する
    await rm(path.join(root, 'link-lock.json'));
    await symlink(outsideFile, path.join(root, 'yarn.lock'));
    await assert.rejects(
      runTrivyScan({ targetPath: 'yarn.lock', allowedRoot: root, cacheDir, execFileImpl: exec }),
      (err) => err instanceof TrivyGateError && err.code === 'OUTSIDE_ALLOWED_ROOT',
    );

    assert.equal(exec.calls.length, 0);
  });

  test('requireFreshDb: DB が古い場合は実行せず db-not-fresh を返す', async (t) => {
    const { root, cacheDir } = await makeLabRoot(t);
    await writeFakeDb(cacheDir, Date.now() - 30 * 24 * 60 * 60 * 1000);
    const exec = makeFakeExec();
    const blocked = await runTrivyScan({
      targetPath: 'package-lock.json', allowedRoot: root, cacheDir,
      requireFreshDb: true, execFileImpl: exec,
    });
    assert.equal(blocked.status, 'db-not-fresh');
    assert.equal(blocked.dbFreshness.status, 'stale');
    assert.equal(exec.calls.length, 0);

    // 既定（requireFreshDb=false）は報告するだけでスキャンを続行する
    const exec2 = makeFakeExec();
    const proceeded = await runTrivyScan({
      targetPath: 'package-lock.json', allowedRoot: root, cacheDir, execFileImpl: exec2,
    });
    assert.equal(proceeded.status, 'scanned');
    assert.equal(proceeded.dbFreshness.status, 'stale');
  });

  test('タイムアウトと解釈エラーは status で返却する（throw しない）', async (t) => {
    const { root, cacheDir } = await makeLabRoot(t);
    const timeoutExec = makeFakeExec({
      onScan: () => { throw timeoutError(); },
    });
    const timedOut = await runTrivyScan({
      targetPath: 'package-lock.json', allowedRoot: root, cacheDir, execFileImpl: timeoutExec,
    });
    assert.equal(timedOut.status, 'timeout');
    assert.equal(timedOut.trivyJson, null);

    const garbledExec = makeFakeExec({
      onScan: () => ({ stdout: 'this is not json', stderr: '' }),
    });
    const garbled = await runTrivyScan({
      targetPath: 'package-lock.json', allowedRoot: root, cacheDir, execFileImpl: garbledExec,
    });
    assert.equal(garbled.status, 'error');
    assert.match(garbled.message, /JSON/);
  });

  test('直列実行: 同時に起動した 2 件でも同時実行数は常に 1', async (t) => {
    const { root, cacheDir } = await makeLabRoot(t);
    let active = 0;
    let maxActive = 0;
    const exec = makeFakeExec({
      onScan: async () => {
        active += 1;
        maxActive = Math.max(maxActive, active);
        await new Promise((resolve) => setTimeout(resolve, 40));
        active -= 1;
        return { stdout: JSON.stringify(FAKE_TRIVY_JSON), stderr: '' };
      },
    });
    const [a, b] = await Promise.all([
      runTrivyScan({ targetPath: 'package-lock.json', allowedRoot: root, cacheDir, execFileImpl: exec }),
      runTrivyScan({ targetPath: 'sub/composer.lock', allowedRoot: root, cacheDir, execFileImpl: exec }),
    ]);
    assert.equal(a.status, 'scanned');
    assert.equal(b.status, 'scanned');
    assert.equal(exec.scanCalls().length, 2);
    assert.equal(maxActive, 1);
  });
});

describe('parseCliArgs / main（CLI ゲートと終了コード）', () => {
  test('正常系の引数を解釈する', async (t) => {
    const { root, cacheDir } = await makeLabRoot(t);
    const opts = parseCliArgs([
      '--target=package-lock.json',
      '--root', root,
      '--cache-dir', cacheDir,
      '--output', 'out/trivy.json',
      '--timeout-ms', '30000',
      '--severity', 'high,critical',
      '--ignore-unfixed',
    ]);
    assert.equal(opts.targetPath, 'package-lock.json');
    assert.equal(opts.allowedRoot, root);
    assert.equal(opts.cacheDir, cacheDir);
    assert.equal(opts.outputPath, 'out/trivy.json');
    assert.equal(opts.timeoutMs, 30_000);
    assert.equal(opts.severity, 'HIGH,CRITICAL');
    assert.equal(opts.ignoreUnfixed, true);
    assert.equal(opts.checkDbOnly, false);
  });

  test('未知フラグ・位置引数・URL・サーバー指定を拒否する', () => {
    const rejected = [
      ['--target', 'package-lock.json', '--server', 'http://127.0.0.1:4954'],
      ['--target', 'package-lock.json', '--download-db-only'],
      ['image', 'alpine'],
      ['fs', 'package-lock.json'],
      ['--target', 'https://example.com/package-lock.json'],
      ['--target', 'package-lock.json', '--unknown-flag'],
      ['--timeout-ms', '5', '--target', 'package-lock.json'],
      [],
    ];
    for (const argv of rejected) {
      assert.throws(
        () => parseCliArgs(argv),
        (err) => err instanceof TrivyGateError,
        `should reject: ${JSON.stringify(argv)}`,
      );
    }
  });

  test('main: 未導入は終了コード 0、ゲート拒否は 2、DB報告のみは 0', async (t) => {
    const { root, cacheDir } = await makeLabRoot(t);
    const capture = () => {
      const out = [];
      const err = [];
      return {
        out, err,
        deps: { writeStdout: (s) => out.push(s), writeStderr: (s) => err.push(s) },
      };
    };

    const notInstalledExec = makeFakeExec({
      onVersion: () => { throw enoentError(); },
    });
    const c1 = capture();
    const code1 = await main(
      ['--target', 'package-lock.json', '--root', root, '--cache-dir', cacheDir],
      { ...c1.deps, execFileImpl: notInstalledExec },
    );
    assert.equal(code1, 0);
    assert.equal(JSON.parse(c1.out.join('')).status, 'not-installed');

    const c2 = capture();
    const code2 = await main(
      ['--target', 'https://example.com/package-lock.json', '--root', root, '--cache-dir', cacheDir],
      { ...c2.deps, execFileImpl: makeFakeExec() },
    );
    assert.equal(code2, 2);
    assert.equal(JSON.parse(c2.err.join('')).status, 'rejected');

    const c3 = capture();
    const code3 = await main(
      ['--check-db', '--root', root, '--cache-dir', cacheDir],
      c3.deps,
    );
    assert.equal(code3, 0);
    const report = JSON.parse(c3.out.join(''));
    assert.equal(report.status, 'db-report');
    assert.equal(report.dbFreshness.status, 'missing');
  });

  test('main: スキャン成功は終了コード 0 で概要 JSON を出す', async (t) => {
    const { root, cacheDir } = await makeLabRoot(t);
    const out = [];
    const code = await main(
      ['--target', 'package-lock.json', '--root', root, '--cache-dir', cacheDir, '--output', 'out/trivy.json'],
      {
        writeStdout: (s) => out.push(s),
        writeStderr: () => {},
        execFileImpl: makeFakeExec(),
      },
    );
    assert.equal(code, 0);
    const summary = JSON.parse(out.join(''));
    assert.equal(summary.status, 'scanned');
    assert.equal(summary.trivyJsonPresent, true);
    assert.equal(summary.resultCount, 1);
    assert.equal(summary.outputPath, path.join(root, 'out', 'trivy.json'));
  });
});

// R20-04: REAL trivy smoke, capability-gated. Capability is probed
// without scanning (PATH stat for the binary; checkDbFreshness stat
// for the cache DB). The scan itself goes through the real
// runTrivyScan() with the real execFile (no injection), the runner's
// --skip-db-update argv, and a temp target under a temp allowedRoot;
// the operator's existing cache DB is reached through a symlink inside
// that root (the runner requires cacheDir under allowedRoot and never
// downloads a DB itself). Missing binary/DB/symlink capability skips
// with the reason named; there is no fake fallback.
describe('runTrivyScan REAL binary smoke (capability-gated)', () => {
  function findTrivyOnPath() {
    const names = process.platform === 'win32' ? ['trivy.exe', 'trivy'] : ['trivy'];
    for (const dir of String(process.env.PATH ?? '').split(path.delimiter)) {
      if (!dir) continue;
      for (const name of names) {
        const candidate = path.join(dir, name);
        try {
          accessSync(candidate, constants.X_OK);
          return candidate;
        } catch { /* keep looking */ }
      }
    }
    return null;
  }

  test('executes the real trivy binary against a temp lockfile', async (t) => {
    const binary = findTrivyOnPath();
    if (!binary) {
      t.skip('trivy binary not found on PATH');
      return;
    }
    const operatorCache = defaultCacheDir();
    const freshness = await checkDbFreshness(operatorCache, {});
    if (freshness.status !== 'fresh') {
      t.skip(`trivy DB not fresh in ${operatorCache} (status=${freshness.status}); operator must refresh it manually`);
      return;
    }
    const root = await mkdtemp(path.join(os.tmpdir(), 'trivy-real-'));
    t.after(() => rm(root, { recursive: true, force: true }));
    const target = path.join(root, 'package-lock.json');
    await writeFile(target, JSON.stringify({
      name: 'smoke', version: '1.0.0', lockfileVersion: 3,
      packages: {
        '': { name: 'smoke', version: '1.0.0' },
        'node_modules/lodash': { version: '4.17.20', resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz' },
      },
    }), 'utf8');
    const cacheDir = path.join(root, 'cache');
    try {
      await symlink(operatorCache, cacheDir, 'dir');
    } catch (error) {
      t.skip(`cannot symlink trivy cache into temp root: ${error.message}`);
      return;
    }
    const result = await runTrivyScan({
      targetPath: target,
      allowedRoot: root,
      cacheDir,
      timeoutMs: 120_000,
    });
    assert.equal(result.status, 'scanned', result.message ?? '');
    assert.equal(result.ok, true);
    const vulnerabilities = (result.trivyJson?.Results ?? []).flatMap((entry) => entry.Vulnerabilities ?? []);
    assert.ok(
      vulnerabilities.some((vuln) => vuln.VulnerabilityID === 'CVE-2021-23337'),
      `expected CVE-2021-23337 for lodash 4.17.20, got ${JSON.stringify(vulnerabilities.map((v) => v.VulnerabilityID))}`,
    );
  });
});




