// T-016/T-024/T-025 の回帰テスト（modes.mts）。
// 実バイナリは一切実行しない: 解決は existsFn/env/pathEnv 差し替え、版照合は
// versionRunner 差し替え、読戻し上限は一時ファイル＋小さい上限で確かめる。
process.env['SECURI_OWN_HOST'] ??= 'example.test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { describe, test } from 'node:test';
import { ToolResolutionError, ensureTool, offlineVerifierRunner, readToolOutputJson, readToolOutputText, resolveToolPath, runInternal, verifyToolVersion, } from '../src/modes.mjs';
const okRunner = (stdout) => () => Promise.resolve({ status: 0, signal: null, stdout, stderr: '', error: null });
const noToolEnv = { PATH: '/usr/bin:/bin' };
describe('resolveToolPath（T-016）', () => {
    test('env 上書きの絶対パスが実在すればそれを返す', () => {
        const cmd = resolveToolPath('nuclei', { env: { ...noToolEnv, SECURI_NUCLEI_PATH: '/opt/custom/nuclei' }, existsFn: (p) => p === '/opt/custom/nuclei' });
        assert.equal(cmd, '/opt/custom/nuclei');
        assert.ok(isAbsolute(cmd));
    });
    test('env 上書きが相対パスなら理由付きで拒否する', () => {
        assert.throws(() => resolveToolPath('nuclei', { env: { ...noToolEnv, SECURI_NUCLEI_PATH: 'bin/nuclei' }, existsFn: () => true }), (error) => error instanceof ToolResolutionError && error.message.includes('絶対パス'));
    });
    test('env 上書きが不在なら候補へ落とさず fail-closed にする', () => {
        assert.throws(() => resolveToolPath('nuclei', {
            env: { ...noToolEnv, SECURI_NUCLEI_PATH: '/opt/custom/nuclei' },
            candidates: ['/usr/local/bin/nuclei'],
            existsFn: (p) => p === '/usr/local/bin/nuclei',
        }), (error) => error instanceof ToolResolutionError && error.message.includes('/opt/custom/nuclei'));
    });
    test('候補が実在すれば絶対パスで返す（裸名を返さない）', () => {
        const cmd = resolveToolPath('trivy', { env: noToolEnv, candidates: ['/opt/homebrew/bin/trivy'], existsFn: () => true, pathEnv: '' });
        assert.equal(cmd, '/opt/homebrew/bin/trivy');
        assert.ok(isAbsolute(cmd));
    });
    test('PATH の手がかりは絶対パスへ解決して返す', () => {
        const cmd = resolveToolPath('nuclei', { env: noToolEnv, candidates: [], existsFn: (p) => p === '/usr/bin/nuclei' });
        assert.equal(cmd, '/usr/bin/nuclei');
    });
    test('どこにも無ければ試行した場所を理由として投げる', () => {
        assert.throws(() => resolveToolPath('nuclei', { env: noToolEnv, candidates: ['/opt/homebrew/bin/nuclei'], existsFn: () => false }), (error) => error instanceof ToolResolutionError
            && error.tried.includes('/opt/homebrew/bin/nuclei')
            && error.tried.includes('/usr/bin/nuclei')
            && error.tried.includes('/bin/nuclei'));
    });
});
describe('verifyToolVersion / ensureTool（T-016）', () => {
    test('版ピンに一致すれば ok', async () => {
        const result = await verifyToolVersion('nuclei', '/opt/homebrew/bin/nuclei', { runner: okRunner('Nuclei Engine Version : v3.11.1') });
        assert.equal(result.ok, true);
    });
    test('版ピン不一致は理由付きで fail-closed', async () => {
        const result = await verifyToolVersion('nuclei', '/opt/homebrew/bin/nuclei', { runner: okRunner('Nuclei Engine Version : v3.0.0') });
        assert.equal(result.ok, false);
        assert.equal(result.code, 'tool_version_mismatch');
        assert.match(result.reason, /3\.11\.1/);
    });
    test('終了コード異常は版不一致として拒否する', async () => {
        const result = await verifyToolVersion('trivy', '/usr/bin/trivy', { runner: () => Promise.resolve({ status: 2, signal: null, stdout: '', stderr: 'boom', error: null }) });
        assert.equal(result.ok, false);
        assert.equal(result.code, 'tool_version_mismatch');
    });
    test('ensureTool は解決失敗を tool_not_found として返す（throw しない）', async () => {
        const result = await ensureTool('nuclei', { resolution: { env: noToolEnv, candidates: [], existsFn: () => false }, runner: okRunner('x') });
        assert.equal(result.ok, false);
        assert.equal(result.code, 'tool_not_found');
        assert.match(result.reason, /tool_resolution_failed/);
    });
    test('ensureTool は解決＋版照合を通れば絶対パスを返す', async () => {
        const result = await ensureTool('nuclei', {
            resolution: { env: noToolEnv, candidates: ['/opt/homebrew/bin/nuclei'], existsFn: () => true, pathEnv: '' },
            runner: okRunner('Nuclei Engine Version : v3.11.1'),
        });
        assert.equal(result.ok, true);
        assert.equal(result.command, '/opt/homebrew/bin/nuclei');
    });
});
describe('runInternal の起動前検証（T-016）', () => {
    test('trivy が解決できなければ実行せず失敗として返す', async () => {
        const root = await mkdtemp(join(tmpdir(), 'securi-tool-res-'));
        try {
            const result = await runInternal({
                repoPath: root,
                runDir: join(root, 'run'),
                toolResolution: { env: noToolEnv, candidates: [], existsFn: () => false, pathEnv: '/nonexistent-bin' },
                versionRunner: okRunner('Version: 0.77.0'),
            });
            assert.equal(result.run.failed, true);
            assert.equal(result.run.code, 'tool_not_found');
            assert.match(result.run.failure ?? '', /tool_resolution_failed/);
            assert.deepEqual(result.findings, []);
            assert.equal(result.run.exitCode, null);
        }
        finally {
            await rm(root, { recursive: true, force: true });
        }
    });
    test('trivy の版がピンを外れていれば実行せず失敗として返す', async () => {
        const root = await mkdtemp(join(tmpdir(), 'securi-tool-res-'));
        try {
            const result = await runInternal({
                repoPath: root,
                runDir: join(root, 'run'),
                toolResolution: { env: noToolEnv, candidates: ['/opt/homebrew/bin/trivy'], existsFn: () => true },
                versionRunner: okRunner('Version: 0.0.0-other'),
            });
            assert.equal(result.run.failed, true);
            assert.equal(result.run.code, 'tool_version_mismatch');
            assert.deepEqual(result.findings, []);
        }
        finally {
            await rm(root, { recursive: true, force: true });
        }
    });
});
describe('readToolOutput* の上限（T-025）', () => {
    test('上限内の JSON は読める', async () => {
        const root = await mkdtemp(join(tmpdir(), 'securi-tool-out-'));
        try {
            const file = join(root, 'ok.json');
            await writeFile(file, '{"a":1}\n', 'utf8');
            const read = readToolOutputJson(file, 1024);
            assert.equal(read.error, null);
            assert.deepEqual(read.value, { a: 1 });
            assert.equal(readToolOutputText(file, 1024), '{"a":1}\n');
        }
        finally {
            await rm(root, { recursive: true, force: true });
        }
    });
    test('上限超過は value=null＋理由を返し、全量を読まない', async () => {
        const root = await mkdtemp(join(tmpdir(), 'securi-tool-out-'));
        try {
            const file = join(root, 'big.json');
            await writeFile(file, `{"data":"${'x'.repeat(4096)}"}`, 'utf8');
            const read = readToolOutputJson(file, 64);
            assert.equal(read.value, null);
            assert.match(read.error ?? '', /上限/);
            assert.equal(readToolOutputText(file, 64), null);
        }
        finally {
            await rm(root, { recursive: true, force: true });
        }
    });
    test('欠落ファイルは「出力ファイルなし」として区別する', () => {
        const read = readToolOutputJson('/nonexistent-securi-tool-out/missing.json', 64);
        assert.equal(read.value, null);
        assert.equal(read.error, '出力ファイルなし');
    });
});
describe('offlineVerifierRunner の非同期化（T-024）', () => {
    test('不明な種別は同期 throw でなく拒否される Promise を返す（起動前に弾く）', async () => {
        const runner = offlineVerifierRunner('/nonexistent-securi-verifier');
        const pending = runner({ kind: 'bogus-kind', directory: '/tmp/securi-evidence' });
        assert.ok(pending instanceof Promise, '非同期実行器は Promise を返す');
        await assert.rejects(pending, /fixed revocation verifier/);
    });
    test('空のパス指定は従来どおり TypeError', () => {
        assert.throws(() => offlineVerifierRunner(''), /検証器バイナリのパスを指定してください/);
        assert.throws(() => offlineVerifierRunner('   '), /検証器バイナリのパスを指定してください/);
    });
});
