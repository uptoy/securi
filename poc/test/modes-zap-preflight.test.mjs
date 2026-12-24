// ZAP preflight tests for poc/src/modes.mjs (AJ2 caveat):
// TOOLS.zap (zap.sh) and the plan template must be checked before spawn.
// A missing script records a failed run with explicit code
// zap_script_not_found (zero findings, never clean success) instead of a
// generic spawn ENOENT. Paths are injected fakes; no real ZAP run occurs.
// Run: (poc/ から) SECURI_OWN_HOST=example.test node --test test/modes-zap-preflight.test.mjs
process.env['SECURI_OWN_HOST'] ??= 'example.test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { runDetailLab, zapPreflight, } from '../src/modes.mjs';
const LAB_TARGET = 'http://127.0.0.1:3000/';
const MISSING_SCRIPT = '/nonexistent/zap-preflight/zap.sh';
const MISSING_TEMPLATE = '/nonexistent/zap-preflight/plan-lab.template.yaml';
const FAKE_SCRIPT = '/fake/zap.sh';
const FAKE_TEMPLATE = '/fake/plan-lab.template.yaml';
function isRecord(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}
function recordOf(value) {
    if (!isRecord(value))
        assert.fail('expected a record value');
    return value;
}
function stringFieldOf(record, key) {
    const value = record[key];
    if (typeof value !== 'string')
        assert.fail(`expected a string field: ${key}`);
    return value;
}
function failureOf(record) {
    return stringFieldOf(recordOf(record), 'failure');
}
function firstRunOf(result) {
    const run = result.runs[0];
    if (run === undefined)
        assert.fail('expected a tool run record');
    return run;
}
async function tempRunDir() {
    return mkdtemp(join(tmpdir(), 'securi-zap-preflight-'));
}
// 実行されるとマーカーへ1行追記するフェイク zap.sh。起動された形跡を数えられる。
async function writeFakeZapScript(path, markerPath) {
    await writeFile(path, `#!/bin/sh\nif [ "$1" = "-version" ]; then printf 'ZAP 2.17.1\\n'; exit 0; fi\nprintf 'spawned\\n' >> ${JSON.stringify(markerPath)}\n`, 'utf8');
    await chmod(path, 0o755);
}
async function spawnCount(markerPath) {
    try {
        const text = await readFile(markerPath, 'utf8');
        return text.split('\n').filter(Boolean).length;
    }
    catch {
        return 0;
    }
}
function assertNoZapDirs(runDir) {
    assert.equal(existsSync(join(runDir, 'tool-outputs/zap-report')), false, 'zap-report を作成しない');
    assert.equal(existsSync(join(runDir, 'tool-outputs/zap-home')), false, 'zap-home を作成しない');
}
function assertFailureRecord(record, code, command) {
    const rec = recordOf(record);
    assert.equal(rec['label'], 'zap');
    assert.equal(rec['command'], command);
    assert.equal(rec['exitCode'], null);
    assert.equal(rec['timedOut'], false);
    assert.deepEqual(rec['egress'], []);
    assert.equal(rec['durationMs'], 0);
    assert.equal(rec['failed'], true);
    assert.equal(rec['code'], code);
    const failure = stringFieldOf(rec, 'failure');
    assert.ok(failure.includes(code), failure);
}
describe('zapPreflight（ヘルパー直接）', () => {
    test('zap.sh が無ければ zap_script_not_found の失敗レコードを返す', () => {
        const record = zapPreflight({ zapScript: FAKE_SCRIPT, zapPlanTemplate: FAKE_TEMPLATE, existsFn: () => false });
        assertFailureRecord(record, 'zap_script_not_found', FAKE_SCRIPT);
        assert.ok(failureOf(record).includes(FAKE_SCRIPT), failureOf(record));
    });
    test('zap.sh は在りテンプレートだけ無ければ zap_plan_template_not_found', () => {
        const record = zapPreflight({
            zapScript: FAKE_SCRIPT,
            zapPlanTemplate: FAKE_TEMPLATE,
            existsFn: (path) => path === FAKE_SCRIPT,
        });
        assertFailureRecord(record, 'zap_plan_template_not_found', FAKE_SCRIPT);
        assert.ok(failureOf(record).includes(FAKE_TEMPLATE), failureOf(record));
    });
    test('両方あれば null（起動へ進む）', () => {
        assert.equal(zapPreflight({ zapScript: FAKE_SCRIPT, zapPlanTemplate: FAKE_TEMPLATE, existsFn: () => true }), null);
    });
    test('existsFn がスクリプト確認で例外を投げたら zap_script_not_found（fail-closed）', () => {
        const record = zapPreflight({
            zapScript: FAKE_SCRIPT, zapPlanTemplate: FAKE_TEMPLATE,
            existsFn: () => { throw new Error('exists boom'); },
        });
        assertFailureRecord(record, 'zap_script_not_found', FAKE_SCRIPT);
    });
    test('existsFn がテンプレート確認で例外を投げたら zap_plan_template_not_found', () => {
        const record = zapPreflight({
            zapScript: FAKE_SCRIPT, zapPlanTemplate: FAKE_TEMPLATE,
            existsFn: (path) => {
                if (path === FAKE_TEMPLATE)
                    throw new Error('exists boom');
                return true;
            },
        });
        assertFailureRecord(record, 'zap_plan_template_not_found', FAKE_SCRIPT);
        assert.ok(failureOf(record).includes(FAKE_TEMPLATE), failureOf(record));
    });
    test('既定の実パスではテンプレート実在を確認でき、欠落スクリプトは明示コードになる', () => {
        // Real existsSync against the default template (known present); a missing
        // script path must still fail closed before any spawn.
        const record = zapPreflight({ zapScript: MISSING_SCRIPT });
        assertFailureRecord(record, 'zap_script_not_found', MISSING_SCRIPT);
    });
});
describe('runDetailLab の zap 経路（起動しない）', () => {
    test('欠落した zap.sh は失敗レコード＋0 件（成功にしない）', async () => {
        const runDir = await tempRunDir();
        const markerPath = join(runDir, 'zap-spawned.marker');
        try {
            const result = await runDetailLab({
                target: LAB_TARGET, runDir, tools: ['zap'], zapScript: MISSING_SCRIPT,
            });
            assert.equal(result.runs.length, 1);
            assertFailureRecord(firstRunOf(result), 'zap_script_not_found', MISSING_SCRIPT);
            assert.deepEqual(result.findings, []);
            assert.equal(result.rawCount, 0);
            assert.equal(await spawnCount(markerPath), 0);
            assertNoZapDirs(runDir);
        }
        finally {
            await rm(runDir, { recursive: true, force: true });
        }
    });
    test('欠落したプランテンプレートも明示コードで失敗する', async () => {
        const runDir = await tempRunDir();
        const scriptPath = join(runDir, 'fake-zap.sh');
        const markerPath = join(runDir, 'zap-spawned.marker');
        try {
            await writeFakeZapScript(scriptPath, markerPath);
            const result = await runDetailLab({
                target: LAB_TARGET, runDir, tools: ['zap'],
                zapScript: scriptPath, zapPlanTemplate: MISSING_TEMPLATE,
            });
            assert.equal(result.runs.length, 1);
            assertFailureRecord(firstRunOf(result), 'zap_plan_template_not_found', scriptPath);
            assert.deepEqual(result.findings, []);
            assert.equal(result.rawCount, 0);
            assert.equal(await spawnCount(markerPath), 0);
            assertNoZapDirs(runDir);
        }
        finally {
            await rm(runDir, { recursive: true, force: true });
        }
    });
    test('existsFn が例外を投げても起動せず明示コードで失敗する', async () => {
        const runDir = await tempRunDir();
        const scriptPath = join(runDir, 'fake-zap.sh');
        const markerPath = join(runDir, 'zap-spawned.marker');
        try {
            await writeFakeZapScript(scriptPath, markerPath);
            const result = await runDetailLab({
                target: LAB_TARGET, runDir, tools: ['zap'],
                zapScript: scriptPath,
                zapExistsFn: () => { throw new Error('exists boom'); },
            });
            assert.equal(result.runs.length, 1);
            assertFailureRecord(firstRunOf(result), 'zap_script_not_found', scriptPath);
            assert.deepEqual(result.findings, []);
            assert.equal(result.rawCount, 0);
            assert.equal(await spawnCount(markerPath), 0);
            assertNoZapDirs(runDir);
        }
        finally {
            await rm(runDir, { recursive: true, force: true });
        }
    });
    test('読めないプランテンプレート（ディレクトリ）は明示コード＋0 件で起動しない', async () => {
        const runDir = await tempRunDir();
        const scriptPath = join(runDir, 'fake-zap.sh');
        const markerPath = join(runDir, 'zap-spawned.marker');
        const templateDir = join(runDir, 'plan-template-as-dir');
        try {
            await writeFakeZapScript(scriptPath, markerPath);
            await mkdir(templateDir);
            const result = await runDetailLab({
                target: LAB_TARGET, runDir, tools: ['zap'],
                zapScript: scriptPath, zapPlanTemplate: templateDir,
            });
            assert.equal(result.runs.length, 1);
            const record = firstRunOf(result);
            assertFailureRecord(record, 'zap_plan_template_not_found', scriptPath);
            assert.ok(failureOf(record).includes(templateDir), failureOf(record));
            assert.deepEqual(result.findings, []);
            assert.equal(result.rawCount, 0);
            assert.equal(await spawnCount(markerPath), 0);
            assertNoZapDirs(runDir);
        }
        finally {
            await rm(runDir, { recursive: true, force: true });
        }
    });
    test('対照: 両方そろえばフェイク zap.sh は起動されマーカーが1件になる', async () => {
        const runDir = await tempRunDir();
        const scriptPath = join(runDir, 'fake-zap.sh');
        const markerPath = join(runDir, 'zap-spawned.marker');
        const templatePath = join(runDir, 'plan.template.yaml');
        try {
            await writeFakeZapScript(scriptPath, markerPath);
            await writeFile(templatePath, 'template\n', 'utf8');
            await runDetailLab({
                target: LAB_TARGET, runDir, tools: ['zap'],
                zapScript: scriptPath, zapPlanTemplate: templatePath,
            });
            // フェイクは報告書を書かないため実行自体は失敗扱いだが、起動した形跡だけを確認する。
            assert.equal(await spawnCount(markerPath), 1);
        }
        finally {
            await rm(runDir, { recursive: true, force: true });
        }
    });
});
