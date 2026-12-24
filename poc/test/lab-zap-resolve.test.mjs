// ZAP 解決の純粋ロジック補完テスト。
// lab-zap-runner.test.mjs は existsFn 注入中心のため、実ファイルシステムの
// 一時フィクスチャ（合成 zap.sh ディレクトリ）での解決と、診断側
// (src/modes.mjs TOOLS) の固定パス定数が対象。実 ZAP は起動しない。
// 実行: (poc/ から) SECURI_OWN_HOST=example.test node --test test/lab-zap-resolve.test.mjs
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { describe, test } from 'node:test';
import { TOOLS } from '../src/modes.mjs';
import { checkZapAvailability, DEFAULT_ZAP_SH_PATH, resolveZapScript, WRAPPER_SCRIPT_PATH, } from '../tools/lab/zap-runner.mjs';
function isRecord(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}
function errorCodeOf(err) {
    if (isRecord(err))
        return err['code'];
    return undefined;
}
function errorExitCodeOf(err) {
    if (isRecord(err))
        return err['exitCode'];
    return undefined;
}
function throwsCode(fn, code) {
    assert.throws(fn, (err) => err instanceof Error && errorCodeOf(err) === code);
}
function makeFixture() {
    const root = mkdtempSync(join(tmpdir(), 'securi-zap-resolve-'));
    const zapDir = join(root, 'zap');
    const wrapDir = join(root, 'wrap');
    mkdirSync(zapDir, { recursive: true });
    mkdirSync(wrapDir, { recursive: true });
    return {
        root,
        zapDir,
        zapShPath: join(zapDir, 'zap.sh'),
        realScript: join(zapDir, 'zap-baseline.py'),
        wrapperPath: join(wrapDir, 'zap-baseline-wrapper.py'),
        cleanup: () => { rmSync(root, { recursive: true, force: true }); },
    };
}
describe('診断側 modes.mjs の ZAP 固定パスと lab 側既定値の一致', () => {
    test('TOOLS.zap は lab ランナーの既定 zap.sh と同一パス', () => {
        assert.equal(TOOLS.zap, '/Applications/ZAP.app/Contents/Java/zap.sh');
        assert.equal(TOOLS.zap, DEFAULT_ZAP_SH_PATH);
    });
    test('TOOLS.javaHome はラッパー (zap-baseline-wrapper.py) の既定 JAVA_HOME と一致する', () => {
        const wrapperSource = readFileSync(WRAPPER_SCRIPT_PATH, 'utf8');
        // T-016: TOOLS.javaHome は環境探索で解決値が変わるため、ラッパー側の
        // 既定値（macOS標準パス）を固定して確認する。
        assert.ok(wrapperSource.includes('DEFAULT_JAVA_HOME = "/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home"'));
        assert.ok(wrapperSource.includes(`DEFAULT_ZAP_SH = "${TOOLS.zap}"`));
    });
    test('TOOLS.zapPlanTemplate が実在し、runLabTool が置換するプレースホルダを全て含む', () => {
        assert.equal(existsSync(TOOLS.zapPlanTemplate), true);
        const template = readFileSync(TOOLS.zapPlanTemplate, 'utf8');
        for (const placeholder of ['__TARGET_RE__', '__TARGET__', '__SEED_1__', '__SEED_2__', '__REPORT_DIR__']) {
            assert.ok(template.includes(placeholder), placeholder);
        }
    });
});
describe('resolveZapScript（実ファイルシステムの合成フィクスチャ・existsFn 注入なし）', () => {
    test('zap.sh 隣接に本物が無くラッパーだけあればラッパーを返す', () => {
        const fx = makeFixture();
        try {
            writeFileSync(fx.zapShPath, '#!/bin/sh\n', 'utf8');
            writeFileSync(fx.wrapperPath, '#!/usr/bin/env python3\n', 'utf8');
            assert.equal(resolveZapScript({ zapShPath: fx.zapShPath, wrapperPath: fx.wrapperPath }), fx.wrapperPath);
        }
        finally {
            fx.cleanup();
        }
    });
    test('zap.sh 隣接に zap-baseline.py を作ると実ファイルシステムでも本物が優先される', () => {
        const fx = makeFixture();
        try {
            writeFileSync(fx.zapShPath, '#!/bin/sh\n', 'utf8');
            writeFileSync(fx.wrapperPath, '#!/usr/bin/env python3\n', 'utf8');
            writeFileSync(fx.realScript, '#!/usr/bin/env python3\n', 'utf8');
            assert.equal(dirname(fx.realScript), fx.zapDir);
            assert.equal(resolveZapScript({ zapShPath: fx.zapShPath, wrapperPath: fx.wrapperPath }), fx.realScript);
        }
        finally {
            fx.cleanup();
        }
    });
    test('どちらも無ければ実ファイルシステムでも zap_script_not_found で fail-closed', () => {
        const fx = makeFixture();
        try {
            assert.throws(() => resolveZapScript({ zapShPath: fx.zapShPath, wrapperPath: fx.wrapperPath }), (err) => err instanceof Error && errorCodeOf(err) === 'zap_script_not_found' && errorExitCodeOf(err) === 1 && err.message.includes(fx.realScript));
        }
        finally {
            fx.cleanup();
        }
    });
    test('空の wrapperPath は候補として数えず、存在確認もされない', () => {
        const fx = makeFixture();
        try {
            throwsCode(() => resolveZapScript({ zapShPath: fx.zapShPath, wrapperPath: '' }), 'zap_script_not_found');
        }
        finally {
            fx.cleanup();
        }
    });
});
describe('resolveZapScript（不正入力の fail-closed）', () => {
    test('明示指定が空・空白・非文字列なら invalid_zap_script', () => {
        for (const zapScript of ['', '   ', 42, null]) {
            throwsCode(() => resolveZapScript({ zapScript }), 'invalid_zap_script');
        }
    });
    test('explicitPath は zapScript より優先され、trim される', () => {
        assert.equal(resolveZapScript({ zapScript: 'a.py', explicitPath: '  b.py  ' }), 'b.py');
    });
    test('zapShPath が空なら invalid_zap_sh_path、existsFn が関数でなければ invalid_exists_fn', () => {
        throwsCode(() => resolveZapScript({ zapShPath: '' }), 'invalid_zap_sh_path');
        throwsCode(() => resolveZapScript({ zapShPath: '   ' }), 'invalid_zap_sh_path');
        throwsCode(() => resolveZapScript({ existsFn: 'yes' }), 'invalid_exists_fn');
    });
});
describe('checkZapAvailability（実ファイルシステムで解決失敗）', () => {
    test('合成ディレクトリに何も無ければ execFileFn を呼ばず not_found を返す', async () => {
        const fx = makeFixture();
        try {
            let called = 0;
            const result = await checkZapAvailability({
                zapShPath: fx.zapShPath,
                wrapperPath: fx.wrapperPath,
                execFileFn: () => {
                    called += 1;
                    return Promise.resolve({ stdout: '', stderr: '' });
                },
            });
            assert.deepEqual(result, { available: false, command: null, reason: 'not_found' });
            assert.equal(called, 0);
        }
        finally {
            fx.cleanup();
        }
    });
});
