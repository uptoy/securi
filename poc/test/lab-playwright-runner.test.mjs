/**
 * lab-playwright-runner.test.mts
 * ゲート・検証・未導入動作をフェイクで検証する（実ブラウザは起動しない）。
 * 実行: node --test test/lab-playwright-runner.test.mts（poc/ から）
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { GateError, REPLAY_POLICY, assertLocalHtmlTarget, detectPlaywright, isExternalUrl, main, parseArgs, runReplay, validateReplayResult, } from '../tools/lab/playwright-replay-runner.mjs';
const RUNNER_PATH = fileURLToPath(new URL('../tools/lab/playwright-replay-runner.mjs', import.meta.url));
/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined(value, label) {
    if (value === undefined)
        assert.fail(`${label} must be defined`);
    return value;
}
/** null でないはずの値を表明付きで取り出す。 */
function requireNonNull(value, label) {
    if (value === null)
        assert.fail(`${label} must not be null`);
    return value;
}
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
/** JSON 本文をレコードとして取り出す。 */
function parseJsonRecord(body) {
    const value = JSON.parse(body);
    if (!isRecord(value))
        assert.fail('JSON response must be an object');
    return value;
}
/** レコードの項目をレコードとして取り出す。 */
function recordField(record, key) {
    const value = record[key];
    if (!isRecord(value))
        assert.fail(`field ${key} must be an object`);
    return value;
}
/** レコードの項目を文字列として取り出す。 */
function stringField(record, key) {
    const value = record[key];
    if (typeof value !== 'string')
        assert.fail(`field ${key} must be a string`);
    return value;
}
const tmpDirs = [];
function makeTmpDir() {
    const dir = mkdtempSync(join(tmpdir(), 'lab-playwright-runner-'));
    tmpDirs.push(dir);
    return dir;
}
function makeTmpHtml(name = 'page.html') {
    const file = join(makeTmpDir(), name);
    writeFileSync(file, '<!doctype html><title>local fixture</title>');
    return file;
}
after(() => {
    for (const dir of tmpDirs)
        rmSync(dir, { recursive: true, force: true });
});
const isGateError = (code) => (error) => error instanceof GateError && error.code === code;
const missingLoader = async () => {
    await Promise.resolve();
    const error = Object.assign(new Error("Cannot find package 'playwright'"), {
        code: 'ERR_MODULE_NOT_FOUND',
    });
    throw error;
};
const presentLoader = async () => {
    await Promise.resolve();
    return { chromium: {} };
};
const playwrightOnlyLoader = async (specifier) => {
    await Promise.resolve();
    if (specifier === 'playwright')
        throw new Error('not found');
    return { chromium: {} };
};
const SAMPLE_REPLAY = {
    requests: [
        { url: 'https://example.invalid/app.js', method: 'get', resourceType: 'script', status: 200 },
        { url: 'https://example.invalid/api' },
    ],
    dynamicAssets: [
        { url: 'https://example.invalid/late.css', kind: 'style', initiator: 'https://example.invalid/' },
    ],
    cookies: [
        { name: 'session', value: 'abc', domain: 'example.invalid', httpOnly: true, secure: true, sameSite: 'Lax' },
        { name: 'pref' },
    ],
    cspWarnings: [
        { directive: 'script-src', blockedUri: 'https://example.invalid/x.js', message: 'blocked inline script' },
    ],
    unknownField: 'dropped',
};
describe('ポリシー（固定）', () => {
    test('外部ネットワーク・フォーム送信・認証をすべて禁止に固定する', () => {
        assert.equal(REPLAY_POLICY.offlineOnly, true);
        assert.equal(REPLAY_POLICY.allowExternalNetwork, false);
        assert.equal(REPLAY_POLICY.allowFormSubmission, false);
        assert.equal(REPLAY_POLICY.allowAuthentication, false);
        assert.equal(REPLAY_POLICY.targetKind, 'local-html-file-only');
        assert.equal(Object.isFrozen(REPLAY_POLICY), true);
    });
});
describe('isExternalUrl', () => {
    test('スキーム付きとプロトコル相対を外部URLと判定する', () => {
        for (const url of [
            'https://example.com/a.html', 'http://example.com/', '//example.com/a.html',
            'data:text/html,hi', 'javascript:alert(1)', 'ws://example.com/', 'ftp://example.com/x',
        ]) {
            assert.equal(isExternalUrl(url), true, url);
        }
    });
    test('ローカルパスと file: は外部URLではない', () => {
        for (const path of ['./a.html', '/tmp/a.html', 'a/b.htm', 'file:///tmp/a.html', 'C:\\work\\a.html']) {
            assert.equal(isExternalUrl(path), false, path);
        }
        assert.equal(isExternalUrl(undefined), false);
        assert.equal(isExternalUrl(42), false);
    });
});
describe('assertLocalHtmlTarget（ゲート）', () => {
    test('実在するローカルHTMLファイルを受理する', () => {
        const file = makeTmpHtml('ok.html');
        const result = assertLocalHtmlTarget(file);
        assert.equal(result.absolutePath, file);
    });
    test('.htm も受理する', () => {
        const file = makeTmpHtml('ok.htm');
        assert.equal(assertLocalHtmlTarget(file).absolutePath, file);
    });
    test('外部URLをすべて拒否する', () => {
        for (const url of [
            'https://example.com/page.html', 'http://example.com/page.HTML',
            '//example.com/page.html', 'data:text/html,<p>x</p>', 'javascript:alert(1)',
        ]) {
            assert.throws(() => assertLocalHtmlTarget(url, { mustExist: false }), isGateError('EXTERNAL_URL_FORBIDDEN'), url);
        }
    });
    test('HTML以外・空・非文字列を拒否する', () => {
        assert.throws(() => assertLocalHtmlTarget('notes.txt', { mustExist: false }), isGateError('NOT_HTML_FILE'));
        assert.throws(() => assertLocalHtmlTarget('no-extension', { mustExist: false }), isGateError('NOT_HTML_FILE'));
        assert.throws(() => assertLocalHtmlTarget('', { mustExist: false }), isGateError('TARGET_REQUIRED'));
        assert.throws(() => assertLocalHtmlTarget(null), isGateError('TARGET_REQUIRED'));
        assert.throws(() => assertLocalHtmlTarget(42), isGateError('TARGET_REQUIRED'));
    });
    test('不存在とディレクトリを拒否する', () => {
        const dir = makeTmpDir();
        assert.throws(() => assertLocalHtmlTarget(join(dir, 'missing.html')), isGateError('TARGET_NOT_FOUND'));
        const dirAsHtml = join(dir, 'folder.html');
        mkdirSync(dirAsHtml);
        assert.throws(() => assertLocalHtmlTarget(dirAsHtml), isGateError('TARGET_NOT_FILE'));
    });
    test('mustExist: false ではパスのみ検証する', () => {
        const result = assertLocalHtmlTarget('virtual/page.html', { mustExist: false });
        assert.match(result.absolutePath, /page\.html$/);
    });
});
describe('parseArgs（引数検証）', () => {
    test('位置引数・--file・--replay-json を解釈する', () => {
        assert.deepEqual(parseArgs(['page.html']), {
            target: 'page.html', replayJsonPath: null, checkOnly: false, help: false,
        });
        assert.deepEqual(parseArgs(['--file', 'page.html', '--replay-json=result.json', '--check']), {
            target: 'page.html', replayJsonPath: 'result.json', checkOnly: true, help: false,
        });
        assert.equal(parseArgs(['--help']).help, true);
    });
    test('--url や緩和フラグを拒否する（外部アクセス・送信・認証の禁止）', () => {
        for (const args of [
            ['--url', 'https://example.com/'], ['--url=https://example.com/'],
            ['--allow-network'], ['--online'], ['--submit-forms'], ['--auth'], ['--login'],
        ]) {
            assert.throws(() => parseArgs(args), isGateError('ARG_FORBIDDEN'), args.join(' '));
        }
    });
    test('外部URLの位置引数と未知フラグ・複数対象を拒否する', () => {
        assert.throws(() => parseArgs(['https://example.com/page.html']), isGateError('EXTERNAL_URL_FORBIDDEN'));
        assert.throws(() => parseArgs(['//example.com/page.html']), isGateError('EXTERNAL_URL_FORBIDDEN'));
        assert.throws(() => parseArgs(['--headed']), isGateError('ARG_UNSUPPORTED'));
        assert.throws(() => parseArgs(['a.html', 'b.html']), isGateError('ARG_CONFLICT'));
        assert.throws(() => parseArgs(['--file']), isGateError('ARG_VALUE_REQUIRED'));
    });
});
describe('validateReplayResult（収集項目の検証・整形）', () => {
    test('空オブジェクトを空のレポートに整形する', () => {
        const report = validateReplayResult({});
        assert.equal(report.schemaVersion, 1);
        assert.deepEqual(report.counts, { requests: 0, dynamicAssets: 0, cookies: 0, cspWarnings: 0 });
        assert.deepEqual(report.requests, []);
        assert.equal(report.policy.allowExternalNetwork, false);
    });
    test('収集項目を正規化する（既定値・未知フィールド除去・件数）', () => {
        const report = validateReplayResult(SAMPLE_REPLAY, { target: '/tmp/page.html' });
        assert.equal(report.target, '/tmp/page.html');
        assert.deepEqual(report.counts, { requests: 2, dynamicAssets: 1, cookies: 2, cspWarnings: 1 });
        assert.equal('unknownField' in report, false);
        assert.deepEqual(report.requests[0], {
            url: 'https://example.invalid/app.js', method: 'GET', resourceType: 'script', status: 200,
        });
        assert.deepEqual(report.requests[1], {
            url: 'https://example.invalid/api', method: 'GET', resourceType: null, status: null,
        });
        assert.deepEqual(report.cookies[1], {
            name: 'pref', value: '', domain: null, path: '/', httpOnly: false, secure: false, sameSite: null,
        });
        assert.equal(requireDefined(report.dynamicAssets[0], 'dynamic asset').kind, 'style');
        assert.equal(requireDefined(report.cspWarnings[0], 'csp warning').severity, 'warning');
    });
    test('不正なデータをすべて拒否する', () => {
        const invalid = isGateError('REPLAY_DATA_INVALID');
        assert.throws(() => validateReplayResult(null), invalid);
        assert.throws(() => validateReplayResult([]), invalid);
        assert.throws(() => validateReplayResult('x'), invalid);
        assert.throws(() => validateReplayResult({ requests: {} }), invalid);
        assert.throws(() => validateReplayResult({ requests: [{ method: 'GET' }] }), invalid);
        assert.throws(() => validateReplayResult({ requests: [{ url: 'u', status: 'ok' }] }), invalid);
        assert.throws(() => validateReplayResult({ dynamicAssets: [{ url: 'u', kind: 'video' }] }), invalid);
        assert.throws(() => validateReplayResult({ cookies: [{ value: 'v' }] }), invalid);
        assert.throws(() => validateReplayResult({ cookies: [{ name: 'n', httpOnly: 'yes' }] }), invalid);
        assert.throws(() => validateReplayResult({ cspWarnings: [{ directive: 'script-src' }] }), invalid);
        assert.throws(() => validateReplayResult({ cspWarnings: [{ directive: 'd', message: 'm', severity: 'fatal' }] }), invalid);
    });
});
describe('detectPlaywright（フェイク注入）', () => {
    test('未導入フェイクでは installed: false を返す', async () => {
        const result = await detectPlaywright(missingLoader);
        assert.equal(result.installed, false);
        assert.equal(result.specifier, null);
        assert.match(requireNonNull(result.error, 'detection error'), /Cannot find package/);
    });
    test('導入済みフェイクでは specifier と chromium 有無を返す', async () => {
        const result = await detectPlaywright(presentLoader);
        assert.deepEqual(result, { installed: true, specifier: 'playwright', hasChromium: true, error: null });
    });
    test('playwright が無く @playwright/test のみある環境も検出する', async () => {
        const result = await detectPlaywright(playwrightOnlyLoader);
        assert.equal(result.installed, true);
        assert.equal(result.specifier, '@playwright/test');
    });
});
describe('runReplay（フェイクで検証・実ブラウザ起動なし）', () => {
    test('replayData を渡すとブラウザなしで検証・整形して返す', async () => {
        const file = makeTmpHtml();
        const result = await runReplay({ target: file, replayData: SAMPLE_REPLAY });
        assert.equal(result.status, 'ok');
        assert.equal(result.collectedVia, 'replay-json');
        assert.equal(result.target, file);
        const report = requireNonNull(result.report, 'report');
        assert.deepEqual(report.counts, { requests: 2, dynamicAssets: 1, cookies: 2, cspWarnings: 1 });
        assert.equal(report.policy.allowFormSubmission, false);
    });
    test('replayFile のJSONを取り込む', async () => {
        const file = makeTmpHtml();
        const jsonFile = join(makeTmpDir(), 'replay.json');
        writeFileSync(jsonFile, JSON.stringify(SAMPLE_REPLAY));
        const result = await runReplay({ target: file, replayFile: jsonFile });
        assert.equal(result.status, 'ok');
        assert.equal(result.collectedVia, 'replay-file');
        assert.equal(requireDefined(result.report?.cookies[0], 'cookie').name, 'session');
    });
    test('壊れた replayFile は REPLAY_DATA_INVALID で拒否する', async () => {
        const file = makeTmpHtml();
        const jsonFile = join(makeTmpDir(), 'broken.json');
        writeFileSync(jsonFile, '{not json');
        await assert.rejects(runReplay({ target: file, replayFile: jsonFile }), isGateError('REPLAY_DATA_INVALID'));
    });
    test('未導入時は例外ではなく「未導入」として正常終了する', async () => {
        const file = makeTmpHtml();
        const result = await runReplay({ target: file, playwrightLoader: missingLoader });
        assert.equal(result.status, 'not-installed');
        assert.equal(result.installed, false);
        assert.equal(result.report, null);
        assert.match(requireNonNull(result.message, 'message'), /未導入/);
    });
    test('導入済み＋フェイクlauncherでは launcher 経由で収集する', async () => {
        const file = makeTmpHtml();
        let seenContext = null;
        const result = await runReplay({
            target: file,
            playwrightLoader: presentLoader,
            launcher: async (context) => {
                await Promise.resolve();
                seenContext = context;
                return SAMPLE_REPLAY;
            },
        });
        assert.equal(result.status, 'ok');
        assert.equal(result.collectedVia, 'launcher');
        assert.equal(result.installed, true);
        const seen = requireNonNull(seenContext, 'launcher context');
        assert.equal(seen.target, file);
        assert.equal(seen.policy.allowAuthentication, false);
        assert.equal(requireNonNull(result.report, 'report').counts.requests, 2);
    });
    test('導入済みでもデータ源が無ければ not-configured（正常終了）', async () => {
        const file = makeTmpHtml();
        const result = await runReplay({ target: file, playwrightLoader: presentLoader });
        assert.equal(result.status, 'not-configured');
        assert.equal(result.installed, true);
        assert.equal(result.report, null);
    });
    test('外部URL対象では launcher を呼ばずに拒否する', async () => {
        let launcherCalled = false;
        await assert.rejects(runReplay({
            target: 'https://example.com/page.html',
            playwrightLoader: presentLoader,
            launcher: async () => {
                await Promise.resolve();
                launcherCalled = true;
                return SAMPLE_REPLAY;
            },
        }), isGateError('EXTERNAL_URL_FORBIDDEN'));
        assert.equal(launcherCalled, false);
    });
    test('ポリシー緩和オプションは拒否する', async () => {
        const file = makeTmpHtml();
        const policyKeys = [
            'allowNetwork', 'allowForms', 'allowAuth',
        ];
        for (const key of policyKeys) {
            const options = { target: file, replayData: SAMPLE_REPLAY };
            options[key] = true;
            await assert.rejects(runReplay(options), isGateError('POLICY_FORBIDDEN'), key);
        }
    });
    test('不正な replayData は拒否する', async () => {
        const file = makeTmpHtml();
        await assert.rejects(runReplay({ target: file, replayData: { cookies: [{ httpOnly: true }] } }), isGateError('REPLAY_DATA_INVALID'));
    });
});
describe('CLI（main / 実プロセス）', () => {
    test('main: --help は exit 0 で説明を出す', async () => {
        let out = '';
        const code = await main(['--help'], {
            stdout: (s) => { out += s; },
            stderr: () => { },
        });
        assert.equal(code, 0);
        assert.match(out, /外部URL/);
        assert.match(out, /フォーム送信・認証操作は行いません/);
    });
    test('main: ゲート違反は exit 2', async () => {
        let err = '';
        const code = await main(['https://example.com/page.html'], {
            stdout: () => { },
            stderr: (s) => { err += s; },
        });
        assert.equal(code, 2);
        assert.match(err, /EXTERNAL_URL_FORBIDDEN/);
    });
    test('実プロセス: --help は exit 0', () => {
        const res = spawnSync(process.execPath, [RUNNER_PATH, '--help'], { encoding: 'utf8' });
        assert.equal(res.status, 0);
        assert.match(res.stdout, /--replay-json/);
    });
    test('実プロセス: 外部URL対象は exit 2 で拒否する', () => {
        const res = spawnSync(process.execPath, [RUNNER_PATH, 'https://example.com/page.html'], { encoding: 'utf8' });
        assert.equal(res.status, 2);
        assert.match(res.stderr, /EXTERNAL_URL_FORBIDDEN/);
    });
    test('実プロセス: ローカルHTML＋再生JSONで exit 0 のレポートを出す', () => {
        const file = makeTmpHtml();
        const jsonFile = join(makeTmpDir(), 'replay.json');
        writeFileSync(jsonFile, JSON.stringify(SAMPLE_REPLAY));
        const res = spawnSync(process.execPath, [RUNNER_PATH, file, '--replay-json', jsonFile], { encoding: 'utf8' });
        assert.equal(res.status, 0, res.stderr);
        const parsed = parseJsonRecord(res.stdout);
        assert.equal(parsed['status'], 'ok');
        assert.equal(recordField(recordField(parsed, 'report'), 'counts')['cspWarnings'], 1);
    });
    test('実プロセス: --check は導入有無をJSONで返す（ブラウザ起動なし）', () => {
        const file = makeTmpHtml();
        const res = spawnSync(process.execPath, [RUNNER_PATH, file, '--check'], { encoding: 'utf8' });
        assert.equal(res.status, 0, res.stderr);
        const parsed = parseJsonRecord(res.stdout);
        assert.equal(typeof parsed['installed'], 'boolean');
        assert.ok(['present', 'not-installed'].includes(stringField(parsed, 'status')));
        assert.equal(parsed['target'], file);
        assert.equal(recordField(parsed, 'policy')['allowExternalNetwork'], false);
    });
});
