#!/usr/bin/env node
/**
 * playwright-replay-runner.mjs — 隔離オフライン再生（保存済みHTML）の実行ゲートと結果収集の枠組み
 *
 * 前提:
 * - 対象はローカル検証用HTMLファイルのみ。外部URLへのアクセスは行わない。
 * - フォーム送信・認証操作は行わない（設計として固定）。
 * - 実ブラウザでの収集は再生器（別工程）が担い、本モジュールはその出力JSONの
 *   検証・整形のみを行う。Playwright 未導入環境ではブラウザを起動せず、
 *   「未導入」として正常終了（status: 'not-installed'）する。
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import { extname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
/** 受け付けるローカルHTML拡張子。 */
export const SUPPORTED_EXTENSIONS = Object.freeze(['.html', '.htm']);
export const REPLAY_POLICY = Object.freeze({
    offlineOnly: true,
    allowExternalNetwork: false,
    allowFormSubmission: false,
    allowAuthentication: false,
    targetKind: 'local-html-file-only',
});
/** ゲート違反エラー。`code` で理由を区別する。 */
export class GateError extends Error {
    code;
    constructor(code, message) {
        super(message);
        this.name = 'GateError';
        this.code = code;
    }
}
/**
 * 文字列が外部URL（http/https等のスキーム付き、またはプロトコル相対URL）か判定する。
 * `file:` スキームと Windows ドライブレターはローカルパスとして扱う。
 */
export function isExternalUrl(value) {
    if (typeof value !== 'string')
        return false;
    const text = value.trim();
    if (text.startsWith('//'))
        return true;
    if (/^[A-Za-z]:[\\/]/.test(text))
        return false; // Windows: C:\...
    const schemeMatch = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(text);
    if (schemeMatch !== null) {
        const scheme = schemeMatch[1];
        if (scheme !== undefined) {
            return scheme.toLowerCase() !== 'file';
        }
    }
    return false;
}
/**
 * 対象HTMLのゲート検証。ローカルの .html / .htm ファイルのみ許可し、
 * 外部URL・非HTML・不存在・ディレクトリを拒否する。
 *
 * @throws {GateError}
 */
export function assertLocalHtmlTarget(input, options = {}) {
    const mustExist = options.mustExist ?? true;
    if (typeof input !== 'string' || input.trim() === '') {
        throw new GateError('TARGET_REQUIRED', '対象HTMLファイルを指定してください。');
    }
    const text = input.trim();
    let localPath = text;
    if (isExternalUrl(text)) {
        throw new GateError('EXTERNAL_URL_FORBIDDEN', `外部URLへのアクセスは禁止です（ローカルHTMLファイルのみ）: ${text}`);
    }
    if (/^file:/i.test(text)) {
        try {
            localPath = fileURLToPath(new URL(text));
        }
        catch {
            throw new GateError('TARGET_INVALID', `file: URLとして解釈できません: ${text}`);
        }
    }
    const extension = extname(localPath).toLowerCase();
    if (!SUPPORTED_EXTENSIONS.includes(extension)) {
        throw new GateError('NOT_HTML_FILE', `対象は .html / .htm ファイルのみです: ${text}`);
    }
    const absolutePath = resolve(localPath);
    if (mustExist) {
        if (!existsSync(absolutePath)) {
            throw new GateError('TARGET_NOT_FOUND', `対象HTMLファイルが存在しません: ${absolutePath}`);
        }
        if (!statSync(absolutePath).isFile()) {
            throw new GateError('TARGET_NOT_FILE', `対象はファイルではありません: ${absolutePath}`);
        }
    }
    return { path: localPath, absolutePath };
}
/**
 * CLI引数を検証して実行条件に変換する。
 * 外部URL・--url・ネットワーク／フォーム／認証の緩和フラグはすべて拒否する。
 *
 * @throws {GateError}
 */
export function parseArgs(argv) {
    const args = Array.isArray(argv) ? argv : [];
    let target = null;
    let replayJsonPath = null;
    let checkOnly = false;
    let help = false;
    const forbiddenFlags = new Set([
        '--url', '--allow-network', '--online', '--submit-forms', '--auth', '--login',
    ]);
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (arg === undefined)
            continue;
        if (arg === '--help' || arg === '-h') {
            help = true;
        }
        else if (arg === '--check') {
            checkOnly = true;
        }
        else if (arg === '--offline') {
            // 既定でオフラインのため受理するだけ（緩和にはならない）。
        }
        else if (arg === '--file' || arg === '--replay-json') {
            const value = args[i + 1];
            if (value === undefined || value.startsWith('-')) {
                throw new GateError('ARG_VALUE_REQUIRED', `${arg} の値が必要です。`);
            }
            i += 1;
            if (arg === '--file') {
                if (target !== null && target !== value) {
                    throw new GateError('ARG_CONFLICT', '対象が複数指定されています。');
                }
                target = value;
            }
            else {
                replayJsonPath = value;
            }
        }
        else if (arg.startsWith('--file=')) {
            const value = arg.slice('--file='.length);
            if (value === '')
                throw new GateError('ARG_VALUE_REQUIRED', '--file の値が必要です。');
            if (target !== null && target !== value) {
                throw new GateError('ARG_CONFLICT', '対象が複数指定されています。');
            }
            target = value;
        }
        else if (arg.startsWith('--replay-json=')) {
            const value = arg.slice('--replay-json='.length);
            if (value === '')
                throw new GateError('ARG_VALUE_REQUIRED', '--replay-json の値が必要です。');
            replayJsonPath = value;
        }
        else if (forbiddenFlags.has(arg) || [...forbiddenFlags].some((f) => arg.startsWith(`${f}=`))) {
            throw new GateError('ARG_FORBIDDEN', `このフラグは使用できません（外部アクセス・送信・認証は禁止）: ${arg}`);
        }
        else if (arg.startsWith('-')) {
            throw new GateError('ARG_UNSUPPORTED', `未知の引数です: ${arg}`);
        }
        else if (isExternalUrl(arg)) {
            throw new GateError('EXTERNAL_URL_FORBIDDEN', `外部URLへのアクセスは禁止です（ローカルHTMLファイルのみ）: ${arg}`);
        }
        else if (target !== null) {
            throw new GateError('ARG_CONFLICT', '対象は1ファイルだけ指定できます。');
        }
        else {
            target = arg;
        }
    }
    return { target, replayJsonPath, checkOnly, help };
}
/* ------------------------------------------------------------------ */
/* 再生器出力JSONの検証・整形（本モジュールが担うのはここまで）        */
/* ------------------------------------------------------------------ */
function failField(field, message) {
    throw new GateError('REPLAY_DATA_INVALID', `${field}: ${message}`);
}
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function requireObject(value, field) {
    if (!isRecord(value))
        failField(field, 'オブジェクトが必要です。');
    return value;
}
function requireArray(value, field) {
    if (value === undefined)
        return [];
    if (!Array.isArray(value))
        failField(field, '配列が必要です。');
    return value;
}
function requireNonEmptyString(value, field) {
    if (typeof value !== 'string' || value.trim() === '') {
        failField(field, '空でない文字列が必要です。');
    }
    return value.trim();
}
function optionalString(value, field) {
    if (value === undefined || value === null)
        return null;
    if (typeof value !== 'string')
        failField(field, '文字列が必要です。');
    return value;
}
function optionalBoolean(value, field, fallback) {
    if (value === undefined)
        return fallback;
    if (typeof value !== 'boolean')
        failField(field, '真偽値が必要です。');
    return value;
}
function normalizeRequests(raw) {
    return requireArray(raw, 'requests').map((entry, index) => {
        const field = `requests[${String(index)}]`;
        const item = requireObject(entry, field);
        const method = optionalString(item['method'], `${field}.method`);
        let status = null;
        const rawStatus = item['status'];
        if (rawStatus !== undefined && rawStatus !== null) {
            if (typeof rawStatus !== 'number' || !Number.isFinite(rawStatus)) {
                failField(`${field}.status`, '数値が必要です。');
            }
            status = rawStatus;
        }
        return {
            url: requireNonEmptyString(item['url'], `${field}.url`),
            method: method === null ? 'GET' : method.toUpperCase(),
            resourceType: optionalString(item['resourceType'], `${field}.resourceType`),
            status,
        };
    });
}
const DYNAMIC_KIND_VALUES = [
    'script', 'style', 'image', 'font', 'fetch', 'other',
];
const DYNAMIC_KINDS = new Set(DYNAMIC_KIND_VALUES);
function isDynamicAssetKind(value) {
    return DYNAMIC_KINDS.has(value);
}
function normalizeDynamicAssets(raw) {
    return requireArray(raw, 'dynamicAssets').map((entry, index) => {
        const field = `dynamicAssets[${String(index)}]`;
        const item = requireObject(entry, field);
        const kind = optionalString(item['kind'], `${field}.kind`) ?? 'other';
        if (!isDynamicAssetKind(kind))
            failField(`${field}.kind`, `未対応の種別です: ${kind}`);
        return {
            url: requireNonEmptyString(item['url'], `${field}.url`),
            kind,
            initiator: optionalString(item['initiator'], `${field}.initiator`),
        };
    });
}
function normalizeCookies(raw) {
    return requireArray(raw, 'cookies').map((entry, index) => {
        const field = `cookies[${String(index)}]`;
        const item = requireObject(entry, field);
        const value = optionalString(item['value'], `${field}.value`) ?? '';
        const path = optionalString(item['path'], `${field}.path`) ?? '/';
        return {
            name: requireNonEmptyString(item['name'], `${field}.name`),
            value,
            domain: optionalString(item['domain'], `${field}.domain`),
            path,
            httpOnly: optionalBoolean(item['httpOnly'], `${field}.httpOnly`, false),
            secure: optionalBoolean(item['secure'], `${field}.secure`, false),
            sameSite: optionalString(item['sameSite'], `${field}.sameSite`),
        };
    });
}
const CSP_SEVERITY_VALUES = ['info', 'warning', 'error'];
const CSP_SEVERITIES = new Set(CSP_SEVERITY_VALUES);
function isCspSeverity(value) {
    return CSP_SEVERITIES.has(value);
}
function normalizeCspWarnings(raw) {
    return requireArray(raw, 'cspWarnings').map((entry, index) => {
        const field = `cspWarnings[${String(index)}]`;
        const item = requireObject(entry, field);
        const severity = optionalString(item['severity'], `${field}.severity`) ?? 'warning';
        if (!isCspSeverity(severity)) {
            failField(`${field}.severity`, `未対応の重要度です: ${severity}`);
        }
        return {
            directive: requireNonEmptyString(item['directive'], `${field}.directive`),
            blockedUri: optionalString(item['blockedUri'], `${field}.blockedUri`),
            message: requireNonEmptyString(item['message'], `${field}.message`),
            severity,
        };
    });
}
/**
 * 再生器の出力JSONを検証して NormalizedReport に整形する。
 * 未知フィールドは捨て、既定値で正規化し、件数を付ける。
 *
 * @throws {GateError} code 'REPLAY_DATA_INVALID'
 */
export function validateReplayResult(raw, options = {}) {
    const record = requireObject(raw, 'replayResult');
    const requests = normalizeRequests(record['requests']);
    const dynamicAssets = normalizeDynamicAssets(record['dynamicAssets']);
    const cookies = normalizeCookies(record['cookies']);
    const cspWarnings = normalizeCspWarnings(record['cspWarnings']);
    return {
        schemaVersion: 1,
        target: options.target ?? null,
        policy: { ...REPLAY_POLICY },
        counts: {
            requests: requests.length,
            dynamicAssets: dynamicAssets.length,
            cookies: cookies.length,
            cspWarnings: cspWarnings.length,
        },
        requests,
        dynamicAssets,
        cookies,
        cspWarnings,
    };
}
/**
 * Playwright の導入有無を検出する。静的 import は行わず、検出時の動的 import のみ。
 * loader を注入すればテストでフェイクに差し替えできる（実ブラウザは起動しない）。
 */
export async function detectPlaywright(loader) {
    const load = loader ?? (async (specifier) => {
        const mod = await import(specifier);
        return mod;
    });
    let lastError = null;
    for (const specifier of ['playwright', '@playwright/test']) {
        try {
            const mod = await load(specifier);
            const hasChromium = typeof mod === 'object' && mod !== null && 'chromium' in mod;
            return { installed: true, specifier, hasChromium, error: null };
        }
        catch (error) {
            lastError = error;
        }
    }
    return {
        installed: false,
        specifier: null,
        hasChromium: false,
        error: lastError instanceof Error ? lastError.message : String(lastError),
    };
}
/**
 * ゲートを通したうえで、収集データを検証・整形して返す実行の枠組み。
 *
 * データの入り方（優先順）:
 * 1. options.replayData   — 再生器出力オブジェクトを直接渡す
 * 2. options.replayFile   — 再生器出力JSONファイルを読む
 * 3. options.launcher     — 注入された起動器（テストのフェイク等）が返す出力
 * ブラウザの実起動は本モジュールでは行わない。3以外でデータが得られない場合、
 * Playwright 未導入なら 'not-installed'、導入済みなら 'not-configured' を
 * 正常終了として返す（例外にしない）。
 *
 * @throws {GateError} ゲート違反・データ不正
 */
export async function runReplay(options = {}) {
    if (options.allowNetwork === true || options.allowForms === true || options.allowAuth === true) {
        throw new GateError('POLICY_FORBIDDEN', 'ポリシー固定: 外部ネットワーク・フォーム送信・認証は許可できません。');
    }
    const gated = assertLocalHtmlTarget(options.target ?? options.file, {
        mustExist: options.mustExist ?? true,
    });
    const target = gated.absolutePath;
    if (options.replayData !== undefined) {
        return {
            status: 'ok', installed: null, collectedVia: 'replay-json',
            target, specifier: null, message: null,
            report: validateReplayResult(options.replayData, { target }),
        };
    }
    const replayFile = options.replayFile;
    if (replayFile !== undefined) {
        let parsed;
        try {
            parsed = JSON.parse(readFileSync(replayFile, 'utf8'));
        }
        catch (error) {
            throw new GateError('REPLAY_DATA_INVALID', `再生器出力JSONを読めません: ${replayFile} (${error instanceof Error ? error.message : String(error)})`);
        }
        return {
            status: 'ok', installed: null, collectedVia: 'replay-file',
            target, specifier: null, message: null,
            report: validateReplayResult(parsed, { target }),
        };
    }
    const detection = await detectPlaywright(options.playwrightLoader);
    if (!detection.installed) {
        return {
            status: 'not-installed', installed: false, collectedVia: null,
            target, specifier: null,
            message: 'Playwright 未導入のため、ブラウザ再生は実行しませんでした。再生器の出力JSONを --replay-json で渡すか、Playwright を導入してください。',
            report: null,
        };
    }
    const launcher = options.launcher;
    if (typeof launcher === 'function') {
        const data = await launcher({
            target, absolutePath: target, policy: { ...REPLAY_POLICY },
        });
        return {
            status: 'ok', installed: true, collectedVia: 'launcher',
            target, specifier: detection.specifier, message: null,
            report: validateReplayResult(data, { target }),
        };
    }
    return {
        status: 'not-configured', installed: true, collectedVia: null,
        target, specifier: detection.specifier,
        message: 'Playwright は導入済みですが再生データがありません。--replay-json か launcher を指定してください。',
        report: null,
    };
}
/* ------------------------------------------------------------------ */
/* CLI                                                                 */
/* ------------------------------------------------------------------ */
const USAGE = [
    '使い方: node playwright-replay-runner.mjs <local.html> [--replay-json <result.json>] [--check]',
    '',
    '隔離オフライン再生の枠組みのみ実装します。実ブラウザは起動しません。',
    '- 対象はローカルHTMLファイルのみ。外部URLは拒否します。',
    '- フォーム送信・認証操作は行いません（ポリシー固定）。',
    '- Playwright 未導入の場合は「未導入」として正常終了します。',
    '',
    '  --file <local.html>             対象HTML（位置引数の代替）',
    '  --replay-json <result.json>     再生器の出力JSONを取り込む',
    '  --check                         ゲート検証と導入有無の確認だけ行う',
    '  --offline                       既定動作の明示（常にオフライン）',
    '  --help                          この説明を表示',
].join('\n');
/**
 * CLI入口。ゲート違反は exit 2、未導入・未設定は exit 0（正常終了）。
 */
export async function main(argv, io = {}) {
    const stdout = io.stdout ?? ((s) => process.stdout.write(s));
    const stderr = io.stderr ?? ((s) => process.stderr.write(s));
    try {
        const args = parseArgs(argv);
        if (args.help) {
            stdout(`${USAGE}\n`);
            return 0;
        }
        if (args.checkOnly) {
            const gated = args.target === null
                ? null
                : assertLocalHtmlTarget(args.target);
            const detection = await detectPlaywright();
            stdout(`${JSON.stringify({
                status: detection.installed ? 'present' : 'not-installed',
                installed: detection.installed,
                specifier: detection.specifier,
                target: gated?.absolutePath ?? null,
                policy: { ...REPLAY_POLICY },
            }, null, 2)}\n`);
            return 0;
        }
        const result = await runReplay({
            target: args.target,
            replayFile: args.replayJsonPath ?? undefined,
        });
        stdout(`${JSON.stringify(result, null, 2)}\n`);
        return 0;
    }
    catch (error) {
        if (error instanceof GateError) {
            stderr(`error: [${error.code}] ${error.message}\n`);
            return 2;
        }
        stderr(`error: ${error instanceof Error ? error.message : String(error)}\n`);
        return 1;
    }
}
const isEntryPoint = (() => {
    try {
        const entryArg = process.argv[1];
        return entryArg !== undefined
            && resolve(entryArg) === fileURLToPath(import.meta.url);
    }
    catch {
        return false;
    }
})();
if (isEntryPoint) {
    process.exitCode = await main(process.argv.slice(2));
}
