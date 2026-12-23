#!/usr/bin/env node
// Lab 統括CLI: 既存の条件付きランナーを import して直列に実行し、結果を集約する。
//
// 責務:
// - 対象ホストの許可リスト共通検証（fail-closed）。共通検証は追加の防御であり、
//   allowedHosts は各ランナーへそのまま渡し、各ランナー自身のゲートを必ず再適用させる
//   （統括側がゲートを迂回・弱体化することはない。ランナーが拒否すれば拒否として集約する）。
// - 直列実行: ツールは同時1件だけ実行する（runLab 同士が同時実行されてもキューで直列化）。
// - 全体タイムアウト: options.timeoutMs（既定 DEFAULT_OVERALL_TIMEOUT_MS）を過ぎたら
//   実行中ツールは timeout、未開始ツールは skipped として集約する。
// - 外部中断: options.signal（AbortSignal・任意。deps.signal でも可）を各ツールへ
//   そのまま渡し（ctx.signal）、実行中は競合させて aborted として集約する。
//   投入時から中断されていればツールは起動せず、全ツール aborted になる。
// - 集約: ツール別に 成功(ok) / 未導入(not-installed) / 拒否(rejected) / 失敗(failed) /
//   タイムアウト(timeout) / 未実行(skipped) を区別する。未導入は全体を失敗扱いにしない。
// - 要約JSON: 全体ステータス・ツール別結果・件数を含むサマリを返す／標準出力する。
//
// 各ランナーの実関数は import して呼ぶだけで、スキャンやゲートの再実装はしない。
// 実行関数は deps.runners / 各ツールの exec 系オプションで注入可能にし、
// テストではフェイクで検証する（実スキャンは行わない）。
import { writeFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { isValidHost as isValidBareHost, normalizeHost, runTestssl, } from './testssl-runner.mjs';
import { MAX_TIMEOUT_MS as TRIVY_MAX_TIMEOUT_MS, TrivyGateError, runTrivyScan, } from './trivy-runner.mjs';
import { runNuclei } from './nuclei-runner.mjs';
import { MAX_TIMEOUT_MS as WAPITI_MAX_TIMEOUT_MS, WapitiRunnerError, runWapiti, validateModules, } from './wapiti-runner.mjs';
import { ZapRunnerError, checkZapAvailability, ingestZapReportFile, launchZapBaseline, } from './zap-runner.mjs';
import { GateError, runReplay, } from './playwright-replay-runner.mjs';
import { runSemgrep } from './semgrep-runner.mjs';
import { attachFindings } from './lab-normalize-bridge.mjs';
import { combineSignals, isAbortError } from '../../src/web-abort.mjs';
import { ConsentWatchError, createConsentWatch, createRecordConsentCheck } from './consent-watch.mjs';
function isRecordValue(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function isUnknownArray(value) {
    return Array.isArray(value);
}
function isErrorProps(value) {
    return (typeof value === 'object' && value !== null) || typeof value === 'function';
}
function unknownProp(value, key) {
    return isErrorProps(value) ? value[key] : undefined;
}
function thrownMessage(err) {
    const message = unknownProp(err, 'message');
    return typeof message === 'string' ? message : String(message ?? err);
}
function isLabToolOptions(value) {
    return isRecordValue(value);
}
function isToolName(value) {
    return SUPPORTED_TOOLS.some((tool) => tool === value);
}
function codedRangeError(message, code) {
    return Object.assign(new RangeError(message), { code });
}
export const DEFAULT_OVERALL_TIMEOUT_MS = 1_800_000;
/** 実行順（正準順）。tools 指定の順序によらずこの順で直列実行する。 */
export const SUPPORTED_TOOLS = Object.freeze([
    'testssl', 'trivy', 'nuclei', 'wapiti', 'zap', 'playwright', 'semgrep',
]);
const HOST_REQUIRED_TOOLS = new Set(['testssl', 'nuclei', 'wapiti']);
const MAX_REASON_LENGTH = 500;
function assertSignalLike(signal) {
    if (signal == null)
        return;
    if (typeof signal !== 'object' || !('aborted' in signal) || typeof signal.aborted !== 'boolean'
        || !('addEventListener' in signal) || typeof signal.addEventListener !== 'function'
        || !('removeEventListener' in signal) || typeof signal.removeEventListener !== 'function') {
        throw new TypeError('signal は AbortSignal を指定してください');
    }
}
function abortReasonText(signal) {
    const reason = isErrorProps(signal) ? signal.reason : undefined;
    return truncateReason(reason instanceof Error ? reason.message : 'aborted') ?? 'aborted';
}
function stringifyReasonValue(value) {
    if (typeof value === 'string')
        return value;
    if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint' || typeof value === 'symbol') {
        return String(value);
    }
    if (value instanceof Error)
        return `${value.name}: ${value.message}`;
    return null;
}
function truncateReason(value) {
    const text = value === null || value === undefined ? null : stringifyReasonValue(value);
    if (text === null || text === '')
        return null;
    return text.length > MAX_REASON_LENGTH ? `${text.slice(0, MAX_REASON_LENGTH)}…` : text;
}
/** URL・host:port・[IPv6]:port から裸ホストを取り出す（共通検証用）。 */
export function extractHost(value) {
    if (typeof value !== 'string')
        return null;
    const s = value.trim();
    if (!s)
        return null;
    if (isIP(s) !== 0)
        return s.toLowerCase();
    if (s.startsWith('[')) {
        const end = s.indexOf(']');
        if (end > 1)
            return normalizeHost(s.slice(1, end)) || null;
    }
    try {
        const url = /^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? new URL(s) : new URL(`http://${s}`);
        const host = normalizeHost(url.hostname);
        return host === '' ? null : host;
    }
    catch {
        return null;
    }
}
/** 許可リスト文字列を、共通検証用の小文字ホスト一覧（*.suffix 保持）に正規化する。 */
export function normalizeCommonAllowlist(allowedHosts) {
    const rawList = isUnknownArray(allowedHosts)
        ? allowedHosts
        : (typeof allowedHosts === 'string' ? allowedHosts.split(',') : []);
    const out = [];
    for (const raw of rawList) {
        if (typeof raw !== 'string')
            continue;
        const entry = raw.trim().toLowerCase();
        if (!entry)
            continue;
        if (entry.startsWith('*.')) {
            const suffix = extractHost(entry.slice(2));
            if (suffix !== null)
                out.push(`*.${suffix}`);
            continue;
        }
        const host = extractHost(entry);
        if (host !== null)
            out.push(host);
    }
    return [...new Set(out)];
}
/**
 * 共通ホスト検証（純粋）。完全一致に加え、共通検証だけは `*.suffix` の
 * サブドメイン一致を許可する。ただし allowedHosts は各ランナーへそのまま渡すため、
 * ワイルドカードを共通検証で通しても、exact一致のみのランナー（testssl 等）は
 * 自分のゲートで拒否でき、その拒否がそのまま集約される（ゲート透過）。
 */
export function evaluateCommonGate(host, allowedHosts) {
    if (host === null || host === undefined || host === '')
        return { allowed: false, reason: 'missing target host' };
    if (!isValidBareHost(host))
        return { allowed: false, reason: `invalid host: ${JSON.stringify(host)}` };
    const hostText = typeof host === 'string' ? host : '';
    const entries = normalizeCommonAllowlist(allowedHosts);
    if (entries.length === 0)
        return { allowed: false, reason: 'allow-list is empty; refusing to run' };
    if (entries.includes(hostText))
        return { allowed: true, reason: 'host is allow-listed' };
    const wildcardHit = entries.some((e) => e.startsWith('*.') && hostText !== e.slice(2) && hostText.endsWith(`.${e.slice(2)}`));
    if (wildcardHit)
        return { allowed: true, reason: 'host matches allow-list wildcard (runners still re-check)' };
    return { allowed: false, reason: `host not in allow-list: ${hostText}` };
}
// ---------------------------------------------------------------------------
// ランナー結果の集約分類（成功 / 未導入 / 拒否 / 失敗 / タイムアウト / 未実行）
// ---------------------------------------------------------------------------
const OK_RAW = {
    testssl: new Set(['ok']),
    trivy: new Set(['scanned']),
    nuclei: new Set(['ok']),
    wapiti: new Set(['ok', 'dry-run']),
    zap: new Set(['ok']),
    playwright: new Set(['ok']),
    semgrep: new Set(['ok']),
};
const REJECTED_RAW = {
    testssl: new Set(['rejected']),
    trivy: new Set(),
    nuclei: new Set(['denied', 'invalid']),
    wapiti: new Set(),
    zap: new Set(),
    playwright: new Set(),
    semgrep: new Set(['rejected']),
};
const SKIPPED_RAW = {
    zap: new Set(['available']),
    playwright: new Set(['not-configured']),
};
function rawReason(raw) {
    return truncateReason(raw['reason'] ?? raw['message'] ?? raw['error'] ?? null);
}
/** ランナーの生結果を集約ステータスへ分類する（純粋）。 */
export function classifyRunnerResult(tool, raw) {
    if (!isRecordValue(raw)) {
        return { status: 'failed', rawStatus: null, reason: 'runner returned no result object' };
    }
    const rawStatus = typeof raw['status'] === 'string' ? raw['status'] : null;
    const reason = rawReason(raw);
    if (rawStatus === null)
        return { status: 'failed', rawStatus, reason: reason ?? 'runner result has no status' };
    if (rawStatus === 'aborted' || raw['aborted'] === true)
        return { status: 'aborted', rawStatus, reason: reason ?? 'aborted' };
    if (tool === 'testssl' && rawStatus === 'failed' && /timed out/i.test(truncateReason(raw['reason']) ?? '')) {
        return { status: 'timeout', rawStatus, reason };
    }
    if (tool === 'trivy' && rawStatus === 'db-not-fresh') {
        return { status: 'failed', rawStatus, reason };
    }
    const okSet = OK_RAW[tool];
    if ((okSet !== undefined && okSet.has(rawStatus)) || rawStatus === 'ok' || rawStatus === 'scanned') {
        return { status: 'ok', rawStatus, reason };
    }
    if (rawStatus === 'not-installed')
        return { status: 'not-installed', rawStatus, reason };
    const rejectedSet = REJECTED_RAW[tool];
    if ((rejectedSet !== undefined && rejectedSet.has(rawStatus)) || rawStatus === 'rejected' || rawStatus === 'denied') {
        return { status: 'rejected', rawStatus, reason };
    }
    const skippedSet = SKIPPED_RAW[tool];
    if (skippedSet !== undefined && skippedSet.has(rawStatus))
        return { status: 'skipped', rawStatus, reason };
    if (rawStatus === 'timeout')
        return { status: 'timeout', rawStatus, reason };
    return { status: 'failed', rawStatus, reason };
}
/** ランナーが投げたゲートエラー等を集約ステータスへ分類する（純粋）。 */
export function classifyRunnerError(tool, err) {
    const codeValue = unknownProp(err, 'code');
    const code = typeof codeValue === 'string' ? codeValue : null;
    const messageValue = unknownProp(err, 'message');
    const reason = truncateReason(messageValue ?? err);
    if (code === 'aborted' || isAbortError(err)) {
        return { status: 'aborted', rawStatus: null, reason };
    }
    if (tool === 'zap' && code === 'zap_not_found') {
        return { status: 'not-installed', rawStatus: null, reason };
    }
    if (err instanceof TrivyGateError
        || err instanceof WapitiRunnerError
        || err instanceof GateError
        || unknownProp(err, 'name') === 'TrivyGateError'
        || unknownProp(err, 'name') === 'WapitiRunnerError'
        || unknownProp(err, 'name') === 'GateError') {
        return { status: 'rejected', rawStatus: null, reason };
    }
    if (err instanceof ConsentWatchError || unknownProp(err, 'name') === 'ConsentWatchError') {
        return { status: 'rejected', rawStatus: null, reason };
    }
    if (err instanceof ZapRunnerError || unknownProp(err, 'name') === 'ZapRunnerError') {
        const isGate = unknownProp(err, 'exitCode') === 2 || (code !== null && ['launch_disabled', 'allowlist_empty', 'host_not_allowed'].includes(code));
        return { status: isGate ? 'rejected' : 'failed', rawStatus: null, reason };
    }
    if (code !== null && code.startsWith('INVALID_')) {
        return { status: 'rejected', rawStatus: null, reason };
    }
    return { status: 'failed', rawStatus: null, reason };
}
// ---------------------------------------------------------------------------
// 既定アダプタ: 実ランナー関数を呼ぶだけの薄いマッピング（再実装しない）
// ctx: { tool, host, targetUrl, allowedHosts, toolOptions, timeoutMs, options, signal }
// ---------------------------------------------------------------------------
function toolOptionsFromCtx(ctx) {
    const value = ctx.toolOptions;
    return isLabToolOptions(value) ? value : {};
}
export function createDefaultRunners() {
    return {
        testssl: async (ctx) => {
            const o = toolOptionsFromCtx(ctx);
            const timeoutMs = ctx.timeoutMs ?? o.timeoutMs;
            const result = await runTestssl({
                host: ctx.host,
                ...(o.port !== undefined ? { port: o.port } : {}),
                allowedHosts: ctx.allowedHosts,
                ...(o.binaryPath !== undefined ? { binaryPath: o.binaryPath } : {}),
                ...(o.jsonOut !== undefined ? { jsonOut: o.jsonOut } : {}),
                ...(timeoutMs !== undefined ? { timeoutMs } : {}),
                ...(o.maxBufferBytes !== undefined ? { maxBufferBytes: o.maxBufferBytes } : {}),
                ...(o.execImpl !== undefined ? { execImpl: o.execImpl } : {}),
                ...(o.locateImpl !== undefined ? { locateImpl: o.locateImpl } : {}),
                signal: ctx.signal ?? null,
            });
            return attachFindings('testssl', result, { mode: o.mode, version: o.version, target: ctx.host ?? '' });
        },
        trivy: async (ctx) => {
            const o = toolOptionsFromCtx(ctx);
            const execImpl = o.execFileImpl;
            const timeoutMs = ctx.timeoutMs ?? o.timeoutMs;
            const result = await runTrivyScan({
                targetPath: o.targetPath,
                ...(o.allowedRoot !== undefined ? { allowedRoot: o.allowedRoot } : {}),
                ...(o.cacheDir !== undefined ? { cacheDir: o.cacheDir } : {}),
                ...(o.outputPath !== undefined ? { outputPath: o.outputPath } : {}),
                ...(timeoutMs !== undefined ? { timeoutMs } : {}),
                severity: o.severity,
                ...(o.ignoreUnfixed !== undefined ? { ignoreUnfixed: o.ignoreUnfixed } : {}),
                ...(o.maxDbAgeMs !== undefined ? { maxDbAgeMs: o.maxDbAgeMs } : {}),
                ...(o.requireFreshDb !== undefined ? { requireFreshDb: o.requireFreshDb } : {}),
                ...(o.binary !== undefined ? { binary: o.binary } : {}),
                execFileImpl: execImpl === undefined ? undefined : async (file, args, options) => {
                    const raw = await execImpl(file, args, {
                        ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
                        ...(options.signal !== undefined ? { signal: options.signal } : {}),
                    });
                    if (raw === undefined || raw === null)
                        return undefined;
                    if (!isRecordValue(raw))
                        return { stdout: '', stderr: '' };
                    return {
                        stdout: typeof raw['stdout'] === 'string' ? raw['stdout'] : '',
                        stderr: typeof raw['stderr'] === 'string' ? raw['stderr'] : '',
                        ...(typeof raw['exitCode'] === 'number' ? { exitCode: raw['exitCode'] } : {}),
                    };
                },
                ...(o.nowMs !== undefined ? { nowMs: o.nowMs } : {}),
                signal: ctx.signal ?? null,
            });
            return attachFindings('trivy', result, { mode: o.mode, version: o.version, target: o.targetPath ?? '' });
        },
        nuclei: async (ctx) => {
            const o = toolOptionsFromCtx(ctx);
            const sharedExec = o.execFileFn;
            const resolveBinary = o.resolveBinary;
            const result = await runNuclei({
                targets: o.targets ?? (ctx.targetUrl !== null ? [ctx.targetUrl] : []),
                allowedHosts: ctx.allowedHosts,
                tags: o.tags,
                ids: o.ids,
                outputPath: o.outputPath,
                timeoutMs: ctx.timeoutMs ?? o.timeoutMs,
                rateLimit: o.rateLimit,
                templatesDir: o.templatesDir,
                passiveTrees: o.passiveTrees,
                binaryPath: o.binaryPath,
                env: o.env,
                useExistingNormalize: o.useExistingNormalize,
                normalizeFn: o.normalizeFn,
                signal: ctx.signal ?? null,
            }, {
                execFileFn: sharedExec === undefined ? undefined : async (file, args, options) => {
                    const raw = await sharedExec(file, args, { ...options });
                    if (!isRecordValue(raw))
                        return { stdout: '' };
                    return {
                        stdout: typeof raw['stdout'] === 'string' ? raw['stdout'] : '',
                        ...(typeof raw['stderr'] === 'string' ? { stderr: raw['stderr'] } : {}),
                    };
                },
                resolveBinary: resolveBinary === undefined ? undefined : (opts) => resolveBinary({
                    ...(opts.explicitPath !== undefined ? { explicitPath: opts.explicitPath } : {}),
                    ...(opts.env !== undefined && opts.env !== null ? { env: opts.env } : {}),
                }),
                readOutputFile: o.readOutputFile,
                normalizeFn: o.normalizeFn,
            });
            // Caller-supplied normalizeFn keeps its legacy per-result
            // `normalized` channel; the bridge is the default when absent.
            if (typeof o.normalizeFn === 'function')
                return result;
            return attachFindings('nuclei', result, { mode: o.mode, version: o.version, target: ctx.targetUrl ?? '' });
        },
        wapiti: async (ctx) => {
            const o = toolOptionsFromCtx(ctx);
            const sharedExec = o.execFileFn;
            const result = await runWapiti({
                targetUrl: ctx.targetUrl ?? '',
                allowlist: ctx.allowedHosts,
                outputFile: o.outputFile,
                modules: validateModules(o.modules),
                extraArgs: o.extraArgs,
                timeoutMs: ctx.timeoutMs ?? o.timeoutMs,
                bin: o.bin,
                dryRun: o.dryRun,
                signal: ctx.signal ?? null,
            }, {
                execFileFn: sharedExec === undefined ? undefined : async (file, args, options) => {
                    const raw = await sharedExec(file, args, { ...options });
                    if (!isRecordValue(raw))
                        return null;
                    return {
                        ...(typeof raw['stdout'] === 'string' ? { stdout: raw['stdout'] } : {}),
                        ...(typeof raw['stderr'] === 'string' ? { stderr: raw['stderr'] } : {}),
                    };
                },
                readReport: o.readReport,
                queue: o.queue,
                nowFn: o.nowFn,
            });
            return attachFindings('wapiti', result, { mode: o.mode, version: o.version, target: ctx.targetUrl ?? '' });
        },
        zap: async (ctx) => {
            const o = toolOptionsFromCtx(ctx);
            const sharedExec = o.execFileFn;
            const zapExecFileFn = sharedExec === undefined ? undefined : async (command, args, options) => await sharedExec(command, args, {
                ...(options.shell !== undefined ? { shell: options.shell } : {}),
                ...(options.signal !== undefined ? { signal: options.signal } : {}),
            });
            if (typeof o.inputPath === 'string' && o.inputPath !== '') {
                const ingested = await ingestZapReportFile({
                    inputPath: o.inputPath,
                    outputPath: o.outputPath,
                    allowlist: ctx.allowedHosts,
                    normalizeFn: o.normalizeFn,
                    readFileFn: o.readFileFn,
                    writeFileFn: o.writeFileFn,
                    signal: ctx.signal ?? null,
                });
                const result = { status: 'ok', summary: ingested.summary, report: ingested.report, writtenPath: ingested.writtenPath, normalized: ingested.normalized };
                if (typeof o.normalizeFn === 'function')
                    return result;
                return attachFindings('zap', result, { mode: o.mode, version: o.version, target: o.targetUrl ?? ctx.targetUrl ?? '' });
            }
            if (o.allowLaunch === true || o.launch === true) {
                const launched = await launchZapBaseline({
                    targetUrl: o.targetUrl ?? ctx.targetUrl,
                    outputPath: o.outputPath,
                    allowlist: ctx.allowedHosts,
                    allowLaunch: true,
                    zapScript: o.zapScript,
                    zapShPath: o.zapShPath,
                    wrapperPath: o.wrapperPath,
                    existsFn: o.existsFn,
                    execFileFn: zapExecFileFn,
                    signal: ctx.signal ?? null,
                });
                const ingested = await ingestZapReportFile({
                    inputPath: o.outputPath,
                    allowlist: ctx.allowedHosts,
                    normalizeFn: o.normalizeFn,
                    readFileFn: o.readFileFn,
                    writeFileFn: o.writeFileFn,
                    signal: ctx.signal ?? null,
                });
                const result = {
                    status: 'ok',
                    launched,
                    summary: ingested.summary,
                    report: ingested.report,
                    writtenPath: ingested.writtenPath,
                };
                if (typeof o.normalizeFn === 'function')
                    return result;
                return attachFindings('zap', result, { mode: o.mode, version: o.version, target: o.targetUrl ?? ctx.targetUrl ?? '' });
            }
            const availability = await checkZapAvailability({
                zapScript: o.zapScript,
                zapShPath: o.zapShPath,
                wrapperPath: o.wrapperPath,
                existsFn: o.existsFn,
                execFileFn: zapExecFileFn,
                signal: ctx.signal ?? null,
            });
            const availabilityResult = availability.available
                ? { status: 'available', ...availability }
                : { status: 'not-installed', ...availability };
            return attachFindings('zap', availabilityResult, { mode: o.mode, version: o.version, target: o.targetUrl ?? ctx.targetUrl ?? '' });
        },
        playwright: (ctx) => {
            const o = toolOptionsFromCtx(ctx);
            const launcher = o.launcher;
            return runReplay({
                target: o.file ?? o.target ?? null,
                replayData: o.replayData,
                ...(o.replayFile !== undefined ? { replayFile: o.replayFile } : {}),
                launcher: launcher === undefined ? undefined : async (launchContext) => launcher({
                    target: launchContext.target,
                    absolutePath: launchContext.absolutePath,
                    policy: { ...launchContext.policy },
                }),
                playwrightLoader: o.playwrightLoader,
                ...(o.mustExist !== undefined ? { mustExist: o.mustExist } : {}),
            });
        },
        semgrep: async (ctx) => {
            const o = toolOptionsFromCtx(ctx);
            const execImpl = o.execFileImpl;
            const result = await runSemgrep({
                targets: o.targets ?? [],
                configs: o.configs ?? [],
                allowedRoots: o.allowedRoots,
                outputPath: o.outputPath,
                timeoutMs: ctx.timeoutMs ?? o.timeoutMs,
                semgrepPath: o.semgrepPath,
                findExecutable: o.findExecutable,
                execFileImpl: execImpl === undefined ? undefined : async (file, args, opts) => {
                    const raw = await execImpl(file, args, {
                        timeout: opts.timeout,
                        maxBuffer: opts.maxBuffer,
                        env: opts.env,
                        windowsHide: opts.windowsHide,
                        ...(opts.signal !== undefined ? { signal: opts.signal } : {}),
                    });
                    if (!isRecordValue(raw))
                        return { code: -1, stdout: undefined, stderr: undefined };
                    const codeValue = raw['code'] ?? raw['exitCode'];
                    return {
                        code: typeof codeValue === 'number' ? codeValue : -1,
                        stdout: typeof raw['stdout'] === 'string' ? raw['stdout'] : undefined,
                        stderr: typeof raw['stderr'] === 'string' ? raw['stderr'] : undefined,
                    };
                },
                env: o.env,
                signal: ctx.signal ?? null,
            });
            // Meta target is the first target only, mirroring trivy's single
            // targetPath: normalizeSemgrep uses it only as a fallback (scan
            // errors / missing result path), so joining all targets would
            // produce a synthetic path that was never scanned.
            const firstTarget = Array.isArray(o.targets) ? o.targets[0] : o.targets;
            return attachFindings('semgrep', result, { mode: o.mode, version: o.version, target: firstTarget ?? '' });
        },
    };
}
/** 直列キューを作る。同時に実行されるのは常に 1 件だけである。 */
export function createSerialQueue() {
    let tail = Promise.resolve();
    return function enqueue(fn) {
        const run = tail.then(() => fn());
        tail = run.then(() => undefined, () => undefined);
        return run;
    };
}
const labQueue = createSerialQueue();
function resolveHost(options) {
    return extractHost(options.host ?? options.targetUrl ?? options.target ?? options.url);
}
function resolveTargetUrl(options, host) {
    if (typeof options.targetUrl === 'string' && options.targetUrl.trim() !== '')
        return options.targetUrl.trim();
    if (typeof options.target === 'string' && options.target.includes('://'))
        return options.target.trim();
    if (typeof options.url === 'string' && options.url.trim() !== '')
        return options.url.trim();
    if (host === null)
        return null;
    return `https://${host.includes(':') ? `[${host}]` : host}/`;
}
/**
 * 同意ウォッチ用の checkConsent を解決する（I37）。
 * consentCheck（カスタム関数）があれば優先し、なければ consentRecord
 * （レコード自体または getter）を web-consent.mjs の判定へ接続する。
 * どちらも供給されなければ null（既存の同意なし実行）でウォッチなし。
 * レコード供給時にホストを解決できない場合は fail-closed の
 * check-error を返すため、ツールは実行されない。
 */
function resolveConsentCheck(options, deps, host) {
    const customCheck = options.consentCheck ?? deps.consentCheck;
    if (customCheck !== undefined)
        return customCheck;
    const record = options.consentRecord ?? deps.consentRecord;
    if (record === undefined)
        return null;
    const consentHost = options.consentHost ?? deps.consentHost ?? host;
    if (typeof consentHost !== 'string' || consentHost === '') {
        return () => ({ ok: false, reason: 'check-error' });
    }
    return createRecordConsentCheck({
        record,
        host: consentHost,
        diagnosisKind: options.consentDiagnosisKind ?? deps.consentDiagnosisKind,
    });
}
function toolOptionsOf(options, tool) {
    const value = options[tool];
    return isLabToolOptions(value) ? value : {};
}
function hasToolInput(tool, options, host, targetUrl) {
    const o = toolOptionsOf(options, tool);
    switch (tool) {
        case 'testssl': return Boolean(host);
        case 'trivy': return typeof o.targetPath === 'string' && o.targetPath !== '';
        case 'nuclei': {
            const hasSelection = (Array.isArray(o.tags) && o.tags.length > 0) || (Array.isArray(o.ids) && o.ids.length > 0);
            return Boolean(targetUrl) && hasSelection;
        }
        case 'wapiti': return Boolean(targetUrl);
        case 'zap': return (o.inputPath !== undefined && o.inputPath !== '') || o.allowLaunch === true || o.launch === true;
        case 'playwright': {
            const input = o.file ?? o.target ?? o.replayFile;
            return (input !== undefined && input !== '') || o.replayData !== undefined;
        }
        case 'semgrep': return Array.isArray(o.targets) && o.targets.length > 0;
        default: return false;
    }
}
function isStringArray(value) {
    return Array.isArray(value);
}
async function runLabSerial(options, deps) {
    const nowFn = typeof deps.nowFn === 'function' ? deps.nowFn : Date.now;
    const runners = createDefaultRunners();
    for (const [tool, fn] of Object.entries(deps.runners ?? {})) {
        if (!isToolName(tool)) {
            throw codedRangeError(`unknown tool runner: ${tool}`, 'UNKNOWN_TOOL');
        }
        if (typeof fn !== 'function')
            throw new TypeError(`deps.runners.${tool} must be a function`);
        runners[tool] = fn;
    }
    const timeoutMs = options.timeoutMs === undefined
        ? (deps.timeoutMs === undefined ? DEFAULT_OVERALL_TIMEOUT_MS : deps.timeoutMs)
        : options.timeoutMs;
    if (timeoutMs !== null && (!Number.isFinite(timeoutMs) || timeoutMs <= 0)) {
        throw new RangeError(`timeoutMs must be a positive number or null: ${String(timeoutMs)}`);
    }
    const host = resolveHost(options);
    const targetUrl = resolveTargetUrl(options, host);
    const allowedHosts = isStringArray(options.allowedHosts)
        ? [...options.allowedHosts]
        : (typeof options.allowedHosts === 'string' ? options.allowedHosts.split(',').map((s) => s.trim()).filter(Boolean) : []);
    const plan = planTools(options, host, targetUrl);
    // I37: 同意レコード/チェックが供給された場合のみウォッチする（供給なしは
    // 従来どおり）。ウォッチはツール開始前に初回検証し、実行中は定期再検証で
    // 失効を検知して自身の signal を中断する。呼び出し側 signal があれば
    // それもウォッチの外部 signal として渡し、両者を合成して ctx.signal に渡す。
    const runnerSignal = options.signal ?? deps.signal ?? null;
    assertSignalLike(runnerSignal);
    const consentCheck = resolveConsentCheck(options, deps, host);
    let consentWatch = null;
    if (consentCheck !== null) {
        consentWatch = createConsentWatch({
            checkConsent: consentCheck,
            intervalMs: options.consentIntervalMs ?? deps.consentIntervalMs,
            nowFn: typeof deps.nowFn === 'function' ? deps.nowFn : undefined,
            setTimeoutFn: deps.consentSetTimeoutFn,
            clearTimeoutFn: deps.consentClearTimeoutFn,
            signal: runnerSignal ?? undefined,
            host: typeof host === 'string' && host !== '' ? host : undefined,
        });
        await consentWatch.start();
    }
    const toolSignal = (consentWatch !== null || runnerSignal !== null)
        ? combineSignals([runnerSignal, consentWatch?.signal])
        : undefined;
    const startedAtMs = nowFn();
    const deadlineMs = timeoutMs === null ? null : startedAtMs + timeoutMs;
    let overallTimedOut = false;
    const entries = [];
    try {
        for (const tool of plan) {
            const toolOptions = toolOptionsOf(options, tool);
            const baseCtx = { tool, host, targetUrl, allowedHosts, toolOptions, timeoutMs: undefined, options, signal: toolSignal };
            const target = targetLabel(tool, baseCtx);
            // 外部 signal の中断は同意ウォッチの rejected より優先して aborted とする
            // （同意喪失のみの場合は runnerSignal が未中断のため下の assertValid が拾う）。
            if (runnerSignal !== null && runnerSignal.aborted) {
                entries.push({
                    tool, status: 'aborted', rawStatus: null,
                    reason: abortReasonText(runnerSignal),
                    target, durationMs: 0, rejectedBy: null, result: null,
                });
                continue;
            }
            if (deadlineMs !== null && nowFn() >= deadlineMs) {
                overallTimedOut = true;
                entries.push({
                    tool, status: 'skipped', rawStatus: null,
                    reason: 'overall timeout reached before this tool started',
                    target, durationMs: 0, rejectedBy: null, result: null,
                });
                continue;
            }
            if (commonGateApplies(tool, toolOptions)) {
                const gate = evaluateCommonGate(host, allowedHosts);
                if (!gate.allowed) {
                    entries.push({
                        tool, status: 'rejected', rawStatus: null,
                        reason: `common gate: ${gate.reason}`,
                        target, durationMs: 0, rejectedBy: 'common-gate', result: null,
                    });
                    continue;
                }
            }
            if (consentWatch !== null) {
                try {
                    consentWatch.assertValid();
                }
                catch (err) {
                    const codeValue = unknownProp(err, 'code');
                    const reasonValue = unknownProp(err, 'reason');
                    const detail = typeof codeValue === 'string' && codeValue !== ''
                        ? `${codeValue}${typeof reasonValue === 'string' && reasonValue !== '' ? `: ${reasonValue}` : ''}`
                        : 'error';
                    entries.push({
                        tool, status: 'rejected', rawStatus: null,
                        reason: `consent watch (${detail}): ${String(truncateReason(unknownProp(err, 'message') ?? err))}`,
                        target, durationMs: 0, rejectedBy: 'consent-watch', result: null,
                    });
                    continue;
                }
            }
            const remainingMs = deadlineMs === null ? undefined : Math.max(0, deadlineMs - nowFn());
            const perToolTimeoutMs = toolOptions.timeoutMs;
            // 全体残り時間だけをツールへ渡すと、ランナー固有の上限（trivy 等）を超えて
            // ゲートエラーになるため、残り時間由来の値はツール上限で頭打ちにする。
            // 明示された per-tool timeout はそのまま渡し（上限超過はランナーに判定させる）。
            const toolMaxTimeoutMs = tool === 'trivy' ? TRIVY_MAX_TIMEOUT_MS
                : tool === 'wapiti' ? WAPITI_MAX_TIMEOUT_MS
                    : Infinity;
            let effectiveTimeoutMs;
            if (typeof perToolTimeoutMs === 'number' && Number.isFinite(perToolTimeoutMs)) {
                effectiveTimeoutMs = Math.min(perToolTimeoutMs, remainingMs ?? Infinity);
            }
            else if (typeof remainingMs === 'number') {
                effectiveTimeoutMs = Math.min(remainingMs, toolMaxTimeoutMs);
            }
            else {
                effectiveTimeoutMs = undefined;
            }
            if (!Number.isFinite(effectiveTimeoutMs))
                effectiveTimeoutMs = undefined;
            const ctx = { ...baseCtx, timeoutMs: effectiveTimeoutMs };
            const toolStartedAtMs = nowFn();
            const settled = Promise.resolve()
                .then(() => runners[tool](ctx))
                .then((value) => ({ kind: 'value', value }), (error) => ({ kind: 'error', error }));
            // 競合させるのは外部 signal だけにする。同意ウォッチの signal は ctx.signal
            // 経由で各ランナーへ渡すが、実行中ツールへの適用はランナー側に委ね、統括側の
            // 競合では切り捨てない（ツール境界の assertValid が rejected として集約する）。
            const racers = [settled];
            const abortListeners = [];
            if (runnerSignal !== null) {
                racers.push(new Promise((resolve) => {
                    if (runnerSignal.aborted) {
                        resolve({ kind: 'aborted' });
                        return;
                    }
                    const listener = () => { resolve({ kind: 'aborted' }); };
                    abortListeners.push(listener);
                    runnerSignal.addEventListener('abort', listener, { once: true });
                }));
            }
            const timers = [];
            if (deadlineMs !== null) {
                const remaining = Math.max(0, deadlineMs - nowFn());
                racers.push(new Promise((resolve) => {
                    const timer = setTimeout(() => { resolve({ kind: 'overall-timeout' }); }, remaining);
                    timers.push(timer);
                    timer.unref();
                }));
            }
            const outcome = await Promise.race(racers);
            const timer = timers[0];
            if (timer !== undefined)
                clearTimeout(timer);
            const abortListener = abortListeners[0];
            if (runnerSignal !== null && abortListener !== undefined)
                runnerSignal.removeEventListener('abort', abortListener);
            const durationMs = Math.max(0, nowFn() - toolStartedAtMs);
            if (outcome.kind === 'aborted') {
                entries.push({
                    tool, status: 'aborted', rawStatus: null,
                    reason: abortReasonText(runnerSignal),
                    target, durationMs, rejectedBy: null, result: null,
                });
            }
            else if (outcome.kind === 'overall-timeout') {
                overallTimedOut = true;
                entries.push({
                    tool, status: 'timeout', rawStatus: null,
                    reason: `overall timeout after ${String(timeoutMs)} ms`,
                    target, durationMs, rejectedBy: null, result: null,
                });
            }
            else if (outcome.kind === 'error') {
                const classified = classifyRunnerError(tool, outcome.error);
                entries.push({
                    tool, status: classified.status, rawStatus: classified.rawStatus,
                    reason: classified.reason, target, durationMs,
                    rejectedBy: classified.status === 'rejected' ? 'runner' : null, result: null,
                });
            }
            else {
                const classified = classifyRunnerResult(tool, outcome.value);
                entries.push({
                    tool, status: classified.status, rawStatus: classified.rawStatus,
                    reason: classified.reason, target, durationMs,
                    rejectedBy: classified.status === 'rejected' ? 'runner' : null,
                    result: outcome.value ?? null,
                });
            }
        }
    }
    finally {
        consentWatch?.stop();
    }
    const finishedAtMs = nowFn();
    const status = aggregateStatus(entries, overallTimedOut);
    return {
        status,
        ok: status === 'ok',
        host,
        targetUrl,
        allowedHosts,
        timeoutMs: timeoutMs ?? null,
        startedAt: new Date(startedAtMs).toISOString(),
        finishedAt: new Date(finishedAtMs).toISOString(),
        durationMs: Math.max(0, finishedAtMs - startedAtMs),
        tools: entries,
        counts: countStatuses(entries),
    };
}
/**
 * Lab 統括実行。ツール失敗・ゲート拒否・未導入は例外にせず、集約サマリとして返す。
 * deps.runners でツール別実行関数を差し替えられる（既定は実ランナー関数）。
 * 列挙された不正な timeoutMs / 未知ツールだけ RangeError を投げる。
 */
export async function runLab(options = {}, deps = {}) {
    const rawOptions = options;
    if (rawOptions === null || typeof rawOptions !== 'object' || Array.isArray(rawOptions)) {
        throw new TypeError('options must be an object');
    }
    return labQueue(() => runLabSerial(options, deps));
}
// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------
export const USAGE = [
    'Usage: node run-lab.mjs --host <host> --allow-host <host> [options]',
    '',
    '条件付きランナー（testssl / trivy / nuclei / wapiti / zap取込 / playwright再生 / semgrep）を',
    '直列に実行し、要約JSONを出力します。未導入ツールは not-installed として集約し、',
    '全体を失敗扱いにしません。対象ホストは --allow-host の許可リスト必須です。',
    '',
    'Common:',
    '  --host <host>              対象ホスト（--url と排他利用可、--url から抽出も可）',
    '  --url <url>                対象URL（http/https）',
    '  --allow-host <host>        許可ホスト（繰り返し可、カンマ区切り可。未指定ならホスト系は全拒否）',
    '  --tool <name>              実行ツール（繰り返し可、カンマ区切り可。既定は入力のあるツール全て）',
    `  --timeout-ms <n>           全体タイムアウト ミリ秒（既定: ${String(DEFAULT_OVERALL_TIMEOUT_MS)}）`,
    '  --out <summary.json>       要約JSONの保存先（省略時は標準出力のみ）',
    '  --help, -h                 この表示',
    '',
    'Per-tool:',
    '  --testssl-port <n> --testssl-timeout-ms <n> --testssl-binary <path> --testssl-json-out <path>',
    '  --trivy-target <path> --trivy-root <path> --trivy-cache-dir <path> --trivy-output <path>',
    '  --trivy-timeout-ms <n> --trivy-severity <list> --ignore-unfixed --require-fresh-db --trivy-binary <name>',
    '  --nuclei-tag <tag> --nuclei-id <id> --nuclei-out <path> --nuclei-templates-dir <dir> --nuclei-passive-tree <dns|ssl|javascript>',
    '  --nuclei-rate-limit <n> --nuclei-timeout-ms <n> --nuclei-binary <path>',
    '  --wapiti-output <file> --wapiti-modules <list> --wapiti-timeout-ms <n> --wapiti-bin <path> --wapiti-dry-run',
    '  --zap-input <path> --zap-output <path> --zap-script <path> --zap-target <url> --zap-launch',
    '  --playwright-file <local.html> --playwright-replay-json <result.json>',
    '  --semgrep-target <path> --semgrep-config <path> --semgrep-allowed-root <path>',
    '  --semgrep-output <path> --semgrep-timeout-ms <n> --semgrep-path <exe>',
    '',
    'Exit codes: 0=ok（未導入・未実行を含む成功扱い）, 2=rejected/使い方違反, 1=failed/timeout',
].join('\n');
const VALUE_FLAGS = new Map([
    ['--host', 'host'], ['--url', 'targetUrl'], ['--target-url', 'targetUrl'],
    ['--timeout-ms', 'timeoutMs'], ['--out', 'summaryPath'], ['--summary-out', 'summaryPath'],
    ['--testssl-port', 'testssl.port'], ['--testssl-timeout-ms', 'testssl.timeoutMs'],
    ['--testssl-binary', 'testssl.binaryPath'], ['--testssl-json-out', 'testssl.jsonOut'],
    ['--testssl-max-buffer-bytes', 'testssl.maxBufferBytes'],
    ['--trivy-target', 'trivy.targetPath'], ['--trivy-root', 'trivy.allowedRoot'],
    ['--trivy-cache-dir', 'trivy.cacheDir'], ['--trivy-output', 'trivy.outputPath'],
    ['--trivy-timeout-ms', 'trivy.timeoutMs'], ['--trivy-severity', 'trivy.severity'],
    ['--trivy-binary', 'trivy.binary'],
    ['--nuclei-out', 'nuclei.outputPath'], ['--nuclei-templates-dir', 'nuclei.templatesDir'],
    ['--nuclei-rate-limit', 'nuclei.rateLimit'], ['--nuclei-timeout-ms', 'nuclei.timeoutMs'],
    ['--nuclei-binary', 'nuclei.binaryPath'],
    ['--wapiti-output', 'wapiti.outputFile'], ['--wapiti-modules', 'wapiti.modules'],
    ['--wapiti-timeout-ms', 'wapiti.timeoutMs'], ['--wapiti-bin', 'wapiti.bin'],
    ['--zap-input', 'zap.inputPath'], ['--zap-output', 'zap.outputPath'],
    ['--zap-script', 'zap.zapScript'], ['--zap-target', 'zap.targetUrl'],
    ['--playwright-file', 'playwright.file'], ['--playwright-replay-json', 'playwright.replayFile'],
    ['--semgrep-output', 'semgrep.outputPath'], ['--semgrep-timeout-ms', 'semgrep.timeoutMs'],
    ['--semgrep-path', 'semgrep.semgrepPath'],
]);
const REPEAT_FLAGS = new Map([
    ['--allow-host', 'allowedHosts'], ['--tool', 'tools'],
    ['--nuclei-tag', 'nuclei.tags'], ['--nuclei-id', 'nuclei.ids'],
    ['--nuclei-passive-tree', 'nuclei.passiveTrees'],
    ['--wapiti-extra-arg', 'wapiti.extraArgs'],
    ['--semgrep-target', 'semgrep.targets'], ['--semgrep-config', 'semgrep.configs'],
    ['--semgrep-allowed-root', 'semgrep.allowedRoots'],
]);
const BOOLEAN_FLAGS = new Map([
    ['--ignore-unfixed', 'trivy.ignoreUnfixed'],
    ['--require-fresh-db', 'trivy.requireFreshDb'],
    ['--wapiti-dry-run', 'wapiti.dryRun'],
    ['--zap-launch', 'zap.launch'],
]);
const NUMERIC_PATHS = new Set([
    'timeoutMs', 'testssl.port', 'testssl.timeoutMs', 'testssl.maxBufferBytes',
    'trivy.timeoutMs', 'nuclei.rateLimit', 'nuclei.timeoutMs',
    'wapiti.timeoutMs', 'semgrep.timeoutMs',
]);
function isMutableUnknownArray(value) {
    return Array.isArray(value);
}
function traverseNested(opts, dottedPath) {
    const parts = dottedPath.split('.');
    let cursor = opts;
    for (let i = 0; i < parts.length - 1; i += 1) {
        const key = parts[i];
        if (key === undefined)
            continue;
        if (cursor[key] === null || typeof cursor[key] !== 'object')
            cursor[key] = {};
        const next = cursor[key];
        if (!isRecordValue(next))
            continue;
        cursor = next;
    }
    return cursor;
}
function setNested(opts, dottedPath, value) {
    const parts = dottedPath.split('.');
    const cursor = traverseNested(opts, dottedPath);
    const key = parts[parts.length - 1];
    if (key === undefined)
        return;
    cursor[key] = value;
}
function pushNested(opts, dottedPath, values) {
    const parts = dottedPath.split('.');
    const cursor = traverseNested(opts, dottedPath);
    const key = parts[parts.length - 1];
    if (key === undefined)
        return;
    if (!isMutableUnknownArray(cursor[key]))
        cursor[key] = [];
    const arr = cursor[key];
    if (!isMutableUnknownArray(arr))
        return;
    arr.push(...values);
}
/** CLI 引数を解析する（純粋）。戻り値は runLab の options 形（+ summaryPath / help）。 */
export function parseArgs(argv = []) {
    const opts = {
        host: null, targetUrl: null, allowedHosts: [], tools: [],
        timeoutMs: DEFAULT_OVERALL_TIMEOUT_MS, summaryPath: null, help: false,
        testssl: {}, trivy: {}, nuclei: { tags: [], ids: [] }, wapiti: {},
        zap: {}, playwright: {}, semgrep: { targets: [], configs: [], allowedRoots: [] },
    };
    const tokens = [...argv];
    for (let i = 0; i < tokens.length; i += 1) {
        const raw = tokens[i];
        if (typeof raw !== 'string')
            throw new Error('CLI arguments must be strings');
        if (raw === '--help' || raw === '-h') {
            opts.help = true;
            continue;
        }
        const eq = raw.indexOf('=');
        const flag = eq === -1 ? raw : raw.slice(0, eq);
        const inlineValue = eq === -1 ? undefined : raw.slice(eq + 1);
        if (BOOLEAN_FLAGS.has(flag)) {
            if (inlineValue !== undefined)
                throw new Error(`flag ${flag} does not take a value`);
            const boolPath = BOOLEAN_FLAGS.get(flag);
            if (boolPath !== undefined)
                setNested(opts, boolPath, true);
            continue;
        }
        const isValue = VALUE_FLAGS.has(flag);
        const isRepeat = REPEAT_FLAGS.has(flag);
        if (!isValue && !isRepeat)
            throw new Error(`unknown argument: ${raw}`);
        let value = inlineValue;
        if (value === undefined) {
            value = tokens[i + 1];
            if (value === undefined || value === '')
                throw new Error(`missing value for ${flag}`);
            i += 1;
        }
        if (value === '' && inlineValue !== undefined)
            throw new Error(`missing value for ${flag}`);
        if (isRepeat) {
            const dotted = REPEAT_FLAGS.get(flag);
            const items = value.split(',').map((s) => s.trim()).filter(Boolean);
            if (dotted === 'tools') {
                for (const tool of items) {
                    if (!isToolName(tool))
                        throw new Error(`unknown tool: ${tool} (supported: ${SUPPORTED_TOOLS.join(', ')})`);
                }
            }
            if (dotted !== undefined)
                pushNested(opts, dotted, items);
            continue;
        }
        const dotted = VALUE_FLAGS.get(flag);
        if (dotted === undefined)
            continue;
        let stored = value;
        if (NUMERIC_PATHS.has(dotted)) {
            const n = Number(value);
            if (!Number.isFinite(n))
                throw new Error(`${flag} must be a number: ${value}`);
            stored = n;
        }
        else if (dotted === 'wapiti.modules') {
            stored = value.split(',').map((s) => s.trim()).filter(Boolean);
        }
        else if (dotted === 'trivy.severity') {
            stored = value.split(',').map((s) => s.trim()).filter(Boolean);
        }
        setNested(opts, dotted, stored);
    }
    if (!opts.help) {
        const hasInput = opts.host !== null
            || opts.targetUrl !== null
            || opts.tools.length > 0
            || (opts.trivy.targetPath !== undefined && opts.trivy.targetPath !== '')
            || (opts.zap.inputPath !== undefined && opts.zap.inputPath !== '')
            || opts.zap.launch === true
            || (opts.playwright.file !== undefined && opts.playwright.file !== '')
            || opts.semgrep.targets.length > 0;
        if (!hasInput) {
            throw new Error('--host, --url, --tool, or a tool-specific target (--trivy-target / --zap-input / --playwright-file / --semgrep-target) is required');
        }
    }
    return opts;
}
export const parseCliArgs = parseArgs;
function truncateLongStrings(value) {
    if (typeof value !== 'string' || value.length <= 2000)
        return value;
    return `${value.slice(0, 2000)}…`;
}
/** 標準出力・ファイル保存用の要約（重い生ペイロードは件数・有無に置換する）。 */
export function summarizeForOutput(summary) {
    const tools = (summary.tools ?? []).map((entry) => {
        const { result, ...rest } = entry;
        if (!isRecordValue(result))
            return { ...rest, result: null };
        const { records, trivyJson, data, report, scan, raw, results, stderr, ...kept } = result;
        const summarized = { ...kept };
        delete summarized['stdout'];
        if (typeof stderr === 'string' && stderr !== '')
            summarized['stderr'] = truncateLongStrings(stderr);
        if (isUnknownArray(records))
            summarized['recordCount'] = records.length;
        if (trivyJson !== null && trivyJson !== undefined) {
            summarized['trivyJsonPresent'] = true;
            const trivyResults = isRecordValue(trivyJson) ? trivyJson['Results'] : undefined;
            summarized['trivyResultCount'] = isUnknownArray(trivyResults) ? trivyResults.length : null;
        }
        if (data !== undefined)
            summarized['dataPresent'] = data !== null;
        if (report !== null && report !== undefined)
            summarized['reportPresent'] = true;
        if (scan !== null && scan !== undefined)
            summarized['scanPresent'] = true;
        if (typeof raw === 'string' && raw !== '')
            summarized['rawPresent'] = true;
        if (isUnknownArray(results)) {
            summarized['results'] = results.map((item) => {
                if (!isRecordValue(item))
                    return item;
                const { records: itemRecords, ...itemKept } = item;
                return { ...itemKept, ...(isUnknownArray(itemRecords) ? { recordCount: itemRecords.length } : {}) };
            });
        }
        for (const key of Object.keys(summarized)) {
            if (typeof summarized[key] === 'string')
                summarized[key] = truncateLongStrings(summarized[key]);
        }
        return { ...rest, result: summarized };
    });
    return { ...summary, tools };
}
async function defaultWriteSummaryFile(summaryPath, text) {
    await writeFile(summaryPath, text, 'utf8');
}
export async function main(argv = process.argv.slice(2), deps = {}) {
    const writeStdout = deps.writeStdout ?? ((s) => { process.stdout.write(s); });
    const writeStderr = deps.writeStderr ?? ((s) => { process.stderr.write(s); });
    const writeSummaryFile = deps.writeSummaryFile ?? defaultWriteSummaryFile;
    let opts;
    try {
        opts = parseArgs(argv);
    }
    catch (err) {
        writeStderr(`${thrownMessage(err)}\n\n${USAGE}\n`);
        return 2;
    }
    if (opts.help) {
        writeStdout(`${USAGE}\n`);
        return 0;
    }
    const summaryPath = opts.summaryPath;
    const labOptionsView = { ...opts };
    delete labOptionsView['summaryPath'];
    delete labOptionsView['help'];
    const labOptions = labOptionsView;
    let summary;
    try {
        summary = await runLab(labOptions, {
            runners: deps.runners, nowFn: deps.nowFn, timeoutMs: deps.timeoutMs,
            signal: deps.signal, consentRecord: deps.consentRecord, consentCheck: deps.consentCheck,
            consentDiagnosisKind: deps.consentDiagnosisKind, consentIntervalMs: deps.consentIntervalMs,
            consentHost: deps.consentHost,
        });
    }
    catch (err) {
        writeStderr(`error: ${thrownMessage(err)}\n`);
        return 1;
    }
    const output = summarizeForOutput(summary);
    const text = `${JSON.stringify(output, null, 2)}\n`;
    writeStdout(text);
    let exitCode = 0;
    if (summary.status === 'rejected')
        exitCode = 2;
    else if (summary.status === 'failed' || summary.status === 'timeout' || summary.status === 'aborted')
        exitCode = 1;
    if (summaryPath !== null) {
        try {
            await writeSummaryFile(summaryPath, text);
        }
        catch (err) {
            writeStderr(`error: failed to write summary file ${summaryPath}: ${thrownMessage(err)}\n`);
            if (exitCode === 0)
                exitCode = 1;
        }
    }
    return exitCode;
}
const isMain = (() => {
    try {
        const entryPoint = process.argv[1];
        return entryPoint !== undefined && entryPoint !== ''
            && import.meta.url === pathToFileURL(path.resolve(entryPoint)).href;
    }
    catch {
        return false;
    }
})();
if (isMain) {
    process.exitCode = await main(process.argv.slice(2));
}
function planTools(options, host, targetUrl) {
    const rawTools = options.tools;
    const requested = isUnknownArray(rawTools) && rawTools.length > 0 ? rawTools : null;
    if (requested !== null) {
        for (const tool of requested) {
            if (!isToolName(tool)) {
                throw codedRangeError(`unknown tool: ${String(tool)} (supported: ${SUPPORTED_TOOLS.join(', ')})`, 'UNKNOWN_TOOL');
            }
        }
        return SUPPORTED_TOOLS.filter((tool) => requested.includes(tool));
    }
    return SUPPORTED_TOOLS.filter((tool) => hasToolInput(tool, options, host, targetUrl));
}
function targetLabel(tool, ctx) {
    const o = ctx.toolOptions;
    switch (tool) {
        case 'testssl': return ctx.host;
        case 'trivy': return o.targetPath ?? null;
        case 'nuclei': return ctx.targetUrl;
        case 'wapiti': return ctx.targetUrl;
        case 'zap': return o.inputPath ?? o.targetUrl ?? ctx.targetUrl;
        case 'playwright': return o.file ?? o.target ?? null;
        case 'semgrep': return isUnknownArray(o.targets) ? o.targets.join(',') : null;
        default: return ctx.host;
    }
}
function commonGateApplies(tool, toolOptions) {
    if (HOST_REQUIRED_TOOLS.has(tool))
        return true;
    // ZAP 起動モードはホスト検証の対象。取込モードはレポート内全ホストを
    // ランナー自身が検証するため、統括側の共通検証では止めない。
    if (tool === 'zap')
        return toolOptions.allowLaunch === true || toolOptions.launch === true;
    return false;
}
function aggregateStatus(entries, anyOverallTimeout) {
    if (entries.length === 0)
        return 'skipped';
    if (entries.some((e) => e.status === 'rejected'))
        return 'rejected';
    if (entries.some((e) => e.status === 'aborted'))
        return 'aborted';
    if (anyOverallTimeout || entries.some((e) => e.status === 'timeout'))
        return 'timeout';
    if (entries.some((e) => e.status === 'failed'))
        return 'failed';
    if (entries.every((e) => e.status === 'skipped'))
        return 'skipped';
    return 'ok';
}
function countStatuses(entries) {
    const counts = { ok: 0, 'not-installed': 0, rejected: 0, failed: 0, timeout: 0, skipped: 0, total: entries.length };
    for (const entry of entries)
        counts[entry.status] = (counts[entry.status] ?? 0) + 1;
    return counts;
}
