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

import {
  isValidHost as isValidBareHost,
  normalizeHost,
  runTestssl,
} from './testssl-runner.mjs';
import {
  MAX_TIMEOUT_MS as TRIVY_MAX_TIMEOUT_MS,
  TrivyGateError,
  runTrivyScan,
} from './trivy-runner.mjs';
import { runNuclei, validateTemplateSelection } from './nuclei-runner.mjs';
import {
  MAX_TIMEOUT_MS as WAPITI_MAX_TIMEOUT_MS,
  WapitiRunnerError,
  runWapiti,
} from './wapiti-runner.mjs';
import {
  ZapRunnerError,
  checkZapAvailability,
  ingestZapReportFile,
  launchZapBaseline,
} from './zap-runner.mjs';
import {
  GateError,
  runReplay,
} from './playwright-replay-runner.mjs';
import { runSemgrep } from './semgrep-runner.mjs';
import { attachFindings } from './lab-normalize-bridge.mjs';
import { isLoopbackHost } from './lib/loopback-host.mjs';
import { combineSignals, isAbortError } from '../../src/web-abort.mjs';
import { ConsentWatchError, createConsentWatch, createRecordConsentCheck } from './consent-watch.mjs';

export const DEFAULT_OVERALL_TIMEOUT_MS = 1_800_000;

/** 実行順（正準順）。tools 指定の順序によらずこの順で直列実行する。 */
export const SUPPORTED_TOOLS = Object.freeze([
  'testssl', 'trivy', 'nuclei', 'wapiti', 'zap', 'playwright', 'semgrep',
]);

const HOST_REQUIRED_TOOLS = new Set(['testssl', 'nuclei', 'wapiti']);
const MAX_REASON_LENGTH = 500;

function assertSignalLike(signal) {
  if (signal == null) return;
  if (typeof signal !== 'object' || typeof signal.aborted !== 'boolean'
    || typeof signal.addEventListener !== 'function' || typeof signal.removeEventListener !== 'function') {
    throw new TypeError('signal は AbortSignal を指定してください');
  }
}

function abortReasonText(signal) {
  const reason = signal?.reason;
  return truncateReason(reason instanceof Error ? reason.message : 'aborted') ?? 'aborted';
}

function truncateReason(value) {
  const text = value === null || value === undefined ? null : String(value);
  if (text === null || text === '') return null;
  return text.length > MAX_REASON_LENGTH ? `${text.slice(0, MAX_REASON_LENGTH)}…` : text;
}

/** URL・host:port・[IPv6]:port から裸ホストを取り出す（共通検証用）。 */
export function extractHost(value) {
  if (typeof value !== 'string') return null;
  const s = value.trim();
  if (!s) return null;
  if (isIP(s)) return s.toLowerCase();
  if (s.startsWith('[')) {
    const end = s.indexOf(']');
    if (end > 1) return normalizeHost(s.slice(1, end)) || null;
  }
  try {
    const url = /^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? new URL(s) : new URL(`http://${s}`);
    const host = normalizeHost(url.hostname);
    return host === '' ? null : host;
  } catch {
    return null;
  }
}

/** 許可リスト文字列を、共通検証用の小文字ホスト一覧（*.suffix 保持）に正規化する。 */
export function normalizeCommonAllowlist(allowedHosts) {
  const rawList = Array.isArray(allowedHosts)
    ? allowedHosts
    : (typeof allowedHosts === 'string' ? allowedHosts.split(',') : []);
  const out = [];
  for (const raw of rawList) {
    if (typeof raw !== 'string') continue;
    const entry = raw.trim().toLowerCase();
    if (!entry) continue;
    if (entry.startsWith('*.')) {
      const suffix = extractHost(entry.slice(2));
      if (suffix) out.push(`*.${suffix}`);
      continue;
    }
    const host = extractHost(entry);
    if (host) out.push(host);
  }
  return [...new Set(out)];
}

/**
 * 共通ホスト検証（純粋）。完全一致に加え、共通検証だけは `*.suffix` の
 * サブドメイン一致を許可する。ただし allowedHosts は各ランナーへそのまま渡すため、
 * ワイルドカードを共通検証で通しても、exact一致のみのランナー（testssl 等）は
 * 自分のゲートで拒否でき、その拒否がそのまま集約される（ゲート透過）。
 * options.requireLoopback=true のときは許可リスト一致より前に loopback
 * （127.0.0.1/localhost/::1）以外を拒否する（testssl 経路用, N14 H1）。
 * nuclei/wapiti/ZAP起動は各ランナー自身が loopback を検証するため既定では
 * 適用しない（共通検証の既定の意味は従来どおり）。
 */
export function evaluateCommonGate(host, allowedHosts, { requireLoopback = false } = {}) {
  if (!host) return { allowed: false, reason: 'missing target host' };
  if (!isValidBareHost(host)) return { allowed: false, reason: `invalid host: ${JSON.stringify(host)}` };
  if (requireLoopback && !isLoopbackHost(host)) {
    return { allowed: false, reason: `non-loopback host: ${host} (lab testssl runs 127.0.0.1/localhost/::1 only)` };
  }
  const entries = normalizeCommonAllowlist(allowedHosts);
  if (entries.length === 0) return { allowed: false, reason: 'allow-list is empty; refusing to run' };
  if (entries.includes(host)) return { allowed: true, reason: 'host is allow-listed' };
  const wildcardHit = entries.some(
    (e) => e.startsWith('*.') && host !== e.slice(2) && host.endsWith(`.${e.slice(2)}`),
  );
  if (wildcardHit) return { allowed: true, reason: 'host matches allow-list wildcard (runners still re-check)' };
  return { allowed: false, reason: `host not in allow-list: ${host}` };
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
  if (raw === null || typeof raw !== 'object') return null;
  return truncateReason(raw.reason ?? raw.message ?? raw.error ?? null);
}

/** ランナーの生結果を集約ステータスへ分類する（純粋）。 */
export function classifyRunnerResult(tool, raw) {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    return { status: 'failed', rawStatus: null, reason: 'runner returned no result object' };
  }
  const rawStatus = typeof raw.status === 'string' ? raw.status : null;
  const reason = rawReason(raw);
  if (rawStatus === null) return { status: 'failed', rawStatus, reason: reason ?? 'runner result has no status' };
  if (rawStatus === 'aborted' || raw.aborted === true) return { status: 'aborted', rawStatus, reason: reason ?? 'aborted' };
  if (tool === 'testssl' && rawStatus === 'failed' && /timed out/i.test(String(raw.reason ?? ''))) {
    return { status: 'timeout', rawStatus, reason };
  }
  if (tool === 'trivy' && rawStatus === 'db-not-fresh') {
    return { status: 'failed', rawStatus, reason };
  }
  if (OK_RAW[tool]?.has(rawStatus) || rawStatus === 'ok' || rawStatus === 'scanned') {
    return { status: 'ok', rawStatus, reason };
  }
  if (rawStatus === 'not-installed') return { status: 'not-installed', rawStatus, reason };
  if (REJECTED_RAW[tool]?.has(rawStatus) || rawStatus === 'rejected' || rawStatus === 'denied') {
    return { status: 'rejected', rawStatus, reason };
  }
  if (SKIPPED_RAW[tool]?.has(rawStatus)) return { status: 'skipped', rawStatus, reason };
  if (rawStatus === 'timeout') return { status: 'timeout', rawStatus, reason };
  return { status: 'failed', rawStatus, reason };
}

/** ランナーが投げたゲートエラー等を集約ステータスへ分類する（純粋）。 */
export function classifyRunnerError(tool, err) {
  const code = typeof err?.code === 'string' ? err.code : null;
  const reason = truncateReason(err?.message ?? err);
  if (code === 'aborted' || isAbortError(err)) {
    return { status: 'aborted', rawStatus: null, reason };
  }
  if (tool === 'zap' && code === 'zap_not_found') {
    return { status: 'not-installed', rawStatus: null, reason };
  }
  if (
    err instanceof TrivyGateError
    || err instanceof WapitiRunnerError
    || err instanceof GateError
    || err?.name === 'TrivyGateError'
    || err?.name === 'WapitiRunnerError'
    || err?.name === 'GateError'
  ) {
    return { status: 'rejected', rawStatus: null, reason };
  }
  if (err instanceof ConsentWatchError || err?.name === 'ConsentWatchError') {
    return { status: 'rejected', rawStatus: null, reason };
  }
  if (err instanceof ZapRunnerError || err?.name === 'ZapRunnerError') {
    const isGate = err?.exitCode === 2 || ['launch_disabled', 'allowlist_empty', 'host_not_allowed'].includes(code);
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

export function createDefaultRunners() {
  return {
    testssl: async (ctx) => {
      const o = ctx.toolOptions ?? {};
      const result = await runTestssl({
        host: ctx.host,
        port: o.port,
        allowedHosts: ctx.allowedHosts,
        binaryPath: o.binaryPath,
        jsonOut: o.jsonOut,
        timeoutMs: ctx.timeoutMs ?? o.timeoutMs,
        maxBufferBytes: o.maxBufferBytes,
        execImpl: o.execImpl,
        locateImpl: o.locateImpl,
        signal: ctx.signal ?? null,
      });
      return attachFindings('testssl', result, { mode: o.mode, version: o.version, target: ctx.host ?? '' });
    },
    trivy: async (ctx) => {
      const o = ctx.toolOptions ?? {};
      const result = await runTrivyScan({
        targetPath: o.targetPath,
        allowedRoot: o.allowedRoot,
        cacheDir: o.cacheDir,
        outputPath: o.outputPath,
        timeoutMs: ctx.timeoutMs ?? o.timeoutMs,
        severity: o.severity,
        ignoreUnfixed: o.ignoreUnfixed,
        maxDbAgeMs: o.maxDbAgeMs,
        requireFreshDb: o.requireFreshDb,
        binary: o.binary,
        execFileImpl: o.execFileImpl,
        nowMs: o.nowMs,
        signal: ctx.signal ?? null,
      });
      return attachFindings('trivy', result, { mode: o.mode, version: o.version, target: o.targetPath ?? '' });
    },
    nuclei: async (ctx) => {
      const o = ctx.toolOptions ?? {};
      const result = await runNuclei({
        targets: o.targets ?? (ctx.targetUrl ? [ctx.targetUrl] : []),
        allowedHosts: ctx.allowedHosts,
        tags: o.tags,
        ids: o.ids,
        outputPath: o.outputPath,
        // Outer exec kill only (W5-02): ctx.timeoutMs is deadline-derived
        // and must not become the per-request argv `-timeout`. Legacy
        // o.timeoutMs stays an outer alias; per-request is separate.
        execTimeoutMs: ctx.timeoutMs ?? o.execTimeoutMs ?? o.timeoutMs,
        perRequestTimeoutMs: o.perRequestTimeoutMs,
        rateLimit: o.rateLimit,
        templatesDir: o.templatesDir,
        passiveTrees: o.passiveTrees,
        binaryPath: o.binaryPath,
        env: o.env,
        useExistingNormalize: o.useExistingNormalize,
        normalizeFn: o.normalizeFn,
        signal: ctx.signal ?? null,
      }, {
        execFileFn: o.execFileFn,
        resolveBinary: o.resolveBinary,
        readOutputFile: o.readOutputFile,
        normalizeFn: o.normalizeFn,
      });
      // Caller-supplied normalizeFn keeps its legacy per-result
      // `normalized` channel; the bridge is the default when absent.
      if (typeof o.normalizeFn === 'function') return result;
      return attachFindings('nuclei', result, { mode: o.mode, version: o.version, target: ctx.targetUrl ?? '' });
    },
    wapiti: async (ctx) => {
      const o = ctx.toolOptions ?? {};
      const result = await runWapiti({
        targetUrl: ctx.targetUrl,
        allowlist: ctx.allowedHosts,
        outputFile: o.outputFile,
        modules: o.modules,
        extraArgs: o.extraArgs,
        timeoutMs: ctx.timeoutMs ?? o.timeoutMs,
        bin: o.bin,
        dryRun: o.dryRun,
        signal: ctx.signal ?? null,
      }, {
        execFileFn: o.execFileFn,
        readReport: o.readReport,
        queue: o.queue,
        nowFn: o.nowFn,
      });
      return attachFindings('wapiti', result, { mode: o.mode, version: o.version, target: ctx.targetUrl ?? '' });
    },
    zap: async (ctx) => {
      const o = ctx.toolOptions ?? {};
      if (o.inputPath) {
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
        if (typeof o.normalizeFn === 'function') return result;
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
          execFileFn: o.execFileFn,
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
        if (typeof o.normalizeFn === 'function') return result;
        return attachFindings('zap', result, { mode: o.mode, version: o.version, target: o.targetUrl ?? ctx.targetUrl ?? '' });
      }
      const availability = await checkZapAvailability({
        zapScript: o.zapScript,
        zapShPath: o.zapShPath,
        wrapperPath: o.wrapperPath,
        existsFn: o.existsFn,
        execFileFn: o.execFileFn,
        signal: ctx.signal ?? null,
      });
      const availabilityResult = availability.available
        ? { status: 'available', ...availability }
        : { status: 'not-installed', ...availability };
      return attachFindings('zap', availabilityResult, { mode: o.mode, version: o.version, target: o.targetUrl ?? ctx.targetUrl ?? '' });
    },
    playwright: (ctx) => {
      const o = ctx.toolOptions ?? {};
      return runReplay({
        target: o.file ?? o.target,
        replayData: o.replayData,
        replayFile: o.replayFile,
        launcher: o.launcher,
        playwrightLoader: o.playwrightLoader,
        mustExist: o.mustExist,
      });
    },
    semgrep: async (ctx) => {
      const o = ctx.toolOptions ?? {};
      const result = await runSemgrep({
        targets: o.targets ?? [],
        configs: o.configs ?? [],
        allowedRoots: o.allowedRoots,
        outputPath: o.outputPath,
        timeoutMs: ctx.timeoutMs ?? o.timeoutMs,
        semgrepPath: o.semgrepPath,
        findExecutable: o.findExecutable,
        execFileImpl: o.execFileImpl,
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

// ---------------------------------------------------------------------------
// 実行計画と直列キュー
// ---------------------------------------------------------------------------

/** 直列キューを作る。同時に実行されるのは常に 1 件だけである。 */
export function createSerialQueue() {
  let tail = Promise.resolve();
  return function enqueue(fn) {
    const run = tail.then(() => fn());
    tail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  };
}

const labQueue = createSerialQueue();

function resolveHost(options) {
  return extractHost(options.host ?? options.targetUrl ?? options.target ?? options.url);
}

function resolveTargetUrl(options, host) {
  if (typeof options.targetUrl === 'string' && options.targetUrl.trim() !== '') return options.targetUrl.trim();
  if (typeof options.target === 'string' && options.target.includes('://')) return options.target.trim();
  if (typeof options.url === 'string' && options.url.trim() !== '') return options.url.trim();
  if (!host) return null;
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
  if (customCheck !== undefined) return customCheck;
  const record = options.consentRecord ?? deps.consentRecord;
  if (record === undefined) return null;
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
  const value = options?.[tool];
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : {};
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
    case 'zap': return Boolean(o.inputPath) || o.allowLaunch === true || o.launch === true;
    case 'playwright': return Boolean(o.file ?? o.target ?? o.replayFile) || o.replayData !== undefined;
    case 'semgrep': return Array.isArray(o.targets) && o.targets.length > 0;
    default: return false;
  }
}

async function runLabSerial(options, deps) {
  const nowFn = typeof deps.nowFn === 'function' ? deps.nowFn : Date.now;
  const runners = createDefaultRunners();
  for (const [tool, fn] of Object.entries(deps.runners ?? {})) {
    if (!SUPPORTED_TOOLS.includes(tool)) {
      const err = new RangeError(`unknown tool runner: ${tool}`);
      err.code = 'UNKNOWN_TOOL';
      throw err;
    }
    if (typeof fn !== 'function') throw new TypeError(`deps.runners.${tool} must be a function`);
    runners[tool] = fn;
  }

  const timeoutMs = options.timeoutMs === undefined
    ? (deps.timeoutMs === undefined ? DEFAULT_OVERALL_TIMEOUT_MS : deps.timeoutMs)
    : options.timeoutMs;
  if (timeoutMs !== null && (!Number.isFinite(timeoutMs) || timeoutMs <= 0)) {
    throw new RangeError(`timeoutMs must be a positive number or null: ${timeoutMs}`);
  }

  const host = resolveHost(options);
  const targetUrl = resolveTargetUrl(options, host);
  const allowedHosts = Array.isArray(options.allowedHosts)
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
      if (runnerSignal?.aborted) {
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
        // testssl 経路は共通検証でも loopback に固定する（N14 H1）。
        // ランナー自身のゲートも同じ境界を再検証するため、注入 runner でも
        // 非 loopback は起動前に拒否される。nuclei/wapiti/ZAP起動は
        // ランナー側の loopback 検証に委ね、共通検証の既定は変えない。
        const gate = evaluateCommonGate(host, allowedHosts, { requireLoopback: tool === 'testssl' });
        if (!gate.allowed) {
          entries.push({
            tool, status: 'rejected', rawStatus: null,
            reason: `common gate: ${gate.reason}`,
            target, durationMs: 0, rejectedBy: 'common-gate', result: null,
          });
          continue;
        }
      }

      if (tool === 'nuclei') {
        // Dangerous-tag block (I39 remainder, AK57 hardening): refused
        // here in the orchestrator so an injected runner override cannot
        // bypass it. The deny-list definition stays single-sourced in
        // nuclei-runner (NUCLEI_EXCLUDED_TAGS, mirroring modes.mjs).
        // AK57: empty/whitespace-only selections and malformed tag
        // tokens are rejected here too, not only excluded tags. Tag
        // tokens (already comma-split/trimmed by the validator) must
        // match /^[-a-z0-9_]+$/i after trim/lower; any other validator
        // failure (e.g. '-oast', which passes that regex but fails the
        // runner's token shape, or an invalid id token) also blocks.
        // Ids are validated together with tags so an ids-only
        // selection is not mistaken for an empty selection. All
        // rejections keep rejectedBy 'dangerous-tag'.
        const sel = validateTemplateSelection({ tags: toolOptions.tags, ids: toolOptions.ids });
        const malformedTag = (sel.tags ?? []).find(
          (t) => !/^[-a-z0-9_]+$/i.test(String(t).trim().toLowerCase()),
        );
        let gateReason = null;
        if (!sel.ok && sel.reason === 'excluded-tag') {
          gateReason = `dangerous-tag gate: excluded tag: ${sel.token}`;
        } else if (!sel.ok && sel.reason === 'no-template-selected') {
          gateReason = 'dangerous-tag gate: no template selected';
        } else if (malformedTag !== undefined) {
          gateReason = `dangerous-tag gate: invalid tag token: ${malformedTag}`;
        } else if (!sel.ok) {
          gateReason = `dangerous-tag gate: invalid template token: ${sel.token ?? sel.reason}`;
        }
        if (gateReason !== null) {
          entries.push({
            tool, status: 'rejected', rawStatus: null,
            reason: gateReason,
            target, durationMs: 0, rejectedBy: 'dangerous-tag', result: null,
          });
          continue;
        }
      }

      if (consentWatch !== null) {
        try {
          consentWatch.assertValid();
        } catch (err) {
          const detail = err?.code
            ? `${err.code}${err?.reason ? `: ${err.reason}` : ''}`
            : 'error';
          entries.push({
            tool, status: 'rejected', rawStatus: null,
            reason: `consent watch (${detail}): ${truncateReason(err?.message ?? err)}`,
            target, durationMs: 0, rejectedBy: 'consent-watch', result: null,
          });
          continue;
        }
      }

      const remainingMs = deadlineMs === null ? undefined : Math.max(0, deadlineMs - nowFn());
      // nuclei: execTimeoutMs is the per-tool outer budget (timeoutMs legacy alias).
      const perToolTimeoutMs = tool === 'nuclei'
        ? (toolOptions.execTimeoutMs ?? toolOptions.timeoutMs)
        : toolOptions.timeoutMs;
      // 全体残り時間だけをツールへ渡すと、ランナー固有の上限（trivy 等）を超えて
      // ゲートエラーになるため、残り時間由来の値はツール上限で頭打ちにする。
      // 明示された per-tool timeout はそのまま渡し（上限超過はランナーに判定させる）。
      const toolMaxTimeoutMs = tool === 'trivy' ? TRIVY_MAX_TIMEOUT_MS
        : tool === 'wapiti' ? WAPITI_MAX_TIMEOUT_MS
          : Infinity;
      let effectiveTimeoutMs;
      if (typeof perToolTimeoutMs === 'number' && Number.isFinite(perToolTimeoutMs)) {
        effectiveTimeoutMs = Math.min(perToolTimeoutMs, remainingMs ?? Infinity);
      } else if (typeof remainingMs === 'number') {
        effectiveTimeoutMs = Math.min(remainingMs, toolMaxTimeoutMs);
      } else {
        effectiveTimeoutMs = undefined;
      }
      if (!Number.isFinite(effectiveTimeoutMs)) effectiveTimeoutMs = undefined;
      const ctx = { ...baseCtx, timeoutMs: effectiveTimeoutMs };

      const toolStartedAtMs = nowFn();
      const settled = Promise.resolve()
        .then(() => runners[tool](ctx))
        .then(
          (value) => ({ kind: 'value', value }),
          (error) => ({ kind: 'error', error }),
        );
      // 競合させるのは外部 signal だけにする。同意ウォッチの signal は ctx.signal
      // 経由で各ランナーへ渡すが、実行中ツールへの適用はランナー側に委ね、統括側の
      // 競合では切り捨てない（ツール境界の assertValid が rejected として集約する）。
      const racers = [settled];
      let abortListener = null;
      if (runnerSignal) {
        racers.push(new Promise((resolve) => {
          if (runnerSignal.aborted) { resolve({ kind: 'aborted' }); return; }
          abortListener = () => resolve({ kind: 'aborted' });
          runnerSignal.addEventListener('abort', abortListener, { once: true });
        }));
      }
      let timer = null;
      if (deadlineMs !== null) {
        const remaining = Math.max(0, deadlineMs - nowFn());
        racers.push(new Promise((resolve) => {
          timer = setTimeout(() => resolve({ kind: 'overall-timeout' }), remaining);
          if (typeof timer.unref === 'function') timer.unref();
        }));
      }
      const outcome = await Promise.race(racers);
      if (timer !== null) clearTimeout(timer);
      if (runnerSignal && abortListener !== null) runnerSignal.removeEventListener('abort', abortListener);
      const durationMs = Math.max(0, nowFn() - toolStartedAtMs);

      if (outcome.kind === 'aborted') {
        entries.push({
          tool, status: 'aborted', rawStatus: null,
          reason: abortReasonText(runnerSignal),
          target, durationMs, rejectedBy: null, result: null,
        });
      } else if (outcome.kind === 'overall-timeout') {
        overallTimedOut = true;
        entries.push({
          tool, status: 'timeout', rawStatus: null,
          reason: `overall timeout after ${timeoutMs} ms`,
          target, durationMs, rejectedBy: null, result: null,
        });
      } else if (outcome.kind === 'error') {
        const classified = classifyRunnerError(tool, outcome.error);
        entries.push({
          tool, status: classified.status, rawStatus: classified.rawStatus,
          reason: classified.reason, target, durationMs,
          rejectedBy: classified.status === 'rejected' ? 'runner' : null, result: null,
        });
      } else {
        const classified = classifyRunnerResult(tool, outcome.value);
        entries.push({
          tool, status: classified.status, rawStatus: classified.rawStatus,
          reason: classified.reason, target, durationMs,
          rejectedBy: classified.status === 'rejected' ? 'runner' : null,
          result: outcome.value ?? null,
        });
      }
    }
  } finally {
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
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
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
  `  --timeout-ms <n>           全体タイムアウト ミリ秒（既定: ${DEFAULT_OVERALL_TIMEOUT_MS}）`,
  '  --out <summary.json>       要約JSONの保存先（省略時は標準出力のみ）',
  '  --help, -h                 この表示',
  '',
  'Per-tool:',
  '  --testssl-port <n> --testssl-timeout-ms <n> --testssl-binary <path> --testssl-json-out <path>',
  '  --trivy-target <path> --trivy-root <path> --trivy-cache-dir <path> --trivy-output <path>',
  '  --trivy-timeout-ms <n> --trivy-severity <list> --ignore-unfixed --require-fresh-db --trivy-binary <name>',
  '  --nuclei-tag <tag> --nuclei-id <id> --nuclei-out <path> --nuclei-templates-dir <dir> --nuclei-passive-tree <dns|ssl|javascript>',
  '  --nuclei-rate-limit <n> --nuclei-timeout-ms <n> --nuclei-binary <path>',
  '  --nuclei-exec-timeout-ms <n> --nuclei-per-request-timeout-ms <n>（--nuclei-timeout-msは外側exec上限の別名）',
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
  ['--nuclei-exec-timeout-ms', 'nuclei.execTimeoutMs'], ['--nuclei-per-request-timeout-ms', 'nuclei.perRequestTimeoutMs'],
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
  'trivy.timeoutMs', 'nuclei.rateLimit', 'nuclei.timeoutMs', 'nuclei.execTimeoutMs', 'nuclei.perRequestTimeoutMs',
  'wapiti.timeoutMs', 'semgrep.timeoutMs',
]);

function setNested(opts, dottedPath, value) {
  const parts = dottedPath.split('.');
  let cursor = opts;
  for (let i = 0; i < parts.length - 1; i += 1) {
    if (cursor[parts[i]] === null || typeof cursor[parts[i]] !== 'object') cursor[parts[i]] = {};
    cursor = cursor[parts[i]];
  }
  cursor[parts[parts.length - 1]] = value;
}

function pushNested(opts, dottedPath, values) {
  const parts = dottedPath.split('.');
  let cursor = opts;
  for (let i = 0; i < parts.length - 1; i += 1) {
    if (cursor[parts[i]] === null || typeof cursor[parts[i]] !== 'object') cursor[parts[i]] = {};
    cursor = cursor[parts[i]];
  }
  const key = parts[parts.length - 1];
  if (!Array.isArray(cursor[key])) cursor[key] = [];
  cursor[key].push(...values);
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
    if (typeof raw !== 'string') throw new Error('CLI arguments must be strings');
    if (raw === '--help' || raw === '-h') { opts.help = true; continue; }
    const eq = raw.indexOf('=');
    const flag = eq === -1 ? raw : raw.slice(0, eq);
    const inlineValue = eq === -1 ? undefined : raw.slice(eq + 1);
    if (BOOLEAN_FLAGS.has(flag)) {
      if (inlineValue !== undefined) throw new Error(`flag ${flag} does not take a value`);
      setNested(opts, BOOLEAN_FLAGS.get(flag), true);
      continue;
    }
    const isValue = VALUE_FLAGS.has(flag);
    const isRepeat = REPEAT_FLAGS.has(flag);
    if (!isValue && !isRepeat) throw new Error(`unknown argument: ${raw}`);
    let value = inlineValue;
    if (value === undefined) {
      value = tokens[i + 1];
      if (value === undefined || value === '') throw new Error(`missing value for ${flag}`);
      i += 1;
    }
    if (value === '' && inlineValue !== undefined) throw new Error(`missing value for ${flag}`);
    if (isRepeat) {
      const dotted = REPEAT_FLAGS.get(flag);
      const items = value.split(',').map((s) => s.trim()).filter(Boolean);
      if (dotted === 'tools') {
        for (const tool of items) {
          if (!SUPPORTED_TOOLS.includes(tool)) throw new Error(`unknown tool: ${tool} (supported: ${SUPPORTED_TOOLS.join(', ')})`);
        }
      }
      pushNested(opts, dotted, items);
      continue;
    }
    const dotted = VALUE_FLAGS.get(flag);
    let stored = value;
    if (NUMERIC_PATHS.has(dotted)) {
      const n = Number(value);
      if (!Number.isFinite(n)) throw new Error(`${flag} must be a number: ${value}`);
      stored = n;
    } else if (dotted === 'wapiti.modules') {
      stored = value.split(',').map((s) => s.trim()).filter(Boolean);
    } else if (dotted === 'trivy.severity') {
      stored = value.split(',').map((s) => s.trim()).filter(Boolean);
    }
    setNested(opts, dotted, stored);
  }
  if (!opts.help) {
    const hasInput = Boolean(opts.host)
      || Boolean(opts.targetUrl)
      || opts.tools.length > 0
      || Boolean(opts.trivy.targetPath)
      || Boolean(opts.zap.inputPath)
      || opts.zap.launch === true
      || Boolean(opts.playwright.file)
      || opts.semgrep.targets.length > 0;
    if (!hasInput) {
      throw new Error('--host, --url, --tool, or a tool-specific target (--trivy-target / --zap-input / --playwright-file / --semgrep-target) is required');
    }
  }
  return opts;
}

export const parseCliArgs = parseArgs;

function truncateLongStrings(value) {
  if (typeof value !== 'string' || value.length <= 2000) return value;
  return `${value.slice(0, 2000)}…`;
}

/** 標準出力・ファイル保存用の要約（重い生ペイロードは件数・有無に置換する）。 */
export function summarizeForOutput(summary) {
  const tools = (summary.tools ?? []).map((entry) => {
    const { result, ...rest } = entry;
    if (result === null || typeof result !== 'object') return { ...rest, result: null };
    const {
      records, trivyJson, data, report, scan, raw, results, stderr, ...kept
    } = result;
    const summarized = { ...kept };
    delete summarized.stdout;
    if (typeof stderr === 'string' && stderr !== '') summarized.stderr = truncateLongStrings(stderr);
    if (Array.isArray(records)) summarized.recordCount = records.length;
    if (trivyJson !== null && trivyJson !== undefined) {
      summarized.trivyJsonPresent = true;
      summarized.trivyResultCount = Array.isArray(trivyJson.Results) ? trivyJson.Results.length : null;
    }
    if (data !== undefined) summarized.dataPresent = data !== null;
    if (report !== null && report !== undefined) summarized.reportPresent = true;
    if (scan !== null && scan !== undefined) summarized.scanPresent = true;
    if (typeof raw === 'string' && raw !== '') summarized.rawPresent = true;
    if (Array.isArray(results)) {
      summarized.results = results.map((item) => {
        if (item === null || typeof item !== 'object') return item;
        const { records: itemRecords, ...itemKept } = item;
        return { ...itemKept, ...(Array.isArray(itemRecords) ? { recordCount: itemRecords.length } : {}) };
      });
    }
    for (const key of Object.keys(summarized)) {
      if (typeof summarized[key] === 'string') summarized[key] = truncateLongStrings(summarized[key]);
    }
    return { ...rest, result: summarized };
  });
  return { ...summary, tools };
}

async function defaultWriteSummaryFile(summaryPath, text) {
  await writeFile(summaryPath, text, 'utf8');
}

/**
 * CLI 本体。終了コードを返す（process.exit はしない）。
 * 0=ok（not-installed / skipped を含む）, 2=rejected・使い方違反, 1=failed/timeout・要約保存失敗。
 * deps.runners / deps.writeStdout / deps.writeStderr / deps.writeSummaryFile を注入できる。
 */
export async function main(argv = process.argv.slice(2), deps = {}) {
  const writeStdout = deps.writeStdout ?? ((s) => { process.stdout.write(s); });
  const writeStderr = deps.writeStderr ?? ((s) => { process.stderr.write(s); });
  const writeSummaryFile = deps.writeSummaryFile ?? defaultWriteSummaryFile;
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    writeStderr(`${err.message}\n\n${USAGE}\n`);
    return 2;
  }
  if (opts.help) {
    writeStdout(`${USAGE}\n`);
    return 0;
  }
  const { summaryPath, ...labOptions } = opts;
  delete labOptions.help;
  let summary;
  try {
    summary = await runLab(labOptions, {
      runners: deps.runners, nowFn: deps.nowFn, timeoutMs: deps.timeoutMs,
      signal: deps.signal, consentRecord: deps.consentRecord, consentCheck: deps.consentCheck,
      consentDiagnosisKind: deps.consentDiagnosisKind, consentIntervalMs: deps.consentIntervalMs,
      consentHost: deps.consentHost,
    });
  } catch (err) {
    writeStderr(`error: ${err?.message ?? String(err)}\n`);
    return 1;
  }
  const output = summarizeForOutput(summary);
  const text = `${JSON.stringify(output, null, 2)}\n`;
  writeStdout(text);
  let exitCode = 0;
  if (summary.status === 'rejected') exitCode = 2;
  else if (summary.status === 'failed' || summary.status === 'timeout' || summary.status === 'aborted') exitCode = 1;
  if (summaryPath) {
    try {
      await writeSummaryFile(summaryPath, text);
    } catch (err) {
      writeStderr(`error: failed to write summary file ${summaryPath}: ${err?.message ?? String(err)}\n`);
      if (exitCode === 0) exitCode = 1;
    }
  }
  return exitCode;
}

const isMain = (() => {
  try {
    return Boolean(process.argv[1])
      && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
  } catch {
    return false;
  }
})();

if (isMain) {
  process.exitCode = await main(process.argv.slice(2));
}



function planTools(options, host, targetUrl) {
  const requested = Array.isArray(options.tools) && options.tools.length > 0 ? options.tools : null;
  if (requested !== null) {
    for (const tool of requested) {
      if (!SUPPORTED_TOOLS.includes(tool)) {
        const err = new RangeError(`unknown tool: ${tool} (supported: ${SUPPORTED_TOOLS.join(', ')})`);
        err.code = 'UNKNOWN_TOOL';
        throw err;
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
    case 'semgrep': return Array.isArray(o.targets) ? o.targets.join(',') : null;
    default: return ctx.host;
  }
}

function commonGateApplies(tool, toolOptions) {
  if (HOST_REQUIRED_TOOLS.has(tool)) return true;
  // ZAP 起動モードはホスト検証の対象。取込モードはレポート内全ホストを
  // ランナー自身が検証するため、統括側の共通検証では止めない。
  if (tool === 'zap') return toolOptions.allowLaunch === true || toolOptions.launch === true;
  return false;
}

function aggregateStatus(entries, anyOverallTimeout) {
  if (entries.length === 0) return 'skipped';
  if (entries.some((e) => e.status === 'rejected')) return 'rejected';
  if (entries.some((e) => e.status === 'aborted')) return 'aborted';
  if (anyOverallTimeout || entries.some((e) => e.status === 'timeout')) return 'timeout';
  if (entries.some((e) => e.status === 'failed')) return 'failed';
  if (entries.every((e) => e.status === 'skipped')) return 'skipped';
  return 'ok';
}

function countStatuses(entries) {
  const counts = { ok: 0, 'not-installed': 0, rejected: 0, failed: 0, timeout: 0, skipped: 0, total: entries.length };
  for (const entry of entries) counts[entry.status] = (counts[entry.status] ?? 0) + 1;
  return counts;
}



