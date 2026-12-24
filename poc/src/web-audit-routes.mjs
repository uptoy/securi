// 診断ルート（入力画面・診断の受付・結果の表示）。実行時動作は従来の web-audit-routes.mjs と同一に保つ。
// @types/node が無いため、node:crypto / node:dns/promises / node:buffer は文字列指定子の
// 動的読込で最小型に絞る（同期APIのため top-level await で初期化時に読む。web-signals.mts と同じ作法）。
// 未移行の web-audit.mjs は文字列指定子の動的読込で最小型に絞る
// （web-dynamic.mts と同じ作法）。移行済みの own-host.mjs / web-ui.mjs / web-report.mjs / web-passive.mjs /
// web-consent.mjs / web-consent-watch.mjs / web-consent-store.mjs（型のみ）/ web-types.mjs は
// 実行時 import のまま使う。
import { getOwnHost, getOwnTarget } from './own-host.mjs';
import { renderAuditPage } from './web-ui.mjs';
import { renderAuditHtml, renderAuditPdf } from './web-report.mjs';
import { createConsentRecord } from './web-consent.mjs';
import { ConsentWatchError } from './web-consent-watch.mjs';
import { isRecord } from './web-types.mjs';
import { parsePublicAuditTarget, validatePassiveTarget } from './web-passive.mjs';
import { hashAuditOwner } from './web-db.mjs';
import { classifySiteFromReport, SITE_KIND_FOCUS_HINTS_JA } from './web-site-classification.mjs';
import { buildUsageEvent } from './web-visitor.mjs';
import { computeLeadScore, isProposalCategory, LEAD_SCORE_RUBRIC_VERSION } from './web-sales-scoring.mjs';
import { normalizeCompanyRecord } from './web-company-enrichment.mjs';
import { diffReports, parseReport } from './web-report-diff.mjs';
function isAuditDatabaseLike(value) {
    return isRecord(value)
        && typeof value['saveJob'] === 'function'
        && typeof value['loadJobs'] === 'function'
        && typeof value['purgeExpiredJobs'] === 'function';
}
function isCreateHmacFn(value) {
    return typeof value === 'function';
}
function isRandomBytesFn(value) {
    return typeof value === 'function';
}
function isRandomUuidFn(value) {
    return typeof value === 'function';
}
function isTimingSafeEqualFn(value) {
    return typeof value === 'function';
}
const cryptoSpecifier = 'node:crypto';
const cryptoModule = await import(cryptoSpecifier);
const createHmacValue = isRecord(cryptoModule) ? cryptoModule['createHmac'] : undefined;
if (!isCreateHmacFn(createHmacValue)) {
    throw new TypeError('node:crypto の createHmac を取得できませんでした');
}
const createHmac = createHmacValue;
const randomBytesValue = isRecord(cryptoModule) ? cryptoModule['randomBytes'] : undefined;
if (!isRandomBytesFn(randomBytesValue)) {
    throw new TypeError('node:crypto の randomBytes を取得できませんでした');
}
const randomBytes = randomBytesValue;
const randomUuidValue = isRecord(cryptoModule) ? cryptoModule['randomUUID'] : undefined;
if (!isRandomUuidFn(randomUuidValue)) {
    throw new TypeError('node:crypto の randomUUID を取得できませんでした');
}
const randomUUID = randomUuidValue;
const timingSafeEqualValue = isRecord(cryptoModule) ? cryptoModule['timingSafeEqual'] : undefined;
if (!isTimingSafeEqualFn(timingSafeEqualValue)) {
    throw new TypeError('node:crypto の timingSafeEqual を取得できませんでした');
}
const timingSafeEqual = timingSafeEqualValue;
function isResolverCtor(value) {
    return typeof value === 'function';
}
const dnsSpecifier = 'node:dns/promises';
const dnsModule = await import(dnsSpecifier);
const resolverValue = isRecord(dnsModule) ? dnsModule['Resolver'] : undefined;
if (!isResolverCtor(resolverValue)) {
    throw new TypeError('node:dns/promises の Resolver を取得できませんでした');
}
const Resolver = resolverValue;
function isBufferLike(value) {
    return typeof value === 'function';
}
const bufferSpecifier = 'node:buffer';
const bufferModule = await import(bufferSpecifier);
const bufferValue = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (!isBufferLike(bufferValue)) {
    throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
const nodeBuffer = bufferValue;
function isDiagnosticPhases(value) {
    return isRecord(value) && Object.values(value).every((label) => typeof label === 'string');
}
function isCreateWebAuditFn(value) {
    return typeof value === 'function';
}
const webAuditSpecifier = './web-audit.mjs';
const webAuditModule = await import(webAuditSpecifier);
const diagnosticPhasesValue = isRecord(webAuditModule) ? webAuditModule['WEB_DIAGNOSTIC_PHASES'] : undefined;
if (!isDiagnosticPhases(diagnosticPhasesValue)) {
    throw new TypeError('./web-audit.mjs の WEB_DIAGNOSTIC_PHASES を取得できませんでした');
}
const phases = diagnosticPhasesValue;
const createWebAuditValue = isRecord(webAuditModule) ? webAuditModule['createWebAudit'] : undefined;
if (!isCreateWebAuditFn(createWebAuditValue)) {
    throw new TypeError('./web-audit.mjs の createWebAudit を取得できませんでした');
}
const createWebAudit = createWebAuditValue;
/**
 * 診断要求者の役割（一般利用者 / 診断担当者 / 管理者）。
 * 割り当ては Basic 認証の資格情報ファイルではなく、別のサーバー設定で行う。
 */
export const ACTOR_ROLES = ['user', 'operator', 'admin'];
const actorRoleSet = new Set(ACTOR_ROLES);
function isActorRole(value) {
    return typeof value === 'string' && actorRoleSet.has(value);
}
/** 設定された役割があればそれを、無ければ最小権限の 'user' を返す。型に合わない設定値は例外にする。 */
export function resolveActorRole(owner, roleByOwner) {
    if (roleByOwner === undefined)
        return 'user';
    if (!isRecord(roleByOwner)) {
        throw new TypeError('Invalid actor role configuration.');
    }
    if (typeof owner !== 'string' || !Object.hasOwn(roleByOwner, owner))
        return 'user';
    const role = roleByOwner[owner];
    if (!isActorRole(role)) {
        throw new TypeError('Invalid actor role configuration.');
    }
    return role;
}
function assertValidRoleByOwner(roleByOwner) {
    if (roleByOwner === undefined)
        return;
    if (!isRecord(roleByOwner)) {
        throw new TypeError('Invalid actor role configuration.');
    }
    for (const role of Object.values(roleByOwner)) {
        if (!isActorRole(role)) {
            throw new TypeError('Invalid actor role configuration.');
        }
    }
}
const idRoute = /^\/results\/([0-9a-f-]{36})(?:\/(report\.html|report\.pdf|run|status|cancel))?$/;
const dashboardCsp = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'";
const auditIntervalMs = 10_000;
const maxJobs = 20;
const retentionMs = 30 * 60 * 1000;
const maxJobRetentionMs = 30 * 24 * 60 * 60 * 1000;
/** 保持期間を画面表示用の短い表記へ寄せる (30分 / 2時間 / 30日)。 */
export function formatJobRetentionLabel(ms) {
    if (ms % 86_400_000 === 0)
        return `${String(ms / 86_400_000)}日`;
    if (ms % 3_600_000 === 0)
        return `${String(ms / 3_600_000)}時間`;
    return `${String(Math.round(ms / 60_000))}分`;
}
const REGISTERED_MODES = new Set(['simple', 'detailed']);
const FORM_MODES = new Set([...REGISTERED_MODES, 'public', 'verified', 'challenge', 'honkaku']);
// Mirrors CONSENT_DENIAL_REASONS in web-consent-store.mjs; only these
// reasons earn a denial-log row, stale/check failures do not.
const consentDenialReasons = new Set([
    'invalid-record', 'invalid-now', 'revoked', 'not-yet-valid', 'expired',
    'host-excluded', 'host-not-in-scope', 'diagnosis-kind-not-allowed',
]);
const defaultConsentTtlMs = 24 * 60 * 60 * 1000;
function isConsentDenialReason(reason) {
    return reason !== null && consentDenialReasons.has(reason);
}
const focusScript = `'use strict';
try {
  if (sessionStorage.getItem('securi-focus-result') === '1') {
    sessionStorage.removeItem('securi-focus-result');
    const heading = document.querySelector('main h1');
    if (heading) { heading.setAttribute('tabindex', '-1'); heading.focus(); }
  }
} catch {}
`;
const progressScript = `'use strict';
const panel = document.querySelector('[data-audit-progress]');
if (panel) {
  const progress = panel.querySelector('progress');
  const label = panel.querySelector('[role=status]');
  const steps = Array.from(panel.querySelectorAll('[data-audit-step]'));
  const count = panel.querySelector('[data-audit-count]');
  const elapsed = panel.querySelector('[data-audit-elapsed]');
  const started = performance.now();
  let failures = 0;
  const markFocus = () => { try { sessionStorage.setItem('securi-focus-result', '1'); } catch {} };
  const updateElapsed = () => {
    if (!elapsed) return;
    const seconds = Math.floor((performance.now() - started) / 1000);
    elapsed.textContent = seconds >= 60 ? '経過時間 ' + String(Math.floor(seconds / 60)) + '分' + String(seconds % 60) + '秒' : '経過時間 ' + String(seconds) + '秒';
  };
  const maxPollingMs = 30 * 60_000;
  let timer;
  let stopped = false;
  const stop = () => {
    stopped = true;
    clearTimeout(timer);
  };
  const refresh = async () => {
    if (stopped) return;
    if (performance.now() - started >= maxPollingMs) {
      label.textContent = '進捗の取得を終了しました。結果を確認するにはページを再読み込みしてください。';
      stop();
      return;
    }
    try {
      const response = await fetch(location.pathname + '/status', { signal: AbortSignal.timeout(4000) });
      if (response.status === 401 || response.status === 404) {
        label.textContent = '診断情報を取得できませんでした。トップページから再試行してください。';
        stop();
        return;
      }
      if (response.ok) {
        const status = await response.json();
        failures = 0;
        if (status.state === 'completed' || status.state === 'failed') {
          stop();
          markFocus();
          location.reload();
          return;
        }
        if (status.message && label.textContent !== status.message) label.textContent = status.message;
        const completed = steps.filter(step => Number(step.dataset.auditStep) < status.step).length;
        progress.value = completed;
        if (count) count.textContent = String(completed) + '／' + String(steps.length) + ' 段階が完了';
        updateElapsed();
        for (const step of steps) {
          const stepNumber = Number(step.dataset.auditStep);
          if (stepNumber === status.step) step.setAttribute('aria-current', 'step');
          else step.removeAttribute('aria-current');
          const base = step.dataset.auditStepLabel || step.textContent.replace(/^(✓\s*)/, '').replace(/（現在）$/, '');
          step.textContent = (stepNumber < status.step ? '✓ ' : '') + base + (stepNumber === status.step ? '（現在）' : '');
        }
      }
    } catch {
      failures += 1;
      if (failures >= 3) label.textContent = '接続が不安定です。自動更新を続けます。画面を再読み込みしても問題ありません。';
      updateElapsed();
    }
    if (!stopped) timer = setTimeout(refresh, performance.now() - started < 30_000 ? 1_000 : 5_000);
  };
  timer = setTimeout(refresh, 500);
  if (panel.dataset.auditProgress === 'queued') {
    fetch(location.pathname + '/run', { method: 'POST', redirect: 'manual' }).then(response => {
      if (response.type === 'opaqueredirect') {
        stop();
        markFocus();
        location.reload();
      } else {
        label.textContent = '診断を開始できませんでした。ページを再読み込みしてください。';
      }
    }).catch(() => {
      label.textContent = '開始時の応答を受信できませんでした。診断の状態を確認しています。';
    });
  }
}
`;
function sleep(ms) {
    return new Promise((resolve) => { setTimeout(resolve, ms); });
}
/** エラーから Retry-After 相当を取り出す (ms、上限60秒)。数値プロパティと秒数文字列ヘッダに対応する。 */
function retryAfterMsFrom(error) {
    const capMs = 60_000;
    const fromRecord = (value) => {
        if (!isRecord(value))
            return undefined;
        const direct = value['retryAfterMs'];
        if (typeof direct === 'number' && Number.isFinite(direct) && direct >= 0) {
            return Math.min(Math.floor(direct), capMs);
        }
        const headers = value['headers'];
        if (isRecord(headers)) {
            const raw = headers['retry-after'] ?? headers['Retry-After'];
            if (typeof raw === 'string' && /^\d{1,6}$/.test(raw.trim())) {
                return Math.min(Number(raw.trim()) * 1000, capMs);
            }
        }
        return undefined;
    };
    return fromRecord(error) ?? (isRecord(error) ? fromRecord(error['cause']) : undefined);
}
/** AbortSignal で起こせる sleep。シグナルが発火したら残り時間を待たずに戻る (呼び出し側が印で判定する)。 */
function sleepWithAbort(ms, signal) {
    if (ms <= 0)
        return Promise.resolve();
    if (signal === undefined)
        return sleep(ms);
    if (signal.aborted)
        return Promise.resolve();
    return new Promise((resolve) => {
        const onAbort = () => {
            clearTimeout(timer);
            resolve();
        };
        const timer = setTimeout(() => {
            signal.removeEventListener('abort', onAbort);
            resolve();
        }, ms);
        signal.addEventListener('abort', onAbort, { once: true });
        if (signal.aborted)
            onAbort();
    });
}
/** ジョブシグナルで診断Promiseを打ち切るレース。signal を無視する部品でもスロットを解放できる。 */
async function raceWithJobSignal(promise, signal) {
    if (signal === undefined)
        return promise;
    if (signal.aborted)
        throw new Error('診断が中断されました。');
    return new Promise((resolve, reject) => {
        const onAbort = () => {
            const error = new Error('診断が中断されました。');
            error.name = 'AbortError';
            reject(error);
        };
        signal.addEventListener('abort', onAbort, { once: true });
        promise.then((value) => { signal.removeEventListener('abort', onAbort); resolve(value); }, (error) => { signal.removeEventListener('abort', onAbort); reject(error instanceof Error ? error : new Error('診断が中断されました。')); });
    });
}
function redirect(response, id) {
    response.writeHead(303, { Location: '/results/' + id });
    response.end();
}
function html(response, status, body, headOnly = false) {
    response.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': dashboardCsp, 'Referrer-Policy': 'same-origin', 'X-Content-Type-Options': 'nosniff' });
    response.end(headOnly ? undefined : body);
}
async function readTarget(request) {
    if (request.headersDistinct['content-type']?.length !== 1
        || request.headers['content-type']?.split(';')[0]?.trim() !== 'application/x-www-form-urlencoded') {
        throw new Error('Invalid form.');
    }
    const chunks = [];
    let length = 0;
    for await (const chunk of request) {
        length += chunk.length;
        if (length > 2048) {
            // Returning out of the iterator destroys the request. Never continue reading an oversized body.
            throw new Error('Oversized form.');
        }
        chunks.push(chunk);
    }
    const form = new URLSearchParams(nodeBuffer.concat(chunks).toString('utf8'));
    const values = form.getAll('url');
    if (values.length !== 1)
        throw new Error('Invalid form.');
    const modes = form.getAll('mode');
    if (modes.length > 1)
        throw new Error('Invalid form.');
    const urlValue = values[0];
    if (urlValue === undefined)
        throw new Error('Invalid form.');
    return { url: urlValue, mode: modes[0], consent: form.getAll('consent') };
}
// 入口の URL 正規化（全モード共通）。空白を除き、スキームが無ければ https:// を補い、
// URL として解釈してホスト名だけを取り出す（IDN は punycode 化され、大文字は小文字化される）。
// パス・クエリ・フラグメントは対象判定には使わない。厳格な構文検証は
// parsePublicAuditTarget に任せる（IP リテラル・単一ラベル・末尾ドット等を拒否）。
// 既定ポート（https の 443、http の 80）は URL が落とすため受理し、それ以外は拒否する。
function normalizeWebTarget(raw) {
    const value = raw.trim();
    if (!value)
        throw new Error('Invalid URL.');
    const input = new URL(value.includes('://') ? value : 'https://' + value);
    if (!['https:', 'http:'].includes(input.protocol) || input.username || input.password || input.port) {
        throw new Error('Invalid URL.');
    }
    if (!input.hostname)
        throw new Error('Invalid URL.');
    return parsePublicAuditTarget('https://' + input.hostname + '/');
}
function isConsentStoreCandidate(value) {
    if (value === null || typeof value !== 'object')
        return false;
    return typeof Reflect.get(value, 'loadByHost') === 'function'
        && typeof Reflect.get(value, 'getById') === 'function'
        && typeof Reflect.get(value, 'add') === 'function';
}
function isDiagnosticLease(value) {
    if (value === null || (typeof value !== 'object' && typeof value !== 'function'))
        return false;
    const idValue = Reflect.get(value, 'id');
    const releaseValue = Reflect.get(value, 'release');
    return typeof idValue === 'string' && idValue.length > 0 && typeof releaseValue === 'function';
}
const auditMetricCounts = {
    started: new Map(), completed: new Map(), failed: new Map(), pdf: new Map(),
};
function isMetricStderrLike(value) {
    return isRecord(value) && typeof value['write'] === 'function';
}
function bumpAuditMetric(event, mode) {
    const key = mode !== undefined && mode !== '' ? mode : 'unspecified';
    const counts = auditMetricCounts[event];
    const next = (counts.get(key) ?? 0) + 1;
    counts.set(key, next);
    const proc = globalThis.process;
    const stderr = isRecord(proc) ? proc['stderr'] : undefined;
    if (isMetricStderrLike(stderr)) {
        try {
            stderr.write(`securi_metric event=${event} mode=${key} count=${String(next)}\n`);
        }
        catch { /* ログ失敗で診断を壊さない */ }
    }
}
/** 運用ログ1行を stderr へ出す (失敗しても呼び出し側を壊さない)。秘密・内部詳細を含まない文面でのみ使う。 */
function writeAuditLogLine(line) {
    const proc = globalThis.process;
    const stderr = isRecord(proc) ? proc['stderr'] : undefined;
    if (isMetricStderrLike(stderr)) {
        try {
            stderr.write(line);
        }
        catch { /* ログ失敗で診断を壊さない */ }
    }
}
export function buildDailyJobStatistics(rows) {
    const byDay = new Map();
    for (const row of rows) {
        const day = new Date(row.createdAt).toISOString().slice(0, 10);
        const list = byDay.get(day) ?? [];
        list.push(row);
        byDay.set(day, list);
    }
    return [...byDay.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([day, dayRows]) => {
        if (dayRows.length < 5) {
            return {
                day, started: null, completed: null, failed: null,
                medianDurationMs: null, p95DurationMs: null, byMode: null, suppressed: true,
            };
        }
        const durations = dayRows
            .filter((row) => row.state === 'completed' && row.finishedAt !== undefined && row.finishedAt >= row.createdAt)
            .map((row) => (row.finishedAt ?? row.createdAt) - row.createdAt)
            .sort((a, b) => a - b);
        const medianDurationMs = durations.length === 0
            ? null
            : durations[Math.floor(durations.length / 2)] ?? null;
        const p95DurationMs = durations.length === 0
            ? null
            : durations[Math.min(durations.length - 1, Math.ceil(durations.length * 0.95) - 1)] ?? null;
        const byMode = {};
        for (const row of dayRows) {
            const key = row.mode !== undefined && row.mode !== '' ? row.mode : 'unspecified';
            const current = byMode[key] ?? { started: 0, completed: 0, failed: 0 };
            byMode[key] = {
                started: current.started + 1,
                completed: current.completed + (row.state === 'completed' ? 1 : 0),
                failed: current.failed + (row.state === 'failed' ? 1 : 0),
            };
        }
        return {
            day,
            started: dayRows.length,
            completed: dayRows.filter((row) => row.state === 'completed').length,
            failed: dayRows.filter((row) => row.state === 'failed').length,
            medianDurationMs,
            p95DurationMs,
            byMode,
            suppressed: false,
        };
    });
}
export function auditMetricsSnapshot() {
    const snapshot = { started: {}, completed: {}, failed: {}, pdf: {} };
    const events = ['started', 'completed', 'failed', 'pdf'];
    for (const event of events) {
        snapshot[event] = Object.fromEntries(auditMetricCounts[event]);
    }
    return snapshot;
}
function jsonResponse(response, status, value, headOnly = false) {
    response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    response.end(headOnly ? undefined : JSON.stringify(value));
}
async function readJsonBody(request) {
    // CRM (JSON API) の POST は Content-Type application/json を必須とする
    // (単純リクエスト型の CSRF を Content-Type でも弾く。Origin 検証と併用)。
    if (request.headersDistinct['content-type']?.length !== 1
        || request.headers['content-type']?.split(';')[0]?.trim().toLowerCase() !== 'application/json') {
        return null;
    }
    const chunks = [];
    let length = 0;
    for await (const chunk of request) {
        length += chunk.length;
        if (length > 65_536)
            return null;
        chunks.push(chunk);
    }
    try {
        const parsed = JSON.parse(nodeBuffer.concat(chunks).toString('utf8'));
        return isRecord(parsed) ? parsed : null;
    }
    catch {
        return null;
    }
}
function optionalStringField(body, key, maxLength) {
    const value = body[key];
    if (value === undefined || value === null)
        return undefined;
    if (typeof value !== 'string')
        throw new TypeError(`Field ${key} must be a string.`);
    const text = value.trim().slice(0, maxLength);
    return text !== '' ? text : undefined;
}
function requiredStringField(body, key, maxLength) {
    const value = optionalStringField(body, key, maxLength);
    if (value === undefined)
        throw new TypeError(`Field ${key} is required.`);
    return value;
}
function optionalIntField(body, key) {
    const value = body[key];
    if (value === undefined || value === null)
        return null;
    if (typeof value !== 'number' || !Number.isInteger(value)) {
        throw new TypeError(`Field ${key} must be an integer.`);
    }
    return value;
}
/** レポートの評価基準版を取り出す (比較の同一条件判定用)。 */
function reportMethodVersion(report) {
    if (!isRecord(report))
        return 'unknown';
    const summary = report['summary'];
    if (isRecord(summary) && typeof summary['methodVersion'] === 'string')
        return summary['methodVersion'];
    return 'unknown';
}
/**
 * 前回診断との差分 (同一方式・同一評価基準のときだけ)。版が食い違う場合は null。
 * 差分は状態変化の一覧として表し、スコアにはしない。
 */
function buildJobComparison(beforeReport, afterReport) {
    if (reportMethodVersion(beforeReport) !== reportMethodVersion(afterReport))
        return null;
    let afterIds;
    try {
        afterIds = parseReport(afterReport).checks.map((check) => check.id);
    }
    catch {
        return null;
    }
    const diff = diffReports(beforeReport, afterReport, { afterEvaluatedIds: afterIds });
    const labels = {
        added: '新たな問題',
        resolved: '改善済み',
        unverified: '判定不能に変化',
        'status-change': '状態が変化',
        'severity-change': '重要度が変化',
    };
    const entries = diff.changes.map((change) => {
        const label = labels[change.kind] ?? '変化';
        if (change.kind === 'status-change') {
            return `${label}: ${change.id}（${change.from} → ${change.to}）`;
        }
        if (change.kind === 'severity-change') {
            return `${label}: ${change.id}`;
        }
        return `${label}: ${change.id}（${change.status}）`;
    });
    const capped = entries.slice(0, 30);
    return {
        entries: capped,
        coverageBefore: diff.summary.before.coverage,
        coverageAfter: diff.summary.after.coverage,
        truncated: Math.max(0, entries.length - capped.length),
    };
}
function buildAdminDashboardHtml(input) {
    const maxStarted = input.days.reduce((max, day) => Math.max(max, day.started ?? 0), 1);
    const rows = input.days.map((day) => {
        const width = day.suppressed ? 0 : Math.round(((day.started ?? 0) / maxStarted) * 100);
        const cells = day.suppressed
            ? '<td colspan="5">少数集計のため表示しません</td>'
            : `<td>${String(day.started)}</td><td>${String(day.completed)}</td><td>${String(day.failed)}</td><td>${day.medianDurationMs === null ? '-' : `${String(day.medianDurationMs)}ms`}</td><td>${day.p95DurationMs === null ? '-' : `${String(day.p95DurationMs)}ms`}</td>`;
        return `<tr><td>${day.day}</td>${cells}</tr><tr><td colspan="6"><div class="bar" style="width:${String(width)}%"></div></td></tr>`;
    }).join('');
    const queueText = Object.entries(input.queue)
        .map(([state, count]) => `${state}: ${String(count)}`)
        .join(' / ');
    return `<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>Securi 管理ダッシュボード</title><style>body{font-family:system-ui,sans-serif;margin:2rem;line-height:1.6}.bar{height:10px;background:#2563eb;min-width:2px}table{border-collapse:collapse}td,th{border:1px solid #999;padding:.3rem .6rem}</style></head><body><h1>Securi 管理ダッシュボード</h1><p>稼働時間: ${String(Math.round(input.uptimeMs / 1000))}秒 / DB: ${String(input.storage.dbBytes)} bytes / WAL: ${String(input.storage.walBytes)} bytes / 現在のジョブ: ${queueText}</p><table><thead><tr><th>日付</th><th>開始</th><th>完了</th><th>失敗</th><th>所要時間 中央値</th><th>P95</th></tr></thead><tbody>${rows}</tbody></table><p>CRMは /admin/crm/companies、集計JSONは /admin/statistics（管理者のみ）。</p></body></html>`;
}
function latestLeadScore(db, companyId) {
    const scores = db.loadLeadScores(companyId);
    const last = scores[scores.length - 1];
    if (last === undefined)
        return null;
    return computeLeadScore({
        improvementNeed: last.improvementNeed ?? null,
        eol: last.eol ?? null,
        refreshNeed: last.refreshNeed ?? null,
        scaleFit: last.scaleFit ?? null,
        specialtyFit: last.specialtyFit ?? null,
        explicitInterest: last.explicitInterest ?? null,
    });
}
export function createAuditRoutes({ allowPublicChecks = false, allowPublicLookup = false, proofSecret, reportAudience = 'internal', verificationOrigin, inspectOwnScripts = false, validateDnssec, inspectModernTls = false, inspectCrawl = false, crawlMaxPages, replayOwnPage, tlsReference, offlineRevocation, inspectWebCheck = false, webCheck, webCheckFetchJson, webCheckBaseUrl, webCheckTimeoutMs, webCheckDeadlineMs, beginDiagnosticLease, makeProofResolver = () => new Resolver(), allowedHosts, origin, audit, dkimByHost, advisories, productAdvisories, kevCatalog, lifecycle, localPsbl, feodo, carpathian, refreshCarpathian, consentStore, consentIntervalMs, consentTtlMs, roleByOwner, publicAccess = false, database, jobRetentionMs, visitorEventsEnabled = false, diagnosticSuspended, jobDeadlineMs, auditIntervalMs: auditIntervalOption }) {
    assertValidRoleByOwner(roleByOwner);
    if (reportAudience !== 'internal' && reportAudience !== 'external')
        throw new Error('Unknown report audience.');
    const effectiveAudience = publicAccess ? 'external' : reportAudience;
    if (beginDiagnosticLease !== undefined && typeof beginDiagnosticLease !== 'function') {
        throw new Error('A diagnostic lease callback must be a function.');
    }
    if (diagnosticSuspended !== undefined && typeof diagnosticSuspended !== 'function') {
        throw new TypeError('Invalid diagnostic kill-switch configuration.');
    }
    if (jobDeadlineMs !== undefined && (!Number.isInteger(jobDeadlineMs) || jobDeadlineMs < 1000 || jobDeadlineMs > 3_600_000)) {
        throw new TypeError('Invalid job deadline configuration.');
    }
    if (auditIntervalOption !== undefined && (!Number.isInteger(auditIntervalOption) || auditIntervalOption < 0 || auditIntervalOption > 60_000)) {
        throw new TypeError('Invalid audit interval configuration.');
    }
    const effectiveJobDeadlineMs = jobDeadlineMs ?? 600_000;
    const startIntervalMs = auditIntervalOption ?? auditIntervalMs;
    const isSuspended = () => diagnosticSuspended !== undefined && diagnosticSuspended();
    // R09-01/M-2: startup validation (isConsentStoreCandidate) requires
    // loadByHost (diagnosis-kind finder), getById (run-time getter) and
    // add (checkbox attestation) up front, so a partial store fails at
    // factory time instead of mid-request. appendDenial stays optional.
    const consentStoreCandidate = consentStore;
    if (consentStoreCandidate !== undefined && !isConsentStoreCandidate(consentStoreCandidate)) {
        throw new TypeError('Invalid consent store configuration.');
    }
    // T-001: 公開アクセスでは同意ストア必須。未設定配線は起動時例外で止める
    // (従来はストア無し=同意検証なしで無条件に受理される迂回があった)。
    if (publicAccess && consentStoreCandidate === undefined) {
        throw new Error('Public access requires a consent store: consent verification must never be skipped in public mode.');
    }
    if (database !== undefined && !isAuditDatabaseLike(database)) {
        throw new TypeError('Invalid audit database configuration.');
    }
    if (jobRetentionMs !== undefined
        && (!Number.isInteger(jobRetentionMs) || jobRetentionMs < 1000 || jobRetentionMs > maxJobRetentionMs)) {
        throw new TypeError('Invalid job retention configuration.');
    }
    const effectiveRetentionMs = jobRetentionMs ?? retentionMs;
    if (effectiveRetentionMs > retentionMs && database === undefined) {
        throw new Error('Job retention longer than 30 minutes requires the audit database.');
    }
    if (typeof visitorEventsEnabled !== 'boolean') {
        throw new TypeError('Invalid visitor events configuration.');
    }
    if (consentTtlMs !== undefined && (!Number.isInteger(consentTtlMs) || consentTtlMs < 1)) {
        throw new TypeError('Invalid consent TTL configuration.');
    }
    const parsedOrigin = new URL(origin);
    if (parsedOrigin.origin !== origin || (parsedOrigin.protocol !== 'https:'
        && !(parsedOrigin.protocol === 'http:' && parsedOrigin.hostname === '127.0.0.1'))) {
        throw new Error('An exact audit origin is required.');
    }
    const verification = verificationOrigin === undefined ? null : new URL(verificationOrigin);
    if (verification && (verification.protocol !== 'https:' || verification.origin !== verificationOrigin
        || !verification.hostname.endsWith('.run.app') || !verification.hostname.includes('---'))) {
        throw new Error('An exact tagged Cloud Run verification origin is required.');
    }
    const acceptsFormOrigin = (request) => {
        if (request.headersDistinct['origin']?.length !== 1)
            return false;
        const supplied = request.headers['origin'];
        return supplied === origin || Boolean(verification && supplied === verification.origin
            && request.headers['host'] === verification.host);
    };
    if (!Array.isArray(allowedHosts) || !allowedHosts.length || allowedHosts.length > 20
        || allowedHosts.some((host) => validatePassiveTarget('https://' + host + '/', [host]) !== 'https://' + host + '/')) {
        throw new Error('An exact diagnosis allowlist is required.');
    }
    // An injected audit bypasses every forwarded flag below, Web-Check included.
    const runAudit = audit ?? createWebAudit({ allowedHosts, dkimByHost, advisories, productAdvisories, kevCatalog, lifecycle, localPsbl, feodo, carpathian, refreshCarpathian, inspectOwnScripts, validateDnssec, inspectModernTls, inspectCrawl, crawlMaxPages, replayOwnPage, tlsReference, offlineRevocation, inspectWebCheck, webCheck, webCheckFetchJson, webCheckBaseUrl, webCheckTimeoutMs, webCheckDeadlineMs, consentIntervalMs });
    const jobs = new Map();
    const factoryStartedAt = Date.now();
    // SQLite 永続化: 作成・完了・終了処理の各地点から upsert する。保存に失敗
    // しても診断は壊さない (インメモリの状態が正本のまま)。
    const persistRecord = (record) => {
        if (database === undefined)
            return;
        try {
            database.saveJob({
                id: record.id,
                owner: record.owner,
                ...(record.ownerHash !== undefined ? { ownerHash: record.ownerHash } : {}),
                target: record.target,
                ...(record.mode !== undefined ? { mode: record.mode } : {}),
                state: record.state,
                ...(record.phase !== undefined ? { phase: record.phase } : {}),
                ...(record.error !== undefined ? { error: record.error } : {}),
                ...(record.consentId !== undefined ? { consentId: record.consentId } : {}),
                createdAt: record.createdAt,
                expires: record.expires,
                ...(record.state === 'completed' || record.state === 'failed'
                    ? { finishedAt: Date.now() }
                    : {}),
                ...(record.report !== undefined ? { reportJson: JSON.stringify(record.report) } : {}),
                ...(record.pdf !== undefined ? { pdf: record.pdf } : {}),
            });
        }
        catch {
            writeAuditLogLine(`securi_audit_persist_failed id=${record.id} state=${record.state}\n`);
        }
    };
    const ownerMatches = (record, owner) => record.owner === owner
        || (record.ownerHash !== undefined && hashAuditOwner(owner) === record.ownerHash);
    const restartInterruptedError = 'サーバーの再起動により診断が中断されました。時間をおいて最初からお試しください。';
    if (database !== undefined) {
        // 再起動時は完了済みジョブだけを復旧する。実行中だったものは中断として
        // 失敗に倒し、期限切れは読み込まない。所有者はハッシュで照合するため
        // 生の所有者文字列 (公開モードでは署名済みトークン) は復元できない。
        const restoreNow = Date.now();
        for (const stored of database.loadJobs()) {
            if (stored.expires < restoreNow)
                continue;
            const interrupted = stored.state === 'queued' || stored.state === 'running';
            let restoredReport;
            if (stored.reportJson !== undefined) {
                try {
                    restoredReport = JSON.parse(stored.reportJson);
                    // 保存データの構造検証 (checks の id/status/severity)。不正なら復元しない。
                    parseReport(restoredReport);
                }
                catch {
                    restoredReport = undefined;
                }
            }
            jobs.set(stored.id, {
                id: stored.id,
                owner: '',
                ownerHash: stored.ownerHash,
                target: stored.target,
                ...(stored.mode !== undefined ? { mode: stored.mode } : {}),
                state: interrupted || stored.state !== 'completed' ? 'failed' : 'completed',
                expires: stored.expires,
                createdAt: stored.createdAt,
                ...(stored.consentId !== undefined ? { consentId: stored.consentId } : {}),
                ...(stored.phase !== undefined ? { phase: stored.phase } : {}),
                ...(interrupted
                    ? { error: restartInterruptedError }
                    : stored.error !== undefined ? { error: stored.error } : {}),
                ...(restoredReport !== undefined ? { report: restoredReport } : {}),
                ...(stored.pdf !== undefined ? { pdf: stored.pdf } : {}),
            });
        }
        database.purgeExpiredJobs(restoreNow);
        if (typeof database.purgeUsageEventsBefore === 'function') {
            database.purgeUsageEventsBefore(restoreNow - 90 * 86_400_000);
        }
        if (typeof database.purgeConsentDenialsBefore === 'function') {
            database.purgeConsentDenialsBefore(new Date(restoreNow - 180 * 86_400_000).toISOString());
        }
        // T-026: 起動時だけでなく定期的に掃除する (常駐運用でのDB肥大を抑える)。
        // 期限切れqueuedのfailed化もここで行う。失敗は診断を壊さず次回へ持ち越す。
        const purgeTimer = setInterval(() => {
            const purgeNow = Date.now();
            try {
                failExpiredQueuedJobs(purgeNow);
                database.purgeExpiredJobs(purgeNow);
                if (typeof database.purgeUsageEventsBefore === 'function') {
                    database.purgeUsageEventsBefore(purgeNow - 90 * 86_400_000);
                }
                if (typeof database.purgeConsentDenialsBefore === 'function') {
                    database.purgeConsentDenialsBefore(new Date(purgeNow - 180 * 86_400_000).toISOString());
                }
            }
            catch {
                writeAuditLogLine('securi_audit_periodic_purge_failed\n');
            }
        }, 10 * 60 * 1000);
        purgeTimer.unref();
    }
    const recordVisitorEvent = (meta, eventOwner, eventName, eventMode) => {
        if (!visitorEventsEnabled || database === undefined)
            return;
        try {
            database.recordUsageEvent(buildUsageEvent({
                ts: Date.now(),
                owner: eventOwner,
                event: eventName,
                ...(eventMode !== undefined ? { mode: eventMode } : {}),
                ...(meta?.userAgent !== undefined ? { userAgent: meta.userAgent } : {}),
                ...(meta?.referrer !== undefined ? { referrer: meta.referrer } : {}),
            }));
        }
        catch { /* 収集の失敗で診断を壊さない */ }
    };
    const finishRecord = (record, state) => {
        record.state = state;
        persistRecord(record);
        recordVisitorEvent(record.visitorMeta, record.owner, state === 'completed' ? 'diagnosis-completed' : 'diagnosis-failed', record.mode);
        bumpAuditMetric(state, record.mode);
    };
    // IP単位の受付制限 (一般公開時): 直前1分あたりの診断受付を上限で抑える。
    // 全体制御は maxJobs と単一実行スロット、ホスト単位は診断リースが担う。
    // 前段プロキシ (Caddy) が付ける X-Forwarded-For の全行を連結し末尾を信頼する
    // (本番はループバック公開+前段経由が前提。公開時はIPが取れない接続を拒否する)。
    const admissionWindowMs = 60_000;
    const admissionMaxPerIp = 12;
    const admissionLog = new Map();
    const clientIpKey = (request) => {
        // XFF の末尾だけを信頼する (前段プロキシが実IPを末尾へ追記し、先頭値は
        // クライアントが詐称できる)。ただし信頼するのはリモートアドレスが
        // ループバック (同機前段プロキシ経由) のときだけに限る。それ以外は
        // 詐称可能な XFF を捨て、ソケットの実IPをキーにする。実IPが取れない
        // 場合は 'direct' に倒れ、公開時は admissionLimited が拒否する (従来どおり)。
        const remote = request.socket?.remoteAddress;
        const normalizedRemote = remote !== undefined && remote.toLowerCase().startsWith('::ffff:')
            ? remote.slice('::ffff:'.length)
            : (remote ?? '');
        const isLoopbackRemote = normalizedRemote === '::1' || normalizedRemote.startsWith('127.');
        if (isLoopbackRemote) {
            const forwarded = (request.headersDistinct['x-forwarded-for'] ?? []).join(',');
            const last = forwarded.split(',').pop()?.trim() ?? '';
            return /^[0-9a-fA-F.:[\]-]{2,64}$/.test(last) ? last : 'direct';
        }
        return remote !== undefined && /^[0-9a-fA-F.:[\]-]{2,64}$/.test(remote) ? remote : 'direct';
    };
    // 一般公開時はサーバー発行の推測困難なクライアントトークンで利用者を分離する。
    // IPだけでは同一NAT配下の他人同士が同一ownerになり結果・同意・枠を共有してしまうため、
    // トークンを所有者の主キーとし、IPは受付制限 (admissionLimited) の信号としてのみ残す。
    // トークンはサーバー秘密で署名した無作為値のみを認め (クライアント提案値の固定化を防ぎ)、
    // 秘密はプロセス毎に生成する (再起動でジョブと同時に失効する。保存中ジョブも揮発性)。
    const publicTokenSecret = randomBytes(32);
    const clientTokenRandom = (request) => {
        const cookieHeader = request.headers['cookie'];
        if (cookieHeader === undefined)
            return null;
        for (const pair of cookieHeader.split(';')) {
            const trimmed = pair.trim();
            if (!trimmed.startsWith('securi_client='))
                continue;
            const value = trimmed.slice('securi_client='.length);
            const match = /^([0-9a-f]{32})\.([0-9a-f]{64})$/.exec(value);
            if (match === null)
                return null;
            const randomPart = match[1];
            const signature = match[2];
            if (randomPart === undefined || signature === undefined)
                return null;
            const expected = createHmac('sha256', publicTokenSecret).update('securi-client-token-v1.' + randomPart).digest('hex');
            const presented = Buffer.from(signature, 'hex');
            const wanted = Buffer.from(expected, 'hex');
            return presented.length === wanted.length && timingSafeEqual(presented, wanted) ? randomPart : null;
        }
        return null;
    };
    const tokenOwnerOf = (tokenRandom) => 'public:t' + createHmac('sha256', 'securi-public-token-owner-v1').update(tokenRandom).digest('hex').slice(0, 32);
    // トークン未提示時は新規発行し、その無作為値をこの要求の所有者として使う
    // (発行したCookieを保存したクライアントだけが後続要求で同一ownerになる)。
    const ensureClientCookie = (request, response) => {
        if (!publicAccess)
            return null;
        const presented = clientTokenRandom(request);
        if (presented !== null)
            return presented;
        const randomPart = randomBytes(16).toString('hex');
        const signature = createHmac('sha256', publicTokenSecret).update('securi-client-token-v1.' + randomPart).digest('hex');
        const securePart = origin.startsWith('https://') ? '; Secure' : '';
        response.setHeader('Set-Cookie', `securi_client=${randomPart}.${signature}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${securePart}`);
        return randomPart;
    };
    const admissionLimited = (request, now) => {
        const key = clientIpKey(request);
        // 公開時は信頼できるクライアントIPが取れない接続を受け付けない
        // (共有バケット 'direct' への fail-open を防ぐ)。
        if (publicAccess && key === 'direct')
            return true;
        const recent = (admissionLog.get(key) ?? []).filter((at) => now - at < admissionWindowMs);
        if (recent.length >= admissionMaxPerIp) {
            admissionLog.set(key, recent);
            return true;
        }
        recent.push(now);
        admissionLog.set(key, recent);
        if (admissionLog.size > 1000) {
            for (const [other, stamps] of admissionLog) {
                if (!stamps.some((at) => now - at < admissionWindowMs))
                    admissionLog.delete(other);
            }
            // 窓内の洪水でも際限なく伸ばさない (最も古いエントリから落とす)。
            while (admissionLog.size > 1000) {
                const oldest = admissionLog.keys().next().value;
                if (oldest === undefined)
                    break;
                admissionLog.delete(oldest);
            }
        }
        return false;
    };
    // 429応答の Retry-After 用: 窓内の最古スタンプから解放までの秒数。
    const admissionRetryAfterSeconds = (request, now) => {
        const stamps = admissionLog.get(clientIpKey(request)) ?? [];
        const oldest = stamps.length > 0 ? Math.min(...stamps) : now;
        return Math.max(1, Math.ceil((oldest + admissionWindowMs - now) / 1000));
    };
    const proofKey = allowPublicChecks ? (proofSecret ?? randomBytes(32)) : null;
    function proofFor(host, owner) {
        if (proofKey === null) {
            throw new Error('Proof key unavailable.');
        }
        return {
            name: '_securi-verify.' + host,
            value: 'securi=' + createHmac('sha256', proofKey).update(JSON.stringify([host, owner])).digest('hex'),
        };
    }
    async function hasProof({ name, value }) {
        const resolver = makeProofResolver();
        let timer;
        try {
            const deadline = new Promise((resolve) => {
                timer = setTimeout(() => {
                    resolve([]);
                    try {
                        resolver.cancel();
                    }
                    catch { /* The deadline still applies. */ }
                }, 2500);
            });
            const records = await Promise.race([resolver.resolveTxt(name + '.'), deadline]);
            return records.some(record => record.join('') === value);
        }
        catch {
            return false;
        }
        finally {
            clearTimeout(timer);
        }
    }
    let running = false;
    let nextStart = 0;
    let processorActive = false;
    let processorTimer;
    // ジョブ単位の AbortController (cancel / 全体deadline)。実行中だけ入る。
    const jobControllers = new Map();
    // 同一対象ホストの同時実行を直列化するガード。単一スロット配下では通常到達しないが、
    // 将来の並行化でも同一対象ホストへの集中実行を作らないための明示的な直列化。
    const hostsInFlight = new Set();
    // 外部 (cancelルート/deadlineタイマ) が立てる印の判定。プロパティ直接比較だと
    // 型推論の絞り込みと矛盾するためヘルパー経由で読む。
    const jobCancelled = (job) => job.cancelRequested === true;
    const jobDeadlineHit = (job) => job.deadlineExceeded === true;
    const jobFinished = (job) => job.state === 'failed' || job.state === 'completed';
    // 失敗率ベースの簡易ブレーカー: 一時失敗が連続したら新規試行を短時間止める (T-020)。
    let transientFailureStreak = 0;
    let breakerOpenUntil = 0;
    const breakerFailureThreshold = 5;
    const breakerPauseMs = 30_000;
    // Transient execution failures (lease acquisition, unexpected audit throw)
    // retry inside the same admitted job: 1 initial attempt + 2 retries.
    // Consent loss, DNS proof failure and aborted reports are terminal and
    // never retry (their stop must stay visible and manual).
    const maxAttempts = 3;
    const retryBackoffMs = [150, 450];
    const retryBackoffCapMs = 5_000;
    const cancelledError = '診断がキャンセルされました。';
    const deadlineError = '診断時間が上限に達したため失敗しました。時間をおいて最初からお試しください。';
    const suspendedError = '診断サービスは現在停止中です。時間をおいてお試しください。';
    const expiredQueuedError = '診断の有効期限が切れたため失敗しました。時間をおいて最初からお試しください。';
    const terminalRefusalCodes = new Set([
        'invalid-target', 'host-not-allowed', 'address-not-allowed',
        'script-endpoint-not-allowed', 'script-url-not-allowed', 'page-endpoint-not-allowed',
    ]);
    const auditPage = (props = {}) => renderAuditPage({ allowPublicChecks, allowPublicLookup, consentEnabled: consentStore !== undefined, allowedHosts, audience: effectiveAudience, retentionLabel: formatJobRetentionLabel(effectiveRetentionMs), ...props });
    const dashboard = (response, error, status = 400, preserved) => { html(response, status, auditPage({ error, ...(preserved !== undefined ? { preserved } : {}) })); };
    // One execution attempt. Assumes the caller already claimed the single
    // slot (running=true, state='running'). Every execution-time gate of the
    // former /run path runs here unchanged: lease acquisition, verified-mode
    // TXT proof, consent getById binding + mid-run watch, allowlist/publicOnly
    // derivation. The processor path and the /run path share this function.
    async function executeOnce(record, signal) {
        const owner = record.owner;
        let lease;
        let hostClaimed = false;
        let failureMessage = '診断の実行枠を確保できませんでした。少し時間をおいて再試行してください。';
        try {
            if (jobCancelled(record) || jobDeadlineHit(record) || isSuspended()) {
                finishRecord(record, 'failed');
                record.error = jobCancelled(record) ? cancelledError
                    : jobDeadlineHit(record) ? deadlineError : suspendedError;
                return 'failed';
            }
            if (beginDiagnosticLease) {
                const leaseCandidate = await beginDiagnosticLease();
                if (!isDiagnosticLease(leaseCandidate)) {
                    throw new Error('Diagnostic lease unavailable.');
                }
                lease = leaseCandidate;
            }
            failureMessage = 'HTTPS 応答を確認できませんでした。時間をおいて再試行してください。';
            const host = new URL(record.target).hostname;
            if (hostsInFlight.has(host)) {
                throw new Error('Diagnostic host already in flight.');
            }
            hostsInFlight.add(host);
            hostClaimed = true;
            const recordMode = record.mode ?? '';
            if (recordMode === 'verified' && !await hasProof(proofFor(host, owner))) {
                finishRecord(record, 'failed');
                record.error = 'DNS TXT の確認コードが見つかりません。DNS 設定と反映状況を確認してください。';
                return 'failed';
            }
            const jobConsentId = record.consentId;
            const report = await raceWithJobSignal(runAudit(record.target, {
                allowedHosts,
                targetHosts: ['public', 'public-simple', 'public-detailed', 'public-honkaku', 'verified'].includes(recordMode) ? [host] : allowedHosts,
                publicOnly: ['public', 'public-simple', 'public-detailed', 'public-honkaku'].includes(recordMode),
                ...(recordMode === 'public-honkaku' ? { auditMode: 'honkaku' }
                    : recordMode === 'public-detailed' ? { auditMode: 'detailed' }
                        : recordMode === 'public-simple' ? { auditMode: 'simple' }
                            : REGISTERED_MODES.has(recordMode) ? { auditMode: recordMode } : {}),
                ...(lease ? { leaseId: lease.id } : {}),
                ...(signal !== undefined ? { signal } : {}),
                ...(jobConsentId !== undefined && consentStore ? {
                    consentRecord: () => consentStore.getById(jobConsentId),
                } : {}),
                onProgress(phase) {
                    if (Object.hasOwn(phases, phase))
                        record.phase = phase;
                },
            }), signal);
            record.phase = 'reporting';
            if (isRecord(report) && report['aborted'] === true) {
                // 中断した部分結果は完了として扱わない。レポートも保持しないため PDF・HTML も出ない。
                finishRecord(record, 'failed');
                record.error = jobCancelled(record) ? cancelledError
                    : jobDeadlineHit(record) ? deadlineError
                        : '診断が中断されたため、結果を完了できませんでした。時間をおいて最初からお試しください。';
                return 'failed';
            }
            record.pdf = renderAuditPdf(report, { audience: effectiveAudience });
            record.report = report;
            finishRecord(record, 'completed');
            // T-022: 診断成功を実行履歴へ記録する (同意記録がある場合のみ)。
            // sink未設定ストアの例外を含め、記録失敗で成功判定を覆さない。
            if (jobConsentId !== undefined && consentStore && typeof consentStore.appendAuditEnd === 'function') {
                try {
                    const auditKind = recordMode === 'detailed' ? 'content-check' : 'passive-check';
                    await consentStore.appendAuditEnd({
                        id: randomUUID(),
                        executedAt: new Date().toISOString(),
                        consentRecordId: jobConsentId,
                        targetHost: host,
                        diagnosisKind: auditKind,
                        tools: ['web-audit'],
                        resultSummaryRef: 'job:' + record.id,
                    });
                }
                catch { /* The prepared report remains readable. */ }
            }
            return 'completed';
        }
        catch (error) {
            if (jobCancelled(record)) {
                finishRecord(record, 'failed');
                record.error = cancelledError;
                return 'failed';
            }
            if (jobDeadlineHit(record)) {
                finishRecord(record, 'failed');
                record.error = deadlineError;
                return 'failed';
            }
            if (error instanceof ConsentWatchError) {
                finishRecord(record, 'failed');
                record.error = '同意の確認が取れなくなったため中止しました。管理者に許可を取り直してからお試しください。';
                const denialReason = error.reason;
                if (consentStore && typeof consentStore.appendDenial === 'function'
                    && isConsentDenialReason(denialReason)) {
                    try {
                        await consentStore.appendDenial({
                            schemaVersion: 1, id: randomUUID(), deniedAt: new Date().toISOString(),
                            targetHost: new URL(record.target).hostname, reason: denialReason, operator: owner,
                        });
                    }
                    catch { /* Denial logging must never mask the job failure. */ }
                }
                return 'failed';
            }
            // Deterministic passive-audit refusals (non-public address, target not
            // allowed, pinned endpoint required) fail the same way on every
            // attempt, so they are terminal rather than transient retries.
            const errorCode = isRecord(error) ? error['code'] : undefined;
            if (typeof errorCode === 'string' && terminalRefusalCodes.has(errorCode)) {
                finishRecord(record, 'failed');
                record.error = failureMessage;
                return 'failed';
            }
            const retryAfterMs = retryAfterMsFrom(error);
            if (retryAfterMs !== undefined)
                record.retryAfterMs = retryAfterMs;
            else
                delete record.retryAfterMs;
            record.error = failureMessage;
            return 'retry';
        }
        finally {
            if (hostClaimed) {
                try {
                    hostsInFlight.delete(new URL(record.target).hostname);
                }
                catch { /* target は受付時に検証済み */ }
            }
            if (typeof lease?.release === 'function') {
                try {
                    await lease.release();
                }
                catch { /* The prepared report remains readable. */ }
            }
            record.expires = Date.now() + effectiveRetentionMs;
            persistRecord(record);
            running = false;
        }
    }
    // Claim the single slot for a queued job and run it (with bounded
    // transient retries) to a terminal state. Returns false without touching
    // the job when the slot is busy, another execution is active, or the
    // start interval has not elapsed — the job stays queued (contention
    // requeues, never fails). Consent/proof checks re-run per attempt inside
    // executeOnce, so a retry never rides on admission-time consent.
    async function runJob(record) {
        if (record.state !== 'queued' || running || processorActive)
            return false;
        if (isSuspended())
            return false;
        const now = Date.now();
        const firstAttempt = (record.attempts ?? 0) === 0;
        if (firstAttempt && now < nextStart)
            return false;
        if (firstAttempt && now < breakerOpenUntil)
            return false;
        processorActive = true;
        // ジョブ全体deadline (T-023): 試行・再試行・待機を含めた上限。超過時はシグナルで打ち切る。
        const controller = new AbortController();
        jobControllers.set(record.id, controller);
        const deadlineTimer = setTimeout(() => {
            record.deadlineExceeded = true;
            try {
                controller.abort();
            }
            catch { /* signal無視部品はレース側でも打ち切る */ }
        }, effectiveJobDeadlineMs);
        try {
            for (;;) {
                if (jobFinished(record))
                    return true;
                if (jobCancelled(record)) {
                    finishRecord(record, 'failed');
                    record.error = cancelledError;
                    persistRecord(record);
                    return true;
                }
                if (jobDeadlineHit(record)) {
                    finishRecord(record, 'failed');
                    record.error = deadlineError;
                    persistRecord(record);
                    return true;
                }
                if (isSuspended()) {
                    finishRecord(record, 'failed');
                    record.error = suspendedError;
                    persistRecord(record);
                    return true;
                }
                // T-020: ブレーカー解放までの待機と開始間隔は再試行にも適用する。
                const breakerWaitMs = breakerOpenUntil - Date.now();
                if (breakerWaitMs > 0 && (record.attempts ?? 0) > 0) {
                    await sleepWithAbort(breakerWaitMs, controller.signal);
                    continue;
                }
                const intervalWaitMs = nextStart - Date.now();
                if (intervalWaitMs > 0) {
                    if ((record.attempts ?? 0) === 0)
                        return false;
                    await sleepWithAbort(intervalWaitMs, controller.signal);
                    continue;
                }
                nextStart = Date.now() + startIntervalMs;
                running = true;
                record.state = 'running';
                const outcome = await executeOnce(record, controller.signal);
                if (outcome === 'completed')
                    transientFailureStreak = 0;
                if (outcome !== 'retry')
                    return true;
                transientFailureStreak += 1;
                if (transientFailureStreak >= breakerFailureThreshold) {
                    breakerOpenUntil = Date.now() + breakerPauseMs;
                    transientFailureStreak = 0;
                }
                const attempts = (record.attempts ?? 0) + 1;
                record.attempts = attempts;
                if (attempts >= maxAttempts) {
                    finishRecord(record, 'failed');
                    return true;
                }
                record.state = 'queued';
                delete record.error;
                // ジッター付きbackoff (上限あり)。エラー側の Retry-After があれば尊重する。
                const baseBackoffMs = retryBackoffMs[attempts - 1] ?? 450;
                const jitteredBackoffMs = Math.round(baseBackoffMs * (0.75 + Math.random() * 0.5));
                const backoffMs = Math.min(retryBackoffCapMs, Math.max(jitteredBackoffMs, record.retryAfterMs ?? 0));
                delete record.retryAfterMs;
                await sleepWithAbort(backoffMs, controller.signal);
            }
        }
        finally {
            clearTimeout(deadlineTimer);
            jobControllers.delete(record.id);
            processorActive = false;
            // Kick the queue so jobs admitted during this run are picked up
            // even when this execution was claimed inline by POST /run.
            scheduleProcessor();
        }
    }
    function scheduleProcessor(delayMs = 0) {
        if (processorTimer !== undefined)
            return;
        processorTimer = setTimeout(() => {
            processorTimer = undefined;
            processQueue().catch(() => { writeAuditLogLine('securi_audit_process_queue_failed\n'); });
        }, delayMs);
        processorTimer.unref();
    }
    // 期限切れqueuedをfailedに倒す (T-023)。止まったまま見える状態を残さない。
    // 再試行ループ中のジョブはループ側の期限判定に任せるため対象外にする。
    function failExpiredQueuedJobs(now) {
        for (const record of jobs.values()) {
            if (record.state !== 'queued' || record.expires >= now)
                continue;
            if (processorActive && jobControllers.has(record.id))
                continue;
            finishRecord(record, 'failed');
            record.error = expiredQueuedError;
            persistRecord(record);
        }
    }
    // Server-side queue processor: admitted jobs begin execution without
    // requiring the browser's POST /run. Single-flight and the start interval
    // are honored exactly as before; a busy slot leaves jobs queued.
    async function processQueue() {
        if (processorActive)
            return;
        const now = Date.now();
        failExpiredQueuedJobs(now);
        for (const record of jobs.values()) {
            if (record.state !== 'queued')
                continue;
            const claimed = await runJob(record);
            if (!claimed) {
                const waitMs = Math.max(0, nextStart - Date.now(), breakerOpenUntil - Date.now());
                scheduleProcessor(waitMs > 0 ? waitMs : 100);
                return;
            }
        }
    }
    function recentJobsFor(owner) {
        const now = Date.now();
        return [...jobs.values()]
            .filter(record => ownerMatches(record, owner) && (record.state === 'running' || record.expires >= now))
            .sort((a, b) => b.createdAt - a.createdAt)
            .map(record => ({
            id: record.id, target: record.target, state: record.state, createdAt: record.createdAt,
            ...(record.mode !== undefined ? { mode: record.mode } : {}),
        }));
    }
    function priorFor(record, owner) {
        const now = Date.now();
        const normalizeMode = (mode) => (mode ?? '').replace(/^public-/u, '');
        let best = null;
        for (const candidate of jobs.values()) {
            if (candidate.id === record.id || candidate.state !== 'completed')
                continue;
            if (!ownerMatches(candidate, owner))
                continue;
            if (candidate.target !== record.target)
                continue;
            if (normalizeMode(candidate.mode) !== normalizeMode(record.mode))
                continue;
            if (candidate.createdAt >= record.createdAt || candidate.expires < now)
                continue;
            if (best === null || candidate.createdAt > best.createdAt)
                best = candidate;
        }
        return best;
    }
    const handleCrm = async (request, response, path) => {
        const db = database;
        if (db === undefined) {
            jsonResponse(response, 404, { error: 'not found' }, request.method === 'HEAD');
            return;
        }
        const headOnly = request.method === 'HEAD';
        const routePath = path.split('?')[0] ?? path;
        const segments = routePath.split('/').filter((part) => part !== '');
        const badRequest = (message) => { jsonResponse(response, 400, { error: message }, headOnly); };
        try {
            if (request.method === 'POST' && routePath === '/admin/crm/companies') {
                const body = await readJsonBody(request);
                if (body === null) {
                    badRequest('invalid json body');
                    return;
                }
                const domain = requiredStringField(body, 'domain', 300);
                const saved = db.upsertCompany(normalizeCompanyRecord({
                    domain,
                    ...(optionalStringField(body, 'name', 200) !== undefined ? { name: optionalStringField(body, 'name', 200) } : {}),
                    ...(optionalStringField(body, 'corporateNumber', 64) !== undefined ? { corporateNumber: optionalStringField(body, 'corporateNumber', 64) } : {}),
                    ...(optionalStringField(body, 'industry', 200) !== undefined ? { industry: optionalStringField(body, 'industry', 200) } : {}),
                    ...(optionalStringField(body, 'location', 200) !== undefined ? { location: optionalStringField(body, 'location', 200) } : {}),
                    ...(optionalStringField(body, 'businessSummary', 1000) !== undefined ? { businessSummary: optionalStringField(body, 'businessSummary', 1000) } : {}),
                    ...(optionalStringField(body, 'publicWindow', 300) !== undefined ? { publicWindow: optionalStringField(body, 'publicWindow', 300) } : {}),
                    ...(optionalStringField(body, 'sourceLabel', 100) !== undefined ? { sourceLabel: optionalStringField(body, 'sourceLabel', 100) } : {}),
                    ...(optionalStringField(body, 'sourceUrl', 500) !== undefined ? { sourceUrl: optionalStringField(body, 'sourceUrl', 500) } : {}),
                    ...(optionalStringField(body, 'confidence', 16) !== undefined ? { confidence: optionalStringField(body, 'confidence', 16) } : {}),
                }));
                jsonResponse(response, 201, { company: saved }, headOnly);
                return;
            }
            if (request.method === 'GET' && routePath === '/admin/crm/companies.csv') {
                const escapeCsv = (value) => {
                    // 先頭が数式開始文字の値はフォーミュラ注入対策として ' を前置する。
                    const safe = /^[=+\-@\t]/.test(value) ? `'${value}` : value;
                    return /[",\n\r]/u.test(safe) ? `"${safe.replace(/"/gu, '""')}"` : safe;
                };
                const lines = ['domain,name,corporate_number,industry,total,completeness,needs_review'];
                for (const company of db.listCompanies()) {
                    const scored = latestLeadScore(db, company.id);
                    const totalText = scored === null || scored.total === null ? '' : String(scored.total);
                    const completenessText = scored === null ? '' : String(scored.completeness);
                    lines.push([
                        company.domain, company.name ?? '', company.corporateNumber ?? '', company.industry ?? '',
                        totalText,
                        completenessText,
                        company.needsReview ? '1' : '0',
                    ].map(escapeCsv).join(','));
                }
                response.writeHead(200, {
                    'Content-Type': 'text/csv; charset=utf-8', 'Cache-Control': 'no-store',
                    'Content-Disposition': 'attachment; filename="companies.csv"',
                });
                response.end(headOnly ? undefined : `${lines.join('\n')}\n`);
                return;
            }
            if (request.method === 'GET' && routePath === '/admin/crm/companies') {
                const query = new URL(path, 'http://localhost').searchParams;
                const minScoreRaw = query.get('minScore');
                const minScore = minScoreRaw !== null && /^\d+$/u.test(minScoreRaw) ? Number(minScoreRaw) : null;
                const companies = db.listCompanies()
                    .map((company) => ({ company, score: latestLeadScore(db, company.id) }))
                    .filter((entry) => minScore === null
                    || (entry.score !== null && entry.score.total !== null && entry.score.total >= minScore));
                jsonResponse(response, 200, { companies }, headOnly);
                return;
            }
            const companyIdSegment = segments[3];
            if (request.method === 'POST' && segments.length === 5 && segments[4] === 'contacts' && companyIdSegment !== undefined) {
                const company = db.getCompany(companyIdSegment);
                if (company === null) {
                    jsonResponse(response, 404, { error: 'company not found' }, headOnly);
                    return;
                }
                const body = await readJsonBody(request);
                if (body === null) {
                    badRequest('invalid json body');
                    return;
                }
                const basis = optionalStringField(body, 'basis', 32);
                if (basis !== undefined && basis !== 'public' && basis !== 'explicit_permission') {
                    badRequest('basis must be public or explicit_permission');
                    return;
                }
                const value = optionalStringField(body, 'value', 300);
                const suppressed = (value !== undefined && db.isSuppressed(value)) || db.isSuppressed(company.domain);
                const contact = db.addCrmContact({
                    companyId: company.id,
                    ...(optionalStringField(body, 'label', 100) !== undefined ? { label: optionalStringField(body, 'label', 100) } : {}),
                    ...(optionalStringField(body, 'channel', 32) !== undefined ? { channel: optionalStringField(body, 'channel', 32) } : {}),
                    ...(value !== undefined ? { value } : {}),
                    ...(basis !== undefined ? { basis } : {}),
                    ...(optionalStringField(body, 'basisUrl', 500) !== undefined ? { basisUrl: optionalStringField(body, 'basisUrl', 500) } : {}),
                    contactable: basis !== undefined && !suppressed,
                    ...(optionalIntField(body, 'verifiedAt') !== null ? { verifiedAt: optionalIntField(body, 'verifiedAt') ?? undefined } : {}),
                });
                jsonResponse(response, 201, { contact, suppressed }, headOnly);
                return;
            }
            if (request.method === 'POST' && routePath === '/admin/crm/suppressions') {
                const body = await readJsonBody(request);
                if (body === null) {
                    badRequest('invalid json body');
                    return;
                }
                db.addSuppression({
                    keyValue: requiredStringField(body, 'keyValue', 300),
                    kind: requiredStringField(body, 'kind', 32),
                    ...(optionalStringField(body, 'reason', 500) !== undefined ? { reason: optionalStringField(body, 'reason', 500) } : {}),
                    ...(optionalStringField(body, 'source', 100) !== undefined ? { source: optionalStringField(body, 'source', 100) } : {}),
                });
                jsonResponse(response, 201, { ok: true }, headOnly);
                return;
            }
            if (request.method === 'GET' && path.startsWith('/admin/crm/suppressions/check')) {
                const key = new URL(path, 'http://localhost').searchParams.get('key');
                jsonResponse(response, 200, { suppressed: key !== null && db.isSuppressed(key) }, headOnly);
                return;
            }
            if (request.method === 'POST' && segments.length === 5 && segments[4] === 'scores' && companyIdSegment !== undefined) {
                const company = db.getCompany(companyIdSegment);
                if (company === null) {
                    jsonResponse(response, 404, { error: 'company not found' }, headOnly);
                    return;
                }
                const body = await readJsonBody(request);
                if (body === null) {
                    badRequest('invalid json body');
                    return;
                }
                const input = {
                    improvementNeed: optionalIntField(body, 'improvementNeed'),
                    eol: optionalIntField(body, 'eol'),
                    refreshNeed: optionalIntField(body, 'refreshNeed'),
                    scaleFit: optionalIntField(body, 'scaleFit'),
                    specialtyFit: optionalIntField(body, 'specialtyFit'),
                    explicitInterest: optionalIntField(body, 'explicitInterest'),
                };
                const computed = computeLeadScore(input);
                const saved = db.saveLeadScore({
                    companyId: company.id,
                    rubricVersion: LEAD_SCORE_RUBRIC_VERSION,
                    improvementNeed: input.improvementNeed ?? null,
                    eol: input.eol ?? null,
                    refreshNeed: input.refreshNeed ?? null,
                    scaleFit: input.scaleFit ?? null,
                    specialtyFit: input.specialtyFit ?? null,
                    explicitInterest: input.explicitInterest ?? null,
                    ...(optionalStringField(body, 'evidence', 1000) !== undefined ? { evidence: optionalStringField(body, 'evidence', 1000) } : {}),
                    ...(optionalStringField(body, 'assessedBy', 100) !== undefined ? { assessedBy: optionalStringField(body, 'assessedBy', 100) } : {}),
                });
                jsonResponse(response, 201, { score: saved, computed }, headOnly);
                return;
            }
            if (request.method === 'POST' && routePath === '/admin/crm/proposals') {
                const body = await readJsonBody(request);
                if (body === null) {
                    badRequest('invalid json body');
                    return;
                }
                const companyId = requiredStringField(body, 'companyId', 100);
                if (db.getCompany(companyId) === null) {
                    jsonResponse(response, 404, { error: 'company not found' }, headOnly);
                    return;
                }
                const category = requiredStringField(body, 'category', 32);
                if (!isProposalCategory(category)) {
                    badRequest('unknown proposal category');
                    return;
                }
                const proposal = db.addProposal({
                    companyId,
                    category,
                    ...(optionalStringField(body, 'evidenceRef', 500) !== undefined ? { evidenceRef: optionalStringField(body, 'evidenceRef', 500) } : {}),
                });
                jsonResponse(response, 201, { proposal }, headOnly);
                return;
            }
            if (request.method === 'POST' && segments.length === 5 && segments[4] === 'review' && companyIdSegment !== undefined) {
                const body = await readJsonBody(request);
                if (body === null) {
                    badRequest('invalid json body');
                    return;
                }
                const status = requiredStringField(body, 'status', 32);
                if (status !== 'approved' && status !== 'rejected') {
                    badRequest('status must be approved or rejected');
                    return;
                }
                const reviewer = requiredStringField(body, 'reviewer', 100);
                const updated = db.reviewProposal(companyIdSegment, status, reviewer);
                jsonResponse(response, updated ? 200 : 404, { updated }, headOnly);
                return;
            }
            if (request.method === 'POST' && routePath === '/admin/crm/deals') {
                const body = await readJsonBody(request);
                if (body === null) {
                    badRequest('invalid json body');
                    return;
                }
                const companyId = requiredStringField(body, 'companyId', 100);
                if (db.getCompany(companyId) === null) {
                    jsonResponse(response, 404, { error: 'company not found' }, headOnly);
                    return;
                }
                const deal = db.saveDeal({
                    companyId,
                    stage: requiredStringField(body, 'stage', 32),
                    ...(optionalIntField(body, 'amount') !== null ? { amount: optionalIntField(body, 'amount') ?? undefined } : {}),
                    ...(optionalStringField(body, 'outcome', 32) !== undefined ? { outcome: optionalStringField(body, 'outcome', 32) } : {}),
                    ...(optionalStringField(body, 'lostReason', 500) !== undefined ? { lostReason: optionalStringField(body, 'lostReason', 500) } : {}),
                    ...(optionalIntField(body, 'nextActionAt') !== null ? { nextActionAt: optionalIntField(body, 'nextActionAt') ?? undefined } : {}),
                });
                jsonResponse(response, 201, { deal }, headOnly);
                return;
            }
            if (request.method === 'POST' && segments.length === 5 && segments[4] === 'activities' && companyIdSegment !== undefined) {
                const company = db.getCompany(companyIdSegment);
                if (company === null) {
                    jsonResponse(response, 404, { error: 'company not found' }, headOnly);
                    return;
                }
                const body = await readJsonBody(request);
                if (body === null) {
                    badRequest('invalid json body');
                    return;
                }
                const activityNote = optionalStringField(body, 'note', 2000);
                const activityChannel = optionalStringField(body, 'channel', 32);
                const activityOutcome = optionalStringField(body, 'outcome', 100);
                const activityNext = optionalStringField(body, 'nextAction', 500);
                const activity = db.addActivity({
                    companyId: company.id,
                    ...(activityNote !== undefined ? { note: activityNote } : {}),
                    ...(activityChannel !== undefined ? { channel: activityChannel } : {}),
                    occurredAt: optionalIntField(body, 'occurredAt') ?? Date.now(),
                    ...(activityOutcome !== undefined ? { outcome: activityOutcome } : {}),
                    ...(activityNext !== undefined ? { nextAction: activityNext } : {}),
                });
                jsonResponse(response, 201, { activity }, headOnly);
                return;
            }
            if (request.method === 'GET' && segments.length === 5 && segments[4] === 'activities' && companyIdSegment !== undefined) {
                jsonResponse(response, 200, { activities: db.loadActivities(companyIdSegment) }, headOnly);
                return;
            }
            jsonResponse(response, 404, { error: 'not found' }, headOnly);
        }
        catch (error) {
            badRequest(error instanceof Error ? error.message : 'invalid request');
        }
    };
    // DB無し構成でも期限切れqueuedを定期的にfailedへ倒す (T-023/T-026)。
    const queuedSweepTimer = setInterval(() => {
        try {
            failExpiredQueuedJobs(Date.now());
        }
        catch {
            writeAuditLogLine('securi_audit_queued_sweep_failed\n');
        }
    }, 60_000);
    queuedSweepTimer.unref();
    return async (request, response, authenticatedOwner) => {
        const issuedTokenRandom = ensureClientCookie(request, response);
        const owner = publicAccess && issuedTokenRandom !== null ? tokenOwnerOf(issuedTokenRandom) : authenticatedOwner;
        const path = request.url;
        const match = idRoute.exec(path);
        const readMethod = request.method === 'GET' || request.method === 'HEAD';
        // 管理者集計だけは役割をゲートに使う (それ以外は所有者一致のみで判定する)。
        if (readMethod && path === '/admin/statistics') {
            if (database === undefined || resolveActorRole(owner, roleByOwner) !== 'admin') {
                html(response, 404, auditPage({ error: '診断結果が見つかりません。' }), request.method === 'HEAD');
                return true;
            }
            const days = buildDailyJobStatistics(database.loadJobStatisticsRows());
            response.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
            response.end(request.method === 'HEAD' ? undefined : JSON.stringify({ days }));
            return true;
        }
        const adminAuthorized = database !== undefined && resolveActorRole(owner, roleByOwner) === 'admin';
        if (readMethod && path === '/admin') {
            if (!adminAuthorized || database === undefined) {
                html(response, 404, auditPage({ error: '診断結果が見つかりません。' }), request.method === 'HEAD');
                return true;
            }
            const queue = {};
            for (const jobRecord of jobs.values()) {
                queue[jobRecord.state] = (queue[jobRecord.state] ?? 0) + 1;
            }
            const dashboardHtml = buildAdminDashboardHtml({
                days: buildDailyJobStatistics(database.loadJobStatisticsRows()).slice(-14),
                storage: typeof database.storageInfo === 'function' ? database.storageInfo() : { dbBytes: 0, walBytes: 0 },
                queue,
                uptimeMs: Date.now() - factoryStartedAt,
            });
            response.writeHead(200, {
                'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store',
                'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'",
            });
            response.end(request.method === 'HEAD' ? undefined : dashboardHtml);
            return true;
        }
        if (path.startsWith('/admin/crm/')) {
            if (!adminAuthorized) {
                jsonResponse(response, 404, { error: 'not found' }, request.method === 'HEAD');
                return true;
            }
            // CRM の POST は診断 POST と同型の Origin 検証を必須とする (CSRF 対策)。
            // Content-Type application/json の必須化は readJsonBody が担う。
            if (request.method === 'POST' && !acceptsFormOrigin(request)) {
                jsonResponse(response, 403, { error: 'invalid origin' }, false);
                return true;
            }
            await handleCrm(request, response, path);
            return true;
        }
        if (readMethod && path === '/') {
            html(response, 200, auditPage({ recentJobs: recentJobsFor(owner) }), request.method === 'HEAD');
            return true;
        }
        if (readMethod && path === '/assets/audit-progress.js') {
            response.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
            response.end(request.method === 'HEAD' ? undefined : progressScript);
            return true;
        }
        if (readMethod && path === '/assets/audit-focus.js') {
            response.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
            response.end(request.method === 'HEAD' ? undefined : focusScript);
            return true;
        }
        if (match) {
            const [, id, artifact] = match;
            if (id === undefined) {
                html(response, 404, auditPage({ error: '診断結果が見つかりません。' }), request.method === 'HEAD');
                return true;
            }
            const record = jobs.get(id);
            if (!record || !ownerMatches(record, owner) || (record.state !== 'running' && record.expires < Date.now())) {
                html(response, 404, auditPage({ error: '診断結果が見つかりません。' }), request.method === 'HEAD');
                return true;
            }
            if (request.method === 'POST' && artifact === 'run') {
                if (!acceptsFormOrigin(request)) {
                    dashboard(response, 'この画面の診断フォームから実行してください。', 403);
                    return true;
                }
                // Idempotent ensure-started: running/completed/failed jobs are a
                // no-op redirect. A queued job starts promptly when the single
                // slot is free (awaited inline, as before); when the slot is busy
                // or the start interval has not elapsed the job stays queued and
                // the server-side processor picks it up — contention never fails
                // the job. All execution-time gates run inside runJob/executeOnce.
                if (record.state !== 'queued') {
                    redirect(response, id);
                    return true;
                }
                const claimed = await runJob(record);
                if (!claimed)
                    scheduleProcessor();
                if (response.destroyed !== true)
                    redirect(response, id);
                return true;
            }
            if (request.method === 'POST' && artifact === 'cancel') {
                if (!acceptsFormOrigin(request)) {
                    dashboard(response, 'この画面の診断フォームから実行してください。', 403);
                    return true;
                }
                // T-021: 利用者によるキャンセル。実行中はシグナルで打ち切り、未実行 (再試行ループ外) は即failed化する。
                record.cancelRequested = true;
                const controller = jobControllers.get(id);
                if (controller !== undefined) {
                    try {
                        controller.abort();
                    }
                    catch { /* ループ側の印でfailed化する */ }
                }
                else if (record.state === 'queued') {
                    finishRecord(record, 'failed');
                    record.error = cancelledError;
                    persistRecord(record);
                }
                redirect(response, id);
                return true;
            }
            if (!readMethod || artifact === 'run' || artifact === 'cancel')
                return false;
            if (artifact === 'status') {
                const step = Object.keys(phases).indexOf(record.phase ?? '') + 1;
                response.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
                response.end(request.method === 'HEAD' ? undefined : JSON.stringify({
                    state: record.state, step, message: phases[record.phase ?? ''],
                    verificationLevel: record.verificationLevel ?? 'none',
                }));
            }
            else if (artifact === undefined) {
                const classification = record.state === 'completed' && record.report !== undefined && record.report !== null
                    ? classifySiteFromReport(record.report)
                    : null;
                const primaryAssessment = classification?.assessments[0];
                const prior = record.state === 'completed' ? priorFor(record, owner) : null;
                const comparison = prior !== null && record.report !== undefined && record.report !== null
                    ? buildJobComparison(prior.report, record.report)
                    : null;
                html(response, 200, auditPage({
                    job: record,
                    ...(classification !== null && primaryAssessment !== undefined ? {
                        siteKind: {
                            label: classification.primaryLabelJa,
                            confidence: primaryAssessment.confidence,
                            evidence: primaryAssessment.evidence,
                            focusHints: SITE_KIND_FOCUS_HINTS_JA[primaryAssessment.label],
                        },
                    } : {}),
                    ...(comparison !== null ? { comparison } : {}),
                }), request.method === 'HEAD');
            }
            else if (record.report === undefined || record.report === null || record.state !== 'completed') {
                dashboard(response, 'レポートはまだ生成されていません。', 404);
            }
            else if (artifact === 'report.pdf') {
                if (request.method === 'GET') {
                    bumpAuditMetric('pdf', record.mode);
                    recordVisitorEvent({ userAgent: request.headers['user-agent'], referrer: request.headers['referer'] }, owner, 'pdf-downloaded', record.mode);
                }
                response.writeHead(200, { 'Content-Type': 'application/pdf', 'Content-Disposition': 'attachment; filename="diagnosis.pdf"' });
                response.end(request.method === 'HEAD' ? undefined : record.pdf);
            }
            else {
                html(response, 200, renderAuditHtml(record.report, { audience: effectiveAudience }), request.method === 'HEAD');
            }
            return true;
        }
        if (path !== '/diagnosis' || request.method !== 'POST')
            return false;
        if (!acceptsFormOrigin(request)) {
            dashboard(response, 'この画面の診断フォームから実行してください。', 403);
            return true;
        }
        // T-021: 診断キルスイッチ。有効な間は新規受付を拒否する (実行開始側の遮断は runJob/executeOnce)。
        if (isSuspended()) {
            response.setHeader('Retry-After', '60');
            dashboard(response, suspendedError, 503);
            return true;
        }
        let target;
        let mode;
        let consentValues = [];
        // The user's own input, echoed back into the form only after it passed
        // validation (store-full 429 and the post-validation rejections below)
        // so a retry never costs a retype. Invalid submissions are never
        // reflected, and credentials/fragment are stripped from the echo.
        let preservedMode;
        let validatedTarget;
        const echoableTarget = (value) => {
            try {
                const parsed = new URL(value);
                parsed.username = '';
                parsed.password = '';
                parsed.hash = '';
                return parsed.toString();
            }
            catch {
                return value;
            }
        };
        const validatedInput = () => validatedTarget === undefined
            ? undefined
            : { url: validatedTarget, ...(preservedMode !== undefined ? { mode: preservedMode } : {}) };
        try {
            const form = await readTarget(request);
            consentValues = form.consent;
            preservedMode = form.mode;
            if (response.destroyed === true)
                return true;
            if (form.mode !== undefined && !FORM_MODES.has(form.mode))
                throw new Error('Invalid diagnosis mode.');
            // 全モード共通の入口正規化の後でモードを振り分ける。公開フラグが
            // どちらも無い構成では登録済みホスト以外を拒否する（従来の登録モードと同じ）。
            target = normalizeWebTarget(form.url);
            validatedTarget = echoableTarget(form.url);
            const host = new URL(target).hostname;
            if (publicAccess && admissionLimited(request, Date.now())) {
                response.setHeader('Retry-After', String(admissionRetryAfterSeconds(request, Date.now())));
                dashboard(response, '診断の受付が密集しています。1分ほど時間をおいてお試しください。', 429);
                return true;
            }
            if (publicAccess) {
                // 同一IPの保持枠 (同意記録の作成より前に判定し、拒否された要求で台帳を増やさない)。
                const accessNow = Date.now();
                let owned = 0;
                let oldestExpiry = Number.POSITIVE_INFINITY;
                for (const record of jobs.values()) {
                    if (ownerMatches(record, owner) && record.expires >= accessNow) {
                        owned += 1;
                        oldestExpiry = Math.min(oldestExpiry, record.expires);
                    }
                }
                if (owned >= 4) {
                    const retryAfterSec = Number.isFinite(oldestExpiry)
                        ? Math.max(1, Math.ceil((oldestExpiry - accessNow) / 1000)) : 60;
                    response.setHeader('Retry-After', String(retryAfterSec));
                    dashboard(response, 'この接続からの診断結果の保存枠が埋まっています。保存期限を過ぎてからお試しください。', 429, validatedInput());
                    return true;
                }
            }
            else {
                // T-019: 認証モードでも単一利用者が実行枠を占有できないよう、待機中+実行中の利用者枠を適用する。
                let activeOwned = 0;
                for (const record of jobs.values()) {
                    if (ownerMatches(record, owner) && (record.state === 'queued' || record.state === 'running'))
                        activeOwned += 1;
                }
                if (activeOwned >= 4) {
                    response.setHeader('Retry-After', '60');
                    dashboard(response, 'この利用者の診断枠が埋まっています。少し時間をおいてお試しください。', 429, validatedInput());
                    return true;
                }
            }
            // DNS 所有権確認（challenge/verified）は proofKey を持つ公開チェック
            // 構成でのみ有効。それ以外は黙って別の診断に落とさず、使えない旨を伝える。
            if ((form.mode === 'challenge' || form.mode === 'verified') && (!allowPublicChecks || publicAccess)) {
                dashboard(response, 'DNSによる所有権の確認はこの環境では利用できません。簡易診断をお試しください。');
                return true;
            }
            if (!allowPublicChecks && !allowPublicLookup && !allowedHosts.includes(host)) {
                throw new Error('Invalid URL.');
            }
            if (form.mode === 'challenge') {
                html(response, 200, auditPage({ challenge: { target, ...proofFor(host, owner) } }));
                return true;
            }
            if (allowPublicChecks || allowPublicLookup) {
                if (form.mode === 'verified')
                    mode = 'verified';
                else if (form.mode === 'honkaku')
                    mode = 'public-honkaku';
                else if (form.mode === 'detailed' && target !== getOwnTarget())
                    mode = 'public-detailed';
                else if (form.mode === 'public' || !allowedHosts.includes(host)) {
                    mode = allowPublicLookup && form.mode === 'simple' ? 'public-simple' : 'public';
                }
            }
            // 本格診断は簡易診断と詳細診断の確認項目をすべて受動的に確認する方式として常時解決する（巡回なし）。
            // 能動検査は実行しない（事前許可済み対象のみ。未実施は報告書に表示する）。
            if (form.mode === 'honkaku' && mode === undefined)
                mode = 'public-honkaku';
            // チェックがある場合は拒否せず先へ進める。下の同意判定で、所有権の確認記録が
            // 無ければ受動ティア (public-detailed) へ降格して受理する (承認済み方針)。
            if (form.mode === 'detailed' && mode !== 'public-detailed'
                && !(consentValues.length === 1 && consentValues[0] === '1')
                && (target !== getOwnTarget() || !allowedHosts.includes(getOwnHost()))) {
                dashboard(response, '詳細診断は登録済みの自社ドメインに限ります。', 400, validatedInput());
                return true;
            }
            if (mode === undefined && form.mode !== undefined && REGISTERED_MODES.has(form.mode))
                mode = form.mode;
        }
        catch {
            if (response.destroyed !== true)
                dashboard(response, allowPublicLookup ? '公開サイトのドメイン名またはURLを入力してください。'
                    : allowPublicChecks ? '公開サイトの HTTP または HTTPS URL を入力してください。'
                        : '一覧にある登録済みドメインの HTTPS URL を入力してください。');
            return true;
        }
        const now = Date.now();
        // Consent gate (only when a store is configured; otherwise admission is
        // exactly as before). Coverage is keyed off stored records for this
        // owner+host, so the challenge/retry forms (no checkbox) keep working
        // for covered hosts. A self-ticked box is recorded honestly as
        // authorized-agent + manual-review, never dns-txt: the TXT proof is only
        // checked later at /run for verified mode.
        let consentId;
        // T-002: 申告 (manual-review) と証明 (dns-txt等) をジョブ上で区別する。
        let consentVerificationLevel = 'none';
        if (consentStore) {
            const consentHost = new URL(target).hostname;
            let covered = [];
            try {
                covered = (await consentStore.loadByHost(consentHost, now))
                    .filter(record => record.consenterId === owner);
            }
            catch {
                dashboard(response, '同意台帳を確認できませんでした。少し時間をおいてお試しください。', 503, validatedInput());
                return true;
            }
            // Diagnosis-kind gate (W4-67): a checkbox attestation records
            // passive-check only, so it admits simple/passive jobs but never
            // own-target detailed ones (crawl, content and deep-TLS stages).
            // Own-target detailed admission needs prior owner coverage whose
            // scope reaches beyond passive: a proof-verified record (dns-txt
            // and peers) or a record allowing a non-passive kind. The check
            // runs before any record or job is created, so a rejected detailed
            // request leaves neither.
            // Passive alignment (W6-14 G2): the runtime watch requires
            // 'passive-check' (web-audit.mjs), so admission must likewise only
            // select records allowing it. A header-only record otherwise admits
            // here and fails at /run with a denial row; now it is rejected at
            // admission, and in a mixed ledger the passive record governs.
            // Unspecified mode (mode undefined at this point) is admitted as
            // detailed, the strictest reading: /run forwards no auditMode for
            // it and web-audit.mjs treats an absent mode on the own host as
            // detailed (replay/scripts/deep-TLS stages), so a passive-only
            // record must not admit it. Explicit simple/public modes keep
            // their passive admission; without a store this gate never runs.
            // Owner PoC policy (2026-12-14): tiers resolved to public/passive
            // need no membership, DNS or file authentication — the checkbox
            // alone admits them on a passive-check record. Foreign 'detailed'
            // resolves to 'public-detailed' above (publicOnly at /run, skipped
            // items listed in the report), so it sits in the public tier here.
            // 'honkaku' likewise resolves to 'public-honkaku' (passive checks
            // maximized, active checks never run on this path).
            // Own-target 'detailed' with proof coverage keeps the full own-host
            // path; with only the checkbox it downgrades to 'public-detailed'
            // passive below (deep own stages skipped and listed). Unspecified
            // own-host mode and the verified DNS-proof flow are unchanged.
            const detailedMode = mode === undefined || mode === 'detailed';
            const publicTier = mode === 'simple' || mode === 'public' || mode === 'public-simple' || mode === 'public-detailed' || mode === 'public-honkaku';
            const proofVerified = new Set(['dns-txt', 'well-known-file', 'html-meta-tag', 'email-confirmation']);
            const hasPassiveCheck = (record) => Array.isArray(record.allowedDiagnosisKinds)
                && record.allowedDiagnosisKinds.includes('passive-check');
            const allowsDetailed = (record) => proofVerified.has(record.ownershipVerificationMethod)
                || (Array.isArray(record.allowedDiagnosisKinds)
                    && record.allowedDiagnosisKinds.some(kind => kind !== 'passive-check'));
            const detailedConsentMessage = '詳細診断はチェックボックスの確認だけでは実行できません。DNS TXT によるドメイン所有権の確認（ドメイン認証）を行ってから、詳細診断をお試しください。簡易診断は確認チェックで実行できます。';
            const consentRequiredMessage = '診断するには、対象サイトを自分で管理しているか、点検の許可を得ていることを確認してください。';
            // Consent gate (R09-01): admission requires an owner-scoped governing
            // record (another owner's coverage admits neither detailed nor
            // checkbox-free simple, T11/T03). The diagnosis-kind finder is not an
            // admission path here; CLI modes use it directly. The chosen id binds
            // the job and /run re-reads it through getById so revocation between
            // admission and execution (and mid-run, via the audit watch) stops it.
            const governing = detailedMode
                ? covered.find(record => hasPassiveCheck(record) && allowsDetailed(record))
                : covered.find(hasPassiveCheck);
            if (governing !== undefined) {
                consentId = governing.id;
                consentVerificationLevel = proofVerified.has(governing.ownershipVerificationMethod) ? 'proof' : 'attestation';
            }
            else if (detailedMode && mode === 'detailed' && consentValues.length === 1 && consentValues[0] === '1'
                && (covered.length === 0 || covered.some(hasPassiveCheck))) {
                // Own-target detailed with only the checkbox: admit the passive
                // tier (public-detailed) on a passive-check record, creating it
                // internally when absent. Deep own stages stay gated on proof
                // coverage above and are listed as not run in the report.
                try {
                    const existingPassive = covered.find(hasPassiveCheck);
                    consentId = existingPassive !== undefined ? existingPassive.id : (await consentStore.add(createConsentRecord({
                        id: randomUUID(),
                        targetHosts: [{ host: consentHost, includeSubdomains: false }],
                        consentedAt: new Date(now).toISOString(),
                        expiresAt: new Date(now + (consentTtlMs ?? defaultConsentTtlMs)).toISOString(),
                        consenterKind: 'authorized-agent',
                        consenterId: owner,
                        ownershipVerificationMethod: 'manual-review',
                        allowedDiagnosisKinds: ['passive-check'],
                    }))).id;
                    consentVerificationLevel = 'attestation';
                    mode = 'public-detailed';
                }
                catch {
                    dashboard(response, '同意台帳を確認できませんでした。少し時間をおいてお試しください。', 503);
                    return true;
                }
            }
            else if (!covered.length && consentValues.length === 1 && consentValues[0] === '1' && !detailedMode
                && (publicTier || mode === 'verified')) {
                try {
                    const created = await consentStore.add(createConsentRecord({
                        id: randomUUID(),
                        targetHosts: [{ host: consentHost, includeSubdomains: false }],
                        consentedAt: new Date(now).toISOString(),
                        expiresAt: new Date(now + (consentTtlMs ?? defaultConsentTtlMs)).toISOString(),
                        consenterKind: 'authorized-agent',
                        consenterId: owner,
                        ownershipVerificationMethod: 'manual-review',
                        allowedDiagnosisKinds: ['passive-check'],
                    }));
                    consentId = created.id;
                    consentVerificationLevel = 'attestation';
                }
                catch {
                    dashboard(response, '同意台帳を確認できませんでした。少し時間をおいてお試しください。', 503, validatedInput());
                    return true;
                }
            }
            else {
                // Denial logging (R09-01 expanded by T-022): every consent-gate
                // rejection leaves a denial row (host + reason, no secrets).
                // Kind-mismatch refusals use diagnosis-kind-not-allowed; the
                // admission copy shown to the user is unchanged.
                const detailedDenial = detailedMode
                    && (covered.length > 0 || (consentValues.length === 1 && consentValues[0] === '1'));
                if (typeof consentStore.appendDenial === 'function') {
                    try {
                        await consentStore.appendDenial({
                            schemaVersion: 1, id: randomUUID(), deniedAt: new Date().toISOString(),
                            targetHost: consentHost,
                            reason: detailedDenial ? 'diagnosis-kind-not-allowed' : 'host-not-in-scope',
                            operator: owner,
                        });
                    }
                    catch { /* The denial itself is already enforced; the log is best-effort. */ }
                }
                dashboard(response, `${detailedDenial ? detailedConsentMessage : consentRequiredMessage} 同意記録が確認できませんでした。対象ホストの有効な同意記録を同意台帳に登録してください。`, 400, validatedInput());
                return true;
            }
        }
        // Busy slots no longer reject admission: the job joins the in-memory
        // queue (bounded by maxJobs) and the server-side processor runs it in
        // order when the single slot and start interval allow. The store-full
        // 429 below remains a hard rejection, with the typed input preserved.
        for (const [id, record] of jobs) {
            if (record.expires < now)
                jobs.delete(id);
        }
        if (jobs.size >= maxJobs) {
            const nextExpiry = Math.min(...[...jobs.values()].map(record => record.expires));
            response.setHeader('Retry-After', String(Math.max(1, Math.ceil((nextExpiry - now) / 1000))));
            dashboard(response, '保存枠が埋まっています。既存の診断結果の保存期限を過ぎてからお試しください。', 429, validatedInput());
            return true;
        }
        // T-026: 冪等性。同一所有者・対象・同意・時間窓で待機中/実行中の診断があればそれを再利用する
        // (二重送信で同一診断が複数queuedされるのを防ぐ)。
        // 冪等性はクライアントが明示したキーがある場合のみ適用する（T-026是正）。
        // キー無しの再送信（同一対象の別診断）は従来どおり新規ジョブとして扱い、
        // 件数制限・所有者枠の判定を潰さない。
        const clientIdempotencyKey = typeof request.headers['idempotency-key'] === 'string'
            && request.headers['idempotency-key'].trim() !== '' && request.headers['idempotency-key'].length <= 128
            ? request.headers['idempotency-key'].trim() : undefined;
        const idempotencyKey = clientIdempotencyKey !== undefined
            ? [owner, clientIdempotencyKey].join('\u0000') : undefined;
        if (idempotencyKey !== undefined) {
            for (const existing of jobs.values()) {
                if (existing.idempotencyKey === idempotencyKey && (existing.state === 'queued' || existing.state === 'running')) {
                    // キーは対象・モードと結び付ける。同じキーを別診断に使い回した場合は、
                    // 静かに初回の結果へ寄せず競合として返す（T-026残余是正）。
                    if (existing.target !== target || (existing.mode ?? '') !== (mode ?? '')) {
                        dashboard(response, '同じ冪等性キーが異なる診断に使われています。キーを変えてお試しください。', 409, validatedInput());
                        return true;
                    }
                    redirect(response, existing.id);
                    return true;
                }
            }
        }
        const id = randomUUID();
        const visitorMeta = visitorEventsEnabled ? {
            ...(request.headers['user-agent'] !== undefined ? { userAgent: request.headers['user-agent'] } : {}),
            ...(request.headers['referer'] !== undefined ? { referrer: request.headers['referer'] } : {}),
        } : undefined;
        const newRecord = { id, owner, target, ...(mode !== undefined ? { mode } : {}), state: 'queued', expires: now + effectiveRetentionMs, createdAt: now, verificationLevel: consentVerificationLevel, ...(consentId !== undefined ? { consentId } : {}), ...(idempotencyKey !== undefined ? { idempotencyKey } : {}), ...(database !== undefined ? { ownerHash: hashAuditOwner(owner) } : {}), ...(visitorMeta !== undefined ? { visitorMeta } : {}) };
        jobs.set(id, newRecord);
        persistRecord(newRecord);
        recordVisitorEvent(newRecord.visitorMeta, owner, 'diagnosis-started', mode);
        bumpAuditMetric('started', mode);
        scheduleProcessor();
        redirect(response, id);
        return true;
    };
}
