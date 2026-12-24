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
import type { ConsentCheckReason, ConsentRecord, CreateDiagnosisAuditEntryInput, DiagnosisKind } from './web-consent.mjs';
import { ConsentWatchError } from './web-consent-watch.mjs';
import type { ConsentWatchReason } from './web-consent-watch.mjs';
import type { ConsentDenialLog } from './web-consent-store.mjs';
import { isRecord } from './web-types.mjs';
import { parsePublicAuditTarget, validatePassiveTarget } from './web-passive.mjs';
import { hashAuditOwner } from './web-db.mjs';
import type { AuditDatabase, JobStatisticsRow } from './web-db.mjs';
import { classifySiteFromReport, SITE_KIND_FOCUS_HINTS_JA } from './web-site-classification.mjs';
import type { SiteClassification } from './web-site-classification.mjs';
import { buildUsageEvent } from './web-visitor.mjs';
import { computeLeadScore, isProposalCategory, LEAD_SCORE_RUBRIC_VERSION } from './web-sales-scoring.mjs';
import type { LeadScoreInput } from './web-sales-scoring.mjs';
import { normalizeCompanyRecord } from './web-company-enrichment.mjs';
import { diffReports, parseReport } from './web-report-diff.mjs';

/** バイト列（実行時は node:buffer の Buffer。toString('utf8') が utf8 として働く）。 */
type BufferBytes = Uint8Array & { toString(encoding: string): string };

interface HmacLike {
  update(data: string): HmacLike;
  digest(encoding: string): string;
}
type CreateHmacFn = (algorithm: string, key: string | BufferBytes) => HmacLike;
type RandomBytesFn = (size: number) => BufferBytes;
type RandomUuidFn = () => string;

function isAuditDatabaseLike(value: unknown): value is AuditDatabase {
  return isRecord(value)
    && typeof value['saveJob'] === 'function'
    && typeof value['loadJobs'] === 'function'
    && typeof value['purgeExpiredJobs'] === 'function';
}

function isCreateHmacFn(value: unknown): value is CreateHmacFn {
  return typeof value === 'function';
}

function isRandomBytesFn(value: unknown): value is RandomBytesFn {
  return typeof value === 'function';
}

function isRandomUuidFn(value: unknown): value is RandomUuidFn {
  return typeof value === 'function';
}

type TimingSafeEqualFn = (a: Uint8Array, b: Uint8Array) => boolean;

function isTimingSafeEqualFn(value: unknown): value is TimingSafeEqualFn {
  return typeof value === 'function';
}

const cryptoSpecifier: string = 'node:crypto';
const cryptoModule: unknown = await import(cryptoSpecifier);
const createHmacValue: unknown = isRecord(cryptoModule) ? cryptoModule['createHmac'] : undefined;
if (!isCreateHmacFn(createHmacValue)) {
  throw new TypeError('node:crypto の createHmac を取得できませんでした');
}
const createHmac: CreateHmacFn = createHmacValue;
const randomBytesValue: unknown = isRecord(cryptoModule) ? cryptoModule['randomBytes'] : undefined;
if (!isRandomBytesFn(randomBytesValue)) {
  throw new TypeError('node:crypto の randomBytes を取得できませんでした');
}
const randomBytes: RandomBytesFn = randomBytesValue;
const randomUuidValue: unknown = isRecord(cryptoModule) ? cryptoModule['randomUUID'] : undefined;
if (!isRandomUuidFn(randomUuidValue)) {
  throw new TypeError('node:crypto の randomUUID を取得できませんでした');
}
const randomUUID: RandomUuidFn = randomUuidValue;
const timingSafeEqualValue: unknown = isRecord(cryptoModule) ? cryptoModule['timingSafeEqual'] : undefined;
if (!isTimingSafeEqualFn(timingSafeEqualValue)) {
  throw new TypeError('node:crypto の timingSafeEqual を取得できませんでした');
}
const timingSafeEqual: TimingSafeEqualFn = timingSafeEqualValue;

/** DNS TXT 解決器（未検証のまま保持する。cancel は期限超過時にだけ呼ばれる）。 */
interface ProofResolverLike {
  resolveTxt(name: string): Promise<readonly (readonly string[])[]>;
  cancel(): void;
}
type ResolverCtor = new () => ProofResolverLike;

function isResolverCtor(value: unknown): value is ResolverCtor {
  return typeof value === 'function';
}

const dnsSpecifier: string = 'node:dns/promises';
const dnsModule: unknown = await import(dnsSpecifier);
const resolverValue: unknown = isRecord(dnsModule) ? dnsModule['Resolver'] : undefined;
if (!isResolverCtor(resolverValue)) {
  throw new TypeError('node:dns/promises の Resolver を取得できませんでした');
}
const Resolver: ResolverCtor = resolverValue;

/** node:buffer の Buffer（使う concat だけの最小型）。 */
interface BufferLike {
  concat(chunks: readonly Uint8Array[]): BufferBytes;
}

function isBufferLike(value: unknown): value is BufferLike {
  return typeof value === 'function';
}

const bufferSpecifier: string = 'node:buffer';
const bufferModule: unknown = await import(bufferSpecifier);
const bufferValue: unknown = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (!isBufferLike(bufferValue)) {
  throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
const nodeBuffer: BufferLike = bufferValue;

/** web-audit.mjs の createWebAudit が実際に読む受け口（読まない欄は未知のまま保持する）。 */
interface CreateWebAuditOptionsLike {
  readonly allowedHosts: readonly string[];
  readonly dkimByHost?: unknown;
  readonly advisories?: unknown;
  readonly productAdvisories?: unknown;
  readonly kevCatalog?: unknown;
  readonly lifecycle?: unknown;
  readonly localPsbl?: unknown;
  readonly feodo?: unknown;
  readonly carpathian?: unknown;
  readonly refreshCarpathian?: unknown;
  readonly inspectOwnScripts?: unknown;
  readonly validateDnssec?: unknown;
  readonly inspectModernTls?: unknown;
  readonly inspectCrawl?: unknown;
  readonly crawlMaxPages?: unknown;
  readonly replayOwnPage?: unknown;
  readonly tlsReference?: unknown;
  readonly offlineRevocation?: unknown;
  readonly inspectWebCheck?: unknown;
  readonly webCheck?: unknown;
  readonly webCheckFetchJson?: unknown;
  readonly webCheckBaseUrl?: unknown;
  readonly webCheckTimeoutMs?: unknown;
  readonly webCheckDeadlineMs?: unknown;
  readonly consentIntervalMs?: unknown;
}

/** 診断実行関数への呼び出しオプション（web-audit.mjs の呼び出し形）。 */
interface RunAuditOptionsLike {
  onProgress(phase: string): void;
  readonly allowedHosts: readonly string[];
  readonly targetHosts: readonly string[];
  readonly publicOnly: boolean;
  readonly auditMode?: string;
  readonly leaseId?: string;
  readonly consentRecord?: () => Promise<ConsentRecord | null>;
  /** ジョブ単位の中断シグナル (cancel / 全体deadline)。対応する診断部品へ渡す。 */
  readonly signal?: AbortSignal;
}
type RunAuditFn = (target: string, options: RunAuditOptionsLike) => Promise<unknown>;
type CreateWebAuditFn = (options: CreateWebAuditOptionsLike) => RunAuditFn;

function isDiagnosticPhases(value: unknown): value is Readonly<Record<string, string>> {
  return isRecord(value) && Object.values(value).every((label: unknown): label is string => typeof label === 'string');
}

function isCreateWebAuditFn(value: unknown): value is CreateWebAuditFn {
  return typeof value === 'function';
}

const webAuditSpecifier: string = './web-audit.mjs';
const webAuditModule: unknown = await import(webAuditSpecifier);
const diagnosticPhasesValue: unknown = isRecord(webAuditModule) ? webAuditModule['WEB_DIAGNOSTIC_PHASES'] : undefined;
if (!isDiagnosticPhases(diagnosticPhasesValue)) {
  throw new TypeError('./web-audit.mjs の WEB_DIAGNOSTIC_PHASES を取得できませんでした');
}
const phases: Readonly<Record<string, string>> = diagnosticPhasesValue;
const createWebAuditValue: unknown = isRecord(webAuditModule) ? webAuditModule['createWebAudit'] : undefined;
if (!isCreateWebAuditFn(createWebAuditValue)) {
  throw new TypeError('./web-audit.mjs の createWebAudit を取得できませんでした');
}
const createWebAudit: CreateWebAuditFn = createWebAuditValue;

/** HTTP リクエスト（node:http の IncomingMessage のうち本モジュールが読む形）。 */
export interface AuditRequestLike extends AsyncIterable<Uint8Array> {
  readonly url: string;
  readonly method: string | undefined;
  readonly headers: Readonly<Record<string, string | undefined>>;
  readonly headersDistinct: Readonly<Record<string, readonly string[] | undefined>>;
  /** node:http のソケット (実IPの取得用)。合成リクエストでは省略される。 */
  readonly socket?: { readonly remoteAddress?: string | undefined };
}

/** HTTP レスポンス（node:http の ServerResponse のうち本モジュールが使う形）。 */
export interface AuditResponseLike {
  writeHead(status: number, headers?: Readonly<Record<string, string>>): void;
  end(body?: string | Uint8Array): void;
  setHeader(name: string, value: string): void;
  readonly destroyed?: boolean;
}

export type JobState = 'queued' | 'running' | 'completed' | 'failed';

/** 診断ジョブ（結果画面へ渡す形。レポート本体は未検証のまま保持する）。 */
interface AuditJobRecord {
  id: string;
  owner: string;
  /** 永続化時に算出した所有者ハッシュ。復旧レコードは owner が空でこちらで照合する。 */
  ownerHash?: string;
  target: string;
  mode?: string;
  state: JobState;
  expires: number;
  createdAt: number;
  attempts?: number;
  /** 再試行時に尊重する Retry-After (ms)。実行時にだけ付く一時情報。 */
  retryAfterMs?: number;
  /** 利用者によるキャンセル要求 (cancel ルート) の印。一時情報。 */
  cancelRequested?: boolean;
  /** ジョブ全体deadline超過の印。一時情報。 */
  deadlineExceeded?: boolean;
  /** 同意の検証水準 (dns-txt等の証明 / チェックボックス申告 / ストア無し)。表示区別用。 */
  verificationLevel?: 'proof' | 'attestation' | 'none';
  /** 冪等キー (所有者+対象+同意+時間窓)。インメモリのみ。 */
  idempotencyKey?: string;
  consentId?: string;
  phase?: string;
  error?: string;
  pdf?: Uint8Array;
  report?: unknown;
  /** 訪問イベント収集用の一時メタ (永続化しない)。収集有効時のみ付く。 */
  visitorMeta?: { readonly userAgent?: string | undefined; readonly referrer?: string | undefined };
}

/**
 * 診断要求者の役割（一般利用者 / 診断担当者 / 管理者）。
 * 割り当ては Basic 認証の資格情報ファイルではなく、別のサーバー設定で行う。
 */
export const ACTOR_ROLES = ['user', 'operator', 'admin'] as const;
export type ActorRole = (typeof ACTOR_ROLES)[number];

const actorRoleSet: ReadonlySet<string> = new Set(ACTOR_ROLES);

function isActorRole(value: unknown): value is ActorRole {
  return typeof value === 'string' && actorRoleSet.has(value);
}

/** 設定された役割があればそれを、無ければ最小権限の 'user' を返す。型に合わない設定値は例外にする。 */
export function resolveActorRole(owner: string, roleByOwner?: unknown): ActorRole {
  if (roleByOwner === undefined) return 'user';
  if (!isRecord(roleByOwner)) {
    throw new TypeError('Invalid actor role configuration.');
  }
  if (typeof owner !== 'string' || !Object.hasOwn(roleByOwner, owner)) return 'user';
  const role: unknown = roleByOwner[owner];
  if (!isActorRole(role)) {
    throw new TypeError('Invalid actor role configuration.');
  }
  return role;
}

function assertValidRoleByOwner(roleByOwner: unknown): void {
  if (roleByOwner === undefined) return;
  if (!isRecord(roleByOwner)) {
    throw new TypeError('Invalid actor role configuration.');
  }
  for (const role of Object.values(roleByOwner)) {
    if (!isActorRole(role)) {
      throw new TypeError('Invalid actor role configuration.');
    }
  }
}

/** 診断リース（実行枠の確保。release は終了時に必ず呼ばれる）。 */
export interface DiagnosticLease {
  readonly id: string;
  readonly release: () => void | Promise<void>;
}

/** 同意ストア（本モジュールが実際に呼ぶ形。appendDenial は任意）。 */
export interface ConsentStoreLike {
  loadByHost(host: string, now: number): Promise<readonly ConsentRecord[]>;
  getById(id: string): Promise<ConsentRecord | null>;
  add(record: ConsentRecord): Promise<ConsentRecord>;
  appendDenial?(log: ConsentDenialLog): Promise<unknown>;
  /** 診断成功時の実行履歴行 (任意。sink未設定のストアでは例外になり得るため呼び出し側で握る)。 */
  appendAuditEnd?(input: CreateDiagnosisAuditEntryInput): Promise<unknown>;
}

export interface CreateAuditRoutesOptions {
  readonly allowPublicChecks?: boolean;
  readonly allowPublicLookup?: boolean;
  readonly proofSecret?: string;
  readonly reportAudience?: string;
  readonly verificationOrigin?: string;
  readonly inspectOwnScripts?: boolean;
  readonly validateDnssec?: unknown;
  readonly inspectModernTls?: boolean;
  readonly inspectCrawl?: boolean;
  readonly crawlMaxPages?: number;
  readonly replayOwnPage?: unknown;
  readonly tlsReference?: unknown;
  readonly offlineRevocation?: unknown;
  readonly inspectWebCheck?: boolean;
  readonly webCheck?: unknown;
  readonly webCheckFetchJson?: unknown;
  readonly webCheckBaseUrl?: string;
  readonly webCheckTimeoutMs?: number;
  readonly webCheckDeadlineMs?: number;
  readonly beginDiagnosticLease?: () => Promise<DiagnosticLease>;
  readonly makeProofResolver?: () => ProofResolverLike;
  readonly allowedHosts: readonly string[];
  readonly origin: string;
  readonly audit?: RunAuditFn;
  readonly dkimByHost?: unknown;
  readonly advisories?: unknown;
  readonly productAdvisories?: unknown;
  readonly kevCatalog?: unknown;
  readonly lifecycle?: unknown;
  readonly localPsbl?: unknown;
  readonly feodo?: unknown;
  readonly carpathian?: unknown;
  readonly refreshCarpathian?: boolean;
  readonly consentStore?: ConsentStoreLike;
  readonly consentIntervalMs?: number;
  readonly consentTtlMs?: number;
  readonly roleByOwner?: Readonly<Record<string, ActorRole>>;
  readonly publicAccess?: boolean;
  /** SQLite 永続化 (任意)。未設定時は従来どおりインメモリのみ。 */
  readonly database?: AuditDatabase;
  /** 診断ジョブの保持期間 (ms)。未設定時は既定30分。30分超は database 必須。 */
  readonly jobRetentionMs?: number;
  /** 訪問イベント収集 (既定無効。database 必須)。有効化は運用者の明示設定のみ。 */
  readonly visitorEventsEnabled?: boolean;
  /** 診断キルスイッチ (true の間は新規受付を拒否し、実行開始も止める)。環境変数の都度評価用。 */
  readonly diagnosticSuspended?: () => boolean;
  /** ジョブ全体の上限時間 (ms)。超過は failed 化する。既定は10分。 */
  readonly jobDeadlineMs?: number;
  /** 診断開始の最低間隔 (ms)。初回・再試行の両方に適用する。既定は10秒。 */
  readonly auditIntervalMs?: number;
}

export type AuditRouteHandler = (
  request: AuditRequestLike,
  response: AuditResponseLike,
  owner: string,
) => Promise<boolean>;

const idRoute = /^\/results\/([0-9a-f-]{36})(?:\/(report\.html|report\.pdf|run|status|cancel))?$/;
const dashboardCsp = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'";
const auditIntervalMs = 10_000;
const maxJobs = 20;
const retentionMs = 30 * 60 * 1000;
const maxJobRetentionMs = 30 * 24 * 60 * 60 * 1000;

/** 保持期間を画面表示用の短い表記へ寄せる (30分 / 2時間 / 30日)。 */
export function formatJobRetentionLabel(ms: number): string {
  if (ms % 86_400_000 === 0) return `${String(ms / 86_400_000)}日`;
  if (ms % 3_600_000 === 0) return `${String(ms / 3_600_000)}時間`;
  return `${String(Math.round(ms / 60_000))}分`;
}
const REGISTERED_MODES: ReadonlySet<string> = new Set(['simple', 'detailed']);
const FORM_MODES: ReadonlySet<string> = new Set([...REGISTERED_MODES, 'public', 'verified', 'challenge', 'honkaku']);
// Mirrors CONSENT_DENIAL_REASONS in web-consent-store.mjs; only these
// reasons earn a denial-log row, stale/check failures do not.
const consentDenialReasons: ReadonlySet<string> = new Set([
  'invalid-record', 'invalid-now', 'revoked', 'not-yet-valid', 'expired',
  'host-excluded', 'host-not-in-scope', 'diagnosis-kind-not-allowed',
]);
const defaultConsentTtlMs = 24 * 60 * 60 * 1000;

function isConsentDenialReason(reason: ConsentWatchReason | null): reason is ConsentCheckReason {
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

function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolve) => { setTimeout(resolve, ms); });
}

/** エラーから Retry-After 相当を取り出す (ms、上限60秒)。数値プロパティと秒数文字列ヘッダに対応する。 */
function retryAfterMsFrom(error: unknown): number | undefined {
  const capMs = 60_000;
  const fromRecord = (value: unknown): number | undefined => {
    if (!isRecord(value)) return undefined;
    const direct: unknown = value['retryAfterMs'];
    if (typeof direct === 'number' && Number.isFinite(direct) && direct >= 0) {
      return Math.min(Math.floor(direct), capMs);
    }
    const headers: unknown = value['headers'];
    if (isRecord(headers)) {
      const raw: unknown = headers['retry-after'] ?? headers['Retry-After'];
      if (typeof raw === 'string' && /^\d{1,6}$/.test(raw.trim())) {
        return Math.min(Number(raw.trim()) * 1000, capMs);
      }
    }
    return undefined;
  };
  return fromRecord(error) ?? (isRecord(error) ? fromRecord(error['cause']) : undefined);
}

/** AbortSignal で起こせる sleep。シグナルが発火したら残り時間を待たずに戻る (呼び出し側が印で判定する)。 */
function sleepWithAbort(ms: number, signal: AbortSignal | undefined): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  if (signal === undefined) return sleep(ms);
  if (signal.aborted) return Promise.resolve();
  return new Promise<void>((resolve) => {
    const onAbort = (): void => {
      clearTimeout(timer);
      resolve();
    };
    const timer: ReturnType<typeof setTimeout> = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal.addEventListener('abort', onAbort, { once: true });
    if (signal.aborted) onAbort();
  });
}

/** ジョブシグナルで診断Promiseを打ち切るレース。signal を無視する部品でもスロットを解放できる。 */
async function raceWithJobSignal(promise: Promise<unknown>, signal: AbortSignal | undefined): Promise<unknown> {
  if (signal === undefined) return promise;
  if (signal.aborted) throw new Error('診断が中断されました。');
  return new Promise<unknown>((resolve, reject) => {
    const onAbort = (): void => {
      const error = new Error('診断が中断されました。');
      error.name = 'AbortError';
      reject(error);
    };
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (value: unknown) => { signal.removeEventListener('abort', onAbort); resolve(value); },
      (error: unknown) => { signal.removeEventListener('abort', onAbort); reject(error instanceof Error ? error : new Error('診断が中断されました。')); },
    );
  });
}

function redirect(response: AuditResponseLike, id: string): void {
  response.writeHead(303, { Location: '/results/' + id });
  response.end();
}

function html(response: AuditResponseLike, status: number, body: string, headOnly = false): void {
  response.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': dashboardCsp, 'Referrer-Policy': 'same-origin', 'X-Content-Type-Options': 'nosniff' });
  response.end(headOnly ? undefined : body);
}

interface DiagnosisFormLike {
  readonly url: string;
  readonly mode: string | undefined;
  readonly consent: readonly string[];
}

async function readTarget(request: AuditRequestLike): Promise<DiagnosisFormLike> {
  if (request.headersDistinct['content-type']?.length !== 1
      || request.headers['content-type']?.split(';')[0]?.trim() !== 'application/x-www-form-urlencoded') {
    throw new Error('Invalid form.');
  }
  const chunks: Uint8Array[] = [];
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
  if (values.length !== 1) throw new Error('Invalid form.');
  const modes = form.getAll('mode');
  if (modes.length > 1) throw new Error('Invalid form.');
  const urlValue = values[0];
  if (urlValue === undefined) throw new Error('Invalid form.');
  return { url: urlValue, mode: modes[0], consent: form.getAll('consent') };
}

// 入口の URL 正規化（全モード共通）。空白を除き、スキームが無ければ https:// を補い、
// URL として解釈してホスト名だけを取り出す（IDN は punycode 化され、大文字は小文字化される）。
// パス・クエリ・フラグメントは対象判定には使わない。厳格な構文検証は
// parsePublicAuditTarget に任せる（IP リテラル・単一ラベル・末尾ドット等を拒否）。
// 既定ポート（https の 443、http の 80）は URL が落とすため受理し、それ以外は拒否する。
function normalizeWebTarget(raw: string): string {
  const value: string = raw.trim();
  if (!value) throw new Error('Invalid URL.');
  const input: URL = new URL(value.includes('://') ? value : 'https://' + value);
  if (!['https:', 'http:'].includes(input.protocol) || input.username || input.password || input.port) {
    throw new Error('Invalid URL.');
  }
  if (!input.hostname) throw new Error('Invalid URL.');
  return parsePublicAuditTarget('https://' + input.hostname + '/');
}

function isConsentStoreCandidate(value: unknown): value is ConsentStoreLike {
  if (value === null || typeof value !== 'object') return false;
  return typeof Reflect.get(value, 'loadByHost') === 'function'
    && typeof Reflect.get(value, 'getById') === 'function'
    && typeof Reflect.get(value, 'add') === 'function';
}

function isDiagnosticLease(value: unknown): value is DiagnosticLease {
  if (value === null || (typeof value !== 'object' && typeof value !== 'function')) return false;
  const idValue: unknown = Reflect.get(value, 'id');
  const releaseValue: unknown = Reflect.get(value, 'release');
  return typeof idValue === 'string' && idValue.length > 0 && typeof releaseValue === 'function';
}

type AuditPageProps = NonNullable<Parameters<typeof renderAuditPage>[0]>;


// 運用計測（S17 Phase 1）：診断の開始・完了・失敗・PDF取得を方式別に数える。
// 個人情報は持たず、外部送信もしない。集計はプロセス内メモリのみで、再起動で消える
// （分母・解釈は docs/operations/METRICS.md）。stderr の1行ログが運用証跡になる。
export type AuditMetricEvent = 'started' | 'completed' | 'failed' | 'pdf';
const auditMetricCounts: Record<AuditMetricEvent, Map<string, number>> = {
  started: new Map(), completed: new Map(), failed: new Map(), pdf: new Map(),
};

interface MetricStderrLike { write(chunk: string): unknown }
function isMetricStderrLike(value: unknown): value is MetricStderrLike {
  return isRecord(value) && typeof value['write'] === 'function';
}

function bumpAuditMetric(event: AuditMetricEvent, mode: string | undefined): void {
  const key = mode !== undefined && mode !== '' ? mode : 'unspecified';
  const counts = auditMetricCounts[event];
  const next = (counts.get(key) ?? 0) + 1;
  counts.set(key, next);
  const proc: unknown = globalThis.process;
  const stderr: unknown = isRecord(proc) ? proc['stderr'] : undefined;
  if (isMetricStderrLike(stderr)) {
    try { stderr.write(`securi_metric event=${event} mode=${key} count=${String(next)}\n`); } catch { /* ログ失敗で診断を壊さない */ }
  }
}

/** 運用ログ1行を stderr へ出す (失敗しても呼び出し側を壊さない)。秘密・内部詳細を含まない文面でのみ使う。 */
function writeAuditLogLine(line: string): void {
  const proc: unknown = globalThis.process;
  const stderr: unknown = isRecord(proc) ? proc['stderr'] : undefined;
  if (isMetricStderrLike(stderr)) {
    try { stderr.write(line); } catch { /* ログ失敗で診断を壊さない */ }
  }
}

/** 管理者集計の1日分。少数日は再識別防止のため null (suppressed) で返す。 */
export interface DailyModeStatistics {
  readonly started: number;
  readonly completed: number;
  readonly failed: number;
}

export interface DailyJobStatistics {
  readonly day: string;
  readonly started: number | null;
  readonly completed: number | null;
  readonly failed: number | null;
  readonly medianDurationMs: number | null;
  readonly p95DurationMs: number | null;
  readonly byMode: Readonly<Record<string, DailyModeStatistics>> | null;
  readonly suppressed: boolean;
}

export function buildDailyJobStatistics(
  rows: readonly JobStatisticsRow[],
): DailyJobStatistics[] {
  const byDay = new Map<string, JobStatisticsRow[]>();
  for (const row of rows) {
    const day: string = new Date(row.createdAt).toISOString().slice(0, 10);
    const list: JobStatisticsRow[] = byDay.get(day) ?? [];
    list.push(row);
    byDay.set(day, list);
  }
  return [...byDay.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([day, dayRows]): DailyJobStatistics => {
      if (dayRows.length < 5) {
        return {
          day, started: null, completed: null, failed: null,
          medianDurationMs: null, p95DurationMs: null, byMode: null, suppressed: true,
        };
      }
      const durations: number[] = dayRows
        .filter((row) => row.state === 'completed' && row.finishedAt !== undefined && row.finishedAt >= row.createdAt)
        .map((row) => (row.finishedAt ?? row.createdAt) - row.createdAt)
        .sort((a, b) => a - b);
      const medianDurationMs: number | null = durations.length === 0
        ? null
        : durations[Math.floor(durations.length / 2)] ?? null;
      const p95DurationMs: number | null = durations.length === 0
        ? null
        : durations[Math.min(durations.length - 1, Math.ceil(durations.length * 0.95) - 1)] ?? null;
      const byMode: Record<string, DailyModeStatistics> = {};
      for (const row of dayRows) {
        const key: string = row.mode !== undefined && row.mode !== '' ? row.mode : 'unspecified';
        const current: DailyModeStatistics = byMode[key] ?? { started: 0, completed: 0, failed: 0 };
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

export function auditMetricsSnapshot(): Record<AuditMetricEvent, Record<string, number>> {
  const snapshot: Record<AuditMetricEvent, Record<string, number>> = { started: {}, completed: {}, failed: {}, pdf: {} };
  const events: readonly AuditMetricEvent[] = ['started', 'completed', 'failed', 'pdf'];
  for (const event of events) {
    snapshot[event] = Object.fromEntries(auditMetricCounts[event]);
  }
  return snapshot;
}

function jsonResponse(response: AuditResponseLike, status: number, value: unknown, headOnly = false): void {
  response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  response.end(headOnly ? undefined : JSON.stringify(value));
}

async function readJsonBody(request: AuditRequestLike): Promise<Record<string, unknown> | null> {
  // CRM (JSON API) の POST は Content-Type application/json を必須とする
  // (単純リクエスト型の CSRF を Content-Type でも弾く。Origin 検証と併用)。
  if (request.headersDistinct['content-type']?.length !== 1
      || request.headers['content-type']?.split(';')[0]?.trim().toLowerCase() !== 'application/json') {
    return null;
  }
  const chunks: Uint8Array[] = [];
  let length = 0;
  for await (const chunk of request) {
    length += chunk.length;
    if (length > 65_536) return null;
    chunks.push(chunk);
  }
  try {
    const parsed: unknown = JSON.parse(nodeBuffer.concat(chunks).toString('utf8'));
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function optionalStringField(body: Record<string, unknown>, key: string, maxLength: number): string | undefined {
  const value: unknown = body[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string') throw new TypeError(`Field ${key} must be a string.`);
  const text: string = value.trim().slice(0, maxLength);
  return text !== '' ? text : undefined;
}

function requiredStringField(body: Record<string, unknown>, key: string, maxLength: number): string {
  const value: string | undefined = optionalStringField(body, key, maxLength);
  if (value === undefined) throw new TypeError(`Field ${key} is required.`);
  return value;
}

function optionalIntField(body: Record<string, unknown>, key: string): number | null {
  const value: unknown = body[key];
  if (value === undefined || value === null) return null;
  if (typeof value !== 'number' || !Number.isInteger(value)) {
    throw new TypeError(`Field ${key} must be an integer.`);
  }
  return value;
}

/** レポートの評価基準版を取り出す (比較の同一条件判定用)。 */
function reportMethodVersion(report: unknown): string {
  if (!isRecord(report)) return 'unknown';
  const summary: unknown = report['summary'];
  if (isRecord(summary) && typeof summary['methodVersion'] === 'string') return summary['methodVersion'];
  return 'unknown';
}

export interface JobComparison {
  readonly entries: readonly string[];
  readonly coverageBefore: number;
  readonly coverageAfter: number;
  readonly truncated: number;
}

/**
 * 前回診断との差分 (同一方式・同一評価基準のときだけ)。版が食い違う場合は null。
 * 差分は状態変化の一覧として表し、スコアにはしない。
 */
function buildJobComparison(beforeReport: unknown, afterReport: unknown): JobComparison | null {
  if (reportMethodVersion(beforeReport) !== reportMethodVersion(afterReport)) return null;
  let afterIds: readonly string[];
  try {
    afterIds = parseReport(afterReport).checks.map((check) => check.id);
  } catch {
    return null;
  }
  const diff = diffReports(beforeReport, afterReport, { afterEvaluatedIds: afterIds });
  const labels: Record<string, string> = {
    added: '新たな問題',
    resolved: '改善済み',
    unverified: '判定不能に変化',
    'status-change': '状態が変化',
    'severity-change': '重要度が変化',
  };
  const entries: string[] = diff.changes.map((change) => {
    const label: string = labels[change.kind] ?? '変化';
    if (change.kind === 'status-change') {
      return `${label}: ${change.id}（${change.from} → ${change.to}）`;
    }
    if (change.kind === 'severity-change') {
      return `${label}: ${change.id}`;
    }
    return `${label}: ${change.id}（${change.status}）`;
  });
  const capped: string[] = entries.slice(0, 30);
  return {
    entries: capped,
    coverageBefore: diff.summary.before.coverage,
    coverageAfter: diff.summary.after.coverage,
    truncated: Math.max(0, entries.length - capped.length),
  };
}

function buildAdminDashboardHtml(input: {
  readonly days: readonly DailyJobStatistics[];
  readonly storage: { readonly dbBytes: number; readonly walBytes: number };
  readonly queue: Readonly<Record<string, number>>;
  readonly uptimeMs: number;
}): string {
  const maxStarted: number = input.days.reduce(
    (max, day) => Math.max(max, day.started ?? 0), 1,
  );
  const rows: string = input.days.map((day) => {
    const width: number = day.suppressed ? 0 : Math.round(((day.started ?? 0) / maxStarted) * 100);
    const cells: string = day.suppressed
      ? '<td colspan="5">少数集計のため表示しません</td>'
      : `<td>${String(day.started)}</td><td>${String(day.completed)}</td><td>${String(day.failed)}</td><td>${day.medianDurationMs === null ? '-' : `${String(day.medianDurationMs)}ms`}</td><td>${day.p95DurationMs === null ? '-' : `${String(day.p95DurationMs)}ms`}</td>`;
    return `<tr><td>${day.day}</td>${cells}</tr><tr><td colspan="6"><div class="bar" style="width:${String(width)}%"></div></td></tr>`;
  }).join('');
  const queueText: string = Object.entries(input.queue)
    .map(([state, count]) => `${state}: ${String(count)}`)
    .join(' / ');
  return `<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>Securi 管理ダッシュボード</title><style>body{font-family:system-ui,sans-serif;margin:2rem;line-height:1.6}.bar{height:10px;background:#2563eb;min-width:2px}table{border-collapse:collapse}td,th{border:1px solid #999;padding:.3rem .6rem}</style></head><body><h1>Securi 管理ダッシュボード</h1><p>稼働時間: ${String(Math.round(input.uptimeMs / 1000))}秒 / DB: ${String(input.storage.dbBytes)} bytes / WAL: ${String(input.storage.walBytes)} bytes / 現在のジョブ: ${queueText}</p><table><thead><tr><th>日付</th><th>開始</th><th>完了</th><th>失敗</th><th>所要時間 中央値</th><th>P95</th></tr></thead><tbody>${rows}</tbody></table><p>CRMは /admin/crm/companies、集計JSONは /admin/statistics（管理者のみ）。</p></body></html>`;
}

function latestLeadScore(
  db: AuditDatabase,
  companyId: string,
): ReturnType<typeof computeLeadScore> | null {
  const scores = db.loadLeadScores(companyId);
  const last = scores[scores.length - 1];
  if (last === undefined) return null;
  return computeLeadScore({
    improvementNeed: last.improvementNeed ?? null,
    eol: last.eol ?? null,
    refreshNeed: last.refreshNeed ?? null,
    scaleFit: last.scaleFit ?? null,
    specialtyFit: last.specialtyFit ?? null,
    explicitInterest: last.explicitInterest ?? null,
  });
}

export function createAuditRoutes({ allowPublicChecks = false, allowPublicLookup = false, proofSecret, reportAudience = 'internal', verificationOrigin, inspectOwnScripts = false, validateDnssec, inspectModernTls = false, inspectCrawl = false, crawlMaxPages, replayOwnPage, tlsReference, offlineRevocation,
  inspectWebCheck = false, webCheck, webCheckFetchJson, webCheckBaseUrl, webCheckTimeoutMs, webCheckDeadlineMs,
  beginDiagnosticLease, makeProofResolver = () => new Resolver(), allowedHosts, origin, audit, dkimByHost, advisories, productAdvisories, kevCatalog, lifecycle, localPsbl, feodo, carpathian, refreshCarpathian,
  consentStore, consentIntervalMs, consentTtlMs, roleByOwner, publicAccess = false, database, jobRetentionMs, visitorEventsEnabled = false,
  diagnosticSuspended, jobDeadlineMs, auditIntervalMs: auditIntervalOption }: CreateAuditRoutesOptions): AuditRouteHandler {
  assertValidRoleByOwner(roleByOwner);
  if (reportAudience !== 'internal' && reportAudience !== 'external') throw new Error('Unknown report audience.');
  const effectiveAudience: string = publicAccess ? 'external' : reportAudience;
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
  const effectiveJobDeadlineMs: number = jobDeadlineMs ?? 600_000;
  const startIntervalMs: number = auditIntervalOption ?? auditIntervalMs;
  const isSuspended = (): boolean => diagnosticSuspended !== undefined && diagnosticSuspended();
  // R09-01/M-2: startup validation (isConsentStoreCandidate) requires
  // loadByHost (diagnosis-kind finder), getById (run-time getter) and
  // add (checkbox attestation) up front, so a partial store fails at
  // factory time instead of mid-request. appendDenial stays optional.
  const consentStoreCandidate: unknown = consentStore;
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
  const effectiveRetentionMs: number = jobRetentionMs ?? retentionMs;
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
  const acceptsFormOrigin = (request: AuditRequestLike): boolean => {
    if (request.headersDistinct['origin']?.length !== 1) return false;
    const supplied: string | undefined = request.headers['origin'];
    return supplied === origin || Boolean(verification && supplied === verification.origin
      && request.headers['host'] === verification.host);
  };
  if (!Array.isArray(allowedHosts) || !allowedHosts.length || allowedHosts.length > 20
    || allowedHosts.some((host: string) => validatePassiveTarget('https://' + host + '/', [host]) !== 'https://' + host + '/')) {
    throw new Error('An exact diagnosis allowlist is required.');
  }
  // An injected audit bypasses every forwarded flag below, Web-Check included.
  const runAudit: RunAuditFn = audit ?? createWebAudit({ allowedHosts, dkimByHost, advisories, productAdvisories, kevCatalog, lifecycle, localPsbl, feodo, carpathian, refreshCarpathian, inspectOwnScripts, validateDnssec, inspectModernTls, inspectCrawl, crawlMaxPages, replayOwnPage, tlsReference, offlineRevocation, inspectWebCheck, webCheck, webCheckFetchJson, webCheckBaseUrl, webCheckTimeoutMs, webCheckDeadlineMs, consentIntervalMs });
  const jobs = new Map<string, AuditJobRecord>();
  const factoryStartedAt: number = Date.now();
  // SQLite 永続化: 作成・完了・終了処理の各地点から upsert する。保存に失敗
  // しても診断は壊さない (インメモリの状態が正本のまま)。
  const persistRecord = (record: AuditJobRecord): void => {
    if (database === undefined) return;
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
    } catch { writeAuditLogLine(`securi_audit_persist_failed id=${record.id} state=${record.state}\n`); }
  };
  const ownerMatches = (record: AuditJobRecord, owner: string): boolean =>
    record.owner === owner
    || (record.ownerHash !== undefined && hashAuditOwner(owner) === record.ownerHash);
  const restartInterruptedError = 'サーバーの再起動により診断が中断されました。時間をおいて最初からお試しください。';
  if (database !== undefined) {
    // 再起動時は完了済みジョブだけを復旧する。実行中だったものは中断として
    // 失敗に倒し、期限切れは読み込まない。所有者はハッシュで照合するため
    // 生の所有者文字列 (公開モードでは署名済みトークン) は復元できない。
    const restoreNow: number = Date.now();
    for (const stored of database.loadJobs()) {
      if (stored.expires < restoreNow) continue;
      const interrupted: boolean = stored.state === 'queued' || stored.state === 'running';
      let restoredReport: unknown;
      if (stored.reportJson !== undefined) {
        try {
          restoredReport = JSON.parse(stored.reportJson);
          // 保存データの構造検証 (checks の id/status/severity)。不正なら復元しない。
          parseReport(restoredReport);
        } catch { restoredReport = undefined; }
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
    const purgeTimer: ReturnType<typeof setInterval> = setInterval(() => {
      const purgeNow: number = Date.now();
      try {
        failExpiredQueuedJobs(purgeNow);
        database.purgeExpiredJobs(purgeNow);
        if (typeof database.purgeUsageEventsBefore === 'function') {
          database.purgeUsageEventsBefore(purgeNow - 90 * 86_400_000);
        }
        if (typeof database.purgeConsentDenialsBefore === 'function') {
          database.purgeConsentDenialsBefore(new Date(purgeNow - 180 * 86_400_000).toISOString());
        }
      } catch { writeAuditLogLine('securi_audit_periodic_purge_failed\n'); }
    }, 10 * 60 * 1000);
    purgeTimer.unref();
  }
  const recordVisitorEvent = (
    meta: { readonly userAgent?: string | undefined; readonly referrer?: string | undefined } | undefined,
    eventOwner: string,
    eventName: string,
    eventMode?: string,
  ): void => {
    if (!visitorEventsEnabled || database === undefined) return;
    try {
      database.recordUsageEvent(buildUsageEvent({
        ts: Date.now(),
        owner: eventOwner,
        event: eventName,
        ...(eventMode !== undefined ? { mode: eventMode } : {}),
        ...(meta?.userAgent !== undefined ? { userAgent: meta.userAgent } : {}),
        ...(meta?.referrer !== undefined ? { referrer: meta.referrer } : {}),
      }));
    } catch { /* 収集の失敗で診断を壊さない */ }
  };
  const finishRecord = (record: AuditJobRecord, state: 'completed' | 'failed'): void => {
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
  const admissionLog = new Map<string, number[]>();
  const clientIpKey = (request: AuditRequestLike): string => {
    // XFF の末尾だけを信頼する (前段プロキシが実IPを末尾へ追記し、先頭値は
    // クライアントが詐称できる)。ただし信頼するのはリモートアドレスが
    // ループバック (同機前段プロキシ経由) のときだけに限る。それ以外は
    // 詐称可能な XFF を捨て、ソケットの実IPをキーにする。実IPが取れない
    // 場合は 'direct' に倒れ、公開時は admissionLimited が拒否する (従来どおり)。
    const remote: string | undefined = request.socket?.remoteAddress;
    const normalizedRemote: string = remote !== undefined && remote.toLowerCase().startsWith('::ffff:')
      ? remote.slice('::ffff:'.length)
      : (remote ?? '');
    const isLoopbackRemote: boolean = normalizedRemote === '::1' || normalizedRemote.startsWith('127.');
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
  const publicTokenSecret: BufferBytes = randomBytes(32);
  const clientTokenRandom = (request: AuditRequestLike): string | null => {
    const cookieHeader: string | undefined = request.headers['cookie'];
    if (cookieHeader === undefined) return null;
    for (const pair of cookieHeader.split(';')) {
      const trimmed: string = pair.trim();
      if (!trimmed.startsWith('securi_client=')) continue;
      const value: string = trimmed.slice('securi_client='.length);
      const match: RegExpExecArray | null = /^([0-9a-f]{32})\.([0-9a-f]{64})$/.exec(value);
      if (match === null) return null;
      const randomPart: string | undefined = match[1];
      const signature: string | undefined = match[2];
      if (randomPart === undefined || signature === undefined) return null;
      const expected: string = createHmac('sha256', publicTokenSecret).update('securi-client-token-v1.' + randomPart).digest('hex');
      const presented: Uint8Array = Buffer.from(signature, 'hex');
      const wanted: Uint8Array = Buffer.from(expected, 'hex');
      return presented.length === wanted.length && timingSafeEqual(presented, wanted) ? randomPart : null;
    }
    return null;
  };
  const tokenOwnerOf = (tokenRandom: string): string =>
    'public:t' + createHmac('sha256', 'securi-public-token-owner-v1').update(tokenRandom).digest('hex').slice(0, 32);
  // トークン未提示時は新規発行し、その無作為値をこの要求の所有者として使う
  // (発行したCookieを保存したクライアントだけが後続要求で同一ownerになる)。
  const ensureClientCookie = (request: AuditRequestLike, response: AuditResponseLike): string | null => {
    if (!publicAccess) return null;
    const presented: string | null = clientTokenRandom(request);
    if (presented !== null) return presented;
    const randomPart: string = randomBytes(16).toString('hex');
    const signature: string = createHmac('sha256', publicTokenSecret).update('securi-client-token-v1.' + randomPart).digest('hex');
    const securePart: string = origin.startsWith('https://') ? '; Secure' : '';
    response.setHeader('Set-Cookie', `securi_client=${randomPart}.${signature}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${securePart}`);
    return randomPart;
  };
  const admissionLimited = (request: AuditRequestLike, now: number): boolean => {
    const key = clientIpKey(request);
    // 公開時は信頼できるクライアントIPが取れない接続を受け付けない
    // (共有バケット 'direct' への fail-open を防ぐ)。
    if (publicAccess && key === 'direct') return true;
    const recent = (admissionLog.get(key) ?? []).filter((at) => now - at < admissionWindowMs);
    if (recent.length >= admissionMaxPerIp) {
      admissionLog.set(key, recent);
      return true;
    }
    recent.push(now);
    admissionLog.set(key, recent);
    if (admissionLog.size > 1000) {
      for (const [other, stamps] of admissionLog) {
        if (!stamps.some((at) => now - at < admissionWindowMs)) admissionLog.delete(other);
      }
      // 窓内の洪水でも際限なく伸ばさない (最も古いエントリから落とす)。
      while (admissionLog.size > 1000) {
        const oldest = admissionLog.keys().next().value;
        if (oldest === undefined) break;
        admissionLog.delete(oldest);
      }
    }
    return false;
  };
  // 429応答の Retry-After 用: 窓内の最古スタンプから解放までの秒数。
  const admissionRetryAfterSeconds = (request: AuditRequestLike, now: number): number => {
    const stamps: readonly number[] = admissionLog.get(clientIpKey(request)) ?? [];
    const oldest: number = stamps.length > 0 ? Math.min(...stamps) : now;
    return Math.max(1, Math.ceil((oldest + admissionWindowMs - now) / 1000));
  };
  const proofKey: string | BufferBytes | null = allowPublicChecks ? (proofSecret ?? randomBytes(32)) : null;

  function proofFor(host: string, owner: string): { readonly name: string; readonly value: string } {
    if (proofKey === null) {
      throw new Error('Proof key unavailable.');
    }
    return {
      name: '_securi-verify.' + host,
      value: 'securi=' + createHmac('sha256', proofKey).update(JSON.stringify([host, owner])).digest('hex'),
    };
  }

  async function hasProof({ name, value }: { readonly name: string; readonly value: string }): Promise<boolean> {
    const resolver: ProofResolverLike = makeProofResolver();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const deadline = new Promise<readonly (readonly string[])[]>((resolve) => {
        timer = setTimeout(() => {
          resolve([]);
          try { resolver.cancel(); } catch { /* The deadline still applies. */ }
        }, 2500);
      });
      const records: readonly (readonly string[])[] = await Promise.race([resolver.resolveTxt(name + '.'), deadline]);
      return records.some(record => record.join('') === value);
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
    }
  }
  let running = false;
  let nextStart = 0;
  let processorActive = false;
  let processorTimer: ReturnType<typeof setTimeout> | undefined;
  // ジョブ単位の AbortController (cancel / 全体deadline)。実行中だけ入る。
  const jobControllers = new Map<string, AbortController>();
  // 同一対象ホストの同時実行を直列化するガード。単一スロット配下では通常到達しないが、
  // 将来の並行化でも同一対象ホストへの集中実行を作らないための明示的な直列化。
  const hostsInFlight = new Set<string>();
  // 外部 (cancelルート/deadlineタイマ) が立てる印の判定。プロパティ直接比較だと
  // 型推論の絞り込みと矛盾するためヘルパー経由で読む。
  const jobCancelled = (job: AuditJobRecord): boolean => job.cancelRequested === true;
  const jobDeadlineHit = (job: AuditJobRecord): boolean => job.deadlineExceeded === true;
  const jobFinished = (job: AuditJobRecord): boolean => job.state === 'failed' || job.state === 'completed';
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
  const retryBackoffMs: readonly number[] = [150, 450];
  const retryBackoffCapMs = 5_000;
  const cancelledError = '診断がキャンセルされました。';
  const deadlineError = '診断時間が上限に達したため失敗しました。時間をおいて最初からお試しください。';
  const suspendedError = '診断サービスは現在停止中です。時間をおいてお試しください。';
  const expiredQueuedError = '診断の有効期限が切れたため失敗しました。時間をおいて最初からお試しください。';
  const terminalRefusalCodes: ReadonlySet<string> = new Set([
    'invalid-target', 'host-not-allowed', 'address-not-allowed',
    'script-endpoint-not-allowed', 'script-url-not-allowed', 'page-endpoint-not-allowed',
  ]);

  const auditPage = (props: AuditPageProps = {}): string => renderAuditPage({ allowPublicChecks, allowPublicLookup, consentEnabled: consentStore !== undefined, allowedHosts, audience: effectiveAudience, retentionLabel: formatJobRetentionLabel(effectiveRetentionMs), ...props });
  type PreservedForm = NonNullable<AuditPageProps['preserved']>;
  const dashboard = (response: AuditResponseLike, error: string, status = 400, preserved?: PreservedForm): void => { html(response, status, auditPage({ error, ...(preserved !== undefined ? { preserved } : {}) })); };

  type ExecOutcome = 'completed' | 'failed' | 'retry';

  // One execution attempt. Assumes the caller already claimed the single
  // slot (running=true, state='running'). Every execution-time gate of the
  // former /run path runs here unchanged: lease acquisition, verified-mode
  // TXT proof, consent getById binding + mid-run watch, allowlist/publicOnly
  // derivation. The processor path and the /run path share this function.
  async function executeOnce(record: AuditJobRecord, signal?: AbortSignal): Promise<ExecOutcome> {
    const owner: string = record.owner;
    let lease: DiagnosticLease | undefined;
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
        const leaseCandidate: unknown = await beginDiagnosticLease();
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
      const recordMode: string = record.mode ?? '';
      if (recordMode === 'verified' && !await hasProof(proofFor(host, owner))) {
        finishRecord(record, 'failed');
        record.error = 'DNS TXT の確認コードが見つかりません。DNS 設定と反映状況を確認してください。';
        return 'failed';
      }
      const jobConsentId: string | undefined = record.consentId;
      const report: unknown = await raceWithJobSignal(runAudit(record.target, {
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
        onProgress(phase: string) {
          if (Object.hasOwn(phases, phase)) record.phase = phase;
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
          const auditKind: DiagnosisKind = recordMode === 'detailed' ? 'content-check' : 'passive-check';
          await consentStore.appendAuditEnd({
            id: randomUUID(),
            executedAt: new Date().toISOString(),
            consentRecordId: jobConsentId,
            targetHost: host,
            diagnosisKind: auditKind,
            tools: ['web-audit'],
            resultSummaryRef: 'job:' + record.id,
          });
        } catch { /* The prepared report remains readable. */ }
      }
      return 'completed';
    } catch (error) {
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
        const denialReason: ConsentWatchReason | null = error.reason;
        if (consentStore && typeof consentStore.appendDenial === 'function'
            && isConsentDenialReason(denialReason)) {
          try {
            await consentStore.appendDenial({
              schemaVersion: 1, id: randomUUID(), deniedAt: new Date().toISOString(),
              targetHost: new URL(record.target).hostname, reason: denialReason, operator: owner,
            });
          } catch { /* Denial logging must never mask the job failure. */ }
        }
        return 'failed';
      }
      // Deterministic passive-audit refusals (non-public address, target not
      // allowed, pinned endpoint required) fail the same way on every
      // attempt, so they are terminal rather than transient retries.
      const errorCode: unknown = isRecord(error) ? error['code'] : undefined;
      if (typeof errorCode === 'string' && terminalRefusalCodes.has(errorCode)) {
        finishRecord(record, 'failed');
        record.error = failureMessage;
        return 'failed';
      }
      const retryAfterMs: number | undefined = retryAfterMsFrom(error);
      if (retryAfterMs !== undefined) record.retryAfterMs = retryAfterMs; else delete record.retryAfterMs;
      record.error = failureMessage;
      return 'retry';
    } finally {
      if (hostClaimed) {
        try { hostsInFlight.delete(new URL(record.target).hostname); } catch { /* target は受付時に検証済み */ }
      }
      if (typeof lease?.release === 'function') {
        try { await lease.release(); } catch { /* The prepared report remains readable. */ }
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
  async function runJob(record: AuditJobRecord): Promise<boolean> {
    if (record.state !== 'queued' || running || processorActive) return false;
    if (isSuspended()) return false;
    const now: number = Date.now();
    const firstAttempt: boolean = (record.attempts ?? 0) === 0;
    if (firstAttempt && now < nextStart) return false;
    if (firstAttempt && now < breakerOpenUntil) return false;
    processorActive = true;
    // ジョブ全体deadline (T-023): 試行・再試行・待機を含めた上限。超過時はシグナルで打ち切る。
    const controller = new AbortController();
    jobControllers.set(record.id, controller);
    const deadlineTimer: ReturnType<typeof setTimeout> = setTimeout(() => {
      record.deadlineExceeded = true;
      try { controller.abort(); } catch { /* signal無視部品はレース側でも打ち切る */ }
    }, effectiveJobDeadlineMs);
    try {
      for (;;) {
        if (jobFinished(record)) return true;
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
        const breakerWaitMs: number = breakerOpenUntil - Date.now();
        if (breakerWaitMs > 0 && (record.attempts ?? 0) > 0) {
          await sleepWithAbort(breakerWaitMs, controller.signal);
          continue;
        }
        const intervalWaitMs: number = nextStart - Date.now();
        if (intervalWaitMs > 0) {
          if ((record.attempts ?? 0) === 0) return false;
          await sleepWithAbort(intervalWaitMs, controller.signal);
          continue;
        }
        nextStart = Date.now() + startIntervalMs;
        running = true;
        record.state = 'running';
        const outcome: ExecOutcome = await executeOnce(record, controller.signal);
        if (outcome === 'completed') transientFailureStreak = 0;
        if (outcome !== 'retry') return true;
        transientFailureStreak += 1;
        if (transientFailureStreak >= breakerFailureThreshold) {
          breakerOpenUntil = Date.now() + breakerPauseMs;
          transientFailureStreak = 0;
        }
        const attempts: number = (record.attempts ?? 0) + 1;
        record.attempts = attempts;
        if (attempts >= maxAttempts) {
          finishRecord(record, 'failed');
          return true;
        }
        record.state = 'queued';
        delete record.error;
        // ジッター付きbackoff (上限あり)。エラー側の Retry-After があれば尊重する。
        const baseBackoffMs: number = retryBackoffMs[attempts - 1] ?? 450;
        const jitteredBackoffMs: number = Math.round(baseBackoffMs * (0.75 + Math.random() * 0.5));
        const backoffMs: number = Math.min(retryBackoffCapMs, Math.max(jitteredBackoffMs, record.retryAfterMs ?? 0));
        delete record.retryAfterMs;
        await sleepWithAbort(backoffMs, controller.signal);
      }
    } finally {
      clearTimeout(deadlineTimer);
      jobControllers.delete(record.id);
      processorActive = false;
      // Kick the queue so jobs admitted during this run are picked up
      // even when this execution was claimed inline by POST /run.
      scheduleProcessor();
    }
  }

  function scheduleProcessor(delayMs = 0): void {
    if (processorTimer !== undefined) return;
    processorTimer = setTimeout(() => {
      processorTimer = undefined;
      processQueue().catch(() => { writeAuditLogLine('securi_audit_process_queue_failed\n'); });
    }, delayMs);
    processorTimer.unref();
  }

  // 期限切れqueuedをfailedに倒す (T-023)。止まったまま見える状態を残さない。
  // 再試行ループ中のジョブはループ側の期限判定に任せるため対象外にする。
  function failExpiredQueuedJobs(now: number): void {
    for (const record of jobs.values()) {
      if (record.state !== 'queued' || record.expires >= now) continue;
      if (processorActive && jobControllers.has(record.id)) continue;
      finishRecord(record, 'failed');
      record.error = expiredQueuedError;
      persistRecord(record);
    }
  }

  // Server-side queue processor: admitted jobs begin execution without
  // requiring the browser's POST /run. Single-flight and the start interval
  // are honored exactly as before; a busy slot leaves jobs queued.
  async function processQueue(): Promise<void> {
    if (processorActive) return;
    const now: number = Date.now();
    failExpiredQueuedJobs(now);
    for (const record of jobs.values()) {
      if (record.state !== 'queued') continue;
      const claimed: boolean = await runJob(record);
      if (!claimed) {
        const waitMs: number = Math.max(0, nextStart - Date.now(), breakerOpenUntil - Date.now());
        scheduleProcessor(waitMs > 0 ? waitMs : 100);
        return;
      }
    }
  }

  function recentJobsFor(owner: string): NonNullable<AuditPageProps['recentJobs']> {
    const now: number = Date.now();
    return [...jobs.values()]
      .filter(record => ownerMatches(record, owner) && (record.state === 'running' || record.expires >= now))
      .sort((a, b) => b.createdAt - a.createdAt)
      .map(record => ({
        id: record.id, target: record.target, state: record.state, createdAt: record.createdAt,
        ...(record.mode !== undefined ? { mode: record.mode } : {}),
      }));
  }

  function priorFor(record: AuditJobRecord, owner: string): AuditJobRecord | null {
    const now: number = Date.now();
    const normalizeMode = (mode: string | undefined): string => (mode ?? '').replace(/^public-/u, '');
    let best: AuditJobRecord | null = null;
    for (const candidate of jobs.values()) {
      if (candidate.id === record.id || candidate.state !== 'completed') continue;
      if (!ownerMatches(candidate, owner)) continue;
      if (candidate.target !== record.target) continue;
      if (normalizeMode(candidate.mode) !== normalizeMode(record.mode)) continue;
      if (candidate.createdAt >= record.createdAt || candidate.expires < now) continue;
      if (best === null || candidate.createdAt > best.createdAt) best = candidate;
    }
    return best;
  }

  const handleCrm = async (
    request: AuditRequestLike,
    response: AuditResponseLike,
    path: string,
  ): Promise<void> => {
    const db = database;
    if (db === undefined) {
      jsonResponse(response, 404, { error: 'not found' }, request.method === 'HEAD');
      return;
    }
    const headOnly: boolean = request.method === 'HEAD';
    const routePath: string = path.split('?')[0] ?? path;
    const segments: string[] = routePath.split('/').filter((part) => part !== '');
    const badRequest = (message: string): void => { jsonResponse(response, 400, { error: message }, headOnly); };
    try {
      if (request.method === 'POST' && routePath === '/admin/crm/companies') {
        const body: Record<string, unknown> | null = await readJsonBody(request);
        if (body === null) { badRequest('invalid json body'); return; }
        const domain: string = requiredStringField(body, 'domain', 300);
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
        const escapeCsv = (value: string): string => {
          // 先頭が数式開始文字の値はフォーミュラ注入対策として ' を前置する。
          const safe: string = /^[=+\-@\t]/.test(value) ? `'${value}` : value;
          return /[",\n\r]/u.test(safe) ? `"${safe.replace(/"/gu, '""')}"` : safe;
        };
        const lines: string[] = ['domain,name,corporate_number,industry,total,completeness,needs_review'];
        for (const company of db.listCompanies()) {
          const scored = latestLeadScore(db, company.id);
          const totalText: string = scored === null || scored.total === null ? '' : String(scored.total);
          const completenessText: string = scored === null ? '' : String(scored.completeness);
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
        const minScoreRaw: string | null = query.get('minScore');
        const minScore: number | null = minScoreRaw !== null && /^\d+$/u.test(minScoreRaw) ? Number(minScoreRaw) : null;
        const companies = db.listCompanies()
          .map((company) => ({ company, score: latestLeadScore(db, company.id) }))
          .filter((entry) => minScore === null
            || (entry.score !== null && entry.score.total !== null && entry.score.total >= minScore));
        jsonResponse(response, 200, { companies }, headOnly);
        return;
      }
      const companyIdSegment: string | undefined = segments[3];
      if (request.method === 'POST' && segments.length === 5 && segments[4] === 'contacts' && companyIdSegment !== undefined) {
        const company = db.getCompany(companyIdSegment);
        if (company === null) { jsonResponse(response, 404, { error: 'company not found' }, headOnly); return; }
        const body: Record<string, unknown> | null = await readJsonBody(request);
        if (body === null) { badRequest('invalid json body'); return; }
        const basis: string | undefined = optionalStringField(body, 'basis', 32);
        if (basis !== undefined && basis !== 'public' && basis !== 'explicit_permission') {
          badRequest('basis must be public or explicit_permission');
          return;
        }
        const value: string | undefined = optionalStringField(body, 'value', 300);
        const suppressed: boolean = (value !== undefined && db.isSuppressed(value)) || db.isSuppressed(company.domain);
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
        const body: Record<string, unknown> | null = await readJsonBody(request);
        if (body === null) { badRequest('invalid json body'); return; }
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
        const key: string | null = new URL(path, 'http://localhost').searchParams.get('key');
        jsonResponse(response, 200, { suppressed: key !== null && db.isSuppressed(key) }, headOnly);
        return;
      }
      if (request.method === 'POST' && segments.length === 5 && segments[4] === 'scores' && companyIdSegment !== undefined) {
        const company = db.getCompany(companyIdSegment);
        if (company === null) { jsonResponse(response, 404, { error: 'company not found' }, headOnly); return; }
        const body: Record<string, unknown> | null = await readJsonBody(request);
        if (body === null) { badRequest('invalid json body'); return; }
        const input: LeadScoreInput = {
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
        const body: Record<string, unknown> | null = await readJsonBody(request);
        if (body === null) { badRequest('invalid json body'); return; }
        const companyId: string = requiredStringField(body, 'companyId', 100);
        if (db.getCompany(companyId) === null) { jsonResponse(response, 404, { error: 'company not found' }, headOnly); return; }
        const category: string = requiredStringField(body, 'category', 32);
        if (!isProposalCategory(category)) { badRequest('unknown proposal category'); return; }
        const proposal = db.addProposal({
          companyId,
          category,
          ...(optionalStringField(body, 'evidenceRef', 500) !== undefined ? { evidenceRef: optionalStringField(body, 'evidenceRef', 500) } : {}),
        });
        jsonResponse(response, 201, { proposal }, headOnly);
        return;
      }
      if (request.method === 'POST' && segments.length === 5 && segments[4] === 'review' && companyIdSegment !== undefined) {
        const body: Record<string, unknown> | null = await readJsonBody(request);
        if (body === null) { badRequest('invalid json body'); return; }
        const status: string = requiredStringField(body, 'status', 32);
        if (status !== 'approved' && status !== 'rejected') { badRequest('status must be approved or rejected'); return; }
        const reviewer: string = requiredStringField(body, 'reviewer', 100);
        const updated: boolean = db.reviewProposal(companyIdSegment, status, reviewer);
        jsonResponse(response, updated ? 200 : 404, { updated }, headOnly);
        return;
      }
      if (request.method === 'POST' && routePath === '/admin/crm/deals') {
        const body: Record<string, unknown> | null = await readJsonBody(request);
        if (body === null) { badRequest('invalid json body'); return; }
        const companyId: string = requiredStringField(body, 'companyId', 100);
        if (db.getCompany(companyId) === null) { jsonResponse(response, 404, { error: 'company not found' }, headOnly); return; }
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
        if (company === null) { jsonResponse(response, 404, { error: 'company not found' }, headOnly); return; }
        const body: Record<string, unknown> | null = await readJsonBody(request);
        if (body === null) { badRequest('invalid json body'); return; }
        const activityNote: string | undefined = optionalStringField(body, 'note', 2000);
        const activityChannel: string | undefined = optionalStringField(body, 'channel', 32);
        const activityOutcome: string | undefined = optionalStringField(body, 'outcome', 100);
        const activityNext: string | undefined = optionalStringField(body, 'nextAction', 500);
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
    } catch (error) {
      badRequest(error instanceof Error ? error.message : 'invalid request');
    }
  };

  // DB無し構成でも期限切れqueuedを定期的にfailedへ倒す (T-023/T-026)。
  const queuedSweepTimer: ReturnType<typeof setInterval> = setInterval(() => {
    try { failExpiredQueuedJobs(Date.now()); } catch { writeAuditLogLine('securi_audit_queued_sweep_failed\n'); }
  }, 60_000);
  queuedSweepTimer.unref();

  return async (request: AuditRequestLike, response: AuditResponseLike, authenticatedOwner: string): Promise<boolean> => {
    const issuedTokenRandom: string | null = ensureClientCookie(request, response);
    const owner: string = publicAccess && issuedTokenRandom !== null ? tokenOwnerOf(issuedTokenRandom) : authenticatedOwner;
    const path: string = request.url;
    const match: RegExpExecArray | null = idRoute.exec(path);
    const readMethod: boolean = request.method === 'GET' || request.method === 'HEAD';
    // 管理者集計だけは役割をゲートに使う (それ以外は所有者一致のみで判定する)。
    if (readMethod && path === '/admin/statistics') {
      if (database === undefined || resolveActorRole(owner, roleByOwner) !== 'admin') {
        html(response, 404, auditPage({ error: '診断結果が見つかりません。' }), request.method === 'HEAD');
        return true;
      }
      const days: DailyJobStatistics[] = buildDailyJobStatistics(database.loadJobStatisticsRows());
      response.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      response.end(request.method === 'HEAD' ? undefined : JSON.stringify({ days }));
      return true;
    }
    const adminAuthorized: boolean = database !== undefined && resolveActorRole(owner, roleByOwner) === 'admin';
    if (readMethod && path === '/admin') {
      if (!adminAuthorized || database === undefined) {
        html(response, 404, auditPage({ error: '診断結果が見つかりません。' }), request.method === 'HEAD');
        return true;
      }
      const queue: Record<string, number> = {};
      for (const jobRecord of jobs.values()) {
        queue[jobRecord.state] = (queue[jobRecord.state] ?? 0) + 1;
      }
      const dashboardHtml: string = buildAdminDashboardHtml({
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
      const record: AuditJobRecord | undefined = jobs.get(id);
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
        const claimed: boolean = await runJob(record);
        if (!claimed) scheduleProcessor();
        if (response.destroyed !== true) redirect(response, id);
        return true;
      }
      if (request.method === 'POST' && artifact === 'cancel') {
        if (!acceptsFormOrigin(request)) {
          dashboard(response, 'この画面の診断フォームから実行してください。', 403);
          return true;
        }
        // T-021: 利用者によるキャンセル。実行中はシグナルで打ち切り、未実行 (再試行ループ外) は即failed化する。
        record.cancelRequested = true;
        const controller: AbortController | undefined = jobControllers.get(id);
        if (controller !== undefined) {
          try { controller.abort(); } catch { /* ループ側の印でfailed化する */ }
        } else if (record.state === 'queued') {
          finishRecord(record, 'failed');
          record.error = cancelledError;
          persistRecord(record);
        }
        redirect(response, id);
        return true;
      }
      if (!readMethod || artifact === 'run' || artifact === 'cancel') return false;
      if (artifact === 'status') {
        const step: number = Object.keys(phases).indexOf(record.phase ?? '') + 1;
        response.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        response.end(request.method === 'HEAD' ? undefined : JSON.stringify({
          state: record.state, step, message: phases[record.phase ?? ''],
          verificationLevel: record.verificationLevel ?? 'none',
        }));
      } else if (artifact === undefined) {
        const classification: SiteClassification | null = record.state === 'completed' && record.report !== undefined && record.report !== null
          ? classifySiteFromReport(record.report)
          : null;
        const primaryAssessment = classification?.assessments[0];
        const prior = record.state === 'completed' ? priorFor(record, owner) : null;
        const comparison: JobComparison | null = prior !== null && record.report !== undefined && record.report !== null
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
      } else if (record.report === undefined || record.report === null || record.state !== 'completed') {
        dashboard(response, 'レポートはまだ生成されていません。', 404);
      } else if (artifact === 'report.pdf') {
        if (request.method === 'GET') {
          bumpAuditMetric('pdf', record.mode);
          recordVisitorEvent(
            { userAgent: request.headers['user-agent'], referrer: request.headers['referer'] },
            owner, 'pdf-downloaded', record.mode,
          );
        }
        response.writeHead(200, { 'Content-Type': 'application/pdf', 'Content-Disposition': 'attachment; filename="diagnosis.pdf"' });
        response.end(request.method === 'HEAD' ? undefined : record.pdf);
      } else {
        html(response, 200, renderAuditHtml(record.report, { audience: effectiveAudience }), request.method === 'HEAD');
      }
      return true;
    }
    if (path !== '/diagnosis' || request.method !== 'POST') return false;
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
    let target: string;
    let mode: string | undefined;
    let consentValues: readonly string[] = [];
    // The user's own input, echoed back into the form only after it passed
    // validation (store-full 429 and the post-validation rejections below)
    // so a retry never costs a retype. Invalid submissions are never
    // reflected, and credentials/fragment are stripped from the echo.
    let preservedMode: string | undefined;
    let validatedTarget: string | undefined;
    const echoableTarget = (value: string): string => {
      try {
        const parsed = new URL(value);
        parsed.username = '';
        parsed.password = '';
        parsed.hash = '';
        return parsed.toString();
      } catch { return value; }
    };
    const validatedInput = (): PreservedForm | undefined => validatedTarget === undefined
      ? undefined
      : { url: validatedTarget, ...(preservedMode !== undefined ? { mode: preservedMode } : {}) };
    try {
      const form: DiagnosisFormLike = await readTarget(request);
      consentValues = form.consent;
      preservedMode = form.mode;
      if (response.destroyed === true) return true;
      if (form.mode !== undefined && !FORM_MODES.has(form.mode)) throw new Error('Invalid diagnosis mode.');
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
          const retryAfterSec: number = Number.isFinite(oldestExpiry)
            ? Math.max(1, Math.ceil((oldestExpiry - accessNow) / 1000)) : 60;
          response.setHeader('Retry-After', String(retryAfterSec));
          dashboard(response, 'この接続からの診断結果の保存枠が埋まっています。保存期限を過ぎてからお試しください。', 429, validatedInput());
          return true;
        }
      } else {
        // T-019: 認証モードでも単一利用者が実行枠を占有できないよう、待機中+実行中の利用者枠を適用する。
        let activeOwned = 0;
        for (const record of jobs.values()) {
          if (ownerMatches(record, owner) && (record.state === 'queued' || record.state === 'running')) activeOwned += 1;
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
        if (form.mode === 'verified') mode = 'verified';
        else if (form.mode === 'honkaku') mode = 'public-honkaku';
        else if (form.mode === 'detailed' && target !== getOwnTarget()) mode = 'public-detailed';
        else if (form.mode === 'public' || !allowedHosts.includes(host)) {
          mode = allowPublicLookup && form.mode === 'simple' ? 'public-simple' : 'public';
        }
      }
      // 本格診断は簡易診断と詳細診断の確認項目をすべて受動的に確認する方式として常時解決する（巡回なし）。
      // 能動検査は実行しない（事前許可済み対象のみ。未実施は報告書に表示する）。
      if (form.mode === 'honkaku' && mode === undefined) mode = 'public-honkaku';
      // チェックがある場合は拒否せず先へ進める。下の同意判定で、所有権の確認記録が
      // 無ければ受動ティア (public-detailed) へ降格して受理する (承認済み方針)。
      if (form.mode === 'detailed' && mode !== 'public-detailed'
          && !(consentValues.length === 1 && consentValues[0] === '1')
          && (target !== getOwnTarget() || !allowedHosts.includes(getOwnHost()))) {
        dashboard(response, '詳細診断は登録済みの自社ドメインに限ります。', 400, validatedInput());
        return true;
      }
      if (mode === undefined && form.mode !== undefined && REGISTERED_MODES.has(form.mode)) mode = form.mode;
    } catch {
      if (response.destroyed !== true) dashboard(response, allowPublicLookup ? '公開サイトのドメイン名またはURLを入力してください。'
        : allowPublicChecks ? '公開サイトの HTTP または HTTPS URL を入力してください。'
        : '一覧にある登録済みドメインの HTTPS URL を入力してください。');
      return true;
    }
    const now: number = Date.now();
    // Consent gate (only when a store is configured; otherwise admission is
    // exactly as before). Coverage is keyed off stored records for this
    // owner+host, so the challenge/retry forms (no checkbox) keep working
    // for covered hosts. A self-ticked box is recorded honestly as
    // authorized-agent + manual-review, never dns-txt: the TXT proof is only
    // checked later at /run for verified mode.
    let consentId: string | undefined;
    // T-002: 申告 (manual-review) と証明 (dns-txt等) をジョブ上で区別する。
    let consentVerificationLevel: 'proof' | 'attestation' | 'none' = 'none';
    if (consentStore) {
      const consentHost: string = new URL(target).hostname;
      let covered: readonly ConsentRecord[] = [];
      try {
        covered = (await consentStore.loadByHost(consentHost, now))
          .filter(record => record.consenterId === owner);
      } catch {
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
      const detailedMode: boolean = mode === undefined || mode === 'detailed';
      const publicTier: boolean = mode === 'simple' || mode === 'public' || mode === 'public-simple' || mode === 'public-detailed' || mode === 'public-honkaku';
      const proofVerified: ReadonlySet<string> = new Set(['dns-txt', 'well-known-file', 'html-meta-tag', 'email-confirmation']);
      const hasPassiveCheck = (record: ConsentRecord): boolean => Array.isArray(record.allowedDiagnosisKinds)
        && record.allowedDiagnosisKinds.includes('passive-check');
      const allowsDetailed = (record: ConsentRecord): boolean => proofVerified.has(record.ownershipVerificationMethod)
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
      const governing: ConsentRecord | undefined = detailedMode
        ? covered.find(record => hasPassiveCheck(record) && allowsDetailed(record))
        : covered.find(hasPassiveCheck);
      if (governing !== undefined) {
        consentId = governing.id;
        consentVerificationLevel = proofVerified.has(governing.ownershipVerificationMethod) ? 'proof' : 'attestation';
      } else if (detailedMode && mode === 'detailed' && consentValues.length === 1 && consentValues[0] === '1'
        && (covered.length === 0 || covered.some(hasPassiveCheck))) {
        // Own-target detailed with only the checkbox: admit the passive
        // tier (public-detailed) on a passive-check record, creating it
        // internally when absent. Deep own stages stay gated on proof
        // coverage above and are listed as not run in the report.
        try {
          const existingPassive: ConsentRecord | undefined = covered.find(hasPassiveCheck);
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
        } catch {
          dashboard(response, '同意台帳を確認できませんでした。少し時間をおいてお試しください。', 503);
          return true;
        }
      } else if (!covered.length && consentValues.length === 1 && consentValues[0] === '1' && !detailedMode
        && (publicTier || mode === 'verified')) {
        try {
          const created: ConsentRecord = await consentStore.add(createConsentRecord({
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
        } catch {
          dashboard(response, '同意台帳を確認できませんでした。少し時間をおいてお試しください。', 503, validatedInput());
          return true;
        }
      } else {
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
          } catch { /* The denial itself is already enforced; the log is best-effort. */ }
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
      if (record.expires < now) jobs.delete(id);
    }
    if (jobs.size >= maxJobs) {
      const nextExpiry: number = Math.min(...[...jobs.values()].map(record => record.expires));
      response.setHeader('Retry-After', String(Math.max(1, Math.ceil((nextExpiry - now) / 1000))));
      dashboard(response, '保存枠が埋まっています。既存の診断結果の保存期限を過ぎてからお試しください。', 429, validatedInput());
      return true;
    }
    // T-026: 冪等性。同一所有者・対象・同意・時間窓で待機中/実行中の診断があればそれを再利用する
    // (二重送信で同一診断が複数queuedされるのを防ぐ)。
    // 冪等性はクライアントが明示したキーがある場合のみ適用する（T-026是正）。
    // キー無しの再送信（同一対象の別診断）は従来どおり新規ジョブとして扱い、
    // 件数制限・所有者枠の判定を潰さない。
    const clientIdempotencyKey: string | undefined = typeof request.headers['idempotency-key'] === 'string'
      && request.headers['idempotency-key'].trim() !== '' && request.headers['idempotency-key'].length <= 128
      ? request.headers['idempotency-key'].trim() : undefined;
    const idempotencyKey: string | undefined = clientIdempotencyKey !== undefined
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
    const id: string = randomUUID();
    const visitorMeta = visitorEventsEnabled ? {
      ...(request.headers['user-agent'] !== undefined ? { userAgent: request.headers['user-agent'] } : {}),
      ...(request.headers['referer'] !== undefined ? { referrer: request.headers['referer'] } : {}),
    } : undefined;
    const newRecord: AuditJobRecord = { id, owner, target, ...(mode !== undefined ? { mode } : {}), state: 'queued', expires: now + effectiveRetentionMs, createdAt: now, verificationLevel: consentVerificationLevel, ...(consentId !== undefined ? { consentId } : {}), ...(idempotencyKey !== undefined ? { idempotencyKey } : {}), ...(database !== undefined ? { ownerHash: hashAuditOwner(owner) } : {}), ...(visitorMeta !== undefined ? { visitorMeta } : {}) };
    jobs.set(id, newRecord);
    persistRecord(newRecord);
    recordVisitorEvent(newRecord.visitorMeta, owner, 'diagnosis-started', mode);
    bumpAuditMetric('started', mode);
    scheduleProcessor();
    redirect(response, id);
    return true;
  };
}
