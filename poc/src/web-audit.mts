// 診断エンジン本体 (web-audit)。トランスポートと各観測ステージを束ね、
// モード投影された診断レポートを返す。実行時動作は従来の web-audit.mjs と同一に保つ。
// @types/node が無いため node:buffer は文字列指定子の動的読込で最小型に絞る
// (同期APIのため top-level await で初期化時に読む。web-ocsp-staple.mts と同じ作法)。
// 型は移行済み兄弟モジュール (.mts) から取り、実行時 import は .mjs のまま使う。
import { getOwnHost, getOwnTarget } from './own-host.mjs';
import { collectScriptEvidence, detectReferenceComponentsDetailed, inspectAdvisoryChecks, isContentMethod, prepareKevCatalog, prepareRetireCatalog } from './web-advisories.mjs';
import { inspectPublicDns } from './web-dns.mjs';
import { inspectDetailedPublicResponse } from './web-detailed-response.mjs';
import { inspectResourceLoading } from './web-dynamic.mjs';
import { inspectLifecycle, prepareLifecycle } from './web-eol.mjs';
import { inspectCarpathianSnapshot, inspectFeodoSnapshot, inspectLocalPsbl, validateReputationSnapshot } from './web-reputation.mjs';
import { inspectMailDns, validateDkimSelectors } from './web-mail.mjs';
import { projectForMode } from './web-mode-projection.mjs';
import { buildUnverifiedProductAdvisoryCheck, inspectProductAdvisories } from './web-product-advisories.mjs';
import { createPinnedPageReader, createPinnedScriptReader, observeSecondModernTls, PassiveAuditError, runPassiveAudit, validatePassiveTarget } from './web-passive.mjs';
import { crawlBudgetForMode, crawlChecksOf, crawlSite } from './web-crawl.mjs';
import { offlineReplayView } from './web-score.mjs';
import { inspectErrorResponse, inspectPublicHtml } from './web-signals.mjs';
import { detailedNegotiatedCipherCheck, detailedOcspStapleCheck, detailedTlsRevocationChecks, passiveCertificateSignatureCheck, passiveTlsChecks } from './web-tls-checks.mjs';
import { fetchSameOriginAssets } from './web-assets.mjs';
import { createPinnedAssetReader } from './web-asset-reader.mjs';
import { analyzeFetchedAssets, buildUnverifiedAssetChecks, buildWebAssetChecks, collectAssetLibraryCandidates } from './web-asset-checks.mjs';
import { ALLOWED_WEB_CHECK_HANDLERS, createWebCheckBridge } from './web-check-bridge.mjs';
import { adaptWebCheckFindings, unconfirmedWebCheckChecks } from './web-check-adapter.mjs';
import { combineSignals, isAbortError, throwIfAborted } from './web-abort.mjs';
import { ConsentWatchError, createConsentWatch } from './web-consent-watch.mjs';
import { checkConsentForDiagnosis, isConsentRecord } from './web-consent.mjs';
import { isRecord } from './web-types.mjs';
import type { WebCheck } from './web-types.mjs';
import type { CertificateEvidence, ErrorResponseInput as PassiveErrorResponseInput, PassiveAuditResult, ScriptResponseResult, SecondModernTlsResult, TlsCallbackValue } from './web-passive.mjs';
import type { ScriptEvidenceResult, ScriptEvidenceSummary } from './web-advisories.mjs';
import type { DiagnosisConsentCheckResult } from './web-consent.mjs';
import type { ConsentWatch, ConsentRecordSource } from './web-consent-watch.mjs';
import type { CarpathianFeed } from './web-carpathian-feed.mjs';
import type { ValidateDnssecFn } from './web-dns.mjs';
import type { AssetReaderRequest, AssetReaderResult, AssetRefInput } from './web-assets.mjs';
import type { PageFetchResult, TextFetchResult } from './web-crawl.mjs';
import type { WebCheckAdapterRow } from './web-check-adapter.mjs';
import type { WebCheckBridge, WebCheckFetchJson } from './web-check-bridge.mjs';
import type { CarpathianSnapshot, FeodoDatasetSnapshot, PsblSnapshot } from './web-reputation.mjs';
import type { ProductAdvisorySnapshot } from './web-product-advisories.mjs';
import type { OfflineReplayInput, OfflineReplayRequests } from './web-score.mjs';
import type { TlsCrlEvidence, TlsIntermediateCrlEvidence, TlsReference, TlsRevocationState, TlsProtocolId } from './tls-reference.mjs';

import { Buffer as NodeBuffer } from 'node:buffer';

/** node:buffer の Buffer（使うメソッドだけの最小型）。 */
interface BufferCtorLike {
  isBuffer(value: unknown): boolean;
  byteLength(data: string): number;
}

const Buffer: BufferCtorLike = {
  isBuffer: (value: unknown): boolean => NodeBuffer.isBuffer(value),
  byteLength: (data: string): number => NodeBuffer.byteLength(data),
};

/** assetBudgetForMode の戻り値。 */
export interface AssetBudget {
  readonly maxScripts: number;
  readonly maxStylesheets: number;
  readonly maxAssetBytes: number;
  readonly maxTotalBytes: number;
  readonly timeoutMs: number;
}

/** webCheckBudgetForMode の戻り値。 */
export interface WebCheckBudget {
  readonly handlers: readonly string[];
  readonly timeoutMs: number;
  readonly deadlineMs: number;
}

/** 再生用に保持したスクリプト資産。 */
interface ReplayAsset {
  readonly path: string;
  readonly contentType: string;
  readonly body: string;
}

/** referenceEvidence が返す部品候補。 */
interface ReferenceComponent {
  readonly name: string;
  readonly version: unknown;
  readonly method?: string;
  readonly origin?: string;
  readonly reference?: number;
}

/** 保存 CRL ローダが返す1件（形のみ。検証は offlineCrlEvidence が実行時に行う）。 */
export interface OfflineRevocationEntry {
  readonly status?: string;
  readonly leafSha256?: string;
  readonly crlSha256?: string;
  readonly verifiedAt?: string;
  readonly nextUpdate?: string;
}

/** オフライン失効ローダ。 */
export type OfflineRevocationLoader = (input: {
  readonly host: string;
  readonly now: Date;
}) => Promise<OfflineRevocationEntry | readonly OfflineRevocationEntry[] | null | undefined>;

/** offlineCrlEvidence が検証を通した1件。 */
interface OfflineCrlEvidence {
  readonly leafSha256: string;
  readonly crl: TlsCrlEvidence;
}

/** offlineRevocationReference の戻り値（detailedTlsRevocationChecks への入力形）。 */
interface OfflineRevocationReferenceLike {
  readonly host?: string | undefined;
  readonly leafSha256?: string | undefined;
  readonly crl?: TlsCrlEvidence | undefined;
  readonly intermediateCrl?: TlsIntermediateCrlEvidence;
}

/** 隔離再生の観測値。requests.asset は offlineReplayView の検証後に数値として読む。 */
interface ReplayObservation extends OfflineReplayInput {
  readonly requests: OfflineReplayRequests & { readonly asset: number };
}

/** replayOwnPage への入力。 */
export interface ReplayOwnPageInput {
  readonly html: string;
  readonly assets: readonly ReplayAsset[];
}

/** 隔離再生の実行口。 */
export type ReplayOwnPageFn = (
  input: ReplayOwnPageInput,
  leaseId: string | undefined,
  options: { readonly signal?: AbortSignal | undefined },
) => Promise<ReplayObservation | null | undefined>;

/** createWebAudit の注入オプション。 */
export interface CreateWebAuditOptions {
  readonly allowedHosts: readonly string[];
  readonly dkimByHost?: Readonly<Record<string, unknown>>;
  readonly advisories?: unknown;
  readonly productAdvisories?: ProductAdvisorySnapshot;
  readonly kevCatalog?: unknown;
  readonly lifecycle?: unknown;
  readonly localPsbl?: PsblSnapshot;
  readonly feodo?: FeodoDatasetSnapshot;
  readonly carpathian?: CarpathianSnapshot;
  readonly refreshCarpathian?: boolean;
  readonly inspectOwnScripts?: boolean;
  readonly validateDnssec?: ValidateDnssecFn;
  readonly inspectModernTls?: boolean;
  readonly replayOwnPage?: ReplayOwnPageFn;
  readonly tlsReference?: TlsReference;
  readonly offlineRevocation?: OfflineRevocationLoader;
  readonly inspectCrawl?: boolean;
  // Operator crawl page cap (PORTFOLIO_AUDIT_CRAWL_MAX_PAGES): absent keeps
  // the mode budgets unchanged; 0 disables the crawl (kill switch).
  readonly crawlMaxPages?: number;
  readonly pinnedPageReader?: typeof createPinnedPageReader;
  readonly pinnedAssetReader?: typeof createPinnedAssetReader;
  readonly scriptEvidenceCollector?: typeof collectScriptEvidence;
  readonly inspectWebCheck?: boolean;
  readonly webCheck?: WebCheckBridge;
  readonly webCheckFetchJson?: WebCheckFetchJson;
  readonly webCheckBaseUrl?: string;
  readonly webCheckTimeoutMs?: number;
  readonly webCheckDeadlineMs?: number;
  readonly transport?: typeof runPassiveAudit;
  readonly mail?: typeof inspectMailDns;
  readonly dns?: typeof inspectPublicDns;
  readonly signal?: AbortSignal | null;
  readonly consentRecord?: ConsentRecordSource | null;
  readonly consentIntervalMs?: number;
  readonly consentNowFn?: () => number | Date;
  readonly consentSetTimeoutFn?: (handler: () => unknown, ms: number) => unknown;
  readonly consentClearTimeoutFn?: (handle: unknown) => void;
}

/** 診断実行1回の呼び出しオプション。 */
export interface WebAuditCallOptions {
  onProgress?: (phase: string) => void;
  readonly targetHosts?: readonly string[];
  readonly publicOnly?: boolean;
  readonly auditMode?: string;
  readonly leaseId?: string;
  readonly signal?: AbortSignal | null;
  readonly consentRecord?: ConsentRecordSource | null;
}

/** 診断レポート。基本形は PassiveAuditResult、欄はモードと証跡で増える。 */
export interface WebAuditReport extends PassiveAuditResult {
  readonly aborted?: boolean;
  readonly auditMode?: string;
  readonly publicLookup?: boolean;
  readonly modeProjection?: {
    readonly total: number;
    readonly displayedCount: number;
    readonly withheldCounts: Readonly<Record<string, number>>;
    readonly withheldItems?: readonly { readonly id: string; readonly category: string; readonly title: string }[];
  };
  readonly offlineReplay?: ReplayObservation;
  readonly tlsReference?: TlsReference;
  readonly durationMs: number;
}

/** 診断実行関数。 */
export type WebAuditFn = (target: string, options?: WebAuditCallOptions) => Promise<WebAuditReport>;

export const WEB_DIAGNOSTIC_PHASES = Object.freeze({
  resolving: '対象ホストの接続先を確認しています。',
  requesting: '公開 HTTPS 応答・証明書・転送を確認しています。',
  dns: 'DNS とメール認証の公開レコードを確認しています。',
  assets: '公開 HTML と許可済みの JavaScript を調べています。',
  tls: '許可済みの追加 TLS 接続を確認しています。',
  evaluating: '観測値を照合データと比較しています。',
  reporting: '診断レポートを生成しています。',
});

export type WebDiagnosticPhase = keyof typeof WEB_DIAGNOSTIC_PHASES;

const INCOMPLETE_TRANSPORT = new Map([
  ['dns-unavailable', '接続先の公開 IPv4 を確認できませんでした。'],
  ['https-unavailable', '公開 HTTPS の応答を取得できませんでした。'],
  ['request-timeout', '公開 HTTPS の応答が制限時間に達しました。'],
]);

function incompleteTransportReport(target: string, error: unknown): PassiveAuditResult {
  const evidence: string | undefined = error instanceof PassiveAuditError
    ? INCOMPLETE_TRANSPORT.get(error.code) : undefined;
  if (evidence === undefined) throw error;
  return {
    target, observedAt: new Date().toISOString(), httpStatus: null,
    checks: [
      { id: 'tls-certificate', category: 'tls', title: 'TLS 証明書と接続', status: 'unverified', evidence },
      { id: 'https-redirect', category: 'https', title: 'HTTP → HTTPS 転送', status: 'unverified',
        evidence: '接続失敗で転送の結果を確定できませんでした。' },
      { id: 'head-response', category: 'headers', title: '公開ルートの応答ヘッダー', status: 'unverified',
        evidence, recommendation: '公開ルートの稼働状況を確認し、時間をおいて再診断してください。' },
    ],
  };
}

const COMPONENT_IDS = new Map([
  ['jQuery', 'jquery'], ['jQuery Migrate', 'jquery-migrate'], ['Bootstrap', 'bootstrap'],
  ['Vue', 'vue'], ['React', 'react'], ['React DOM', 'react-dom'], ['Lodash', 'lodash'], ['AngularJS', 'angularjs'],
]);
const MAX_REPLAY_HTML_BYTES = 512 * 1024;
const MAX_REPLAY_SCRIPT_BYTES = 128 * 1024;
const MAX_REPLAY_SCRIPTS = 4;
const REPLAY_SCRIPT_TYPE = /^(?:application|text)\/(?:x-)?(?:javascript|ecmascript)$/i;
const TLS_REFERENCE_MAX_AGE_MS = 7 * 86_400_000;
const TLS_REFERENCE_PROTOCOLS: readonly TlsProtocolId[] = ['SSLv2', 'SSLv3', 'TLS1', 'TLS1_1', 'TLS1_2', 'TLS1_3'];
const TLS_REFERENCE_STATES = new Set(['offered', 'not-offered', 'unverified']);
const CRL_REFERENCE_STATES = new Set(['verified-not-listed', 'verified-revoked']);
const SHA256 = /^[a-f0-9]{64}$/;

// v1 gates asset fetching on the explicit detailed mode only. Tier1 is the
// public detailed budget; Tier2 is the own-host detailed budget.
// Tier2 is also the budget seen by the PORTFOLIO_AUDIT_OWN_SCRIPTS path
// (inspectOwnScripts requires detailed + ownPage, i.e. !publicOnly), so
// its profile is 8 scripts/stylesheets, 128 KiB per file, 2 MiB total and
// 8 s -- poc/DESIGN.md:19 still describes only the Tier1-sized profile
// (4 / 128 KiB / 3 s) and is stale on this point (D21-07; docs fix).
export function assetBudgetForMode(auditMode: string | undefined, publicOnly: boolean): AssetBudget {
  if (auditMode !== 'detailed' && auditMode !== 'honkaku') {
    return { maxScripts: 0, maxStylesheets: 0, maxAssetBytes: 0, maxTotalBytes: 0, timeoutMs: 0 };
  }
  // honkaku は能動検査を一切実行しない受動方式のため、publicOnly でなくても
  // Tier1（公開詳細）予算に固定する（防御側の固定。経路側は常に publicOnly）。
  if (auditMode === 'honkaku') {
    return { maxScripts: 4, maxStylesheets: 4, maxAssetBytes: 128 * 1024, maxTotalBytes: 1024 * 1024, timeoutMs: 3000 };
  }
  if (publicOnly) {
    return { maxScripts: 4, maxStylesheets: 4, maxAssetBytes: 128 * 1024, maxTotalBytes: 1024 * 1024, timeoutMs: 3000 };
  }
  return { maxScripts: 8, maxStylesheets: 8, maxAssetBytes: 128 * 1024, maxTotalBytes: 2 * 1024 * 1024, timeoutMs: 8000 };
}

// Web-Check is detailed-tier only, like assets. Tier1 is the public detailed
// subset; Tier2 is the own-host detailed full set. Everything else is off.
const WEB_CHECK_PUBLIC_HANDLERS = Object.freeze([
  'dns', 'caa-records', 'mail-config', 'hsts', 'http-security', 'ssl', 'security-txt',
]);

export function webCheckBudgetForMode(auditMode: string | undefined, publicOnly: boolean): WebCheckBudget {
  if (auditMode !== 'detailed' && auditMode !== 'honkaku') return { handlers: [], timeoutMs: 0, deadlineMs: 0 };
  if (auditMode === 'honkaku') return { handlers: WEB_CHECK_PUBLIC_HANDLERS, timeoutMs: 3000, deadlineMs: 15000 };
  if (publicOnly) return { handlers: WEB_CHECK_PUBLIC_HANDLERS, timeoutMs: 3000, deadlineMs: 15000 };
  return { handlers: ALLOWED_WEB_CHECK_HANDLERS, timeoutMs: 8000, deadlineMs: 30000 };
}

// The stage races its own deadline so a bridge that ignores the signal
// still stops promptly; the bridge itself also receives the deadline
// signal (R09-05), so a late result is discarded and no handler fetch
// starts after the deadline. Handlers then show up as unconfirmed rows
// instead of shrinking the report.
// Promise の拒否理由を Error に正規化する。DOMException の中断理由
// (AbortError 等) は名前を保持し、isAbortError の名前判定を保つ。
function rejectionError(error: unknown): Error {
  if (error instanceof Error) return error;
  if (error instanceof DOMException) {
    const wrapped = new Error(error.message);
    wrapped.name = error.name;
    return wrapped;
  }
  return new Error(String(error));
}

function withWebCheckDeadline<T>(promise: Promise<T>, deadlineMs: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { reject(new Error(`request timed out after ${String(deadlineMs)} ms`)); }, deadlineMs);
    promise.then(
      (value) => { clearTimeout(timer); resolve(value); },
      (error: unknown) => { clearTimeout(timer); reject(rejectionError(error)); },
    );
  });
}

// Races a stage promise against the external signal so a hanging stage
// still stops promptly. This is the fallback: stages receive the signal
// (bridge/dns/mail) or abort-guarded fetchers (scripts/assets/crawl), so
// after cutoff no new communication starts (R09-05/R16-02) and only an
// already in-flight operation can finish, bounded by its own timeout.
function raceWithAbort<T>(promise: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (!signal) return promise;
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      try { throwIfAborted(signal); } catch (error) { reject(rejectionError(error)); }
    };
    signal.addEventListener('abort', onAbort, { once: true });
    Promise.resolve(promise).then(
      (value) => { signal.removeEventListener('abort', onAbort); resolve(value); },
      (error: unknown) => { signal.removeEventListener('abort', onAbort); reject(rejectionError(error)); },
    );
    if (signal.aborted) onAbort();
  });
}

function tlsReferenceTime(value: unknown): number {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value)) return NaN;
  const time = Date.parse(value);
  return Number.isFinite(time) && new Date(time).toISOString() === value.replace(/(\d{2}:\d{2}:\d{2})Z$/, '$1.000Z') ? time : NaN;
}

interface TlsReferenceView {
  readonly host?: unknown;
  readonly observedAt?: unknown;
  readonly leafSha256?: unknown;
  readonly protocols?: unknown;
  readonly crl?: unknown;
  readonly intermediateCrl?: unknown;
}

function isMatchingTlsReference(
  reference: TlsReferenceView | undefined,
  host: string,
  observed: TlsCallbackValue | undefined,
  now: number,
): reference is TlsReference {
  if (reference === undefined || observed === undefined) return false;
  const authorizedUnknown: unknown = observed.authorized;
  if (reference.host !== host || authorizedUnknown !== true) return false;
  const leafSha256: unknown = reference.leafSha256;
  if (typeof leafSha256 !== 'string' || !SHA256.test(leafSha256) || leafSha256 !== observed.leafSha256) return false;
  const protocols: unknown = reference.protocols;
  if (!isRecord(protocols)) return false;
  if (!TLS_REFERENCE_PROTOCOLS.every((protocol) => {
    const state: unknown = protocols[protocol];
    return typeof state === 'string' && TLS_REFERENCE_STATES.has(state);
  })) return false;
  const crl: unknown = reference.crl;
  if (!isRecord(crl)) return false;
  const crlStatus: unknown = crl['status'];
  if (typeof crlStatus !== 'string' || !CRL_REFERENCE_STATES.has(crlStatus)) return false;
  const crlSha256: unknown = crl['sha256'];
  if (typeof crlSha256 !== 'string' || !SHA256.test(crlSha256)) return false;
  const measured = tlsReferenceTime(reference.observedAt);
  const verified = tlsReferenceTime(crl['verifiedAt']);
  const expiry = tlsReferenceTime(crl['expiresAt']);
  return measured <= now && now - measured <= TLS_REFERENCE_MAX_AGE_MS
    && verified <= now && now - verified <= TLS_REFERENCE_MAX_AGE_MS && now < expiry;
}

function matchingTlsReference(reference: TlsReference | undefined, host: string, observed: TlsCallbackValue | undefined, now: number): TlsReference | undefined {
  return isMatchingTlsReference(reference, host, observed, now) ? reference : undefined;
}

// Saved-CRL evidence from the offline loader (modes.mjs
// loadOfflineCrlRevocation, the diagnose path) mapped onto the TLS
// reference CRL shape detailedTlsRevocationChecks already gates on
// (authorized connection, host and leaf fingerprint match, fresh
// verifiedAt/expiresAt window). Only good/revoked results whose hashes
// and dates are well formed earn evidence; unknown, malformed or absent
// results yield null and the caller falls back to the TLS reference, so
// no-offline-evidence output is unchanged. A multi-certificate loader
// result maps its leaf match to the leaf row and an observed-intermediate
// match to the intermediate row.
function offlineCrlEvidence(result: OfflineRevocationEntry | null | undefined): OfflineCrlEvidence | null {
  const status: TlsRevocationState | null = result?.status === 'good' ? 'verified-not-listed'
    : result?.status === 'revoked' ? 'verified-revoked' : null;
  const leafSha256: string | undefined = result?.leafSha256;
  const crlSha256: string | undefined = result?.crlSha256;
  const verifiedAt: string | undefined = result?.verifiedAt;
  const nextUpdate: string | undefined = result?.nextUpdate;
  if (status === null || leafSha256 === undefined || leafSha256 === '' || !SHA256.test(leafSha256)
    || crlSha256 === undefined || crlSha256 === '' || !SHA256.test(crlSha256)
    || typeof verifiedAt !== 'string' || typeof nextUpdate !== 'string') return null;
  return {
    leafSha256,
    crl: { status, sha256: crlSha256, verifiedAt, expiresAt: nextUpdate },
  };
}

function offlineRevocationReference(
  results: OfflineRevocationEntry | readonly OfflineRevocationEntry[] | null | undefined,
  observation: TlsCallbackValue | undefined,
  fallback: TlsReference | undefined,
): OfflineRevocationReferenceLike | undefined {
  const list = (results == null ? [] : Array.isArray(results) ? results : [results])
    .map(offlineCrlEvidence).filter((entry): entry is OfflineCrlEvidence => entry !== null);
  if (!list.length) return fallback;
  const intermediates: ReadonlySet<string> = new Set((observation?.intermediateOcsp ?? [])
    .map(({ fingerprint }) => fingerprint).filter(fingerprint => SHA256.test(fingerprint)));
  const leaf: OfflineCrlEvidence | undefined = list.find((entry) => entry.leafSha256 === observation?.leafSha256)
    ?? list[0];
  const intermediate: OfflineCrlEvidence | undefined = list.find((entry) => entry.leafSha256 !== leaf?.leafSha256
    && intermediates.has(entry.leafSha256));
  if (!leaf && !intermediate) return fallback;
  const intermediateCrl: TlsIntermediateCrlEvidence | undefined = intermediate
    ? { ...intermediate.crl, certificateSha256: intermediate.leafSha256 }
    : fallback?.intermediateCrl;
  return {
    host: observation?.host ?? fallback?.host,
    leafSha256: leaf?.leafSha256 ?? fallback?.leafSha256,
    crl: leaf?.crl ?? fallback?.crl,
    ...(intermediateCrl ? { intermediateCrl } : {}),
  };
}

async function auxiliaryDns(read: () => Promise<WebCheck[]>, check: WebCheck): Promise<WebCheck[]> {
  try {
    return await read();
  } catch {
    return [{ ...check, status: 'unverified', evidence: '公開DNSの照会処理を完了できませんでした。' }];
  }
}

type ModeCheckRow = readonly [id: string, title: string, scoreable?: boolean, category?: string];

function expandUnavailableModeChecks(checks: WebCheck[], selectors: readonly string[]): WebCheck[] {
  const ids = new Set(checks.map(({ id }) => id));
  const header: readonly ModeCheckRow[] = [
    ['hsts', 'HTTPS の強制（HSTS）'],
    ['csp', 'コンテンツ読み込みの制限（CSP）'],
    ['nosniff', 'MIME スニッフィングの抑止'],
    ['referrer', '参照元情報の制限'],
    ['frame', 'フレーム埋め込みの制限'],
    ['tls-negotiated', '接続で選択された TLS バージョンと暗号スイート', true, 'tls'],
    ['cookie-flags', '公開ルートの Cookie 属性', false, 'cookies'],
  ];
  const fallbackDkimRow: ModeCheckRow = ['dkim', 'DKIM（公開鍵）', false];
  const mail: readonly ModeCheckRow[] = [
    ['spf', 'SPF（送信元の認証）'],
    ['dmarc', 'DMARC（なりすまし対策）'],
    ...(selectors.length ? selectors.map((selector, index): ModeCheckRow => [`dkim-${String(index + 1)}`, `DKIM（公開鍵）— ${selector}`, index === 0])
      : [fallbackDkimRow]),
  ];
  const dns: readonly ModeCheckRow[] = [
    ['dns-mx', 'MX（メール配送先）', false], ['dns-caa', 'CAA（証明書発行の認可）', false],
    ['dns-a', 'A（IPv4 アドレス）', false], ['dns-aaaa', 'AAAA（IPv6 アドレス）', false],
    ['dns-cname', 'CNAME（別名）', false], ['dns-ns', 'NS（権威サーバー）', false],
    ['dns-dnssec', 'DNSSEC（DNS 応答の署名）', false],
  ];
  const replacements: Readonly<Record<string, readonly ModeCheckRow[]>> = { 'head-response': header, 'mail-dns-unavailable': mail, 'public-dns-unavailable': dns };
  return checks.flatMap(check => {
    const rows: readonly ModeCheckRow[] | null = Object.hasOwn(replacements, check.id) ? replacements[check.id] ?? null : null;
    if (!rows) return [check];
    return rows.filter(([id]) => !ids.has(id)).map(([id, title, scoreable = true, category = check.category]) => ({
      id, title, category, scoreable, status: 'unverified', evidence: check['evidence'],
      recommendation: check['recommendation'], observedValue: check['observedValue'],
    }));
  });
}

function isolatedReplayCheck(observation: { readonly requests: { readonly asset: number } } | null): WebCheck {
  return {
    id: 'offline-isolated-browser', category: 'external', title: '隔離ブラウザーでのページ実行',
    scoreable: false, status: observation ? 'observed' : 'unverified',
    source: '保存した公開応答の隔離ブラウザー再生',
    observedValue: observation ? `文書 1 件、資産 ${String(observation.requests.asset)} 件を再生` : '隔離再生の観測を取得できませんでした。',
    evidence: '保存素材の実行結果です。実サイトのブラウザー動作、操作後の挙動、遮断された宛先の応答は未確認です。',
    criterion: 'ネットワークを隔離した再生の観測を取得できた場合に確認済みとします。',
  };
}

function referenceEvidence(
  references: readonly string[],
  inventory: unknown,
  retire: ReturnType<typeof prepareRetireCatalog> | undefined,
  referenceConflicts: readonly { readonly url: string; readonly name: string }[],
): { readonly components: ReferenceComponent[]; readonly referenceState: string } {
  if (!isRecord(inventory)) return { components: [], referenceState: 'no-data' };
  const componentsValue: unknown = inventory['components'];
  if (!Array.isArray(componentsValue)) return { components: [], referenceState: 'no-data' };
  const inventoryComponents: readonly unknown[] = componentsValue;
  const components: ReferenceComponent[] = inventoryComponents.flatMap((entry: unknown): ReferenceComponent[] => {
    if (!isRecord(entry)) return [];
    const name: unknown = entry['name'];
    const version: unknown = entry['version'];
    const id: string | undefined = typeof name === 'string' ? COMPONENT_IDS.get(name) : undefined;
    return id !== undefined ? [{ name: id, version }] : [];
  });
  if (references.length === 0 || retire === undefined) return { components, referenceState: 'no-data' };
  const retireFormat: unknown = retire.format;
  if (retireFormat === undefined || retireFormat === '') return { components, referenceState: 'no-data' };
  // Scan observed URL text locally; no script bodies or additional requests are involved.
  // 詳細版で状態を残す: timeout/error を「検出なし」に潰さない（T-008残余是正）。
  const scan = detectReferenceComponentsDetailed(references, retire, { referenceConflicts });
  return { components: [...components, ...scan.detections], referenceState: scan.state };
}

async function captureReplayScript(
  read: (raw: string) => Promise<ScriptResponseResult>,
  url: string,
  assets: ReplayAsset[],
): Promise<ScriptResponseResult> {
  const response = await read(url);
  const responseBody = response.body;
  if (response.status !== 200 || response.truncated === true || !Buffer.isBuffer(responseBody)
      || responseBody === undefined || responseBody.length === 0
      || responseBody.length > MAX_REPLAY_SCRIPT_BYTES || assets.length >= MAX_REPLAY_SCRIPTS
      || !REPLAY_SCRIPT_TYPE.test(response.contentType ?? '')) return response;
  try {
    const { pathname, search } = new URL(url);
    const body = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(responseBody);
    assets.push({ path: pathname + search, contentType: 'application/javascript', body });
  } catch {
    // The static inspection still receives the original bytes.
  }
  return response;
}

export function createWebAudit({ allowedHosts, dkimByHost = {}, advisories, productAdvisories, kevCatalog, lifecycle, localPsbl, feodo, carpathian, refreshCarpathian = false, inspectOwnScripts = false, validateDnssec, inspectModernTls = false,
  replayOwnPage, tlsReference, offlineRevocation, inspectCrawl = false, crawlMaxPages, pinnedPageReader = createPinnedPageReader, pinnedAssetReader = createPinnedAssetReader, scriptEvidenceCollector = collectScriptEvidence,
  inspectWebCheck = false, webCheck, webCheckFetchJson, webCheckBaseUrl, webCheckTimeoutMs, webCheckDeadlineMs,
  transport = runPassiveAudit, mail = inspectMailDns, dns = inspectPublicDns, signal: factorySignal, consentRecord, consentIntervalMs, consentNowFn, consentSetTimeoutFn, consentClearTimeoutFn }: CreateWebAuditOptions = { allowedHosts: [] }): WebAuditFn {
  // A bad signal stops startup, not each diagnosis (same contract as the
  // Web-Check bridge validation below). combineSignals throws TypeError.
  if (factorySignal != null) combineSignals([factorySignal]);
  const dkimByHostUnknown: unknown = dkimByHost;
  if (!isRecord(dkimByHostUnknown)) {
    throw new Error('Invalid DKIM selector configuration.');
  }
  validateReputationSnapshot(feodo, 'feodo');
  validateReputationSnapshot(localPsbl, 'psbl');
  validateReputationSnapshot(carpathian, 'carpathian');
  let carpathianFeed: Promise<CarpathianFeed> | undefined;
  const retire = advisories === undefined ? undefined : prepareRetireCatalog(advisories);
  const eol = lifecycle === undefined ? undefined : prepareLifecycle(lifecycle);
  const kev = kevCatalog === undefined ? undefined : prepareKevCatalog(kevCatalog);
  const selectors = new Map(Object.entries(dkimByHostUnknown).map(([host, values]) => {
    validatePassiveTarget('https://' + host + '/', allowedHosts);
    return [host, validateDkimSelectors(values)];
  }));
  // A bad Web-Check config stops startup, not each diagnosis. Bridge
  // construction throws TypeError for a missing fetchJson, a non-loopback
  // baseUrl, or a bad timeout; validate that contract once here.
  const webCheckUnknown: unknown = webCheck;
  if (webCheck !== undefined && (!isRecord(webCheckUnknown) || typeof webCheckUnknown['fetchChecks'] !== 'function')) {
    throw new TypeError('Invalid Web-Check bridge configuration.');
  }
  if (webCheckFetchJson !== undefined) {
    createWebCheckBridge({
      fetchJson: webCheckFetchJson, baseUrl: webCheckBaseUrl, timeoutMs: webCheckTimeoutMs,
    });
  }
  if (webCheckDeadlineMs !== undefined
    && (typeof webCheckDeadlineMs !== 'number' || !Number.isInteger(webCheckDeadlineMs) || webCheckDeadlineMs < 1)) {
    throw new TypeError('Invalid Web-Check deadline configuration.');
  }
  // Crawl page cap: a bad value stops startup (same contract as above).
  // Values above the crawl cap clamp inside crawlBudgetForMode; 0 is the
  // kill switch. Absent leaves every mode budget exactly as before.
  if (crawlMaxPages !== undefined
    && (typeof crawlMaxPages !== 'number' || !Number.isInteger(crawlMaxPages) || crawlMaxPages < 0)) {
    throw new TypeError('Invalid crawl page budget configuration.');
  }
  // Offline CRL loader (saved CRLs + pinned verifier, built by the caller;
  // see portfolio.mjs). Absent means the detailed revocation rows use the
  // TLS reference only, exactly as before.
  if (offlineRevocation !== undefined && typeof offlineRevocation !== 'function') {
    throw new TypeError('Invalid offline revocation loader configuration.');
  }
  if (typeof scriptEvidenceCollector !== 'function') {
    throw new TypeError('Invalid script evidence collector configuration.');
  }
  return async (target: string, { onProgress, targetHosts = allowedHosts, publicOnly = false, auditMode, leaseId, signal: callSignal, consentRecord: callConsentRecord }: WebAuditCallOptions = {}): Promise<WebAuditReport> => {
    const started = performance.now();
    const canonical = validatePassiveTarget(target, targetHosts);
    const host = new URL(canonical).hostname;
    const ownPage = canonical === getOwnTarget() && allowedHosts.includes(host);
    if ((auditMode === 'detailed' || auditMode === 'honkaku') && !ownPage && !publicOnly) {
      throw new PassiveAuditError('host-not-allowed', '詳細診断は登録済みの自社ドメインに限ります。');
    }
    // Requests from existing clients keep the own-host details when no mode was sent.
    const detailed = !publicOnly && auditMode !== 'simple' && ownPage;
    const explicitMode = auditMode === 'simple' || auditMode === 'detailed' || auditMode === 'honkaku';
    const publicHtml = publicOnly && explicitMode;
    // External abort (factory-wide and/or per-call signal): phase boundaries
    // below stop promptly and return the checks collected so far with
    // `aborted: true` — the report-level analogue of a partial ScanJob —
    // instead of hanging or rejecting. No signal means unchanged behavior.
    let effectiveSignal: AbortSignal | undefined = factorySignal || callSignal
      ? combineSignals([factorySignal, callSignal]) : undefined;
    const abortedNow = () => effectiveSignal?.aborted === true;
    const abortError = (error: unknown): boolean => abortedNow() || isAbortError(error);
    const abortedReport = (checks: WebCheck[], httpStatus: number | null | undefined = null): WebAuditReport => {
      const projection = projectForMode(checks, auditMode ?? '');
      return {
        target: canonical, observedAt: new Date().toISOString(), httpStatus,
        checks: projection.displayed, aborted: true,
        ...(explicitMode ? { auditMode } : {}),
        ...(publicHtml || publicOnly ? { publicLookup: true } : {}),
        ...(auditMode === 'simple' ? { modeProjection: {
          total: projection.total,
          displayedCount: projection.displayed.length,
          withheldCounts: projection.withheldCounts,
          ...(projection.withheldItems.length ? { withheldItems: projection.withheldItems } : {}),
        } } : {}),
        durationMs: Math.round(performance.now() - started),
      };
    };
    if (abortedNow()) return abortedReport([]);
    // Consent re-verification (web-consent-watch): active only when a record
    // source was supplied; without one the behavior below is unchanged. The
    // watch is per call (host is per-target), started fail-closed before
    // transport, and its combined signal replaces effectiveSignal so consent
    // loss aborts/races stages like an external abort. Stage boundaries call
    // assertConsent() before the abortedNow() returns, so consent loss or a
    // stale check rejects with ConsentWatchError while a pure external abort
    // still returns the partial report. The finally stops the watch on every
    // exit path (the block is intentionally not re-indented for a minimal diff).
    let consentWatch: ConsentWatch | null = null;
    try {
    // Per-call source wins over the factory one: a routes factory serves many
    // hosts, so a static factory record would fail every non-matching host
    // closed. An explicit per-call null (store miss) stays a source and fails
    // closed in the watch; only undefined means "no consent watch". Judgement
    // is host-scoped plus kind-scoped to 'passive-check' (監査 G2): the web
    // path only ever performs passive diagnosis, so a record that does not
    // allow 'passive-check' fails closed. Active kinds are never requested
    // here; active scanners stay Lab-only.
    const effectiveConsentRecord = callConsentRecord !== undefined ? callConsentRecord : consentRecord;
    if (effectiveConsentRecord !== undefined) {
      consentWatch = createConsentWatch({
        record: effectiveConsentRecord === null ? () => null : effectiveConsentRecord, host, diagnosisKind: 'passive-check',
        intervalMs: consentIntervalMs, nowFn: consentNowFn,
        setTimeoutFn: consentSetTimeoutFn, clearTimeoutFn: consentClearTimeoutFn,
      });
      await consentWatch.start();
      consentWatch.assertValid();
      effectiveSignal = consentWatch.combinedSignal(factorySignal, callSignal);
    }
    // R09-04: boundaries re-check consent fresh (await) instead of trusting
    // the last scheduled check, so revocation is never blind for a whole
    // interval at a stage boundary. Without a watch this stays a no-op.
    const assertConsent = async () => { if (consentWatch) await consentWatch.assertValidAsync(); };
    const markupRef: { value: string | null } = { value: null };
    let signalHeaders: Record<string, unknown> | undefined;
    let errorResponse: PassiveErrorResponseInput | undefined;
    let upgradeInsecureRequests: boolean | null = null;
    let address: string | undefined;
    let tlsObservation: TlsCallbackValue | undefined;
    let certificateEvidence: CertificateEvidence | undefined;
    const transportProgress: { requestingSeen: boolean } = { requestingSeen: false };
    const readDns = () => auxiliaryDns(() => raceWithAbort(dns(host, {
      validateDnssec: !publicOnly && host === getOwnHost() && allowedHosts.includes(host) ? validateDnssec : undefined,
      signal: effectiveSignal,
    }), effectiveSignal),
      { id: 'public-dns-unavailable', category: 'dns', title: '公開DNS情報' });
    let result: PassiveAuditResult;
    try {
      result = await raceWithAbort(transport(canonical, {
        allowedHosts: targetHosts, includeHtml: !publicOnly || publicHtml, detailedHeaders: (auditMode === 'detailed' || auditMode === 'honkaku'),
        signal: effectiveSignal,
        onProgress(phase) {
          if (phase === 'requesting') transportProgress.requestingSeen = true;
          if (phase !== 'evaluating') onProgress?.(phase);
        },
        observeHttpRedirect: !publicOnly,
        onHtml: (value, meta) => {
          markupRef.value = value;
          const metaUnknown: unknown = meta;
          const upgrade: unknown = isRecord(metaUnknown) ? metaUnknown['upgradeInsecureRequests'] : undefined;
          upgradeInsecureRequests = typeof upgrade === 'boolean' ? upgrade : null;
        },
        onSignalHeaders: (value) => { signalHeaders = value; },
        onErrorResponse: (value) => { errorResponse ??= value; },
        onAddress: (value) => { address ??= value; },
        onTls: (value) => { tlsObservation = value; },
        // Detailed tier only: retain the verified peer's leaf/issuer DER and
        // any OCSP staple from the same handshake for in-process verification
        // below. Other tiers never receive (or retain) certificate bytes.
        ...((auditMode === 'detailed' || auditMode === 'honkaku') ? {
          onCertificateEvidence: (value) => { certificateEvidence = value; },
        } : {}),
      }).catch((error: unknown) => {
        const partial = incompleteTransportReport(canonical, error);
        markupRef.value = null;
        signalHeaders = undefined;
        errorResponse = undefined;
        upgradeInsecureRequests = null;
        address = undefined;
        tlsObservation = undefined;
        certificateEvidence = undefined;
        return partial;
      }), effectiveSignal);
    } catch (error) {
      // Consent loss fails closed as itself; only external aborts return
      // the partial aborted report.
      if (error instanceof ConsentWatchError) throw error;
      if (!abortError(error)) throw error;
      return abortedReport([]);
    }
    await assertConsent();
    onProgress?.('dns');
    if (publicOnly && !publicHtml) {
      // No modeProjection: !publicHtml means no explicit mode was given, so
      // this is never simple mode; the filter below is scope exclusion.
      const checks = result.checks.filter(check => check.category !== 'cookies' && check.category !== 'https');
      if (transportProgress.requestingSeen) checks.push(...await readDns());
      checks.push({ id: 'limited-scope', category: 'dns', title: '公開設定の簡易チェック',
        status: 'observed', scoreable: false, evidence: '公開DNSと、HTTPS HEAD応答の証明書・ヘッダーのみを確認します。' });
      await assertConsent();
      return { ...result, checks, publicLookup: true, ...(abortedNow() ? { aborted: true } : {}), durationMs: Math.round(performance.now() - started) };
    }
    // Error-response disclosure: the limited-scope HEAD return above never
    // gets this row by design; only the main includeHtml path reaches here.
    // The id stays out of SIMPLE_IDS and scoreable:false, so simple mode
    // withholds it via projection without any policy change.
    const errorResponseChecks: WebCheck[] = inspectErrorResponse(errorResponse);
    const inspectDns = !publicHtml || transportProgress.requestingSeen;
    const dnsChecks = inspectDns ? await readDns() : [];
    await assertConsent();
    if (abortedNow()) return abortedReport([
      ...result.checks.filter(check => !publicHtml || check.category !== 'https'),
      ...dnsChecks, ...errorResponseChecks,
    ], result.httpStatus);
    const configuredSelectors = publicHtml ? [] : selectors.get(host) ?? [];
    const mailChecks = inspectDns ? await auxiliaryDns(() => raceWithAbort(mail(host, { selectors: configuredSelectors, signal: effectiveSignal }), effectiveSignal),
      { id: 'mail-dns-unavailable', category: 'mail', title: 'メール認証の公開DNS' })
      : [];
    // Web-Check runs below the limited-scope early return, so only the
    // detailed tier reaches it. Failure becomes unconfirmed rows (never a
    // failed audit); TypeError stays loud because it means a wiring bug
    // (bad handler list or mismatched findings), not a flaky local service.
    // A short result synthesises only the missing handlers as unconfirmed
    // rows, and an unconfigured bridge synthesises all of them.
    let webCheckChecks: WebCheckAdapterRow[] = [];
    const collectedSoFar = (...extra: WebCheck[]): WebCheck[] => [
      ...result.checks.filter(check => !publicHtml || check.category !== 'https'),
      ...mailChecks, ...dnsChecks, ...webCheckChecks, ...errorResponseChecks, ...extra,
    ];
    await assertConsent();
    if (abortedNow()) return abortedReport(collectedSoFar(), result.httpStatus);
    const webCheckBudget = webCheckBudgetForMode(auditMode, publicOnly);
    if (inspectWebCheck && webCheckBudget.handlers.length) {
      const bridge = webCheck ?? (webCheckFetchJson ? createWebCheckBridge({
        fetchJson: webCheckFetchJson, baseUrl: webCheckBaseUrl,
        timeoutMs: webCheckTimeoutMs === undefined
          ? webCheckBudget.timeoutMs
          : Math.min(Math.floor(webCheckTimeoutMs), webCheckBudget.timeoutMs),
        mode: auditMode,
      }) : null);
      if (bridge) {
        const deadlineMs = webCheckDeadlineMs !== undefined
          ? Math.min(Math.floor(webCheckDeadlineMs), webCheckBudget.deadlineMs)
          : webCheckBudget.deadlineMs;
        // R09-05/R16-02: the deadline and the effective signal both abort
        // the bridge itself (not just the race), so no handler fetch starts
        // after cutoff. The race/deadline wrappers stay for injected
        // bridges that ignore the signal.
        const deadlineController = new AbortController();
        const deadlineTimer = setTimeout(() => {
          deadlineController.abort(new Error(`request timed out after ${String(deadlineMs)} ms`));
        }, deadlineMs);
        try {
          const bridgeSignal = effectiveSignal
            ? combineSignals([effectiveSignal, deadlineController.signal])
            : deadlineController.signal;
          const findings = await raceWithAbort(withWebCheckDeadline(
            bridge.fetchChecks(canonical, webCheckBudget.handlers, bridgeSignal), deadlineMs), effectiveSignal);
          webCheckChecks = adaptWebCheckFindings(findings, {
            handlers: webCheckBudget.handlers, mode: auditMode,
          });
          const present: ReadonlySet<string> = new Set(webCheckChecks.map(row => row.webCheckHandler));
          const missing = webCheckBudget.handlers.filter(handler => !present.has(handler));
          if (missing.length) {
            webCheckChecks = [...webCheckChecks, ...unconfirmedWebCheckChecks(missing,
              'Web-Check stage returned no result for this handler', { mode: auditMode })];
          }
        } catch (error) {
          if (error instanceof TypeError) throw error;
          // An abort is not a flaky bridge: leave the rows out and let the
          // boundary below return the partial report.
          if (!abortError(error)) {
            webCheckChecks = unconfirmedWebCheckChecks(webCheckBudget.handlers,
              error instanceof Error && error.message ? error.message : 'Web-Check stage failed',
              { mode: auditMode });
          }
        } finally {
          clearTimeout(deadlineTimer);
        }
      } else {
        webCheckChecks = unconfirmedWebCheckChecks(webCheckBudget.handlers,
          'Web-Check bridge is not configured', { mode: auditMode });
      }
    }
    await assertConsent();
    if (abortedNow()) return abortedReport(collectedSoFar(), result.httpStatus);
    onProgress?.('assets');
    let scriptReferences: string[] = [];
    let styleReferences: string[] = [];
    let scriptHints: { url: string; name: string; version: string }[] = [];
    let scriptConflicts: { url: string; name: string }[] = [];
    const signals: WebCheck[] = inspectPublicHtml(markupRef.value, {
      target: canonical,
      headers: signalHeaders,
      separateInfrastructure: publicHtml && (auditMode === 'detailed' || auditMode === 'honkaku'),
      onScriptReferences: (references, hints, conflicts) => {
        scriptReferences = references;
        scriptHints = hints.flatMap(({ url, name, version }) => {
          const id = COMPONENT_IDS.get(name);
          return id !== undefined ? [{ url, name: id, version }] : [];
        });
        scriptConflicts = conflicts.flatMap(({ url, name }) => {
          const id = COMPONENT_IDS.get(name);
          return id !== undefined ? [{ url, name: id }] : [];
        });
      },
      onStyleReferences: (references) => { styleReferences = references; },
    });
    const js = signals.find(check => check.id === 'js-inventory');
    await assertConsent();
    if (abortedNow()) return abortedReport(collectedSoFar(...signals), result.httpStatus);
    const referenceRun = referenceEvidence(scriptReferences, js, retire, scriptConflicts);
    let components: readonly ReferenceComponent[] = referenceRun.components;
    if ((referenceRun.referenceState === 'timeout' || referenceRun.referenceState === 'error') && js) {
      const jsIndex: number = signals.indexOf(js);
      if (jsIndex >= 0) {
        const prevObserved: unknown = js['observedValue'];
        const prevEvidence: unknown = js['evidence'];
        signals[jsIndex] = {
          ...js,
          observedValue: [typeof prevObserved === 'string' ? prevObserved : '', `参照スキャンは未確認（${referenceRun.referenceState === 'timeout' ? '時間超過' : '実行エラー'}）`].filter(Boolean).join(' ／ '),
          evidence: [typeof prevEvidence === 'string' ? prevEvidence : '', '参照スキャンの結果は未確認として扱います。'].filter(Boolean).join(' '),
        };
      }
    }
    let scripts: ScriptEvidenceSummary | undefined;
    const replayHttpStatus: number | null | undefined = result.httpStatus;
    const replayAllowed = detailed && typeof replayOwnPage === 'function'
      && typeof replayHttpStatus === 'number' && Number.isInteger(replayHttpStatus) && replayHttpStatus >= 200 && replayHttpStatus < 300
      && typeof markupRef.value === 'string' && markupRef.value.trim() !== '' && Buffer.byteLength(markupRef.value) <= MAX_REPLAY_HTML_BYTES;
    const replayAssets: ReplayAsset[] = [];
    if (inspectOwnScripts && detailed && address !== undefined && address !== ''
      && retire !== undefined && retire.format !== undefined && retire.format !== '') {
      const origin = new URL(canonical).origin;
      const readBase = createPinnedScriptReader(host, address, { signal: effectiveSignal });
      // R16-02: never start a new script fetch after abort/deadline;
      // the evidence loop counts the thrown abort as a failed fetch.
      const read = async (url: string): Promise<ScriptResponseResult> => { await assertConsent(); throwIfAborted(effectiveSignal); return readBase(url); };
      let inspected: ScriptEvidenceResult | undefined;
      try {
        inspected = await raceWithAbort(scriptEvidenceCollector({
          target: canonical, allowedHosts, snapshot: retire, maxFiles: MAX_REPLAY_SCRIPTS, maxBytes: MAX_REPLAY_SCRIPT_BYTES,
          sameOriginScripts: scriptReferences.filter(ref => ref.startsWith(origin + '/')),
          externalScripts: scriptReferences.filter(ref => !ref.startsWith(origin + '/')),
          referenceHints: scriptHints,
          referenceConflicts: scriptConflicts,
          fetchScript: replayAllowed ? (url: string) => captureReplayScript(read, url, replayAssets) : read,
          timeoutMs: 250, budgetMs: 3000,
        }), effectiveSignal);
      } catch (error) {
        if (!abortedNow()) throw error;
      }
      await assertConsent();
      if (abortedNow()) return abortedReport(collectedSoFar(...signals), result.httpStatus);
      if (inspected !== undefined) {
        scripts = inspected.summary;
        components = inspected.detections;
        if (js) {
          const versions = [...new Set(inspected.detections.filter(({ method }) => isContentMethod(method))
            .map(({ name, version }) => `${name} ${version}`))];
          const source = `同一オリジンの JS ${String(scripts.sameOrigin)} 件中、本文を照合 ${String(scripts.inspected)} 件`;
          const found = versions.length ? `本文で確認した版: ${versions.slice(0, 10).join('、')}` : '本文から版を確認できたライブラリなし';
          signals[signals.indexOf(js)] = {
            ...js,
            status: versions.length ? 'observed' : js.status,
            observedValue: [source, found, js['observedValue']].filter(Boolean).join(' ／ '),
            evidence: '取得済み本文を Retire.js の版・ハッシュ規則とライセンスヘッダーの版表記に照らしました。未取得・外部・動的資産は未確認です。',
          };
        }
      }
    }
    let assetChecks: WebCheck[] = [];
    const assetBudget = assetBudgetForMode(auditMode, publicOnly);
    const assetMarkup: string | null = markupRef.value;
    if (assetBudget.maxScripts > 0 && address !== undefined && address !== '' && assetMarkup !== null && assetMarkup !== '') {
      try {
        const baseReader = pinnedAssetReader(host, address, { signal: effectiveSignal });
        // R16-02: no new asset fetch after abort/deadline.
        const reader = async (request: AssetReaderRequest): Promise<AssetReaderResult> => { await assertConsent(); throwIfAborted(effectiveSignal); return baseReader(request); };
        const fetchResult = await raceWithAbort(fetchSameOriginAssets({
          pageUrl: canonical,
          assets: [
            ...scriptReferences.map((url): AssetRefInput => ({ url, kind: 'script' })),
            ...styleReferences.map((url): AssetRefInput => ({ url, kind: 'stylesheet' })),
          ],
          reader,
          signal: effectiveSignal,
          timeoutMs: assetBudget.timeoutMs,
          limits: {
            maxScripts: assetBudget.maxScripts,
            maxStylesheets: assetBudget.maxStylesheets,
            maxAssetBytes: assetBudget.maxAssetBytes,
            maxTotalBytes: assetBudget.maxTotalBytes,
          },
        }), effectiveSignal);
        const analyses = analyzeFetchedAssets(fetchResult);
        assetChecks = buildWebAssetChecks({ fetchResult, analyses });
        // Path B: 資産解析の明示版候補を CVE 候補としてだけ照合へ渡す（確認済みにしない）。
        components = [...components, ...collectAssetLibraryCandidates({ fetchResult, analyses })];
      } catch (error) {
        assetChecks = abortError(error) ? [] : buildUnverifiedAssetChecks();
      }
    } else if (assetBudget.maxScripts > 0 && !abortedNow()) {
      // Detailed budget on but transport supplied no pinned address and/or
      // page markup: no asset can be fetched. Keep the explicit unverified
      // rows (same shape as a fetch failure) instead of silently shrinking
      // the report; zero fetches happen here. Mirrors the a9-6a crawl gate.
      assetChecks = buildUnverifiedAssetChecks();
    }
    await assertConsent();
    if (abortedNow()) return abortedReport(collectedSoFar(...signals, ...assetChecks), result.httpStatus);
    let crawlChecks: WebCheck[] = [];
    const crawlMarkup: string | null = markupRef.value;
    // Kill switch (crawlMaxPages === 0): when the mode budget would
    // otherwise crawl, fetch nothing and keep the three crawl rows as
    // explicit not-run rows. Zero-budget modes stay row-less as before,
    // and an unset cap never reaches this branch.
    if (inspectCrawl && crawlMaxPages === 0 && crawlBudgetForMode(auditMode, publicOnly).maxPages > 0) {
      crawlChecks = crawlChecksOf({
        robotsStatus: null, robotsRuleCount: 0, sitemapStatus: null, sitemapCount: 0,
        pages: [], failedCount: 0, disabledByConfig: true,
      });
    } else if (inspectCrawl && address !== undefined && address !== '' && crawlMarkup !== null && crawlMarkup !== '') {
      const budget = crawlBudgetForMode(auditMode, publicOnly, crawlMaxPages);
      if (budget.maxPages > 0) {
        // Crawl consent gate (C2): subpage fetches (depth >= 1) require a
        // link-check consent record when a consent source is configured
        // (PORTFOLIO_CONSENT on). Without one the crawl is skipped entirely
        // (top page only, already fetched by transport) and the report
        // states the reason. With no consent source the flag-gated crawl
        // below is unchanged. A failed check (including a throwing getter)
        // fails closed to the skip, never to a fetch, and never aborts the
        // rest of the audit (the passive watch already passed above).
        let crawlSkipReason = null;
        if (effectiveConsentRecord !== undefined && budget.maxDepth >= 1) {
          try {
            const rawRecord: unknown = typeof effectiveConsentRecord === 'function'
              ? effectiveConsentRecord() : effectiveConsentRecord;
            const currentRecord: unknown = await rawRecord;
            const verdict: DiagnosisConsentCheckResult = isConsentRecord(currentRecord)
              ? checkConsentForDiagnosis(currentRecord, host, 'link-check', consentNowFn ? consentNowFn() : Date.now())
              : { ok: false, reason: 'invalid-record' };
            if (!verdict.ok) {
              crawlSkipReason = `同意記録にリンク確認（link-check）の許可がないため、下層ページの取得をスキップしました（理由: ${verdict.reason}）。トップページのみを確認しています。`;
            }
          } catch {
            crawlSkipReason = '同意記録を確認できなかったため、下層ページの取得をスキップしました（理由: check-error）。トップページのみを確認しています。';
          }
        }
        if (crawlSkipReason !== null) {
          crawlChecks = crawlChecksOf({
            robotsStatus: null, robotsRuleCount: 0, sitemapStatus: null, sitemapCount: 0,
            pages: [], failedCount: 0, skippedReason: crawlSkipReason,
          });
        } else {
          try {
            const baseReader = pinnedPageReader(host, address, { signal: effectiveSignal });
            const reader = {
              // R16-02: no new crawl fetch after abort/deadline.
              fetchPage: async (raw: string): Promise<PageFetchResult> => {
                await assertConsent(); throwIfAborted(effectiveSignal);
                const pageResult = await baseReader.fetchPage(raw);
                return { status: pageResult.status, headers: pageResult.headers, html: pageResult.html ?? null };
              },
              fetchText: async (raw: string): Promise<TextFetchResult> => {
                await assertConsent(); throwIfAborted(effectiveSignal);
                const textResult = await baseReader.fetchText(raw);
                return { status: textResult.status, text: textResult.text ?? null };
              },
            };
            const crawl = await raceWithAbort(crawlSite({
              origin: new URL(canonical).origin, rootHtml: crawlMarkup,
              fetchPage: reader.fetchPage, fetchText: reader.fetchText, budget,
            }), effectiveSignal);
            crawlChecks = crawlChecksOf(crawl);
          } catch {
            // クロールに失敗しても3項目を未確認として残し、集計の分母を縮めない。
            crawlChecks = crawlChecksOf({
              robotsStatus: null, robotsRuleCount: 0, sitemapStatus: null, sitemapCount: 0, pages: [], failedCount: 1,
            });
          }
        }
      }
    } else if (inspectCrawl && crawlBudgetForMode(auditMode, publicOnly, crawlMaxPages).maxPages > 0) {
      // 接続先アドレスまたはページ本文が得られずクロールできない場合も、3項目を未確認として残し集計の分母を縮めない（取得は行わない）。
      crawlChecks = crawlChecksOf({
        robotsStatus: null, robotsRuleCount: 0, sitemapStatus: null, sitemapCount: 0, pages: [], failedCount: 1,
      });
    }
    await assertConsent();
    if (abortedNow()) return abortedReport(collectedSoFar(...signals, ...assetChecks, ...crawlChecks), result.httpStatus);
    // Saved-CRL (offline) stage: detailed tier only, like the
    // tls-revocation-leaf-crl rows it feeds below. The loader reads only
    // operator files and runs the pinned verifier (no network); any
    // failure degrades to the TLS-reference rows (or unverified rows),
    // never to a failed audit, mirroring the crawl/replay stages. An
    // abort leaves the partial report without offline evidence.
    let offlineRevocationResults: OfflineRevocationEntry | readonly OfflineRevocationEntry[] | null | undefined;
    if (offlineRevocation !== undefined && (auditMode === 'detailed' || auditMode === 'honkaku') && tlsObservation) {
      try {
        offlineRevocationResults = await raceWithAbort(
          offlineRevocation({ host, now: new Date() }), effectiveSignal);
      } catch (error) {
        if (!abortError(error)) offlineRevocationResults = undefined;
      }
    }
    await assertConsent();
    if (abortedNow()) return abortedReport(collectedSoFar(...signals, ...assetChecks, ...crawlChecks), result.httpStatus);
    let secondTls: SecondModernTlsResult | null = null;
    // Own-host detailed (detailed) and public detailed both already fetched
    // the target's pinned address; the second handshake reuses that address.
    if (inspectModernTls && (detailed || (publicOnly && (auditMode === 'detailed' || auditMode === 'honkaku')))
        && address !== undefined && address !== '' && tlsObservation?.authorized === true && !abortedNow()) {
      onProgress?.('tls');
      await assertConsent();
      try {
        secondTls = await raceWithAbort(observeSecondModernTls(host, address, tlsObservation.version, undefined, effectiveSignal), effectiveSignal);
      } catch {
        // 2回目のハンドシェイクに失敗しても診断を失敗にしない（未観測として null を残す）。
        secondTls = null;
      }
    }
    await assertConsent();
    onProgress?.('evaluating');
    // No configured product-advisory source (e.g. the production images set
    // no PORTFOLIO_AUDIT_PRODUCT_ADVISORIES) still emits an explicit
    // unverified row: omitting it would shrink the total and make
    // "not run" indistinguishable from a checked row with 0 candidates.
    const productCheck = productAdvisories
      ? inspectProductAdvisories(signals, productAdvisories, { now: new Date() })
      : buildUnverifiedProductAdvisoryCheck();
    const advisoryChecks: WebCheck[] = inspectAdvisoryChecks(components, retire, kev, { scripts, productCandidates: productCheck.candidates })
      .map((check): WebCheck => check.status === 'review' ? { ...check, evidenceLevel: 'inferred' } : { ...check });
    const advisoryIds = new Set(advisoryChecks.map(check => check.id));
    if (!publicHtml && refreshCarpathian && !carpathianFeed) {
      carpathianFeed ??= import('./web-carpathian-feed.mjs')
        .then(({ createCarpathianFeed }) => createCarpathianFeed({ initial: carpathian }));
    }
    let snapshot = carpathian;
    if (!publicHtml && carpathianFeed) {
      try {
        snapshot = await raceWithAbort((async () => (await carpathianFeed)())(), effectiveSignal);
      } catch {
        // Feed unavailable or aborted mid-refresh: keep the static
        // snapshot; the consent/abort gates below decide the outcome.
        snapshot = carpathian;
      }
    }
    await assertConsent();
    const checks: WebCheck[] = [
      ...result.checks.filter(check => !publicHtml || check.category !== 'https'),
      ...mailChecks, ...dnsChecks, ...webCheckChecks, ...signals.filter(check => !advisoryIds.has(check.id)), ...errorResponseChecks, ...assetChecks, ...crawlChecks,
      ...passiveTlsChecks(tlsObservation, secondTls).map((check) => ({ ...check })),
      ...((auditMode === 'detailed' || auditMode === 'honkaku') ? [
        ...(!publicHtml ? [{ ...detailedNegotiatedCipherCheck(tlsObservation, secondTls) }] : []),
        ...(publicHtml ? [{ ...passiveCertificateSignatureCheck(tlsObservation) }] : []),
        ...detailedTlsRevocationChecks(tlsObservation,
          offlineRevocationReference(offlineRevocationResults, tlsObservation, tlsReference)).map((check) => ({ ...check })),
        { ...detailedOcspStapleCheck(tlsObservation, certificateEvidence, Date.now()) },
      ] : []),
      ...inspectResourceLoading(markupRef.value, {
        target: canonical, upgradeInsecureRequests, includeStaticHostNames: false, includeDynamic: !explicitMode,
      }),
      ...advisoryChecks, { ...productCheck }, { ...inspectLifecycle(components, eol) },
      { ...inspectFeodoSnapshot(address, feodo) },
      { ...inspectLocalPsbl(address, localPsbl) },
      ...(snapshot || refreshCarpathian ? [{ ...inspectCarpathianSnapshot(address, snapshot) }] : []),
    ];
    if ((auditMode === 'detailed' || auditMode === 'honkaku')) checks.push(...inspectDetailedPublicResponse(signalHeaders).map((check) => ({ ...check })));
    let offlineReplay: ReplayObservation | undefined;
    if (replayAllowed && !abortedNow()) {
      await assertConsent();
      try {
        const replayMarkup: string | null = markupRef.value;
        if (typeof replayMarkup === 'string') {
          const observation = await raceWithAbort(replayOwnPage({ html: replayMarkup, assets: replayAssets }, leaseId, { signal: effectiveSignal }), effectiveSignal);
          if (observation?.schemaVersion === 1 && observation.mode === 'offline-fixture-replay'
              && observation.status === 'observed') offlineReplay = observation;
        }
      } catch {
        // Replay evidence is optional and does not change the passive assessment.
      }
    }
    if ((auditMode === 'detailed' || auditMode === 'honkaku') && !publicHtml) {
      checks.push(isolatedReplayCheck(offlineReplayView(offlineReplay, { counted: true }) ? offlineReplay ?? null : null));
    }
    await assertConsent();
    const reference = detailed ? matchingTlsReference(tlsReference, host, tlsObservation, Date.now()) : undefined;
    const internalChecks = explicitMode ? expandUnavailableModeChecks(checks, configuredSelectors) : checks;
    const projection = projectForMode(internalChecks, auditMode ?? '');
    return {
      ...result, checks: projection.displayed,
      ...(abortedNow() ? { aborted: true } : {}),
      ...(auditMode === 'simple' ? { modeProjection: {
        total: projection.total,
        displayedCount: projection.displayed.length,
        withheldCounts: projection.withheldCounts,
        ...(projection.withheldItems.length ? { withheldItems: projection.withheldItems } : {}),
      } } : {}),
      ...(explicitMode ? { auditMode } : {}),
      ...(publicHtml ? { publicLookup: true } : {}),
      ...(offlineReplay ? { offlineReplay } : {}),
      ...(reference ? { tlsReference: reference } : {}),
      durationMs: Math.round(performance.now() - started),
    };
    } finally {
      consentWatch?.stop();
    }
  };
}
