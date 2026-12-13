import { collectScriptEvidence, detectReferenceComponents, inspectAdvisoryChecks, isContentMethod, prepareKevCatalog, prepareRetireCatalog } from './web-advisories.mjs';
import { inspectPublicDns } from './web-dns.mjs';
import { inspectDetailedPublicResponse } from './web-detailed-response.mjs';
import { inspectResourceLoading } from './web-dynamic.mjs';
import { inspectLifecycle, prepareLifecycle } from './web-eol.mjs';
import { inspectCarpathianSnapshot, inspectFeodoSnapshot, inspectLocalPsbl, validateReputationSnapshot } from './web-reputation.mjs';
import { inspectMailDns, validateDkimSelectors } from './web-mail.mjs';
import { projectForMode } from './web-mode-projection.mjs';
import { inspectProductAdvisories } from './web-product-advisories.mjs';
import { createPinnedPageReader, createPinnedScriptReader, observeSecondModernTls, PassiveAuditError, runPassiveAudit, validatePassiveTarget } from './web-passive.mjs';
import { crawlBudgetForMode, crawlChecksOf, crawlSite } from './web-crawl.mjs';
import { offlineReplayView } from './web-score.mjs';
import { inspectPublicHtml } from './web-signals.mjs';
import { detailedNegotiatedCipherCheck, detailedTlsRevocationChecks, passiveCertificateSignatureCheck, passiveTlsChecks } from './web-tls-checks.mjs';
import { fetchSameOriginAssets } from './web-assets.mjs';
import { createPinnedAssetReader } from './web-asset-reader.mjs';
import { buildWebAssetChecksFromFetch } from './web-asset-checks.mjs';
import { ALLOWED_WEB_CHECK_HANDLERS, createWebCheckBridge } from './web-check-bridge.mjs';
import { adaptWebCheckFindings, unconfirmedWebCheckChecks } from './web-check-adapter.mjs';
import { combineSignals, isAbortError, throwIfAborted } from './web-abort.mjs';
import { ConsentWatchError, createConsentWatch } from './web-consent-watch.mjs';

export const WEB_DIAGNOSTIC_PHASES = Object.freeze({
  resolving: '対象ホストの接続先を確認しています。',
  requesting: '公開 HTTPS 応答・証明書・転送を確認しています。',
  dns: 'DNS とメール認証の公開レコードを確認しています。',
  assets: '公開 HTML と許可済みの JavaScript を調べています。',
  tls: '許可済みの追加 TLS 接続を確認しています。',
  evaluating: '観測値を照合データと比較しています。',
  reporting: '診断レポートを生成しています。',
});

const INCOMPLETE_TRANSPORT = new Map([
  ['dns-unavailable', '接続先の公開 IPv4 を確認できませんでした。'],
  ['https-unavailable', '公開 HTTPS の応答を取得できませんでした。'],
  ['request-timeout', '公開 HTTPS の応答が制限時間に達しました。'],
]);

function incompleteTransportReport(target, error) {
  const evidence = error instanceof PassiveAuditError && INCOMPLETE_TRANSPORT.get(error.code);
  if (!evidence) throw error;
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
const TLS_REFERENCE_PROTOCOLS = ['SSLv2', 'SSLv3', 'TLS1', 'TLS1_1', 'TLS1_2', 'TLS1_3'];
const TLS_REFERENCE_STATES = new Set(['offered', 'not-offered', 'unverified']);
const CRL_REFERENCE_STATES = new Set(['verified-not-listed', 'verified-revoked']);
const SHA256 = /^[a-f0-9]{64}$/;

// v1 gates asset fetching on the explicit detailed mode only. Tier1 is the
// public detailed budget; Tier2 is the own-host detailed budget.
export function assetBudgetForMode(auditMode, publicOnly) {
  if (auditMode !== 'detailed') {
    return { maxScripts: 0, maxStylesheets: 0, maxAssetBytes: 0, maxTotalBytes: 0, timeoutMs: 0 };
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

export function webCheckBudgetForMode(auditMode, publicOnly) {
  if (auditMode !== 'detailed') return { handlers: [], timeoutMs: 0, deadlineMs: 0 };
  if (publicOnly) return { handlers: WEB_CHECK_PUBLIC_HANDLERS, timeoutMs: 3000, deadlineMs: 15000 };
  return { handlers: ALLOWED_WEB_CHECK_HANDLERS, timeoutMs: 8000, deadlineMs: 30000 };
}

// The bridge cannot be interrupted mid-loop, so the stage races its own
// deadline. A late bridge result is discarded; the handlers below then
// show up as unconfirmed rows instead of shrinking the report.
function withWebCheckDeadline(promise, deadlineMs) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`request timed out after ${deadlineMs} ms`)), deadlineMs);
    promise.then(
      (value) => { clearTimeout(timer); resolve(value); },
      (error) => { clearTimeout(timer); reject(error); },
    );
  });
}

// Races a stage promise against the external signal so a hanging stage (a
// reader or bridge that ignores the signal) still stops promptly. The
// underlying stage keeps running in the background and its late result is
// discarded, mirroring withWebCheckDeadline above.
function raceWithAbort(promise, signal) {
  if (!signal) return promise;
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      try { throwIfAborted(signal); } catch (error) { reject(error); }
    };
    signal.addEventListener('abort', onAbort, { once: true });
    Promise.resolve(promise).then(
      (value) => { signal.removeEventListener('abort', onAbort); resolve(value); },
      (error) => { signal.removeEventListener('abort', onAbort); reject(error); },
    );
    if (signal.aborted) onAbort();
  });
}

function tlsReferenceTime(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value)) return NaN;
  const time = Date.parse(value);
  return Number.isFinite(time) && new Date(time).toISOString() === value.replace(/(\d{2}:\d{2}:\d{2})Z$/, '$1.000Z') ? time : NaN;
}

function matchingTlsReference(reference, host, observed, now) {
  if (reference?.host !== host || observed?.authorized !== true
      || !SHA256.test(reference.leafSha256 ?? '') || reference.leafSha256 !== observed.leafSha256
      || !TLS_REFERENCE_PROTOCOLS.every((protocol) => TLS_REFERENCE_STATES.has(reference.protocols?.[protocol]))
      || !CRL_REFERENCE_STATES.has(reference.crl?.status) || !SHA256.test(reference.crl.sha256 ?? '')) return undefined;
  const measured = tlsReferenceTime(reference.observedAt);
  const verified = tlsReferenceTime(reference.crl.verifiedAt);
  const expiry = tlsReferenceTime(reference.crl.expiresAt);
  if (!(measured <= now && now - measured <= TLS_REFERENCE_MAX_AGE_MS
      && verified <= now && now - verified <= TLS_REFERENCE_MAX_AGE_MS && now < expiry)) return undefined;
  return reference;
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
function offlineCrlEvidence(result) {
  const status = result?.status === 'good' ? 'verified-not-listed'
    : result?.status === 'revoked' ? 'verified-revoked' : null;
  if (!status || !SHA256.test(result.leafSha256 ?? '') || !SHA256.test(result.crlSha256 ?? '')
    || typeof result.verifiedAt !== 'string' || typeof result.nextUpdate !== 'string') return null;
  return {
    leafSha256: result.leafSha256,
    crl: { status, sha256: result.crlSha256, verifiedAt: result.verifiedAt, expiresAt: result.nextUpdate },
  };
}

function offlineRevocationReference(results, observation, fallback) {
  const list = (results == null ? [] : Array.isArray(results) ? results : [results])
    .map(offlineCrlEvidence).filter(Boolean);
  if (!list.length) return fallback;
  const intermediates = new Set((observation?.intermediateOcsp ?? [])
    .map(({ fingerprint }) => fingerprint).filter(fingerprint => SHA256.test(fingerprint ?? '')));
  const leaf = list.find(({ leafSha256 }) => leafSha256 === observation?.leafSha256)
    ?? list[0];
  const intermediate = list.find(({ leafSha256 }) => leafSha256 !== leaf.leafSha256
    && intermediates.has(leafSha256));
  if (!leaf && !intermediate) return fallback;
  const intermediateCrl = intermediate
    ? { ...intermediate.crl, certificateSha256: intermediate.leafSha256 }
    : fallback?.intermediateCrl;
  return {
    host: observation?.host ?? fallback?.host,
    leafSha256: leaf?.leafSha256 ?? fallback?.leafSha256,
    crl: leaf?.crl ?? fallback?.crl,
    ...(intermediateCrl ? { intermediateCrl } : {}),
  };
}

async function auxiliaryDns(read, check) {
  try {
    return await read();
  } catch {
    return [{ ...check, status: 'unverified', evidence: '公開DNSの照会処理を完了できませんでした。' }];
  }
}

function expandUnavailableModeChecks(checks, selectors) {
  const ids = new Set(checks.map(({ id }) => id));
  const header = [
    ['hsts', 'HTTPS の強制（HSTS）'],
    ['csp', 'コンテンツ読み込みの制限（CSP）'],
    ['nosniff', 'MIME スニッフィングの抑止'],
    ['referrer', '参照元情報の制限'],
    ['tls-negotiated', '接続で選択された TLS バージョンと暗号スイート', true, 'tls'],
    ['cookie-flags', '公開ルートの Cookie 属性', false, 'cookies'],
  ];
  const mail = [
    ['spf', 'SPF（送信元の認証）'],
    ['dmarc', 'DMARC（なりすまし対策）'],
    ...(selectors.length ? selectors.map((selector, index) => [`dkim-${index + 1}`, `DKIM（公開鍵）— ${selector}`, index === 0])
      : [['dkim', 'DKIM（公開鍵）', false]]),
  ];
  const dns = [
    ['dns-mx', 'MX（メール配送先）', false], ['dns-caa', 'CAA（証明書発行の認可）', false],
    ['dns-dnssec', 'DNSSEC（DNS 応答の署名）', false],
  ];
  const replacements = { 'head-response': header, 'mail-dns-unavailable': mail, 'public-dns-unavailable': dns };
  return checks.flatMap(check => {
    const rows = Object.hasOwn(replacements, check.id) ? replacements[check.id] : null;
    if (!rows) return [check];
    return rows.filter(([id]) => !ids.has(id)).map(([id, title, scoreable = true, category = check.category]) => ({
      id, title, category, scoreable, status: 'unverified', evidence: check.evidence,
      recommendation: check.recommendation, observedValue: check.observedValue,
    }));
  });
}

function isolatedReplayCheck(observation) {
  return {
    id: 'offline-isolated-browser', category: 'external', title: '隔離ブラウザーでのページ実行',
    scoreable: false, status: observation ? 'observed' : 'unverified',
    source: '保存した公開応答の隔離ブラウザー再生',
    observedValue: observation ? `文書 1 件、資産 ${observation.requests.asset} 件を再生` : '隔離再生の観測を取得できませんでした。',
    evidence: '保存素材の実行結果です。実サイトのブラウザー動作、操作後の挙動、遮断された宛先の応答は未確認です。',
    criterion: 'ネットワークを隔離した再生の観測を取得できた場合に確認済みとします。',
  };
}

function referenceEvidence(references, inventory, retire, referenceConflicts) {
  if (!Array.isArray(inventory?.components)) return [];
  const components = inventory.components.flatMap(({ name, version }) => {
    const id = COMPONENT_IDS.get(name);
    return id ? [{ name: id, version }] : [];
  });
  if (!references.length || !retire?.format) return components;
  // Scan observed URL text locally; no script bodies or additional requests are involved.
  return [...components, ...detectReferenceComponents(references, retire, { referenceConflicts })];
}

async function captureReplayScript(read, url, assets) {
  const response = await read(url);
  if (response?.status !== 200 || response.truncated || !Buffer.isBuffer(response.body) || !response.body.length
      || response.body.length > MAX_REPLAY_SCRIPT_BYTES || assets.length >= MAX_REPLAY_SCRIPTS
      || !REPLAY_SCRIPT_TYPE.test(response.contentType ?? '')) return response;
  try {
    const { pathname, search } = new URL(url);
    const body = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(response.body);
    assets.push({ path: pathname + search, contentType: 'application/javascript', body });
  } catch {
    // The static inspection still receives the original bytes.
  }
  return response;
}

export function createWebAudit({ allowedHosts, dkimByHost = {}, advisories, productAdvisories, kevCatalog, lifecycle, localPsbl, feodo, carpathian, refreshCarpathian = false, inspectOwnScripts = false, validateDnssec, inspectModernTls = false,
  replayOwnPage, tlsReference, offlineRevocation, inspectCrawl = false, pinnedPageReader = createPinnedPageReader, pinnedAssetReader = createPinnedAssetReader,
  inspectWebCheck = false, webCheck, webCheckFetchJson, webCheckBaseUrl, webCheckTimeoutMs, webCheckDeadlineMs,
  transport = runPassiveAudit, mail = inspectMailDns, dns = inspectPublicDns, signal: factorySignal, consentRecord, consentIntervalMs, consentNowFn, consentSetTimeoutFn, consentClearTimeoutFn } = {}) {
  // A bad signal stops startup, not each diagnosis (same contract as the
  // Web-Check bridge validation below). combineSignals throws TypeError.
  if (factorySignal != null) combineSignals([factorySignal]);
  if (!dkimByHost || typeof dkimByHost !== 'object' || Array.isArray(dkimByHost)) {
    throw new Error('Invalid DKIM selector configuration.');
  }
  validateReputationSnapshot(feodo, 'feodo');
  validateReputationSnapshot(localPsbl, 'psbl');
  validateReputationSnapshot(carpathian, 'carpathian');
  let carpathianFeed;
  const retire = advisories === undefined ? undefined : prepareRetireCatalog(advisories);
  const eol = lifecycle === undefined ? undefined : prepareLifecycle(lifecycle);
  const kev = kevCatalog === undefined ? undefined : prepareKevCatalog(kevCatalog);
  const selectors = new Map(Object.entries(dkimByHost).map(([host, values]) => {
    validatePassiveTarget('https://' + host + '/', allowedHosts);
    return [host, validateDkimSelectors(values)];
  }));
  // A bad Web-Check config stops startup, not each diagnosis. Bridge
  // construction throws TypeError for a missing fetchJson, a non-loopback
  // baseUrl, or a bad timeout; validate that contract once here.
  if (webCheck !== undefined && typeof webCheck?.fetchChecks !== 'function') {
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
  // Offline CRL loader (saved CRLs + pinned verifier, built by the caller;
  // see portfolio.mjs). Absent means the detailed revocation rows use the
  // TLS reference only, exactly as before.
  if (offlineRevocation !== undefined && typeof offlineRevocation !== 'function') {
    throw new TypeError('Invalid offline revocation loader configuration.');
  }
  return async (target, { onProgress, targetHosts = allowedHosts, publicOnly = false, auditMode, leaseId, signal: callSignal } = {}) => {
    const started = performance.now();
    const canonical = validatePassiveTarget(target, targetHosts);
    const host = new URL(canonical).hostname;
    const ownPage = canonical === 'https://aigent-ace.com/' && allowedHosts.includes(host);
    if (auditMode === 'detailed' && !ownPage && !publicOnly) {
      throw new PassiveAuditError('host-not-allowed', '詳細診断は登録済みの aigent-ace.com に限ります。');
    }
    // Requests from existing clients keep the own-host details when no mode was sent.
    const detailed = !publicOnly && auditMode !== 'simple' && ownPage;
    const explicitMode = auditMode === 'simple' || auditMode === 'detailed';
    const publicHtml = publicOnly && explicitMode;
    // External abort (factory-wide and/or per-call signal): phase boundaries
    // below stop promptly and return the checks collected so far with
    // `aborted: true` — the report-level analogue of a partial ScanJob —
    // instead of hanging or rejecting. No signal means unchanged behavior.
    let effectiveSignal = factorySignal || callSignal
      ? combineSignals([factorySignal, callSignal]) : undefined;
    const abortedNow = () => effectiveSignal?.aborted === true;
    const abortError = (error) => abortedNow() || isAbortError(error);
    const abortedReport = (checks, httpStatus = null) => {
      const projection = projectForMode(checks, auditMode);
      return {
        target: canonical, observedAt: new Date().toISOString(), httpStatus,
        checks: projection.displayed, aborted: true,
        ...(auditMode === 'simple' ? { modeProjection: {
          total: projection.total,
          displayedCount: projection.displayed.length,
          withheldCounts: projection.withheldCounts,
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
    let consentWatch = null;
    try {
    if (consentRecord !== undefined) {
      consentWatch = createConsentWatch({
        record: consentRecord, host,
        intervalMs: consentIntervalMs, nowFn: consentNowFn,
        setTimeoutFn: consentSetTimeoutFn, clearTimeoutFn: consentClearTimeoutFn,
      });
      await consentWatch.start();
      consentWatch.assertValid();
      effectiveSignal = consentWatch.combinedSignal(factorySignal, callSignal);
    }
    const assertConsent = () => consentWatch?.assertValid();
    let markup = null;
    let signalHeaders;
    let upgradeInsecureRequests = null;
    let address;
    let tlsObservation;
    let resolved = false;
    const readDns = () => auxiliaryDns(() => raceWithAbort(dns(host, {
      validateDnssec: !publicOnly && host === 'aigent-ace.com' && allowedHosts.includes(host) ? validateDnssec : undefined,
    }), effectiveSignal),
      { id: 'public-dns-unavailable', category: 'dns', title: '公開DNS情報' });
    let result;
    try {
      result = await raceWithAbort(transport(canonical, {
        allowedHosts: targetHosts, includeHtml: !publicOnly || publicHtml, detailedHeaders: auditMode === 'detailed',
        onProgress(phase) {
          if (phase === 'requesting') resolved = true;
          if (phase !== 'evaluating') onProgress?.(phase);
        },
        observeHttpRedirect: !publicOnly,
        onHtml: (value, meta) => {
          markup = value;
          upgradeInsecureRequests = meta?.upgradeInsecureRequests ?? null;
        },
        onSignalHeaders: (value) => { signalHeaders = value; },
        onAddress: (value) => { address ??= value; },
        onTls: (value) => { tlsObservation = value; },
      }).catch(error => {
        const partial = incompleteTransportReport(canonical, error);
        markup = null;
        signalHeaders = undefined;
        upgradeInsecureRequests = null;
        address = undefined;
        tlsObservation = undefined;
        return partial;
      }), effectiveSignal);
    } catch (error) {
      // Consent loss fails closed as itself; only external aborts return
      // the partial aborted report.
      if (error instanceof ConsentWatchError) throw error;
      if (!abortError(error)) throw error;
      return abortedReport([]);
    }
    assertConsent();
    onProgress?.('dns');
    if (publicOnly && !publicHtml) {
      // No modeProjection: !publicHtml means no explicit mode was given, so
      // this is never simple mode; the filter below is scope exclusion.
      const checks = result.checks.filter(check => check.category !== 'cookies' && check.category !== 'https');
      if (resolved) checks.push(...await readDns());
      checks.push({ id: 'limited-scope', category: 'dns', title: '公開設定の簡易チェック',
        status: 'observed', scoreable: false, evidence: '公開DNSと、HTTPS HEAD応答の証明書・ヘッダーのみを確認します。' });
      assertConsent();
      return { ...result, checks, ...(abortedNow() ? { aborted: true } : {}), durationMs: Math.round(performance.now() - started) };
    }
    const inspectDns = !publicHtml || resolved;
    const dnsChecks = inspectDns ? await readDns() : [];
    assertConsent();
    if (abortedNow()) return abortedReport([
      ...result.checks.filter(check => !publicHtml || check.category !== 'https'),
      ...dnsChecks,
    ], result.httpStatus);
    const configuredSelectors = publicHtml ? [] : selectors.get(host) ?? [];
    const mailChecks = inspectDns ? await auxiliaryDns(() => raceWithAbort(mail(host, { selectors: configuredSelectors }), effectiveSignal),
      { id: 'mail-dns-unavailable', category: 'mail', title: 'メール認証の公開DNS' })
      : [];
    // Web-Check runs below the limited-scope early return, so only the
    // detailed tier reaches it. Failure becomes unconfirmed rows (never a
    // failed audit); TypeError stays loud because it means a wiring bug
    // (bad handler list or mismatched findings), not a flaky local service.
    // A short result synthesises only the missing handlers as unconfirmed
    // rows, and an unconfigured bridge synthesises all of them.
    let webCheckChecks = [];
    const collectedSoFar = (...extra) => [
      ...result.checks.filter(check => !publicHtml || check.category !== 'https'),
      ...mailChecks, ...dnsChecks, ...webCheckChecks, ...extra,
    ];
    assertConsent();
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
        try {
          const findings = await raceWithAbort(withWebCheckDeadline(
            bridge.fetchChecks(canonical, webCheckBudget.handlers), deadlineMs), effectiveSignal);
          webCheckChecks = adaptWebCheckFindings(findings, {
            handlers: webCheckBudget.handlers, mode: auditMode,
          });
          const present = new Set(webCheckChecks.map(row => row.webCheckHandler));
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
        }
      } else {
        webCheckChecks = unconfirmedWebCheckChecks(webCheckBudget.handlers,
          'Web-Check bridge is not configured', { mode: auditMode });
      }
    }
    assertConsent();
    if (abortedNow()) return abortedReport(collectedSoFar(), result.httpStatus);
    onProgress?.('assets');
    let scriptReferences = [];
    let styleReferences = [];
    let scriptHints = [];
    let scriptConflicts = [];
    const signals = inspectPublicHtml(markup, {
      target: canonical,
      headers: signalHeaders,
      separateInfrastructure: publicHtml && auditMode === 'detailed',
      onScriptReferences: (references, hints, conflicts) => {
        scriptReferences = references;
        scriptHints = hints.flatMap(({ url, name, version }) => {
          const id = COMPONENT_IDS.get(name);
          return id ? [{ url, name: id, version }] : [];
        });
        scriptConflicts = conflicts.flatMap(({ url, name }) => {
          const id = COMPONENT_IDS.get(name);
          return id ? [{ url, name: id }] : [];
        });
      },
      onStyleReferences: (references) => { styleReferences = references; },
    });
    const js = signals.find(check => check.id === 'js-inventory');
    assertConsent();
    if (abortedNow()) return abortedReport(collectedSoFar(...signals), result.httpStatus);
    let components = referenceEvidence(scriptReferences, js, retire, scriptConflicts);
    let scripts;
    const replayAllowed = detailed && typeof replayOwnPage === 'function'
      && Number.isInteger(result.httpStatus) && result.httpStatus >= 200 && result.httpStatus < 300
      && typeof markup === 'string' && markup.trim() && Buffer.byteLength(markup) <= MAX_REPLAY_HTML_BYTES;
    const replayAssets = [];
    if (inspectOwnScripts && detailed && address && retire?.format) {
      const origin = new URL(canonical).origin;
      const read = createPinnedScriptReader(host, address);
      let inspected;
      try {
        inspected = await raceWithAbort(collectScriptEvidence({
          target: canonical, allowedHosts, snapshot: retire, maxFiles: MAX_REPLAY_SCRIPTS, maxBytes: MAX_REPLAY_SCRIPT_BYTES,
          sameOriginScripts: scriptReferences.filter(ref => ref.startsWith(origin + '/')),
          externalScripts: scriptReferences.filter(ref => !ref.startsWith(origin + '/')),
          referenceHints: scriptHints,
          referenceConflicts: scriptConflicts,
          fetchScript: replayAllowed ? (url) => captureReplayScript(read, url, replayAssets) : read,
          timeoutMs: 250, budgetMs: 3000,
        }), effectiveSignal);
      } catch (error) {
        if (!abortError(error)) throw error;
      }
      assertConsent();
      if (abortedNow()) return abortedReport(collectedSoFar(...signals), result.httpStatus);
      scripts = inspected.summary;
      components = inspected.detections;
      if (js) {
        const versions = [...new Set(inspected.detections.filter(({ method }) => isContentMethod(method))
          .map(({ name, version }) => `${name} ${version}`))];
        const source = `同一オリジンの JS ${scripts.sameOrigin} 件中、本文を照合 ${scripts.inspected} 件`;
        const found = versions.length ? `本文で確認した版: ${versions.slice(0, 10).join('、')}` : '本文から版を確認できたライブラリなし';
        signals[signals.indexOf(js)] = {
          ...js,
          status: versions.length ? 'observed' : js.status,
          observedValue: [source, found, js.observedValue].filter(Boolean).join(' ／ '),
          evidence: '取得済み本文を Retire.js の版・ハッシュ規則とライセンスヘッダーの版表記に照らしました。未取得・外部・動的資産は未確認です。',
        };
      }
    }
    let assetChecks = [];
    const assetBudget = assetBudgetForMode(auditMode, publicOnly);
    if (assetBudget.maxScripts > 0 && address && markup) {
      try {
        const reader = pinnedAssetReader(host, address);
        const fetchResult = await raceWithAbort(fetchSameOriginAssets({
          pageUrl: canonical,
          assets: [
            ...scriptReferences.map(url => ({ url, kind: 'script' })),
            ...styleReferences.map(url => ({ url, kind: 'stylesheet' })),
          ],
          reader,
          timeoutMs: assetBudget.timeoutMs,
          limits: {
            maxScripts: assetBudget.maxScripts,
            maxStylesheets: assetBudget.maxStylesheets,
            maxAssetBytes: assetBudget.maxAssetBytes,
            maxTotalBytes: assetBudget.maxTotalBytes,
          },
        }), effectiveSignal);
        assetChecks = buildWebAssetChecksFromFetch(fetchResult);
      } catch {
        assetChecks = [];
      }
    }
    assertConsent();
    if (abortedNow()) return abortedReport(collectedSoFar(...signals, ...assetChecks), result.httpStatus);
    let crawlChecks = [];
    if (inspectCrawl && address && markup) {
      const budget = crawlBudgetForMode(auditMode, publicOnly);
      if (budget.maxPages > 0) {
        try {
          const reader = pinnedPageReader(host, address);
          const crawl = await raceWithAbort(crawlSite({
            origin: new URL(canonical).origin, rootHtml: markup,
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
    assertConsent();
    if (abortedNow()) return abortedReport(collectedSoFar(...signals, ...assetChecks, ...crawlChecks), result.httpStatus);
    // Saved-CRL (offline) stage: detailed tier only, like the
    // tls-revocation-leaf-crl rows it feeds below. The loader reads only
    // operator files and runs the pinned verifier (no network); any
    // failure degrades to the TLS-reference rows (or unverified rows),
    // never to a failed audit, mirroring the crawl/replay stages. An
    // abort leaves the partial report without offline evidence.
    let offlineRevocationResults;
    if (offlineRevocation !== undefined && auditMode === 'detailed' && tlsObservation) {
      try {
        offlineRevocationResults = await raceWithAbort(
          offlineRevocation({ host, now: new Date() }), effectiveSignal);
      } catch (error) {
        if (!abortError(error)) offlineRevocationResults = undefined;
      }
    }
    assertConsent();
    if (abortedNow()) return abortedReport(collectedSoFar(...signals, ...assetChecks, ...crawlChecks), result.httpStatus);
    let secondTls = null;
    if (inspectModernTls && detailed && address && tlsObservation?.authorized) {
      onProgress?.('tls');
      secondTls = await observeSecondModernTls(host, address, tlsObservation.version);
    }
    onProgress?.('evaluating');
    const productCheck = productAdvisories ? inspectProductAdvisories(signals, productAdvisories, { now: new Date() }) : null;
    const advisoryChecks = inspectAdvisoryChecks(components, retire, kev, { scripts, productCandidates: productCheck?.candidates })
      .map(check => check.status === 'review' ? { ...check, evidenceLevel: 'inferred' } : check);
    const advisoryIds = new Set(advisoryChecks.map(check => check.id));
    if (!publicHtml && refreshCarpathian && !carpathianFeed) {
      carpathianFeed ??= import('./web-carpathian-feed.mjs')
        .then(({ createCarpathianFeed }) => createCarpathianFeed({ initial: carpathian }));
    }
    const snapshot = !publicHtml && carpathianFeed ? await (await carpathianFeed)() : carpathian;
    const checks = [
      ...result.checks.filter(check => !publicHtml || check.category !== 'https'),
      ...mailChecks, ...dnsChecks, ...webCheckChecks, ...signals.filter(check => !advisoryIds.has(check.id)), ...assetChecks, ...crawlChecks,
      ...passiveTlsChecks(tlsObservation, secondTls),
      ...(auditMode === 'detailed' ? [
        ...(!publicHtml ? [detailedNegotiatedCipherCheck(tlsObservation, secondTls)] : []),
        ...(publicHtml ? [passiveCertificateSignatureCheck(tlsObservation)] : []),
        ...detailedTlsRevocationChecks(tlsObservation,
          offlineRevocationReference(offlineRevocationResults, tlsObservation, tlsReference)),
      ] : []),
      ...inspectResourceLoading(markup, {
        target: canonical, upgradeInsecureRequests, includeStaticHostNames: false, includeDynamic: !explicitMode,
      }),
      ...advisoryChecks, ...(productCheck ? [productCheck] : []), inspectLifecycle(components, eol),
      inspectFeodoSnapshot(address, feodo),
      inspectLocalPsbl(address, localPsbl),
      ...(snapshot || refreshCarpathian ? [inspectCarpathianSnapshot(address, snapshot)] : []),
    ];
    if (auditMode === 'detailed') checks.push(...inspectDetailedPublicResponse(signalHeaders));
    let offlineReplay;
    if (replayAllowed) {
      try {
        const observation = await replayOwnPage({ html: markup, assets: replayAssets }, leaseId);
        if (observation?.schemaVersion === 1 && observation.mode === 'offline-fixture-replay'
            && observation.status === 'observed') offlineReplay = observation;
      } catch {
        // Replay evidence is optional and does not change the passive assessment.
      }
    }
    if (auditMode === 'detailed' && !publicHtml) {
      checks.push(isolatedReplayCheck(offlineReplayView(offlineReplay, { counted: true }) ? offlineReplay : null));
    }
    assertConsent();
    const reference = detailed ? matchingTlsReference(tlsReference, host, tlsObservation, Date.now()) : undefined;
    const internalChecks = explicitMode ? expandUnavailableModeChecks(checks, configuredSelectors) : checks;
    const projection = projectForMode(internalChecks, auditMode);
    return {
      ...result, checks: projection.displayed,
      ...(abortedNow() ? { aborted: true } : {}),
      ...(auditMode === 'simple' ? { modeProjection: {
        total: projection.total,
        displayedCount: projection.displayed.length,
        withheldCounts: projection.withheldCounts,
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
