// Web-Check 2.4.7（ローカル起動分）へのブリッジ。本体は変更せず、
// web-check-adapter.mts 経由で web-audit の詳細診断に既定OFFで接続済み
// （PORTFOLIO_WEB_CHECK=1 のみ有効。ADR-002。sidecar は未同梱）。
//
// 前提（V01 監査）:
// - Web-Check は 127.0.0.1 にだけ束縛して使うローカル専用。対象URLは外部へ送らない。
// - 採用は A 級のローカル受動チェックだけ（ALLOWED_WEB_CHECK_HANDLERS）。
// - 集約エンドポイント GET /api は絶対に呼ばない。各チェックを個別に1件ずつ呼ぶ。
// - { skipped } / { error } / bot-check / タイムアウト / 異形ペイロードはすべて
//   「未確認」にする。成功扱い（pass）にはしない。
// - 成功ペイロード中の明示的な不在（isPresent=false、header=false、HSTS なし等）は
//   否定として保持する（未確認へ落とさない）。
// - breaches は論理名 breaches-local-filter。実際の宛先は /api/breaches で、
//   Web-Check 側が全件リストをローカルで対象ドメインに絞る設計に合わせ、
//   ブリッジ側でも対象ドメインで再フィルタしてから所見にする。
//
// 実行時 import は .mjs（既存の normalize/common.mjs / web-types.mjs）、
// 型だけは .mts 側から取る（NodeNext の解決）。テストは node26 の型除去で
// この .mts を直接読むため、生成物 .mjs は不要とする。

import { CONFIDENCE, makeFinding } from './normalize/common.mjs';
import type { Confidence, Finding, FindingSeverity } from './normalize/common.mjs';
import { isRecord } from './web-types.mjs';
import { throwIfAborted } from './web-abort.mjs';

/** ローカル Web-Check の既定宛先。環境変数には依存せず、注入で決める。 */
export const WEB_CHECK_DEFAULT_BASE_URL = 'http://127.0.0.1:3000';

/** 1チェックあたりの既定タイムアウト（ミリ秒）。 */
export const WEB_CHECK_DEFAULT_TIMEOUT_MS = 20000;

/** V01 監査で採用した A 級ローカル受動チェックの論理名（この順序で列挙する）。 */
export const ALLOWED_WEB_CHECK_HANDLERS = [
  'dns',
  'caa-records',
  'mail-config',
  'hsts',
  'headers',
  'http-security',
  'redirects',
  'mixed-content',
  'ssl',
  'robots-txt',
  'security-txt',
  'sitemap',
  'breaches-local-filter',
] as const;

/** 採用チェックの論理名。breaches-local-filter の実エンドポイントは breaches。 */
export type WebCheckHandler = (typeof ALLOWED_WEB_CHECK_HANDLERS)[number];

/** 注入する JSON 取得関数。実装はタイマーより前に signal を尊重すること（しなくてもブリッジ側で打ち切る）。 */
export type WebCheckFetchJson = (
  url: string,
  init: { readonly signal: AbortSignal },
) => Promise<unknown>;

export interface WebCheckBridgeOptions {
  readonly fetchJson: WebCheckFetchJson;
  /** 既定は http://127.0.0.1:3000。ループバック以外は受け付けない。 */
  readonly baseUrl?: string | undefined;
  /** 既定は WEB_CHECK_DEFAULT_TIMEOUT_MS。 */
  readonly timeoutMs?: number | undefined;
  /** Finding.mode へ写す診断モード名。 */
  readonly mode?: string | undefined;
}

export interface WebCheckBridge {
  readonly baseUrl: string;
  readonly timeoutMs: number;
  readonly handlers: typeof ALLOWED_WEB_CHECK_HANDLERS;
  /**
   * 1チェックだけを呼ぶ。許可外ハンドラ・空の対象は TypeError で拒否し、取得は行わない。
   * `signal` を渡すと、中断後は取得を開始せず、取得中の中断は信号の理由で
   * reject する (未確認行にはしない)。信号なしでは従来どおり。
   */
  fetchCheck(handler: string, target: string, signal?: AbortSignal | null): Promise<Finding>;
  /**
   * 指定チェックを順に1件ずつ呼ぶ。許可外が1つでもあれば開始前に拒否する。
   * `signal` 中断後は次のハンドラの取得を開始しない (R09-05/R16-02)。
   */
  fetchChecks(target: string, handlers?: readonly string[], signal?: AbortSignal | null): Promise<Finding[]>;
  /** 宛先URLを組み立てる（集約 /api にはならない）。 */
  endpointFor(handler: string, target: string): string;
}

export interface MapWebCheckPayloadOptions {
  readonly mode?: string;
}

// 論理名 -> Web-Check の実ルート名。breaches だけ名前が異なる。
const HANDLER_ENDPOINT: Readonly<Record<WebCheckHandler, string>> = Object.freeze({
  dns: 'dns',
  'caa-records': 'caa-records',
  'mail-config': 'mail-config',
  hsts: 'hsts',
  headers: 'headers',
  'http-security': 'http-security',
  redirects: 'redirects',
  'mixed-content': 'mixed-content',
  ssl: 'ssl',
  'robots-txt': 'robots-txt',
  'security-txt': 'security-txt',
  sitemap: 'sitemap',
  'breaches-local-filter': 'breaches',
});

// Finding.category の対応。dedup は dedupe_key を明示するため、分類は表示・統合の目安。
const HANDLER_CATEGORY: Readonly<Record<WebCheckHandler, string>> = Object.freeze({
  dns: 'dns',
  'caa-records': 'dns',
  'mail-config': 'mail',
  hsts: 'header:hsts',
  headers: 'header:other',
  'http-security': 'header:other',
  redirects: 'redirects',
  'mixed-content': 'mixed-content',
  ssl: 'tls',
  'robots-txt': 'web-other',
  'security-txt': 'web-other',
  sitemap: 'web-other',
  'breaches-local-filter': 'web-other',
});

const LOOPBACK_HOSTS: ReadonlySet<string> = new Set(['127.0.0.1', 'localhost', '::1']);
const BOT_CHECK_PATTERN = /bot.?check/i;
const TIMED_OUT_PATTERN = /timed?\s?-?\s*out|timeout/i;

function isAllowedHandlerString(value: string): value is WebCheckHandler {
  return ALLOWED_WEB_CHECK_HANDLERS.some((handler) => handler === value);
}

/** 値が採用チェックの論理名かどうか（実行時検証）。 */
export function isAllowedWebCheckHandler(value: unknown): value is WebCheckHandler {
  return typeof value === 'string' && isAllowedHandlerString(value);
}

function resolveHandler(value: unknown): WebCheckHandler {
  if (typeof value !== 'string' || !isAllowedHandlerString(value)) {
    throw new TypeError(`Web-Check handler not allowed: ${String(value)}`);
  }
  return value;
}

function resolveTarget(value: unknown): string {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new TypeError('Web-Check target must be a non-empty string');
  }
  return value.trim();
}

function normalizeBaseUrl(value: string | undefined): string {
  const raw = (value ?? WEB_CHECK_DEFAULT_BASE_URL).trim();
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new TypeError(`Web-Check baseUrl is not a valid URL: ${raw}`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new TypeError(`Web-Check baseUrl must use http(s): ${raw}`);
  }
  if (url.username !== '' || url.password !== '') {
    throw new TypeError('Web-Check baseUrl must not contain credentials');
  }
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!LOOPBACK_HOSTS.has(host)) {
    throw new TypeError(`Web-Check baseUrl must be loopback (127.0.0.1 / localhost / ::1): ${raw}`);
  }
  return raw.replace(/\/+$/, '');
}

function resolveTimeoutMs(value: number | undefined): number {
  const timeoutMs = value ?? WEB_CHECK_DEFAULT_TIMEOUT_MS;
  if (typeof timeoutMs !== 'number' || !Number.isInteger(timeoutMs) || timeoutMs < 1) {
    throw new TypeError('Web-Check timeoutMs must be a positive finite integer');
  }
  return timeoutMs;
}

/** 宛先URL。許可外ハンドラは TypeError。集約 /api（ハンドラなし）にはならない。 */
export function webCheckEndpointFor(
  handler: string,
  target: string,
  baseUrl?: string,
): string {
  const resolved = resolveHandler(handler);
  const resolvedTarget = resolveTarget(target);
  const base = normalizeBaseUrl(baseUrl);
  return `${base}/api/${HANDLER_ENDPOINT[resolved]}?url=${encodeURIComponent(resolvedTarget)}`;
}

// ---- 未知JSONの検証（siblings と同じく isRecord で絞る） ----

function strField(record: Record<string, unknown>, key: string): string | undefined {
  const value = record[key];
  return typeof value === 'string' && value !== '' ? value : undefined;
}

function boolField(record: Record<string, unknown>, key: string): boolean | undefined {
  const value = record[key];
  return typeof value === 'boolean' ? value : undefined;
}

function numField(record: Record<string, unknown>, key: string): number | undefined {
  const value = record[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function arrField(record: Record<string, unknown>, key: string): unknown[] | null {
  const value = record[key];
  return Array.isArray(value) ? value : null;
}

function strArrayField(record: Record<string, unknown>, key: string): string[] | null {
  const value = arrField(record, key);
  if (value === null) return null;
  return value.filter((item: unknown): item is string => typeof item === 'string');
}

interface MappedSuccess {
  readonly title: string;
  readonly severity: FindingSeverity;
  readonly evidence: string;
  readonly remediation: string;
  readonly confidence: Confidence;
}

function mapped(
  title: string,
  severity: FindingSeverity,
  evidence: string,
  remediation: string,
  confidence: Confidence = CONFIDENCE.confirmed,
): MappedSuccess {
  return { title, severity, evidence, remediation, confidence };
}

function unverifiedFinding(
  handler: WebCheckHandler,
  target: string,
  reason: string,
  mode: string,
): Finding {
  return makeFinding({
    tool: 'web-check',
    source: `web-check 2.4.7 local (${HANDLER_ENDPOINT[handler]})`,
    mode,
    category: HANDLER_CATEGORY[handler],
    title: `Web-Check ${handler} check not confirmed`,
    severity: 'info',
    target,
    evidence: `not confirmed: ${reason}`,
    confidence: CONFIDENCE.unverified,
    remediation: 'Re-run the local Web-Check check or verify manually; do not treat as pass.',
    dedupe_key: `web-check:${handler}:unverified`,
  });
}

function observedFinding(
  handler: WebCheckHandler,
  target: string,
  result: MappedSuccess,
  mode: string,
): Finding {
  return makeFinding({
    tool: 'web-check',
    source: `web-check 2.4.7 local (${HANDLER_ENDPOINT[handler]})`,
    mode,
    category: HANDLER_CATEGORY[handler],
    title: result.title,
    severity: result.severity,
    target,
    evidence: result.evidence,
    confidence: result.confidence,
    remediation: result.remediation,
    dedupe_key: `web-check:${handler}:observed`,
  });
}

// ---- 成功ペイロード -> 所見材料。形が合わなければ null（呼び出し側で未確認にする） ----

type PayloadExtractor = (
  payload: Record<string, unknown>,
  target: string,
) => MappedSuccess | null;

const extractDns: PayloadExtractor = (payload) => {
  const a = arrField(payload, 'A');
  const aaaa = arrField(payload, 'AAAA');
  const mx = arrField(payload, 'MX');
  const ns = arrField(payload, 'NS');
  const txt = arrField(payload, 'TXT');
  if (a === null || aaaa === null || mx === null || ns === null || txt === null) return null;
  const cname = arrField(payload, 'CNAME')?.length ?? 0;
  return mapped(
    'DNS records observed via Web-Check',
    'info',
    `A=${String(a.length)} AAAA=${String(aaaa.length)} MX=${String(mx.length)} NS=${String(ns.length)} TXT=${String(txt.length)} CNAME=${String(cname)}`,
    '',
  );
};

const extractCaaRecords: PayloadExtractor = (payload, target) => {
  const records = arrField(payload, 'records');
  if (records === null) return null;
  const valid = records.filter(
    (item: unknown): item is { tag: string; value: string } =>
      isRecord(item) && typeof item['tag'] === 'string' && typeof item['value'] === 'string',
  );
  if (records.length > 0 && valid.length === 0) return null;
  const domain = strField(payload, 'domain') ?? target;
  if (valid.length === 0) {
    return mapped(
      'No CAA records for domain',
      'low',
      `domain=${domain} CAA records=0`,
      'Publish a CAA record restricting certificate issuance to approved CAs.',
    );
  }
  const list = valid.map((record) => `${record.tag}=${record.value}`).join('; ');
  return mapped('CAA records present', 'info', `domain=${domain} CAA: ${list}`, '');
};

const extractMailConfig: PayloadExtractor = (payload) => {
  const mx = arrField(payload, 'mxRecords');
  const txt = arrField(payload, 'txtRecords');
  if (mx === null || txt === null) return null;
  const txtText = txt
    .map((item: unknown): string => {
      if (Array.isArray(item)) {
        return item.filter((chunk: unknown): chunk is string => typeof chunk === 'string').join('');
      }
      return typeof item === 'string' ? item : '';
    })
    .join(' ');
  const spf = /v=spf1/i.test(txtText);
  const dmarc = /v=dmarc1/i.test(txtText);
  const dkimCount = arrField(payload, 'dkim')?.length ?? 0;
  const daneCount = arrField(payload, 'dane')?.length ?? 0;
  const spfLookups = numField(payload, 'spfLookups');
  const evidence =
    `MX=${String(mx.length)} SPF=${spf ? 'present' : 'absent'} DMARC=${dmarc ? 'present' : 'absent'}`
    + ` DKIM=${String(dkimCount)} DANE=${String(daneCount)}`
    + (spfLookups === undefined ? '' : ` SPF lookups=${String(spfLookups)}`);
  return mapped(
    'Mail configuration observed via Web-Check',
    dmarc ? 'info' : 'low',
    evidence,
    dmarc ? '' : 'Publish a DMARC record for the sending domain.',
  );
};

const extractHsts: PayloadExtractor = (payload) => {
  const message = strField(payload, 'message');
  if (message === undefined) return null;
  const header = strField(payload, 'hstsHeader');
  if (payload['compatible'] === true) {
    return mapped('HSTS preload compatible', 'info', message, '');
  }
  if (header === undefined) {
    return mapped(
      'HSTS header missing',
      'medium',
      message,
      'Serve Strict-Transport-Security with a long max-age, includeSubDomains, and preload.',
    );
  }
  return mapped(
    'HSTS header incomplete',
    'low',
    `${message} observed: ${header}`,
    'Raise HSTS max-age to at least 31536000 and add includeSubDomains and preload.',
  );
};

const extractHeaders: PayloadExtractor = (payload) => {
  const names = Object.entries(payload)
    .filter(([, value]: [string, unknown]) =>
      typeof value === 'string'
      || (Array.isArray(value) && value.every((item: unknown) => typeof item === 'string')))
    .map(([name]: [string, unknown]) => name)
    .sort();
  if (names.length === 0) return null;
  return mapped(
    'Response headers observed via Web-Check',
    'info',
    `headers=${String(names.length)} (${names.join(', ')})`,
    '',
  );
};

// http-security の応答キー -> ヘッダー名（表示用）。
const HTTP_SECURITY_HEADERS: readonly (readonly [string, string])[] = Object.freeze([
  ['contentSecurityPolicy', 'Content-Security-Policy'],
  ['strictTransportPolicy', 'Strict-Transport-Security'],
  ['xContentTypeOptions', 'X-Content-Type-Options'],
  ['xFrameOptions', 'X-Frame-Options'],
  ['xXSSProtection', 'X-XSS-Protection'],
  ['referrerPolicy', 'Referrer-Policy'],
  ['permissionsPolicy', 'Permissions-Policy'],
  ['crossOriginOpenerPolicy', 'Cross-Origin-Opener-Policy'],
  ['crossOriginResourcePolicy', 'Cross-Origin-Resource-Policy'],
  ['crossOriginEmbedderPolicy', 'Cross-Origin-Embedder-Policy'],
] as const);

const extractHttpSecurity: PayloadExtractor = (payload) => {
  let presentCount = 0;
  const missing: string[] = [];
  for (const [key, label] of HTTP_SECURITY_HEADERS) {
    const value = payload[key];
    if ((typeof value === 'string' && value !== '') || value === true) {
      presentCount += 1;
    } else {
      missing.push(label);
    }
  }
  if (presentCount === 0) return null;
  if (missing.length === 0) {
    return mapped(
      'Security headers present',
      'info',
      `present headers=${String(presentCount)} missing=none`,
      '',
    );
  }
  const weighted = missing.includes('Content-Security-Policy')
    || missing.includes('Strict-Transport-Security');
  return mapped(
    'Missing security headers',
    weighted ? 'medium' : 'low',
    `missing headers: ${missing.join(', ')}`,
    'Add the missing security headers to HTTP responses.',
  );
};

const extractRedirects: PayloadExtractor = (payload) => {
  const redirects = strArrayField(payload, 'redirects');
  if (redirects === null || redirects.length === 0) return null;
  const finalUrl = redirects[redirects.length - 1] ?? '';
  return mapped(
    'Redirect chain observed via Web-Check',
    redirects.length > 6 ? 'low' : 'info',
    `requests=${String(redirects.length)} final=${finalUrl}`,
    redirects.length > 6 ? 'Shorten the redirect chain, ideally to a direct HTTPS response.' : '',
  );
};

const extractMixedContent: PayloadExtractor = (payload) => {
  const active = strArrayField(payload, 'active');
  const passive = strArrayField(payload, 'passive');
  const forms = strArrayField(payload, 'forms');
  const thirdParty = numField(payload, 'thirdPartyScripts');
  if (active === null && passive === null && forms === null && thirdParty === undefined) {
    return null;
  }
  const missingIntegrity = isRecord(payload['missingIntegrity']) ? payload['missingIntegrity'] : null;
  const missingVersioned = missingIntegrity === null
    ? 0
    : (strArrayField(missingIntegrity, 'versioned')?.length ?? 0);
  const missingUnversioned = missingIntegrity === null
    ? 0
    : (strArrayField(missingIntegrity, 'unversioned')?.length ?? 0);
  const activeCount = active?.length ?? 0;
  const passiveCount = passive?.length ?? 0;
  const formsCount = forms?.length ?? 0;
  const evidence =
    `active=${String(activeCount)} passive=${String(passiveCount)} forms=${String(formsCount)}`
    + ` third-party scripts=${String(thirdParty ?? 0)} missing SRI=${String(missingVersioned + missingUnversioned)}`;
  if (activeCount > 0 || formsCount > 0) {
    return mapped(
      'Mixed content found on HTTPS page',
      'high',
      evidence,
      'Load every script, style, frame, and form target over HTTPS.',
    );
  }
  if (passiveCount > 0) {
    return mapped(
      'Mixed content found on HTTPS page',
      'medium',
      evidence,
      'Load every subresource over HTTPS.',
    );
  }
  if (missingVersioned + missingUnversioned > 0) {
    return mapped(
      'Third-party scripts without SRI',
      'low',
      evidence,
      'Add integrity hashes to third-party scripts.',
    );
  }
  return mapped('No mixed content observed', 'info', evidence, '');
};

const extractSsl: PayloadExtractor = (payload) => {
  const isValid = boolField(payload, 'isValid');
  const subject = isRecord(payload['subject']) ? payload['subject'] : null;
  if (isValid === undefined || subject === null) return null;
  const cn = strField(subject, 'CN') ?? strField(subject, 'O') ?? '';
  const validTo = strField(payload, 'valid_to') ?? strField(payload, 'validTo') ?? '';
  if (!isValid) {
    const authError = strField(payload, 'authError') ?? 'certificate not authorized';
    return mapped(
      'TLS certificate validation failed',
      'high',
      `authError=${authError} CN=${cn}`,
      'Fix the certificate chain, name coverage, or trust store so validation succeeds.',
    );
  }
  const parts = [`CN=${cn}`, validTo === '' ? '' : `validTo=${validTo}`].filter((part) => part !== '');
  return mapped('TLS certificate verified', 'info', parts.join(' '), '');
};

const extractRobotsTxt: PayloadExtractor = (payload) => {
  const robots = arrField(payload, 'robots');
  if (robots === null) return null;
  const labels = robots
    .filter((item: unknown): item is Record<string, unknown> => isRecord(item))
    .map((item: Record<string, unknown>) => strField(item, 'lbl'))
    .filter((label: string | undefined): label is string => label !== undefined);
  if (robots.length > 0 && labels.length === 0) return null;
  return mapped(
    robots.length > 0 ? 'robots.txt rules observed' : 'robots.txt has no rules',
    'info',
    `rules=${String(robots.length)} llmsTxt=${String(payload['llmsTxt'] === true)}`,
    '',
  );
};

const extractSecurityTxt: PayloadExtractor = (payload) => {
  const isPresent = boolField(payload, 'isPresent');
  if (isPresent === undefined) return null;
  if (!isPresent) {
    return mapped(
      'security.txt not present',
      'low',
      'isPresent=false checked /.well-known/security.txt and /security.txt',
      'Publish security.txt at /.well-known/security.txt (RFC 9116).',
    );
  }
  const fields = isRecord(payload['fields']) ? Object.keys(payload['fields']).sort() : [];
  const foundIn = strField(payload, 'foundIn') ?? '';
  return mapped(
    'security.txt present',
    'info',
    `foundIn=${foundIn} fields=${fields.join(', ') || 'none'} pgpSigned=${String(payload['isPgpSigned'] === true)}`,
    '',
  );
};

const extractSitemap: PayloadExtractor = (payload) => {
  const urlset = isRecord(payload['urlset']) ? payload['urlset'] : null;
  const index = isRecord(payload['sitemapindex']) ? payload['sitemapindex'] : null;
  if (urlset === null && index === null) return null;
  const urls = urlset === null ? 0 : (arrField(urlset, 'url')?.length ?? 0);
  const children = index === null ? 0 : (arrField(index, 'sitemap')?.length ?? 0);
  return mapped(
    'Sitemap observed via Web-Check',
    'info',
    `urls=${String(urls)} childSitemaps=${String(children)}`,
    '',
  );
};

// ドメイン比較用に正規化する（大小文字を吸収し、末尾ドットと余分な空白を除く）。
function normalizeDomain(value: string): string {
  return value.trim().toLowerCase().replace(/\.$/, '');
}

const extractBreachesLocalFilter: PayloadExtractor = (payload) => {
  const domain = strField(payload, 'domain');
  const breaches = arrField(payload, 'breaches');
  if (domain === undefined || breaches === null) return null;
  const normalizedDomain = normalizeDomain(domain);
  if (normalizedDomain === '') return null;
  // ローカル再フィルタ: 対象ドメイン自身とそのサブドメインだけを残す（大文字小文字は無視する）。
  const filtered = breaches.filter(
    (item: unknown): item is Record<string, unknown> => {
      if (!isRecord(item) || typeof item['domain'] !== 'string') return false;
      const candidate = normalizeDomain(item['domain']);
      return candidate !== ''
        && (candidate === normalizedDomain || candidate.endsWith(`.${normalizedDomain}`));
    },
  );
  const names = filtered
    .map((item: Record<string, unknown>) => strField(item, 'name'))
    .filter((name: string | undefined): name is string => name !== undefined);
  const evidence =
    `domain=${domain} breaches=${String(filtered.length)} totalReturned=${String(breaches.length)}`
    + (names.length > 0 ? ` (${names.join(', ')})` : '');
  if (filtered.length > 0) {
    return mapped(
      `Known breaches for ${domain}`,
      'medium',
      evidence,
      'Review the exposed data classes and force password resets where applicable.',
      CONFIDENCE.estimated,
    );
  }
  return mapped(
    'No known breaches for domain in filtered list',
    'info',
    evidence,
    '',
    CONFIDENCE.estimated,
  );
};

const PAYLOAD_EXTRACTORS: Readonly<Record<WebCheckHandler, PayloadExtractor>> = Object.freeze({
  dns: extractDns,
  'caa-records': extractCaaRecords,
  'mail-config': extractMailConfig,
  hsts: extractHsts,
  headers: extractHeaders,
  'http-security': extractHttpSecurity,
  redirects: extractRedirects,
  'mixed-content': extractMixedContent,
  ssl: extractSsl,
  'robots-txt': extractRobotsTxt,
  'security-txt': extractSecurityTxt,
  sitemap: extractSitemap,
  'breaches-local-filter': extractBreachesLocalFilter,
});

/**
 * 未知の応答JSONを Finding へ寄せる純粋変換。
 * - { skipped } / { error } / 異形ペイロードはすべて未確認（理由を evidence に残す）。
 * - bot-check の error も未確認（成功扱いにしない）。
 * - 成功ペイロードの明示的な不在は観測済みの否定として残す。
 * 許可外ハンドラ・空の対象は TypeError。
 */
export function mapWebCheckPayload(
  handler: string,
  target: string,
  payload: unknown,
  options: MapWebCheckPayloadOptions = {},
): Finding {
  const resolved = resolveHandler(handler);
  const resolvedTarget = resolveTarget(target);
  const mode = options.mode ?? '';
  if (!isRecord(payload)) {
    const kind = Array.isArray(payload) ? 'array' : payload === null ? 'null' : typeof payload;
    return unverifiedFinding(resolved, resolvedTarget, `invalid payload: expected JSON object, got ${kind}`, mode);
  }
  if (Object.hasOwn(payload, 'skipped')) {
    const reason = strField(payload, 'skipped') ?? `${resolved} check skipped (empty reason)`;
    return unverifiedFinding(resolved, resolvedTarget, reason, mode);
  }
  if (Object.hasOwn(payload, 'error')) {
    const reason = strField(payload, 'error') ?? `${resolved} check failed (empty reason)`;
    return unverifiedFinding(resolved, resolvedTarget, reason, mode);
  }
  const extracted = PAYLOAD_EXTRACTORS[resolved](payload, resolvedTarget);
  if (extracted === null) {
    return unverifiedFinding(resolved, resolvedTarget, `invalid payload shape for ${resolved} check`, mode);
  }
  return observedFinding(resolved, resolvedTarget, extracted, mode);
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message === '' ? error.name : error.message;
  if (typeof error === 'string') return error;
  if (typeof error === 'number' || typeof error === 'boolean' || typeof error === 'bigint' || typeof error === 'symbol') {
    return String(error);
  }
  return 'unknown error';
}

/**
 * ブリッジを作る。fetchJson は必須の注入（環境変数からは読まない）。
 * baseUrl は既定 http://127.0.0.1:3000 で、ループバック以外は TypeError。
 */
export function createWebCheckBridge(options: WebCheckBridgeOptions): WebCheckBridge {
  if (!isRecord(options) || typeof options.fetchJson !== 'function') {
    throw new TypeError('Web-Check bridge requires an injected fetchJson function');
  }
  const fetchJson: WebCheckFetchJson = options.fetchJson;
  const baseUrl = normalizeBaseUrl(options.baseUrl);
  const timeoutMs = resolveTimeoutMs(options.timeoutMs);
  const mode = options.mode ?? '';

  function assertSignalArg(signal: AbortSignal | null | undefined): void {
    if (signal == null) return;
    if (typeof signal !== 'object' || typeof signal.aborted !== 'boolean'
      || typeof signal.addEventListener !== 'function'
      || typeof signal.removeEventListener !== 'function') {
      throw new TypeError('signal must be an AbortSignal');
    }
  }

  async function fetchPayload(url: string, signal?: AbortSignal | null): Promise<unknown> {
    assertSignalArg(signal);
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    // 外部中断もタイムアウトと同じく「競合の負け」として扱い、signal を
    // 無視する fetchJson が残っても呼び出し側はすぐ戻れる (R16-02)。
    let rejectExternal: ((error: unknown) => void) | null = null;
    const externalAbort = new Promise<never>((_resolve, reject) => { rejectExternal = reject; });
    externalAbort.catch(() => undefined);
    const onExternalAbort = (): void => {
      controller.abort(signal?.reason);
      rejectExternal?.(signal?.reason);
    };
    if (signal) {
      if (signal.aborted) onExternalAbort();
      else signal.addEventListener('abort', onExternalAbort, { once: true });
    }
    const timedOut = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new Error(`timed out after ${String(timeoutMs)} ms`));
      }, timeoutMs);
    });
    const request: Promise<unknown> = (async (): Promise<unknown> =>
      fetchJson(url, { signal: controller.signal }))();
    // 打ち切りで競合に負けた後も、遅れた拒否が未処理にならないようにする。
    request.catch(() => undefined);
    try {
      return await Promise.race([request, timedOut, externalAbort]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onExternalAbort);
    }
  }

  async function fetchCheck(
    handler: string,
    target: string,
    signal?: AbortSignal | null,
  ): Promise<Finding> {
    const resolved = resolveHandler(handler);
    const resolvedTarget = resolveTarget(target);
    assertSignalArg(signal);
    throwIfAborted(signal ?? null);
    const url = `${baseUrl}/api/${HANDLER_ENDPOINT[resolved]}?url=${encodeURIComponent(resolvedTarget)}`;
    let payload: unknown;
    try {
      payload = await fetchPayload(url, signal);
    } catch (error) {
      // 外部中断は未確認行にせず理由のまま伝える (呼び出し側が中断と区別する)。
      if (signal?.aborted === true) throwIfAborted(signal);
      const raw = errorMessage(error);
      const reason = TIMED_OUT_PATTERN.test(raw)
        ? `request timed out after ${String(timeoutMs)} ms`
        : `request failed: ${raw}`;
      return unverifiedFinding(resolved, resolvedTarget, reason, mode);
    }
    return mapWebCheckPayload(resolved, resolvedTarget, payload, { mode });
  }

  async function fetchChecks(
    target: string,
    handlers: readonly string[] = ALLOWED_WEB_CHECK_HANDLERS,
    signal?: AbortSignal | null,
  ): Promise<Finding[]> {
    const resolvedTarget = resolveTarget(target);
    assertSignalArg(signal);
    throwIfAborted(signal ?? null);
    // 開始前に全ハンドラを検証する。許可外が混じれば1件も取得せず拒否する。
    const resolvedHandlers = [...new Set(handlers.map((handler: string) => resolveHandler(handler)))];
    const findings: Finding[] = [];
    for (const handler of resolvedHandlers) {
      // 工程ごと・取得ごとに中断を確認し、中断後に新規取得を始めない (R09-05)。
      throwIfAborted(signal ?? null);
      findings.push(await fetchCheck(handler, resolvedTarget, signal));
    }
    return findings;
  }

  function endpointFor(handler: string, target: string): string {
    return webCheckEndpointFor(handler, target, baseUrl);
  }

  return Object.freeze({
    baseUrl,
    timeoutMs,
    handlers: ALLOWED_WEB_CHECK_HANDLERS,
    fetchCheck,
    fetchChecks,
    endpointFor,
  });
}

export { BOT_CHECK_PATTERN as WEB_CHECK_BOT_CHECK_PATTERN };




