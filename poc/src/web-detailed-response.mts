const HEADER_DOCS = 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/';
const HEADER_SOURCE = '登録ホストの公開 HTTPS ルートの GET 応答';

/** 応答ヘッダーの名前と値（値は文字列とは限らないため unknown で受ける）。 */
export type ResponseHeaderValues = Readonly<Record<string, unknown>>;

function token(value: unknown, allowed: readonly string[]): string | null {
  const normalized = typeof value === 'string' ? value.trim().toLowerCase() : '';
  return allowed.includes(normalized) ? normalized : null;
}

function structuredPolicy(value: unknown, allowed: readonly string[]): string | null {
  if (typeof value !== 'string') return null;
  const match = /^([a-z-]+)(?:\s*;\s*report-to\s*=\s*"[a-zA-Z0-9_.-]+")?$/.exec(value.trim());
  return match ? token(match[1], allowed) : null;
}

const permissions = (value: unknown): string | null => {
  if (typeof value !== 'string' || value.length > 4096) return null;
  const policies = value.split(',').map((entry) => entry.trim());
  const declaration = /^[a-z][a-z0-9-]*\s*=\s*(?:\*|\(\s*(?:(?:self|"https?:\/\/[^"\s(),]+")(?:\s+(?:self|"https?:\/\/[^"\s(),]+"))*)?\s*\))$/;
  const origins = [...value.matchAll(/"([^"]*)"/g)].map(([, origin]) => origin).filter((origin): origin is string => origin !== undefined);
  const names = policies.map((policy) => (policy.split('=')[0] ?? '').trim());
  if (!policies.every((policy) => declaration.test(policy))
      || !origins.every((origin) => URL.parse(origin)?.origin === origin)
      || new Set(names).size !== names.length) return null;
  return `認識できる宣言 ${String(policies.length)} 件。機能名・許可先の値は記録していません。`;
};

const CACHE_DIRECTIVES = new Set(['no-cache', 'no-store', 'private', 'public', 'max-age', 's-maxage', 'must-revalidate']);
function cacheDirectives(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const values = value.match(/(?:[^,"]|"[^"\r\n]*")+/g);
  if (values === null || values.length === 0) return null;
  const count = (value.match(/"/g) ?? []).length;
  if (count % 2 !== 0) return null;
  const known = new Set<string>();
  for (const entry of values) {
    const match = /^([a-z-]+)(?:\s*=\s*(.+))?$/i.exec(entry.trim());
    if (!match) return null;
    const directiveRaw = match[1];
    if (directiveRaw === undefined) return null;
    const directive = directiveRaw.toLowerCase();
    if (!CACHE_DIRECTIVES.has(directive)) continue;
    const argument: string | undefined = match[2];
    if (directive === 'max-age' || directive === 's-maxage') {
      if (!/^\d+$/.test(argument ?? '')) return null;
    } else if (argument !== undefined) {
      if (!['private', 'no-cache'].includes(directive) || !/^"[^"\r\n]*"$/.test(argument)) return null;
    }
    known.add(directive);
  }
  return known.size ? [...known].join('、') : null;
}

function corsPolicy(value: unknown, headers: ResponseHeaderValues): string | null {
  if (typeof value !== 'string') return null;
  const origin = value.trim();
  const credentials = headers['access-control-allow-credentials'];
  const credentialText = credentials === 'true' ? '資格情報許可あり'
    : credentials === undefined ? '資格情報許可の宣言なし' : '資格情報許可の値は未確認';
  if (origin === '*' && credentials === 'true') {
    return '* と資格情報許可の宣言あり。ワイルドカードは資格情報付きの読み取りを許可しません。';
  }
  if (origin === '*' || origin === 'null') return `${origin}、${credentialText}`;
  const parsed = URL.parse(origin);
  return parsed?.origin === origin && (parsed.protocol === 'https:' || parsed.protocol === 'http:')
    ? `単一の許可オリジン（値は非表示）、${credentialText}` : null;
}

/** 1つの応答ヘッダーの観測関数。値は記録せず、要約文字列だけを返す（確認できなければ null）。 */
type PolicyObserver = (value: string, headers: ResponseHeaderValues) => string | null | undefined;

/** [id, title, field, doc, observe, scope] の組。 */
type PolicyEntry = readonly [string, string, string, string, PolicyObserver, string];

const POLICIES: PolicyEntry[] = [
  ['frame-options', 'フレーム埋め込み制御（X-Frame-Options）', 'x-frame-options', 'X-Frame-Options',
    (value) => token(value, ['deny', 'sameorigin']),
    'X-Frame-Options の設定を確認します。CSP の frame-ancestors や組み合わせによるブラウザー動作はこの所見に含めません。'],
  ['cross-origin-opener', '外部ウィンドウとの分離（COOP）', 'cross-origin-opener-policy', 'Cross-Origin-Opener-Policy',
    (value) => structuredPolicy(value, ['unsafe-none', 'same-origin', 'same-origin-allow-popups', 'noopener-allow-popups']),
    '文書とオープナーの参照関係について、この応答の宣言を確認します。ポップアップ連携の実動作は未確認です。'],
  ['cross-origin-embedder', '外部リソースの読み込み方針（COEP）', 'cross-origin-embedder-policy', 'Cross-Origin-Embedder-Policy',
    (value) => structuredPolicy(value, ['unsafe-none', 'require-corp', 'credentialless']),
    '文書によるクロスオリジン資産の読み込み制御を確認します。個々の資産の応答や適用結果はこの所見に含めません。'],
  ['cross-origin-resource', '他サイトによる応答の読み込み方針（CORP）', 'cross-origin-resource-policy', 'Cross-Origin-Resource-Policy',
    (value) => token(value, ['same-origin', 'same-site', 'cross-origin']),
    'ルート応答を他サイトの no-cors 要求で利用できるかを制御する宣言です。他のファイルの設定は未確認です。'],
  ['permissions-policy', 'カメラ等の機能利用制限（Permissions-Policy）', 'permissions-policy', 'Permissions-Policy',
    permissions,
    'ブラウザー機能の利用範囲を宣言するヘッダーを確認します。ブラウザーの対応状況や全機能の実効設定は未確認です。'],
  ['origin-agent-cluster', 'オリジン単位の処理分離要求', 'origin-agent-cluster', 'Origin-Agent-Cluster',
    (value) => token(value, ['?0', '?1']),
    '文書がオリジン単位の処理グループを要求しているかを確認します。実際のプロセス分離は未確認です。'],
  ['declared-cors', '外部サイトへの読み取り許可（CORS）', 'access-control-allow-origin', 'Access-Control-Allow-Origin',
    corsPolicy,
    '通常の公開応答で見える許可宣言です。追加の Origin を送っておらず、動的な許可方針・事前確認・認証済み応答は未確認です。'],
  ['public-response-cache', 'ルート応答のキャッシュ制御', 'cache-control', 'Cache-Control',
    cacheDirectives,
    '共有キャッシュでの再利用などに関わる指示名を確認します。具体的な期限値、利用者別応答、配信経路でのキャッシュ動作は未確認です。'],
  ['public-response-media-type', 'ルート応答のメディア型', 'content-type', 'Content-Type',
    (value) => /^([a-z0-9][a-z0-9!#$&^_.+-]{0,126}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,126})(?:\s*;[^\r\n]*)?$/i.exec(value.trim())?.[1]?.toLowerCase(),
    'ブラウザーに通知されたルート応答のメディア型です。本文に合致するか、他の資産で適切な型を返すかは未確認です。'],
  ['csp-report-only', 'コンテンツ制限の報告専用モード', 'content-security-policy-report-only', 'Content-Security-Policy-Report-Only',
    (value) => typeof value === 'string' && value.trim() ? '報告専用ヘッダーあり' : null,
    '報告専用設定の有無を確認します。報告先・設定値や違反報告の到達は未確認です。報告専用の宣言は読み込みを遮断しません。'],
  ['dns-prefetch-control', 'リンクの DNS 先読み制御', 'x-dns-prefetch-control', 'X-DNS-Prefetch-Control',
    (value) => token(value, ['on', 'off']),
    'ブラウザーによるリンク先の名前解決を制御する宣言です。ブラウザーの実際の問い合わせは未確認です。'],
];

export const DETAILED_RESPONSE_HEADERS = Object.freeze([
  ...POLICIES.map(([, , field]) => field), 'access-control-allow-credentials',
]);

/** ワイルドカード CORS の候補所見（確定所見にはしない）。 */
export interface WildcardCorsFinding {
  readonly status: 'review';
  readonly severity: 'high' | 'info';
  readonly confidence: 'candidate';
  readonly evidenceLevel: 'inferred';
  readonly candidateOnly: true;
  readonly confirmedVulnerability: false;
}

/** inspectDetailedPublicResponse の1項目。候補所見のときだけ深刻度などの欄が付く。 */
export interface DetailedResponseCheck {
  readonly id: string;
  readonly title: string;
  readonly field: string;
  readonly category: string;
  readonly source: string;
  readonly sourceUrl: string;
  readonly analysis: string;
  readonly scoreable: boolean;
  status: string;
  readonly observedValue: string;
  readonly evidence: string;
  readonly severity?: string;
  readonly confidence?: string;
  readonly evidenceLevel?: string;
  readonly candidateOnly?: boolean;
  readonly confirmedVulnerability?: boolean;
}

// ワイルドカード CORS は候補所見として記録する。Origin やプリフライトを送っていないため、
// 資格情報付きでも確定所見にはしない。深刻度だけを資格情報許可の有無で上げる。
function wildcardCorsFinding(
  value: unknown,
  headers: ResponseHeaderValues | null | undefined,
): WildcardCorsFinding | null {
  if (typeof value !== 'string' || value.trim() !== '*') return null;
  const credentials = headers?.['access-control-allow-credentials'] === 'true';
  return {
    status: 'review',
    severity: credentials ? 'high' : 'info',
    confidence: 'candidate',
    evidenceLevel: 'inferred',
    candidateOnly: true,
    confirmedVulnerability: false,
  };
}

export function inspectDetailedPublicResponse(
  headers?: ResponseHeaderValues | null,
): DetailedResponseCheck[] {
  // An absent header in an observed response is a finding about presence, not a vulnerability.
  return POLICIES.map(([id, title, field, doc, observe, scope]) => {
    const check = {
      id, title, field, category: 'headers', source: HEADER_SOURCE,
      sourceUrl: HEADER_DOCS + doc, analysis: 'static', scoreable: false,
    };
    if (!headers) {
      return { ...check, status: 'unverified', observedValue: '公開 HTTPS の成功応答を取得できず未確認です。', evidence: scope };
    }
    if (!Object.hasOwn(headers, field)) {
      return { ...check, status: 'observed', observedValue: 'この応答に宣言はありません。', evidence: scope };
    }
    const value = headers[field];
    const observation = typeof value === 'string' && value.length <= 4096 ? observe(value, headers) : null;
    if (observation === null || observation === undefined || observation === '') {
      return { ...check, status: 'unverified', observedValue: 'この応答に宣言がありますが、値を確認できませんでした。', evidence: scope };
    }
    const wildcard = id === 'declared-cors' ? wildcardCorsFinding(value, headers) : null;
    return { ...check, status: 'observed', observedValue: observation, evidence: scope, ...wildcard };
  });
}
