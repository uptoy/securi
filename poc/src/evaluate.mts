// 簡易診断（simple）の評価。規則は docs/history/REPORT_DESIGN.md §3〜§4 に従う（暫定規則を含む）。
// この関数は通信をしない。入力（取得済みの値）から、等級と分野・総合の等級を決める。
// 等級は規則で決め、説明文だけを AI が書く（docs/history/REPORT_DESIGN.md §6）。
//
// 暫定規則（docs/history/REPORT_DESIGN.md に明記がないもの。README.md §7 と DESIGN.md で人が見直す）：
// - SPF：+all・?all・all の指定なしは C。複数の SPF レコードと未知の機構は D（構文エラー扱い）。redirect のみは未確認。
// - DMARC：p が不正なら D（欠落は省略時の none とする）。複数のレコードと重複タグは D。t=y・pct<100 は実効方針を1段階下げる。
// - CSP：script 系の有効ディレクティブ（elem/attr のフォールバック順で解決）に弱い指定があれば B。S の条件外。
// - Cookie：SameSite の有効値（Strict・Lax・None）が無いものは B。HttpOnly の有無は等級に影響しない（web-passive と同じ）。
//   Cookie 名のトークンが不正なものは判読不能として数え、正常なものと混在しても未確認にする（web-passive の unverified に対応。判読できる Cookie の B/C の問題があればそちらを優先）。
// - HSTS：max-age が解釈できなければ D。
//
// TypeScript 移行（AL02）：実行時動作は移行前の evaluate.mjs と同一に保つ（判定ロジック不変）。
// @types/node が無いため Buffer はモジュール局所の最小 ambient 宣言で型を付け、
// 実行時は従来どおりグローバル参照（typeof Buffer === 'undefined' の分岐を含む）にする。

export type Grade = 'S' | 'A' | 'B' | 'C' | 'D';

/** 等級欄の値すべて。Grade に、等級を付けない未確認・対象外・判定不能・参考を加えたもの（AL35）。 */
export type GradeLabel = Grade | '未確認' | '対象外' | '判定不能' | '参考';

export interface GradeResult {
  grade: GradeLabel;
  status: string;
}

export const GRADE_RANK: Readonly<Record<Grade, number>> = Object.freeze({ S: 5, A: 4, B: 3, C: 2, D: 1 });
export const UNCONFIRMED = '未確認' as const;
export const NOT_APPLICABLE = '対象外' as const;
export const WITHHELD = '判定不能' as const;
const REFERENCE = '参考' as const;
// 総合等級を付けるために、未確認が無いことを求める分野（Web 簡易診断の必須分野と同じ考え方）。
const REQUIRED_AREAS: readonly string[] = Object.freeze(['通信の暗号化', '安全なブラウザ設定']);

// 簡易診断（CLI）の評価規則。等級は規則で決め、数値の点数は使わない（docs/history/REPORT_DESIGN.md §5）。
export const EVALUATION_METHOD = Object.freeze({
  version: '簡易診断の評価規則 v2（2026-12-12）',
  rules: Object.freeze([
    '項目等級は docs/history/REPORT_DESIGN.md §3 の規則（暫定規則を含む）で決めます。',
    '分野等級は項目等級の最も低いもの、総合等級は分野等級の最も低いものに合わせます。',
    '未確認の項目は最低等級として扱わず、等級の計算から除きます。未確認がある分野と総合は A を上限とします。',
    `${REQUIRED_AREAS.join('・')}の項目に未確認があれば、総合等級は判定不能とします。`,
    '対象外の項目は等級の計算と上限に入れません。参考項目は総合に含めません。',
    '取得できなかった応答（ヘッダー、HTML、Set-Cookie）は、設定なしや安全とは判定せず未確認とします。',
  ]),
});

const ONE_YEAR = 31536000;
const SIX_MONTHS = 15768000;
const DAY_MS = 86400000;
const STRICT_REFERRER = Object.freeze(['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin']);
// web-passive REFERRER_POLICIES と同じ既知ポリシーの集合。
const KNOWN_REFERRER = Object.freeze([...STRICT_REFERRER, 'unsafe-url', 'origin', 'no-referrer-when-downgrade', 'origin-when-cross-origin']);

export interface EvaluationItem {
  readonly id: string;
  readonly area: string;
  readonly label: string;
  readonly grade: GradeLabel;
  readonly status: string;
  readonly basis: string;
  readonly scope: string;
  readonly notChecked: string;
  readonly source: string;
  readonly radar: boolean;
}

export interface ItemFields {
  id: string;
  area: string;
  label: string;
  grade: GradeLabel;
  status?: string;
  basis?: string;
  scope?: string;
  notChecked?: string;
  source?: string;
  radar?: boolean;
}

function item(fields: ItemFields): EvaluationItem {
  return Object.freeze({
    id: fields.id,
    area: fields.area,
    label: fields.label,
    grade: fields.grade,
    status: fields.status ?? '',
    basis: fields.basis ?? '',
    scope: fields.scope ?? '',
    notChecked: fields.notChecked ?? '',
    source: fields.source ?? '',
    // 対象外の項目はレーダーに出さない（未確認と区別するため）。
    radar: fields.radar ?? (fields.grade !== NOT_APPLICABLE),
  });
}

// 文字列と原始値（数値・真理値・bigint）だけを文字列化する。表示・状態文専用で、
// それ以外（null・undefined・オブジェクトなど）は空にする（生の値は状態文に出さない）。
function displayText(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  return '';
}

// ヘッダー値の文字列化。文字列・配列は headerText、原始値は displayText、それ以外は空。
function headerValueText(value: unknown): string {
  return headerText(value) ?? displayText(value);
}

// JS の falsy 判定を明示比較で表す（null・undefined・空文字・false・0・0n・NaN）。
function isPresent(value: unknown): boolean {
  return value !== null && value !== undefined && value !== '' && value !== false && value !== 0 && value !== 0n
    && !(typeof value === 'number' && Number.isNaN(value));
}

// ---- 安全なブラウザ設定 ----

export function evaluateHsts(value: unknown): GradeResult {
  if (!isPresent(value)) return { grade: 'C', status: 'Strict-Transport-Security なし' };
  // web-passive observedHsts と同じ読み方：重複・値付き includeSubDomains・解釈できない
  // ディレクティブがあれば解釈できない値として D。max-age は引用符付きも認める。
  const text = headerValueText(value);
  const directives = new Map<string, string | undefined>();
  for (const part of text.split(';')) {
    if (!part.trim()) continue;
    const match = /^([a-zA-Z0-9_-]+)(?:\s*=\s*([a-zA-Z0-9_.-]+|"[^"\x00-\x1f\x7f]*"))?$/.exec(part.trim());
    if (!match) return { grade: 'D', status: `解釈できない値: ${text}` };
    const nameRaw = match[1];
    if (nameRaw === undefined) return { grade: 'D', status: `解釈できない値: ${text}` };
    const name = nameRaw.toLowerCase();
    if (directives.has(name)) return { grade: 'D', status: `解釈できない値: ${text}` };
    directives.set(name, match[2]);
  }
  if (directives.get('includesubdomains') !== undefined) {
    return { grade: 'D', status: `解釈できない値: ${text}` };
  }
  const age = /^(?:"(\d{1,15})"|(\d{1,15}))$/.exec(directives.get('max-age') ?? '');
  if (!age) return { grade: 'D', status: `解釈できない値: ${text}` };
  const maxAge = Number(age[1] ?? age[2]);
  const includeSubDomains = directives.has('includesubdomains');
  if (maxAge >= ONE_YEAR && includeSubDomains) return { grade: 'S', status: `max-age=${String(maxAge)}、includeSubDomains あり` };
  if (maxAge >= SIX_MONTHS) return { grade: 'A', status: `max-age=${String(maxAge)}` };
  return { grade: 'B', status: `max-age=${String(maxAge)}（短い）` };
}

// CSP を解析する。ディレクティブ名 → ソースの配列。
export function parseCsp(value: unknown): Record<string, string[]> {
  const directives: Record<string, string[]> = {};
  // Node は重複ヘッダーをカンマで結合するため、カンマも区切りとして読む（web-passive と同じ）。
  // 区切りは CSP の ASCII 空白（tab・LF・FF・CR・space）だけとし、NBSP 等の Unicode 空白は区切りにしない。
  for (const part of headerValueText(value).split(/[;,]/)) {
    const tokens = part.split(/[ \t\n\f\r]+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const [name, ...sources] = tokens;
    if (name === undefined) continue;
    const key = name.toLowerCase();
    // 重複したディレクティブは先頭が有効で、2つ目以降は無視する（web-passive と同じ）。
    if (!Object.hasOwn(directives, key)) directives[key] = sources;
  }
  return directives;
}

// web-passive の cspScriptWeaknesses と同じ語彙・解決順で script 系の弱さを判定する。
// script-src-elem -> script-src -> default-src、script-src-attr -> script-src -> default-src、
// script-src -> default-src をそれぞれ解決し、どれかが弱ければ弱い。有効な nonce・ハッシュが
// 同じディレクティブにある場合は 'unsafe-inline' を弱さから除く（CSP3）。ワイルドカードは
// *、http:、data:、blob:、https?://*（* の直後が区切り）だけを数える。
const CSP_VALID_NONCE = /^'nonce-[a-z0-9+\/=_-]+'$/;
const CSP_VALID_HASH = /^'sha(?:256|384|512)-[a-z0-9+\/=_-]+'$/;
const CSP_HOST_WILDCARD = /^https?:\/\/\*(?=$|[:/?#])/;

function isWildcardToken(token: string): boolean {
  return token === '*' || token === 'http:' || token === 'data:' || token === 'blob:'
    || CSP_HOST_WILDCARD.test(token);
}

// frame-ancestors で埋め込みを許可するソース。*、http:/https: のスキーム指定、
// scheme://* のホストワイルドカードは任意オリジンからの埋め込みを許すため、
// X-Frame-Options より優先されて制限にならない（web-passive frameCheck と同じ）。
const FRAME_ANCESTORS_HOST_WILDCARD = /^(?:[a-z][a-z0-9+.-]*|\*):\/\/\*(?=$|[:/?#])/;

function frameAncestorsAllowsToken(token: string): boolean {
  const lower = token.toLowerCase();
  return lower === '*' || lower === 'http:' || lower === 'https:'
    || FRAME_ANCESTORS_HOST_WILDCARD.test(lower);
}

function hasValidNonceOrHash(tokens: string[]): boolean {
  return tokens.some((token) => CSP_VALID_NONCE.test(token) || CSP_VALID_HASH.test(token));
}

export interface ScriptResolution {
  unsafeInline: boolean;
  unsafeEval: boolean;
  wildcard: boolean;
}

// web-passive cspScriptWeaknesses の解決を写す（重複は先頭、値そのものは返さない）。
function scriptResolutions(value: unknown): ScriptResolution[] {
  const blank: ScriptResolution = { unsafeInline: false, unsafeEval: false, wildcard: false };
  if (typeof value !== 'string') return [blank, blank, blank];
  const directives = new Map<string, Set<string>>();
  for (const policy of value.split(/[;,]/)) {
    const match = /^[ \t\n\f\r]*([a-z][a-z0-9-]*)(?:[ \t\n\f\r]+([\s\S]*))?$/i.exec(policy);
    if (!match) continue;
    const nameRaw = match[1];
    if (nameRaw === undefined) continue;
    const name = nameRaw.toLowerCase();
    if (directives.has(name)) continue;
    directives.set(name, new Set(
      (match[2] ?? '').split(/[ \t\n\f\r]+/).filter(Boolean).map((token) => token.toLowerCase())));
  }
  const resolve = (...chain: string[]) => {
    for (const name of chain) {
      const tokens = directives.get(name);
      if (tokens === undefined) continue;
      return {
        unsafeInline: tokens.has("'unsafe-inline'") && !hasValidNonceOrHash([...tokens]),
        unsafeEval: tokens.has("'unsafe-eval'"),
        wildcard: [...tokens].some(isWildcardToken),
      };
    }
    return blank;
  };
  return [
    resolve('script-src-elem', 'script-src', 'default-src'),
    resolve('script-src-attr', 'script-src', 'default-src'),
    resolve('script-src', 'default-src'),
  ];
}

// ヘッダー値の正規化。配列はカンマ結合で読む（重複ヘッダーの HTTP 結合と同じ）。
// 文字列でも配列でもない値は取得なしとして扱い、例外にしない。
function headerText(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) {
    // String() が投げる要素（null プロトタイプ・throw する toString）は空として読み、例外にしない。
    return value.map((item) => {
      if (typeof item === 'string') return item;
      if (item == null) return '';
      try { return String(item); } catch { return ''; }
    }).join(',');
  }
  return undefined;
}

// 資源の読み込み等を制限するディレクティブ（web-passive CSP_RESOURCE_DIRECTIVES と同集合）。
// upgrade-insecure-requests・sandbox は単独では資源を制限しないため含めない（AL41）。
// これが無ければ制限の指定はない。
const CSP_RESOURCE_DIRECTIVES = new Set([
  'base-uri', 'child-src', 'connect-src', 'default-src', 'font-src', 'form-action', 'frame-ancestors', 'frame-src',
  'img-src', 'manifest-src', 'media-src', 'object-src', 'require-trusted-types-for', 'script-src',
  'script-src-attr', 'script-src-elem', 'style-src', 'style-src-attr', 'style-src-elem', 'trusted-types',
  'worker-src',
]);

export interface CspResult {
  grade: GradeLabel;
  status: string;
  unsafeScript: string[];
  wildcards: string[];
  hasFrameAncestors: boolean;
  frameAncestorsAllows: boolean;
}

export function evaluateCsp(value: unknown): CspResult {
  const text = headerText(value);
  if (text === undefined || text.trim() === '') return { grade: 'C', status: 'Content-Security-Policy なし', unsafeScript: [], wildcards: [], hasFrameAncestors: false, frameAncestorsAllows: false };
  const directives = parseCsp(text);
  const allSources = Object.entries(directives).flatMap(([name, sources]) =>
    sources.map((source) => ({ name, source })),
  );
  // S/A の区分は従来どおり全ディレクティブを見る（ただし nonce 抑制と語彙は web-passive に合わせる）。
  const unsafe = allSources.filter(({ name, source }) => {
    const lower = source.toLowerCase();
    if (lower === "'unsafe-eval'") return true;
    if (lower !== "'unsafe-inline'") return false;
    return !hasValidNonceOrHash((directives[name] ?? []).map((token) => token.toLowerCase()));
  });
  const wildcards = allSources.filter(({ source }) => isWildcardToken(source.toLowerCase()));
  const resolutions = scriptResolutions(text);
  const scriptWeak = resolutions.some((r) => r.unsafeInline || r.unsafeEval || r.wildcard);
  const unsafeScript = [...new Set(resolutions.flatMap((r) => [
    ...(r.unsafeInline ? ["'unsafe-inline'"] : []),
    ...(r.unsafeEval ? ["'unsafe-eval'"] : []),
  ]))];
  const notes = [
    unsafe.length ? `unsafe 指定: ${unsafe.map(({ name, source }) => `${name} ${source}`).join(', ')}` : '',
    wildcards.length ? `ワイルドカード: ${String(wildcards.length)} 件` : '',
  ].filter(Boolean);
  // frame-ancestors はソースがあり許可ソース（*・http:/https:・scheme://*）を含まない
  // 場合だけ埋め込みを制限する（* 'self' のような併記も制限なし。R5-20、AK317 で
  // スキーム指定とホストワイルドカードも許可として数える。web-passive frameCheck と同じ）。
  const frameAncestorsSources = directives['frame-ancestors'] ?? [];
  const frameAncestorsAllows = frameAncestorsSources.some(frameAncestorsAllowsToken);
  const hasFrameAncestors = 'frame-ancestors' in directives
    && frameAncestorsSources.length > 0
    && !frameAncestorsAllows;
  // 資源を制限する既知のディレクティブが無ければ、弱い指定が無くても S/A にしない
  // （未知ディレクティブのみ・report-uri のみ・upgrade-insecure-requests/sandbox のみは C。web-passive の csp と同じ）。
  const namedResourceDirective = Object.keys(directives).some((name) => CSP_RESOURCE_DIRECTIVES.has(name));
  const effectiveResourceDirective = Object.entries(directives).some(
    ([name, sources]) => CSP_RESOURCE_DIRECTIVES.has(name) && sources.length > 0,
  );
  if (!effectiveResourceDirective) {
    return {
      grade: 'C',
      // R12-01: 制限ディレクティブ名だけ（ソースなし）では資源を制限しないため S/A にしない。
      status: namedResourceDirective ? '制限ディレクティブにソース指定なし' : '資源を制限するディレクティブなし',
      unsafeScript,
      wildcards: wildcards.map(({ source }) => source),
      hasFrameAncestors,
      frameAncestorsAllows,
    };
  }
  let grade: Grade;
  if (scriptWeak) grade = 'B';
  else if (unsafe.length === 0 && wildcards.length === 0) grade = 'S';
  else grade = 'A';
  return {
    grade,
    status: notes.length ? notes.join('。') : '指定の過剰な許可なし',
    unsafeScript,
    wildcards: wildcards.map(({ source }) => source),
    hasFrameAncestors,
    frameAncestorsAllows,
  };
}

export interface FrameCspLike {
  hasFrameAncestors?: boolean;
  frameAncestorsAllows?: boolean;
}

export function evaluateFrame({ xfo, csp }: { xfo?: unknown; csp?: FrameCspLike | null }): GradeResult {
  if (csp?.hasFrameAncestors === true) return { grade: 'S', status: 'CSP の frame-ancestors あり' };
  // CSP3 では frame-ancestors が X-Frame-Options に優先する。許可ソース
  // （*・http:/https:・scheme://*）を含む場合は XFO が DENY/SAMEORIGIN でも
  // 埋め込みを制限できず C とする（web-passive frame と同じ）。
  if (csp?.frameAncestorsAllows === true) return { grade: 'C', status: 'CSP の frame-ancestors が埋め込みを許可（X-Frame-Options では制限できません）' };
  const xfoText = headerText(xfo);
  if (xfoText === undefined || xfoText === '') return { grade: 'C', status: 'X-Frame-Options なし。frame-ancestors なし' };
  const v = xfoText.trim().toUpperCase();
  if (v === 'DENY' || v === 'SAMEORIGIN') return { grade: 'A', status: `X-Frame-Options: ${v}` };
  // 生の XFO 値は状態文に埋め込まない（正規形の DENY / SAMEORIGIN だけを出す）。
  return { grade: 'B', status: 'X-Frame-Options: 規則外の値（暫定で B）' };
}

export function evaluateNosniff(value: unknown): GradeResult {
  const text = headerText(value);
  if (text === undefined || text === '') return { grade: 'C', status: 'X-Content-Type-Options なし' };
  if (text.trim().toLowerCase() === 'nosniff') return { grade: 'S', status: 'nosniff' };
  return { grade: 'C', status: `X-Content-Type-Options: ${text}（規則外。暫定で C）` };
}

export function evaluateReferrer(value: unknown): GradeResult {
  if (!isPresent(value)) return { grade: 'C', status: 'Referrer-Policy なし' };
  // web-passive observedReferrerPolicy と同じ：引用符・制御文字を含む値には既知ポリシーがない。
  // カンマ区切りのうち最後の既知ポリシーを読む（未知のトークンは読み飛ばす）。
  const text = headerValueText(value);
  const policy = /["\x00-\x08\x0a-\x1f\x7f]/.test(text)
    ? undefined
    : text.split(',').map((s) => s.trim()).reverse().find((token) => KNOWN_REFERRER.includes(token));
  if (policy === undefined) return { grade: 'C', status: 'Referrer-Policy: 既知のポリシーを確認できませんでした' };
  if (STRICT_REFERRER.includes(policy)) return { grade: 'S', status: `Referrer-Policy: ${policy}` };
  if (policy === 'unsafe-url') return { grade: 'B', status: 'Referrer-Policy: unsafe-url（全 URL を送信する）' };
  return { grade: 'A', status: `Referrer-Policy: ${policy}（strict-origin-when-cross-origin より緩い）` };
}

// ---- Cookie ----

// web-passive parseCookieFlags と同じ SameSite の有効値の集合。
const VALID_SAMESITE = new Set(['strict', 'lax', 'none']);

// web-passive parseCookieFlags と同じ Cookie 名のトークン。前後の空白は space/tab のみを許し、
// 空名・空白や制御文字を含む名・区切り文字を含む名はこの形にならない（判読不能）。
const COOKIE_NAME_TOKEN = /^[ \t]*([!#$%&'*+.\w`|~-]+)[ \t]*=/;

export function evaluateCookies(setCookies: unknown): GradeResult {
  // 値が無い（取得していない）ことは「Set-Cookie なし」と区別する。空の配列だけを対象外にする。
  if (setCookies == null || !Array.isArray(setCookies)) return { grade: UNCONFIRMED, status: 'Set-Cookie を確認できず（応答を取得していない）' };
  if (setCookies.length === 0) return { grade: NOT_APPLICABLE, status: 'Set-Cookie なし' };
  const problems: string[] = [];
  // 対応付け（AK107 の行列と同じ考え方）：passive の unverified は未確認、review は B/C、observed は S。
  // passive summarizeCookieAttributes では review が unverified より優先されるため、判読できる Cookie の
  // B/C の問題があればそちらを等級にし、無ければ判読不能の有無で未確認にする。正常な Cookie と
  // 判読不能な Cookie の混在は未確認になる。判読不能な Cookie の属性は数えず、生の名前・値は状態文に出さない。
  let unreadable = 0;
  let grade: Grade = 'S';
  for (const cookie of setCookies) {
    if (typeof cookie !== 'string') {
      unreadable += 1;
      continue;
    }
    const nameMatch = COOKIE_NAME_TOKEN.exec(cookie);
    if (!nameMatch) {
      unreadable += 1;
      continue;
    }
    const text: string = cookie;
    const name = nameMatch[1];
    if (name === undefined) {
      unreadable += 1;
      continue;
    }
    // 属性は web-passive parseCookieFlags と同じ読み方（区切り・前後空白・最後の SameSite が有効）。
    // HttpOnly の有無は要確認の条件に含まれないため、等級には影響しない。
    const [, ...attributes] = text.split(';');
    let secure = false;
    let sameSite: string | null = null;
    let domainDeclared = false;
    let pathIsSlash = false;
    for (const attribute of attributes) {
      const separator = attribute.indexOf('=');
      const attributeName = (separator === -1 ? attribute : attribute.slice(0, separator)).trim().toLowerCase();
      if (attributeName === 'secure') secure = true;
      if (attributeName === 'samesite') {
        const attributeValue = separator === -1 ? '' : attribute.slice(separator + 1).trim().toLowerCase();
        sameSite = VALID_SAMESITE.has(attributeValue) ? attributeValue : null;
      }
      if (separator !== -1 && attribute.slice(separator + 1).trim()) {
        if (attributeName === 'domain') domainDeclared = true;
        if (attributeName === 'path' && attribute.slice(separator + 1).trim() === '/') pathIsSlash = true;
      }
    }
    const malformedHostPrefix = /^__host-/i.test(name) && !(secure && pathIsSlash && !domainDeclared);
    const malformedSecurePrefix = /^__secure-/i.test(name) && !secure;
    // Secure の有無は輸送形式によらず数える（AK253）。http でも Secure が無ければ passive の
    // review に対応して C とし、S は passive が observed のときだけにする（Secure・有効な SameSite・
    // プレフィックス条件をすべて満たす場合だけがここを通らない）。
    if (!secure) {
      problems.push(`${name}: Secure なし`);
      grade = 'C';
    } else if (sameSite === null) {
      problems.push(`${name}: SameSite なし`);
      if (grade !== 'C') grade = 'B';
    } else if (malformedHostPrefix || malformedSecurePrefix) {
      problems.push(`${name}: プレフィックスの必須条件を満たさない`);
      if (grade !== 'C') grade = 'B';
    }
  }
  if (problems.length) {
    if (unreadable) problems.push(`判読できない Cookie ${String(unreadable)} 件`);
    return { grade, status: problems.join('。') };
  }
  if (unreadable) {
    return { grade: UNCONFIRMED, status: `Cookie 名を判読できないものがあり、判定できない（判読不能 ${String(unreadable)} 件）` };
  }
  return { grade, status: 'Secure・SameSite あり' };
}

export interface DmarcResult {
  grade: GradeLabel;
  status: string;
  policy: string | null;
}

// ---- メール認証 ----
// Web 詳細（web-mail）との同一基準化（T-012）：evaluate は depcruise の leaf
// （src/evaluate.mjs は src/bin を import できない）ため、web-mail の判定を
// import せずこのモジュール内に再実装して同じ基準で等級を付ける。
// - SPF: 機構の引数の妥当性・DNS 照会数 10 超・redirect/exp の重複・all の複数を
//   web-mail analyzeSpf/reportSpf と同じ条件で数える。構文不正と照会数超過は D、
//   all の複数は B 上限（web-mail の review に対応）。区切りは半角空白だけ。
// - DKIM: RSA 鍵を DER から解析してビット数を見る（web-mail inspectDkimKey と同じ）。
//   1024 ビット未満は D、1024〜2047 ビットと鍵長を確認できない鍵は B（S にしない）。
// - DMARC: p の欠落は省略時の none として扱う（web-mail interpretDmarc と同じ）。
//   継承（親ドメインへの遡上・sp の適用・np・psd の意味論）は CLI では未対応のまま
//   （正確な名前の記録だけを見る。この関数は通信をせず入力も単一名の記録のため、
//   上位探索はここでは再現できない。残存乖離として REPORT 等で示す）。

// DNS レコード一覧の境界。null・undefined は空として読む。undefined は各評価関数が
// 未確認（未照会）として先に返すため、通常はここに届かない。配列でない値は移行前の
// TypeError（`(records ?? []).filter/map is not a function`）をそのまま再現する
// （ts-skiplist-equivalence の string-not-array-throws が固定する契約）。
function recordsArray(records: unknown, method: 'filter' | 'map'): unknown[] {
  if (records === null || records === undefined) return [];
  if (Array.isArray(records)) return records;
  throw new TypeError(`(records ?? []).${method} is not a function`);
}

// records が null は「DNS の一時的な失敗で確認できなかった」、undefined は未照会で、いずれも未確認。
// [] は「レコードなし」（C）。未照会をレコードなしに潰さない。
export function evaluateDmarc(records: unknown): DmarcResult {
  if (records === null) return { grade: UNCONFIRMED, status: '確認できず（DNS の一時的な失敗）', policy: null };
  if (records === undefined) return { grade: UNCONFIRMED, status: '確認できず（DNS を照会していない）', policy: null };
  // バージョンは完全一致で読む（v=DMARC10 を DMARC1 と取り違えない。R5-12）。
  // 値は大文字小文字を区別し、= の周りの空白は許す（web-mail の DMARC フィルタと同じ）。
  const matches = recordsArray(records, 'filter').filter((r): r is string => typeof r === 'string' && /^\s*[Vv]\s*=\s*DMARC1\s*(?:;|$)/.test(r));
  if (matches.length === 0) return { grade: 'C', status: 'DMARC レコードなし', policy: null };
  if (matches.length > 1) return { grade: 'D', status: 'DMARC レコードが複数あり', policy: null };
  // タグの重複と "=" の無い断片は構文エラー（web-mail の dmarcTags と同じ。末尾の値で黙って上書きしない）。
  const tags = new Map<string, string>();
  let malformed = false;
  const dmarcRecord = matches[0];
  if (dmarcRecord === undefined) return { grade: 'C', status: 'DMARC レコードなし', policy: null };
  for (const part of dmarcRecord.split(';').map((t) => t.trim()).filter(Boolean)) {
    const match = /^([A-Za-z]+)\s*=\s*(.*)$/s.exec(part);
    if (!match) {
      malformed = true;
      continue;
    }
    const nameRaw = match[1];
    const valueRaw = match[2];
    if (nameRaw === undefined || valueRaw === undefined) {
      malformed = true;
      continue;
    }
    const name = nameRaw.toLowerCase();
    if (tags.has(name)) malformed = true;
    tags.set(name, valueRaw.trim().toLowerCase());
  }
  if (malformed) return { grade: 'D', status: 'DMARC レコードの構文が不正（タグの重複または区切り）', policy: null };
  const policies = ['none', 'quarantine', 'reject'];
  const pPresent = tags.has('p');
  const p = tags.get('p') ?? '';
  if (pPresent && !policies.includes(p)) {
    return { grade: 'D', status: `p の値が不正: "${p}"`, policy: p || null };
  }
  // sp・np・psd・adkim・aspf の値も見る（web-mail interpretDmarc の syntaxError と同じ）。
  const sp = tags.get('sp');
  const np = tags.get('np');
  const psd = tags.get('psd');
  if ((sp !== undefined && !policies.includes(sp))
    || (np !== undefined && !policies.includes(np))
    || (psd !== undefined && !['y', 'n', 'u'].includes(psd))
    || !['r', 's'].includes(tags.get('adkim') ?? 'r')
    || !['r', 's'].includes(tags.get('aspf') ?? 'r')) {
    return { grade: 'D', status: 'DMARC レコードの構文が不正（sp・np・psd・adkim・aspf の値）', policy: null };
  }
  const testMode = tags.get('t') ?? 'n';
  const pctText = tags.get('pct');
  const pct = pctText === undefined ? 100 : /^\d{1,3}$/.test(pctText) ? Number(pctText) : Number.NaN;
  if (!['y', 'n'].includes(testMode) || !(pct >= 0 && pct <= 100)) {
    return { grade: 'D', status: 'DMARC レコードの構文が不正（t または pct の値）', policy: null };
  }
  // 試験モード（t=y）・部分適用（pct<100）は実効方針を1段階下げる（web-mail interpretDmarc と同じ）。
  // p の欠落は省略時の none として扱う（web-mail interpretDmarc と同じ）。
  const declared = pPresent ? p : 'none';
  const index = policies.indexOf(declared);
  const effective = policies[testMode === 'y' || pct < 100 ? Math.max(0, index - 1) : index];
  if (effective === undefined) return { grade: 'D', status: 'DMARC レコードの構文が不正（p の値）', policy: null };
  const dmarcGrades: Record<string, Grade> = { reject: 'S', quarantine: 'A', none: 'B' };
  const grade: Grade = dmarcGrades[effective] ?? 'D';
  const note = testMode === 'y' ? '（試験モードのため実効方針は一段階下）'
    : pct < 100 ? `（pct=${String(pct)} のため実効方針は一段階下）` : '';
  return { grade, status: `p=${declared}${pPresent ? '' : '（p の省略時の扱い）'}${note}`, policy: effective };
}

const SPF_MECHANISMS = new Set(['all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists']);
const SPF_LOOKUPS = new Set(['include', 'a', 'mx', 'ptr', 'exists']);
const SPF_LOOKUP_LIMIT = 10;

// web-mail validSpfMechanismArgument と同じ引数検証を、import せず再実装する
// （evaluate は leaf で node:net も web-mail も読めないため、IP 検証も自前で持つ）。
function isIpv4Address(value: string): boolean {
  const parts = value.split('.');
  return parts.length === 4 && parts.every((part) => /^(0|[1-9][0-9]*)$/.test(part) && Number(part) <= 255);
}

function isIpv6Address(value: string): boolean {
  if (!value || !/^[0-9a-fA-F:.]+$/.test(value)) return false;
  // 末尾の埋め込み IPv4 は 2 グループとして数えるため、先に取り出して置き換える。
  let text = value;
  let extra = 0;
  if (value.includes('.')) {
    const separator = value.lastIndexOf(':');
    if (separator < 0 || !isIpv4Address(value.slice(separator + 1))) return false;
    text = `${value.slice(0, separator)}:0`;
    extra = 1;
  }
  const halves = text.split('::');
  if (halves.length > 2) return false;
  if (!halves.every((half) => half === '' || half.split(':').every((group) => /^[0-9a-fA-F]{1,4}$/.test(group)))) return false;
  const groupCount = halves.reduce((sum, half) => sum + (half === '' ? 0 : half.split(':').length), 0) + extra;
  return halves.length === 2 ? groupCount < 8 : groupCount === 8;
}

function validSpfNetwork(name: string, rest: string): boolean {
  const match = /^:([^/]+)(?:\/(0|[1-9][0-9]{0,2}))?$/.exec(rest);
  const version = Number(name.at(-1));
  const address = match?.[1];
  const prefix = match?.[2];
  return address !== undefined && !address.includes('%')
    && (version === 4 ? isIpv4Address(address) : isIpv6Address(address))
    && (prefix === undefined || Number(prefix) <= (version === 4 ? 32 : 128));
}

function validSpfDomainSpec(spec: string): boolean {
  const macro = /%\{[slodipvh][0-9]*r?[.\-+,/_=]*\}/gi;
  const expanded = spec.replace(macro, 'spf-macro');
  const labels = expanded.replace(/\.$/, '').split('.');
  const dynamicEnd = /%\{[slodipvh][0-9]*r?[.\-+,/_=]*\}$/i.test(spec);
  const lastLabel = labels.at(-1);
  return (dynamicEnd || (labels.length > 1 && lastLabel !== undefined && /[a-z]/i.test(lastLabel)))
    && labels.every((label) => /^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/i.test(label));
}

function validSpfMechanismArgument(name: string, rest: string): boolean {
  if (name === 'ip4' || name === 'ip6') return validSpfNetwork(name, rest);
  if (name === 'all') return rest === '';
  if (name === 'ptr' && rest === '') return true;
  if (name === 'include' || name === 'exists' || name === 'ptr') {
    return rest.startsWith(':') && validSpfDomainSpec(rest.slice(1));
  }
  const match = /^(?::((?:%\{[^{}]+\}|[^/%])+))?(?:\/(0|[1-9]\d?))?(?:\/\/(0|[1-9]\d{0,2}))?$/.exec(rest);
  if (!match) return false;
  const [, domain, ipv4, ipv6] = match;
  return (domain === undefined || validSpfDomainSpec(domain))
    && (ipv4 === undefined || Number(ipv4) <= 32) && (ipv6 === undefined || Number(ipv6) <= 128);
}

export function evaluateSpf(records: unknown, { dmarcPolicy, dmarcUnconfirmed = false }: { dmarcPolicy: string | null; dmarcUnconfirmed?: boolean }): GradeResult {
  if (records === null) return { grade: UNCONFIRMED, status: '確認できず（DNS の一時的な失敗）' };
  if (records === undefined) return { grade: UNCONFIRMED, status: '確認できず（DNS を照会していない）' };
  // バージョンは完全一致で読む（v=spf10 を SPF と取り違えない。R5-13）。
  // 先頭の空白も認めず、版の直後は空白か末尾だけ（web-mail の SPF フィルタと同じ）。
  const matches = recordsArray(records, 'filter').filter((r): r is string => typeof r === 'string' && /^v=spf1(?: |$)/i.test(r));
  if (matches.length === 0) return { grade: 'C', status: 'SPF レコードなし' };
  if (matches.length > 1) return { grade: 'D', status: 'SPF レコードが複数あり（構文エラー扱い）' };
  const spfRecord = matches[0];
  if (spfRecord === undefined) return { grade: 'C', status: 'SPF レコードなし' };
  const text = spfRecord.trim();
  // web-mail analyzeSpf と同じ数え方：未知の機構・引数の不正な機構は構文エラー、
  // all より前の照会機構だけを照会数に数え、redirect は all が無いとき 1 件加える。
  // 機構の区切りは半角空白だけとする（タブで区切られた項は1つの項として読む）。
  const allQualifiers: string[] = [];
  let lookups = 0;
  let redirects = 0;
  let exps = 0;
  for (const term of text.split(/ +/).slice(1).filter(Boolean)) {
    const modifier = /^([A-Za-z][A-Za-z0-9_.-]*)=/.exec(term);
    if (modifier) {
      const modifierName = modifier[1];
      if (modifierName === undefined) {
        return { grade: 'D', status: `${text}（未知の機構があるため構文エラー扱い）` };
      }
      const name = modifierName.toLowerCase();
      if (!/^[!-~]*$/.test(term) || ((name === 'redirect' || name === 'exp') && term.length === modifier[0].length)) {
        return { grade: 'D', status: `${text}（値の無い ${name} 修飾子があるため構文エラー扱い）` };
      }
      if (name === 'redirect') redirects += 1;
      else if (name === 'exp') exps += 1;
      continue;
    }
    const mechanism = /^([+\-~?]?)([A-Za-z][A-Za-z0-9]*)(.*)$/.exec(term);
    const name = mechanism?.[2]?.toLowerCase() ?? '';
    const rest = mechanism?.[3] ?? '';
    if (!SPF_MECHANISMS.has(name) || !validSpfMechanismArgument(name, rest) || !/^[!-~]+$/.test(term)) {
      return { grade: 'D', status: `${text}（未知の機構または不正な引数があるため構文エラー扱い）` };
    }
    if (name === 'all') {
      const qualifierRaw = mechanism?.[1];
      allQualifiers.push(qualifierRaw === undefined || qualifierRaw === '' ? '+' : qualifierRaw);
    } else if (allQualifiers.length === 0 && SPF_LOOKUPS.has(name)) {
      lookups += 1;
    }
  }
  if (redirects > 1 || exps > 1) {
    return { grade: 'D', status: `${text}（redirect または exp の重複があるため構文エラー扱い）` };
  }
  if (allQualifiers.length === 0 && redirects > 0) lookups += 1;
  if (lookups > SPF_LOOKUP_LIMIT) {
    return { grade: 'D', status: `${text}（DNS 照会の上限 ${String(SPF_LOOKUP_LIMIT)} 件を超えるため構文エラー扱い）` };
  }
  // all が複数ある場合は先頭で評価するが等級は B を上限とする（web-mail の review に対応）。
  const multipleAllNote = allQualifiers.length > 1 ? '（all が複数あるため上限 B）' : '';
  const capB = (grade: Grade): Grade => (multipleAllNote !== '' && (grade === 'S' || grade === 'A') ? 'B' : grade);
  const qualifier = allQualifiers[0] ?? '';
  if (qualifier === '-') return { grade: capB('S'), status: multipleAllNote ? `${text}${multipleAllNote}` : text };
  if (qualifier === '~') {
    // DMARC を確認できなかった場合、~all の等級（A か B）は決められない。
    if (dmarcUnconfirmed) return { grade: UNCONFIRMED, status: `${text}（DMARC を確認できず、判定できない）` };
    const enforced = dmarcPolicy === 'quarantine' || dmarcPolicy === 'reject';
    const grade = capB(enforced ? 'A' : 'B');
    return { grade, status: `${text}（DMARC: ${dmarcPolicy ?? 'なし'}）${multipleAllNote}` };
  }
  // redirect のみ（all なし）は、redirect 先を見ていないため判定しない（web-mail の未確認と同じ）。
  if (allQualifiers.length === 0 && redirects > 0) {
    return { grade: UNCONFIRMED, status: `${text}（redirect 先を確認していないため判定できない）` };
  }
  return { grade: 'C', status: `${text}（許可の範囲を絞っていない。暫定で C）${multipleAllNote}` };
}

interface BufferBytes {
  length: number;
  [index: number]: number;
  toString(encoding?: string): string;
}

declare const Buffer: {
  from(data: string, encoding: string): BufferBytes;
};

// DER の長さ形式（短形式と長形式だけ。無制限形式は受けない）を読み、内容の範囲を返す。
function derContent(bytes: BufferBytes, offset: number): { start: number; end: number } | null {
  if (offset >= bytes.length) return null;
  const first = bytes[offset] ?? 0;
  if (first < 0x80) {
    const end = offset + 1 + first;
    return end <= bytes.length ? { start: offset + 1, end } : null;
  }
  const count = first & 0x7f;
  if (count === 0 || count > 4 || offset + 1 + count > bytes.length) return null;
  let length = 0;
  for (let i = 0; i < count; i += 1) length = length * 256 + (bytes[offset + 1 + i] ?? 0);
  const start = offset + 1 + count;
  const end = start + length;
  return end <= bytes.length && length >= 0 ? { start, end } : null;
}

function modulusBits(bytes: BufferBytes, start: number, end: number): number | null {
  // INTEGER（tag 0x02）の内容から、先行 0x00 を除いたビット数を数える。
  if (bytes[start] !== 0x02) return null;
  const content = derContent(bytes, start + 1);
  if (content === null || content.end > end || content.start >= content.end) return null;
  let firstByte = content.start;
  while (firstByte < content.end - 1 && bytes[firstByte] === 0) firstByte += 1;
  const value = bytes[firstByte] ?? 0;
  if (value === 0) return null;
  return (content.end - 1 - firstByte) * 8 + (Math.floor(Math.log2(value)) + 1);
}

// RSA 公開鍵（SPKI または PKCS#1）の modulus ビット数を DER から読む。読めなければ null。
// web-mail は node:crypto で鍵を解析するが、evaluate は leaf のため DER を自前で読む。
function rsaModulusBits(der: BufferBytes): number | null {
  if (der.length === 0 || der[0] !== 0x30) return null;
  const outer = derContent(der, 1);
  if (outer === null) return null;
  // PKCS#1: SEQ { INTEGER modulus, INTEGER exponent }
  if (der[outer.start] === 0x02) return modulusBits(der, outer.start, outer.end);
  // SPKI: SEQ { SEQ algorithm, BIT STRING { PKCS#1 } }（先頭バイトは未使用ビット数）
  if (der[outer.start] !== 0x30) return null;
  const alg = derContent(der, outer.start + 1);
  if (alg === null || der[alg.end] !== 0x03) return null;
  // アルゴリズム識別子が rsaEncryption (1.2.840.113549.1.1.1) であること。
  // 形だけの SEQ/BIT STRING では、OID の壊れた鍵を RSA とみなして S を付けない（T-012残余）。
  const RSA_OID: readonly number[] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
  let oidFound = false;
  for (let i = alg.start; i + RSA_OID.length <= alg.end && !oidFound; i += 1) {
    oidFound = RSA_OID.every((byte: number, offset: number): boolean => der[i + offset] === byte);
  }
  if (!oidFound) return null;
  const bitString = derContent(der, alg.end + 1);
  if (bitString === null || bitString.start >= bitString.end || der[bitString.start] !== 0) return null;
  const inner = bitString.start + 1;
  if (der[inner] !== 0x30) return null;
  const innerContent = derContent(der, inner + 1);
  return innerContent === null ? null : modulusBits(der, innerContent.start, innerContent.end);
}

interface DkimKeyAssessment { plausible: boolean; bits: number | undefined }

// 公開鍵（p 値）の健全性と RSA ビット数を見る（web-mail inspectDkimKey と同じ条件）。
// base64 の正規形（パディングの有無を含め、再符号化と一致すること）、ed25519 は鍵長 32 バイト、
// rsa は DER として解析できること。解析できない RSA は bits=undefined で返し、呼び出し側で S にしない。
function assessDkimKey(data: string, type: string): DkimKeyAssessment {
  const no: DkimKeyAssessment = { plausible: false, bits: undefined };
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(data)) return no;
  if (typeof Buffer === 'undefined') return { plausible: true, bits: undefined };
  let der: BufferBytes;
  try {
    der = Buffer.from(data, 'base64');
  } catch {
    return no;
  }
  const canonical = der.toString('base64');
  const expected = data.endsWith('=') ? canonical : canonical.replace(/=+$/, '');
  if (data !== expected) return no;
  if (type === 'ed25519') {
    return der.length === 32 ? { plausible: true, bits: undefined } : no;
  }
  if (type !== 'rsa') return no;
  if (der.length === 0 || der[0] !== 0x30) return no;
  const bits = rsaModulusBits(der);
  return { plausible: true, bits: bits ?? undefined };
}

export function evaluateDkim({ selector, records }: { selector?: unknown; records?: unknown }): GradeResult {
  if (!isPresent(selector)) return { grade: UNCONFIRMED, status: 'セレクタ未指定' };
  const selectorText = displayText(selector);
  if (records === null) return { grade: UNCONFIRMED, status: `セレクタ ${selectorText}：確認できず（DNS の一時的な失敗）` };
  if (records === undefined) return { grade: UNCONFIRMED, status: `セレクタ ${selectorText}：確認できず（DNS を照会していない）` };
  // タグの読み方は web-mail dkimTags と同じ（名前は大文字小文字を区別し、重複タグと "=" の無い断片を構文エラーとする）。
  // 空白で折り畳まれた鍵も読む。
  const parsed = recordsArray(records, 'map').map((record) => {
    const tags = new Map<string, string>();
    let first: string | null = null;
    let invalid = false;
    for (const part of headerValueText(record).split(';').map((t) => t.trim()).filter(Boolean)) {
      const match = /^([A-Za-z][A-Za-z0-9_]*)\s*=\s*([\s\S]*)$/.exec(part);
      if (!match) {
        invalid = true;
        continue;
      }
      const tagName = match[1];
      const tagValue = match[2];
      if (tagName === undefined || tagValue === undefined) {
        invalid = true;
        continue;
      }
      first ??= tagName;
      if (tags.has(tagName)) invalid = true;
      tags.set(tagName, tagValue.trim());
    }
    return { tags, first, invalid };
  });
  // 鍵レコードの判定は web-mail interpretDkimRecord と同じ。v タグがある場合は先頭で値が DKIM1 のものだけを鍵レコードとし、
  // v が無い場合は p があるものを鍵レコードとする。
  const keys = parsed.filter(({ tags, first }) => (tags.has('v') ? first === 'v' && tags.get('v') === 'DKIM1' : tags.has('p')));
  if (keys.length > 1) {
    return { grade: 'D', status: `セレクタ ${selectorText} の公開鍵レコードが複数あるため解釈できない` };
  }
  if (keys.length === 0) {
    // v=DKIM1 が先頭でない記録は鍵レコードではないが、単独では構文エラーとして見る（web-mail は対象外として review）。
    const vNotFirst = parsed.some(({ tags, first }) => tags.has('v') && first !== 'v' && tags.get('v') === 'DKIM1');
    if (vNotFirst) {
      return { grade: 'D', status: `セレクタ ${selectorText} の公開鍵レコードの構文が不正（v タグが先頭でない）` };
    }
    return { grade: 'C', status: `セレクタ ${selectorText} の公開鍵なし` };
  }
  const keyRecord = keys[0];
  if (keyRecord === undefined) {
    return { grade: 'C', status: `セレクタ ${selectorText} の公開鍵なし` };
  }
  const { tags, invalid } = keyRecord;
  const pValue = tags.get('p');
  if (invalid || pValue === undefined) {
    return { grade: 'D', status: `セレクタ ${selectorText} の公開鍵レコードの構文が不正（タグの重複・区切り、または p タグなし）` };
  }
  const data = pValue.replace(/\s+/g, '');
  // 空の p は鍵の失効を表す（web-mail と同じ）。鍵なし（C）ではなく D とする。
  if (!data) {
    return { grade: 'D', status: `セレクタ ${selectorText} の公開鍵は失効している（p が空）` };
  }
  // 公開鍵の値は base64 の文字で始まる必要がある（p==== のような値を鍵ありと数えない。R5-15）。
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(data)) {
    return { grade: 'C', status: `セレクタ ${selectorText} の公開鍵なし` };
  }
  const keyType = (tags.get('k') ?? 'rsa').trim().toLowerCase();
  const keyAssessment = assessDkimKey(data, keyType);
  if (!keyAssessment.plausible) {
    return { grade: 'D', status: `セレクタ ${selectorText} の公開鍵を解釈できない` };
  }
  // t・h・s タグの値を見る（web-mail interpretDkimRecord の問題判定と同じ）。
  const tagList = (name: string) => tags.get(name)?.split(':').map((value: string) => value.trim().toLowerCase());
  const hTags = tagList('h');
  const sTags = tagList('s');
  const tTags = tagList('t');
  if ((hTags !== undefined && !hTags.includes('sha256')) || (sTags !== undefined && !sTags.some((value: string) => value === '*' || value === 'email')) || (tTags !== undefined && tTags.includes('y'))) {
    return { grade: 'D', status: `セレクタ ${selectorText} の公開鍵レコードの構文が不正（t・h・s タグの値）` };
  }
  // RSA のビット数は web-mail inspectDkimKey と同じ：1024 未満は受信側で検証されず、
  // 2048 未満は推奨以下、長さを確認できない鍵は強さを確かめられないため、いずれも S としない。
  if (keyType === 'rsa' && keyAssessment.bits !== undefined && keyAssessment.bits < 1024) {
    return { grade: 'D', status: `セレクタ ${selectorText} の公開鍵は RSA ${String(keyAssessment.bits)} ビットで、受信側で検証されない長さです` };
  }
  if (keyType === 'rsa' && keyAssessment.bits !== undefined && keyAssessment.bits < 2048) {
    return { grade: 'B', status: `セレクタ ${selectorText} の公開鍵あり（RSA ${String(keyAssessment.bits)} ビット。2048 ビット以上を推奨）` };
  }
  if (keyType === 'rsa' && keyAssessment.bits === undefined) {
    return { grade: 'B', status: `セレクタ ${selectorText} の公開鍵あり（鍵長を確認できないため S としない）` };
  }
  return { grade: 'S', status: `セレクタ ${selectorText} の公開鍵あり` };
}

// ---- 通信の暗号化 ----

// 転送先が評価しているホストの HTTPS オリジンか。web-passive redirectCheck の
// sameSecureDestination と同じ条件（ポートを含むオリジン一致、userinfo なし）。
// 相対 URL や解釈できない値は、同じオリジンとは認めない。
function sameSecureOriginOf(location: unknown, host: unknown): boolean {
  if (typeof location !== 'string' || location.length > 2048 || !/^https:\/\//i.test(location)
    || /[\x00-\x20\x7f\\]/.test(location)) {
    return false;
  }
  try {
    const rawHost = String(host).trim();
    const expectedOrigin = /^[a-z][a-z0-9+.-]*:\/\//i.test(rawHost)
      ? new URL(rawHost).origin
      : new URL(`https://${rawHost}`).origin;
    const destination = new URL(location);
    return destination.origin === expectedOrigin && !destination.username && !destination.password;
  } catch {
    return false;
  }
}

// 応答ステータスの表示。文字列・数値・真理値・bigint はそのまま、null・undefined は
// 移行前のテンプレート表記（"null"・"undefined"）を保つ。それ以外（オブジェクト等）は空にする。
function redirectStatusText(status: unknown): string {
  if (typeof status === 'string' || typeof status === 'number' || typeof status === 'boolean' || typeof status === 'bigint') return String(status);
  if (status === null) return 'null';
  if (status === undefined) return 'undefined';
  return '';
}

export function evaluateHttpsRedirect(redirect: { status?: unknown; location?: string | null | undefined } | null | undefined, host?: unknown): GradeResult {
  if (!redirect) return { grade: UNCONFIRMED, status: '確認できず' };
  const { status, location } = redirect;
  const toHttps = /^https:\/\//i.test(location ?? '');
  // 別のホスト・別のポートなど別のオリジンへの転送は、同じサイトの HTTPS への転送とは数えない（R3-15）。
  if (toHttps && isPresent(host) && !sameSecureOriginOf(location, host)) return { grade: 'C', status: `別のホストへ転送（応答 ${redirectStatusText(status)}）` };
  if (toHttps && (status === 301 || status === 308)) return { grade: 'S', status: `${String(status)} で HTTPS へ転送` };
  if (toHttps && (status === 302 || status === 307)) return { grade: 'A', status: `${String(status)} で HTTPS へ転送` };
  return { grade: 'C', status: `HTTPS への転送なし（応答 ${redirectStatusText(status)}）` };
}

// 接続そのものが失敗した（証明書を取得できなかった）場合は、証明書の不備（D）ではなく未確認にする（R3-18）。
const CONNECTION_FAILURES = ['timeout', 'ECONNREFUSED', 'ETIMEDOUT', 'ENOTFOUND', 'EHOSTUNREACH', 'ECONNRESET', 'EAI_AGAIN'];
// 確定的な検証失敗のエラー（web-passive CERTIFICATE_FAILURES と同じコードに、
// Node/OpenSSL の定型メッセージを加えたもの）。列挙外のエラーは一時的な可能性を
// 排除できないため D にせず未確認へ倒す（T-012）。
const VERIFICATION_FAILURES = new Set([
  'CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID', 'ERR_TLS_CERT_ALTNAME_INVALID',
  'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'self-signed certificate', 'self signed certificate', 'unable to verify the first certificate',
  'unable to get local issuer certificate', 'certificate has expired',
]);

export interface CertLike {
  validFrom?: unknown;
  validTo?: unknown;
  authorized?: boolean;
  error?: string | null;
}

export function evaluateCert(cert: CertLike | null | undefined, now: Date): GradeResult {
  const certError = cert?.error;
  if (cert !== null && cert !== undefined && !isPresent(cert.validTo) && certError !== null && certError !== undefined && CONNECTION_FAILURES.includes(certError)) {
    return { grade: UNCONFIRMED, status: `接続できず（${certError}）。証明書は確認できず` };
  }
  if (cert === null || cert === undefined) {
    return { grade: 'D', status: '検証に失敗: 不明' };
  }
  if (cert.error !== null && cert.error !== undefined && cert.error !== '') {
    const errorText = displayText(cert.error);
    if (VERIFICATION_FAILURES.has(errorText)) {
      return { grade: 'D', status: `検証に失敗: ${errorText}` };
    }
    // 接続失敗・列挙外の一時的なエラーは、証明書の不備と断定せず未確認にする。
    return { grade: UNCONFIRMED, status: `確認できず（${errorText}）。証明書の不備とは判定していない` };
  }
  // 日付を解釈できない場合も、検証の失敗として扱う（R5-16）。
  if (cert.authorized === false || !(cert.validTo instanceof Date) || Number.isNaN(cert.validTo.getTime())) {
    return { grade: 'D', status: '検証に失敗: 不明' };
  }
  // 有効期間の開始前は web-tls-checks の詳細基準と同じく不備として扱う（渡された場合だけ見る）。
  if (cert.validFrom instanceof Date && Number.isFinite(cert.validFrom.getTime()) && now.getTime() < cert.validFrom.getTime()) {
    return { grade: 'D', status: 'まだ有効でない（有効期間の開始前）' };
  }
  const daysLeft = Math.floor((cert.validTo.getTime() - now.getTime()) / DAY_MS);
  if (daysLeft < 0) return { grade: 'D', status: '期限切れ' };
  if (daysLeft >= 60) return { grade: 'S', status: `残り ${String(daysLeft)} 日` };
  if (daysLeft >= 30) return { grade: 'B', status: `残り ${String(daysLeft)} 日` };
  return { grade: 'C', status: `残り ${String(daysLeft)} 日` };
}

export function evaluateMixed(mixedUrls: unknown): GradeResult {
  // HTML を走査していない（値が無い）場合は、混在コンテンツなし（S）と判定しない。
  if (!Array.isArray(mixedUrls)) return { grade: UNCONFIRMED, status: 'HTML を確認できず、http の読み込みの有無を判定していない' };
  if (mixedUrls.length === 0) return { grade: 'S', status: 'http の読み込みなし' };
  return { grade: 'C', status: `http の読み込み ${String(mixedUrls.length)} 件` };
}

// ---- ソフトウェア（JavaScript ライブラリ）----
// 状態の分け方（docs/history/REPORT_DESIGN.md §3「検出したソフトウェア」の表に従い、理由を status に書く）：
// - 対象外：トップページが読む同一オリジンの JS が 0 件。検査の対象がなく、radar にも出さない。
// - 未確認：検査を完了できない（Retire.js の結果がない、エラー）、または版を取得できない。
//   Retire.js の照合は版付きの署名で行うため、「検出なし」は「ライブラリがない」の証明ではない。
//   未確認にすると総合は A が上限になり、判定を甘くしない。
// - A：版を取得し、既知データと一致しない（照合範囲内）。
// - C：版を取得し、既知データと一致する（該当の可能性。修正の有無は未確認）。
// 版が無い検出は、版不明として数える（評価しない）。

const UNVERSIONED = '版不明';

function hasVersion(result: { version?: unknown }): boolean {
  return typeof result.version === 'string' && result.version.trim() !== '';
}

// 絶対パスは末尾のファイル名だけにする（報告書に端末の場所を出さない）。
export function scrubPaths(text: unknown): string {
  const raw = text instanceof Error ? `${text.name}: ${text.message}` : headerValueText(text);
  return raw
    .replace(/(?:<[a-z]+>)?(?:\/[^\s'"`]*)+/g, (path) => `…/${String(path.split('/').pop())}`)
    .replace(/\s+/g, ' ')
    .trim();
}

function shortText(text: unknown, limit: number = 160): string {
  const s = scrubPaths(text);
  return s.length > limit ? `${s.slice(0, limit)}…` : s;
}

export interface RetireResultLike {
  component?: unknown;
  version?: unknown;
  detection?: unknown;
  vulnerabilities?: unknown[];
}

export interface RetireLike {
  data?: Array<{ results?: RetireResultLike[] }>;
  errors?: unknown[];
}

// Retire.js データの鮮度上限。web-advisories MAX_DATA_AGE_DAYS と同じ 45 日で、
// engine-retire retireSnapshotFreshness（公開日時から 45 日以内だけ fresh）と同じ数え方にする。
const RETIRE_MAX_DATA_AGE_DAYS = 45;
const RETIRE_MAX_AGE_MS = RETIRE_MAX_DATA_AGE_DAYS * DAY_MS;
const RETIRE_FRESHNESS_UNKNOWN_NOTE = 'Retire.js データの鮮度は未確認（生成日時が判定材料に含まれていない）';

export interface JsScanOptions {
  sameOriginCount?: number | undefined;
  fetchedCount?: number | undefined;
  error?: unknown;
  /** Retire.js データの公開（生成）日時。渡された場合だけ鮮度ゲートを適用する。 */
  dataPublishedAt?: unknown;
  now?: Date | undefined;
}

function parseSnapshotTime(value: unknown): number {
  if (value instanceof Date) return value.getTime();
  if (typeof value === 'number') return value;
  if (typeof value === 'string' && value.trim() !== '') return Date.parse(value);
  return Number.NaN;
}

export interface JsLibrariesResult {
  grade: GradeLabel;
  status: string;
  basis?: string;
  radar?: boolean;
}

// scan：{ sameOriginCount（HTML が読む同一オリジンの JS の数）, fetchedCount（取得できた数）, error（実行の失敗の文面） }。
// 値が無い（undefined）ものは、その確認をしなかったものとして扱う。
export function evaluateJsLibraries(retire: RetireLike | null | undefined, scan: JsScanOptions = {}): JsLibrariesResult {
  const sameOriginCount = scan.sameOriginCount;
  const fetchedCount = scan.fetchedCount;
  if (sameOriginCount === 0) {
    return { grade: NOT_APPLICABLE, status: '対象外。トップページが読む同一オリジンの JS がなく、検査の対象がない', basis: '', radar: false };
  }
  if (sameOriginCount !== undefined && sameOriginCount > 0 && fetchedCount === 0) {
    return { grade: UNCONFIRMED, status: `同一オリジンの JS ${String(sameOriginCount)} 件を取得できず、検査していない` };
  }
  if (!retire) {
    const reason = isPresent(scan.error) ? `Retire.js を実行できなかった（${shortText(scan.error)}）` : 'Retire.js の結果を取得していない';
    return { grade: UNCONFIRMED, status: `${reason}。版を確認できず評価していない` };
  }
  const results = (retire.data ?? []).flatMap((f) => f.results ?? []);
  // 鮮度ゲート（T-012）：公開日時が判定材料にある場合だけ、45 日を超えたデータで照合しない。
  // 日時が無い場合は等級を変えず「鮮度未確認」の注記を付ける（付与は等級付きの分岐のみ）。
  let freshnessNote = '';
  if (scan.dataPublishedAt !== undefined && scan.dataPublishedAt !== null && scan.dataPublishedAt !== '') {
    const publishedMs = parseSnapshotTime(scan.dataPublishedAt);
    const nowMs = (scan.now ?? new Date()).getTime();
    const ageMs = nowMs - publishedMs;
    const fresh = Number.isFinite(publishedMs) && Number.isFinite(nowMs) && ageMs >= 0 && ageMs <= RETIRE_MAX_AGE_MS;
    if (!fresh) {
      const basis = results.map((r) => `${displayText(r.component)} ${hasVersion(r) ? displayText(r.version) : UNVERSIONED}（${displayText(r.detection ?? '署名')}）`).join('、');
      const publishedText = displayText(scan.dataPublishedAt);
      return {
        grade: UNCONFIRMED,
        status: `Retire.js データが鮮度の条件（${String(RETIRE_MAX_DATA_AGE_DAYS)} 日以内）を満たさないため照合していない${publishedText ? `（公開日時: ${publishedText}）` : ''}`,
        basis,
      };
    }
  } else {
    freshnessNote = `。${RETIRE_FRESHNESS_UNKNOWN_NOTE}`;
  }
  const errors = (retire.errors ?? []).map((e) => shortText(e));
  const missing = sameOriginCount !== undefined && sameOriginCount > 0 && fetchedCount !== undefined ? Math.max(0, sameOriginCount - fetchedCount) : 0;
  const basis = results.map((r) => `${displayText(r.component)} ${hasVersion(r) ? displayText(r.version) : UNVERSIONED}（${displayText(r.detection ?? '署名')}）`).join('、');
  const versioned = results.filter(hasVersion);
  const vulnerable = versioned.filter((r) => (r.vulnerabilities ?? []).length > 0);
  const names = (list: RetireResultLike[]) => list.map((r) => `${displayText(r.component)} ${displayText(r.version)}`).join(', ');
  if (vulnerable.length > 0) {
    const gaps = [errors.length > 0 ? `Retire.js のエラー ${String(errors.length)} 件` : '', missing > 0 ? `未取得の JS ${String(missing)} 件` : ''].filter(Boolean);
    const partial = gaps.length > 0 ? `。照合は一部のみ（${gaps.join('、')}）` : '';
    return { grade: 'C', status: `Retire.js の既知データと版が一致（該当の可能性）: ${names(vulnerable)}。修正の有無は未確認。KEV の照合は未実施${partial}${freshnessNote}`, basis };
  }
  if (errors.length > 0 || missing > 0) {
    const parts = [];
    if (errors.length > 0) {
      const more = errors.length > 1 ? ` ほか ${String(errors.length - 1)} 件` : '';
      const firstError = errors[0] ?? '';
      parts.push(`Retire.js がエラーを返したため照合を完了できていない（${firstError}${more}）`);
    }
    if (missing > 0) parts.push(`同一オリジンの JS のうち ${String(missing)} 件を取得できず、照合を完了できていない`);
    return { grade: UNCONFIRMED, status: parts.join('。'), basis };
  }
  if (versioned.length > 0) {
    const unversioned = results.length - versioned.length;
    const note = unversioned > 0 ? `。版を取得できなかった ${String(unversioned)} 件は評価していない` : '';
    return { grade: 'A', status: `版を取得した ${String(versioned.length)} 件（${names(versioned)}）は既知データと一致しない（照合範囲内）${note}${freshnessNote}`, basis };
  }
  if (results.length > 0) {
    return { grade: UNCONFIRMED, status: `ライブラリの署名を ${String(results.length)} 件検出したが、版を取得できず評価していない`, basis };
  }
  return { grade: UNCONFIRMED, status: '版付きの既知の署名に一致するライブラリは検出されず、評価していない（署名に合わないライブラリの有無は判定できない）', basis: '' };
}

export interface GradeCounts {
  S: number;
  A: number;
  B: number;
  C: number;
  D: number;
  [grade: string]: number;
}

export interface AreaResult {
  name: string;
  grade: GradeLabel;
  unconfirmed: boolean;
  counts: GradeCounts;
}

export interface AggregateResult {
  areas: AreaResult[];
  overall: GradeLabel;
  overallStatus: string;
  overallReasons: string[];
  unconfirmedCount: number;
  coverage: {
    graded: number;
    unconfirmed: number;
    notApplicable: number;
    reference: number;
    total: number;
  };
  method: string;
}

// ---- 集約（docs/history/REPORT_DESIGN.md §4）----

function isGrade(grade: GradeLabel): grade is Grade {
  return grade in GRADE_RANK;
}

// 分野の等級は、項目等級の最も低いものに合わせる。未確認が一つでもあれば A が上限。
export function aggregate(items: EvaluationItem[]): AggregateResult {
  const areas: Record<string, EvaluationItem[]> = {};
  for (const it of items) {
    if (it.grade === REFERENCE) continue;
    (areas[it.area] ??= []).push(it);
  }
  const areaResults = Object.entries(areas).map(([name, members]) => {
    // 全項目が対象外の分野は「対象外」（等級は付けない）。
    const applicable = members.filter((m) => m.grade !== NOT_APPLICABLE);
    if (applicable.length === 0) {
      return { name, grade: NOT_APPLICABLE, unconfirmed: false, counts: countGrades(members) };
    }
    // 未知の等級表記は未確認として扱う（安全側）: 対象外は applicable から除かれており、
    // 等級ランクに無い残りは未確認と未知表記だけである（R12-06）。
    const unconfirmed = applicable.some((m) => !isGrade(m.grade));
    const lowest = applicable
      .map((m) => m.grade)
      .filter(isGrade)
      .reduce<Grade | null>((min, g) => (min === null || GRADE_RANK[g] < GRADE_RANK[min] ? g : min), null);
    return { name, grade: capGrade(lowest, unconfirmed), unconfirmed, counts: countGrades(applicable) };
  });
  const anyUnconfirmed = areaResults.some((a) => a.unconfirmed);
  // 総合は、等級の付いた分野の中で最も低いもの。未確認の分野は下限の計算から外し、上限 A で示す。
  const overallLowest = areaResults
    .map((a) => a.grade)
    .filter(isGrade)
    .reduce<Grade | null>((min, g) => (min === null || GRADE_RANK[g] < GRADE_RANK[min] ? g : min), null);
  const capped = capGrade(overallLowest, anyUnconfirmed);
  // 必須の分野に未確認があれば、確認できた分野だけで総合等級を付けない（判定不能）。
  const withheldAreas = areaResults.filter((a) => REQUIRED_AREAS.includes(a.name) && a.unconfirmed);
  const unconfirmedAreas = areaResults.filter((a) => a.unconfirmed).map((a) => a.name);
  let overallStatus = 'final';
  let overallReasons: string[] = [];
  if (withheldAreas.length || capped === UNCONFIRMED) {
    overallStatus = 'withheld';
    overallReasons = withheldAreas.length
      ? withheldAreas.map((a) => `${a.name}に未確認の項目があるため、総合等級は判定不能です。`)
      : ['等級を付けられる項目がないため、総合等級は判定不能です。'];
  } else if (anyUnconfirmed) {
    overallStatus = 'capped';
    overallReasons = [`未確認の項目がある分野（${unconfirmedAreas.join('、')}）のため、総合等級の上限を A とします。`];
  }
  const countOf = (predicate: (i: EvaluationItem) => boolean) => items.filter(predicate).length;
  return {
    areas: areaResults,
    overall: overallStatus === 'withheld' ? (withheldAreas.length ? WITHHELD : UNCONFIRMED) : capped,
    overallStatus,
    overallReasons,
    unconfirmedCount: countOf((i) => i.grade === UNCONFIRMED || (!(i.grade in GRADE_RANK) && i.grade !== NOT_APPLICABLE && i.grade !== REFERENCE)),
    coverage: {
      graded: countOf((i) => i.grade in GRADE_RANK),
      unconfirmed: countOf((i) => i.grade === UNCONFIRMED || (!(i.grade in GRADE_RANK) && i.grade !== NOT_APPLICABLE && i.grade !== REFERENCE)),
      notApplicable: countOf((i) => i.grade === NOT_APPLICABLE),
      reference: countOf((i) => i.grade === REFERENCE),
      total: items.length,
    },
    method: EVALUATION_METHOD.version,
  };
}

function capGrade(grade: Grade | null, unconfirmed: boolean): GradeLabel {
  if (grade === null) return UNCONFIRMED;
  if (unconfirmed && GRADE_RANK[grade] > GRADE_RANK.A) return 'A';
  return grade;
}

function countGrades(members: EvaluationItem[]): GradeCounts {
  const counts: GradeCounts = { S: 0, A: 0, B: 0, C: 0, D: 0, [UNCONFIRMED]: 0 };
  for (const m of members) {
    if (m.grade in counts) counts[m.grade] += 1;
    else if (m.grade !== NOT_APPLICABLE) counts[UNCONFIRMED] = (counts[UNCONFIRMED] ?? 0) + 1;
  }
  return counts;
}

export interface ExternalScriptLike {
  external?: unknown;
  integrity?: unknown;
  host?: unknown;
}

export interface ReferenceItem {
  label: string;
  value: unknown;
}

export interface SiteInput {
  headers?: Record<string, unknown> | null;
  dns?: {
    dmarc?: unknown;
    spf?: unknown;
    dkim?: unknown;
    caa?: unknown;
  } | null;
  dkimSelector?: unknown;
  httpRedirect?: { status?: unknown; location?: string | null } | null;
  host?: unknown;
  cert?: CertLike | null;
  now?: Date;
  html?: {
    mixedContent?: unknown;
    externalScripts?: ExternalScriptLike[];
    sameOriginScripts?: unknown[];
  } | null;
  setCookies?: unknown;
  retire?: RetireLike | null;
  retireError?: unknown;
  retireDataPublishedAt?: unknown;
  jsFetched?: number;
  isHttps?: boolean;
}

export interface SiteResult extends AggregateResult {
  items: EvaluationItem[];
  references: readonly ReferenceItem[];
}

// ---- 全体の評価 ----

// 入力（取得済みの値）から、項目・分野・総合の結果を作る。
export function evaluateSite(input: SiteInput): SiteResult {
  // 応答ヘッダーそのものが無い（取得していない）場合は、各ヘッダーを「なし」ではなく未確認にする。
  const rawHeaders = input.headers;
  const headersKnown = rawHeaders !== null && typeof rawHeaders === 'object';
  const headers: Record<string, unknown> = headersKnown ? rawHeaders : {};
  const now = input.now ?? new Date();
  const fromHeaders = (result: GradeResult): GradeResult => (headersKnown ? result : { grade: UNCONFIRMED, status: '応答ヘッダーを取得できず、判定していない' });
  const csp = evaluateCsp(headers['content-security-policy']);
  const dmarc = evaluateDmarc(input.dns?.dmarc);
  const spf = evaluateSpf(input.dns?.spf, { dmarcPolicy: dmarc.policy, dmarcUnconfirmed: dmarc.grade === UNCONFIRMED });
  // 未指定（undefined・未照会）と null（確認できず）は、いずれも未確認としてそのまま渡す（?? [] で潰さない）。
  const dkim = evaluateDkim({ selector: input.dkimSelector, records: input.dns?.dkim });
  const scripts = input.html?.externalScripts ?? [];
  const items = [
    item({ id: 'spf', area: 'メール認証', label: 'SPF', ...spf, scope: 'DNS の公開 TXT レコード', notChecked: '実際の送信の認証結果、DNS ルックアップ数の上限', source: 'DNS の公開レコード' }),
    item({ id: 'dmarc', area: 'メール認証', label: 'DMARC', ...dmarc, scope: 'DNS の公開 TXT レコード（_dmarc）', notChecked: 'rua の送信先、実際の受信結果', source: 'DNS の公開レコード' }),
    item({ id: 'dkim', area: 'メール認証', label: 'DKIM', ...dkim, scope: '指定したセレクタの公開鍵', notChecked: 'セレクタ未指定の場合は、探さない（推測しない）', source: 'DNS の公開レコード' }),
    item({ id: 'https', area: '通信の暗号化', label: 'HTTPS転送', ...evaluateHttpsRedirect(input.httpRedirect, input.host), scope: 'http の応答 1 件', notChecked: '転送先の内容', source: 'HTTP 応答' }),
    item({ id: 'cert', area: '通信の暗号化', label: '証明書', ...evaluateCert(input.cert, now), scope: 'TLS 接続の証明書 1 件', notChecked: '暗号スイート（testssl で確認）', source: 'TLS 接続' }),
    item({ id: 'mixed', area: '通信の暗号化', label: '混在コンテンツ', ...evaluateMixed(input.html?.mixedContent), scope: 'トップページの HTML', notChecked: 'JS が動的に読む先', source: 'HTML' }),
    item({ id: 'hsts', area: '安全なブラウザ設定', label: 'HSTS', ...fromHeaders(evaluateHsts(headers['strict-transport-security'])), scope: 'トップページの応答ヘッダ', notChecked: 'プリロード登録の状態', source: 'HTTP 応答' }),
    item({ id: 'csp', area: '安全なブラウザ設定', label: 'CSP', ...fromHeaders(csp), scope: 'トップページの応答ヘッダ', notChecked: '読み込み後の実際の違反', source: 'HTTP 応答' }),
    item({ id: 'frame', area: '安全なブラウザ設定', label: '埋め込み制限', ...fromHeaders(evaluateFrame({ xfo: headers['x-frame-options'], csp })), scope: 'トップページの応答ヘッダ', notChecked: '', source: 'HTTP 応答' }),
    item({ id: 'nosniff', area: '安全なブラウザ設定', label: 'nosniff', ...fromHeaders(evaluateNosniff(headers['x-content-type-options'])), scope: 'トップページの応答ヘッダ', notChecked: '', source: 'HTTP 応答' }),
    item({ id: 'referrer', area: '安全なブラウザ設定', label: 'Referrer-Policy', ...fromHeaders(evaluateReferrer(headers['referrer-policy'])), scope: 'トップページの応答ヘッダ', notChecked: '', source: 'HTTP 応答' }),
    item({
      id: 'js',
      area: 'ソフトウェア',
      label: 'JSライブラリ',
      ...evaluateJsLibraries(input.retire, {
        sameOriginCount: input.html?.sameOriginScripts?.length,
        fetchedCount: input.jsFetched,
        error: input.retireError,
        dataPublishedAt: input.retireDataPublishedAt,
        now,
      }),
      scope: 'トップページが読む同一オリジンの JS',
      notChecked: '第三者の JS、KEV・EOL の照合',
      source: 'Retire.js（DB 照合）',
    }),
  ];
  // Cookie の分野は、Set-Cookie が無いときも「対象外」として表に出す（docs/history/REPORT_DESIGN.md §4）。
  const cookies = evaluateCookies(input.setCookies);
  // T-056（CLI 側）：Cookie は CLI では等級付けの対象だが、Web 簡易診断では採点対象外
  // （詳細表示のみ）である非対称を、CLI 側でも分かるように notChecked に明記する。
  items.push(item({ id: 'cookie', area: 'Cookie', label: 'Cookie', ...cookies, scope: 'トップページの Set-Cookie', notChecked: 'Web 簡易診断では採点対象外として表示されます（CLI では等級を付けます）', source: 'HTTP 応答' }));
  const result = aggregate(items);
  return { items, ...result, references: referenceItems(input, scripts, headers, headersKnown) };
}

// 等級の付かない参考項目（総合に含めない）。
function referenceItems(input: SiteInput, scripts: ExternalScriptLike[], headers: Record<string, unknown>, headersKnown: boolean = true): readonly ReferenceItem[] {
  const header = (name: string, absent: string, present: (value: unknown) => unknown = (value: unknown): unknown => value): unknown => {
    if (!headersKnown) return '未確認（応答ヘッダーを取得できず）';
    return isPresent(headers[name]) ? present(headers[name]) : absent;
  };
  // 分子も外部スクリプトに限る（分母と同じ対象。R5-21）。
  const withIntegrity = scripts.filter((s) => isPresent(s.external) && isPresent(s.integrity)).length;
  const caaRaw = input.dns?.caa;   // null は確認できず。undefined と [] は「なし」。
  const caa: string[] | null | undefined = caaRaw === null ? null : Array.isArray(caaRaw) ? caaRaw.filter((v: unknown): v is string => typeof v === 'string') : undefined;
  const caaText = caa === null ? '確認できず（DNS の一時的な失敗）' : caa !== undefined && caa.length > 0 ? caa.join('、') : 'なし（参考）';
  return Object.freeze([
    { label: '外部スクリプトの読み込み元', value: `${String(new Set(scripts.filter((s) => isPresent(s.external)).map((s) => s.host)).size)} ホスト` },
    { label: 'SRI（外部スクリプト）', value: `${String(withIntegrity)} / ${String(scripts.filter((s) => isPresent(s.external)).length)} 件に integrity あり（参考。動的スクリプトには付けられないことが多い）` },
    { label: 'CAA', value: caaText },
    { label: 'Permissions-Policy', value: header('permissions-policy', 'なし（参考）') },
    { label: 'X-XSS-Protection（廃止）', value: header('x-xss-protection', 'なし', (value) => `${headerValueText(value)}（廃止されたヘッダ。等級なし）`) },
    { label: 'Server', value: header('server', 'なし') },
    { label: 'DNSSEC', value: '未確認（この PoC では確認しない）' },
    { label: 'ブラックリスト', value: '未確認（外部照会は行わない）' },
  ]);
}
