// TLS の詳細判定。所有：S4。
// testssl.sh の JSON（--jsonfile のフラット配列）を読み、次を判定する：提供する SSL・TLS のバージョン、暗号スイート
// （非推奨の暗号方式）、証明書チェーン、有効期間、ホスト名の一致、失効確認（OCSP・CRL）。
// 通信しない純粋な関数だけを置く。testssl の実行（通信）は呼び出し側（modes.mjs の runTls）が行う。
// 結果は Web 簡易診断と同じ形のチェック（id・category・status・observedValue・evidence・criterion・recommendation）で返す。
// TLS モードの PDF は、CLI 報告書の HTML に描いた同じ判定を使う。
// 状態は observed（確認済み）・review（要確認）・unverified（未確認）。結果の項目がない・走査が未完了の場合は、
// 「問題なし」と判定しない。採点への組み込みは主担当の判断のため、全チェックを scoreable: false にする。
// 実行時動作は従来の web-tls.mjs と同一に保つ。未移行の evaluate.mjs（evaluateCert）と
// 移行中の web-tls-checks.mjs（REVOCATION_RESULTS / TLS_DETAIL_IDS / toTlsCheck /
// unverifiedTlsChecks）は文字列指定子の動的読込で最小型に絞る（同期APIのため
// top-level await で初期化時に読む。render.mts と同じ作法）。移行済みの
// normalize/testssl.mjs は実行時 import のまま使う。
import { testsslScanStatus } from './normalize/testssl.mjs';
import type { TestsslScanState } from './normalize/testssl.mjs';
import { isRecord } from './web-types.mjs';
import type { WebCheck } from './web-types.mjs';

/** evaluateCert（evaluate.mjs）の最小形。期限の閾値判定だけに使う。 */
interface EvaluateCertResultLike {
  readonly grade: string;
}
type EvaluateCertFn = (cert: { readonly validTo: Date }, now: Date) => EvaluateCertResultLike;

const evaluateSpecifier: string = './evaluate.mjs';
const evaluateModule: unknown = await import(evaluateSpecifier);
const evaluateCertValue: unknown = isRecord(evaluateModule) ? evaluateModule['evaluateCert'] : undefined;
if (typeof evaluateCertValue !== 'function') {
  throw new TypeError('./evaluate.mjs の evaluateCert を取得できませんでした');
}
const evaluateCert: EvaluateCertFn = (cert, now) => {
  const result: unknown = Reflect.apply(evaluateCertValue, undefined, [cert, now]);
  if (!isRecord(result)) {
    throw new TypeError('./evaluate.mjs の evaluateCert の戻り値を取得できませんでした');
  }
  const grade: unknown = result['grade'];
  if (typeof grade !== 'string') {
    throw new TypeError('./evaluate.mjs の evaluateCert の戻り値を取得できませんでした');
  }
  return { grade };
};

/** toTlsCheck が読む判定項目（web-tls-checks.mjs）の最小形。 */
interface TlsCheckItemLike {
  readonly status: string;
  readonly priority?: string | undefined;
  readonly observed: string;
  readonly evidence: readonly string[];
  readonly result?: string | undefined;
  readonly revocationDowngraded?: boolean;
}
type ToTlsCheckFn = (id: string, item: TlsCheckItemLike, source: string) => WebCheck;
type UnverifiedTlsChecksFn = (reason: string, options: { readonly source: string }) => WebCheck[];

const webTlsChecksSpecifier: string = './web-tls-checks.mjs';
const webTlsChecksModule: unknown = await import(webTlsChecksSpecifier);
const revocationResultsValue: unknown = isRecord(webTlsChecksModule) ? webTlsChecksModule['REVOCATION_RESULTS'] : undefined;
if (!isRecord(revocationResultsValue)) {
  throw new TypeError('./web-tls-checks.mjs の REVOCATION_RESULTS を取得できませんでした');
}
const revocationResultsBuilt: Record<string, string> = {};
for (const key of ['revoked', 'no-revocation-info', 'check-failed', 'not-checked', 'not-revoked']) {
  const value: unknown = revocationResultsValue[key];
  if (typeof value !== 'string') {
    throw new TypeError(`./web-tls-checks.mjs の REVOCATION_RESULTS.${key} を取得できませんでした`);
  }
  revocationResultsBuilt[key] = value;
}
const REVOCATION_RESULTS: Readonly<Record<string, string>> = Object.freeze(revocationResultsBuilt);

const tlsDetailIdsValue: unknown = isRecord(webTlsChecksModule) ? webTlsChecksModule['TLS_DETAIL_IDS'] : undefined;
if (!Array.isArray(tlsDetailIdsValue) || !tlsDetailIdsValue.every((value: unknown): value is string => typeof value === 'string')) {
  throw new TypeError('./web-tls-checks.mjs の TLS_DETAIL_IDS を取得できませんでした');
}
export const TLS_DETAIL_IDS: readonly string[] = tlsDetailIdsValue;

/** toTlsCheck の戻り値が WebCheck の形か（id は文字列必須。任意欄は宣言どおりの型のときだけ通す）。 */
function isWebCheckLike(value: unknown): value is WebCheck {
  if (!isRecord(value)) return false;
  if (typeof value['id'] !== 'string') return false;
  const category: unknown = value['category'];
  const status: unknown = value['status'];
  const scoreable: unknown = value['scoreable'];
  return (category === undefined || typeof category === 'string')
    && (status === undefined || typeof status === 'string')
    && (scoreable === undefined || typeof scoreable === 'boolean');
}

const toTlsCheckValue: unknown = isRecord(webTlsChecksModule) ? webTlsChecksModule['toTlsCheck'] : undefined;
if (typeof toTlsCheckValue !== 'function') {
  throw new TypeError('./web-tls-checks.mjs の toTlsCheck を取得できませんでした');
}
const toTlsCheck: ToTlsCheckFn = (id, item, source) => {
  const result: unknown = Reflect.apply(toTlsCheckValue, undefined, [id, item, source]);
  if (!isWebCheckLike(result)) {
    throw new TypeError('./web-tls-checks.mjs の toTlsCheck の戻り値を取得できませんでした');
  }
  return result;
};

const unverifiedTlsChecksValue: unknown = isRecord(webTlsChecksModule) ? webTlsChecksModule['unverifiedTlsChecks'] : undefined;
if (typeof unverifiedTlsChecksValue !== 'function') {
  throw new TypeError('./web-tls-checks.mjs の unverifiedTlsChecks を取得できませんでした');
}
const unverifiedTlsChecks: UnverifiedTlsChecksFn = (reason, options) => {
  const result: unknown = Reflect.apply(unverifiedTlsChecksValue, undefined, [reason, options]);
  if (!Array.isArray(result) || !result.every((value: unknown): value is WebCheck => isWebCheckLike(value))) {
    throw new TypeError('./web-tls-checks.mjs の unverifiedTlsChecks の戻り値を取得できませんでした');
  }
  return result;
};

const DAY_MS = 86_400_000;
// 保存済みの結果を後で使う場合の鮮度の上限。証明書の更新や設定の変更を取り逃がさないため、7 日を超えた結果で「問題なし」と判定しない。
export const TLS_DETAIL_MAX_AGE_MS = 7 * DAY_MS;

const KNOWN_SEVERITIES: ReadonlySet<string> = new Set(['OK', 'INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'WARN']);

/** 判定の状態。observed（確認済み）・unverified（未確認）・review（要確認）。 */
export type TlsVerdictStatus = 'observed' | 'unverified' | 'review';

const STATUS_RANK: Readonly<Record<TlsVerdictStatus, number>> =
  Object.freeze({ observed: 0, unverified: 1, review: 2 });
const HOSTNAME = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

/** testssl の結果1項目（readEntries で検証・凍結した形）。 */
interface TestsslEntry {
  readonly id: string;
  readonly severity: string;
  readonly finding: string;
  readonly ip: string;
  readonly port: string;
}

type ReadEntriesResult =
  | { readonly blocker: string }
  | { readonly entries: readonly TestsslEntry[]; readonly invalid: number };

// ---- 入力 ----

// 文字列と原始値（数値・真理値・bigint）だけを文字列化する。null・undefined と
// オブジェクトなどは空に倒す（既定の文字列化 “[object Object]” を判定に使わない）。
function textOrEmpty(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  return '';
}

function readEntries(raw: unknown): ReadEntriesResult {
  if (!Array.isArray(raw)) {
    const pretty = isRecord(raw) && Array.isArray(raw['scanResult']);
    return {
      blocker: pretty
        ? 'testssl の --jsonfile-pretty 形式には対応していません（--jsonfile のフラット配列が必要です）。'
        : 'testssl の JSON がフラット配列ではありません。',
    };
  }
  const entries: TestsslEntry[] = [];
  let invalid = 0;
  const list: readonly unknown[] = raw;
  for (const item of list) {
    if (!isRecord(item)) {
      invalid += 1;
      continue;
    }
    const id: unknown = item['id'];
    const findingValue: unknown = item['finding'];
    if (typeof id !== 'string' || !id
        || (findingValue != null && typeof findingValue !== 'string')) {
      invalid += 1;
      continue;
    }
    const severityValue: unknown = item['severity'];
    const ipValue: unknown = item['ip'];
    const portValue: unknown = item['port'];
    entries.push(Object.freeze({
      id,
      severity: textOrEmpty(severityValue).toUpperCase(),
      finding: typeof findingValue === 'string' ? findingValue : '',
      ip: typeof ipValue === 'string' ? ipValue : '',
      port: textOrEmpty(portValue),
    }));
  }
  return { entries, invalid };
}

// testssl の ip 欄は「ホスト名/IP」（例：owner.example/203.0.113.10）。ローカルの警告は "/"。
function splitIpField(value: string): { name: string; address: string } {
  const slash = value.indexOf('/');
  return slash === -1 ? { name: '', address: value.trim() } : { name: value.slice(0, slash).trim(), address: value.slice(slash + 1).trim() };
}

function normalizeHost(value: unknown): string {
  return textOrEmpty(value).trim().toLowerCase().replace(/\.$/, '');
}

/** 接続先ごとにまとめた項目の組。 */
interface Endpoint {
  readonly label: string;
  readonly entries: TestsslEntry[];
}

// 接続先（IP とポート）ごとに分ける。複数の IP を持つホストでは testssl が IP ごとに同じ項目を出すため、
// 先頭の結果だけで判定すると別の接続先の問題を見落とす。接続先を持たない項目（ローカルの警告）は全接続先に付ける。
function groupEndpoints(entries: readonly TestsslEntry[]): Endpoint[] {
  const shared: TestsslEntry[] = [];
  const groups = new Map<string, Endpoint>();
  for (const entry of entries) {
    const { address } = splitIpField(entry.ip);
    if (!address) {
      shared.push(entry);
      continue;
    }
    const key = `${address}|${entry.port}`;
    let group = groups.get(key);
    if (!group) {
      group = { label: `${address.includes(':') ? `[${address}]` : address}:${entry.port || '?'}`, entries: [] };
      groups.set(key, group);
    }
    group.entries.push(entry);
  }
  if (!groups.size) return [{ label: '接続先不明', entries: shared }];
  return [...groups.values()].map(({ label, entries: own }) => ({ label, entries: [...shared, ...own] }));
}

function indexById(entries: readonly TestsslEntry[]): Map<string, TestsslEntry[]> {
  const index = new Map<string, TestsslEntry[]>();
  for (const entry of entries) {
    if (!index.has(entry.id)) index.set(entry.id, []);
    const list = index.get(entry.id);
    if (list) list.push(entry);
  }
  return index;
}

// testssl の日付は UTC の "2027-03-02 00:09"（TZ=GMT の date で整形）。new Date() に渡すとローカル時刻として読まれ、
// 実行環境の時差（JST と UTC で 9 時間）だけずれるため、分解して UTC で組み立てる。存在しない日付は読まない。
const TESTSSL_DATE = /^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2})$/;
export function parseTestsslDate(value: unknown): Date | null {
  const match = TESTSSL_DATE.exec(textOrEmpty(value).trim());
  if (!match) return null;
  const [year, month, day, hour, minute] = match.slice(1).map(Number);
  if (year === undefined || month === undefined || day === undefined || hour === undefined || minute === undefined) return null;
  const date = new Date(Date.UTC(year, month - 1, day, hour, minute));
  const exact = date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day
    && date.getUTCHours() === hour && date.getUTCMinutes() === minute;
  return exact ? date : null;
}

function formatUtc(date: Date): string {
  return `${date.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

// ---- プロトコル ----

/** プロトコル定義。deprecated は非推奨の代表優先度（無ければ対象外）。 */
interface ProtocolDefinition {
  readonly id: string;
  readonly label: string;
  readonly deprecated?: string;
}

const PROTOCOLS: readonly ProtocolDefinition[] = Object.freeze([
  { id: 'SSLv2', label: 'SSL 2.0', deprecated: 'P1' },
  { id: 'SSLv3', label: 'SSL 3.0', deprecated: 'P1' },
  { id: 'TLS1', label: 'TLS 1.0', deprecated: 'P2' },
  { id: 'TLS1_1', label: 'TLS 1.1', deprecated: 'P2' },
  { id: 'TLS1_2', label: 'TLS 1.2' },
  { id: 'TLS1_3', label: 'TLS 1.3' },
]);
const PROTOCOL_STATE_ORDER: readonly string[] =
  Object.freeze(['offered', 'anomaly', 'unknown', 'likely-not-offered', 'not-offered']);

/** プロトコル1種の判定状態。 */
interface ProtocolStateInfo {
  readonly state: string;
  readonly anomaly: boolean;
  readonly findings: readonly string[];
}

// 判定は重大度ではなく判定文で行う（TLS1 の "not offered" は INFO であり OK ではない）。文言は testssl.sh の run_protocols に従う。
function protocolEntryState({ severity, finding }: { readonly severity: string; readonly finding: string }): { state: string; anomaly?: boolean } {
  const text = finding.trim().toLowerCase();
  if (!KNOWN_SEVERITIES.has(severity) || severity === 'WARN') {
    // WARN はローカルの非対応・ソケットの問題などの判定不能。STARTTLS の平文化だけは応答の異常として扱う。
    return { state: /downgraded to starttls plaintext/.test(text) ? 'anomaly' : 'unknown' };
  }
  if (/^likely not offered\b/.test(text)) return { state: 'likely-not-offered' };
  if (/^(?:tlsv1\.\d is )?not offered\b/.test(text)) {
    return { state: 'not-offered', anomaly: severity === 'CRITICAL' || severity === 'HIGH' };
  }
  // 版の非互換（上位版で失敗し、下位版へ戻らない）。提供はしていないが、応答の異常として残す。
  if (/^connection failed rather than downgrading\b/.test(text)) return { state: 'not-offered', anomaly: true };
  if (/^(?:offered\b|vulnerable with \d+ ciphers|supported but couldn't detect a cipher)/.test(text)) return { state: 'offered' };
  if (/^(?:server responded with|strange, server)/.test(text)) return { state: 'anomaly' };
  return { state: 'unknown' };
}

function protocolStates(index: ReadonlyMap<string, readonly TestsslEntry[]>): Record<string, ProtocolStateInfo> {
  return Object.fromEntries(PROTOCOLS.map(({ id }): readonly [string, ProtocolStateInfo] => {
    const list = index.get(id) ?? [];
    const states = list.map(protocolEntryState);
    const state = PROTOCOL_STATE_ORDER.find((candidate) => states.some((s) => s.state === candidate)) ?? 'unknown';
    return [id, { state, anomaly: states.some((s) => s.anomaly === true), findings: list.map((e) => e.finding.trim()) }];
  }));
}

// ---- 暗号スイート ----

/** 暗号の区分（弱さの区分 bucket 付き）。 */
type CipherBucket = 'insecure' | 'tdes' | 'cbc';
interface CipherCategoryDefinition {
  readonly name: string;
  readonly label: string;
  readonly priority: string;
  readonly bucket: CipherBucket;
  readonly alias?: string;
}

/** 提供の有無の判定。 */
type OfferState = 'offered' | 'not-offered' | 'unknown';

/** parseCipherLine の戻り値。 */
export interface ParsedCipherLine {
  readonly protocol: string;
  readonly hex: string;
  readonly openssl: string;
  readonly kx: string | null;
  readonly enc: string | null | undefined;
  readonly bits: string | null;
  readonly rfc: string | null;
}

/** 個別暗号の集計行。 */
interface CipherEntry extends ParsedCipherLine {
  readonly severity: string;
  readonly bucket: string | null;
  readonly staticRsa: boolean;
  readonly staticDh: boolean;
}

/** cipherSummary の戻り値。 */
interface CipherSummary {
  readonly categories: Record<string, OfferState>;
  readonly ciphers: CipherEntry[];
  readonly fs: OfferState;
}

// testssl.sh の run_cipherlists の区分。AVERAGE は旧版の名前（現行は OBSOLETED）。
// bucket は同じ暗号を個別の一覧で数えたときの区分（一覧に現れていれば、区分の文を重ねない）。
const CIPHER_CATEGORIES: readonly CipherCategoryDefinition[] = Object.freeze([
  { name: 'NULL', label: 'NULL 暗号（暗号化なし）', priority: 'P1', bucket: 'insecure' },
  { name: 'aNULL', label: '匿名（認証なし）の暗号', priority: 'P1', bucket: 'insecure' },
  { name: 'EXPORT', label: 'EXPORT 暗号', priority: 'P1', bucket: 'insecure' },
  { name: 'LOW', label: '64 ビット・DES・RC2・RC4 などの弱い暗号', priority: 'P1', bucket: 'insecure' },
  { name: '3DES_IDEA', label: '3DES・IDEA', priority: 'P2', bucket: 'tdes' },
  { name: 'OBSOLETED', label: 'CBC 暗号（AEAD でない）', priority: 'P3', bucket: 'cbc', alias: 'AVERAGE' },
]);
// 個別の暗号の重大度は testssl.sh の get_cipher_quality に従う：CRITICAL＝NULL・EXPORT・匿名、HIGH＝RC4・DES、MEDIUM＝3DES、LOW＝CBC。
const CIPHER_BUCKETS: Readonly<Record<string, string>> =
  Object.freeze({ CRITICAL: 'insecure', HIGH: 'weak', MEDIUM: 'tdes', LOW: 'cbc' });
const CIPHER_ID = /^cipher-(ssl[23]|tls1(?:_[123])?)_(x[0-9a-f]{2,6})$/i;
const CIPHER_PROTOCOL = /^(?:SSLv[23]|TLSv1(?:\.[0-3])?)$/;
const OFFER_LABELS: Readonly<Record<OfferState, string>> =
  Object.freeze({ offered: '提供あり', 'not-offered': '提供なし', unknown: '未確認' });

// 暗号の行（例："TLSv1.2   xc02f   ECDHE-RSA-AES128-GCM-SHA256   ECDH 253   AESGCM   128   TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"）。
// 鍵交換は "ECDH 253" の 2 語のことも "RSA" の 1 語のこともあるので、先頭（版・番号・OpenSSL 名）と末尾（RFC 名）から読む。
export function parseCipherLine(text: unknown): ParsedCipherLine | null {
  const tokens = textOrEmpty(text).trim().split(/\s+/);
  if (tokens.length < 3 || !CIPHER_PROTOCOL.test(tokens[0] ?? '') || !/^x[0-9a-f]{2,6}$/i.test(tokens[1] ?? '')) return null;
  const lastToken: string | undefined = tokens.at(-1);
  const rfc = tokens.length > 3 && lastToken !== undefined && /^(?:TLS|SSL)_[A-Z0-9_]+$/.test(lastToken) ? lastToken : null;
  const rest = tokens.slice(3, rfc !== null ? -1 : undefined);
  const lastRest: string | undefined = rest.at(-1);
  const bits = rest.length >= 2 && lastRest !== undefined && /^\d+(?:,exp)?$/.test(lastRest) ? lastRest : null;
  return {
    protocol: tokens[0] ?? '',
    hex: (tokens[1] ?? '').toLowerCase(),
    openssl: tokens[2] ?? '',
    kx: bits !== null && rest.length >= 3 ? rest.slice(0, -2).join(' ') : null,
    enc: bits !== null ? rest.at(-2) : null,
    bits,
    rfc,
  };
}

function offerState(list: readonly TestsslEntry[] | undefined): OfferState {
  if (list === undefined || list.length === 0) return 'unknown';
  const states = list.map(({ severity, finding }) => {
    if (!KNOWN_SEVERITIES.has(severity) || severity === 'WARN') return 'unknown';
    if (/^not offered\b/i.test(finding.trim())) return 'not-offered';
    return /^offered\b/i.test(finding.trim()) ? 'offered' : 'unknown';
  });
  if (states.includes('offered')) return 'offered';
  return states.includes('unknown') ? 'unknown' : 'not-offered';
}

function cipherSummary(index: ReadonlyMap<string, readonly TestsslEntry[]>): CipherSummary {
  const categories: Record<string, OfferState> = Object.fromEntries(CIPHER_CATEGORIES.map(({ name, alias }): readonly [string, OfferState] => [
    name, offerState([...(index.get(`cipherlist_${name}`) ?? []), ...(alias !== undefined ? index.get(`cipherlist_${alias}`) ?? [] : [])]),
  ]));
  const ciphers: CipherEntry[] = [];
  for (const [id, list] of index) {
    if (!CIPHER_ID.test(id)) continue;
    for (const entry of list) {
      const parsed = parseCipherLine(entry.finding);
      if (!parsed) continue;
      const rfc = parsed.rfc ?? '';
      ciphers.push({
        ...parsed,
        severity: entry.severity,
        bucket: CIPHER_BUCKETS[entry.severity] ?? null,
        // 静的 RSA・静的 DH の鍵交換は前方秘匿性がない（RFC 9325 §4.1 は使わないよう求める）。
        staticRsa: rfc ? /^TLS_RSA_(?:WITH|EXPORT)/.test(rfc) : parsed.kx === 'RSA',
        staticDh: /^TLS_(?:DH|ECDH)_(?!anon)/.test(rfc),
      });
    }
  }
  const fsList = index.get('FS') ?? [];
  const fs: OfferState = fsList.some((e) => e.severity === 'OK' && /^offered\b/i.test(e.finding.trim())) ? 'offered'
    : fsList.some((e) => /no ciphers supporting forward secrecy/i.test(e.finding)) ? 'not-offered' : 'unknown';
  return { categories, ciphers, fs };
}

// ---- 証明書 ----

const HOST_CERT_SUFFIX = /^(.*?) <hostCert#(\d{1,2})>$/;
const CERT_FIELD = /^(?:cert(?:_[A-Za-z0-9]+)*|intermediate_cert(?:_[A-Za-z0-9]+)?(?: <#\d{1,2}>)?|OCSP_stapling|pwnedkeys|certs_list_ordering_problem)$/;
const INTERMEDIATE_FIELD = /^intermediate_cert(?:_(notAfter|expiration|chain))? <#(\d{1,2})>$/;

/** 証明書1件分の項目（番号付き）。 */
interface CertificateGroup {
  readonly number: number;
  readonly fields: Map<string, TestsslEntry[]>;
}

/** 中間証明書1件の要約。 */
interface IntermediateCert {
  readonly number: number;
  notAfter?: Date | null;
  expirationSeverity?: string;
  chain?: string;
}

// サーバー証明書が複数（RSA と ECDSA など）のとき、testssl は項目名の末尾に " <hostCert#N>" を付ける。証明書ごとにまとめる。
function certificateGroups(entries: readonly TestsslEntry[]): CertificateGroup[] {
  const groups = new Map<number, Map<string, TestsslEntry[]>>();
  for (const entry of entries) {
    const match = HOST_CERT_SUFFIX.exec(entry.id);
    const base = match?.[1] ?? entry.id;
    if (!CERT_FIELD.test(base)) continue;
    const number = match ? Number(match[2]) : 1;
    if (!groups.has(number)) groups.set(number, new Map());
    const fields = groups.get(number);
    if (!fields) continue;
    if (!fields.has(base)) fields.set(base, []);
    const list = fields.get(base);
    if (list) list.push(entry);
  }
  return [...groups.entries()].sort(([a], [b]) => a - b).map(([number, fields]) => ({ number, fields }));
}

function first(fields: ReadonlyMap<string, readonly TestsslEntry[]>, id: string): TestsslEntry | null {
  return fields.get(id)?.[0] ?? null;
}

function intermediatesOf(fields: ReadonlyMap<string, readonly TestsslEntry[]>): IntermediateCert[] {
  const byNumber = new Map<number, IntermediateCert>();
  for (const [id, list] of fields) {
    const match = INTERMEDIATE_FIELD.exec(id);
    if (!match) continue;
    const number = Number(match[2]);
    let item = byNumber.get(number);
    if (!item) {
      item = { number };
      byNumber.set(number, item);
    }
    const value = list[0];
    if (!value) continue;
    if (match[1] === 'notAfter') item.notAfter = parseTestsslDate(value.finding);
    if (match[1] === 'expiration') item.expirationSeverity = value.severity;
    if (match[1] === 'chain') item.chain = value.finding.trim();
  }
  return [...byNumber.values()].sort((a, b) => a.number - b.number);
}

function uriList(entry: TestsslEntry | null): string[] | null {
  if (!entry) return null;
  return entry.finding.split(/\s+|\\+n/).map((part) => part.trim()).filter((part) => /^(?:https?|ldap):\/\/\S+$/i.test(part));
}

// ---- 判定（1 接続先・1 証明書の単位）----

/** 判定結果1件（1接続先・1証明書の単位）。toTlsCheck へ渡す形。 */
export interface TlsVerdict {
  readonly status: TlsVerdictStatus;
  readonly priority: string | undefined;
  readonly observed: string;
  readonly evidence: readonly string[];
  readonly result: string | undefined;
  readonly revocationDowngraded?: boolean;
}

/** verdict の付加情報。 */
interface VerdictOptions {
  readonly priority?: string;
  readonly evidence?: readonly string[];
  readonly result?: string;
}

/** 優先度つきの問題文。 */
interface VerdictIssue {
  readonly priority: string;
  readonly text: string;
}

function verdict(status: TlsVerdictStatus, observed: string, { priority, evidence = [], result }: VerdictOptions = {}): TlsVerdict {
  return { status, priority: status === 'review' ? (priority ?? 'P3') : undefined, observed, evidence, result };
}

function topPriority(issues: readonly VerdictIssue[]): string {
  return issues.map((issue) => issue.priority).sort()[0] ?? '';
}

function protocolsVerdict(protocols: Readonly<Record<string, ProtocolStateInfo>>): TlsVerdict {
  const labelsWith = (predicate: (state: ProtocolStateInfo, protocol: ProtocolDefinition) => boolean) =>
    PROTOCOLS.filter((p) => predicate(protocols[p.id] ?? { state: 'unknown', anomaly: false, findings: [] }, p)).map((p) => p.label);
  const issues: VerdictIssue[] = [];
  for (const protocol of PROTOCOLS) {
    const state = protocols[protocol.id] ?? { state: 'unknown', anomaly: false, findings: [] };
    const deprecated = protocol.deprecated;
    if (deprecated !== undefined && deprecated !== '' && state.state === 'offered') {
      issues.push({ priority: deprecated, text: `非推奨の ${protocol.label} を提供しています。` });
    }
    if (deprecated !== undefined && deprecated !== '' && state.state === 'likely-not-offered') {
      issues.push({ priority: 'P3', text: `${protocol.label} は「提供なしの可能性が高い」との結果で、確定していません。` });
    }
    if (state.state === 'anomaly' || state.anomaly) {
      issues.push({ priority: 'P3', text: `${protocol.label} の応答に異常があります（${state.findings.join('、')}）。` });
    }
  }
  const absent = (state: string) => state === 'not-offered' || state === 'likely-not-offered';
  const tls12 = protocols['TLS1_2'] ?? { state: 'unknown', anomaly: false, findings: [] };
  const tls13 = protocols['TLS1_3'] ?? { state: 'unknown', anomaly: false, findings: [] };
  if (absent(tls12.state) && absent(tls13.state)) {
    issues.push({ priority: 'P1', text: 'TLS 1.2・TLS 1.3 のどちらも提供していません。' });
  } else if (tls12.state === 'offered' && absent(tls13.state)) {
    issues.push({ priority: 'P3', text: 'TLS 1.3 を提供していません。' });
  }
  const unknown = labelsWith((s) => s.state === 'unknown');
  const parts = [
    `提供あり: ${labelsWith((s) => s.state === 'offered').join('、') || 'なし'}`,
    `提供なし: ${labelsWith((s) => s.state === 'not-offered').join('、') || 'なし'}`,
  ];
  const likely = labelsWith((s) => s.state === 'likely-not-offered');
  if (likely.length) parts.push(`提供なしの可能性が高い（確定せず）: ${likely.join('、')}`);
  if (unknown.length) parts.push(`未確認: ${unknown.join('、')}`);
  const observed = parts.join(' ／ ');
  const unknownText = unknown.length
    ? [`${unknown.join('、')} の提供の有無を確認できませんでした（${PROTOCOLS.filter((p) => (protocols[p.id] ?? { state: 'unknown' }).state === 'unknown')
      .map((p) => `${p.id}: ${(protocols[p.id]?.findings ?? []).join('、') || '結果なし'}`).join('。')}）。`]
    : [];
  if (issues.length) return verdict('review', observed, { priority: topPriority(issues), evidence: [...issues.map((i) => i.text), ...unknownText] });
  if (unknown.length) return verdict('unverified', observed, { evidence: unknownText });
  return verdict('observed', observed, { evidence: ['非推奨のバージョンはすべて「提供なし」と判定され、TLS 1.2 以上を提供しています。'] });
}

function ciphersVerdict({ categories, ciphers, fs }: CipherSummary): TlsVerdict {
  const count = (predicate: (cipher: CipherEntry) => boolean) => ciphers.filter(predicate).length;
  const insecure = count((c) => c.bucket === 'insecure' || c.bucket === 'weak');
  const tdes = count((c) => c.bucket === 'tdes');
  const cbc = count((c) => c.bucket === 'cbc');
  const staticRsa = count((c) => c.staticRsa);
  const staticDh = count((c) => c.staticDh);
  const listed: Record<CipherBucket, number> = { insecure, tdes, cbc };
  const issues: VerdictIssue[] = [];
  for (const category of CIPHER_CATEGORIES) {
    // 区分で「提供あり」なのに個別の一覧に現れない場合も、区分の結果を問題として残す。
    if (categories[category.name] === 'offered' && !listed[category.bucket]) {
      issues.push({ priority: category.priority, text: `${category.label}を提供しています。` });
    }
  }
  if (insecure) issues.push({ priority: 'P1', text: `NULL・匿名・EXPORT・RC4・DES などの弱い暗号 ${String(insecure)} 件を提供しています。` });
  if (tdes) issues.push({ priority: 'P2', text: `3DES・IDEA の暗号 ${String(tdes)} 件を提供しています。` });
  if (cbc) issues.push({ priority: 'P3', text: `CBC 暗号（AEAD でない）${String(cbc)} 件を提供しています。` });
  if (staticRsa) issues.push({ priority: 'P3', text: `静的 RSA 鍵交換（前方秘匿性なし）の暗号 ${String(staticRsa)} 件を提供しています。` });
  if (staticDh) issues.push({ priority: 'P3', text: `静的 DH・ECDH 鍵交換（前方秘匿性なし）の暗号 ${String(staticDh)} 件を提供しています。` });
  if (fs === 'not-offered') issues.push({ priority: 'P2', text: '前方秘匿性（FS）のある暗号を提供していません。' });

  const unknownCategories = CIPHER_CATEGORIES.filter((c) => categories[c.name] === 'unknown').map((c) => c.label);
  const byProtocol = [...new Set(ciphers.map((c) => c.protocol))].sort().reverse()
    .map((protocol) => `${protocol} ${String(ciphers.filter((c) => c.protocol === protocol).length)}`).join('、');
  const observed = ciphers.length
    ? [`提供 ${String(ciphers.length)} 件（${byProtocol}）`, `弱い暗号 ${String(insecure)} 件`, `3DES・IDEA ${String(tdes)} 件`, `CBC（AEAD でない）${String(cbc)} 件`,
      `静的 RSA 鍵交換 ${String(staticRsa)} 件`, `前方秘匿性: ${OFFER_LABELS[fs]}`].join(' ／ ')
    : ['個別の暗号の一覧なし', ...CIPHER_CATEGORIES.map((c) => `${c.name}: ${OFFER_LABELS[categories[c.name] ?? 'unknown']}`),
      `前方秘匿性: ${OFFER_LABELS[fs]}`].join(' ／ ');
  const unknownText = unknownCategories.length ? [`次の区分の提供の有無を確認できませんでした: ${unknownCategories.join('、')}。`] : [];
  if (issues.length) return verdict('review', observed, { priority: topPriority(issues), evidence: [...issues.map((i) => i.text), ...unknownText] });
  if (unknownCategories.length || fs === 'unknown') {
    return verdict('unverified', observed, { evidence: unknownText.length ? unknownText : ['前方秘匿性（FS）の結果を確認できませんでした。'] });
  }
  return verdict('observed', observed, { evidence: ['弱い暗号・CBC 暗号・静的な鍵交換の提供はなく、前方秘匿性のある暗号を提供しています。'] });
}

function chainVerdict(fields: ReadonlyMap<string, readonly TestsslEntry[]>): TlsVerdict {
  const chain = fields.get('cert_chain_of_trust') ?? [];
  const partial = chain.find((e) => e.severity === 'CRITICAL' && /^some certificate trust checks failed/i.test(e.finding.trim()));
  const failed = chain.find((e) => e.severity === 'CRITICAL' && e !== partial);
  const passed = chain.some((e) => e.severity === 'OK' && /^passed\b/i.test(e.finding.trim()));
  const issues: VerdictIssue[] = [];
  if (failed) issues.push({ priority: 'P1', text: `信頼チェーンの検証に失敗しました（${failed.finding.trim()}）。` });
  if (partial) issues.push({ priority: 'P2', text: `一部の信頼ストアで検証に失敗しました（${partial.finding.trim()}）。` });
  if (/^selfsigned$/i.test(first(fields, 'cert_caIssuers')?.finding.trim() ?? '')) issues.push({ priority: 'P1', text: '自己署名の証明書です。' });
  if (first(fields, 'intermediate_cert_badOCSP')?.severity === 'MEDIUM') {
    issues.push({ priority: 'P3', text: '中間証明書に OCSP 署名用の拡張鍵用途があります。' });
  }
  if (/^yes$/i.test(first(fields, 'certs_list_ordering_problem')?.finding.trim() ?? '')) {
    issues.push({ priority: 'P3', text: 'サーバーが送る証明書の順序に問題があります。' });
  }
  const path = intermediatesOf(fields).map((i) => i.chain).filter((value): value is string => Boolean(value));
  const issuer = first(fields, 'cert_caIssuers')?.finding.trim();
  const observed = [
    `検証: ${failed ? '失敗' : partial ? '一部の信頼ストアで失敗' : passed ? '成功' : '未確認'}`,
    issuer !== undefined && issuer !== '' ? `発行元: ${issuer}` : null,
    path.length ? `中間証明書: ${path.join(' ／ ')}` : null,
  ].filter(Boolean).join(' ／ ');
  if (issues.length) return verdict('review', observed, { priority: topPriority(issues), evidence: issues.map((i) => i.text) });
  if (!passed) {
    const warnings = chain.filter((e) => e.severity === 'WARN').map((e) => e.finding.trim());
    return verdict('unverified', observed, { evidence: [`信頼チェーンの検証結果がありません${warnings.length ? `（${warnings.join('、')}）` : ''}。`] });
  }
  return verdict('observed', observed, { evidence: ['testssl.sh が同梱する信頼ストアのすべてで、サーバー証明書から信頼済みルートまでの検証に成功しました。'] });
}

function daysUntil(date: Date, now: Date): number {
  return Math.floor((date.getTime() - now.getTime()) / DAY_MS);
}

// 期限の閾値は簡易診断（evaluate.mjs の evaluateCert）と同じ関数で決める：60 日以上は問題なし、30〜59 日・30 日未満・期限切れは要確認。
function expiryIssue(label: string, validTo: Date, now: Date): VerdictIssue | null {
  const { grade } = evaluateCert({ validTo }, now);
  if (grade === 'D') return { priority: 'P1', text: `${label}は期限切れです。` };
  if (grade === 'C') return { priority: 'P2', text: `${label}の期限まで残り ${String(daysUntil(validTo, now))} 日です（30 日未満）。` };
  if (grade === 'B') return { priority: 'P3', text: `${label}の期限まで残り ${String(daysUntil(validTo, now))} 日です（60 日未満）。` };
  return null;
}

function expiryVerdict(fields: ReadonlyMap<string, readonly TestsslEntry[]>, now: Date): TlsVerdict {
  const notAfter = parseTestsslDate(first(fields, 'cert_notAfter')?.finding);
  const notBefore = parseTestsslDate(first(fields, 'cert_notBefore')?.finding);
  const intermediates = intermediatesOf(fields);
  const issues: VerdictIssue[] = [];
  const unknown: string[] = [];
  if (!notAfter) unknown.push('サーバー証明書の有効期限を読み取れませんでした。');
  if (notBefore && now.getTime() < notBefore.getTime()) issues.push({ priority: 'P1', text: `サーバー証明書は有効期間の開始前です（開始 ${formatUtc(notBefore)}）。` });
  if (notAfter) {
    const issue = expiryIssue('サーバー証明書', notAfter, now);
    if (issue) issues.push(issue);
  }
  for (const item of intermediates) {
    const label = `中間証明書 #${String(item.number)}`;
    if (item.notAfter) {
      const issue = expiryIssue(label, item.notAfter, now);
      if (issue) issues.push(issue);
    } else if (item.expirationSeverity === 'CRITICAL') {
      issues.push({ priority: 'P1', text: `${label}は期限切れです。` });
    } else {
      unknown.push(`${label}の有効期限を読み取れませんでした。`);
    }
  }
  const earliest = intermediates.map((i) => i.notAfter)
    .filter((date): date is Date => date instanceof Date)
    .sort((a, b) => a.getTime() - b.getTime())[0];
  const observed = [
    notAfter ? `サーバー証明書: ${formatUtc(notAfter)} まで（残り ${String(daysUntil(notAfter, now))} 日）` : 'サーバー証明書: 有効期限は未確認',
    intermediates.length ? `中間証明書 ${String(intermediates.length)} 件: ${earliest ? `最短 ${formatUtc(earliest)} まで` : '有効期限は未確認'}` : null,
  ].filter(Boolean).join(' ／ ');
  if (issues.length) return verdict('review', observed, { priority: topPriority(issues), evidence: [...issues.map((i) => i.text), ...unknown] });
  if (unknown.length) return verdict('unverified', observed, { evidence: unknown });
  return verdict('observed', observed, { evidence: ['サーバー証明書と中間証明書は有効期間内で、残りは 60 日以上です。'] });
}

function hostnameVerdict(fields: ReadonlyMap<string, readonly TestsslEntry[]>, { ipTarget }: { readonly ipTarget: boolean }): TlsVerdict {
  const san = first(fields, 'cert_subjectAltName')?.finding.trim();
  const trust = (fields.get('cert_trust') ?? []).map((e) => ({ severity: e.severity, text: e.finding.trim() }));
  const observed = [
    san !== undefined && san !== '' ? `SAN: ${san.split(/\s+/).join('、')}` : 'SAN: 未確認',
    trust.length ? `testssl の判定: ${trust.map((t) => t.text).join('、')}` : null,
  ].filter(Boolean).join(' ／ ');
  if (ipTarget) {
    return verdict('unverified', observed, { evidence: ['testssl の対象がホスト名ではなく IP アドレスのため、ホスト名の一致を判定できません。'] });
  }
  // 判定文の先頭が SNI ありの結果、括弧内が SNI なしの結果（testssl.sh の certificate_info）。先頭だけで判定する。
  if (trust.some((t) => /^certificate does not match supplied uri/i.test(t.text))) {
    return verdict('review', observed, { priority: 'P1', evidence: ['証明書の名前が診断対象のホスト名と一致しません。'] });
  }
  if (trust.some((t) => /^via cn\b/i.test(t.text))) {
    return verdict('review', observed, { priority: 'P2', evidence: ['ホスト名は CN だけで一致し、SAN には含まれていません。'] });
  }
  if (trust.some((t) => t.severity === 'OK' && /^ok via\b/i.test(t.text))) {
    const sniOnly = trust.some((t) => /sni mandatory/i.test(t.text));
    return verdict('observed', observed, {
      evidence: [`診断対象のホスト名が証明書の SAN と一致しました${sniOnly ? '（SNI なしの接続では別の証明書が返ります）' : ''}。`],
    });
  }
  return verdict('unverified', observed, { evidence: ['ホスト名の一致の判定結果がありません。'] });
}

const REVOCATION_ORDER: readonly string[] =
  Object.freeze(['not-revoked', 'not-checked', 'check-failed', 'no-revocation-info', 'revoked']);

/** 失効照会の結果区分。 */
type RevocationOutcome = 'revoked' | 'not-revoked' | 'error';

/** OCSP stapling 応答の状態区分。 */
type StaplingState = 'offered' | 'not-offered' | 'error' | 'unknown';

function revocationOutcome({ severity, finding }: { readonly severity: string; readonly finding: string }): RevocationOutcome {
  const text = finding.trim();
  if (severity === 'CRITICAL' && /^revoked$/i.test(text)) return 'revoked';
  if (severity === 'OK' && /^not revoked$/i.test(text)) return 'not-revoked';
  return 'error';
}

// testssl は信頼ストアのどれか一つで検証に成功すれば（GOOD_CA_BUNDLE が決まれば）失効を照会する。
// 照会を省くのは、全ストアで失敗した場合（自己署名・発行元の除外を含む）だけ。一部のストアだけの失敗や順序の問題では省かない。
function chainBlocksRevocation(fields: ReadonlyMap<string, readonly TestsslEntry[]>): boolean {
  return (fields.get('cert_chain_of_trust') ?? []).some((e) => e.severity === 'CRITICAL'
    && !/^some certificate trust checks failed/i.test(e.finding.trim()));
}

// 保存 CRL（オフライン）の証跡。呼び出し側（modes.mjs の runTls）が manifest のローカルファイルだけから作り、
// web-revocation.mjs の verifyCrlRevocation で判定した結果を provenance（CRL SHA-256・期間・検証器）とともに渡す。
// offlineCrl は単一結果・証明書番号で並べた配列・番号をキーにした Map／レコードのいずれか。未指定なら従来どおり。
function offlineForCert(offlineCrl: unknown, certNumber: number): unknown {
  if (offlineCrl == null) return null;
  if (offlineCrl instanceof Map) {
    const mapValue: ReadonlyMap<unknown, unknown> = offlineCrl;
    return mapValue.get(certNumber) ?? mapValue.get(String(certNumber)) ?? null;
  }
  if (Array.isArray(offlineCrl)) {
    const list: readonly unknown[] = offlineCrl;
    return list[certNumber - 1] ?? null;
  }
  if (isRecord(offlineCrl)) {
    if (Object.hasOwn(offlineCrl, String(certNumber))) return offlineCrl[String(certNumber)] ?? null;
    return typeof offlineCrl['status'] === 'string' && certNumber === 1 ? offlineCrl : null;
  }
  // 形の壊れた証跡もそのまま渡し、normalizeOfflineCrl で unknown に倒させる。
  return certNumber === 1 ? offlineCrl : null;
}

function offlineInstant(value: unknown): string | null {
  if (value instanceof Date) return Number.isFinite(value.getTime()) ? value.toISOString() : null;
  return typeof value === 'string' && value ? value : null;
}

/** 保存 CRL（オフライン）証跡の正規化形。 */
interface NormalizedOfflineCrl {
  readonly status: 'good' | 'revoked' | 'unknown';
  readonly reasons: readonly string[];
  readonly evidence: readonly string[];
  readonly crlSha256?: string | null;
  readonly rootsSha256?: string | null;
  readonly thisUpdate?: string | null;
  readonly nextUpdate?: string | null;
  readonly verifier?: string | null;
}

// 形の壊れた証跡は unknown に倒す（good にはしない）。reasons／evidence は文字列だけを残す。
function normalizeOfflineCrl(raw: unknown): NormalizedOfflineCrl | null {
  if (raw == null) return null;
  if (!isRecord(raw)) {
    return { status: 'unknown', reasons: ['evidence-missing'], evidence: ['保存CRL（オフライン）の証跡を判読できませんでした。'] };
  }
  const reasonsValue: unknown = raw['reasons'];
  const reasons: string[] = Array.isArray(reasonsValue)
    ? reasonsValue.filter((entry: unknown): entry is string => typeof entry === 'string' && entry.length > 0)
    : [];
  const evidenceValue: unknown = raw['evidence'];
  const evidence: string[] = Array.isArray(evidenceValue)
    ? evidenceValue.filter((entry: unknown): entry is string => typeof entry === 'string' && entry.length > 0)
    : typeof evidenceValue === 'string' && evidenceValue ? [evidenceValue] : [];
  const statusValue: unknown = raw['status'];
  const crlSha256Value: unknown = raw['crlSha256'];
  const rootsSha256Value: unknown = raw['rootsSha256'];
  const verifierValue: unknown = raw['verifier'];
  return {
    status: statusValue === 'good' || statusValue === 'revoked' ? statusValue : 'unknown',
    reasons,
    evidence,
    crlSha256: typeof crlSha256Value === 'string' ? crlSha256Value : null,
    rootsSha256: typeof rootsSha256Value === 'string' ? rootsSha256Value : null,
    thisUpdate: offlineInstant(raw['thisUpdate']),
    nextUpdate: offlineInstant(raw['nextUpdate']),
    verifier: typeof verifierValue === 'string' && verifierValue ? verifierValue : null,
  };
}

const OFFLINE_STATUS_LABEL: Readonly<Record<'revoked' | 'unknown', string>> =
  Object.freeze({ revoked: '失効あり', unknown: '未確認' });

// 証跡の表示は結論ではなく内容で示す。判定に使わなかった good は「未使用」と明示する（F2）。
function offlineSegment(offline: NormalizedOfflineCrl, applied: boolean): string {
  const label: string = offline.status === 'good'
    ? (applied ? '掲載なし（検証済みCRL）' : '証跡あり（この判定では未使用）')
    : OFFLINE_STATUS_LABEL[offline.status];
  const parts = [`保存CRL（オフライン）: ${label}`];
  if (offline.crlSha256 !== null && offline.crlSha256 !== undefined && offline.crlSha256 !== '') parts.push(`CRL SHA-256 ${offline.crlSha256}`);
  if (offline.thisUpdate !== null && offline.thisUpdate !== undefined && offline.thisUpdate !== '') parts.push(`thisUpdate ${offline.thisUpdate}`);
  if (offline.nextUpdate !== null && offline.nextUpdate !== undefined && offline.nextUpdate !== '') parts.push(`nextUpdate ${offline.nextUpdate}`);
  return parts.join(' ／ ');
}

// 判定に使わなかった good の証跡文は断定のまま載せない。「未使用」と示し、断定節を落とす（W3-348 R2）。
function offlineEvidenceLines(offline: NormalizedOfflineCrl | null, applied: boolean): string[] {
  if (!offline) return [];
  const unusedGood = offline.status === 'good' && !applied;
  const lines = offline.evidence.map((line) => !unusedGood ? line
    : `保存CRL証跡（この判定では未使用）: ${line
      .replace(/は掲載されていないため失効なしと判定しました。?/, 'には掲載されていませんでした。')
      .replace(/の失効なしを示しているため失効なしと判定しました。?/, 'の失効なしを示していました。')}`);
  const provenance: string[] = [];
  if (offline.crlSha256 !== null && offline.crlSha256 !== undefined && offline.crlSha256 !== '') provenance.push(`保存CRL SHA-256 ${offline.crlSha256}`);
  if (offline.rootsSha256 !== null && offline.rootsSha256 !== undefined && offline.rootsSha256 !== '') provenance.push(`ルート SHA-256 ${offline.rootsSha256}`);
  if (offline.thisUpdate !== null && offline.thisUpdate !== undefined && offline.thisUpdate !== '' && offline.nextUpdate !== null && offline.nextUpdate !== undefined && offline.nextUpdate !== '') provenance.push(`CRL 有効期間 thisUpdate ${offline.thisUpdate}〜nextUpdate ${offline.nextUpdate}`);
  if (offline.verifier !== null && offline.verifier !== undefined && offline.verifier !== '') provenance.push(`検証器 ${offline.verifier}`);
  if (provenance.length) lines.push(`${provenance.join('、')}。`);
  if (offline.status === 'unknown' && offline.reasons.length) lines.push(`保存CRL（オフライン）: ${offline.reasons.join('、')}`);
  return lines;
}

// 失効なしの根拠は Securi ではなく testssl.sh の判定である（F3）。
function testsslNotRevokedLines(methods: readonly string[]): string[] {
  return methods.map((method) => method === 'OCSP stapling'
    ? 'testssl.sh が OCSP stapling 応答の署名・対象・有効期間を確認し、リーフ証明書は失効していないと判定しました（走査時点）。'
    : `testssl.sh が ${method} で照会し、リーフ証明書は失効していないと判定しました（走査時点）。`);
}

/** revocationVerdict の付加情報。 */
interface RevocationVerdictOptions {
  readonly phoneOut: boolean;
  readonly chainBlocked: boolean;
  readonly expired: boolean;
  readonly offlineCrl: unknown;
}

// 失効の照会は testssl の check_revocation_crl・check_revocation_ocsp が行う。照会の結果は cert_crlRevoked・cert_ocspRevoked。
// - OCSP stapling の応答（サーバーが送るもの）は、外部へ通信せずに検証される。
// - CA への照会（CRL の取得・OCSP の問い合わせ）は --phone-out のときだけ行われる。--phone-out は pwnedkeys.com と
//   hstspreload.org にも照会するため、既定では使わない（pwnedkeys の項目の有無で、照会が有効だったかを判断する）。
// - 全ストアで信頼チェーンの検証に失敗した証明書と期限切れの証明書は、testssl が照会を省く。中間証明書の失効は確認しない。
// - offlineCrl があれば保存 CRL（オフライン）と統合する。失効はどちらか一方でも要確認（P1）。
//   保存 CRL の good は、期限切れ証明書では未確認に落とし、配布先のない証明書（no-revocation-info）では使わない。
//   保存 CRL の unknown は既存の判定を変えず、理由だけを証跡に足す。未指定のときの出力は従来どおり。
function revocationVerdict(fields: ReadonlyMap<string, readonly TestsslEntry[]>, { phoneOut, chainBlocked, expired, offlineCrl }: RevocationVerdictOptions): TlsVerdict {
  const offline = normalizeOfflineCrl(offlineCrl);
  const results = [
    ...(fields.get('cert_ocspRevoked') ?? []).map((entry) => ({ method: phoneOut ? 'OCSP' : 'OCSP stapling', entry })),
    ...(fields.get('cert_crlRevoked') ?? []).map((entry) => ({ method: 'CRL', entry })),
  ].map((r) => ({ ...r, outcome: revocationOutcome(r.entry) }));
  const crl = uriList(first(fields, 'cert_crlDistributionPoints'));
  const ocsp = uriList(first(fields, 'cert_ocspURL'));
  const staplingEntry = first(fields, 'OCSP_stapling');
  const stapling: StaplingState = !staplingEntry ? 'unknown' : staplingEntry.severity === 'WARN' ? 'error'
    : /^offered$/i.test(staplingEntry.finding.trim()) ? 'offered' : /^not offered$/i.test(staplingEntry.finding.trim()) ? 'not-offered' : 'unknown';
  const mustStapleBroken = first(fields, 'cert_mustStapleExtension')?.severity === 'HIGH';
  const noInfo = /neither crl nor ocsp uri/i.test(first(fields, 'cert_revocation')?.finding ?? '');

  const byOutcome = (outcome: string) => results.filter((r) => r.outcome === outcome);
  const methodsOf = (outcome: string) => [...new Set(byOutcome(outcome).map((r) => r.method))].join('・');
  const result: string = byOutcome('revoked').length ? 'revoked'
    : byOutcome('not-revoked').length ? 'not-revoked'
      : byOutcome('error').length ? 'check-failed'
        : noInfo ? 'no-revocation-info' : 'not-checked';
  const resultMethods = methodsOf(result === 'check-failed' ? 'error' : result);
  const crlDpUsed = Array.isArray(crl) && crl.length > 0;
  const offlineGoodApplies = offline?.status === 'good' && !expired
    && !(result === 'no-revocation-info' && !crlDpUsed);
  const mergedResult: string = offline?.status === 'revoked' || result === 'revoked' ? 'revoked'
    : offline?.status === 'good' && expired ? 'not-checked'
      : offlineGoodApplies ? 'not-revoked' : result;
  const errors = byOutcome('error').map((r) => `${r.method} の照会に失敗しました（${r.entry.finding.trim() || '理由なし'}）。`);
  const notRevokedMethods = [...new Set(byOutcome('not-revoked').map((r) => r.method))];
  const headlineLabel: string = mergedResult === 'not-revoked' ? '失効なし（確認済み・リーフのみ）' : REVOCATION_RESULTS[mergedResult] ?? mergedResult;
  const offlineApplied = offlineGoodApplies && result !== 'revoked';
  const staplingLabels: Readonly<Record<StaplingState, string>> =
    Object.freeze({ offered: 'あり', 'not-offered': 'なし', error: '応答に問題あり', unknown: '未確認' });
  const observed = [
    `結果: ${headlineLabel}${mergedResult === result && resultMethods ? `（${resultMethods}）` : ''}${mergedResult === 'not-revoked' && errors.length ? '（一部照会失敗あり）' : ''}`,
    ...(mustStapleBroken && mergedResult === 'not-revoked' ? ['要確認: OCSP stapling 必須だが応答なし'] : []),
    `CRL 配布点: ${crl === null ? '未確認' : crl.length ? crl.join('、') : '証明書になし'}`,
    `OCSP: ${ocsp === null ? '未確認' : ocsp.length ? ocsp.join('、') : '証明書に URL なし（OCSP による確認は対象外）'}`,
    `OCSP stapling: ${staplingLabels[stapling]}`,
    ...(offline ? [offlineSegment(offline, offlineApplied)] : []),
  ].join(' ／ ');
  const notes: string[] = ['中間証明書の失効は確認していません。'];
  if (mustStapleBroken) notes.unshift('証明書は OCSP stapling を必須としていますが、サーバーは stapling の応答を返していません。');
  if (stapling === 'error') notes.unshift(`OCSP stapling の応答に問題があります（${staplingEntry ? staplingEntry.finding.trim() : ''}）。`);

  const offlineLines = offlineEvidenceLines(offline, offlineApplied);
  if (offline?.status === 'revoked' || result === 'revoked') {
    const evidence = [
      ...(offline?.status === 'revoked' ? ['保存CRL（オフライン）で失効が確認されました。', ...offlineLines] : []),
      ...(result === 'revoked' ? [`${methodsOf('revoked')} で失効が確認されました。`] : []),
      ...errors, ...notes,
    ];
    return verdict('review', observed, { priority: 'P1', result: 'revoked', evidence });
  }
  if (offline?.status === 'good' && expired) {
    return verdict('unverified', observed, {
      result: 'not-checked',
      evidence: ['期限切れの証明書は保存CRL（オフライン）でも失効なしとは判定しません。', ...offlineLines, ...errors, ...notes],
    });
  }
  if (offlineGoodApplies) {
    const evidence = [
      '署名検証済みで有効期間内の保存CRLに対象サーバー証明書の掲載がなく、失効していないと判定しました。中間証明書は対象外です。',
      ...(result === 'not-revoked' ? testsslNotRevokedLines(notRevokedMethods) : []),
      ...offlineLines, ...errors, ...notes,
    ];
    return mustStapleBroken
      ? verdict('review', observed, { priority: 'P2', result: 'not-revoked', evidence })
      : verdict('observed', observed, { result: 'not-revoked', evidence });
  }
  if (result === 'not-revoked') {
    const evidence = [...testsslNotRevokedLines(notRevokedMethods), ...errors, ...offlineLines, ...notes];
    return mustStapleBroken ? verdict('review', observed, { priority: 'P2', result, evidence }) : verdict('observed', observed, { result, evidence });
  }
  if (result === 'no-revocation-info' || mustStapleBroken) {
    const evidence = [
      ...(noInfo ? ['証明書に CRL 配布点も OCSP の URL もありません。'] : []),
      ...(offline?.status === 'good' ? ['保存CRL（オフライン）の証跡があっても、配布先のない証明書には使いません。'] : []),
      ...errors, ...offlineLines, ...notes,
    ];
    return verdict('review', observed, { priority: 'P2', result, evidence });
  }
  const reasons: string[] = [];
  if (result === 'check-failed') reasons.push(...errors);
  if (chainBlocked) reasons.push('すべての信頼ストアで信頼チェーンの検証に失敗したため、testssl は失効を照会しません。');
  if (expired) reasons.push('期限切れの証明書は testssl の失効照会の対象外です。');
  // OCSP の URL がない証明書では stapling も成り立たない。改善できる不備のように書かず、対象外であることを書く。
  if (ocsp?.length === 0) reasons.push('証明書に OCSP の URL がないため、OCSP（stapling を含む）による確認は対象外です。');
  else if (stapling === 'not-offered' || stapling === 'error') reasons.push('サーバーは OCSP stapling の応答を返していません。');
  if (!phoneOut) reasons.push('CA への照会（CRL の取得・OCSP の問い合わせ）は、第三者への通信を伴うため実行していません（testssl の --phone-out は無効）。');
  else if (result === 'not-checked') reasons.push('CA への照会を有効にして実行しましたが、照会の結果がありません。');
  return verdict('unverified', observed, { result, evidence: [...reasons, ...offlineLines, ...notes] });
}

// ---- まとめ ----

function combine(parts: readonly { readonly label: string; readonly verdict: TlsVerdict }[]): TlsVerdict {
  const firstPart = parts[0];
  if (parts.length === 1 && firstPart) return firstPart.verdict;
  const verdicts = parts.map((p) => p.verdict);
  const status: TlsVerdictStatus = verdicts.reduce<TlsVerdictStatus>((worst, v) => (STATUS_RANK[v.status] > STATUS_RANK[worst] ? v.status : worst), 'observed');
  const results = verdicts.map((v) => v.result).filter((value): value is string => typeof value === 'string' && value.length > 0);
  return {
    status,
    priority: status === 'review' ? verdicts.map((v) => v.priority).filter(Boolean).sort()[0] ?? 'P3' : undefined,
    observed: parts.map((p) => `${p.label}: ${p.verdict.observed}`).join(' ／ '),
    evidence: [...new Set(parts.flatMap((p) => p.verdict.evidence.map((text) => `${p.label}: ${text}`)))],
    result: results.length ? results.reduce((a, b) => (REVOCATION_ORDER.indexOf(b) > REVOCATION_ORDER.indexOf(a) ? b : a)) : undefined,
  };
}

// 未完了の走査・不正な項目・古い結果では、「問題なし」（observed）を未確認に下げる。見つかった問題（review）は残す。
// ただし理由がある場合は、review の失効なしでも「確認済み」の見出しと断定文を残さない（W3-348 R1）。
// 鮮度・完全性の条件を満たす must-staple の要確認（F5）は理由なしのため対象外で、見出しは確認済みのまま残る。
function failClosed(item: TlsVerdict, reasons: readonly string[]): TlsVerdict {
  if (!reasons.length) return item;
  // 格下げ時は「確認済み」の見出しと断定文を残さず、条件未達のため判定しない形に書き換える（F1）。
  const demote = (text: string) => text
    .replace(/失効していないと判定しました（走査時点）。/g, '失効していないという走査時点の結果でしたが、鮮度・完全性の条件未達のため現在の状態としては確認済みとしません。')
    .replace(/失効していないと判定しました。/g, '失効していないという結果でしたが、鮮度・完全性の条件未達のため現在の状態としては確認済みとしません。')
    .replace(/失効していないことを確認しました。/g, '失効していないという結果でしたが、鮮度・完全性の条件未達のため現在の状態としては確認済みとしません。')
    .replace(/は掲載されていないため失効なしと判定しました。/g, 'は掲載されていないという結果でしたが、鮮度・完全性の条件未達のため現在の状態としては確認済みとしません。')
    .replace(/の失効なしを示しているため失効なしと判定しました。/g, 'の失効なしを示していたという結果でしたが、鮮度・完全性の条件未達のため現在の状態としては確認済みとしません。');
  const rewriteHeadline = (text: string) => text
    .replace(/失効なし（確認済み[^）]*）/g, '未確認（鮮度・完全性の条件未達のため失効状態は判定しません）');
  const notRevoked = item.result === 'not-revoked';
  if (item.status === 'observed') {
    return {
      ...item,
      status: 'unverified',
      priority: undefined,
      observed: notRevoked ? rewriteHeadline(item.observed) : item.observed,
      evidence: [...reasons, ...item.evidence.map((text) => (notRevoked ? demote(text) : text))],
    };
  }
  // review・unverified は状態と優先度を変えない。複数証明書で一部だけ失効なしの場合も含め、
  // 「確認済み」の断定が残る箇所は理由がある限り書き換える。resultLabel の側も未確認にする（revocationDowngraded）。
  return {
    ...item,
    ...(notRevoked && { revocationDowngraded: true }),
    observed: rewriteHeadline(item.observed),
    evidence: [...item.evidence.map(demote), ...reasons],
  };
}

/** 証明書グループにチェーン判定を付けた形。 */
interface CertificateWithChain extends CertificateGroup {
  readonly chain: TlsVerdict;
}

/** endpointVerdicts の付加情報。 */
interface EndpointVerdictsOptions {
  readonly now: Date;
  readonly phoneOut: boolean;
  readonly ipTarget: boolean;
  readonly offlineCrl: unknown;
}

function endpointVerdicts(endpoint: { readonly entries: readonly TestsslEntry[] }, { now, phoneOut, ipTarget, offlineCrl }: EndpointVerdictsOptions): Record<string, TlsVerdict> {
  const index = indexById(endpoint.entries);
  const certs: CertificateWithChain[] = certificateGroups(endpoint.entries).map((cert) => ({ ...cert, chain: chainVerdict(cert.fields) }));
  const certPart = (make: (cert: CertificateWithChain) => TlsVerdict, extra: { readonly result?: string } = {}): TlsVerdict => (certs.length
    ? combine(certs.map((cert) => ({ label: `証明書 #${String(cert.number)}`, verdict: make(cert) })))
    : verdict('unverified', '証明書の結果なし', { ...extra, evidence: ['testssl の結果に証明書の項目がありません。'] }));
  const result: Record<string, TlsVerdict> = {
    'tls-protocols': protocolsVerdict(protocolStates(index)),
    'tls-cipher-suites': ciphersVerdict(cipherSummary(index)),
    'tls-cert-chain': certPart((cert) => cert.chain),
    'tls-cert-expiry': certPart((cert) => expiryVerdict(cert.fields, now)),
    'tls-cert-hostname': certPart((cert) => hostnameVerdict(cert.fields, { ipTarget })),
    'tls-revocation': certPart((cert) => {
      const notAfter = parseTestsslDate(first(cert.fields, 'cert_notAfter')?.finding);
      return revocationVerdict(cert.fields, {
        phoneOut, chainBlocked: chainBlocksRevocation(cert.fields), expired: Boolean(notAfter) && notAfter !== null && notAfter.getTime() < now.getTime(),
        offlineCrl: offlineForCert(offlineCrl, cert.number),
      });
    }, { result: 'not-checked' }),
  };
  return result;
}

/** assessTestssl の付加情報。 */
export interface AssessTestsslOptions {
  readonly host?: unknown;
  readonly now?: Date;
  readonly scannedAt?: Date;
  readonly maxAgeMs?: number;
  readonly inputError?: unknown;
  readonly offlineCrl?: unknown;
  readonly version?: string;
}

/** 接続先1件の判定結果の組。 */
export interface TestsslEndpointAssessment {
  readonly label: string;
  readonly verdicts: Record<string, TlsVerdict>;
}

/** assessTestssl の戻り値。blocker がある場合は判定不能。 */
export type TestsslAssessment =
  | { readonly blocker: string }
  | {
    readonly blocker: null;
    readonly scan: TestsslScanState;
    readonly phoneOut: boolean;
    readonly endpoints: readonly TestsslEndpointAssessment[];
    readonly reasons: readonly string[];
  };

// testssl の結果を判定する。host は診断対象のホスト名（出力の取り違えを防ぐ）。now は判定の時刻、scannedAt は testssl の実行時刻。
// inputError は出力ファイルを読めなかった理由（例：出力ファイルなし）。渡すと全項目を未確認にし、その理由を書く。
// offlineCrl は保存 CRL（オフライン）の判定結果。省略すると従来どおり testssl の結果だけで失効を判定する。
export function assessTestssl(raw: unknown, { host, now = new Date(), scannedAt = now, maxAgeMs = TLS_DETAIL_MAX_AGE_MS, inputError, offlineCrl }: AssessTestsslOptions = {}): TestsslAssessment {
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) throw new TypeError('now は有効な Date を指定してください。');
  if (!(scannedAt instanceof Date) || Number.isNaN(scannedAt.getTime())) throw new TypeError('scannedAt は有効な Date を指定してください。');
  if (typeof inputError === 'string' && inputError) return { blocker: `testssl の出力を読めませんでした（${inputError}）。` };
  const read = readEntries(raw);
  if ('blocker' in read) return { blocker: read.blocker };
  const expected = host == null ? '' : normalizeHost(host);
  const names = [...new Set(read.entries.map((e) => normalizeHost(splitIpField(e.ip).name)).filter(Boolean))];
  if (expected && names.some((name) => name !== expected)) {
    return { blocker: `testssl の結果の対象（${names.join('、')}）が診断対象（${expected}）と一致しません。` };
  }
  const ageMs = now.getTime() - scannedAt.getTime();
  const reasons: string[] = [];
  // 完了の印（scanTime）は testssl の 1 回の実行の最後に 1 件だけ出る（複数の IP を調べても、最後の IP の項目になる）。
  // そのため走査の状態は接続先ごとではなく、出力全体で判断する。
  const scan = testsslScanStatus(read.entries);
  const scanReasons: readonly string[] = scan.reasons ?? [];
  if (scan.state !== 'completed') {
    reasons.push(`testssl の走査が完了していません（${scan.state}${scanReasons.length ? `: ${scanReasons.join('、')}` : ''}）。問題なしとは判定しません。`);
  }
  if (read.invalid) reasons.push(`不正な結果項目 ${String(read.invalid)} 件を除外しました。問題なしとは判定しません。`);
  if (ageMs > maxAgeMs) reasons.push(`testssl の結果は ${String(Math.floor(ageMs / DAY_MS))} 日前のもので、鮮度の条件を満たしません。問題なしとは判定しません。`);
  if (ageMs < 0) reasons.push('testssl の実行時刻が判定時刻より後になっています。問題なしとは判定しません。');
  const phoneOut = read.entries.some((e) => /^pwnedkeys(?: <hostCert#\d{1,2}>)?$/.test(e.id));
  const ipTarget = read.entries.some((e) => e.id === 'cmdline_ip-target');
  const endpoints = groupEndpoints(read.entries).map((endpoint) => ({
    label: endpoint.label,
    verdicts: endpointVerdicts(endpoint, { now, phoneOut, ipTarget, offlineCrl }),
  }));
  return { blocker: null, scan: scan.state, phoneOut, endpoints, reasons };
}

// ---- チェック（Web 簡易診断と同じ形）----

// 判定結果をチェックの配列にする。id は Web 簡易診断の tls-certificate・tls-negotiated と重複させない。
// 出力を使用できない場合は、全項目を理由つきの未確認として表示する。
export function tlsDetailChecks(assessment: TestsslAssessment | null | undefined, { version = 'testssl.sh' }: { readonly version?: string } = {}): WebCheck[] {
  const source = `${version} の JSON 出力（--jsonfile）`;
  if (!assessment || assessment.blocker !== null) {
    const reason: string = assessment?.blocker ?? 'testssl の判定結果がありません。';
    return unverifiedTlsChecks(reason, { source });
  }
  return TLS_DETAIL_IDS.map((id) => {
    const merged = combine(assessment.endpoints.map((endpoint) => ({
      label: endpoint.label,
      verdict: endpoint.verdicts[id] ?? verdict('unverified', '判定結果なし', { evidence: ['testssl の結果に項目がありません。'] }),
    })));
    return toTlsCheck(id, failClosed(merged, assessment.reasons), source);
  });
}

// testssl の結果からチェックまでを一度に作る。
export function evaluateTestsslTls(raw: unknown, options: AssessTestsslOptions = {}): WebCheck[] {
  return tlsDetailChecks(assessTestssl(raw, options), options);
}

/** testsslArgs の引数。 */
export interface TestsslArgsOptions {
  readonly script: unknown;
  readonly openssl: unknown;
  readonly outputFile: unknown;
  readonly host: unknown;
  readonly phoneOut?: unknown;
}

// testssl の引数を組み立てる（modes.mjs の runTls と同じ並び）。phoneOut は CA・pwnedkeys.com・hstspreload.org への照会を伴うため、
// 人の承認を得た場合に限り true を明示する。既定では付けない。
export function testsslArgs({ script, openssl, outputFile, host, phoneOut = false }: TestsslArgsOptions): string[] {
  // IP アドレスを渡すと testssl はホスト名の一致を判定できない（cmdline_ip-target）。最後のラベルに英字を求める。
  if (typeof host !== 'string' || !HOSTNAME.test(host) || !/[a-z]/i.test(host.split('.').at(-1) ?? '')) {
    throw new Error('testssl の対象はホスト名だけを指定してください。');
  }
  if (typeof script !== 'string' || !script) throw new Error('script を指定してください。');
  if (typeof openssl !== 'string' || !openssl) throw new Error('openssl を指定してください。');
  if (typeof outputFile !== 'string' || !outputFile) throw new Error('outputFile を指定してください。');
  if (phoneOut !== true && phoneOut !== false) throw new Error('phoneOut は true か false で指定してください。');
  return [
    script, '--quiet', '--color', '0', '--warnings', 'batch', ...(phoneOut ? ['--phone-out'] : []),
    '--openssl', openssl, '--jsonfile', outputFile, `${host.toLowerCase()}:443`,
  ];
}
