// 提供元を特定した製品（CMS・プラグイン・Web サーバー）の CVE 照合データの検証と照合。
// 実行時動作は従来の web-product-advisories.mjs と同一に保つ。
// @types/node が無いため、node:crypto（createHash）と node:buffer（Buffer.isBuffer）は
// 文字列指定子の動的読込で最小型に絞り、未移行の web-advisories.mjs（MAX_DATA_AGE_DAYS）も
// 同じ作法で読む（いずれも同期 API のため top-level await で初期化時に読む。
// tls-reference.mts / web-eol.mts と同じ作法）。
import { isRecord } from './web-types.mjs';
import { isFreshSnapshot } from './web-data-freshness.mjs';

interface HashLike {
  update(data: Uint8Array): HashLike;
  digest(encoding: string): string;
}
type CreateHashFn = (algorithm: string) => HashLike;

/** バイト列（実行時は node:buffer の Buffer。toString('utf8') が utf8 として働く）。 */
type BufferBytes = Uint8Array & { toString(encoding: string): string };
type BufferIsBufferFn = (value: unknown) => boolean;

const cryptoSpecifier: string = 'node:crypto';
const cryptoModule: unknown = await import(cryptoSpecifier);
const createHashValue: unknown = isRecord(cryptoModule) ? cryptoModule['createHash'] : undefined;
if (typeof createHashValue !== 'function') {
  throw new TypeError('node:crypto の createHash を取得できませんでした');
}
const createHash: CreateHashFn = createHashValue as CreateHashFn;

const bufferSpecifier: string = 'node:buffer';
const bufferModule: unknown = await import(bufferSpecifier);
const bufferValue: unknown = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (typeof bufferValue !== 'function') {
  throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
const bufferIsBufferValue: unknown = (bufferValue as unknown as { isBuffer: unknown })['isBuffer'];
if (typeof bufferIsBufferValue !== 'function') {
  throw new TypeError('node:buffer の Buffer.isBuffer を取得できませんでした');
}
const bufferIsBuffer: BufferIsBufferFn = bufferIsBufferValue as BufferIsBufferFn;

const advisoriesSpecifier: string = './web-advisories.mjs';
const advisoriesModule: unknown = await import(advisoriesSpecifier);
const maxDataAgeDaysValue: unknown = isRecord(advisoriesModule) ? advisoriesModule['MAX_DATA_AGE_DAYS'] : undefined;
if (typeof maxDataAgeDaysValue !== 'number') {
  throw new TypeError('./web-advisories.mjs の MAX_DATA_AGE_DAYS を取得できませんでした');
}
const MAX_DATA_AGE_DAYS: number = maxDataAgeDaysValue;

/** 製品1件の固定的な照合先情報。検出IDと提供元は正確な一致でのみ使う。 */
interface ProductIdentity {
  readonly vendor: string;
  readonly name: string;
  readonly signal: string;
  readonly declaration: readonly string[];
  readonly upstream: Readonly<Record<string, readonly string[]>>;
}

/** prepareProductAdvisories が検証して作る版範囲1件。fixed は upper へ寄せる。 */
export interface PreparedRange {
  readonly from: string;
  readonly upper: string;
  readonly inclusive: boolean;
}

/** 検証済みの製品アドバイザリー1件。照合結果の候補にもこの形で載る。 */
export interface PreparedRecord {
  readonly kind: string;
  readonly vendor: string;
  readonly product: string;
  readonly cve: string;
  readonly sourceUrl: string;
  readonly sourceSha256: string;
  readonly ranges: PreparedRange[];
}

/** prepareProductAdvisories の戻り値（凍結オブジェクト）。実体は verified WeakMap に持つ。 */
export interface ProductAdvisorySnapshot {
  readonly format: string;
  readonly reviewedAt: string;
  readonly sha256: string;
  readonly records: number;
}

/** inspectProductAdvisories の候補1件。ranges は除かれ、版と修正版が付く。 */
export interface ProductCandidate {
  readonly kind: string;
  readonly vendor: string;
  readonly product: string;
  readonly cve: string;
  readonly sourceUrl: string;
  readonly sourceSha256: string;
  readonly component: string;
  readonly version: string;
  readonly basis: 'candidate';
  readonly basisLabel: string;
  readonly fixedVersions: string[];
}

interface ProductAdvisoryBase {
  readonly id: 'product-cve-correlation';
  readonly category: 'cve';
  readonly title: string;
  readonly scoreable: false;
  readonly evidenceLevel: 'inferred';
  readonly criterion: string;
  readonly recommendation: string;
  readonly verify: string;
}

/**
 * inspectProductAdvisories の戻り値。source / sourceUrl の有無は分岐で異なる
 * （未検証スナップショット時 source なし、鮮度範囲外時 sourceUrl なし）。
 */
export interface ProductAdvisoryResult extends ProductAdvisoryBase {
  readonly status: 'review' | 'unverified';
  readonly candidates: ProductCandidate[];
  readonly evidence: string;
  readonly observedValue: string;
  readonly source?: string;
  readonly sourceUrl?: string[] | undefined;
}

/** JSON から読んだ生の範囲。検証前なので型は付けず、値域は実行時に絞る。 */
interface RangeView {
  readonly from?: unknown;
  readonly through?: unknown;
  readonly fixed?: unknown;
}

interface RecordView {
  readonly kind?: unknown;
  readonly vendor?: unknown;
  readonly product?: unknown;
  readonly cve?: unknown;
  readonly sourceUrl?: unknown;
  readonly sourceSha256?: unknown;
  readonly ranges?: unknown;
}

interface SnapshotDocumentView {
  readonly format?: unknown;
  readonly reviewedAt?: unknown;
  readonly records?: unknown;
}

/** signals の各検査項目の生の形（未検証）。 */
interface SignalCheckView {
  readonly id?: unknown;
  readonly detections?: unknown;
}

interface DetectionView {
  readonly kind?: unknown;
  readonly product?: unknown;
  readonly version?: unknown;
  readonly versionBasis?: unknown;
  readonly confidence?: unknown;
  readonly basis?: unknown;
}

interface BasisView {
  readonly code?: unknown;
}

const MAX_BYTES = 256 * 1024;
const MAX_RECORDS = 500;
const MAX_RANGES = 20;
const MAX_AGE_MS = MAX_DATA_AGE_DAYS * 86_400_000;
const SHA256 = /^[a-f0-9]{64}$/;
const CVE = /^CVE-\d{4}-\d{4,10}$/;
const VERSION = /^(?:0|[1-9]\d{0,4})(?:\.(?:0|[1-9]\d{0,4})){1,3}$/;
const FORMAT = 'product-advisories-v1';

// These are exact detection IDs and upstream publishers, never display-name or partial-name matches.
const PRODUCTS: ReadonlyMap<string, ProductIdentity> = new Map<string, ProductIdentity>([
  ['cms:wordpress', {
    vendor: 'wordpress', name: 'WordPress', signal: 'cms', declaration: ['generator'],
    upstream: { 'wordpress.org': ['/news/'] },
  }],
  ['wordpress-plugin:woocommerce', {
    vendor: 'woocommerce', name: 'WooCommerce', signal: 'wp-plugins', declaration: ['generator'],
    upstream: { 'woocommerce.com': ['/posts/', '/document/'], 'github.com': ['/woocommerce/woocommerce/security/advisories/'] },
  }],
  ['wordpress-plugin:elementor', {
    vendor: 'elementor', name: 'Elementor', signal: 'wp-plugins', declaration: ['generator'],
    upstream: { 'elementor.com': ['/blog/', '/help/'], 'github.com': ['/elementor/elementor/security/advisories/'] },
  }],
  ['wordpress-plugin:google-site-kit', {
    vendor: 'google', name: 'Site Kit by Google', signal: 'wp-plugins', declaration: ['generator'],
    upstream: { 'sitekit.withgoogle.com': ['/'], 'github.com': ['/google/site-kit-wp/security/advisories/'] },
  }],
  ['server:nginx', {
    vendor: 'nginx', name: 'nginx', signal: 'server-software', declaration: ['serverToken'],
    upstream: { 'nginx.org': ['/en/security_advisories.html'], 'www.nginx.org': ['/en/security_advisories.html'] },
  }],
  ['server:apache-httpd', {
    vendor: 'apache', name: 'Apache HTTP Server', signal: 'server-software', declaration: ['serverToken'],
    upstream: { 'httpd.apache.org': ['/security/'] },
  }],
]);
const verified = new WeakMap<object, Map<string, PreparedRecord[]>>();

const BASE: ProductAdvisoryBase = Object.freeze({
  id: 'product-cve-correlation', category: 'cve', title: 'CMS・プラグイン・Web サーバーの CVE 照合',
  scoreable: false, evidenceLevel: 'inferred',
  criterion: '提供元を特定した製品の公開宣言の版を、提供元情報から確認した対象バージョン範囲に照合します。版の競合、資産ファイルだけの版表記、配布元固有の版表記は照合しません。',
  recommendation: '構成台帳や管理画面で製品、導入版、修正の適用状況を確認し、提供元の案内に従って対応してください。',
  verify: '実際に導入されている製品の提供元と版を確認し、案内の適用条件と照合してください。',
});

function compareVersion(left: string, right: string): number {
  const a = left.split('.').map(Number);
  const b = right.split('.').map(Number);
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
    const difference = (a[index] ?? 0) - (b[index] ?? 0);
    if (difference !== 0) return difference;
  }
  return 0;
}

function validVersion(value: unknown): value is string {
  return typeof value === 'string' && VERSION.test(value);
}

function trustedSource(value: unknown, upstream: Readonly<Record<string, readonly string[]>>): boolean {
  const url = typeof value === 'string' && value.length <= 256 ? URL.parse(value) : null;
  if (!url || url.protocol !== 'https:' || url.username || url.password || url.port || url.search
      || /[\s%\\]/.test(value as string) || !Object.hasOwn(upstream, url.hostname)) return false;
  const paths = upstream[url.hostname];
  return paths !== undefined
    && paths.some((path) => path.endsWith('/') ? url.pathname.startsWith(path) : url.pathname === path);
}

function prepareRange(range: unknown): PreparedRange {
  const { from, through, fixed } = (range ?? {}) as RangeView;
  const inclusive = through !== undefined;
  const upper = inclusive ? through : fixed;
  if (!validVersion(from) || !validVersion(upper) || (inclusive && fixed !== undefined)
      || compareVersion(from, upper) > (inclusive ? 0 : -1)) {
    throw new Error('Invalid product advisory range.');
  }
  return { from, upper, inclusive };
}

function utcTime(value: unknown): number {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value)) return NaN;
  const time = Date.parse(value);
  if (!Number.isFinite(time)) return NaN;
  return new Date(time).toISOString() === value.replace(/(\d{2}:\d{2}:\d{2})Z$/, '$1.000Z') ? time : NaN;
}

// The independently recorded digest validates the curated bytes. Each source digest is provenance
// from the curator's archived vendor advisory, not something inferred from the target's response.
export function prepareProductAdvisories(content: unknown, expectedSha256: unknown): ProductAdvisorySnapshot {
  if (!bufferIsBuffer(content) || !(content as BufferBytes).length || (content as BufferBytes).length > MAX_BYTES
      || typeof expectedSha256 !== 'string' || !SHA256.test(expectedSha256)
      || createHash('sha256').update(content as BufferBytes).digest('hex') !== expectedSha256) {
    throw new Error('Curated product advisory SHA-256 or size is invalid.');
  }
  const bytes = content as BufferBytes;
  const { format, reviewedAt, records } = (JSON.parse(bytes.toString('utf8')) ?? {}) as SnapshotDocumentView;
  if (format !== FORMAT || !Number.isFinite(utcTime(reviewedAt)) || !Array.isArray(records)
      || !records.length || records.length > MAX_RECORDS) {
    throw new Error('Invalid curated product advisory snapshot.');
  }
  const entries = new Map<string, PreparedRecord[]>();
  const seen = new Set<string>();
  for (const record of records as unknown[]) {
    const { kind, vendor, product, cve, sourceUrl, sourceSha256, ranges } = (record ?? {}) as RecordView;
    if (typeof kind !== 'string' || typeof product !== 'string') throw new Error('Invalid product advisory identity.');
    const key = `${kind}:${product}`;
    const identity = PRODUCTS.get(key);
    if (!identity || vendor !== identity.vendor || typeof cve !== 'string' || !CVE.test(cve)
        || typeof sourceSha256 !== 'string' || !SHA256.test(sourceSha256) || !trustedSource(sourceUrl, identity.upstream)
        || !Array.isArray(ranges) || !ranges.length || ranges.length > MAX_RANGES || seen.has(`${key}:${cve}`)) {
      throw new Error('Invalid curated product advisory record.');
    }
    seen.add(`${key}:${cve}`);
    let list = entries.get(key);
    if (!list) {
      list = [];
      entries.set(key, list);
    }
    list.push({
      kind, vendor: vendor as string, product, cve, sourceUrl: sourceUrl as string,
      sourceSha256: sourceSha256 as string, ranges: (ranges as unknown[]).map(prepareRange),
    });
  }
  const snapshot: ProductAdvisorySnapshot = Object.freeze({ format: format as string, reviewedAt: reviewedAt as string, sha256: expectedSha256, records: records.length });
  verified.set(snapshot, entries);
  return snapshot;
}

function eligibleVersions(signals: unknown): Map<string, string> {
  const values = new Map<string, string>();
  const contested = new Set<string>();
  for (const check of (Array.isArray(signals) ? signals : []) as unknown[]) {
    const checkView = (check ?? {}) as SignalCheckView;
    if (!Array.isArray(checkView.detections)) continue;
    for (const item of checkView.detections as unknown[]) {
      const detection = (item ?? {}) as DetectionView;
      if (typeof detection.kind !== 'string' || typeof detection.product !== 'string') continue;
      const key = `${detection.kind}:${detection.product}`;
      const identity = PRODUCTS.get(key);
      if (!identity || checkView.id !== identity.signal) continue;
      // Allow-list (PG-12): only medium/high-confidence detections supply a
      // version. Low, missing, or any other confidence value is skipped
      // fail-closed; producers must stamp an explicit confidence.
      if (detection.confidence !== 'medium' && detection.confidence !== 'high') continue;
      if (detection.versionBasis === 'conflict' || detection.versionBasis === 'unparsed') contested.add(key);
      if (!['declared', 'declared-and-asset'].includes(detection.versionBasis as string)
          || !Array.isArray(detection.basis)
          || !(detection.basis as unknown[]).some((basis) => identity.declaration.includes(((basis ?? {}) as BasisView).code as string))) continue;
      if (!validVersion(detection.version)
          || (values.has(key) && compareVersion(values.get(key) as string, detection.version) !== 0)) {
        contested.add(key);
        continue;
      }
      values.set(key, detection.version);
    }
  }
  for (const key of contested) values.delete(key);
  return values;
}

// Every known product seen in the signals, whether or not its version was eligible for matching.
// Lets the report tell a detected product without data apart from a checked-clean product (R14-06).
function detectedProducts(signals: unknown): Map<string, string> {
  const names = new Map<string, string>();
  for (const check of (Array.isArray(signals) ? signals : []) as unknown[]) {
    const checkView = (check ?? {}) as SignalCheckView;
    if (!Array.isArray(checkView.detections)) continue;
    for (const item of checkView.detections as unknown[]) {
      const detection = (item ?? {}) as DetectionView;
      if (typeof detection.kind !== 'string' || typeof detection.product !== 'string') continue;
      const key = `${detection.kind}:${detection.product}`;
      const identity = PRODUCTS.get(key);
      if (!identity || checkView.id !== identity.signal) continue;
      names.set(key, identity.name);
    }
  }
  return names;
}

function matchesRange(version: string, range: PreparedRange): boolean {
  const { from, upper, inclusive } = range;
  return compareVersion(version, from) >= 0 && compareVersion(version, upper) <= (inclusive ? 0 : -1);
}

/**
 * 製品アドバイザリーの照合元が構成されていない場合の明示的な未照合行。
 * 行を省略すると「照合したうえで候補0件」と区別できないため、構成の有無にかかわらず
 * 常に行を出し、scoreable:false のまま未照合として集計に残す（近傍の CVE 行と同じ扱い）。
 */
export function buildUnverifiedProductAdvisoryCheck(): ProductAdvisoryResult {
  return { ...BASE, status: 'unverified', candidates: [],
    evidence: '検証済みの製品アドバイザリーが構成されていません。', observedValue: '未照合' };
}

export function inspectProductAdvisories(
  signals: unknown,
  snapshot: unknown,
  { now = new Date() }: { readonly now?: Date } = {},
): ProductAdvisoryResult {
  const entries = snapshot !== null && typeof snapshot === 'object'
    ? verified.get(snapshot as object) : undefined;
  if (!entries) return buildUnverifiedProductAdvisoryCheck();
  const verifiedSnapshot = snapshot as ProductAdvisorySnapshot;
  const source = `提供元の案内に基づくローカル照合データ ／ 確認日時 ${verifiedSnapshot.reviewedAt} ／ SHA-256 ${verifiedSnapshot.sha256}`;
  // Freshness goes through the shared web-data-freshness module (R14-04).
  const nowValue: Date | number = now instanceof Date ? now : NaN;
  if (!isFreshSnapshot('product-advisories', verifiedSnapshot.sha256, verifiedSnapshot.reviewedAt, nowValue, MAX_AGE_MS)) {
    return { ...BASE, source, status: 'unverified', candidates: [],
      evidence: `照合データの確認日は ${MAX_DATA_AGE_DAYS} 日以内の範囲外です。`, observedValue: '未照合' };
  }

  const candidates: ProductCandidate[] = [];
  let covered = 0;
  const eligible = eligibleVersions(signals);
  const eligibleCovered = new Set<string>();
  for (const [key, version] of eligible) {
    const recordsForKey = entries.get(key);
    if (!recordsForKey) continue;
    covered += 1;
    eligibleCovered.add(key);
    for (const { ranges, ...record } of recordsForKey) {
      const matchedRanges = ranges.filter((range) => matchesRange(version, range));
      if (!matchedRanges.length) continue;
      const fixedVersions = [...new Set(matchedRanges.filter(({ inclusive }) => !inclusive).map(({ upper }) => upper))];
      candidates.push({ ...record, component: (PRODUCTS.get(key) as ProductIdentity).name, version,
        basis: 'candidate', basisLabel: '公開宣言の版から推定', fixedVersions });
    }
  }
  const fixes = candidates.filter(({ fixedVersions }) => fixedVersions.length)
    .map(({ cve, fixedVersions }) => `${cve}：${fixedVersions.join('、')}`);
  const observedFixes = fixes.length ? ` ／ 提供元が明記した修正版 ${fixes.slice(0, 5).join('、')}`
    + (fixes.length > 5 ? `（全${fixes.length}件中5件表示）` : '') : '';
  // Detected products that could not be matched stay visible instead of collapsing into the same unverified (R14-06).
  const detected = detectedProducts(signals);
  const noData = [...eligible.keys()].filter((key: string) => !eligibleCovered.has(key)).map((key: string) => (PRODUCTS.get(key) as ProductIdentity).name);
  const ineligible = [...detected.entries()].filter(([key]: [string, string]) => !eligible.has(key)).map(([, name]: [string, string]) => name);
  const gapNotes = [
    ...(noData.length ? [`データなしの検出製品 ${noData.length}件：${noData.join('、')}`] : []),
    ...(ineligible.length ? [`照合対象外の検出製品 ${ineligible.length}件：${ineligible.join('、')}（未確認）`] : []),
  ].join(' ／ ');
  return {
    ...BASE, source, status: candidates.length ? 'review' : 'unverified', candidates,
    sourceUrl: candidates.length ? [...new Set(candidates.map(({ sourceUrl }) => sourceUrl))].slice(0, 10) : undefined,
    observedValue: (candidates.length ? `公開宣言の版に一致する CVE 候補 ${candidates.length} 件${observedFixes}`
      : `公開宣言の版を照合した製品 ${covered} 件、該当する候補 0 件`) + (gapNotes ? ` ／ ${gapNotes}` : ''),
    evidence: '公開宣言は実際の導入版を証明しません。設定、修正のバックポート、配信経路と配信元の差異、対象への影響、悪用の有無は未確認です。'
      + '修正版は提供元の情報に明記された場合に表示します。CVSS 深刻度はこの照合データの対象外です。',
  };
}
