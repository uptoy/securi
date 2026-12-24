// Retire.js・CISA KEV の照合。Web 簡易診断の判定と、CLI の Retire.js 結果の分類で同じ規則を使う。所有：S2。
// 取り込むのは部品名・版の抽出パターン・影響範囲・公開識別子（CVE、GHSA）だけ。説明文と参照リンクは取り込まない。
// 版の根拠で分ける：同一オリジンの実ファイル（版の宣言・ハッシュ）で確かめた版は「確認済み」、
// ファイル名・URL・ver からの推定版は「CVE 候補」。配布元独自の版表記（例：1.12.4-wp）はバックポートの有無を
// 判定できないため「未確認」に分け、データが修正版として除外した版（例：1.12.4-aem）は候補から外す。
// 実行時動作は従来の web-advisories.mjs と同一に保つ。
// @types/node が無いため、node:crypto / node:vm / node:buffer は
// 文字列指定子の動的読込で最小型に絞る（同期 API のため top-level await で初期化時に読む。kev.mts と同じ作法）。
import { isRecord } from './web-types.mjs';
import { isFreshSnapshot } from './web-data-freshness.mjs';

/** node:crypto の Hash（使うメソッドだけの最小型）。 */
interface HashLike {
  update(data: string | Uint8Array): HashLike;
  digest(encoding: string): string;
}
type CreateHashFn = (algorithm: string) => HashLike;

/** バイト列（実行時は node:buffer の Buffer。toString('utf8') が utf8 として働く）。 */
type BufferBytes = Uint8Array & { toString(encoding: string): string };

/** node:buffer の Buffer（使うメソッドだけの最小型）。 */
interface BufferLike {
  isBuffer(value: unknown): value is BufferBytes;
  from(data: string, encoding: string): BufferBytes;
  from(data: Uint8Array): BufferBytes;
}

/** node:vm で作るスクリプト（使う範囲だけの最小型）。 */
interface VmScriptLike {
  runInContext(context: unknown, options: { readonly timeout?: number }): unknown;
}
type VmScriptConstructor = new (code: string, options?: { readonly filename?: string }) => VmScriptLike;
interface VmCreateContextOptions {
  readonly codeGeneration: { readonly strings: boolean; readonly wasm: boolean };
}
type VmCreateContextFn = (sandbox: Record<string, unknown>, options?: VmCreateContextOptions) => unknown;
interface VmLike {
  readonly Script: VmScriptConstructor;
  readonly createContext: VmCreateContextFn;
}

/** node:crypto の createHash（関数であるもの）を判定する型述語。 */
function isCreateHashFn(value: unknown): value is CreateHashFn {
  return typeof value === 'function';
}

/** node:vm の Script コンストラクタ（関数であるもの）を判定する型述語。 */
function isVmScriptCtor(value: unknown): value is VmScriptConstructor {
  return typeof value === 'function';
}

/** node:vm の createContext（関数であるもの）を判定する型述語。 */
function isVmCreateContextFn(value: unknown): value is VmCreateContextFn {
  return typeof value === 'function';
}

/** node:buffer の Buffer（isBuffer と from を関数として持つもの）を判定する型述語。 */
function isBufferLike(value: unknown): value is BufferLike {
  return typeof value === 'function'
    && typeof Reflect.get(value, 'isBuffer') === 'function'
    && typeof Reflect.get(value, 'from') === 'function';
}

const cryptoSpecifier: string = 'node:crypto';
const cryptoModule: unknown = await import(cryptoSpecifier);
const createHashValue: unknown = isRecord(cryptoModule) ? cryptoModule['createHash'] : undefined;
if (!isCreateHashFn(createHashValue)) {
  throw new TypeError('node:crypto の createHash を取得できませんでした');
}
const createHash: CreateHashFn = createHashValue;

const vmSpecifier: string = 'node:vm';
const vmModule: unknown = await import(vmSpecifier);
const vmDefault: unknown = isRecord(vmModule) ? vmModule['default'] : undefined;
if (!isRecord(vmDefault)) {
  throw new TypeError('node:vm を取得できませんでした');
}
const vmScriptValue: unknown = vmDefault['Script'];
if (!isVmScriptCtor(vmScriptValue)) {
  throw new TypeError('node:vm の Script を取得できませんでした');
}
const vmCreateContextValue: unknown = vmDefault['createContext'];
if (!isVmCreateContextFn(vmCreateContextValue)) {
  throw new TypeError('node:vm の createContext を取得できませんでした');
}
const vm: VmLike = {
  Script: vmScriptValue,
  createContext: vmCreateContextValue,
};

const bufferSpecifier: string = 'node:buffer';
const bufferModule: unknown = await import(bufferSpecifier);
const bufferValue: unknown = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (!isBufferLike(bufferValue)) {
  throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
const Buffer: BufferLike = bufferValue;

/** WeakMap のキーにできる値か（オブジェクトと関数）。 */
function isWeakMapKey(value: unknown): value is object {
  return value !== null && (typeof value === 'object' || typeof value === 'function');
}

/** 記録として読める値（オブジェクト）だけを記録として返す。欄の読み取り専用の境界。 */
function recordOf(value: unknown): Record<string, unknown> | null {
  return isRecord(value) ? value : null;
}

/** スカラーだけを文字列にして返す（キー・比較用）。オブジェクト等は空文字（一致しない）にする。 */
function scalarKeyText(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint' || value === null || value === undefined) {
    return String(value);
  }
  return '';
}

/** 版の分類。配布元独自の表記は distributor（バックポートの有無が判定できない）。 */
export type VersionKind = 'release' | 'prerelease' | 'distributor';
export interface InvalidVersion {
  readonly kind: 'invalid';
}
export interface ClassifiedVersion {
  readonly kind: VersionKind;
  readonly version: string;
  readonly base: string;
}
export type ClassifyVersionResult = InvalidVersion | ClassifiedVersion;

/** 影響範囲の規則（凍結済みの形）。 */
interface RetireRule {
  readonly atOrAbove?: string;
  readonly below?: string;
  readonly excludes: readonly string[];
  readonly cve: readonly string[];
  readonly ghsa: readonly string[];
}
interface RuleBounds {
  readonly atOrAbove?: string;
  readonly below?: string;
}

/** 旧形式の投影（凍結済み）。元のスナップショットの他の欄も残る。 */
interface LegacyCatalogRule {
  readonly name: string;
  readonly below: string;
  readonly from: string | null;
  readonly ids: readonly string[];
  readonly [key: string]: unknown;
}
interface LegacyCatalog {
  readonly source: string;
  readonly digest: string;
  readonly publishedAt?: unknown;
  readonly rules: readonly LegacyCatalogRule[];
  readonly [key: string]: unknown;
}

/** リポジトリ形式 v2 の投影（凍結済み）。 */
interface PreparedExtractors {
  readonly filename: readonly string[];
  readonly uri: readonly string[];
  readonly filecontent: readonly string[];
  readonly filecontentreplace: readonly string[];
  readonly hashes: Readonly<Record<string, string>>;
}
interface PreparedComponent {
  readonly name: string;
  readonly extractors: PreparedExtractors;
  readonly rules: readonly RetireRule[];
}
interface PreparedRepository {
  readonly format: string;
  readonly source: string;
  readonly digest: string;
  readonly publishedAt: string;
  readonly identifiers: readonly string[];
  readonly dropped?: Readonly<Record<string, number>>;
  readonly components: readonly PreparedComponent[];
}
type PreparedRetireCatalog = LegacyCatalog | PreparedRepository;

/** vm スキャナへの入力と出力の形。 */
type ScannerJob = readonly [string, string | null, string];
type ScannerText = readonly [string, string | undefined];
type ScannerRow = readonly [number, number, string];
interface ScannerSourceJob {
  readonly name: string;
  readonly method: string;
  readonly target: string;
  readonly source: string;
  readonly replacement: string | null;
}

/** 照合用索引（リポジトリ形式）。 */
interface RepositoryIndex {
  readonly byName: Map<string, readonly RetireRule[]>;
  readonly contentJobs: ScannerSourceJob[];
  readonly referenceJobs: ScannerSourceJob[];
  readonly hashes: Map<string, { readonly name: string; readonly version: string }>;
  readonly allowGhsa: boolean;
  readonly source: string;
  readonly digest: string;
  readonly publishedAt: string;
  readonly legacy: false;
  readonly droppedRules: number;
  contentScan: ScannerJob[];
  referenceScan: ScannerJob[];
}
/** 照合用索引（旧形式）。 */
interface LegacyIndex {
  readonly byName: Map<string, readonly RetireRule[]>;
  readonly publishedAt: string | undefined;
  readonly source: string | undefined;
  readonly digest: string | undefined;
  readonly legacy: true;
  readonly droppedRules: number;
}
type RetireIndex = LegacyIndex | RepositoryIndex;

/** 検出（参照・内容）の形。 */
export interface ReferenceDetection {
  readonly name: string;
  readonly version: string;
  readonly method: string;
  readonly reference: number;
}
export interface ContentDetection {
  readonly name: string;
  readonly version: string;
  readonly method: string;
}
export interface ContentResult {
  readonly state: 'no-data' | 'invalid' | 'too-large' | 'timeout' | 'error' | 'inspected';
  readonly detections: readonly ContentDetection[];
  readonly ambiguous?: readonly string[];
}

/** 同一オリジン確認の結果の形。 */
export interface SameOriginScriptSelection {
  readonly selected: readonly string[];
  readonly unique: number;
  readonly rejected: number;
  readonly overflow: number;
}

/** スクリプト証跡収集の要約と検出の形。 */
export interface ScriptEvidenceSummary {
  sameOrigin: number;
  selected: number;
  inspected: number;
  failed: number;
  rejectedType: number;
  tooLarge: number;
  timedOut: number;
  notFetched: number;
  rejected: number;
  ambiguous?: number;
  referenceTimedOut?: number;
  referenceFailed?: number;
}
export interface ScriptEvidenceDetection {
  readonly name: string;
  readonly version: string;
  readonly method: string;
  readonly origin: string;
}
export interface ScriptEvidenceResult {
  readonly detections: readonly ScriptEvidenceDetection[];
  readonly summary: Readonly<ScriptEvidenceSummary>;
}
type ScriptFetchFn = (url: string) => Promise<unknown>;

/** 関数であるものだけを ScriptFetchFn として受ける型述語。 */
function isScriptFetchFn(value: unknown): value is ScriptFetchFn {
  return typeof value === 'function';
}
interface CollectScriptEvidenceOptions {
  readonly target?: unknown;
  readonly allowedHosts?: unknown;
  readonly sameOriginScripts?: unknown;
  readonly externalScripts?: unknown;
  readonly referenceHints?: unknown;
  readonly referenceConflicts?: unknown;
  readonly fetchScript?: unknown;
  readonly snapshot?: unknown;
  readonly maxFiles?: unknown;
  readonly maxBytes?: unknown;
  readonly timeoutMs?: unknown;
  readonly budgetMs?: unknown;
}

/** 照合候補の行と分類結果の形。 */
interface AdvisoryRow {
  readonly component: string;
  readonly version: string;
  readonly cve?: string;
  readonly ghsa?: string;
  readonly basis?: string;
  readonly basisLabel?: string;
}
interface AdvisoryRowExtra {
  readonly basis?: string;
  readonly basisLabel?: string;
}
interface CollectedEntry {
  readonly name: string;
  readonly info: ClassifiedVersion;
  bodyMethod?: string;
}
interface CorpusResult {
  readonly confirmed: readonly AdvisoryRow[];
  readonly candidates: readonly AdvisoryRow[];
  readonly indeterminate: readonly AdvisoryRow[];
  readonly excluded: readonly AdvisoryRow[];
  readonly covered: number;
}

/** 診断チェック（CVE 照合・KEV 収載）の形。 */
interface CveCommon {
  readonly id: string;
  readonly category: string;
  readonly title: string;
  readonly scoreable: boolean;
  readonly criterion: string;
  readonly verify: string;
  readonly recommendation: string;
}
interface AdvisoryCounts {
  readonly confirmed: number;
  readonly candidate: number;
  readonly indeterminate: number;
  readonly excluded: number;
}
export interface AdvisoryCheck extends CveCommon {
  readonly status: string;
  readonly evidence: string;
  readonly observedValue: string;
  readonly sourceUrl?: string | readonly string[] | undefined;
  readonly source?: string | undefined;
  readonly candidates?: readonly AdvisoryRow[];
  readonly indeterminate?: readonly AdvisoryRow[];
  readonly excluded?: readonly AdvisoryRow[];
  readonly counts?: AdvisoryCounts;
}
interface AdvisoryEvaluation {
  readonly check: AdvisoryCheck;
  readonly confirmedCves: readonly string[];
  readonly candidateCves: readonly string[];
  readonly indeterminate: number;
  readonly cveUnavailable: 'stale' | 'no-data' | null;
}
interface AdvisoryEvaluationOptions {
  readonly now?: Date;
  readonly scripts?: unknown;
}
interface AdvisoryChecksOptions {
  readonly now?: Date;
  readonly scripts?: unknown;
  readonly productCandidates?: unknown;
}

/** KEV カタログ（凍結済み）と KEV チェックの形。 */
export interface PreparedKevCatalog {
  readonly catalogVersion: string;
  readonly sha256: string;
  readonly ids: readonly string[];
}
interface KevCommon {
  readonly id: string;
  readonly category: string;
  readonly title: string;
  readonly scoreable: boolean;
  readonly criterion: string;
  readonly verify: string;
  readonly recommendation: string;
}
export interface KevCheck extends KevCommon {
  readonly status: string;
  readonly evidence: string;
  readonly observedValue: string;
  readonly source?: string;
  readonly sourceUrl?: string;
  readonly listed?: readonly string[];
}
interface KevEvaluationInput {
  readonly indeterminate: number;
  readonly confirmedCves: readonly string[];
  readonly candidateCves: readonly string[];
  readonly cveUnavailable?: 'stale' | 'no-data' | null;
}

/** CLI の Retire.js 結果の分類（凍結済みの行）。basis が来歴（実体確認済み/URL推定/判定不能）の印。 */
export type RetireCliBasis = 'confirmed' | 'candidate' | 'indeterminate';
interface RetireCliGroup {
  readonly component: string;
  readonly version: string;
  readonly basis: RetireCliBasis;
  readonly methods: Set<string>;
  readonly ids: Set<string>;
}
export interface RetireCliRow {
  readonly component: string;
  readonly version: string;
  readonly basis: RetireCliBasis;
  readonly methods: readonly string[];
  readonly ids: readonly string[];
}
export interface RetireClassification {
  readonly confirmed: readonly RetireCliRow[];
  readonly candidates: readonly RetireCliRow[];
  readonly indeterminate: readonly RetireCliRow[];
  readonly unversioned: number;
  readonly unidentified: number;
}

const VERSION = /^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/;
const MARKUP_COMPONENTS = new Set(['jquery', 'jquery-migrate', 'bootstrap', 'vue', 'react', 'react-dom', 'lodash', 'angularjs']);
const CVE = /^CVE-\d{4}-\d{4,}$/;
const GHSA = /^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const SHA1 = /^[a-f0-9]{40}$/;
const SOURCE = /^https:\/\/github\.com\/RetireJS\/retire\.js\/blob\/[a-f0-9]{40}\/repository\/jsrepository-v6\.json$/;
const KEV_SOURCE = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
const KEV_VERSION = /^(\d{4})\.(0[1-9]|1[0-2])\.(0[1-9]|[12]\d|3[01])$/;
// GitHub Advisory Database is CC BY 4.0 (LICENSE.md, checked 2026-12-12). Only GHSA identifiers are used.
export const GHSA_LICENSE_URL = 'https://github.com/github/advisory-database/blob/main/LICENSE.md';
export const MAX_DATA_AGE_DAYS = 45;
const DISPLAY_LIMIT = 12;
const DAY_MS = 86_400_000;
const MAX_AGE_MS = MAX_DATA_AGE_DAYS * DAY_MS;
/** 45日フィード（Retire/KEV/製品勧告）共通の鮮度規則（T-007）: 窓45日・未来許容1日・基準日=データの公開/確認日。 */
export const DATA_FRESHNESS_SKEW_MS = DAY_MS;
/** 失効前警告を診断結果に出す残り期間（T-007）。 */
export const EXPIRY_WARNING_MS = 7 * DAY_MS;

/** データの失効（基準日から45日）まで7日以内のとき診断結果に残す警告文。範囲外・日付不正では null。 */
export function dataExpiryWarning(publishedAt: unknown, now: Date): string | null {
  if (typeof publishedAt !== 'string') return null;
  const published = Date.parse(publishedAt);
  if (!Number.isFinite(published) || !Number.isFinite(now.getTime())) return null;
  const remaining = published + MAX_AGE_MS - now.getTime();
  if (remaining < 0 || remaining > EXPIRY_WARNING_MS) return null;
  return `照合データの失効（基準日から${String(MAX_DATA_AGE_DAYS)}日）まで${String(Math.ceil(remaining / DAY_MS))}日以内です（失効日 ${new Date(published + MAX_AGE_MS).toISOString().slice(0, 10)}）。データの更新が必要です。`;
}
const MAX_ENTRIES = 40;

export const RETIRE_FORMAT = 'retire-v2';
const PLACEHOLDER = '§§version§§';
// Same substitution as Retire.js replaceVersion().
const VERSION_CLASS = '[0-9][0-9A-Za-z._+\\-]+';
const COMPONENT_NAME = /^[@A-Za-z0-9][A-Za-z0-9@._/ -]{0,63}$/;
const SKIPPED_COMPONENTS = new Set(['retire-example', 'dont check']);
const RULE_VERSION = /^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$/;
const DETECTED_VERSION = /^[0-9][0-9A-Za-z._+-]{0,63}$/;
const REPLACE_FORMAT = /^\/(.*[^\\])\/([^/]+)\/$/;
const REPLACEMENT = /^(?:\$[1-9]|[0-9.]){1,16}$/;
const MIN_SUFFIX = /(\.|-)min$/;
const HASH_LIKE = /^[0-9a-f]{7,}$/i;
const BUILD_VARIANT = /(?:[.-](?:min|slim|bundle|esm|global|prod|production|runtime|common|umd|cjs|full|pack|packed))+$/;
const RELEASE = /^\d{1,9}(?:\.\d{1,9}){0,3}$/;
const PRERELEASE = /^\d{1,9}(?:\.\d{1,9}){0,3}(?:[-.]?(?:alpha|beta|rc|pre|preview|dev|canary|next|nightly|snapshot|a|b)(?:[-.]?\d{1,9})*)+$/;
const RELEASE_PREFIX = /^\d{1,9}(?:\.\d{1,9}){0,3}/;
const CONTENT_METHODS = new Set(['filecontent', 'filecontentreplace', 'hash', 'ast', 'license-banner']);
const IDENTIFIER_TYPES = new Set(['CVE', 'GHSA']);
const LIMITS = Object.freeze({
  components: 200, patterns: 64, patternLength: 2000, rules: 600, totalRules: 6000, ids: 50, ghsa: 5, excludes: 50, hashes: 5000,
});
const MATCH_LIMIT = 32;
const MAX_REFERENCES = 80;
const BANNER_SCAN_CHARS = 4_096;
const BANNER_HEADER = /^(?:@license[ \t]+)?(jQuery Migrate|jQuery|Bootstrap|Vue(?:\.js)?|ReactDOM|React|Lodash|AngularJS)[ \t]+v(\d{1,6}\.\d{1,6}\.\d{1,6}[a-z0-9._+-]{0,40})(?=$|[ \t|])/i;
const BANNER_COMPONENTS = new Map([
  ['jquery migrate', 'jquery-migrate'], ['jquery', 'jquery'], ['bootstrap', 'bootstrap'], ['vue.js', 'vue'],
  ['vue', 'vue'], ['reactdom', 'react-dom'], ['react', 'react'], ['lodash', 'lodash'], ['angularjs', 'angularjs'],
]);
const KNOWN_SCRIPT_FILE = /^(?:jquery(?:-migrate)?|bootstrap|vue|react(?:-dom)?|lodash|angular(?:js)?)(?:[.-](\d{1,6}\.\d{1,6}\.\d{1,6}))?(?:[.-](?:slim|bundle|esm|global|prod|production|runtime|common|umd|cjs|min))*\.(?:js|mjs)$/i;
const SCRIPT_LIMITS = Object.freeze({ maxFiles: 8, maxBytes: 1_048_576, timeoutMs: 750, budgetMs: 8_000 });
const SCRIPT_MEDIA = new Set([
  'application/javascript', 'text/javascript', 'application/x-javascript', 'text/x-javascript',
  'application/ecmascript', 'text/ecmascript', 'text/plain', 'application/octet-stream',
]);

function isCve(id: unknown): id is string {
  return typeof id === 'string' && CVE.test(id);
}

function strings(value: unknown): string[] {
  const list: readonly unknown[] = Array.isArray(value) ? value : [];
  return list.filter((item: unknown): item is string => typeof item === 'string');
}

function parseDateOrNaN(value: unknown): number {
  try { return Date.parse(String(value)); } catch { return Number.NaN; }
}

// ---- Versions (Retire.js semantics) ----

function comparable(part: string | undefined): number | string {
  if (part === undefined) return 0;
  return /^[0-9]+$/.test(part) ? Number.parseInt(part, 10) : part;
}

// Port of isAtOrAbove() from Retire.js 6.1.2 (lib/retire.js) so range decisions match the CLI.
export function isRetireAtOrAbove(left: unknown, right: unknown): boolean {
  const a = String(left).split(/[.\-+]/);
  const b = String(right).split(/[.\-+]/);
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
    const x = comparable(a[index]);
    const y = comparable(b[index]);
    if (typeof x === 'number' && typeof y === 'number') {
      if (x > y) return true;
      if (x < y) return false;
    } else if (typeof x === 'string' && typeof y === 'string') {
      if (x > y) return true;
      if (x < y) return false;
    } else {
      return typeof x === 'number';
    }
  }
  return true;
}

// release / prerelease are upstream versions. Any other suffix marks a distributor build whose backports are unknown.
// Suffix casing is normalized to lowercase for classification (e.g. 1.12.4-RC1 is a pre-release),
// and semver build metadata (+build) is dropped because it does not affect precedence.
export function classifyVersion(raw: unknown): ClassifyVersionResult {
  if (typeof raw !== 'string' || !DETECTED_VERSION.test(raw)) return Object.freeze({ kind: 'invalid' as const });
  const version = raw.toLowerCase().replace(/\+.*$/, '').replace(BUILD_VARIANT, '').replace(/[._-]+$/, '');
  const base = RELEASE_PREFIX.exec(version)?.[0];
  if (base === undefined) return Object.freeze({ kind: 'invalid' as const });
  const kind: VersionKind = RELEASE.test(version) ? 'release' : (PRERELEASE.test(version) ? 'prerelease' : 'distributor');
  return Object.freeze({ kind, version, base });
}

export function isContentMethod(method: unknown): boolean {
  return typeof method === 'string' && CONTENT_METHODS.has(method);
}

function inRange(version: string, rule: RuleBounds): boolean {
  if (rule.below !== undefined && isRetireAtOrAbove(version, rule.below)) return false;
  return rule.atOrAbove === undefined || isRetireAtOrAbove(version, rule.atOrAbove);
}

// ---- Legacy projection (stable X.Y.Z ranges of eight libraries, CVE IDs only) ----

// This projection retains only component names, stable numeric bounds and public CVE identifiers.
export function projectRetireAdvisories(
  data: unknown, source: unknown, digest: unknown, publishedAt: unknown,
): PreparedRetireCatalog {
  if (!isRecord(data)) throw new Error('Invalid Retire.js advisory data.');
  if (typeof source !== 'string' || !SOURCE.test(source) || typeof digest !== 'string' || !SHA256.test(digest)) throw new Error('Invalid advisory provenance.');
  const dataRecord: Record<string, unknown> = data;
  interface LegacyProjectedRule {
    name: string;
    below: string;
    from: string | null;
    ids: string[];
  }
  const rules: LegacyProjectedRule[] = [];
  // Legacy format has no excludes field, so excluded rules cannot be carried over.
  // Count every dropped rule by reason instead of dropping them silently (R14-11).
  const dropped = { excludes: 0, unstableRange: 0, noCve: 0 };
  for (const [name, component] of Object.entries(dataRecord)) {
    const componentRecord = recordOf(component);
    const vulnerabilitiesValue: unknown = componentRecord?.['vulnerabilities'];
    if (!MARKUP_COMPONENTS.has(name) || !Array.isArray(vulnerabilitiesValue)) continue;
    const vulnerabilities: readonly unknown[] = vulnerabilitiesValue;
    for (const item of vulnerabilities) {
      const itemRecord = recordOf(item);
      const below: unknown = itemRecord?.['below'];
      const atOrAbove: unknown = itemRecord?.['atOrAbove'];
      const excludes: unknown = itemRecord?.['excludes'];
      const identifiersRecord = recordOf(itemRecord?.['identifiers']);
      const cveIds: unknown = identifiersRecord?.['CVE'];
      if (excludes !== undefined) { dropped.excludes += 1; continue; }
      if (typeof below !== 'string' || !VERSION.test(below)
        || (atOrAbove !== undefined && (typeof atOrAbove !== 'string' || !VERSION.test(atOrAbove)))) {
        dropped.unstableRange += 1;
        continue;
      }
      if (!Array.isArray(cveIds)) { dropped.noCve += 1; continue; }
      const ids: string[] = cveIds.filter(isCve);
      if (ids.length) {
        const fromValue: string | null = typeof atOrAbove === 'string' ? atOrAbove : null;
        rules.push({ name, below, from: fromValue, ids });
      } else dropped.noCve += 1;
    }
  }
  return prepareRetireCatalog({ source, digest, rules, publishedAt, dropped });
}

function prepareLegacyCatalog(snapshot: unknown): LegacyCatalog {
  const snapshotRecord = recordOf(snapshot);
  const source: unknown = snapshotRecord?.['source'];
  const digest: unknown = snapshotRecord?.['digest'];
  const rulesValue: unknown = snapshotRecord?.['rules'];
  const publishedAt: unknown = snapshotRecord?.['publishedAt'];
  if (typeof source !== 'string' || !SOURCE.test(source) || typeof digest !== 'string' || !SHA256.test(digest) || !Array.isArray(rulesValue)
    || rulesValue.length > 2000 || (publishedAt !== undefined && !Number.isFinite(parseDateOrNaN(publishedAt)))) {
    throw new Error('Invalid Retire.js advisory projection.');
  }
  const baseRecord: Record<string, unknown> = snapshotRecord ?? {};
  const ruleList: readonly unknown[] = rulesValue;
  const rules: LegacyCatalogRule[] = ruleList.map((rule: unknown): LegacyCatalogRule => {
    const ruleRecord = recordOf(rule);
    const name: unknown = ruleRecord?.['name'];
    const below: unknown = ruleRecord?.['below'];
    const from: unknown = ruleRecord?.['from'];
    const ids: unknown = ruleRecord?.['ids'];
    if (typeof name !== 'string' || !MARKUP_COMPONENTS.has(name) || typeof below !== 'string' || !VERSION.test(below)
      || (from !== null && (typeof from !== 'string' || !VERSION.test(from)))
      || !Array.isArray(ids) || ids.length === 0 || ids.length > 50 || !ids.every(isCve)) {
      throw new Error('Invalid Retire.js version range.');
    }
    const idsList: string[] = ids.filter(isCve);
    const fromText: string | null = typeof from === 'string' ? from : null;
    return Object.freeze({ ...(ruleRecord ?? {}), name, below, from: fromText, ids: Object.freeze([...idsList]) });
  });
  return Object.freeze({ ...baseRecord, source, digest, rules: Object.freeze(rules) });
}

export function prepareRetireCatalog(snapshot: unknown): PreparedRetireCatalog {
  const format: unknown = recordOf(snapshot)?.['format'];
  return format !== undefined ? prepareRepository(snapshot) : prepareLegacyCatalog(snapshot);
}

function legacyIndex(snapshot: unknown): LegacyIndex | null {
  const snapshotRecord = recordOf(snapshot);
  const rulesValue: unknown = snapshotRecord?.['rules'];
  if (!Array.isArray(rulesValue) || !rulesValue.length) return null;
  const ruleList: readonly unknown[] = rulesValue;
  // Present-but-non-string provenance/date metadata makes the whole index unusable (null),
  // instead of throwing on conversion downstream. Absent fields keep the legacy fallbacks.
  const publishedAt: unknown = snapshotRecord?.['publishedAt'];
  const source: unknown = snapshotRecord?.['source'];
  const digest: unknown = snapshotRecord?.['digest'];
  if ((publishedAt !== undefined && typeof publishedAt !== 'string')
      || (source !== undefined && typeof source !== 'string')
      || (digest !== undefined && typeof digest !== 'string')) return null;
  const byName = new Map<string, RetireRule[]>();
  let droppedRules = 0;
  for (const rule of ruleList) {
    const ruleRecord = recordOf(rule);
    const name: unknown = ruleRecord?.['name'];
    const below: unknown = ruleRecord?.['below'];
    const from: unknown = ruleRecord?.['from'];
    const ids: unknown = ruleRecord?.['ids'];
    if (typeof name !== 'string' || typeof below !== 'string' || !VERSION.test(below)
        || !(from === null || from === undefined || (typeof from === 'string' && VERSION.test(from))) || !Array.isArray(ids)) {
      droppedRules += 1;
      continue;
    }
    const cve: string[] = ids.filter(isCve);
    if (!cve.length) { droppedRules += 1; continue; }
    byName.set(name, [...(byName.get(name) ?? []),
      { below, ...(typeof from === 'string' ? { atOrAbove: from } : {}), excludes: [], cve, ghsa: [] }]);
  }
  // Rules dropped at projection time (snapshot.dropped) plus rules skipped here are surfaced by the caller.
  const droppedRecord = recordOf(snapshotRecord?.['dropped']);
  const projectedDropped = droppedRecord !== null
    ? Object.values(droppedRecord)
      .filter((value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0)
      .reduce((sum: number, value: number) => sum + value, 0)
    : 0;
  return byName.size ? { byName, publishedAt, source, digest, legacy: true as const, droppedRules: droppedRules + projectedDropped } : null;
}

// ---- Repository projection v2 (all Retire.js components, extractors, full ranges, CVE and GHSA IDs) ----

const repositories = new WeakMap<object, RepositoryIndex | null>();

function invalidRepository(): Error {
  return new Error('Invalid Retire.js repository projection.');
}

function compilePattern(kind: string, raw: unknown): { source: string; replacement: string | null } {
  if (typeof raw !== 'string' || !raw || raw.length > LIMITS.patternLength) throw invalidRepository();
  let source: string;
  let replacement: string | null = null;
  if (kind === 'filecontentreplace') {
    const parts = REPLACE_FORMAT.exec(raw);
    const sourcePart = parts?.[1];
    const replacementPart = parts?.[2];
    if (sourcePart === undefined || replacementPart === undefined || !REPLACEMENT.test(replacementPart)) throw invalidRepository();
    source = sourcePart.replaceAll(PLACEHOLDER, VERSION_CLASS);
    replacement = replacementPart;
  } else {
    if (!raw.includes(`(${PLACEHOLDER})`)) throw invalidRepository();
    const body = raw.replaceAll(PLACEHOLDER, VERSION_CLASS);
    // Retire.js anchors file name patterns to the last path segment (splitAndMatchAll).
    source = kind === 'filename' ? `^${body}$` : body;
  }
  try {
    new RegExp(source, 'g');
  } catch {
    throw invalidRepository();
  }
  return { source, replacement };
}

function freezeRule(rule: unknown, allowGhsa: boolean): RetireRule {
  if (!isRecord(rule)) throw invalidRepository();
  const { atOrAbove, below, excludes = [], cve = [], ghsa = [] } = rule;
  const validBound = (bound: unknown): boolean => bound === undefined || (typeof bound === 'string' && RULE_VERSION.test(bound));
  if (!validBound(atOrAbove) || !validBound(below)
      || !Array.isArray(excludes) || excludes.length > LIMITS.excludes || !excludes.every((value: unknown) => typeof value === 'string' && RULE_VERSION.test(value))
      || !Array.isArray(cve) || cve.length > LIMITS.ids || !cve.every(isCve)
      || !Array.isArray(ghsa) || ghsa.length > LIMITS.ghsa || !ghsa.every((id: unknown) => typeof id === 'string' && GHSA.test(id))
      || (!allowGhsa && ghsa.length) || (!cve.length && !ghsa.length)) {
    throw invalidRepository();
  }
  const frozenRule: RetireRule = Object.freeze({
    ...(typeof atOrAbove === 'string' && { atOrAbove }), ...(typeof below === 'string' && { below }),
    excludes: Object.freeze(strings(excludes)), cve: Object.freeze(strings(cve)), ghsa: Object.freeze(strings(ghsa)),
  });
  return frozenRule;
}

function prepareRepository(snapshot: unknown): PreparedRepository {
  const snapshotRecord = recordOf(snapshot);
  const format: unknown = snapshotRecord?.['format'];
  const source: unknown = snapshotRecord?.['source'];
  const digest: unknown = snapshotRecord?.['digest'];
  const publishedAt: unknown = snapshotRecord?.['publishedAt'];
  const identifiers: unknown = snapshotRecord?.['identifiers'];
  const dropped: unknown = snapshotRecord?.['dropped'];
  const components: unknown = snapshotRecord?.['components'];
  if (format !== RETIRE_FORMAT || typeof source !== 'string' || !SOURCE.test(source) || typeof digest !== 'string' || !SHA256.test(digest)
      || typeof publishedAt !== 'string' || !Number.isFinite(Date.parse(publishedAt))
      || !Array.isArray(identifiers) || !identifiers.includes('CVE') || !identifiers.every((type: unknown) => typeof type === 'string' && IDENTIFIER_TYPES.has(type))
      || !Array.isArray(components) || components.length > LIMITS.components) {
    throw invalidRepository();
  }
  const identifierList: string[] = strings(identifiers);
  const componentList: readonly unknown[] = components;
  const allowGhsa = identifierList.includes('GHSA');
  const index: RepositoryIndex = {
    byName: new Map(), contentJobs: [], referenceJobs: [], hashes: new Map(), allowGhsa,
    source, digest, publishedAt: new Date(Date.parse(publishedAt)).toISOString(),
    legacy: false, droppedRules: 0,
    contentScan: [], referenceScan: [],
  };
  const names = new Set<string>();
  let totalRules = 0;
  const prepared: PreparedComponent[] = componentList.map((component: unknown): PreparedComponent => {
    const componentRecord = recordOf(component);
    const name: unknown = componentRecord?.['name'];
    const extractors: unknown = componentRecord?.['extractors'];
    const rules: unknown = componentRecord?.['rules'];
    if (typeof name !== 'string' || !COMPONENT_NAME.test(name) || SKIPPED_COMPONENTS.has(name) || names.has(name)
        || !isRecord(extractors) || !Array.isArray(rules) || rules.length > LIMITS.rules) {
      throw invalidRepository();
    }
    names.add(name);
    const copy: {
      filename: readonly string[];
      uri: readonly string[];
      filecontent: readonly string[];
      filecontentreplace: readonly string[];
      hashes: Readonly<Record<string, string>>;
    } = { filename: [], uri: [], filecontent: [], filecontentreplace: [], hashes: {} };
    for (const kind of ['filename', 'uri', 'filecontent', 'filecontentreplace'] as const) {
      const list: unknown = extractors[kind] ?? [];
      if (!Array.isArray(list) || list.length > LIMITS.patterns) throw invalidRepository();
      const rawList: readonly unknown[] = list;
      copy[kind] = Object.freeze(rawList.map((raw: unknown): string => {
        const compiled = compilePattern(kind, raw);
        if (typeof raw !== 'string') throw invalidRepository();
        const target: string = kind === 'filename' || kind === 'uri' ? kind : 'content';
        (target === 'content' ? index.contentJobs : index.referenceJobs).push({ name, method: kind, target, ...compiled });
        return raw;
      }));
    }
    const hashes: unknown = extractors['hashes'] ?? {};
    if (!isRecord(hashes)) throw invalidRepository();
    const hashCopy: Record<string, string> = {};
    for (const [hash, version] of Object.entries(hashes)) {
      if (!SHA1.test(hash) || typeof version !== 'string' || !DETECTED_VERSION.test(version) || index.hashes.size >= LIMITS.hashes) {
        throw invalidRepository();
      }
      hashCopy[hash] = version;
      if (!index.hashes.has(hash)) index.hashes.set(hash, Object.freeze({ name, version }));
    }
    copy.hashes = Object.freeze(hashCopy);
    totalRules += rules.length;
    if (totalRules > LIMITS.totalRules) throw invalidRepository();
    const ruleList: readonly unknown[] = rules;
    const frozenRules = Object.freeze(ruleList.map((rule: unknown) => freezeRule(rule, allowGhsa)));
    if (frozenRules.length) index.byName.set(name, frozenRules);
    return Object.freeze({ name, extractors: Object.freeze(copy), rules: frozenRules });
  });
  const droppedRecord = recordOf(dropped);
  let counts: Readonly<Record<string, number>> | undefined;
  if (droppedRecord !== null) {
    const countsMap: Record<string, number> = {};
    for (const [key, value] of Object.entries(droppedRecord)) {
      if (/^[a-zA-Z]{1,32}$/.test(key) && typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
        countsMap[key] = value;
      }
    }
    counts = countsMap;
  }
  index.contentScan = index.contentJobs.map(({ source: pattern, replacement }): ScannerJob => [pattern, replacement, 'content']);
  index.referenceScan = index.referenceJobs.map(({ source: pattern, target }): ScannerJob => [pattern, null, target]);
  const result: PreparedRepository = Object.freeze({
    format, source, digest, publishedAt: index.publishedAt, identifiers: Object.freeze([...identifierList]),
    ...(counts && { dropped: counts }),
    components: Object.freeze(prepared),
  });
  repositories.set(result, index);
  if (snapshot !== result && isWeakMapKey(snapshot)) repositories.set(snapshot, index);
  return result;
}

// Inspection fails soft like kevIndex(): invalid projections map to a null index, cached by
// identity in the WeakMap. prepareRetireCatalog stays fail-closed; only inspection is softened.
function repositoryIndex(snapshot: unknown): RepositoryIndex | null {
  try {
    const format: unknown = recordOf(snapshot)?.['format'];
    if (format !== RETIRE_FORMAT) return null;
    if (isWeakMapKey(snapshot) && repositories.has(snapshot)) return repositories.get(snapshot) ?? null;
    try {
      return repositories.get(prepareRepository(snapshot)) ?? null;
    } catch {
      if (isWeakMapKey(snapshot)) repositories.set(snapshot, null);
      return null;
    }
  } catch {
    return null;
  }
}

function retireIndex(snapshot: unknown): RetireIndex | null {
  try {
    return repositoryIndex(snapshot) ?? legacyIndex(snapshot);
  } catch {
    return null;
  }
}

// Projects the local Retire.js jsrepository-v6.json: extractors, ranges (pre-release bounds and excludes included)
// and public identifiers. Summaries, details, links and CWE/severity text are not copied.
export function projectRetireRepository(
  data: unknown, source: unknown, digest: unknown, publishedAt: unknown,
  options: { readonly includeGhsa?: boolean } = {},
): PreparedRetireCatalog {
  const { includeGhsa = true } = options;
  if (!isRecord(data)) throw new Error('Invalid Retire.js advisory data.');
  if (typeof source !== 'string' || !SOURCE.test(source) || typeof digest !== 'string' || !SHA256.test(digest)) throw new Error('Invalid advisory provenance.');
  const dropped = { unidentified: 0, ghsaOnly: 0, invalidRange: 0 };
  interface ProjectedRule {
    atOrAbove?: string;
    below?: string;
    excludes: string[];
    cve: string[];
    ghsa: string[];
  }
  interface ProjectedComponent {
    name: string;
    extractors: {
      filename: string[];
      uri: string[];
      filecontent: string[];
      filecontentreplace: string[];
      hashes: Record<string, string>;
    };
    rules: ProjectedRule[];
  }
  const components: ProjectedComponent[] = [];
  for (const [name, component] of Object.entries(data)) {
    const componentRecord = recordOf(component);
    if (SKIPPED_COMPONENTS.has(name) || !COMPONENT_NAME.test(name) || componentRecord === null) continue;
    const rules: ProjectedRule[] = [];
    const vulnerabilitiesValue: unknown = componentRecord['vulnerabilities'];
    const vulnerabilityList: readonly unknown[] = Array.isArray(vulnerabilitiesValue) ? vulnerabilitiesValue : [];
    for (const item of vulnerabilityList) {
      const itemRecord = recordOf(item);
      const atOrAboveValue: unknown = itemRecord?.['atOrAbove'];
      const belowValue: unknown = itemRecord?.['below'];
      const identifiersRecord = recordOf(itemRecord?.['identifiers']);
      const cve: string[] = [...new Set(strings(identifiersRecord?.['CVE']).filter(isCve))];
      const githubId: unknown = identifiersRecord?.['githubID'];
      const ghsa: string[] = typeof githubId === 'string' && GHSA.test(githubId) ? [githubId] : [];
      if (!cve.length && !ghsa.length) {
        dropped.unidentified += 1;
        continue;
      }
      if (!cve.length && !includeGhsa) {
        dropped.ghsaOnly += 1;
        continue;
      }
      const excludesValue: unknown = itemRecord?.['excludes'] ?? [];
      const bounds: readonly unknown[] = [atOrAboveValue, belowValue].filter((bound: unknown) => bound !== undefined);
      if (!bounds.every((bound: unknown) => typeof bound === 'string' && RULE_VERSION.test(bound))
          || !Array.isArray(excludesValue) || !excludesValue.every((value: unknown) => typeof value === 'string' && RULE_VERSION.test(value))) {
        dropped.invalidRange += 1;
        continue;
      }
      const excludesList: string[] = strings(excludesValue);
      rules.push({
        ...(typeof atOrAboveValue === 'string' && { atOrAbove: atOrAboveValue }),
        ...(typeof belowValue === 'string' && { below: belowValue }),
        excludes: [...excludesList], cve, ghsa: includeGhsa ? ghsa : [],
      });
    }
    const extractorsValue: unknown = componentRecord['extractors'];
    const extractors: Record<string, unknown> = isRecord(extractorsValue) ? extractorsValue : {};
    const hashesValue: unknown = extractors['hashes'];
    const hashes: Record<string, string> = {};
    if (isRecord(hashesValue)) {
      for (const [hashKey, hashVersion] of Object.entries(hashesValue)) {
        if (SHA1.test(hashKey) && typeof hashVersion === 'string' && DETECTED_VERSION.test(hashVersion)) {
          hashes[hashKey] = hashVersion;
        }
      }
    }
    const projected: ProjectedComponent['extractors'] = {
      filename: strings(extractors['filename']), uri: strings(extractors['uri']), filecontent: strings(extractors['filecontent']),
      filecontentreplace: strings(extractors['filecontentreplace']), hashes,
    };
    const detectable = Object.values(projected).some((value: string[] | Record<string, string>) => (Array.isArray(value) ? value.length : Object.keys(value).length));
    if (detectable || rules.length) components.push({ name, extractors: projected, rules });
  }
  return prepareRetireCatalog({
    format: RETIRE_FORMAT, source, digest, publishedAt,
    identifiers: includeGhsa ? ['CVE', 'GHSA'] : ['CVE'], dropped, components,
  });
}

// ---- Detection from script references and same-origin script bodies ----

// Runs in a separate context only to enforce a hard time limit on Retire.js patterns. It is not a security sandbox.
const SCANNER = new vm.Script(`(() => {
  'use strict';
  const found = [];
  for (let t = 0; t < texts.length; t += 1) {
    const kind = texts[t][0];
    const text = texts[t][1];
    for (let j = 0; j < jobs.length; j += 1) {
      if (jobs[j][2] !== kind) continue;
      const pattern = new RegExp(jobs[j][0], 'g');
      let count = 0;
      for (let match = pattern.exec(text); match !== null && count < limit; match = pattern.exec(text)) {
        if (match[0] === '') pattern.lastIndex += 1;
        const value = jobs[j][1] === null ? match[1] : match[0].replace(new RegExp(jobs[j][0]), jobs[j][1]);
        if (typeof value === 'string') found.push([t, j, value]);
        count += 1;
      }
    }
  }
  return found;
})()`, { filename: 'web-advisories-scan.js' });

function runScanner(jobs: readonly ScannerJob[], texts: readonly ScannerText[], timeoutMs: number): ScannerRow[] {
  const context: unknown = vm.createContext({ jobs, texts, limit: MATCH_LIMIT }, { codeGeneration: { strings: false, wasm: false } });
  const found: unknown = SCANNER.runInContext(context, { timeout: timeoutMs });
  const results: ScannerRow[] = [];
  const foundRows: readonly unknown[] = Array.isArray(found) ? found : [];
  for (let index = 0; index < foundRows.length && results.length < 4096; index += 1) {
    const rowValue: unknown = foundRows[index];
    const row: readonly unknown[] = Array.isArray(rowValue) ? rowValue : [];
    const text: unknown = row[0];
    const job: unknown = row[1];
    const value: unknown = row[2];
    if (typeof text === 'number' && Number.isInteger(text) && typeof job === 'number' && Number.isInteger(job) && typeof value === 'string' && value.length <= 128) {
      results.push([text, job, value]);
    }
  }
  return results;
}

function boundedInteger(value: unknown, fallback: number, minimum: number, maximum: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < minimum || value > maximum) throw new Error('Invalid script inspection limit.');
  return value;
}

function httpReference(reference: unknown): URL | null {
  const raw: unknown = typeof reference === 'string' ? reference : recordOf(reference)?.['url'];
  if (typeof raw !== 'string' || raw.length > 2048) return null;
  try {
    const url = new URL(raw);
    return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password ? url : null;
  } catch {
    return null;
  }
}

function retireVersion(value: string): string | null {
  const version = value.replace(MIN_SUFFIX, '');
  return classifyVersion(version).kind === 'invalid' ? null : version;
}

/** 参照スキャンの結果（T-008）。例外・上限超過は空配列でなく state として残し、集計・表示で unknown として扱う。 */
export interface ReferenceScanResult {
  readonly state: 'inspected' | 'timeout' | 'error' | 'no-data' | 'no-references';
  readonly detections: ReferenceDetection[];
}

// Retire.js scanFileName + scanUri on script URLs. Query strings and fragments are not used.
export function detectReferenceComponentsDetailed(
  references: unknown, snapshot: unknown,
  options: { readonly timeoutMs?: number; readonly referenceConflicts?: unknown } = {},
): ReferenceScanResult {
  const { timeoutMs = 250, referenceConflicts = [] } = options;
  const index = repositoryIndex(snapshot);
  const referenceList: readonly unknown[] = Array.isArray(references) ? references : [references];
  const list: readonly unknown[] = referenceList.slice(0, MAX_REFERENCES);
  if (!index || !index.referenceScan.length) return { state: 'no-data', detections: [] };
  const texts: ScannerText[] = [];
  const owners: number[] = [];
  const conflictList: readonly unknown[] = Array.isArray(referenceConflicts) ? referenceConflicts : [];
  const conflicts = new Set(conflictList.flatMap((entry: unknown): string[] => {
    const entryRecord = recordOf(entry);
    const url: unknown = entryRecord?.['url'];
    const name: unknown = entryRecord?.['name'];
    const parsed = httpReference(url);
    if (!parsed) return [];
    parsed.hash = '';
    return [`${parsed.href}\u0000${scalarKeyText(name)}`];
  }));
  const urls = new Map<number, string>();
  list.forEach((reference: unknown, position: number) => {
    const url = httpReference(reference);
    if (!url) return;
    url.hash = '';
    urls.set(position, url.href);
    texts.push(['filename', url.pathname.split('/').at(-1)], ['uri', url.origin + url.pathname]);
    owners.push(position, position);
  });
  if (!texts.length) return { state: 'no-references', detections: [] };
  let found: ScannerRow[];
  try {
    found = runScanner(index.referenceScan, texts, timeoutMs);
  } catch (error) {
    const code: unknown = isRecord(error) ? error['code'] : undefined;
    return { state: code === 'ERR_SCRIPT_EXECUTION_TIMEOUT' ? 'timeout' : 'error', detections: [] };
  }
  const detections = new Map<string, ReferenceDetection | null>();
  for (const [text, job, value] of found) {
    const version = retireVersion(value);
    if (version === null || HASH_LIKE.test(version)) continue;
    const referenceJob = index.referenceJobs[job];
    if (referenceJob === undefined) continue;
    const { name, method } = referenceJob;
    const reference = owners[text];
    if (reference === undefined) continue;
    const href: string = urls.get(reference) ?? '';
    if (conflicts.has(`${href}\u0000${name}`)) continue;
    const key = `${String(reference)}|${name}`;
    const previous: ReferenceDetection | null | undefined = detections.get(key);
    if (previous === undefined) detections.set(key, Object.freeze({ name, version, method, reference }));
    else if (previous?.version !== version) detections.set(key, null);
  }
  return { state: 'inspected', detections: [...detections.values()].filter((detection): detection is ReferenceDetection => Boolean(detection)) };
}

export function detectReferenceComponents(
  references: unknown, snapshot: unknown,
  options: { readonly timeoutMs?: number; readonly referenceConflicts?: unknown } = {},
): ReferenceDetection[] {
  return detectReferenceComponentsDetailed(references, snapshot, options).detections;
}

// Only leading license comments can independently declare a package version.
function licenseBannerDetections(content: string): ContentDetection[] {
  let prefix = content.slice(0, BANNER_SCAN_CHARS).trimStart();
  const detections: ContentDetection[] = [];
  for (let comment = 0; comment < 4 && prefix.startsWith('/*'); comment += 1) {
    const end = prefix.indexOf('*/', 2);
    if (end < 0) break;
    const licensed = prefix.startsWith('/*!') || prefix.startsWith('/**');
    const lines = prefix.slice(2, end).replace(/^[!*]/, '').split('\n')
      .map((line: string) => line.trim().replace(/^\*[ \t]*/, '')).filter(Boolean);
    prefix = prefix.slice(end + 2).trimStart();
    const first = lines[0] ?? '';
    if (!licensed && !first.startsWith('@license')) continue;
    const header = first === '@license' ? (lines[1] ?? '') : first;
    const match = BANNER_HEADER.exec(header);
    if (!match) continue;
    const componentKey = match[1];
    if (componentKey === undefined) continue;
    const name: string | undefined = BANNER_COMPONENTS.get(componentKey.toLowerCase());
    if (name === undefined) continue;
    // React's shared license banner can describe another distribution such as react-dom.
    if (name === 'react' && lines.some((line: string) => /^react-(?:dom|server-dom)(?:\W|$)/i.test(line))) continue;
    const versionText = match[2];
    if (versionText === undefined) continue;
    const version = retireVersion(versionText);
    if (version !== null) detections.push({ name, version, method: 'license-banner' });
  }
  return detections;
}

// Preserve Retire.js precedence and check it against explicit leading license declarations.
export function detectContentComponents(
  body: unknown, snapshot: unknown,
  options: { readonly maxBytes?: number; readonly timeoutMs?: number } = {},
): ContentResult {
  const { maxBytes = SCRIPT_LIMITS.maxBytes, timeoutMs = SCRIPT_LIMITS.timeoutMs } = options;
  const index = repositoryIndex(snapshot);
  if (!index) return { state: 'no-data', detections: [] };
  const bytes: BufferBytes | null = Buffer.isBuffer(body) ? body : (typeof body === 'string' ? Buffer.from(body, 'utf8') : null);
  if (!bytes) return { state: 'invalid', detections: [] };
  if (bytes.length > maxBytes) return { state: 'too-large', detections: [] };
  const content: string = bytes.toString('utf8').replace(/\r\n|\r/g, '\n');
  let found: ScannerRow[];
  try {
    found = runScanner(index.contentScan, [['content', content]], timeoutMs);
  } catch (error) {
    const code: unknown = isRecord(error) ? error['code'] : undefined;
    return { state: code === 'ERR_SCRIPT_EXECUTION_TIMEOUT' ? 'timeout' : 'error', detections: [] };
  }
  const hits: { filecontent: ContentDetection[]; filecontentreplace: ContentDetection[] } = { filecontent: [], filecontentreplace: [] };
  for (const [, job, value] of found) {
    const contentJob = index.contentJobs[job];
    if (contentJob === undefined) continue;
    const { name, method } = contentJob;
    const version = retireVersion(value);
    if (version !== null) {
      const bucket: ContentDetection[] | null = method === 'filecontent' ? hits.filecontent : method === 'filecontentreplace' ? hits.filecontentreplace : null;
      if (bucket !== null) bucket.push({ name, version, method });
    }
  }
  let chosen: ContentDetection[] = hits.filecontent.length ? hits.filecontent : hits.filecontentreplace;
  if (!chosen.length) {
    const hashed: { readonly name: string; readonly version: string } | undefined =
      index.hashes.get(createHash('sha1').update(content).digest('hex'));
    if (hashed) chosen = [{ name: hashed.name, version: hashed.version, method: 'hash' }];
  }
  const versionsByName = new Map<string, Map<string | undefined, ContentDetection>>();
  for (const detection of [...chosen, ...licenseBannerDetections(content)]) {
    const { name, version } = detection;
    const info = classifyVersion(version);
    const normalized: string | undefined = info.kind === 'invalid' ? undefined : info.version;
    const versions: Map<string | undefined, ContentDetection> = versionsByName.get(name) ?? new Map<string | undefined, ContentDetection>();
    if (!versions.has(normalized)) versions.set(normalized, detection);
    versionsByName.set(name, versions);
  }
  const detections: ContentDetection[] = [];
  const ambiguous: string[] = [];
  for (const [name, versions] of versionsByName) {
    // Distinct markers in one body can be stale or bundled. They do not establish one served version.
    if (versions.size > 1) ambiguous.push(name);
    else {
      const first = versions.values().next().value;
      if (first !== undefined) detections.push(Object.freeze(first));
    }
  }
  return { state: 'inspected', detections: detections.slice(0, MATCH_LIMIT), ...(ambiguous.length && { ambiguous }) };
}

// Only absolute HTTPS script URLs on the audited origin are eligible for body inspection.
export function selectSameOriginScripts(
  target: unknown, urls: unknown,
  options: { readonly maxFiles?: unknown } = {},
): SameOriginScriptSelection {
  const { maxFiles } = options;
  if (typeof target !== 'string') throw new TypeError('Invalid URL');
  const page = new URL(target);
  const limit = boundedInteger(maxFiles, SCRIPT_LIMITS.maxFiles, 1, 20);
  const seen = new Set<string>();
  const ranked: URL[][] = [[], [], []];
  let rejected = 0;
  const urlList: readonly unknown[] = Array.isArray(urls) ? urls : [];
  for (const raw of urlList) {
    const url: URL | null = typeof raw === 'string' ? httpReference(raw) : null;
    if (!url || url.protocol !== 'https:' || url.origin !== page.origin) {
      rejected += 1;
      continue;
    }
    url.hash = '';
    if (seen.has(url.href)) continue;
    seen.add(url.href);
    const library = KNOWN_SCRIPT_FILE.exec(url.pathname.split('/').at(-1) ?? '');
    // Rank exact basenames for body inspection. Query parameters do not establish the version.
    const priority: number = library !== null && library[1] !== undefined ? 0 : library !== null ? 1 : 2;
    const bucket = ranked[priority];
    if (bucket === undefined) continue;
    bucket.push(url);
  }
  const paths = new Set<string>();
  const preferred: string[] = [];
  const variants: string[] = [];
  for (const url of ranked.flat()) {
    (paths.has(url.pathname) ? variants : preferred).push(url.href);
    paths.add(url.pathname);
  }
  const selected: string[] = [...preferred, ...variants].slice(0, limit);
  return { selected, unique: seen.size, rejected, overflow: seen.size - selected.length };
}

function distinctReferences(references: unknown, include: (url: URL) => boolean): string[] {
  const urls = new Set<string>();
  const referenceList: readonly unknown[] = Array.isArray(references) ? references : [];
  for (const raw of referenceList) {
    const url = httpReference(raw);
    if (!url || !include(url)) continue;
    url.hash = '';
    urls.add(url.href);
  }
  return [...urls];
}

function responseBody(response: unknown): BufferBytes | null {
  const bodyValue: unknown = recordOf(response)?.['body'];
  if (Buffer.isBuffer(bodyValue)) return bodyValue;
  if (bodyValue instanceof Uint8Array) return Buffer.from(bodyValue);
  return typeof bodyValue === 'string' ? Buffer.from(bodyValue, 'utf8') : null;
}

// Collects version evidence for the CVE/EOL checks. fetchScript is the caller's pinned, same-host HTTPS transport;
// it is called only for same-origin URLs of an allowed HTTPS target. External URLs are read as strings, never fetched.
export async function collectScriptEvidence(options: CollectScriptEvidenceOptions = {}): Promise<ScriptEvidenceResult> {
  const {
    target, allowedHosts, sameOriginScripts = [], externalScripts = [], referenceHints = [], referenceConflicts = [], fetchScript, snapshot,
    maxFiles, maxBytes, timeoutMs, budgetMs,
  } = options;
  if (typeof target !== 'string') throw new TypeError('Invalid URL');
  const page = new URL(target);
  if (page.protocol !== 'https:' || page.username || page.password
      || !Array.isArray(allowedHosts) || !allowedHosts.includes(page.hostname)) {
    throw new Error('Script inspection requires an allowed HTTPS target.');
  }
  const bytesLimit = boundedInteger(maxBytes, SCRIPT_LIMITS.maxBytes, 1, 2 * 1_048_576);
  const scanLimit = boundedInteger(timeoutMs, SCRIPT_LIMITS.timeoutMs, 10, 5_000);
  const budget = boundedInteger(budgetMs, SCRIPT_LIMITS.budgetMs, 100, 60_000);
  const { selected, unique, rejected, overflow } = selectSameOriginScripts(target, sameOriginScripts, { maxFiles });
  const summary: ScriptEvidenceSummary = {
    sameOrigin: unique, selected: selected.length, inspected: 0, failed: 0, rejectedType: 0, tooLarge: 0, timedOut: 0,
    notFetched: overflow, rejected,
  };
  if (!repositoryIndex(snapshot)) return { detections: [], summary: { ...summary, notFetched: unique } };
  const sameOrigin = distinctReferences(sameOriginScripts, (url: URL) => url.origin === page.origin);
  const external = distinctReferences(externalScripts, (url: URL) => url.origin !== page.origin);
  const referenced: string[] = [...sameOrigin, ...external];
  const positions = new Map(referenced.map((href: string, reference: number): readonly [string, number] => [href, reference]));
  const referenceScan: ReferenceScanResult = detectReferenceComponentsDetailed(referenced, snapshot, { referenceConflicts });
  if (referenceScan.state === 'timeout') summary.referenceTimedOut = 1;
  else if (referenceScan.state === 'error') summary.referenceFailed = 1;
  const references: ReferenceDetection[] = [...referenceScan.detections];
  const hints: readonly unknown[] = Array.isArray(referenceHints) ? referenceHints : [];
  for (const hint of hints) {
    const hintRecord = recordOf(hint);
    const url: unknown = hintRecord?.['url'];
    const name: unknown = hintRecord?.['name'];
    const version: unknown = hintRecord?.['version'];
    const parsed = httpReference(url);
    if (!parsed || typeof name !== 'string' || !COMPONENT_NAME.test(name) || typeof version !== 'string' || classifyVersion(version).kind === 'invalid') continue;
    parsed.hash = '';
    const reference: number | undefined = positions.get(parsed.href);
    if (reference !== undefined) references.push({ name, version, method: 'reference', reference });
  }
  const content = new Map<string, ContentResult>();
  if (!isScriptFetchFn(fetchScript)) {
    summary.notFetched += selected.length;
  } else {
    const fetchFn: ScriptFetchFn = fetchScript;
    const started = performance.now();
    for (const url of selected) {
      if (performance.now() - started > budget) {
        summary.notFetched += 1;
        continue;
      }
      let response: unknown;
      try {
        response = await fetchFn(url);
      } catch {
        summary.failed += 1;
        continue;
      }
      const responseRecord = recordOf(response);
      // Non-string contentType is malformed transport output: treat it as an unknown type (rejected below), not as absent.
      const contentTypeValue: unknown = responseRecord?.['contentType'];
      const statusValue: unknown = responseRecord?.['status'];
      const truncatedValue: unknown = responseRecord?.['truncated'];
      const contentTypeText: string = typeof contentTypeValue === 'string'
        ? contentTypeValue
        : contentTypeValue == null ? '' : 'unknown';
      const media = (contentTypeText.split(';')[0] ?? '').trim().toLowerCase();
      const body = responseBody(response);
      if (statusValue !== 200 || !body) summary.failed += 1;
      else if (media && !SCRIPT_MEDIA.has(media)) summary.rejectedType += 1;
      else if (truncatedValue === true || body.length > bytesLimit) summary.tooLarge += 1;
      else {
        const result = detectContentComponents(body, snapshot, { maxBytes: bytesLimit, timeoutMs: scanLimit });
        if (result.state === 'inspected') {
          summary.inspected += 1;
          content.set(url, result);
          if (result.ambiguous) summary.ambiguous = (summary.ambiguous ?? 0) + 1;
        } else if (result.state === 'timeout') summary.timedOut += 1;
        else if (result.state === 'too-large') summary.tooLarge += 1;
        else summary.failed += 1;
      }
    }
  }
  const detections: ScriptEvidenceDetection[] = [];
  const seenReferences = new Set<string>();
  for (const detection of references) {
    const href = referenced[detection.reference];
    if (href === undefined) continue;
    const url = new URL(href);
    const body: ContentResult | undefined = content.get(href);
    // The served body supersedes the file name for the same component.
    const superseded: boolean = body !== undefined
      && (body.detections.some(({ name }: ContentDetection) => name === detection.name)
        || (body.ambiguous !== undefined && body.ambiguous.includes(detection.name)));
    if (superseded) continue;
    const classified = classifyVersion(detection.version);
    const normalizedVersion: string | undefined = classified.kind === 'invalid' ? undefined : classified.version;
    const key = `${String(detection.reference)}|${detection.name}|${normalizedVersion ?? ''}`;
    if (seenReferences.has(key)) continue;
    seenReferences.add(key);
    detections.push(Object.freeze({ name: detection.name, version: detection.version, method: detection.method,
      origin: url.origin === page.origin ? 'same-origin' : 'external' }));
  }
  for (const body of content.values()) {
    for (const detection of body.detections) detections.push(Object.freeze({ ...detection, origin: 'same-origin' }));
  }
  return { detections, summary: Object.freeze(summary) };
}

// ---- Correlation ----

function collectEntries(components: unknown): { entries: CollectedEntry[]; inputs: number; invalid: number; overflow: number; overflowLabels: string[] } {
  const entries = new Map<string, CollectedEntry>();
  let inputs = 0;
  let invalid = 0;
  const componentList: readonly unknown[] = Array.isArray(components) ? components : [];
  for (const component of componentList) {
    inputs += 1;
    const componentRecord = recordOf(component);
    const name: unknown = componentRecord?.['name'];
    const version: unknown = componentRecord?.['version'];
    const method: unknown = componentRecord?.['method'];
    const info = classifyVersion(version);
    if (info.kind === 'invalid') { invalid += 1; continue; }
    if (typeof name !== 'string' || !COMPONENT_NAME.test(name)) continue;
    const key = `${name}\u0000${info.version}`;
    const entry: CollectedEntry = entries.get(key) ?? { name, info };
    if (typeof method === 'string' && isContentMethod(method) && (entry.bodyMethod === undefined || entry.bodyMethod === 'license-banner')) entry.bodyMethod = method;
    entries.set(key, entry);
  }
  // Deterministic order before the cap, so which entries overflow does not depend on input order (R14-05).
  const list: CollectedEntry[] = [...entries.values()].sort((a: CollectedEntry, b: CollectedEntry) => {
    const ka = `${a.name}\u0000${a.info.version}`;
    const kb = `${b.name}\u0000${b.info.version}`;
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });
  const overflowEntries: CollectedEntry[] = list.slice(MAX_ENTRIES);
  return {
    entries: list.slice(0, MAX_ENTRIES), inputs, invalid,
    overflow: overflowEntries.length,
    overflowLabels: overflowEntries.map((entry: CollectedEntry) => `${entry.name} ${entry.info.version}`),
  };
}

function rowsFor(name: string, version: string, rules: readonly RetireRule[], extra: AdvisoryRowExtra = {}): AdvisoryRow[] {
  const rows: AdvisoryRow[] = [];
  for (const rule of rules) {
    const [ghsa, ...extraGhsa] = rule.ghsa;
    if (rule.cve.length) {
      for (const cve of rule.cve) {
        const row: AdvisoryRow = { component: name, version, cve, ...(ghsa !== undefined && { ghsa }), ...extra };
        rows.push(row);
      }
      // GHSA IDs beyond the first still belong to this rule; report each on its own row (R14-02).
      for (const id of extraGhsa) {
        const row: AdvisoryRow = { component: name, version, ghsa: id, ...extra };
        rows.push(row);
      }
    } else {
      for (const id of rule.ghsa) {
        const row: AdvisoryRow = { component: name, version, ghsa: id, ...extra };
        rows.push(row);
      }
    }
  }
  return rows;
}

function uniqueRows(rows: readonly AdvisoryRow[]): readonly AdvisoryRow[] {
  const seen = new Set<string>();
  return rows.filter((row: AdvisoryRow) => {
    const key = `${row.component}|${row.version}|${row.basis ?? ''}|${row.cve ?? row.ghsa ?? ''}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).map((row: AdvisoryRow) => Object.freeze(row));
}

function correlate(entries: readonly CollectedEntry[], byName: ReadonlyMap<string, readonly RetireRule[]>): CorpusResult {
  const confirmed: AdvisoryRow[] = [];
  const candidates: AdvisoryRow[] = [];
  const indeterminate: AdvisoryRow[] = [];
  const excluded: AdvisoryRow[] = [];
  let covered = 0;
  for (const { name, info, bodyMethod } of entries) {
    const rules: readonly RetireRule[] | undefined = byName.get(name);
    if (rules === undefined || rules.length === 0) continue;
    covered += 1;
    const matched: RetireRule[] = [];
    const patched: RetireRule[] = [];
    for (const rule of rules) {
      const affected = inRange(info.version, rule) || (info.kind === 'distributor' && inRange(info.base, rule));
      if (affected) (rule.excludes.includes(info.version) ? patched : matched).push(rule);
    }
    const matchedIds = new Set(matched.flatMap((rule: RetireRule) => [...rule.cve, ...rule.ghsa]));
    excluded.push(...rowsFor(name, info.version, patched, { basis: 'excluded', basisLabel: '修正版として除外（データの除外指定）' }).filter((row: AdvisoryRow) => {
      const rowId: string = row.cve ?? row.ghsa ?? '';
      return !matchedIds.has(rowId);
    }));
    if (!matched.length) continue;
    if (info.kind === 'distributor') indeterminate.push(...rowsFor(name, info.version, matched, { basis: 'indeterminate', basisLabel: '配布元固有の版表記（バックポート判定不能）' }));
    else if (bodyMethod !== undefined) confirmed.push(...rowsFor(name, info.version, matched, {
      basis: 'confirmed',
      basisLabel: bodyMethod === 'license-banner' ? '版確認済み（実ファイルのライセンス表記）' : '版確認済み（実ファイルの版）',
    }));
    else candidates.push(...rowsFor(name, info.version, matched, { basis: 'candidate', basisLabel: 'CVE 候補（推定版）' }));
  }
  return {
    confirmed: uniqueRows(confirmed), candidates: uniqueRows(candidates),
    indeterminate: uniqueRows(indeterminate), excluded: uniqueRows(excluded), covered,
  };
}

function summarizeMatches(values: readonly string[]): string {
  const text = values.slice(0, DISPLAY_LIMIT).join('、');
  return values.length > DISPLAY_LIMIT ? `${text}（全${String(values.length)}件中${String(DISPLAY_LIMIT)}件表示）` : text;
}

function pairLabels(rows: readonly AdvisoryRow[]): string[] {
  return rows.map((row: AdvisoryRow) => `${row.component} ${row.version} → ${row.cve ?? row.ghsa ?? ''}`);
}

function scriptCoverage(summary: unknown): string {
  if (!isRecord(summary)) return '';
  const count = (key: string): number => {
    const value: unknown = summary[key];
    return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : 0;
  };
  const gaps: ReadonlyArray<readonly [string, string]> = [['取得失敗', 'failed'], ['対象外の形式', 'rejectedType'], ['上限超過', 'tooLarge'], ['解析時間の上限', 'timedOut'],
    ['参照スキャンの上限超過（未確認）', 'referenceTimedOut'], ['参照スキャンの失敗（未確認）', 'referenceFailed'],
    ['同じファイル内で版候補が矛盾', 'ambiguous'], ['未取得', 'notFetched']];
  const gapText: string[] = gaps
    .filter(([, key]: readonly [string, string]) => count(key)).map(([label, key]: readonly [string, string]) => `${label} ${String(count(key))}件`);
  return [`同一オリジンの JS ${String(count('sameOrigin'))}件中 実体を確認 ${String(count('inspected'))}件`, ...gapText].join('、');
}

const CVE_COMMON: CveCommon = {
  id: 'cve-correlation', category: 'cve', title: '既知の CVE 照合', scoreable: false,
  criterion: '識別した版をローカルの Retire.js データの影響範囲（プレリリース境界と除外を含む）と照合します。同一オリジンの実ファイルの版宣言・ハッシュで確かめた版は「版確認済みの照合候補」、ファイル名・URL から推定した版は「推定版の照合候補」として表示します。配布元独自の版表記はバックポートの有無を判定できないため未確認に分けます。',
  verify: '管理側で実際に配布しているファイルの出所、バージョン、パッチ適用状況を確認し、再診断してください。',
  recommendation: '版が未確認の場合は、まず管理画面や配布元で使用中の版を確認してください。照合候補があれば、提供元の修正版と移行手順を確認してください。',
};

function isFresh(publishedAt: unknown, now: Date, source: string | undefined, digest: string | undefined): boolean {
  // Only a parseable date aged 0..MAX_DATA_AGE_DAYS is fresh. Undated (including legacy
  // snapshots without publishedAt), invalid and future dates are stale, so rows become
  // unverified through the existing stale-data path in evaluateAdvisories().
  // Freshness goes through the shared web-data-freshness module (R14-04); no per-subsystem reimplementation.
  if (typeof publishedAt !== 'string') return false;
  return isFreshSnapshot('retire-js', digest ?? source ?? publishedAt, publishedAt, now, MAX_AGE_MS, DATA_FRESHNESS_SKEW_MS);
}

function cveEvidence(result: CorpusResult): string {
  const { confirmed, candidates, indeterminate } = result;
  const backport = indeterminate.length ? '配布元独自の版表記の版はバックポートの有無を判定できないため未確認として分けました。' : '';
  if (confirmed.length) {
    return '版確認済みの照合候補は同一オリジンの実ファイルの版宣言またはハッシュで版を確かめたものです。推定版の照合候補はファイル名・URL が根拠です。'
      + backport + '版を変えない個別の修正（バックポート）、サイト上での利用箇所と悪用可能性は未確認です。';
  }
  if (candidates.length) return '公開ファイル名やURLから推定した版が既知の影響範囲と一致した候補です。実ファイルやパッチの有無は未確認です。' + backport;
  if (indeterminate.length) return '影響範囲に入る版がありますが、配布元独自の版表記のためバックポートの有無を判定できず、未確認とします。';
  return '照合対象で候補は見つかりませんでした。該当情報がない製品や未対応の版範囲は未確認です。';
}

function evaluateAdvisories(components: unknown, snapshot: unknown, options: AdvisoryEvaluationOptions = {}): AdvisoryEvaluation {
  const { now = new Date(), scripts } = options;
  const index: RetireIndex | null = retireIndex(snapshot);
  // cveUnavailable lets the KEV row blame the right side (stale/missing CVE data vs genuinely no candidates, R14-07).
  const none: Pick<AdvisoryEvaluation, 'confirmedCves' | 'candidateCves' | 'indeterminate' | 'cveUnavailable'> = { confirmedCves: [], candidateCves: [], indeterminate: 0, cveUnavailable: null };
  const coverage = scriptCoverage(scripts);
  const indexSource: string | undefined = index?.source;
  const sourceUrl: string | undefined = SOURCE.test(indexSource ?? '') ? indexSource : undefined;
  const dataset: { readonly sourceUrl?: string; readonly source?: string } = sourceUrl !== undefined ? {
    sourceUrl,
    source: `Retire.js（Apache-2.0、影響範囲と公開 ID の抜粋） ${sourceUrl} / 版の日付 ${index?.publishedAt ?? '未設定'} / 元データ SHA-256 ${index?.digest ?? 'undefined'}`,
  } : {};
  if (index && !isFresh(index.publishedAt, now, index.source, index.digest)) {
    return { check: { ...CVE_COMMON, ...dataset, status: 'unverified',
      evidence: `データの公開日が鮮度の条件（${String(MAX_DATA_AGE_DAYS)}日以内）を満たしません。`,
      observedValue: coverage ? `未照合 ／ ${coverage}` : '未照合' }, ...none, cveUnavailable: 'stale' as const };
  }
  if (!index || !Array.isArray(components) || !components.length) {
    return {
      check: { ...CVE_COMMON, ...dataset, status: 'unverified', evidence: index
        ? '照合対象となるバージョンを確認できませんでした。'
        : '利用範囲を確認済みの照合データがありません。',
        observedValue: coverage ? `未照合 ／ ${coverage}` : '未照合' },
      ...none, cveUnavailable: index ? null : 'no-data' as const,
    };
  }
  const { entries, inputs, invalid, overflow, overflowLabels } = collectEntries(components);
  const result: CorpusResult = correlate(entries, index.byName);
  const { confirmed, candidates, indeterminate, excluded } = result;
  const segments: string[] = [
    ...(confirmed.length ? [`版確認済みの照合候補 ${String(confirmed.length)}件：${summarizeMatches(pairLabels(confirmed))}`] : []),
    ...(candidates.length ? [`推定版の照合候補 ${String(candidates.length)}件：${summarizeMatches(pairLabels(candidates))}`] : []),
    ...(indeterminate.length ? [`バックポート判定不能（未確認） ${String(indeterminate.length)}件：${summarizeMatches(pairLabels(indeterminate))}`] : []),
    ...(excluded.length ? [`修正版としてデータで除外 ${String(excluded.length)}件：${summarizeMatches(pairLabels(excluded))}`] : []),
    ...(!confirmed.length && !candidates.length ? [`同梱データで照合した識別候補 ${String(result.covered)}件 / 検出候補 ${String(inputs)}件`] : []),
    ...(invalid ? [`解釈できない版 ${String(invalid)}件は未照合`] : []),
    ...(overflow ? [`照合の上限（${String(MAX_ENTRIES)}件）を超えた ${String(overflow)}件は未照合：${summarizeMatches(overflowLabels)}`] : []),
    ...(index.legacy && index.droppedRules ? [`旧形式データで読み込めなかった規則 ${String(index.droppedRules)}件は未照合`] : []),
    ...(coverage ? [coverage] : []),
  ];
  const usesGhsa = [confirmed, candidates, indeterminate, excluded].some((rows: readonly AdvisoryRow[]) => rows.some((row: AdvisoryRow) => row.ghsa !== undefined));
  const cves = (rows: readonly AdvisoryRow[]): string[] => [...new Set(rows.map((row: AdvisoryRow) => row.cve).filter((value): value is string => Boolean(value)))];
  const expiryWarning: string | null = dataExpiryWarning(index.publishedAt, now);
  return {
    check: {
      ...CVE_COMMON,
      status: confirmed.length || candidates.length ? 'review' : 'unverified',
      evidence: cveEvidence(result) + 'この照合データは CVSS 深刻度や提供元が指定した修正版を収録していません。'
        + (expiryWarning !== null ? ` ${expiryWarning}` : ''),
      observedValue: segments.join(' ／ '),
      sourceUrl: usesGhsa && sourceUrl !== undefined ? [sourceUrl, GHSA_LICENSE_URL] : sourceUrl,
      source: dataset.source !== undefined && dataset.source !== '' ? dataset.source
        + (usesGhsa ? ` ／ GHSA ID：GitHub Advisory Database（CC BY 4.0、ID のみ抜粋） ${GHSA_LICENSE_URL}` : '') : dataset.source,
      // Rows for the report tables: matched rows carry basis (confirmed / candidate). Backport-unknown rows stay apart.
      candidates: [...confirmed, ...candidates],
      indeterminate,
      excluded,
      counts: { confirmed: confirmed.length, candidate: candidates.length, indeterminate: indeterminate.length, excluded: excluded.length },
    },
    confirmedCves: cves(confirmed),
    candidateCves: cves(candidates),
    indeterminate: indeterminate.length,
    cveUnavailable: null,
  };
}

// ---- CISA KEV ----

// Prepared catalogs and the invalid marker (null) are cached by identity, mirroring the
// Retire.js repository index. prepareKevCatalog stays fail-closed; only inspection fails soft.
const kevCatalogs = new WeakMap<object, PreparedKevCatalog | null>();

export function prepareKevCatalog(catalog: unknown): PreparedKevCatalog {
  const cacheable = isWeakMapKey(catalog);
  if (cacheable && kevCatalogs.has(catalog)) {
    const cached: PreparedKevCatalog | null | undefined = kevCatalogs.get(catalog);
    if (cached) return cached;
    throw new Error('Invalid CISA KEV catalog projection.');
  }
  try {
    const catalogRecord = recordOf(catalog);
    const catalogVersion: unknown = catalogRecord?.['catalogVersion'];
    const sha256: unknown = catalogRecord?.['sha256'];
    const ids: unknown = catalogRecord?.['ids'];
    if (typeof catalogVersion !== 'string' || !KEV_VERSION.test(catalogVersion)
        || typeof sha256 !== 'string' || !SHA256.test(sha256) || !Array.isArray(ids) || !ids.length) {
      throw new Error('Invalid CISA KEV catalog projection.');
    }
    const idList: readonly unknown[] = ids;
    const entries: unknown[] = [...idList];
    if (!entries.every(isCve) || new Set(entries).size !== entries.length) {
      throw new Error('Invalid CISA KEV catalog identifiers.');
    }
    const idsValidated: string[] = entries.filter(isCve);
    const prepared: PreparedKevCatalog = Object.freeze({ catalogVersion, sha256, ids: Object.freeze(idsValidated) });
    if (cacheable) kevCatalogs.set(catalog, prepared);
    return prepared;
  } catch (error) {
    if (cacheable) kevCatalogs.set(catalog, null);
    throw error;
  }
}

function kevIndex(catalog: unknown): PreparedKevCatalog | null {
  try {
    return prepareKevCatalog(catalog);
  } catch {
    return null;
  }
}

// Verify the original feed bytes against the separately recorded digest before extracting IDs.
export function projectKevCatalog(content: unknown, expectedSha256: unknown): PreparedKevCatalog {
  if (!Buffer.isBuffer(content) || typeof expectedSha256 !== 'string' || !SHA256.test(expectedSha256)) {
    throw new Error('A local CISA KEV catalog and its recorded SHA-256 are required.');
  }
  const sha256 = createHash('sha256').update(content).digest('hex');
  if (sha256 !== expectedSha256) throw new Error('CISA KEV catalog digest mismatch.');
  const data: unknown = JSON.parse(content.toString('utf8'));
  const dataRecord = recordOf(data);
  const vulnerabilities: unknown = dataRecord?.['vulnerabilities'];
  const countValue: unknown = dataRecord?.['count'];
  if (!Array.isArray(vulnerabilities) || countValue !== vulnerabilities.length) {
    throw new Error('Invalid CISA KEV catalog count.');
  }
  const vulnerabilityList: readonly unknown[] = vulnerabilities;
  return prepareKevCatalog({
    catalogVersion: dataRecord?.['catalogVersion'], sha256,
    ids: vulnerabilityList.map((entry: unknown) => recordOf(entry)?.['cveID']),
  });
}

/** カタログ版（YYYY.MM.DD）の実在する発効日（UTC深夜）の epoch ms。不正な版では null。 */
function kevReleasedMs(catalogVersion: unknown): number | null {
  const versionText = typeof catalogVersion === 'string' ? catalogVersion : '';
  const match = KEV_VERSION.exec(versionText);
  if (!match) return null;
  const released = Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
  if (new Date(released).getUTCDate() !== Number(match[3])) return null;
  return released;
}

// The catalog version (YYYY.MM.DD) must be a real date within the freshness window (shared DATA_FRESHNESS_SKEW_MS tolerance).
// The window itself is judged by the shared web-data-freshness module (R14-04). Basis date = catalogVersion date, same 45-day window as Retire/product (T-007).
export function isKevCatalogFresh(catalogVersion: unknown, now: Date = new Date(), maxAgeDays: number = MAX_DATA_AGE_DAYS): boolean {
  const versionText = typeof catalogVersion === 'string' ? catalogVersion : '';
  const released = kevReleasedMs(versionText);
  if (released === null || !Number.isFinite(now.getTime())) return false;
  return isFreshSnapshot('cisa-kev', versionText, new Date(released).toISOString(), now, maxAgeDays * DAY_MS, DATA_FRESHNESS_SKEW_MS);
}

function kevExpiryWarning(catalogVersion: string, now: Date): string | null {
  const released = kevReleasedMs(catalogVersion);
  return released === null ? null : dataExpiryWarning(new Date(released).toISOString(), now);
}

const KEV_COMMON: KevCommon = {
  id: 'kev-correlation', category: 'kev', title: 'CISA KEV 収載状況', scoreable: false,
  criterion: `版確認済みまたは推定版の照合候補に含まれる CVE ID を、カタログ版の日付から${String(MAX_DATA_AGE_DAYS)}日以内のローカルの CISA KEV カタログと照合します。バックポート判定不能の候補は照合しません。`,
  verify: '管理側で配布中の実ファイルの版とパッチ適用状況を確認してください。',
  recommendation: '収載された CVE 候補の影響範囲と提供元の修正情報を優先して確認してください。',
};

function inspectKev(evaluation: KevEvaluationInput, catalog: unknown, now: Date): KevCheck {
  if (catalog === undefined) {
    return { ...KEV_COMMON, status: 'unconfirmed', evidence: '照合用の CISA KEV カタログが構成されていません。', observedValue: '未照合' };
  }
  const prepared: PreparedKevCatalog | null = kevIndex(catalog);
  if (!prepared) {
    return { ...KEV_COMMON, status: 'unconfirmed', evidence: 'CISA KEV カタログの形式が不正なため照合できませんでした。', observedValue: '未照合' };
  }
  const { catalogVersion, sha256, ids } = prepared;
  const base: KevCommon & { readonly source: string; readonly sourceUrl: string } = { ...KEV_COMMON, source: `CISA KEV ${KEV_SOURCE} / カタログ版 ${catalogVersion} / 元データ SHA-256 ${sha256}`, sourceUrl: KEV_SOURCE };
  if (!isKevCatalogFresh(catalogVersion, now)) {
    return { ...base, status: 'unconfirmed', evidence: `カタログ版が鮮度の条件（${String(MAX_DATA_AGE_DAYS)}日以内）を満たしません。`, observedValue: '未照合' };
  }
  const skipped = evaluation.indeterminate ? `バックポート判定不能の ${String(evaluation.indeterminate)}件は照合していません。` : '';
  const matched: string[] = [...new Set([...evaluation.confirmedCves, ...evaluation.candidateCves])];
  if (!matched.length) {
    // Name the side that actually blocks matching (R14-07): stale/missing CVE data is not "no candidates".
    const reason = evaluation.cveUnavailable === 'stale'
      ? 'CVE 照合データ（Retire.js）が鮮度の条件を満たさないため、照合対象となる CVE 候補を確認できませんでした。CVE データの更新が必要です。'
      : evaluation.cveUnavailable === 'no-data'
        ? '利用範囲を確認済みの CVE 照合データがないため、照合対象となる CVE 候補を確認できませんでした。'
        : evaluation.indeterminate
          ? 'バックポート判定不能の候補のみで、照合対象となる CVE 候補はありません。'
          : '観測した範囲で照合対象となる CVE 候補を確認できませんでした。';
    return { ...base, status: 'unconfirmed', evidence: reason + skipped, observedValue: '未照合' };
  }
  const known = new Set(ids);
  const fromConfirmed: string[] = evaluation.confirmedCves.filter((id: string) => known.has(id));
  const fromCandidates: string[] = evaluation.candidateCves.filter((id: string) => known.has(id) && !fromConfirmed.includes(id));
  const listed: string[] = [...fromConfirmed, ...fromCandidates];
  const expiryWarning: string | null = kevExpiryWarning(catalogVersion, now);
  const warningSuffix: string = expiryWarning !== null ? ` ${expiryWarning}` : '';
  if (!listed.length) {
    return {
      ...base, status: 'unconfirmed', listed: [],
      evidence: 'このカタログ版に収載された CVE 候補はありません。対象ホストへの影響と悪用の有無は未確認です。' + skipped + warningSuffix,
      observedValue: `収載を確認した CVE 0件 / 照合した CVE 候補 ${String(matched.length)}件`,
    };
  }
  return {
    ...base, status: 'review', listed,
    evidence: 'CISA KEV に収載された CVE です。対象ホストへの影響と悪用の有無は未確認です。' + skipped + warningSuffix,
    observedValue: [
      ...(fromConfirmed.length ? [`確認済みの版 ${String(fromConfirmed.length)}件：${summarizeMatches(fromConfirmed)}`] : []),
      ...(fromCandidates.length ? [`CVE 候補 ${String(fromCandidates.length)}件：${summarizeMatches(fromCandidates)}`] : []),
    ].join(' ／ '),
  };
}

export function inspectAdvisories(components: unknown, snapshot: unknown, options: AdvisoryEvaluationOptions): AdvisoryCheck {
  return evaluateAdvisories(components, snapshot, options).check;
}

// options.now: judgment time (freshness). options.scripts: summary returned by collectScriptEvidence().
export function inspectAdvisoryChecks(
  components: unknown, snapshot: unknown, kevCatalog: unknown, options: AdvisoryChecksOptions = {},
): [AdvisoryCheck, KevCheck] {
  const now: Date = options.now ?? new Date();
  const evaluation: AdvisoryEvaluation = evaluateAdvisories(components, snapshot, { ...options, now });
  const productCandidateList: readonly unknown[] = Array.isArray(options.productCandidates) ? options.productCandidates : [];
  const productCves: string[] = productCandidateList
    .map((row: unknown) => recordOf(row)?.['cve']).filter(isCve);
  const candidateCves: string[] = [...new Set([...evaluation.candidateCves, ...productCves])];
  return [evaluation.check, inspectKev({ ...evaluation, candidateCves }, kevCatalog, now)];
}

// ---- CLI: classify Retire.js CLI results with the same rules (detection method and version suffix) ----

export function classifyRetireResults(report: unknown): RetireClassification {
  const groups = new Map<string, RetireCliGroup>();
  let unversioned = 0;
  let unidentified = 0;
  const dataValue: unknown = recordOf(report)?.['data'];
  const fileList: readonly unknown[] = Array.isArray(dataValue) ? dataValue : [];
  for (const file of fileList) {
    const resultsValue: unknown = recordOf(file)?.['results'];
    const resultList: readonly unknown[] = Array.isArray(resultsValue) ? resultsValue : [];
    for (const result of resultList) {
      const resultRecord = recordOf(result);
      const vulnerabilitiesValue: unknown = resultRecord?.['vulnerabilities'];
      const vulnerabilities: readonly unknown[] = Array.isArray(vulnerabilitiesValue) ? vulnerabilitiesValue : [];
      const componentName: unknown = resultRecord?.['component'];
      const versionValue: unknown = resultRecord?.['version'];
      const detectionValue: unknown = resultRecord?.['detection'];
      if (!vulnerabilities.length || typeof componentName !== 'string') continue;
      const info = classifyVersion(typeof versionValue === 'string' ? versionValue.replace(MIN_SUFFIX, '') : undefined);
      if (info.kind === 'invalid') {
        unversioned += 1;
        continue;
      }
      const ids: string[] = [];
      for (const vulnerability of vulnerabilities) {
        const identifiersRecord = recordOf(recordOf(vulnerability)?.['identifiers']);
        const cve: string[] = strings(identifiersRecord?.['CVE']).filter(isCve);
        const githubId: unknown = identifiersRecord?.['githubID'];
        if (cve.length) ids.push(...cve);
        else if (typeof githubId === 'string' && GHSA.test(githubId)) ids.push(githubId);
        else unidentified += 1;
      }
      const basis: RetireCliBasis = info.kind === 'distributor' ? 'indeterminate' : (isContentMethod(detectionValue) ? 'confirmed' : 'candidate');
      const key = `${basis}|${componentName}|${info.version}`;
      const entry: RetireCliGroup = groups.get(key) ?? { component: componentName, version: info.version, basis, methods: new Set<string>(), ids: new Set<string>() };
      if (typeof detectionValue === 'string') entry.methods.add(detectionValue);
      for (const id of ids) entry.ids.add(id);
      groups.set(key, entry);
    }
  }
  const rows = (basis: RetireCliBasis): readonly RetireCliRow[] => [...groups.values()].filter((entry: RetireCliGroup) => entry.basis === basis).map(({ component, version, methods, ids }: RetireCliGroup) =>
    Object.freeze({ component, version, basis, methods: Object.freeze([...methods]), ids: Object.freeze([...ids]) }));
  return Object.freeze({
    confirmed: Object.freeze(rows('confirmed')), candidates: Object.freeze(rows('candidate')),
    indeterminate: Object.freeze(rows('indeterminate')), unversioned, unidentified,
  });
}
