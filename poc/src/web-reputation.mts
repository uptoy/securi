// 接続先IPの掲載照合（Carpathian / PSBL / Feodo Tracker の検証済みスナップショット）。
// 実行時動作は従来の web-reputation.mjs と同一に保つ。
// @types/node が無いため、node:crypto / node:net は文字列指定子の動的読込で
// 最小型に絞る（prepare 系は同期 API のため top-level await で初期化時に読む。
// carpathian-projection.mts と同じ作法）。
import { isRecord } from './web-types.mjs';

interface HashLike {
  update(data: Uint8Array): HashLike;
  digest(encoding: string): string;
}
type CreateHashFn = (algorithm: string) => HashLike;
type IsIPv4Fn = (address: string) => boolean;

/** バイト列（実行時は node:buffer の Buffer。toString('utf8') が utf8 として働く）。 */
type BufferBytes = Uint8Array & { toString(encoding: string): string };

function isCreateHashFn(value: unknown): value is CreateHashFn {
  return typeof value === 'function';
}

function isIsIPv4Fn(value: unknown): value is IsIPv4Fn {
  return typeof value === 'function';
}

const cryptoSpecifier: string = 'node:crypto';
const cryptoModule: unknown = await import(cryptoSpecifier);
const createHashValue: unknown = isRecord(cryptoModule) ? cryptoModule['createHash'] : undefined;
if (!isCreateHashFn(createHashValue)) {
  throw new TypeError('node:crypto の createHash を取得できませんでした');
}
const createHash: CreateHashFn = createHashValue;

const netSpecifier: string = 'node:net';
const netModule: unknown = await import(netSpecifier);
const isIPv4Value: unknown = isRecord(netModule) ? netModule['isIPv4'] : undefined;
if (!isIsIPv4Fn(isIPv4Value)) {
  throw new TypeError('node:net の isIPv4 を取得できませんでした');
}
const isIPv4: IsIPv4Fn = isIPv4Value;

/** 照合結果の区別（lookupState）。listed と not-listed 以外は未照合側の状態。 */
export type UnverifiedLookupState =
  | 'unavailable' | 'fetch-failed' | 'cache-invalid' | 'stale' | 'empty' | 'no-address';

/** inspect 系の戻り値の lookupState。未照合側に listed / not-listed を足した値域。 */
export type ReputationLookupState = UnverifiedLookupState | 'listed' | 'not-listed';

/** prepareCarpathianSnapshot の戻り値（verifiedSnapshot のメタデータ。凍結される）。 */
export interface CarpathianSnapshot {
  readonly generatedAt: string;
  readonly expiresAt: string;
  readonly digest: string;
  readonly originSha256: string;
  readonly entries: number;
}

/** prepareLocalPsbl の戻り値（verifiedSnapshot のメタデータ。凍結される）。 */
export interface PsblSnapshot {
  readonly collectedAt: string;
  readonly expiresAt: string;
  readonly digest: string;
  readonly entries: number;
}

/** prepareFeodoSnapshot の戻り値（verifiedSnapshot のメタデータ。凍結される）。 */
export interface FeodoSnapshot {
  readonly collectedAt: string;
  readonly publishedAt: string;
  readonly expiresAt: string;
  readonly digest: string;
  readonly entries: number;
}

/** recordFeodoFailure の previous（前回の取得・公表日時。凍結される）。 */
export interface FeodoPreviousSnapshot {
  readonly collectedAt: string;
  readonly publishedAt: string;
}

/** recordFeodoFailure の戻り値（verifiedSnapshot のメタデータ。凍結される）。 */
export interface FeodoFailureSnapshot {
  readonly failure: string;
  readonly attemptedAt: string | null;
  readonly previous: FeodoPreviousSnapshot | null;
}

/** Feodo の検証済みスナップショット（正常取得か取得失敗か）。 */
export type FeodoDatasetSnapshot = FeodoSnapshot | FeodoFailureSnapshot;

/** FEODO_FAILURE_REASONS の鍵（取得失敗の理由コード）。 */
export type FeodoFailureReason =
  | 'timeout' | 'network' | 'http-status' | 'redirect' | 'too-large' | 'format' | 'write' | 'cache-invalid';

/** recordFeodoFailure の入力。previous は実行時に日時が読めるものだけ残る。 */
export interface FeodoFailureInput {
  readonly attemptedAt?: unknown;
  readonly reason: string;
  readonly previous?: unknown;
}

/** describeFeodoSnapshot の戻り値。fresh のとき evidence は持たない。 */
export type FeodoDatasetDescription =
  | { readonly state: 'unavailable' | 'cache-invalid' | 'fetch-failed' | 'stale' | 'empty'; readonly evidence: string }
  | { readonly state: 'fresh'; readonly evidence?: undefined };

interface ReputationBasic {
  readonly id: string;
  readonly title: string;
  readonly category: string;
  readonly scoreable: boolean;
  readonly sourceUrl: string | readonly string[];
  readonly criterion: string;
  readonly recommendation: string;
  readonly verify: string;
}

interface TextBasic extends ReputationBasic {
  readonly scoreable: false;
  readonly sourceUrl: string;
}

interface FeodoBasic extends ReputationBasic {
  readonly scoreable: false;
  readonly sourceUrl: string[];
}

interface UnverifiedFields {
  readonly status: 'unverified';
  readonly lookupState: UnverifiedLookupState;
  readonly source: string;
  readonly observedValue: string;
  readonly evidence: string;
}

/** inspectCarpathianSnapshot の戻り値。 */
export interface CarpathianCheck extends TextBasic {
  readonly status: 'review' | 'observed' | 'unverified';
  readonly lookupState: ReputationLookupState;
  readonly source: string;
  readonly observedValue: string;
  readonly evidence: string;
}

/** inspectLocalPsbl の戻り値。 */
export interface PsblCheck extends TextBasic {
  readonly status: 'review' | 'observed' | 'unverified';
  readonly lookupState: ReputationLookupState;
  readonly source: string;
  readonly observedValue: string;
  readonly evidence: string;
}

/** inspectFeodoSnapshot の戻り値。検証済みスナップショットがあるとき dataset を添える。 */
export interface FeodoCheck extends FeodoBasic {
  readonly status: 'review' | 'observed' | 'unverified';
  readonly lookupState: ReputationLookupState;
  readonly source: string;
  readonly observedValue: string;
  readonly evidence: string;
  readonly dataset?: FeodoDatasetSnapshot;
}

/** prepareCarpathianSnapshot が読む JSON の生の形。検証前に型は付けず、値域は実行時に絞る。 */
interface CarpathianDocumentView {
  readonly generatedAt?: unknown;
  readonly expiresAt?: unknown;
  readonly format?: unknown;
  readonly source?: unknown;
  readonly feed?: unknown;
  readonly attribution?: unknown;
  readonly licenseUrl?: unknown;
  readonly originSha256?: unknown;
  readonly manifestSha256?: unknown;
  readonly ipv4?: unknown;
}

interface ProvenanceRecord {
  readonly provider: string;
  readonly ips: Set<string>;
}

// 照合結果の区別（lookupState）。listed と not-listed 以外は status=unverified（未照合）で、安全の根拠にしない。
// unavailable 未取得 / fetch-failed 最新の取得が失敗 / cache-invalid キャッシュ不整合 / stale 鮮度不足
// / empty 0件 / no-address 接続IP不明 / listed 掲載 / not-listed このスナップショットに未掲載
const UNVERIFIED_LABELS: Readonly<Record<UnverifiedLookupState, string>> = Object.freeze({
  unavailable: '未取得', 'fetch-failed': '取得失敗', 'cache-invalid': 'キャッシュ不整合', stale: '鮮度不足',
  empty: '0件', 'no-address': '接続IP不明',
});

const PSBL = 'https://psbl.org/howto/';
const MAX_AGE = 48 * 60 * 60 * 1000;
const CARPATHIAN = 'https://carpathian.ai/threat-intelligence';
const CARPATHIAN_FEED = 'https://api.carpathian.ai/public/threat-intel/blocklist.txt';
const CARPATHIAN_WINDOW = 2 * 60 * 60 * 1000;
const SHA256 = /^[a-f0-9]{64}$/;

const provenance = new WeakMap<object, ProvenanceRecord>();

function provenanceRecord(snapshot: unknown): ProvenanceRecord | undefined {
  return typeof snapshot === 'object' && snapshot !== null ? provenance.get(snapshot) : undefined;
}

function verifiedSnapshot<T extends object>(provider: string, metadata: T, ips: readonly string[]): T {
  const snapshot = Object.freeze(metadata);
  provenance.set(snapshot, { provider, ips: new Set(ips) });
  return snapshot;
}

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

function isIpv4List(value: unknown): value is readonly string[] {
  if (!isUnknownArray(value)) return false;
  return value.every((entry: unknown): entry is string => typeof entry === 'string' && isIPv4(entry));
}

function isoDate(value: unknown): string | null {
  if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean' && typeof value !== 'bigint') {
    return null;
  }
  const time = Date.parse(String(value));
  return Number.isFinite(time) ? new Date(time).toISOString() : null;
}

function unverifiedResult<B extends ReputationBasic>(basic: B, state: UnverifiedLookupState, evidence: string, source: string): B & UnverifiedFields {
  return { ...basic, status: 'unverified', lookupState: state, source, observedValue: `未照合（${UNVERIFIED_LABELS[state]}）`, evidence };
}

export function validateReputationSnapshot(snapshot: unknown, provider: string): void {
  if (snapshot !== undefined && provenanceRecord(snapshot)?.provider !== provider) {
    throw new Error('Unverified reputation snapshot.');
  }
}

export function prepareCarpathianSnapshot(data: BufferBytes, expectedDigest: string): CarpathianSnapshot {
  const digest = createHash('sha256').update(data).digest('hex');
  if (!SHA256.test(expectedDigest) || digest !== expectedDigest) {
    throw new Error('Invalid Carpathian projection digest.');
  }
  const parsed: unknown = JSON.parse(data.toString('utf8'));
  if (!isRecord(parsed)) {
    throw new Error('Invalid Carpathian projection or provenance.');
  }
  const document: CarpathianDocumentView = parsed;
  const start = isoDate(document.generatedAt);
  const end = isoDate(document.expiresAt);
  const originSha256: unknown = document.originSha256;
  const manifestSha256: unknown = document.manifestSha256;
  const ipv4: unknown = document.ipv4;
  if (document.format !== 'carpathian-inbound-ipv4-v1' || document.source !== CARPATHIAN
      || document.feed !== CARPATHIAN_FEED || document.attribution !== 'Carpathian, LLC'
      || document.licenseUrl !== 'https://creativecommons.org/licenses/by/4.0/'
      || start === null || end === null || Date.parse(end) - Date.parse(start) !== CARPATHIAN_WINDOW
      || typeof originSha256 !== 'string' || !SHA256.test(originSha256)
      || typeof manifestSha256 !== 'string' || !SHA256.test(manifestSha256)
      || !isIpv4List(ipv4) || ipv4.length === 0
      || new Set(ipv4).size !== ipv4.length) {
    throw new Error('Invalid Carpathian projection or provenance.');
  }
  return verifiedSnapshot('carpathian', { generatedAt: start, expiresAt: end, digest,
    originSha256, entries: ipv4.length }, ipv4);
}

export function inspectCarpathianSnapshot(address: string | null | undefined, snapshot: CarpathianSnapshot | undefined, now: number = Date.now()): CarpathianCheck {
  const basic: TextBasic = {
    id: 'blacklist-carpathian', title: '接続IPの照合（Carpathian の観測リスト）', category: 'blacklist', scoreable: false,
    sourceUrl: CARPATHIAN,
    criterion: 'データ提供元がブロックした通信元のリストから IPv4 を抽出し、生成後2時間以内の版に接続先 IP が含まれるか照合します。',
    recommendation: '掲載時は共有 IP の利用状況を確認し、提供元の観測範囲を管理者と確認してください。',
    verify: '提供元の最新リストと接続先 IP を再照合します。',
  };
  validateReputationSnapshot(snapshot, 'carpathian');
  if (!snapshot) return unverifiedResult(basic, 'unavailable', '照合データが構成されていません。', '未取得・未照合');
  const source = `Carpathian, LLC ／ CC BY 4.0（creativecommons.org/licenses/by/4.0/） ／ IPv4 抽出・並べ替え、IPv6 省略 ／ 生成 ${snapshot.generatedAt} ／ SHA-256 ${snapshot.originSha256}`;
  if (!(now >= Date.parse(snapshot.generatedAt) && now <= Date.parse(snapshot.expiresAt))) {
    return unverifiedResult(basic, 'stale', '提供元の生成日時から2時間以内のスナップショットを確認できませんでした。', source);
  }
  const addressValue = address ?? '';
  if (!isIPv4(addressValue)) return unverifiedResult(basic, 'no-address', '照合先を確認できませんでした。', source);
  const record = provenanceRecord(snapshot);
  if (record === undefined || record.provider !== 'carpathian') {
    throw new Error('Unverified reputation snapshot.');
  }
  const listed = record.ips.has(addressValue);
  return {
    ...basic, status: listed ? 'review' : 'observed', lookupState: listed ? 'listed' : 'not-listed', source,
    observedValue: listed ? 'このリストに掲載' : 'このスナップショットに未掲載',
    evidence: '単一提供元による通信元の観測です。サイトの安全性、他のリスト、メール送信元は評価していません。',
  };
}

export function prepareLocalPsbl(data: BufferBytes, collectedAt: string, expectedDigest: string): PsblSnapshot {
  const timestamp = Date.parse(collectedAt);
  const digest = createHash('sha256').update(data).digest('hex');
  if (!Number.isFinite(timestamp) || digest !== expectedDigest) {
    throw new Error('Invalid local PSBL provenance.');
  }
  const ips = data.toString('utf8').trimEnd().split(/\r?\n/);
  if (!ips.length || !ips.every(isIPv4)) throw new Error('Invalid local PSBL snapshot.');
  const expiresAt = new Date(timestamp + MAX_AGE).toISOString();
  return verifiedSnapshot('psbl', { collectedAt, expiresAt, digest, entries: ips.length }, ips);
}

export function inspectLocalPsbl(address: string | null | undefined, snapshot: PsblSnapshot | undefined, now: number = Date.now()): PsblCheck {
  const basic: TextBasic = {
    id: 'blacklist', title: 'ブラックリスト照合（PSBL）', category: 'blacklist', scoreable: false,
    criterion: '接続を確認した公開IPv4を、管理者が端末内で取得したPSBLのスナップショット（取得から48時間以内）と完全一致で照合します。',
    verify: 'メール運用の場合は、管理者が実際の送信元IPを別途確認してください。',
    recommendation: '掲載を確認した場合は、共有IPかどうかとメール運用への影響をネットワーク管理者に確認してください。',
    sourceUrl: PSBL,
  };
  const record = provenanceRecord(snapshot);
  if (record?.provider !== 'psbl' || snapshot === undefined) {
    return unverifiedResult(basic, 'unavailable', '端末内のPSBLスナップショットが設定されていないため、掲載の有無は判定していません。', '未取得・未照合');
  }
  const source = `PSBL ／ 取得日時 ${snapshot.collectedAt} ／ 有効期限 ${snapshot.expiresAt}（取得から48時間） ／ SHA-256 ${snapshot.digest}`;
  const age = now - Date.parse(snapshot.collectedAt);
  if (!(age >= 0 && age <= MAX_AGE)) {
    return unverifiedResult(basic, 'stale', `取得日時から48時間以内の範囲外です（有効期限 ${snapshot.expiresAt}）。掲載の有無は判定していません。`, source);
  }
  const addressValue = address ?? '';
  if (!isIPv4(addressValue)) {
    return unverifiedResult(basic, 'no-address', '照合対象の公開IPv4を確認できませんでした。', source);
  }
  const listed = record.ips.has(addressValue);
  return {
    ...basic, status: listed ? 'review' : 'observed', lookupState: listed ? 'listed' : 'not-listed', source,
    observedValue: listed ? '接続先の公開IPv4がPSBLに掲載' : '接続先の公開IPv4はこのPSBLスナップショットにありません',
    evidence: 'PSBLは迷惑メールに関する掲載情報です。Webサイトの安全性、他のリスト、実際のメール送信元は評価していません。',
  };
}

export const FEODO_PAGE = 'https://feodotracker.abuse.ch/blocklist/';
export const FEODO_TERMS = 'https://abuse.ch/terms-of-use/';
// 提供元は5分ごとに生成し、少なくとも15分ごとの更新を推奨している（FEODO_PAGE、2026-12-12 確認）。
export const FEODO_MAX_AGE = 15 * 60 * 1000;
export const FEODO_FAILURE_REASONS: Readonly<Record<FeodoFailureReason, string>> = Object.freeze({
  timeout: '応答の待ち時間を超過', network: '接続できず', 'http-status': 'HTTP 応答が 200 以外',
  redirect: '転送の応答（追跡しない）', 'too-large': 'サイズ上限を超過', format: '推奨リストの形式・件数・時刻の検証に失敗',
  write: 'キャッシュへの書き込みに失敗', 'cache-invalid': 'キャッシュとメタ情報の照合に失敗',
});

function isFeodoFailureReason(value: string): value is FeodoFailureReason {
  return Object.hasOwn(FEODO_FAILURE_REASONS, value);
}

export function prepareFeodoSnapshot(data: BufferBytes, collectedAt: string, expectedDigest: string): FeodoSnapshot {
  const fetched = Date.parse(collectedAt);
  const digest = createHash('sha256').update(data).digest('hex');
  if (!Number.isFinite(fetched) || digest !== expectedDigest) throw new Error('Invalid Feodo provenance.');
  const lines = data.toString('utf8').trim().split(/\r?\n/);
  if (!lines.some(line => /^# abuse\.ch Feodo Tracker Botnet C2 IP Blocklist \(recommended\)\s*#\s*$/.test(line))) {
    throw new Error('Expected the recommended Feodo snapshot.');
  }
  const timestamp = lines.map(line => /^# Last updated: (\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) UTC\s*#?\s*$/.exec(line))
    .filter((match): match is RegExpExecArray => match !== null);
  const stamp = timestamp.length === 1 ? timestamp[0] : undefined;
  const stampDate = stamp?.[1];
  const stampTime = stamp?.[2];
  const publishedAt = stampDate !== undefined && stampTime !== undefined ? `${stampDate}T${stampTime}Z` : null;
  const published = Date.parse(publishedAt ?? '');
  const declared = /^# END (\d{1,6}) entries?\s*$/.exec(lines.at(-1) ?? '');
  const ips = lines.filter(line => line !== '' && !line.startsWith('#')).map(line => line.trim());
  if (publishedAt === null || !Number.isFinite(published) || new Date(published).toISOString() !== publishedAt.replace('Z', '.000Z')
    || published > fetched || !declared || Number(declared[1]) !== ips.length
    || ips.some(ip => !isIPv4(ip)) || new Set(ips).size !== ips.length) {
    throw new Error('Incomplete or invalid recommended Feodo snapshot.');
  }
  const expiresAt = new Date(published + FEODO_MAX_AGE).toISOString();
  return verifiedSnapshot('feodo', { collectedAt, publishedAt, expiresAt, digest, entries: ips.length }, ips);
}

// 最新の取得試行が失敗した、またはキャッシュを検証できなかった状態。照合には使えない（未照合になる）。
export function recordFeodoFailure({ attemptedAt = null, reason, previous }: FeodoFailureInput = { reason: '' }): FeodoFailureSnapshot {
  if (!Object.hasOwn(FEODO_FAILURE_REASONS, reason)) throw new Error('Unknown Feodo failure reason.');
  const priorCollectedAt: string | null = isRecord(previous) ? isoDate(previous['collectedAt']) : null;
  const priorPublishedAt: string | null = isRecord(previous) ? isoDate(previous['publishedAt']) : null;
  const prior: FeodoPreviousSnapshot | null = priorCollectedAt !== null && priorPublishedAt !== null
    ? Object.freeze({ collectedAt: priorCollectedAt, publishedAt: priorPublishedAt }) : null;
  return verifiedSnapshot('feodo', { failure: reason, attemptedAt: isoDate(attemptedAt), previous: prior }, []);
}

function feodoSource(snapshot: FeodoDatasetSnapshot): string {
  if ('failure' in snapshot) {
    const previous = snapshot.previous
      ? ` ／ 前回の取得 ${snapshot.previous.collectedAt}（提供元の更新 ${snapshot.previous.publishedAt}）` : '';
    const label = snapshot.failure === 'cache-invalid' ? 'キャッシュ不整合' : `取得失敗（${snapshot.attemptedAt ?? '日時不明'}）`;
    return `abuse.ch Feodo Tracker 推奨リスト ／ ${label}${previous}`;
  }
  return `abuse.ch Feodo Tracker 推奨リスト（CC0、利用規約 §3.4） ／ 提供元の更新 ${snapshot.publishedAt}`
    + ` ／ 取得 ${snapshot.collectedAt} ／ 有効期限 ${snapshot.expiresAt} ／ ${String(snapshot.entries)}件 ／ SHA-256 ${snapshot.digest}`;
}

// データセット単位の判定（接続IPに依存しない）。fresh 以外は照合に使わない。判定の優先順は
// 未取得 → キャッシュ不整合・取得失敗 → 鮮度不足 → 0件。
export function describeFeodoSnapshot(snapshot: FeodoDatasetSnapshot | undefined, now: number = Date.now()): FeodoDatasetDescription {
  const record = provenanceRecord(snapshot);
  if (record?.provider !== 'feodo' || snapshot === undefined) return { state: 'unavailable', evidence: '照合用のスナップショットがありません（未取得）。掲載の有無は判定していません。' };
  if ('failure' in snapshot && snapshot.failure === 'cache-invalid') {
    return { state: 'cache-invalid', evidence: 'キャッシュのデータとメタ情報が一致しないか、形式の検証に失敗しました。掲載の有無は判定していません。' };
  }
  if ('failure' in snapshot) {
    const failureLabel = isFeodoFailureReason(snapshot.failure) ? FEODO_FAILURE_REASONS[snapshot.failure] : snapshot.failure;
    return { state: 'fetch-failed', evidence: `最新の取得が失敗しました（${failureLabel}）。以前に取得したデータには戻らず、掲載の有無は判定していません。` };
  }
  if (Date.parse(snapshot.collectedAt) > now) {
    return { state: 'stale', evidence: '取得日時が現在時刻より後のため、鮮度を確認できません。掲載の有無は判定していません。' };
  }
  const age = now - Date.parse(snapshot.publishedAt);
  if (!(age >= 0 && age <= FEODO_MAX_AGE)) {
    return { state: 'stale', evidence: `提供元の更新日時（${snapshot.publishedAt}）から15分を超えています（有効期限 ${snapshot.expiresAt}）。提供元が更新しない限り、取得し直しても照合できません。` };
  }
  if (!record.ips.size) return { state: 'empty', evidence: '提供元のスナップショットが0件のため、未掲載とは判定しません。' };
  return { state: 'fresh' };
}

type FeodoLookupOutcome =
  | { readonly state: UnverifiedLookupState; readonly evidence: string }
  | { readonly state: 'listed' | 'not-listed' };

function feodoState(record: ProvenanceRecord | undefined, snapshot: FeodoDatasetSnapshot | undefined, address: string | null | undefined, now: number): FeodoLookupOutcome {
  const description = describeFeodoSnapshot(snapshot, now);
  if (description.state !== 'fresh') return { state: description.state, evidence: description.evidence };
  const addressValue = address ?? '';
  if (!isIPv4(addressValue)) return { state: 'no-address', evidence: '対象に接続した公開IPv4を確認できませんでした。' };
  if (record === undefined || record.provider !== 'feodo') {
    return { state: 'unavailable', evidence: '照合用のスナップショットがありません（未取得）。掲載の有無は判定していません。' };
  }
  return { state: record.ips.has(addressValue) ? 'listed' : 'not-listed' };
}

export function inspectFeodoSnapshot(address: string | null | undefined, snapshot: FeodoDatasetSnapshot | undefined, now: number = Date.now()): FeodoCheck {
  const basic: FeodoBasic = {
    id: 'blacklist-feodo', title: '接続先IPの掲載照合（Feodo Tracker）', category: 'blacklist', scoreable: false,
    criterion: '接続した公開IPv4を、提供元の更新時刻から15分以内の推奨リストと完全一致で照合します。取得失敗・鮮度不足・0件は未照合です。',
    verify: '掲載を確認した場合は、採取元の現在の掲載状況とIPの割り当てを確認してください。',
    recommendation: '共有IPの影響も考慮し、該当するIPの割り当てを管理者に確認してください。',
    sourceUrl: [FEODO_PAGE, FEODO_TERMS],
  };
  const record = provenanceRecord(snapshot);
  const presentSnapshot = record?.provider === 'feodo' && snapshot !== undefined ? snapshot : undefined;
  const source = presentSnapshot !== undefined ? feodoSource(presentSnapshot) : '未取得・未照合';
  const dataset: { readonly dataset: FeodoDatasetSnapshot } | Record<string, never> =
    presentSnapshot !== undefined ? { dataset: { ...presentSnapshot } } : {};
  const outcome = feodoState(record, snapshot, address, now);
  if ('evidence' in outcome) return { ...unverifiedResult(basic, outcome.state, outcome.evidence, source), ...dataset };
  const listed = outcome.state === 'listed';
  return {
    ...basic, ...dataset, status: listed ? 'review' : 'observed', lookupState: outcome.state, source,
    observedValue: listed ? '照合した接続先IPv4が推奨リストに掲載' : '照合した接続先IPv4はこのスナップショットに未掲載',
    evidence: listed ? '特定のボットネットの指令サーバーに関する掲載情報です。共有IPや再割り当ての可能性があり、サイトへの侵害は判定していません。'
      : 'このスナップショット限りの照合結果です。特定のボットネットの指令サーバーに関する掲載情報であり、他のリスト、今後の掲載、サイトへの侵害、メールの送信評判は判定していません。',
  };
}
