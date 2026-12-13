// endoflife.date（MIT）のローカル投影で、JavaScript ライブラリのサポート終了を照合する。所有：S2。
// 版の正規化と「配布元独自の版表記」の判定は既知の CVE 照合（web-advisories.mjs）と同じ関数を使う。
// 実行時動作は従来の web-eol.mjs と同一に保つ。
// 未移行の web-advisories.mjs（classifyVersion / isContentMethod / MAX_DATA_AGE_DAYS）は
// 文字列指定子の動的読込で最小型に絞る（同期 API のため top-level await で初期化時に読む。
// web-feodo-cache.mts / web-carpathian-feed.mts と同じ作法）。
import { isRecord } from './web-types.mjs';
import { isFreshSnapshot } from './web-data-freshness.mjs';

/** classifyVersion の戻り値（web-advisories.mjs）。invalid のときは version を持たない。 */
type ClassifiedVersion = {
  readonly kind: 'release' | 'prerelease' | 'distributor';
  readonly version: string;
  readonly base: string;
};
type VersionInfo = { readonly kind: 'invalid'; readonly version?: undefined } | ClassifiedVersion;
type ClassifyVersionFn = (raw: unknown) => VersionInfo;
type IsContentMethodFn = (method: unknown) => boolean;

const advisoriesSpecifier: string = './web-advisories.mjs';
const advisoriesModule: unknown = await import(advisoriesSpecifier);
const classifyVersionValue: unknown = isRecord(advisoriesModule) ? advisoriesModule['classifyVersion'] : undefined;
if (typeof classifyVersionValue !== 'function') {
  throw new TypeError('./web-advisories.mjs の classifyVersion を取得できませんでした');
}
const classifyVersion: ClassifyVersionFn = classifyVersionValue as ClassifyVersionFn;
const isContentMethodValue: unknown = isRecord(advisoriesModule) ? advisoriesModule['isContentMethod'] : undefined;
if (typeof isContentMethodValue !== 'function') {
  throw new TypeError('./web-advisories.mjs の isContentMethod を取得できませんでした');
}
const isContentMethod: IsContentMethodFn = isContentMethodValue as IsContentMethodFn;
const maxDataAgeDaysValue: unknown = isRecord(advisoriesModule) ? advisoriesModule['MAX_DATA_AGE_DAYS'] : undefined;
if (typeof maxDataAgeDaysValue !== 'number') {
  throw new TypeError('./web-advisories.mjs の MAX_DATA_AGE_DAYS を取得できませんでした');
}
const MAX_DATA_AGE_DAYS: number = maxDataAgeDaysValue;

export type LifecycleProduct = 'jquery' | 'vue' | 'bootstrap';

/** projectLifecycle / prepareLifecycle が作るリリース系列1件。 */
export interface LifecycleRelease {
  readonly cycle: string;
  readonly securityEnded: boolean;
  readonly activeEnded: boolean;
  readonly securityEndedOn: string | null;
}

/** 検証済みの製品別サポート情報（prepareLifecycle では凍結される）。 */
export interface LifecycleSnapshot {
  readonly product: LifecycleProduct;
  readonly generatedAt: string;
  readonly digest: string;
  readonly releases: readonly LifecycleRelease[];
}

/** projectLifecycle が受ける生データ（endoflife.date の投影前）。検証前なので型は付けない。 */
interface RawReleaseView {
  readonly name?: unknown;
  readonly isEol?: unknown;
  readonly isEoas?: unknown;
  readonly eolFrom?: unknown;
}

interface RawLifecycleView {
  readonly generated_at?: unknown;
  readonly result?: { readonly name?: unknown; readonly releases?: unknown } | null;
}

/** prepareLifecycle が受ける各スナップショットの生の形。 */
interface SnapshotView {
  readonly product?: unknown;
  readonly generatedAt?: unknown;
  readonly digest?: unknown;
  readonly releases?: unknown;
}

interface ReleaseView {
  readonly cycle?: unknown;
  readonly securityEnded?: unknown;
  readonly activeEnded?: unknown;
  readonly securityEndedOn?: unknown;
}

interface ComponentView {
  readonly name?: unknown;
  readonly version?: unknown;
  readonly method?: unknown;
}

const PRODUCTS: ReadonlySet<string> = new Set(['jquery', 'vue', 'bootstrap']);
const STABLE = /^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})$/;
const CYCLE = /^(0|[1-9]\d{0,4})(?:\.(0|[1-9]\d{0,4}))?$/;
const DAY = 86_400_000;
const MAX_ENTRIES = 20;

function isLifecycleProduct(value: unknown): value is LifecycleProduct {
  return typeof value === 'string' && PRODUCTS.has(value);
}

function validDay(value: unknown): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test((value ?? '') as string)) return false;
  const date = new Date(value as string);
  return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

export function projectLifecycle(raw: unknown, digest: string): LifecycleSnapshot {
  const rawView = raw as RawLifecycleView | null;
  const result = rawView?.result;
  const product: unknown = result?.name;
  if (!isLifecycleProduct(product) || !Array.isArray(result?.releases) || !/^[a-f0-9]{64}$/.test(digest)) {
    throw new Error('Invalid support lifecycle data.');
  }
  const generated = Date.parse(rawView?.generated_at as string);
  if (!Number.isFinite(generated)) throw new Error('Invalid lifecycle generation date.');
  const generatedAt = new Date(generated).toISOString();
  const releases: LifecycleRelease[] = (result?.releases as unknown[])
    .filter((row: unknown) => {
      const view = row as RawReleaseView | null;
      return CYCLE.test((view?.name ?? '') as string)
        && typeof view?.isEol === 'boolean' && typeof view?.isEoas === 'boolean';
    })
    .map((row: unknown) => {
      const view = row as RawReleaseView;
      return {
        cycle: view.name as string, securityEnded: view.isEol as boolean, activeEnded: view.isEoas as boolean,
        securityEndedOn: validDay(view.eolFrom) ? (view.eolFrom as string) : null,
      };
    });
  return { product, generatedAt, digest, releases };
}

export function prepareLifecycle(snapshots: unknown): readonly LifecycleSnapshot[] {
  if (!Array.isArray(snapshots) || snapshots.length > PRODUCTS.size) throw new Error('Invalid lifecycle projection.');
  const names = new Set<LifecycleProduct>();
  const list: LifecycleSnapshot[] = snapshots.map((entry: unknown) => {
    const view = entry as SnapshotView | null;
    const product: unknown = view?.product;
    if (!isLifecycleProduct(product) || names.has(product) || !Number.isFinite(Date.parse(view?.generatedAt as string))
      || !/^[a-f0-9]{64}$/.test(view?.digest as string) || !Array.isArray(view?.releases)
      || (view?.releases as unknown[]).length > 100) {
      throw new Error('Invalid lifecycle projection.');
    }
    names.add(product);
    const cycles = new Set<string>();
    const releases: LifecycleRelease[] = (view?.releases as unknown[]).map((row: unknown) => {
      const rowView = row as ReleaseView | null;
      const cycle: unknown = rowView?.cycle;
      if (!CYCLE.test((cycle ?? '') as string) || cycles.has(cycle as string) || typeof rowView?.securityEnded !== 'boolean'
        || typeof rowView?.activeEnded !== 'boolean' || (rowView?.securityEndedOn !== null && !validDay(rowView?.securityEndedOn))) {
        throw new Error('Invalid lifecycle release projection.');
      }
      cycles.add(cycle as string);
      return Object.freeze({ ...(row as ReleaseView) }) as LifecycleRelease;
    });
    return Object.freeze({ ...(view as SnapshotView), releases: Object.freeze(releases) }) as LifecycleSnapshot;
  });
  return Object.freeze(list);
}

function supportState(cycle: LifecycleRelease): string {
  if (cycle.securityEnded) return 'セキュリティサポート終了' + (cycle.securityEndedOn ? '（' + cycle.securityEndedOn + '）' : '');
  const status = cycle.activeEnded ? '通常サポート終了・セキュリティサポート継続' : 'セキュリティサポート継続';
  return cycle.securityEndedOn ? `${status}（公表期限 ${cycle.securityEndedOn}）` : status;
}

interface LifecycleEntry {
  name: LifecycleProduct;
  info: ClassifiedVersion;
  confirmed: boolean;
}

function lifecycleEntries(components: unknown): { entries: LifecycleEntry[]; invalid: number } {
  const entries = new Map<string, LifecycleEntry>();
  const list: readonly unknown[] = Array.isArray(components) ? components : [];
  let invalid = 0;
  for (const component of list) {
    const { name, version, method } = (component ?? {}) as ComponentView;
    if (!isLifecycleProduct(name)) continue;
    const info = classifyVersion(version);
    if (info.kind === 'invalid') { invalid += 1; continue; }
    const key = `${name}\u0000${info.version}`;
    const entry = entries.get(key) ?? { name, info, confirmed: false };
    entry.confirmed ||= isContentMethod(method);
    entries.set(key, entry);
  }
  return { entries: [...entries.values()], invalid };
}

export interface LifecycleMatch {
  readonly name: LifecycleProduct;
  readonly version: string;
  readonly state: string;
  readonly versionEvidence: 'file-content' | 'reference';
}

export interface LifecycleIndeterminate {
  readonly name: LifecycleProduct;
  readonly version: string;
}

export interface LifecycleResult {
  readonly id: 'eol';
  readonly category: 'eol';
  readonly title: string;
  readonly scoreable: false;
  readonly evidenceLevel: 'inferred';
  readonly status: 'review' | 'observed' | 'unverified';
  readonly observedValue: string;
  readonly evidence: string;
  readonly criterion: string;
  readonly recommendation: string;
  readonly matches: LifecycleMatch[];
  readonly indeterminate: LifecycleIndeterminate[];
  readonly sourceUrl: string[] | undefined;
  readonly source: string;
}

// components: { name, version, method? }. method filecontent / filecontentreplace / hash means the served file was read.
export function inspectLifecycle(components: unknown, snapshots: unknown, now: Date = new Date()): LifecycleResult {
  const matches: Array<{ name: LifecycleProduct; version: string; cycle: LifecycleRelease; confirmed: boolean }> = [];
  const indeterminate: LifecycleIndeterminate[] = [];
  const missing: string[] = [];
  const relevantSources = new Map<LifecycleProduct, LifecycleSnapshot>();
  const { entries: collectedEntries, invalid } = lifecycleEntries(components);
  // Deterministic order before the cap, so overflow does not depend on input order (R14-05).
  const entries = [...collectedEntries].sort((a, b) => {
    const ka = `${a.name}\u0000${a.info.version}`;
    const kb = `${b.name}\u0000${b.info.version}`;
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });
  const overflowEntries = entries.slice(MAX_ENTRIES);
  const snapshotList: readonly unknown[] = Array.isArray(snapshots) ? snapshots : [];
  for (const { name, info, confirmed } of entries.slice(0, MAX_ENTRIES)) {
    // A distributor build (e.g. 1.12.4-wp) may carry extended support or backports, so upstream EOL is not decisive.
    if (info.kind === 'distributor') {
      indeterminate.push(Object.freeze({ name, version: info.version }));
      continue;
    }
    if (info.kind !== 'release' || !STABLE.test(info.version)) {
      missing.push(`${name} ${info.version}：照合対象となる安定版の形式を確認できません（未確認）`);
      continue;
    }
    const snapshot = snapshotList.find((entry: unknown) => {
      const view = entry as SnapshotView | null;
      return view?.product === name && Array.isArray(view?.releases);
    }) as LifecycleSnapshot | undefined;
    const age = now.getTime() - Date.parse(snapshot?.generatedAt ?? '');
    if (snapshot && Number.isFinite(age)) relevantSources.set(name, snapshot);
    // Freshness goes through the shared web-data-freshness module (R14-04).
    const fresh = snapshot !== undefined
      && isFreshSnapshot('endoflife-date', snapshot.digest ?? name, snapshot.generatedAt, now, MAX_DATA_AGE_DAYS * DAY);
    if (!fresh) {
      missing.push(`${name} ${info.version}：${MAX_DATA_AGE_DAYS}日以内のサポート情報なし（未確認）`);
      continue;
    }
    const cycle = (snapshot as LifecycleSnapshot).releases.filter(row => info.version.startsWith(row.cycle + '.'))
      .sort((left, right) => right.cycle.length - left.cycle.length)[0];
    if (cycle?.securityEndedOn
        && cycle.securityEnded !== (now.toISOString().slice(0, 10) >= cycle.securityEndedOn)) {
      missing.push(`${name} ${info.version}：公表期限 ${cycle.securityEndedOn} と収録された終了状態が一致しません（未確認）`);
    } else if (cycle) matches.push({ name, version: info.version, cycle, confirmed });
    else missing.push(`${name} ${info.version}：該当するリリース系列の情報なし（未確認）`);
  }
  const ended = matches.filter(({ cycle }) => cycle.securityEnded);
  const segments = [
    ...matches.map(({ name, version, cycle, confirmed }) =>
      `${name} ${version}：${supportState(cycle)}（${confirmed ? '実ファイルの版' : 'ファイル名・URL からの推定版'}）`),
    ...indeterminate.map(({ name, version }) => `${name} ${version}：配布元独自の版表記のため判定不能（未確認）`),
    ...missing,
    ...(invalid ? [`解釈できない版 ${invalid}件（未確認）`] : []),
    ...(overflowEntries.length ? [`照合上限を超えた ${overflowEntries.length} 件（未確認）：${overflowEntries.map(entry => `${entry.name} ${entry.info.version}`).join('、')}`] : []),
  ];
  return {
    id: 'eol', category: 'eol', title: 'JavaScript のサポート終了', scoreable: false,
    evidenceLevel: 'inferred',
    status: ended.length ? 'review' : (matches.length === entries.length && matches.length ? 'observed' : 'unverified'),
    observedValue: segments.length ? segments.join(' ／ ') : `対象製品の版または${MAX_DATA_AGE_DAYS}日以内のデータなし`,
    evidence: '実ファイルの版宣言、またはファイル名・URL から推定した版のリリース系列を照合しました。配布元の延長サポートやバックポート、実際のサポート契約・パッチ適用は未確認です。',
    criterion: `jQuery、Vue、Bootstrap の安定版を、取得から${MAX_DATA_AGE_DAYS}日以内の製品別系列と照合します。配布元独自の版表記とプレリリース版は判定しません。`,
    recommendation: '該当候補について製品の管理者と提供元のサポート条件を確認し、必要なら対応版へ更新してください。',
    matches: matches.map(({ name, version, cycle, confirmed }): LifecycleMatch => Object.freeze({
      name, version, state: supportState(cycle), versionEvidence: confirmed ? 'file-content' as const : 'reference' as const,
    })),
    indeterminate,
    sourceUrl: relevantSources.size ? [...relevantSources.keys()].map(name => 'https://endoflife.date/' + name) : undefined,
    source: relevantSources.size ? [...relevantSources].map(([name, snapshot]) =>
      `endoflife.date（MIT） https://endoflife.date/${name} ／ ${snapshot.generatedAt} ／ 元データ SHA-256 ${snapshot.digest}`).join(' ／ ') : '未照合',
  };
}
