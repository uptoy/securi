// endoflife.date（MIT）のローカル投影で、JavaScript ライブラリのサポート終了を照合する。所有：S2。
// 版の正規化と「配布元独自の版表記」の判定は既知の CVE 照合（web-advisories.mjs）と同じ関数を使う。
// 実行時動作は従来の web-eol.mjs と同一に保つ。
// web-advisories.mjs の分類関数は同じ型付きモジュールから静的に取り込む
// （以前の文字列指定子の動的読込で最小型に絞る作法は不要になった）。
import { classifyVersion, DATA_FRESHNESS_SKEW_MS, isContentMethod, MAX_DATA_AGE_DAYS } from './web-advisories.mjs';
import { isRecord } from './web-types.mjs';
import { isFreshSnapshot } from './web-data-freshness.mjs';
const PRODUCTS = new Set(['jquery', 'vue', 'bootstrap']);
const STABLE = /^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})$/;
const CYCLE = /^(0|[1-9]\d{0,4})(?:\.(0|[1-9]\d{0,4}))?$/;
const DAY = 86_400_000;
const MAX_ENTRIES = 20;
function isLifecycleProduct(value) {
    return typeof value === 'string' && PRODUCTS.has(value);
}
function isUnknownArray(value) {
    return Array.isArray(value);
}
function validDay(value) {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value))
        return false;
    const date = new Date(value);
    return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}
/** Date.parse が従来受けていた文字列化の範囲だけを再現する。不正な値は NaN。 */
function dateParseMs(value) {
    if (typeof value === 'string')
        return Date.parse(value);
    if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
        return Date.parse(String(value));
    }
    return Number.NaN;
}
function scalarToString(value) {
    if (typeof value === 'string')
        return value;
    if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint')
        return String(value);
    if (value === null)
        return 'null';
    if (value === undefined)
        return 'undefined';
    return '';
}
/** 1件のリリース行を検証する。不正な行は null（呼び出し側で fail-closed に扱う）。 */
function parseReleaseRow(row) {
    if (!isRecord(row))
        return null;
    const cycle = row['cycle'];
    const securityEnded = row['securityEnded'];
    const activeEnded = row['activeEnded'];
    const securityEndedOn = row['securityEndedOn'];
    if (typeof cycle !== 'string' || !CYCLE.test(cycle) || typeof securityEnded !== 'boolean' || typeof activeEnded !== 'boolean') {
        return null;
    }
    if (securityEndedOn === null)
        return { cycle, securityEnded, activeEnded, securityEndedOn: null };
    if (!validDay(securityEndedOn))
        return null;
    return { cycle, securityEnded, activeEnded, securityEndedOn };
}
/** inspectLifecycle 用にスナップショット1件を検証する。不正な形は null。 */
function parseSnapshotData(entry) {
    if (!isRecord(entry))
        return null;
    const product = entry['product'];
    const releasesValue = entry['releases'];
    if (!isLifecycleProduct(product) || !isUnknownArray(releasesValue))
        return null;
    const releases = [];
    for (const row of releasesValue) {
        const parsed = parseReleaseRow(row);
        if (parsed !== null)
            releases.push(parsed);
    }
    return { product, generatedAt: entry['generatedAt'], digest: entry['digest'], releases };
}
export function projectLifecycle(raw, digest) {
    const rawRecord = isRecord(raw) ? raw : null;
    const resultValue = rawRecord?.['result'];
    const resultRecord = isRecord(resultValue) ? resultValue : null;
    const productValue = resultRecord?.['name'];
    const releasesValue = resultRecord?.['releases'];
    if (!isLifecycleProduct(productValue) || !isUnknownArray(releasesValue) || !/^[a-f0-9]{64}$/.test(digest)) {
        throw new Error('Invalid support lifecycle data.');
    }
    const generatedAtValue = rawRecord?.['generated_at'];
    const generated = typeof generatedAtValue === 'string' ? Date.parse(generatedAtValue) : Number.NaN;
    if (!Number.isFinite(generated))
        throw new Error('Invalid lifecycle generation date.');
    const generatedAt = new Date(generated).toISOString();
    const releases = [];
    for (const row of releasesValue) {
        if (!isRecord(row))
            continue;
        const nameValue = row['name'];
        const isEolValue = row['isEol'];
        const isEoasValue = row['isEoas'];
        if (typeof nameValue !== 'string' || !CYCLE.test(nameValue) || typeof isEolValue !== 'boolean' || typeof isEoasValue !== 'boolean') {
            continue;
        }
        const eolFromValue = row['eolFrom'];
        releases.push({
            cycle: nameValue, securityEnded: isEolValue, activeEnded: isEoasValue,
            securityEndedOn: validDay(eolFromValue) ? eolFromValue : null,
        });
    }
    return { product: productValue, generatedAt, digest, releases };
}
export function prepareLifecycle(snapshots) {
    if (!Array.isArray(snapshots) || snapshots.length > PRODUCTS.size)
        throw new Error('Invalid lifecycle projection.');
    const names = new Set();
    const list = snapshots.map((entry) => {
        if (!isRecord(entry))
            throw new Error('Invalid lifecycle projection.');
        const productValue = entry['product'];
        const generatedAtValue = entry['generatedAt'];
        const digestValue = entry['digest'];
        const releasesValue = entry['releases'];
        if (!isLifecycleProduct(productValue) || names.has(productValue) || typeof generatedAtValue !== 'string'
            || !Number.isFinite(Date.parse(generatedAtValue)) || typeof digestValue !== 'string'
            || !/^[a-f0-9]{64}$/.test(digestValue) || !isUnknownArray(releasesValue) || releasesValue.length > 100) {
            throw new Error('Invalid lifecycle projection.');
        }
        names.add(productValue);
        const cycles = new Set();
        const releases = releasesValue.map((row) => {
            const parsed = parseReleaseRow(row);
            if (parsed === null || cycles.has(parsed.cycle))
                throw new Error('Invalid lifecycle release projection.');
            cycles.add(parsed.cycle);
            return Object.freeze(parsed);
        });
        return Object.freeze({
            product: productValue, generatedAt: generatedAtValue, digest: digestValue,
            releases: Object.freeze(releases),
        });
    });
    return Object.freeze(list);
}
function supportState(cycle) {
    if (cycle.securityEnded)
        return 'セキュリティサポート終了' + (cycle.securityEndedOn !== null ? '（' + cycle.securityEndedOn + '）' : '');
    const status = cycle.activeEnded ? '通常サポート終了・セキュリティサポート継続' : 'セキュリティサポート継続';
    return cycle.securityEndedOn !== null ? `${status}（公表期限 ${cycle.securityEndedOn}）` : status;
}
function lifecycleEntries(components) {
    const entries = new Map();
    const list = isUnknownArray(components) ? components : [];
    let invalid = 0;
    for (const component of list) {
        const componentRecord = isRecord(component) ? component : null;
        const nameValue = componentRecord?.['name'];
        if (!isLifecycleProduct(nameValue))
            continue;
        const info = classifyVersion(componentRecord?.['version']);
        if (info.kind === 'invalid') {
            invalid += 1;
            continue;
        }
        const key = `${nameValue}\u0000${info.version}`;
        const entry = entries.get(key) ?? { name: nameValue, info, confirmed: false };
        entry.confirmed ||= isContentMethod(componentRecord?.['method']);
        entries.set(key, entry);
    }
    return { entries: [...entries.values()], invalid };
}
// components: { name, version, method? }. method filecontent / filecontentreplace / hash means the served file was read.
export function inspectLifecycle(components, snapshots, now = new Date()) {
    const matches = [];
    const indeterminate = [];
    const missing = [];
    const relevantSources = new Map();
    const { entries: collectedEntries, invalid } = lifecycleEntries(components);
    // Deterministic order before the cap, so overflow does not depend on input order (R14-05).
    const entries = [...collectedEntries].sort((a, b) => {
        const ka = `${a.name}\u0000${a.info.version}`;
        const kb = `${b.name}\u0000${b.info.version}`;
        return ka < kb ? -1 : ka > kb ? 1 : 0;
    });
    const overflowEntries = entries.slice(MAX_ENTRIES);
    const snapshotList = isUnknownArray(snapshots) ? snapshots : [];
    const parsedSnapshots = [];
    for (const entry of snapshotList) {
        const parsed = parseSnapshotData(entry);
        if (parsed !== null)
            parsedSnapshots.push(parsed);
    }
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
        const snapshot = parsedSnapshots.find((candidate) => candidate.product === name);
        const generatedAtValue = snapshot?.generatedAt;
        const digestValue = snapshot?.digest;
        const age = now.getTime() - dateParseMs(generatedAtValue);
        if (snapshot !== undefined && Number.isFinite(age))
            relevantSources.set(name, snapshot);
        const fetchedAt = typeof generatedAtValue === 'string' || typeof generatedAtValue === 'number' || generatedAtValue instanceof Date
            ? generatedAtValue
            : '';
        const freshVersion = typeof digestValue === 'string' ? digestValue : (digestValue === null || digestValue === undefined ? name : '');
        // Freshness goes through the shared web-data-freshness module (R14-04).
        if (snapshot === undefined || !isFreshSnapshot('endoflife-date', freshVersion, fetchedAt, now, MAX_DATA_AGE_DAYS * DAY, DATA_FRESHNESS_SKEW_MS)) {
            missing.push(`${name} ${info.version}：${String(MAX_DATA_AGE_DAYS)}日以内のサポート情報なし（未確認）`);
            continue;
        }
        const cycle = snapshot.releases
            .filter((row) => info.version.startsWith(row.cycle + '.'))
            .sort((left, right) => right.cycle.length - left.cycle.length)[0];
        const securityEndedOn = cycle?.securityEndedOn;
        const today = now.toISOString().slice(0, 10);
        if (cycle !== undefined && securityEndedOn !== null && securityEndedOn !== undefined
            && cycle.securityEnded !== (today >= securityEndedOn)) {
            missing.push(`${name} ${info.version}：公表期限 ${securityEndedOn} と収録された終了状態が一致しません（未確認）`);
        }
        else if (cycle !== undefined) {
            matches.push({ name, version: info.version, cycle, confirmed });
        }
        else {
            missing.push(`${name} ${info.version}：該当するリリース系列の情報なし（未確認）`);
        }
    }
    const ended = matches.filter(({ cycle }) => cycle.securityEnded);
    const segments = [
        ...matches.map(({ name, version, cycle, confirmed }) => `${name} ${version}：${supportState(cycle)}（${confirmed ? '実ファイルの版' : 'ファイル名・URL からの推定版'}）`),
        ...indeterminate.map(({ name, version }) => `${name} ${version}：配布元独自の版表記のため判定不能（未確認）`),
        ...missing,
        ...(invalid ? [`解釈できない版 ${String(invalid)}件（未確認）`] : []),
        ...(overflowEntries.length ? [`照合上限を超えた ${String(overflowEntries.length)} 件（未確認）：${overflowEntries.map(entry => `${entry.name} ${entry.info.version}`).join('、')}`] : []),
    ];
    return {
        id: 'eol', category: 'eol', title: 'JavaScript のサポート終了', scoreable: false,
        evidenceLevel: 'inferred',
        status: ended.length ? 'review' : (matches.length === entries.length && matches.length ? 'observed' : 'unverified'),
        observedValue: segments.length ? segments.join(' ／ ') : `対象製品の版または${String(MAX_DATA_AGE_DAYS)}日以内のデータなし`,
        evidence: '実ファイルの版宣言、またはファイル名・URL から推定した版のリリース系列を照合しました。配布元の延長サポートやバックポート、実際のサポート契約・パッチ適用は未確認です。',
        criterion: `jQuery、Vue、Bootstrap の安定版を、取得から${String(MAX_DATA_AGE_DAYS)}日以内の製品別系列と照合します。配布元独自の版表記とプレリリース版は判定しません。`,
        recommendation: '該当候補について製品の管理者と提供元のサポート条件を確認し、必要なら対応版へ更新してください。',
        matches: matches.map(({ name, version, cycle, confirmed }) => Object.freeze({
            name, version, state: supportState(cycle), versionEvidence: confirmed ? 'file-content' : 'reference',
        })),
        indeterminate,
        sourceUrl: relevantSources.size ? [...relevantSources.keys()].map(name => 'https://endoflife.date/' + name) : undefined,
        source: relevantSources.size ? [...relevantSources].map(([sourceName, snapshot]) => `endoflife.date（MIT） https://endoflife.date/${sourceName} ／ ${scalarToString(snapshot.generatedAt)} ／ 元データ SHA-256 ${scalarToString(snapshot.digest)}`).join(' ／ ') : '未照合',
    };
}
