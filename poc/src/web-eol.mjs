// endoflife.date（MIT）のローカル投影で、JavaScript ライブラリのサポート終了を照合する。所有：S2。
// 版の正規化と「配布元独自の版表記」の判定は既知の CVE 照合（web-advisories.mjs）と同じ関数を使う。
// 実行時動作は従来の web-eol.mjs と同一に保つ。
// 未移行の web-advisories.mjs（classifyVersion / isContentMethod / MAX_DATA_AGE_DAYS）は
// 文字列指定子の動的読込で最小型に絞る（同期 API のため top-level await で初期化時に読む。
// web-feodo-cache.mts / web-carpathian-feed.mts と同じ作法）。
import { isRecord } from './web-types.mjs';
import { isFreshSnapshot } from './web-data-freshness.mjs';
const advisoriesSpecifier = './web-advisories.mjs';
const advisoriesModule = await import(advisoriesSpecifier);
const classifyVersionValue = isRecord(advisoriesModule) ? advisoriesModule['classifyVersion'] : undefined;
if (typeof classifyVersionValue !== 'function') {
    throw new TypeError('./web-advisories.mjs の classifyVersion を取得できませんでした');
}
const classifyVersion = classifyVersionValue;
const isContentMethodValue = isRecord(advisoriesModule) ? advisoriesModule['isContentMethod'] : undefined;
if (typeof isContentMethodValue !== 'function') {
    throw new TypeError('./web-advisories.mjs の isContentMethod を取得できませんでした');
}
const isContentMethod = isContentMethodValue;
const maxDataAgeDaysValue = isRecord(advisoriesModule) ? advisoriesModule['MAX_DATA_AGE_DAYS'] : undefined;
if (typeof maxDataAgeDaysValue !== 'number') {
    throw new TypeError('./web-advisories.mjs の MAX_DATA_AGE_DAYS を取得できませんでした');
}
const MAX_DATA_AGE_DAYS = maxDataAgeDaysValue;
const PRODUCTS = new Set(['jquery', 'vue', 'bootstrap']);
const STABLE = /^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})$/;
const CYCLE = /^(0|[1-9]\d{0,4})(?:\.(0|[1-9]\d{0,4}))?$/;
const DAY = 86_400_000;
const MAX_ENTRIES = 20;
function isLifecycleProduct(value) {
    return typeof value === 'string' && PRODUCTS.has(value);
}
function validDay(value) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test((value ?? '')))
        return false;
    const date = new Date(value);
    return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}
export function projectLifecycle(raw, digest) {
    const rawView = raw;
    const result = rawView?.result;
    const product = result?.name;
    if (!isLifecycleProduct(product) || !Array.isArray(result?.releases) || !/^[a-f0-9]{64}$/.test(digest)) {
        throw new Error('Invalid support lifecycle data.');
    }
    const generated = Date.parse(rawView?.generated_at);
    if (!Number.isFinite(generated))
        throw new Error('Invalid lifecycle generation date.');
    const generatedAt = new Date(generated).toISOString();
    const releases = (result?.releases)
        .filter((row) => {
        const view = row;
        return CYCLE.test((view?.name ?? ''))
            && typeof view?.isEol === 'boolean' && typeof view?.isEoas === 'boolean';
    })
        .map((row) => {
        const view = row;
        return {
            cycle: view.name, securityEnded: view.isEol, activeEnded: view.isEoas,
            securityEndedOn: validDay(view.eolFrom) ? view.eolFrom : null,
        };
    });
    return { product, generatedAt, digest, releases };
}
export function prepareLifecycle(snapshots) {
    if (!Array.isArray(snapshots) || snapshots.length > PRODUCTS.size)
        throw new Error('Invalid lifecycle projection.');
    const names = new Set();
    const list = snapshots.map((entry) => {
        const view = entry;
        const product = view?.product;
        if (!isLifecycleProduct(product) || names.has(product) || !Number.isFinite(Date.parse(view?.generatedAt))
            || !/^[a-f0-9]{64}$/.test(view?.digest) || !Array.isArray(view?.releases)
            || (view?.releases).length > 100) {
            throw new Error('Invalid lifecycle projection.');
        }
        names.add(product);
        const cycles = new Set();
        const releases = (view?.releases).map((row) => {
            const rowView = row;
            const cycle = rowView?.cycle;
            if (!CYCLE.test((cycle ?? '')) || cycles.has(cycle) || typeof rowView?.securityEnded !== 'boolean'
                || typeof rowView?.activeEnded !== 'boolean' || (rowView?.securityEndedOn !== null && !validDay(rowView?.securityEndedOn))) {
                throw new Error('Invalid lifecycle release projection.');
            }
            cycles.add(cycle);
            return Object.freeze({ ...row });
        });
        return Object.freeze({ ...view, releases: Object.freeze(releases) });
    });
    return Object.freeze(list);
}
function supportState(cycle) {
    if (cycle.securityEnded)
        return 'セキュリティサポート終了' + (cycle.securityEndedOn ? '（' + cycle.securityEndedOn + '）' : '');
    const status = cycle.activeEnded ? '通常サポート終了・セキュリティサポート継続' : 'セキュリティサポート継続';
    return cycle.securityEndedOn ? `${status}（公表期限 ${cycle.securityEndedOn}）` : status;
}
function lifecycleEntries(components) {
    const entries = new Map();
    const list = Array.isArray(components) ? components : [];
    let invalid = 0;
    for (const component of list) {
        const { name, version, method } = (component ?? {});
        if (!isLifecycleProduct(name))
            continue;
        const info = classifyVersion(version);
        if (info.kind === 'invalid') {
            invalid += 1;
            continue;
        }
        const key = `${name}\u0000${info.version}`;
        const entry = entries.get(key) ?? { name, info, confirmed: false };
        entry.confirmed ||= isContentMethod(method);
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
    const snapshotList = Array.isArray(snapshots) ? snapshots : [];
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
        const snapshot = snapshotList.find((entry) => {
            const view = entry;
            return view?.product === name && Array.isArray(view?.releases);
        });
        const age = now.getTime() - Date.parse(snapshot?.generatedAt ?? '');
        if (snapshot && Number.isFinite(age))
            relevantSources.set(name, snapshot);
        // Freshness goes through the shared web-data-freshness module (R14-04).
        const fresh = snapshot !== undefined
            && isFreshSnapshot('endoflife-date', snapshot.digest ?? name, snapshot.generatedAt, now, MAX_DATA_AGE_DAYS * DAY);
        if (!fresh) {
            missing.push(`${name} ${info.version}：${MAX_DATA_AGE_DAYS}日以内のサポート情報なし（未確認）`);
            continue;
        }
        const cycle = snapshot.releases.filter(row => info.version.startsWith(row.cycle + '.'))
            .sort((left, right) => right.cycle.length - left.cycle.length)[0];
        if (cycle?.securityEndedOn
            && cycle.securityEnded !== (now.toISOString().slice(0, 10) >= cycle.securityEndedOn)) {
            missing.push(`${name} ${info.version}：公表期限 ${cycle.securityEndedOn} と収録された終了状態が一致しません（未確認）`);
        }
        else if (cycle)
            matches.push({ name, version: info.version, cycle, confirmed });
        else
            missing.push(`${name} ${info.version}：該当するリリース系列の情報なし（未確認）`);
    }
    const ended = matches.filter(({ cycle }) => cycle.securityEnded);
    const segments = [
        ...matches.map(({ name, version, cycle, confirmed }) => `${name} ${version}：${supportState(cycle)}（${confirmed ? '実ファイルの版' : 'ファイル名・URL からの推定版'}）`),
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
        matches: matches.map(({ name, version, cycle, confirmed }) => Object.freeze({
            name, version, state: supportState(cycle), versionEvidence: confirmed ? 'file-content' : 'reference',
        })),
        indeterminate,
        sourceUrl: relevantSources.size ? [...relevantSources.keys()].map(name => 'https://endoflife.date/' + name) : undefined,
        source: relevantSources.size ? [...relevantSources].map(([name, snapshot]) => `endoflife.date（MIT） https://endoflife.date/${name} ／ ${snapshot.generatedAt} ／ 元データ SHA-256 ${snapshot.digest}`).join(' ／ ') : '未照合',
    };
}
