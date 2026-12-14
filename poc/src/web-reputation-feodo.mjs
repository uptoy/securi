// Feodo Tracker 推奨リストの取得・キャッシュ・読み込み（更新コマンド）。
// 実行: node src/web-reputation-feodo.mjs update [--dir <ディレクトリ>]   提供元から1回取得してキャッシュを更新する
//       node src/web-reputation-feodo.mjs status [--dir <ディレクトリ>]   通信せずにキャッシュの状態を表示する
// 定期実行（launchd・cron）への登録は人の判断で行う。import しただけでは何も実行しない。
// 実行時動作は従来の web-reputation-feodo.mjs と同一に保つ。
// node:* は @types/node の静的 import で型を取る。
// 移行済みの web-reputation.mjs / web-feodo-cache.mjs は実行時 import のまま、
// 型は .mts 側から取る（NodeNext の解決で .mjs 指定子が .mts に対応する）。
import { randomBytes, createHash } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { mkdir, rename, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { Buffer } from 'node:buffer';
import { describeFeodoSnapshot, FEODO_FAILURE_REASONS, FEODO_MAX_AGE, FEODO_PAGE, FEODO_TERMS, prepareFeodoSnapshot, } from './web-reputation.mjs';
import { DEFAULT_FEODO_DIR, FEODO_DATA_FILE, FEODO_META_FILE, loadFeodoCache, MAX_BYTES, META_FORMAT, readMeta, } from './web-feodo-cache.mjs';
import { isRecord } from './web-types.mjs';
export { DEFAULT_FEODO_DIR, FEODO_DATA_FILE, FEODO_META_FILE, loadFeodoCache } from './web-feodo-cache.mjs';
export const FEODO_FEED = Object.freeze({
    url: 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt',
    page: FEODO_PAGE,
    terms: FEODO_TERMS,
    license: 'CC0（abuse.ch 利用規約 §3.4、商用・非商用。2026-12-12 確認。規約ページの最終更新表示は 2026-10-21）',
    termsNote: '利用規約 §2.1 は abuse.ch の各サービスの利用を認証済み利用者に限ると定めている。認証なしの公開ダウンロードとの関係は未確認（人の判断事項）。',
});
// 提供元の生成間隔（5分）より短い間隔では取得しない（利用規約 §7.3 の高頻度収集の禁止）。
export const FEODO_MIN_INTERVAL_MS = 5 * 60 * 1000;
const TIMEOUT_MS = 15_000;
const USER_AGENT = 'site-check-poc';
const failure = (reason) => Object.assign(new Error(reason), { reason });
function errorField(error, field) {
    return isRecord(error) ? error[field] : undefined;
}
const timedOut = (error) => errorField(error, 'name') === 'TimeoutError' || errorField(error, 'name') === 'AbortError';
function isFeodoFailureReason(value) {
    return typeof value === 'string' && Object.hasOwn(FEODO_FAILURE_REASONS, value);
}
function errorReason(error) {
    const reason = errorField(error, 'reason');
    return isFeodoFailureReason(reason) ? reason : undefined;
}
function metadataJson({ lastAttempt, lastSuccess }) {
    return JSON.stringify({
        format: META_FORMAT,
        source: FEODO_FEED,
        freshnessWindowMinutes: FEODO_MAX_AGE / 60000,
        lastAttempt,
        lastSuccess,
    }, null, 2) + '\n';
}
// 一時ファイルに書いてから置き換える。データを先、メタ情報を最後に書くため、途中で止まってもローダーがハッシュの不一致で検出する。
async function writeAtomic(path, content) {
    const temporary = `${path}.${String(process.pid)}.${randomBytes(4).toString('hex')}.tmp`;
    await writeFile(temporary, content, { flag: 'wx', mode: 0o644 });
    await rename(temporary, path);
}
async function readBody(response, maxBytes) {
    const declared = Number(response.headers.get('content-length'));
    if (Number.isFinite(declared) && declared > maxBytes)
        throw failure('too-large');
    const chunks = [];
    let size = 0;
    if (response.body) {
        for await (const chunk of response.body) {
            size += chunk.byteLength;
            if (size > maxBytes)
                throw failure('too-large');
            chunks.push(Buffer.from(chunk));
        }
    }
    return Buffer.concat(chunks);
}
/** 既定の fetch を FeodoFetchLike へ寄せるアダプタ（転送は manual 既定で追跡しない）。 */
async function defaultFetch(url, init) {
    const response = await globalThis.fetch(url, {
        redirect: init.redirect === 'follow' || init.redirect === 'error' || init.redirect === 'manual' ? init.redirect : 'manual',
        signal: init.signal,
        headers: { ...init.headers },
    });
    const body = response.body;
    return {
        type: response.type,
        status: response.status,
        headers: { get: (name) => response.headers.get(name) },
        body: body === null ? null : {
            [Symbol.asyncIterator]() { return body[Symbol.asyncIterator](); },
            cancel() { return body.cancel(); },
        },
    };
}
function isFeodoSnapshotBytes(value) {
    return value instanceof Buffer;
}
async function download(fetchImpl, { timeoutMs, maxBytes }) {
    let response;
    try {
        response = await fetchImpl(FEODO_FEED.url, {
            redirect: 'manual',
            signal: AbortSignal.timeout(timeoutMs),
            headers: { 'user-agent': USER_AGENT, accept: 'text/plain' },
        });
    }
    catch (error) {
        throw failure(timedOut(error) ? 'timeout' : 'network');
    }
    const redirected = response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400);
    if (redirected || response.status !== 200) {
        await response.body?.cancel().catch(() => { });
        throw failure(redirected ? 'redirect' : 'http-status');
    }
    try {
        return await readBody(response, maxBytes);
    }
    catch (error) {
        throw failure(errorReason(error) ?? (timedOut(error) ? 'timeout' : 'network'));
    }
}
async function recordFailure(dir, meta, attemptedAt, reason) {
    const result = { outcome: 'failed', reason, reasonLabel: FEODO_FAILURE_REASONS[reason], attemptedAt, recorded: false };
    try {
        await mkdir(dir, { recursive: true });
        await writeAtomic(join(dir, FEODO_META_FILE), metadataJson({
            lastAttempt: { at: attemptedAt, outcome: 'failed', reason },
            lastSuccess: meta?.lastSuccess ?? null,
        }));
        return { ...result, recorded: true };
    }
    catch {
        return result;
    }
}
export async function updateFeodoCache({ dir = DEFAULT_FEODO_DIR, fetch: fetchImpl = defaultFetch, now = Date.now, minIntervalMs = FEODO_MIN_INTERVAL_MS, timeoutMs = TIMEOUT_MS, maxBytes = MAX_BYTES, } = {}) {
    const { meta } = await readMeta(dir);
    const started = now();
    const lastAttemptValue = meta?.lastAttempt;
    const attempt = isRecord(lastAttemptValue) ? lastAttemptValue : null;
    const atValue = attempt?.at;
    const lastAttemptAt = typeof atValue === 'string' ? atValue : '';
    const last = Date.parse(lastAttemptAt);
    if (started - last >= 0 && started - last < minIntervalMs) {
        return { outcome: 'skipped', lastAttemptAt, nextAllowedAt: new Date(last + minIntervalMs).toISOString() };
    }
    const attemptedAt = new Date(started).toISOString();
    let body;
    try {
        body = await download(fetchImpl, { timeoutMs, maxBytes });
    }
    catch (error) {
        return recordFailure(dir, meta, attemptedAt, errorReason(error) ?? 'network');
    }
    const collectedAt = new Date(now()).toISOString();
    const sha256 = createHash('sha256').update(body).digest('hex');
    // web-reputation.mts の引数型 (BufferBytes) と Buffer の toString 引数型が異なるため、
    // 実行時に Buffer であることを確認して境界で寄せる。
    const bodyValue = body;
    if (!isFeodoSnapshotBytes(bodyValue)) {
        return recordFailure(dir, meta, attemptedAt, 'format');
    }
    let snapshot;
    try {
        snapshot = prepareFeodoSnapshot(bodyValue, collectedAt, sha256);
    }
    catch {
        return recordFailure(dir, meta, attemptedAt, 'format');
    }
    const lastSuccess = {
        collectedAt, publishedAt: snapshot.publishedAt, expiresAt: snapshot.expiresAt, entries: snapshot.entries,
        sha256, bytes: body.length, file: FEODO_DATA_FILE,
    };
    try {
        await mkdir(dir, { recursive: true });
        await writeAtomic(join(dir, FEODO_DATA_FILE), body);
        await writeAtomic(join(dir, FEODO_META_FILE), metadataJson({ lastAttempt: { at: attemptedAt, outcome: 'ok' }, lastSuccess }));
    }
    catch {
        return { outcome: 'failed', reason: 'write', reasonLabel: FEODO_FAILURE_REASONS.write, attemptedAt, recorded: false };
    }
    return { outcome: 'updated', attemptedAt, ...lastSuccess, state: describeFeodoSnapshot(snapshot, now()).state };
}
export async function feodoCacheStatus(dir = DEFAULT_FEODO_DIR, now = Date.now()) {
    const snapshot = await loadFeodoCache(dir);
    const { state, evidence } = describeFeodoSnapshot(snapshot, now);
    return { state, evidence: evidence ?? '提供元の更新から15分以内で、照合に使えます。', dataset: snapshot ? { ...snapshot } : null };
}
const USAGE = '使い方: node src/web-reputation-feodo.mjs <update|status> [--dir <ディレクトリ>]';
// 終了コード: 0 成功（status は照合に使える状態）／ 1 取得失敗・照合に使えない状態 ／ 2 引数の誤り・想定外の失敗。
export async function runFeodoCommand(argv, { log = (text) => { console.log(text); }, warn = (text) => { console.error(text); }, now, } = {}) {
    let positionals;
    let dirOption;
    try {
        const parsed = parseArgs({ args: argv, options: { dir: { type: 'string' } }, allowPositionals: true, strict: true });
        positionals = parsed.positionals;
        dirOption = parsed.values.dir;
    }
    catch {
        warn(USAGE);
        return 2;
    }
    const command = positionals[0];
    if (positionals.length !== 1 || (command !== 'update' && command !== 'status')) {
        warn(USAGE);
        return 2;
    }
    const dir = resolve(dirOption ?? DEFAULT_FEODO_DIR);
    if (command === 'update') {
        const result = await updateFeodoCache({ dir, ...(now !== undefined ? { now } : {}) });
        log(JSON.stringify(result, null, 2));
        return result.outcome === 'failed' ? 1 : 0;
    }
    const status = await feodoCacheStatus(dir, now?.());
    log(JSON.stringify(status, null, 2));
    return status.state === 'fresh' ? 0 : 1;
}
function isMainModule() {
    const entry = process.argv[1];
    if (entry === undefined || entry === '')
        return false;
    let entryPath;
    try {
        entryPath = realpathSync(entry);
    }
    catch {
        entryPath = resolve(entry);
    }
    const modulePath = fileURLToPath(import.meta.url);
    let realModulePath = modulePath;
    try {
        realModulePath = realpathSync(modulePath);
    }
    catch {
        // Fall back to the unresolved module path when it cannot be read.
    }
    return entryPath === realModulePath;
}
if (isMainModule()) {
    runFeodoCommand(process.argv.slice(2)).then((code) => {
        process.exitCode = code;
    }, (error) => {
        const code = errorField(error, 'code');
        const codeLabel = typeof code === 'string' ? code : typeof code === 'number' ? String(code) : 'unknown';
        console.error(`Feodo の処理に失敗しました（${codeLabel}）。`);
        process.exitCode = 2;
    });
}
