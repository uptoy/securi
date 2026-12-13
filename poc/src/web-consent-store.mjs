/**
 * 同意台帳の保存層 (web-consent-store)
 *
 * 設計書 `poc/out/phase2/a5-admin-mode-integration-design.md` §2.2 / §4.3 の
 * 保存層を新規モジュールとして実装する。判定は `web-consent.mts` に委ね、
 * 本モジュールは独自の診断可否判定を持たない (検索条件としての期限切れ・
 * 失効の除外は `checkConsent` の判定を再利用するのみであり、最終判定は
 * 呼び出し側が `checkConsentForDiagnosis` で行う)。
 *
 * 方針は fail-closed とする:
 * - ファイル I/O は注入関数とし、本モジュールは直接ファイルを読まない。
 * - 書き込みは台帳全体を 1 つの JSON 文字列として検証してから
 *   注入された `write` を 1 回だけ呼ぶ。壊れた入力では書き込み自体を
 *   行わず、既存データはそのまま残る (原子性)。
 * - 掃除 (prune) は自動では行わない。期限切れ・失効から既定 30 日以上
 *   経過したレコードの除去は、運用者が `pruneExpired` を明示的に呼んだ
 *   ときだけ行う (後述の掃除節。AL33 / AL11-F5)。
 * - 保存済み台帳が壊れている場合は `invalid-ledger` を投げ、
 *   上書きで握りつぶさない。診断経路の呼び出し側はこの例外を
 *   「同意なし」として拒否すること (設計書 §2.2)。
 * - 完全性 (AL11-F4): 保存レコードの integrity (HMAC-SHA256) を
 *   読み込み時に検証する。形式妥当な改竄・integrity 欠落・鍵なしは
 *   すべて `invalid-ledger` として拒否する。鍵は deps.integrityKey
 *   または環境変数 SECURI_CONSENT_INTEGRITY_KEY から読む。
 *
 * 台帳の保存形式は `{ schemaVersion: 1, records: ConsentRecord[] }` の
 * 単一 JSON とする。診断実行履歴と拒否ログは追記専用シンクへの
 * 注入とし、1 行 = 1 JSON (JSONL) として追記する。
 */
import { checkConsent, createConsentRecord, createDiagnosisAuditEntry, ensureConsentRecordIntegrity, isHostInConsentScope, normalizeHostName, parseConsentRecord, parseDiagnosisAuditEntry, revokeConsent, serializeDiagnosisAuditEntry, ConsentValidationError, } from "./web-consent.mjs";
export class ConsentStoreError extends Error {
    code;
    constructor(code, message) {
        super(message);
        this.name = "ConsentStoreError";
        this.code = code;
    }
}
/* ------------------------------------------------------------------ */
/* 拒否ログ (設計書 §4.3: 実行履歴とは別系統で追記する)                  */
/* ------------------------------------------------------------------ */
/** 拒否ログへ記録できる同意判定の拒否理由。 */
export const CONSENT_DENIAL_REASONS = [
    "invalid-record",
    "invalid-now",
    "revoked",
    "not-yet-valid",
    "expired",
    "host-excluded",
    "host-not-in-scope",
    "diagnosis-kind-not-allowed",
];
/* ------------------------------------------------------------------ */
/* 内部ヘルパー                                                          */
/*                                                                     */
/* web-consent.mts の検証ヘルパーは未公開のため、拒否ログに必要な範囲を  */
/* ここに複製する。規則 (未知フィールド拒否・文字列の trim と長さ上限・ */
/* 厳密な ISO 8601) は web-consent.mts と同一に揃える。                 */
/* ------------------------------------------------------------------ */
function isPlainObject(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
function requirePlainObject(value, field) {
    if (!isPlainObject(value)) {
        throw new ConsentValidationError("invalid-input", `${field} はオブジェクトでなければなりません`);
    }
    return value;
}
function requireDenialString(value, field, maxLength) {
    if (typeof value !== "string") {
        throw new ConsentValidationError("invalid-input", `${field} は文字列でなければなりません`);
    }
    const trimmed = value.trim();
    if (trimmed.length === 0) {
        throw new ConsentValidationError("invalid-input", `${field} は空ではなりません`);
    }
    if (trimmed.length > maxLength) {
        throw new ConsentValidationError("invalid-input", `${field} は ${maxLength} 文字以内でなければなりません`);
    }
    return trimmed;
}
// YYYY-MM-DDThh:mm:ss(.fraction)?(Z | ±hh:mm) のみ受け付ける。
const DENIAL_ISO_TIMESTAMP_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;
/** 厳密な ISO 8601 文字列を epoch ms へ変換する。不正なら null。 */
function parseDenialTimestampMs(value) {
    if (typeof value !== "string")
        return null;
    const match = DENIAL_ISO_TIMESTAMP_RE.exec(value);
    if (match === null)
        return null;
    const year = Number(match[1]);
    const month = Number(match[2]);
    const day = Number(match[3]);
    const hour = Number(match[4]);
    const minute = Number(match[5]);
    const second = Number(match[6]);
    const fraction = match[7] ?? "";
    const zone = match[8] ?? "Z";
    if (month < 1 || month > 12)
        return null;
    const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
    const daysInMonth = [
        31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31,
    ][month - 1];
    if (daysInMonth === undefined || day < 1 || day > daysInMonth)
        return null;
    if (hour > 23 || minute > 59 || second > 59)
        return null;
    let offsetMinutes = 0;
    if (zone !== "Z") {
        const sign = zone.startsWith("-") ? -1 : 1;
        const offsetHour = Number(zone.slice(1, 3));
        const offsetMinute = Number(zone.slice(4, 6));
        if (offsetMinute > 59 || offsetHour > 14)
            return null;
        if (offsetHour === 14 && offsetMinute !== 0)
            return null;
        offsetMinutes = sign * (offsetHour * 60 + offsetMinute);
    }
    const millis = fraction === "" ? 0 : Number((fraction + "000").slice(0, 3));
    const date = new Date(Date.UTC(2000, month - 1, day, hour, minute, second, millis));
    date.setUTCFullYear(year);
    return date.getTime() - offsetMinutes * 60_000;
}
/* ------------------------------------------------------------------ */
/* 拒否ログ行: パース / 作成 / シリアライズ                              */
/* ------------------------------------------------------------------ */
const DENIAL_LOG_KEYS = [
    "schemaVersion",
    "id",
    "deniedAt",
    "targetHost",
    "reason",
    "operator",
];
/** unknown 入力を検証し、正規化済みの ConsentDenialLog を返す。 */
export function parseConsentDenialLog(value) {
    const obj = requirePlainObject(value, "denialLog");
    for (const key of Object.keys(obj)) {
        if (!DENIAL_LOG_KEYS.includes(key)) {
            throw new ConsentValidationError("unknown-field", `denialLog に未知のフィールド "${key}" があります`);
        }
    }
    if (obj["schemaVersion"] !== 1) {
        throw new ConsentValidationError("invalid-input", "schemaVersion は 1 でなければなりません");
    }
    const deniedMs = parseDenialTimestampMs(obj["deniedAt"]);
    if (deniedMs === null) {
        throw new ConsentValidationError("invalid-timestamp", "deniedAt は有効な ISO 8601 形式でなければなりません");
    }
    const rawHost = obj["targetHost"];
    if (typeof rawHost !== "string") {
        throw new ConsentValidationError("invalid-input", "targetHost は文字列でなければなりません");
    }
    const targetHost = normalizeHostName(rawHost);
    const rawReason = obj["reason"];
    let reason = null;
    for (const candidate of CONSENT_DENIAL_REASONS) {
        if (candidate === rawReason) {
            reason = candidate;
        }
    }
    if (reason === null) {
        throw new ConsentValidationError("invalid-input", `reason の値 "${String(rawReason)}" は許可された値ではありません`);
    }
    return Object.freeze({
        schemaVersion: 1,
        id: requireDenialString(obj["id"], "id", 200),
        deniedAt: new Date(deniedMs).toISOString(),
        targetHost,
        reason,
        operator: requireDenialString(obj["operator"], "operator", 200),
    });
}
/** 拒否ログ入力を検証して ConsentDenialLog を作成する。 */
export function createConsentDenialLog(input) {
    const obj = requirePlainObject(input, "input");
    return parseConsentDenialLog({
        schemaVersion: 1,
        id: obj["id"],
        deniedAt: obj["deniedAt"],
        targetHost: obj["targetHost"],
        reason: obj["reason"],
        operator: obj["operator"],
    });
}
/** 拒否ログ行を JSON 文字列へ変換する (壊れた行は変換できない)。 */
export function serializeConsentDenialLog(log) {
    return JSON.stringify(parseConsentDenialLog(log));
}
/* ------------------------------------------------------------------ */
/* 台帳全体の JSON (検証してから差し替える原子性の単位)                    */
/* ------------------------------------------------------------------ */
const LEDGER_SCHEMA_VERSION = 1;
const LEDGER_KEYS = ["schemaVersion", "records"];
/**
 * 保存済み台帳テキストを検証してレコード列を返す。
 * null および空白のみのテキストは空台帳として扱う。それ以外で
 * 壊れている場合 (不正な JSON / 未知フィールド / schemaVersion 不一致 /
 * レコード検証失敗 / 完全性不一致・欠落 / id 重複) はいずれも
 * `invalid-ledger` を投げる。空台帳の検証に鍵は不要だが、レコードが
 * 1 件でもある場合は検証鍵が必須 (無い場合は fail-closed)。
 */
export function parseConsentLedgerText(text, integrityKey) {
    if (text === null || text.trim() === "") {
        return Object.freeze([]);
    }
    let parsed;
    try {
        parsed = JSON.parse(text);
    }
    catch {
        throw new ConsentStoreError("invalid-ledger", "保存済み同意台帳が不正な JSON です");
    }
    if (!isPlainObject(parsed)) {
        throw new ConsentStoreError("invalid-ledger", "保存済み同意台帳はオブジェクトでなければなりません");
    }
    for (const key of Object.keys(parsed)) {
        if (!LEDGER_KEYS.includes(key)) {
            throw new ConsentStoreError("invalid-ledger", `保存済み同意台帳に未知のフィールド "${key}" があります`);
        }
    }
    if (parsed["schemaVersion"] !== LEDGER_SCHEMA_VERSION) {
        throw new ConsentStoreError("invalid-ledger", `保存済み同意台帳の schemaVersion は ${LEDGER_SCHEMA_VERSION} でなければなりません`);
    }
    const rawRecords = parsed["records"];
    if (!Array.isArray(rawRecords)) {
        throw new ConsentStoreError("invalid-ledger", "保存済み同意台帳の records は配列でなければなりません");
    }
    const records = [];
    const seen = new Set();
    for (let index = 0; index < rawRecords.length; index += 1) {
        let record;
        try {
            record = parseConsentRecord(rawRecords[index], integrityKey);
        }
        catch (err) {
            const detail = err instanceof Error ? err.message : String(err);
            throw new ConsentStoreError("invalid-ledger", `保存済み同意台帳の ${index} 件目が不正です: ${detail}`);
        }
        if (seen.has(record.id)) {
            throw new ConsentStoreError("invalid-ledger", `保存済み同意台帳に重複した id "${record.id}" があります`);
        }
        seen.add(record.id);
        records.push(record);
    }
    return Object.freeze(records);
}
/**
 * レコード列を台帳 JSON 文字列へ変換する。各レコードを検証し、
 * 重複 id を拒否したうえで、生成した文字列全体を再検証してから返す。
 * 呼び出し側はこの文字列を注入 write へ 1 回だけ渡すことで、
 * 壊れた状態を保存先へ差し替えない (書き込みの原子性)。
 */
export function serializeConsentLedger(records, integrityKey) {
    const canonical = [];
    const seen = new Set();
    for (const record of records) {
        // 信頼できる書き込み経路: integrity 付きは検証し、無ければ付与する。
        const validated = ensureConsentRecordIntegrity(record, integrityKey);
        if (seen.has(validated.id)) {
            throw new ConsentStoreError("duplicate-id", `同意レコード "${validated.id}" が重複しています`);
        }
        seen.add(validated.id);
        canonical.push(validated);
    }
    const text = JSON.stringify({
        schemaVersion: LEDGER_SCHEMA_VERSION,
        records: canonical,
    });
    parseConsentLedgerText(text, integrityKey);
    return text;
}
/* ------------------------------------------------------------------ */
/* ファイル I/O アダプタ                                               */
/*                                                                     */
/* 前提 (運用側が事前に用意する。アダプタは mkdir しない):              */
/* - 台帳ディレクトリは mode 0700 で存在する。                          */
/* - 台帳ファイルと拒否ログは mode 0600、または不在 (空台帳として扱う)。 */
/* 前提を満たさない既存ファイル / ディレクトリは                      */
/* `invalid-permissions` で拒否し、緩い権限のまま診断を進めない        */
/* (fail-closed)。書き込みは同一ディレクトリの一時ファイル            */
/* (`wx`, 0600) への書込み + fsync + rename + ディレクトリ fsync で   */
/* 行い、失敗時は一時ファイルを除去して既存台帳を壊さない。             */
/* 同一プロセス内の複数ストアは台帳パス単位に直列化する (AL22)。       */
/* ハードリンク別名・ケース違い別名は別キーであり直列化されない       */
/* (AL71。CONSENT_LEDGER_ALIAS_POLICY 参照)。相対パスは生成時点の     */
/* cwd でキーが固定されるため、絶対パスで生成すること。               */
/* 書き込み者は台帳ファイルにつき 1 プロセスのみとする (プロセス間     */
/* ロックは持たないため、複数プロセスでの共有は前提にしない)。          */
/* ------------------------------------------------------------------ */
const FILE_LEDGER_MAX_BYTES = 1024 * 1024;
/** group/other のビット。ファイルは 0600、ディレクトリは 0700 が前提。 */
const GROUP_OTHER_MASK = 0o077;
function isRecordLike(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
function requireModuleFunction(moduleValue, key, moduleName) {
    const value = isRecordLike(moduleValue) ? moduleValue[key] : undefined;
    if (typeof value !== "function") {
        throw new TypeError(`${moduleName} の ${key} を取得できませんでした`);
    }
    return value;
}
function requireModuleNumber(moduleValue, key, moduleName) {
    const value = isRecordLike(moduleValue) ? moduleValue[key] : undefined;
    if (typeof value !== "number") {
        throw new TypeError(`${moduleName} の ${key} を取得できませんでした`);
    }
    return value;
}
const fsPromisesSpecifier = "node:fs/promises";
const fsPromisesModule = await import(fsPromisesSpecifier);
const fsOpen = requireModuleFunction(fsPromisesModule, "open", "node:fs/promises");
const fsStatFn = requireModuleFunction(fsPromisesModule, "stat", "node:fs/promises");
const fsRename = requireModuleFunction(fsPromisesModule, "rename", "node:fs/promises");
const fsUnlink = requireModuleFunction(fsPromisesModule, "unlink", "node:fs/promises");
const fsSpecifier = "node:fs";
const fsModuleValue = await import(fsSpecifier);
const fsConstantsValue = isRecordLike(fsModuleValue)
    ? fsModuleValue["constants"]
    : undefined;
if (!isRecordLike(fsConstantsValue)) {
    throw new TypeError("node:fs の constants を取得できませんでした");
}
/** 台帳パスをキューキーへ正規化するため (AL22)。存在しない場合は例外。 */
const consentRealpathSync = requireModuleFunction(fsModuleValue, "realpathSync", "node:fs");
const LEDGER_O_RDONLY = requireModuleNumber(fsConstantsValue, "O_RDONLY", "node:fs");
const LEDGER_O_WRONLY = requireModuleNumber(fsConstantsValue, "O_WRONLY", "node:fs");
const LEDGER_O_APPEND = requireModuleNumber(fsConstantsValue, "O_APPEND", "node:fs");
const LEDGER_O_CREAT = requireModuleNumber(fsConstantsValue, "O_CREAT", "node:fs");
// O_NOFOLLOW / O_NONBLOCK が欠ければ fail-open で無効化せず、読込時 (モ
// ジュール評価時) に失敗させる (AL52)。symlink 追従や FIFO でのハングを
// 防ぐ要の定数のため、欠落した環境では同意台帳を扱わない。
const LEDGER_O_NOFOLLOW = requireModuleNumber(fsConstantsValue, "O_NOFOLLOW", "node:fs");
const LEDGER_O_NONBLOCK = requireModuleNumber(fsConstantsValue, "O_NONBLOCK", "node:fs");
const cryptoSpecifier = "node:crypto";
const cryptoModule = await import(cryptoSpecifier);
const consentRandomUUID = requireModuleFunction(cryptoModule, "randomUUID", "node:crypto");
const pathSpecifier = "node:path";
const pathModule = await import(pathSpecifier);
const consentDirname = requireModuleFunction(pathModule, "dirname", "node:path");
const consentBasename = requireModuleFunction(pathModule, "basename", "node:path");
const consentResolvePath = requireModuleFunction(pathModule, "resolve", "node:path");
const bufferSpecifier = "node:buffer";
const bufferModule = await import(bufferSpecifier);
const bufferCtorValue = isRecordLike(bufferModule)
    ? bufferModule["Buffer"]
    : undefined;
const bufferAllocValue = typeof bufferCtorValue === "function"
    ? bufferCtorValue["alloc"]
    : undefined;
if (typeof bufferAllocValue !== "function") {
    throw new TypeError("node:buffer の Buffer.alloc を取得できませんでした");
}
const consentBufferAlloc = bufferAllocValue;
const bufferByteLengthValue = typeof bufferCtorValue === "function"
    ? bufferCtorValue["byteLength"]
    : undefined;
if (typeof bufferByteLengthValue !== "function") {
    throw new TypeError("node:buffer の Buffer.byteLength を取得できませんでした");
}
const consentBufferByteLength = bufferByteLengthValue;
async function assertConsentDirHardened(dirPath, kindLabel = "同意台帳") {
    // ENOENT (ディレクトリ不在) はそのまま伝播する: 自動作成しない。
    const stat = await fsStatFn(dirPath);
    if (!stat.isDirectory()) {
        throw new ConsentStoreError("invalid-ledger", `${kindLabel}ディレクトリ "${dirPath}" がディレクトリではありません`);
    }
    if ((stat.mode & GROUP_OTHER_MASK) !== 0) {
        throw new ConsentStoreError("invalid-permissions", `${kindLabel}ディレクトリ "${dirPath}" の権限が緩すぎます (0700 が必要)`);
    }
}
async function syncDirectory(dirPath) {
    const handle = await fsOpen(dirPath, LEDGER_O_RDONLY);
    try {
        await handle.sync();
    }
    finally {
        await handle.close();
    }
}
/* ------------------------------------------------------------------ */
/* 台帳パス別名ポリシー (AL71)                                         */
/*                                                                     */
/* 直列化キーは正規化パス文字列であり inode では同一視しないため、   */
/* ハードリンク別名とケース違い別名は別キューになる。AL49 実測では  */
/* 同一パス直列化は 230 回競合で完全保持だった一方、両別名は        */
/* 12/12 回で一方が消失した。対策は (c) 非対応の明記を採る。         */
/* (a) inode キー併用は、rename 差替えで書込みごとに inode が       */
/* 変わる現行書式 (AL71 実測でも変化を確認) では不安定であり、     */
/* しかも片パスの rename がハードリンクを切り離して他パスが旧       */
/* inode のまま残るため、直列化だけでは正しさを取り戻せない。      */
/* (b) ケース正規化はファイルシステムの大文字小文字の扱いへの依存   */
/* が避けられず (大文字小文字を区別しない APFS でも realpath は     */
/* 入力の綴りを保ち別キーになることを実測)、感度の実行時判定は     */
/* 副作用と競合を伴うため採らない。本番前提 (単一書込みプロセス +  */
/* 単一ファイル IO、AL54) では別名は生じないため実害はなく、      */
/* 別名を作らない運用を前提とする。検知は下記定数で行い、実行時     */
/* 警告は追加しない (生成時の検知は inode 比較を要するロジック       */
/* 変更となり、本節の範囲を超えるため)。                           */
/* ------------------------------------------------------------------ */
/**
 * 台帳パス別名への対応範囲 (AL71)。"unsupported" は直列化されず、
 * 同時書込みで一方が消失しうることを示す (検知はこの定数で行う)。
 */
export const CONSENT_LEDGER_ALIAS_POLICY = Object.freeze({
    sameResolvedPath: "supported",
    sameLedgerObjectIdentity: "supported",
    spreadInheritedPathKey: "supported",
    hardlinkAlias: "unsupported",
    caseVariantAlias: "unsupported",
    spreadlessDelegationWrapper: "unsupported",
    relativePathAcrossCwdChange: "unsupported",
    crossProcess: "unsupported",
});
/* ------------------------------------------------------------------ */
/* 同一プロセス内の台帳単位直列化 (AL22)                               */
/*                                                                     */
/* 従来の変更キューはストア生成ごとだったため、同じ台帳を共有する 2 つの */
/* ストアが読み-書込みで競合し、一方の追記や失効が他方の古いスナップ   */
/* ショットで上書きされ消失した。ここではモジュールレベルのキューを   */
/* 台帳ごとに共有する: ファイル I/O は正規化した台帳パスをキーとし、   */
/* パスを持たない注入 I/O は ledger オブジェクト自体の同一性をキーと  */
/* する (同じ ledger を共有するストア同士が直列化される)。別々の注入  */
/* オブジェクトへ委譲するラッパー同士は同一キューにならない。         */
/* プロセスを跨ぐ排他は持たない (台帳ファイルにつき書き込みは 1 プロ  */
/* セスを前提とする)。                                                */
/* スプレッドなし委譲ラッパー ({ read: (...a) => io.read(...a), ... }) */
/* は enumerable な記号キーを継承しないため同一性キーに落ち、別々の   */
/* ラッパー同士は直列化されない (AL71 実測 0/6、同一オブジェクト       */
/* 共有時は 3/3 で保持)。スプレッドで包むか同一オブジェクトを共有する */
/* こと。相対パスは生成時点で絶対化してキーを固定するが、実ファイル   */
/* 操作は操作時の cwd で解決されるため、生成後に cwd を変えるとキー   */
/* の台帳とは別のファイルを読み書きしうる (AL71 実測で確認)。絶対     */
/* パスで生成し、生成後に cwd を変えないこと。ハードリンク別名・       */
/* ケース違い別名も別キューであり直列化されない (上記ポリシー)。      */
/* ------------------------------------------------------------------ */
/** ファイル I/O が付与する台帳パスキー用の記号 (スプレッドで継承される)。 */
const CONSENT_LEDGER_PATH_KEY = Symbol("securi.consentLedgerPath");
const ledgerPathMutationTails = new Map();
const ledgerObjectMutationTails = new WeakMap();
/**
 * 台帳パスをキューキーへ正規化する (絶対パス化し、可能なら実パスへ寄せる)。
 * realpath は大文字小文字を寄せないためケース違い別名は別キーになる
 * (AL71。CONSENT_LEDGER_ALIAS_POLICY)。キーは IO 生成時に固定される。
 */
function consentLedgerQueuePath(ledgerPath) {
    const resolved = consentResolvePath(ledgerPath);
    try {
        return consentRealpathSync(resolved);
    }
    catch {
        // 台帳ファイルは未作成の場合がある。親ディレクトリで寄せ直す。
    }
    try {
        return `${consentRealpathSync(consentDirname(resolved))}/${consentBasename(resolved)}`;
    }
    catch {
        return resolved;
    }
}
/** 同じ台帳を共有するストア間で変更処理を直列化する。 */
function enqueueLedgerMutation(ledger, task) {
    const rawPathKey = ledger[CONSENT_LEDGER_PATH_KEY];
    const pathKey = typeof rawPathKey === "string" && rawPathKey !== "" ? rawPathKey : null;
    const previous = pathKey !== null
        ? (ledgerPathMutationTails.get(pathKey) ?? Promise.resolve())
        : (ledgerObjectMutationTails.get(ledger) ?? Promise.resolve());
    const result = previous.then(task);
    const tail = result.then(() => undefined, () => undefined);
    if (pathKey !== null) {
        ledgerPathMutationTails.set(pathKey, tail);
        void tail.then(() => {
            if (ledgerPathMutationTails.get(pathKey) === tail) {
                ledgerPathMutationTails.delete(pathKey);
            }
        });
    }
    else {
        ledgerObjectMutationTails.set(ledger, tail);
    }
    return result;
}
/**
 * ファイル上の台帳に対する ConsentLedgerIO を作る。読み取りは
 * O_NOFOLLOW で通常ファイルのみをサイズ上限内で読み、既存ファイルと
 * ディレクトリの権限 (0600 / 0700 前提) を検証する。ファイルが無ければ
 * 空台帳 (null) を返す。書き込みは上記の一時ファイル + fsync + rename
 * + ディレクトリ fsync の手順で行う。1 MiB を超える書き込みは rename
 * 前に拒否し (AL52)、既存台帳を壊さない。
 *
 * 台帳ファイルが ENOENT の場合も、ディレクトリが存在する場合は
 * ディレクトリ権限を検証する (AL74): 権限の緩い (0755 等の) ディレクトリ
 * に台帳が欠落しているだけの状態で空台帳として起動が通る非対称を解消し、
 * 書込み時と同じ `invalid-permissions` で拒否する。ディレクトリ自体が
 * 存在しない場合は従来どおり空台帳 (起動可・書込み時 ENOENT) とする。
 *
 * パスは絶対パスで渡すことを前提とする。相対パスは生成時点の cwd で
 * キーが固定される一方、実操作は操作時点の cwd で解決されるため、
 * 生成後の cwd 変更でキーと実ファイルがずれうる (AL71)。
 * ハードリンク別名・ケース違い別名では直列化されない点は
 * CONSENT_LEDGER_ALIAS_POLICY を参照。
 */
export function createFileConsentLedgerIO(ledgerPath) {
    const dirPath = consentDirname(ledgerPath);
    const io = {
        async read() {
            let file;
            try {
                file = await fsOpen(ledgerPath, LEDGER_O_RDONLY | LEDGER_O_NOFOLLOW | LEDGER_O_NONBLOCK);
            }
            catch (err) {
                if (err?.code === "ENOENT") {
                    // 台帳ファイル欠落時も、ディレクトリが存在する場合は権限を
                    // 検証する (AL74)。ディレクトリ自体が無い場合は従来どおり
                    // 空台帳とする (起動可・書込み時は ENOENT で失敗)。
                    try {
                        await assertConsentDirHardened(dirPath);
                    }
                    catch (dirErr) {
                        if (dirErr?.code === "ENOENT") {
                            return null;
                        }
                        throw dirErr;
                    }
                    return null;
                }
                throw err;
            }
            try {
                const stat = await file.stat();
                if (!stat.isFile() || stat.size > FILE_LEDGER_MAX_BYTES) {
                    throw new ConsentStoreError("invalid-ledger", "同意台帳はサイズ上限内の通常ファイルでなければなりません");
                }
                if ((stat.mode & GROUP_OTHER_MASK) !== 0) {
                    throw new ConsentStoreError("invalid-permissions", `同意台帳ファイル "${ledgerPath}" の権限が緩すぎます (0600 が必要)`);
                }
                await assertConsentDirHardened(dirPath);
                if (stat.size === 0)
                    return "";
                const content = consentBufferAlloc(stat.size);
                let offset = 0;
                while (offset < content.length) {
                    const { bytesRead } = await file.read(content, offset, content.length - offset, offset);
                    if (!bytesRead) {
                        throw new ConsentStoreError("invalid-ledger", "同意台帳が読み取り中に変化しました");
                    }
                    offset += bytesRead;
                }
                return content.toString("utf8");
            }
            finally {
                await file.close();
            }
        },
        async write(text) {
            // 上限超えは一時ファイルを作る前に拒否する (rename 前拒否:
            // 既存台帳はそのまま残り、tmp 残骸も残らない)。読込み側の
            // FILE_LEDGER_MAX_BYTES と同じ UTF-8 バイト数で数える (AL52)。
            if (consentBufferByteLength(text, "utf8") > FILE_LEDGER_MAX_BYTES) {
                throw new ConsentStoreError("invalid-ledger", "同意台帳がサイズ上限を超えるため書き込みを拒否しました");
            }
            await assertConsentDirHardened(dirPath);
            const tempPath = `${ledgerPath}.tmp-${consentRandomUUID()}`;
            let handle;
            try {
                handle = await fsOpen(tempPath, "wx", 0o600);
                await handle.writeFile(text, "utf8");
                await handle.sync();
                await handle.close();
                handle = undefined;
                await fsRename(tempPath, ledgerPath);
                await syncDirectory(dirPath);
            }
            catch (err) {
                if (handle !== undefined)
                    await handle.close().catch(() => undefined);
                await fsUnlink(tempPath).catch(() => undefined);
                throw err;
            }
        },
    };
    // 台帳パスをキーに同一プロセス内の別ストアと直列化する (AL22)。
    // enumerable な記号プロパティとし、スプレッドで包むラッパーにも継承される。
    Object.defineProperty(io, CONSENT_LEDGER_PATH_KEY, {
        value: consentLedgerQueuePath(ledgerPath),
        enumerable: true,
    });
    return io;
}
/**
 * ファイルへの追記シンクを作る。新規作成時は 0600 とし、追記後に fsync
 * する。既存ファイルの権限が緩い場合 (0600 前提を満たさない場合) は
 * 追記せず `invalid-permissions` を投げる。symlink は追記しない。
 * O_NONBLOCK で開くため、FIFO は読者がいなければ即時に失敗し、読者が
 * いても通常ファイルでないとして拒否する (AL52: FIFO ハング解消)。
 *
 * 台帳側と同様に親ディレクトリの 0700 を検証する (AL74)。検査は
 * 既存ファイルへの追記時も新規作成時も行い、ファイルを開く前に済ませる
 * ため、権限の緩いディレクトリではログファイルを作らない。新規作成した
 * 直後は台帳側と揃えてディレクトリも fsync し、ディレクトリエントリの
 * 耐久性を確保する。ディレクトリが存在しない場合は ENOENT のまま失敗し、
 * 自動作成しない。
 */
export function createFileConsentAppendSinkIO(path) {
    const dirPath = consentDirname(path);
    return {
        async appendLine(line) {
            await assertConsentDirHardened(dirPath, "同意ログ");
            // 既存ファイルなら O_CREAT なしで開き、新規作成時のみ
            // ディレクトリ fsync を行う (AL74: 台帳側と揃える)。
            let handle;
            let created = false;
            try {
                handle = await fsOpen(path, LEDGER_O_WRONLY |
                    LEDGER_O_APPEND |
                    LEDGER_O_NOFOLLOW |
                    LEDGER_O_NONBLOCK);
            }
            catch (err) {
                if (err?.code !== "ENOENT")
                    throw err;
                handle = await fsOpen(path, LEDGER_O_WRONLY |
                    LEDGER_O_APPEND |
                    LEDGER_O_CREAT |
                    LEDGER_O_NOFOLLOW |
                    LEDGER_O_NONBLOCK, 0o600);
                created = true;
            }
            try {
                const stat = await handle.stat();
                if (!stat.isFile()) {
                    throw new ConsentStoreError("invalid-ledger", `同意ログ "${path}" は通常ファイルでなければなりません`);
                }
                if ((stat.mode & GROUP_OTHER_MASK) !== 0) {
                    throw new ConsentStoreError("invalid-permissions", `同意ログファイル "${path}" の権限が緩すぎます (0600 が必要)`);
                }
                await handle.appendFile(line, "utf8");
                await handle.sync();
            }
            finally {
                await handle.close();
            }
            if (created) {
                await syncDirectory(dirPath);
            }
        },
    };
}
/* ------------------------------------------------------------------ */
/* 掃除 (prune, AL33 / AL11-F5)                                        */
/*                                                                     */
/* 期限切れ・失効レコードが残り続けると台帳が 1 MiB 上限               */
/* (FILE_LEDGER_MAX_BYTES) に達し、全書込みが停止する。掃除は自動       */
/* 実行せず、運用者が pruneExpired を明示的に呼んだときだけ行う       */
/* (追加・失効・読取りでは掃除しない)。対象は基準時刻から             */
/* retentionDays (既定 30 日) 以上経過したレコードのみとし、有効       */
/* レコード・未発効レコード・経過の浅い期限切れ / 失効は消さない。     */
/* 失効レコードは失効からの経過で判定する (期限切れが先に来て     */
/* いても、最近失効したレコードは retentionDays 経つまで残す)。    */
/* ------------------------------------------------------------------ */
/** 掃除の既定保持日数。これより古い期限切れ・失効のみを掃除する。 */
export const CONSENT_PRUNE_DEFAULT_RETENTION_DAYS = 30;
const PRUNE_DAY_MS = 24 * 60 * 60 * 1000;
/** 掃除の基準時刻を epoch ms へ変換する。不正なら null。 */
function parsePruneTimeMs(value) {
    if (typeof value === "number") {
        if (!Number.isFinite(value))
            return null;
        const ms = Math.trunc(value);
        return Number.isFinite(new Date(ms).getTime()) ? ms : null;
    }
    if (value instanceof Date) {
        const ms = value.getTime();
        return Number.isFinite(ms) ? ms : null;
    }
    return parseDenialTimestampMs(value);
}
function parsePruneRetentionDays(options) {
    if (options === undefined)
        return CONSENT_PRUNE_DEFAULT_RETENTION_DAYS;
    const obj = requirePlainObject(options, "pruneExpiredOptions");
    for (const key of Object.keys(obj)) {
        if (key !== "retentionDays") {
            throw new ConsentValidationError("unknown-field", `pruneExpiredOptions に未知のフィールド "${key}" があります`);
        }
    }
    const raw = obj["retentionDays"];
    if (raw === undefined)
        return CONSENT_PRUNE_DEFAULT_RETENTION_DAYS;
    if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 0) {
        throw new ConsentValidationError("invalid-input", "pruneExpiredOptions.retentionDays は 0 以上の整数でなければなりません");
    }
    return raw;
}
/**
 * レコードが掃除対象か。active は期限切れからの経過で、revoked は
 * 失効からの経過で判定する (期限切れが先に来ていても最近失効した
 * ものは残す)。日付が解釈できない場合は対象にしない (fail-closed)。
 */
function isPrunableConsentRecord(record, cutoffMs) {
    if (record.status === "revoked") {
        const revokedMs = record.revokedAt === undefined
            ? Number.NaN
            : Date.parse(record.revokedAt);
        return Number.isFinite(revokedMs) && revokedMs <= cutoffMs;
    }
    const expiresMs = Date.parse(record.expiresAt);
    return Number.isFinite(expiresMs) && expiresMs <= cutoffMs;
}
/**
 * 注入 I/O から ConsentStore を作る。ストアは状態を持たず、操作ごとに
 * 台帳を読み直して検証する。変更系 (add / revoke / pruneExpired) は、
 * 同一台帳を共有する別ストアともモジュールレベルのキューで直列化し (AL22: ファイル
 * I/O は台帳パス、注入 I/O は ledger オブジェクトの同一性がキー)、
 * 全体を検証した JSON 文字列を 1 回だけ write へ渡す。プロセスを跨ぐ
 * 排他は対象外とし、台帳ファイルにつき書き込みプロセスは 1 つとする。
 * スプレッドなしで委譲するラッパーは直列化されないため、ファイル
 * I/O のラッパーはスプレッドで包むこと (AL71)。
 */
export function createConsentStore(deps) {
    function enqueue(task) {
        return enqueueLedgerMutation(deps.ledger, task);
    }
    const integrityKey = deps.integrityKey;
    async function readAll() {
        return parseConsentLedgerText(await deps.ledger.read(), integrityKey);
    }
    async function addRecord(record) {
        // 検証に失敗した入力は読み書きの前に拒否し、既存データを壊さない。
        // integrity 付きは検証し、無ければこの信頼できる経路で付与する。
        const canonical = ensureConsentRecordIntegrity(record, integrityKey);
        return enqueue(async () => {
            const current = await readAll();
            if (current.some((existing) => existing.id === canonical.id)) {
                throw new ConsentStoreError("duplicate-id", `同意レコード "${canonical.id}" は既に存在します`);
            }
            const text = serializeConsentLedger([...current, canonical], integrityKey);
            await deps.ledger.write(text);
            return canonical;
        });
    }
    async function revokeRecord(id, input) {
        return enqueue(async () => {
            const current = await readAll();
            const index = current.findIndex((existing) => existing.id === id);
            const existing = current[index];
            if (index === -1 || existing === undefined) {
                throw new ConsentStoreError("not-found", `同意レコード "${id}" が見つかりません`);
            }
            // 失効検証 (再失効・不正な日時) は web-consent に委ね、失敗時は書かない。
            const revoked = revokeConsent(existing, input, integrityKey);
            const next = current.slice();
            next[index] = revoked;
            const text = serializeConsentLedger(next, integrityKey);
            await deps.ledger.write(text);
            return revoked;
        });
    }
    async function pruneExpiredRecords(now, options) {
        // 不正な基準時刻・設定は読み書きの前に拒否し、既存データを壊さない。
        const nowMs = parsePruneTimeMs(now);
        if (nowMs === null) {
            throw new ConsentValidationError("invalid-timestamp", "pruneExpired の now は有効な時刻でなければなりません");
        }
        const retentionDays = parsePruneRetentionDays(options);
        const cutoffMs = nowMs - retentionDays * PRUNE_DAY_MS;
        if (!Number.isFinite(cutoffMs)) {
            throw new ConsentValidationError("invalid-input", "pruneExpiredOptions.retentionDays が大きすぎます");
        }
        return enqueue(async () => {
            const current = await readAll();
            const kept = [];
            const prunedIds = [];
            for (const record of current) {
                if (isPrunableConsentRecord(record, cutoffMs)) {
                    prunedIds.push(record.id);
                }
                else {
                    kept.push(record);
                }
            }
            // 対象が無ければ書き込み自体を行わない (台帳を書き換えない)。
            if (prunedIds.length > 0) {
                const text = serializeConsentLedger(kept, integrityKey);
                await deps.ledger.write(text);
            }
            return Object.freeze({
                prunedIds: Object.freeze(prunedIds),
                prunedCount: prunedIds.length,
                keptCount: kept.length,
            });
        });
    }
    async function loadByHostValid(host, now) {
        const all = await readAll();
        const valid = all.filter((record) => checkConsent(record, host, now, integrityKey).ok);
        valid.sort((a, b) => {
            const byTime = Date.parse(b.consentedAt) - Date.parse(a.consentedAt);
            if (byTime !== 0)
                return byTime;
            if (a.id < b.id)
                return -1;
            if (a.id > b.id)
                return 1;
            return 0;
        });
        return Object.freeze(valid);
    }
    async function appendAuditEntryLine(entry) {
        const canonical = parseDiagnosisAuditEntry(entry);
        if (deps.auditHistory === undefined) {
            throw new ConsentStoreError("sink-not-configured", "診断実行履歴の追記シンクが設定されていません");
        }
        const line = `${serializeDiagnosisAuditEntry(canonical)}\n`;
        await deps.auditHistory.appendLine(line);
        return canonical;
    }
    async function appendDenialLine(log) {
        const canonical = parseConsentDenialLog(log);
        if (deps.denialLog === undefined) {
            throw new ConsentStoreError("sink-not-configured", "拒否ログの追記シンクが設定されていません");
        }
        await deps.denialLog.appendLine(`${serializeConsentDenialLog(canonical)}\n`);
        return canonical;
    }
    const store = {
        add: (record) => addRecord(record),
        addInput: async (input) => addRecord(createConsentRecord(input, integrityKey)),
        revoke: (id, input) => revokeRecord(id, input),
        pruneExpired: (now, options) => pruneExpiredRecords(now, options),
        getById: async (id) => {
            const all = await readAll();
            return all.find((record) => record.id === id) ?? null;
        },
        listAll: () => readAll(),
        listInScopeByHost: async (host) => {
            const all = await readAll();
            return Object.freeze(all.filter((record) => isHostInConsentScope(record, host, integrityKey)));
        },
        loadByHost: (host, now) => loadByHostValid(host, now),
        appendAuditEntry: (entry) => appendAuditEntryLine(entry),
        appendAuditStart: async (input) => appendAuditEntryLine(createDiagnosisAuditEntry(input)),
        appendAuditEnd: async (input) => appendAuditEntryLine(createDiagnosisAuditEntry(input)),
        appendDenial: (log) => appendDenialLine(log),
    };
    return Object.freeze(store);
}
