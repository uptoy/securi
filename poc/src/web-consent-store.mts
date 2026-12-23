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
 * - 台帳全体の完全性 (Tier A+B): 台帳形式 v2 は世代連鎖ヘッド
 *   (`{ schemaVersion: 2, ledgerId, generation, prevHead, head,
 *   records }`、head は台帳全体への HMAC) を持ち、別ファイルの
 *   ヘッドファイル (deps.headLedger 設定時) が最新世代を保持する。
 *   毎回の読込みで版・未知フィールド・レコード HMAC・ヘッド再計算
 *   (定数時間比較)・ヘッドファイル突合を検証し、失敗はすべて
 *   `invalid-ledger` で拒否する (fail-closed)。単一レコードの
 *   差し戻し・削除・並べ替え・切り詰めと、台帳のみのロールバックを
 *   検知する。台帳とヘッドの同時ロールバックは検知できない
 *   (Tier C アンカー未実装。残存リスクとして明示する)。
 * - 移行: v1 台帳は読込み専用では受理しない (空台帳のみ互換)。
 *   書込み時と `migrateLedger()` でのみ、検証を通った v1 を第 1 世代
 *   の v2 として書き直す。
 *
 * 台帳の保存形式は上記 v2 の単一 JSON、ヘッドファイルは
 * `{ ledgerId, generation, head, mac }` の単一 JSON とする。
 * 診断実行履歴と拒否ログは追記専用シンクへの注入とし、
 * 1 行 = 1 JSON (JSONL) として追記する。
 */

import { Buffer } from "node:buffer";
import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { constants as fsConstants, realpathSync as fsRealpathSync } from "node:fs";
import type { Stats as FsStats } from "node:fs";
import { lstat as fsLstat, open as fsOpen, rename as fsRename, stat as fsStat, unlink as fsUnlink } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { basename as pathBasename, dirname as pathDirname, resolve as pathResolve } from "node:path";

import {
  checkConsent,
  createConsentRecord,
  createDiagnosisAuditEntry,
  ensureConsentRecordIntegrity,
  isHostInConsentScope,
  normalizeHostName,
  parseConsentRecord,
  parseDiagnosisAuditEntry,
  resolveConsentIntegrityKey,
  revokeConsent,
  serializeDiagnosisAuditEntry,
  ConsentValidationError,
  checkConsentForDiagnosis,
  type ConsentCheckReason,
  type DiagnosisKind,
  type ConsentIntegrityKeyInput,
  type ConsentRecord,
  type ConsentTimeInput,
  type CreateConsentRecordInput,
  type CreateDiagnosisAuditEntryInput,
  type DiagnosisAuditEntry,
  type RevokeConsentInput,
} from "./web-consent.mjs";

/* ------------------------------------------------------------------ */
/* エラー                                                              */
/* ------------------------------------------------------------------ */

export type ConsentStoreErrorCode =
  | "invalid-ledger"
  | "invalid-permissions"
  | "duplicate-id"
  | "not-found"
  | "sink-not-configured";

export class ConsentStoreError extends Error {
  readonly code: ConsentStoreErrorCode;

  constructor(code: ConsentStoreErrorCode, message: string) {
    super(message);
    this.name = "ConsentStoreError";
    this.code = code;
  }
}

/* ------------------------------------------------------------------ */
/* 注入 I/O                                                            */
/* ------------------------------------------------------------------ */

/**
 * 台帳全体の読み書き。write は全体を差し替えること (追記ではない)。
 * 実装は原子性と耐久性を満たすこと: 同一ディレクトリの `0600` 一時ファイルへ
 * 検証済み全体を書き、fsync してから rename し、ディレクトリも fsync する
 * (`createFileConsentLedgerIO` がこの契約を実装する)。同一プロセスで同じ
 * 台帳を共有するストア同士は直列化するが (ファイル I/O は台帳パス単位、
 * 注入 I/O は ledger オブジェクトの同一性単位、AL22)、プロセスを跨ぐ
 * 排他はファイル I/O のロック (`withWriteLock`) が担う: ストアは変更系
 * 操作の読込みから書込みまでをロック内で直列化し、別プロセスの失効・
 * 追加が古いスナップショットで上書きされる競合 (R09-03) を防ぐ。
 * 注入 I/O が `withWriteLock` を持たない場合は従来どおりプロセス内
 * 直列化のみであり、別 ledger オブジェクト越しの共有は前提としない。
 * 台帳パスは絶対パスで生成し、IO 生成後に cwd を変えないこと。
 * ハードリンク別名・ケース違い別名は直列化されない
 * (AL71。CONSENT_LEDGER_ALIAS_POLICY 参照)。
 */
export interface ConsentLedgerIO {
  read(): Promise<string | null>;
  write(text: string): Promise<void>;
  /**
   * プロセスを跨ぐ書込みロック (R09-03)。実装する I/O (ファイル) に
   * 対してストアは変更系操作全体 (読込みから台帳とヘッドの書込みまで)
   * をこのロック内で実行し、別プロセスの古いスナップショットによる
   * 上書き (失効の復活・追加の消失) を防ぐ。未実装の注入 I/O では
   * プロセス内キューだけが効く。ロック解放はタスクの成否によらない。
   */
  withWriteLock?<T>(task: () => Promise<T>): Promise<T>;
}

/** 1 行ずつの追記シンク (履歴 / 拒否ログ共通の形)。 */
export interface ConsentAppendSinkIO {
  appendLine(line: string): Promise<void>;
}

export interface ConsentStoreDeps {
  readonly ledger: ConsentLedgerIO;
  /**
   * 分離ヘッドファイルの I/O (Tier B)。設定時は毎回の読込みで台帳の
   * ledgerId / generation / head と MAC 付きで保持された最新世代の
   * 一致を検証し、書込み時は台帳の原子書込みの後にヘッドを原子的に
   * 書く。未設定の場合は台帳内ヘッドのみで検証する (Tier A のみ)。
   * 実配線では `createFileConsentLedgerIO` を別パスで再利用する
   * (台帳と同じ 0700 ディレクトリ / 0600 ファイル前提)。
   */
  readonly headLedger?: ConsentLedgerIO;
  /** 未指定の場合、履歴の追記メソッドは例外になる。 */
  readonly auditHistory?: ConsentAppendSinkIO;
  /** 未指定の場合、拒否ログの追記メソッドは例外になる。 */
  readonly denialLog?: ConsentAppendSinkIO;
  /**
   * 台帳レコードの完全性鍵 (AL11-F4)。未指定の場合は操作ごとに
   * 環境変数 SECURI_CONSENT_INTEGRITY_KEY から読む。鍵が得られない
   * 場合は fail-closed (読み取りは invalid-ledger、書き込みは
   * 検証エラーで拒否する)。
   */
  readonly integrityKey?: ConsentIntegrityKeyInput;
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
] as const satisfies readonly ConsentCheckReason[];

/** 同意検証で投入・実行を拒否したときの記録行。 */
export interface ConsentDenialLog {
  readonly schemaVersion: 1;
  readonly id: string;
  readonly deniedAt: string;
  readonly targetHost: string;
  readonly reason: ConsentCheckReason;
  /** 操作者のユーザー名のみ。資格情報や IP アドレスは記録しない。 */
  readonly operator: string;
}

/** 拒否ログ行の作成入力。 */
export interface CreateConsentDenialLogInput {
  readonly id: string;
  readonly deniedAt: string;
  readonly targetHost: string;
  readonly reason: ConsentCheckReason;
  readonly operator: string;
}

/* ------------------------------------------------------------------ */
/* 内部ヘルパー                                                          */
/*                                                                     */
/* web-consent.mts の検証ヘルパーは未公開のため、拒否ログに必要な範囲を  */
/* ここに複製する。規則 (未知フィールド拒否・文字列の trim と長さ上限・ */
/* 厳密な ISO 8601) は web-consent.mts と同一に揃える。                 */
/* ------------------------------------------------------------------ */

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requirePlainObject(
  value: unknown,
  field: string,
): Record<string, unknown> {
  if (!isPlainObject(value)) {
    throw new ConsentValidationError(
      "invalid-input",
      `${field} はオブジェクトでなければなりません`,
    );
  }
  return value;
}

function requireDenialString(
  value: unknown,
  field: string,
  maxLength: number,
): string {
  if (typeof value !== "string") {
    throw new ConsentValidationError(
      "invalid-input",
      `${field} は文字列でなければなりません`,
    );
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new ConsentValidationError("invalid-input", `${field} は空ではなりません`);
  }
  if (trimmed.length > maxLength) {
    throw new ConsentValidationError(
      "invalid-input",
      `${field} は ${String(maxLength)} 文字以内でなければなりません`,
    );
  }
  return trimmed;
}

// YYYY-MM-DDThh:mm:ss(.fraction)?(Z | ±hh:mm) のみ受け付ける。
const DENIAL_ISO_TIMESTAMP_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

/** 厳密な ISO 8601 文字列を epoch ms へ変換する。不正なら null。 */
function parseDenialTimestampMs(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const match = DENIAL_ISO_TIMESTAMP_RE.exec(value);
  if (match === null) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const fraction = match[7] ?? "";
  const zone = match[8] ?? "Z";
  if (month < 1 || month > 12) return null;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const daysInMonth = [
    31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31,
  ][month - 1];
  if (daysInMonth === undefined || day < 1 || day > daysInMonth) return null;
  if (hour > 23 || minute > 59 || second > 59) return null;

  let offsetMinutes = 0;
  if (zone !== "Z") {
    const sign = zone.startsWith("-") ? -1 : 1;
    const offsetHour = Number(zone.slice(1, 3));
    const offsetMinute = Number(zone.slice(4, 6));
    if (offsetMinute > 59 || offsetHour > 14) return null;
    if (offsetHour === 14 && offsetMinute !== 0) return null;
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
] as const;

const DENIAL_LOG_KEY_SET: ReadonlySet<string> = new Set(DENIAL_LOG_KEYS);

/** unknown 入力を検証し、正規化済みの ConsentDenialLog を返す。 */
export function parseConsentDenialLog(value: unknown): ConsentDenialLog {
  const obj = requirePlainObject(value, "denialLog");
  for (const key of Object.keys(obj)) {
    if (!DENIAL_LOG_KEY_SET.has(key)) {
      throw new ConsentValidationError(
        "unknown-field",
        `denialLog に未知のフィールド "${key}" があります`,
      );
    }
  }
  if (obj["schemaVersion"] !== 1) {
    throw new ConsentValidationError(
      "invalid-input",
      "schemaVersion は 1 でなければなりません",
    );
  }
  const deniedMs = parseDenialTimestampMs(obj["deniedAt"]);
  if (deniedMs === null) {
    throw new ConsentValidationError(
      "invalid-timestamp",
      "deniedAt は有効な ISO 8601 形式でなければなりません",
    );
  }
  const rawHost = obj["targetHost"];
  if (typeof rawHost !== "string") {
    throw new ConsentValidationError(
      "invalid-input",
      "targetHost は文字列でなければなりません",
    );
  }
  const targetHost = normalizeHostName(rawHost);
  const rawReason: unknown = obj["reason"];
  let reason: ConsentCheckReason | null = null;
  for (const candidate of CONSENT_DENIAL_REASONS) {
    if (candidate === rawReason) {
      reason = candidate;
    }
  }
  if (reason === null) {
    throw new ConsentValidationError(
      "invalid-input",
      `reason の値 "${String(rawReason)}" は許可された値ではありません`,
    );
  }
  return Object.freeze({
    schemaVersion: 1 as const,
    id: requireDenialString(obj["id"], "id", 200),
    deniedAt: new Date(deniedMs).toISOString(),
    targetHost,
    reason,
    operator: requireDenialString(obj["operator"], "operator", 200),
  });
}

/** 拒否ログ入力を検証して ConsentDenialLog を作成する。 */
export function createConsentDenialLog(
  input: CreateConsentDenialLogInput,
): ConsentDenialLog {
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
export function serializeConsentDenialLog(log: ConsentDenialLog): string {
  return JSON.stringify(parseConsentDenialLog(log));
}

/* ------------------------------------------------------------------ */
/* 台帳全体の JSON (検証してから差し替える原子性の単位)                    */
/* ------------------------------------------------------------------ */

const LEDGER_V2_SCHEMA_VERSION = 2;
const LEDGER_V1_SCHEMA_VERSION = 1;
const LEDGER_V2_KEYS = [
  "schemaVersion",
  "ledgerId",
  "generation",
  "prevHead",
  "head",
  "records",
] as const;
const LEDGER_V1_KEYS = ["schemaVersion", "records"] as const;
/** 創世世代の prevHead (64 桁の 0)。 */
const LEDGER_HEAD_GENESIS_PREV = "0".repeat(64);
const LEDGER_ID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const LEDGER_HEX64_RE = /^[0-9a-f]{64}$/;
// ドメイン分離用の接頭辞 (台帳ヘッド / ヘッドファイル MAC)。
const LEDGER_HEAD_DOMAIN = "securi-consent-ledger-head-v2:";
const LEDGER_HEADFILE_DOMAIN = "securi-consent-ledger-headfile-v2:";
const LEDGER_HEAD_FILE_KEYS = ["ledgerId", "generation", "head", "mac"] as const;
const LEDGER_V2_KEY_SET: ReadonlySet<string> = new Set(LEDGER_V2_KEYS);
const LEDGER_V1_KEY_SET: ReadonlySet<string> = new Set(LEDGER_V1_KEYS);
const LEDGER_HEAD_FILE_KEY_SET: ReadonlySet<string> = new Set(LEDGER_HEAD_FILE_KEYS);

/** 台帳形式 v2 の封筒 (検証済み)。records は格納順の正規化済みレコード。 */
export interface ConsentLedgerEnvelope {
  readonly schemaVersion: 2;
  readonly ledgerId: string;
  readonly generation: number;
  readonly prevHead: string;
  readonly head: string;
  readonly records: readonly ConsentRecord[];
}

/** 分離ヘッドファイルの内容 (検証済み)。 */
export interface ConsentLedgerHeadFile {
  readonly ledgerId: string;
  readonly generation: number;
  readonly head: string;
  readonly mac: string;
}

/** serializeConsentLedger の任意の世代情報。省略時は新規台帳 (第 1 世代) を作る。 */
export interface SerializeConsentLedgerOptions {
  readonly ledgerId?: string;
  readonly generation?: number;
  readonly prevHead?: string;
}

function invalidLedger(message: string): never {
  throw new ConsentStoreError("invalid-ledger", message);
}

function validatedLedgerId(value: unknown): string | null {
  return typeof value === "string" && LEDGER_ID_RE.test(value) ? value : null;
}

function validatedGeneration(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1
    ? value
    : null;
}

function validatedHex64(value: unknown): string | null {
  return typeof value === "string" && LEDGER_HEX64_RE.test(value) ? value : null;
}

/** 16 進 64 字同士の定数時間比較。形式不正は不一致として false。 */
function timingEqualHex64(a: string, b: string): boolean {
  if (!LEDGER_HEX64_RE.test(a) || !LEDGER_HEX64_RE.test(b)) return false;
  const ab = Buffer.from(a, "hex");
  const bb = Buffer.from(b, "hex");
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

function computeLedgerHeadWithKey(
  keyBytes: Uint8Array,
  ledgerId: string,
  generation: number,
  prevHead: string,
  records: readonly ConsentRecord[],
): string {
  return createHmac("sha256", keyBytes)
    .update(
      `${LEDGER_HEAD_DOMAIN}${ledgerId}:${String(generation)}:${prevHead}:${JSON.stringify(records)}`,
    )
    .digest("hex");
}

function computeHeadFileMacWithKey(
  keyBytes: Uint8Array,
  ledgerId: string,
  generation: number,
  head: string,
): string {
  return createHmac("sha256", keyBytes)
    .update(`${LEDGER_HEADFILE_DOMAIN}${ledgerId}:${String(generation)}:${head}`)
    .digest("hex");
}

/**
 * 台帳ヘッド (台帳全体の HMAC) を計算する。レコードは検証・正規化し
 * 格納順を保持する。形式不正な引数は ConsentValidationError。
 */
export function computeConsentLedgerHead(
  ledgerId: string,
  generation: number,
  prevHead: string,
  records: readonly ConsentRecord[],
  integrityKey?: ConsentIntegrityKeyInput,
): string {
  if (validatedLedgerId(ledgerId) === null) {
    throw new ConsentValidationError("invalid-input", "ledgerId の形式が不正です");
  }
  if (validatedGeneration(generation) === null) {
    throw new ConsentValidationError("invalid-input", "generation は 1 以上の整数でなければなりません");
  }
  if (validatedHex64(prevHead) === null) {
    throw new ConsentValidationError("invalid-input", "prevHead は 16 進 64 字でなければなりません");
  }
  if (generation === 1 && prevHead !== LEDGER_HEAD_GENESIS_PREV) {
    throw new ConsentValidationError("invalid-input", "創世世代の prevHead は 64 桁の 0 でなければなりません");
  }
  const canonical: ConsentRecord[] = [];
  const seen = new Set<string>();
  for (const record of records) {
    const validated = parseConsentRecord(record, integrityKey);
    if (seen.has(validated.id)) {
      throw new ConsentValidationError("duplicate-entry", `同意レコード "${validated.id}" が重複しています`);
    }
    seen.add(validated.id);
    canonical.push(validated);
  }
  const keyBytes = resolveConsentIntegrityKey(integrityKey);
  return computeLedgerHeadWithKey(keyBytes, ledgerId, generation, prevHead, canonical);
}

/** ヘッドファイルの MAC を計算して検証済み文字列を返す。 */
export function serializeConsentLedgerHeadFile(
  input: { readonly ledgerId: string; readonly generation: number; readonly head: string },
  integrityKey?: ConsentIntegrityKeyInput,
): string {
  if (validatedLedgerId(input.ledgerId) === null) {
    throw new ConsentValidationError("invalid-input", "ledgerId の形式が不正です");
  }
  if (validatedGeneration(input.generation) === null) {
    throw new ConsentValidationError("invalid-input", "generation は 1 以上の整数でなければなりません");
  }
  if (validatedHex64(input.head) === null) {
    throw new ConsentValidationError("invalid-input", "head は 16 進 64 字でなければなりません");
  }
  const keyBytes = resolveConsentIntegrityKey(integrityKey);
  const mac = computeHeadFileMacWithKey(keyBytes, input.ledgerId, input.generation, input.head);
  const text = JSON.stringify({
    ledgerId: input.ledgerId,
    generation: input.generation,
    head: input.head,
    mac,
  });
  parseConsentLedgerHeadText(text, integrityKey);
  return text;
}

/**
 * ヘッドファイルテキストを厳密に検証する (未知フィールド拒否・
 * 全フィールド形式検査・MAC の定数時間比較)。欠落・空白・不正は
 * すべて `invalid-ledger`。
 */
export function parseConsentLedgerHeadText(
  text: string | null,
  integrityKey?: ConsentIntegrityKeyInput,
): ConsentLedgerHeadFile {
  if (text === null || text.trim() === "") {
    invalidLedger("ヘッドファイルが欠落しています");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    invalidLedger("ヘッドファイルが不正な JSON です");
  }
  if (!isPlainObject(parsed)) {
    invalidLedger("ヘッドファイルはオブジェクトでなければなりません");
  }
  const obj = parsed;
  for (const key of Object.keys(obj)) {
    if (!LEDGER_HEAD_FILE_KEY_SET.has(key)) {
      invalidLedger(`ヘッドファイルに未知のフィールド "${key}" があります`);
    }
  }
  const ledgerId = validatedLedgerId(obj["ledgerId"]);
  if (ledgerId === null) invalidLedger("ヘッドファイルの ledgerId が不正です");
  const generation = validatedGeneration(obj["generation"]);
  if (generation === null) invalidLedger("ヘッドファイルの generation が不正です");
  const head = validatedHex64(obj["head"]);
  if (head === null) invalidLedger("ヘッドファイルの head が不正です");
  const mac = validatedHex64(obj["mac"]);
  if (mac === null) invalidLedger("ヘッドファイルの mac が不正です");
  const keyBytes = resolveConsentIntegrityKey(integrityKey);
  const expected = computeHeadFileMacWithKey(keyBytes, ledgerId, generation, head);
  if (!timingEqualHex64(expected, mac)) {
    invalidLedger("ヘッドファイルの MAC が一致しません");
  }
  return Object.freeze({ ledgerId, generation, head, mac });
}

/** raw records 配列をレコード単位 HMAC まで厳密検証する (失敗は invalid-ledger)。 */
function parseLedgerRecordsStrict(
  rawRecords: unknown,
  integrityKey?: ConsentIntegrityKeyInput,
): ConsentRecord[] {
  if (!Array.isArray(rawRecords)) {
    invalidLedger("保存済み同意台帳の records は配列でなければなりません");
  }
  const records: ConsentRecord[] = [];
  const seen = new Set<string>();
  for (let index = 0; index < rawRecords.length; index += 1) {
    let record: ConsentRecord;
    try {
      record = parseConsentRecord(rawRecords[index], integrityKey);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      invalidLedger(`保存済み同意台帳の ${String(index)} 件目が不正です: ${detail}`);
    }
    if (seen.has(record.id)) {
      invalidLedger(`保存済み同意台帳に重複した id "${record.id}" があります`);
    }
    seen.add(record.id);
    records.push(record);
  }
  return records;
}

/** v1 封筒 ({schemaVersion:1, records}) を厳密検証してレコード列を返す (移行・空互換専用)。 */
function parseV1LedgerRecords(
  parsed: Record<string, unknown>,
  integrityKey?: ConsentIntegrityKeyInput,
): ConsentRecord[] {
  for (const key of Object.keys(parsed)) {
    if (!LEDGER_V1_KEY_SET.has(key)) {
      invalidLedger(`保存済み同意台帳に未知のフィールド "${key}" があります`);
    }
  }
  return parseLedgerRecordsStrict(parsed["records"], integrityKey);
}

/** v2 封筒オブジェクトを厳密検証する (ヘッド再計算と定数時間比較を含む)。 */
function parseV2LedgerEnvelope(
  parsed: Record<string, unknown>,
  integrityKey?: ConsentIntegrityKeyInput,
): ConsentLedgerEnvelope {
  for (const key of Object.keys(parsed)) {
    if (!LEDGER_V2_KEY_SET.has(key)) {
      invalidLedger(`保存済み同意台帳に未知のフィールド "${key}" があります`);
    }
  }
  const ledgerId = validatedLedgerId(parsed["ledgerId"]);
  if (ledgerId === null) invalidLedger("保存済み同意台帳の ledgerId が不正です");
  const generation = validatedGeneration(parsed["generation"]);
  if (generation === null) invalidLedger("保存済み同意台帳の generation が不正です");
  const prevHead = validatedHex64(parsed["prevHead"]);
  if (prevHead === null) invalidLedger("保存済み同意台帳の prevHead が不正です");
  const head = validatedHex64(parsed["head"]);
  if (head === null) invalidLedger("保存済み同意台帳の head が不正です");
  if (generation === 1 && prevHead !== LEDGER_HEAD_GENESIS_PREV) {
    invalidLedger("保存済み同意台帳の創世世代 prevHead が不正です");
  }
  const records = parseLedgerRecordsStrict(parsed["records"], integrityKey);
  const keyBytes = resolveConsentIntegrityKey(integrityKey);
  const expected = computeLedgerHeadWithKey(keyBytes, ledgerId, generation, prevHead, records);
  if (!timingEqualHex64(expected, head)) {
    invalidLedger("保存済み同意台帳のヘッドが一致しません (改竄・差し戻し・削除の可能性があります)");
  }
  return Object.freeze({
    schemaVersion: 2 as const,
    ledgerId,
    generation,
    prevHead,
    head,
    records: Object.freeze(records),
  });
}

function parseLedgerObject(text: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    invalidLedger("保存済み同意台帳が不正な JSON です");
  }
  if (!isPlainObject(parsed)) {
    invalidLedger("保存済み同意台帳はオブジェクトでなければなりません");
  }
  return parsed;
}

/**
 * 保存済み台帳テキストを検証して封筒を返す。空台帳 (null / 空白のみ /
 * v1 の `records: []` の空互換) は null を返す。それ以外で壊れている
 * 場合はすべて `invalid-ledger` を投げる。v1 (レコードあり) は
 * 読込み専用では受理しない (ダウングレード拒否)。移行は書込み時と
 * `migrateLedger()` でのみ行う。
 */
export function parseConsentLedgerEnvelope(
  text: string | null,
  integrityKey?: ConsentIntegrityKeyInput,
): ConsentLedgerEnvelope | null {
  if (text === null || text.trim() === "") {
    return null;
  }
  const parsed = parseLedgerObject(text);
  if (parsed["schemaVersion"] === LEDGER_V1_SCHEMA_VERSION) {
    const records = parseV1LedgerRecords(parsed, integrityKey);
    if (records.length === 0) return null;
    invalidLedger(
      "保存済み同意台帳が旧形式 (v1) のため拒否します。書込みまたは migrateLedger() で v2 へ移行してください",
    );
  }
  if (parsed["schemaVersion"] !== LEDGER_V2_SCHEMA_VERSION) {
    invalidLedger(
      `保存済み同意台帳の schemaVersion は ${String(LEDGER_V2_SCHEMA_VERSION)} でなければなりません`,
    );
  }
  return parseV2LedgerEnvelope(parsed, integrityKey);
}

/**
 * 保存済み台帳テキストを検証してレコード列を返す。
 * null および空白のみのテキストは空台帳として扱う。それ以外で
 * 壊れている場合 (不正な JSON / 未知フィールド / schemaVersion 不一致 /
 * レコード検証失敗 / 完全性不一致・欠落 / id 重複) はいずれも
 * `invalid-ledger` を投げる。空台帳の検証に鍵は不要だが、レコードが
 * 1 件でもある場合は検証鍵が必須 (無い場合は fail-closed)。
 */
export function parseConsentLedgerText(
  text: string | null,
  integrityKey?: ConsentIntegrityKeyInput,
): readonly ConsentRecord[] {
  const envelope = parseConsentLedgerEnvelope(text, integrityKey);
  return envelope === null ? Object.freeze([]) : envelope.records;
}

/** レコード列を正規化し、重複 id を拒否する (信頼できる書込み経路)。 */
function canonicalizeLedgerRecords(
  records: readonly ConsentRecord[],
  integrityKey?: ConsentIntegrityKeyInput,
): ConsentRecord[] {
  const canonical: ConsentRecord[] = [];
  const seen = new Set<string>();
  for (const record of records) {
    // 信頼できる書き込み経路: integrity 付きは検証し、無ければ付与する。
    const validated = ensureConsentRecordIntegrity(record, integrityKey);
    if (seen.has(validated.id)) {
      throw new ConsentStoreError(
        "duplicate-id",
        `同意レコード "${validated.id}" が重複しています`,
      );
    }
    seen.add(validated.id);
    canonical.push(validated);
  }
  return canonical;
}

interface BuiltLedgerEnvelope {
  readonly text: string;
  readonly envelope: ConsentLedgerEnvelope;
}

/** 封筒文字列を組み立て、再検証してから返す (書込みの原子性の単位)。 */
function buildLedgerEnvelopeText(
  input: {
    readonly ledgerId: string;
    readonly generation: number;
    readonly prevHead: string;
  },
  canonicalRecords: readonly ConsentRecord[],
  integrityKey?: ConsentIntegrityKeyInput,
): BuiltLedgerEnvelope {
  const keyBytes = resolveConsentIntegrityKey(integrityKey);
  const head = computeLedgerHeadWithKey(
    keyBytes,
    input.ledgerId,
    input.generation,
    input.prevHead,
    canonicalRecords,
  );
  const envelope: ConsentLedgerEnvelope = Object.freeze({
    schemaVersion: 2 as const,
    ledgerId: input.ledgerId,
    generation: input.generation,
    prevHead: input.prevHead,
    head,
    records: Object.freeze([...canonicalRecords]),
  });
  const text = JSON.stringify(envelope);
  parseConsentLedgerEnvelope(text, integrityKey);
  return { text, envelope };
}

/**
 * レコード列を台帳形式 v2 の JSON 文字列へ変換する。各レコードを検証し、
 * 重複 id を拒否したうえで、生成した文字列全体を再検証してから返す。
 * 世代情報 (options) を省略した場合は新しい ledgerId を発行し創世
 * 世代 (generation 1 / prevHead は 64 桁の 0) として書く。空の
 * レコード列は空台帳テキスト "" を返し、鍵を要しない (空互換)。
 * 呼び出し側はこの文字列を注入 write へ渡すことで、壊れた状態を
 * 保存先へ差し替えない (書き込みの原子性)。
 */
export function serializeConsentLedger(
  records: readonly ConsentRecord[],
  integrityKey?: ConsentIntegrityKeyInput,
  options?: SerializeConsentLedgerOptions,
): string {
  const canonical = canonicalizeLedgerRecords(records, integrityKey);
  if (canonical.length === 0) return "";
  const opts = options === undefined ? {} : requirePlainObject(options, "options");
  for (const key of Object.keys(opts)) {
    if (key !== "ledgerId" && key !== "generation" && key !== "prevHead") {
      throw new ConsentValidationError(
        "unknown-field",
        `options に未知のフィールド "${key}" があります`,
      );
    }
  }
  const ledgerId = validatedLedgerId(opts["ledgerId"] === undefined ? randomUUID() : opts["ledgerId"]);
  if (ledgerId === null) {
    throw new ConsentValidationError("invalid-input", "ledgerId の形式が不正です");
  }
  const generation = validatedGeneration(opts["generation"] === undefined ? 1 : opts["generation"]);
  if (generation === null) {
    throw new ConsentValidationError("invalid-input", "generation は 1 以上の整数でなければなりません");
  }
  const prevHead = validatedHex64(opts["prevHead"] === undefined ? LEDGER_HEAD_GENESIS_PREV : opts["prevHead"]);
  if (prevHead === null) {
    throw new ConsentValidationError("invalid-input", "prevHead は 16 進 64 字でなければなりません");
  }
  if (generation === 1 && prevHead !== LEDGER_HEAD_GENESIS_PREV) {
    throw new ConsentValidationError("invalid-input", "創世世代の prevHead は 64 桁の 0 でなければなりません");
  }
  return buildLedgerEnvelopeText({ ledgerId, generation, prevHead }, canonical, integrityKey).text;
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
/* プロセスを跨ぐ排他は台帳パス単位のロックファイルで担う (R09-03、    */
/* withWriteLock): 変更系操作はロック内で読書きするため、複数         */
/* プロセスが同じ台帳ファイルを共有しても競合で失効が復活しない。      */
/* ------------------------------------------------------------------ */

const FILE_LEDGER_MAX_BYTES = 1024 * 1024;
/** group/other のビット。ファイルは 0600、ディレクトリは 0700 が前提。 */
const GROUP_OTHER_MASK = 0o077;

function isRecordLike(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function requireModuleNumber(
  moduleValue: unknown,
  key: string,
  moduleName: string,
): number {
  const value: unknown = isRecordLike(moduleValue) ? moduleValue[key] : undefined;
  if (typeof value !== "number") {
    throw new TypeError(`${moduleName} の ${key} を取得できませんでした`);
  }
  return value;
}

const fsConstantsValue = fsConstants;
const LEDGER_O_RDONLY = requireModuleNumber(fsConstantsValue, "O_RDONLY", "node:fs");
const LEDGER_O_WRONLY = requireModuleNumber(fsConstantsValue, "O_WRONLY", "node:fs");
const LEDGER_O_APPEND = requireModuleNumber(fsConstantsValue, "O_APPEND", "node:fs");
const LEDGER_O_CREAT = requireModuleNumber(fsConstantsValue, "O_CREAT", "node:fs");
// O_NOFOLLOW / O_NONBLOCK が欠ければ fail-open で無効化せず、読込時 (モ
// ジュール評価時) に失敗させる (AL52)。symlink 追従や FIFO でのハングを
// 防ぐ要の定数のため、欠落した環境では同意台帳を扱わない。
const LEDGER_O_NOFOLLOW = requireModuleNumber(fsConstantsValue, "O_NOFOLLOW", "node:fs");
const LEDGER_O_NONBLOCK = requireModuleNumber(fsConstantsValue, "O_NONBLOCK", "node:fs");
const LEDGER_O_EXCL = requireModuleNumber(fsConstantsValue, "O_EXCL", "node:fs");

async function assertConsentDirHardened(
  dirPath: string,
  kindLabel: string = "同意台帳",
): Promise<void> {
  // ENOENT (ディレクトリ不在) はそのまま伝播する: 自動作成しない。
  const stat = await fsStat(dirPath);
  if (!stat.isDirectory()) {
    throw new ConsentStoreError(
      "invalid-ledger",
      `${kindLabel}ディレクトリ "${dirPath}" がディレクトリではありません`,
    );
  }
  if ((stat.mode & GROUP_OTHER_MASK) !== 0) {
    throw new ConsentStoreError(
      "invalid-permissions",
      `${kindLabel}ディレクトリ "${dirPath}" の権限が緩すぎます (0700 が必要)`,
    );
  }
}

async function syncDirectory(dirPath: string): Promise<void> {
  const handle = await fsOpen(dirPath, LEDGER_O_RDONLY);
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

/** 投げられた値から `code` を型アサーションなしで読む (Node の fs エラーは文字列 code を持つ)。 */
function thrownErrorCode(err: unknown): unknown {
  return typeof err === "object" && err !== null && "code" in err ? err.code : undefined;
}

/* ------------------------------------------------------------------ */
/* プロセス間書込みロック (R09-03)                                     */
/*                                                                      */
/* 台帳パス単位のロックファイルを排他作成 (wx) して保持し、変更系      */
/* 操作の読込みから書込みまでを直列化する。別プロセスの古いスナップ    */
/* ショットが新しい世代を上書きして失効を復活させたり追加を消失させたり */
/* する競合を防ぐ。保持者が異常終了するとロックファイルが残るため、    */
/* 一定時間より古いロックは stale として奪い直す。通常の変更操作は      */
/* ミリ秒で終わるため、奪い直し閾値はこの値より長く取る。取得が時間    */
/* 切れする場合は例外とし、台帳は書き換えない (fail-closed)。          */
/* ------------------------------------------------------------------ */

/** ロック奪い直しの閾値 (ms): この間更新されないロックを stale とみなす。 */
const LEDGER_LOCK_STALE_MS = 30_000;
/** ロック取得の上限 (ms)。超過時は台帳を変更せず例外にする。 */
const LEDGER_LOCK_TIMEOUT_MS = 35_000;
const LEDGER_LOCK_RETRY_MS = 10;

interface ConsentLedgerLock {
  readonly handle: FileHandle;
  readonly lockPath: string;
  readonly dev: number;
  readonly ino: number;
}

async function acquireConsentLedgerLock(lockPath: string, dirPath: string): Promise<ConsentLedgerLock> {
  await assertConsentDirHardened(dirPath);
  const deadlineMs = Date.now() + LEDGER_LOCK_TIMEOUT_MS;
  for (;;) {
    try {
      const handle = await fsOpen(
        lockPath,
        LEDGER_O_WRONLY | LEDGER_O_CREAT | LEDGER_O_EXCL | LEDGER_O_NOFOLLOW,
        0o600,
      );
      try {
        const stat = await handle.stat();
        await handle.writeFile(`${String(process.pid)}:${randomUUID()}\n`, "utf8");
        return { handle, lockPath, dev: stat.dev, ino: stat.ino };
      } catch (err) {
        await handle.close().catch(() => undefined);
        await fsUnlink(lockPath).catch(() => undefined);
        throw err;
      }
    } catch (err) {
      if (thrownErrorCode(err) !== "EEXIST") throw err;
    }
    let existing: FsStats;
    try {
      existing = await fsLstat(lockPath);
    } catch (err) {
      if (thrownErrorCode(err) === "ENOENT") continue;
      throw err;
    }
    if (!existing.isFile()) {
      throw new ConsentStoreError(
        "invalid-ledger",
        `同意台帳ロック "${lockPath}" は通常ファイルでなければなりません`,
      );
    }
    if (Date.now() - existing.mtimeMs > LEDGER_LOCK_STALE_MS) {
      // stale 判定後に解放・再作成された新しい保持者のロックを誤って消さないよう、
      // unlink 直前に判定時と同じ lstat で dev/ino/mtime の同一性を再確認する
      // (解放側 releaseConsentLedgerLock と同型)。不一致または消失時は奪い直しを
      // 諦め、通常の待機とタイムアウト判定に落とす。
      let current: FsStats | undefined;
      try {
        current = await fsLstat(lockPath);
      } catch (err) {
        if (thrownErrorCode(err) !== "ENOENT") throw err;
      }
      if (
        current !== undefined &&
        current.isFile() &&
        current.dev === existing.dev &&
        current.ino === existing.ino &&
        current.mtimeMs === existing.mtimeMs
      ) {
        try {
          await fsUnlink(lockPath);
        } catch (err) {
          if (thrownErrorCode(err) !== "ENOENT") throw err;
        }
        continue;
      }
    }
    if (Date.now() >= deadlineMs) {
      throw new ConsentStoreError(
        "invalid-ledger",
        "同意台帳のロックを取得できませんでした (タイムアウト)。台帳は変更していません",
      );
    }
    await new Promise<undefined>((resolve) => {
      setTimeout(resolve, LEDGER_LOCK_RETRY_MS);
    });
  }
}

async function releaseConsentLedgerLock(lock: ConsentLedgerLock): Promise<void> {
  try {
    const stat = await fsStat(lock.lockPath);
    if (stat.dev === lock.dev && stat.ino === lock.ino) {
      await fsUnlink(lock.lockPath);
    }
  } catch (err) {
    if (thrownErrorCode(err) !== "ENOENT") throw err;
  } finally {
    await lock.handle.close();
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
 * crossProcess はファイル I/O のロック (`withWriteLock`) による
 * プロセス間排他を指す (R09-03)。ロックを持たない注入 I/O を別
 * オブジェクトで共有する場合は、従来どおり直列化されない。
 */
export const CONSENT_LEDGER_ALIAS_POLICY = Object.freeze({
  sameResolvedPath: "supported",
  sameLedgerObjectIdentity: "supported",
  spreadInheritedPathKey: "supported",
  hardlinkAlias: "unsupported",
  caseVariantAlias: "unsupported",
  spreadlessDelegationWrapper: "unsupported",
  relativePathAcrossCwdChange: "unsupported",
  crossProcess: "supported",
} as const);

/** CONSENT_LEDGER_ALIAS_POLICY の型。 */
export type ConsentLedgerAliasPolicy = typeof CONSENT_LEDGER_ALIAS_POLICY;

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
/* プロセスを跨ぐ排他はファイル I/O のロックが担う (R09-03): ストアは  */
/* 変更系タスクを `withWriteLock` 内で実行するため、別プロセスの競合   */
/* でも古いスナップショットによる上書きは起きない。注入 I/O でロック    */
/* を実装しない場合はプロセス内キューだけが効く。                       */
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
const CONSENT_LEDGER_PATH_KEY: unique symbol = Symbol("securi.consentLedgerPath");

const ledgerPathMutationTails = new Map<string, Promise<void>>();
const ledgerObjectMutationTails = new WeakMap<object, Promise<void>>();

/**
 * 台帳パスをキューキーへ正規化する (絶対パス化し、可能なら実パスへ寄せる)。
 * realpath は大文字小文字を寄せないためケース違い別名は別キーになる
 * (AL71。CONSENT_LEDGER_ALIAS_POLICY)。キーは IO 生成時に固定される。
 */
function consentLedgerQueuePath(ledgerPath: string): string {
  const resolved = pathResolve(ledgerPath);
  try {
    return fsRealpathSync(resolved);
  } catch {
    // 台帳ファイルは未作成の場合がある。親ディレクトリで寄せ直す。
  }
  try {
    return `${fsRealpathSync(pathDirname(resolved))}/${pathBasename(resolved)}`;
  } catch {
    return resolved;
  }
}

/** 同じ台帳を共有するストア間で変更処理を直列化する。 */
function enqueueLedgerMutation<T>(
  ledger: ConsentLedgerIO,
  task: () => Promise<T>,
): Promise<T> {
  const rawPathKey: unknown = Reflect.get(ledger, CONSENT_LEDGER_PATH_KEY);
  const pathKey =
    typeof rawPathKey === "string" && rawPathKey !== "" ? rawPathKey : null;
  const previous =
    pathKey !== null
      ? (ledgerPathMutationTails.get(pathKey) ?? Promise.resolve())
      : (ledgerObjectMutationTails.get(ledger) ?? Promise.resolve());
  const result = previous.then(task);
  const tail: Promise<void> = result.then(
    () => undefined,
    () => undefined,
  );
  if (pathKey !== null) {
    ledgerPathMutationTails.set(pathKey, tail);
    const removeTail = (): void => {
      if (ledgerPathMutationTails.get(pathKey) === tail) {
        ledgerPathMutationTails.delete(pathKey);
      }
    };
    tail.then(removeTail, removeTail);
  } else {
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
export function createFileConsentLedgerIO(ledgerPath: string): ConsentLedgerIO {
  const dirPath = pathDirname(ledgerPath);
  const io: ConsentLedgerIO = {
    async read(): Promise<string | null> {
      let file: FileHandle;
      try {
        file = await fsOpen(
          ledgerPath,
          LEDGER_O_RDONLY | LEDGER_O_NOFOLLOW | LEDGER_O_NONBLOCK,
        );
      } catch (err) {
        if (thrownErrorCode(err) === "ENOENT") {
          // 台帳ファイル欠落時も、ディレクトリが存在する場合は権限を
          // 検証する (AL74)。ディレクトリ自体が無い場合は従来どおり
          // 空台帳とする (起動可・書込み時は ENOENT で失敗)。
          try {
            await assertConsentDirHardened(dirPath);
          } catch (dirErr) {
            if (thrownErrorCode(dirErr) === "ENOENT") {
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
          throw new ConsentStoreError(
            "invalid-ledger",
            "同意台帳はサイズ上限内の通常ファイルでなければなりません",
          );
        }
        if ((stat.mode & GROUP_OTHER_MASK) !== 0) {
          throw new ConsentStoreError(
            "invalid-permissions",
            `同意台帳ファイル "${ledgerPath}" の権限が緩すぎます (0600 が必要)`,
          );
        }
        await assertConsentDirHardened(dirPath);
        if (stat.size === 0) return "";
        const content = Buffer.alloc(stat.size);
        let offset = 0;
        while (offset < content.length) {
          const { bytesRead } = await file.read(
            content,
            offset,
            content.length - offset,
            offset,
          );
          if (!bytesRead) {
            throw new ConsentStoreError(
              "invalid-ledger",
              "同意台帳が読み取り中に変化しました",
            );
          }
          offset += bytesRead;
        }
        return content.toString("utf8");
      } finally {
        await file.close();
      }
    },
    async write(text: string): Promise<void> {
      // 上限超えは一時ファイルを作る前に拒否する (rename 前拒否:
      // 既存台帳はそのまま残り、tmp 残骸も残らない)。読込み側の
      // FILE_LEDGER_MAX_BYTES と同じ UTF-8 バイト数で数える (AL52)。
      if (Buffer.byteLength(text, "utf8") > FILE_LEDGER_MAX_BYTES) {
        throw new ConsentStoreError(
          "invalid-ledger",
          "同意台帳がサイズ上限を超えるため書き込みを拒否しました",
        );
      }
      await assertConsentDirHardened(dirPath);
      const tempPath = `${ledgerPath}.tmp-${randomUUID()}`;
      let handle: FileHandle | undefined;
      try {
        handle = await fsOpen(tempPath, "wx", 0o600);
        await handle.writeFile(text, "utf8");
        await handle.sync();
        await handle.close();
        handle = undefined;
        await fsRename(tempPath, ledgerPath);
        await syncDirectory(dirPath);
      } catch (err) {
        if (handle !== undefined) await handle.close().catch(() => undefined);
        await fsUnlink(tempPath).catch(() => undefined);
        throw err;
      }
    },
    async withWriteLock<T>(task: () => Promise<T>): Promise<T> {
      // ロックファイルは台帳と同じディレクトリに置く (0700 前提を共有)。
      // 解放失敗は書き込み済みの結果を覆さない (残骸は stale 奪い直しで回収する)。
      const lock = await acquireConsentLedgerLock(`${ledgerPath}.lock`, dirPath);
      try {
        return await task();
      } finally {
        await releaseConsentLedgerLock(lock).catch(() => undefined);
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
export function createFileConsentAppendSinkIO(path: string): ConsentAppendSinkIO {
  const dirPath = pathDirname(path);
  return {
    async appendLine(line: string): Promise<void> {
      await assertConsentDirHardened(dirPath, "同意ログ");
      // 既存ファイルなら O_CREAT なしで開き、新規作成時のみ
      // ディレクトリ fsync を行う (AL74: 台帳側と揃える)。
      let handle: FileHandle;
      let created = false;
      try {
        handle = await fsOpen(
          path,
          LEDGER_O_WRONLY |
            LEDGER_O_APPEND |
            LEDGER_O_NOFOLLOW |
            LEDGER_O_NONBLOCK,
        );
      } catch (err) {
        if (thrownErrorCode(err) !== "ENOENT") throw err;
        handle = await fsOpen(
          path,
          LEDGER_O_WRONLY |
            LEDGER_O_APPEND |
            LEDGER_O_CREAT |
            LEDGER_O_NOFOLLOW |
            LEDGER_O_NONBLOCK,
          0o600,
        );
        created = true;
      }
      try {
        const stat = await handle.stat();
        if (!stat.isFile()) {
          throw new ConsentStoreError(
            "invalid-ledger",
            `同意ログ "${path}" は通常ファイルでなければなりません`,
          );
        }
        if ((stat.mode & GROUP_OTHER_MASK) !== 0) {
          throw new ConsentStoreError(
            "invalid-permissions",
            `同意ログファイル "${path}" の権限が緩すぎます (0600 が必要)`,
          );
        }
        await handle.appendFile(line, "utf8");
        await handle.sync();
      } finally {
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

/** pruneExpired の任意設定。 */
export interface PruneExpiredOptions {
  /**
   * 期限切れ・失効から何日経過したレコードまで掃除するか (0 以上の整数)。
   * 既定は CONSENT_PRUNE_DEFAULT_RETENTION_DAYS (30 日)。
   */
  readonly retentionDays?: number;
}

/** migrateLedger の結果。移行した場合は新世代 (第 1 世代) と ledgerId を返す。 */
export interface ConsentLedgerMigrationResult {
  readonly migrated: boolean;
  readonly generation: number;
  readonly ledgerId: string | null;
}

/** pruneExpired の結果。prunedIds は台帳順。 */
export interface PruneExpiredResult {
  readonly prunedIds: readonly string[];
  readonly prunedCount: number;
  readonly keptCount: number;
}

/** 掃除の基準時刻を epoch ms へ変換する。不正なら null。 */
function parsePruneTimeMs(value: unknown): number | null {
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return null;
    const ms = Math.trunc(value);
    return Number.isFinite(new Date(ms).getTime()) ? ms : null;
  }
  if (value instanceof Date) {
    const ms = value.getTime();
    return Number.isFinite(ms) ? ms : null;
  }
  return parseDenialTimestampMs(value);
}

function parsePruneRetentionDays(
  options: PruneExpiredOptions | undefined,
): number {
  if (options === undefined) return CONSENT_PRUNE_DEFAULT_RETENTION_DAYS;
  const obj = requirePlainObject(options, "pruneExpiredOptions");
  for (const key of Object.keys(obj)) {
    if (key !== "retentionDays") {
      throw new ConsentValidationError(
        "unknown-field",
        `pruneExpiredOptions に未知のフィールド "${key}" があります`,
      );
    }
  }
  const raw: unknown = obj["retentionDays"];
  if (raw === undefined) return CONSENT_PRUNE_DEFAULT_RETENTION_DAYS;
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 0) {
    throw new ConsentValidationError(
      "invalid-input",
      "pruneExpiredOptions.retentionDays は 0 以上の整数でなければなりません",
    );
  }
  return raw;
}

/**
 * レコードが掃除対象か。active は期限切れからの経過で、revoked は
 * 失効からの経過で判定する (期限切れが先に来ていても最近失効した
 * ものは残す)。日付が解釈できない場合は対象にしない (fail-closed)。
 */
function isPrunableConsentRecord(
  record: ConsentRecord,
  cutoffMs: number,
): boolean {
  if (record.status === "revoked") {
    const revokedMs =
      record.revokedAt === undefined
        ? Number.NaN
        : Date.parse(record.revokedAt);
    return Number.isFinite(revokedMs) && revokedMs <= cutoffMs;
  }
  const expiresMs = Date.parse(record.expiresAt);
  return Number.isFinite(expiresMs) && expiresMs <= cutoffMs;
}

/* ------------------------------------------------------------------ */
/* ストア                                                              */
/* ------------------------------------------------------------------ */

export interface ConsentStore {
  /** 未検証の入力を検証して台帳へ追加する。重複 id は拒否する。 */
  add(record: unknown): Promise<ConsentRecord>;
  /** CreateConsentRecordInput から作成して追加する便利メソッド。 */
  addInput(input: CreateConsentRecordInput): Promise<ConsentRecord>;
  /** id のレコードを失効させる。見つからない場合は not-found。 */
  revoke(id: string, input: RevokeConsentInput): Promise<ConsentRecord>;
  /**
   * 期限切れ・失効から retentionDays (既定 30 日) 以上経過した
   * レコードだけを除去する。自動実行はされない (運用者が明示的に
   * 呼んだときだけ台帳を書き換える)。有効・未発効・経過の浅い
   * レコードは消さない。不正な now / 設定は ConsentValidationError
   * で拒否し、台帳は変更しない。
   */
  pruneExpired(
    now: ConsentTimeInput,
    options?: PruneExpiredOptions,
  ): Promise<PruneExpiredResult>;
  /**
   * v1 台帳を検証して第 1 世代の v2 として書き直す移行操作。
   * 既に v2 の場合と空台帳の場合は書き込まず migrated: false を返す。
   * 読込み専用の操作では v1 を受理しないため、移行完了までは台帳を
   * 読めない。書込み系操作 (add / revoke / pruneExpired) も内部で
   * 同様に移行するが、次世代として書く。
   */
  migrateLedger(): Promise<ConsentLedgerMigrationResult>;
  getById(id: string): Promise<ConsentRecord | null>;
  /** 台帳順の全レコード (失効・期限切れを含む)。 */
  listAll(): Promise<readonly ConsentRecord[]>;
  /**
   * ホスト範囲に一致するレコード (期限・失効は見ない。台帳順)。
   * 不正なホストは空配列を返す (fail-closed)。
   */
  listInScopeByHost(host: string): Promise<readonly ConsentRecord[]>;
  /**
   * ホスト範囲に一致し、now 時点で有効なレコードのみを返す。
   * 期限切れ・失効・未発効・除外は `checkConsent` の判定で除外する。
   * 並びは consentedAt の新しい順 (同値なら id の昇順)。
   * 不正なホスト・不正な now は空配列を返す (fail-closed)。
   */
  loadByHost(
    host: string,
    now: ConsentTimeInput,
  ): Promise<readonly ConsentRecord[]>;
  /** 検証済みの診断実行履歴行を 1 行追記する。 */
  appendAuditEntry(entry: unknown): Promise<DiagnosisAuditEntry>;
  /** 実行開始行を追記する (appendAuditEntry の入力検証付き版)。 */
  appendAuditStart(
    input: CreateDiagnosisAuditEntryInput,
  ): Promise<DiagnosisAuditEntry>;
  /** 実行終了行を追記する (appendAuditEntry の入力検証付き版)。 */
  appendAuditEnd(
    input: CreateDiagnosisAuditEntryInput,
  ): Promise<DiagnosisAuditEntry>;
  /** 検証済みの拒否ログ行を 1 行追記する。 */
  appendDenial(log: unknown): Promise<ConsentDenialLog>;
}

/** 読込みで確定した台帳状態。migratedBase は v1 から移行基底を作った場合のみ true。 */
interface LedgerReadState {
  readonly ledgerId: string | null;
  readonly generation: number;
  readonly prevHead: string;
  readonly head: string | null;
  readonly records: readonly ConsentRecord[];
  readonly migratedBase: boolean;
}

/**
 * 注入 I/O から ConsentStore を作る。ストアは状態を持たず、操作ごとに
 * 台帳を読み直して検証する。変更系 (add / revoke / pruneExpired) は、
 * 同一台帳を共有する別ストアともモジュールレベルのキューで直列化し (AL22: ファイル
 * I/O は台帳パス、注入 I/O は ledger オブジェクトの同一性がキー)、
 * 全体を検証した JSON 文字列を 1 回だけ write へ渡す。台帳 I/O が
 * `withWriteLock` を実装する場合は変更タスク全体 (読込みから台帳と
 * ヘッドの書込みまで) をプロセス間ロック内で実行し、別プロセスの
 * 古いスナップショットによる上書きを防ぐ (R09-03)。
 * スプレッドなしで委譲するラッパーは直列化されないため、ファイル
 * I/O のラッパーはスプレッドで包むこと (AL71)。
 */
export function createConsentStore(deps: ConsentStoreDeps): ConsentStore {
  function enqueue<T>(task: () => Promise<T>): Promise<T> {
    return enqueueLedgerMutation(deps.ledger, async () => {
      const ledger = deps.ledger;
      if (ledger.withWriteLock === undefined) return task();
      return ledger.withWriteLock(task);
    });
  }

  const integrityKey: ConsentIntegrityKeyInput | undefined =
    deps.integrityKey;

  const headLedger: ConsentLedgerIO | undefined = deps.headLedger;

  async function readState(forWrite: boolean): Promise<LedgerReadState> {
    const text = await deps.ledger.read();
    const headText =
      headLedger === undefined ? null : await headLedger.read();
    const emptyState: LedgerReadState = {
      ledgerId: null,
      generation: 0,
      prevHead: LEDGER_HEAD_GENESIS_PREV,
      head: null,
      records: Object.freeze([]),
      migratedBase: false,
    };
    const headPresent = headText !== null && headText.trim() !== "";
    if (text === null || text.trim() === "") {
      if (headPresent) {
        invalidLedger(
          "空台帳ですがヘッドファイルが存在します (不一致のため拒否します)",
        );
      }
      return emptyState;
    }
    const parsed = parseLedgerObject(text);
    if (parsed["schemaVersion"] === LEDGER_V1_SCHEMA_VERSION) {
      const records = parseV1LedgerRecords(parsed, integrityKey);
      if (records.length === 0) {
        if (headPresent) {
          invalidLedger(
            "空台帳ですがヘッドファイルが存在します (不一致のため拒否します)",
          );
        }
        return emptyState;
      }
      if (!forWrite) {
        invalidLedger(
          "保存済み同意台帳が旧形式 (v1) のため拒否します。書込みまたは migrateLedger() で v2 へ移行してください",
        );
      }
      if (headPresent) {
        invalidLedger(
          "旧形式 (v1) 台帳にヘッドファイルが存在します (不一致のため拒否します)",
        );
      }
      // 検証を通った v1 を第 1 世代相当の基底状態にする。実際の
      // 書込みは次世代として、migrateLedger() はそのまま書き直す。
      const ledgerId = randomUUID();
      const head = computeConsentLedgerHead(
        ledgerId,
        1,
        LEDGER_HEAD_GENESIS_PREV,
        records,
        integrityKey,
      );
      return {
        ledgerId,
        generation: 1,
        prevHead: LEDGER_HEAD_GENESIS_PREV,
        head,
        records: Object.freeze(records),
        migratedBase: true,
      };
    }
    if (parsed["schemaVersion"] !== LEDGER_V2_SCHEMA_VERSION) {
      invalidLedger(
        `保存済み同意台帳の schemaVersion は ${String(LEDGER_V2_SCHEMA_VERSION)} でなければなりません`,
      );
    }
    const envelope = parseV2LedgerEnvelope(parsed, integrityKey);
    if (headLedger !== undefined) {
      if (!headPresent) {
        invalidLedger("ヘッドファイルが欠落しています");
      }
      const headFile = parseConsentLedgerHeadText(headText, integrityKey);
      if (
        headFile.ledgerId !== envelope.ledgerId ||
        headFile.generation !== envelope.generation ||
        headFile.head !== envelope.head
      ) {
        invalidLedger(
          `ヘッドファイルと台帳が一致しません (ヘッド generation=${String(headFile.generation)} / 台帳 generation=${String(envelope.generation)})`,
        );
      }
    }
    return {
      ledgerId: envelope.ledgerId,
      generation: envelope.generation,
      prevHead: envelope.prevHead,
      head: envelope.head,
      records: envelope.records,
      migratedBase: false,
    };
  }

  async function readAll(): Promise<readonly ConsentRecord[]> {
    return (await readState(false)).records;
  }

  /**
   * 検証済みの次状態を書く。手順は台帳を原子的に書き、次にヘッドを
   * 原子的に書く。台帳だけ書けてヘッドが失敗した場合は次回読込みが
   * 不一致で拒否する (その状態では書込みも拒否され、運用者の復旧が
   * 必要になる)。
   */
  async function writeEnvelope(
    input: {
      readonly ledgerId: string;
      readonly generation: number;
      readonly prevHead: string;
    },
    records: readonly ConsentRecord[],
  ): Promise<LedgerReadState> {
    const canonical = canonicalizeLedgerRecords(records, integrityKey);
    const built = buildLedgerEnvelopeText(input, canonical, integrityKey);
    await deps.ledger.write(built.text);
    if (headLedger !== undefined) {
      await headLedger.write(
        serializeConsentLedgerHeadFile(
          {
            ledgerId: input.ledgerId,
            generation: input.generation,
            head: built.envelope.head,
          },
          integrityKey,
        ),
      );
    }
    return {
      ledgerId: input.ledgerId,
      generation: input.generation,
      prevHead: input.prevHead,
      head: built.envelope.head,
      records: built.envelope.records,
      migratedBase: false,
    };
  }

  async function writeNextGeneration(
    base: LedgerReadState,
    records: readonly ConsentRecord[],
  ): Promise<LedgerReadState> {
    return writeEnvelope(
      {
        ledgerId: base.ledgerId ?? randomUUID(),
        generation: base.generation + 1,
        prevHead: base.head ?? LEDGER_HEAD_GENESIS_PREV,
      },
      records,
    );
  }

  async function migrateLedger(): Promise<ConsentLedgerMigrationResult> {
    return enqueue(async () => {
      const base = await readState(true);
      if (!base.migratedBase || base.ledgerId === null) {
        return Object.freeze({
          migrated: false,
          generation: base.generation,
          ledgerId: base.ledgerId,
        });
      }
      const ledgerId = base.ledgerId;
      await writeEnvelope(
        { ledgerId, generation: 1, prevHead: LEDGER_HEAD_GENESIS_PREV },
        base.records,
      );
      return Object.freeze({ migrated: true, generation: 1, ledgerId });
    });
  }

  async function addRecord(record: unknown): Promise<ConsentRecord> {
    // 検証に失敗した入力は読み書きの前に拒否し、既存データを壊さない。
    // integrity 付きは検証し、無ければこの信頼できる経路で付与する。
    const canonical = ensureConsentRecordIntegrity(record, integrityKey);
    return enqueue(async () => {
      const base = await readState(true);
      if (base.records.some((existing) => existing.id === canonical.id)) {
        throw new ConsentStoreError(
          "duplicate-id",
          `同意レコード "${canonical.id}" は既に存在します`,
        );
      }
      await writeNextGeneration(base, [...base.records, canonical]);
      return canonical;
    });
  }

  async function revokeRecord(
    id: string,
    input: RevokeConsentInput,
  ): Promise<ConsentRecord> {
    return enqueue(async () => {
      const base = await readState(true);
      const current = base.records;
      const index = current.findIndex((existing) => existing.id === id);
      const existing: ConsentRecord | undefined = current[index];
      if (index === -1 || existing === undefined) {
        throw new ConsentStoreError(
          "not-found",
          `同意レコード "${id}" が見つかりません`,
        );
      }
      // 失効検証 (再失効・不正な日時) は web-consent に委ね、失敗時は書かない。
      const revoked = revokeConsent(existing, input, integrityKey);
      const next = current.slice();
      next[index] = revoked;
      await writeNextGeneration(base, next);
      return revoked;
    });
  }

  async function pruneExpiredRecords(
    now: ConsentTimeInput,
    options?: PruneExpiredOptions,
  ): Promise<PruneExpiredResult> {
    // 不正な基準時刻・設定は読み書きの前に拒否し、既存データを壊さない。
    const nowMs = parsePruneTimeMs(now);
    if (nowMs === null) {
      throw new ConsentValidationError(
        "invalid-timestamp",
        "pruneExpired の now は有効な時刻でなければなりません",
      );
    }
    const retentionDays = parsePruneRetentionDays(options);
    const cutoffMs = nowMs - retentionDays * PRUNE_DAY_MS;
    if (!Number.isFinite(cutoffMs)) {
      throw new ConsentValidationError(
        "invalid-input",
        "pruneExpiredOptions.retentionDays が大きすぎます",
      );
    }
    return enqueue(async () => {
      const base = await readState(true);
      const kept: ConsentRecord[] = [];
      const prunedIds: string[] = [];
      for (const record of base.records) {
        if (isPrunableConsentRecord(record, cutoffMs)) {
          prunedIds.push(record.id);
        } else {
          kept.push(record);
        }
      }
      // 対象が無ければ書き込み自体を行わない (台帳を書き換えない)。
      // v1 台帳で対象が無い場合も書き直さない (移行は migrateLedger())。
      if (prunedIds.length > 0) {
        await writeNextGeneration(base, kept);
      }
      return Object.freeze({
        prunedIds: Object.freeze(prunedIds),
        prunedCount: prunedIds.length,
        keptCount: kept.length,
      });
    });
  }

  async function loadByHostValid(
    host: string,
    now: ConsentTimeInput,
  ): Promise<readonly ConsentRecord[]> {
    const all = await readAll();
    const valid = all.filter((record) => checkConsent(record, host, now, integrityKey).ok);
    valid.sort((a, b) => {
      const byTime = Date.parse(b.consentedAt) - Date.parse(a.consentedAt);
      if (byTime !== 0) return byTime;
      if (a.id < b.id) return -1;
      if (a.id > b.id) return 1;
      return 0;
    });
    return Object.freeze(valid);
  }

  async function appendAuditEntryLine(
    entry: unknown,
  ): Promise<DiagnosisAuditEntry> {
    const canonical = parseDiagnosisAuditEntry(entry);
    if (deps.auditHistory === undefined) {
      throw new ConsentStoreError(
        "sink-not-configured",
        "診断実行履歴の追記シンクが設定されていません",
      );
    }
    const line = `${serializeDiagnosisAuditEntry(canonical)}\n`;
    await deps.auditHistory.appendLine(line);
    return canonical;
  }

  async function appendDenialLine(log: unknown): Promise<ConsentDenialLog> {
    const canonical = parseConsentDenialLog(log);
    if (deps.denialLog === undefined) {
      throw new ConsentStoreError(
        "sink-not-configured",
        "拒否ログの追記シンクが設定されていません",
      );
    }
    await deps.denialLog.appendLine(`${serializeConsentDenialLog(canonical)}\n`);
    return canonical;
  }

  const store: ConsentStore = {
    add: (record: unknown) => addRecord(record),
    addInput: async (input: CreateConsentRecordInput) =>
      addRecord(createConsentRecord(input, integrityKey)),
    revoke: (id: string, input: RevokeConsentInput) => revokeRecord(id, input),
    pruneExpired: (now: ConsentTimeInput, options?: PruneExpiredOptions) =>
      pruneExpiredRecords(now, options),
    migrateLedger: () => migrateLedger(),
    getById: async (id: string) => {
      const all = await readAll();
      return all.find((record) => record.id === id) ?? null;
    },
    listAll: () => readAll(),
    listInScopeByHost: async (host: string) => {
      const all = await readAll();
      return Object.freeze(
        all.filter((record) => isHostInConsentScope(record, host, integrityKey)),
      );
    },
    loadByHost: (host: string, now: ConsentTimeInput) =>
      loadByHostValid(host, now),
    appendAuditEntry: (entry: unknown) => appendAuditEntryLine(entry),
    appendAuditStart: async (input: CreateDiagnosisAuditEntryInput) =>
      appendAuditEntryLine(createDiagnosisAuditEntry(input)),
    appendAuditEnd: async (input: CreateDiagnosisAuditEntryInput) =>
      appendAuditEntryLine(createDiagnosisAuditEntry(input)),
    appendDenial: (log: unknown) => appendDenialLine(log),
  };
  return Object.freeze(store);
}

function hasConsentStoreLoadByHost(
  value: unknown,
): value is { loadByHost(host: string, now: ConsentTimeInput): Promise<readonly ConsentRecord[]> } {
  if (value === null) return false;
  if (typeof value !== "object" && typeof value !== "function") return false;
  if (!("loadByHost" in value)) return false;
  return typeof value.loadByHost === "function";
}

/**
 * 台帳ストアから、ホストと診断種別に有効な最初の同意レコードを返す。
 * 該当が無ければ null (呼び出し側は fail-closed で拒否する)。
 * 台帳自体が壊れている場合はストアの例外 (invalid-ledger 等) が伝播する。
 * 種別判定は checkConsentForDiagnosis に委ね、完全性鍵は web-consent の
 * 既定解決 (環境変数 SECURI_CONSENT_INTEGRITY_KEY) に従う。実ストアの
 * loadByHost は完全性と有効期間を検証済みのレコードだけを返すため、
 * ここでの再検証は種別の確認が中心になる。
 */
export async function findConsentRecordForDiagnosis(
  store: { loadByHost(host: string, now: ConsentTimeInput): Promise<readonly ConsentRecord[]> },
  host: string,
  diagnosisKind: DiagnosisKind,
  now: ConsentTimeInput,
): Promise<ConsentRecord | null> {
  if (!hasConsentStoreLoadByHost(store)) {
    throw new TypeError('consent store must provide loadByHost(host, now)');
  }
  const records = await store.loadByHost(host, now);
  for (const record of records) {
    if (checkConsentForDiagnosis(record, host, diagnosisKind, now).ok) return record;
  }
  return null;
}
