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
 * - 保存済み台帳が壊れている場合は `invalid-ledger` を投げ、
 *   上書きで握りつぶさない。診断経路の呼び出し側はこの例外を
 *   「同意なし」として拒否すること (設計書 §2.2)。
 *
 * 台帳の保存形式は `{ schemaVersion: 1, records: ConsentRecord[] }` の
 * 単一 JSON とする。診断実行履歴と拒否ログは追記専用シンクへの
 * 注入とし、1 行 = 1 JSON (JSONL) として追記する。
 */

import {
  checkConsent,
  createConsentRecord,
  createDiagnosisAuditEntry,
  isHostInConsentScope,
  normalizeHostName,
  parseConsentRecord,
  parseDiagnosisAuditEntry,
  revokeConsent,
  serializeDiagnosisAuditEntry,
  ConsentValidationError,
  type ConsentCheckReason,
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

/** 台帳全体の読み書き。write は全体を差し替えること (追記ではない)。 */
export interface ConsentLedgerIO {
  read(): Promise<string | null>;
  write(text: string): Promise<void>;
}

/** 1 行ずつの追記シンク (履歴 / 拒否ログ共通の形)。 */
export interface ConsentAppendSinkIO {
  appendLine(line: string): Promise<void>;
}

export interface ConsentStoreDeps {
  readonly ledger: ConsentLedgerIO;
  /** 未指定の場合、履歴の追記メソッドは例外になる。 */
  readonly auditHistory?: ConsentAppendSinkIO;
  /** 未指定の場合、拒否ログの追記メソッドは例外になる。 */
  readonly denialLog?: ConsentAppendSinkIO;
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
      `${field} は ${maxLength} 文字以内でなければなりません`,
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

/** unknown 入力を検証し、正規化済みの ConsentDenialLog を返す。 */
export function parseConsentDenialLog(value: unknown): ConsentDenialLog {
  const obj = requirePlainObject(value, "denialLog");
  for (const key of Object.keys(obj)) {
    if (!(DENIAL_LOG_KEYS as readonly string[]).includes(key)) {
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

const LEDGER_SCHEMA_VERSION = 1;
const LEDGER_KEYS = ["schemaVersion", "records"] as const;

/**
 * 保存済み台帳テキストを検証してレコード列を返す。
 * null および空白のみのテキストは空台帳として扱う。それ以外で
 * 壊れている場合 (不正な JSON / 未知フィールド / schemaVersion 不一致 /
 * レコード検証失敗 / id 重複) は `invalid-ledger` を投げる。
 */
export function parseConsentLedgerText(
  text: string | null,
): readonly ConsentRecord[] {
  if (text === null || text.trim() === "") {
    return Object.freeze([] as ConsentRecord[]);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new ConsentStoreError("invalid-ledger", "保存済み同意台帳が不正な JSON です");
  }
  if (!isPlainObject(parsed)) {
    throw new ConsentStoreError(
      "invalid-ledger",
      "保存済み同意台帳はオブジェクトでなければなりません",
    );
  }
  for (const key of Object.keys(parsed)) {
    if (!(LEDGER_KEYS as readonly string[]).includes(key)) {
      throw new ConsentStoreError(
        "invalid-ledger",
        `保存済み同意台帳に未知のフィールド "${key}" があります`,
      );
    }
  }
  if (parsed["schemaVersion"] !== LEDGER_SCHEMA_VERSION) {
    throw new ConsentStoreError(
      "invalid-ledger",
      `保存済み同意台帳の schemaVersion は ${LEDGER_SCHEMA_VERSION} でなければなりません`,
    );
  }
  const rawRecords: unknown = parsed["records"];
  if (!Array.isArray(rawRecords)) {
    throw new ConsentStoreError(
      "invalid-ledger",
      "保存済み同意台帳の records は配列でなければなりません",
    );
  }
  const records: ConsentRecord[] = [];
  const seen = new Set<string>();
  for (let index = 0; index < rawRecords.length; index += 1) {
    let record: ConsentRecord;
    try {
      record = parseConsentRecord(rawRecords[index]);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new ConsentStoreError(
        "invalid-ledger",
        `保存済み同意台帳の ${index} 件目が不正です: ${detail}`,
      );
    }
    if (seen.has(record.id)) {
      throw new ConsentStoreError(
        "invalid-ledger",
        `保存済み同意台帳に重複した id "${record.id}" があります`,
      );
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
export function serializeConsentLedger(
  records: readonly ConsentRecord[],
): string {
  const canonical: ConsentRecord[] = [];
  const seen = new Set<string>();
  for (const record of records) {
    const validated = parseConsentRecord(record);
    if (seen.has(validated.id)) {
      throw new ConsentStoreError(
        "duplicate-id",
        `同意レコード "${validated.id}" が重複しています`,
      );
    }
    seen.add(validated.id);
    canonical.push(validated);
  }
  const text = JSON.stringify({
    schemaVersion: LEDGER_SCHEMA_VERSION,
    records: canonical,
  });
  parseConsentLedgerText(text);
  return text;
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

/**
 * 注入 I/O から ConsentStore を作る。ストアは状態を持たず、操作ごとに
 * 台帳を読み直して検証する。変更系 (add / revoke) は同一ストア内で
 * 直列化し、全体を検証した JSON 文字列を 1 回だけ write へ渡す。
 * プロセスを跨ぐ排他は呼び出し側 (ファイルロック等) の責務とする。
 */
export function createConsentStore(deps: ConsentStoreDeps): ConsentStore {
  let mutationTail: Promise<void> = Promise.resolve();

  function enqueue<T>(task: () => Promise<T>): Promise<T> {
    const result = mutationTail.then(task);
    mutationTail = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  async function readAll(): Promise<readonly ConsentRecord[]> {
    return parseConsentLedgerText(await deps.ledger.read());
  }

  async function addRecord(record: unknown): Promise<ConsentRecord> {
    // 検証に失敗した入力は読み書きの前に拒否し、既存データを壊さない。
    const canonical = parseConsentRecord(record);
    return enqueue(async () => {
      const current = await readAll();
      if (current.some((existing) => existing.id === canonical.id)) {
        throw new ConsentStoreError(
          "duplicate-id",
          `同意レコード "${canonical.id}" は既に存在します`,
        );
      }
      const text = serializeConsentLedger([...current, canonical]);
      await deps.ledger.write(text);
      return canonical;
    });
  }

  async function revokeRecord(
    id: string,
    input: RevokeConsentInput,
  ): Promise<ConsentRecord> {
    return enqueue(async () => {
      const current = await readAll();
      const index = current.findIndex((existing) => existing.id === id);
      const existing: ConsentRecord | undefined = current[index];
      if (index === -1 || existing === undefined) {
        throw new ConsentStoreError(
          "not-found",
          `同意レコード "${id}" が見つかりません`,
        );
      }
      // 失効検証 (再失効・不正な日時) は web-consent に委ね、失敗時は書かない。
      const revoked = revokeConsent(existing, input);
      const next = current.slice();
      next[index] = revoked;
      const text = serializeConsentLedger(next);
      await deps.ledger.write(text);
      return revoked;
    });
  }

  async function loadByHostValid(
    host: string,
    now: ConsentTimeInput,
  ): Promise<readonly ConsentRecord[]> {
    const all = await readAll();
    const valid = all.filter((record) => checkConsent(record, host, now).ok);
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
      addRecord(createConsentRecord(input)),
    revoke: (id: string, input: RevokeConsentInput) => revokeRecord(id, input),
    getById: async (id: string) => {
      const all = await readAll();
      return all.find((record) => record.id === id) ?? null;
    },
    listAll: () => readAll(),
    listInScopeByHost: async (host: string) => {
      const all = await readAll();
      return Object.freeze(
        all.filter((record) => isHostInConsentScope(record, host)),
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
