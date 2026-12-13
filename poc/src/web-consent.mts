/**
 * 診断権限・同意台帳 (web-consent)
 *
 * 本格診断モードで診断対象ホストへ検査を実施する前に、「誰の同意で、
 * どの範囲を、いつまで診断してよいか」を記録・検証する純粋モジュール。
 * ファイル I/O は行わず、時刻は呼び出し側から受け取る (現在時刻を
 * 直呼びしない)。完全性鍵の解決だけ環境変数を怠惰に読む。
 * 保存 (DB / ファイル等) は呼び出し側の責務である。
 *
 * セキュリティ方針は fail-closed とする:
 * - 有効期間は consentedAt <= now < expiresAt の半開区間。
 *   now がちょうど expiresAt の場合は期限切れとして拒否する。
 * - ホスト範囲は完全一致が既定。サブドメインを含めるのは
 *   HostScopeEntry.includeSubdomains === true を明示した場合のみ。
 * - 除外ホストは対象ホストより優先して拒否する。
 * - 壊れたレコード / 壊れた JSON / 不正な時刻はすべて検証エラー
 *   (ConsentValidationError) か、判定関数の拒否結果になる。
 * - 完全性 (AL11-F4): レコードには全フィールド (integrity 自身を除く)
 *   の正規表現に対する HMAC-SHA256 を integrity として付与する。
 *   作成・失効時に付与し、parse / checkConsent の経路で検証する。
 *   形式妥当な改竄 (期限延長・対象追加・integrity 削除) は検証で
 *   拒否される。鍵は環境変数 SECURI_CONSENT_INTEGRITY_KEY
 *   (hex / base64 / UTF-8 のいずれか、32 バイト以上) から読み、
 *   引数で明示的に渡すこともできる。鍵が無い・短い場合は
 *   fail-closed (新規作成不可・検証不可) とする。
 */

/* ------------------------------------------------------------------ */
/* 実行時読込: node:crypto / node:buffer (完全性検証用)                */
/*                                                                     */
/* @types/node が無いため、tls-reference.mts 等と同じく文字列指定子の  */
/* 動的読込で最小型に絞る (初期化時に top-level await)。              */
/* ------------------------------------------------------------------ */

function isRecordLike(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

type ConsentBufferBytes = Uint8Array & { toString(encoding: string): string };
type ConsentBufferFromFn = (
  data: string | Uint8Array,
  encoding?: string,
) => ConsentBufferBytes;

interface ConsentHmacLike {
  update(data: string): ConsentHmacLike;
  digest(encoding: string): string;
}
type ConsentCreateHmacFn = (
  algorithm: string,
  key: Uint8Array,
) => ConsentHmacLike;
type ConsentTimingSafeEqualFn = (a: Uint8Array, b: Uint8Array) => boolean;

const consentCryptoSpecifier: string = "node:crypto";
const consentCryptoModule: unknown = await import(consentCryptoSpecifier);
const consentCreateHmacValue: unknown = isRecordLike(consentCryptoModule)
  ? consentCryptoModule["createHmac"]
  : undefined;
if (typeof consentCreateHmacValue !== "function") {
  throw new TypeError("node:crypto の createHmac を取得できませんでした");
}
const consentCreateHmac: ConsentCreateHmacFn =
  consentCreateHmacValue as ConsentCreateHmacFn;
const consentTimingSafeEqualValue: unknown = isRecordLike(consentCryptoModule)
  ? consentCryptoModule["timingSafeEqual"]
  : undefined;
if (typeof consentTimingSafeEqualValue !== "function") {
  throw new TypeError("node:crypto の timingSafeEqual を取得できませんでした");
}
const consentTimingSafeEqual: ConsentTimingSafeEqualFn =
  consentTimingSafeEqualValue as ConsentTimingSafeEqualFn;

const consentBufferSpecifier: string = "node:buffer";
const consentBufferModule: unknown = await import(consentBufferSpecifier);
const consentBufferCtorValue: unknown = isRecordLike(consentBufferModule)
  ? consentBufferModule["Buffer"]
  : undefined;
if (typeof consentBufferCtorValue !== "function") {
  throw new TypeError("node:buffer の Buffer を取得できませんでした");
}
const consentBufferFromValue: unknown = (
  consentBufferCtorValue as unknown as Record<string, unknown>
)["from"];
if (typeof consentBufferFromValue !== "function") {
  throw new TypeError("node:buffer の Buffer.from を取得できませんでした");
}
const consentBufferFrom: ConsentBufferFromFn =
  consentBufferFromValue as ConsentBufferFromFn;

/* ------------------------------------------------------------------ */
/* 列挙 (実行時検証にも使うため const 配列で定義する)                  */
/* ------------------------------------------------------------------ */

/** 診断種別。許可する検査範囲を表す。 */
export const DIAGNOSIS_KINDS = [
  "passive-check",
  "header-check",
  "content-check",
  "link-check",
  "performance-check",
  // 語彙のみの追加 (監査 G2): 能動検査の種別名を記録・検証できるようにする。
  // Web 経路はこの種別を発行も要求もしない (能動スキャナは Lab 専用)。。
  "active-check",
] as const;
export type DiagnosisKind = (typeof DIAGNOSIS_KINDS)[number];

/** 同意者の種別。 */
export const CONSENT_ACTOR_KINDS = [
  "site-owner",
  "authorized-agent",
  "platform-operator",
] as const;
export type ConsentActorKind = (typeof CONSENT_ACTOR_KINDS)[number];

/** 所有権確認の方法。 */
export const OWNERSHIP_VERIFICATION_METHODS = [
  "dns-txt",
  "well-known-file",
  "html-meta-tag",
  "email-confirmation",
  "manual-review",
] as const;
export type OwnershipVerificationMethod =
  (typeof OWNERSHIP_VERIFICATION_METHODS)[number];

/** 同意台帳レコードの状態。 */
export const CONSENT_STATUSES = ["active", "revoked"] as const;
export type ConsentStatus = (typeof CONSENT_STATUSES)[number];

/** 現在の台帳スキーマ版。将来の移行用にレコードへ埋め込む。 */
export const CONSENT_RECORD_SCHEMA_VERSION = 1;

/* ------------------------------------------------------------------ */
/* 型                                                                  */
/* ------------------------------------------------------------------ */

/**
 * ホスト範囲の1エントリ。
 * host は正規化済みホスト名 (小文字、末尾ドットなし、ワイルドカードなし)。
 * includeSubdomains === true のときのみサブドメインも範囲に含める。
 */
export interface HostScopeEntry {
  readonly host: string;
  readonly includeSubdomains: boolean;
}

/** 診断権限・同意台帳レコード (保存形式)。 */
export interface ConsentRecord {
  readonly schemaVersion: 1;
  readonly id: string;
  readonly targetHosts: readonly HostScopeEntry[];
  readonly excludedHosts: readonly HostScopeEntry[];
  readonly consentedAt: string;
  readonly expiresAt: string;
  readonly consenterKind: ConsentActorKind;
  readonly consenterId: string;
  readonly ownershipVerificationMethod: OwnershipVerificationMethod;
  readonly allowedDiagnosisKinds: readonly DiagnosisKind[];
  readonly status: ConsentStatus;
  readonly revokedAt?: string;
  readonly revocationReason?: string;
  /**
   * 完全性 (AL11-F4): 上記全フィールド (integrity 自身を除く) の
   * 正規表現に対する HMAC-SHA256 の 16 進小文字 64 字。
   */
  readonly integrity: string;
}

/** integrity を除くレコード本体 (正規表現の入力)。 */
export type ConsentRecordBase = Omit<ConsentRecord, "integrity">;

/**
 * 完全性鍵の明示指定。文字列の場合は hex / base64 (base64url 可) /
 * UTF-8 パスフレーズとして解釈する (デコード後 32 バイト以上が必須)。
 * 未指定の場合は環境変数 SECURI_CONSENT_INTEGRITY_KEY から読む。
 */
export type ConsentIntegrityKeyInput = string | Uint8Array;

/** 完全性鍵の環境変数名。 */
export const CONSENT_INTEGRITY_KEY_ENV = "SECURI_CONSENT_INTEGRITY_KEY";

/** 同意レコード作成入力。status は常に "active" で作成される。 */
export interface CreateConsentRecordInput {
  readonly id: string;
  readonly targetHosts: readonly HostScopeEntry[];
  readonly excludedHosts?: readonly HostScopeEntry[];
  readonly consentedAt: string;
  readonly expiresAt: string;
  readonly consenterKind: ConsentActorKind;
  readonly consenterId: string;
  readonly ownershipVerificationMethod: OwnershipVerificationMethod;
  readonly allowedDiagnosisKinds: readonly DiagnosisKind[];
}

/** 失効入力。revokedAt は ISO 8601 文字列。 */
export interface RevokeConsentInput {
  readonly revokedAt: string;
  readonly revocationReason?: string;
}

/** 判定関数へ渡す呼び出し側時刻。ISO 文字列 / Date / epoch ms。 */
export type ConsentTimeInput = string | Date | number;

/** 同意判定の拒否理由。 */
export type ConsentCheckRejectReason =
  | "invalid-record"
  | "invalid-now"
  | "revoked"
  | "not-yet-valid"
  | "expired"
  | "host-excluded"
  | "host-not-in-scope";

/** 診断種別判定まで含めた拒否理由には diagnosis-kind-not-allowed が加わる。 */
export type ConsentCheckReason = ConsentCheckRejectReason | "diagnosis-kind-not-allowed";

/** 同意判定結果。成功時は正規化済み対象ホストを返す。 */
export type ConsentCheckResult =
  | { readonly ok: true; readonly reason: "valid"; readonly host: string }
  | { readonly ok: false; readonly reason: ConsentCheckRejectReason };

/** 診断種別込みの同意判定結果。 */
export type DiagnosisConsentCheckResult =
  | { readonly ok: true; readonly reason: "valid"; readonly host: string }
  | { readonly ok: false; readonly reason: ConsentCheckReason };

/** 診断実行時の監査ログ行 (1回分の診断実行の記録)。 */
export interface DiagnosisAuditEntry {
  readonly schemaVersion: 1;
  readonly id: string;
  readonly executedAt: string;
  readonly consentRecordId: string;
  readonly targetHost: string;
  readonly diagnosisKind: DiagnosisKind;
  readonly tools: readonly string[];
  readonly resultSummaryRef: string;
}

/** 監査ログ行の作成入力。 */
export interface CreateDiagnosisAuditEntryInput {
  readonly id: string;
  readonly executedAt: string;
  readonly consentRecordId: string;
  readonly targetHost: string;
  readonly diagnosisKind: DiagnosisKind;
  readonly tools: readonly string[];
  readonly resultSummaryRef: string;
}

/* ------------------------------------------------------------------ */
/* エラー                                                              */
/* ------------------------------------------------------------------ */

export type ConsentValidationErrorCode =
  | "invalid-input"
  | "invalid-host"
  | "invalid-timestamp"
  | "invalid-duration"
  | "duplicate-entry"
  | "unknown-field"
  | "already-revoked"
  | "invalid-json"
  | "invalid-integrity"
  | "integrity-key-missing";

export class ConsentValidationError extends Error {
  readonly code: ConsentValidationErrorCode;

  constructor(code: ConsentValidationErrorCode, message: string) {
    super(message);
    this.name = "ConsentValidationError";
    this.code = code;
  }
}

/* ------------------------------------------------------------------ */
/* 内部ヘルパー: オブジェクト / 文字列                                 */
/* ------------------------------------------------------------------ */

function fail(code: ConsentValidationErrorCode, message: string): never {
  throw new ConsentValidationError(code, message);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requirePlainObject(value: unknown, field: string): Record<string, unknown> {
  if (!isPlainObject(value)) {
    fail("invalid-input", `${field} はオブジェクトでなければなりません`);
  }
  return value;
}

function assertNoUnknownKeys(
  obj: Record<string, unknown>,
  allowedKeys: readonly string[],
  field: string,
): void {
  for (const key of Object.keys(obj)) {
    if (!allowedKeys.includes(key)) {
      fail("unknown-field", `${field} に未知のフィールド "${key}" があります`);
    }
  }
}

function requireString(
  value: unknown,
  field: string,
  maxLength: number,
): string {
  if (typeof value !== "string") {
    fail("invalid-input", `${field} は文字列でなければなりません`);
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    fail("invalid-input", `${field} は空ではなりません`);
  }
  if (trimmed.length > maxLength) {
    fail("invalid-input", `${field} は ${maxLength} 文字以内でなければなりません`);
  }
  return trimmed;
}

function requireEnum<T extends string>(
  value: unknown,
  allowed: readonly T[],
  field: string,
): T {
  if (typeof value !== "string") {
    fail("invalid-input", `${field} は文字列でなければなりません`);
  }
  for (const candidate of allowed) {
    if (candidate === value) {
      return candidate;
    }
  }
  return fail("invalid-input", `${field} の値 "${value}" は許可された値ではありません`);
}

/* ------------------------------------------------------------------ */
/* 内部ヘルパー: ISO 8601 厳密パース                                   */
/* ------------------------------------------------------------------ */

// YYYY-MM-DDThh:mm:ss(.fraction)?(Z | ±hh:mm) のみ受け付ける。
// Date.parse の緩い解釈 (例: スラッシュ区切り) は台帳入力として拒否する。
const ISO_TIMESTAMP_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year: number, month: number): number {
  if (month === 2) return isLeapYear(year) ? 29 : 28;
  if (month === 4 || month === 6 || month === 9 || month === 11) return 30;
  return 31;
}

/** ISO 8601 文字列を epoch ms へ変換する。不正なら null。 */
function parseIsoTimestampMs(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const match = ISO_TIMESTAMP_RE.exec(value);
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
  if (day < 1 || day > daysInMonth(year, month)) return null;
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

  // Date.UTC は年 0〜99 を 1900 年台へ写すため、まず基準年で組み立ててから置き換える。
  const date = new Date(Date.UTC(2000, month - 1, day, hour, minute, second, millis));
  date.setUTCFullYear(year);
  return date.getTime() - offsetMinutes * 60_000;
}

function toCanonicalIso(ms: number): string {
  return new Date(ms).toISOString();
}

function requireTimestampMs(value: unknown, field: string): number {
  const ms = parseIsoTimestampMs(value);
  if (ms === null) {
    fail("invalid-timestamp", `${field} は有効な ISO 8601 形式でなければなりません`);
  }
  return ms;
}

/** 呼び出し側時刻 (ISO / Date / epoch ms) を epoch ms へ変換する。不正なら null。 */
function parseConsentTimeMs(value: unknown): number | null {
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return null;
    const ms = Math.trunc(value);
    return Number.isFinite(new Date(ms).getTime()) ? ms : null;
  }
  if (value instanceof Date) {
    const ms = value.getTime();
    return Number.isFinite(ms) ? ms : null;
  }
  return parseIsoTimestampMs(value);
}

/* ------------------------------------------------------------------ */
/* 内部ヘルパー: ホスト名検証と正規化                                 */
/* ------------------------------------------------------------------ */

// ASCII の FQDN または IPv4 のみを受け付ける。国際化ドメイン名は
// 呼び出し側で punycode 化して渡すこと。スキーム、ポート、パス、
// ワイルドカード、アンダースコア、IPv6 は拒否する (fail-closed)。
const HOST_CHARS_RE = /^[a-z0-9.-]+$/;
const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;
const HOST_TLD_RE = /^[a-z]{2,}$/;

function isIpv4Labels(labels: readonly string[]): boolean {
  if (labels.length !== 4) return false;
  for (const label of labels) {
    if (!/^\d+$/.test(label)) return false;
    if (label.length > 1 && label.startsWith("0")) return false;
    const octet = Number(label);
    if (octet < 0 || octet > 255) return false;
  }
  return true;
}

/** ホスト名を正規化する (trim / 小文字化 / 末尾ドット除去)。不正なら null。 */
function normalizeHostNameOrNull(value: unknown): string | null {
  if (typeof value !== "string") return null;
  let host = value.trim().toLowerCase();
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (host.length === 0 || host.length > 253) return null;
  if (!HOST_CHARS_RE.test(host)) return null;
  const labels = host.split(".");
  if (labels.length < 2) return null;
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) return null;
    if (!HOST_LABEL_RE.test(label)) return null;
  }
  if (isIpv4Labels(labels)) return host;
  const tld = labels[labels.length - 1] ?? "";
  if (!HOST_TLD_RE.test(tld)) return null;
  return host;
}

/**
 * ホスト名を検証して正規化形を返す。不正な場合は ConsentValidationError。
 */
export function normalizeHostName(value: string): string {
  const host = normalizeHostNameOrNull(value);
  if (host === null) {
    fail("invalid-host", `host "${String(value)}" は有効なホスト名ではありません`);
  }
  return host;
}

const HOST_SCOPE_ENTRY_KEYS = ["host", "includeSubdomains"] as const;

function parseHostScopeEntries(
  value: unknown,
  field: string,
  opts: { readonly allowEmpty: boolean },
): readonly HostScopeEntry[] {
  if (!Array.isArray(value)) {
    fail("invalid-input", `${field} は配列でなければなりません`);
  }
  if (!opts.allowEmpty && value.length === 0) {
    fail("invalid-input", `${field} は1件以上でなければなりません`);
  }
  const seen = new Set<string>();
  const entries: HostScopeEntry[] = [];
  for (const item of value) {
    const obj = requirePlainObject(item, field);
    assertNoUnknownKeys(obj, HOST_SCOPE_ENTRY_KEYS, field);
    const host = normalizeHostNameOrNull(obj["host"]);
    if (host === null) {
      fail("invalid-host", `${field} のホスト "${String(obj["host"])}" は不正です`);
    }
    if (typeof obj["includeSubdomains"] !== "boolean") {
      fail("invalid-input", `${field} の includeSubdomains は boolean でなければなりません`);
    }
    if (obj["includeSubdomains"] && isIpv4Labels(host.split("."))) {
      fail("invalid-host", `${field} の IPv4 ホストにサブドメイン指定はできません`);
    }
    if (seen.has(host)) {
      fail("duplicate-entry", `${field} にホスト "${host}" の重複があります`);
    }
    seen.add(host);
    entries.push(Object.freeze({ host, includeSubdomains: obj["includeSubdomains"] }));
  }
  return Object.freeze(entries);
}

function parseDiagnosisKinds(value: unknown, field: string): readonly DiagnosisKind[] {
  if (!Array.isArray(value) || value.length === 0) {
    fail("invalid-input", `${field} は1件以上の配列でなければなりません`);
  }
  const seen = new Set<string>();
  const kinds: DiagnosisKind[] = [];
  for (const item of value) {
    const kind = requireEnum(item, DIAGNOSIS_KINDS, field);
    if (seen.has(kind)) {
      fail("duplicate-entry", `${field} に "${kind}" の重複があります`);
    }
    seen.add(kind);
    kinds.push(kind);
  }
  return Object.freeze(kinds);
}

function parseStringList(
  value: unknown,
  field: string,
  maxItemLength: number,
): readonly string[] {
  if (!Array.isArray(value) || value.length === 0) {
    fail("invalid-input", `${field} は1件以上の配列でなければなりません`);
  }
  if (value.length > 100) {
    fail("invalid-input", `${field} は100件以内でなければなりません`);
  }
  const seen = new Set<string>();
  const items: string[] = [];
  for (const item of value) {
    const trimmed = requireString(item, field, maxItemLength);
    if (seen.has(trimmed)) {
      fail("duplicate-entry", `${field} に "${trimmed}" の重複があります`);
    }
    seen.add(trimmed);
    items.push(trimmed);
  }
  return Object.freeze(items);
}

/* ------------------------------------------------------------------ */
/* 完全性 (integrity): 鍵解決・正規表現・付与・検証 (AL11-F4)           */
/* ------------------------------------------------------------------ */

/** 完全性鍵の最小長 (バイト)。これ未満は fail-closed で拒否する。 */
const CONSENT_INTEGRITY_MIN_KEY_BYTES = 32;
const CONSENT_INTEGRITY_RE = /^[0-9a-f]{64}$/;
// ドメイン分離用の接頭辞。正規表現の版を上げる場合はここを変える。
const CONSENT_INTEGRITY_DOMAIN = "securi-consent-record-v1:";

function consentIntegrityEnvValue(): string | undefined {
  const proc = (
    globalThis as {
      process?: { env?: Record<string, string | undefined> };
    }
  ).process;
  return proc?.env?.[CONSENT_INTEGRITY_KEY_ENV];
}

/**
 * 鍵文字列をバイト列へ解釈する。hex (偶数長) → hex、base64 /
 * base64url として妥当 → base64、それ以外 → UTF-8 の順に試す。
 * 32 バイト未満しか得られない場合は null。
 */
function decodeConsentIntegrityKeyString(raw: string): Uint8Array | null {
  const value = raw.trim();
  if (value === "") return null;
  if (/^[0-9a-fA-F]+$/.test(value) && value.length % 2 === 0) {
    const bytes = consentBufferFrom(value, "hex");
    return bytes.length >= CONSENT_INTEGRITY_MIN_KEY_BYTES ? bytes : null;
  }
  if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(value)) {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const bytes = consentBufferFrom(normalized, "base64");
    if (bytes.length >= CONSENT_INTEGRITY_MIN_KEY_BYTES) return bytes;
  }
  const bytes = consentBufferFrom(value, "utf8");
  return bytes.length >= CONSENT_INTEGRITY_MIN_KEY_BYTES ? bytes : null;
}

/**
 * 完全性鍵を解決する。明示指定があればそれを、無ければ環境変数
 * SECURI_CONSENT_INTEGRITY_KEY を使う。どちらも得られない・
 * 短すぎる場合は integrity-key-missing で拒否する (fail-closed)。
 */
export function resolveConsentIntegrityKey(
  explicit?: ConsentIntegrityKeyInput,
): Uint8Array {
  if (explicit !== undefined) {
    const bytes =
      typeof explicit === "string"
        ? decodeConsentIntegrityKeyString(explicit)
        : explicit.length >= CONSENT_INTEGRITY_MIN_KEY_BYTES
          ? consentBufferFrom(explicit)
          : null;
    if (bytes === null) {
      fail(
        "integrity-key-missing",
        `同意台帳の完全性鍵が不正です (デコード後 ${CONSENT_INTEGRITY_MIN_KEY_BYTES} バイト以上が必要です)`,
      );
    }
    return bytes;
  }
  const envValue = consentIntegrityEnvValue();
  if (envValue === undefined || envValue.trim() === "") {
    fail(
      "integrity-key-missing",
      `同意台帳の完全性鍵が未設定です (環境変数 ${CONSENT_INTEGRITY_KEY_ENV} を設定してください)`,
    );
  }
  const bytes = decodeConsentIntegrityKeyString(envValue);
  if (bytes === null) {
    fail(
      "integrity-key-missing",
      `同意台帳の完全性鍵が不正です (環境変数 ${CONSENT_INTEGRITY_KEY_ENV} はデコード後 ${CONSENT_INTEGRITY_MIN_KEY_BYTES} バイト以上が必要です)`,
    );
  }
  return bytes;
}

/**
 * レコード本体 (integrity を除く) の正規表現を返す。
 * フィールド順は parseConsentRecordBase の構築順で決定的になる。
 */
function consentRecordCanonicalText(base: ConsentRecordBase): string {
  return `${CONSENT_INTEGRITY_DOMAIN}${JSON.stringify(base)}`;
}

/** 本体に対する HMAC-SHA256 (16 進小文字) を鍵で計算する。 */
function computeIntegrityForBase(
  base: ConsentRecordBase,
  keyBytes: Uint8Array,
): string {
  return consentCreateHmac("sha256", keyBytes)
    .update(consentRecordCanonicalText(base))
    .digest("hex");
}

/** 本体へ integrity を付与した凍結レコードを返す。 */
function withIntegrity(
  base: ConsentRecordBase,
  integrityKey?: ConsentIntegrityKeyInput,
): ConsentRecord {
  const keyBytes = resolveConsentIntegrityKey(integrityKey);
  return Object.freeze({
    ...base,
    integrity: computeIntegrityForBase(base, keyBytes),
  });
}

/**
 * レコード (integrity の有無を問わない) の本体を正規化し、
 * その完全性値 (HMAC-SHA256 の 16 進小文字) を返す。
 * 本体の検証に失敗した場合は ConsentValidationError。
 */
export function computeConsentRecordIntegrity(
  record: unknown,
  integrityKey?: ConsentIntegrityKeyInput,
): string {
  const base = parseConsentRecordBase(record);
  const keyBytes = resolveConsentIntegrityKey(integrityKey);
  return computeIntegrityForBase(base, keyBytes);
}

/**
 * レコードに integrity が付いている場合は検証して正規化し、
 * 付いていない場合は検証済み本体へ integrity を付与して返す。
 * 信頼できる書き込み経路 (ストアの add / serialize) 専用であり、
 * 保存済み・外部由来のレコードには strict な parseConsentRecord を
 * 使うこと (欠落を改竄と区別できない側で握りつぶさないため)。
 */
export function ensureConsentRecordIntegrity(
  value: unknown,
  integrityKey?: ConsentIntegrityKeyInput,
): ConsentRecord {
  if (
    isPlainObject(value) &&
    Object.prototype.hasOwnProperty.call(value, "integrity") &&
    value["integrity"] !== undefined
  ) {
    return parseConsentRecord(value, integrityKey);
  }
  return withIntegrity(parseConsentRecordBase(value), integrityKey);
}

/* ------------------------------------------------------------------ */
/* 同意レコード: パース / 作成 / 失効                                  */
/* ------------------------------------------------------------------ */

const CONSENT_RECORD_KEYS = [
  "schemaVersion",
  "id",
  "targetHosts",
  "excludedHosts",
  "consentedAt",
  "expiresAt",
  "consenterKind",
  "consenterId",
  "ownershipVerificationMethod",
  "allowedDiagnosisKinds",
  "status",
  "revokedAt",
  "revocationReason",
  "integrity",
] as const;

/**
 * unknown 入力を検証し、正規化済みのレコード本体 (integrity を除く)
 * を返す。integrity フィールドの有無・正しさは問わない
 * (strict な検証は parseConsentRecord が行う)。
 * 厳密に検証する: 未知フィールド、重複エントリ、期限の逆転、
 * revoked 状態と revokedAt の不整合はすべて拒否する。
 */
export function parseConsentRecordBase(value: unknown): ConsentRecordBase {
  const obj = requirePlainObject(value, "consentRecord");
  assertNoUnknownKeys(obj, CONSENT_RECORD_KEYS, "consentRecord");

  if (obj["schemaVersion"] !== CONSENT_RECORD_SCHEMA_VERSION) {
    fail("invalid-input", `schemaVersion は ${CONSENT_RECORD_SCHEMA_VERSION} でなければなりません`);
  }
  const id = requireString(obj["id"], "id", 200);
  const targetHosts = parseHostScopeEntries(obj["targetHosts"], "targetHosts", {
    allowEmpty: false,
  });
  const excludedHosts = parseHostScopeEntries(obj["excludedHosts"], "excludedHosts", {
    allowEmpty: true,
  });

  const consentedMs = requireTimestampMs(obj["consentedAt"], "consentedAt");
  const expiresMs = requireTimestampMs(obj["expiresAt"], "expiresAt");
  if (expiresMs <= consentedMs) {
    fail("invalid-duration", "expiresAt は consentedAt より後でなければなりません");
  }

  const consenterKind = requireEnum(obj["consenterKind"], CONSENT_ACTOR_KINDS, "consenterKind");
  const consenterId = requireString(obj["consenterId"], "consenterId", 200);
  const ownershipVerificationMethod = requireEnum(
    obj["ownershipVerificationMethod"],
    OWNERSHIP_VERIFICATION_METHODS,
    "ownershipVerificationMethod",
  );
  const allowedDiagnosisKinds = parseDiagnosisKinds(
    obj["allowedDiagnosisKinds"],
    "allowedDiagnosisKinds",
  );
  const status = requireEnum(obj["status"], CONSENT_STATUSES, "status");

  const hasRevokedAt = Object.prototype.hasOwnProperty.call(obj, "revokedAt");
  const hasRevocationReason = Object.prototype.hasOwnProperty.call(obj, "revocationReason");
  let revokedAt: string | undefined;
  let revocationReason: string | undefined;
  if (status === "revoked") {
    if (!hasRevokedAt) {
      fail("invalid-input", "status が revoked の場合は revokedAt が必須です");
    }
    const revokedMs = requireTimestampMs(obj["revokedAt"], "revokedAt");
    if (revokedMs < consentedMs) {
      fail("invalid-duration", "revokedAt は consentedAt より前ではなりません");
    }
    revokedAt = toCanonicalIso(revokedMs);
    if (hasRevocationReason) {
      revocationReason = requireString(obj["revocationReason"], "revocationReason", 500);
    }
  } else if (hasRevokedAt || hasRevocationReason) {
    fail("invalid-input", "status が active の場合は revokedAt / revocationReason を持てません");
  }

  const record: ConsentRecordBase = {
    schemaVersion: CONSENT_RECORD_SCHEMA_VERSION,
    id,
    targetHosts,
    excludedHosts,
    consentedAt: toCanonicalIso(consentedMs),
    expiresAt: toCanonicalIso(expiresMs),
    consenterKind,
    consenterId,
    ownershipVerificationMethod,
    allowedDiagnosisKinds,
    status,
    ...(revokedAt !== undefined ? { revokedAt } : {}),
    ...(revocationReason !== undefined ? { revocationReason } : {}),
  };
  return Object.freeze(record);
}

/**
 * unknown 入力を検証し、完全性 (integrity) まで検証済みの
 * ConsentRecord を返す (strict)。本体の検証に加えて:
 * - integrity が無い・形式が違う・本体と一致しない場合は
 *   invalid-integrity で拒否する (形式妥当な改竄を含む)。
 * - 検証鍵が得られない場合は integrity-key-missing で拒否する。
 * 保存済み台帳・外部由来レコードの検証はすべてこの経路を通る。
 */
export function parseConsentRecord(
  value: unknown,
  integrityKey?: ConsentIntegrityKeyInput,
): ConsentRecord {
  const base = parseConsentRecordBase(value);
  const obj = requirePlainObject(value, "consentRecord");
  const rawIntegrity: unknown = obj["integrity"];
  if (typeof rawIntegrity !== "string" || !CONSENT_INTEGRITY_RE.test(rawIntegrity)) {
    fail(
      "invalid-integrity",
      "integrity が欠落しているか不正な形式です (改竄台帳の可能性があります)",
    );
  }
  const keyBytes = resolveConsentIntegrityKey(integrityKey);
  const expected = computeIntegrityForBase(base, keyBytes);
  const actualBytes = consentBufferFrom(rawIntegrity, "hex");
  const expectedBytes = consentBufferFrom(expected, "hex");
  if (
    actualBytes.length !== expectedBytes.length ||
    !consentTimingSafeEqual(actualBytes, expectedBytes)
  ) {
    fail(
      "invalid-integrity",
      "integrity がレコード内容と一致しません (改竄された可能性があります)",
    );
  }
  return Object.freeze({ ...base, integrity: rawIntegrity });
}

/** 値が有効な ConsentRecord かどうか (例外を投げない)。完全性も検証する。 */
export function isConsentRecord(
  value: unknown,
  integrityKey?: ConsentIntegrityKeyInput,
): value is ConsentRecord {
  try {
    parseConsentRecord(value, integrityKey);
    return true;
  } catch {
    return false;
  }
}

/**
 * 同意入力を検証して ConsentRecord (active) を作成する。
 * 入力配列はコピーされ、返却レコードとその配列は凍結される。
 * 完全性鍵が得られない場合は integrity-key-missing で作成できない
 * (fail-closed)。
 */
export function createConsentRecord(
  input: CreateConsentRecordInput,
  integrityKey?: ConsentIntegrityKeyInput,
): ConsentRecord {
  const obj = requirePlainObject(input, "input");
  const base = parseConsentRecordBase({
    schemaVersion: CONSENT_RECORD_SCHEMA_VERSION,
    id: obj["id"],
    targetHosts: obj["targetHosts"],
    excludedHosts: obj["excludedHosts"] ?? [],
    consentedAt: obj["consentedAt"],
    expiresAt: obj["expiresAt"],
    consenterKind: obj["consenterKind"],
    consenterId: obj["consenterId"],
    ownershipVerificationMethod: obj["ownershipVerificationMethod"],
    allowedDiagnosisKinds: obj["allowedDiagnosisKinds"],
    status: "active",
  });
  return withIntegrity(base, integrityKey);
}

/**
 * レコードを失効状態にした新しいレコードを返す (元のレコードは変更しない)。
 * 既に失効済みのレコードへの再失効は検証エラーになる。
 */
export function revokeConsent(
  record: ConsentRecord,
  input: RevokeConsentInput,
  integrityKey?: ConsentIntegrityKeyInput,
): ConsentRecord {
  const canonical = parseConsentRecord(record, integrityKey);
  if (canonical.status === "revoked") {
    fail("already-revoked", `同意レコード "${canonical.id}" は既に失効しています`);
  }
  const inputObj = requirePlainObject(input, "input");
  const revokedMs = requireTimestampMs(inputObj["revokedAt"], "revokedAt");
  const consentedMs = parseIsoTimestampMs(canonical.consentedAt);
  if (consentedMs === null || revokedMs < consentedMs) {
    fail("invalid-duration", "revokedAt は consentedAt より前ではなりません");
  }
  const revocationReason =
    inputObj["revocationReason"] === undefined
      ? undefined
      : requireString(inputObj["revocationReason"], "revocationReason", 500);
  const { integrity: _previousIntegrity, ...canonicalBase } = canonical;
  const revokedBase = parseConsentRecordBase({
    ...canonicalBase,
    status: "revoked",
    revokedAt: toCanonicalIso(revokedMs),
    ...(revocationReason !== undefined ? { revocationReason } : {}),
  });
  return withIntegrity(revokedBase, integrityKey);
}

/* ------------------------------------------------------------------ */
/* ホスト範囲マッチと有効性判定                                       */
/* ------------------------------------------------------------------ */

function hostMatchesEntry(host: string, entry: HostScopeEntry): boolean {
  if (host === entry.host) return true;
  return entry.includeSubdomains && host.endsWith(`.${entry.host}`);
}

function anyEntryMatches(
  host: string,
  entries: readonly HostScopeEntry[],
): boolean {
  for (const entry of entries) {
    if (hostMatchesEntry(host, entry)) return true;
  }
  return false;
}

/**
 * レコードのホスト範囲に一致するかだけを判定する (期限・失効は見ない)。
 * 除外ホストを優先する。レコードやホストが不正な場合は false (fail-closed)。
 */
export function isHostInConsentScope(
  record: ConsentRecord,
  host: string,
  integrityKey?: ConsentIntegrityKeyInput,
): boolean {
  let canonical: ConsentRecord;
  try {
    canonical = parseConsentRecord(record, integrityKey);
  } catch {
    return false;
  }
  const normalized = normalizeHostNameOrNull(host);
  if (normalized === null) return false;
  if (anyEntryMatches(normalized, canonical.excludedHosts)) return false;
  return anyEntryMatches(normalized, canonical.targetHosts);
}

/**
 * 診断を実施してよいか判定する。拒否理由の優先順位は
 * invalid-record > invalid-now > revoked > not-yet-valid > expired >
 * host-excluded > host-not-in-scope とする。
 */
export function checkConsent(
  record: ConsentRecord,
  host: string,
  now: ConsentTimeInput,
  integrityKey?: ConsentIntegrityKeyInput,
): ConsentCheckResult {
  let canonical: ConsentRecord;
  try {
    // 完全性検証込みで検証する。改竄・鍵なし・鍵違いは invalid-record。
    canonical = parseConsentRecord(record, integrityKey);
  } catch {
    return { ok: false, reason: "invalid-record" };
  }
  const nowMs = parseConsentTimeMs(now);
  if (nowMs === null) return { ok: false, reason: "invalid-now" };
  if (canonical.status === "revoked") return { ok: false, reason: "revoked" };

  const consentedMs = parseIsoTimestampMs(canonical.consentedAt);
  const expiresMs = parseIsoTimestampMs(canonical.expiresAt);
  if (consentedMs === null || expiresMs === null) {
    return { ok: false, reason: "invalid-record" };
  }
  if (nowMs < consentedMs) return { ok: false, reason: "not-yet-valid" };
  if (nowMs >= expiresMs) return { ok: false, reason: "expired" };

  const normalized = normalizeHostNameOrNull(host);
  if (normalized === null) return { ok: false, reason: "host-not-in-scope" };
  if (anyEntryMatches(normalized, canonical.excludedHosts)) {
    return { ok: false, reason: "host-excluded" };
  }
  if (!anyEntryMatches(normalized, canonical.targetHosts)) {
    return { ok: false, reason: "host-not-in-scope" };
  }
  return { ok: true, reason: "valid", host: normalized };
}

/**
 * 診断種別まで含めて判定する。同意自体が無効な場合はその理由を返し、
 * 同意が有効で診断種別が許可範囲外の場合のみ diagnosis-kind-not-allowed を返す。
 */
export function checkConsentForDiagnosis(
  record: ConsentRecord,
  host: string,
  diagnosisKind: DiagnosisKind,
  now: ConsentTimeInput,
  integrityKey?: ConsentIntegrityKeyInput,
): DiagnosisConsentCheckResult {
  const base = checkConsent(record, host, now, integrityKey);
  if (!base.ok) return base;
  let canonical: ConsentRecord;
  try {
    canonical = parseConsentRecord(record, integrityKey);
  } catch {
    return { ok: false, reason: "invalid-record" };
  }
  if (!canonical.allowedDiagnosisKinds.includes(diagnosisKind)) {
    return { ok: false, reason: "diagnosis-kind-not-allowed" };
  }
  return base;
}

/** checkConsent の真偽値版。 */
export function isConsentValidFor(
  record: ConsentRecord,
  host: string,
  now: ConsentTimeInput,
  integrityKey?: ConsentIntegrityKeyInput,
): boolean {
  return checkConsent(record, host, now, integrityKey).ok;
}

/** checkConsentForDiagnosis の真偽値版。 */
export function isConsentValidForDiagnosis(
  record: ConsentRecord,
  host: string,
  diagnosisKind: DiagnosisKind,
  now: ConsentTimeInput,
  integrityKey?: ConsentIntegrityKeyInput,
): boolean {
  return checkConsentForDiagnosis(record, host, diagnosisKind, now, integrityKey).ok;
}

/* ------------------------------------------------------------------ */
/* シリアライズ                                                        */
/* ------------------------------------------------------------------ */

function parseJsonText(json: unknown, field: string): unknown {
  if (typeof json !== "string") {
    fail("invalid-json", `${field} は JSON 文字列でなければなりません`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    fail("invalid-json", `${field} が不正な JSON です`);
  }
  return parsed;
}

/**
 * レコードを JSON 文字列へ変換する。先に検証するため、
 * 壊れたレコードはシリアライズできない (fail-closed)。
 * フィールド順は parseConsentRecord の構築順で決定的になる。
 */
export function serializeConsentRecord(
  record: ConsentRecord,
  integrityKey?: ConsentIntegrityKeyInput,
): string {
  return JSON.stringify(parseConsentRecord(record, integrityKey));
}

/**
 * JSON 文字列からレコードを復元する。壊れた JSON も、
 * JSON として妥当でも台帳として不正な内容 (完全性不一致を含む) も
 * すべて拒否する。
 */
export function deserializeConsentRecord(
  json: string,
  integrityKey?: ConsentIntegrityKeyInput,
): ConsentRecord {
  return parseConsentRecord(parseJsonText(json, "json"), integrityKey);
}

/* ------------------------------------------------------------------ */
/* 診断実行時の監査ログ行                                              */
/* ------------------------------------------------------------------ */

const AUDIT_ENTRY_KEYS = [
  "schemaVersion",
  "id",
  "executedAt",
  "consentRecordId",
  "targetHost",
  "diagnosisKind",
  "tools",
  "resultSummaryRef",
] as const;

/** unknown 入力を検証し、正規化済みの DiagnosisAuditEntry を返す。 */
export function parseDiagnosisAuditEntry(value: unknown): DiagnosisAuditEntry {
  const obj = requirePlainObject(value, "auditEntry");
  assertNoUnknownKeys(obj, AUDIT_ENTRY_KEYS, "auditEntry");
  if (obj["schemaVersion"] !== CONSENT_RECORD_SCHEMA_VERSION) {
    fail("invalid-input", `schemaVersion は ${CONSENT_RECORD_SCHEMA_VERSION} でなければなりません`);
  }
  const executedMs = requireTimestampMs(obj["executedAt"], "executedAt");
  const targetHost = normalizeHostNameOrNull(obj["targetHost"]);
  if (targetHost === null) {
    fail("invalid-host", `targetHost "${String(obj["targetHost"])}" は不正です`);
  }
  const entry: DiagnosisAuditEntry = {
    schemaVersion: CONSENT_RECORD_SCHEMA_VERSION,
    id: requireString(obj["id"], "id", 200),
    executedAt: toCanonicalIso(executedMs),
    consentRecordId: requireString(obj["consentRecordId"], "consentRecordId", 200),
    targetHost,
    diagnosisKind: requireEnum(obj["diagnosisKind"], DIAGNOSIS_KINDS, "diagnosisKind"),
    tools: parseStringList(obj["tools"], "tools", 100),
    resultSummaryRef: requireString(obj["resultSummaryRef"], "resultSummaryRef", 200),
  };
  return Object.freeze(entry);
}

/** 値が有効な DiagnosisAuditEntry かどうか (例外を投げない)。 */
export function isDiagnosisAuditEntry(value: unknown): value is DiagnosisAuditEntry {
  try {
    parseDiagnosisAuditEntry(value);
    return true;
  } catch {
    return false;
  }
}

/**
 * 監査ログ行を作成する。実行前の同意判定 (checkConsentForDiagnosis) は
 * 呼び出し側の責務であり、この関数は記録内容の検証のみを行う。
 */
export function createDiagnosisAuditEntry(
  input: CreateDiagnosisAuditEntryInput,
): DiagnosisAuditEntry {
  const obj = requirePlainObject(input, "input");
  return parseDiagnosisAuditEntry({
    schemaVersion: CONSENT_RECORD_SCHEMA_VERSION,
    id: obj["id"],
    executedAt: obj["executedAt"],
    consentRecordId: obj["consentRecordId"],
    targetHost: obj["targetHost"],
    diagnosisKind: obj["diagnosisKind"],
    tools: obj["tools"],
    resultSummaryRef: obj["resultSummaryRef"],
  });
}

/** 監査ログ行を JSON 文字列へ変換する (壊れた行は変換できない)。 */
export function serializeDiagnosisAuditEntry(entry: DiagnosisAuditEntry): string {
  return JSON.stringify(parseDiagnosisAuditEntry(entry));
}

/** JSON 文字列から監査ログ行を復元する。壊れた入力は拒否する。 */
export function deserializeDiagnosisAuditEntry(json: string): DiagnosisAuditEntry {
  return parseDiagnosisAuditEntry(parseJsonText(json, "json"));
}
