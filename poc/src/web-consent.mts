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
 *   公開サフィックス (例: co.uk、github.io) への includeSubdomains は
 *   拒否する (R09-08): サフィックス配下全体が範囲に広がるため、
 *   登録可能ドメインでなければならない。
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
/* @types/node の型付き静的読込を使う (web-consent-store.mts と同じ   */
/* 作法)。動的読込で最小型へ絞る間接層は不要になった。                */
/* ------------------------------------------------------------------ */

import { Buffer } from "node:buffer";
import { createHmac, timingSafeEqual } from "node:crypto";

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
  /** 失効を実行した操作者 (R09-09)。任意。失効レコードのみ持てる。 */
  readonly revokedBy?: string;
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

/** 失効入力。revokedAt は ISO 8601 文字列。revokedBy は任意の操作者識別子 (R09-09)。 */
export interface RevokeConsentInput {
  readonly revokedAt: string;
  readonly revocationReason?: string;
  readonly revokedBy?: string;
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
    fail("invalid-input", `${field} は ${String(maxLength)} 文字以内でなければなりません`);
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
    fail("invalid-host", `host "${value}" は有効なホスト名ではありません`);
  }
  return host;
}

/* ------------------------------------------------------------------ */
/* 公開サフィックス (PSL、R09-08)                                      */
/*                                                                      */
/* includeSubdomains の範囲ホストが公開サフィックス (co.uk、           */
/* github.io 等) だと、サフィックス配下の全ホストが同意範囲に広がり、   */
/* 第三者のホストまで診断許可に含めてしまう。そのため範囲ホストには   */
/* 登録可能ドメイン (public suffix の左にラベルが 1 つ以上ある形) を  */
/* 要求する。判定には Public Suffix List の複数ラベルの規則            */
/* (通常規則・ワイルドカード規則・例外規則) を埋め込む。単一ラベルの   */
/* 規則は、既定規則 (*) が同じ結果を与えるため省略する。              */
/* データ出典: https://publicsuffix.org/list/public_suffix_list.dat   */
/* (Mozilla Public License 2.0)。版と取得日は PUBLIC_SUFFIX_LIST_VERSION */
/* に記録し、陳腐化したらデータだけを差し替える。                      */
/* ------------------------------------------------------------------ */

/** 埋め込み PSL データの出典コミットと取得日 (publicsuffix.org)。 */
export const PUBLIC_SUFFIX_LIST_VERSION = "2026-12-12_19-33-27_UTC (commit 79cdcf4501bbcdc632b0d563041d6a1612edfd06, fetched 2026-12-14)";

/** 複数ラベル規則を改行区切りで並べた PSL データ (生成時に注入される)。 */
const PUBLIC_SUFFIX_RULES_TEXT: string =
  /* PSL_DATA_BEGIN */
  "com.ac\nedu.ac\ngov.ac\nmil.ac\nnet.ac\norg.ac\nac.ae\nco.ae\ngov.ae\nmil.ae\nnet.ae\norg.ae\nsch.ae\nairline.aero\nairport.aero\naccident-investigation.aero\naccident-prevention.aero\n" +
  "aerobatic.aero\naeroclub.aero\naerodrome.aero\nagents.aero\nair-surveillance.aero\nair-traffic-control.aero\naircraft.aero\nairtraffic.aero\nambulance.aero\nassociation.aero\nauthor.aero\n" +
  "ballooning.aero\nbroker.aero\ncaa.aero\ncargo.aero\ncatering.aero\ncertification.aero\nchampionship.aero\ncharter.aero\ncivilaviation.aero\nclub.aero\nconference.aero\nconsultant.aero\n" +
  "consulting.aero\ncontrol.aero\ncouncil.aero\ncrew.aero\ndesign.aero\ndgca.aero\neducator.aero\nemergency.aero\nengine.aero\nengineer.aero\nentertainment.aero\nequipment.aero\nexchange.aero\n" +
  "express.aero\nfederation.aero\nflight.aero\nfreight.aero\nfuel.aero\ngliding.aero\ngovernment.aero\ngroundhandling.aero\ngroup.aero\nhanggliding.aero\nhomebuilt.aero\ninsurance.aero\n" +
  "journal.aero\njournalist.aero\nleasing.aero\nlogistics.aero\nmagazine.aero\nmaintenance.aero\nmarketplace.aero\nmedia.aero\nmicrolight.aero\nmodelling.aero\nnavigation.aero\nparachuting.aero\n" +
  "paragliding.aero\npassenger-association.aero\npilot.aero\npress.aero\nproduction.aero\nrecreation.aero\nrepbody.aero\nres.aero\nresearch.aero\nrotorcraft.aero\nsafety.aero\nscientist.aero\n" +
  "services.aero\nshow.aero\nskydiving.aero\nsoftware.aero\nstudent.aero\ntaxi.aero\ntrader.aero\ntrading.aero\ntrainer.aero\nunion.aero\nworkinggroup.aero\nworks.aero\ncom.af\nedu.af\ngov.af\n" +
  "net.af\norg.af\nco.ag\ncom.ag\nnet.ag\nnom.ag\norg.ag\ncom.ai\nnet.ai\noff.ai\norg.ai\ncom.al\nedu.al\ngov.al\nmil.al\nnet.al\norg.al\nco.am\ncom.am\ncommune.am\nnet.am\norg.am\nco.ao\ned.ao\nedu.ao\n" +
  "gov.ao\ngv.ao\nit.ao\nog.ao\norg.ao\npb.ao\nbet.ar\ncom.ar\ncoop.ar\nedu.ar\ngob.ar\ngov.ar\nint.ar\nmil.ar\nmusica.ar\nmutual.ar\nnet.ar\norg.ar\nseg.ar\nsenasa.ar\ntur.ar\ne164.arpa\nhome.arpa\n" +
  "in-addr.arpa\nip6.arpa\niris.arpa\nuri.arpa\nurn.arpa\ngov.as\nac.at\nsth.ac.at\nco.at\ngv.at\nor.at\nasn.au\ncom.au\nedu.au\ngov.au\nid.au\nnet.au\norg.au\nconf.au\noz.au\nact.au\nnsw.au\nnt.au\nqld.au\n" +
  "sa.au\ntas.au\nvic.au\nwa.au\nact.edu.au\ncatholic.edu.au\nnsw.edu.au\nnt.edu.au\nqld.edu.au\nsa.edu.au\ntas.edu.au\nvic.edu.au\nwa.edu.au\nqld.gov.au\nsa.gov.au\ntas.gov.au\nvic.gov.au\nwa.gov.au\n" +
  "com.aw\nbiz.az\nco.az\ncom.az\nedu.az\ngov.az\ninfo.az\nint.az\nmil.az\nname.az\nnet.az\norg.az\npp.az\npro.az\ncom.ba\nedu.ba\ngov.ba\nmil.ba\nnet.ba\norg.ba\nbiz.bb\nco.bb\ncom.bb\nedu.bb\ngov.bb\n" +
  "info.bb\nnet.bb\norg.bb\nstore.bb\ntv.bb\nac.bd\nai.bd\nco.bd\ncom.bd\nedu.bd\ngov.bd\nid.bd\ninfo.bd\nit.bd\nmil.bd\nnet.bd\norg.bd\nsch.bd\ntv.bd\nac.be\ngov.bf\n0.bg\n1.bg\n2.bg\n3.bg\n4.bg\n5.bg\n6.bg\n" +
  "7.bg\n8.bg\n9.bg\na.bg\nb.bg\nc.bg\nd.bg\ne.bg\nf.bg\ng.bg\nh.bg\ni.bg\nj.bg\nk.bg\nl.bg\nm.bg\nn.bg\no.bg\np.bg\nq.bg\nr.bg\ns.bg\nt.bg\nu.bg\nv.bg\nw.bg\nx.bg\ny.bg\nz.bg\ncom.bh\nedu.bh\ngov.bh\nnet.bh\norg.bh\n" +
  "co.bi\ncom.bi\nedu.bi\nor.bi\norg.bi\nafrica.bj\nagro.bj\narchitectes.bj\nassur.bj\navocats.bj\nco.bj\ncom.bj\neco.bj\necono.bj\nedu.bj\ninfo.bj\nloisirs.bj\nmoney.bj\nnet.bj\norg.bj\note.bj\n" +
  "restaurant.bj\nresto.bj\ntourism.bj\nuniv.bj\ncom.bm\nedu.bm\ngov.bm\nnet.bm\norg.bm\ncom.bn\nedu.bn\ngov.bn\nnet.bn\norg.bn\ncom.bo\nedu.bo\ngob.bo\nint.bo\nmil.bo\nnet.bo\norg.bo\ntv.bo\nweb.bo\n" +
  "academia.bo\nagro.bo\narte.bo\nblog.bo\nbolivia.bo\nciencia.bo\ncooperativa.bo\ndemocracia.bo\ndeporte.bo\necologia.bo\neconomia.bo\nempresa.bo\nia.bo\nindigena.bo\nindustria.bo\ninfo.bo\n" +
  "medicina.bo\nmovimiento.bo\nmusica.bo\nnatural.bo\nnombre.bo\nnoticias.bo\npatria.bo\nplurinacional.bo\npolitica.bo\nprofesional.bo\npueblo.bo\nrevista.bo\nsalud.bo\ntecnologia.bo\ntksat.bo\n" +
  "transporte.bo\nwiki.bo\n9guacu.br\nabc.br\nadm.br\nadv.br\nagr.br\naju.br\nam.br\nanani.br\naparecida.br\napi.br\napp.br\narq.br\nart.br\nato.br\nb.br\nbarueri.br\nbelem.br\nbet.br\nbhz.br\nbib.br\n" +
  "bio.br\nblog.br\nbmd.br\nboavista.br\nbsb.br\ncampinagrande.br\ncampinas.br\ncaxias.br\ncim.br\ncng.br\ncnt.br\ncom.br\ncontagem.br\ncoop.br\ncoz.br\ncri.br\ncuiaba.br\ncuritiba.br\ndef.br\ndes.br\n" +
  "det.br\ndev.br\necn.br\neco.br\nedu.br\nemp.br\nenf.br\neng.br\nesp.br\netc.br\neti.br\nfar.br\nfeira.br\nflog.br\nfloripa.br\nfm.br\nfnd.br\nfortal.br\nfot.br\nfoz.br\nfst.br\ng12.br\ngeo.br\nggf.br\n" +
  "goiania.br\ngov.br\nac.gov.br\nal.gov.br\nam.gov.br\nap.gov.br\nba.gov.br\nce.gov.br\ndf.gov.br\nes.gov.br\ngo.gov.br\nma.gov.br\nmg.gov.br\nms.gov.br\nmt.gov.br\npa.gov.br\npb.gov.br\npe.gov.br\n" +
  "pi.gov.br\npr.gov.br\nrj.gov.br\nrn.gov.br\nro.gov.br\nrr.gov.br\nrs.gov.br\nsc.gov.br\nse.gov.br\nsp.gov.br\nto.gov.br\ngru.br\nia.br\nimb.br\nind.br\ninf.br\njab.br\njampa.br\njdf.br\njoinville.br\n" +
  "jor.br\njus.br\nleg.br\nleilao.br\nlel.br\nlog.br\nlondrina.br\nmacapa.br\nmaceio.br\nmanaus.br\nmaringa.br\nmat.br\nmed.br\nmil.br\nmorena.br\nmp.br\nmus.br\nnatal.br\nnet.br\nniteroi.br\n*.nom.br\n" +
  "not.br\nntr.br\nodo.br\nong.br\norg.br\nosasco.br\npalmas.br\npoa.br\nppg.br\npro.br\npsc.br\npsi.br\npvh.br\nqsl.br\nradio.br\nrec.br\nrecife.br\nrep.br\nribeirao.br\nrio.br\nriobranco.br\n" +
  "riopreto.br\nsalvador.br\nsampa.br\nsantamaria.br\nsantoandre.br\nsaobernardo.br\nsaogonca.br\nseg.br\nsjc.br\nslg.br\nslz.br\nsocial.br\nsorocaba.br\nsrv.br\ntaxi.br\ntc.br\ntec.br\nteo.br\nthe.br\n" +
  "tmp.br\ntrd.br\ntur.br\ntv.br\nudi.br\nvet.br\nvix.br\nvlog.br\nwiki.br\nxyz.br\nzlg.br\ncom.bs\nedu.bs\ngov.bs\nnet.bs\norg.bs\ncom.bt\nedu.bt\ngov.bt\nnet.bt\norg.bt\nac.bw\nagric.bw\nco.bw\ngov.bw\n" +
  "me.bw\nnet.bw\norg.bw\nshop.bw\ngov.by\nmil.by\ncom.by\nof.by\nco.bz\ncom.bz\nedu.bz\ngov.bz\nnet.bz\norg.bz\nab.ca\nbc.ca\nmb.ca\nnb.ca\nnf.ca\nnl.ca\nns.ca\nnt.ca\nnu.ca\non.ca\npe.ca\nqc.ca\nsk.ca\nyk.ca\n" +
  "gc.ca\ngov.cd\nac.ci\na\u00e9roport.ci\nasso.ci\nco.ci\ncom.ci\ned.ci\nedu.ci\ngo.ci\ngouv.ci\nint.ci\nnet.ci\nor.ci\norg.ci\n*.ck\n!www.ck\nco.cl\ngob.cl\ngov.cl\nmil.cl\nco.cm\ncom.cm\ngov.cm\nnet.cm\nac.cn\n" +
  "com.cn\nedu.cn\ngov.cn\nmil.cn\nnet.cn\norg.cn\n\u516c\u53f8.cn\n\u7db2\u7d61.cn\n\u7f51\u7edc.cn\nah.cn\nbj.cn\ncq.cn\nfj.cn\ngd.cn\ngs.cn\ngx.cn\ngz.cn\nha.cn\nhb.cn\nhe.cn\nhi.cn\nhk.cn\nhl.cn\nhn.cn\njl.cn\njs.cn\njx.cn\nln.cn\nmo.cn\n" +
  "nm.cn\nnx.cn\nqh.cn\nsc.cn\nsd.cn\nsh.cn\nsn.cn\nsx.cn\ntj.cn\ntw.cn\nxj.cn\nxz.cn\nyn.cn\nzj.cn\ncom.co\nedu.co\ngov.co\nmil.co\nnet.co\nnom.co\norg.co\nac.cr\nco.cr\ned.cr\nfi.cr\ngo.cr\nor.cr\nsa.cr\n" +
  "com.cu\nedu.cu\ngob.cu\ninf.cu\nnat.cu\nnet.cu\norg.cu\ncom.cv\nedu.cv\nid.cv\nint.cv\nnet.cv\nnome.cv\norg.cv\npubl.cv\ncom.cw\nedu.cw\nnet.cw\norg.cw\ngov.cx\nac.cy\nbiz.cy\ncom.cy\nekloges.cy\ngov.cy\n" +
  "ltd.cy\nmil.cy\nnet.cy\norg.cy\npress.cy\npro.cy\ntm.cy\ngov.cz\nco.dm\ncom.dm\nedu.dm\ngov.dm\nnet.dm\norg.dm\nart.do\ncom.do\nedu.do\ngob.do\ngov.do\nmil.do\nnet.do\norg.do\nsld.do\nweb.do\nart.dz\n" +
  "asso.dz\ncom.dz\nedu.dz\ngov.dz\nnet.dz\norg.dz\npol.dz\nsoc.dz\ntm.dz\nabg.ec\nadm.ec\nagron.ec\narqt.ec\nart.ec\nbar.ec\nchef.ec\ncom.ec\ncont.ec\ncpa.ec\ncue.ec\ndent.ec\ndgn.ec\ndisco.ec\ndoc.ec\n" +
  "edu.ec\neng.ec\nesm.ec\nfin.ec\nfot.ec\ngal.ec\ngob.ec\ngov.ec\ngye.ec\nibr.ec\ninfo.ec\nk12.ec\nlat.ec\nloj.ec\nmed.ec\nmil.ec\nmktg.ec\nmon.ec\nnet.ec\nntr.ec\nodont.ec\norg.ec\npro.ec\nprof.ec\n" +
  "psic.ec\npsiq.ec\npub.ec\nrio.ec\nrrpp.ec\nsal.ec\ntech.ec\ntul.ec\ntur.ec\nuio.ec\nvet.ec\nxxx.ec\naip.ee\ncom.ee\nedu.ee\nfie.ee\ngov.ee\nlib.ee\nmed.ee\norg.ee\npri.ee\nriik.ee\nac.eg\ncom.eg\nedu.eg\n" +
  "eun.eg\ngov.eg\ninfo.eg\nme.eg\nmil.eg\nname.eg\nnet.eg\norg.eg\nsci.eg\nsport.eg\ntv.eg\n*.er\ncom.es\nedu.es\ngob.es\nnom.es\norg.es\nbiz.et\ncom.et\nedu.et\ngov.et\ninfo.et\nname.et\nnet.et\norg.et\n" +
  "aland.fi\nac.fj\nbiz.fj\ncom.fj\nedu.fj\ngov.fj\nid.fj\ninfo.fj\nmil.fj\nname.fj\nnet.fj\norg.fj\npro.fj\n*.fk\ncom.fm\nedu.fm\nnet.fm\norg.fm\nasso.fr\ncom.fr\ngouv.fr\nnom.fr\nprd.fr\ntm.fr\navoues.fr\n" +
  "cci.fr\ngreta.fr\nhuissier-justice.fr\nedu.gd\ngov.gd\ncom.ge\ncyb.ge\nedu.ge\ngov.ge\nllc.ge\nnet.ge\nonline.ge\norg.ge\npvt.ge\nschool.ge\ntnx.ge\nco.gg\nnet.gg\norg.gg\nbiz.gh\ncom.gh\nedu.gh\n" +
  "gov.gh\nmil.gh\nnet.gh\norg.gh\ncom.gi\nedu.gi\ngov.gi\nltd.gi\nmod.gi\norg.gi\nco.gl\ncom.gl\nedu.gl\nnet.gl\norg.gl\nac.gn\ncom.gn\nedu.gn\ngov.gn\nnet.gn\norg.gn\nasso.gp\ncom.gp\nedu.gp\nmobi.gp\n" +
  "net.gp\norg.gp\ncom.gr\nedu.gr\ngov.gr\nnet.gr\norg.gr\ncom.gt\nedu.gt\ngob.gt\nind.gt\nmil.gt\nnet.gt\norg.gt\ncom.gu\nedu.gu\ngov.gu\nguam.gu\ninfo.gu\nnet.gu\norg.gu\nweb.gu\nco.gy\ncom.gy\nedu.gy\n" +
  "gov.gy\nnet.gy\norg.gy\ncom.hk\nedu.hk\ngov.hk\nidv.hk\nnet.hk\norg.hk\n\u4e2a\u4eba.hk\n\u500b\u4eba.hk\n\u516c\u53f8.hk\n\u653f\u5e9c.hk\n\u654e\u80b2.hk\n\u6559\u80b2.hk\n\u7b87\u4eba.hk\n\u7d44\u7e54.hk\n\u7d44\u7ec7.hk\n\u7db2\u7d61.hk\n\u7db2\u7edc.hk\n\u7ec4\u7e54.hk\n\u7ec4\u7ec7.hk\n\u7f51\u7d61.hk\n\u7f51\u7edc.hk\ncom.hn\nedu.hn\ngob.hn\n" +
  "mil.hn\nnet.hn\norg.hn\ncom.hr\nfrom.hr\niz.hr\nname.hr\nadult.ht\nart.ht\nasso.ht\ncom.ht\ncoop.ht\nedu.ht\nfirm.ht\ngouv.ht\ninfo.ht\nmed.ht\nnet.ht\norg.ht\nperso.ht\npol.ht\npro.ht\nrel.ht\nshop.ht\n" +
  "2000.hu\nagrar.hu\nbolt.hu\ncasino.hu\ncity.hu\nco.hu\nerotica.hu\nerotika.hu\nfilm.hu\nforum.hu\ngames.hu\nhotel.hu\ninfo.hu\ningatlan.hu\njogasz.hu\nkonyvelo.hu\nlakas.hu\nmedia.hu\nnews.hu\n" +
  "org.hu\npriv.hu\nreklam.hu\nsex.hu\nshop.hu\nsport.hu\nsuli.hu\nszex.hu\ntm.hu\ntozsde.hu\nutazas.hu\nvideo.hu\nac.id\nai.id\nbiz.id\nco.id\ndesa.id\ngo.id\nkop.id\nmil.id\nmy.id\nnet.id\nor.id\n" +
  "ponpes.id\nsch.id\nweb.id\n\u1b29\u1b2e\u1b36.id\ngov.ie\nac.il\nco.il\ngov.il\nidf.il\nk12.il\nmuni.il\nnet.il\norg.il\n\u05d0\u05e7\u05d3\u05de\u05d9\u05d4.\u05d9\u05e9\u05e8\u05d0\u05dc\n\u05d9\u05e9\u05d5\u05d1.\u05d9\u05e9\u05e8\u05d0\u05dc\n\u05e6\u05d4\u05dc.\u05d9\u05e9\u05e8\u05d0\u05dc\n\u05de\u05de\u05e9\u05dc.\u05d9\u05e9\u05e8\u05d0\u05dc\nac.im\nco.im\nltd.co.im\nplc.co.im\ncom.im\n" +
  "net.im\norg.im\ntt.im\ntv.im\n5g.in\n6g.in\nac.in\naero.in\nai.in\nalumni.in\nam.in\nbank.in\nbihar.in\nbiz.in\nbusiness.in\nca.in\ncn.in\nco.in\ncom.in\ncoop.in\ncs.in\ndelhi.in\ndr.in\nedu.in\ner.in\n" +
  "fin.in\nfirm.in\ngen.in\ngov.in\ngujarat.in\nind.in\ninfo.in\nint.in\ninternet.in\nio.in\nme.in\nmil.in\nnet.in\nnic.in\norg.in\npg.in\npost.in\npro.in\nres.in\nschool.in\ntravel.in\ntv.in\nub.in\nuk.in\n" +
  "up.in\nus.in\neu.int\nco.io\ncom.io\nedu.io\ngov.io\nmil.io\nnet.io\nnom.io\norg.io\ncom.iq\nedu.iq\ngov.iq\nmil.iq\nnet.iq\norg.iq\nac.ir\nco.ir\ngov.ir\nid.ir\nnet.ir\norg.ir\nsch.ir\n\u0627\u06cc\u0631\u0627\u0646.ir\n\u0627\u064a\u0631\u0627\u0646.ir\n" +
  "edu.it\ngov.it\nabr.it\nabruzzo.it\naosta-valley.it\naostavalley.it\nbas.it\nbasilicata.it\ncal.it\ncalabria.it\ncam.it\ncampania.it\nemilia-romagna.it\nemiliaromagna.it\nemr.it\n" +
  "friuli-v-giulia.it\nfriuli-ve-giulia.it\nfriuli-vegiulia.it\nfriuli-venezia-giulia.it\nfriuli-veneziagiulia.it\nfriuli-vgiulia.it\nfriuliv-giulia.it\nfriulive-giulia.it\nfriulivegiulia.it\n" +
  "friulivenezia-giulia.it\nfriuliveneziagiulia.it\nfriulivgiulia.it\nfvg.it\nlaz.it\nlazio.it\nlig.it\nliguria.it\nlom.it\nlombardia.it\nlombardy.it\nlucania.it\nmar.it\nmarche.it\nmol.it\n" +
  "molise.it\npiedmont.it\npiemonte.it\npmn.it\npug.it\npuglia.it\nsar.it\nsardegna.it\nsardinia.it\nsic.it\nsicilia.it\nsicily.it\ntaa.it\ntos.it\ntoscana.it\ntrentin-sud-tirol.it\n" +
  "trentin-s\u00fcd-tirol.it\ntrentin-sudtirol.it\ntrentin-s\u00fcdtirol.it\ntrentin-sued-tirol.it\ntrentin-suedtirol.it\ntrentino-a-adige.it\ntrentino-aadige.it\ntrentino-alto-adige.it\n" +
  "trentino-altoadige.it\ntrentino-s-tirol.it\ntrentino-stirol.it\ntrentino-sud-tirol.it\ntrentino-s\u00fcd-tirol.it\ntrentino-sudtirol.it\ntrentino-s\u00fcdtirol.it\ntrentino-sued-tirol.it\n" +
  "trentino-suedtirol.it\ntrentinoa-adige.it\ntrentinoaadige.it\ntrentinoalto-adige.it\ntrentinoaltoadige.it\ntrentinos-tirol.it\ntrentinostirol.it\ntrentinosud-tirol.it\n" +
  "trentinos\u00fcd-tirol.it\ntrentinos\u00fcdtirol.it\ntrentinosued-tirol.it\ntrentinosuedtirol.it\ntrentinsud-tirol.it\ntrentins\u00fcd-tirol.it\ntrentinsudtirol.it\ntrentins\u00fcdtirol.it\n" +
  "trentinsued-tirol.it\ntrentinsuedtirol.it\ntuscany.it\numb.it\numbria.it\nval-d-aosta.it\nval-daosta.it\nvald-aosta.it\nvalle-aosta.it\nvalle-d-aosta.it\nvalle-daosta.it\nvalleaosta.it\n" +
  "valled-aosta.it\nvalledaosta.it\nvallee-aoste.it\nvall\u00e9e-aoste.it\nvallee-d-aoste.it\nvall\u00e9e-d-aoste.it\nvalleeaoste.it\nvall\u00e9eaoste.it\nvalleedaoste.it\nvall\u00e9edaoste.it\nvao.it\nvda.it\n" +
  "ven.it\nveneto.it\nag.it\nagrigento.it\nal.it\nalessandria.it\nalto-adige.it\naltoadige.it\nan.it\nancona.it\nandria-barletta-trani.it\nandria-trani-barletta.it\nandriabarlettatrani.it\n" +
  "andriatranibarletta.it\nao.it\naosta.it\naoste.it\nap.it\naq.it\nar.it\narezzo.it\nascoli-piceno.it\nascolipiceno.it\nasti.it\nat.it\nav.it\navellino.it\nba.it\nbalsan.it\nbalsan-sudtirol.it\n" +
  "balsan-s\u00fcdtirol.it\nbalsan-suedtirol.it\nbari.it\nbarletta-trani-andria.it\nbarlettatraniandria.it\nbelluno.it\nbenevento.it\nbergamo.it\nbg.it\nbi.it\nbiella.it\nbl.it\nbn.it\nbo.it\n" +
  "bologna.it\nbolzano.it\nbolzano-altoadige.it\nbozen.it\nbozen-sudtirol.it\nbozen-s\u00fcdtirol.it\nbozen-suedtirol.it\nbr.it\nbrescia.it\nbrindisi.it\nbs.it\nbt.it\nbulsan.it\nbulsan-sudtirol.it\n" +
  "bulsan-s\u00fcdtirol.it\nbulsan-suedtirol.it\nbz.it\nca.it\ncagliari.it\ncaltanissetta.it\ncampidano-medio.it\ncampidanomedio.it\ncampobasso.it\ncarbonia-iglesias.it\ncarboniaiglesias.it\n" +
  "carrara-massa.it\ncarraramassa.it\ncaserta.it\ncatania.it\ncatanzaro.it\ncb.it\nce.it\ncesena-forli.it\ncesena-forl\u00ec.it\ncesenaforli.it\ncesenaforl\u00ec.it\nch.it\nchieti.it\nci.it\ncl.it\ncn.it\n" +
  "co.it\ncomo.it\ncosenza.it\ncr.it\ncremona.it\ncrotone.it\ncs.it\nct.it\ncuneo.it\ncz.it\ndell-ogliastra.it\ndellogliastra.it\nen.it\nenna.it\nfc.it\nfe.it\nfermo.it\nferrara.it\nfg.it\nfi.it\n" +
  "firenze.it\nflorence.it\nfm.it\nfoggia.it\nforli-cesena.it\nforl\u00ec-cesena.it\nforlicesena.it\nforl\u00eccesena.it\nfr.it\nfrosinone.it\nge.it\ngenoa.it\ngenova.it\ngo.it\ngorizia.it\ngr.it\ngrosseto.it\n" +
  "iglesias-carbonia.it\niglesiascarbonia.it\nim.it\nimperia.it\nis.it\nisernia.it\nkr.it\nla-spezia.it\nlaquila.it\nlaspezia.it\nlatina.it\nlc.it\nle.it\nlecce.it\nlecco.it\nli.it\nlivorno.it\nlo.it\n" +
  "lodi.it\nlt.it\nlu.it\nlucca.it\nmacerata.it\nmantova.it\nmassa-carrara.it\nmassacarrara.it\nmatera.it\nmb.it\nmc.it\nme.it\nmedio-campidano.it\nmediocampidano.it\nmessina.it\nmi.it\nmilan.it\n" +
  "milano.it\nmn.it\nmo.it\nmodena.it\nmonza.it\nmonza-brianza.it\nmonza-e-della-brianza.it\nmonzabrianza.it\nmonzaebrianza.it\nmonzaedellabrianza.it\nms.it\nmt.it\nna.it\nnaples.it\nnapoli.it\n" +
  "no.it\nnovara.it\nnu.it\nnuoro.it\nog.it\nogliastra.it\nolbia-tempio.it\nolbiatempio.it\nor.it\noristano.it\not.it\npa.it\npadova.it\npadua.it\npalermo.it\nparma.it\npavia.it\npc.it\npd.it\npe.it\n" +
  "perugia.it\npesaro-urbino.it\npesarourbino.it\npescara.it\npg.it\npi.it\npiacenza.it\npisa.it\npistoia.it\npn.it\npo.it\npordenone.it\npotenza.it\npr.it\nprato.it\npt.it\npu.it\npv.it\npz.it\nra.it\n" +
  "ragusa.it\nravenna.it\nrc.it\nre.it\nreggio-calabria.it\nreggio-emilia.it\nreggiocalabria.it\nreggioemilia.it\nrg.it\nri.it\nrieti.it\nrimini.it\nrm.it\nrn.it\nro.it\nroma.it\nrome.it\nrovigo.it\n" +
  "sa.it\nsalerno.it\nsassari.it\nsavona.it\nsi.it\nsiena.it\nsiracusa.it\nso.it\nsondrio.it\nsp.it\nsr.it\nss.it\nsu.it\nsud-sardegna.it\nsudsardegna.it\ns\u00fcdtirol.it\nsuedtirol.it\nsv.it\nta.it\n" +
  "taranto.it\nte.it\ntempio-olbia.it\ntempioolbia.it\nteramo.it\nterni.it\ntn.it\nto.it\ntorino.it\ntp.it\ntr.it\ntrani-andria-barletta.it\ntrani-barletta-andria.it\ntraniandriabarletta.it\n" +
  "tranibarlettaandria.it\ntrapani.it\ntrentino.it\ntrento.it\ntreviso.it\ntrieste.it\nts.it\nturin.it\ntv.it\nud.it\nudine.it\nurbino-pesaro.it\nurbinopesaro.it\nva.it\nvarese.it\nvb.it\nvc.it\n" +
  "ve.it\nvenezia.it\nvenice.it\nverbania.it\nverbano-cusio-ossola.it\nvercelli.it\nverona.it\nvi.it\nvibo-valentia.it\nvibovalentia.it\nvicenza.it\nviterbo.it\nvr.it\nvs.it\nvt.it\nvv.it\nco.je\n" +
  "net.je\norg.je\n*.jm\nagri.jo\nai.jo\ncom.jo\nedu.jo\neng.jo\nfm.jo\ngov.jo\nmil.jo\nnet.jo\norg.jo\nper.jo\nphd.jo\nsch.jo\ntv.jo\nac.jp\nad.jp\nco.jp\ned.jp\ngo.jp\ngr.jp\nlg.jp\nne.jp\nor.jp\naichi.jp\n" +
  "akita.jp\naomori.jp\nchiba.jp\nehime.jp\nfukui.jp\nfukuoka.jp\nfukushima.jp\ngifu.jp\ngunma.jp\nhiroshima.jp\nhokkaido.jp\nhyogo.jp\nibaraki.jp\nishikawa.jp\niwate.jp\nkagawa.jp\nkagoshima.jp\n" +
  "kanagawa.jp\nkochi.jp\nkumamoto.jp\nkyoto.jp\nmie.jp\nmiyagi.jp\nmiyazaki.jp\nnagano.jp\nnagasaki.jp\nnara.jp\nniigata.jp\noita.jp\nokayama.jp\nokinawa.jp\nosaka.jp\nsaga.jp\nsaitama.jp\nshiga.jp\n" +
  "shimane.jp\nshizuoka.jp\ntochigi.jp\ntokushima.jp\ntokyo.jp\ntottori.jp\ntoyama.jp\nwakayama.jp\nyamagata.jp\nyamaguchi.jp\nyamanashi.jp\n\u4e09\u91cd.jp\n\u4eac\u90fd.jp\n\u4f50\u8cc0.jp\n\u5175\u5eab.jp\n\u5317\u6d77\u9053.jp\n\u5343\u8449.jp\n\u548c\u6b4c\u5c71.jp\n\u57fc\u7389.jp\n" +
  "\u5927\u5206.jp\n\u5927\u962a.jp\n\u5948\u826f.jp\n\u5bae\u57ce.jp\n\u5bae\u5d0e.jp\n\u5bcc\u5c71.jp\n\u5c71\u53e3.jp\n\u5c71\u5f62.jp\n\u5c71\u68a8.jp\n\u5c90\u961c.jp\n\u5ca1\u5c71.jp\n\u5ca9\u624b.jp\n\u5cf6\u6839.jp\n\u5e83\u5cf6.jp\n\u5fb3\u5cf6.jp\n\u611b\u5a9b.jp\n\u611b\u77e5.jp\n\u65b0\u6f5f.jp\n\u6771\u4eac.jp\n\u6803\u6728.jp\n\u6c96\u7e04.jp\n\u6ecb\u8cc0.jp\n\u718a\u672c.jp\n\u77f3\u5ddd.jp\n\u795e\u5948\u5ddd.jp\n\u798f\u4e95.jp\n\u798f\u5ca1.jp\n\u798f\u5cf6.jp\n\u79cb\u7530.jp\n" +
  "\u7fa4\u99ac.jp\n\u8328\u57ce.jp\n\u9577\u5d0e.jp\n\u9577\u91ce.jp\n\u9752\u68ee.jp\n\u9759\u5ca1.jp\n\u9999\u5ddd.jp\n\u9ad8\u77e5.jp\n\u9ce5\u53d6.jp\n\u9e7f\u5150\u5cf6.jp\n*.kawasaki.jp\n!city.kawasaki.jp\n*.kitakyushu.jp\n!city.kitakyushu.jp\n*.kobe.jp\n!city.kobe.jp\n*.nagoya.jp\n" +
  "!city.nagoya.jp\n*.sapporo.jp\n!city.sapporo.jp\n*.sendai.jp\n!city.sendai.jp\n*.yokohama.jp\n!city.yokohama.jp\naisai.aichi.jp\nama.aichi.jp\nanjo.aichi.jp\nasuke.aichi.jp\nchiryu.aichi.jp\n" +
  "chita.aichi.jp\nfuso.aichi.jp\ngamagori.aichi.jp\nhanda.aichi.jp\nhazu.aichi.jp\nhekinan.aichi.jp\nhigashiura.aichi.jp\nichinomiya.aichi.jp\ninazawa.aichi.jp\ninuyama.aichi.jp\n" +
  "isshiki.aichi.jp\niwakura.aichi.jp\nkanie.aichi.jp\nkariya.aichi.jp\nkasugai.aichi.jp\nkira.aichi.jp\nkiyosu.aichi.jp\nkomaki.aichi.jp\nkonan.aichi.jp\nkota.aichi.jp\nmihama.aichi.jp\n" +
  "miyoshi.aichi.jp\nnishio.aichi.jp\nnisshin.aichi.jp\nobu.aichi.jp\noguchi.aichi.jp\noharu.aichi.jp\nokazaki.aichi.jp\nowariasahi.aichi.jp\nseto.aichi.jp\nshikatsu.aichi.jp\n" +
  "shinshiro.aichi.jp\nshitara.aichi.jp\ntahara.aichi.jp\ntakahama.aichi.jp\ntobishima.aichi.jp\ntoei.aichi.jp\ntogo.aichi.jp\ntokai.aichi.jp\ntokoname.aichi.jp\ntoyoake.aichi.jp\n" +
  "toyohashi.aichi.jp\ntoyokawa.aichi.jp\ntoyone.aichi.jp\ntoyota.aichi.jp\ntsushima.aichi.jp\nyatomi.aichi.jp\nakita.akita.jp\ndaisen.akita.jp\nfujisato.akita.jp\ngojome.akita.jp\n" +
  "hachirogata.akita.jp\nhappou.akita.jp\nhigashinaruse.akita.jp\nhonjo.akita.jp\nhonjyo.akita.jp\nikawa.akita.jp\nkamikoani.akita.jp\nkamioka.akita.jp\nkatagami.akita.jp\nkazuno.akita.jp\n" +
  "kitaakita.akita.jp\nkosaka.akita.jp\nkyowa.akita.jp\nmisato.akita.jp\nmitane.akita.jp\nmoriyoshi.akita.jp\nnikaho.akita.jp\nnoshiro.akita.jp\nodate.akita.jp\noga.akita.jp\nogata.akita.jp\n" +
  "semboku.akita.jp\nyokote.akita.jp\nyurihonjo.akita.jp\naomori.aomori.jp\ngonohe.aomori.jp\nhachinohe.aomori.jp\nhashikami.aomori.jp\nhiranai.aomori.jp\nhirosaki.aomori.jp\n" +
  "itayanagi.aomori.jp\nkuroishi.aomori.jp\nmisawa.aomori.jp\nmutsu.aomori.jp\nnakadomari.aomori.jp\nnoheji.aomori.jp\noirase.aomori.jp\nowani.aomori.jp\nrokunohe.aomori.jp\nsannohe.aomori.jp\n" +
  "shichinohe.aomori.jp\nshingo.aomori.jp\ntakko.aomori.jp\ntowada.aomori.jp\ntsugaru.aomori.jp\ntsuruta.aomori.jp\nabiko.chiba.jp\nasahi.chiba.jp\nchonan.chiba.jp\nchosei.chiba.jp\n" +
  "choshi.chiba.jp\nchuo.chiba.jp\nfunabashi.chiba.jp\nfuttsu.chiba.jp\nhanamigawa.chiba.jp\nichihara.chiba.jp\nichikawa.chiba.jp\nichinomiya.chiba.jp\ninzai.chiba.jp\nisumi.chiba.jp\n" +
  "kamagaya.chiba.jp\nkamogawa.chiba.jp\nkashiwa.chiba.jp\nkatori.chiba.jp\nkatsuura.chiba.jp\nkimitsu.chiba.jp\nkisarazu.chiba.jp\nkozaki.chiba.jp\nkujukuri.chiba.jp\nkyonan.chiba.jp\n" +
  "matsudo.chiba.jp\nmidori.chiba.jp\nmihama.chiba.jp\nminamiboso.chiba.jp\nmobara.chiba.jp\nmutsuzawa.chiba.jp\nnagara.chiba.jp\nnagareyama.chiba.jp\nnarashino.chiba.jp\nnarita.chiba.jp\n" +
  "noda.chiba.jp\noamishirasato.chiba.jp\nomigawa.chiba.jp\nonjuku.chiba.jp\notaki.chiba.jp\nsakae.chiba.jp\nsakura.chiba.jp\nshimofusa.chiba.jp\nshirako.chiba.jp\nshiroi.chiba.jp\n" +
  "shisui.chiba.jp\nsodegaura.chiba.jp\nsosa.chiba.jp\ntako.chiba.jp\ntateyama.chiba.jp\ntogane.chiba.jp\ntohnosho.chiba.jp\ntomisato.chiba.jp\nurayasu.chiba.jp\nyachimata.chiba.jp\n" +
  "yachiyo.chiba.jp\nyokaichiba.chiba.jp\nyokoshibahikari.chiba.jp\nyotsukaido.chiba.jp\nainan.ehime.jp\nhonai.ehime.jp\nikata.ehime.jp\nimabari.ehime.jp\niyo.ehime.jp\nkamijima.ehime.jp\n" +
  "kihoku.ehime.jp\nkumakogen.ehime.jp\nmasaki.ehime.jp\nmatsuno.ehime.jp\nmatsuyama.ehime.jp\nnamikata.ehime.jp\nniihama.ehime.jp\nozu.ehime.jp\nsaijo.ehime.jp\nseiyo.ehime.jp\n" +
  "shikokuchuo.ehime.jp\ntobe.ehime.jp\ntoon.ehime.jp\nuchiko.ehime.jp\nuwajima.ehime.jp\nyawatahama.ehime.jp\nechizen.fukui.jp\neiheiji.fukui.jp\nfukui.fukui.jp\nikeda.fukui.jp\n" +
  "katsuyama.fukui.jp\nmihama.fukui.jp\nminamiechizen.fukui.jp\nobama.fukui.jp\nohi.fukui.jp\nono.fukui.jp\nsabae.fukui.jp\nsakai.fukui.jp\ntakahama.fukui.jp\ntsuruga.fukui.jp\nwakasa.fukui.jp\n" +
  "ashiya.fukuoka.jp\nbuzen.fukuoka.jp\nchikugo.fukuoka.jp\nchikuho.fukuoka.jp\nchikujo.fukuoka.jp\nchikushino.fukuoka.jp\nchikuzen.fukuoka.jp\nchuo.fukuoka.jp\ndazaifu.fukuoka.jp\n" +
  "fukuchi.fukuoka.jp\nhakata.fukuoka.jp\nhigashi.fukuoka.jp\nhirokawa.fukuoka.jp\nhisayama.fukuoka.jp\niizuka.fukuoka.jp\ninatsuki.fukuoka.jp\nkaho.fukuoka.jp\nkasuga.fukuoka.jp\n" +
  "kasuya.fukuoka.jp\nkawara.fukuoka.jp\nkeisen.fukuoka.jp\nkoga.fukuoka.jp\nkurate.fukuoka.jp\nkurogi.fukuoka.jp\nkurume.fukuoka.jp\nminami.fukuoka.jp\nmiyako.fukuoka.jp\nmiyama.fukuoka.jp\n" +
  "miyawaka.fukuoka.jp\nmizumaki.fukuoka.jp\nmunakata.fukuoka.jp\nnakagawa.fukuoka.jp\nnakama.fukuoka.jp\nnishi.fukuoka.jp\nnogata.fukuoka.jp\nogori.fukuoka.jp\nokagaki.fukuoka.jp\n" +
  "okawa.fukuoka.jp\noki.fukuoka.jp\nomuta.fukuoka.jp\nonga.fukuoka.jp\nonojo.fukuoka.jp\noto.fukuoka.jp\nsaigawa.fukuoka.jp\nsasaguri.fukuoka.jp\nshingu.fukuoka.jp\nshinyoshitomi.fukuoka.jp\n" +
  "shonai.fukuoka.jp\nsoeda.fukuoka.jp\nsue.fukuoka.jp\ntachiarai.fukuoka.jp\ntagawa.fukuoka.jp\ntakata.fukuoka.jp\ntoho.fukuoka.jp\ntoyotsu.fukuoka.jp\ntsuiki.fukuoka.jp\nukiha.fukuoka.jp\n" +
  "umi.fukuoka.jp\nusui.fukuoka.jp\nyamada.fukuoka.jp\nyame.fukuoka.jp\nyanagawa.fukuoka.jp\nyukuhashi.fukuoka.jp\naizubange.fukushima.jp\naizumisato.fukushima.jp\naizuwakamatsu.fukushima.jp\n" +
  "asakawa.fukushima.jp\nbandai.fukushima.jp\ndate.fukushima.jp\nfukushima.fukushima.jp\nfurudono.fukushima.jp\nfutaba.fukushima.jp\nhanawa.fukushima.jp\nhigashi.fukushima.jp\n" +
  "hirata.fukushima.jp\nhirono.fukushima.jp\niitate.fukushima.jp\ninawashiro.fukushima.jp\nishikawa.fukushima.jp\niwaki.fukushima.jp\nizumizaki.fukushima.jp\nkagamiishi.fukushima.jp\n" +
  "kaneyama.fukushima.jp\nkawamata.fukushima.jp\nkitakata.fukushima.jp\nkitashiobara.fukushima.jp\nkoori.fukushima.jp\nkoriyama.fukushima.jp\nkunimi.fukushima.jp\nmiharu.fukushima.jp\n" +
  "mishima.fukushima.jp\nnamie.fukushima.jp\nnango.fukushima.jp\nnishiaizu.fukushima.jp\nnishigo.fukushima.jp\nokuma.fukushima.jp\nomotego.fukushima.jp\nono.fukushima.jp\notama.fukushima.jp\n" +
  "samegawa.fukushima.jp\nshimogo.fukushima.jp\nshirakawa.fukushima.jp\nshowa.fukushima.jp\nsoma.fukushima.jp\nsukagawa.fukushima.jp\ntaishin.fukushima.jp\ntamakawa.fukushima.jp\n" +
  "tanagura.fukushima.jp\ntenei.fukushima.jp\nyabuki.fukushima.jp\nyamato.fukushima.jp\nyamatsuri.fukushima.jp\nyanaizu.fukushima.jp\nyugawa.fukushima.jp\nanpachi.gifu.jp\nena.gifu.jp\n" +
  "gifu.gifu.jp\nginan.gifu.jp\ngodo.gifu.jp\ngujo.gifu.jp\nhashima.gifu.jp\nhichiso.gifu.jp\nhida.gifu.jp\nhigashishirakawa.gifu.jp\nibigawa.gifu.jp\nikeda.gifu.jp\nkakamigahara.gifu.jp\n" +
  "kani.gifu.jp\nkasahara.gifu.jp\nkasamatsu.gifu.jp\nkawaue.gifu.jp\nkitagata.gifu.jp\nmino.gifu.jp\nminokamo.gifu.jp\nmitake.gifu.jp\nmizunami.gifu.jp\nmotosu.gifu.jp\nnakatsugawa.gifu.jp\n" +
  "ogaki.gifu.jp\nsakahogi.gifu.jp\nseki.gifu.jp\nsekigahara.gifu.jp\nshirakawa.gifu.jp\ntajimi.gifu.jp\ntakayama.gifu.jp\ntarui.gifu.jp\ntoki.gifu.jp\ntomika.gifu.jp\nwanouchi.gifu.jp\n" +
  "yamagata.gifu.jp\nyaotsu.gifu.jp\nyoro.gifu.jp\nannaka.gunma.jp\nchiyoda.gunma.jp\nfujioka.gunma.jp\nhigashiagatsuma.gunma.jp\nisesaki.gunma.jp\nitakura.gunma.jp\nkanna.gunma.jp\n" +
  "kanra.gunma.jp\nkatashina.gunma.jp\nkawaba.gunma.jp\nkiryu.gunma.jp\nkusatsu.gunma.jp\nmaebashi.gunma.jp\nmeiwa.gunma.jp\nmidori.gunma.jp\nminakami.gunma.jp\nnaganohara.gunma.jp\n" +
  "nakanojo.gunma.jp\nnanmoku.gunma.jp\nnumata.gunma.jp\noizumi.gunma.jp\nora.gunma.jp\nota.gunma.jp\nshibukawa.gunma.jp\nshimonita.gunma.jp\nshinto.gunma.jp\nshowa.gunma.jp\ntakasaki.gunma.jp\n" +
  "takayama.gunma.jp\ntamamura.gunma.jp\ntatebayashi.gunma.jp\ntomioka.gunma.jp\ntsukiyono.gunma.jp\ntsumagoi.gunma.jp\nueno.gunma.jp\nyoshioka.gunma.jp\nasaminami.hiroshima.jp\n" +
  "daiwa.hiroshima.jp\netajima.hiroshima.jp\nfuchu.hiroshima.jp\nfukuyama.hiroshima.jp\nhatsukaichi.hiroshima.jp\nhigashihiroshima.hiroshima.jp\nhongo.hiroshima.jp\n" +
  "jinsekikogen.hiroshima.jp\nkaita.hiroshima.jp\nkui.hiroshima.jp\nkumano.hiroshima.jp\nkure.hiroshima.jp\nmihara.hiroshima.jp\nmiyoshi.hiroshima.jp\nnaka.hiroshima.jp\n" +
  "onomichi.hiroshima.jp\nosakikamijima.hiroshima.jp\notake.hiroshima.jp\nsaka.hiroshima.jp\nsera.hiroshima.jp\nseranishi.hiroshima.jp\nshinichi.hiroshima.jp\nshobara.hiroshima.jp\n" +
  "takehara.hiroshima.jp\nabashiri.hokkaido.jp\nabira.hokkaido.jp\naibetsu.hokkaido.jp\nakabira.hokkaido.jp\nakkeshi.hokkaido.jp\nasahikawa.hokkaido.jp\nashibetsu.hokkaido.jp\n" +
  "ashoro.hokkaido.jp\nassabu.hokkaido.jp\natsuma.hokkaido.jp\nbibai.hokkaido.jp\nbiei.hokkaido.jp\nbifuka.hokkaido.jp\nbihoro.hokkaido.jp\nbiratori.hokkaido.jp\nchippubetsu.hokkaido.jp\n" +
  "chitose.hokkaido.jp\ndate.hokkaido.jp\nebetsu.hokkaido.jp\nembetsu.hokkaido.jp\neniwa.hokkaido.jp\nerimo.hokkaido.jp\nesan.hokkaido.jp\nesashi.hokkaido.jp\nfukagawa.hokkaido.jp\n" +
  "fukushima.hokkaido.jp\nfurano.hokkaido.jp\nfurubira.hokkaido.jp\nhaboro.hokkaido.jp\nhakodate.hokkaido.jp\nhamatonbetsu.hokkaido.jp\nhidaka.hokkaido.jp\nhigashikagura.hokkaido.jp\n" +
  "higashikawa.hokkaido.jp\nhiroo.hokkaido.jp\nhokuryu.hokkaido.jp\nhokuto.hokkaido.jp\nhonbetsu.hokkaido.jp\nhorokanai.hokkaido.jp\nhoronobe.hokkaido.jp\nikeda.hokkaido.jp\n" +
  "imakane.hokkaido.jp\nishikari.hokkaido.jp\niwamizawa.hokkaido.jp\niwanai.hokkaido.jp\nkamifurano.hokkaido.jp\nkamikawa.hokkaido.jp\nkamishihoro.hokkaido.jp\nkamisunagawa.hokkaido.jp\n" +
  "kamoenai.hokkaido.jp\nkayabe.hokkaido.jp\nkembuchi.hokkaido.jp\nkikonai.hokkaido.jp\nkimobetsu.hokkaido.jp\nkitahiroshima.hokkaido.jp\nkitami.hokkaido.jp\nkiyosato.hokkaido.jp\n" +
  "koshimizu.hokkaido.jp\nkunneppu.hokkaido.jp\nkuriyama.hokkaido.jp\nkuromatsunai.hokkaido.jp\nkushiro.hokkaido.jp\nkutchan.hokkaido.jp\nkyowa.hokkaido.jp\nmashike.hokkaido.jp\n" +
  "matsumae.hokkaido.jp\nmikasa.hokkaido.jp\nminamifurano.hokkaido.jp\nmombetsu.hokkaido.jp\nmoseushi.hokkaido.jp\nmukawa.hokkaido.jp\nmuroran.hokkaido.jp\nnaie.hokkaido.jp\n" +
  "nakagawa.hokkaido.jp\nnakasatsunai.hokkaido.jp\nnakatombetsu.hokkaido.jp\nnanae.hokkaido.jp\nnanporo.hokkaido.jp\nnayoro.hokkaido.jp\nnemuro.hokkaido.jp\nniikappu.hokkaido.jp\n" +
  "niki.hokkaido.jp\nnishiokoppe.hokkaido.jp\nnoboribetsu.hokkaido.jp\nnumata.hokkaido.jp\nobihiro.hokkaido.jp\nobira.hokkaido.jp\noketo.hokkaido.jp\nokoppe.hokkaido.jp\notaru.hokkaido.jp\n" +
  "otobe.hokkaido.jp\notofuke.hokkaido.jp\notoineppu.hokkaido.jp\noumu.hokkaido.jp\nozora.hokkaido.jp\npippu.hokkaido.jp\nrankoshi.hokkaido.jp\nrebun.hokkaido.jp\nrikubetsu.hokkaido.jp\n" +
  "rishiri.hokkaido.jp\nrishirifuji.hokkaido.jp\nsaroma.hokkaido.jp\nsarufutsu.hokkaido.jp\nshakotan.hokkaido.jp\nshari.hokkaido.jp\nshibecha.hokkaido.jp\nshibetsu.hokkaido.jp\n" +
  "shikabe.hokkaido.jp\nshikaoi.hokkaido.jp\nshimamaki.hokkaido.jp\nshimizu.hokkaido.jp\nshimokawa.hokkaido.jp\nshinshinotsu.hokkaido.jp\nshintoku.hokkaido.jp\nshiranuka.hokkaido.jp\n" +
  "shiraoi.hokkaido.jp\nshiriuchi.hokkaido.jp\nsobetsu.hokkaido.jp\nsunagawa.hokkaido.jp\ntaiki.hokkaido.jp\ntakasu.hokkaido.jp\ntakikawa.hokkaido.jp\ntakinoue.hokkaido.jp\n" +
  "teshikaga.hokkaido.jp\ntobetsu.hokkaido.jp\ntohma.hokkaido.jp\ntomakomai.hokkaido.jp\ntomari.hokkaido.jp\ntoya.hokkaido.jp\ntoyako.hokkaido.jp\ntoyotomi.hokkaido.jp\ntoyoura.hokkaido.jp\n" +
  "tsubetsu.hokkaido.jp\ntsukigata.hokkaido.jp\nurakawa.hokkaido.jp\nurausu.hokkaido.jp\nuryu.hokkaido.jp\nutashinai.hokkaido.jp\nwakkanai.hokkaido.jp\nwassamu.hokkaido.jp\n" +
  "yakumo.hokkaido.jp\nyoichi.hokkaido.jp\naioi.hyogo.jp\nakashi.hyogo.jp\nako.hyogo.jp\namagasaki.hyogo.jp\naogaki.hyogo.jp\nasago.hyogo.jp\nashiya.hyogo.jp\nawaji.hyogo.jp\nfukusaki.hyogo.jp\n" +
  "goshiki.hyogo.jp\nharima.hyogo.jp\nhimeji.hyogo.jp\nichikawa.hyogo.jp\ninagawa.hyogo.jp\nitami.hyogo.jp\nkakogawa.hyogo.jp\nkamigori.hyogo.jp\nkamikawa.hyogo.jp\nkasai.hyogo.jp\n" +
  "kasuga.hyogo.jp\nkawanishi.hyogo.jp\nmiki.hyogo.jp\nminamiawaji.hyogo.jp\nnishinomiya.hyogo.jp\nnishiwaki.hyogo.jp\nono.hyogo.jp\nsanda.hyogo.jp\nsannan.hyogo.jp\nsasayama.hyogo.jp\n" +
  "sayo.hyogo.jp\nshingu.hyogo.jp\nshinonsen.hyogo.jp\nshiso.hyogo.jp\nsumoto.hyogo.jp\ntaishi.hyogo.jp\ntaka.hyogo.jp\ntakarazuka.hyogo.jp\ntakasago.hyogo.jp\ntakino.hyogo.jp\ntamba.hyogo.jp\n" +
  "tatsuno.hyogo.jp\ntoyooka.hyogo.jp\nyabu.hyogo.jp\nyashiro.hyogo.jp\nyoka.hyogo.jp\nyokawa.hyogo.jp\nami.ibaraki.jp\nasahi.ibaraki.jp\nbando.ibaraki.jp\nchikusei.ibaraki.jp\n" +
  "daigo.ibaraki.jp\nfujishiro.ibaraki.jp\nhitachi.ibaraki.jp\nhitachinaka.ibaraki.jp\nhitachiomiya.ibaraki.jp\nhitachiota.ibaraki.jp\nibaraki.ibaraki.jp\nina.ibaraki.jp\ninashiki.ibaraki.jp\n" +
  "itako.ibaraki.jp\niwama.ibaraki.jp\njoso.ibaraki.jp\nkamisu.ibaraki.jp\nkasama.ibaraki.jp\nkashima.ibaraki.jp\nkasumigaura.ibaraki.jp\nkoga.ibaraki.jp\nmiho.ibaraki.jp\nmito.ibaraki.jp\n" +
  "moriya.ibaraki.jp\nnaka.ibaraki.jp\nnamegata.ibaraki.jp\noarai.ibaraki.jp\nogawa.ibaraki.jp\nomitama.ibaraki.jp\nryugasaki.ibaraki.jp\nsakai.ibaraki.jp\nsakuragawa.ibaraki.jp\n" +
  "shimodate.ibaraki.jp\nshimotsuma.ibaraki.jp\nshirosato.ibaraki.jp\nsowa.ibaraki.jp\nsuifu.ibaraki.jp\ntakahagi.ibaraki.jp\ntamatsukuri.ibaraki.jp\ntokai.ibaraki.jp\ntomobe.ibaraki.jp\n" +
  "tone.ibaraki.jp\ntoride.ibaraki.jp\ntsuchiura.ibaraki.jp\ntsukuba.ibaraki.jp\nuchihara.ibaraki.jp\nushiku.ibaraki.jp\nyachiyo.ibaraki.jp\nyamagata.ibaraki.jp\nyawara.ibaraki.jp\n" +
  "yuki.ibaraki.jp\nanamizu.ishikawa.jp\nhakui.ishikawa.jp\nhakusan.ishikawa.jp\nkaga.ishikawa.jp\nkahoku.ishikawa.jp\nkanazawa.ishikawa.jp\nkawakita.ishikawa.jp\nkomatsu.ishikawa.jp\n" +
  "nakanoto.ishikawa.jp\nnanao.ishikawa.jp\nnomi.ishikawa.jp\nnonoichi.ishikawa.jp\nnoto.ishikawa.jp\nshika.ishikawa.jp\nsuzu.ishikawa.jp\ntsubata.ishikawa.jp\ntsurugi.ishikawa.jp\n" +
  "uchinada.ishikawa.jp\nwajima.ishikawa.jp\nfudai.iwate.jp\nfujisawa.iwate.jp\nhanamaki.iwate.jp\nhiraizumi.iwate.jp\nhirono.iwate.jp\nichinohe.iwate.jp\nichinoseki.iwate.jp\n" +
  "iwaizumi.iwate.jp\niwate.iwate.jp\njoboji.iwate.jp\nkamaishi.iwate.jp\nkanegasaki.iwate.jp\nkarumai.iwate.jp\nkawai.iwate.jp\nkitakami.iwate.jp\nkuji.iwate.jp\nkunohe.iwate.jp\n" +
  "kuzumaki.iwate.jp\nmiyako.iwate.jp\nmizusawa.iwate.jp\nmorioka.iwate.jp\nninohe.iwate.jp\nnoda.iwate.jp\nofunato.iwate.jp\noshu.iwate.jp\notsuchi.iwate.jp\nrikuzentakata.iwate.jp\n" +
  "shiwa.iwate.jp\nshizukuishi.iwate.jp\nsumita.iwate.jp\ntanohata.iwate.jp\ntono.iwate.jp\nyahaba.iwate.jp\nyamada.iwate.jp\nayagawa.kagawa.jp\nhigashikagawa.kagawa.jp\nkanonji.kagawa.jp\n" +
  "kotohira.kagawa.jp\nmanno.kagawa.jp\nmarugame.kagawa.jp\nmitoyo.kagawa.jp\nnaoshima.kagawa.jp\nsanuki.kagawa.jp\ntadotsu.kagawa.jp\ntakamatsu.kagawa.jp\ntonosho.kagawa.jp\n" +
  "uchinomi.kagawa.jp\nutazu.kagawa.jp\nzentsuji.kagawa.jp\nakune.kagoshima.jp\namami.kagoshima.jp\nhioki.kagoshima.jp\nisa.kagoshima.jp\nisen.kagoshima.jp\nizumi.kagoshima.jp\n" +
  "kagoshima.kagoshima.jp\nkanoya.kagoshima.jp\nkawanabe.kagoshima.jp\nkinko.kagoshima.jp\nkouyama.kagoshima.jp\nmakurazaki.kagoshima.jp\nmatsumoto.kagoshima.jp\nminamitane.kagoshima.jp\n" +
  "nakatane.kagoshima.jp\nnishinoomote.kagoshima.jp\nsatsumasendai.kagoshima.jp\nsoo.kagoshima.jp\ntarumizu.kagoshima.jp\nyusui.kagoshima.jp\naikawa.kanagawa.jp\natsugi.kanagawa.jp\n" +
  "ayase.kanagawa.jp\nchigasaki.kanagawa.jp\nebina.kanagawa.jp\nfujisawa.kanagawa.jp\nhadano.kanagawa.jp\nhakone.kanagawa.jp\nhiratsuka.kanagawa.jp\nisehara.kanagawa.jp\nkaisei.kanagawa.jp\n" +
  "kamakura.kanagawa.jp\nkiyokawa.kanagawa.jp\nmatsuda.kanagawa.jp\nminamiashigara.kanagawa.jp\nmiura.kanagawa.jp\nnakai.kanagawa.jp\nninomiya.kanagawa.jp\nodawara.kanagawa.jp\n" +
  "oi.kanagawa.jp\noiso.kanagawa.jp\nsagamihara.kanagawa.jp\nsamukawa.kanagawa.jp\ntsukui.kanagawa.jp\nyamakita.kanagawa.jp\nyamato.kanagawa.jp\nyokosuka.kanagawa.jp\nyugawara.kanagawa.jp\n" +
  "zama.kanagawa.jp\nzushi.kanagawa.jp\naki.kochi.jp\ngeisei.kochi.jp\nhidaka.kochi.jp\nhigashitsuno.kochi.jp\nino.kochi.jp\nkagami.kochi.jp\nkami.kochi.jp\nkitagawa.kochi.jp\nkochi.kochi.jp\n" +
  "mihara.kochi.jp\nmotoyama.kochi.jp\nmuroto.kochi.jp\nnahari.kochi.jp\nnakamura.kochi.jp\nnankoku.kochi.jp\nnishitosa.kochi.jp\nniyodogawa.kochi.jp\nochi.kochi.jp\nokawa.kochi.jp\n" +
  "otoyo.kochi.jp\notsuki.kochi.jp\nsakawa.kochi.jp\nsukumo.kochi.jp\nsusaki.kochi.jp\ntosa.kochi.jp\ntosashimizu.kochi.jp\ntoyo.kochi.jp\ntsuno.kochi.jp\numaji.kochi.jp\nyasuda.kochi.jp\n" +
  "yusuhara.kochi.jp\namakusa.kumamoto.jp\narao.kumamoto.jp\naso.kumamoto.jp\nchoyo.kumamoto.jp\ngyokuto.kumamoto.jp\nkamiamakusa.kumamoto.jp\nkikuchi.kumamoto.jp\nkumamoto.kumamoto.jp\n" +
  "mashiki.kumamoto.jp\nmifune.kumamoto.jp\nminamata.kumamoto.jp\nminamioguni.kumamoto.jp\nnagasu.kumamoto.jp\nnishihara.kumamoto.jp\noguni.kumamoto.jp\nozu.kumamoto.jp\nsumoto.kumamoto.jp\n" +
  "takamori.kumamoto.jp\nuki.kumamoto.jp\nuto.kumamoto.jp\nyamaga.kumamoto.jp\nyamato.kumamoto.jp\nyatsushiro.kumamoto.jp\nayabe.kyoto.jp\nfukuchiyama.kyoto.jp\nhigashiyama.kyoto.jp\n" +
  "ide.kyoto.jp\nine.kyoto.jp\njoyo.kyoto.jp\nkameoka.kyoto.jp\nkamo.kyoto.jp\nkita.kyoto.jp\nkizu.kyoto.jp\nkumiyama.kyoto.jp\nkyotamba.kyoto.jp\nkyotanabe.kyoto.jp\nkyotango.kyoto.jp\n" +
  "maizuru.kyoto.jp\nminami.kyoto.jp\nminamiyamashiro.kyoto.jp\nmiyazu.kyoto.jp\nmuko.kyoto.jp\nnagaokakyo.kyoto.jp\nnakagyo.kyoto.jp\nnantan.kyoto.jp\noyamazaki.kyoto.jp\nsakyo.kyoto.jp\n" +
  "seika.kyoto.jp\ntanabe.kyoto.jp\nuji.kyoto.jp\nujitawara.kyoto.jp\nwazuka.kyoto.jp\nyamashina.kyoto.jp\nyawata.kyoto.jp\nasahi.mie.jp\ninabe.mie.jp\nise.mie.jp\nkameyama.mie.jp\n" +
  "kawagoe.mie.jp\nkiho.mie.jp\nkisosaki.mie.jp\nkiwa.mie.jp\nkomono.mie.jp\nkumano.mie.jp\nkuwana.mie.jp\nmatsusaka.mie.jp\nmeiwa.mie.jp\nmihama.mie.jp\nminamiise.mie.jp\nmisugi.mie.jp\n" +
  "miyama.mie.jp\nnabari.mie.jp\nshima.mie.jp\nsuzuka.mie.jp\ntado.mie.jp\ntaiki.mie.jp\ntaki.mie.jp\ntamaki.mie.jp\ntoba.mie.jp\ntsu.mie.jp\nudono.mie.jp\nureshino.mie.jp\nwatarai.mie.jp\n" +
  "yokkaichi.mie.jp\nfurukawa.miyagi.jp\nhigashimatsushima.miyagi.jp\nishinomaki.miyagi.jp\niwanuma.miyagi.jp\nkakuda.miyagi.jp\nkami.miyagi.jp\nkawasaki.miyagi.jp\nmarumori.miyagi.jp\n" +
  "matsushima.miyagi.jp\nminamisanriku.miyagi.jp\nmisato.miyagi.jp\nmurata.miyagi.jp\nnatori.miyagi.jp\nogawara.miyagi.jp\nohira.miyagi.jp\nonagawa.miyagi.jp\nosaki.miyagi.jp\nrifu.miyagi.jp\n" +
  "semine.miyagi.jp\nshibata.miyagi.jp\nshichikashuku.miyagi.jp\nshikama.miyagi.jp\nshiogama.miyagi.jp\nshiroishi.miyagi.jp\ntagajo.miyagi.jp\ntaiwa.miyagi.jp\ntome.miyagi.jp\n" +
  "tomiya.miyagi.jp\nwakuya.miyagi.jp\nwatari.miyagi.jp\nyamamoto.miyagi.jp\nzao.miyagi.jp\naya.miyazaki.jp\nebino.miyazaki.jp\ngokase.miyazaki.jp\nhyuga.miyazaki.jp\nkadogawa.miyazaki.jp\n" +
  "kawaminami.miyazaki.jp\nkijo.miyazaki.jp\nkitagawa.miyazaki.jp\nkitakata.miyazaki.jp\nkitaura.miyazaki.jp\nkobayashi.miyazaki.jp\nkunitomi.miyazaki.jp\nkushima.miyazaki.jp\n" +
  "mimata.miyazaki.jp\nmiyakonojo.miyazaki.jp\nmiyazaki.miyazaki.jp\nmorotsuka.miyazaki.jp\nnichinan.miyazaki.jp\nnishimera.miyazaki.jp\nnobeoka.miyazaki.jp\nsaito.miyazaki.jp\n" +
  "shiiba.miyazaki.jp\nshintomi.miyazaki.jp\ntakaharu.miyazaki.jp\ntakanabe.miyazaki.jp\ntakazaki.miyazaki.jp\ntsuno.miyazaki.jp\nachi.nagano.jp\nagematsu.nagano.jp\nanan.nagano.jp\n" +
  "aoki.nagano.jp\nasahi.nagano.jp\nazumino.nagano.jp\nchikuhoku.nagano.jp\nchikuma.nagano.jp\nchino.nagano.jp\nfujimi.nagano.jp\nhakuba.nagano.jp\nhara.nagano.jp\nhiraya.nagano.jp\n" +
  "iida.nagano.jp\niijima.nagano.jp\niiyama.nagano.jp\niizuna.nagano.jp\nikeda.nagano.jp\nikusaka.nagano.jp\nina.nagano.jp\nkaruizawa.nagano.jp\nkawakami.nagano.jp\nkiso.nagano.jp\n" +
  "kisofukushima.nagano.jp\nkitaaiki.nagano.jp\nkomagane.nagano.jp\nkomoro.nagano.jp\nmatsukawa.nagano.jp\nmatsumoto.nagano.jp\nmiasa.nagano.jp\nminamiaiki.nagano.jp\nminamimaki.nagano.jp\n" +
  "minamiminowa.nagano.jp\nminowa.nagano.jp\nmiyada.nagano.jp\nmiyota.nagano.jp\nmochizuki.nagano.jp\nnagano.nagano.jp\nnagawa.nagano.jp\nnagiso.nagano.jp\nnakagawa.nagano.jp\n" +
  "nakano.nagano.jp\nnozawaonsen.nagano.jp\nobuse.nagano.jp\nogawa.nagano.jp\nokaya.nagano.jp\nomachi.nagano.jp\nomi.nagano.jp\nookuwa.nagano.jp\nooshika.nagano.jp\notaki.nagano.jp\n" +
  "otari.nagano.jp\nsakae.nagano.jp\nsakaki.nagano.jp\nsaku.nagano.jp\nsakuho.nagano.jp\nshimosuwa.nagano.jp\nshinanomachi.nagano.jp\nshiojiri.nagano.jp\nsuwa.nagano.jp\nsuzaka.nagano.jp\n" +
  "takagi.nagano.jp\ntakamori.nagano.jp\ntakayama.nagano.jp\ntateshina.nagano.jp\ntatsuno.nagano.jp\ntogakushi.nagano.jp\ntogura.nagano.jp\ntomi.nagano.jp\nueda.nagano.jp\nwada.nagano.jp\n" +
  "yamagata.nagano.jp\nyamanouchi.nagano.jp\nyasaka.nagano.jp\nyasuoka.nagano.jp\nchijiwa.nagasaki.jp\nfutsu.nagasaki.jp\ngoto.nagasaki.jp\nhasami.nagasaki.jp\nhirado.nagasaki.jp\n" +
  "iki.nagasaki.jp\nisahaya.nagasaki.jp\nkawatana.nagasaki.jp\nkuchinotsu.nagasaki.jp\nmatsuura.nagasaki.jp\nnagasaki.nagasaki.jp\nobama.nagasaki.jp\nomura.nagasaki.jp\noseto.nagasaki.jp\n" +
  "saikai.nagasaki.jp\nsasebo.nagasaki.jp\nseihi.nagasaki.jp\nshimabara.nagasaki.jp\nshinkamigoto.nagasaki.jp\ntogitsu.nagasaki.jp\ntsushima.nagasaki.jp\nunzen.nagasaki.jp\nando.nara.jp\n" +
  "gose.nara.jp\nheguri.nara.jp\nhigashiyoshino.nara.jp\nikaruga.nara.jp\nikoma.nara.jp\nkamikitayama.nara.jp\nkanmaki.nara.jp\nkashiba.nara.jp\nkashihara.nara.jp\nkatsuragi.nara.jp\n" +
  "kawai.nara.jp\nkawakami.nara.jp\nkawanishi.nara.jp\nkoryo.nara.jp\nkurotaki.nara.jp\nmitsue.nara.jp\nmiyake.nara.jp\nnara.nara.jp\nnosegawa.nara.jp\noji.nara.jp\nouda.nara.jp\noyodo.nara.jp\n" +
  "sakurai.nara.jp\nsango.nara.jp\nshimoichi.nara.jp\nshimokitayama.nara.jp\nshinjo.nara.jp\nsoni.nara.jp\ntakatori.nara.jp\ntawaramoto.nara.jp\ntenkawa.nara.jp\ntenri.nara.jp\nuda.nara.jp\n" +
  "yamatokoriyama.nara.jp\nyamatotakada.nara.jp\nyamazoe.nara.jp\nyoshino.nara.jp\naga.niigata.jp\nagano.niigata.jp\ngosen.niigata.jp\nitoigawa.niigata.jp\nizumozaki.niigata.jp\n" +
  "joetsu.niigata.jp\nkamo.niigata.jp\nkariwa.niigata.jp\nkashiwazaki.niigata.jp\nminamiuonuma.niigata.jp\nmitsuke.niigata.jp\nmuika.niigata.jp\nmurakami.niigata.jp\nmyoko.niigata.jp\n" +
  "nagaoka.niigata.jp\nniigata.niigata.jp\nojiya.niigata.jp\nomi.niigata.jp\nsado.niigata.jp\nsanjo.niigata.jp\nseiro.niigata.jp\nseirou.niigata.jp\nsekikawa.niigata.jp\nshibata.niigata.jp\n" +
  "tagami.niigata.jp\ntainai.niigata.jp\ntochio.niigata.jp\ntokamachi.niigata.jp\ntsubame.niigata.jp\ntsunan.niigata.jp\nuonuma.niigata.jp\nyahiko.niigata.jp\nyoita.niigata.jp\n" +
  "yuzawa.niigata.jp\nbeppu.oita.jp\nbungoono.oita.jp\nbungotakada.oita.jp\nhasama.oita.jp\nhiji.oita.jp\nhimeshima.oita.jp\nhita.oita.jp\nkamitsue.oita.jp\nkokonoe.oita.jp\nkuju.oita.jp\n" +
  "kunisaki.oita.jp\nkusu.oita.jp\noita.oita.jp\nsaiki.oita.jp\ntaketa.oita.jp\ntsukumi.oita.jp\nusa.oita.jp\nusuki.oita.jp\nyufu.oita.jp\nakaiwa.okayama.jp\nasakuchi.okayama.jp\n" +
  "bizen.okayama.jp\nhayashima.okayama.jp\nibara.okayama.jp\nkagamino.okayama.jp\nkasaoka.okayama.jp\nkibichuo.okayama.jp\nkumenan.okayama.jp\nkurashiki.okayama.jp\nmaniwa.okayama.jp\n" +
  "misaki.okayama.jp\nnagi.okayama.jp\nniimi.okayama.jp\nnishiawakura.okayama.jp\nokayama.okayama.jp\nsatosho.okayama.jp\nsetouchi.okayama.jp\nshinjo.okayama.jp\nshoo.okayama.jp\n" +
  "soja.okayama.jp\ntakahashi.okayama.jp\ntamano.okayama.jp\ntsuyama.okayama.jp\nwake.okayama.jp\nyakage.okayama.jp\naguni.okinawa.jp\nginowan.okinawa.jp\nginoza.okinawa.jp\n" +
  "gushikami.okinawa.jp\nhaebaru.okinawa.jp\nhigashi.okinawa.jp\nhirara.okinawa.jp\niheya.okinawa.jp\nishigaki.okinawa.jp\nishikawa.okinawa.jp\nitoman.okinawa.jp\nizena.okinawa.jp\n" +
  "kadena.okinawa.jp\nkin.okinawa.jp\nkitadaito.okinawa.jp\nkitanakagusuku.okinawa.jp\nkumejima.okinawa.jp\nkunigami.okinawa.jp\nminamidaito.okinawa.jp\nmotobu.okinawa.jp\nnago.okinawa.jp\n" +
  "naha.okinawa.jp\nnakagusuku.okinawa.jp\nnakijin.okinawa.jp\nnanjo.okinawa.jp\nnishihara.okinawa.jp\nogimi.okinawa.jp\nokinawa.okinawa.jp\nonna.okinawa.jp\nshimoji.okinawa.jp\n" +
  "taketomi.okinawa.jp\ntarama.okinawa.jp\ntokashiki.okinawa.jp\ntomigusuku.okinawa.jp\ntonaki.okinawa.jp\nurasoe.okinawa.jp\nuruma.okinawa.jp\nyaese.okinawa.jp\nyomitan.okinawa.jp\n" +
  "yonabaru.okinawa.jp\nyonaguni.okinawa.jp\nzamami.okinawa.jp\nabeno.osaka.jp\nchihayaakasaka.osaka.jp\nchuo.osaka.jp\ndaito.osaka.jp\nfujiidera.osaka.jp\nhabikino.osaka.jp\nhannan.osaka.jp\n" +
  "higashiosaka.osaka.jp\nhigashisumiyoshi.osaka.jp\nhigashiyodogawa.osaka.jp\nhirakata.osaka.jp\nibaraki.osaka.jp\nikeda.osaka.jp\nizumi.osaka.jp\nizumiotsu.osaka.jp\nizumisano.osaka.jp\n" +
  "kadoma.osaka.jp\nkaizuka.osaka.jp\nkanan.osaka.jp\nkashiwara.osaka.jp\nkatano.osaka.jp\nkawachinagano.osaka.jp\nkishiwada.osaka.jp\nkita.osaka.jp\nkumatori.osaka.jp\nmatsubara.osaka.jp\n" +
  "minato.osaka.jp\nminoh.osaka.jp\nmisaki.osaka.jp\nmoriguchi.osaka.jp\nneyagawa.osaka.jp\nnishi.osaka.jp\nnose.osaka.jp\nosakasayama.osaka.jp\nsakai.osaka.jp\nsayama.osaka.jp\n" +
  "sennan.osaka.jp\nsettsu.osaka.jp\nshijonawate.osaka.jp\nshimamoto.osaka.jp\nsuita.osaka.jp\ntadaoka.osaka.jp\ntaishi.osaka.jp\ntajiri.osaka.jp\ntakaishi.osaka.jp\ntakatsuki.osaka.jp\n" +
  "tondabayashi.osaka.jp\ntoyonaka.osaka.jp\ntoyono.osaka.jp\nyao.osaka.jp\nariake.saga.jp\narita.saga.jp\nfukudomi.saga.jp\ngenkai.saga.jp\nhamatama.saga.jp\nhizen.saga.jp\nimari.saga.jp\n" +
  "kamimine.saga.jp\nkanzaki.saga.jp\nkaratsu.saga.jp\nkashima.saga.jp\nkitagata.saga.jp\nkitahata.saga.jp\nkiyama.saga.jp\nkouhoku.saga.jp\nkyuragi.saga.jp\nnishiarita.saga.jp\nogi.saga.jp\n" +
  "omachi.saga.jp\nouchi.saga.jp\nsaga.saga.jp\nshiroishi.saga.jp\ntaku.saga.jp\ntara.saga.jp\ntosu.saga.jp\nyoshinogari.saga.jp\narakawa.saitama.jp\nasaka.saitama.jp\nchichibu.saitama.jp\n" +
  "fujimi.saitama.jp\nfujimino.saitama.jp\nfukaya.saitama.jp\nhanno.saitama.jp\nhanyu.saitama.jp\nhasuda.saitama.jp\nhatogaya.saitama.jp\nhatoyama.saitama.jp\nhidaka.saitama.jp\n" +
  "higashichichibu.saitama.jp\nhigashimatsuyama.saitama.jp\nhonjo.saitama.jp\nina.saitama.jp\niruma.saitama.jp\niwatsuki.saitama.jp\nkamiizumi.saitama.jp\nkamikawa.saitama.jp\n" +
  "kamisato.saitama.jp\nkasukabe.saitama.jp\nkawagoe.saitama.jp\nkawaguchi.saitama.jp\nkawajima.saitama.jp\nkazo.saitama.jp\nkitamoto.saitama.jp\nkoshigaya.saitama.jp\nkounosu.saitama.jp\n" +
  "kuki.saitama.jp\nkumagaya.saitama.jp\nmatsubushi.saitama.jp\nminano.saitama.jp\nmisato.saitama.jp\nmiyashiro.saitama.jp\nmiyoshi.saitama.jp\nmoroyama.saitama.jp\nnagatoro.saitama.jp\n" +
  "namegawa.saitama.jp\nniiza.saitama.jp\nogano.saitama.jp\nogawa.saitama.jp\nogose.saitama.jp\nokegawa.saitama.jp\nomiya.saitama.jp\notaki.saitama.jp\nranzan.saitama.jp\nryokami.saitama.jp\n" +
  "saitama.saitama.jp\nsakado.saitama.jp\nsatte.saitama.jp\nsayama.saitama.jp\nshiki.saitama.jp\nshiraoka.saitama.jp\nsoka.saitama.jp\nsugito.saitama.jp\ntoda.saitama.jp\ntokigawa.saitama.jp\n" +
  "tokorozawa.saitama.jp\ntsurugashima.saitama.jp\nurawa.saitama.jp\nwarabi.saitama.jp\nyashio.saitama.jp\nyokoze.saitama.jp\nyono.saitama.jp\nyorii.saitama.jp\nyoshida.saitama.jp\n" +
  "yoshikawa.saitama.jp\nyoshimi.saitama.jp\naisho.shiga.jp\ngamo.shiga.jp\nhigashiomi.shiga.jp\nhikone.shiga.jp\nkoka.shiga.jp\nkonan.shiga.jp\nkosei.shiga.jp\nkoto.shiga.jp\nkusatsu.shiga.jp\n" +
  "maibara.shiga.jp\nmoriyama.shiga.jp\nnagahama.shiga.jp\nnishiazai.shiga.jp\nnotogawa.shiga.jp\nomihachiman.shiga.jp\notsu.shiga.jp\nritto.shiga.jp\nryuoh.shiga.jp\ntakashima.shiga.jp\n" +
  "takatsuki.shiga.jp\ntorahime.shiga.jp\ntoyosato.shiga.jp\nyasu.shiga.jp\nakagi.shimane.jp\nama.shimane.jp\ngotsu.shimane.jp\nhamada.shimane.jp\nhigashiizumo.shimane.jp\nhikawa.shimane.jp\n" +
  "hikimi.shimane.jp\nizumo.shimane.jp\nkakinoki.shimane.jp\nmasuda.shimane.jp\nmatsue.shimane.jp\nmisato.shimane.jp\nnishinoshima.shimane.jp\nohda.shimane.jp\nokinoshima.shimane.jp\n" +
  "okuizumo.shimane.jp\nshimane.shimane.jp\ntamayu.shimane.jp\ntsuwano.shimane.jp\nunnan.shimane.jp\nyakumo.shimane.jp\nyasugi.shimane.jp\nyatsuka.shimane.jp\narai.shizuoka.jp\n" +
  "atami.shizuoka.jp\nfuji.shizuoka.jp\nfujieda.shizuoka.jp\nfujikawa.shizuoka.jp\nfujinomiya.shizuoka.jp\nfukuroi.shizuoka.jp\ngotemba.shizuoka.jp\nhaibara.shizuoka.jp\n" +
  "hamamatsu.shizuoka.jp\nhigashiizu.shizuoka.jp\nito.shizuoka.jp\niwata.shizuoka.jp\nizu.shizuoka.jp\nizunokuni.shizuoka.jp\nkakegawa.shizuoka.jp\nkannami.shizuoka.jp\nkawanehon.shizuoka.jp\n" +
  "kawazu.shizuoka.jp\nkikugawa.shizuoka.jp\nkosai.shizuoka.jp\nmakinohara.shizuoka.jp\nmatsuzaki.shizuoka.jp\nminamiizu.shizuoka.jp\nmishima.shizuoka.jp\nmorimachi.shizuoka.jp\n" +
  "nishiizu.shizuoka.jp\nnumazu.shizuoka.jp\nomaezaki.shizuoka.jp\nshimada.shizuoka.jp\nshimizu.shizuoka.jp\nshimoda.shizuoka.jp\nshizuoka.shizuoka.jp\nsusono.shizuoka.jp\nyaizu.shizuoka.jp\n" +
  "yoshida.shizuoka.jp\nashikaga.tochigi.jp\nbato.tochigi.jp\nhaga.tochigi.jp\nichikai.tochigi.jp\niwafune.tochigi.jp\nkaminokawa.tochigi.jp\nkanuma.tochigi.jp\nkarasuyama.tochigi.jp\n" +
  "kuroiso.tochigi.jp\nmashiko.tochigi.jp\nmibu.tochigi.jp\nmoka.tochigi.jp\nmotegi.tochigi.jp\nnasu.tochigi.jp\nnasushiobara.tochigi.jp\nnikko.tochigi.jp\nnishikata.tochigi.jp\n" +
  "nogi.tochigi.jp\nohira.tochigi.jp\nohtawara.tochigi.jp\noyama.tochigi.jp\nsakura.tochigi.jp\nsano.tochigi.jp\nshimotsuke.tochigi.jp\nshioya.tochigi.jp\ntakanezawa.tochigi.jp\n" +
  "tochigi.tochigi.jp\ntsuga.tochigi.jp\nujiie.tochigi.jp\nutsunomiya.tochigi.jp\nyaita.tochigi.jp\naizumi.tokushima.jp\nanan.tokushima.jp\nichiba.tokushima.jp\nitano.tokushima.jp\n" +
  "kainan.tokushima.jp\nkomatsushima.tokushima.jp\nmatsushige.tokushima.jp\nmima.tokushima.jp\nminami.tokushima.jp\nmiyoshi.tokushima.jp\nmugi.tokushima.jp\nnakagawa.tokushima.jp\n" +
  "naruto.tokushima.jp\nsanagochi.tokushima.jp\nshishikui.tokushima.jp\ntokushima.tokushima.jp\nwajiki.tokushima.jp\nadachi.tokyo.jp\nakiruno.tokyo.jp\nakishima.tokyo.jp\naogashima.tokyo.jp\n" +
  "arakawa.tokyo.jp\nbunkyo.tokyo.jp\nchiyoda.tokyo.jp\nchofu.tokyo.jp\nchuo.tokyo.jp\nedogawa.tokyo.jp\nfuchu.tokyo.jp\nfussa.tokyo.jp\nhachijo.tokyo.jp\nhachioji.tokyo.jp\nhamura.tokyo.jp\n" +
  "higashikurume.tokyo.jp\nhigashimurayama.tokyo.jp\nhigashiyamato.tokyo.jp\nhino.tokyo.jp\nhinode.tokyo.jp\nhinohara.tokyo.jp\ninagi.tokyo.jp\nitabashi.tokyo.jp\nkatsushika.tokyo.jp\n" +
  "kita.tokyo.jp\nkiyose.tokyo.jp\nkodaira.tokyo.jp\nkoganei.tokyo.jp\nkokubunji.tokyo.jp\nkomae.tokyo.jp\nkoto.tokyo.jp\nkouzushima.tokyo.jp\nkunitachi.tokyo.jp\nmachida.tokyo.jp\n" +
  "meguro.tokyo.jp\nminato.tokyo.jp\nmitaka.tokyo.jp\nmizuho.tokyo.jp\nmusashimurayama.tokyo.jp\nmusashino.tokyo.jp\nnakano.tokyo.jp\nnerima.tokyo.jp\nogasawara.tokyo.jp\nokutama.tokyo.jp\n" +
  "ome.tokyo.jp\noshima.tokyo.jp\nota.tokyo.jp\nsetagaya.tokyo.jp\nshibuya.tokyo.jp\nshinagawa.tokyo.jp\nshinjuku.tokyo.jp\nsuginami.tokyo.jp\nsumida.tokyo.jp\ntachikawa.tokyo.jp\n" +
  "taito.tokyo.jp\ntama.tokyo.jp\ntoshima.tokyo.jp\nchizu.tottori.jp\nhino.tottori.jp\nkawahara.tottori.jp\nkoge.tottori.jp\nkotoura.tottori.jp\nmisasa.tottori.jp\nnanbu.tottori.jp\n" +
  "nichinan.tottori.jp\nsakaiminato.tottori.jp\ntottori.tottori.jp\nwakasa.tottori.jp\nyazu.tottori.jp\nyonago.tottori.jp\nasahi.toyama.jp\nfuchu.toyama.jp\nfukumitsu.toyama.jp\n" +
  "funahashi.toyama.jp\nhimi.toyama.jp\nimizu.toyama.jp\ninami.toyama.jp\njohana.toyama.jp\nkamiichi.toyama.jp\nkurobe.toyama.jp\nnakaniikawa.toyama.jp\nnamerikawa.toyama.jp\nnanto.toyama.jp\n" +
  "nyuzen.toyama.jp\noyabe.toyama.jp\ntaira.toyama.jp\ntakaoka.toyama.jp\ntateyama.toyama.jp\ntoga.toyama.jp\ntonami.toyama.jp\ntoyama.toyama.jp\nunazuki.toyama.jp\nuozu.toyama.jp\n" +
  "yamada.toyama.jp\narida.wakayama.jp\naridagawa.wakayama.jp\ngobo.wakayama.jp\nhashimoto.wakayama.jp\nhidaka.wakayama.jp\nhirogawa.wakayama.jp\ninami.wakayama.jp\niwade.wakayama.jp\n" +
  "kainan.wakayama.jp\nkamitonda.wakayama.jp\nkatsuragi.wakayama.jp\nkimino.wakayama.jp\nkinokawa.wakayama.jp\nkitayama.wakayama.jp\nkoya.wakayama.jp\nkoza.wakayama.jp\nkozagawa.wakayama.jp\n" +
  "kudoyama.wakayama.jp\nkushimoto.wakayama.jp\nmihama.wakayama.jp\nmisato.wakayama.jp\nnachikatsuura.wakayama.jp\nshingu.wakayama.jp\nshirahama.wakayama.jp\ntaiji.wakayama.jp\n" +
  "tanabe.wakayama.jp\nwakayama.wakayama.jp\nyuasa.wakayama.jp\nyura.wakayama.jp\nasahi.yamagata.jp\nfunagata.yamagata.jp\nhigashine.yamagata.jp\niide.yamagata.jp\nkahoku.yamagata.jp\n" +
  "kaminoyama.yamagata.jp\nkaneyama.yamagata.jp\nkawanishi.yamagata.jp\nmamurogawa.yamagata.jp\nmikawa.yamagata.jp\nmurayama.yamagata.jp\nnagai.yamagata.jp\nnakayama.yamagata.jp\n" +
  "nanyo.yamagata.jp\nnishikawa.yamagata.jp\nobanazawa.yamagata.jp\noe.yamagata.jp\noguni.yamagata.jp\nohkura.yamagata.jp\noishida.yamagata.jp\nsagae.yamagata.jp\nsakata.yamagata.jp\n" +
  "sakegawa.yamagata.jp\nshinjo.yamagata.jp\nshirataka.yamagata.jp\nshonai.yamagata.jp\ntakahata.yamagata.jp\ntendo.yamagata.jp\ntozawa.yamagata.jp\ntsuruoka.yamagata.jp\n" +
  "yamagata.yamagata.jp\nyamanobe.yamagata.jp\nyonezawa.yamagata.jp\nyuza.yamagata.jp\nabu.yamaguchi.jp\nhagi.yamaguchi.jp\nhikari.yamaguchi.jp\nhofu.yamaguchi.jp\niwakuni.yamaguchi.jp\n" +
  "kudamatsu.yamaguchi.jp\nmitou.yamaguchi.jp\nnagato.yamaguchi.jp\noshima.yamaguchi.jp\nshimonoseki.yamaguchi.jp\nshunan.yamaguchi.jp\ntabuse.yamaguchi.jp\ntokuyama.yamaguchi.jp\n" +
  "toyota.yamaguchi.jp\nube.yamaguchi.jp\nyuu.yamaguchi.jp\nchuo.yamanashi.jp\ndoshi.yamanashi.jp\nfuefuki.yamanashi.jp\nfujikawa.yamanashi.jp\nfujikawaguchiko.yamanashi.jp\n" +
  "fujiyoshida.yamanashi.jp\nhayakawa.yamanashi.jp\nhokuto.yamanashi.jp\nichikawamisato.yamanashi.jp\nkai.yamanashi.jp\nkofu.yamanashi.jp\nkoshu.yamanashi.jp\nkosuge.yamanashi.jp\n" +
  "minami-alps.yamanashi.jp\nminobu.yamanashi.jp\nnakamichi.yamanashi.jp\nnanbu.yamanashi.jp\nnarusawa.yamanashi.jp\nnirasaki.yamanashi.jp\nnishikatsura.yamanashi.jp\noshino.yamanashi.jp\n" +
  "otsuki.yamanashi.jp\nshowa.yamanashi.jp\ntabayama.yamanashi.jp\ntsuru.yamanashi.jp\nuenohara.yamanashi.jp\nyamanakako.yamanashi.jp\nyamanashi.yamanashi.jp\nac.ke\nco.ke\ngo.ke\ninfo.ke\n" +
  "me.ke\nmobi.ke\nne.ke\nor.ke\nsc.ke\ncom.kg\nedu.kg\ngov.kg\nmil.kg\nnet.kg\norg.kg\ncom.kh\nedu.kh\ngov.kh\nnet.kh\norg.kh\nbiz.ki\ncom.ki\nedu.ki\ngov.ki\ninfo.ki\nnet.ki\norg.ki\nass.km\ncom.km\nedu.km\n" +
  "gov.km\nmil.km\nnom.km\norg.km\nprd.km\ntm.km\nasso.km\ncoop.km\ngouv.km\nmedecin.km\nnotaires.km\npharmaciens.km\npresse.km\nveterinaire.km\nedu.kn\ngov.kn\nnet.kn\norg.kn\ncom.kp\nedu.kp\ngov.kp\n" +
  "org.kp\nrep.kp\ntra.kp\nac.kr\nai.kr\nco.kr\nes.kr\ngo.kr\nhs.kr\nio.kr\nit.kr\nkg.kr\nme.kr\nmil.kr\nms.kr\nne.kr\nor.kr\npe.kr\nre.kr\nsc.kr\nbusan.kr\nchungbuk.kr\nchungnam.kr\ndaegu.kr\ndaejeon.kr\n" +
  "gangwon.kr\ngwangju.kr\ngyeongbuk.kr\ngyeonggi.kr\ngyeongnam.kr\nincheon.kr\njeju.kr\njeonbuk.kr\njeonnam.kr\nseoul.kr\nulsan.kr\ncom.kw\nedu.kw\nemb.kw\ngov.kw\nind.kw\nnet.kw\norg.kw\ncom.ky\n" +
  "edu.ky\nnet.ky\norg.ky\ncom.kz\nedu.kz\ngov.kz\nmil.kz\nnet.kz\norg.kz\ncom.la\nedu.la\ngov.la\ninfo.la\nint.la\nnet.la\norg.la\nper.la\ncom.lb\nedu.lb\ngov.lb\nnet.lb\norg.lb\nco.lc\ncom.lc\nedu.lc\n" +
  "gov.lc\nnet.lc\norg.lc\nac.lk\nassn.lk\ncom.lk\nedu.lk\ngov.lk\ngrp.lk\nhotel.lk\nint.lk\nltd.lk\nnet.lk\nngo.lk\norg.lk\nsch.lk\nsoc.lk\nweb.lk\ncom.lr\nedu.lr\ngov.lr\nnet.lr\norg.lr\nac.ls\nbiz.ls\n" +
  "co.ls\nedu.ls\ngov.ls\ninfo.ls\nnet.ls\norg.ls\nsc.ls\ngov.lt\nasn.lv\ncom.lv\nconf.lv\nedu.lv\ngov.lv\nid.lv\nmil.lv\nnet.lv\norg.lv\ncom.ly\nedu.ly\ngov.ly\nid.ly\nmed.ly\nnet.ly\norg.ly\nplc.ly\nsch.ly\n" +
  "ac.ma\nco.ma\ngov.ma\nnet.ma\norg.ma\npress.ma\nasso.mc\ntm.mc\nac.me\nco.me\nedu.me\ngov.me\nits.me\nnet.me\norg.me\npriv.me\nco.mg\ncom.mg\nedu.mg\ngov.mg\nmil.mg\nnom.mg\norg.mg\nprd.mg\ncom.mk\nedu.mk\n" +
  "gov.mk\ninf.mk\nname.mk\nnet.mk\norg.mk\nac.ml\nart.ml\nasso.ml\ncom.ml\nedu.ml\ngouv.ml\ngov.ml\ninfo.ml\ninst.ml\nnet.ml\norg.ml\npr.ml\npresse.ml\n*.mm\nedu.mn\ngov.mn\norg.mn\ncom.mo\nedu.mo\ngov.mo\n" +
  "net.mo\norg.mo\ngov.mr\ncom.ms\nedu.ms\ngov.ms\nnet.ms\norg.ms\ncom.mt\nedu.mt\nnet.mt\norg.mt\nac.mu\nco.mu\ncom.mu\ngov.mu\nnet.mu\nor.mu\norg.mu\naero.mv\nbiz.mv\ncom.mv\ncoop.mv\nedu.mv\ngov.mv\n" +
  "info.mv\nint.mv\nmil.mv\nmuseum.mv\nname.mv\nnet.mv\norg.mv\npro.mv\nac.mw\nbiz.mw\nco.mw\ncom.mw\ncoop.mw\nedu.mw\ngov.mw\nint.mw\nnet.mw\norg.mw\ncom.mx\nedu.mx\ngob.mx\nnet.mx\norg.mx\nbiz.my\ncom.my\n" +
  "edu.my\ngov.my\nmil.my\nname.my\nnet.my\norg.my\nac.mz\nadv.mz\nco.mz\nedu.mz\ngov.mz\nmil.mz\nnet.mz\norg.mz\nalt.na\nco.na\ncom.na\ngov.na\nnet.na\norg.na\nasso.nc\nnom.nc\narts.nf\ncom.nf\nfirm.nf\n" +
  "info.nf\nnet.nf\nother.nf\nper.nf\nrec.nf\nstore.nf\nweb.nf\ncom.ng\nedu.ng\ngov.ng\ni.ng\nmil.ng\nmobi.ng\nname.ng\nnet.ng\norg.ng\nsch.ng\nac.ni\nbiz.ni\nco.ni\ncom.ni\nedu.ni\ngob.ni\nin.ni\ninfo.ni\n" +
  "int.ni\nmil.ni\nnet.ni\nnom.ni\norg.ni\nweb.ni\nfhs.no\nfolkebibl.no\nfylkesbibl.no\ngielda.no\nherad.no\nidrett.no\nkommune.no\nmuseum.no\npriv.no\nsuohkan.no\ntjielte.no\nuenorge.no\nvgs.no\n" +
  "dep.no\nmil.no\nstat.no\naa.no\nah.no\nbu.no\nfm.no\nhl.no\nhm.no\njan-mayen.no\nmr.no\nnl.no\nnt.no\nof.no\nol.no\noslo.no\nrl.no\nsf.no\nst.no\nsvalbard.no\ntm.no\ntr.no\nva.no\nvf.no\ngs.aa.no\n" +
  "gs.ah.no\ngs.bu.no\ngs.fm.no\ngs.hl.no\ngs.hm.no\ngs.jan-mayen.no\ngs.mr.no\ngs.nl.no\ngs.nt.no\ngs.of.no\ngs.ol.no\ngs.oslo.no\ngs.rl.no\ngs.sf.no\ngs.st.no\ngs.svalbard.no\ngs.tm.no\ngs.tr.no\n" +
  "gs.va.no\ngs.vf.no\nakrehamn.no\n\u00e5krehamn.no\nalgard.no\n\u00e5lg\u00e5rd.no\narna.no\nbronnoysund.no\nbr\u00f8nn\u00f8ysund.no\nbrumunddal.no\nbryne.no\ndrobak.no\ndr\u00f8bak.no\negersund.no\nfetsund.no\nfloro.no\n" +
  "flor\u00f8.no\nfredrikstad.no\nhokksund.no\nhonefoss.no\nh\u00f8nefoss.no\njessheim.no\njorpeland.no\nj\u00f8rpeland.no\nkirkenes.no\nkopervik.no\nkrokstadelva.no\nlangevag.no\nlangev\u00e5g.no\nleirvik.no\n" +
  "mjondalen.no\nmj\u00f8ndalen.no\nmo-i-rana.no\nmosjoen.no\nmosj\u00f8en.no\nnesoddtangen.no\norkanger.no\nosoyro.no\nos\u00f8yro.no\nraholt.no\nr\u00e5holt.no\nsandnessjoen.no\nsandnessj\u00f8en.no\nskedsmokorset.no\n" +
  "slattum.no\nspjelkavik.no\nstathelle.no\nstavern.no\nstjordalshalsen.no\nstj\u00f8rdalshalsen.no\ntananger.no\ntranby.no\nvossevangen.no\naarborte.no\naejrie.no\nafjord.no\n\u00e5fjord.no\nagdenes.no\n" +
  "nes.akershus.no\naknoluokta.no\n\u00e1k\u014boluokta.no\nal.no\n\u00e5l.no\nalaheadju.no\n\u00e1laheadju.no\nalesund.no\n\u00e5lesund.no\nalstahaug.no\nalta.no\n\u00e1lt\u00e1.no\nalvdal.no\namli.no\n\u00e5mli.no\namot.no\n\u00e5mot.no\n" +
  "andasuolo.no\nandebu.no\nandoy.no\nand\u00f8y.no\nardal.no\n\u00e5rdal.no\naremark.no\narendal.no\n\u00e5s.no\naseral.no\n\u00e5seral.no\nasker.no\naskim.no\naskoy.no\nask\u00f8y.no\naskvoll.no\nasnes.no\n\u00e5snes.no\n" +
  "audnedal.no\naukra.no\naure.no\naurland.no\naurskog-holand.no\naurskog-h\u00f8land.no\naustevoll.no\naustrheim.no\naveroy.no\naver\u00f8y.no\nbadaddja.no\nb\u00e5d\u00e5ddj\u00e5.no\nb\u00e6rum.no\nbahcavuotna.no\n" +
  "b\u00e1hcavuotna.no\nbahccavuotna.no\nb\u00e1hccavuotna.no\nbaidar.no\nb\u00e1id\u00e1r.no\nbajddar.no\nb\u00e1jddar.no\nbalat.no\nb\u00e1l\u00e1t.no\nbalestrand.no\nballangen.no\nbalsfjord.no\nbamble.no\nbardu.no\nbarum.no\n" +
  "batsfjord.no\nb\u00e5tsfjord.no\nbearalvahki.no\nbearalv\u00e1hki.no\nbeardu.no\nbeiarn.no\nberg.no\nbergen.no\nberlevag.no\nberlev\u00e5g.no\nbievat.no\nbiev\u00e1t.no\nbindal.no\nbirkenes.no\nbjerkreim.no\n" +
  "bjugn.no\nbodo.no\nbod\u00f8.no\nbokn.no\nbomlo.no\nb\u00f8mlo.no\nbremanger.no\nbronnoy.no\nbr\u00f8nn\u00f8y.no\nbudejju.no\nnes.buskerud.no\nbygland.no\nbykle.no\ncahcesuolo.no\n\u010d\u00e1hcesuolo.no\ndavvenjarga.no\n" +
  "davvenj\u00e1rga.no\ndavvesiida.no\ndeatnu.no\ndielddanuorri.no\ndivtasvuodna.no\ndivttasvuotna.no\ndonna.no\nd\u00f8nna.no\ndovre.no\ndrammen.no\ndrangedal.no\ndyroy.no\ndyr\u00f8y.no\neid.no\neidfjord.no\n" +
  "eidsberg.no\neidskog.no\neidsvoll.no\neigersund.no\nelverum.no\nenebakk.no\nengerdal.no\netne.no\netnedal.no\nevenassi.no\neven\u00e1\u0161\u0161i.no\nevenes.no\nevje-og-hornnes.no\nfarsund.no\nfauske.no\n" +
  "fedje.no\nfet.no\nfinnoy.no\nfinn\u00f8y.no\nfitjar.no\nfjaler.no\nfjell.no\nfla.no\nfl\u00e5.no\nflakstad.no\nflatanger.no\nflekkefjord.no\nflesberg.no\nflora.no\nfolldal.no\nforde.no\nf\u00f8rde.no\nforsand.no\n" +
  "fosnes.no\nfr\u00e6na.no\nfrana.no\nfrogn.no\nfroland.no\nfrosta.no\nfroya.no\nfr\u00f8ya.no\nfuoisku.no\nfuossko.no\nfusa.no\nfyresdal.no\ngaivuotna.no\ng\u00e1ivuotna.no\ngalsa.no\ng\u00e1ls\u00e1.no\ngamvik.no\n" +
  "gangaviika.no\ng\u00e1\u014bgaviika.no\ngaular.no\ngausdal.no\ngiehtavuoatna.no\ngildeskal.no\ngildesk\u00e5l.no\ngiske.no\ngjemnes.no\ngjerdrum.no\ngjerstad.no\ngjesdal.no\ngjovik.no\ngj\u00f8vik.no\ngloppen.no\n" +
  "gol.no\ngran.no\ngrane.no\ngranvin.no\ngratangen.no\ngrimstad.no\ngrong.no\ngrue.no\ngulen.no\nguovdageaidnu.no\nha.no\nh\u00e5.no\nhabmer.no\nh\u00e1bmer.no\nhadsel.no\nh\u00e6gebostad.no\nhagebostad.no\n" +
  "halden.no\nhalsa.no\nhamar.no\nhamaroy.no\nhamar\u00f8y.no\nhammarfeasta.no\nh\u00e1mm\u00e1rfeasta.no\nhammerfest.no\nhapmir.no\nh\u00e1pmir.no\nharam.no\nhareid.no\nharstad.no\nhasvik.no\nhattfjelldal.no\n" +
  "haugesund.no\nos.hedmark.no\nvaler.hedmark.no\nv\u00e5ler.hedmark.no\nhemne.no\nhemnes.no\nhemsedal.no\nhitra.no\nhjartdal.no\nhjelmeland.no\nhobol.no\nhob\u00f8l.no\nhof.no\nhol.no\nhole.no\n" +
  "holmestrand.no\nholtalen.no\nholt\u00e5len.no\nos.hordaland.no\nhornindal.no\nhorten.no\nhoyanger.no\nh\u00f8yanger.no\nhoylandet.no\nh\u00f8ylandet.no\nhurdal.no\nhurum.no\nhvaler.no\nhyllestad.no\n" +
  "ibestad.no\ninderoy.no\ninder\u00f8y.no\niveland.no\nivgu.no\njevnaker.no\njolster.no\nj\u00f8lster.no\njondal.no\nkafjord.no\nk\u00e5fjord.no\nkarasjohka.no\nk\u00e1r\u00e1\u0161johka.no\nkarasjok.no\nkarlsoy.no\nkarls\u00f8y.no\n" +
  "karmoy.no\nkarm\u00f8y.no\nkautokeino.no\nklabu.no\nkl\u00e6bu.no\nklepp.no\nkongsberg.no\nkongsvinger.no\nkraanghke.no\nkr\u00e5anghke.no\nkragero.no\nkrager\u00f8.no\nkristiansand.no\nkristiansund.no\n" +
  "krodsherad.no\nkr\u00f8dsherad.no\nkv\u00e6fjord.no\nkv\u00e6nangen.no\nkvafjord.no\nkvalsund.no\nkvam.no\nkvanangen.no\nkvinesdal.no\nkvinnherad.no\nkviteseid.no\nkvitsoy.no\nkvits\u00f8y.no\nlaakesvuemie.no\n" +
  "l\u00e6rdal.no\nlahppi.no\nl\u00e1hppi.no\nlardal.no\nlarvik.no\nlavagis.no\nlavangen.no\nleangaviika.no\nlea\u014bgaviika.no\nlebesby.no\nleikanger.no\nleirfjord.no\nleka.no\nleksvik.no\nlenvik.no\nlerdal.no\n" +
  "lesja.no\nlevanger.no\nlier.no\nlierne.no\nlillehammer.no\nlillesand.no\nlindas.no\nlind\u00e5s.no\nlindesnes.no\nloabat.no\nloab\u00e1t.no\nlodingen.no\nl\u00f8dingen.no\nlom.no\nloppa.no\nlorenskog.no\n" +
  "l\u00f8renskog.no\nloten.no\nl\u00f8ten.no\nlund.no\nlunner.no\nluroy.no\nlur\u00f8y.no\nluster.no\nlyngdal.no\nlyngen.no\nmalatvuopmi.no\nm\u00e1latvuopmi.no\nmalselv.no\nm\u00e5lselv.no\nmalvik.no\nmandal.no\nmarker.no\n" +
  "marnardal.no\nmasfjorden.no\nmasoy.no\nm\u00e5s\u00f8y.no\nmatta-varjjat.no\nm\u00e1tta-v\u00e1rjjat.no\nmeland.no\nmeldal.no\nmelhus.no\nmeloy.no\nmel\u00f8y.no\nmeraker.no\nmer\u00e5ker.no\nmidsund.no\nmidtre-gauldal.no\n" +
  "moareke.no\nmo\u00e5reke.no\nmodalen.no\nmodum.no\nmolde.no\nheroy.more-og-romsdal.no\nsande.more-og-romsdal.no\nher\u00f8y.m\u00f8re-og-romsdal.no\nsande.m\u00f8re-og-romsdal.no\nmoskenes.no\nmoss.no\n" +
  "muosat.no\nmuos\u00e1t.no\nnaamesjevuemie.no\nn\u00e5\u00e5mesjevuemie.no\nn\u00e6r\u00f8y.no\nnamdalseid.no\nnamsos.no\nnamsskogan.no\nnannestad.no\nnaroy.no\nnarviika.no\nnarvik.no\nnaustdal.no\nnavuotna.no\n" +
  "n\u00e1vuotna.no\nnedre-eiker.no\nnesna.no\nnesodden.no\nnesseby.no\nnesset.no\nnissedal.no\nnittedal.no\nnord-aurdal.no\nnord-fron.no\nnord-odal.no\nnorddal.no\nnordkapp.no\nbo.nordland.no\n" +
  "b\u00f8.nordland.no\nheroy.nordland.no\nher\u00f8y.nordland.no\nnordre-land.no\nnordreisa.no\nnore-og-uvdal.no\nnotodden.no\nnotteroy.no\nn\u00f8tter\u00f8y.no\nodda.no\noksnes.no\n\u00f8ksnes.no\nomasvuotna.no\n" +
  "oppdal.no\noppegard.no\noppeg\u00e5rd.no\norkdal.no\norland.no\n\u00f8rland.no\norskog.no\n\u00f8rskog.no\norsta.no\n\u00f8rsta.no\nosen.no\nosteroy.no\noster\u00f8y.no\nvaler.ostfold.no\nv\u00e5ler.\u00f8stfold.no\n" +
  "ostre-toten.no\n\u00f8stre-toten.no\noverhalla.no\novre-eiker.no\n\u00f8vre-eiker.no\noyer.no\n\u00f8yer.no\noygarden.no\n\u00f8ygarden.no\noystre-slidre.no\n\u00f8ystre-slidre.no\nporsanger.no\nporsangu.no\n" +
  "pors\u00e1\u014bgu.no\nporsgrunn.no\nrade.no\nr\u00e5de.no\nradoy.no\nrad\u00f8y.no\nr\u00e6lingen.no\nrahkkeravju.no\nr\u00e1hkker\u00e1vju.no\nraisa.no\nr\u00e1isa.no\nrakkestad.no\nralingen.no\nrana.no\nrandaberg.no\nrauma.no\nre.no\n" +
  "rendalen.no\nrennebu.no\nrennesoy.no\nrennes\u00f8y.no\nrindal.no\nringebu.no\nringerike.no\nringsaker.no\nrisor.no\nris\u00f8r.no\nrissa.no\nroan.no\nrodoy.no\nr\u00f8d\u00f8y.no\nrollag.no\nromsa.no\nromskog.no\n" +
  "r\u00f8mskog.no\nroros.no\nr\u00f8ros.no\nrost.no\nr\u00f8st.no\nroyken.no\nr\u00f8yken.no\nroyrvik.no\nr\u00f8yrvik.no\nruovat.no\nrygge.no\nsalangen.no\nsalat.no\ns\u00e1lat.no\ns\u00e1l\u00e1t.no\nsaltdal.no\nsamnanger.no\n" +
  "sandefjord.no\nsandnes.no\nsandoy.no\nsand\u00f8y.no\nsarpsborg.no\nsauda.no\nsauherad.no\nsel.no\nselbu.no\nselje.no\nseljord.no\nsiellak.no\nsigdal.no\nsiljan.no\nsirdal.no\nskanit.no\nsk\u00e1nit.no\n" +
  "skanland.no\nsk\u00e5nland.no\nskaun.no\nskedsmo.no\nski.no\nskien.no\nskierva.no\nskierv\u00e1.no\nskiptvet.no\nskjak.no\nskj\u00e5k.no\nskjervoy.no\nskjerv\u00f8y.no\nskodje.no\nsmola.no\nsm\u00f8la.no\nsnaase.no\n" +
  "sn\u00e5ase.no\nsnasa.no\nsn\u00e5sa.no\nsnillfjord.no\nsnoasa.no\nsogndal.no\nsogne.no\ns\u00f8gne.no\nsokndal.no\nsola.no\nsolund.no\nsomna.no\ns\u00f8mna.no\nsondre-land.no\ns\u00f8ndre-land.no\nsongdalen.no\n" +
  "sor-aurdal.no\ns\u00f8r-aurdal.no\nsor-fron.no\ns\u00f8r-fron.no\nsor-odal.no\ns\u00f8r-odal.no\nsor-varanger.no\ns\u00f8r-varanger.no\nsorfold.no\ns\u00f8rfold.no\nsorreisa.no\ns\u00f8rreisa.no\nsortland.no\nsorum.no\n" +
  "s\u00f8rum.no\nspydeberg.no\nstange.no\nstavanger.no\nsteigen.no\nsteinkjer.no\nstjordal.no\nstj\u00f8rdal.no\nstokke.no\nstor-elvdal.no\nstord.no\nstordal.no\nstorfjord.no\nstrand.no\nstranda.no\n" +
  "stryn.no\nsula.no\nsuldal.no\nsund.no\nsunndal.no\nsurnadal.no\nsveio.no\nsvelvik.no\nsykkylven.no\ntana.no\nbo.telemark.no\nb\u00f8.telemark.no\ntime.no\ntingvoll.no\ntinn.no\ntjeldsund.no\ntjome.no\n" +
  "tj\u00f8me.no\ntokke.no\ntolga.no\ntonsberg.no\nt\u00f8nsberg.no\ntorsken.no\ntr\u00e6na.no\ntrana.no\ntranoy.no\ntran\u00f8y.no\ntroandin.no\ntrogstad.no\ntr\u00f8gstad.no\ntromsa.no\ntromso.no\ntroms\u00f8.no\ntrondheim.no\n" +
  "trysil.no\ntvedestrand.no\ntydal.no\ntynset.no\ntysfjord.no\ntysnes.no\ntysv\u00e6r.no\ntysvar.no\nullensaker.no\nullensvang.no\nulstein.no\nulvik.no\nunjarga.no\nunj\u00e1rga.no\nutsira.no\nvaapste.no\n" +
  "vadso.no\nvads\u00f8.no\nv\u00e6r\u00f8y.no\nvaga.no\nv\u00e5g\u00e5.no\nvagan.no\nv\u00e5gan.no\nvagsoy.no\nv\u00e5gs\u00f8y.no\nvaksdal.no\nvalle.no\nvang.no\nvanylven.no\nvardo.no\nvard\u00f8.no\nvarggat.no\nv\u00e1rgg\u00e1t.no\nvaroy.no\nvefsn.no\n" +
  "vega.no\nvegarshei.no\nveg\u00e5rshei.no\nvennesla.no\nverdal.no\nverran.no\nvestby.no\nsande.vestfold.no\nvestnes.no\nvestre-slidre.no\nvestre-toten.no\nvestvagoy.no\nvestv\u00e5g\u00f8y.no\nvevelstad.no\n" +
  "vik.no\nvikna.no\nvindafjord.no\nvoagat.no\nvolda.no\nvoss.no\n*.np\nbiz.nr\ncom.nr\nedu.nr\ngov.nr\ninfo.nr\nnet.nr\norg.nr\nac.nz\nco.nz\ncri.nz\ngeek.nz\ngen.nz\ngovt.nz\nhealth.nz\niwi.nz\nkiwi.nz\n" +
  "maori.nz\nm\u0101ori.nz\nmil.nz\nnet.nz\norg.nz\nparliament.nz\nschool.nz\nco.om\ncom.om\nedu.om\ngov.om\nmed.om\nmuseum.om\nnet.om\norg.om\npro.om\nabo.pa\nac.pa\ncom.pa\nedu.pa\ngob.pa\ning.pa\nmed.pa\n" +
  "net.pa\nnom.pa\norg.pa\nsld.pa\ncom.pe\nedu.pe\ngob.pe\nmil.pe\nnet.pe\nnom.pe\norg.pe\ncom.pf\nedu.pf\norg.pf\n*.pg\ncom.ph\nedu.ph\ngov.ph\ni.ph\nmil.ph\nnet.ph\nngo.ph\norg.ph\nac.pk\nbiz.pk\ncom.pk\n" +
  "edu.pk\nfam.pk\ngkp.pk\ngob.pk\ngog.pk\ngok.pk\ngop.pk\ngos.pk\ngov.pk\nnet.pk\norg.pk\nweb.pk\ncom.pl\nnet.pl\norg.pl\nagro.pl\naid.pl\natm.pl\nauto.pl\nbiz.pl\nedu.pl\ngmina.pl\ngsm.pl\ninfo.pl\n" +
  "mail.pl\nmedia.pl\nmiasta.pl\nmil.pl\nnieruchomosci.pl\nnom.pl\npc.pl\npowiat.pl\npriv.pl\nrealestate.pl\nrel.pl\nsex.pl\nshop.pl\nsklep.pl\nsos.pl\nszkola.pl\ntargi.pl\ntm.pl\ntourism.pl\ntravel.pl\n" +
  "turystyka.pl\ngov.pl\nap.gov.pl\ngriw.gov.pl\nic.gov.pl\nis.gov.pl\nkmpsp.gov.pl\nkonsulat.gov.pl\nkppsp.gov.pl\nkwp.gov.pl\nkwpsp.gov.pl\nmup.gov.pl\nmw.gov.pl\noia.gov.pl\noirm.gov.pl\n" +
  "oke.gov.pl\noow.gov.pl\noschr.gov.pl\noum.gov.pl\npa.gov.pl\npinb.gov.pl\npiw.gov.pl\npo.gov.pl\npr.gov.pl\npsp.gov.pl\npsse.gov.pl\npup.gov.pl\nrzgw.gov.pl\nsa.gov.pl\nsdn.gov.pl\nsko.gov.pl\n" +
  "so.gov.pl\nsr.gov.pl\nstarostwo.gov.pl\nug.gov.pl\nugim.gov.pl\num.gov.pl\numig.gov.pl\nupow.gov.pl\nuppo.gov.pl\nus.gov.pl\nuw.gov.pl\nuzs.gov.pl\nwif.gov.pl\nwiih.gov.pl\nwinb.gov.pl\n" +
  "wios.gov.pl\nwitd.gov.pl\nwiw.gov.pl\nwkz.gov.pl\nwsa.gov.pl\nwskr.gov.pl\nwsse.gov.pl\nwuoz.gov.pl\nwzmiuw.gov.pl\nzp.gov.pl\nzpisdn.gov.pl\naugustow.pl\nbabia-gora.pl\nbedzin.pl\nbeskidy.pl\n" +
  "bialowieza.pl\nbialystok.pl\nbielawa.pl\nbieszczady.pl\nboleslawiec.pl\nbydgoszcz.pl\nbytom.pl\ncieszyn.pl\nczeladz.pl\nczest.pl\ndlugoleka.pl\nelblag.pl\nelk.pl\nglogow.pl\ngniezno.pl\n" +
  "gorlice.pl\ngrajewo.pl\nilawa.pl\njaworzno.pl\njelenia-gora.pl\njgora.pl\nkalisz.pl\nkarpacz.pl\nkartuzy.pl\nkaszuby.pl\nkatowice.pl\nkazimierz-dolny.pl\nkepno.pl\nketrzyn.pl\nklodzko.pl\n" +
  "kobierzyce.pl\nkolobrzeg.pl\nkonin.pl\nkonskowola.pl\nkutno.pl\nlapy.pl\nlebork.pl\nlegnica.pl\nlezajsk.pl\nlimanowa.pl\nlomza.pl\nlowicz.pl\nlubin.pl\nlukow.pl\nmalbork.pl\nmalopolska.pl\n" +
  "mazowsze.pl\nmazury.pl\nmielec.pl\nmielno.pl\nmragowo.pl\nnaklo.pl\nnowaruda.pl\nnysa.pl\nolawa.pl\nolecko.pl\nolkusz.pl\nolsztyn.pl\nopoczno.pl\nopole.pl\nostroda.pl\nostroleka.pl\nostrowiec.pl\n" +
  "ostrowwlkp.pl\npila.pl\npisz.pl\npodhale.pl\npodlasie.pl\npolkowice.pl\npomorskie.pl\npomorze.pl\nprochowice.pl\npruszkow.pl\nprzeworsk.pl\npulawy.pl\nradom.pl\nrawa-maz.pl\nrybnik.pl\n" +
  "rzeszow.pl\nsanok.pl\nsejny.pl\nskoczow.pl\nslask.pl\nslupsk.pl\nsosnowiec.pl\nstalowa-wola.pl\nstarachowice.pl\nstargard.pl\nsuwalki.pl\nswidnica.pl\nswiebodzin.pl\nswinoujscie.pl\nszczecin.pl\n" +
  "szczytno.pl\ntarnobrzeg.pl\ntgory.pl\nturek.pl\ntychy.pl\nustka.pl\nwalbrzych.pl\nwarmia.pl\nwarszawa.pl\nwaw.pl\nwegrow.pl\nwielun.pl\nwlocl.pl\nwloclawek.pl\nwodzislaw.pl\nwolomin.pl\n" +
  "wroclaw.pl\nzachpomor.pl\nzagan.pl\nzarow.pl\nzgora.pl\nzgorzelec.pl\nco.pn\nedu.pn\ngov.pn\nnet.pn\norg.pn\nac.pr\nbiz.pr\ncom.pr\nedu.pr\nest.pr\ngov.pr\ninfo.pr\nisla.pr\nname.pr\nnet.pr\norg.pr\n" +
  "pro.pr\nprof.pr\naaa.pro\naca.pro\nacct.pro\navocat.pro\nbar.pro\ncpa.pro\neng.pro\njur.pro\nlaw.pro\nmed.pro\nrecht.pro\ncom.ps\nedu.ps\ngov.ps\nnet.ps\norg.ps\nplo.ps\nsec.ps\ncom.pt\nedu.pt\ngov.pt\n" +
  "int.pt\nnet.pt\nnome.pt\norg.pt\npubl.pt\ngov.pw\ncom.py\ncoop.py\nedu.py\ngov.py\nmil.py\nnet.py\norg.py\ncom.qa\nedu.qa\ngov.qa\nmil.qa\nname.qa\nnet.qa\norg.qa\nsch.qa\nasso.re\ncom.re\narts.ro\n" +
  "com.ro\nfirm.ro\ninfo.ro\nnom.ro\nnt.ro\norg.ro\nrec.ro\nstore.ro\ntm.ro\nwww.ro\nac.rs\nco.rs\nedu.rs\ngov.rs\nin.rs\norg.rs\nac.rw\nco.rw\ncoop.rw\ngov.rw\nmil.rw\nnet.rw\norg.rw\ncom.sa\nedu.sa\ngov.sa\n" +
  "med.sa\nnet.sa\norg.sa\npub.sa\nsch.sa\ncom.sb\nedu.sb\ngov.sb\nnet.sb\norg.sb\ncom.sc\nedu.sc\ngov.sc\nnet.sc\norg.sc\ncom.sd\nedu.sd\ngov.sd\ninfo.sd\nmed.sd\nnet.sd\norg.sd\ntv.sd\na.se\nac.se\nb.se\n" +
  "bd.se\nbrand.se\nc.se\nd.se\ne.se\nf.se\nfh.se\nfhsk.se\nfhv.se\ng.se\nh.se\ni.se\nk.se\nkomforb.se\nkommunalforbund.se\nkomvux.se\nl.se\nlanbib.se\nm.se\nn.se\nnaturbruksgymn.se\no.se\norg.se\np.se\n" +
  "parti.se\npp.se\npress.se\nr.se\ns.se\nt.se\ntm.se\nu.se\nw.se\nx.se\ny.se\nz.se\ncom.sg\nedu.sg\ngov.sg\nnet.sg\norg.sg\ncom.sh\ngov.sh\nmil.sh\nnet.sh\norg.sh\norg.sk\ncom.sl\nedu.sl\ngov.sl\nnet.sl\n" +
  "org.sl\nart.sn\ncom.sn\nedu.sn\ngouv.sn\norg.sn\nuniv.sn\ncom.so\nedu.so\ngov.so\nme.so\nnet.so\norg.so\nbiz.ss\nco.ss\ncom.ss\nedu.ss\ngov.ss\nme.ss\nnet.ss\norg.ss\nsch.ss\nco.st\ncom.st\nconsulado.st\n" +
  "edu.st\nembaixada.st\nmil.st\nnet.st\norg.st\nprincipe.st\nsaotome.st\nstore.st\ncom.sv\nedu.sv\ngob.sv\norg.sv\nred.sv\ngov.sx\ncom.sy\nedu.sy\ngov.sy\nmil.sy\nnet.sy\norg.sy\nac.sz\nco.sz\norg.sz\n" +
  "ac.th\nco.th\ngo.th\nin.th\nmi.th\nnet.th\nor.th\nbiz.tj\nco.tj\ncom.tj\nedu.tj\ngo.tj\ngov.tj\nint.tj\nmil.tj\nname.tj\nnet.tj\nnic.tj\norg.tj\ntest.tj\nweb.tj\ngov.tl\nco.tm\ncom.tm\nedu.tm\ngov.tm\n" +
  "mil.tm\nnet.tm\nnom.tm\norg.tm\ncom.tn\nens.tn\nfin.tn\ngov.tn\nind.tn\ninfo.tn\nintl.tn\nmincom.tn\nnat.tn\nnet.tn\norg.tn\nperso.tn\ntourism.tn\ncom.to\nedu.to\ngov.to\nmil.to\nnet.to\norg.to\nav.tr\n" +
  "bbs.tr\nbel.tr\nbiz.tr\ncom.tr\ndr.tr\nedu.tr\ngen.tr\ngov.tr\ninfo.tr\nk12.tr\nkep.tr\nmil.tr\nname.tr\nnet.tr\norg.tr\npol.tr\ntel.tr\ntsk.tr\ntv.tr\nweb.tr\nnc.tr\ngov.nc.tr\nbiz.tt\nco.tt\ncom.tt\n" +
  "edu.tt\ngov.tt\ninfo.tt\nmil.tt\nname.tt\nnet.tt\norg.tt\npro.tt\nclub.tw\ncom.tw\nebiz.tw\nedu.tw\ngame.tw\ngov.tw\nidv.tw\nmil.tw\nnet.tw\norg.tw\nac.tz\nco.tz\ngo.tz\nhotel.tz\ninfo.tz\nme.tz\nmil.tz\n" +
  "mobi.tz\nne.tz\nor.tz\nsc.tz\ntv.tz\ncom.ua\nedu.ua\ngov.ua\nin.ua\nnet.ua\norg.ua\ncherkassy.ua\ncherkasy.ua\nchernigov.ua\nchernihiv.ua\nchernivtsi.ua\nchernovtsy.ua\nck.ua\ncn.ua\ncr.ua\ncrimea.ua\n" +
  "cv.ua\ndn.ua\ndnepropetrovsk.ua\ndnipropetrovsk.ua\ndonetsk.ua\ndp.ua\nif.ua\nivano-frankivsk.ua\nkh.ua\nkharkiv.ua\nkharkov.ua\nkherson.ua\nkhmelnitskiy.ua\nkhmelnytskyi.ua\nkiev.ua\n" +
  "kirovograd.ua\nkm.ua\nkr.ua\nkropyvnytskyi.ua\nkrym.ua\nks.ua\nkv.ua\nkyiv.ua\nlg.ua\nlt.ua\nlugansk.ua\nluhansk.ua\nlutsk.ua\nlv.ua\nlviv.ua\nmk.ua\nmykolaiv.ua\nnikolaev.ua\nod.ua\nodesa.ua\n" +
  "odessa.ua\npl.ua\npoltava.ua\nrivne.ua\nrovno.ua\nrv.ua\nsb.ua\nsebastopol.ua\nsevastopol.ua\nsm.ua\nsumy.ua\nte.ua\nternopil.ua\nuz.ua\nuzhgorod.ua\nuzhhorod.ua\nvinnica.ua\nvinnytsia.ua\nvn.ua\n" +
  "volyn.ua\nyalta.ua\nzakarpattia.ua\nzaporizhzhe.ua\nzaporizhzhia.ua\nzhitomir.ua\nzhytomyr.ua\nzp.ua\nzt.ua\nac.ug\nco.ug\ncom.ug\nedu.ug\ngo.ug\ngov.ug\nmil.ug\nne.ug\nor.ug\norg.ug\nsc.ug\nus.ug\n" +
  "ac.uk\nco.uk\ngov.uk\nltd.uk\nme.uk\nnet.uk\nnhs.uk\norg.uk\nplc.uk\npolice.uk\n*.sch.uk\ndni.us\nisa.us\nnsn.us\nak.us\nal.us\nar.us\nas.us\naz.us\nca.us\nco.us\nct.us\ndc.us\nde.us\nfl.us\nga.us\ngu.us\n" +
  "hi.us\nia.us\nid.us\nil.us\nin.us\nks.us\nky.us\nla.us\nma.us\nmd.us\nme.us\nmi.us\nmn.us\nmo.us\nms.us\nmt.us\nnc.us\nnd.us\nne.us\nnh.us\nnj.us\nnm.us\nnv.us\nny.us\noh.us\nok.us\nor.us\npa.us\npr.us\nri.us\n" +
  "sc.us\nsd.us\ntn.us\ntx.us\nut.us\nva.us\nvi.us\nvt.us\nwa.us\nwi.us\nwv.us\nwy.us\nk12.ak.us\nk12.al.us\nk12.ar.us\nk12.as.us\nk12.az.us\nk12.ca.us\nk12.co.us\nk12.ct.us\nk12.dc.us\nk12.fl.us\n" +
  "k12.ga.us\nk12.gu.us\nk12.ia.us\nk12.id.us\nk12.il.us\nk12.in.us\nk12.ks.us\nk12.ky.us\nk12.la.us\nk12.ma.us\nk12.md.us\nk12.me.us\nk12.mi.us\nk12.mn.us\nk12.mo.us\nk12.ms.us\nk12.mt.us\nk12.nc.us\n" +
  "k12.ne.us\nk12.nh.us\nk12.nj.us\nk12.nm.us\nk12.nv.us\nk12.ny.us\nk12.oh.us\nk12.ok.us\nk12.or.us\nk12.pa.us\nk12.pr.us\nk12.sc.us\nk12.tn.us\nk12.tx.us\nk12.ut.us\nk12.va.us\nk12.vi.us\nk12.vt.us\n" +
  "k12.wa.us\nk12.wi.us\ncc.ak.us\nlib.ak.us\ncc.al.us\nlib.al.us\ncc.ar.us\nlib.ar.us\ncc.as.us\nlib.as.us\ncc.az.us\nlib.az.us\ncc.ca.us\nlib.ca.us\ncc.co.us\nlib.co.us\ncc.ct.us\nlib.ct.us\n" +
  "cc.dc.us\nlib.dc.us\ncc.de.us\ncc.fl.us\nlib.fl.us\ncc.ga.us\nlib.ga.us\ncc.gu.us\nlib.gu.us\ncc.hi.us\nlib.hi.us\ncc.ia.us\nlib.ia.us\ncc.id.us\nlib.id.us\ncc.il.us\nlib.il.us\ncc.in.us\nlib.in.us\n" +
  "cc.ks.us\nlib.ks.us\ncc.ky.us\nlib.ky.us\ncc.la.us\nlib.la.us\ncc.ma.us\nlib.ma.us\ncc.md.us\nlib.md.us\ncc.me.us\nlib.me.us\ncc.mi.us\nlib.mi.us\ncc.mn.us\nlib.mn.us\ncc.mo.us\nlib.mo.us\ncc.ms.us\n" +
  "cc.mt.us\nlib.mt.us\ncc.nc.us\nlib.nc.us\ncc.ne.us\nlib.ne.us\ncc.nh.us\nlib.nh.us\ncc.nj.us\nlib.nj.us\ncc.nm.us\nlib.nm.us\ncc.nv.us\nlib.nv.us\ncc.ny.us\nlib.ny.us\ncc.oh.us\nlib.oh.us\ncc.ok.us\n" +
  "lib.ok.us\ncc.or.us\nlib.or.us\ncc.pa.us\nlib.pa.us\ncc.pr.us\nlib.pr.us\ncc.ri.us\nlib.ri.us\ncc.sc.us\nlib.sc.us\ncc.sd.us\nlib.sd.us\ncc.tn.us\nlib.tn.us\ncc.tx.us\nlib.tx.us\ncc.ut.us\n" +
  "lib.ut.us\ncc.va.us\nlib.va.us\ncc.vi.us\nlib.vi.us\ncc.vt.us\nlib.vt.us\ncc.wa.us\nlib.wa.us\ncc.wi.us\nlib.wi.us\ncc.wv.us\ncc.wy.us\nk12.wy.us\nlib.wy.us\nchtr.k12.ma.us\nparoch.k12.ma.us\n" +
  "pvt.k12.ma.us\nann-arbor.mi.us\ncog.mi.us\ndst.mi.us\neaton.mi.us\ngen.mi.us\nmus.mi.us\ntec.mi.us\nwashtenaw.mi.us\ncom.uy\nedu.uy\ngub.uy\nmil.uy\nnet.uy\norg.uy\nco.uz\ncom.uz\nnet.uz\norg.uz\n" +
  "com.vc\nedu.vc\ngov.vc\nmil.vc\nnet.vc\norg.vc\narts.ve\nbib.ve\nco.ve\ncom.ve\ne12.ve\nedu.ve\nemprende.ve\nfirm.ve\ngob.ve\ngov.ve\nia.ve\ninfo.ve\nint.ve\nmil.ve\nnet.ve\nnom.ve\norg.ve\nrar.ve\n" +
  "rec.ve\nstore.ve\ntec.ve\nweb.ve\nedu.vg\nco.vi\ncom.vi\nk12.vi\nnet.vi\norg.vi\nac.vn\nad.vn\nai.vn\nap.vn\nbiz.vn\ncom.vn\nedu.vn\ngov.vn\nhealth.vn\nid.vn\ninfo.vn\nint.vn\nio.vn\nname.vn\nnet.vn\n" +
  "on.vn\norg.vn\npro.vn\nangiang.vn\nbacgiang.vn\nbackan.vn\nbaclieu.vn\nbacninh.vn\nbaria-vungtau.vn\nbentre.vn\nbinhdinh.vn\nbinhduong.vn\nbinhphuoc.vn\nbinhthuan.vn\ncamau.vn\ncantho.vn\n" +
  "caobang.vn\ndaklak.vn\ndaknong.vn\ndanang.vn\ndienbien.vn\ndongnai.vn\ndongthap.vn\ngialai.vn\nhagiang.vn\nhaiduong.vn\nhaiphong.vn\nhanam.vn\nhanoi.vn\nhatinh.vn\nhaugiang.vn\nhoabinh.vn\nhue.vn\n" +
  "hungyen.vn\nkhanhhoa.vn\nkiengiang.vn\nkontum.vn\nlaichau.vn\nlamdong.vn\nlangson.vn\nlaocai.vn\nlongan.vn\nnamdinh.vn\nnghean.vn\nninhbinh.vn\nninhthuan.vn\nphutho.vn\nphuyen.vn\nquangbinh.vn\n" +
  "quangnam.vn\nquangngai.vn\nquangninh.vn\nquangtri.vn\nsoctrang.vn\nsonla.vn\ntayninh.vn\nthaibinh.vn\nthainguyen.vn\nthanhhoa.vn\nthanhphohochiminh.vn\nthuathienhue.vn\ntiengiang.vn\n" +
  "travinh.vn\ntuyenquang.vn\nvinhlong.vn\nvinhphuc.vn\nyenbai.vn\ncom.vu\nedu.vu\nnet.vu\norg.vu\ncom.ws\nedu.ws\ngov.ws\nnet.ws\norg.ws\n\u500b\u4eba.\u9999\u6e2f\n\u516c\u53f8.\u9999\u6e2f\n\u653f\u5e9c.\u9999\u6e2f\n\u6559\u80b2.\u9999\u6e2f\n\u7d44\u7e54.\u9999\u6e2f\n\u7db2\u7d61.\u9999\u6e2f\n\u0430\u043a.\u0441\u0440\u0431\n\u043e\u0431\u0440.\u0441\u0440\u0431\n\u043e\u0434.\u0441\u0440\u0431\n" +
  "\u043e\u0440\u0433.\u0441\u0440\u0431\n\u043f\u0440.\u0441\u0440\u0431\n\u0443\u043f\u0440.\u0441\u0440\u0431\n\u0e17\u0e2b\u0e32\u0e23.\u0e44\u0e17\u0e22\n\u0e18\u0e38\u0e23\u0e01\u0e34\u0e08.\u0e44\u0e17\u0e22\n\u0e40\u0e19\u0e47\u0e15.\u0e44\u0e17\u0e22\n\u0e23\u0e31\u0e10\u0e1a\u0e32\u0e25.\u0e44\u0e17\u0e22\n\u0e28\u0e36\u0e01\u0e29\u0e32.\u0e44\u0e17\u0e22\n\u0e2d\u0e07\u0e04\u0e4c\u0e01\u0e23.\u0e44\u0e17\u0e22\ncom.ye\nedu.ye\ngov.ye\nmil.ye\nnet.ye\norg.ye\nac.za\nagric.za\nalt.za\nco.za\nedu.za\ngov.za\ngrondar.za\n" +
  "law.za\nmil.za\nnet.za\nngo.za\nnic.za\nnis.za\nnom.za\norg.za\nschool.za\ntm.za\nweb.za\nac.zm\nbiz.zm\nco.zm\ncom.zm\nedu.zm\ngov.zm\ninfo.zm\nmil.zm\nnet.zm\norg.zm\nsch.zm\nac.zw\nco.zw\ngov.zw\n" +
  "mil.zw\norg.zw\nco.krd\nedu.krd\nart.pl\ngliwice.pl\nkrakow.pl\npoznan.pl\nwroc.pl\nzakopane.pl\ncc.ua\ninf.ua\nltd.ua\n1sol.pk\n611.to\na2hosted.com\ncpserver.com\nabasthan.app\nabyme.dev\n" +
  "activetrail.biz\nmyaddr.dev\nmyaddr.io\ndyn.addr.tools\nmyaddr.tools\nadobeaemcloud.com\n*.dev.adobeaemcloud.com\naem.live\nhlx.live\nadobeaemcloud.net\naem.network\naem.page\nhlx.page\n" +
  "aem.reviews\nadobeio-static.net\nadobeioruntime.net\ngetadri.app\nafrica.com\nagent37.app\nagental.site\n*.auiusercontent.com\nagilevibes.app\nbeep.pl\naiven.app\n*.aivencloud.com\n" +
  "aiwebinfra.app\nakadns.net\nakamai.net\nakamai-staging.net\nakamaiedge.net\nakamaiedge-staging.net\nakamaihd.net\nakamaihd-staging.net\nakamaiorigin.net\nakamaiorigin-staging.net\n" +
  "akamaized.net\nakamaized-staging.net\nedgekey.net\nedgekey-staging.net\nedgesuite.net\nedgesuite-staging.net\nbarsy.ca\n*.compute.estate\n*.alces.network\nalibabacloudcs.com\n" +
  "*.ztna-dingtalk.com\nms.fun\nms.show\nkasserver.com\naltervista.org\nalwaysdata.net\nmyamaze.net\nexecute-api.cn-north-1.amazonaws.com.cn\nexecute-api.cn-northwest-1.amazonaws.com.cn\n" +
  "execute-api.af-south-1.amazonaws.com\nexecute-api.ap-east-1.amazonaws.com\nexecute-api.ap-northeast-1.amazonaws.com\nexecute-api.ap-northeast-2.amazonaws.com\n" +
  "execute-api.ap-northeast-3.amazonaws.com\nexecute-api.ap-south-1.amazonaws.com\nexecute-api.ap-south-2.amazonaws.com\nexecute-api.ap-southeast-1.amazonaws.com\n" +
  "execute-api.ap-southeast-2.amazonaws.com\nexecute-api.ap-southeast-3.amazonaws.com\nexecute-api.ap-southeast-4.amazonaws.com\nexecute-api.ap-southeast-5.amazonaws.com\n" +
  "execute-api.ca-central-1.amazonaws.com\nexecute-api.ca-west-1.amazonaws.com\nexecute-api.eu-central-1.amazonaws.com\nexecute-api.eu-central-2.amazonaws.com\n" +
  "execute-api.eu-north-1.amazonaws.com\nexecute-api.eu-south-1.amazonaws.com\nexecute-api.eu-south-2.amazonaws.com\nexecute-api.eu-west-1.amazonaws.com\n" +
  "execute-api.eu-west-2.amazonaws.com\nexecute-api.eu-west-3.amazonaws.com\nexecute-api.il-central-1.amazonaws.com\nexecute-api.me-central-1.amazonaws.com\n" +
  "execute-api.me-south-1.amazonaws.com\nexecute-api.sa-east-1.amazonaws.com\nexecute-api.us-east-1.amazonaws.com\nexecute-api.us-east-2.amazonaws.com\n" +
  "execute-api.us-gov-east-1.amazonaws.com\nexecute-api.us-gov-west-1.amazonaws.com\nexecute-api.us-west-1.amazonaws.com\nexecute-api.us-west-2.amazonaws.com\n" +
  "consent-portal.bedrock-agentcore.ap-northeast-1.amazonaws.com\nconsent-portal.bedrock-agentcore.ap-northeast-2.amazonaws.com\n" +
  "consent-portal.bedrock-agentcore.ap-south-1.amazonaws.com\nconsent-portal.bedrock-agentcore.ap-south-2.amazonaws.com\nconsent-portal.bedrock-agentcore.ap-southeast-1.amazonaws.com\n" +
  "consent-portal.bedrock-agentcore.ap-southeast-2.amazonaws.com\nconsent-portal.bedrock-agentcore.ap-southeast-5.amazonaws.com\n" +
  "consent-portal.bedrock-agentcore.ap-southeast-7.amazonaws.com\nconsent-portal.bedrock-agentcore.ca-central-1.amazonaws.com\n" +
  "consent-portal.bedrock-agentcore.eu-central-1.amazonaws.com\nconsent-portal.bedrock-agentcore.eu-north-1.amazonaws.com\nconsent-portal.bedrock-agentcore.eu-south-1.amazonaws.com\n" +
  "consent-portal.bedrock-agentcore.eu-south-2.amazonaws.com\nconsent-portal.bedrock-agentcore.eu-west-1.amazonaws.com\nconsent-portal.bedrock-agentcore.eu-west-2.amazonaws.com\n" +
  "consent-portal.bedrock-agentcore.eu-west-3.amazonaws.com\nconsent-portal.bedrock-agentcore.sa-east-1.amazonaws.com\nconsent-portal.bedrock-agentcore.us-east-1.amazonaws.com\n" +
  "consent-portal.bedrock-agentcore.us-east-2.amazonaws.com\nconsent-portal.bedrock-agentcore.us-gov-west-1.amazonaws.com\nconsent-portal.bedrock-agentcore.us-west-1.amazonaws.com\n" +
  "consent-portal.bedrock-agentcore.us-west-2.amazonaws.com\ncloudfront.net\nauth.af-south-1.amazoncognito.com\nauth.ap-east-1.amazoncognito.com\nauth.ap-east-2.amazoncognito.com\n" +
  "auth.ap-northeast-1.amazoncognito.com\nauth.ap-northeast-2.amazoncognito.com\nauth.ap-northeast-3.amazoncognito.com\nauth.ap-south-1.amazoncognito.com\n" +
  "auth.ap-south-2.amazoncognito.com\nauth.ap-southeast-1.amazoncognito.com\nauth.ap-southeast-2.amazoncognito.com\nauth.ap-southeast-3.amazoncognito.com\n" +
  "auth.ap-southeast-4.amazoncognito.com\nauth.ap-southeast-5.amazoncognito.com\nauth.ap-southeast-6.amazoncognito.com\nauth.ap-southeast-7.amazoncognito.com\n" +
  "auth.ca-central-1.amazoncognito.com\nauth.ca-west-1.amazoncognito.com\nauth.eu-central-1.amazoncognito.com\nauth.eu-central-2.amazoncognito.com\nauth.eu-north-1.amazoncognito.com\n" +
  "auth.eu-south-1.amazoncognito.com\nauth.eu-south-2.amazoncognito.com\nauth.eu-west-1.amazoncognito.com\nauth.eu-west-2.amazoncognito.com\nauth.eu-west-3.amazoncognito.com\n" +
  "auth.il-central-1.amazoncognito.com\nauth.me-central-1.amazoncognito.com\nauth.me-south-1.amazoncognito.com\nauth.mx-central-1.amazoncognito.com\nauth.sa-east-1.amazoncognito.com\n" +
  "auth.us-east-1.amazoncognito.com\nauth-fips.us-east-1.amazoncognito.com\nauth.us-east-2.amazoncognito.com\nauth-fips.us-east-2.amazoncognito.com\n" +
  "auth-fips.us-gov-east-1.amazoncognito.com\nauth-fips.us-gov-west-1.amazoncognito.com\nauth.us-west-1.amazoncognito.com\nauth-fips.us-west-1.amazoncognito.com\n" +
  "auth.us-west-2.amazoncognito.com\nauth-fips.us-west-2.amazoncognito.com\nauth.cognito-idp.eusc-de-east-1.on.amazonwebservices.eu\n*.compute.amazonaws.com.cn\n*.compute.amazonaws.com\n" +
  "*.compute-1.amazonaws.com\nus-east-1.amazonaws.com\nemrappui-prod.cn-north-1.amazonaws.com.cn\nemrnotebooks-prod.cn-north-1.amazonaws.com.cn\n" +
  "emrstudio-prod.cn-north-1.amazonaws.com.cn\nemrappui-prod.cn-northwest-1.amazonaws.com.cn\nemrnotebooks-prod.cn-northwest-1.amazonaws.com.cn\n" +
  "emrstudio-prod.cn-northwest-1.amazonaws.com.cn\nemrappui-prod.af-south-1.amazonaws.com\nemrnotebooks-prod.af-south-1.amazonaws.com\nemrstudio-prod.af-south-1.amazonaws.com\n" +
  "emrappui-prod.ap-east-1.amazonaws.com\nemrnotebooks-prod.ap-east-1.amazonaws.com\nemrstudio-prod.ap-east-1.amazonaws.com\nemrappui-prod.ap-northeast-1.amazonaws.com\n" +
  "emrnotebooks-prod.ap-northeast-1.amazonaws.com\nemrstudio-prod.ap-northeast-1.amazonaws.com\nemrappui-prod.ap-northeast-2.amazonaws.com\n" +
  "emrnotebooks-prod.ap-northeast-2.amazonaws.com\nemrstudio-prod.ap-northeast-2.amazonaws.com\nemrappui-prod.ap-northeast-3.amazonaws.com\n" +
  "emrnotebooks-prod.ap-northeast-3.amazonaws.com\nemrstudio-prod.ap-northeast-3.amazonaws.com\nemrappui-prod.ap-south-1.amazonaws.com\nemrnotebooks-prod.ap-south-1.amazonaws.com\n" +
  "emrstudio-prod.ap-south-1.amazonaws.com\nemrappui-prod.ap-south-2.amazonaws.com\nemrnotebooks-prod.ap-south-2.amazonaws.com\nemrstudio-prod.ap-south-2.amazonaws.com\n" +
  "emrappui-prod.ap-southeast-1.amazonaws.com\nemrnotebooks-prod.ap-southeast-1.amazonaws.com\nemrstudio-prod.ap-southeast-1.amazonaws.com\nemrappui-prod.ap-southeast-2.amazonaws.com\n" +
  "emrnotebooks-prod.ap-southeast-2.amazonaws.com\nemrstudio-prod.ap-southeast-2.amazonaws.com\nemrappui-prod.ap-southeast-3.amazonaws.com\n" +
  "emrnotebooks-prod.ap-southeast-3.amazonaws.com\nemrstudio-prod.ap-southeast-3.amazonaws.com\nemrappui-prod.ap-southeast-4.amazonaws.com\n" +
  "emrnotebooks-prod.ap-southeast-4.amazonaws.com\nemrstudio-prod.ap-southeast-4.amazonaws.com\nemrappui-prod.ca-central-1.amazonaws.com\nemrnotebooks-prod.ca-central-1.amazonaws.com\n" +
  "emrstudio-prod.ca-central-1.amazonaws.com\nemrappui-prod.ca-west-1.amazonaws.com\nemrnotebooks-prod.ca-west-1.amazonaws.com\nemrstudio-prod.ca-west-1.amazonaws.com\n" +
  "emrappui-prod.eu-central-1.amazonaws.com\nemrnotebooks-prod.eu-central-1.amazonaws.com\nemrstudio-prod.eu-central-1.amazonaws.com\nemrappui-prod.eu-central-2.amazonaws.com\n" +
  "emrnotebooks-prod.eu-central-2.amazonaws.com\nemrstudio-prod.eu-central-2.amazonaws.com\nemrappui-prod.eu-north-1.amazonaws.com\nemrnotebooks-prod.eu-north-1.amazonaws.com\n" +
  "emrstudio-prod.eu-north-1.amazonaws.com\nemrappui-prod.eu-south-1.amazonaws.com\nemrnotebooks-prod.eu-south-1.amazonaws.com\nemrstudio-prod.eu-south-1.amazonaws.com\n" +
  "emrappui-prod.eu-south-2.amazonaws.com\nemrnotebooks-prod.eu-south-2.amazonaws.com\nemrstudio-prod.eu-south-2.amazonaws.com\nemrappui-prod.eu-west-1.amazonaws.com\n" +
  "emrnotebooks-prod.eu-west-1.amazonaws.com\nemrstudio-prod.eu-west-1.amazonaws.com\nemrappui-prod.eu-west-2.amazonaws.com\nemrnotebooks-prod.eu-west-2.amazonaws.com\n" +
  "emrstudio-prod.eu-west-2.amazonaws.com\nemrappui-prod.eu-west-3.amazonaws.com\nemrnotebooks-prod.eu-west-3.amazonaws.com\nemrstudio-prod.eu-west-3.amazonaws.com\n" +
  "emrappui-prod.il-central-1.amazonaws.com\nemrnotebooks-prod.il-central-1.amazonaws.com\nemrstudio-prod.il-central-1.amazonaws.com\nemrappui-prod.me-central-1.amazonaws.com\n" +
  "emrnotebooks-prod.me-central-1.amazonaws.com\nemrstudio-prod.me-central-1.amazonaws.com\nemrappui-prod.me-south-1.amazonaws.com\nemrnotebooks-prod.me-south-1.amazonaws.com\n" +
  "emrstudio-prod.me-south-1.amazonaws.com\nemrappui-prod.sa-east-1.amazonaws.com\nemrnotebooks-prod.sa-east-1.amazonaws.com\nemrstudio-prod.sa-east-1.amazonaws.com\n" +
  "emrappui-prod.us-east-1.amazonaws.com\nemrnotebooks-prod.us-east-1.amazonaws.com\nemrstudio-prod.us-east-1.amazonaws.com\nemrappui-prod.us-east-2.amazonaws.com\n" +
  "emrnotebooks-prod.us-east-2.amazonaws.com\nemrstudio-prod.us-east-2.amazonaws.com\nemrappui-prod.us-gov-east-1.amazonaws.com\nemrnotebooks-prod.us-gov-east-1.amazonaws.com\n" +
  "emrstudio-prod.us-gov-east-1.amazonaws.com\nemrappui-prod.us-gov-west-1.amazonaws.com\nemrnotebooks-prod.us-gov-west-1.amazonaws.com\nemrstudio-prod.us-gov-west-1.amazonaws.com\n" +
  "emrappui-prod.us-west-1.amazonaws.com\nemrnotebooks-prod.us-west-1.amazonaws.com\nemrstudio-prod.us-west-1.amazonaws.com\nemrappui-prod.us-west-2.amazonaws.com\n" +
  "emrnotebooks-prod.us-west-2.amazonaws.com\nemrstudio-prod.us-west-2.amazonaws.com\namazonlightsail.com\n*.ap-east-1.cs.amazonlightsail.com\n*.ap-northeast-1.cs.amazonlightsail.com\n" +
  "*.ap-northeast-2.cs.amazonlightsail.com\n*.ap-south-1.cs.amazonlightsail.com\n*.ap-southeast-1.cs.amazonlightsail.com\n*.ap-southeast-2.cs.amazonlightsail.com\n" +
  "*.ap-southeast-3.cs.amazonlightsail.com\n*.ap-southeast-5.cs.amazonlightsail.com\n*.ca-central-1.cs.amazonlightsail.com\n*.eu-central-1.cs.amazonlightsail.com\n" +
  "*.eu-north-1.cs.amazonlightsail.com\n*.eu-south-2.cs.amazonlightsail.com\n*.eu-west-1.cs.amazonlightsail.com\n*.eu-west-2.cs.amazonlightsail.com\n*.eu-west-3.cs.amazonlightsail.com\n" +
  "*.sa-east-1.cs.amazonlightsail.com\n*.us-east-1.cs.amazonlightsail.com\n*.us-east-2.cs.amazonlightsail.com\n*.us-west-2.cs.amazonlightsail.com\n*.airflow.af-south-1.on.aws\n" +
  "*.airflow.ap-east-1.on.aws\n*.airflow.ap-northeast-1.on.aws\n*.airflow.ap-northeast-2.on.aws\n*.airflow.ap-northeast-3.on.aws\n*.airflow.ap-south-1.on.aws\n*.airflow.ap-south-2.on.aws\n" +
  "*.airflow.ap-southeast-1.on.aws\n*.airflow.ap-southeast-2.on.aws\n*.airflow.ap-southeast-3.on.aws\n*.airflow.ap-southeast-4.on.aws\n*.airflow.ap-southeast-5.on.aws\n" +
  "*.airflow.ap-southeast-7.on.aws\n*.airflow.ca-central-1.on.aws\n*.airflow.ca-west-1.on.aws\n*.airflow.eu-central-1.on.aws\n*.airflow.eu-central-2.on.aws\n*.airflow.eu-north-1.on.aws\n" +
  "*.airflow.eu-south-1.on.aws\n*.airflow.eu-south-2.on.aws\n*.airflow.eu-west-1.on.aws\n*.airflow.eu-west-2.on.aws\n*.airflow.eu-west-3.on.aws\n*.airflow.il-central-1.on.aws\n" +
  "*.airflow.me-central-1.on.aws\n*.airflow.me-south-1.on.aws\n*.airflow.sa-east-1.on.aws\n*.airflow.us-east-1.on.aws\n*.airflow.us-east-2.on.aws\n*.airflow.us-west-1.on.aws\n" +
  "*.airflow.us-west-2.on.aws\n*.cn-north-1.airflow.amazonaws.com.cn\n*.cn-northwest-1.airflow.amazonaws.com.cn\n*.airflow.cn-north-1.on.amazonwebservices.com.cn\n" +
  "*.airflow.cn-northwest-1.on.amazonwebservices.com.cn\n*.af-south-1.airflow.amazonaws.com\n*.ap-east-1.airflow.amazonaws.com\n*.ap-northeast-1.airflow.amazonaws.com\n" +
  "*.ap-northeast-2.airflow.amazonaws.com\n*.ap-northeast-3.airflow.amazonaws.com\n*.ap-south-1.airflow.amazonaws.com\n*.ap-south-2.airflow.amazonaws.com\n" +
  "*.ap-southeast-1.airflow.amazonaws.com\n*.ap-southeast-2.airflow.amazonaws.com\n*.ap-southeast-3.airflow.amazonaws.com\n*.ap-southeast-4.airflow.amazonaws.com\n" +
  "*.ap-southeast-5.airflow.amazonaws.com\n*.ap-southeast-7.airflow.amazonaws.com\n*.ca-central-1.airflow.amazonaws.com\n*.ca-west-1.airflow.amazonaws.com\n" +
  "*.eu-central-1.airflow.amazonaws.com\n*.eu-central-2.airflow.amazonaws.com\n*.eu-north-1.airflow.amazonaws.com\n*.eu-south-1.airflow.amazonaws.com\n*.eu-south-2.airflow.amazonaws.com\n" +
  "*.eu-west-1.airflow.amazonaws.com\n*.eu-west-2.airflow.amazonaws.com\n*.eu-west-3.airflow.amazonaws.com\n*.il-central-1.airflow.amazonaws.com\n*.me-central-1.airflow.amazonaws.com\n" +
  "*.me-south-1.airflow.amazonaws.com\n*.sa-east-1.airflow.amazonaws.com\n*.us-east-1.airflow.amazonaws.com\n*.us-east-2.airflow.amazonaws.com\n*.us-west-1.airflow.amazonaws.com\n" +
  "*.us-west-2.airflow.amazonaws.com\n*.rds.cn-north-1.amazonaws.com.cn\n*.rds.cn-northwest-1.amazonaws.com.cn\n*.af-south-1.rds.amazonaws.com\n*.ap-east-1.rds.amazonaws.com\n" +
  "*.ap-east-2.rds.amazonaws.com\n*.ap-northeast-1.rds.amazonaws.com\n*.ap-northeast-2.rds.amazonaws.com\n*.ap-northeast-3.rds.amazonaws.com\n*.ap-south-1.rds.amazonaws.com\n" +
  "*.ap-south-2.rds.amazonaws.com\n*.ap-southeast-1.rds.amazonaws.com\n*.ap-southeast-2.rds.amazonaws.com\n*.ap-southeast-3.rds.amazonaws.com\n*.ap-southeast-4.rds.amazonaws.com\n" +
  "*.ap-southeast-5.rds.amazonaws.com\n*.ap-southeast-6.rds.amazonaws.com\n*.ap-southeast-7.rds.amazonaws.com\n*.ca-central-1.rds.amazonaws.com\n*.ca-west-1.rds.amazonaws.com\n" +
  "*.eu-central-1.rds.amazonaws.com\n*.eu-central-2.rds.amazonaws.com\n*.eu-west-1.rds.amazonaws.com\n*.eu-west-2.rds.amazonaws.com\n*.eu-west-3.rds.amazonaws.com\n" +
  "*.il-central-1.rds.amazonaws.com\n*.me-central-1.rds.amazonaws.com\n*.me-south-1.rds.amazonaws.com\n*.mx-central-1.rds.amazonaws.com\n*.sa-east-1.rds.amazonaws.com\n" +
  "*.us-east-1.rds.amazonaws.com\n*.us-east-2.rds.amazonaws.com\n*.us-gov-east-1.rds.amazonaws.com\n*.us-gov-west-1.rds.amazonaws.com\n*.us-northeast-1.rds.amazonaws.com\n" +
  "*.us-west-1.rds.amazonaws.com\n*.us-west-2.rds.amazonaws.com\ns3.dualstack.cn-north-1.amazonaws.com.cn\ns3-accesspoint.dualstack.cn-north-1.amazonaws.com.cn\n" +
  "s3-website.dualstack.cn-north-1.amazonaws.com.cn\ns3.cn-north-1.amazonaws.com.cn\ns3-accesspoint.cn-north-1.amazonaws.com.cn\ns3-deprecated.cn-north-1.amazonaws.com.cn\n" +
  "s3-object-lambda.cn-north-1.amazonaws.com.cn\ns3-website.cn-north-1.amazonaws.com.cn\ns3.dualstack.cn-northwest-1.amazonaws.com.cn\n" +
  "s3-accesspoint.dualstack.cn-northwest-1.amazonaws.com.cn\ns3.cn-northwest-1.amazonaws.com.cn\ns3-accesspoint.cn-northwest-1.amazonaws.com.cn\n" +
  "s3-object-lambda.cn-northwest-1.amazonaws.com.cn\ns3-website.cn-northwest-1.amazonaws.com.cn\ns3.dualstack.af-south-1.amazonaws.com\ns3-accesspoint.dualstack.af-south-1.amazonaws.com\n" +
  "s3-website.dualstack.af-south-1.amazonaws.com\ns3.af-south-1.amazonaws.com\ns3-accesspoint.af-south-1.amazonaws.com\ns3-object-lambda.af-south-1.amazonaws.com\n" +
  "s3-website.af-south-1.amazonaws.com\ns3.dualstack.ap-east-1.amazonaws.com\ns3-accesspoint.dualstack.ap-east-1.amazonaws.com\ns3.ap-east-1.amazonaws.com\n" +
  "s3-accesspoint.ap-east-1.amazonaws.com\ns3-object-lambda.ap-east-1.amazonaws.com\ns3-website.ap-east-1.amazonaws.com\ns3.dualstack.ap-northeast-1.amazonaws.com\n" +
  "s3-accesspoint.dualstack.ap-northeast-1.amazonaws.com\ns3-website.dualstack.ap-northeast-1.amazonaws.com\ns3.ap-northeast-1.amazonaws.com\ns3-accesspoint.ap-northeast-1.amazonaws.com\n" +
  "s3-object-lambda.ap-northeast-1.amazonaws.com\ns3-website.ap-northeast-1.amazonaws.com\ns3.dualstack.ap-northeast-2.amazonaws.com\n" +
  "s3-accesspoint.dualstack.ap-northeast-2.amazonaws.com\ns3-website.dualstack.ap-northeast-2.amazonaws.com\ns3.ap-northeast-2.amazonaws.com\ns3-accesspoint.ap-northeast-2.amazonaws.com\n" +
  "s3-object-lambda.ap-northeast-2.amazonaws.com\ns3-website.ap-northeast-2.amazonaws.com\ns3.dualstack.ap-northeast-3.amazonaws.com\n" +
  "s3-accesspoint.dualstack.ap-northeast-3.amazonaws.com\ns3-website.dualstack.ap-northeast-3.amazonaws.com\ns3.ap-northeast-3.amazonaws.com\ns3-accesspoint.ap-northeast-3.amazonaws.com\n" +
  "s3-object-lambda.ap-northeast-3.amazonaws.com\ns3-website.ap-northeast-3.amazonaws.com\ns3.dualstack.ap-south-1.amazonaws.com\ns3-accesspoint.dualstack.ap-south-1.amazonaws.com\n" +
  "s3-website.dualstack.ap-south-1.amazonaws.com\ns3.ap-south-1.amazonaws.com\ns3-accesspoint.ap-south-1.amazonaws.com\ns3-object-lambda.ap-south-1.amazonaws.com\n" +
  "s3-website.ap-south-1.amazonaws.com\ns3.dualstack.ap-south-2.amazonaws.com\ns3-accesspoint.dualstack.ap-south-2.amazonaws.com\ns3-website.dualstack.ap-south-2.amazonaws.com\n" +
  "s3.ap-south-2.amazonaws.com\ns3-accesspoint.ap-south-2.amazonaws.com\ns3-object-lambda.ap-south-2.amazonaws.com\ns3-website.ap-south-2.amazonaws.com\n" +
  "s3.dualstack.ap-southeast-1.amazonaws.com\ns3-accesspoint.dualstack.ap-southeast-1.amazonaws.com\ns3-website.dualstack.ap-southeast-1.amazonaws.com\ns3.ap-southeast-1.amazonaws.com\n" +
  "s3-accesspoint.ap-southeast-1.amazonaws.com\ns3-object-lambda.ap-southeast-1.amazonaws.com\ns3-website.ap-southeast-1.amazonaws.com\ns3.dualstack.ap-southeast-2.amazonaws.com\n" +
  "s3-accesspoint.dualstack.ap-southeast-2.amazonaws.com\ns3-website.dualstack.ap-southeast-2.amazonaws.com\ns3.ap-southeast-2.amazonaws.com\ns3-accesspoint.ap-southeast-2.amazonaws.com\n" +
  "s3-object-lambda.ap-southeast-2.amazonaws.com\ns3-website.ap-southeast-2.amazonaws.com\ns3.dualstack.ap-southeast-3.amazonaws.com\n" +
  "s3-accesspoint.dualstack.ap-southeast-3.amazonaws.com\ns3-website.dualstack.ap-southeast-3.amazonaws.com\ns3.ap-southeast-3.amazonaws.com\ns3-accesspoint.ap-southeast-3.amazonaws.com\n" +
  "s3-object-lambda.ap-southeast-3.amazonaws.com\ns3-website.ap-southeast-3.amazonaws.com\ns3.dualstack.ap-southeast-4.amazonaws.com\n" +
  "s3-accesspoint.dualstack.ap-southeast-4.amazonaws.com\ns3-website.dualstack.ap-southeast-4.amazonaws.com\ns3.ap-southeast-4.amazonaws.com\ns3-accesspoint.ap-southeast-4.amazonaws.com\n" +
  "s3-object-lambda.ap-southeast-4.amazonaws.com\ns3-website.ap-southeast-4.amazonaws.com\ns3.dualstack.ap-southeast-5.amazonaws.com\n" +
  "s3-accesspoint.dualstack.ap-southeast-5.amazonaws.com\ns3-website.dualstack.ap-southeast-5.amazonaws.com\ns3.ap-southeast-5.amazonaws.com\ns3-accesspoint.ap-southeast-5.amazonaws.com\n" +
  "s3-deprecated.ap-southeast-5.amazonaws.com\ns3-object-lambda.ap-southeast-5.amazonaws.com\ns3-website.ap-southeast-5.amazonaws.com\ns3.dualstack.ca-central-1.amazonaws.com\n" +
  "s3-accesspoint.dualstack.ca-central-1.amazonaws.com\ns3-accesspoint-fips.dualstack.ca-central-1.amazonaws.com\ns3-fips.dualstack.ca-central-1.amazonaws.com\n" +
  "s3-website.dualstack.ca-central-1.amazonaws.com\ns3.ca-central-1.amazonaws.com\ns3-accesspoint.ca-central-1.amazonaws.com\ns3-accesspoint-fips.ca-central-1.amazonaws.com\n" +
  "s3-fips.ca-central-1.amazonaws.com\ns3-object-lambda.ca-central-1.amazonaws.com\ns3-website.ca-central-1.amazonaws.com\ns3.dualstack.ca-west-1.amazonaws.com\n" +
  "s3-accesspoint.dualstack.ca-west-1.amazonaws.com\ns3-accesspoint-fips.dualstack.ca-west-1.amazonaws.com\ns3-fips.dualstack.ca-west-1.amazonaws.com\n" +
  "s3-website.dualstack.ca-west-1.amazonaws.com\ns3.ca-west-1.amazonaws.com\ns3-accesspoint.ca-west-1.amazonaws.com\ns3-accesspoint-fips.ca-west-1.amazonaws.com\n" +
  "s3-fips.ca-west-1.amazonaws.com\ns3-object-lambda.ca-west-1.amazonaws.com\ns3-website.ca-west-1.amazonaws.com\ns3.dualstack.eu-central-1.amazonaws.com\n" +
  "s3-accesspoint.dualstack.eu-central-1.amazonaws.com\ns3-website.dualstack.eu-central-1.amazonaws.com\ns3.eu-central-1.amazonaws.com\ns3-accesspoint.eu-central-1.amazonaws.com\n" +
  "s3-object-lambda.eu-central-1.amazonaws.com\ns3-website.eu-central-1.amazonaws.com\ns3.dualstack.eu-central-2.amazonaws.com\ns3-accesspoint.dualstack.eu-central-2.amazonaws.com\n" +
  "s3-website.dualstack.eu-central-2.amazonaws.com\ns3.eu-central-2.amazonaws.com\ns3-accesspoint.eu-central-2.amazonaws.com\ns3-object-lambda.eu-central-2.amazonaws.com\n" +
  "s3-website.eu-central-2.amazonaws.com\ns3.dualstack.eu-north-1.amazonaws.com\ns3-accesspoint.dualstack.eu-north-1.amazonaws.com\ns3.eu-north-1.amazonaws.com\n" +
  "s3-accesspoint.eu-north-1.amazonaws.com\ns3-object-lambda.eu-north-1.amazonaws.com\ns3-website.eu-north-1.amazonaws.com\ns3.dualstack.eu-south-1.amazonaws.com\n" +
  "s3-accesspoint.dualstack.eu-south-1.amazonaws.com\ns3-website.dualstack.eu-south-1.amazonaws.com\ns3.eu-south-1.amazonaws.com\ns3-accesspoint.eu-south-1.amazonaws.com\n" +
  "s3-object-lambda.eu-south-1.amazonaws.com\ns3-website.eu-south-1.amazonaws.com\ns3.dualstack.eu-south-2.amazonaws.com\ns3-accesspoint.dualstack.eu-south-2.amazonaws.com\n" +
  "s3-website.dualstack.eu-south-2.amazonaws.com\ns3.eu-south-2.amazonaws.com\ns3-accesspoint.eu-south-2.amazonaws.com\ns3-object-lambda.eu-south-2.amazonaws.com\n" +
  "s3-website.eu-south-2.amazonaws.com\ns3.dualstack.eu-west-1.amazonaws.com\ns3-accesspoint.dualstack.eu-west-1.amazonaws.com\ns3-website.dualstack.eu-west-1.amazonaws.com\n" +
  "s3.eu-west-1.amazonaws.com\ns3-accesspoint.eu-west-1.amazonaws.com\ns3-deprecated.eu-west-1.amazonaws.com\ns3-object-lambda.eu-west-1.amazonaws.com\ns3-website.eu-west-1.amazonaws.com\n" +
  "s3.dualstack.eu-west-2.amazonaws.com\ns3-accesspoint.dualstack.eu-west-2.amazonaws.com\ns3.eu-west-2.amazonaws.com\ns3-accesspoint.eu-west-2.amazonaws.com\n" +
  "s3-object-lambda.eu-west-2.amazonaws.com\ns3-website.eu-west-2.amazonaws.com\ns3.dualstack.eu-west-3.amazonaws.com\ns3-accesspoint.dualstack.eu-west-3.amazonaws.com\n" +
  "s3-website.dualstack.eu-west-3.amazonaws.com\ns3.eu-west-3.amazonaws.com\ns3-accesspoint.eu-west-3.amazonaws.com\ns3-object-lambda.eu-west-3.amazonaws.com\n" +
  "s3-website.eu-west-3.amazonaws.com\ns3.dualstack.il-central-1.amazonaws.com\ns3-accesspoint.dualstack.il-central-1.amazonaws.com\ns3-website.dualstack.il-central-1.amazonaws.com\n" +
  "s3.il-central-1.amazonaws.com\ns3-accesspoint.il-central-1.amazonaws.com\ns3-object-lambda.il-central-1.amazonaws.com\ns3-website.il-central-1.amazonaws.com\n" +
  "s3.dualstack.me-central-1.amazonaws.com\ns3-accesspoint.dualstack.me-central-1.amazonaws.com\ns3-website.dualstack.me-central-1.amazonaws.com\ns3.me-central-1.amazonaws.com\n" +
  "s3-accesspoint.me-central-1.amazonaws.com\ns3-object-lambda.me-central-1.amazonaws.com\ns3-website.me-central-1.amazonaws.com\ns3.dualstack.me-south-1.amazonaws.com\n" +
  "s3-accesspoint.dualstack.me-south-1.amazonaws.com\ns3.me-south-1.amazonaws.com\ns3-accesspoint.me-south-1.amazonaws.com\ns3-object-lambda.me-south-1.amazonaws.com\n" +
  "s3-website.me-south-1.amazonaws.com\ns3.amazonaws.com\ns3-1.amazonaws.com\ns3-ap-east-1.amazonaws.com\ns3-ap-northeast-1.amazonaws.com\ns3-ap-northeast-2.amazonaws.com\n" +
  "s3-ap-northeast-3.amazonaws.com\ns3-ap-south-1.amazonaws.com\ns3-ap-southeast-1.amazonaws.com\ns3-ap-southeast-2.amazonaws.com\ns3-ca-central-1.amazonaws.com\n" +
  "s3-eu-central-1.amazonaws.com\ns3-eu-north-1.amazonaws.com\ns3-eu-west-1.amazonaws.com\ns3-eu-west-2.amazonaws.com\ns3-eu-west-3.amazonaws.com\ns3-external-1.amazonaws.com\n" +
  "s3-fips-us-gov-east-1.amazonaws.com\ns3-fips-us-gov-west-1.amazonaws.com\nmrap.accesspoint.s3-global.amazonaws.com\ns3-me-south-1.amazonaws.com\ns3-sa-east-1.amazonaws.com\n" +
  "s3-us-east-2.amazonaws.com\ns3-us-gov-east-1.amazonaws.com\ns3-us-gov-west-1.amazonaws.com\ns3-us-west-1.amazonaws.com\ns3-us-west-2.amazonaws.com\n" +
  "s3-website-ap-northeast-1.amazonaws.com\ns3-website-ap-southeast-1.amazonaws.com\ns3-website-ap-southeast-2.amazonaws.com\ns3-website-eu-west-1.amazonaws.com\n" +
  "s3-website-sa-east-1.amazonaws.com\ns3-website-us-east-1.amazonaws.com\ns3-website-us-gov-west-1.amazonaws.com\ns3-website-us-west-1.amazonaws.com\ns3-website-us-west-2.amazonaws.com\n" +
  "s3.dualstack.sa-east-1.amazonaws.com\ns3-accesspoint.dualstack.sa-east-1.amazonaws.com\ns3-website.dualstack.sa-east-1.amazonaws.com\ns3.sa-east-1.amazonaws.com\n" +
  "s3-accesspoint.sa-east-1.amazonaws.com\ns3-object-lambda.sa-east-1.amazonaws.com\ns3-website.sa-east-1.amazonaws.com\ns3.dualstack.us-east-1.amazonaws.com\n" +
  "s3-accesspoint.dualstack.us-east-1.amazonaws.com\ns3-accesspoint-fips.dualstack.us-east-1.amazonaws.com\ns3-fips.dualstack.us-east-1.amazonaws.com\n" +
  "s3-website.dualstack.us-east-1.amazonaws.com\ns3.us-east-1.amazonaws.com\ns3-accesspoint.us-east-1.amazonaws.com\ns3-accesspoint-fips.us-east-1.amazonaws.com\n" +
  "s3-deprecated.us-east-1.amazonaws.com\ns3-fips.us-east-1.amazonaws.com\ns3-object-lambda.us-east-1.amazonaws.com\ns3-website.us-east-1.amazonaws.com\n" +
  "s3.dualstack.us-east-2.amazonaws.com\ns3-accesspoint.dualstack.us-east-2.amazonaws.com\ns3-accesspoint-fips.dualstack.us-east-2.amazonaws.com\n" +
  "s3-fips.dualstack.us-east-2.amazonaws.com\ns3-website.dualstack.us-east-2.amazonaws.com\ns3.us-east-2.amazonaws.com\ns3-accesspoint.us-east-2.amazonaws.com\n" +
  "s3-accesspoint-fips.us-east-2.amazonaws.com\ns3-deprecated.us-east-2.amazonaws.com\ns3-fips.us-east-2.amazonaws.com\ns3-object-lambda.us-east-2.amazonaws.com\n" +
  "s3-website.us-east-2.amazonaws.com\ns3.dualstack.us-gov-east-1.amazonaws.com\ns3-accesspoint.dualstack.us-gov-east-1.amazonaws.com\n" +
  "s3-accesspoint-fips.dualstack.us-gov-east-1.amazonaws.com\ns3-fips.dualstack.us-gov-east-1.amazonaws.com\ns3-website.dualstack.us-gov-east-1.amazonaws.com\n" +
  "s3.us-gov-east-1.amazonaws.com\ns3-accesspoint.us-gov-east-1.amazonaws.com\ns3-accesspoint-fips.us-gov-east-1.amazonaws.com\ns3-fips.us-gov-east-1.amazonaws.com\n" +
  "s3-object-lambda.us-gov-east-1.amazonaws.com\ns3-website.us-gov-east-1.amazonaws.com\ns3.dualstack.us-gov-west-1.amazonaws.com\ns3-accesspoint.dualstack.us-gov-west-1.amazonaws.com\n" +
  "s3-accesspoint-fips.dualstack.us-gov-west-1.amazonaws.com\ns3-fips.dualstack.us-gov-west-1.amazonaws.com\ns3-website.dualstack.us-gov-west-1.amazonaws.com\n" +
  "s3.us-gov-west-1.amazonaws.com\ns3-accesspoint.us-gov-west-1.amazonaws.com\ns3-accesspoint-fips.us-gov-west-1.amazonaws.com\ns3-fips.us-gov-west-1.amazonaws.com\n" +
  "s3-object-lambda.us-gov-west-1.amazonaws.com\ns3-website.us-gov-west-1.amazonaws.com\ns3.dualstack.us-west-1.amazonaws.com\ns3-accesspoint.dualstack.us-west-1.amazonaws.com\n" +
  "s3-accesspoint-fips.dualstack.us-west-1.amazonaws.com\ns3-fips.dualstack.us-west-1.amazonaws.com\ns3-website.dualstack.us-west-1.amazonaws.com\ns3.us-west-1.amazonaws.com\n" +
  "s3-accesspoint.us-west-1.amazonaws.com\ns3-accesspoint-fips.us-west-1.amazonaws.com\ns3-fips.us-west-1.amazonaws.com\ns3-object-lambda.us-west-1.amazonaws.com\n" +
  "s3-website.us-west-1.amazonaws.com\ns3.dualstack.us-west-2.amazonaws.com\ns3-accesspoint.dualstack.us-west-2.amazonaws.com\ns3-accesspoint-fips.dualstack.us-west-2.amazonaws.com\n" +
  "s3-fips.dualstack.us-west-2.amazonaws.com\ns3-website.dualstack.us-west-2.amazonaws.com\ns3.us-west-2.amazonaws.com\ns3-accesspoint.us-west-2.amazonaws.com\n" +
  "s3-accesspoint-fips.us-west-2.amazonaws.com\ns3-deprecated.us-west-2.amazonaws.com\ns3-fips.us-west-2.amazonaws.com\ns3-object-lambda.us-west-2.amazonaws.com\n" +
  "s3-website.us-west-2.amazonaws.com\nlabeling.ap-northeast-1.sagemaker.aws\nlabeling.ap-northeast-2.sagemaker.aws\nlabeling.ap-south-1.sagemaker.aws\n" +
  "labeling.ap-southeast-1.sagemaker.aws\nlabeling.ap-southeast-2.sagemaker.aws\nlabeling.ca-central-1.sagemaker.aws\nlabeling.eu-central-1.sagemaker.aws\n" +
  "labeling.eu-west-1.sagemaker.aws\nlabeling.eu-west-2.sagemaker.aws\nlabeling.us-east-1.sagemaker.aws\nlabeling.us-east-2.sagemaker.aws\nlabeling.us-west-2.sagemaker.aws\n" +
  "notebook.af-south-1.sagemaker.aws\nnotebook.ap-east-1.sagemaker.aws\nnotebook.ap-northeast-1.sagemaker.aws\nnotebook.ap-northeast-2.sagemaker.aws\n" +
  "notebook.ap-northeast-3.sagemaker.aws\nnotebook.ap-south-1.sagemaker.aws\nnotebook.ap-south-2.sagemaker.aws\nnotebook.ap-southeast-1.sagemaker.aws\n" +
  "notebook.ap-southeast-2.sagemaker.aws\nnotebook.ap-southeast-3.sagemaker.aws\nnotebook.ap-southeast-4.sagemaker.aws\nnotebook.ca-central-1.sagemaker.aws\n" +
  "notebook-fips.ca-central-1.sagemaker.aws\nnotebook.ca-west-1.sagemaker.aws\nnotebook-fips.ca-west-1.sagemaker.aws\nnotebook.eu-central-1.sagemaker.aws\n" +
  "notebook.eu-central-2.sagemaker.aws\nnotebook.eu-north-1.sagemaker.aws\nnotebook.eu-south-1.sagemaker.aws\nnotebook.eu-south-2.sagemaker.aws\nnotebook.eu-west-1.sagemaker.aws\n" +
  "notebook.eu-west-2.sagemaker.aws\nnotebook.eu-west-3.sagemaker.aws\nnotebook.il-central-1.sagemaker.aws\nnotebook.me-central-1.sagemaker.aws\nnotebook.me-south-1.sagemaker.aws\n" +
  "notebook.sa-east-1.sagemaker.aws\nnotebook.us-east-1.sagemaker.aws\nnotebook-fips.us-east-1.sagemaker.aws\nnotebook.us-east-2.sagemaker.aws\nnotebook-fips.us-east-2.sagemaker.aws\n" +
  "notebook.us-gov-east-1.sagemaker.aws\nnotebook-fips.us-gov-east-1.sagemaker.aws\nnotebook.us-gov-west-1.sagemaker.aws\nnotebook-fips.us-gov-west-1.sagemaker.aws\n" +
  "notebook.us-west-1.sagemaker.aws\nnotebook-fips.us-west-1.sagemaker.aws\nnotebook.us-west-2.sagemaker.aws\nnotebook-fips.us-west-2.sagemaker.aws\nnotebook.cn-north-1.sagemaker.com.cn\n" +
  "notebook.cn-northwest-1.sagemaker.com.cn\nstudio.af-south-1.sagemaker.aws\nstudio.ap-east-1.sagemaker.aws\nstudio.ap-northeast-1.sagemaker.aws\nstudio.ap-northeast-2.sagemaker.aws\n" +
  "studio.ap-northeast-3.sagemaker.aws\nstudio.ap-south-1.sagemaker.aws\nstudio.ap-southeast-1.sagemaker.aws\nstudio.ap-southeast-2.sagemaker.aws\nstudio.ap-southeast-3.sagemaker.aws\n" +
  "studio.ca-central-1.sagemaker.aws\nstudio.eu-central-1.sagemaker.aws\nstudio.eu-central-2.sagemaker.aws\nstudio.eu-north-1.sagemaker.aws\nstudio.eu-south-1.sagemaker.aws\n" +
  "studio.eu-south-2.sagemaker.aws\nstudio.eu-west-1.sagemaker.aws\nstudio.eu-west-2.sagemaker.aws\nstudio.eu-west-3.sagemaker.aws\nstudio.il-central-1.sagemaker.aws\n" +
  "studio.me-central-1.sagemaker.aws\nstudio.me-south-1.sagemaker.aws\nstudio.sa-east-1.sagemaker.aws\nstudio.us-east-1.sagemaker.aws\nstudio.us-east-2.sagemaker.aws\n" +
  "studio.us-gov-east-1.sagemaker.aws\nstudio-fips.us-gov-east-1.sagemaker.aws\nstudio.us-gov-west-1.sagemaker.aws\nstudio-fips.us-gov-west-1.sagemaker.aws\n" +
  "studio.us-west-1.sagemaker.aws\nstudio.us-west-2.sagemaker.aws\nstudio.cn-north-1.sagemaker.com.cn\nstudio.cn-northwest-1.sagemaker.com.cn\n*.experiments.sagemaker.aws\n" +
  "analytics-gateway.ap-northeast-1.amazonaws.com\nanalytics-gateway.ap-northeast-2.amazonaws.com\nanalytics-gateway.ap-south-1.amazonaws.com\n" +
  "analytics-gateway.ap-southeast-1.amazonaws.com\nanalytics-gateway.ap-southeast-2.amazonaws.com\nanalytics-gateway.eu-central-1.amazonaws.com\n" +
  "analytics-gateway.eu-west-1.amazonaws.com\nanalytics-gateway.us-east-1.amazonaws.com\nanalytics-gateway.us-east-2.amazonaws.com\nanalytics-gateway.us-west-2.amazonaws.com\n" +
  "amplifyapp.com\n*.awsapprunner.com\nwebview-assets.aws-cloud9.af-south-1.amazonaws.com\nvfs.cloud9.af-south-1.amazonaws.com\nwebview-assets.cloud9.af-south-1.amazonaws.com\n" +
  "webview-assets.aws-cloud9.ap-east-1.amazonaws.com\nvfs.cloud9.ap-east-1.amazonaws.com\nwebview-assets.cloud9.ap-east-1.amazonaws.com\n" +
  "webview-assets.aws-cloud9.ap-northeast-1.amazonaws.com\nvfs.cloud9.ap-northeast-1.amazonaws.com\nwebview-assets.cloud9.ap-northeast-1.amazonaws.com\n" +
  "webview-assets.aws-cloud9.ap-northeast-2.amazonaws.com\nvfs.cloud9.ap-northeast-2.amazonaws.com\nwebview-assets.cloud9.ap-northeast-2.amazonaws.com\n" +
  "webview-assets.aws-cloud9.ap-northeast-3.amazonaws.com\nvfs.cloud9.ap-northeast-3.amazonaws.com\nwebview-assets.cloud9.ap-northeast-3.amazonaws.com\n" +
  "webview-assets.aws-cloud9.ap-south-1.amazonaws.com\nvfs.cloud9.ap-south-1.amazonaws.com\nwebview-assets.cloud9.ap-south-1.amazonaws.com\n" +
  "webview-assets.aws-cloud9.ap-southeast-1.amazonaws.com\nvfs.cloud9.ap-southeast-1.amazonaws.com\nwebview-assets.cloud9.ap-southeast-1.amazonaws.com\n" +
  "webview-assets.aws-cloud9.ap-southeast-2.amazonaws.com\nvfs.cloud9.ap-southeast-2.amazonaws.com\nwebview-assets.cloud9.ap-southeast-2.amazonaws.com\n" +
  "webview-assets.aws-cloud9.ca-central-1.amazonaws.com\nvfs.cloud9.ca-central-1.amazonaws.com\nwebview-assets.cloud9.ca-central-1.amazonaws.com\n" +
  "webview-assets.aws-cloud9.eu-central-1.amazonaws.com\nvfs.cloud9.eu-central-1.amazonaws.com\nwebview-assets.cloud9.eu-central-1.amazonaws.com\n" +
  "webview-assets.aws-cloud9.eu-north-1.amazonaws.com\nvfs.cloud9.eu-north-1.amazonaws.com\nwebview-assets.cloud9.eu-north-1.amazonaws.com\n" +
  "webview-assets.aws-cloud9.eu-south-1.amazonaws.com\nvfs.cloud9.eu-south-1.amazonaws.com\nwebview-assets.cloud9.eu-south-1.amazonaws.com\n" +
  "webview-assets.aws-cloud9.eu-west-1.amazonaws.com\nvfs.cloud9.eu-west-1.amazonaws.com\nwebview-assets.cloud9.eu-west-1.amazonaws.com\n" +
  "webview-assets.aws-cloud9.eu-west-2.amazonaws.com\nvfs.cloud9.eu-west-2.amazonaws.com\nwebview-assets.cloud9.eu-west-2.amazonaws.com\n" +
  "webview-assets.aws-cloud9.eu-west-3.amazonaws.com\nvfs.cloud9.eu-west-3.amazonaws.com\nwebview-assets.cloud9.eu-west-3.amazonaws.com\n" +
  "webview-assets.aws-cloud9.il-central-1.amazonaws.com\nvfs.cloud9.il-central-1.amazonaws.com\nwebview-assets.aws-cloud9.me-south-1.amazonaws.com\nvfs.cloud9.me-south-1.amazonaws.com\n" +
  "webview-assets.cloud9.me-south-1.amazonaws.com\nwebview-assets.aws-cloud9.sa-east-1.amazonaws.com\nvfs.cloud9.sa-east-1.amazonaws.com\nwebview-assets.cloud9.sa-east-1.amazonaws.com\n" +
  "webview-assets.aws-cloud9.us-east-1.amazonaws.com\nvfs.cloud9.us-east-1.amazonaws.com\nwebview-assets.cloud9.us-east-1.amazonaws.com\n" +
  "webview-assets.aws-cloud9.us-east-2.amazonaws.com\nvfs.cloud9.us-east-2.amazonaws.com\nwebview-assets.cloud9.us-east-2.amazonaws.com\n" +
  "webview-assets.aws-cloud9.us-west-1.amazonaws.com\nvfs.cloud9.us-west-1.amazonaws.com\nwebview-assets.cloud9.us-west-1.amazonaws.com\n" +
  "webview-assets.aws-cloud9.us-west-2.amazonaws.com\nvfs.cloud9.us-west-2.amazonaws.com\nwebview-assets.cloud9.us-west-2.amazonaws.com\nawsapps.com\ncn-north-1.eb.amazonaws.com.cn\n" +
  "cn-northwest-1.eb.amazonaws.com.cn\nelasticbeanstalk.com\naf-south-1.elasticbeanstalk.com\nap-east-1.elasticbeanstalk.com\nap-northeast-1.elasticbeanstalk.com\n" +
  "ap-northeast-2.elasticbeanstalk.com\nap-northeast-3.elasticbeanstalk.com\nap-south-1.elasticbeanstalk.com\nap-south-2.elasticbeanstalk.com\nap-southeast-1.elasticbeanstalk.com\n" +
  "ap-southeast-2.elasticbeanstalk.com\nap-southeast-3.elasticbeanstalk.com\nap-southeast-4.elasticbeanstalk.com\nap-southeast-5.elasticbeanstalk.com\nap-southeast-6.elasticbeanstalk.com\n" +
  "ap-southeast-7.elasticbeanstalk.com\nca-central-1.elasticbeanstalk.com\nca-west-1.elasticbeanstalk.com\neu-central-1.elasticbeanstalk.com\neu-central-2.elasticbeanstalk.com\n" +
  "eu-north-1.elasticbeanstalk.com\neu-south-1.elasticbeanstalk.com\neu-south-2.elasticbeanstalk.com\neu-west-1.elasticbeanstalk.com\neu-west-2.elasticbeanstalk.com\n" +
  "eu-west-3.elasticbeanstalk.com\nil-central-1.elasticbeanstalk.com\nme-central-1.elasticbeanstalk.com\nme-south-1.elasticbeanstalk.com\nsa-east-1.elasticbeanstalk.com\n" +
  "us-east-1.elasticbeanstalk.com\nus-east-2.elasticbeanstalk.com\nus-gov-east-1.elasticbeanstalk.com\nus-gov-west-1.elasticbeanstalk.com\nus-west-1.elasticbeanstalk.com\n" +
  "us-west-2.elasticbeanstalk.com\n*.elb.amazonaws.com.cn\n*.elb.amazonaws.com\nawsglobalaccelerator.com\nlambda-url.af-south-1.on.aws\nlambda-url.ap-east-1.on.aws\n" +
  "lambda-url.ap-northeast-1.on.aws\nlambda-url.ap-northeast-2.on.aws\nlambda-url.ap-northeast-3.on.aws\nlambda-url.ap-south-1.on.aws\nlambda-url.ap-southeast-1.on.aws\n" +
  "lambda-url.ap-southeast-2.on.aws\nlambda-url.ap-southeast-3.on.aws\nlambda-url.ca-central-1.on.aws\nlambda-url.eu-central-1.on.aws\nlambda-url.eu-north-1.on.aws\n" +
  "lambda-url.eu-south-1.on.aws\nlambda-url.eu-west-1.on.aws\nlambda-url.eu-west-2.on.aws\nlambda-url.eu-west-3.on.aws\nlambda-url.me-south-1.on.aws\nlambda-url.sa-east-1.on.aws\n" +
  "lambda-url.us-east-1.on.aws\nlambda-url.us-east-2.on.aws\nlambda-url.us-west-1.on.aws\nlambda-url.us-west-2.on.aws\n*.private.repost.aws\ntransfer-webapp.af-south-1.on.aws\n" +
  "transfer-webapp.ap-east-1.on.aws\ntransfer-webapp.ap-east-2.on.aws\ntransfer-webapp.ap-northeast-1.on.aws\ntransfer-webapp.ap-northeast-2.on.aws\ntransfer-webapp.ap-northeast-3.on.aws\n" +
  "transfer-webapp.ap-south-1.on.aws\ntransfer-webapp.ap-south-2.on.aws\ntransfer-webapp.ap-southeast-1.on.aws\ntransfer-webapp.ap-southeast-2.on.aws\n" +
  "transfer-webapp.ap-southeast-3.on.aws\ntransfer-webapp.ap-southeast-4.on.aws\ntransfer-webapp.ap-southeast-5.on.aws\ntransfer-webapp.ap-southeast-6.on.aws\n" +
  "transfer-webapp.ap-southeast-7.on.aws\ntransfer-webapp.ca-central-1.on.aws\ntransfer-webapp.ca-west-1.on.aws\ntransfer-webapp.eu-central-1.on.aws\ntransfer-webapp.eu-central-2.on.aws\n" +
  "transfer-webapp.eu-north-1.on.aws\ntransfer-webapp.eu-south-1.on.aws\ntransfer-webapp.eu-south-2.on.aws\ntransfer-webapp.eu-west-1.on.aws\ntransfer-webapp.eu-west-2.on.aws\n" +
  "transfer-webapp.eu-west-3.on.aws\ntransfer-webapp.il-central-1.on.aws\ntransfer-webapp.me-central-1.on.aws\ntransfer-webapp.me-south-1.on.aws\ntransfer-webapp.mx-central-1.on.aws\n" +
  "transfer-webapp.sa-east-1.on.aws\ntransfer-webapp.us-east-1.on.aws\ntransfer-webapp.us-east-2.on.aws\ntransfer-webapp.us-gov-east-1.on.aws\ntransfer-webapp-fips.us-gov-east-1.on.aws\n" +
  "transfer-webapp.us-gov-west-1.on.aws\ntransfer-webapp-fips.us-gov-west-1.on.aws\ntransfer-webapp.us-west-1.on.aws\ntransfer-webapp.us-west-2.on.aws\n" +
  "transfer-webapp.cn-north-1.on.amazonwebservices.com.cn\ntransfer-webapp.cn-northwest-1.on.amazonwebservices.com.cn\ntransfer-webapp.eusc-de-east-1.on.amazonwebservices.eu\n" +
  "eero.online\neero-stage.online\napp.amba.host\ncdn.amba.host\nfn.amba.host\ngo.amba.host\nonamp.dev\nopentunnel.xyz\nantagonist.cloud\nclaude.app\nclaudeusercontent.com\n" +
  "frame.claudeusercontent.com\napigee.io\npanel.dev\napps.devs.ai\nsiiites.com\nint.apple\n*.cloud.int.apple\n*.r.cloud.int.apple\n*.ap-north-1.r.cloud.int.apple\n" +
  "*.ap-south-1.r.cloud.int.apple\n*.ap-south-2.r.cloud.int.apple\n*.eu-central-1.r.cloud.int.apple\n*.eu-north-1.r.cloud.int.apple\n*.us-central-1.r.cloud.int.apple\n" +
  "*.us-central-2.r.cloud.int.apple\n*.us-east-1.r.cloud.int.apple\n*.us-east-2.r.cloud.int.apple\n*.us-west-1.r.cloud.int.apple\n*.us-west-2.r.cloud.int.apple\n" +
  "*.us-west-3.r.cloud.int.apple\napplippli.site\nappspacehosted.com\nappspaceusercontent.com\nappudo.net\nappwrite.global\nappwrite.network\n*.appwrite.run\non-aptible.com\nf5.si\n" +
  "artifen.site\narvanedge.ir\nuser.aseinet.ne.jp\ngv.vc\nd.gv.vc\nuser.party.eus\nsites.aspirethemes.com\npimienta.org\npoivron.org\npotager.org\nsweetpepper.org\nmyasustor.com\n" +
  "*.atlassian-3p.com\n*.shared.atlassian-3p.com\n*.atlassian-3p-us-gov-mod.com\n*.shared.atlassian-3p-us-gov-mod.com\n*.atlassian-isolated-3p.com\n*.shared.atlassian-isolated-3p.com\n" +
  "cdn.prod.atlassian-dev.net\nspace.fast\nview.fast\ndeed.page\nmyfritz.link\nmyfritz.net\n*.awdev.ca\n*.advisor.ws\nframe.awenusercontent.com\necommerce-shop.pl\nb-data.io\nbalena-devices.com\n" +
  "base.ec\nofficial.ec\nbuyshop.jp\nfashionstore.jp\nhandcrafted.jp\nkawaiishop.jp\nsupersale.jp\ntheshop.jp\nshopselect.net\nbase.shop\nbeagleboard.io\nbearblog.dev\nbearly.sh\n*.beget.app\n" +
  "*.begetcdn.cloud\npages.gay\nbigscoots-staging.com\nbnr.la\nbitbucket.io\nship.place\nblackbaudcdn.net\nblacktops.app\nblacktops.page\nof.je\nprod.page\nsquare.site\nbluebite.io\nbonto.page\n" +
  "boomla.net\nboutir.com\nboxfuse.io\nsquare7.ch\nbplaced.com\nbplaced.de\nsquare7.de\nbplaced.net\nsquare7.net\nbrainerce.app\nbrave.app\n*.s.brave.app\nbrave.dev\n*.s.brave.dev\nbrave.io\n" +
  "*.s.brave.io\nshop.brendly.ba\nshop.brendly.hr\nshop.brendly.rs\nbrowsersafetymark.io\nradio.am\nradio.fm\ncdn.bubble.io\nbubbleapps.io\nmanus.space\n*.bwcloud-os-instance.de\ncafjs.com\n" +
  "canva-apps.cn\ncanva-code.cn\nmy.canvasite.cn\nkhsj.cn\ncanva-apps.com\ncanva-hosted-embed.com\ncanvacode.com\nrice-labs.com\ncanva.link\ncanva.run\nmy.canva.site\ndrr.ac\nuwu.ai\ncarrd.co\n" +
  "crd.co\nju.mp\napi.gov.uk\ncdn77-storage.com\nrsc.contentproxy9.cz\nr.cdn77.net\ncdn77-ssl.net\nc.cdn77.org\nrsc.cdn77.org\nssl.origin.cdn77-secure.org\nceero.site\nza.bz\nbr.com\ncn.com\n" +
  "de.com\neu.com\njpn.com\nmex.com\nru.com\nsa.com\nuk.com\nus.com\nza.com\ncom.de\ngb.net\nhu.net\njp.net\nse.net\nuk.net\nae.org\ncom.se\ncx.ua\ndiscourse.diy\ndiscourse.group\ndiscourse.team\n" +
  "clerk.app\nclerkstage.app\n*.lcl.dev\n*.lclstage.dev\n*.stg.dev\n*.stgstage.dev\ncleverapps.cc\n*.services.clever-cloud.com\ncleverapps.io\ncleverapps.tech\nclickrising.net\ncloudns.asia\n" +
  "cloudns.be\ncloud-ip.biz\ncloudns.biz\ncloud-ip.cc\ncloudns.cc\ncloudns.ch\ncloudns.cl\ncloudns.club\nabrdns.com\ndnsabr.com\nip-ddns.com\ncloudns.cx\ncloudns.eu\ncloudns.in\ncloudns.info\n" +
  "ddns-ip.net\ndns-cloud.net\ndns-dynamic.net\ncloudns.nz\ncloudns.org\nip-dynamic.org\ncloudns.ph\ncloudns.pro\ncloudns.pw\ncloudns.us\nc66.me\ncloud66.ws\njdevcloud.com\nwpdevcloud.com\n" +
  "cloudaccess.host\nfreesite.host\ncloudaccess.net\ncloudbeesusercontent.io\n*.cloudera.site\ncloudflare.app\ncf-ipfs.com\ncloudflare-ipfs.com\ntrycloudflare.com\npages.dev\nr2.dev\n" +
  "workers.dev\ncloudflare.net\ncdn.cloudflare.net\ncdn.cloudflareanycast.net\ncdn.cloudflarecn.net\ncdn.cloudflareglobal.net\ncust.cloudscale.ch\nobjects.lpg.cloudscale.ch\n" +
  "objects.rma.cloudscale.ch\nlpg.objectstorage.ch\nrma.objectstorage.ch\ncloudzyro.app\nwnext.app\ncnpy.gdn\n*.otap.co\nco.ca\nco.com\nsch.ac\ndev.cv\nstore.cv\ncodeberg.page\ncodepen.app\n" +
  "codepen.dev\ncsb.app\npreview.csb.app\ncodigate.app\nco.nl\nco.no\n*.devinapps.com\nwebhosting.be\nsite.webhosting.be\nprvw.eu\nhosting-cluster.nl\nsite.hosting-cluster.nl\nctfcloud.net\n" +
  "prod.enter.pro\nconvex.app\nconvex.cloud\nap-southeast-2.convex.cloud\nca-central-1.convex.cloud\neu-west-1.convex.cloud\nus-east-1.convex.cloud\nconvex.site\nap-southeast-2.convex.site\n" +
  "ca-central-1.convex.site\neu-west-1.convex.site\nus-east-1.convex.site\nac.ru\nedu.ru\ngov.ru\nint.ru\nmil.ru\ncorespeed.app\ndyn.cosidns.de\ndnsupdater.de\ndynamisches-dns.de\n" +
  "internet-dns.de\nl-o-g-i-n.de\ndynamic-dns.info\nfeste-ip.net\nknx-server.net\nstatic-access.net\ncraft.me\nrealm.cz\nhosting.agentlab.run\nctfd.io\ncrbts.app\ncfolks.pl\ncyon.link\ncyon.site\n" +
  "biz.dk\nco.dk\nfirm.dk\nreg.dk\nstore.dk\ndyndns.dappnode.io\nbuiltwithdark.com\ndarklang.io\naws.databricksapps.com\n*.azure.databricksapps.com\ngcp.databricksapps.com\n" +
  "aws-gov.databricksapps.us\ndemo.datadetect.com\ninstance.datadetect.com\nedgestack.me\ndattolocal.com\ndattorelay.com\ndattoweb.com\nmydatto.com\ndattolocal.net\nmydatto.net\nddns.ge\n" +
  "ddnss.de\ndyn.ddnss.de\ndyndns.ddnss.de\ndyn-ip24.de\ndyndns1.de\nhome-webserver.de\ndyn.home-webserver.de\nmyhome-server.de\nddnss.org\ndebian.net\ndeepdynamic.space\ndefinima.io\n" +
  "definima.net\ndeno.dev\ndeno-staging.dev\ndeno.net\nsandbox.deno.net\ndeployagent.com\npiebox.site\ndeployagent.space\ndedyn.io\ndeuxfleurs.eu\ndeuxfleurs.page\n*.at.ply.gg\nd6.ply.gg\n" +
  "joinmc.link\nplayit.plus\n*.at.playit.plus\nwith.playit.plus\nicp0.io\n*.raw.icp0.io\nicp1.io\n*.raw.icp1.io\nopencloud.me\n*.icp.net\ncaffeine.site\ncaffeine.xyz\nmybox.company\nintouch.email\n" +
  "mybox.me\nmybox.page\ndfirma.pl\ndkonto.pl\nyou2.pl\ndigicompute.dev\nondigitalocean.app\n*.digitaloceanspaces.com\nqzz.io\nus.kg\nxx.kg\ndpdns.org\ndiscordsays.com\ndiscordsez.com\njozi.biz\n" +
  "ccwu.cc\nbot.cd\ncc.cd\nl.cd\nus.ci\nbbroot.com\nde5.net\ndnshome.at\nresolve.bar\nddns.berlin\ndnshome.cloud\nddnssec.de\ndnshome.de\ndyndnssec.de\nheimdns.de\nsrvdns.de\ndnshome.eu\ndnshome.it\n" +
  "dyn.now\nheimdns.online\nddns.wtf\ndocsflowy.site\nonline.th\nshop.th\nco.scot\nme.scot\norg.scot\ndraftbit.dev\ndraftbit.page\ndrayddns.com\nshoparena.pl\ndreamhosters.com\ndurumis.com\n" +
  "duckdns.org\ndy.fi\ntunk.org\ndyn.ninja\ndyndns.biz\nfor-better.biz\nfor-more.biz\nfor-some.biz\nfor-the.biz\nselfip.biz\nwebhop.biz\nftpaccess.cc\ngame-server.cc\nmyphotos.cc\nscrapping.cc\n" +
  "blogdns.com\ncechire.com\ndnsalias.com\ndnsdojo.com\ndoesntexist.com\ndontexist.com\ndoomdns.com\ndyn-o-saur.com\ndynalias.com\ndyndns-at-home.com\ndyndns-at-work.com\ndyndns-blog.com\n" +
  "dyndns-free.com\ndyndns-home.com\ndyndns-ip.com\ndyndns-mail.com\ndyndns-office.com\ndyndns-pics.com\ndyndns-remote.com\ndyndns-server.com\ndyndns-web.com\ndyndns-wiki.com\ndyndns-work.com\n" +
  "est-a-la-maison.com\nest-a-la-masion.com\nest-le-patron.com\nest-mon-blogueur.com\nfrom-ak.com\nfrom-al.com\nfrom-ar.com\nfrom-ca.com\nfrom-ct.com\nfrom-dc.com\nfrom-de.com\nfrom-fl.com\n" +
  "from-ga.com\nfrom-hi.com\nfrom-ia.com\nfrom-id.com\nfrom-il.com\nfrom-in.com\nfrom-ks.com\nfrom-ky.com\nfrom-ma.com\nfrom-md.com\nfrom-mi.com\nfrom-mn.com\nfrom-mo.com\nfrom-ms.com\nfrom-mt.com\n" +
  "from-nc.com\nfrom-nd.com\nfrom-ne.com\nfrom-nh.com\nfrom-nj.com\nfrom-nm.com\nfrom-nv.com\nfrom-oh.com\nfrom-ok.com\nfrom-or.com\nfrom-pa.com\nfrom-pr.com\nfrom-ri.com\nfrom-sc.com\nfrom-sd.com\n" +
  "from-tn.com\nfrom-tx.com\nfrom-ut.com\nfrom-va.com\nfrom-vt.com\nfrom-wa.com\nfrom-wi.com\nfrom-wv.com\nfrom-wy.com\ngetmyip.com\ngotdns.com\nhobby-site.com\nhomelinux.com\nhomeunix.com\n" +
  "iamallama.com\nis-a-anarchist.com\nis-a-blogger.com\nis-a-bookkeeper.com\nis-a-bulls-fan.com\nis-a-caterer.com\nis-a-chef.com\nis-a-conservative.com\nis-a-cpa.com\nis-a-cubicle-slave.com\n" +
  "is-a-democrat.com\nis-a-designer.com\nis-a-doctor.com\nis-a-financialadvisor.com\nis-a-geek.com\nis-a-green.com\nis-a-guru.com\nis-a-hard-worker.com\nis-a-hunter.com\nis-a-landscaper.com\n" +
  "is-a-lawyer.com\nis-a-liberal.com\nis-a-libertarian.com\nis-a-llama.com\nis-a-musician.com\nis-a-nascarfan.com\nis-a-nurse.com\nis-a-painter.com\nis-a-personaltrainer.com\n" +
  "is-a-photographer.com\nis-a-player.com\nis-a-republican.com\nis-a-rockstar.com\nis-a-socialist.com\nis-a-student.com\nis-a-teacher.com\nis-a-techie.com\nis-a-therapist.com\n" +
  "is-an-accountant.com\nis-an-actor.com\nis-an-actress.com\nis-an-anarchist.com\nis-an-artist.com\nis-an-engineer.com\nis-an-entertainer.com\nis-certified.com\nis-gone.com\nis-into-anime.com\n" +
  "is-into-cars.com\nis-into-cartoons.com\nis-into-games.com\nis-leet.com\nis-not-certified.com\nis-slick.com\nis-uberleet.com\nis-with-theband.com\nisa-geek.com\nisa-hockeynut.com\n" +
  "issmarterthanyou.com\nlikes-pie.com\nlikescandy.com\nneat-url.com\nsaves-the-whales.com\nselfip.com\nsells-for-less.com\nsells-for-u.com\nservebbs.com\nsimple-url.com\nspace-to-rent.com\n" +
  "teaches-yoga.com\nwritesthisblog.com\nath.cx\nfuettertdasnetz.de\nisteingeek.de\nistmein.de\nlebtimnetz.de\nleitungsen.de\ntraeumtgerade.de\nbarrel-of-knowledge.info\n" +
  "barrell-of-knowledge.info\ndyndns.info\nfor-our.info\ngroks-the.info\ngroks-this.info\nhere-for-more.info\nknowsitall.info\nselfip.info\nwebhop.info\nforgot.her.name\nforgot.his.name\n" +
  "at-band-camp.net\nblogdns.net\nbroke-it.net\nbuyshouses.net\ndnsalias.net\ndnsdojo.net\ndoes-it.net\ndontexist.net\ndynalias.net\ndynathome.net\nendofinternet.net\nfrom-az.net\nfrom-co.net\n" +
  "from-la.net\nfrom-ny.net\ngets-it.net\nham-radio-op.net\nhomeftp.net\nhomeip.net\nhomelinux.net\nhomeunix.net\nin-the-band.net\nis-a-chef.net\nis-a-geek.net\nisa-geek.net\nkicks-ass.net\n" +
  "office-on-the.net\npodzone.net\nscrapper-site.net\nselfip.net\nsells-it.net\nservebbs.net\nserveftp.net\nthruhere.net\nwebhop.net\nmerseine.nu\nmine.nu\nshacknet.nu\nblogdns.org\nblogsite.org\n" +
  "boldlygoingnowhere.org\ndnsalias.org\ndnsdojo.org\ndoesntexist.org\ndontexist.org\ndoomdns.org\ndvrdns.org\ndynalias.org\ndyndns.org\ngo.dyndns.org\nhome.dyndns.org\nendofinternet.org\n" +
  "endoftheinternet.org\nfrom-me.org\ngame-host.org\ngotdns.org\nhobby-site.org\nhomedns.org\nhomeftp.org\nhomelinux.org\nhomeunix.org\nis-a-bruinsfan.org\nis-a-candidate.org\n" +
  "is-a-celticsfan.org\nis-a-chef.org\nis-a-geek.org\nis-a-knight.org\nis-a-linux-user.org\nis-a-patsfan.org\nis-a-soxfan.org\nis-found.org\nis-lost.org\nis-saved.org\nis-very-bad.org\n" +
  "is-very-evil.org\nis-very-good.org\nis-very-nice.org\nis-very-sweet.org\nisa-geek.org\nkicks-ass.org\nmisconfused.org\npodzone.org\nreadmyblog.org\nselfip.org\nsellsyourhome.org\n" +
  "servebbs.org\nserveftp.org\nservegame.org\nstuff-4-sale.org\nwebhop.org\nbetter-than.tv\ndyndns.tv\non-the-web.tv\nworse-than.tv\nis-by.us\nland-4-sale.us\nstuff-4-sale.us\ndyndns.ws\n" +
  "mypets.ws\n1cooldns.com\nbumbleshrimp.com\nddnsfree.com\nddnsgeek.com\nddnsguru.com\ndynuddns.com\ndynuhosting.com\ngiize.com\ngleeze.com\nkozow.com\nloseyourip.com\nooguy.com\npivohosting.com\n" +
  "theworkpc.com\nwiredbladehosting.com\ncasacam.net\ndynu.net\ndynuddns.net\nmysynology.net\nopik.net\nspryt.net\naccesscam.org\ncamdvr.org\nfreeddns.org\nmywire.org\nroxa.org\nwebredirect.org\n" +
  "myddns.rocks\ndns.army\nv6.army\ndns.navy\nv6.navy\ndynv6.net\nv6.rocks\ne4.cz\neasypanel.app\neasypanel.host\n*.ewp.live\ntwmail.cc\ntwmail.net\ntwmail.org\nmymailer.com.tw\nurl.tw\nee.cd\n" +
  "ipdisk.co.kr\niptime.org\nat.emf.camp\nrt.ht\nelementor.cloud\nelementor.cool\nelf.site\nemergent.cloud\npreview.emergentagent.com\nemergent.host\nmytuleap.com\ntuleap-partners.com\nencr.app\n" +
  "frontend.encr.app\nencoreapi.com\nlp.dev\napi.lp.dev\nobjects.lp.dev\neu.encoway.cloud\nentrypages.net\neu.org\nal.eu.org\nasso.eu.org\nat.eu.org\nau.eu.org\nbe.eu.org\nbg.eu.org\nca.eu.org\n" +
  "cd.eu.org\nch.eu.org\ncn.eu.org\ncy.eu.org\ncz.eu.org\nde.eu.org\ndk.eu.org\nedu.eu.org\nee.eu.org\nes.eu.org\nfi.eu.org\nfr.eu.org\ngr.eu.org\nhr.eu.org\nhu.eu.org\nie.eu.org\nil.eu.org\n" +
  "in.eu.org\nint.eu.org\nis.eu.org\nit.eu.org\njp.eu.org\nkr.eu.org\nlt.eu.org\nlu.eu.org\nlv.eu.org\nme.eu.org\nmk.eu.org\nmt.eu.org\nmy.eu.org\nnet.eu.org\nng.eu.org\nnl.eu.org\nno.eu.org\n" +
  "nz.eu.org\npl.eu.org\npt.eu.org\nro.eu.org\nru.eu.org\nse.eu.org\nsi.eu.org\nsk.eu.org\ntr.eu.org\nuk.eu.org\nus.eu.org\neurodir.ru\neu-1.evennode.com\neu-2.evennode.com\neu-3.evennode.com\n" +
  "eu-4.evennode.com\nus-1.evennode.com\nus-2.evennode.com\nus-3.evennode.com\nus-4.evennode.com\nrelay.evervault.app\nrelay.evervault.dev\nexe.xyz\nexpo.app\non.expo.app\nstaging.expo.app\n" +
  "on.staging.expo.app\nfaable.link\nfspages.org\nru.net\nadygeya.ru\nbashkiria.ru\nbir.ru\ncbg.ru\ncom.ru\ndagestan.ru\ngrozny.ru\nkalmykia.ru\nkustanai.ru\nmarine.ru\nmordovia.ru\nmsk.ru\nmytis.ru\n" +
  "nalchik.ru\nnov.ru\npyatigorsk.ru\nspb.ru\nvladikavkaz.ru\nvladimir.ru\nabkhazia.su\nadygeya.su\naktyubinsk.su\narkhangelsk.su\narmenia.su\nashgabad.su\nazerbaijan.su\nbalashov.su\nbashkiria.su\n" +
  "bryansk.su\nbukhara.su\nchimkent.su\ndagestan.su\neast-kazakhstan.su\nexnet.su\ngeorgia.su\ngrozny.su\nivanovo.su\njambyl.su\nkalmykia.su\nkaluga.su\nkaracol.su\nkaraganda.su\nkarelia.su\n" +
  "khakassia.su\nkrasnodar.su\nkurgan.su\nkustanai.su\nlenug.su\nmangyshlak.su\nmordovia.su\nmsk.su\nmurmansk.su\nnalchik.su\nnavoi.su\nnorth-kazakhstan.su\nnov.su\nobninsk.su\npenza.su\n" +
  "pokrovsk.su\nsochi.su\nspb.su\ntashkent.su\ntermez.su\ntogliatti.su\ntroitsk.su\ntselinograd.su\ntula.su\ntuva.su\nvladikavkaz.su\nvladimir.su\nvologda.su\nchannelsdvr.net\nu.channelsdvr.net\n" +
  "edgecompute.app\nfastly-edge.com\nfastly-terrarium.com\nfreetls.fastly.net\nmap.fastly.net\na.prod.fastly.net\nglobal.prod.fastly.net\na.ssl.fastly.net\nb.ssl.fastly.net\n" +
  "global.ssl.fastly.net\nfastlylb.net\nmap.fastlylb.net\n*.user.fm\nfastvps-server.com\nfastvps.host\nmyfast.host\nfastvps.site\nmyfast.space\nconn.uk\ncopro.uk\nhosp.uk\nfedorainfracloud.org\n" +
  "fedorapeople.org\ncloud.fedoraproject.org\napp.os.fedoraproject.org\napp.os.stg.fedoraproject.org\nmydobiss.com\nferrite.run\nfh-muenster.io\npayload.dev\nfigma.site\nfigma-gov.site\n" +
  "preview.site\nfilegear.me\nhosted-by-files.com\nfirebaseapp.com\nfldrv.com\non-fleek.app\nflutterflow.app\nsprites.app\nfly.dev\nflypod.page\nfoundable.app\ne2b.app\nframer.ai\nframer.app\n" +
  "frmr.app\nfrmr.build\nframercanvas.com\nframersandbox.com\nfrmr.link\nframer.media\nframer.photos\nfrmr.run\nframer.website\nframer.wiki\n*.0e.vc\nfreebox-os.com\nfreeboxos.com\nfbx-os.fr\n" +
  "fbxos.fr\nfreebox-os.fr\nfreeboxos.fr\nfreedesktop.org\npvf.cc\nkz.ci\nxyz.ci\nfreemyip.com\nfreshasite.com\n*.frusky.de\nwien.funkfeuer.at\nthefusebase.app\nfusebase.site\ndaemon.asia\n" +
  "dix.asia\nmydns.bz\n0am.jp\n0g0.jp\n0j0.jp\n0t0.jp\nmydns.jp\npgw.jp\nwjg.jp\nkeyword-on.net\nlive-on.net\nserver-on.net\nmydns.tw\nmydns.vc\n*.futurecms.at\n*.ex.futurecms.at\n*.in.futurecms.at\n" +
  "futurehosting.at\nfuturemailing.at\n*.ex.ortsinfo.at\n*.kunden.ortsinfo.at\n*.statics.cloud\ngadget.app\ngadget.host\nfastedge.app\ngcorecdn.com\ncampaign.gov.uk\nservice.gov.uk\n" +
  "independent-commission.uk\nindependent-inquest.uk\nindependent-inquiry.uk\nindependent-panel.uk\nindependent-review.uk\npublic-inquiry.uk\nroyal-commission.uk\ngehirn.ne.jp\n" +
  "usercontent.jp\ngentapps.com\ngentlentapis.com\ncdn-edges.net\ngsj.bz\nginta.page\ngitbook.io\ngithub.app\ngithubusercontent.com\ngithubpreview.dev\ngithub.io\ngitlab.io\ngitpage.si\n" +
  "glideos.app\nnog.community\nco.ro\nshop.ro\nlolipop.io\nangry.jp\nbabyblue.jp\nbabymilk.jp\nbackdrop.jp\nbambina.jp\nbitter.jp\nblush.jp\nboo.jp\nboy.jp\nboyfriend.jp\nbut.jp\ncandypop.jp\n" +
  "capoo.jp\ncatfood.jp\ncheap.jp\nchicappa.jp\nchillout.jp\nchips.jp\nchowder.jp\nchu.jp\nciao.jp\ncocotte.jp\ncoolblog.jp\ncranky.jp\ncutegirl.jp\ndaa.jp\ndeca.jp\ndeci.jp\ndigick.jp\negoism.jp\n" +
  "fakefur.jp\nfem.jp\nflier.jp\nfloppy.jp\nfool.jp\nfrenchkiss.jp\ngirlfriend.jp\ngirly.jp\ngloomy.jp\ngonna.jp\ngreater.jp\nhacca.jp\nheavy.jp\nher.jp\nhiho.jp\nhippy.jp\nholy.jp\nhungry.jp\n" +
  "icurus.jp\nitigo.jp\njellybean.jp\nkikirara.jp\nkill.jp\nkilo.jp\nkuron.jp\nlittlestar.jp\nlolipopmc.jp\nlolitapunk.jp\nlomo.jp\nlovepop.jp\nlovesick.jp\nmain.jp\nmods.jp\nmond.jp\nmongolian.jp\n" +
  "moo.jp\nnamaste.jp\nnikita.jp\nnobushi.jp\nnoor.jp\noops.jp\nparallel.jp\nparasite.jp\npecori.jp\npeewee.jp\npenne.jp\npepper.jp\nperma.jp\npigboat.jp\npinoko.jp\npunyu.jp\npupu.jp\npussycat.jp\n" +
  "pya.jp\nraindrop.jp\nreadymade.jp\nsadist.jp\nschoolbus.jp\nsecret.jp\nstaba.jp\nstripper.jp\nsub.jp\nsunnyday.jp\nthick.jp\ntonkotsu.jp\nunder.jp\nupper.jp\nvelvet.jp\nverse.jp\nversus.jp\n" +
  "vivian.jp\nwatson.jp\nweblike.jp\nwhitesnow.jp\nzombie.jp\nheteml.net\nvibehost.space\n*.airoapp.ai\n*.host.cloud\ngraphic.design\ngoip.de\n*.hosted.app\n*.run.app\n*.mtls.run.app\nweb.app\n" + // secretscan:allow PSL public-suffix data (not a secret)
  "*.0emm.com\nappspot.com\n*.r.appspot.com\nblogspot.com\ncodespot.com\ngoogleapis.com\ngooglecode.com\npagespeedmobilizer.com\nwithgoogle.com\nwithyoutube.com\n*.gateway.dev\ncloud.goog\n" +
  "translate.goog\n*.usercontent.goog\ncloudfunctions.net\ncloud.run\nai.studio\ngoupile.fr\npymnt.uk\ngov.de\ngov.nl\ngrafana-dev.net\ngrayjayleagues.com\ngrebedoc.dev\ngreybull.site\n" +
  "g\u00fcnstigbestellen.de\ng\u00fcnstigliefern.de\ngv.uy\nhackclub.app\nh\u00e4kkinen.fi\nhashbang.sh\nhasura.app\nhasura-app.io\nhatenablog.com\nhatenadiary.com\nhateblo.jp\nhatenablog.jp\nhatenadiary.jp\n" +
  "hatenadiary.org\npages.it.hs-heilbronn.de\npages-research.it.hs-heilbronn.de\nheiyu.space\nhelioho.st\nheliohost.us\nhepforge.org\nonhercules.app\n*.hercules.cloud\nhercules-dev.com\n" +
  "is.here.io\nhere-apps.io\nhere.now\nherokuapp.com\n*.compute.herokuapp.com\nheyflow.page\nheyflow.site\nravendb.cloud\nravendb.community\ndevelopment.run\nravendb.run\nhidns.cc\nhidns.co\n" +
  "hidns.vip\nhomesklep.pl\n*.kin.one\n*.id.pub\n*.kin.pub\nonhomemade.com\nseprox.hooc.me\nhoplix.shop\norx.biz\nbiz.ng\nco.biz.ng\ndl.biz.ng\ngo.biz.ng\nlg.biz.ng\non.biz.ng\ncol.ng\nfirm.ng\n" +
  "gen.ng\nltd.ng\nngo.ng\nplc.ng\nhstgr.cloud\nhostney.app\nhostney.cloud\nhostyhosting.io\nhf.space\nstatic.hf.space\nhypernode.io\niobb.net\nco.cz\n*.moonscale.io\nmoonscale.net\ngr.com\niki.fi\n" +
  "ibxos.it\niliadboxos.it\nsmushcdn.com\nwphostedmail.com\nwpmucdn.com\ntempurl.host\nwpmudev.host\ndyn-berlin.de\nin-berlin.de\nin-brb.de\nin-butter.de\nin-dsl.de\nin-vpn.de\nin-dsl.net\n" +
  "in-vpn.net\nin-dsl.org\nin-vpn.org\noninferno.net\ninfo.cx\ninfusion-ai.cloud\nint.yt\nac.leg.br\nal.leg.br\nam.leg.br\nap.leg.br\nba.leg.br\nce.leg.br\ndf.leg.br\nes.leg.br\ngo.leg.br\nma.leg.br\n" +
  "mg.leg.br\nms.leg.br\nmt.leg.br\npa.leg.br\npb.leg.br\npe.leg.br\npi.leg.br\npr.leg.br\nrj.leg.br\nrn.leg.br\nro.leg.br\nrr.leg.br\nrs.leg.br\nsc.leg.br\nse.leg.br\nsp.leg.br\nto.leg.br\n" +
  "pixolino.com\nna4u.ru\nbotdash.app\nbotdash.dev\nbotdash.gg\nbotdash.net\nbotda.sh\nbotdash.xyz\nonline-server.cloud\napps-1and1.com\nlive-website.com\nwebspace-host.com\napps-1and1.net\n" +
  "websitebuilder.online\napp-ionos.space\niopsys.se\n*.inbrowser.dev\n*.dweb.link\n*.inbrowser.link\nipifony.net\nhome64.de\nipv64.de\nipv64.net\niqhs.pl\nir.md\nis-a-good.dev\niservschule.de\n" +
  "mein-iserv.de\nschuldock.de\nschulplattform.de\nschulserver.de\ntest-iserv.de\niserv.dev\niserv.host\nispmanager.name\nmel.cloudlets.com.au\ncloud.interhostsolutions.be\nalp1.ae.flow.ch\n" +
  "appengine.flow.ch\nes-1.axarnet.cloud\nvip.jelastic.cloud\njele.cloud\nit1.eur.aruba.jenv-aruba.cloud\nit1.jenv-aruba.cloud\nkeliweb.cloud\ncs.keliweb.cloud\noxa.cloud\ntn.oxa.cloud\n" +
  "uk.oxa.cloud\nprimetel.cloud\nuk.primetel.cloud\nca.reclaim.cloud\nuk.reclaim.cloud\nus.reclaim.cloud\nch.trendhosting.cloud\nde.trendhosting.cloud\njele.club\ndopaas.com\n" +
  "paas.hosted-by-previder.com\nrag-cloud.hosteur.com\nrag-cloud-ch.hosteur.com\njcloud.ik-server.com\njcloud-ver-jpc.ik-server.com\ndemo.jelastic.com\npaas.massivegrid.com\n" +
  "jed.wafaicloud.com\nryd.wafaicloud.com\nj.scaleforce.com.cy\njelastic.dogado.eu\nfi.cloudplatform.fi\njele.host\npaas.beebyte.io\nsekd1.beebyteapp.io\njele.io\njc.neen.it\njcloud.kz\n" +
  "cloudjiffy.net\nfra1-de.cloudjiffy.net\nwest1-us.cloudjiffy.net\njls-sto1.elastx.net\njls-sto2.elastx.net\njls-sto3.elastx.net\nfr-1.paas.massivegrid.net\nlon-1.paas.massivegrid.net\n" +
  "lon-2.paas.massivegrid.net\nny-1.paas.massivegrid.net\nny-2.paas.massivegrid.net\nsg-1.paas.massivegrid.net\njelastic.saveincloud.net\nnordeste-idc.saveincloud.net\nj.scaleforce.net\n" +
  "sdscloud.pl\nunicloud.pl\nmircloud.ru\nenscaled.sg\njele.site\njelastic.team\norangecloud.tn\nj.layershift.co.uk\nphx.enscaled.us\nmyjino.ru\n*.hosting.myjino.ru\n*.landing.myjino.ru\n" +
  "*.spectrum.myjino.ru\n*.vps.myjino.ru\njote.cloud\njotelulu.cloud\neu1-plenit.com\nla1-plenit.com\nus1-plenit.com\nwebadorsite.com\njouwweb.site\njs.org\nelastic.k2.cloud\nlb.ru-msk.k2.cloud\n" +
  "s3.ru-msk.k2.cloud\nwebsite.ru-msk.k2.cloud\nlb.ru-spb.k2.cloud\ns3.ru-spb.k2.cloud\nwebsite.ru-spb.k2.cloud\ns3.k2.cloud\nwebsite.k2.cloud\nkaas.gg\nkhplay.nl\nkapsi.fi\nkgdrop.com\nkdns.fr\n" +
  "ezproxy.kuleuven.be\nkuleuven.cloud\nkeenetic.io\nkeenetic.link\nkeenetic.name\nkeenetic.pro\nae.kg\nkeymachine.de\nkiloapps.ai\nkiloapps.io\nkinghost.net\nuni5.net\nkliv.site\nkoobin.events\n" +
  "webthings.io\nkrellian.net\nco.de\nlambforge.app\nlancert.dev\nsmithbox.dev\napac.smithbox.dev\naws.smithbox.dev\nazure.smithbox.dev\neu.smithbox.dev\nshiptoday.app\nshiptoday.build\n" +
  "laravel.cloud\non-forge.com\non-vapor.com\n*.eth.limo\n*.eth.link\ngit-repos.de\nlcube-server.de\nsvn-repos.de\nleadpages.co\nlpages.co\nlpusercontent.com\nliara.run\niran.liara.run\n" +
  "libp2p.direct\nruncontainers.dev\nco.business\nco.education\nco.events\nco.financial\nco.network\nco.place\nco.technology\n*.litng.ai\nlinkyard-cloud.ch\nlinkyard.cloud\nlinkyhost.page\n" +
  "members.linode.com\n*.nodebalancer.linode.com\n*.linodeobjects.com\nip.linodeusercontent.com\nwe.bs\nfilegear-sg.me\nggff.net\n*.user.localcert.dev\nlocaltonet.com\n*.localto.net\nlodz.pl\n" +
  "pabianice.pl\nplock.pl\nsieradz.pl\nskierniewice.pl\nzgierz.pl\nloginline.app\nloginline.dev\nloginline.io\nloginline.services\nloginline.site\nlohmus.me\n*.loop32.app\nlovable.app\n" +
  "auth.lovable.app\nlovableproject.com\nlovable.run\nlovable.sh\nkrasnik.pl\nleczna.pl\nlubartow.pl\nlublin.pl\nponiatowa.pl\nswidnik.pl\nglug.org.uk\nlug.org.uk\nlugs.org.uk\nbarsy.bg\n" +
  "barsy.club\nbarsycenter.com\nbarsyonline.com\nbarsy.de\nbarsy.dev\nbarsy.eu\nbarsy.gr\nbarsy.in\nbarsy.info\nbarsy.io\nbarsy.me\nbarsy.menu\nbarsyonline.menu\nbarsy.mobi\nbarsy.net\nbarsy.online\n" +
  "barsy.org\nbarsy.pro\nbarsy.pub\nbarsy.ro\nbarsy.rs\nbarsy.shop\nbarsyonline.shop\nbarsy.site\nbarsy.store\nbarsy.support\nbarsy.uk\nbarsy.co.uk\nbarsyonline.co.uk\nlumi.ing\n" +
  "*.lutrausercontent.com\nluyani.app\nluyani.net\n*.magentosite.cloud\nmymagic.page\nmagicpatterns.app\nmagicpatternsapp.com\nhb.cldmail.ru\nmailerpage.io\nsubscribepage.io\nmatlab.cloud\n" +
  "modelscape.com\nmwcloudnonprod.com\npolyspace.com\nmayfirst.info\nmcdir.me\nmcdir.ru\nvps.mcdir.ru\nmcpre.ru\nmediatech.by\nmediatech.dev\nhra.health\nmedusajs.app\nmedusajs.site\n" +
  "miniserver.com\nmemset.net\nmesserli.app\natmeta.com\napps.fbsbx.com\n*.metaaiusercontent.com\n*.cloud.metacentrum.cz\ncustom.metacentrum.cz\nflt.cloud.muni.cz\nusr.cloud.muni.cz\n" +
  "atoms.world\npub.atoms.world\nmeteorapp.com\neu.meteorapp.com\nco.pl\n*.azurecontainer.io\nazure-api.net\nazure-mobile.net\nazureedge.net\nazurefd.net\nazurestaticapps.net\n" +
  "1.azurestaticapps.net\n2.azurestaticapps.net\n3.azurestaticapps.net\n4.azurestaticapps.net\n5.azurestaticapps.net\n6.azurestaticapps.net\n7.azurestaticapps.net\n" +
  "centralus.azurestaticapps.net\neastasia.azurestaticapps.net\neastus2.azurestaticapps.net\nwesteurope.azurestaticapps.net\nwestus2.azurestaticapps.net\nazurewebsites.net\n" +
  "australiacentral-01.azurewebsites.net\naustraliacentral2-01.azurewebsites.net\naustraliaeast-01.azurewebsites.net\naustraliasoutheast-01.azurewebsites.net\n" +
  "austriaeast-01.azurewebsites.net\nbelgiumcentral-01.azurewebsites.net\nbrazilsouth-01.azurewebsites.net\nbrazilsoutheast-01.azurewebsites.net\ncanadacentral-01.azurewebsites.net\n" +
  "canadaeast-01.azurewebsites.net\ncentralindia-01.azurewebsites.net\ncentralus-01.azurewebsites.net\ncentraluseuap-01.azurewebsites.net\nchilecentral-01.azurewebsites.net\n" +
  "denmarkeast-01.azurewebsites.net\neastasia-01.azurewebsites.net\neastasiastage-01.azurewebsites.net\neastus-01.azurewebsites.net\neastus2-01.azurewebsites.net\n" +
  "eastus2euap-01.azurewebsites.net\neastus3-01.azurewebsites.net\nfrancecentral-01.azurewebsites.net\nfrancesouth-01.azurewebsites.net\ngermanynorth-01.azurewebsites.net\n" +
  "germanywestcentral-01.azurewebsites.net\nindiasouthcentral-01.azurewebsites.net\nindonesiacentral-01.azurewebsites.net\nisraelcentral-01.azurewebsites.net\n" +
  "israelnorthwest-01.azurewebsites.net\nitalynorth-01.azurewebsites.net\njapaneast-01.azurewebsites.net\njapanwest-01.azurewebsites.net\njioindiacentral-01.azurewebsites.net\n" +
  "jioindiawest-01.azurewebsites.net\nkoreacentral-01.azurewebsites.net\nkoreasouth-01.azurewebsites.net\nmalaysiawest-01.azurewebsites.net\nmexicocentral-01.azurewebsites.net\n" +
  "newzealandnorth-01.azurewebsites.net\nnorthcentralus-01.azurewebsites.net\nnorthcentralusstage-01.azurewebsites.net\nnortheastus5-01.azurewebsites.net\n" +
  "northeurope-01.azurewebsites.net\nnorwayeast-01.azurewebsites.net\nnorwaywest-01.azurewebsites.net\n*.p.azurewebsites.net\npolandcentral-01.azurewebsites.net\n" +
  "qatarcentral-01.azurewebsites.net\nsouthafricanorth-01.azurewebsites.net\nsouthafricawest-01.azurewebsites.net\nsouthcentralus-01.azurewebsites.net\n" +
  "southcentralus2-01.azurewebsites.net\nsoutheastasia-01.azurewebsites.net\nsoutheastus5-01.azurewebsites.net\nsouthindia-01.azurewebsites.net\nspaincentral-01.azurewebsites.net\n" +
  "swedencentral-01.azurewebsites.net\nswedensouth-01.azurewebsites.net\nswitzerlandnorth-01.azurewebsites.net\nswitzerlandwest-01.azurewebsites.net\ntaiwannorth-01.azurewebsites.net\n" +
  "taiwannorthwest-01.azurewebsites.net\nuaecentral-01.azurewebsites.net\nuaenorth-01.azurewebsites.net\nuksouth-01.azurewebsites.net\nukwest-01.azurewebsites.net\n" +
  "westcentralus-01.azurewebsites.net\nwesteurope-01.azurewebsites.net\nwestindia-01.azurewebsites.net\nwestus-01.azurewebsites.net\nwestus2-01.azurewebsites.net\n" +
  "westus3-01.azurewebsites.net\ncloudapp.net\ntrafficmanager.net\nblob.core.usgovcloudapi.net\nfile.core.usgovcloudapi.net\nweb.core.usgovcloudapi.net\nservicebus.usgovcloudapi.net\n" +
  "usgovcloudapp.net\nusgovtrafficmanager.net\nblob.core.windows.net\nfile.core.windows.net\nweb.core.windows.net\nservicebus.windows.net\nazure-api.us\nazurewebsites.us\nroutingthecloud.com\n" +
  "sn.mynetname.net\nroutingthecloud.net\nroutingthecloud.org\nsame-app.com\nsame-preview.com\ncsx.cc\nmiren.app\nmiren.systems\napps.mistral.run\ncloud.mistral.run\nmydbserver.com\n" +
  "webspaceconfig.de\nmittwald.info\nmittwaldserver.info\ntypo3server.info\nproject.space\nmkm.fan\nmocha.app\nmochausercontent.com\nmocha-sandbox.dev\nmodelence.app\ncloud.modelence.app\n" +
  "sandbox.modelence.app\nmodx.dev\nbmoattachments.org\nnet.ru\norg.ru\npp.ru\nmydoo.page\nmy.be\nmythex.app\nhostedpi.com\ncaracal.mythic-beasts.com\ncustomer.mythic-beasts.com\n" +
  "fentiger.mythic-beasts.com\nlynx.mythic-beasts.com\nocelot.mythic-beasts.com\noncilla.mythic-beasts.com\nonza.mythic-beasts.com\nsphinx.mythic-beasts.com\nvs.mythic-beasts.com\n" +
  "x.mythic-beasts.com\nyali.mythic-beasts.com\ncust.retrosnub.co.uk\nui.nabu.casa\nnanou.page\nkr.object.fin-ncloudstorage.com\ns3-website.kr.object.fin-ncloudstorage.com\n" +
  "kr.object.private.fin-ncloudstorage.com\nkr.gov-ncloudstorage.com\nkr-private.gov-ncloudstorage.com\nkr.object.gov-ncloudstorage.com\ns3-website.kr.object.gov-ncloudstorage.com\n" +
  "krs.object.gov-ncloudstorage.com\ns3-website.krs.object.gov-ncloudstorage.com\nkr.object.private.gov-ncloudstorage.com\nkrs.object.private.gov-ncloudstorage.com\n" +
  "kr.objectstorage.ncloud.com\nsg.objectstorage.ncloud.com\nkr.ncloudstorage.com\nkr-naver.ncloudstorage.com\nkr-naver-dev.ncloudstorage.com\nkr-private.ncloudstorage.com\n" +
  "de.object.ncloudstorage.com\ns3-website.de.object.ncloudstorage.com\nkr.object.ncloudstorage.com\ns3-website.kr.object.ncloudstorage.com\nsg.object.ncloudstorage.com\n" +
  "s3-website.sg.object.ncloudstorage.com\nus.object.ncloudstorage.com\ns3-website.us.object.ncloudstorage.com\nkr.object.private.ncloudstorage.com\nsg.object.private.ncloudstorage.com\n" +
  "kr.website.ncloudstorage.com\nkr-naver.website.ncloudstorage.com\nkr-naver-dev.website.ncloudstorage.com\njp.object.ncpstorage.com\njp.jp4.object.ncpstorage.com\n" +
  "jp.jp5.object.ncpstorage.com\nkr.object.ncpstorage.com\ns3-website-jp.object.ncpstorage.com\njp.object.private.ncpstorage.com\njp.jp4.object.private.ncpstorage.com\n" +
  "jp.jp5.object.private.ncpstorage.com\nkr.object.private.ncpstorage.com\nneedle.run\nco.site\nneolo.app\ncloud.nospamproxy.com\no365.cloud.nospamproxy.com\nnetlib.re\nnetlify.app\n4u.com\n" +
  "nfshost.com\nipfs.nftstorage.link\nngo.us\nngrok.app\nngrok-free.app\nngrok.dev\nngrok-free.dev\nngrok.io\nap.ngrok.io\nau.ngrok.io\neu.ngrok.io\nin.ngrok.io\njp.ngrok.io\nsa.ngrok.io\n" +
  "us.ngrok.io\nngrok.pizza\nngrok.pro\ntorun.pl\nnh-serv.co.uk\nnimsite.uk\nninjaneer-sites.com\nnippy.site\nmmafan.biz\nmyftp.biz\nno-ip.biz\nno-ip.ca\nfantasyleague.cc\ngotdns.ch\n" +
  "3utilities.com\nblogsyte.com\nciscofreak.com\ndamnserver.com\nddnsking.com\nditchyourip.com\ndnsiskinky.com\ndynns.com\ngeekgalaxy.com\nhealth-carereform.com\nhomesecuritymac.com\n" +
  "homesecuritypc.com\nmyactivedirectory.com\nmysecuritycamera.com\nmyvnc.com\nnet-freaks.com\nonthewifi.com\npoint2this.com\nquicksytes.com\nsecuritytactics.com\nservebeer.com\n" +
  "servecounterstrike.com\nserveexchange.com\nserveftp.com\nservegame.com\nservehalflife.com\nservehttp.com\nservehumour.com\nserveirc.com\nservemp3.com\nservep2p.com\nservepics.com\n" +
  "servequake.com\nservesarcasm.com\nstufftoread.com\nunusualperson.com\nworkisboring.com\ndvrcam.info\nilovecollege.info\nno-ip.info\nbrasilia.me\nddns.me\ndnsfor.me\nhopto.me\nloginto.me\n" +
  "noip.me\nwebhop.me\nbounceme.net\nddns.net\neating-organic.net\nmydissent.net\nmyeffect.net\nmymediapc.net\nmypsx.net\nmysecuritycamera.net\nnhlfan.net\nno-ip.net\npgafan.net\n" +
  "privatizehealthinsurance.net\nredirectme.net\nserveblog.net\nserveminecraft.net\nsytes.net\ncable-modem.org\ncollegefan.org\ncouchpotatofries.org\nhopto.org\nmlbfan.org\nmyftp.org\n" +
  "mysecuritycamera.org\nnflfan.org\nno-ip.org\nread-books.org\nufcfan.org\nzapto.org\nno-ip.co.uk\ngolffan.us\nnoip.us\npointto.us\nstage.nodeart.io\n*.developer.app\nnoop.app\n*.northflank.app\n" +
  "*.build.run\n*.code.run\n*.database.run\n*.migration.run\naberdeen.wa.us\nbainbridge-isl.wa.us\nbellevue.wa.us\nbremerton.wa.us\ncentralia.wa.us\nchehalis.wa.us\nforks.wa.us\n" +
  "gig-harbor.wa.us\nhoquiam.wa.us\nkeyport.wa.us\nkingston.wa.us\nolympia.wa.us\nport-angeles.wa.us\nport-ludlow.wa.us\nport-orchard.wa.us\nport-townsend.wa.us\npoulsbo.wa.us\nredmond.wa.us\n" +
  "renton.wa.us\nsea.wa.us\nseattle.wa.us\nsequim.wa.us\nshelton.wa.us\nsilverdale.wa.us\nyarrow-point.wa.us\nnoticeable.news\nnotion.site\ndnsking.ch\nmypi.co\nmyiphost.com\nforumz.info\n" +
  "soundcast.me\ntcp4.me\ndnsup.net\nhicam.net\nnow-dns.net\nownip.net\nvpndns.net\ndynserv.org\nnow-dns.org\nx443.pw\nntdll.top\nfreeddns.us\nnsupdate.info\nnerdpol.ovh\nprvcy.page\n" +
  "observablehq.cloud\nstatic.observableusercontent.com\nomgs.page\nomg.lol\ncloudycluster.net\neureka.zone\nomniwe.site\n123webseite.at\n123website.be\nsimplesite.com.br\n123website.ch\n" +
  "simplesite.com\n123webseite.de\n123hjemmeside.dk\n123miweb.es\n123kotisivu.fi\n123siteweb.fr\nsimplesite.gr\n123homepage.it\n123website.lu\n123website.nl\n123hjemmeside.no\nservice.one\n" +
  "website.one\nsimplesite.pl\n123paginaweb.pt\n123minsida.se\nonid.ca\nis-a-fullstack.dev\nis-cool.dev\nis-not-a.dev\nlocalplayer.dev\nis-local.org\nopensocial.site\n*.oaiusercontent.com\n" +
  "chatgpt.site\nopencraft.hosting\n16-b.it\n32-b.it\n64-b.it\norsites.com\noperaunite.com\n*.customer-oci.com\n*.oci.customer-oci.com\n*.ocp.customer-oci.com\n*.ocs.customer-oci.com\n" +
  "*.oraclecloudapps.com\n*.oraclegovcloudapps.com\n*.oraclegovcloudapps.uk\ntech.orange\ncan.re\nvar.re\nauthgear-staging.com\nauthgearapps.com\noutsystemscloud.com\n*.hosting.ovh.net\n" +
  "*.webpaas.ovh.net\nownprovider.com\nown.pm\n*.owo.codes\nox.rs\nmyoxypages.com\noy.lc\npagelemon.dev\npgfog.com\ngotpantheon.com\npantheonsite.io\n*.paywhirl.com\n*.xmit.co\nxmit.dev\n" +
  "madethis.site\nsrv.us\ngh.srv.us\ngl.srv.us\npdaspace.cz\nmypep.link\npplx.app\nphronusercontent.com\nforgeblocks.com\nid.forgerock.io\nsupport.site\non-web.fr\n*.upsun.app\nupsunapp.com\n" +
  "ent.platform.sh\neu.platform.sh\nus.platform.sh\n*.platformsh.site\n*.tst.site\nplaycode.site\npley.games\ncans.page\nonporter.run\nco.bn\npostman-echo.com\npstmn.io\nmock.pstmn.io\n" +
  "httpbin.org\n*.prairielearn-user-content.com\nprequalifyme.today\nxen.prgmr.com\nec.cc\neu.cc\ngu.cc\nuk.cc\nus.cc\npriv.at\nc01.kr\neliv-api.kr\neliv-cdn.kr\neliv-dns.kr\nmmv.kr\nvki.kr\n" +
  "dev.project-study.com\nplatter-app.dev\ne.id\nchirurgiens-dentistes-en-france.fr\nbyen.site\nfs.kg\nbg5.net\nis-a.si\nnyc.mn\n*.cn.st\npubtls.org\nputer.app\nputer.site\nputer.work\npymaia.app\n" +
  "pythonanywhere.com\neu.pythonanywhere.com\nqa2.com\nqcx.io\n*.sys.qcx.io\nmyqnapcloud.cn\nmycloudnas.com\nmynascloud.com\nmyqnapcloud.com\nqoto.io\nqualifioapp.com\nladesk.com\n" +
  "*.qualyhqpartner.com\n*.qualyhqportal.com\napps.aos.quanticxusercontent.com\napps.aos.qa.quanticxusercontent.com\nqbuser.com\n*.quipelements.com\nvapor.cloud\nvaporcloud.io\nrackmaze.com\n" +
  "rackmaze.net\ncloudsite.builders\nmyradweb.net\nservername.us\nweb.in\nin.net\nmyrdbx.io\nsite.rb-hosting.io\nup.railway.app\n*.on-rancher.cloud\n*.on-k3s.io\n*.on-rio.io\nravpage.co.il\n" +
  "readthedocs-hosted.com\nreadthedocs.io\nrwx.run\nrhcloud.com\ninstances.spawn.cc\n*.clusters.rdpa.co\n*.srvrless.rdpa.co\nreliantlabs.dev\nsites.reliantlabs.dev\nreliantpreview.dev\n" +
  "relumesite.ai\nonrender.com\napp.render.com\nreplit.app\nid.replit.app\nfirewalledreplit.co\nid.firewalledreplit.co\nrepl.co\nid.repl.co\n*.replit.dev\n*.teams.replit.dev\nrepl.run\n" +
  "resindevice.io\ndevices.resinstaging.io\nretool.app\nitcouldbewor.se\naus.basketball\nnz.basketball\nsubsc-pay.com\nsubsc-pay.net\ngit-pages.rit.edu\nrocketpreview.app\n" +
  "*.builtwithrocket.new\nrocky.page\nrub.de\nruhr-uni-bochum.de\nio.noc.ruhr-uni-bochum.de\nrunable.site\nrunable.tech\n\u0431\u0438\u0437.\u0440\u0443\u0441\n\u043a\u043e\u043c.\u0440\u0443\u0441\n\u043a\u0440\u044b\u043c.\u0440\u0443\u0441\n\u043c\u0438\u0440.\u0440\u0443\u0441\n\u043c\u0441\u043a.\u0440\u0443\u0441\n\u043e\u0440\u0433.\u0440\u0443\u0441\n\u0441\u0430\u043c\u0430\u0440\u0430.\u0440\u0443\u0441\n\u0441\u043e\u0447\u0438.\u0440\u0443\u0441\n" +
  "\u0441\u043f\u0431.\u0440\u0443\u0441\n\u044f.\u0440\u0443\u0441\nras.ru\nsail.box\nnyat.app\n180r.com\ndojin.com\nsakuratan.com\nsakuraweb.com\nx0.com\n2-d.jp\nbona.jp\ncrap.jp\ndaynight.jp\neek.jp\nflop.jp\nhalfmoon.jp\njeez.jp\nmatrix.jp\n" +
  "mimoza.jp\nivory.ne.jp\nmail-box.ne.jp\nmints.ne.jp\nmokuren.ne.jp\nopal.ne.jp\nsakura.ne.jp\nsumomo.ne.jp\ntopaz.ne.jp\nnetgamers.jp\nnyanta.jp\no0o0.jp\nrdy.jp\nrgr.jp\nrulez.jp\n" +
  "s3.isk01.sakurastorage.jp\ns3.isk02.sakurastorage.jp\nsaloon.jp\nsblo.jp\nskr.jp\ntank.jp\nuh-oh.jp\nundo.jp\nrs.webaccel.jp\nuser.webaccel.jp\nwebsozai.jp\nxii.jp\nsquares.net\njpn.org\n" +
  "kirara.st\nx0.to\nfrom.tv\nsakura.tv\n*.builder.code.com\n*.dev-builder.code.com\n*.stg-builder.code.com\n*.001.test.code-builder-stg.platform.salesforce.com\n*.aa.crm.dev\n*.ab.crm.dev\n" +
  "*.ac.crm.dev\n*.ad.crm.dev\n*.ae.crm.dev\n*.af.crm.dev\n*.ci.crm.dev\n*.d.crm.dev\n*.pa.crm.dev\n*.pb.crm.dev\n*.pc.crm.dev\n*.pd.crm.dev\n*.pe.crm.dev\n*.pf.crm.dev\n*.w.crm.dev\n*.wa.crm.dev\n" +
  "*.wb.crm.dev\n*.wc.crm.dev\n*.wd.crm.dev\n*.we.crm.dev\n*.wf.crm.dev\n*.sbox.sh\nsandcats.io\nsanity.run\nsanity.studio\nsav.case\nlogoip.com\nlogoip.de\nfr-par-1.baremetal.scw.cloud\n" +
  "fr-par-2.baremetal.scw.cloud\nnl-ams-1.baremetal.scw.cloud\ncockpit.fr-par.scw.cloud\nddl.fr-par.scw.cloud\ndtwh.fr-par.scw.cloud\nfnc.fr-par.scw.cloud\nfunctions.fnc.fr-par.scw.cloud\n" +
  "ifr.fr-par.scw.cloud\nk8s.fr-par.scw.cloud\nnodes.k8s.fr-par.scw.cloud\nkafk.fr-par.scw.cloud\nmgdb.fr-par.scw.cloud\nrdb.fr-par.scw.cloud\ns3.fr-par.scw.cloud\n" +
  "s3-website.fr-par.scw.cloud\nscbl.fr-par.scw.cloud\nwhm.fr-par.scw.cloud\npriv.instances.scw.cloud\npub.instances.scw.cloud\nk8s.scw.cloud\ncockpit.nl-ams.scw.cloud\nddl.nl-ams.scw.cloud\n" +
  "dtwh.nl-ams.scw.cloud\nifr.nl-ams.scw.cloud\nk8s.nl-ams.scw.cloud\nnodes.k8s.nl-ams.scw.cloud\nkafk.nl-ams.scw.cloud\nmgdb.nl-ams.scw.cloud\nrdb.nl-ams.scw.cloud\ns3.nl-ams.scw.cloud\n" +
  "s3-website.nl-ams.scw.cloud\nscbl.nl-ams.scw.cloud\nwhm.nl-ams.scw.cloud\ncockpit.pl-waw.scw.cloud\nddl.pl-waw.scw.cloud\ndtwh.pl-waw.scw.cloud\nifr.pl-waw.scw.cloud\n" +
  "k8s.pl-waw.scw.cloud\nnodes.k8s.pl-waw.scw.cloud\nkafk.pl-waw.scw.cloud\nmgdb.pl-waw.scw.cloud\nrdb.pl-waw.scw.cloud\ns3.pl-waw.scw.cloud\ns3-website.pl-waw.scw.cloud\n" +
  "scbl.pl-waw.scw.cloud\nscalebook.scw.cloud\nsmartlabeling.scw.cloud\ndedibox.fr\nscw.site\nams.scw.site\nwaw.scw.site\nschokokeks.net\ngov.scot\nservice.gov.scot\nmygov.scot\nscrysec.com\n" +
  "client.scrypted.io\nfirewall-gateway.com\nfirewall-gateway.de\nmy-gateway.de\nmy-router.de\nspdns.de\nspdns.eu\nfirewall-gateway.net\nmy-firewall.org\nmyfirewall.org\nspdns.org\nseidat.net\n" +
  "sellfy.store\nminisite.ms\nsenseering.net\nservebolt.cloud\nbiz.ua\nco.ua\npp.ua\nas.sh.cn\nvicp.fun\nyicp.fun\nzicp.fun\nsheezy.games\nshipo.dev\nshipstatic.com\nmyshopblocks.com\nmyshopify.com\n" +
  "shopitsite.com\nshopware.shop\nshopware.store\nco.fo\ncom.fo\nwz.io\nwz.org\nmo-siemens.io\n1kapp.com\nappchizi.com\napplinzi.com\nsinaapp.com\nvipsinaapp.com\nsiteleaf.net\nskyscribe.site\n" +
  "sliplane.app\nsmall-web.org\naeroport.fr\navocat.fr\nchambagri.fr\nchirurgiens-dentistes.fr\nexperts-comptables.fr\nmedecin.fr\nnotaires.fr\npharmacien.fr\nport.fr\nveterinaire.fr\nvp4.me\n" +
  "*.snowflake.app\n*.privatelink.snowflake.app\nstreamlit.app\nstreamlitapp.com\ntry-snowplow.com\nmysoftr.app\nsoftr.app\nmafelo.net\nsol.site\nsolidres.page\nplaystation-cloud.com\nsrht.site\n" +
  "apps.lair.io\n*.stolos.io\n4.at\nmy.at\nmy.de\n*.nxa.eu\nnx.gw\non.spaceapp.dev\n*.apps.grok.bot\n*.pages.grok.bot\n*.cursorusercontent.com\ngrok.me\nspawnbase.app\ncustomer.speedpartner.de\n" +
  "spheron.live\nmyspreadshop.at\nmyspreadshop.com.au\nmyspreadshop.be\nmyspreadshop.ca\nmyspreadshop.ch\nmyspreadshop.com\nmyspreadshop.de\nmyspreadshop.dk\nmyspreadshop.es\nmyspreadshop.fi\n" +
  "myspreadshop.fr\nmyspreadshop.ie\nmyspreadshop.it\nmyspreadshop.net\nmyspreadshop.nl\nmyspreadshop.no\nmyspreadshop.pl\nmyspreadshop.se\nmyspreadshop.co.uk\nw-corp-staticblitz.com\n" +
  "w-credentialless-staticblitz.com\nw-staticblitz.com\nbolt.host\nstackhero-network.com\nruns.onstackit.cloud\nstackit.gg\nstackit.rocks\nstackit.run\nstackit.zone\nsryze.cc\nindevs.in\n" +
  "musician.io\nnovecore.site\nstaticrun.app\nstatichost.page\nfeedback.ac\nforms.ac\nassessments.cx\ncalculators.cx\nfunnels.cx\npaynow.cx\nquizzes.cx\nresearched.cx\ntests.cx\nsurveys.so\n" +
  "ipfs.storacha.link\nipfs.w3s.link\nstorebase.store\nstrapiapp.com\nmedia.strapiapp.com\nvps-host.net\natl.jelastic.vps-host.net\nnjs.jelastic.vps-host.net\nric.jelastic.vps-host.net\n" +
  "*.strw.app\nstreak-link.com\nstreaklinks.com\nstreakusercontent.com\nsoc.srcf.net\nuser.srcf.net\nutwente.io\ntemp-dns.com\nsuddn.page\nsupabase.co\nrealtime.supabase.co\nstorage.supabase.co\n" +
  "supabase.in\nsupabase.net\nsurge.sh\nsyncloud.it\ndscloud.biz\ndirect.quickconnect.cn\ndsmynas.com\nfamilyds.com\ndiskstation.me\ndscloud.me\ni234.me\nmyds.me\nsynology.me\ndscloud.mobi\n" +
  "dsmynas.net\nfamilyds.net\ndsmynas.org\nfamilyds.org\ndirect.quickconnect.to\nvpnplus.to\nmytabit.com\nmytabit.co.il\ntabitorder.co.il\ntaifun-dns.de\nerp.dev\nweb.erp.dev\nts.net\n*.c.ts.net\n" +
  "gda.pl\ngdansk.pl\ngdynia.pl\nmed.pl\nsopot.pl\ntaveusercontent.com\np.tawk.email\np.tawkto.email\ntche.br\nsite.tb-hosting.com\ndirectwp.eu\nedugit.io\ns3.teckids.org\ntelebit.app\ntelebit.io\n" +
  "*.telebit.xyz\nteleport.sh\ntnas.online\nterramind.io\n*.firenet.ch\n*.svc.firenet.ch\nreservd.com\nthingdustdata.com\ncust.dev.thingdust.io\nreservd.dev.thingdust.io\n" +
  "cust.disrec.thingdust.io\nreservd.disrec.thingdust.io\ncust.prod.thingdust.io\ncust.testing.thingdust.io\nreservd.testing.thingdust.io\nthreadedstack.dev\ntickets.io\nt3.storage.dev\n" +
  "t3.storageapi.dev\narvo.network\nazimuth.network\ntlon.network\ntorproject.net\npages.torproject.net\ntownnews-staging.com\n12hp.at\n2ix.at\n4lima.at\nlima-city.at\n12hp.ch\n2ix.ch\n4lima.ch\n" +
  "lima-city.ch\ntrafficplex.cloud\nde.cool\n12hp.de\n2ix.de\n4lima.de\nlima-city.de\n1337.pictures\nclan.rip\nlima-city.rocks\nwebspace.rocks\nlima.zone\nxwx.me\n*.transurl.be\n*.transurl.eu\n" +
  "site.transip.me\n*.transurl.nl\n*.triton.zone\n*.2na.am\ntunnelmole.net\ntuxfamily.org\ntypedream.app\npro.typeform.com\nuber.space\nhk.com\ninc.hk\nltd.hk\nhk.org\nit.com\numso.co\nlifedb.host\n" +
  "uncld.dev\nunison-services.cloud\nvirtual-user.de\nvirtualuser.de\nobj.ag\nname.pm\nsch.tf\nbiz.wf\nsch.wf\norg.yt\nrs.ba\nbielsko.pl\nunrent.page\nurown.cloud\ndnsupdate.info\nus.org\nv.ua\n" +
  "val.run\nweb.val.run\npreview.vekrunapp.com\nvercel.app\nv0.build\nvercel.dev\nvusercontent.net\ntmp.now\nvercel.run\nnow.sh\n2038.io\nvesence.app\neu.vesence.app\nus.vesence.app\nvibekit.page\n" +
  "v-info.info\nvisordeploy.com\nvistablog.ir\ndeus-canvas.com\nvivenushop.com\nvivenushop.dev\nvoati.host\nvoorloper.cloud\n*.vultrobjects.com\nwafflecell.com\nwal.app\nwasmer.app\nsm.run\n" +
  "webflow.io\nwebflowtest.io\n*.webhare.dev\nhotelwithflight.com\nreserve-online.net\nbook.online\ncprapid.com\npleskns.com\nwp2.host\npdns.page\nplesk.page\ncpanel.site\nwpsquared.site\n" +
  "*.wadl.top\nwwxx.uk\nremotewd.com\neditor-canvas.weweb.app\neditor-canvas-dev.weweb.app\nproduction.weweb.app\nstaging.weweb.app\nbox.ca\npages.wiardweb.com\ntoolforge.org\nwmcloud.org\n" +
  "beta.wmcloud.org\nwmflabs.org\nhrsn.dev\nis-a.dev\nvps.hrsn.net\nlocalcert.net\nwindsurf.app\nwindsurf.build\nwirechunk.site\ndrive-platform.com\ndrive-platform.io\npanel.gg\ndaemon.panel.gg\n" +
  "base44.app\nbase44-sandbox.com\nwixsite.com\nwixstudio.com\neditorx.io\nwixstudio.io\nwix.run\nmesswithdns.com\nwolkie.dev\nwoltlab-demo.com\nmyforum.community\ncommunity-pro.de\n" +
  "diskussionsbereich.de\ncommunity-pro.net\nmeinforum.net\naffinitylottery.org.uk\nraffleentry.org.uk\nweeklylottery.org.uk\nwordsmithmcpcontent.com\nstaging.wordsmithmcpcontent.com\n" +
  "wpenginepowered.com\njs.wpenginepowered.com\nmyxclade.com\napi.myxclade.com\n*.xenonconnect.de\nhalf.host\nxport.free\nxport.host\nxport.sh\ncistron.nl\ndemon.nl\nxs4all.space\n" +
  "xtooldevice.com\n*.xver.run\nyandexcloud.net\nstorage.yandexcloud.net\nwebsite.yandexcloud.net\nsourcecraft.site\nhtml2site.com\nc-om.kr\nc-om.us\nofficial.academy\nyolasite.com\n" +
  "usercontent.me\nloc.cc\nynh.fr\nnohost.me\nnoho.st\nza.net\nza.org\nzap.cloud\nzeabur.app\nfj.kg\n*.zerops.app\nprg1-zerops.zone\n*.zerops.zone\nbss.design\nbasicserver.io\nvirtualserver.io\n" +
  "enterprisecloud.nu\nzite.so\nzone.id\nnett.to\nzabc.net\nzz.ac\nzzo.kr\n";
  /* PSL_DATA_END */

const publicSuffixNormalRules = new Set<string>();
const publicSuffixWildcardTails = new Set<string>();
const publicSuffixExceptions = new Set<string>();
for (const rule of PUBLIC_SUFFIX_RULES_TEXT.split("\n")) {
  if (rule === "") continue;
  if (rule.startsWith("!")) publicSuffixExceptions.add(rule.slice(1));
  else if (rule.startsWith("*.")) publicSuffixWildcardTails.add(rule.slice(2));
  else publicSuffixNormalRules.add(rule);
}

/**
 * 正規化済みホストの public suffix のラベル数を返す (IPv4 は 0)。
 * 最長一致する規則が優先され、例外規則は左端ラベルを除いた形が
 * サフィックスになる。どの規則も一致しない場合は TLD 自体を
 * サフィックスとする既定規則で 1 を返す。
 */
function publicSuffixLabelCount(labels: readonly string[]): number {
  for (let index = 0; index + 2 <= labels.length; index += 1) {
    const suffix = labels.slice(index).join(".");
    if (publicSuffixExceptions.has(suffix)) return labels.length - index - 1;
    if (publicSuffixNormalRules.has(suffix)) return labels.length - index;
    if (publicSuffixWildcardTails.has(labels.slice(index + 1).join("."))) {
      return labels.length - index;
    }
  }
  return 1;
}

/**
 * ホスト自体が公開サフィックスかどうか (登録可能ドメインではない)。
 * 不正なホスト名と IPv4 は false (サフィックスの概念を持たない)。
 */
export function isPublicSuffixHost(host: string): boolean {
  const normalized = normalizeHostNameOrNull(host);
  if (normalized === null) return false;
  const labels = normalized.split(".");
  if (isIpv4Labels(labels)) return false;
  return publicSuffixLabelCount(labels) === labels.length;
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
    if (obj["includeSubdomains"] && isPublicSuffixHost(host)) {
      // 公開サフィックス配下全体への同意拡大を拒否する (R09-08)。
      fail("invalid-host", `${field} のホスト "${host}" は公開サフィックスのためサブドメイン指定はできません`);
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
  return process.env[CONSENT_INTEGRITY_KEY_ENV];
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
    const bytes = Buffer.from(value, "hex");
    return bytes.length >= CONSENT_INTEGRITY_MIN_KEY_BYTES ? bytes : null;
  }
  if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(value)) {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const bytes = Buffer.from(normalized, "base64");
    if (bytes.length >= CONSENT_INTEGRITY_MIN_KEY_BYTES) return bytes;
  }
  const bytes = Buffer.from(value, "utf8");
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
          ? Buffer.from(explicit)
          : null;
    if (bytes === null) {
      fail(
        "integrity-key-missing",
        `同意台帳の完全性鍵が不正です (デコード後 ${String(CONSENT_INTEGRITY_MIN_KEY_BYTES)} バイト以上が必要です)`,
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
      `同意台帳の完全性鍵が不正です (環境変数 ${CONSENT_INTEGRITY_KEY_ENV} はデコード後 ${String(CONSENT_INTEGRITY_MIN_KEY_BYTES)} バイト以上が必要です)`,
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
  return createHmac("sha256", keyBytes)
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
  "revokedBy",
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
    fail("invalid-input", `schemaVersion は ${String(CONSENT_RECORD_SCHEMA_VERSION)} でなければなりません`);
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
  const hasRevokedBy = Object.prototype.hasOwnProperty.call(obj, "revokedBy");
  let revokedAt: string | undefined;
  let revocationReason: string | undefined;
  let revokedBy: string | undefined;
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
    if (hasRevokedBy) {
      revokedBy = requireString(obj["revokedBy"], "revokedBy", 200);
    }
  } else if (hasRevokedAt || hasRevocationReason || hasRevokedBy) {
    fail("invalid-input", "status が active の場合は revokedAt / revocationReason / revokedBy を持てません");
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
    ...(revokedBy !== undefined ? { revokedBy } : {}),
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
  const actualBytes = Buffer.from(rawIntegrity, "hex");
  const expectedBytes = Buffer.from(expected, "hex");
  if (
    actualBytes.length !== expectedBytes.length ||
    !timingSafeEqual(actualBytes, expectedBytes)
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
  const revokedBy =
    inputObj["revokedBy"] === undefined
      ? undefined
      : requireString(inputObj["revokedBy"], "revokedBy", 200);
  const canonicalBase: ConsentRecordBase = {
    schemaVersion: canonical.schemaVersion,
    id: canonical.id,
    targetHosts: canonical.targetHosts,
    excludedHosts: canonical.excludedHosts,
    consentedAt: canonical.consentedAt,
    expiresAt: canonical.expiresAt,
    consenterKind: canonical.consenterKind,
    consenterId: canonical.consenterId,
    ownershipVerificationMethod: canonical.ownershipVerificationMethod,
    allowedDiagnosisKinds: canonical.allowedDiagnosisKinds,
    status: canonical.status,
    ...(canonical.revokedAt !== undefined ? { revokedAt: canonical.revokedAt } : {}),
    ...(canonical.revocationReason !== undefined
      ? { revocationReason: canonical.revocationReason }
      : {}),
    ...(canonical.revokedBy !== undefined ? { revokedBy: canonical.revokedBy } : {}),
  };
  const revokedBase = parseConsentRecordBase({
    ...canonicalBase,
    status: "revoked",
    revokedAt: toCanonicalIso(revokedMs),
    ...(revocationReason !== undefined ? { revocationReason } : {}),
    ...(revokedBy !== undefined ? { revokedBy } : {}),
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
    fail("invalid-input", `schemaVersion は ${String(CONSENT_RECORD_SCHEMA_VERSION)} でなければなりません`);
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
