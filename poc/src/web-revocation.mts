/**
 * web-revocation.mts — 証明書失効の「有効な最新証跡」の検証支援（純粋モジュール）。
 *
 * 前提と責務の境界（既存の securi/poc 実装に合わせる）:
 * - 本モジュールは DER 解析・暗号署名検証・信頼チェーン構築・ネットワークを行わない。
 *   入力は「解析済み証跡」であり、署名検証と適用範囲の完全性は呼び出し側の
 *   検証器が `signatureVerified` / `completeScope` / `signerAuthorized` として
 *   証明する。既存の検証器（bin/verify-crl-offline.c / bin/verify-ocsp-offline.c）は
 *   OpenSSL で署名・チェーン・範囲・署名方式まで検証し、0件=正常 / 1件=失効 /
 *   2件=未検証を返す。本モジュールはその外側で、対象証明書との対応
 *   （発行者・シリアル・発行者ハッシュ）、有効期間と鮮度、掲載有無を検査する。
 * - 証跡取得は注入関数（fetcher）だけを使う。本モジュールから CA へ照会しない。
 *   fetcher は承認済み配布先・サイズ上限・時間上限を実装する前提
 *   （web-assets.mts の reader と同じ考え方）。
 * - 判定は fail-closed。証跡不足・期限切れ・署名者/発行者の不一致・対象不一致は
 *   CRL では `unknown`、OCSP では `unverified` であり、決して `good` にしない。
 * - 出力形は web-tls-checks.mjs / tls-reference.mjs に揃える。`status` は失効判定
 *   そのもの（revoked / good / unknown | unverified）、`checkStatus` は同モジュール
 *   の検査ステータス語彙（observed / review / unverified）への対応付け、
 *   `evidence` は同モジュールの `item.evidence`（string 配列、表示時に `" "` で連結）
 *   と同じ考え方。`reasons` は機械可読な安定コード。
 *
 * 時刻の境界（このモジュールの規約）:
 * - CRL: thisUpdate <= now < nextUpdate。now == thisUpdate は有効、
 *   now == nextUpdate は期限切れ。now - thisUpdate <= maxAgeMs（既定7日、
 *   verify-crl-offline.c の MAX_CRL_AGE_DAYS と tls-reference の保持期間に合わせた）。
 * - OCSP: thisUpdate <= producedAt <= now < nextUpdate、かつ now - thisUpdate <=
 *   maxAgeMs（既定7日、verify-ocsp-offline.c の MAX_STATUS_AGE に合わせた）。
 * - 文字列の時刻は tls-reference.mjs と同じ厳格な形式
 *   （YYYY-MM-DDTHH:mm:ss.sssZ の往復一致）だけを受け付ける。Date / 数値も可。
 */

export const DEFAULT_REVOCATION_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

export type CrlRevocationStatus = "revoked" | "good" | "unknown";
export type OcspRevocationStatus = "revoked" | "good" | "unverified";
export type CombinedRevocationStatus = "revoked" | "good" | "unknown";
/** web-tls-checks.mjs の検査ステータス語彙への対応付け。 */
export type RevocationCheckStatus = "observed" | "review" | "unverified";

/** 対象証明書の参照情報。発行者名は呼び出し側のパーサが正規化した文字列同士で比べる。 */
export interface CertificateRevocationRef {
  readonly serialNumber: string;
  readonly issuerName: string;
  /** OCSP の CertID 照合用。期待値が無い OCSP 証跡は検証できない。 */
  readonly issuerNameHash?: string | null;
  readonly issuerKeyHash?: string | null;
}

export interface CrlRevokedEntryInput {
  readonly serialNumber: string;
  readonly revocationDate?: string | Date | number | null;
}

/** 解析済み CRL 証跡。`signatureVerified` / `completeScope` は検証器の証明（attestation）。 */
export interface CrlEvidenceInput {
  readonly issuerName: string;
  readonly thisUpdate: string | Date | number;
  readonly nextUpdate: string | Date | number | null;
  readonly revokedEntries: readonly CrlRevokedEntryInput[];
  readonly signatureVerified: boolean;
  /** IDP 分区・delta でない完全な CRL であることの証明。true でなければ判定しない。 */
  readonly completeScope: boolean;
}

/** 解析済み OCSP 応答証跡。`signerAuthorized` は発行者本人または委任応答者であることの証明。 */
export interface OcspEvidenceInput {
  readonly serialNumber: string;
  readonly issuerNameHash: string | null;
  readonly issuerKeyHash: string | null;
  /** 判読できる値は "good" | "revoked" | "unknown"。それ以外は invalid-status として未検証にする。 */
  readonly status: string;
  readonly producedAt: string | Date | number;
  readonly thisUpdate: string | Date | number;
  readonly nextUpdate: string | Date | number | null;
  readonly revocationTime?: string | Date | number | null;
  readonly signatureVerified: boolean;
  readonly signerAuthorized: boolean;
}

export interface RevocationVerifyOptions {
  /** thisUpdate の最大許容年齢。既定は DEFAULT_REVOCATION_MAX_AGE_MS（7日）。 */
  readonly maxAgeMs?: number;
}

export interface CrlRevocationResult {
  readonly kind: "crl";
  readonly status: CrlRevocationStatus;
  readonly checkStatus: RevocationCheckStatus;
  readonly reasons: readonly string[];
  readonly evidence: readonly string[];
  readonly serialNumber: string | null;
  readonly thisUpdate: string | null;
  readonly nextUpdate: string | null;
  readonly checkedAt: string | null;
}

export interface OcspRevocationResult {
  readonly kind: "ocsp";
  readonly status: OcspRevocationStatus;
  readonly checkStatus: RevocationCheckStatus;
  readonly reasons: readonly string[];
  readonly evidence: readonly string[];
  readonly serialNumber: string | null;
  readonly producedAt: string | null;
  readonly thisUpdate: string | null;
  readonly nextUpdate: string | null;
  readonly checkedAt: string | null;
}

export interface CombinedRevocationResult {
  readonly kind: "combined";
  readonly status: CombinedRevocationStatus;
  readonly checkStatus: RevocationCheckStatus;
  readonly reasons: readonly string[];
  readonly evidence: readonly string[];
  readonly crl: CrlRevocationResult;
  readonly ocsp: OcspRevocationResult;
}

/** 注入 fetcher への要求。本モジュールは URL を解決も検証もしない（fetcher が担う）。 */
export interface RevocationFetchRequest {
  readonly url: string | null;
  readonly certificate: CertificateRevocationRef;
}

/** 証跡を直接返すか Promise で返す。戻り値は `unknown` として検証器が判読する。 */
export type RevocationEvidenceFetcher = (
  request: RevocationFetchRequest,
) => unknown;

export interface FetchAndVerifyCrlInput {
  readonly certificate: CertificateRevocationRef;
  readonly fetchCrl?: RevocationEvidenceFetcher | null;
  readonly crlUrl?: string | null;
  readonly now: Date | number | string;
  readonly maxAgeMs?: number;
}

export interface FetchAndVerifyOcspInput {
  readonly certificate: CertificateRevocationRef;
  readonly fetchOcsp?: RevocationEvidenceFetcher | null;
  readonly ocspUrl?: string | null;
  readonly now: Date | number | string;
  readonly maxAgeMs?: number;
}

export interface FetchAndVerifyRevocationInput {
  readonly certificate: CertificateRevocationRef;
  readonly fetchCrl?: RevocationEvidenceFetcher | null;
  readonly fetchOcsp?: RevocationEvidenceFetcher | null;
  readonly crlUrl?: string | null;
  readonly ocspUrl?: string | null;
  readonly now: Date | number | string;
  readonly maxAgeMs?: number;
}

export interface VerifyRevocationEvidenceInput {
  readonly certificate: CertificateRevocationRef;
  readonly crl?: CrlEvidenceInput | null;
  readonly ocsp?: OcspEvidenceInput | null;
  readonly now: Date | number | string;
  readonly maxAgeMs?: number;
}

const UTC_ISO_MS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u;
const MAX_SERIAL_HEX_LENGTH = 40;

interface Failure {
  readonly code: string;
  readonly message: string;
}

interface ParsedCertificateRef {
  readonly serialNumber: string;
  readonly issuerName: string;
  readonly issuerNameHash: string | null;
  readonly issuerKeyHash: string | null;
}

/** Mutable accumulators filled while evidence is parsed; builders read them. */
interface CrlResultFields {
  serialNumber: string | null;
  thisUpdate: number | null;
  nextUpdate: number | null;
  checkedAt: number | null;
}

interface OcspResultFields {
  serialNumber: string | null;
  producedAt: number | null;
  thisUpdate: number | null;
  nextUpdate: number | null;
  checkedAt: number | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

/**
 * Injected fetcher at the unknown boundary. Only the callable check is
 * runtime-verifiable; a wrong-signature fetcher throws when called (callers
 * catch it fail-closed) and its return value is re-validated as unknown.
 */
function isRevocationEvidenceFetcher(
  value: unknown,
): value is RevocationEvidenceFetcher {
  return typeof value === "function";
}

/**
 * シリアル・ハッシュ等の16進文字列を正規化する（`0x` 接頭辞・コロン・空白を除去し小文字化）。
 * 形式外は null。呼び出し側は null を「一致しない」として扱い、決して一致扱いにしない。
 */
export function normalizeHexNumber(
  value: unknown,
  minLength: number,
  maxLength: number,
): string | null {
  if (typeof value !== "string") return null;
  const normalized = value
    .trim()
    .replace(/^0x/iu, "")
    .replace(/[\s:]/gu, "")
    .toLowerCase();
  if (
    normalized.length < minLength ||
    normalized.length > maxLength ||
    !/^[0-9a-f]+$/u.test(normalized)
  ) {
    return null;
  }
  return normalized;
}

/** 証明書シリアルを正規化する。先行ゼロを除くため `00AB` と `ab` は同じ値になる。 */
export function normalizeSerialNumber(value: unknown): string | null {
  const normalized = normalizeHexNumber(value, 1, MAX_SERIAL_HEX_LENGTH);
  if (normalized === null) return null;
  const stripped = normalized.replace(/^0+/u, "");
  // シリアル 0 は RFC 5280 で禁止され、対象として扱わない。
  return stripped.length > 0 ? stripped : null;
}

function normalizeHash(value: unknown): string | null {
  const normalized = normalizeHexNumber(value, 32, 128);
  if (normalized === null || normalized.length % 2 !== 0) return null;
  return normalized;
}

function parseInstant(value: unknown): number | null {
  if (value instanceof Date) {
    const time = value.getTime();
    return Number.isFinite(time) ? time : null;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return null;
    const time = new Date(value).getTime();
    return Number.isFinite(time) ? time : null;
  }
  if (typeof value === "string" && UTC_ISO_MS.test(value)) {
    const time = Date.parse(value);
    return Number.isFinite(time) && new Date(time).toISOString() === value
      ? time
      : null;
  }
  return null;
}

function toIsoOrNull(time: number | null): string | null {
  return time === null ? null : new Date(time).toISOString();
}

function resolveMaxAgeMs(options: unknown): number | null {
  if (options === undefined || options === null) {
    return DEFAULT_REVOCATION_MAX_AGE_MS;
  }
  if (!isRecord(options)) return null;
  const raw: unknown = options["maxAgeMs"];
  if (raw === undefined) return DEFAULT_REVOCATION_MAX_AGE_MS;
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw <= 0) return null;
  return raw;
}

function parseCertificateRef(
  value: unknown,
): ParsedCertificateRef | null {
  if (!isRecord(value)) return null;
  const serialNumber = normalizeSerialNumber(value["serialNumber"]);
  const issuerNameRaw: unknown = value["issuerName"];
  if (
    serialNumber === null ||
    typeof issuerNameRaw !== "string" ||
    issuerNameRaw.trim().length === 0
  ) {
    return null;
  }
  return {
    serialNumber,
    issuerName: issuerNameRaw.trim(),
    issuerNameHash: normalizeHash(value["issuerNameHash"] ?? null),
    issuerKeyHash: normalizeHash(value["issuerKeyHash"] ?? null),
  };
}

function toCheckStatus(
  status: CrlRevocationStatus | OcspRevocationStatus,
): RevocationCheckStatus {
  if (status === "revoked") return "review";
  if (status === "good") return "observed";
  return "unverified";
}

function freezeFailures(failures: readonly Failure[]): {
  readonly reasons: readonly string[];
  readonly evidence: readonly string[];
} {
  return {
    reasons: Object.freeze(failures.map((failure) => failure.code)),
    evidence: Object.freeze(failures.map((failure) => failure.message)),
  };
}

const CRL_UNVERIFIED_NOTE =
  "証跡が不十分なため「失効なし」とは判定しません。";
const OCSP_UNVERIFIED_NOTE =
  "応答を検証できないため「失効なし」とは判定しません。";

// --- CRL 証跡の検証 ---

function buildCrlResult(
  status: CrlRevocationStatus,
  failures: readonly Failure[],
  successEvidence: string | null,
  fields: CrlResultFields,
): CrlRevocationResult {
  const frozen = freezeFailures(failures);
  return Object.freeze({
    kind: "crl" as const,
    status,
    checkStatus: toCheckStatus(status),
    reasons:
      status === "unknown"
        ? frozen.reasons
        : Object.freeze([
            status === "revoked" ? "serial-listed" : "serial-not-listed",
          ]),
    evidence:
      status === "unknown"
        ? Object.freeze([...frozen.evidence, CRL_UNVERIFIED_NOTE])
        : Object.freeze([successEvidence ?? ""]),
    serialNumber: fields.serialNumber,
    thisUpdate: toIsoOrNull(fields.thisUpdate),
    nextUpdate: toIsoOrNull(fields.nextUpdate),
    checkedAt: toIsoOrNull(fields.checkedAt),
  });
}

function verifyCrlRevocationValue(
  certificate: unknown,
  crlEvidence: unknown,
  now: unknown,
  options: unknown,
): CrlRevocationResult {
  const failures: Failure[] = [];
  const cert = parseCertificateRef(certificate);
  const nowMs = parseInstant(now);
  const maxAgeMs = resolveMaxAgeMs(options);
  const fields: CrlResultFields = {
    serialNumber: cert?.serialNumber ?? null,
    thisUpdate: null,
    nextUpdate: null,
    checkedAt: nowMs,
  };
  if (cert === null) {
    failures.push({
      code: "invalid-certificate",
      message:
        "対象証明書のシリアルまたは発行者名が識別できないため、CRL と照合できませんでした。",
    });
  }
  if (nowMs === null) {
    failures.push({
      code: "invalid-now",
      message: "判定時刻が有効でないため、CRL の有効期間を確認できませんでした。",
    });
  }
  if (maxAgeMs === null) {
    failures.push({
      code: "invalid-max-age",
      message: "証跡の最大許容年齢の設定が有効でないため判定しませんでした。",
    });
  }

  let listedCount = 0;
  if (!isRecord(crlEvidence)) {
    failures.push({
      code: "evidence-missing",
      message: "CRL 証跡が提供されていないため、失効状態は未確認です。",
    });
  } else {
    const issuerNameRaw: unknown = crlEvidence["issuerName"];
    if (
      cert !== null &&
      (typeof issuerNameRaw !== "string" ||
        issuerNameRaw.trim() !== cert.issuerName)
    ) {
      failures.push({
        code: "issuer-mismatch",
        message:
          "CRL の発行者が対象証明書の発行者と一致しないため、この CRL では判定できません。",
      });
    }
    if (crlEvidence["signatureVerified"] !== true) {
      failures.push({
        code: "signature-not-verified",
        message:
          "CRL の署名が検証済みではないため、この証跡では判定できません。",
      });
    }
    if (crlEvidence["completeScope"] !== true) {
      failures.push({
        code: "scope-incomplete",
        message:
          "完全な CRL であること（分区・delta でないこと）が証明されていないため、掲載なしを判定できません。",
      });
    }

    const thisUpdateMs = parseInstant(crlEvidence["thisUpdate"]);
    fields.thisUpdate = thisUpdateMs;
    if (thisUpdateMs === null) {
      failures.push({
        code: "invalid-this-update",
        message: "CRL の thisUpdate を判読できないため判定できませんでした。",
      });
    }
    const nextUpdateRaw: unknown = crlEvidence["nextUpdate"];
    const nextUpdateMs =
      nextUpdateRaw === null || nextUpdateRaw === undefined
        ? null
        : parseInstant(nextUpdateRaw);
    fields.nextUpdate = nextUpdateMs;
    if (nextUpdateRaw === null || nextUpdateRaw === undefined) {
      failures.push({
        code: "next-update-missing",
        message:
          "CRL に nextUpdate がないため、有効期間内の証跡として判定できません。",
      });
    } else if (nextUpdateMs === null) {
      failures.push({
        code: "invalid-next-update",
        message: "CRL の nextUpdate を判読できないため判定できませんでした。",
      });
    }

    if (nowMs !== null && thisUpdateMs !== null && nowMs < thisUpdateMs) {
      failures.push({
        code: "not-yet-valid",
        message: "CRL の thisUpdate より前に判定しているため、まだ有効な証跡ではありません。",
      });
    } else if (
      nowMs !== null &&
      nextUpdateMs !== null &&
      nowMs >= nextUpdateMs
    ) {
      failures.push({
        code: "expired",
        message: "CRL の nextUpdate を過ぎているため、期限切れの証跡です。",
      });
    } else if (
      nowMs !== null &&
      thisUpdateMs !== null &&
      maxAgeMs !== null &&
      nowMs - thisUpdateMs > maxAgeMs
    ) {
      failures.push({
        code: "stale",
        message:
          "CRL の thisUpdate が許容年齢を超えて古いため、最新証跡とは判定できません。",
      });
    }

    const entriesRaw: unknown = crlEvidence["revokedEntries"];
    if (!isUnknownArray(entriesRaw)) {
      failures.push({
        code: "invalid-revoked-entry",
        message: "CRL の失効エントリの一覧を判読できないため判定できませんでした。",
      });
    } else {
      for (const entryRaw of entriesRaw) {
        if (!isRecord(entryRaw)) {
          failures.push({
            code: "invalid-revoked-entry",
            message: "CRL の失効エントリに判読できないものがあるため判定できませんでした。",
          });
          continue;
        }
        const entrySerial = normalizeSerialNumber(entryRaw["serialNumber"]);
        const revocationDateRaw: unknown = entryRaw["revocationDate"];
        const revocationMs =
          revocationDateRaw === null || revocationDateRaw === undefined
            ? null
            : parseInstant(revocationDateRaw);
        if (
          entrySerial === null ||
          (revocationDateRaw !== null &&
            revocationDateRaw !== undefined &&
            revocationMs === null)
        ) {
          failures.push({
            code: "invalid-revoked-entry",
            message: "CRL の失効エントリに判読できないものがあるため判定できませんでした。",
          });
          continue;
        }
        if (
          revocationMs !== null &&
          thisUpdateMs !== null &&
          revocationMs > thisUpdateMs
        ) {
          failures.push({
            code: "revoked-entry-after-update",
            message:
              "失効エントリの失効日が CRL の thisUpdate より後のため、この CRL は整合しません。",
          });
          continue;
        }
        if (cert !== null && entrySerial === cert.serialNumber) {
          listedCount += 1;
        }
      }
      if (listedCount > 1) {
        failures.push({
          code: "duplicate-revoked-entry",
          message: "対象シリアルが CRL に重複して掲載されているため判定できませんでした。",
        });
      }
    }
  }

  if (failures.length > 0) {
    return buildCrlResult("unknown", failures, null, fields);
  }
  const period = `thisUpdate ${toIsoOrNull(fields.thisUpdate) ?? ""}、nextUpdate ${toIsoOrNull(fields.nextUpdate) ?? ""}`;
  if (listedCount === 1) {
    return buildCrlResult(
      "revoked",
      [],
      `署名検証済みで有効期間内（${period}）の CRL に、対象シリアル ${fields.serialNumber ?? ""} が掲載されているため失効と判定しました。`,
      fields,
    );
  }
  return buildCrlResult(
    "good",
    [],
    `署名検証済みで有効期間内（${period}）の CRL に、対象シリアル ${fields.serialNumber ?? ""} は掲載されていないため失効なしと判定しました。`,
    fields,
  );
}

/**
 * 解析済み CRL 証跡で対象証明書の失効状態を判定する。
 * 証跡不足・不一致・期限切れはいずれも `unknown` であり、`good` にはしない。
 */
export function verifyCrlRevocation(
  certificate: CertificateRevocationRef,
  crlEvidence: CrlEvidenceInput | null | undefined,
  now: Date | number | string,
  options?: RevocationVerifyOptions,
): CrlRevocationResult {
  const certRaw: unknown = certificate;
  const crlRaw: unknown = crlEvidence ?? null;
  const nowRaw: unknown = now;
  const optionsRaw: unknown = options;
  return verifyCrlRevocationValue(certRaw, crlRaw, nowRaw, optionsRaw);
}

// --- OCSP 応答の検証 ---

function buildOcspResult(
  status: OcspRevocationStatus,
  failures: readonly Failure[],
  successReason: string,
  successEvidence: string | null,
  fields: OcspResultFields,
): OcspRevocationResult {
  const frozen = freezeFailures(failures);
  return Object.freeze({
    kind: "ocsp" as const,
    status,
    checkStatus: toCheckStatus(status),
    reasons:
      status === "unverified"
        ? frozen.reasons
        : Object.freeze([successReason]),
    evidence:
      status === "unverified"
        ? Object.freeze([...frozen.evidence, OCSP_UNVERIFIED_NOTE])
        : Object.freeze([successEvidence ?? ""]),
    serialNumber: fields.serialNumber,
    producedAt: toIsoOrNull(fields.producedAt),
    thisUpdate: toIsoOrNull(fields.thisUpdate),
    nextUpdate: toIsoOrNull(fields.nextUpdate),
    checkedAt: toIsoOrNull(fields.checkedAt),
  });
}

function verifyOcspRevocationValue(
  certificate: unknown,
  ocspEvidence: unknown,
  now: unknown,
  options: unknown,
): OcspRevocationResult {
  const failures: Failure[] = [];
  const cert = parseCertificateRef(certificate);
  const nowMs = parseInstant(now);
  const maxAgeMs = resolveMaxAgeMs(options);
  const fields: OcspResultFields = {
    serialNumber: null,
    producedAt: null,
    thisUpdate: null,
    nextUpdate: null,
    checkedAt: nowMs,
  };
  if (cert === null) {
    failures.push({
      code: "invalid-certificate",
      message:
        "対象証明書のシリアルまたは発行者名が識別できないため、OCSP 応答と照合できませんでした。",
    });
  }
  if (nowMs === null) {
    failures.push({
      code: "invalid-now",
      message: "判定時刻が有効でないため、OCSP 応答の鮮度を確認できませんでした。",
    });
  }
  if (maxAgeMs === null) {
    failures.push({
      code: "invalid-max-age",
      message: "証跡の最大許容年齢の設定が有効でないため判定しませんでした。",
    });
  }

  let responseStatus: string | null = null;
  if (!isRecord(ocspEvidence)) {
    failures.push({
      code: "evidence-missing",
      message: "OCSP 応答の証跡が提供されていないため、失効状態は未検証です。",
    });
  } else {
    fields.serialNumber = normalizeSerialNumber(ocspEvidence["serialNumber"]);

    if (cert !== null) {
      if (
        fields.serialNumber === null ||
        fields.serialNumber !== cert.serialNumber
      ) {
        failures.push({
          code: "serial-mismatch",
          message:
            "OCSP 応答の対象シリアルが対象証明書と一致しないため、この応答では判定できません。",
        });
      }
      if (cert.issuerNameHash === null || cert.issuerKeyHash === null) {
        failures.push({
          code: "issuer-hash-missing",
          message:
            "対象証明書の発行者ハッシュ（発行者名・発行者鍵）が揃わないため、OCSP の CertID と照合できませんでした。",
        });
      } else {
        const nameHash = normalizeHash(ocspEvidence["issuerNameHash"]);
        const keyHash = normalizeHash(ocspEvidence["issuerKeyHash"]);
        if (
          nameHash === null ||
          keyHash === null ||
          nameHash !== cert.issuerNameHash ||
          keyHash !== cert.issuerKeyHash
        ) {
          failures.push({
            code: "issuer-hash-mismatch",
            message:
              "OCSP 応答の CertID の発行者ハッシュが対象証明書の発行者と一致しないため、この応答では判定できません。",
          });
        }
      }
    }

    if (ocspEvidence["signatureVerified"] !== true) {
      failures.push({
        code: "signature-not-verified",
        message:
          "OCSP 応答の署名が検証済みではないため、この証跡では判定できません。",
      });
    }
    if (ocspEvidence["signerAuthorized"] !== true) {
      failures.push({
        code: "signer-not-authorized",
        message:
          "OCSP 応答の署名者が発行者または権限のある委任応答者であることが証明されていないため判定できません。",
      });
    }

    const statusRaw: unknown = ocspEvidence["status"];
    if (statusRaw === "good" || statusRaw === "revoked" || statusRaw === "unknown") {
      responseStatus = statusRaw;
      if (statusRaw === "unknown") {
        failures.push({
          code: "unknown-status",
          message: "OCSP の CertStatus が unknown のため、失効状態は未検証です。",
        });
      }
    } else {
      failures.push({
        code: "invalid-status",
        message: "OCSP の CertStatus を判読できないため判定できませんでした。",
      });
    }

    const producedAtMs = parseInstant(ocspEvidence["producedAt"]);
    fields.producedAt = producedAtMs;
    if (producedAtMs === null) {
      failures.push({
        code: "invalid-produced-at",
        message: "OCSP 応答の producedAt を判読できないため判定できませんでした。",
      });
    }
    const thisUpdateMs = parseInstant(ocspEvidence["thisUpdate"]);
    fields.thisUpdate = thisUpdateMs;
    if (thisUpdateMs === null) {
      failures.push({
        code: "invalid-this-update",
        message: "OCSP 応答の thisUpdate を判読できないため判定できませんでした。",
      });
    }
    const nextUpdateRaw: unknown = ocspEvidence["nextUpdate"];
    const nextUpdateMs =
      nextUpdateRaw === null || nextUpdateRaw === undefined
        ? null
        : parseInstant(nextUpdateRaw);
    fields.nextUpdate = nextUpdateMs;
    if (nextUpdateRaw === null || nextUpdateRaw === undefined) {
      failures.push({
        code: "next-update-missing",
        message:
          "OCSP 応答に nextUpdate がないため、有効期間内の証跡として判定できません。",
      });
    } else if (nextUpdateMs === null) {
      failures.push({
        code: "invalid-next-update",
        message: "OCSP 応答の nextUpdate を判読できないため判定できませんでした。",
      });
    }

    if (nowMs !== null && thisUpdateMs !== null && nowMs < thisUpdateMs) {
      failures.push({
        code: "not-yet-valid",
        message:
          "OCSP 応答の thisUpdate より前に判定しているため、まだ有効な証跡ではありません。",
      });
    } else if (
      nowMs !== null &&
      nextUpdateMs !== null &&
      nowMs >= nextUpdateMs
    ) {
      failures.push({
        code: "expired",
        message: "OCSP 応答の nextUpdate を過ぎているため、期限切れの証跡です。",
      });
    } else if (
      nowMs !== null &&
      thisUpdateMs !== null &&
      maxAgeMs !== null &&
      nowMs - thisUpdateMs > maxAgeMs
    ) {
      failures.push({
        code: "stale",
        message:
          "OCSP 応答の thisUpdate が許容年齢を超えて古いため、最新証跡とは判定できません。",
      });
    }
    if (
      producedAtMs !== null &&
      thisUpdateMs !== null &&
      producedAtMs < thisUpdateMs
    ) {
      failures.push({
        code: "produced-before-update",
        message:
          "OCSP 応答の producedAt が thisUpdate より前のため、応答の整合が取れていません。",
      });
    }
    if (producedAtMs !== null && nowMs !== null && producedAtMs > nowMs) {
      failures.push({
        code: "produced-in-future",
        message:
          "OCSP 応答の producedAt が判定時刻より後のため、鮮度を確認できませんでした。",
      });
    }

    if (responseStatus === "revoked") {
      const revocationRaw: unknown = ocspEvidence["revocationTime"];
      const revocationMs =
        revocationRaw === null || revocationRaw === undefined
          ? null
          : parseInstant(revocationRaw);
      if (
        revocationMs === null ||
        (thisUpdateMs !== null && revocationMs > thisUpdateMs)
      ) {
        failures.push({
          code: "revocation-time-invalid",
          message:
            "OCSP 応答の失効時刻が判読できないか thisUpdate より後のため、失効とは判定できません。",
        });
      }
    }
  }

  if (failures.length > 0 || responseStatus === null || responseStatus === "unknown") {
    return buildOcspResult("unverified", failures, "", null, fields);
  }
  const period = `producedAt ${toIsoOrNull(fields.producedAt) ?? ""}、thisUpdate ${toIsoOrNull(fields.thisUpdate) ?? ""}、nextUpdate ${toIsoOrNull(fields.nextUpdate) ?? ""}`;
  if (responseStatus === "revoked") {
    return buildOcspResult(
      "revoked",
      [],
      "status-revoked",
      `署名と署名者を確認済みで鮮度のある OCSP 応答（${period}）が、対象シリアル ${fields.serialNumber ?? ""} の失効を示しているため失効と判定しました。`,
      fields,
    );
  }
  return buildOcspResult(
    "good",
    [],
    "status-good",
    `署名と署名者を確認済みで鮮度のある OCSP 応答（${period}）が、対象シリアル ${fields.serialNumber ?? ""} の失効なしを示しているため失効なしと判定しました。`,
    fields,
  );
}

/**
 * 解析済み OCSP 応答で対象証明書の失効状態を判定する。
 * 対象不一致・署名者不正・鮮度不足・期限切れは `unverified` であり、`good` にはしない。
 */
export function verifyOcspRevocation(
  certificate: CertificateRevocationRef,
  ocspEvidence: OcspEvidenceInput | null | undefined,
  now: Date | number | string,
  options?: RevocationVerifyOptions,
): OcspRevocationResult {
  const certRaw: unknown = certificate;
  const ocspRaw: unknown = ocspEvidence ?? null;
  const nowRaw: unknown = now;
  const optionsRaw: unknown = options;
  return verifyOcspRevocationValue(certRaw, ocspRaw, nowRaw, optionsRaw);
}

// --- 統合判定と注入 fetcher による取得 ---

/**
 * CRL と OCSP の判定を統合する。優先順位は web-tls.mjs の revocationVerdict と同じく
 * 「失効あり > 失効なし（確認済み） > 未確認」。一方に good があっても、他方が
 * revoked を示せば revoked とする（食い違いは失効を優先する）。
 */
export function combineRevocationResults(
  crl: CrlRevocationResult,
  ocsp: OcspRevocationResult,
): CombinedRevocationResult {
  const status: CombinedRevocationStatus =
    crl.status === "revoked" || ocsp.status === "revoked"
      ? "revoked"
      : crl.status === "good" || ocsp.status === "good"
        ? "good"
        : "unknown";
  const determining: readonly string[] =
    status === "revoked"
      ? [
          ...(crl.status === "revoked"
            ? crl.reasons.map((reason) => `crl:${reason}`)
            : []),
          ...(ocsp.status === "revoked"
            ? ocsp.reasons.map((reason) => `ocsp:${reason}`)
            : []),
        ]
      : status === "good"
        ? [
            ...(crl.status === "good"
              ? crl.reasons.map((reason) => `crl:${reason}`)
              : []),
            ...(ocsp.status === "good"
              ? ocsp.reasons.map((reason) => `ocsp:${reason}`)
              : []),
          ]
        : [
            ...crl.reasons.map((reason) => `crl:${reason}`),
            ...ocsp.reasons.map((reason) => `ocsp:${reason}`),
          ];
  return Object.freeze({
    kind: "combined" as const,
    status,
    checkStatus: toCheckStatus(status),
    reasons: Object.freeze([...new Set(determining)]),
    evidence: Object.freeze([
      ...crl.evidence.map((text) => `CRL: ${text}`),
      ...ocsp.evidence.map((text) => `OCSP: ${text}`),
    ]),
    crl,
    ocsp,
  });
}

/** 既存の解析済み CRL / OCSP 証跡をまとめて判定する。欠けた証跡は未確認として残す。 */
export function verifyRevocationEvidence(
  input: VerifyRevocationEvidenceInput,
): CombinedRevocationResult {
  const raw: unknown = input;
  const record = isRecord(raw) ? raw : {};
  const certificate: unknown = record["certificate"] ?? null;
  const now: unknown = record["now"] ?? null;
  const options: unknown = { maxAgeMs: record["maxAgeMs"] };
  const crl = verifyCrlRevocationValue(
    certificate,
    record["crl"] ?? null,
    now,
    options,
  );
  const ocsp = verifyOcspRevocationValue(
    certificate,
    record["ocsp"] ?? null,
    now,
    options,
  );
  return combineRevocationResults(crl, ocsp);
}

function prependCrlFailure(
  result: CrlRevocationResult,
  code: string,
  message: string,
): CrlRevocationResult {
  return Object.freeze({
    ...result,
    reasons: Object.freeze([code, ...result.reasons]),
    evidence: Object.freeze([message, ...result.evidence]),
  });
}

function prependOcspFailure(
  result: OcspRevocationResult,
  code: string,
  message: string,
): OcspRevocationResult {
  return Object.freeze({
    ...result,
    reasons: Object.freeze([code, ...result.reasons]),
    evidence: Object.freeze([message, ...result.evidence]),
  });
}

function certificateForRequest(certificate: unknown): CertificateRevocationRef {
  if (!isRecord(certificate)) return { serialNumber: "", issuerName: "" };
  const serialRaw: unknown = certificate["serialNumber"];
  const issuerRaw: unknown = certificate["issuerName"];
  const nameHashRaw: unknown = certificate["issuerNameHash"];
  const keyHashRaw: unknown = certificate["issuerKeyHash"];
  return {
    serialNumber: typeof serialRaw === "string" ? serialRaw : "",
    issuerName: typeof issuerRaw === "string" ? issuerRaw : "",
    issuerNameHash: typeof nameHashRaw === "string" ? nameHashRaw : null,
    issuerKeyHash: typeof keyHashRaw === "string" ? keyHashRaw : null,
  };
}

async function fetchAndVerifyCrlValue(
  certificate: unknown,
  fetcher: unknown,
  url: unknown,
  now: unknown,
  options: unknown,
): Promise<CrlRevocationResult> {
  if (!isRevocationEvidenceFetcher(fetcher)) {
    const missing = verifyCrlRevocationValue(certificate, null, now, options);
    return prependCrlFailure(
      missing,
      "fetcher-missing",
      "CRL の取得関数が指定されていないため、失効状態は未確認です。",
    );
  }
  const certForRequest = certificateForRequest(certificate);
  let fetched: unknown;
  try {
    fetched = await fetcher({
      url: typeof url === "string" && url.length > 0 ? url : null,
      certificate: certForRequest,
    });
  } catch {
    const failed = verifyCrlRevocationValue(certificate, null, now, options);
    return prependCrlFailure(
      failed,
      "fetch-failed",
      "CRL の取得に失敗したため、失効状態は未確認です。",
    );
  }
  return verifyCrlRevocationValue(certificate, fetched, now, options);
}

async function fetchAndVerifyOcspValue(
  certificate: unknown,
  fetcher: unknown,
  url: unknown,
  now: unknown,
  options: unknown,
): Promise<OcspRevocationResult> {
  if (!isRevocationEvidenceFetcher(fetcher)) {
    const missing = verifyOcspRevocationValue(certificate, null, now, options);
    return prependOcspFailure(
      missing,
      "fetcher-missing",
      "OCSP の取得関数が指定されていないため、失効状態は未検証です。",
    );
  }
  const certForRequest = certificateForRequest(certificate);
  let fetched: unknown;
  try {
    fetched = await fetcher({
      url: typeof url === "string" && url.length > 0 ? url : null,
      certificate: certForRequest,
    });
  } catch {
    const failed = verifyOcspRevocationValue(certificate, null, now, options);
    return prependOcspFailure(
      failed,
      "fetch-failed",
      "OCSP の取得に失敗したため、失効状態は未検証です。",
    );
  }
  return verifyOcspRevocationValue(certificate, fetched, now, options);
}

/** 注入 fetcher で CRL 証跡を取得し、取得直後に検証する。失敗時は `unknown`。 */
export async function fetchAndVerifyCrlRevocation(
  input: FetchAndVerifyCrlInput,
): Promise<CrlRevocationResult> {
  const raw: unknown = input;
  const record = isRecord(raw) ? raw : {};
  return fetchAndVerifyCrlValue(
    record["certificate"] ?? null,
    record["fetchCrl"] ?? null,
    record["crlUrl"] ?? null,
    record["now"] ?? null,
    { maxAgeMs: record["maxAgeMs"] },
  );
}

/** 注入 fetcher で OCSP 証跡を取得し、取得直後に検証する。失敗時は `unverified`。 */
export async function fetchAndVerifyOcspRevocation(
  input: FetchAndVerifyOcspInput,
): Promise<OcspRevocationResult> {
  const raw: unknown = input;
  const record = isRecord(raw) ? raw : {};
  return fetchAndVerifyOcspValue(
    record["certificate"] ?? null,
    record["fetchOcsp"] ?? null,
    record["ocspUrl"] ?? null,
    record["now"] ?? null,
    { maxAgeMs: record["maxAgeMs"] },
  );
}

/**
 * CRL と OCSP の両方を注入 fetcher で取得して統合判定する。
 * 本モジュール自身はネットワーク送信を行わない。取得の失敗は該当側を
 * 未確認とし、他側の検証済み結果があればそちらで判定する（失効優先）。
 */
export async function fetchAndVerifyRevocation(
  input: FetchAndVerifyRevocationInput,
): Promise<CombinedRevocationResult> {
  const raw: unknown = input;
  const record = isRecord(raw) ? raw : {};
  const certificate: unknown = record["certificate"] ?? null;
  const now: unknown = record["now"] ?? null;
  const options: unknown = { maxAgeMs: record["maxAgeMs"] };
  const [crl, ocsp] = await Promise.all([
    fetchAndVerifyCrlValue(
      certificate,
      record["fetchCrl"] ?? null,
      record["crlUrl"] ?? null,
      now,
      options,
    ),
    fetchAndVerifyOcspValue(
      certificate,
      record["fetchOcsp"] ?? null,
      record["ocspUrl"] ?? null,
      now,
      options,
    ),
  ]);
  return combineRevocationResults(crl, ocsp);
}
