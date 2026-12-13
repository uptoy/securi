// Securi共通の診断データ型。表示・判定モジュール間で共有し、重複定義しない。
// 外部データ（OSS出力・API応答）は unknown で受け取り、このモジュールの検証で絞る。

export type WebCheckStatus = 'observed' | 'missing' | 'review' | 'unconfirmed' | 'not-applicable';

export type AuditMode = 'simple' | 'detailed' | 'public' | 'public-simple' | 'public-detailed' | 'verified';

/** 診断エンジンが出す1項目分の検査結果。既知の必須項目以外は未知のまま保持する。 */
export interface WebCheck {
  id: string;
  category?: string;
  status?: WebCheckStatus | string;
  scoreable?: boolean;
  [key: string]: unknown;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * normalize/common.mts が作る指摘（Finding）の共通型。
 * web-finding-types.mts の WebFinding（Goal3共通所見・大文字表記の深刻度）とは別物であり、
 * web-finding-normalize.mts の LegacyFindingInput は下記の FindingInput を基礎に
 * 別名欄・生値欄を足した変換層向けの広い入力である。ここでは makeFinding が
 * 実際に読み書きする契約だけを置く。
 */

/** 深刻度（normalize/common.mts の SEVERITIES。小文字表記）。WebFindingSeverity（大文字表記）とは別物。 */
export type FindingSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

/** 確度（normalize/common.mts の CONFIDENCE のキー。英語）。 */
export type ConfidenceKey = 'confirmed' | 'estimated' | 'unverified';

/** 確度ラベル（Finding.confidence に入る日本語表記）。EvidenceConfidence（英語キー）とは別物。 */
export type Confidence = '確認済み' | '推定' | '未確認';

/**
 * makeFinding の入力。全欄任意で、欠落は実行時に既定値へ寄せる（common.mts 参照）。
 * LegacyFindingInput との差異（意図的）:
 * - cve は配列だけ。文字列や単一IDは変換層（LegacyFindingInput 側）が吸収する。
 * - cvss は数値だけ。文字列・オブジェクト形の生値は変換層が吸収する。
 * - confidence は検証されずそのまま保存されるため文字列で受ける（LegacyFindingInput と同幅）。
 *   ラベルは CONFIDENCE.* で渡す契約とし、出力（Finding.confidence）はラベル値域で表す。
 * - component は依存関係の統合鍵用（LegacyFindingInput には無い欄）。
 * - id / sources / kev は入力として読まない（出力で作られる）ため置かない。
 */
export interface FindingInput {
  readonly tool?: string;
  readonly source?: string;
  readonly mode?: string;
  readonly category?: string;
  readonly title?: string;
  /** 深刻度表記。別名（moderate / important など）と大小文字の揺れは normalizeSeverity が吸収し、未知値は info になる。数値も受け付けるが別名表に無いため info になる。 */
  readonly severity?: string | number;
  readonly target?: string;
  readonly evidence?: string;
  /** 確度。実行時は検証せずそのまま保存する。省略時は CONFIDENCE.estimated（推定）。 */
  readonly confidence?: string;
  /** CVE番号の一覧。重複除去とソートは実行時に行う。 */
  readonly cve?: readonly string[];
  /** CVSSスコア。未評価なら省略するか null。 */
  readonly cvss?: number | null;
  readonly remediation?: string;
  /** 重複排除キー。省略時は分類と材料から実行時に組み立てる。 */
  readonly dedupe_key?: string;
  /** 依存関係の部品名（統合鍵用）。省略時はタイトルの先頭の語から決める。 */
  readonly component?: string;
}

/** makeFinding の出力（凍結オブジェクト）。 */
export interface Finding {
  readonly id: string;
  readonly tool: string;
  readonly source: string;
  readonly mode: string;
  readonly category: string;
  readonly title: string;
  readonly severity: FindingSeverity;
  readonly target: string;
  readonly evidence: string;
  readonly confidence: Confidence;
  /** CVE番号の一覧。配列自体は凍結されない（sources は凍結される）。 */
  readonly cve: string[];
  readonly cvss: number | null;
  readonly kev: boolean;
  readonly remediation: string;
  readonly dedupe_key: string;
  readonly sources: readonly string[];
}

/** summarize の戻り値。bySeverity は全深刻度を初期化済み。byConfidence は CONFIDENCE の定義順で初期化され、未知の確度ラベルを持つ指摘が混じればその鍵が足される（実行時動作）。 */
export interface FindingSummary {
  readonly total: number;
  readonly bySeverity: Record<FindingSeverity, number>;
  readonly byConfidence: Record<Confidence, number>;
}

/* ------------------------------------------------------------------ */
/* 診断スキーマ P0（18-TYPESCRIPT-SCHEMA.md。追加のみで既存型は不変）    */
/* ------------------------------------------------------------------ */

/** 診断スキーマ版。交換形式を変えるときに上げる（現行: 初版）。 */
export const DIAGNOSTIC_SCHEMA_VERSION = 1 as const;

/** 診断対象アセット。origin は対象オリジン文字列、observedAt は ISO 8601 文字列。 */
export interface Asset {
  readonly id: string;
  readonly scopeId: string;
  readonly origin: string;
  readonly observedAt: string;
}

/** アセット上で観測した部品。版が不明なら version は null。 */
export interface Component {
  readonly assetId: string;
  readonly product: string;
  readonly version: string | null;
  readonly evidenceIds: readonly string[];
}

/**
 * スコープ内のホスト範囲1件。web-consent.mts の HostScopeEntry と構造互換であり、
 * 両者は相互に代入可能（重複定義ではなく同一形状への寄せ。相互変換は不要）。
 */
export interface ScopeHostEntry {
  readonly host: string;
  readonly includeSubdomains: boolean;
}

/** 診断スコープ。mode は既存 AuditMode を再利用する。 */
export interface Scope {
  readonly id: string;
  readonly allowedHosts: readonly ScopeHostEntry[];
  readonly allowedOrigins: readonly string[];
  readonly mode: AuditMode;
}

/** 証拠1件。digest は内容のハッシュ文字列、redactedSummary は秘匿処理済み要約（空文字可）。 */
export interface Evidence {
  readonly id: string;
  readonly source: string;
  readonly toolVersion: string;
  readonly observedAt: string;
  readonly digest: string;
  readonly redactedSummary: string;
}

/**
 * 診断所見（スキーマ版の形）。既存 Finding（makeFinding の出力）とは別物とし、置換しない。
 * classification は文字列で受ける（値域は web-finding-types.mts の FindingClassification を参照）。
 * confidence は既存 ConfidenceKey を再利用する（日本語ラベルは検証時にキーへ寄せる）。
 */
export interface DiagnosticFinding {
  readonly id: string;
  readonly assetId: string;
  readonly classification: string;
  readonly confidence: ConfidenceKey;
  readonly evidenceIds: readonly string[];
  readonly references: readonly string[];
  readonly remediation: string;
}

/** カバレッジ集計。各件数は非負の整数。reasons は内訳・除外理由の列挙。 */
export interface Coverage {
  readonly eligible: number;
  readonly attempted: number;
  readonly evaluated: number;
  readonly unknown: number;
  readonly excluded: number;
  readonly reasons: readonly string[];
}

/** ScanJob の状態一覧。 */
export const SCAN_JOB_STATES = [
  'queued',
  'running',
  'completed',
  'partial',
  'failed',
  'cancelled',
] as const;
export type ScanJobState = (typeof SCAN_JOB_STATES)[number];

interface ScanJobBase {
  readonly id: string;
  readonly scopeId: string;
}

/** 未開始。startedAt / endedAt / errorCode はすべて null。 */
export interface QueuedScanJob extends ScanJobBase {
  readonly state: 'queued';
  readonly startedAt: null;
  readonly endedAt: null;
  readonly errorCode: null;
}

/** 実行中。endedAt / errorCode は null。 */
export interface RunningScanJob extends ScanJobBase {
  readonly state: 'running';
  readonly startedAt: string;
  readonly endedAt: null;
  readonly errorCode: null;
}

/** 正常終了。errorCode は null。 */
export interface CompletedScanJob extends ScanJobBase {
  readonly state: 'completed';
  readonly startedAt: string;
  readonly endedAt: string;
  readonly errorCode: null;
}

/** 一部だけ終わった終了。errorCode は理由コードを入れるか null。 */
export interface PartialScanJob extends ScanJobBase {
  readonly state: 'partial';
  readonly startedAt: string;
  readonly endedAt: string;
  readonly errorCode: string | null;
}

/** 失敗終了。errorCode は必須。開始前の失敗がありうるため時刻は null 可。 */
export interface FailedScanJob extends ScanJobBase {
  readonly state: 'failed';
  readonly startedAt: string | null;
  readonly endedAt: string | null;
  readonly errorCode: string;
}

/** 取消終了。errorCode は null。 */
export interface CancelledScanJob extends ScanJobBase {
  readonly state: 'cancelled';
  readonly startedAt: string | null;
  readonly endedAt: string | null;
  readonly errorCode: null;
}

/** 診断ジョブ。state で判別する共用体。 */
export type ScanJob =
  | QueuedScanJob
  | RunningScanJob
  | CompletedScanJob
  | PartialScanJob
  | FailedScanJob
  | CancelledScanJob;

/* ------------------------------------------------------------------ */
/* 実行時検証（unknown → 型 | null）                                    */
/*                                                                    */
/* 不正な入力は例外を投げず null を返す。生成物は既知の欄だけを含む    */
/* 新しい凍結オブジェクトとし、余分なキーは捨てる。文字列の必須欄は    */
/* 空白を除いた空欄でないことを要求し、両端の空白は取り除く。         */
/* ------------------------------------------------------------------ */

/** 空欄でない文字列なら両端を除いて返し、それ以外は null。 */
function nonEmptyString(value: unknown): string | null {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : null;
}

/** 文字列そのまま（空文字可）。それ以外は null。自由文欄用。 */
function plainString(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

/**
 * null 可文字列欄の検証。欠落 / null は null（値なしとして有効）、
 * 空欄でない文字列は値を返す。不正な型・空欄は undefined で表す（＝検証失敗）。
 */
function nullableStringField(value: unknown): string | null | undefined {
  if (value === undefined || value === null) return null;
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : undefined;
}

/** null 必須欄の検証。欠落 / null のときだけ有効（true）。 */
function isNullField(value: unknown): boolean {
  return value === undefined || value === null;
}

/** 空欄でない文字列の配列を複製して凍結する。不正要素があれば null。 */
function stringArray(value: unknown): readonly string[] | null {
  if (!Array.isArray(value)) return null;
  const out: string[] = [];
  for (const item of value) {
    const text = nonEmptyString(item);
    if (text === null) return null;
    out.push(text);
  }
  return Object.freeze(out);
}

/** 非負の整数だけを受け付ける。 */
function countField(value: unknown): number | null {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : null;
}

const AUDIT_MODE_VALUES: readonly AuditMode[] = [
  'simple',
  'detailed',
  'public',
  'public-simple',
  'public-detailed',
  'verified',
];

function isAuditMode(value: unknown): value is AuditMode {
  return typeof value === 'string' && (AUDIT_MODE_VALUES as readonly string[]).includes(value);
}

function isScanJobState(value: unknown): value is ScanJobState {
  return typeof value === 'string' && (SCAN_JOB_STATES as readonly string[]).includes(value);
}

/** Asset の実行時検証。不正な入力は null。 */
export function parseAsset(value: unknown): Asset | null {
  if (!isRecord(value)) return null;
  const id = nonEmptyString(value['id']);
  const scopeId = nonEmptyString(value['scopeId']);
  const origin = nonEmptyString(value['origin']);
  const observedAt = nonEmptyString(value['observedAt']);
  if (id === null || scopeId === null || origin === null || observedAt === null) return null;
  return Object.freeze({ id, scopeId, origin, observedAt });
}

/** Component の実行時検証。version の欠落は null として扱う。不正な入力は null。 */
export function parseComponent(value: unknown): Component | null {
  if (!isRecord(value)) return null;
  const assetId = nonEmptyString(value['assetId']);
  const product = nonEmptyString(value['product']);
  const version = nullableStringField(value['version']);
  const evidenceIds = stringArray(value['evidenceIds']);
  if (assetId === null || product === null || version === undefined || evidenceIds === null) {
    return null;
  }
  return Object.freeze({ assetId, product, version, evidenceIds });
}

/** Scope の実行時検証。不正な入力は null。 */
export function parseScope(value: unknown): Scope | null {
  if (!isRecord(value)) return null;
  const id = nonEmptyString(value['id']);
  const allowedOrigins = stringArray(value['allowedOrigins']);
  const modeValue: unknown = value['mode'];
  const hostsValue: unknown = value['allowedHosts'];
  if (id === null || allowedOrigins === null || !isAuditMode(modeValue)) return null;
  if (!Array.isArray(hostsValue)) return null;
  const allowedHosts: ScopeHostEntry[] = [];
  for (const entry of hostsValue) {
    if (!isRecord(entry)) return null;
    const host = nonEmptyString(entry['host']);
    const includeSubdomains: unknown = entry['includeSubdomains'];
    if (host === null || typeof includeSubdomains !== 'boolean') return null;
    allowedHosts.push(Object.freeze({ host, includeSubdomains }));
  }
  return Object.freeze({
    id,
    allowedHosts: Object.freeze(allowedHosts),
    allowedOrigins,
    mode: modeValue,
  });
}

/** Evidence の実行時検証。不正な入力は null。 */
export function parseEvidence(value: unknown): Evidence | null {
  if (!isRecord(value)) return null;
  const id = nonEmptyString(value['id']);
  const source = nonEmptyString(value['source']);
  const toolVersion = nonEmptyString(value['toolVersion']);
  const observedAt = nonEmptyString(value['observedAt']);
  const digest = nonEmptyString(value['digest']);
  const redactedSummary = plainString(value['redactedSummary']);
  if (
    id === null ||
    source === null ||
    toolVersion === null ||
    observedAt === null ||
    digest === null ||
    redactedSummary === null
  ) {
    return null;
  }
  return Object.freeze({ id, source, toolVersion, observedAt, digest, redactedSummary });
}

const CONFIDENCE_KEY_BY_LABEL: Readonly<Record<string, ConfidenceKey>> = Object.freeze({
  confirmed: 'confirmed',
  estimated: 'estimated',
  unverified: 'unverified',
  '確認済み': 'confirmed',
  '推定': 'estimated',
  '未確認': 'unverified',
});

/** DiagnosticFinding の実行時検証。不正な入力は null。 */
export function parseDiagnosticFinding(value: unknown): DiagnosticFinding | null {
  if (!isRecord(value)) return null;
  const id = nonEmptyString(value['id']);
  const assetId = nonEmptyString(value['assetId']);
  const classification = nonEmptyString(value['classification']);
  const confidenceRaw: unknown = value['confidence'];
  const confidenceTrimmed = typeof confidenceRaw === 'string' ? confidenceRaw.trim() : null;
  const confidence: ConfidenceKey | undefined =
    confidenceTrimmed !== null && Object.hasOwn(CONFIDENCE_KEY_BY_LABEL, confidenceTrimmed)
      ? CONFIDENCE_KEY_BY_LABEL[confidenceTrimmed]
      : undefined;
  const evidenceIds = stringArray(value['evidenceIds']);
  const references = stringArray(value['references']);
  const remediation = plainString(value['remediation']);
  if (
    id === null ||
    assetId === null ||
    classification === null ||
    confidence === undefined ||
    evidenceIds === null ||
    references === null ||
    remediation === null
  ) {
    return null;
  }
  return Object.freeze({
    id,
    assetId,
    classification,
    confidence,
    evidenceIds,
    references,
    remediation,
  });
}

/** Coverage の実行時検証。不正な入力は null。 */
export function parseCoverage(value: unknown): Coverage | null {
  if (!isRecord(value)) return null;
  const eligible = countField(value['eligible']);
  const attempted = countField(value['attempted']);
  const evaluated = countField(value['evaluated']);
  const unknownCount = countField(value['unknown']);
  const excluded = countField(value['excluded']);
  const reasons = stringArray(value['reasons']);
  if (
    eligible === null ||
    attempted === null ||
    evaluated === null ||
    unknownCount === null ||
    excluded === null ||
    reasons === null
  ) {
    return null;
  }
  return Object.freeze({
    eligible,
    attempted,
    evaluated,
    unknown: unknownCount,
    excluded,
    reasons,
  });
}

/**
 * ScanJob の実行時検証。不正な入力は null。
 * 状態ごとに必須 / null 必須の欄が決まる（Queued は時刻なし、Failed は errorCode 必須など）。
 * null 必須欄の欠落は null として扱う。
 */
export function parseScanJob(value: unknown): ScanJob | null {
  if (!isRecord(value)) return null;
  const id = nonEmptyString(value['id']);
  const scopeId = nonEmptyString(value['scopeId']);
  const stateValue: unknown = value['state'];
  if (id === null || scopeId === null || !isScanJobState(stateValue)) return null;
  const startedAtValue: unknown = value['startedAt'];
  const endedAtValue: unknown = value['endedAt'];
  const errorCodeValue: unknown = value['errorCode'];
  switch (stateValue) {
    case 'queued': {
      if (!isNullField(startedAtValue) || !isNullField(endedAtValue) || !isNullField(errorCodeValue)) {
        return null;
      }
      return Object.freeze({ id, scopeId, state: 'queued' as const, startedAt: null, endedAt: null, errorCode: null });
    }
    case 'running': {
      const startedAt = nonEmptyString(startedAtValue);
      if (startedAt === null || !isNullField(endedAtValue) || !isNullField(errorCodeValue)) return null;
      return Object.freeze({ id, scopeId, state: 'running' as const, startedAt, endedAt: null, errorCode: null });
    }
    case 'completed': {
      const startedAt = nonEmptyString(startedAtValue);
      const endedAt = nonEmptyString(endedAtValue);
      if (startedAt === null || endedAt === null || !isNullField(errorCodeValue)) return null;
      return Object.freeze({ id, scopeId, state: 'completed' as const, startedAt, endedAt, errorCode: null });
    }
    case 'partial': {
      const startedAt = nonEmptyString(startedAtValue);
      const endedAt = nonEmptyString(endedAtValue);
      const errorCode = nullableStringField(errorCodeValue);
      if (startedAt === null || endedAt === null || errorCode === undefined) return null;
      return Object.freeze({ id, scopeId, state: 'partial' as const, startedAt, endedAt, errorCode });
    }
    case 'failed': {
      const startedAt = nullableStringField(startedAtValue);
      const endedAt = nullableStringField(endedAtValue);
      const errorCode = nonEmptyString(errorCodeValue);
      if (startedAt === undefined || endedAt === undefined || errorCode === null) return null;
      return Object.freeze({ id, scopeId, state: 'failed' as const, startedAt, endedAt, errorCode });
    }
    case 'cancelled': {
      const startedAt = nullableStringField(startedAtValue);
      const endedAt = nullableStringField(endedAtValue);
      if (startedAt === undefined || endedAt === undefined || !isNullField(errorCodeValue)) return null;
      return Object.freeze({ id, scopeId, state: 'cancelled' as const, startedAt, endedAt, errorCode: null });
    }
    default:
      return null;
  }
}

/** Asset かどうかの型ガード（検証に通れば true）。 */
export function isAsset(value: unknown): value is Asset {
  return parseAsset(value) !== null;
}

/** Component かどうかの型ガード（検証に通れば true）。 */
export function isComponent(value: unknown): value is Component {
  return parseComponent(value) !== null;
}

/** Scope かどうかの型ガード（検証に通れば true）。 */
export function isScope(value: unknown): value is Scope {
  return parseScope(value) !== null;
}

/** Evidence かどうかの型ガード（検証に通れば true）。 */
export function isEvidence(value: unknown): value is Evidence {
  return parseEvidence(value) !== null;
}

/** DiagnosticFinding かどうかの型ガード（検証に通れば true）。 */
export function isDiagnosticFinding(value: unknown): value is DiagnosticFinding {
  return parseDiagnosticFinding(value) !== null;
}

/** Coverage かどうかの型ガード（検証に通れば true）。 */
export function isCoverage(value: unknown): value is Coverage {
  return parseCoverage(value) !== null;
}

/** ScanJob かどうかの型ガード（検証に通れば true）。 */
export function isScanJob(value: unknown): value is ScanJob {
  return parseScanJob(value) !== null;
}
