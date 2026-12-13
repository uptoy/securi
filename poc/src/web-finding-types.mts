// Goal3 共通所見形式のドラフト型（本家は親が web-types.mts へ統合する。ここでは分離したドラフトとして定義する）。
// 外部データ（ツール出力・API 応答）は unknown で受け取り、parseWebFinding の実行時検証で絞る。
// 既存の normalize/common.mjs の makeFinding 形式とは別物である。主な差異は最終回答に記す。

/**
 * 判定分類（8区分）。
 *
 * WebCheckStatus（web-types.mts: 'observed' | 'missing' | 'review' | 'unconfirmed' | 'not-applicable'）との対応（目安。
 * 分類は所見の性質で決め、status から自動変換しない）:
 *   observed       → 確認された脆弱性／設定不備／推奨設定確認（観測できただけでは脆弱性と断定しない）
 *   missing        → 設定不備（必須設定の欠如）／推奨設定確認（推奨設定の欠如）
 *   review         → 追加確認必要／脆弱性候補
 *   unconfirmed    → 未確認
 *   not-applicable → 対象外
 *   （対応する status なし）サポート終了。脆弱性候補は版照合による推定として observed 以外の経路でも生じうる。
 */
export const FINDING_CLASSIFICATIONS = [
  '確認された脆弱性',
  '脆弱性候補',
  '設定不備',
  'サポート終了',
  '追加確認必要',
  '推奨設定確認',
  '未確認',
  '対象外',
] as const;

export type FindingClassification = (typeof FINDING_CLASSIFICATIONS)[number];

/**
 * 深刻度（Critical / High / Medium / Low / Info）。
 *
 * 根拠必須: severityBasis に根拠を必ず書くこと。根拠が無い深刻度は確定しない。
 * ツールの既定値や深刻度名の転記だけでは根拠にならない（何を観測し、何と照合したかを示す）。
 * 既存 normalize/common.mjs は小文字表記＋別名寄せ＋未知値は info への寄せを行うが、このドラフトでは採用しない（不正値は拒否する）。
 */
export const WEB_FINDING_SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Info'] as const;

export type WebFindingSeverity = (typeof WEB_FINDING_SEVERITIES)[number];

/**
 * Securi 独自の改善優先度（P1 / P2 / P3）。
 *
 * 深刻度とは別軸である。深刻度から機械的に導出しない（web-score.mjs の priorityOf が
 * status と category から付ける改善優先度と同概念）。
 * 共通所見では任意項目とし、深刻度（severity）とは混同しないこと。
 */
export type ImprovementPriority = 'P1' | 'P2' | 'P3';

/** 証拠信頼度。既存 normalize/common.mjs の CONFIDENCE（日本語ラベル）に対応する英語キー。 */
export type EvidenceConfidence = 'confirmed' | 'estimated' | 'unverified';

/** Goal3 共通所見（1件分）。 */
export interface WebFinding {
  /** 診断項目ID（呼び出し側が付ける。例: 'header:hsts'）。既存形式の category / dedupe_key とは別物。 */
  readonly itemId: string;
  /** 対象URL（http / https の絶対URL）。 */
  readonly targetUrl: string;
  /** 検出ツール名。既存形式の tool に対応。 */
  readonly detectedBy: string;
  /** 脆弱性名称。既存形式の title に対応。 */
  readonly vulnerabilityName: string;
  /** CVE番号（例: 'CVE-2026-12345'）。無ければ null。既存形式は cve 配列だが、共通所見では単一の番号として持つ。 */
  readonly cveId: string | null;
  /** CWE番号（例: 'CWE-79'）。無ければ null。既存形式にこの欄はない（classifyFromCwe の入力としてのみ存在）。 */
  readonly cweId: string | null;
  /** CVSSスコア（0.0〜10.0）。未評価なら null。既存形式の cvss に対応。 */
  readonly cvssScore: number | null;
  /** 深刻度。根拠必須（severityBasis を参照）。 */
  readonly severity: WebFindingSeverity;
  /** 深刻度の根拠（必須・空欄不可）。何を観測し、何と照合したかを書く。 */
  readonly severityBasis: string;
  /** 検出根拠（観測した内容・応答・照合結果）。既存形式の evidence に対応。 */
  readonly evidence: string;
  /** 証拠信頼度。 */
  readonly evidenceConfidence: EvidenceConfidence;
  /** 影響条件（どの条件で影響が成立するか）。 */
  readonly impactConditions: string;
  /** 想定される事業上の影響。 */
  readonly businessImpact: string;
  /** 推奨対応。既存形式の remediation に対応。 */
  readonly recommendedAction: string;
  /** 修正済みバージョン。該当なし・不明なら null。 */
  readonly fixedVersion: string | null;
  /** 公式情報源URL（http / https）。無ければ null。 */
  readonly officialSource: string | null;
  /** 診断日時（ISO 8601 文字列。例: '2026-12-13T09:00:00+09:00'）。 */
  readonly diagnosedAt: string;
  /** 判定分類（8区分）。 */
  readonly classification: FindingClassification;
  /** Securi 独自の改善優先度。深刻度とは別軸。付けない場合は省略するか null。 */
  readonly improvementPriority?: ImprovementPriority | null;
}

const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/i;
const CWE_PATTERN = /^CWE-\d+$/i;
const ISO_DATETIME_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?([zZ]|[+-]\d{2}:?\d{2})?$/;

// 証拠信頼度は日本語ラベル（既存 CONFIDENCE の値）でも受け付け、英語キーへ正規化する。
const CONFIDENCE_ALIASES: Readonly<Record<string, EvidenceConfidence>> = Object.freeze({
  confirmed: 'confirmed',
  estimated: 'estimated',
  unverified: 'unverified',
  '確認済み': 'confirmed',
  '推定': 'estimated',
  '未確認': 'unverified',
});

const SEVERITY_BY_LOWER: Readonly<Record<string, WebFindingSeverity>> = Object.freeze({
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
});

function fail(field: string, detail: string): never {
  throw new TypeError(`WebFinding.${field}: ${detail}`);
}

function asRecord(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return fail('(root)', 'オブジェクトが必要です');
  }
  return value as Record<string, unknown>;
}

function requiredNonEmptyString(record: Record<string, unknown>, field: string): string {
  const value = record[field];
  if (typeof value !== 'string' || value.trim() === '') {
    return fail(field, '空でない文字列が必要です');
  }
  return value.trim();
}

function requiredString(record: Record<string, unknown>, field: string): string {
  const value = record[field];
  if (typeof value !== 'string') {
    return fail(field, '文字列が必要です');
  }
  return value;
}

function nullableString(record: Record<string, unknown>, field: string): string | null {
  const value = record[field];
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || value.trim() === '') {
    return fail(field, '文字列か null が必要です');
  }
  return value.trim();
}

function httpUrlString(value: string, field: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return fail(field, 'URLとして解釈できません');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return fail(field, 'http / https のURLが必要です');
  }
  return value;
}

/**
 * unknown 入力から共通所見へ変換する実行時検証（ガード）。
 * 不正入力は TypeError で拒否する。未知の深刻度を info へ寄せる等の暗黙のフォールバックはしない。
 * 生成物には既知の欄だけを含め、余分なキーは捨てる。結果は凍結する。
 */
export function parseWebFinding(input: unknown): WebFinding {
  const record = asRecord(input);

  const itemId = requiredNonEmptyString(record, 'itemId');
  const targetUrl = httpUrlString(requiredNonEmptyString(record, 'targetUrl'), 'targetUrl');
  const detectedBy = requiredNonEmptyString(record, 'detectedBy');
  const vulnerabilityName = requiredNonEmptyString(record, 'vulnerabilityName');

  const cveRaw = nullableString(record, 'cveId');
  if (cveRaw !== null && !CVE_PATTERN.test(cveRaw)) fail('cveId', 'CVE番号の形式（CVE-YYYY-NNNN以上）ではありません');
  const cveId = cveRaw === null ? null : cveRaw.toUpperCase();

  let cweId: string | null = null;
  const cweValue: unknown = record['cweId'];
  if (cweValue !== undefined && cweValue !== null) {
    if (typeof cweValue === 'number') {
      if (!Number.isInteger(cweValue) || cweValue < 1) fail('cweId', 'CWE番号は正の整数が必要です');
      cweId = `CWE-${cweValue}`;
    } else if (typeof cweValue === 'string' && CWE_PATTERN.test(cweValue.trim())) {
      cweId = cweValue.trim().toUpperCase();
    } else {
      fail('cweId', 'CWE番号の形式（CWE-NNN）か正の整数が必要です');
    }
  }

  let cvssScore: number | null = null;
  const cvssValue: unknown = record['cvssScore'];
  if (cvssValue !== undefined && cvssValue !== null) {
    if (typeof cvssValue !== 'number' || !Number.isFinite(cvssValue) || cvssValue < 0 || cvssValue > 10) {
      fail('cvssScore', '0.0〜10.0 の数値か null が必要です');
    }
    cvssScore = cvssValue;
  }

  const severityValue: unknown = record['severity'];
  const severity: WebFindingSeverity | undefined =
    typeof severityValue === 'string' ? SEVERITY_BY_LOWER[severityValue.trim().toLowerCase()] : undefined;
  if (severity === undefined) fail('severity', 'Critical / High / Medium / Low / Info のいずれかが必要です');

  const severityBasis = requiredNonEmptyString(record, 'severityBasis');
  const evidence = requiredString(record, 'evidence');

  const confidenceValue: unknown = record['evidenceConfidence'];
  const evidenceConfidence: EvidenceConfidence | undefined =
    typeof confidenceValue === 'string' ? CONFIDENCE_ALIASES[confidenceValue.trim()] : undefined;
  if (evidenceConfidence === undefined) fail('evidenceConfidence', 'confirmed / estimated / unverified のいずれかが必要です');

  const impactConditions = requiredString(record, 'impactConditions');
  const businessImpact = requiredString(record, 'businessImpact');
  const recommendedAction = requiredString(record, 'recommendedAction');
  const fixedVersion = nullableString(record, 'fixedVersion');

  const sourceRaw = nullableString(record, 'officialSource');
  const officialSource = sourceRaw === null ? null : httpUrlString(sourceRaw, 'officialSource');

  const diagnosedAt = requiredNonEmptyString(record, 'diagnosedAt');
  if (!ISO_DATETIME_PATTERN.test(diagnosedAt) || Number.isNaN(Date.parse(diagnosedAt))) {
    fail('diagnosedAt', 'ISO 8601 の日時文字列が必要です');
  }

  const classificationValue: unknown = record['classification'];
  if (typeof classificationValue !== 'string' || !(FINDING_CLASSIFICATIONS as readonly string[]).includes(classificationValue)) {
    fail('classification', `判定分類（${FINDING_CLASSIFICATIONS.join(' / ')}）のいずれかが必要です`);
  }

  let improvementPriority: ImprovementPriority | null | undefined;
  const priorityValue: unknown = record['improvementPriority'];
  if (priorityValue !== undefined) {
    if (priorityValue === null || priorityValue === 'P1' || priorityValue === 'P2' || priorityValue === 'P3') {
      improvementPriority = priorityValue;
    } else {
      fail('improvementPriority', 'P1 / P2 / P3 か null が必要です（深刻度とは別軸）');
    }
  }

  const base: WebFinding = {
    itemId,
    targetUrl,
    detectedBy,
    vulnerabilityName,
    cveId,
    cweId,
    cvssScore,
    severity,
    severityBasis,
    evidence,
    evidenceConfidence,
    impactConditions,
    businessImpact,
    recommendedAction,
    fixedVersion,
    officialSource,
    diagnosedAt,
    classification: classificationValue as FindingClassification,
  };
  return Object.freeze(improvementPriority === undefined ? base : { ...base, improvementPriority });
}
