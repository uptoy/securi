// 既存の正規化層（normalize/common.mjs の makeFinding 形）を入力として、
// Goal3 共通所見形式へ変換する純粋関数モジュール。
//
// 入力形の出典: このワークツリーには poc/src/normalize/common.mjs が無いため、
// 親ワークスペースの securi/poc/src/normalize/common.mjs（makeFinding の出力形）と
// securi/poc/out/phase2/a3-normalize-gap-audit.md の記述に倣った。その旨をここに明記する。
// makeFinding の出力形は id / tool / source / mode / category / title / severity / target /
// evidence / confidence / cve / cvss / kev / remediation / dedupe_key / sources。
// CWE・参照URL・修正済み版・診断日時など makeFinding が持たない材料は、入力に
// 同名ないし別名の欄が存在する場合に写す（下記 LegacyFindingInput の任意欄）。
//
// 変換規則（要点）:
// - 材料を捨てない。入力に存在する CWE 番号・参照URL・CVSS 生値・非URL の対象などは
//   対応欄ないし保持欄（rawTarget / severityRaw / cvssRaw / unparsedIdentifiers /
//   referenceNotes）へ写す。欠落は推測で埋めず null / 空文字とし、pendingReasons に
//   「未確認」として明示する。
// - 深刻度は根拠（severityBasis）なしに確定させない。根拠は入力の severityBasis を
//   最優先し、無ければ「ツール表記と観測根拠（evidence）」から決定的に組み立てる。
//   evidence も空なら深刻度は確定せず null（保留）にする。
// - 深刻度の表記ゆれは下記 SEVERITY_ALIASES で正規化する（common.mjs の別名表を基礎に
//   crit / severe を追加）。数値 0〜10 は CVSS 帯域で切り替える。不明な表記は info へ
//   寄せず保留（severity: null）とし、元の表記を severityRaw に残す。
// - 入力が makeFinding 形で severityRaw を持つ場合はそちらを最優先する。severity が
//   info へ潰れていても原文が未知・欠落・矛盾なら保留にし、確度も未確認へ寄せる。
// - 出力は決定的。配列は入力順に依らずコードユニット順でソートし、結果は凍結する。
//
// 出力形 CommonFinding は web-types.mts の WebFinding と同じ欄名・同じ値域を
// 持つが、保留を表すために severity / severityBasis / targetUrl / diagnosedAt の
// null を許す。保留を含む所見は parseWebFinding へ通さず、判断保留として扱うこと。

import {
  FINDING_CLASSIFICATIONS,
  WEB_FINDING_CVE_PATTERN,
  WEB_FINDING_ISO_DATETIME_PATTERN,
  WEB_FINDING_SEVERITIES,
  severityRank,
} from './web-types.mjs';
import type { EvidenceConfidence, FindingClassification, WebFindingSeverity } from './web-types.mts';

export { FINDING_CLASSIFICATIONS, WEB_FINDING_SEVERITIES };
export type { EvidenceConfidence, FindingClassification, WebFindingSeverity };

/** CVSS の生値として受け付けるオブジェクト形（出典・ベクトル・版を含む場合がある）。 */
export interface CvssRawObject {
  readonly score?: number | string;
  readonly baseScore?: number | string;
  readonly value?: number | string;
  readonly vector?: string;
  readonly version?: string;
  readonly source?: string;
}

/**
 * 変換入力。makeFinding の出力形を基礎とし、makeFinding が捨ててきた材料
 * （CWE・参照URL・修正済み版・診断日時・CVSS 生値など）を任意欄で受け付ける。
 * 任意欄の別名は、ツール側の実出力名（zap の cweid、retire の info / below、
 * trivy の PrimaryURL / FixedVersion 相当など）に寄せた。
 */
export interface LegacyFindingInput {
  /** makeFinding の id（12桁ハッシュ）。保持欄 legacyId へ写す。 */
  readonly id?: string;
  /** 検出ツール名。 */
  readonly tool?: string;
  /** ツール版付き出典（例: 'zap 2.14.0'）。 */
  readonly source?: string;
  /** 診断モード。 */
  readonly mode?: string;
  /** 内部カテゴリ（例: 'header:hsts'）。診断項目IDの代用として itemId 候補に使う。 */
  readonly category?: string;
  /** 診断項目ID（入力に直接ある場合の最優先候補）。 */
  readonly itemId?: string;
  /** 診断項目IDの別名。 */
  readonly diagnosisItemId?: string;
  /** 診断項目IDの別名。 */
  readonly checkId?: string;
  /** 脆弱性名称。 */
  readonly title?: string;
  /** 深刻度表記（揺れる。'moderate' / 'WARN' / 数値なども来うる）。 */
  readonly severity?: string | number;
  /** 深刻度の根拠（入力に直接ある場合。最優先で採用する）。 */
  readonly severityBasis?: string;
  /**
   * makeFinding が保持した深刻度原文。あれば severity より優先する
   * （severity が info へ潰れていても、原文が未知なら保留にする）。空文字は欠落の保持。
   */
  readonly severityRaw?: string;
  /** 深刻度原文の別名（web-active-findings の rawSeverity）。severityRaw が無いときに読む。 */
  readonly rawSeverity?: string;
  /** 対象（URL でない値が入ることがある。例: ファイル名、ロックファイル名）。 */
  readonly target?: string;
  /** 対象URLの別名。 */
  readonly targetUrl?: string;
  /** 対象URLの別名。 */
  readonly url?: string;
  /** 検出根拠。 */
  readonly evidence?: string;
  /** 信頼度（日本語ラベル confirmed / estimated / unverified のいずれかでも可）。 */
  readonly confidence?: string;
  /** CVE 番号の一覧（単一文字列も受け付ける）。 */
  readonly cve?: string | readonly string[];
  /** CVE 番号の別名（単一）。 */
  readonly cveId?: string;
  /** CWE 番号（数値・'CWE-79'・'79'・配列・カンマ区切りも可）。 */
  readonly cwe?: string | number | readonly (string | number)[];
  /** CWE 番号の別名（単一）。 */
  readonly cweId?: string | number;
  /** CWE 番号の別名（ZAP の cweid）。 */
  readonly cweid?: string | number;
  /** CVSS 生値（数値・数値文字列・ベクトル文字列・上記オブジェクト形）。 */
  readonly cvss?: number | string | CvssRawObject | null;
  /** CVSS ベクトルの別欄。 */
  readonly cvssVector?: string;
  /** CVSS 版の別欄。 */
  readonly cvssVersion?: string;
  /** CVSS 出典の別欄。 */
  readonly cvssSource?: string;
  /** CISA KEV 該当フラグ。 */
  readonly kev?: boolean;
  /** 推奨対応。 */
  readonly remediation?: string;
  /** 重複排除キー。 */
  readonly dedupe_key?: string;
  /** 統合後の出典一覧。 */
  readonly sources?: readonly string[];
  /** 参照URLの一覧。 */
  readonly references?: readonly string[];
  /** 参照URLの別名（複数形）。 */
  readonly referenceUrls?: readonly string[];
  /** 参照URLの別名（単一）。 */
  readonly referenceUrl?: string;
  /** 公式情報源の別名（単一）。 */
  readonly officialSource?: string;
  /** 公式情報源の別名（Trivy の PrimaryURL 相当）。 */
  readonly primaryUrl?: string;
  /** 参照情報の別名（Retire.js の info URL 配列相当）。 */
  readonly info?: readonly string[];
  /** 修正済みバージョン（単一） */
  readonly fixedVersion?: string;
  /** 修正済みバージョン（複数） */
  readonly fixedVersions?: readonly string[];
  /**
   * 修正済みバージョンの別名（Retire.js の below）。
   * below は「その版未満が対象」という閾値であり、必ずしも安全な最小版ではない。
   * ここでは値だけを保持し、解釈は呼び出し側に委ねる。
   */
  readonly below?: string;
  /** 診断日時（ISO 8601 文字列）。 */
  readonly diagnosedAt?: string;
  /** 診断日時の別名（スキャン実施時刻）。 */
  readonly scannedAt?: string;
  /** 影響条件（入力に直接ある場合だけ写す。生成はしない）。 */
  readonly impactConditions?: string;
  /** 想定される事業上の影響（入力に直接ある場合だけ写す。生成はしない）。 */
  readonly businessImpact?: string;
  /** 判定分類（8区分のいずれか。違えば未確認として扱う）。 */
  readonly classification?: string;
}

/**
 * 変換出力（1件分）。欄名と値域は web-types.mts の WebFinding に合わせるが、
 * 判定保留を表すために severity / severityBasis / targetUrl / diagnosedAt の null を許す。
 * null は「未確認」を意味し、推測で埋めた値ではない。理由は pendingReasons に残る。
 */
export interface CommonFinding {
  /** 診断項目ID（itemId / diagnosisItemId / checkId / category の順で決める。無ければ空文字）。 */
  readonly itemId: string;
  /** 対象URL（http / https の絶対URLだけを入れる。該当なしは null）。 */
  readonly targetUrl: string | null;
  /** 入力の対象を原文どおり保持する欄（URL でない値もここに残る）。 */
  readonly rawTarget: string;
  /** 検出ツール名（入力の tool。無ければ空文字）。 */
  readonly detectedBy: string;
  /** 脆弱性名称（入力の title。無ければ空文字）。 */
  readonly vulnerabilityName: string;
  /** 代表の CVE 番号（ソート済み cveIds の先頭。無ければ null）。 */
  readonly cveId: string | null;
  /** 形式の正しい CVE 番号（大文字化・重複除去・ソート済み）。 */
  readonly cveIds: string[];
  /** 代表の CWE 番号（数値順ソート済み cweIds の先頭。無ければ null）。 */
  readonly cweId: string | null;
  /** 解析できた CWE 番号（'CWE-NNN' 形・数値順ソート済み）。 */
  readonly cweIds: string[];
  /** CVSS スコア（0.0〜10.0 の数値だけ入れる。読めなければ null）。 */
  readonly cvssScore: number | null;
  /** CVSS 生値の文字列表現（ベクトル・版・出典など原文を捨てないための保持欄）。 */
  readonly cvssRaw: string | null;
  /** CVSS ベクトル（入力にあれば保持。無ければ null）。 */
  readonly cvssVector: string | null;
  /** CVSS 版（入力にあれば保持。無ければ null）。 */
  readonly cvssVersion: string | null;
  /** CVSS 出典（入力にあれば保持。無ければ null）。 */
  readonly cvssSource: string | null;
  /** 深刻度。根拠が無い場合と表記不明の場合は null（保留）。info へは寄せない。 */
  readonly severity: WebFindingSeverity | null;
  /** 入力の深刻度表記を原文どおり保持する欄。 */
  readonly severityRaw: string | null;
  /** 深刻度の根拠。確定できない場合は null（保留）。 */
  readonly severityBasis: string | null;
  /** 検出根拠（入力の evidence）。 */
  readonly evidence: string;
  /** 証拠信頼度。不明な表記は unverified とし、pendingReasons に残す。 */
  readonly evidenceConfidence: EvidenceConfidence;
  /** 影響条件（入力に直接ある場合だけ写す。無ければ空文字で未確認と明示する）。 */
  readonly impactConditions: string;
  /** 想定される事業上の影響（同上）。 */
  readonly businessImpact: string;
  /** 推奨対応（入力の remediation）。 */
  readonly recommendedAction: string;
  /** 修正済みバージョン。無ければ null。 */
  readonly fixedVersion: string | null;
  /** 公式情報源URL（http / https の参照URLのうちソート順の先頭。無ければ null）。 */
  readonly officialSource: string | null;
  /** 参照URLの一覧（http / https だけ。重複除去・ソート済み）。 */
  readonly references: string[];
  /** URL でなかった参照情報（原文を捨てずに残す欄）。 */
  readonly referenceNotes: string[];
  /** 診断日時（ISO 8601 文字列だけ入れる。読めなければ null）。 */
  readonly diagnosedAt: string | null;
  /** 入力の診断日時を原文どおり保持する欄（読めなかった場合に残る）。 */
  readonly diagnosedAtRaw: string | null;
  /** 判定分類。入力に正しい区分がある場合だけ写し、無ければ『未確認』とする。 */
  readonly classification: FindingClassification;
  /** CVE / CWE として解析できなかった識別子（原文を捨てないための保持欄）。 */
  readonly unparsedIdentifiers: string[];
  /** 判断保留の理由（『未確認』を含む文字列の一覧。ソート済み。空なら保留なし）。 */
  readonly pendingReasons: string[];
  /** 保留があるかどうか（pendingReasons が空でなければ true）。 */
  readonly pending: boolean;
  /** makeFinding の id（あれば保持。無ければ null）。 */
  readonly legacyId: string | null;
  /** makeFinding の内部カテゴリ（原文どおり保持）。 */
  readonly category: string;
  /** makeFinding の dedupe_key（あれば保持。無ければ null）。 */
  readonly dedupeKey: string | null;
  /** makeFinding の kev フラグ。 */
  readonly kev: boolean;
  /** makeFinding の mode。 */
  readonly mode: string;
  /** makeFinding の source（ツール版付き出典）。 */
  readonly source: string;
  /** makeFinding の sources（統合後の出典一覧。ソート済み）。 */
  readonly sources: string[];
}

/**
 * 深刻度の表記ゆれへの正規化規則（小文字化して引く）。
 * 基礎は common.mjs の SEVERITY_ALIASES（informational / information → Info、
 * moderate → Medium、important → High）。crit / severe は dedup 側で使われる別名として追加した。
 * ここに無い表記（例: WARN、UNKNOWN、空文字）は不明として扱い、info へ寄せない。
 */
const SEVERITY_BY_TOKEN: Readonly<Record<string, WebFindingSeverity>> = Object.freeze({
  critical: 'Critical',
  crit: 'Critical',
  severe: 'Critical',
  high: 'High',
  important: 'High',
  medium: 'Medium',
  moderate: 'Medium',
  low: 'Low',
  info: 'Info',
  informational: 'Info',
  information: 'Info',
});

/** common.mjs の CONFIDENCE（日本語ラベル）と英語キーの対応。 */
const CONFIDENCE_BY_TOKEN: Readonly<Record<string, EvidenceConfidence>> = Object.freeze({
  confirmed: 'confirmed',
  estimated: 'estimated',
  unverified: 'unverified',
  '確認済み': 'confirmed',
  '推定': 'estimated',
  '未確認': 'unverified',
});

/** コードユニット順の比較（localeCompare は使わず、実行環境に依らない決定的な順序にする）。 */
function compareString(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sortedUnique(values: readonly string[]): string[] {
  return [...new Set(values)].sort(compareString);
}

function nonEmptyString(value: string | undefined): string {
  return value === undefined ? '' : value.trim();
}

function nullableNonEmpty(value: string | undefined): string | null {
  const trimmed = nonEmptyString(value);
  return trimmed === '' ? null : trimmed;
}

/** Array.isArray の any[] への狭めを避け、要素型を保ったまま配列判定する。 */
function isStringOrNumberArray(value: unknown): value is readonly (string | number)[] {
  return Array.isArray(value);
}

/** 文字列が FindingClassification の値域に含まれるかを、型アサーションなしで判定する。 */
function isFindingClassification(value: string): value is FindingClassification {
  return FINDING_CLASSIFICATIONS.some((candidate) => candidate === value);
}

/** http / https の絶対URLとして読めたときだけ href を返し、読めなければ null。 */
function httpUrlOrNull(value: string): string | null {
  if (value.trim() === '') return null;
  try {
    const url = new URL(value);
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.href : null;
  } catch {
    return null;
  }
}

/** 数値の深刻度（CVSS 帯域 0〜10）を深刻度名へ切り替える。範囲外は null（不明として保留）。 */
function severityFromNumber(value: number): WebFindingSeverity | null {
  if (!Number.isFinite(value) || value < 0 || value > 10) return null;
  if (value >= 9) return 'Critical';
  if (value >= 7) return 'High';
  if (value >= 4) return 'Medium';
  if (value > 0) return 'Low';
  return 'Info';
}

interface SeverityOutcome {
  readonly severity: WebFindingSeverity | null;
  readonly severityRaw: string | null;
  /** 深刻度を保留にした理由。確定できたら null。 */
  readonly holdReason: string | null;
  /** 未知・欠落・矛盾で保留した場合は確度も未確認へ寄せる（根拠未確認での保留は対象外）。 */
  readonly forcesUnverified: boolean;
}

/** 数値文字列（'9.8' など）を CVSS 帯域で読む。makeFinding が原文として保持した数値の回復用。 */
function severityFromNumericText(value: string): WebFindingSeverity | null {
  if (!/^\d+(?:\.\d+)?$/.test(value)) return null;
  return severityFromNumber(Number(value));
}

/**
 * 深刻度を正規化する。確定には根拠（severityBasis）が必須。根拠の優先順:
 * 1) 入力の severityBasis（そのまま採用する）
 * 2) evidence がある場合は「ツール表記と観測根拠」から決定的に組み立てる
 * 3) どちらも無い場合は保留（severity: null）にする
 * 表記が不明な場合も、根拠があっても確定させない（表記を severityRaw に残して保留）。
 * 入力の severityRaw（makeFinding が保持した原文）があれば最優先し、severity が
 * info へ潰れていても原文が未知・欠落・矛盾なら保留にする。
 */
function resolveSeverity(
  input: LegacyFindingInput,
  evidence: string,
  cvssScore: number | null,
): SeverityOutcome & { readonly severityBasis: string | null } {
  const raw = input.severity;
  const severityRaw =
    raw === undefined ? null : typeof raw === 'number' ? String(raw) : raw.trim() === '' ? raw : raw.trim();
  const withinBasis = (
    normalized: WebFindingSeverity,
    severityRawOut: string | null,
    sourceText: string,
  ): SeverityOutcome & { readonly severityBasis: string | null } => {
    const explicitBasis = nullableNonEmpty(input.severityBasis);
    if (explicitBasis !== null) {
      return { severity: normalized, severityRaw: severityRawOut, severityBasis: explicitBasis, holdReason: null, forcesUnverified: false };
    }
    if (evidence === '') {
      return {
        severity: null,
        severityRaw: severityRawOut,
        severityBasis: null,
        holdReason: 'severity保留:根拠未確認',
        forcesUnverified: false,
      };
    }
    const toolPart = nonEmptyString(input.tool);
    const basisParts = [
      `検出ツール${toolPart === '' ? '' : ` ${toolPart}`}の深刻度表記「${sourceText}」を「${normalized}」へ正規化`,
      `観測根拠（evidence）: ${evidence}`,
    ];
    if (cvssScore !== null) basisParts.push(`CVSSスコア: ${String(cvssScore)}`);
    return { severity: normalized, severityRaw: severityRawOut, severityBasis: basisParts.join('。'), holdReason: null, forcesUnverified: false };
  };
  const explicitRawPresent = typeof input.severityRaw === 'string' || typeof input.rawSeverity === 'string';
  if (explicitRawPresent) {
    const explicitRaw = nullableNonEmpty(input.severityRaw) ?? nullableNonEmpty(input.rawSeverity);
    if (explicitRaw === null) {
      return { severity: null, severityRaw: '', severityBasis: null, holdReason: 'severity保留:欠落（未確認）', forcesUnverified: true };
    }
    const normalizedFromNumeric = severityFromNumericText(explicitRaw);
    const normalizedExplicit = SEVERITY_BY_TOKEN[explicitRaw.toLowerCase()] ?? normalizedFromNumeric;
    if (normalizedExplicit === null) {
      return {
        severity: null,
        severityRaw: explicitRaw,
        severityBasis: null,
        holdReason: 'severity保留:未知表記（未確認）',
        forcesUnverified: true,
      };
    }
    if (raw !== undefined && !(typeof raw === 'string' && raw.trim() === '')) {
      const normalizedFromSeverity = typeof raw === 'number'
        ? severityFromNumber(raw)
        : (SEVERITY_BY_TOKEN[raw.trim().toLowerCase()] ?? null);
      // 数値原文のとき severity 側の info は潰れた値（makeFinding 経由）なので矛盾とみなさない。
      const collapsedInfoFromNumeric = normalizedFromNumeric !== null && normalizedFromSeverity === 'Info'
        && SEVERITY_BY_TOKEN[explicitRaw.toLowerCase()] === undefined;
      if (normalizedFromSeverity !== normalizedExplicit && !collapsedInfoFromNumeric) {
        return {
          severity: null,
          severityRaw: explicitRaw,
          severityBasis: null,
          holdReason: 'severity保留:正規化値と原文の矛盾（未確認）',
          forcesUnverified: true,
        };
      }
    }
    return withinBasis(normalizedExplicit, explicitRaw, explicitRaw);
  }
  if (raw === undefined || (typeof raw === 'string' && raw.trim() === '')) {
    return { severity: null, severityRaw, severityBasis: null, holdReason: 'severity保留:欠落（未確認）', forcesUnverified: true };
  }
  const normalized =
    typeof raw === 'number'
      ? severityFromNumber(raw)
      : (SEVERITY_BY_TOKEN[raw.trim().toLowerCase()] ?? null);
  if (normalized === null) {
    return {
      severity: null,
      severityRaw,
      severityBasis: null,
      holdReason: 'severity保留:未知表記（未確認）',
      forcesUnverified: true,
    };
  }
  return withinBasis(normalized, severityRaw, String(raw).trim());
}

interface CweOutcome {
  readonly cweIds: string[];
  readonly unparsed: string[];
}

/** CWE の生値を数値順ソート済みの 'CWE-NNN' 一覧へ寄せる。読めない値は原文で残す。 */
function resolveCwes(input: LegacyFindingInput): CweOutcome {
  const numbers = new Set<number>();
  const unparsed = new Set<string>();
  const push = (value: string | number): void => {
    if (typeof value === 'number') {
      if (Number.isInteger(value) && value >= 1) numbers.add(value);
      else unparsed.add(String(value));
      return;
    }
    for (const part of value.split(',')) {
      const token = part.trim();
      if (token === '') continue;
      const match = /^(?:CWE-)?(\d+)$/i.exec(token);
      if (match !== null) {
        const n = Number(match[1]);
        if (Number.isInteger(n) && n >= 1) numbers.add(n);
        else unparsed.add(token);
      } else {
        unparsed.add(token);
      }
    }
  };
  const collect = (value: string | number | readonly (string | number)[] | undefined): void => {
    if (value === undefined) return;
    if (isStringOrNumberArray(value)) {
      for (const item of value) push(item);
    } else if (typeof value === 'string' || typeof value === 'number') {
      push(value);
    }
  };
  collect(input.cwe);
  collect(input.cweId);
  collect(input.cweid);
  const cweIds = [...numbers].sort((a, b) => a - b).map((n) => `CWE-${String(n)}`);
  return { cweIds, unparsed: sortedUnique([...unparsed]) };
}

interface CveOutcome {
  readonly cveIds: string[];
  readonly unparsed: string[];
}

/** CVE の生値を大文字化・検証・ソートする。形式の合わない値は原文で残す。 */
function resolveCves(input: LegacyFindingInput): CveOutcome {
  const valid = new Set<string>();
  const unparsed = new Set<string>();
  const push = (value: string): void => {
    const token = value.trim();
    if (token === '') return;
    const upper = token.toUpperCase();
    if (WEB_FINDING_CVE_PATTERN.test(upper)) valid.add(upper);
    else unparsed.add(token);
  };
  if (typeof input.cve === 'string') push(input.cve);
  else if (input.cve !== undefined) for (const item of input.cve) push(item);
  if (input.cveId !== undefined) push(input.cveId);
  return { cveIds: sortedUnique([...valid]), unparsed: sortedUnique([...unparsed]) };
}

interface CvssOutcome {
  readonly cvssScore: number | null;
  readonly cvssRaw: string | null;
  readonly cvssVector: string | null;
  readonly cvssVersion: string | null;
  readonly cvssSource: string | null;
  readonly unparsed: boolean;
}

/** 数値として読め、0.0〜10.0 の範囲ならスコアとして返す。 */
function cvssScoreOf(value: number | string | undefined): number | null {
  if (value === undefined) return null;
  const n = typeof value === 'number' ? value : Number(value.trim());
  return Number.isFinite(n) && n >= 0 && n <= 10 ? n : null;
}

/**
 * CVSS 生値を、スコア（数値だけ）と生値の保持欄へ分ける。
 * スコア候補は cvss 本体、オブジェクト形の score / baseScore / value の順に探す。
 * ベクトル文字列など数値でない生値は cvssRaw に原文を残し、スコアは null にする（未評価）。
 */
function resolveCvss(input: LegacyFindingInput): CvssOutcome {
  const separateVector = nullableNonEmpty(input.cvssVector);
  const separateVersion = nullableNonEmpty(input.cvssVersion);
  const separateSource = nullableNonEmpty(input.cvssSource);
  const raw = input.cvss;
  if (raw === undefined || raw === null) {
    return {
      cvssScore: null,
      cvssRaw: null,
      cvssVector: separateVector,
      cvssVersion: separateVersion,
      cvssSource: separateSource,
      unparsed: false,
    };
  }
  if (typeof raw === 'number' || typeof raw === 'string') {
    const score = cvssScoreOf(raw);
    const rawText = typeof raw === 'number' ? String(raw) : raw.trim();
    return {
      cvssScore: score,
      cvssRaw: rawText === '' ? null : rawText,
      cvssVector: separateVector,
      cvssVersion: separateVersion,
      cvssSource: separateSource,
      unparsed: score === null && rawText !== '',
    };
  }
  const score =
    cvssScoreOf(raw.score) ?? cvssScoreOf(raw.baseScore) ?? cvssScoreOf(raw.value);
  const parts: string[] = [];
  const vector = nullableNonEmpty(raw.vector);
  const version = nullableNonEmpty(raw.version);
  const source = nullableNonEmpty(raw.source);
  if (vector !== null) parts.push(vector);
  if (version !== null) parts.push(`version=${version}`);
  if (source !== null) parts.push(`source=${source}`);
  const scoreCandidate = raw.score ?? raw.baseScore ?? raw.value;
  if (scoreCandidate !== undefined && String(scoreCandidate).trim() !== '') {
    parts.push(String(scoreCandidate));
  }
  return {
    cvssScore: score,
    cvssRaw: parts.length === 0 ? null : parts.join(' '),
    cvssVector: separateVector ?? vector,
    cvssVersion: separateVersion ?? version,
    cvssSource: separateSource ?? source,
    unparsed: score === null && parts.length > 0,
  };
}

interface ReferencesOutcome {
  readonly references: string[];
  readonly referenceNotes: string[];
}

/** 参照情報を http(s) URL とそれ以外（注記として保持）に分ける。 */
function resolveReferences(input: LegacyFindingInput): ReferencesOutcome {
  const urls = new Set<string>();
  const notes = new Set<string>();
  const push = (value: string | undefined): void => {
    const token = nonEmptyString(value);
    if (token === '') return;
    const href = httpUrlOrNull(token);
    if (href !== null) urls.add(href);
    else notes.add(token);
  };
  const pushAll = (values: readonly string[] | undefined): void => {
    if (values === undefined) return;
    for (const value of values) push(value);
  };
  pushAll(input.references);
  pushAll(input.referenceUrls);
  push(input.referenceUrl);
  push(input.officialSource);
  push(input.primaryUrl);
  pushAll(input.info);
  return {
    references: sortedUnique([...urls]),
    referenceNotes: sortedUnique([...notes]),
  };
}

/** 修正済みバージョンを1つの文字列へ寄せる（複数あればソートしてカンマ区切りで残す）。 */
function resolveFixedVersion(input: LegacyFindingInput): string | null {
  const values = new Set<string>();
  const push = (value: string | undefined): void => {
    const token = nonEmptyString(value);
    if (token !== '') values.add(token);
  };
  push(input.fixedVersion);
  if (input.fixedVersions !== undefined) for (const item of input.fixedVersions) push(item);
  push(input.below);
  if (values.size === 0) return null;
  return sortedUnique([...values]).join(', ');
}

interface DiagnosedAtOutcome {
  readonly diagnosedAt: string | null;
  readonly diagnosedAtRaw: string | null;
  /** 日時が欠落ないし読めなかったかどうか。 */
  readonly missing: boolean;
}

/** 診断日時は ISO 8601 として読める場合だけ採用し、原文は保持欄に残す。 */
function resolveDiagnosedAt(input: LegacyFindingInput): DiagnosedAtOutcome {
  const raw = nullableNonEmpty(input.diagnosedAt) ?? nullableNonEmpty(input.scannedAt);
  if (raw === null) return { diagnosedAt: null, diagnosedAtRaw: null, missing: true };
  if (WEB_FINDING_ISO_DATETIME_PATTERN.test(raw) && !Number.isNaN(Date.parse(raw))) {
    return { diagnosedAt: raw, diagnosedAtRaw: raw, missing: false };
  }
  return { diagnosedAt: null, diagnosedAtRaw: raw, missing: true };
}

/**
 * makeFinding 形の1件を共通所見形式へ変換する純粋関数。
 * 入力を書き換えない。欠落と保留は pendingReasons に『未確認』として明示し、
 * 推測で値を埋めない。結果とその配列は凍結する。
 */
export function convertFinding(input: LegacyFindingInput): CommonFinding {
  const reasons = new Set<string>();
  const hold = (reason: string): void => {
    reasons.add(reason);
  };

  const itemId =
    nullableNonEmpty(input.itemId) ??
    nullableNonEmpty(input.diagnosisItemId) ??
    nullableNonEmpty(input.checkId) ??
    nullableNonEmpty(input.category) ??
    '';
  if (itemId === '') hold('itemId未確認');

  const rawTarget = nonEmptyString(input.target ?? input.targetUrl ?? input.url);
  const targetUrl = rawTarget === '' ? null : httpUrlOrNull(rawTarget);
  if (targetUrl === null) hold('targetUrl未確認');

  const detectedBy = nonEmptyString(input.tool);
  if (detectedBy === '') hold('detectedBy未確認');

  const vulnerabilityName = nonEmptyString(input.title);
  if (vulnerabilityName === '') hold('vulnerabilityName未確認');

  const evidence = (input.evidence ?? '').trim();
  if (evidence === '') hold('evidence未確認');

  const cve = resolveCves(input);
  if (cve.unparsed.length > 0) hold('cve解析不能（未確認）');

  const cwe = resolveCwes(input);
  if (cwe.unparsed.length > 0) hold('cwe解析不能（未確認）');

  const cvss = resolveCvss(input);
  if (cvss.unparsed) hold('cvss解析不能（未確認）');

  const severity = resolveSeverity(input, evidence, cvss.cvssScore);
  if (severity.holdReason !== null) hold(severity.holdReason);

  const confidenceToken = nonEmptyString(input.confidence);
  const evidenceConfidence =
    CONFIDENCE_BY_TOKEN[confidenceToken] ?? CONFIDENCE_BY_TOKEN[confidenceToken.toLowerCase()];
  let resolvedConfidence: EvidenceConfidence = evidenceConfidence ?? 'unverified';
  if (evidenceConfidence === undefined) hold('confidence未確認');
  if (severity.forcesUnverified && resolvedConfidence !== 'unverified') {
    resolvedConfidence = 'unverified';
    hold('confidence未確認（severity保留）');
  }

  const impactConditions = nonEmptyString(input.impactConditions);
  if (impactConditions === '') hold('impactConditions未確認');
  const businessImpact = nonEmptyString(input.businessImpact);
  if (businessImpact === '') hold('businessImpact未確認');
  const recommendedAction = nonEmptyString(input.remediation);
  if (recommendedAction === '') hold('recommendedAction未確認');

  const references = resolveReferences(input);
  if (references.referenceNotes.length > 0) hold('referencesにURLでない値（未確認）');

  const diagnosedAt = resolveDiagnosedAt(input);
  if (diagnosedAt.missing) hold('diagnosedAt未確認');

  const classificationToken = nonEmptyString(input.classification);
  const classification: FindingClassification = isFindingClassification(classificationToken)
    ? classificationToken
    : '未確認';
  if (classification === '未確認' && classificationToken !== '未確認') {
    hold('classification未確認');
  }

  const sourceValues = new Set<string>();
  if (input.sources !== undefined) {
    for (const value of input.sources) {
      const token = nonEmptyString(value);
      if (token !== '') sourceValues.add(token);
    }
  }
  if (detectedBy !== '') sourceValues.add(detectedBy);

  const pendingReasons = sortedUnique([...reasons]);
  const finding: CommonFinding = {
    itemId,
    targetUrl,
    rawTarget,
    detectedBy,
    vulnerabilityName,
    cveId: cve.cveIds[0] ?? null,
    cveIds: cve.cveIds,
    cweId: cwe.cweIds[0] ?? null,
    cweIds: cwe.cweIds,
    cvssScore: cvss.cvssScore,
    cvssRaw: cvss.cvssRaw,
    cvssVector: cvss.cvssVector,
    cvssVersion: cvss.cvssVersion,
    cvssSource: cvss.cvssSource,
    severity: severity.severity,
    severityRaw: severity.severityRaw,
    severityBasis: severity.severityBasis,
    evidence,
    evidenceConfidence: resolvedConfidence,
    impactConditions,
    businessImpact,
    recommendedAction,
    fixedVersion: resolveFixedVersion(input),
    officialSource: references.references[0] ?? null,
    references: references.references,
    referenceNotes: references.referenceNotes,
    diagnosedAt: diagnosedAt.diagnosedAt,
    diagnosedAtRaw: diagnosedAt.diagnosedAtRaw,
    classification,
    unparsedIdentifiers: sortedUnique([...cve.unparsed, ...cwe.unparsed]),
    pendingReasons,
    pending: pendingReasons.length > 0,
    legacyId: nullableNonEmpty(input.id),
    category: nonEmptyString(input.category),
    dedupeKey: nullableNonEmpty(input.dedupe_key),
    kev: input.kev === true,
    mode: nonEmptyString(input.mode),
    source: nonEmptyString(input.source),
    sources: sortedUnique([...sourceValues]),
  };
  for (const list of [
    finding.cveIds,
    finding.cweIds,
    finding.references,
    finding.referenceNotes,
    finding.unparsedIdentifiers,
    finding.pendingReasons,
    finding.sources,
  ]) {
    Object.freeze(list);
  }
  return Object.freeze(finding);
}

/**
 * 出力の並び順を決める比較関数。深刻度が高い順（保留は最後尾）、次に対象URL・
 * 診断項目ID・CVE・名称・検出ツールなどのコードユニット順。全項目を比べるため、
 * 内容が同一でない限り同順位にはならず、入力順に依らない決定的な結果になる。
 */
export function compareCommonFindings(a: CommonFinding, b: CommonFinding): number {
  return (
    severityRank(b.severity) - severityRank(a.severity) ||
    compareString(a.targetUrl ?? '', b.targetUrl ?? '') ||
    compareString(a.itemId, b.itemId) ||
    compareString(a.cveId ?? '', b.cveId ?? '') ||
    compareString(a.vulnerabilityName, b.vulnerabilityName) ||
    compareString(a.detectedBy, b.detectedBy) ||
    compareString(a.rawTarget, b.rawTarget) ||
    compareString(a.evidence, b.evidence) ||
    compareString(a.cweId ?? '', b.cweId ?? '') ||
    compareString(String(a.cvssScore ?? ''), String(b.cvssScore ?? '')) ||
    compareString(a.severityRaw ?? '', b.severityRaw ?? '') ||
    compareString(a.classification, b.classification) ||
    compareString(a.diagnosedAt ?? '', b.diagnosedAt ?? '') ||
    compareString(a.legacyId ?? '', b.legacyId ?? '') ||
    compareString(a.dedupeKey ?? '', b.dedupeKey ?? '')
  );
}

/**
 * 複数件を変換して決定的な順序で返す純粋関数。
 * 入力配列と入力要素は書き換えず、入力の順序が結果に影響しない。
 */
export function convertFindings(inputs: readonly LegacyFindingInput[]): CommonFinding[] {
  const converted = inputs.map((input) => convertFinding(input));
  converted.sort(compareCommonFindings);
  return converted;
}




