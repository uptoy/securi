// normalize/common の Finding（makeFinding の出力）と診断スキーマ P0 の
// DiagnosticFinding（web-types.mts）を相互変換する純粋モジュール。
// web-types.mts / normalize/common.mts は編集せず、読み取り専用で利用する。
//
// 欄の対応（写す欄）:
// - id <-> id: そのまま
// - category <-> classification: 文字列のまま（分類文字列を書き換えない）
// - confidence: Finding 側の日本語ラベル <-> DiagnosticFinding 側の英語キー。
//   対応は normalize/common.mts の CONFIDENCE（キー -> ラベル）を再利用し、
//   その逆引きでラベルからキーへ寄せる。
// - remediation <-> remediation: そのまま
//
// 写さない欄（明示的に捨てる。推測で埋めない）:
// - Finding -> DiagnosticFinding: tool / source / mode / title / severity /
//   target / evidence（文面）/ cve / cvss / kev / dedupe_key / sources は
//   DiagnosticFinding に対応欄が無いため捨てる。evidenceIds / references は
//   Finding に対応する材料が無いため、呼び出し側が options で渡さない限り
//   空配列にする（文面から ID を捏造しない）。
// - DiagnosticFinding -> Finding: assetId / evidenceIds / references は
//   Finding に対応欄が無いため捨てる。Finding にしか無い欄は
//   DiagnosticToFindingOptions で渡された値、無ければ下記の既定値。
//
// 往復の保証:
// - DiagnosticFinding -> Finding -> DiagnosticFinding は、assetId と
//   evidenceIds / references を options で戻せば全欄一致する。
// - Finding -> DiagnosticFinding -> Finding は、写す欄（id / category /
//   confidence / remediation）だけが一致し、残りは既定値か options の値になる。
//   元の Finding を完全に復元したい場合は、捨てた欄を控えて options で戻すこと。
//
// 変換は makeFinding を経由しない（短縮・秘匿・重複排除キーの再計算をしない）。
// 写す欄はそのまま複製するため、上の往復一致が成り立つ。
// 入力は型済みを前提とするが、実行時の不正値は推測で寄せない（fail-closed）:
// - confidenceKeyToLabel / confidenceLabelToKey は未知の引数に TypeError を投げる。
// - DiagnosticFinding -> Finding は parseDiagnosticFinding で検証し、
//   null や不正な形なら理由を示す TypeError を投げる。
// - Finding -> DiagnosticFinding だけは変換境界として従来どおり null を返し、
//   例外は投げない（分類が空欄・確度ラベルが未知・assetId が空欄など）。

import { CONFIDENCE } from './normalize/common.mjs';
import { isRecord, parseDiagnosticFinding } from './web-types.mjs';
import type {
  Confidence,
  ConfidenceKey,
  DiagnosticFinding,
  Finding,
  FindingSeverity,
} from './web-types.mts';

/**
 * 確度ラベル -> キーの逆引き。normalize/common.mts の CONFIDENCE から組み立てる。
 * parseDiagnosticFinding と同じく英語キー自身も受ける（キー -> キーの恒等写像）。
 */
const CONFIDENCE_KEY_BY_LABEL: Readonly<Record<string, ConfidenceKey>> = (() => {
  const byLabel: Record<string, ConfidenceKey> = {};
  for (const [key, label] of Object.entries(CONFIDENCE) as [ConfidenceKey, Confidence][]) {
    byLabel[label] = key;
    byLabel[key] = key;
  }
  return Object.freeze(byLabel);
})();

/**
 * 確度ラベルからキーを引く内部ヘルパー。未知のラベル・非文字列は null。
 * 公開ヘルパーはこれを TypeError へ寄せ、findingToDiagnostic は null のまま使う。
 */
function confidenceKeyFromLabel(label: unknown): ConfidenceKey | null {
  if (typeof label !== 'string') return null;
  const trimmed = label.trim();
  return Object.hasOwn(CONFIDENCE_KEY_BY_LABEL, trimmed) ? CONFIDENCE_KEY_BY_LABEL[trimmed] : null;
}

/**
 * 確度キーを日本語ラベルへ寄せる（normalize/common.mts の CONFIDENCE を再利用）。
 * 未知のキー（型済み呼び出しでは起きない実行時の不正値）は推測せず TypeError。
 */
export function confidenceKeyToLabel(key: ConfidenceKey): Confidence {
  if (!Object.hasOwn(CONFIDENCE, key)) {
    throw new TypeError(`confidenceKeyToLabel: unknown confidence key: ${String(key)}`);
  }
  return CONFIDENCE[key];
}

/**
 * 確度ラベルを英語キーへ寄せる。日本語ラベルと英語キーの両方を受け、前後空白は取り除く。
 * 未知の文字列・非文字列は推測で寄せず TypeError（confidenceKeyToLabel と同じ fail-closed）。
 * 変換できないことを null で表したい呼び出し側は findingToDiagnostic を使うこと。
 */
export function confidenceLabelToKey(label: string): ConfidenceKey {
  const key = confidenceKeyFromLabel(label);
  if (key === null) {
    throw new TypeError(`confidenceLabelToKey: unknown confidence label: ${String(label)}`);
  }
  return key;
}

/** Finding -> DiagnosticFinding の変換オプション。 */
export interface FindingToDiagnosticOptions {
  /** 診断対象アセットの ID。Finding に対応欄が無いため必須。空欄なら変換は null。 */
  readonly assetId: string;
  /** 証拠 ID の一覧。省略時は空配列。空欄の要素を含むとスキーマ検証で null になる。 */
  readonly evidenceIds?: readonly string[];
  /** 参照の一覧（URL など）。省略時は空配列。空欄の要素を含むとスキーマ検証で null になる。 */
  readonly references?: readonly string[];
}

/**
 * Finding を診断スキーマの DiagnosticFinding へ変換する。写さない欄は捨てる（冒頭参照）。
 * 分類は category をそのまま classification に入れる（スキーマ検証で前後空白は取り除かれる）。
 * assetId が空欄、分類が空欄、確度ラベルが未知の場合は null（例外は投げない）。
 */
export function findingToDiagnostic(
  finding: Finding,
  options?: FindingToDiagnosticOptions,
): DiagnosticFinding | null {
  if (!isRecord(finding)) return null;
  const confidence = confidenceKeyFromLabel(finding.confidence);
  if (confidence === null) return null;
  return parseDiagnosticFinding({
    id: finding.id,
    assetId: options?.assetId,
    classification: finding.category,
    confidence,
    evidenceIds: options?.evidenceIds ?? [],
    references: options?.references ?? [],
    remediation: finding.remediation,
  });
}

/**
 * DiagnosticFinding -> Finding の変換オプション。Finding にしか無い欄の供給用。
 * 省略時の既定値: tool / source / mode / title / target / evidence は空文字、
 * severity は 'info'、cve は空配列、cvss は null、kev は false。
 * dedupeKey 省略時は `${classification}|${id}`（合成キー）。
 * sources 省略時は tool が非空なら [tool]、空なら空配列（makeFinding の既定に倣う）。
 */
export interface DiagnosticToFindingOptions {
  readonly tool?: string;
  readonly source?: string;
  readonly mode?: string;
  readonly title?: string;
  /** 省略時は 'info'。FindingSeverity の範囲で渡すこと（変換層では再判定しない）。 */
  readonly severity?: FindingSeverity;
  readonly target?: string;
  readonly evidence?: string;
  readonly cve?: readonly string[];
  readonly cvss?: number | null;
  readonly kev?: boolean;
  /** 省略時は `${classification}|${id}` を使う。 */
  readonly dedupeKey?: string;
  readonly sources?: readonly string[];
}

/**
 * DiagnosticFinding を Finding へ変換する。assetId / evidenceIds / references は
 * Finding に対応欄が無いため捨てる（冒頭参照）。
 * parseDiagnosticFinding で検証してから変換するため、null や不正な形の入力は
 * TypeError（有効な DiagnosticFinding でない旨のメッセージ）を投げる。
 * 戻り値は Finding（凍結オブジェクト）。cve / sources は複製して凍結する。
 */
export function diagnosticToFinding(
  diagnostic: DiagnosticFinding,
  options: DiagnosticToFindingOptions = {},
): Finding {
  const parsed = parseDiagnosticFinding(diagnostic);
  if (parsed === null) {
    throw new TypeError('diagnosticToFinding: diagnostic must be a valid DiagnosticFinding');
  }
  const tool = options.tool ?? '';
  const sources =
    options.sources !== undefined ? [...options.sources] : tool !== '' ? [tool] : [];
  // Finding.cve の型は string[] だが、出力では sources と同様に凍結する。
  const cve = Object.freeze([...(options.cve ?? [])]) as string[];
  return Object.freeze({
    id: parsed.id,
    tool,
    source: options.source ?? '',
    mode: options.mode ?? '',
    category: parsed.classification,
    title: options.title ?? '',
    severity: options.severity ?? 'info',
    target: options.target ?? '',
    evidence: options.evidence ?? '',
    confidence: confidenceKeyToLabel(parsed.confidence),
    cve,
    cvss: options.cvss ?? null,
    kev: options.kev ?? false,
    remediation: parsed.remediation,
    dedupe_key: options.dedupeKey ?? `${parsed.classification}|${parsed.id}`,
    sources: Object.freeze(sources),
  });
}
