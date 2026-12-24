// web-active-findings — Lab 能動検査の所見を web レポートの checks 形へ寄せる純粋変換。
//
// 監査 G10 の安全側スライス: 純粋なマッピングのみを提供し、本モジュールは
// ルート (web-audit-routes.mjs) / web-audit.mjs からは参照されない。
// 能動スキャナの production 実行経路は存在しないため、この変換は既定で
// 到達不能 (inert) であり、何かを有効化しない。将来、承認済み Lab 結果を
// レポート模型へ取り込む場合の受け皿として、深刻度・証拠・重複排除の
// 意味論だけをここで固定する。
//
// 設計方針 (fail-closed):
// - 入力は配列、要素は所見オブジェクトで id / title が文字列であること。
//   満たさない場合は TypeError (推測で埋めない)。入力境界はツールの
//   生出力であり、引数は unknown として受けて実行時に絞る。
// - 変換行は scoreable: false とする。仮に受動レポートへ混ぜても
//   受動スコアには影響しない。
// - 深刻度 (normalizeSeverity 適用後) critical/high/medium/low は
//   ステータス 'review'、info は 'unconfirmed' へ写す。未知の深刻度は
//   info へ寄せつつ元の文字列を rawSeverity / severityRaw に残し
//   confidence: 'low' とし、ステータスも明示的に 'unconfirmed' にする
//   (黙って格下げしない)。入力に severityRaw / rawSeverity があれば severity より優先する。
// - title・推奨文・証拠文は web-lab-result の redactSecrets で伏字化する。
//   証拠文は 512 字に切り詰め、切り詰めた場合は末尾にマーカーを付ける。
// - 重複排除: 既存 checks と生成 id 完全一致、または (category, title) の
//   正規化一致 (category は大小文字を区別しない) で重複とみなす。入力
//   バッチ内は tool + dedupe_key (無ければ id) + 証拠文の同一、または
//   (category, title) の正規化一致で寄せる。ツールが違う同一 id は残す。
import { isKnownSeverity, normalizeSeverity } from './normalize/common.mjs';
import { isRecord } from './web-types.mjs';
import { redactSecrets } from './web-lab-result.mjs';
import type { FindingSeverity } from './web-types.mts';

/** Lab 所見の入力1件。実行時に読む欄だけを置き、値は全て未知として検証する。 */
export interface LabFindingInput {
  readonly id?: unknown;
  readonly title?: unknown;
  readonly tool?: unknown;
  readonly category?: unknown;
  readonly severity?: unknown;
  /** 保持済みの深刻度原文。あれば severity より優先して未知判定に使う。 */
  readonly severityRaw?: unknown;
  /** 深刻度原文の別名。severityRaw が無いときに読む。 */
  readonly rawSeverity?: unknown;
  readonly dedupe_key?: unknown;
  readonly evidence?: unknown;
  readonly remediation?: unknown;
  readonly source?: unknown;
}

/** 重複判定に使う既存 checks の1件。id / category / title だけを読む。 */
export interface ExistingCheckInput {
  readonly id?: unknown;
  readonly category?: unknown;
  readonly title?: unknown;
}

/** 変換後の checks 行（凍結される）。未知の深刻度の場合だけ rawSeverity / severityRaw と confidence が付く。 */
export interface LabActiveCheck {
  readonly id: string;
  readonly category: string;
  readonly title: string;
  readonly status: 'review' | 'unconfirmed';
  readonly severity: FindingSeverity;
  readonly rawSeverity?: string;
  /** rawSeverity と同じ値の別名（Finding 側の severityRaw への寄せ）。 */
  readonly severityRaw?: string;
  readonly confidence?: 'low';
  readonly evidence: string;
  readonly recommendation: string;
  readonly source: string;
  readonly scoreable: false;
  readonly activeFinding: true;
}

/** labFindingsToChecks の戻り値。duplicates は重複として取り除いた所見 id の一覧（入力順）。 */
export interface LabFindingsToChecksResult {
  readonly checks: LabActiveCheck[];
  readonly duplicates: string[];
}

const EVIDENCE_MAX_LENGTH = 512;
const TRUNCATION_MARKER = '…[truncated]';

function assertString(value: unknown, label: string): string {
  if (typeof value !== 'string' || value === '') {
    throw new TypeError(`active finding ${label} must be a non-empty string`);
  }
  return value;
}

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

function asFindingRecord(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) {
    throw new TypeError('each lab finding must be an object');
  }
  return value;
}

function readNonEmptyString(value: unknown): string | undefined {
  return typeof value === 'string' && value !== '' ? value : undefined;
}

function rawSeverityText(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
    return String(value);
  }
  return '';
}

function dedupeKeyOf(record: Record<string, unknown>, id: string): string {
  return readNonEmptyString(record['dedupe_key']) ?? id;
}

function pairKey(category: unknown, title: unknown): string {
  const keyCategory = typeof category === 'string' ? category.trim().toLowerCase() : '';
  const keyTitle = typeof title === 'string' ? title.trim().toLowerCase() : '';
  return `${keyCategory}\n${keyTitle}`;
}

function existingKey(record: Record<string, unknown> | undefined): string {
  return pairKey(record?.['category'], record?.['title']);
}

function batchIdentityKey(
  tool: string,
  record: Record<string, unknown>,
  id: string,
  evidenceText: string,
): string {
  return `${tool}\n${dedupeKeyOf(record, id)}\n${evidenceText}`;
}

function capEvidence(text: string): string {
  if (text.length <= EVIDENCE_MAX_LENGTH) return text;
  return `${text.slice(0, EVIDENCE_MAX_LENGTH - TRUNCATION_MARKER.length)}${TRUNCATION_MARKER}`;
}

/**
 * Lab 所見配列を web レポート checks 行へ変換する。
 * @returns {{checks: object[], duplicates: string[]}} duplicates は
 *   重複として取り除いた所見 id の一覧 (入力順)。
 */
export function labFindingsToChecks(
  findings: unknown,
  existingChecks: unknown = [],
): LabFindingsToChecksResult {
  if (!isUnknownArray(findings)) {
    throw new TypeError('lab findings must be an array');
  }
  if (!isUnknownArray(existingChecks)) {
    throw new TypeError('existing checks must be an array');
  }
  const existingIds = new Set<string>();
  const existingPairs = new Set<string>();
  for (const item of existingChecks) {
    const record = isRecord(item) ? item : undefined;
    const existingId = record?.['id'];
    if (typeof existingId === 'string') existingIds.add(existingId);
    existingPairs.add(existingKey(record));
  }
  const seenBatchIdentity = new Set<string>();
  const seenBatchPairs = new Set<string>();
  const checks: LabActiveCheck[] = [];
  const duplicates: string[] = [];
  for (const item of findings) {
    const record = asFindingRecord(item);
    const id = assertString(record['id'], 'id');
    const title = assertString(record['title'], 'title');
    const tool = readNonEmptyString(record['tool']) ?? 'lab';
    const category = readNonEmptyString(record['category']) ?? 'other';
    const severityInput: unknown = record['severityRaw'] ?? record['rawSeverity'] ?? record['severity'];
    const severityKnown = isKnownSeverity(severityInput);
    const severity = normalizeSeverity(severityInput);
    const safeTitle = redactSecrets(title);
    const checkId = `lab:${tool}:${id}`;
    const evidenceRaw = record['evidence'];
    const evidenceText = typeof evidenceRaw === 'string' ? evidenceRaw : '';
    const pair = pairKey(category, safeTitle);
    const identity = batchIdentityKey(tool, record, id, evidenceText);
    if (existingIds.has(checkId) || existingPairs.has(pair)
      || seenBatchIdentity.has(identity) || seenBatchPairs.has(pair)) {
      duplicates.push(id);
      continue;
    }
    seenBatchIdentity.add(identity);
    seenBatchPairs.add(pair);
    const remediation = readNonEmptyString(record['remediation']) ?? '確認してください。';
    const check: LabActiveCheck = {
      id: checkId,
      category,
      title: safeTitle,
      status: !severityKnown || severity === 'info' ? 'unconfirmed' : 'review',
      severity,
      ...(severityKnown ? {} : {
        rawSeverity: rawSeverityText(severityInput),
        severityRaw: rawSeverityText(severityInput),
        confidence: 'low',
      }),
      evidence: capEvidence(redactSecrets(`[${tool}] ${evidenceText}`).trim()),
      recommendation: redactSecrets(remediation),
      source: readNonEmptyString(record['source']) ?? tool,
      scoreable: false,
      activeFinding: true,
    };
    checks.push(Object.freeze(check));
  }
  return { checks, duplicates };
}
