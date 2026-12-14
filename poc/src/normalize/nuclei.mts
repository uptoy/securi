// Nuclei の JSONL（1 行 1 件）を指摘へ変換する。所有：A1（Nuclei・Wapiti）。
// 分類は名前・テンプレート ID・一致箇所から決め、タグは最後に使う。情報（info）の検出テンプレートでは、
// タグのうち tech と discovery（技術の検出）だけを使う。xss などの脆弱性の語は使わない
// （例：addeventlistener-detect はタグに xss が付くが、脆弱性ではなく検出）。
// classifyParts は common.mjs（A5 の所有）の関数。A1 と A5 の変更は一緒に取り込むこと。
//
// 型付けメモ:
// - JSONL の各行は未信頼データとして JSON.parse の結果を unknown で受け、実行時に絞ってから使う（境界の検証）。
//   行がオブジェクトで info がレコードでない行は従来どおり例外にし、壊れた JSON は行番号とエラー名だけを付けて失敗させる（入力の断片は残さない）。
//   行の文字列自体は従来どおり string で受ける（空行を除くが、行番号は空行を含めて数える。readNucleiFindings は壊れた行を rejected に数えて続ける）。
// - 文字列化する欄（タイトル・対象・深刻度・タグなど）は、文字列・数値・真理値のときだけ String で寄せる。
//   オブジェクトや配列は文字列化せず無いものとして扱う（従来は "[object Object]" と書かれてしまっていた）。
//   ?? による既定と空でない文字列による選択（旧来の真値による選択）は保つため、正常な出力に対する
//   分類・証拠・深刻度の結果は従来と同じになる。タグが入れ子の配列 ["tech"] のような形の場合も要素に数えない。
// - Finding / FindingInput は normalize/common.mts（元の型は ../web-types.mts）から import する。
//   実行時 import は './common.mjs' のまま（NodeNext の型解決で common.mts へ解決される）。
import { CONFIDENCE, classifyParts, makeFinding } from './common.mjs';
import type { Finding, FindingInput } from './common.mjs';

export type { Finding, FindingInput };

/** normalizeNuclei / readNucleiFindings の meta（呼び出し側が渡す診断条件）。target は互換のため受けるが使わない（対象は行の matched-at / url から決める）。 */
export interface NucleiMeta {
  readonly mode: string;
  readonly version: string;
  readonly target?: string;
}

/** readNucleiFindings の戻り値。壊れた行は指摘にせず rejected に数える。 */
export interface NucleiReadResult {
  readonly findings: Finding[];
  readonly rejected: number;
}

/** JSONL の 1 行を検証した形。info はレコードであることを保証する。残りの欄は検証せず生値のまま持つ。 */
interface NucleiRow {
  readonly info: Record<string, unknown>;
  readonly [key: string]: unknown;
}

const CVE_ID = /^CVE-\d{4}-\d{4,}$/;
const DETECTION_TAGS: readonly string[] = Object.freeze(['tech', 'discovery']);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// 文字列・数値・真理値だけを文字列にする。オブジェクトや配列は undefined にし、"[object Object]" を作らない。
function scalarText(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  return undefined;
}

// 最初にある空でない文字列を採る（従来の真値による選択に対応する。オブジェクトや配列は採らない）。
function firstScalarText(values: readonly unknown[]): string | undefined {
  for (const value of values) {
    const text = scalarText(value);
    if (text !== undefined && text !== '') return text;
  }
  return undefined;
}

// ?? の意味を保ちながら文字列化する。文字列・数値・真理値でないときは undefined を返す。
function stringField(record: Record<string, unknown>, key: string): string | undefined {
  return scalarText(record[key]);
}

// 配列でも単独の値でも、文字列化できる空でない値だけの配列にそろえる。
function toList(value: unknown): string[] {
  const items: readonly unknown[] = Array.isArray(value) ? value : [value];
  const texts: string[] = [];
  for (const item of items) {
    const text = scalarText(item);
    if (text !== undefined && text.trim() !== '') texts.push(text);
  }
  return texts;
}

// CVSS は 0 以上 10 以下で有限な数値のときだけ採る（"7.5" のような文字列も数値にする）。範囲外・読めない値は null にし、NaN を残さない。
function cvssOf(value: unknown): number | null {
  if (toList(value).length === 0) return null;
  if (typeof value !== 'number' && typeof value !== 'string') return null;
  const score = Number(value);
  return Number.isFinite(score) && score >= 0 && score <= 10 ? (score === 0 ? 0 : score) : null;
}

// 1 行を読む。壊れた行は行番号を付けて失敗させる（途中の行を黙って飛ばさない）。
function parseLine(line: string, lineNo: number): NucleiRow {
  let row: unknown;
  try {
    row = JSON.parse(line);
  } catch (error) {
    // 解析のエラー文には入力の断片を残さない（機密値が混ざりうるため。R7-3）。
    const name = error instanceof Error ? error.name : 'Error';
    throw new Error(`Nuclei の JSONL を読めません（${String(lineNo)} 行目、${name}）`);
  }
  // 行はオブジェクトで、info を持つこと。形が違う行を、空の指摘として黙って通さない（R7-2）。
  if (!isRecord(row)) {
    throw new Error(`Nuclei の行の形式が想定外です（${String(lineNo)} 行目）`);
  }
  const info: unknown = row['info'];
  if (!isRecord(info)) {
    throw new Error(`Nuclei の行の形式が想定外です（${String(lineNo)} 行目）`);
  }
  return { ...row, info };
}

// 証拠は一致箇所の名前（matcher-name）を使う。無ければテンプレート ID。抽出結果があれば添える。
// 応答本文や要求の行は入れない（報告書に残すのは短い抜粋だけ）。
function evidenceOf(row: NucleiRow): string {
  const head = firstScalarText([row['matcher-name'], row['template-id']]) ?? '';
  const extracted = toList(row['extracted-results']).slice(0, 6).map((value) => value.slice(0, 160));
  return [head, ...extracted].filter((part) => part !== '').join(' ; ');
}

function categoryOf(row: NucleiRow, info: Record<string, unknown>): string {
  const isDetection = (scalarText(info['severity']) ?? '').toLowerCase() === 'info';
  const tags: string[] = toList(info['tags']);
  return classifyParts({
    title: stringField(info, 'name') ?? '',
    extra: `${stringField(row, 'template-id') ?? ''} ${stringField(row, 'matcher-name') ?? ''}`,
    tags: isDetection ? tags.filter((tag) => DETECTION_TAGS.includes(tag)) : tags,
  });
}

function cveOf(cls: Record<string, unknown>): string[] {
  return toList(cls['cve-id'])
    .map((id) => id.trim().toUpperCase())
    .filter((id) => CVE_ID.test(id));
}

// 版の文字列は「nuclei 3.11.1」でも「3.11.1」でも、「nuclei 3.11.1」の形にそろえる（二重の接頭辞を作らない）。
function sourceOf(version: unknown): string {
  const rest = (scalarText(version) ?? '').trim().replace(/^nuclei\s*/i, '');
  return `nuclei ${rest}`.trim();
}

function toFinding(row: NucleiRow, meta: NucleiMeta): Finding {
  const info: Record<string, unknown> = row.info;
  const clsRaw: unknown = info['classification'];
  const cls: Record<string, unknown> = isRecord(clsRaw) ? clsRaw : {};
  const severity = stringField(info, 'severity');
  return makeFinding({
    tool: 'nuclei',
    source: sourceOf(meta.version),
    mode: meta.mode,
    category: categoryOf(row, info),
    title: firstScalarText([info['name'], row['template-id']]) ?? 'nuclei',
    ...(severity !== undefined ? { severity } : {}),
    target: firstScalarText([row['matched-at'], row['url']]) ?? '',
    evidence: evidenceOf(row),
    confidence: CONFIDENCE.estimated,
    cve: cveOf(cls),
    cvss: cvssOf(cls['cvss-score']),
    remediation: stringField(info, 'remediation') ?? '',
  });
}

export function normalizeNuclei(jsonlText: string, meta: NucleiMeta): Finding[] {
  return jsonlText
    .split('\n')
    .map((line, index) => ({ line, lineNo: index + 1 }))
    .filter(({ line }) => line.trim() !== '')
    .map(({ line, lineNo }) => toFinding(parseLine(line, lineNo), meta));
}

// Retain readable rows, while distinguishing an incomplete report from a verified zero.
export function readNucleiFindings(text: string, meta: NucleiMeta): NucleiReadResult {
  const findings: Finding[] = [];
  let rejected = 0;
  for (const [index, line] of text.split('\n').entries()) {
    if (!line.trim()) continue;
    try {
      findings.push(toFinding(parseLine(line, index + 1), meta));
    } catch {
      rejected += 1;
    }
  }
  return { findings, rejected };
}
