// Trivy の JSON（Results の Vulnerabilities）を指摘へ変換する。所有：A3（Trivy・testssl・Retire.js）。
// 統合の鍵は（部品、版、脆弱性の ID）。CVE でない ID（GHSA、NSWG など）も鍵に含め、同じロックファイルの別の項目が一つに潰れないようにする。
//
// 型付けメモ:
// - report は未信頼の Trivy JSON として unknown で受け、実行時に絞ってから使う（境界の検証）。
//   欠けた欄や想定外の型は、従来の ?? による既定値と同じ扱いに寄せる。
//   オブジェクトや配列のような文字列化できない値は欠けた欄として扱う（基底の toString の結果は採らない）。
//   ただし対象（target）は文字列だけを採用する（従来は真値の非文字列もそのまま渡った）。
//   Results / Vulnerabilities が配列でなければ 0 件にする（従来は反復できない値で例外になった）。
// - Finding / FindingInput は normalize/common.mts（元の型は ../web-types.mts）から import する。
//   実行時 import は './common.mjs' のまま（NodeNext の型解決で common.mts へ解決される）。
import { CONFIDENCE, makeFinding } from './common.mjs';
import type { Finding, FindingInput } from './common.mjs';

export type { Finding, FindingInput };

/** normalizeTrivy の付加情報。version は sourceLabel が文字列へ寄せる。 */
export interface TrivyMeta {
  readonly mode?: string;
  readonly version?: unknown;
}

/** trivyDedupeKey の入力。文字列化できる値だけを採り、欠けた欄は "undefined"、null は "null" にする。 */
export interface TrivyDedupeKeyInput {
  readonly pkgName: unknown;
  readonly installedVersion: unknown;
  readonly vulnerabilityId: unknown;
}

const CVE_ID = /^CVE-\d{4}-\d+$/;
// CVSS の出典は NVD を優先する（Trivy は出典ごとに値が違う。例：CVE-2026-4800 は GHSA 8.1、NVD 9.8）。
const CVSS_PREFERRED: readonly string[] = Object.freeze(['nvd', 'redhat']);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// レコードでなければ空のレコードとして扱う（従来の *.Vulnerabilities 等の未定義参照と同じ結果にする）。
function asRecord(value: unknown): Record<string, unknown> {
  return isRecord(value) ? value : {};
}

// 文字列・数値・真理値・bigint だけを文字列化する。それ以外（オブジェクト・配列など）は undefined を返す。
function scalarText(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  return undefined;
}

// PkgName など必須の欄用。欠けた欄は従来のテンプレートと同じ "undefined"、null は "null" にし、
// 文字列化できない値は欠けた欄として扱う。
function requiredScalarText(value: unknown): string {
  if (value === undefined) return 'undefined';
  if (value === null) return 'null';
  return scalarText(value) ?? 'undefined';
}

// ?? の意味を保ちながら文字列化する。null / undefined や文字列化できない値は undefined を返す。
function stringField(record: Record<string, unknown>, key: string): string | undefined {
  return scalarText(record[key]);
}

// 配列の要素をレコードとして取り出す。配列でなければ空の一覧にする。
function childRecords(record: Record<string, unknown>, key: string): Record<string, unknown>[] {
  const raw = record[key];
  return Array.isArray(raw) ? raw.map((item: unknown) => asRecord(item)) : [];
}

// CVSS v3 の基準値を返す。無ければ null（値を作らない）。
// 有効な範囲は有限の [0, 10] のみとし、範囲外・NaN・Infinity は次の出典へ進む。
export function pickCvssV3(cvss: unknown): number | null {
  if (!isRecord(cvss)) return null;
  const others = Object.keys(cvss).filter((source) => !CVSS_PREFERRED.includes(source));
  for (const source of [...CVSS_PREFERRED, ...others]) {
    const entry = cvss[source];
    const score = isRecord(entry) ? entry['V3Score'] : undefined;
    if (typeof score === 'number' && Number.isFinite(score) && score >= 0 && score <= 10) return score;
  }
  return null;
}

// FixedVersion（">=4.17.19"、"1.2.6, 0.2.4" など）を助言の文にする。
export function remediationText(pkgName: unknown, fixedVersion: unknown): string {
  const versions = (scalarText(fixedVersion) ?? '')
    .split(',')
    .map((v) => v.trim().replace(/^>=\s*/, ''))
    .filter(Boolean);
  const [firstVersion, secondVersion] = versions;
  if (firstVersion === undefined) return '修正版は未確認';
  const pkgText = requiredScalarText(pkgName);
  if (secondVersion === undefined) return `${pkgText} を ${firstVersion} 以上へ更新`;
  return `${pkgText} を ${versions.join('、')} のいずれかの修正版へ更新`;
}

export function trivyDedupeKey({ pkgName, installedVersion, vulnerabilityId }: TrivyDedupeKeyInput): string {
  return `dep|${requiredScalarText(pkgName)}|${requiredScalarText(installedVersion)}|${requiredScalarText(vulnerabilityId)}`;
}

function sourceLabel(version: unknown): string {
  const text = scalarText(version) ?? '';
  return /^trivy\b/i.test(text) ? text : `trivy ${text}`.trim();
}

export function normalizeTrivy(report: unknown, meta: TrivyMeta = {}): Finding[] {
  const out: Finding[] = [];
  const reportRecord = asRecord(report);
  for (const result of childRecords(reportRecord, 'Results')) {
    const target = stringField(result, 'Target') ?? '';
    for (const v of childRecords(result, 'Vulnerabilities')) {
      const id = stringField(v, 'VulnerabilityID') ?? '';
      // 従来のテンプレートリテラルと同じ文字列化にする（欠けた欄や文字列化できない値は "undefined" になる）。
      const pkgName = requiredScalarText(v['PkgName']);
      const installedVersion = requiredScalarText(v['InstalledVersion']);
      const titleText = stringField(v, 'Title');
      const severity = stringField(v, 'Severity');
      out.push(
        makeFinding({
          tool: 'trivy',
          source: sourceLabel(meta.version),
          ...(meta.mode !== undefined ? { mode: meta.mode } : {}),
          category: 'dependency',
          title: `${pkgName} ${installedVersion}: ${id}`,
          ...(severity !== undefined ? { severity } : {}),
          target,
          evidence: titleText !== undefined && titleText !== '' ? titleText : (stringField(v, 'Description') ?? ''),
          confidence: CONFIDENCE.estimated,
          cve: CVE_ID.test(id) ? [id] : [],
          cvss: pickCvssV3(v['CVSS']),
          remediation: remediationText(pkgName, stringField(v, 'FixedVersion')),
          dedupe_key: trivyDedupeKey({ pkgName, installedVersion, vulnerabilityId: id }),
        }),
      );
    }
  }
  return out;
}
