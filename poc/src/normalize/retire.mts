// Retire.js の結果（data の中の results）を指摘へ変換する。脆弱性の付いた検出だけを指摘にする。
// 版の無い検出は脆弱性と照合できないので指摘にしない（評価側で「版不明」として扱う）。
// 所有：A3（Trivy・testssl・Retire.js）。
//
// 型付けメモ:
// - report は未信頼の Retire.js JSON として unknown で受け、実行時に絞ってから使う（境界の検証）。
//   欠けた欄や想定外の型は、従来の ?? による既定値と同じ扱いに寄せる。
//   ただし対象（target）と CVE は文字列だけを採用する（従来は真値の非文字列や入れ子の配列もそのまま渡った）。
//   対象が文字列で得られない指摘は、捨てずに空の対象で未確認にする。
//   data / results / vulnerabilities が配列でなければ 0 件にする（従来は反復できない値で例外になった）。
// - Finding / makeFinding / CONFIDENCE は着地済みの normalize/common.mts から取る
//   （実行時 import は './common.mjs' のまま。NodeNext では common.mts へ解決される）。
// - @types/node が無いため node:path は直接 import せず、probe.mts と同じく
//   動的読込で絞る（下のモジュール初期化を参照）。
import { CONFIDENCE, makeFinding } from './common.mjs';
import type { Finding } from './common.mjs';

/** Retire.js の脆弱性に付く識別子（CVE は文字列・配列のどちらでも来る）。値は検証せず生値のまま持つ。 */
export interface RetireIdentifiers {
  readonly CVE?: unknown;
  readonly summary?: unknown;
  readonly githubID?: unknown;
  readonly [key: string]: unknown;
}

/** normalizeRetire の meta（呼び出し側が渡す診断条件）。version は sourceLabel が文字列へ寄せる。 */
export interface RetireMeta {
  readonly mode?: string;
  readonly version?: unknown;
  readonly target?: string;
  readonly urlByFile?: Readonly<Record<string, string>>;
}

/** retireDedupeKey の入力。値はテンプレートリテラルと同じ文字列化にする。 */
export interface RetireDedupeKeyInput {
  readonly component: unknown;
  readonly version: unknown;
  readonly cve: readonly string[];
  readonly identifiers?: RetireIdentifiers | null;
  readonly index: number;
}

interface RemediationInput {
  readonly component: string;
  readonly version: string;
  readonly below: unknown;
  readonly summary: string;
}

const CVE_ID = /^CVE-\d{4}-\d+$/;
const END_OF_LIFE = /end-of-life|no longer receiving/i;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// レコードでなければ空のレコードとして扱う（従来の *.data 等の未定義参照と同じ結果にする）。
function asRecord(value: unknown): Record<string, unknown> {
  return isRecord(value) ? value : {};
}

// @types/node が無いため、node:path は probe.mts と同じく動的読込で絞る。
// urlLookup は同期 API のため、読み込みはモジュール初期化時（top-level await）に行う。
type PathFunction = (path: string) => string;

/** node:path の basename / resolve（関数であるもの）を判定する型述語。 */
function isPathFunction(value: unknown): value is PathFunction {
  return typeof value === 'function';
}

const pathSpecifier: string = 'node:path';
const pathModule: unknown = await import(pathSpecifier);
const basenameValue: unknown = isRecord(pathModule) ? pathModule['basename'] : undefined;
const resolveValue: unknown = isRecord(pathModule) ? pathModule['resolve'] : undefined;
if (!isPathFunction(basenameValue) || !isPathFunction(resolveValue)) {
  throw new TypeError('node:path の basename / resolve を取得できませんでした');
}
const basename: PathFunction = basenameValue;
const resolve: PathFunction = resolveValue;

// 文字列・数値・論理値・bigint だけを文字列にする。オブジェクトや配列は undefined にし、"[object Object]" を作らない（fail-closed）。
function scalarText(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  return undefined;
}

// 必須の欄用。欠けた欄は従来のテンプレートと同じ "undefined"、null は "null" にし、
// 文字列化できない値（オブジェクト・配列等）は欠けた欄として扱う（trivy.mts の requiredScalarText と同じ）。
function requiredScalarText(value: unknown): string {
  if (value === undefined) return 'undefined';
  if (value === null) return 'null';
  return scalarText(value) ?? 'undefined';
}

// ?? の意味を保ちながら文字列化する。null / undefined と非スカラーのときは undefined を返す。
function stringField(record: Record<string, unknown>, key: string): string | undefined {
  return scalarText(record[key]);
}

// 配列の要素をレコードとして取り出す。配列でなければ空の一覧にする。
function childRecords(record: Record<string, unknown>, key: string): Record<string, unknown>[] {
  const raw = record[key];
  return Array.isArray(raw) ? raw.map((item: unknown) => asRecord(item)) : [];
}

export function cveIdsOf(identifiers: unknown): string[] {
  const raw: unknown = isRecord(identifiers) ? identifiers['CVE'] : undefined;
  const wrapped: unknown[] = [raw ?? []];
  const flattened: unknown[] = wrapped.flatMap((item: unknown): unknown[] => (Array.isArray(item) ? item : [item]));
  return flattened.filter((id: unknown): id is string => typeof id === 'string' && CVE_ID.test(id));
}

// 統合の鍵は（部品、版、脆弱性の ID）。CVE が無い項目は GitHub ID、それも無ければ要約、最後は順番で区別する。
export function retireDedupeKey(input: RetireDedupeKeyInput): string {
  const emptyInput: Partial<RetireDedupeKeyInput> = {};
  const { component, version, cve, identifiers, index } = isRecord(input) ? input : emptyInput;
  const firstCve: unknown = Array.isArray(cve) ? cve[0] : undefined;
  const identifiersRecord: Record<string, unknown> | undefined = isRecord(identifiers) ? identifiers : undefined;
  // 識別子はスカラーだけを採る。オブジェクト等は欠けた欄として次（要約・順番）へ寄せる。
  const id: string =
    scalarText(firstCve) ?? scalarText(identifiersRecord?.['githubID']) ?? scalarText(identifiersRecord?.['summary']) ?? `#${requiredScalarText(index)}`;
  return `dep|${requiredScalarText(component)}|${requiredScalarText(version)}|${id}`;
}

function remediationFor({ component, version, below, summary }: RemediationInput): string {
  if (END_OF_LIFE.test(summary)) return `${component} ${version} はサポートが終了している。サポートの続く版への移行を検討`;
  // below は版の文字列が契約。空でない文字列と有限の数値だけを採り、それ以外（オブジェクト等）は未確認にする。
  const belowText: string | undefined =
    typeof below === 'string' && below !== '' ? below
    : typeof below === 'number' && Number.isFinite(below) && below !== 0 ? String(below)
    : undefined;
  if (belowText !== undefined) return `${component} を ${belowText} 以上へ更新`;
  return '修正版は未確認';
}

function sourceLabel(version: unknown): string {
  const text = scalarText(version) ?? '';
  return /^retire\b/i.test(text) ? text : `retire ${text}`.trim();
}

// 相対パスと絶対パスの違いで対応を落とさないよう、両方を resolve して比べる。
// 対応表の値は文字列だけを採る（数値・オブジェクト・配列・null は落として次の候補に寄せる）。
function urlLookup(urlByFile: unknown = {}): (path: unknown) => string | undefined {
  const rawEntries: Array<readonly [string, unknown]> = isRecord(urlByFile) ? Object.entries(urlByFile) : [];
  const entries: Array<readonly [string, string]> = rawEntries.filter((entry): entry is readonly [string, string] => typeof entry[1] === 'string');
  const byPath = new Map(entries.map(([path, url]): readonly [string, string] => [resolve(path), url]));
  return (path: unknown): string | undefined => {
    if (typeof path !== 'string' || !path) return undefined;
    const url = byPath.get(resolve(path));
    return url !== undefined && url !== '' ? url : undefined;
  };
}

// meta.urlByFile（ローカルのパス → 取得元の URL）があれば、対象はその URL にする。無ければファイル名だけ。
export function normalizeRetire(report: unknown, meta: RetireMeta = {}): Finding[] {
  const out: Finding[] = [];
  const metaRecord: RetireMeta = isRecord(meta) ? meta : {};
  const urlOf = urlLookup(metaRecord.urlByFile);
  const reportRecord = asRecord(report);
  for (const file of childRecords(reportRecord, 'data')) {
    const filePath: unknown = file['file'];
    // 対象は文字列だけを採る（非文字列の meta.target は落として空に寄せる）。
    const metaTarget: string = typeof metaRecord.target === 'string' ? metaRecord.target : '';
    const target: string = urlOf(filePath) ?? (typeof filePath === 'string' && filePath ? basename(filePath) : metaTarget);
    // 対象が空の指摘は捨てずに未確認にする（版不明の検出と同じく、黙って「指摘なし」にしない）。
    const confidence = target ? CONFIDENCE.estimated : CONFIDENCE.unverified;
    for (const result of childRecords(file, 'results')) {
      const rawVersion: unknown = result['version'];
      const version: string = typeof rawVersion === 'string' ? rawVersion.trim() : '';
      // 従来のテンプレートリテラルと同じ文字列化にする（欠けた欄は "undefined"、null は "null"）。オブジェクト等は欠けた欄として扱う。
      const component: string = requiredScalarText(result['component']);
      for (const [index, vulnerability] of childRecords(result, 'vulnerabilities').entries()) {
        const identifiers = asRecord(vulnerability['identifiers']);
        const cve = cveIdsOf(identifiers);
        const summary: string = stringField(identifiers, 'summary') ?? '';
        const severity = stringField(vulnerability, 'severity');
        out.push(
          makeFinding({
            tool: 'retire',
            source: sourceLabel(reportRecord['version'] ?? metaRecord.version),
            ...(metaRecord.mode !== undefined ? { mode: metaRecord.mode } : {}),
            category: 'js-lib',
            title: `${component} ${version}`.trim(),
            ...(severity !== undefined ? { severity } : {}),
            target,
            evidence: `${component} ${version}（検出: ${stringField(result, 'detection') ?? '署名'}。${summary}）`,
            confidence,
            cve,
            remediation: remediationFor({ component, version, below: vulnerability['below'], summary }),
            dedupe_key: retireDedupeKey({ component, version, cve, identifiers, index }),
          }),
        );
      }
    }
  }
  return out;
}
