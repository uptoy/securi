// Wapiti の JSON レポートを指摘へ変換する。所有：A1（Nuclei・Wapiti）。
// vulnerabilities だけを指摘にする。anomalies（エラーやタイムアウトの記録）と additionals（情報の一覧）は指摘にしない。
//
// 型付けメモ:
// - report は未信頼の Wapiti JSON として unknown で受け、実行時に絞ってから使う（境界の検証）。
//   欠けた欄や想定外の型は、従来の ?? による既定値と同じ扱いに寄せる。
//   文字列欄（版・対象・説明など）は文字列・数値・論理値・bigint だけを文字列化する。
//   オブジェクトや配列は “[object Object]” のような既定の文字列化を残さず、欠けた欄として扱う。
//   report 自体や vulnerabilities がレコードでなければ 0 件にする（従来は例外になったり文字列を反復したりした）。
// - Finding / FindingSeverity は normalize/common.mts（元の型は ../web-types.mts）から import する。
//   実行時 import は './common.mjs' のまま（NodeNext の型解決で common.mts へ解決される）。
import { makeFinding, classifyText, CONFIDENCE, joinTarget } from './common.mjs';
import type { Finding, FindingSeverity } from './common.mjs';

export type { Finding };

/** normalizeWapiti の meta（呼び出し側が渡す診断条件）。target は省略できる。 */
export interface WapitiMeta {
  readonly mode: string;
  readonly version: string;
  readonly target?: string;
}

// Wapiti の level（wapitiCore/language/vulnerability.py の定数。3.2.3 で確認：INFO=0 … CRITICAL=4）。
// 定数の外の値は info に寄せる。
const WAPITI_LEVEL: Readonly<Record<string, FindingSeverity>> = Object.freeze({
  0: 'info',
  1: 'low',
  2: 'medium',
  3: 'high',
  4: 'critical',
} satisfies Record<string, FindingSeverity>);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// レコードでなければ空のレコードとして扱う（従来の *.infos 等の参照と同じ結果にする）。
function asRecord(value: unknown): Record<string, unknown> {
  return isRecord(value) ? value : {};
}

// 文字列化できるスカラーだけを文字列にする。それ以外（オブジェクト・配列・関数など）は undefined。
function scalarText(value: unknown): string | undefined {
  return typeof value === 'string' ||
    typeof value === 'number' ||
    typeof value === 'boolean' ||
    typeof value === 'bigint'
    ? String(value)
    : undefined;
}

// ?? の意味を保ちながら文字列化する。null / undefined や文字列化できない値は undefined を返す。
function stringField(record: Record<string, unknown>, key: string): string | undefined {
  return scalarText(record[key]);
}

function severityOf(level: unknown): FindingSeverity {
  const key = scalarText(level) ?? '';
  return Object.hasOwn(WAPITI_LEVEL, key) ? WAPITI_LEVEL[key] ?? 'info' : 'info';
}

// 送った要求の 1 行目（メソッド・経路・クエリ）だけを取る。ヘッダは取らない（Cookie や認証の値を証拠に残さないため）。
function requestLineOf(httpRequest: unknown): string {
  return ((scalarText(httpRequest) ?? '').split(/\r?\n/, 1)[0] ?? '').trim();
}

// 証拠：Wapiti の説明文、対象のパラメータ、送った要求の 1 行目。
function evidenceOf(item: Record<string, unknown>): string {
  const paramText = stringField(item, 'parameter');
  const param = paramText !== undefined && paramText !== '' ? ` [param: ${paramText}]` : '';
  const request = requestLineOf(item['http_request']);
  return `${stringField(item, 'info') ?? ''}${param}${request ? ` 要求: ${request}` : ''}`;
}

// 版の文字列は「wapiti 3.2.3」の形にそろえる（Nuclei と同じ小文字の接頭辞。二重の接頭辞を作らない）。
function sourceOf(infos: Record<string, unknown>, meta: WapitiMeta): string {
  // meta.version は型では string だが、JS 呼び出し側（lab-normalize-bridge の metaOf）が
  // undefined を渡しうるため unknown として受け、欠けたときは空文字に寄せる。
  const metaVersion: unknown = meta.version;
  const rest = (stringField(infos, 'version') ?? scalarText(metaVersion) ?? '').trim().replace(/^wapiti\s*/i, '');
  return `wapiti ${rest}`.trim();
}

// 対処（classifications の sol）。分類が無いときは従来どおり空文字にする。
function remediationOf(classifications: Record<string, unknown>, name: string): string {
  const entry = classifications[name];
  if (!isRecord(entry)) return '';
  return stringField(entry, 'sol') ?? '';
}

export function normalizeWapiti(report: unknown, meta: WapitiMeta): Finding[] {
  const reportRecord = asRecord(report);
  const infos = asRecord(reportRecord['infos']);
  const base = stringField(infos, 'target') ?? meta.target ?? '';
  const source = sourceOf(infos, meta);
  const vulnerabilities: Record<string, unknown> = isRecord(reportRecord['vulnerabilities'])
    ? reportRecord['vulnerabilities']
    : {};
  const classifications = asRecord(reportRecord['classifications']);
  const out: Finding[] = [];
  for (const [name, itemsRaw] of Object.entries(vulnerabilities)) {
    const items: Record<string, unknown>[] = Array.isArray(itemsRaw)
      ? itemsRaw.map((item: unknown) => asRecord(item))
      : [];
    for (const item of items) {
      out.push(
        makeFinding({
          tool: 'wapiti',
          source,
          mode: meta.mode,
          category: classifyText(`${name} ${stringField(item, 'module') ?? ''} ${stringField(item, 'info') ?? ''}`),
          title: name,
          severity: severityOf(item['level']),
          target: joinTarget(base, stringField(item, 'path') ?? ''),
          evidence: evidenceOf(item),
          confidence: CONFIDENCE.estimated,
          remediation: remediationOf(classifications, name),
        }),
      );
    }
  }
  return out;
}
