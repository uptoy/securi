// Wapiti の JSON レポートを指摘へ変換する。所有：A1（Nuclei・Wapiti）。
// vulnerabilities だけを指摘にする。anomalies（エラーやタイムアウトの記録）と additionals（情報の一覧）は指摘にしない。
//
// 型付けメモ:
// - report は未信頼の Wapiti JSON として unknown で受け、実行時に絞ってから使う（境界の検証）。
//   欠けた欄や想定外の型は、従来の ?? による既定値と同じ扱いに寄せる。
//   文字列欄（版・対象・説明など）は String で文字列化する（従来のテンプレート文字列化と同じ結果になる）。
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

// ?? の意味を保ちながら文字列化する。null / undefined のときだけ undefined を返す。
function stringField(record: Record<string, unknown>, key: string): string | undefined {
  const value = record[key];
  return value === undefined || value === null ? undefined : String(value);
}

function severityOf(level: unknown): FindingSeverity {
  const key = String(level);
  return Object.hasOwn(WAPITI_LEVEL, key) ? WAPITI_LEVEL[key] ?? 'info' : 'info';
}

// 送った要求の 1 行目（メソッド・経路・クエリ）だけを取る。ヘッダは取らない（Cookie や認証の値を証拠に残さないため）。
function requestLineOf(httpRequest: unknown): string {
  return (String(httpRequest ?? '').split(/\r?\n/, 1)[0] ?? '').trim();
}

// 証拠：Wapiti の説明文、対象のパラメータ、送った要求の 1 行目。
function evidenceOf(item: Record<string, unknown>): string {
  const parameter: unknown = item['parameter'];
  const param = parameter ? ` [param: ${String(parameter)}]` : '';
  const request = requestLineOf(item['http_request']);
  return `${stringField(item, 'info') ?? ''}${param}${request ? ` 要求: ${request}` : ''}`;
}

// 版の文字列は「wapiti 3.2.3」の形にそろえる（Nuclei と同じ小文字の接頭辞。二重の接頭辞を作らない）。
function sourceOf(infos: Record<string, unknown>, meta: WapitiMeta): string {
  const rest = String(stringField(infos, 'version') ?? meta.version ?? '').trim().replace(/^wapiti\s*/i, '');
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
      const itemPath: unknown = item['path'];
      out.push(
        makeFinding({
          tool: 'wapiti',
          source,
          mode: meta.mode,
          category: classifyText(`${name} ${stringField(item, 'module') ?? ''} ${stringField(item, 'info') ?? ''}`),
          title: name,
          severity: severityOf(item['level']),
          target: joinTarget(base, itemPath ? String(itemPath) : ''),
          evidence: evidenceOf(item),
          confidence: CONFIDENCE.estimated,
          remediation: remediationOf(classifications, name),
        }),
      );
    }
  }
  return out;
}
