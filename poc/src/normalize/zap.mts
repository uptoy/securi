// ZAP の traditional-json（site の alerts）を指摘へ変換する。riskcode は 0（情報）〜3（高）。
// 信頼度は ZAP の値（0 誤検知、1 低、2 中、3 高、4 利用者が確認）。0 は ZAP 自身が誤検知と判定したので指摘にしない。
// 箇所（instances）ごとに指摘にする。最初の 1 箇所だけにすると、他の箇所の対象と証拠を失う（R7-8）。
// 所有：A2（ZAP・Nikto）。
//
// 型付けメモ:
// - report は未信頼の ZAP JSON として unknown で受け、実行時に絞ってから使う（境界の検証）。
//   文字列欄は文字列・数値・論理値・bigint だけを文字列化し、オブジェクトや配列は欠けた欄として扱う
//   （"[object Object]" を作らない）。欠けた欄は従来の ?? による既定値と同じ扱いに寄せる。
//   ただし対象（target）は文字列だけを採用する（従来は真値の非文字列もそのまま渡った）。
// - Finding / FindingInput は normalize/common.mts（元の型は ../web-types.mts）から import する。
//   実行時 import は './common.mjs' のまま（NodeNext の型解決で common.mts へ解決される）。
//   従来の局所名（Severity / ConfidenceLabel / MakeFindingInput）は共通型への別名として残す。
import { CONFIDENCE, classifyText, makeFinding } from './common.mjs';
import type { Confidence, Finding, FindingInput, FindingSeverity } from './common.mjs';

export type { Confidence as ConfidenceLabel, Finding, FindingInput as MakeFindingInput, FindingSeverity as Severity };

/** normalizeZap の meta（呼び出し側が渡す診断条件）。target は省略できる。 */
export interface ZapMeta {
  readonly mode: string;
  readonly version: string;
  readonly target?: string;
}

const ZAP_RISK: Readonly<Record<string, FindingSeverity>> = Object.freeze({
  0: 'info',
  1: 'low',
  2: 'medium',
  3: 'high',
} satisfies Record<string, FindingSeverity>);
const ZAP_CONFIDENCE_LABEL: Readonly<Record<string, string>> = Object.freeze({
  1: '低',
  2: '中',
  3: '高',
  4: '利用者が確認',
} satisfies Record<string, string>);
const ZAP_FALSE_POSITIVE = '0';

// 文字列・数値・論理値・bigint だけを文字列にする。オブジェクトや配列は undefined にし、"[object Object]" を作らない（fail-closed）。
function scalarText(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  return undefined;
}

// ZAP の説明文は HTML を含む（solution など）。報告書に出す前に文字だけにする。
function stripHtml(text: unknown): string {
  return (scalarText(text) ?? '')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/g, ' ')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&')
    .replace(/\s+([.,;:])/g, '$1')
    .replace(/\s+/g, ' ')
    .trim();
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// レコードでなければ空のレコードとして扱う（従来の *.alerts 等の未定義参照と同じ結果にする）。
function asRecord(value: unknown): Record<string, unknown> {
  return isRecord(value) ? value : {};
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

// instances?.length の意味を unknown でも保つ（文字列・配列・length を持つオブジェクト）。
function lengthField(value: unknown): unknown {
  if (Array.isArray(value) || typeof value === 'string') return value.length;
  if (isRecord(value)) return value['length'];
  return undefined;
}

// 最初にある空でない文字列を採る（従来の || による対象の決定に対応する）。
function firstNonEmptyString(values: readonly unknown[]): string {
  for (const value of values) {
    if (typeof value === 'string' && value !== '') return value;
  }
  return '';
}

function severityOf(riskcode: unknown): FindingSeverity {
  const key = scalarText(riskcode) ?? '';
  return Object.hasOwn(ZAP_RISK, key) ? ZAP_RISK[key] ?? 'info' : 'info';
}

function confidenceLabelOf(confidence: string): string {
  return Object.hasOwn(ZAP_CONFIDENCE_LABEL, confidence) ? ZAP_CONFIDENCE_LABEL[confidence] ?? '不明' : '不明';
}

// 指摘は instances ごとに作る。instances が空か配列でないときは 1 件だけ（対象は site 名などに寄る）。
function instancesOf(alert: Record<string, unknown>): Record<string, unknown>[] {
  const raw = alert['instances'];
  if (Array.isArray(raw) && raw.length > 0) {
    return raw.map((instance: unknown) => asRecord(instance));
  }
  return [{}];
}

export function normalizeZap(report: unknown, meta: ZapMeta): Finding[] {
  const out: Finding[] = [];
  const reportRecord = asRecord(report);
  const reportVersion = stringField(reportRecord, '@version');
  for (const site of childRecords(reportRecord, 'site')) {
    const siteName = site['@name'];
    for (const alert of childRecords(site, 'alerts')) {
      const confidence = scalarText(alert['confidence']) ?? '?';
      if (confidence === ZAP_FALSE_POSITIVE) continue;
      const name = stringField(alert, 'name') ?? stringField(alert, 'alert') ?? 'ZAP alert';
      const count: unknown = alert['count'] ?? lengthField(alert['instances']) ?? 0;
      const label = confidenceLabelOf(confidence);
      const cweText = stringField(alert, 'cweid') ?? '';
      const severity = severityOf(alert['riskcode']);
      const remediation = stripHtml(alert['solution']);
      const source = `zap ${reportVersion ?? meta.version}`;
      for (const instance of instancesOf(alert)) {
        const paramText = scalarText(instance['param']);
        const param = paramText !== undefined && paramText !== '' ? `[param: ${paramText}] ` : '';
        out.push(
          makeFinding({
            tool: 'zap',
            source,
            mode: meta.mode,
            category: classifyText(`${name} ${cweText}`),
            title: name,
            severity,
            target: firstNonEmptyString([instance['uri'], siteName, meta.target]),
            evidence: `${param}${stripHtml(instance['evidence'])}（件数 ${scalarText(count) ?? '?'}、ZAP の信頼度 ${confidence}（${label}））`,
            confidence: CONFIDENCE.estimated,
            remediation,
          }),
        );
      }
    }
  }
  return out;
}
