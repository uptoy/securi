// Nikto の JSON（ホストごとの配列）を指摘へ変換する。
// FAIL は接続などで検査できなかった記録なので指摘にせず、niktoErrors で別に返す（黙って捨てない）。
// 同じ検査 ID でも文面が違えば別の指摘にする。Nikto は一つの検査 ID で複数の項目を出す（013587 はヘッダ欠落の複数項目）。
// 所有：A2（ZAP・Nikto）。
//
// 型付けメモ:
// - reports は未信頼の Nikto JSON として unknown で受け、実行時に絞ってから使う（境界の検証）。
//   欠けた欄や想定外の型は、従来の ?? による既定値と同じ扱いに寄せる。
// - testssl.mts と同じく局所構造型と値の再束縛でシグネチャを固定する（common.mts /
//   web-types.mts の型に揃えてある）。common.mts の型を直接使う形へは呼び出し側の統一方針で差し替えること。
import { CONFIDENCE as CONFIDENCE_JS, classifyText as classifyTextJs, joinTarget as joinTargetJs, makeFinding as makeFindingJs, pathOf as pathOfJs, short as shortJs } from './common.mjs';

/** 深刻度。normalize/common.mjs の SEVERITIES と同じ値域。 */
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

/** 確度ラベル。normalize/common.mjs の CONFIDENCE の値。 */
export type ConfidenceLabel = '確認済み' | '推定' | '未確認';

/**
 * makeFinding の入力形（common.mjs の makeFinding が読む欄だけを写す）。
 * どの欄も省略でき、省略時の既定値は makeFinding 側が決める。
 */
export interface MakeFindingInput {
  readonly tool?: string;
  readonly source?: string;
  readonly mode?: string;
  readonly category?: string;
  readonly title?: string;
  readonly severity?: string | number;
  readonly target?: string;
  readonly evidence?: string;
  readonly confidence?: ConfidenceLabel;
  readonly cve?: readonly string[];
  readonly cvss?: number | null;
  readonly remediation?: string;
  readonly dedupe_key?: string;
  readonly component?: string;
}

/**
 * makeFinding の出力形（common.mjs の makeFinding の戻り値を写す）。
 * severity は normalizeSeverity 適用後の値、confidence は CONFIDENCE のラベルを想定する。
 */
export interface Finding {
  readonly id: string;
  readonly tool: string;
  readonly source: string;
  readonly mode: string;
  readonly category: string;
  readonly title: string;
  readonly severity: Severity;
  readonly target: string;
  readonly evidence: string;
  readonly confidence: ConfidenceLabel;
  readonly cve: readonly string[];
  readonly cvss: number | null;
  readonly kev: boolean;
  readonly remediation: string;
  readonly dedupe_key: string;
  readonly sources: readonly string[];
}

interface ConfidenceMap {
  readonly confirmed: '確認済み';
  readonly estimated: '推定';
  readonly unverified: '未確認';
}

type MakeFindingFn = (input: MakeFindingInput) => Finding;
type ClassifyTextFn = (text: unknown) => string;
type JoinTargetFn = (base: string | undefined, path: string | undefined) => string;
type PathOfFn = (url: string) => string;
type ShortFn = (text: unknown, limit?: number) => string;

const CONFIDENCE: ConfidenceMap = CONFIDENCE_JS;
const classifyText: ClassifyTextFn = classifyTextJs;
const joinTarget: JoinTargetFn = joinTargetJs;
const makeFinding: MakeFindingFn = makeFindingJs;
const pathOf: PathOfFn = pathOfJs;
const short: ShortFn = shortJs;

/** normalizeNikto の meta（呼び出し側が渡す診断条件）。target は省略できる。 */
export interface NiktoMeta {
  readonly mode: string;
  readonly version: string;
  readonly target?: string;
}

/**
 * FAIL 記録（接続などで検査できなかったもの）。
 * 欠落時の既定は従来の ?? と同じく、host / msg / port とも空文字にする。
 */
export interface NiktoError {
  readonly host: string;
  readonly port: string | number;
  readonly msg: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// レコードでなければ空のレコードとして扱う（従来の *.vulnerabilities 等の未定義参照と同じ結果にする）。
function asRecord(value: unknown): Record<string, unknown> {
  return isRecord(value) ? value : {};
}

// 文字列・数値・真理値・bigint だけを文字列にする。オブジェクトや配列は undefined にし、"[object Object]" を作らない。
function scalarText(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  return undefined;
}

// ?? の意味を保ちながら文字列化する。null / undefined や文字列化できない値は undefined を返す。
function stringField(record: Record<string, unknown>, key: string): string | undefined {
  return scalarText(record[key]);
}

// 配列の要素をレコードとして取り出す。配列でなければ空の一覧にする。
function recordList(value: unknown): Record<string, unknown>[] {
  return Array.isArray(value) ? value.map((item: unknown) => asRecord(item)) : [];
}

// port は文字列・数値のまま保つ（従来の ?? '' と同じ）。それ以外は空文字にする。
function portField(value: unknown): string | number {
  return typeof value === 'string' || typeof value === 'number' ? value : '';
}

export function niktoErrors(reports: unknown): NiktoError[] {
  const out: NiktoError[] = [];
  for (const host of recordList(reports)) {
    for (const v of recordList(host['vulnerabilities'])) {
      if (stringField(v, 'id') === 'FAIL') {
        out.push({
          host: stringField(host, 'host') ?? '',
          port: portField(host['port']),
          msg: stringField(v, 'msg') ?? '',
        });
      }
    }
  }
  return out;
}

// 文面の比較に使う鍵（英数字だけ、小文字、長さを制限）。
function messageKey(msg: unknown): string {
  return (scalarText(msg) ?? '').toLowerCase().replace(/[^a-z0-9]+/g, '').slice(0, 120);
}

export function normalizeNikto(reports: unknown, meta: NiktoMeta): Finding[] {
  const out: Finding[] = [];
  for (const host of recordList(reports)) {
    for (const v of recordList(host['vulnerabilities'])) {
      const id = stringField(v, 'id') ?? '';
      if (id === 'FAIL') continue;
      const msg = stringField(v, 'msg') ?? '';
      const target: string = joinTarget(scalarText(meta.target), stringField(v, 'url') ?? '');
      out.push(
        makeFinding({
          tool: 'nikto',
          source: `nikto ${scalarText(meta.version) ?? ''}`,
          mode: scalarText(meta.mode) ?? '',
          category: classifyText(msg),
          title: `Nikto ${id}: ${short(msg, 120)}`,
          severity: 'info',
          target,
          evidence: msg,
          confidence: CONFIDENCE.estimated,
          dedupe_key: `nikto|${id}|${pathOf(target)}|${messageKey(msg)}`,
        }),
      );
    }
  }
  return out;
}
