// testssl.sh の JSON（--jsonfile の配列）を指摘へ変換する。所有：A3（Trivy・testssl・Retire.js）。
// 形式は securi/tools/testssl.sh の fileout_json_finding に従う：要素は文字列の値を持ち、cve・cwe は値が空ならキーごと無い。
// OK・DEBUG は所見から除き、走査状態と処理上の警告は未確認として集約する。
// 設定値そのものは決定的に読めるので、確度は「確認済み」。
// Finding / FindingInput などは normalize/common.mts（元の型は ../web-types.mts）から
// 直接 import する（実行時 import は './common.mjs' のまま。NodeNext では common.mts へ解決される）。
// 従来の局所名（ConfidenceLabel / MakeFindingInput）は共通型への別名として残す。
import { CONFIDENCE, makeFinding, short } from './common.mjs';
import type { Confidence, Finding, FindingInput, FindingSeverity } from './common.mjs';

export type { Confidence as ConfidenceLabel, Finding, FindingInput as MakeFindingInput, FindingSeverity };

/** 走査の状態。 */
export type TestsslScanState = 'completed' | 'interrupted' | 'unknown' | 'empty';

/**
 * 走査の状態。scanSeconds は完了したときだけ値を持ち、
 * reasons / localWarnings は呼び出し側の形に合わせて任意とする
 * （このモジュールの返却値は常に3欄とも持つ）。
 */
export interface TestsslScanStatus {
  readonly state: TestsslScanState;
  readonly scanSeconds?: number;
  readonly reasons?: readonly string[];
  readonly localWarnings?: readonly string[];
}

/** normalizeTestssl の付加情報。version は sourceLabel が文字列へ寄せる。 */
export interface TestsslNormalizeMeta {
  readonly version?: unknown;
  readonly mode?: string;
  readonly target?: string;
}

// testssl の深刻度表記から指摘の深刻度への対応。WARN は設定警告のときだけ指摘になり、値自体は low。
const SEVERITY_MAP = Object.freeze({
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
  WARN: 'low',
  INFO: 'info',
} as const satisfies Record<string, FindingSeverity>);

type TestsslSeverityKey = keyof typeof SEVERITY_MAP;

const CVE_ID = /^CVE-\d{4}-\d+$/;
const LOCAL_ID = /^(engine_problem|cmdline_.*|clientProblem\d*|old_fart|too_old_openssl|hostname_problem)$/;
const STATUS_IDS: ReadonlySet<string> = new Set(['scanTime', 'scanProblem']);
const PROTOCOL_ID = /^(SSLv[23]|TLS1(?:_[123])?)$/;

// JSON 由来の要素だけが対象（関数要素は来ない）ため、オブジェクト判定で元の entry?.id と等価になる。
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function rawField(entry: unknown, field: string): unknown {
  return isRecord(entry) ? entry[field] : undefined;
}

// 文字列だけを採用する（testssl の欄は文字列が契約）。数値・配列・オブジェクトを
// String() で寄せると、深刻度 ["HIGH"] のような不正な値まで確認済みの指摘になり得るため、空に寄せる。
function textValue(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

/** id が空でない文字列であることまで検証した要素。残りの欄は検証せず生値のまま持つ。 */
interface ValidTestsslEntry {
  readonly id: string;
  readonly severity: unknown;
  readonly finding: unknown;
  readonly cve: unknown;
}

function validEntry(entry: unknown): ValidTestsslEntry | null {
  if (!isRecord(entry)) return null;
  const id: unknown = entry['id'];
  if (typeof id !== 'string' || id === '') return null;
  return { id, severity: entry['severity'], finding: entry['finding'], cve: entry['cve'] };
}

function isSeverityKey(value: string): value is TestsslSeverityKey {
  return Object.hasOwn(SEVERITY_MAP, value);
}

function isSettingWarning(entry: ValidTestsslEntry): boolean {
  const finding = textValue(entry.finding);
  // testssl.sh: cipher_pref_check / server cipher order output, and
  // protocol checks' explicit STARTTLS downgrade branch.
  return (entry.id === 'cipher_order' && /^(?:no server order(?:, thus listed by this program)?|not a server cipher order(?: for TLS 1\.3)? configured)$/i.test(finding))
    || (PROTOCOL_ID.test(entry.id) && /^(?:SSL|TLS) downgraded to STARTTLS plaintext$/.test(finding));
}

function warningReasons(entry: unknown): string[] {
  const valid = validEntry(entry);
  if (!valid) return ['判定不能: 不正な結果項目'];
  const severity = severityOf(valid);
  if (STATUS_IDS.has(valid.id) || severity === 'OK' || severity === 'DEBUG' || severity === 'FATAL') return [];
  if (severity === 'WARN') {
    if (isSettingWarning(valid)) return [];
    // testssl.sh の HTTP ヘッダー取得が失敗する際の固定文言。
    const httpRequestFailed = valid.id === 'HTTP_status_code' && valid.finding === 'HTTP header request failed';
    const kind = isLocalWarning(valid) || httpRequestFailed ? '診断処理の問題' : '判定不能';
    return [short(`${kind}: ${valid.id} — ${textValue(valid.finding)}`, 200)];
  }
  return isSeverityKey(severity) ? [] : [short(`判定不能: ${valid.id} の深刻度 ${severity || 'なし'}`, 200)];
}

export function isLocalWarning(entry: unknown): boolean {
  return LOCAL_ID.test(textValue(rawField(entry, 'id')));
}

function severityOf(entry: unknown): string {
  return textValue(rawField(entry, 'severity')).toUpperCase();
}

function cveList(value: unknown): string[] {
  return textValue(value).split(/\s+/).filter((c) => CVE_ID.test(c));
}

function sourceLabel(version: unknown): string {
  const text = textValue(version);
  return /^testssl\b/i.test(text) ? text : `testssl.sh ${text}`.trim();
}

function problemLabel(entry: unknown): string {
  const finding = textValue(rawField(entry, 'finding'));
  if (finding !== '') return finding;
  const id = textValue(rawField(entry, 'id'));
  return id !== '' ? id : 'FATAL';
}

// 実行の状態を返す。state は次のいずれか：
// - completed：完了の印（scanTime の秒数）があり、FATAL も中断も無い。
// - interrupted：FATAL（scanProblem）があるか、scanTime が "Scan interrupted"。この結果は不完全。
// - unknown：完了の印も中断の印も無い。
// - empty：配列でない、または空。
export function testsslScanStatus(entries: unknown): TestsslScanStatus {
  if (!Array.isArray(entries) || entries.length === 0) {
    return { state: 'empty', reasons: ['JSON の結果がない'], localWarnings: [] };
  }
  const list: readonly unknown[] = entries;
  const localWarnings = list.filter(isLocalWarning).map((e) => textValue(rawField(e, 'id')));
  const problems = list
    .filter((e) => severityOf(e) === 'FATAL' || rawField(e, 'id') === 'scanProblem')
    .map((e) => short(problemLabel(e), 160));
  const interrupted = list.some((e) => rawField(e, 'id') === 'scanTime' && /scan interrupted/i.test(textValue(rawField(e, 'finding'))));
  if (problems.length > 0 || interrupted) {
    return { state: 'interrupted', reasons: [...problems, ...(interrupted ? ['Scan interrupted'] : [])], localWarnings };
  }
  const timed = list.find((e) => rawField(e, 'id') === 'scanTime' && /^\d+$/.test(textValue(rawField(e, 'finding'))));
  if (timed === undefined) return { state: 'unknown', reasons: ['完了の印（scanTime）がない'], localWarnings };
  return { state: 'completed', scanSeconds: Number(textValue(rawField(timed, 'finding'))), reasons: [], localWarnings };
}

export function normalizeTestssl(entries: unknown, meta: TestsslNormalizeMeta = {}): Finding[] {
  const list: readonly unknown[] = Array.isArray(entries) ? entries : [];
  const out: Finding[] = [];
  for (const raw of list) {
    const e = validEntry(raw);
    if (!e) continue;
    if (STATUS_IDS.has(e.id) || isLocalWarning(e)) continue;
    const sev = severityOf(e);
    if (!isSeverityKey(sev)) continue;
    if (sev === 'WARN' && !isSettingWarning(e)) continue;
    out.push(
      makeFinding({
        tool: 'testssl',
        source: sourceLabel(meta.version),
        ...(meta.mode !== undefined ? { mode: meta.mode } : {}),
        category: 'tls',
        title: `${e.id}: ${short(textValue(e.finding), 120)}`,
        severity: SEVERITY_MAP[sev],
        target: meta.target ?? '',
        evidence: textValue(e.finding),
        confidence: CONFIDENCE.confirmed,
        cve: cveList(e.cve),
        dedupe_key: `tls|${e.id}`,
      }),
    );
  }
  // 走査の完了と個々の検査結果は別に扱う。未確認項目を対象の弱い設定として数えない。
  const status = testsslScanStatus(list);
  const exceptions = [...new Set(list.flatMap(warningReasons))];
  if (status.state !== 'completed' || exceptions.length) {
    const title: Record<TestsslScanState, string> = {
      interrupted: '中断',
      empty: '結果なし',
      unknown: '完了を確認できない',
      completed: '一部の結果が未確認',
    };
    out.push(
      makeFinding({
        tool: 'testssl',
        source: sourceLabel(meta.version),
        ...(meta.mode !== undefined ? { mode: meta.mode } : {}),
        category: 'tls',
        title: `実行の状態：${title[status.state]}`,
        severity: 'info',
        target: meta.target ?? '',
        evidence: [...(status.reasons ?? []), ...exceptions].join('。'),
        confidence: CONFIDENCE.unverified,
        dedupe_key: 'tls|scan-status',
      }),
    );
  }
  return out;
}
