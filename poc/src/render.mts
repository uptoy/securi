// 報告書（内部用 HTML）と見込み向けの文章を作る。通信はしない。
// 見込み向けの文章には、等級・点数・CVSS・KEV を含めない（生成時に禁止語と数値を検査する）。
// 実行時動作は従来の render.mjs と同一に保つ。
// @types/node が無いため、未移行の evaluate.mjs（EVALUATION_METHOD）と
// 移行中の web-score.mjs（normalizeWebStatus / WEB_STATUS_LABELS）は
// 文字列指定子の動的読込で最小型に絞る（同期APIのため top-level await で
// 初期化時に読む。web-mail.mts と同じ作法）。移行済みの policy.mjs /
// normalize.mjs は実行時 import のまま使う。
import { lintProspectText } from './policy.mjs';
import { SEVERITIES } from './normalize.mjs';
import { compareSeverityDesc, isRecord, severityLabel } from './web-types.mjs';
import type { Finding, FindingSeverity, WebCheck, WebCheckStatus } from './web-types.mjs';

/** 評価の内訳（分野の counts。等級ごとの件数を esc で文字列化する）。 */
interface AreaCountsLike {
  readonly [key: string]: unknown;
}

/** 評価の1分野（renderSimpleReport が読む形）。 */
interface EvaluationAreaLike {
  readonly name: string;
  readonly grade: string;
  readonly counts?: AreaCountsLike;
}

/** 評価の1項目（renderSimpleReport / renderProspectText が読む形）。 */
interface EvaluationItemLike {
  readonly id: string;
  readonly label: string;
  readonly grade: string;
  readonly status?: unknown;
  readonly basis?: unknown;
  readonly scope?: unknown;
  readonly notChecked?: unknown;
  readonly source?: unknown;
  readonly radar?: unknown;
}

/** 総合の内訳（等級付き・未確認・対象外・参考の件数）。 */
interface CoverageLike {
  readonly graded: unknown;
  readonly unconfirmed: unknown;
  readonly notApplicable: unknown;
  readonly reference: unknown;
}

/** 簡易診断の評価結果（報告書が読む形）。 */
interface EvaluationLike {
  readonly overall: string;
  readonly overallStatus: string;
  readonly overallReasons?: readonly unknown[];
  readonly coverage?: CoverageLike;
  readonly areas: readonly EvaluationAreaLike[];
  readonly items: readonly EvaluationItemLike[];
  readonly references?: readonly { readonly label: unknown; readonly value: unknown }[];
}

/** 既存の HTTP Observatory 結果の参照形。 */
interface HoTestLike {
  readonly name: unknown;
  readonly pass?: unknown;
  readonly result: unknown;
}
interface HoReferenceLike {
  readonly tests?: readonly HoTestLike[];
  readonly error?: unknown;
  readonly responseDate?: unknown;
  readonly testsPassed?: unknown;
  readonly testsFailed?: unknown;
}

/** 通信ログの1行。 */
interface LogEntryLike {
  readonly at: unknown;
  readonly kind: unknown;
  readonly method: unknown;
  readonly target: unknown;
  readonly status: unknown;
  readonly bytes: unknown;
  readonly durationMs: unknown;
}

/** 実行ごとの通信・処理時間の記録（egressTable / timingsTable が読む形）。 */
interface EgressEntryLike {
  readonly remote: unknown;
  readonly samples: unknown;
  readonly loopback?: unknown;
}
interface RunLike {
  readonly label: unknown;
  readonly egress?: readonly EgressEntryLike[];
  readonly sampling?: { readonly failed?: number; readonly lastError?: unknown } | null;
  readonly version?: unknown;
  readonly durationMs?: unknown;
  readonly exitCode?: unknown;
  readonly timedOut?: unknown;
}

/** レーダーの1軸。 */
interface RadarAxisLike {
  readonly label: string;
  readonly grade: string;
}

/** normalizeWebStatus（web-score.mjs）の最小形。 */
type NormalizeWebStatusFn = (status: unknown) => WebCheckStatus;

const evaluateSpecifier: string = './evaluate.mjs';
const evaluateModule: unknown = await import(evaluateSpecifier);
const evaluationMethodValue: unknown = isRecord(evaluateModule) ? evaluateModule['EVALUATION_METHOD'] : undefined;
if (!isRecord(evaluationMethodValue)) {
  throw new TypeError('./evaluate.mjs の EVALUATION_METHOD を取得できませんでした');
}
const methodVersion: unknown = evaluationMethodValue['version'];
if (typeof methodVersion !== 'string') {
  throw new TypeError('./evaluate.mjs の EVALUATION_METHOD.version を取得できませんでした');
}
const methodRules: unknown = evaluationMethodValue['rules'];
if (!Array.isArray(methodRules) || !methodRules.every((rule: unknown): rule is string => typeof rule === 'string')) {
  throw new TypeError('./evaluate.mjs の EVALUATION_METHOD.rules を取得できませんでした');
}
const EVALUATION_METHOD: { readonly version: string; readonly rules: readonly string[] } = {
  version: methodVersion,
  rules: methodRules,
};

const webScoreSpecifier: string = './web-score.mjs';
const webScoreModule: unknown = await import(webScoreSpecifier);
const normalizeValue: unknown = isRecord(webScoreModule) ? webScoreModule['normalizeWebStatus'] : undefined;
if (typeof normalizeValue !== 'function') {
  throw new TypeError('./web-score.mjs の normalizeWebStatus を取得できませんでした');
}
const REQUIRED_STATUSES: readonly WebCheckStatus[] = ['observed', 'missing', 'review', 'unconfirmed', 'not-applicable'];
function isWebCheckStatus(value: unknown): value is WebCheckStatus {
  return typeof value === 'string' && REQUIRED_STATUSES.some((status: WebCheckStatus): boolean => status === value);
}
// 戻り値が既知の状態値でない関数は信用せず、未確認へ寄せる。
const normalizeWebStatus: NormalizeWebStatusFn = (status: unknown): WebCheckStatus => {
  const result: unknown = Reflect.apply(normalizeValue, undefined, [status]);
  return isWebCheckStatus(result) ? result : 'unconfirmed';
};
const webStatusLabelsValue: unknown = isRecord(webScoreModule) ? webScoreModule['WEB_STATUS_LABELS'] : undefined;
if (!isRecord(webStatusLabelsValue)) {
  throw new TypeError('./web-score.mjs の WEB_STATUS_LABELS を取得できませんでした');
}
function requiredWebStatusLabel(labels: Record<string, unknown>, status: WebCheckStatus): string {
  const label: unknown = labels[status];
  if (typeof label !== 'string') {
    throw new TypeError(`./web-score.mjs の WEB_STATUS_LABELS.${status} を取得できませんでした`);
  }
  return label;
}
const WEB_STATUS_LABELS: Readonly<Record<WebCheckStatus, string>> = Object.freeze({
  observed: requiredWebStatusLabel(webStatusLabelsValue, 'observed'),
  missing: requiredWebStatusLabel(webStatusLabelsValue, 'missing'),
  review: requiredWebStatusLabel(webStatusLabelsValue, 'review'),
  unconfirmed: requiredWebStatusLabel(webStatusLabelsValue, 'unconfirmed'),
  'not-applicable': requiredWebStatusLabel(webStatusLabelsValue, 'not-applicable'),
});

export const DISCLAIMER: string = '今回確認した範囲の設定評価であり、安全性を保証するものではありません。';
const OVERALL_STATUS: Readonly<Record<string, string>> =
  Object.freeze({ final: '確定', capped: '上限あり（A まで）', withheld: '判定不能' });

// 総合等級の状態、理由、採点の内訳（等級付き・未確認・対象外・参考の件数）を示す。
function overallDetails(evaluation: {
  readonly overallStatus: string;
  readonly overallReasons?: readonly unknown[];
  readonly coverage?: CoverageLike;
}): string {
  const coverage = evaluation.coverage;
  const status = OVERALL_STATUS[evaluation.overallStatus];
  const parts: string[] = [];
  if (status !== undefined && status !== '') parts.push(`<p>判定の状態：<strong>${esc(status)}</strong></p>`);
  if (Array.isArray(evaluation.overallReasons) && evaluation.overallReasons.length) {
    parts.push(`<ul>${evaluation.overallReasons.map((reason: unknown) => `<li>${esc(reason)}</li>`).join('')}</ul>`);
  }
  if (coverage) {
    parts.push(`<p>等級付き ${esc(coverage.graded)} 項目 ／ 未確認 ${esc(coverage.unconfirmed)} 項目（等級の計算に入れない。0 や D として扱わない）`
      + ` ／ 対象外 ${esc(coverage.notApplicable)} 項目 ／ 参考 ${esc(coverage.reference)} 項目（総合に含めない）</p>`);
  }
  return parts.join('\n');
}

// String(value ?? '') と同じ変換（nullish は空文字）。オブジェクトは
// Symbol.toPrimitive → toString → valueOf の順に呼び、プリミティブでなければ
// String() と同じ TypeError にする（web-report.mts の displayString と同じ作法）。
function primitiveToString(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  if (typeof value === 'symbol') return value.toString();
  if (value === null) return 'null';
  return 'undefined';
}

function displayString(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint' || typeof value === 'symbol') {
    return primitiveToString(value);
  }
  const toPrimitive: unknown = Reflect.get(value, Symbol.toPrimitive);
  if (toPrimitive !== undefined && toPrimitive !== null) {
    if (typeof toPrimitive !== 'function') throw new TypeError('Cannot convert object to primitive value');
    const hinted: unknown = Reflect.apply(toPrimitive, value, ['string']);
    if ((typeof hinted === 'object' && hinted !== null) || typeof hinted === 'function') {
      throw new TypeError('Cannot convert object to primitive value');
    }
    return primitiveToString(hinted);
  }
  for (const key of ['toString', 'valueOf']) {
    const method: unknown = Reflect.get(value, key);
    if (typeof method === 'function') {
      const result: unknown = Reflect.apply(method, value, []);
      if (typeof result !== 'object' || result === null) {
        if (typeof result !== 'function') return primitiveToString(result);
      }
    }
  }
  throw new TypeError('Cannot convert object to primitive value');
}

export function esc(value: unknown): string {
  return displayString(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const GRADE_CLASS: Readonly<Record<string, string>> =
  Object.freeze({ S: 'g-s', A: 'g-a', B: 'g-b', C: 'g-c', D: 'g-d', 未確認: 'g-u', 判定不能: 'g-u' });

function gradeBadge(grade: string): string {
  const cls = GRADE_CLASS[grade] ?? 'g-u';
  return `<span class="grade ${cls}">${esc(grade)}</span>`;
}

// 項目別評価のレーダー。外側が S、内側が D。未確認は値を 0 にせず、欠けた線で示す。
export function radarSvg(axes: readonly RadarAxisLike[], { size = 380 }: { readonly size?: number } = {}): string {
  size = Number.isInteger(size) && size >= 120 && size <= 1600 ? size : 380;
  const rank: Readonly<Record<string, number>> = Object.freeze({ S: 5, A: 4, B: 3, C: 2, D: 1 });
  const cx = size / 2;
  const cy = size / 2;
  const R = size * 0.33;
  const n = axes.length;
  const point = (i: number, value: number): [number, number] => {
    const angle = -Math.PI / 2 + (2 * Math.PI * i) / n;
    const r = (R * value) / 5;
    return [cx + r * Math.cos(angle), cy + r * Math.sin(angle)];
  };
  const parts: string[] = [];
  parts.push(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${String(size)} ${String(size)}" width="${String(size)}" height="${String(size)}" role="img" aria-label="項目別評価のレーダーチャート（外側が S、内側が D）">`);
  for (const g of ['S', 'A', 'B', 'C', 'D'] as const) {
    const gradeValue = rank[g];
    if (gradeValue === undefined) continue;
    const r = (R * gradeValue) / 5;
    parts.push(`<circle cx="${String(cx)}" cy="${String(cy)}" r="${r.toFixed(1)}" fill="none" stroke="#c9ced6" stroke-width="1"/>`);
    parts.push(`<text x="${String(cx + 3)}" y="${(cy - r + 11).toFixed(1)}" font-size="10" fill="#555">${g}</text>`);
  }
  axes.forEach((axis: RadarAxisLike, i: number) => {
    const [x, y] = point(i, 5);
    parts.push(`<line x1="${String(cx)}" y1="${String(cy)}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}" stroke="#dfe3e8" stroke-width="1"/>`);
    const [lx, ly] = point(i, 5.9);
    const anchor = lx < cx - 5 ? 'end' : lx > cx + 5 ? 'start' : 'middle';
    parts.push(`<text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" font-size="11" text-anchor="${anchor}" fill="#222">${esc(axis.label)}</text>`);
    if (!(Object.hasOwn(rank, axis.grade))) {
      const [ux, uy] = point(i, 1.2);
      parts.push(`<text x="${ux.toFixed(1)}" y="${uy.toFixed(1)}" font-size="10" text-anchor="middle" fill="#8a5a00">未確認</text>`);
    }
  });
  // 既知の値だけを線で結ぶ。欠けた項目は線を切る。
  const runs: Array<Array<[number, number]>> = [];
  let current: Array<[number, number]> = [];
  axes.forEach((axis: RadarAxisLike, i: number) => {
    const gradeValue = rank[axis.grade];
    if (gradeValue !== undefined) {
      current.push(point(i, gradeValue));
    } else if (current.length) {
      runs.push(current);
      current = [];
    }
  });
  if (current.length) runs.push(current);
  const allKnown = axes.every((a: RadarAxisLike) => Object.hasOwn(rank, a.grade));
  if (allKnown && axes.length > 2) {
    const pts = axes.map((a: RadarAxisLike, i: number) => point(i, rank[a.grade] ?? 0).map((v: number) => v.toFixed(1)).join(',')).join(' ');
    parts.push(`<polygon points="${pts}" fill="rgba(31,111,163,0.18)" stroke="#1f6fa3" stroke-width="2"/>`);
  } else {
    for (const run of runs) {
      const pts = run.map(([x, y]: [number, number]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
      if (run.length > 1) parts.push(`<polyline points="${pts}" fill="none" stroke="#1f6fa3" stroke-width="2"/>`);
      for (const [x, y] of run) parts.push(`<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3" fill="#1f6fa3"/>`);
    }
  }
  parts.push('</svg>');
  return parts.join('');
}

const PAGE_CSS = `
  body { font-family: "Hiragino Sans", "Hiragino Kaku Gothic ProN", "Yu Gothic", sans-serif; margin: 28px; color: #1d232b; line-height: 1.6; font-size: 13px; }
  h1 { font-size: 20px; margin: 0 0 6px; }
  h2 { font-size: 16px; margin: 26px 0 8px; border-bottom: 1px solid #d7dde4; padding-bottom: 3px; }
  table { border-collapse: collapse; width: 100%; margin: 6px 0 10px; font-size: 12px; }
  .tls-checks :is(th, td):nth-child(2), .tls-checks :is(th, td):nth-child(3) { white-space: nowrap; }
  th, td { border: 1px solid #d7dde4; padding: 5px 7px; vertical-align: top; text-align: left; }
  th { background: #f3f5f8; }
  .meta { color: #55606d; font-size: 12px; }
  .disclaimer { border: 1px solid #b07a00; background: #fff7e0; padding: 8px 10px; margin: 10px 0; }
  .overall { display: flex; align-items: center; gap: 14px; margin: 10px 0; }
  .grade { display: inline-block; min-width: 42px; text-align: center; font-weight: bold; padding: 4px 8px; border-radius: 4px; color: #fff; }
  .grade.big { font-size: 30px; min-width: 70px; }
  .g-s { background: #1b7a3a; } .g-a { background: #3b7a1b; } .g-b { background: #9a6b00; }
  .g-c { background: #b5501a; } .g-d { background: #a11d1d; } .g-u { background: #6a6f76; }
  .sev-critical { color: #a11d1d; font-weight: bold; } .sev-high { color: #b5501a; font-weight: bold; }
  .sev-medium { color: #9a6b00; font-weight: bold; } .sev-low, .sev-info { color: #3b5b7a; }
  .small { font-size: 11px; color: #55606d; }
  .chart { display: flex; gap: 20px; align-items: flex-start; flex-wrap: wrap; }
  .legend { max-width: 360px; font-size: 12px; }
  .ok { color: #1b7a3a; } .ng { color: #a11d1d; }
  @media print { body { margin: 14mm; } h2 { break-after: avoid; } table { break-inside: auto; } tr { break-inside: avoid; } }
`;

function page(title: string, body: string): string {
  return `<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="robots" content="noindex,nofollow">
<style>${PAGE_CSS}</style>
</head>
<body>
${body}
</body>
</html>
`;
}

function egressTable(runs: readonly RunLike[]): { readonly html: string; readonly external: boolean } {
  const rows = runs.flatMap((run: RunLike) =>
    (run.egress ?? []).map((e: EgressEntryLike) => `<tr><td>${esc(run.label)}</td><td>${esc(e.remote)}</td><td>${esc(e.samples)}</td><td>${e.loopback === true ? '検証環境（loopback）' : '<span class="ng">観測された外部宛て</span>'}</td></tr>`),
  );
  const external = runs.some((run: RunLike) => (run.egress ?? []).some((e: EgressEntryLike) => e.loopback !== true));
  // 0 件は「通信しなかった」の証明ではない（採取は 1 秒間隔・TCP のみの標本。短い接続は取り逃がす）。A7：D-10。
  const body = rows.length
    ? `<table><tr><th>ツール</th><th>通信先（相手先）</th><th>採取回数</th><th>区分</th></tr>${rows.join('')}</table>`
    : '<p class="small">観測なし（標本の限界があり、通信しなかったことの証明ではない）。採取は 1 秒間隔・TCP のみ。</p>';
  // 採取に失敗した工程は、観測なしの表示が不完全であることを書く（R5-3）。
  const samplingNotes = runs
    .filter((run: RunLike) => (run.sampling?.failed ?? 0) > 0)
    .map((run: RunLike) => `<p class="ng">${esc(run.label)}：通信の採取に ${esc(run.sampling?.failed)} 回失敗しました（${esc(run.sampling?.lastError ?? '')}）。上の表は不完全です。</p>`)
    .join('');
  return { html: body + samplingNotes, external };
}

function timingsTable(runs: readonly RunLike[]): string {
  const rows = runs.map((r: RunLike) => `<tr><td>${esc(r.label)}</td><td>${esc(r.version ?? '')}</td><td>${esc(r.durationMs)} ms</td><td>${esc(r.exitCode ?? '')}${r.timedOut === true ? '（時間切れ）' : ''}</td></tr>`);
  return `<table><tr><th>ツール</th><th>版</th><th>処理時間</th><th>終了コード</th></tr>${rows.join('')}</table>`;
}

function ossTable(): string {
  const rows: string[][] = [
    ['Retire.js', '6.1.2', 'Apache-2.0'],
    ['HTTP Observatory（既存結果の参照）', 'httpobs 0.9.3 の依存', 'MPL-2.0'],
    ['OWASP ZAP', '2.17.1', 'Apache-2.0'],
    ['Nuclei', '3.11.1', 'MIT'],
    ['Nuclei テンプレート', 'commit b26700f', 'MIT'],
    ['Wapiti', '3.2.3', 'GPL-2.0-or-later'],
    ['Nikto', '2.6.1', 'コードは GPL-3.0-only。DB は GPL の対象外で、公式パッケージの一部としてのみ配布可（official-package-only、Nikto 専用）。他のソフトウェア製品で使うには作者の商用ライセンスが必要。商用ライセンスの条件・料金は未確認（terms unconfirmed）'],
    ['testssl.sh', '3.3dev', 'GPL-2.0-only'],
    ['Trivy', '0.77.0', 'コードは Apache-2.0。DB はコードと別で、ソースごとに条件が異なる（per-source。例：GHSA は CC BY 4.0、Wolfi は CC BY-NC-ND 4.0）'],
    ['OWASP Juice Shop（検証対象）', '20.5.0', 'MIT'],
    ['WhatWeb（参考のみ・reference-only）', '0.6.4（commit d279d930）', 'GPL-2.0（only／or-later の限定は未確認）'],
    ['WebAppAnalyzer／enthec webappanalyzer（参考のみ・reference-only）', '未導入', 'GPL 系とされるが、正確な SPDX ライセンスとデータ条件は未確認（unconfirmed）'],
    ['Web-Check（参考のみ・reference-only）', '2.4.7（commit d7b2ea8）', 'MIT（外部 API の条件は未確認。製品には接続しない）'],
    ['Semgrep（採用保留・held）', '―', '未確認（unconfirmed。エンジン、Registry ルール、Pro 機能の条件が未確認のため採用を保留する）'],
    ['OSV-Scanner（参考のみ・reference-only）', '―', 'コードは Apache-2.0。データは単一ライセンスではなくソースごとに条件が異なる（per-source。CC0、MIT、Apache-2.0、BSD、CC BY 4.0、CC BY-SA 4.0、CC BY-NC-ND 4.0 など）。採用していない'],
    ['Playwright／Chromium（参考のみ・reference-only）', 'Playwright 1.57.0', '未確認（unconfirmed。LICENSE 本文を確認できていないため同梱しない）'],
    ['WPScan（未導入・not adopted）', '―', '未確認（unconfirmed。コード、脆弱性 DB／API、無料枠の条件が未確認のため採用していない）'],
  ];
  return `<table><tr><th>ツール</th><th>版</th><th>ライセンス</th></tr>${rows.map((r: string[]) => `<tr>${r.map((c: string) => `<td>${esc(c)}</td>`).join('')}</tr>`).join('')}</table>`
    + '<p class="small">注：この表は使用した OSS の完全な一覧（not a full inventory）ではない。参考のみ（reference-only）、採用保留（held）、未導入（not adopted）の候補も含めるため、行数が全候補を表すものではない。未確認の条件は確認済みとして扱わない。</p>';
}

// 簡易診断の内部用報告書（総合等級、レーダー、項目表、参考、通信ログ）。
export function renderSimpleReport({ target, runId, evaluation, findings, hoReference, log, timings, egress }: {
  readonly target: string;
  readonly runId: string;
  readonly evaluation: EvaluationLike;
  readonly findings: readonly Finding[];
  readonly hoReference?: HoReferenceLike | null;
  readonly log: readonly LogEntryLike[];
  readonly timings: readonly RunLike[];
  readonly egress?: readonly RunLike[];
}): string {
  const axes = evaluation.items.filter((it: EvaluationItemLike) => it.radar === true).map((it: EvaluationItemLike) => ({ label: it.label, grade: it.grade }));
  const overall = evaluation.overall;
  const areaRows = evaluation.areas.map((a: EvaluationAreaLike) => `<tr><td>${esc(a.name)}</td><td>${gradeBadge(a.grade)}</td><td class="small">S ${esc(a.counts?.['S'])}・A ${esc(a.counts?.['A'])}・B ${esc(a.counts?.['B'])}・C ${esc(a.counts?.['C'])}・D ${esc(a.counts?.['D'])}・未確認 ${esc(a.counts?.[UNCONFIRMED_KEY])}</td></tr>`).join('');
  const itemRows = evaluation.items.map((it: EvaluationItemLike) => `<tr>
    <td>${esc(it.label)}</td><td>${gradeBadge(it.grade)}</td><td>${esc(it.status)}</td>
    <td class="small">${esc(it.basis)}</td><td class="small">${esc(it.scope)}</td>
    <td class="small">${esc(it.notChecked)}</td><td class="small">${esc(it.source)}</td></tr>`).join('');
  const refRows = (evaluation.references ?? []).map((r: { readonly label: unknown; readonly value: unknown }) => `<tr><td>${esc(r.label)}</td><td>${esc(r.value)}</td></tr>`).join('');
  const hoRows = (hoReference?.tests ?? []).map((t: HoTestLike) => `<tr><td>${esc(t.name)}</td><td class="${t.pass === true ? 'ok' : 'ng'}">${t.pass === true ? '合格' : '不合格'}</td><td class="small">${esc(t.result)}</td></tr>`).join('');
  const hoError: unknown = hoReference?.error;
  const findingRows = findings.map((f: Finding) => `<tr><td class="sev-${esc(f.severity)}">${esc(f.severity)}</td><td>${esc(f.title)}</td><td>${esc(f.target)}</td><td class="small">${esc(f.evidence)}</td><td>${esc(f.confidence)}</td></tr>`).join('');
  const logRows = log.map((e: LogEntryLike) => `<tr><td class="small">${esc(e.at)}</td><td>${esc(e.kind)}</td><td>${esc(e.method)}</td><td class="small">${esc(e.target)}</td><td>${esc(e.status)}</td><td>${esc(e.bytes)}</td><td>${esc(e.durationMs)} ms</td></tr>`).join('');
  const eg = egressTable(egress ?? []);
  const body = `
<h1>自社サイトの設定診断（内部用・PoC）</h1>
<p class="meta">対象：${esc(target)}　実行：${esc(runId)}　読み取りのみ。能動的な検査はしていない。</p>
<div class="disclaimer">${esc(DISCLAIMER)}　等級は、確認した範囲に対する規則の結果。説明文は規則の結果から作成している。</div>
<h2>総合等級</h2>
<div class="overall"><span class="grade big ${GRADE_CLASS[overall] ?? 'g-u'}">${esc(overall)}</span>
<span>総合等級（S〜D）。分野の等級のうち最も低いものに合わせる。未確認が一つでもあれば A が上限。通信の暗号化・安全なブラウザ設定に未確認があれば判定不能。</span></div>
${overallDetails(evaluation)}
<p class="small">評価規則：${esc(EVALUATION_METHOD.version)}</p>
<ul class="small">${EVALUATION_METHOD.rules.map((rule: string) => `<li>${esc(rule)}</li>`).join('')}</ul>
<h2>項目別評価（レーダー）</h2>
<div class="chart">${radarSvg(axes)}
<div class="legend"><p>外側が S、内側が D。目盛りの文字は等級。「未確認」の項目は、線が欠けて表示される。参考項目は含まない。</p>
<table>${areaRows.length ? `<tr><th>分野</th><th>等級</th><th>内訳</th></tr>${areaRows}` : ''}</table></div></div>
<h2>項目表</h2>
<table><tr><th>項目</th><th>等級</th><th>状態（取得した値）</th><th>規則の根拠</th><th>調べた範囲</th><th>確認できなかったこと</th><th>情報源</th></tr>${itemRows}</table>
<h2>参考（等級なし。総合に含めない）</h2>
<table><tr><th>項目</th><th>内容</th></tr>${refRows}</table>
<h2>既存の HTTP Observatory 結果（参考。再実行していない）</h2>
${hoError !== undefined && hoError !== null && hoError !== '' ? `<p class="small">読み込めなかった：${esc(hoError)}</p>` : `<p class="small">応答日時（Date ヘッダ）：${esc(hoReference?.responseDate)}。合格 ${esc(hoReference?.testsPassed)}、不合格 ${esc(hoReference?.testsFailed)}。</p><table><tr><th>テスト</th><th>判定</th><th>結果</th></tr>${hoRows}</table>`}
<h2>指摘（取得した範囲）</h2>
${findings.length ? `<table><tr><th>深刻度</th><th>指摘</th><th>対象</th><th>証拠（短い抜粋）</th><th>確度</th></tr>${findingRows}</table>` : '<p class="small">指摘はなし。</p>'}
<h2>通信の記録（読み取りの対象と件数）</h2>
<table><tr><th>時刻</th><th>種類</th><th>方法</th><th>対象</th><th>結果</th><th>バイト数</th><th>時間</th></tr>${logRows}</table>
<h2>外部宛ての通信</h2>
${eg.html}
<h2>処理時間</h2>
${timingsTable(timings)}
<h2>使用した OSS（ライセンス）</h2>
${ossTable()}
<p class="small">確度：確認済み＝決定的に読めた値。推定＝スキャナや DB の照合（手動の検証が必要）。未確認＝確認していない項目。</p>
<p class="small">${esc(DISCLAIMER)}</p>`;
  return page('自社サイトの設定診断（内部用）', body);
}

const UNCONFIRMED_KEY = '未確認';

function tlsChecksTable(checks: readonly WebCheck[]): string {
  if (checks.length === 0) return '';
  const rows = checks.map((check: WebCheck) => `<tr>
    <th scope="row">${esc(check['title'])}</th>
    <td>${esc(WEB_STATUS_LABELS[normalizeWebStatus(check.status)])}</td>
    <td>${esc(check['priority'] ?? '—')}</td>
    <td>${esc(check['observedValue'])}</td>
    <td>${esc(check['evidence'])}</td>
    <td>${esc(check['criterion'])}</td>
    <td>${esc(check['recommendation'])}</td></tr>`).join('');
  return `<h2>TLS の判定（${String(checks.length)} 項目）</h2>
<table class="tls-checks"><thead><tr><th>項目</th><th>判定</th><th>優先度</th><th>観測値</th><th>根拠</th><th>基準</th><th>改善方法</th></tr></thead><tbody>${rows}</tbody></table>`;
}

/** 文字列配列でなければ fallback。Finding.sources / cve は型上必須だが、実行時は欠落がありうる。 */
function stringList(value: unknown, fallback: readonly string[]): readonly string[] {
  if (!Array.isArray(value)) return fallback;
  return value.filter((item: unknown): item is string => typeof item === 'string');
}

// 検証環境・内部診断の報告書（指摘の要約、指摘の表、通信、処理時間、OSS）。
export function renderFindingsReport({ title, target, runId, findings, runs, notes = [], tlsChecks = [] }: {
  readonly title: string;
  readonly target: string;
  readonly runId: string;
  readonly findings: readonly Finding[];
  readonly runs: readonly RunLike[];
  readonly notes?: readonly string[];
  readonly tlsChecks?: readonly WebCheck[];
}): string {
  const counts = new Map<FindingSeverity, number>(SEVERITIES.map((s): readonly [FindingSeverity, number] => [s, 0]));
  for (const f of findings) {
    const current: number | undefined = counts.get(f.severity);
    if (current !== undefined) counts.set(f.severity, current + 1);
  }
  const sevRows = SEVERITIES.slice().reverse().map((s) => `<tr><td class="sev-${s}">${esc(severityLabel(s))}</td><td>${String(counts.get(s) ?? 0)}</td></tr>`).join('');
  const sorted = [...findings].sort((a: Finding, b: Finding) => compareSeverityDesc(a.severity, b.severity));
  const rows = sorted.map((f: Finding) => `<tr>
    <td class="sev-${esc(f.severity)}">${esc(severityLabel(f.severity))}</td>
    <td>${esc(f.title)}</td>
    <td class="small">${esc(f.category)}</td>
    <td class="small">${esc(f.target)}</td>
    <td>${esc(f.confidence)}</td>
    <td class="small">${esc(stringList(f.sources, [f.tool]).join(', '))}</td>
    <td class="small">${esc(stringList(f.cve, []).join(', '))}${f.kev ? ' <span class="ng">KEV 掲載（内部のみ）</span>' : ''}</td>
    <td class="small">${esc(f.evidence)}</td>
    <td class="small">${esc(f.remediation)}</td></tr>`).join('');
  const eg = egressTable(runs);
  const body = `
<h1>${esc(title)}</h1>
<p class="meta">対象：${esc(target)}　実行：${esc(runId)}</p>
<div class="disclaimer">${esc(DISCLAIMER)}　指摘は自動検査の結果。確度が「推定」のものは、手動の検証が必要。</div>
${notes.map((n: string) => `<p class="small">${esc(n)}</p>`).join('')}
${tlsChecksTable(tlsChecks)}
<h2>指摘の件数（深刻度別。統合後）</h2>
<table><tr><th>深刻度</th><th>件数</th></tr>${sevRows}<tr><th>合計</th><th>${String(findings.length)}</th></tr></table>
<h2>指摘</h2>
${findings.length ? `<table><tr><th>深刻度</th><th>指摘</th><th>分類</th><th>対象</th><th>確度</th><th>出典</th><th>CVE</th><th>証拠（短い抜粋）</th><th>対処</th></tr>${rows}</table>` : '<p class="small">指摘はなし。</p>'}
<h2>外部宛ての通信（実行ごと）</h2>
${eg.html}
${eg.external ? '<p class="ng">外部宛ての通信があった。データ源の取得を除き、対象の情報が外へ出ていないか確認する。</p>' : ''}
<h2>処理時間</h2>
${timingsTable(runs)}
<h2>使用した OSS（ライセンス）</h2>
${ossTable()}
<p class="small">${esc(DISCLAIMER)}</p>`;
  return page(title, body);
}

// 見込み向けの文章（簡易診断から。等級・点数・CVSS を含めない）。
type ProspectBucket = 'ok' | 'attention' | 'check' | 'unconfirmed';
const PROSPECT_LINES: Readonly<Record<string, Partial<Record<ProspectBucket, string>>>> = Object.freeze({
  spf: { ok: '送信元の認証（SPF）が設定されています。', attention: '送信元の認証（SPF）の設定に、見直せる点があります。', check: '送信元の認証（SPF）の記録に、要確認の点があります。', unconfirmed: '送信元の認証（SPF）は確認できていません。' },
  dmarc: { ok: 'なりすましへの対策（DMARC）は、拒否または隔離の設定です。', attention: 'なりすましへの対策（DMARC）は、監視のみの設定です。拒否や隔離へ移す前に、送信元の確認が必要です。', check: 'なりすましへの対策（DMARC）の記録に、要確認の点があります。', unconfirmed: 'なりすましへの対策（DMARC）は確認できていません。' },
  dkim: { ok: 'メールの署名（DKIM）が確認できました。', attention: 'メールの署名（DKIM）に、見直せる点があります。', check: 'メールの署名（DKIM）に、要確認の点があります。', unconfirmed: 'メールの署名（DKIM）は、確認するセレクタが無いため確認していません。' },
  https: { ok: 'http へのアクセスは https へ転送されます。', attention: 'http から https への転送に、見直せる点があります。', check: 'http から https への転送に、要確認の点があります。', unconfirmed: 'http から https への転送は確認できていません。' },
  cert: { ok: '証明書の有効期限は十分に残っています。', attention: '証明書の有効期限が近づいています。更新の予定を確認してください。', check: '証明書の検証に、要確認の点があります。', unconfirmed: '証明書は確認できていません。' },
  mixed: { ok: 'トップページに、http で読み込まれるものはありません。', attention: 'トップページに、http で読み込まれるものがあります。', check: '混在コンテンツに、要確認の点があります。', unconfirmed: '混在コンテンツは確認できていません。' },
  hsts: { ok: 'https への固定（HSTS）が設定されています。', attention: 'https への固定（HSTS）の期間が短い設定です。', check: 'https への固定（HSTS）に、要確認の点があります。', unconfirmed: 'https への固定（HSTS）は確認できていません。' },
  csp: { ok: '読み込むスクリプトの範囲が限定されています。', attention: '読み込みの許可の範囲（CSP）に、広めの指定があります。', check: '読み込みの許可の範囲（CSP）に、要確認の点があります。', unconfirmed: '読み込みの許可の範囲（CSP）は確認できていません。' },
  frame: { ok: '他サイトの枠への埋め込みを制限しています。', attention: '他サイトの枠への埋め込み制限は、一部の指定に留まっています。', check: '他サイトの枠への埋め込みに、要確認の点があります。', unconfirmed: '埋め込み制限は確認できていません。' },
  nosniff: { ok: '内容の型の推測を抑止する設定（nosniff）があります。', attention: '内容の型の推測を抑止する設定（nosniff）がありません。', check: '内容の型の推測の設定に、要確認の点があります。', unconfirmed: '内容の型の推測の設定は確認できていません。' },
  referrer: { ok: 'リファラーの送信範囲が絞られています。', attention: 'リファラーの送信範囲が広めの設定です。', check: 'リファラーの設定に、要確認の点があります。', unconfirmed: 'リファラーの設定は確認できていません。' },
  js: { ok: '読み込む JavaScript ライブラリは、既知の脆弱性データと一致しませんでした（照合できた範囲）。', attention: '読み込む JavaScript ライブラリの一部は、既知の脆弱性データと版が一致する可能性があり、要確認です。', check: '読み込む JavaScript ライブラリに、要確認の点があります。', unconfirmed: 'JavaScript ライブラリの版は取得できず、確認していません。' },
  cookie: { ok: 'Cookie に、安全のための属性が付いています。', attention: 'Cookie の属性に、見直せる点があります。', check: 'Cookie に要確認の点があります。', unconfirmed: 'Cookie は確認できていません。' },
});

// A のとき「限定されている」と言い切ると、A の理由（広めの指定）と食い違う項目。attention として書く。
const ATTENTION_WHEN_A: ReadonlySet<string> = new Set(['csp', 'referrer']);

function bucket(id: string, grade: string): ProspectBucket {
  if (grade === 'A' && ATTENTION_WHEN_A.has(id)) return 'attention';
  if (grade === 'S' || grade === 'A') return 'ok';
  if (grade === 'B' || grade === 'C') return 'attention';
  if (grade === 'D') return 'check';
  return 'unconfirmed';
}

export function renderProspectText({ target, date, evaluation }: {
  readonly target: string;
  readonly date: string;
  readonly evaluation: { readonly items: readonly EvaluationItemLike[] };
}): string {
  const lines = evaluation.items
    .filter((it: EvaluationItemLike) => it.grade !== '対象外')
    .map((it: EvaluationItemLike) => {
      const dictionary: Partial<Record<ProspectBucket, string>> = PROSPECT_LINES[it.id] ?? {};
      return `・${dictionary[bucket(it.id, it.grade)] ?? `${it.label} は、確認の結果を反映していません。`}`;
    });
  const text = [
    '【見込み先向け 簡易診断（サンプル）】',
    `対象：${target}`,
    `確認日：${date}`,
    '',
    '確認した内容（公開されている情報だけを読みました）',
    ...lines,
    '',
    '確認できなかったこと',
    '・ログイン後の画面、フォームの動作、攻撃への耐性は確認していません。',
    '・メールの実際の送信結果、ブラックリストへの登録は確認していません。',
    '',
    DISCLAIMER,
    '',
  ].join('\n');
  const issues = lintProspectText(text);
  if (issues.length > 0) {
    throw new Error(`見込み向けの文章に問題があります: ${issues.join(', ')}`);
  }
  return text;
}
