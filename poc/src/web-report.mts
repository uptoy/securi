// 診断レポート（HTML・PDF）と結果画面の共通部品。表示は buildAuditReportModel の値だけを使い、外部の資源を読み込まない。
// 実行時動作は従来の web-report.mjs と同一に保つ。
// @types/node が無いため、node:buffer（Buffer）は文字列指定子の動的読込で最小型に絞る
// （同期APIのため top-level await で初期化時に読む。web-advisories.mts と同じ作法）。
// 未移行の web-score.mjs（WEB_SCORE_METHOD / buildAuditReportModel / describeSummary）も
// 文字列指定子の動的読込で最小型に絞る（render.mts と同じ作法）。
// 移行済みの web-types.mjs（checkLabel / isRecord）/ web-mode-comparison.mjs は実行時 import のまま使う。
import { MODE_COMPARISON_NOTE, MODE_COMPARISON_ROWS, PUBLIC_MODE_COMPARISON_NOTE, PUBLIC_MODE_COMPARISON_ROWS } from './web-mode-comparison.mjs';
import { checkLabel, isRecord } from './web-types.mjs';
import { maskSecrets } from './web-assets.mjs';
import type { WebCheckStatus } from './web-types.mjs';

/** バイト列（実行時は node:buffer の Buffer。swap16 と toString(encoding) を持つ）。 */
type BufferBytes = Uint8Array & {
  swap16(): BufferBytes;
  toString(encoding: string): string;
};

/** node:buffer の Buffer（使うメソッドだけの最小型）。 */
interface BufferLike {
  from(data: string | Uint8Array, encoding?: string): BufferBytes;
  byteLength(data: string): number;
  concat(list: readonly BufferBytes[]): BufferBytes;
}

/** node:fs の readFileSync（埋め込みフォント読込用、同期APIだけの最小型）。 */
type ReadFileSyncFn = (path: unknown, encoding?: string) => BufferBytes;

/** node:zlib の deflateSync（埋め込みフォント圧縮用、同期APIだけの最小型）。 */
type DeflateSyncFn = (data: BufferBytes, options?: { readonly level: number }) => BufferBytes;

/** 参照・出典の1件（standards.references、ITEM_REFERENCES の形。scope は出典を使わない資料では欠ける）。 */
interface ReferenceLike {
  readonly label: string;
  readonly href: string;
  readonly scope?: string;
}

/** 所見の出典1件（web-score.mjs の sourcesOf の形。href はリンク可能なときだけ文字列、他は null）。 */
interface SourceEntryLike {
  readonly text: string;
  readonly label: string;
  readonly href: string | null;
}

/** 分野別等級の1軸（describeSummary の radar の要素）。 */
interface RadarAxisLike {
  readonly index: number;
  readonly label: string;
  readonly score: number;
}

/** レーダー描画の幾何（radalGeometry の戻り値）。点は [x, y]。 */
interface RadarGeometryLike {
  readonly rings: readonly (readonly (readonly [number, number])[])[];
  readonly spokes: readonly (readonly [number, number])[];
  readonly plot: readonly (readonly [number, number])[];
  readonly labels: readonly { readonly point: readonly [number, number]; readonly label: string }[];
}

/** describeSummary の categories の1件。 */
interface SummaryCategoryLike {
  readonly index: number;
  readonly id: string;
  readonly label: string;
  readonly text: string;
  readonly score: number | null;
  readonly required: boolean;
  readonly included: boolean;
  readonly contributors: readonly string[];
}

/** describeSummary の戻り値（表示側が読む形）。grade / score は判定不能・非公開表示で null。 */
interface SummaryView {
  readonly grade: string | null;
  readonly score: number | null;
  readonly status: string;
  readonly headline: string;
  readonly statusLabel: string;
  readonly note: string;
  readonly reasons: readonly string[];
  readonly scoringCards: readonly (readonly [string, number])[];
  readonly scoringLine: string;
  readonly countsLine: string;
  readonly priorityLine: string;
  readonly methodLine: string;
  readonly methodVersion?: string;
  readonly notesLine: string;
  readonly categories: readonly SummaryCategoryLike[];
  readonly unscoredCategories: readonly { readonly id: string; readonly label: string; readonly total: number | null }[];
  readonly unscoredLine: string;
  readonly radar: readonly RadarAxisLike[] | null;
}

/** 所見1件（findingView の形。executive.actions はこれに impact を足した写し）。title は withCheckLabels が書き換えるため可変。 */
interface FindingView {
  readonly id: string;
  readonly anchor?: string;
  title: string;
  readonly category?: string;
  readonly categoryLabel: string;
  readonly status: WebCheckStatus;
  readonly statusLabel: string;
  readonly specStatus?: string;
  readonly specStatusLabel?: string;
  readonly group?: string;
  readonly priority: string | null;
  readonly points?: number | null;
  readonly scoreKind?: string;
  readonly summary: string;
  readonly recommendation: string;
  readonly fixLabel: string;
  readonly details: readonly (readonly [string, string])[];
  readonly sources: readonly SourceEntryLike[];
  readonly reference: ReferenceLike | null;
  impact?: string;
}

/** 判定根拠別の所見グループ（verified / inferred / unknown）。 */
interface FindingGroupLike {
  readonly id: string;
  readonly title: string;
  readonly description: string;
  readonly findings: readonly FindingView[];
}

/** 未確認・対象外の一覧行（listOf の形）。title は withCheckLabels が書き換えるため可変。 */
interface GapRowLike {
  readonly id: string;
  readonly anchor?: string;
  title: string;
  readonly reason: string;
  readonly fixLabel: string;
  readonly recommendation: string;
  readonly specStatus: string;
  readonly specStatusLabel: string;
  readonly sourceLabel: string;
  readonly sourceHref: string;
}

/** 項目別判定の1行。title は withCheckLabels が書き換えるため可変。points は未確認で null。 */
interface ItemScoreRowLike {
  readonly id: string;
  readonly anchor?: string;
  title: string;
  readonly points: number | null;
  readonly status: string;
  readonly specStatus?: string;
  readonly specStatusLabel?: string;
  readonly note?: string;
}

/** 項目別判定の分野グループ。 */
interface ItemScoreGroupLike {
  readonly id: string;
  readonly label: string;
  readonly absent: number;
  readonly rows: readonly ItemScoreRowLike[];
}

/** 検出した製品・版の1行。 */
interface ProductRowLike {
  readonly kind: string;
  readonly name: string;
  readonly version: string;
  readonly confidence: string;
  readonly basis: string;
  readonly id: string;
  readonly anchor?: string;
}

/** CVE候補の1行。kev は内部用表示のときだけ付く。 */
interface AdvisoryRowLike {
  readonly component: string;
  readonly version: string;
  readonly cve: string;
  readonly href: string;
  readonly kev?: string;
}

/** サポート終了（EOL）照合の1行。 */
interface EolRowLike {
  readonly product: string;
  readonly version: string;
  readonly state: string;
}

/** CVE・KEV・EOL照合の要約1行。 */
interface AdvisorySummaryLike {
  readonly id: string;
  readonly title: string;
  readonly status: string;
  readonly value: string;
}

/** advisoryView の戻り値。 */
interface AdvisoriesLike {
  readonly rows: readonly AdvisoryRowLike[];
  readonly eol: readonly EolRowLike[];
  readonly summaries: readonly AdvisorySummaryLike[];
  readonly truncated: boolean;
}

/** 改善優先度のカード（P1-P3）。 */
interface RiskCardLike {
  readonly key: string;
  readonly label: string;
  readonly description: string;
  readonly count: number;
}

/** 判定状態のカード（key は WebCheckStatus の値域）。 */
interface StatusCardLike {
  readonly key: string;
  readonly label: string;
  readonly count: number;
}

/** riskSection のカード表示で共通に読む形（説明は優先度カードだけが持つ）。 */
interface RiskCardDisplayLike {
  readonly key: string;
  readonly label: string;
  readonly count: number;
  readonly description?: string;
}

/** 簡易モードの内部検査数の内訳（modeProjectionView の検証済み写しの形）。 */
interface ModeProjectionLike {
  readonly total: number;
  readonly displayedCount: number;
  readonly withheldCounts: Readonly<Record<string, number>>;
}

/** オフライン証跡の表示形（offlineReplayView / offlineRevocationView / tlsReferenceView）。 */
interface OfflineEvidenceLike {
  readonly title: string;
  readonly note: string;
  readonly details: readonly (readonly [string, string])[];
}

/** カバー率の内訳（表示側が読む notRun だけを置く）。 */
interface CoverageLike {
  readonly notRun?: number;
}

/** buildAuditReportModel の戻り値（表示側が読む形）。外部提示用では summary が null で、common / additional グループは詳細実行のときだけ付く。 */
interface ReportModel {
  readonly title: string;
  readonly audience: string;
  readonly audienceLabel: string;
  readonly mode: 'simple' | 'detailed' | null;
  readonly modeLabel?: string;
  readonly modeProjection?: ModeProjectionLike;
  readonly publicLookup: boolean;
  readonly showScore: boolean;
  readonly showScores: boolean;
  readonly disclaimer: string;
  readonly intro: string;
  readonly target: string;
  readonly meta: readonly (readonly [string, string])[];
  readonly summary: SummaryView | null;
  readonly executive: { readonly actions: readonly FindingView[] };
  readonly offlineReplay: OfflineEvidenceLike | null;
  readonly offlineRevocation: OfflineEvidenceLike | null;
  readonly tlsReference: OfflineEvidenceLike | null;
  readonly coverage: CoverageLike;
  readonly coverageLine: string;
  readonly vulnerabilityLine: string;
  readonly gradeReasons?: readonly string[];
  readonly riskCards: readonly RiskCardLike[];
  readonly statusCards: readonly StatusCardLike[];
  readonly itemScores: readonly ItemScoreGroupLike[];
  readonly products: readonly ProductRowLike[];
  readonly advisories: AdvisoriesLike;
  readonly findings: readonly FindingView[];
  readonly findingGroups: readonly FindingGroupLike[];
  readonly commonFindingGroups?: readonly FindingGroupLike[];
  readonly additionalFindingGroups?: readonly FindingGroupLike[];
  readonly unconfirmed: readonly GapRowLike[];
  readonly notApplicable: readonly GapRowLike[];
  readonly outOfScope: readonly string[];
  readonly scope: readonly (readonly [string, string])[];
  readonly method: readonly (readonly [string, string])[];
  readonly standards: {
    readonly explanation: string;
    readonly references: readonly ReferenceLike[];
  };
}

/** overviewSection が読むモデルの最小形（renderAuditSummary の公開用リテラルも渡る）。 */
interface OverviewModelLike {
  readonly modeProjection?: ModeProjectionLike;
  readonly publicLookup?: boolean;
  readonly showScores?: boolean;
  readonly showScore?: boolean;
  readonly vulnerabilityLine?: string;
  readonly disclaimer?: string;
  readonly audience?: string;
}

/** WEB_SCORE_METHOD（使う version だけの最小型）。 */
interface WebScoreMethodLike {
  readonly version: string;
}

type BuildAuditReportModelFn = (report: unknown, options: { readonly audience?: string | undefined }) => ReportModel;
type DescribeSummaryFn = (summary: unknown, options: { readonly publicLookup?: boolean }) => SummaryView;

/** PDFに印刷されたURLの範囲（折り返し前の元の文字列基準）。 */
interface PdfUrlRangeLike {
  readonly start: number;
  readonly end: number;
  readonly url: string;
}

/** PDFのリンク注釈1件。 */
interface PdfLinkLike {
  readonly url: string;
  readonly rect: readonly [number, number, number, number];
}

/** PDFレイアウトの write オプション。 */
interface PdfWriteOptions {
  readonly size?: number;
  readonly indent?: number;
  readonly width?: number;
  readonly bold?: boolean;
  readonly gap?: number;
  readonly tone?: string | undefined;
}

/** PDFのカード1枚（riskCards / statusCards / scoringCards の写像先）。 */
interface PdfCardLike {
  readonly key?: string;
  readonly title: string;
  readonly count: number | string;
  readonly unit?: string;
}

/** PDFレイアウト生成器（createPdfLayout の戻り値）。y は現在行の基準位置で getter / setter を持つ。 */
interface PdfLayout {
  readonly pages: string[];
  readonly links: PdfLinkLike[][];
  out: (command: string) => void;
  newPage: (options?: { readonly cover?: boolean }) => void;
  ensure: (height: number) => void;
  write: (value: string, options?: PdfWriteOptions) => void;
  heading: (value: string) => void;
  bar: (x: number, value: number, width?: number) => void;
  cards: (list: readonly PdfCardLike[], columns: number) => void;
  y: number;
}

/** [label, value] の対（meta / scope / method / details）。 */
type StringPair = readonly [string, string];

const bufferSpecifier: string = 'node:buffer';
const bufferModule: unknown = await import(bufferSpecifier);
const bufferValue: unknown = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (typeof bufferValue !== 'function') {
  throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
const Buffer: BufferLike = bufferValue as unknown as BufferLike;

const fsSpecifier: string = 'node:fs';
const fsModule: unknown = await import(fsSpecifier);
const readFileSyncValue: unknown = isRecord(fsModule) ? fsModule['readFileSync'] : undefined;
if (typeof readFileSyncValue !== 'function') {
  throw new TypeError('node:fs の readFileSync を取得できませんでした');
}
const readFileSync: ReadFileSyncFn = readFileSyncValue as unknown as ReadFileSyncFn;

const zlibSpecifier: string = 'node:zlib';
const zlibModule: unknown = await import(zlibSpecifier);
const deflateSyncValue: unknown = isRecord(zlibModule) ? zlibModule['deflateSync'] : undefined;
if (typeof deflateSyncValue !== 'function') {
  throw new TypeError('node:zlib の deflateSync を取得できませんでした');
}
const deflateSync: DeflateSyncFn = deflateSyncValue as unknown as DeflateSyncFn;

const webScoreSpecifier: string = './web-score.mjs';
const webScoreModule: unknown = await import(webScoreSpecifier);
const webScoreMethodValue: unknown = isRecord(webScoreModule) ? webScoreModule['WEB_SCORE_METHOD'] : undefined;
if (!isRecord(webScoreMethodValue) || typeof webScoreMethodValue['version'] !== 'string') {
  throw new TypeError('./web-score.mjs の WEB_SCORE_METHOD.version を取得できませんでした');
}
const WEB_SCORE_METHOD: WebScoreMethodLike = webScoreMethodValue as unknown as WebScoreMethodLike;
const buildAuditReportModelValue: unknown = isRecord(webScoreModule) ? webScoreModule['buildAuditReportModel'] : undefined;
if (typeof buildAuditReportModelValue !== 'function') {
  throw new TypeError('./web-score.mjs の buildAuditReportModel を取得できませんでした');
}
const buildAuditReportModel: BuildAuditReportModelFn = buildAuditReportModelValue as BuildAuditReportModelFn;
const describeSummaryValue: unknown = isRecord(webScoreModule) ? webScoreModule['describeSummary'] : undefined;
if (typeof describeSummaryValue !== 'function') {
  throw new TypeError('./web-score.mjs の describeSummary を取得できませんでした');
}
const describeSummary: DescribeSummaryFn = describeSummaryValue as DescribeSummaryFn;

const RINGS: readonly number[] = [25, 50, 75, 100];

// 所見タイトルが項目IDのまま（タイトル欠落時の表示フォールバック）なら、項目ラベル辞書の日本語名に置く。
// 件数・判定・順序には触れない。モデルは表示用に組み立てたばかりのため、その場で直してよい。
function withCheckLabels(model: ReportModel): ReportModel {
  const fix = (row: FindingView | GapRowLike | ItemScoreRowLike): void => {
    if (row && typeof row.id === 'string' && row.title === row.id) row.title = checkLabel(row.id, row.title);
  };
  for (const finding of model.findings ?? []) fix(finding);
  for (const action of model.executive?.actions ?? []) fix(action);
  for (const group of model.findingGroups ?? []) for (const finding of group.findings ?? []) fix(finding);
  for (const group of model.commonFindingGroups ?? []) for (const finding of group.findings ?? []) fix(finding);
  for (const group of model.additionalFindingGroups ?? []) for (const finding of group.findings ?? []) fix(finding);
  for (const group of model.itemScores ?? []) for (const row of group.rows ?? []) fix(row);
  for (const row of model.unconfirmed ?? []) fix(row);
  for (const row of model.notApplicable ?? []) fix(row);
  return model;
}

const HTML_ESCAPES: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

// String(value ?? '') と同じ変換（nullish は空文字）。オブジェクトは
// Symbol.toPrimitive → toString → valueOf の順に呼び、プリミティブでなければ
// String() と同じ TypeError にする。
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

export function escapeHtml(value: unknown): string {
  return displayString(value).replace(/[&<>"']/g, (char) => HTML_ESCAPES[char] ?? char);
}

export const AUDIT_SUMMARY_CSS: string = `
  .rpt-jump { display: flex; flex-wrap: wrap; gap: .35rem 1.15rem; padding: .75rem .95rem;
    background: #eaf2f0; border-radius: .65rem; font-size: .88rem; font-weight: 700 }
  .rpt-jump a { color: #155747; padding: .45rem 0; text-underline-offset: .18em }
  [id^="rpt-"] { scroll-margin-top: 1rem }
  .rpt-overview { border-top: 4px solid #226c59 }
  .rpt-finding summary, .rpt-overview summary { cursor: pointer; color: #155747; font-weight: 700; padding-block: .55rem }
  .fold-section > summary { cursor: pointer; color: #155747; font-weight: 700; padding-block: .55rem }
  .rpt-action-list { list-style: none; padding: 0; margin: .7rem 0 0; display: grid; gap: .6rem }
  .rpt-action-list li { padding: .75rem .95rem; border: 1px solid #d4e1df; border-left: 4px solid var(--tone, #2a526d);
    border-radius: .5rem; overflow-wrap: anywhere }
  .rpt-action-list li p { margin: .35rem 0 }
  .rpt-action-list a { color: #155747; font-weight: 700 }
  .rpt-grade-row { display: flex; flex-wrap: wrap; gap: .9rem 1.2rem; align-items: center }
  .rpt-grade { margin: 0; min-width: 4.6rem; padding: .3rem .7rem; border-radius: .5rem; text-align: center; color: #fff;
    background: #4f5f67; font-size: 2.5rem; font-weight: 800; line-height: 1.15 }
  .rpt-grade.g-S { background: #17663f } .rpt-grade.g-A { background: #2f6421 } .rpt-grade.g-B { background: #775800 }
  .rpt-grade.g-C { background: #9c4317 } .rpt-grade.g-D { background: #951b1b }
  .rpt-headline { margin: 0; font-size: 1.2rem; font-weight: 700 }
  .rpt-reasons { margin: .35rem 0; padding-left: 1.2rem }
  .rpt-badge { display: inline-block; padding: .1rem .45rem; border-radius: .3rem; background: #e6eef0; color: #24343b; font-size: .82rem; font-weight: 700 }
  .rpt-numbers, .rpt-cards { display: grid; gap: .45rem; margin: .65rem 0 }
  .rpt-numbers { grid-template-columns: repeat(auto-fit, minmax(min(100%, 5.6rem), 1fr)) }
  .rpt-cards { grid-template-columns: repeat(auto-fit, minmax(min(100%, 8.5rem), 1fr)) }
  .rpt-numbers div, .rpt-cards div { border: 1px solid #d4e1df; border-top: 4px solid var(--tone, #9fb4b0); border-radius: .45rem; padding: .45rem .65rem }
  .rpt-numbers dt, .rpt-cards dt { color: #3d535b; font-size: .84rem; font-weight: 700 }
  .rpt-numbers dd, .rpt-cards dd { margin: .1rem 0 0 }
  .rpt-n { font-size: 1.55rem; font-weight: 800; font-variant-numeric: tabular-nums; line-height: 1.15 }
  .rpt-cards small { display: block; color: #3d535b; font-size: .78rem; line-height: 1.45 }
  .tone-P1 { --tone: #93261c } .tone-P2 { --tone: #7a5300 } .tone-P3 { --tone: #2a526d }
  .tone-observed { --tone: #17663f } .tone-missing { --tone: #9c4317 } .tone-review { --tone: #5b4f86 }
  .tone-unconfirmed { --tone: #55636b } .tone-not-applicable { --tone: #8a989f }
  .rpt-coverage { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: .55rem; margin: .7rem 0 }
  .rpt-coverage div { display: flex; flex-direction: column; padding: .65rem .55rem; text-align: center;
    border: 1px solid #d4e1df; border-radius: .5rem; background: #f1f6f4 }
  .rpt-coverage dt { color: #3d535b; font-size: .85rem; font-weight: 700 }
  .rpt-coverage dd { margin: 0; font-size: .8rem }
  .rpt-disclaimer { border-left: 4px solid #ad5b11; background: #fff4e5; padding: .5rem .8rem; color: #4a2a06 }
  .audit-breakdown { display: grid; grid-template-columns: minmax(0, .85fr) minmax(0, 1.15fr); gap: 1.25rem; align-items: start }
  .rpt-radar-figure { margin: 0; padding: .65rem; border-radius: .7rem; background: #f1f6f4 }
  .rpt-radar-figure figcaption { color: #3d535b; text-align: center; font-size: .82rem }
  .audit-categories { margin: 0; padding: 0; list-style: none }
  .audit-categories li { padding: .55rem 0; border-bottom: 1px solid #e3ecea }
  .rpt-axis { display: inline-grid; place-items: center; width: 1.55rem; height: 1.55rem; margin-right: .35rem;
    border-radius: 50%; background: #eaf2f0; color: #155747; font-size: .8rem; font-weight: 800 }
  .rpt-category-header { color: #3d535b; font-size: .88rem }
  .rpt-category-header strong { color: #182622; font-size: .98rem; margin-right: .45rem }
  .audit-categories meter, .rpt-bars meter { display: block; width: 100%; height: 1rem; accent-color: #226c59 }
  .audit-categories meter::-webkit-meter-optimum-value, .rpt-bars meter::-webkit-meter-optimum-value { background: #226c59 }
  .rpt-trace { color: #3d535b; font-size: .8rem }
  .audit-radar { width: 100%; max-width: 22rem; height: auto; display: block; margin: auto }
  .rpt-bars { list-style: none; margin: 0 0 .6rem; padding: 0 }
  .rpt-bars li { display: grid; grid-template-columns: minmax(0, 1fr) minmax(4.5rem, 10rem) minmax(5.5rem, max-content); gap: .5rem; align-items: center;
    padding: .3rem 0; border-bottom: 1px solid #e3ecea }
  .rpt-table { width: 100%; border-collapse: collapse; font-size: .92rem }
  .rpt-table th, .rpt-table td { padding: .4rem .5rem; border-bottom: 1px solid #d4e1df; text-align: left; vertical-align: top; overflow-wrap: anywhere }
  .rpt-table th { background: #eef4f3 }
  .rpt-details { display: grid; grid-template-columns: minmax(6.5em, max-content) minmax(0, 1fr); gap: .25rem .8rem; margin: .5rem 0 }
  .rpt-details dt { font-weight: 700 }
  .rpt-details dd { margin: 0; overflow-wrap: anywhere; white-space: pre-wrap }
  .rpt-finding { padding: .75rem 0; border-top: 1px solid #d4e1df; overflow-wrap: anywhere; scroll-margin-top: 1rem }
  [aria-labelledby="rpt-gaps"] li { overflow-wrap: anywhere }
  .rpt-finding h4 { margin: 0; display: inline }
  .rpt-fix { border-left: 3px solid #a6c1be; background: #eff6f5; padding: .45rem .65rem }
  .rpt-nav { display: flex; flex-wrap: wrap; gap: 0 1rem; margin: .2rem 0 .6rem }
  @media (max-width: 39rem) {
    .audit-breakdown { grid-template-columns: minmax(0, 1fr) }
    .rpt-coverage { grid-template-columns: minmax(0, 1fr) }
    .rpt-details { grid-template-columns: minmax(0, 1fr) }
    .rpt-details dd { margin-bottom: .3rem }
    .rpt-bars li { grid-template-columns: minmax(0, 1fr) minmax(5.5rem, max-content) }
    .rpt-bars meter { grid-column: 1 / -1; grid-row: 2 }
    .rpt-table thead { display: none }
    .rpt-table tr { display: block; padding: .35rem 0; border-bottom: 1px solid #d4e1df }
    .rpt-table td { display: block; padding: .1rem 0; border: 0 }
    .rpt-table td::before { content: attr(data-label) '：'; font-weight: 700 }
  }
  @media print {
    .rpt-finding, .rpt-cards div, .rpt-numbers div, .rpt-action-list li { break-inside: avoid }
    .rpt-jump, .rpt-nav { display: none }
  }
`;

function link(href: string, label: string): string {
  return `<a href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(label)}</a>`;
}

function sourceMarkup(sources: readonly SourceEntryLike[]): string {
  return sources.map((source) => (source.href ? link(source.href, source.label) : escapeHtml(source.text))).join(' ／ ');
}

function anchorLink(anchor: string | undefined, label: string): string {
  return anchor ? `<a href="#${escapeHtml(anchor)}">${escapeHtml(label)}</a>` : escapeHtml(label);
}

function definitionList(rows: readonly (readonly unknown[])[], className = 'rpt-details'): string {
  return `<dl class="${className}">${rows.map(([label, value]) =>
    `<dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd>`).join('')}</dl>`;
}

function table(headers: readonly string[], rows: readonly (readonly string[])[]): string {
  return `<table class="rpt-table"><thead><tr>${headers.map((header) => `<th scope="col">${escapeHtml(header)}</th>`).join('')}</tr></thead>
  <tbody>${rows.map((cells) => `<tr>${cells.map((cell, index) =>
    `<td data-label="${escapeHtml(headers[index])}">${cell}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
}

function radarGeometry(axes: readonly RadarAxisLike[] | null | undefined): RadarGeometryLike | null {
  if (axes === null || axes === undefined || axes.length < 3) return null;
  const point = (index: number, radius: number): [number, number] => {
    const angle = -Math.PI / 2 + index * Math.PI * 2 / axes.length;
    return [Math.cos(angle) * radius, Math.sin(angle) * radius];
  };
  return {
    rings: RINGS.map((score) => axes.map((_, index) => point(index, score / 100))),
    spokes: axes.map((_, index) => point(index, 1)),
    plot: axes.map((axis, index) => point(index, axis.score / 100)),
    labels: axes.map((axis, index) => ({ point: point(index, 1.17), label: String(axis.index) })),
  };
}

function htmlRadar(axes: readonly RadarAxisLike[] | null | undefined): string {
  const geometry = radarGeometry(axes);
  if (!geometry || axes === null || axes === undefined) return '';
  const mapPoint = ([x, y]: readonly [number, number]): string[] => [110 + 80 * x, 110 + 80 * y].map((n) => n.toFixed(1));
  const polygon = (points: readonly (readonly [number, number])[]): string => points.map((point) => mapPoint(point).join(',')).join(' ');
  const description = axes.map((axis) => `${axis.index} ${axis.label}`).join('、');
  return `<svg class="audit-radar" viewBox="0 0 220 220" role="img" aria-label="分野別等級のレーダーチャート。${escapeHtml(description)}">
    <title>分野別等級のレーダーチャート</title>
    ${geometry.rings.map((ring) => `<polygon fill="none" stroke="#9ebcb3" points="${polygon(ring)}"/>`).join('')}
    ${geometry.spokes.map((point) => `<line x1="110" y1="110" x2="${mapPoint(point)[0]}" y2="${mapPoint(point)[1]}" stroke="#c5d5d5"/>`).join('')}
    <polygon fill="#7fb7a6" fill-opacity=".4" stroke="#226c59" stroke-width="2" points="${polygon(geometry.plot)}"/>
    ${geometry.plot.map((point) => {
      const [x, y] = mapPoint(point);
      return `<circle cx="${x}" cy="${y}" r="2.7" fill="#155747" stroke="#fff" stroke-width="1"/>`;
    }).join('')}
    ${geometry.labels.map(({ point, label }) => {
      const [x, y] = mapPoint(point);
      return `<text x="${x}" y="${y}" dominant-baseline="central" text-anchor="middle" font-size="12">${label}</text>`;
    }).join('')}
  </svg>`;
}

// 簡易モードの内部検査数の内訳（web-audit の modeProjection）。無い報告では何も足さない。
// ここで示す非表示件数は表示の振り分け（実行した内部検査のうち簡易表示から伏せた数）であり、
// カバー率の分母（対象かつ許可された項目 − 対象外）には未実施として含める。割合にせず件数だけを示す。
function modeProjectionLine(modeProjection: ModeProjectionLike | undefined): string {
  if (!modeProjection || typeof modeProjection !== 'object') return '';
  const { total, displayedCount, withheldCounts } = modeProjection;
  if (!Number.isInteger(total) || !Number.isInteger(displayedCount) || total < 0 || displayedCount < 0) return '';
  if (!withheldCounts || typeof withheldCounts !== 'object' || Array.isArray(withheldCounts)) return '';
  const entries = Object.entries(withheldCounts)
    .filter(([, count]) => Number.isInteger(count) && count >= 0)
    .sort(([left], [right]) => left.localeCompare(right));
  const withheld = entries.reduce((sum, [, count]) => sum + count, 0);
  const detail = entries.length ? `（${entries.map(([category, count]) => `${category} ${count} 件`).join('・')}）` : '';
  return `内部検査 ${total} 項目中 ${displayedCount} 項目を表示 ／ 非表示 ${withheld} 項目${detail}`;
}

function overviewSection(view: SummaryView, model: OverviewModelLike | undefined, collapsible = false): string {
  const projectionLine = modeProjectionLine(model?.modeProjection);
  // 公開情報の点検（publicLookup かつ内訳非表示）では採点の行と内訳カードを出さない（仕様08）。
  // 件数と優先度の行は公開でも示す。
  const hideScoring = model?.publicLookup === true && model?.showScores === false;
  const visibleLines = `${view.reasons.length ? `<ul class="rpt-reasons">${view.reasons.map((reason) => `<li>${escapeHtml(reason)}</li>`).join('')}</ul>` : ''}${hideScoring || !view.scoringLine ? ''
    : `
  <p>${escapeHtml(view.scoringLine)}</p>`}
  <p>${escapeHtml(view.countsLine)}</p>
  <p>${escapeHtml(view.priorityLine)}</p>${model?.vulnerabilityLine ? `
  <p>${escapeHtml(model.vulnerabilityLine)}</p>` : ''}${projectionLine ? `
  <p>${escapeHtml(projectionLine)}</p>` : ''}`;
  const scoringDetails = hideScoring ? '' : `<dl class="rpt-numbers">${view.scoringCards.map(([label, value]) =>
    `<div><dt>${escapeHtml(label)}</dt><dd class="rpt-n">${value}</dd></div>`).join('')}</dl>
  <p>${escapeHtml(view.methodLine)}${view.notesLine ? ` ／ ${escapeHtml(view.notesLine)}` : ''}</p>`;
  const showTotal = Boolean(view.grade) && model?.showScore !== false;
  return `<section class="rpt-overview" aria-labelledby="rpt-overall">
  <h2 id="rpt-overall">${model?.publicLookup ? '結果の読み方' : '総合評価'}</h2>
  <div class="rpt-grade-row">
    ${showTotal ? `<p class="rpt-grade g-${escapeHtml(view.grade)}" aria-hidden="true">${escapeHtml(view.grade)}</p>` : ''}
    <div><p class="rpt-headline">${escapeHtml(view.headline)}</p>
      <p>${showTotal ? `<span class="rpt-badge">${escapeHtml(view.statusLabel)}</span> ` : ''}${escapeHtml(view.note)}</p></div>
  </div>
  ${visibleLines}
  ${hideScoring ? '' : collapsible ? `<details><summary>${model?.publicLookup ? '点数を表示しない理由と集計' : '総合評価の内訳'}</summary>${scoringDetails}</details>` : scoringDetails}
  ${model ? `<p class="rpt-disclaimer">${escapeHtml(model.disclaimer)}</p>` : ''}
</section>`;
}

function categoriesSection(view: SummaryView, anchors: ReadonlyMap<string, string | undefined> = new Map<string, string | undefined>()): string {
  const radar = htmlRadar(view.radar);
  return `<section aria-labelledby="rpt-categories">
  <h2 id="rpt-categories">分野別等級</h2>
  <div${radar ? ' class="audit-breakdown"' : ''}>${radar ? `<figure class="rpt-radar-figure">${radar}
    <figcaption>番号は分野の一覧に対応します。</figcaption></figure>` : ''}
  <ol class="audit-categories">${view.categories.map((category) => `<li>
    <div class="rpt-category-header"><strong><span class="rpt-axis">${category.index}</span>${escapeHtml(category.label)}</strong> ${escapeHtml(category.text)}</div>
    ${category.score === null ? '' : `<meter min="0" max="100" value="${category.score}" aria-label="${escapeHtml(category.label)} ${category.score}点"></meter>`}
    ${category.contributors.length ? `<span class="rpt-trace">採点に使った証跡：${category.contributors
      .map((id) => anchorLink(anchors.get(id), id)).join('、')}</span>` : ''}
  </li>`).join('')}</ol></div>
  ${view.unscoredLine ? `<p>${escapeHtml(view.unscoredLine)}</p>` : ''}
</section>`;
}

function prioritySection(model: ReportModel, findingsTarget = '#rpt-findings'): string {
  const actions = model.executive.actions;
  return `<section aria-labelledby="rpt-actions">
  <h2 id="rpt-actions">優先する改善</h2>
  ${actions.length ? `<ol class="rpt-action-list">${actions.map((finding) => {
    const rank = model.riskCards.find((card) => card.key === finding.priority);
    return `<li class="tone-${escapeHtml(finding.priority)}">
      <span class="rpt-badge">${escapeHtml(finding.priority)} ${escapeHtml(rank?.label)}</span>
      <strong>${escapeHtml(finding.title)}</strong>
      ${finding.impact ? `<p><strong>想定される事業上の影響</strong> ${escapeHtml(finding.impact)}</p>` : ''}
      <p>${escapeHtml(finding.recommendation || '担当者が判定根拠を確認し、必要な対応を決めてください。')}</p>
      ${anchorLink(finding.anchor, 'この所見の詳細')}
    </li>`;
  }).join('')}</ol><p><a href="${findingsTarget}">すべての所見を見る</a></p>` :
    '<p>今回確認できた範囲で、改善優先度が付いた所見はありません。</p><p><a href="#rpt-gaps">未確認・対象外の項目を確認する</a></p>'}
  </section>`;
}

function riskSection(model: ReportModel): string {
  const countByStatus: Record<string, number> = Object.fromEntries(model.statusCards.map((card): [string, number] => [card.key, card.count]));
  const coverage = [
    ['判定済み', (countByStatus['observed'] ?? 0) + (countByStatus['missing'] ?? 0) + (countByStatus['review'] ?? 0)],
    ['未確認', countByStatus['unconfirmed'] ?? 0],
    ['対象外', countByStatus['not-applicable'] ?? 0],
    ...(model.coverage?.notRun ? [['未実施', model.coverage.notRun]] : []),
  ];
  const cards = (list: readonly RiskCardDisplayLike[], withDescription: boolean): string => `<dl class="rpt-cards">${list.map((card) => `<div class="tone-${escapeHtml(card.key)}">
    <dt>${escapeHtml(card.key.startsWith('P') ? `${card.key} ${card.label}` : card.label)}</dt>
    <dd><span class="rpt-n">${card.count}</span> 件${withDescription ? `<small>${escapeHtml(card.description)}</small>` : ''}</dd></div>`).join('')}</dl>`;
  return `<section aria-labelledby="rpt-risk">
  <h2 id="rpt-risk">判定の内訳</h2>
  <h3>改善優先度</h3>${cards(model.riskCards, true)}
  <h3>判定の内訳</h3>
  <dl class="rpt-coverage">${coverage.map(([label, count]) =>
    `<div><dt>${label}</dt><dd><span class="rpt-n">${count}</span> 項目</dd></div>`).join('')}</dl>
  <p>${escapeHtml(model.coverageLine)}</p>
  ${cards(model.statusCards, false)}
</section>`;
}

function itemScoresSection(model: ReportModel): string {
  return `<section aria-labelledby="rpt-items">
  <h2 id="rpt-items">項目別判定</h2>
  ${model.itemScores.map((group) => `<h3>${escapeHtml(group.label)}</h3>
  <ul class="rpt-bars">${group.rows.filter((row) => row.points !== null).map((row) => `<li>
    <span>${anchorLink(row.anchor, row.title)} <span class="rpt-trace">${escapeHtml(row.id)}</span></span>
    <meter min="0" max="100" value="${row.points}" aria-label="${escapeHtml(row.title)} ${row.points}点"></meter>
    <span>${escapeHtml(`${row.points} 点（${row.status}）`)}</span>
  </li>`).join('')}${group.absent ? `<li><span>所見なし ${group.absent} 項目</span><span></span><span>未確認（採点から除外）</span></li>` : ''}</ul>`).join('')}
</section>`;
}

function productsSection(model: ReportModel): string {
  return `<section aria-labelledby="rpt-products">
  <h2 id="rpt-products">検出した製品・版</h2>
  <p>公開 HTML から読み取った手がかりです。稼働中の構成と版は管理側で確認してください。</p>
  ${model.products.length ? table(['種別', '名称', '版', '確度', '根拠', '証跡'], model.products.map((row) => [
    escapeHtml(row.kind), escapeHtml(row.name), escapeHtml(row.version), escapeHtml(row.confidence), escapeHtml(row.basis),
    anchorLink(row.anchor, row.id),
  ])) : '<p>製品・版の手がかりは確認できませんでした（製品が無いことを確認したものではありません）。</p>'}
</section>`;
}

function advisoriesSection(model: ReportModel): string {
  const { rows, eol, summaries, truncated } = model.advisories;
  const internal = model.audience === 'internal';
  const headers = ['製品', '版', 'CVE', ...(internal ? ['CISA KEV（内部用）'] : [])];
  return `<section aria-labelledby="rpt-advisories">
  <h2 id="rpt-advisories">既知の脆弱性情報・サポート終了の照合</h2>
  <p>公開 HTML から推定した版を照合データと比べた候補です。実際に配布しているファイル、パッチの適用、影響の有無は未確認です。</p>
  ${definitionList(summaries.map((row) => [`${row.title}（${row.status}）`, row.value]))}
  <h3>CVE 候補（${rows.length}件）</h3>
  ${rows.length ? table(headers, rows.map((row) => [
    escapeHtml(row.component), escapeHtml(row.version), link(row.href, row.cve), ...(internal ? [escapeHtml(row.kev)] : []),
  ])) : '<p>照合で一致した CVE 候補はありません（照合できなかった製品・版は未確認です）。</p>'}
  ${truncated ? '<p>CVE 候補の一部だけを表示しています。全件は照合元のデータで確認してください。</p>' : ''}
  <h3>サポート終了（EOL）の照合（${eol.length}件）</h3>
  ${eol.length ? table(['製品', '版', 'サポートの状態'], eol.map((row) => [
    escapeHtml(row.product), escapeHtml(row.version), escapeHtml(row.state),
  ])) : '<p>照合できた製品・版はありません（未確認）。</p>'}
</section>`;
}

function findingMarkup(finding: FindingView, collapsible: boolean): string {
  const rows = [...finding.details.map(([label, value]) => [label, escapeHtml(value)])];
  if (finding.reference) rows.push(['判定時の参考資料', link(finding.reference.href, finding.reference.label)]);
  if (finding.sources.length) rows.push(['出典', sourceMarkup(finding.sources)]);
  const details = `<dl class="rpt-details">${rows.map(([label, value]) => `<dt>${escapeHtml(label)}</dt><dd>${value}</dd>`).join('')}</dl>`;
  return `<article class="rpt-finding" id="${escapeHtml(finding.anchor)}">
  <h4>${escapeHtml(finding.title)}</h4> <span class="rpt-badge">${escapeHtml(finding.statusLabel)}</span>
  ${finding.priority ? `<span class="rpt-badge">改善優先度 ${escapeHtml(finding.priority)}</span>` : ''}
  <span class="rpt-trace">${escapeHtml(finding.categoryLabel)}</span>
  ${finding.summary ? `<p>${escapeHtml(finding.summary)}</p>` : ''}
  ${finding.fixLabel && finding.recommendation && finding.status !== 'observed' ? `<p class="rpt-fix"><strong>${escapeHtml(finding.fixLabel)}</strong> ${escapeHtml(finding.recommendation)}</p>` : ''}
  ${collapsible ? `<details><summary>根拠・判定基準・出典（${escapeHtml(finding.title)}）</summary>${details}</details>` : details}
</article>`;
}

function findingListSection(findings: readonly FindingView[], collapsible: boolean, { id, title, note }: { id: string; title: string; note?: string }): string {
  return `<section aria-labelledby="${id}">
  <h2 id="${id}">${title}</h2>
  ${note ? `<p>${escapeHtml(note)}</p>` : ''}
  ${findings.map((finding) => findingMarkup(finding, collapsible)).join('')}
</section>`;
}

function foldSection(id: string, title: string, inner: string, collapsible: boolean): string {
  return collapsible
    ? `<section aria-labelledby="${id}"><details class="fold-section"><summary id="${id}">${escapeHtml(title)}</summary>${inner}</details></section>`
    : `<section aria-labelledby="${id}"><h2 id="${id}">${escapeHtml(title)}</h2>${inner}</section>`;
}

function gapsSection(findings: readonly FindingView[], collapsible: boolean): string {
  const unconfirmed = findings.filter((finding) => finding.status === 'unconfirmed').length;
  const notApplicable = findings.filter((finding) => finding.status === 'not-applicable').length;
  const inner = findings.length
    ? `<p>判定できなかった項目と、今回の診断では対象とならなかった項目です。安全とも設定なしとも判定していません。</p>${findings.map((finding) => findingMarkup(finding, collapsible)).join('')}`
    : '<p>該当なし</p>';
  // 件数の見出しだけを見せ、詳細は HTML レポートでも折りたたむ（画面と同じ）。内側の所見の根拠は collapsible のまま。
  return foldSection('rpt-gaps', `未確認・対象外（未確認 ${unconfirmed}件・対象外 ${notApplicable}件）`, inner, true);
}

function scopeSection(model: ReportModel, collapsible: boolean): string {
  const inner = `${definitionList(model.scope)}
  <h3>診断範囲外</h3><ul>${model.outOfScope.map((row) => `<li>${escapeHtml(row)}</li>`).join('')}</ul>`;
  return foldSection('rpt-scope', '診断範囲', inner, collapsible);
}

function offlineEvidenceSection(id: string, evidence: OfflineEvidenceLike): string {
  return `<section aria-labelledby="${id}">
  <h2 id="${id}">${escapeHtml(evidence.title)}</h2>
  <p>${escapeHtml(evidence.note)}</p>
  ${definitionList(evidence.details)}
</section>`;
}

function methodSection(model: ReportModel, collapsible: boolean): string {
  const title = model.showScores ? '評価基準' : '判定基準';
  const inner = `<p>${escapeHtml(model.standards.explanation)}</p>
  <details${collapsible || model.publicLookup ? '' : ' open'}>
    <summary>判定で参照する主な資料</summary>
    <ul>${model.standards.references.map(({ href, label, scope }) => `<li>${link(href, label)}　${escapeHtml(scope)}</li>`).join('')}</ul>
  </details>
  ${definitionList(model.method)}`;
  return foldSection('rpt-method', title, inner, collapsible);
}

export function renderMetaList(meta: readonly StringPair[]): string {
  return definitionList(meta, 'rpt-details rpt-meta');
}

// 結果画面と HTML レポートは本文を共有する。結果画面では内訳と根拠を折りたたみ、HTML レポートでも未確認・対象外の詳細だけを折りたたむ（確認できた所見は印刷用に展開したまま）。
export function renderReportSections(model: ReportModel, { collapsible = false }: { collapsible?: boolean } = {}): string {
  const anchors = new Map(model.findings.map((finding): [string, string | undefined] => [finding.id, finding.anchor]));
  const detailed = model.mode === 'detailed';
  const flatten = (groups: readonly FindingGroupLike[]): FindingView[] => groups.flatMap((group) => group.findings);
  const partition = (rows: readonly FindingView[]): { confirmed: FindingView[]; residual: FindingView[]; gaps: FindingView[] } => ({
    confirmed: rows.filter((finding) => finding.status === 'observed' && finding.group === 'verified'),
    residual: rows.filter((finding) => !(finding.status === 'observed' && finding.group === 'verified')
      && finding.status !== 'unconfirmed' && finding.status !== 'not-applicable'),
    gaps: rows.filter((finding) => finding.status === 'unconfirmed' || finding.status === 'not-applicable'),
  });
  const common = partition(detailed && model.commonFindingGroups
    ? flatten(model.commonFindingGroups)
    : model.findings);
  const additional = detailed && model.additionalFindingGroups
    ? partition(flatten(model.additionalFindingGroups))
    : { confirmed: [], residual: [], gaps: [] };
  // 画面でも PDF と同じく、詳細モード追加分の確認済みは共通節に混ぜず追加診断節に置く（a9-2）。
  const confirmed = common.confirmed;
  const additionalFindings = [...additional.confirmed, ...additional.residual];
  const gaps = [...common.gaps, ...additional.gaps];
  const projectionLine = modeProjectionLine(model.modeProjection);
  // 公開情報の点検（内部利用者向け）でも件数・優先度の行は示す。採点の行とカードは overviewSection が伏せる。
  const head = model.summary && (model.showScores || model.publicLookup)
    ? overviewSection(model.summary, model, collapsible)
    : `<p class="rpt-disclaimer">${escapeHtml(model.disclaimer)}</p>${model.vulnerabilityLine ? `<p>${escapeHtml(model.vulnerabilityLine)}</p>` : ''}${projectionLine ? `<p>${escapeHtml(projectionLine)}</p>` : ''}`;
  const nav = '<nav class="rpt-jump" aria-label="結果ページ内の移動">'
    + '<a href="#rpt-actions">優先する改善</a><a href="#rpt-risk">判定の内訳</a>'
    + (confirmed.length ? '<a href="#rpt-confirmed">確認できた設定</a>' : '')
    + (model.showScores ? '<a href="#rpt-categories">分野別等級</a>' : '')
    + (common.residual.length ? '<a href="#rpt-findings">診断所見</a>' : '')
    + (detailed && additionalFindings.length ? '<a href="#rpt-additional">追加診断</a>' : '')
    + '<a href="#rpt-products">検出したソフトウェア</a><a href="#rpt-advisories">脆弱性情報</a>'
    + '<a href="#rpt-gaps">未確認・対象外</a><a href="#rpt-scope">診断範囲</a><a href="#rpt-method">評価基準</a></nav>';
  return [
    head,
    nav,
    prioritySection(model, common.residual.length ? '#rpt-findings'
      : (detailed && additionalFindings.length ? '#rpt-additional' : '#rpt-confirmed')),
    riskSection(model),
    ...(confirmed.length ? [findingListSection(confirmed, collapsible, {
      id: 'rpt-confirmed', title: '確認できた設定',
      note: '設定を確認できた項目です。安全であることを保証するものではありません。',
    })] : []),
    ...(model.showScores && model.summary ? [categoriesSection(model.summary, anchors), itemScoresSection(model)] : []),
    ...(common.residual.length ? [findingListSection(common.residual, collapsible, {
      id: 'rpt-findings', title: '診断所見',
    })] : []),
    ...(detailed && additionalFindings.length ? [findingListSection(additionalFindings, collapsible, {
      id: 'rpt-additional', title: '詳細モードの追加診断',
    })] : []),
    productsSection(model),
    advisoriesSection(model),
    gapsSection(gaps, collapsible),
    scopeSection(model, collapsible),
    methodSection(model, collapsible),
    ...(model.offlineReplay ? [offlineEvidenceSection('rpt-offline-replay', model.offlineReplay)] : []),
    ...(model.offlineRevocation ? [offlineEvidenceSection('rpt-offline-revocation', model.offlineRevocation)] : []),
    ...(model.tlsReference ? [offlineEvidenceSection('rpt-tls-reference', model.tlsReference)] : []),
  ].join('\n');
}

// 互換用：集計結果（summarizeWebAudit の戻り値）から、総合評価と分野別等級の部分だけを作る。
// 公開情報の点検（publicLookup、または summary.publicLookup）では総合点・分野別等級・採点内訳を出さない（仕様08）。
export function renderAuditSummary(summary: unknown, { publicLookup = false }: { publicLookup?: boolean } = {}): string {
  const isPublic = publicLookup || (isRecord(summary) && summary['publicLookup'] === true);
  const view = describeSummary(summary, { publicLookup: isPublic });
  const model: OverviewModelLike | undefined = isPublic ? { publicLookup: true, showScores: false, showScore: false, audience: 'internal' } : undefined;
  return `<div aria-label="評価サマリー">${overviewSection(view, model)}${isPublic ? '' : categoriesSection(view)}</div>`;
}

const DOC_CSS: string = `
  :root { color-scheme: light; font: 16px/1.65 "Hiragino Sans", "Yu Gothic", Meiryo, system-ui, sans-serif; color: #182622; background: #f4f8f6 }
  * { box-sizing: border-box }
  body { margin: 0 }
  main { max-width: 56rem; margin: 2rem auto; padding: 0 1rem }
  h1, h2, h3 { line-height: 1.3; margin: 0 0 .7rem }
  h1 { font-size: clamp(1.4rem, 4vw, 2rem) }
  h2 { font-size: 1.2rem }
  h3 { font-size: 1.02rem; margin-top: 1rem }
  header, section { background: white; border: 1px solid #cbd9d2; border-radius: .6rem; padding: clamp(.9rem, 3vw, 1.4rem); margin: 1rem 0 }
  a { color: #185e57 }
  @media print { :root { background: white } main { margin: 0; max-width: none } header, section { border: 0; padding: .4rem 0 } }
`;

export function renderAuditHtml(report: unknown, { audience }: { audience?: string } = {}): string {
  const model = withCheckLabels(buildAuditReportModel(report, { audience }));
  return `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>${escapeHtml(model.title)}</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<style>${DOC_CSS}${AUDIT_SUMMARY_CSS}</style>
</head>
<body><main>
<header><h1>${escapeHtml(model.title)}</h1><p><span class="rpt-badge">${escapeHtml(model.audienceLabel)}</span></p>
${renderMetaList(model.meta)}<p>${escapeHtml(model.intro)}</p></header>
${renderReportSections(model)}
</main></body></html>`;
}

// ---- PDF（同じ表示モデルを A4 に描画する。日本語は埋め込みサブセット、ASCII は Courier）----

function sanitizedPdfChar(character: string): string {
  return /[\p{Cc}\p{Cf}]/u.test(character) ? ' ' : character;
}

function pdfCharWidth(character: string, size: number): number {
  const code = sanitizedPdfChar(character).codePointAt(0);
  return code !== undefined && code <= 0x7f ? size * 0.6 : size;
}

// 折り返しは従来の wrap() と同じ基準にし、各行の元の開始位置（コードポイント単位）を保つ。
function wrappedLines(value: unknown, limit: number): { start: number; characters: string[] }[] {
  const lines: { start: number; characters: string[] }[] = [];
  let line: string[] = [];
  let width = 0;
  let start = 0;
  Array.from(displayString(value)).forEach((character, index) => {
    if (character === '\n') {
      lines.push({ start, characters: line });
      line = [];
      width = 0;
      start = index + 1;
      return;
    }
    const safeCharacter = sanitizedPdfChar(character);
    const code = safeCharacter.codePointAt(0);
    const size = code !== undefined && code <= 0x7f ? 1.2 : 2;
    if (width + size > limit) {
      lines.push({ start, characters: line });
      line = [];
      width = 0;
      start = index;
    }
    line.push(character);
    width += size;
  });
  lines.push({ start, characters: line });
  return lines;
}

function wrap(value: unknown, limit: number): string[] {
  return wrappedLines(value, limit)
    .map(({ characters }) => characters.map(sanitizedPdfChar).join(''));
}

const URL_TRAILING_PUNCTUATION: ReadonlySet<string> = new Set('.,;:!?)]、。．，：；！？）］｝」』】>"\'');

function isPdfUrlCharacter(character: string): boolean {
  const code = character.codePointAt(0);
  return code !== undefined && code >= 0x21 && code <= 0x7e && !'<>"\'`'.includes(character);
}

// 印刷される http(s) URL の範囲を、折り返し前の元の文字列基準で返す。
function findPdfUrls(value: unknown): PdfUrlRangeLike[] {
  const characters = Array.from(displayString(value));
  const urls: PdfUrlRangeLike[] = [];
  for (let index = 0; index < characters.length; index += 1) {
    if (characters[index] !== 'h') continue;
    const schemeLength = characters.slice(index, index + 8).join('') === 'https://' ? 8
      : characters.slice(index, index + 7).join('') === 'http://' ? 7 : 0;
    if (!schemeLength) continue;
    let end = index + schemeLength;
    while (end < characters.length) {
      const urlCharacter = characters[end];
      if (urlCharacter === undefined || !isPdfUrlCharacter(urlCharacter)) break;
      end += 1;
    }
    while (end > index + schemeLength) {
      const trailing = characters[end - 1];
      if (trailing === undefined || !URL_TRAILING_PUNCTUATION.has(trailing)) break;
      // [MASKED] の ] はプレースホルダの一部であり、URL末尾の句読点ではない。
      if (characters.slice(end - 8, end).join('') === '[MASKED]') break;
      end -= 1;
    }
    const hostEnd = characters.findIndex((character, position) =>
      position >= index + schemeLength && (character === '/' || character === '?' || character === '#'));
    const effectiveEnd = hostEnd === -1 ? end : Math.min(hostEnd, end);
    if (effectiveEnd > index + schemeLength) {
      urls.push({ start: index, end, url: characters.slice(index, end).join('') });
    }
    index = end - 1;
  }
  return urls;
}

// リンク注釈の URL に機密らしきクエリ値が残らないよう、全置換で伏せる。
// 判定は本文の共有 matcher (web-assets の URL_PARAM 系) に合わせる (AK263):
// パラメータ名は最大3回デコードして判定し (%74oken)、session 系は部分一致でなく
// 小文字セグメント一致 (sessiondata は対象外、jsessionid/phpsessid は対象)、
// 値中の符号化区切り (%26/%2526/%252526 と %3d/%253d/%25253d) と符号化
// userinfo (%40/%2540/%252540) のパスワードも伏せる。各文字は最大1回だけ走査する。
const PDF_ANNOT_PARAM_NAME =
  /api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|secret|token|credential|access[_-]?key|auth|pass/i;
const PDF_ANNOT_PARAM =
  /([?&#;]|%26)((?:[A-Za-z0-9_.\-]|%[0-9A-Fa-f]{2})+)(=|%25253[dD]|%253[dD]|%3[dD])((?:\[MASKED\]|[^\s"'`)\]&;])*)/gi;
const PDF_ANNOT_BARE_PARAM =
  /(^|[\s"'`()<>\[\]{},;:=/])((?:[A-Za-z0-9_.\-]|%[0-9A-Fa-f]{2})+)(=|%25253[dD]|%253[dD]|%3[dD])((?:\[MASKED\]|[^\s"'`)\]&;])*)/gi;
const PDF_ANNOT_USERINFO = /(:\/\/[^/\s@:?#]+:)[^\s/]*@/g;
const PDF_ANNOT_USERINFO_ENCODED = /(:\/\/[^/\s@:?#]+:)[^\s/]*?(?:%252540|%2540|%40)/gi;
// 注釈生成側でも本文と同じ既知トークンを伏せる。区切りは空白だけでなく
// URL内の符号化 (%20/%2520/%252520) と + も認める。本文側で取りこぼした
// Bearer%20<token> 形式が注釈にだけ残らないようにする。
const PDF_ANNOT_BEARER_TOKEN = /\b(Bearer|Basic)(\s+|%252520|%2520|%20|\+)[A-Za-z0-9\-._~+]+={0,2}/gi;
const PDF_ANNOT_JWT_TOKEN =
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const PDF_ANNOT_KNOWN_TOKEN =
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bsk-[A-Za-z0-9_-]{16,}\b|\b(?:AKIA[0-9A-Z]{15,17}|ASIA[0-9A-Z]{16})\b|\bAIza[0-9A-Za-z_-]{35}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g;

function decodePdfParamComponent(value: string): string {
  return value.replace(
    /%([0-9A-Fa-f]{2})/g,
    (_match: string, hex: string): string => String.fromCharCode(Number.parseInt(hex, 16)),
  );
}

// 二重・三重符号化 (%2574oken / %252574oken) も判定できるよう最大3回まで繰り返す。
function decodePdfParamComponentRepeated(value: string): string {
  let decoded = value;
  for (let round = 0; round < 3; round += 1) {
    const next = decodePdfParamComponent(decoded);
    if (next === decoded) break;
    decoded = next;
  }
  return decoded;
}

function isSecretPdfParamName(decodedName: string): boolean {
  if (PDF_ANNOT_PARAM_NAME.test(decodedName)) return true;
  const segments = decodedName.toLowerCase().split(/[^a-z0-9]+/);
  return (
    segments.includes("sid") ||
    segments.includes("session") ||
    segments.includes("sessionid") ||
    segments.includes("jsessionid") ||
    segments.includes("phpsessid")
  );
}

function maskPdfAnnotationParam(prefix: string, name: string, eq: string, value: string): string {
  // findPdfUrls は末尾の [MASKED] を保持し、値の走査も [MASKED] を一単位で受ける。
  // それでも "[MASKED" だけが残った場合は ] を補う。
  if (value === "[MASKED") return `${prefix}${name}${eq}[MASKED]`;
  if (value.startsWith("[MASKED")) return `${prefix}${name}${eq}${value}`;
  if (isSecretPdfParamName(decodePdfParamComponentRepeated(name))) {
    return `${prefix}${name}${eq}[MASKED]`;
  }
  const lowered = value.toLowerCase();
  const ampNeedles: readonly (readonly [string, number])[] = [
    ["%26", 3],
    ["%2526", 5],
    ["%252526", 7],
  ];
  const eqNeedles: readonly (readonly [string, number])[] = [
    ["%3d", 3],
    ["%253d", 5],
    ["%25253d", 7],
  ];
  let from = 0;
  for (;;) {
    let ampIndex = -1;
    let ampLength = 0;
    for (const [needle, length] of ampNeedles) {
      const index = lowered.indexOf(needle, from);
      if (index !== -1 && (ampIndex === -1 || index < ampIndex)) {
        ampIndex = index;
        ampLength = length;
      }
    }
    if (ampIndex === -1) break;
    const restStart = ampIndex + ampLength;
    let eqIndex = -1;
    let eqLength = 0;
    for (const [needle, length] of eqNeedles) {
      const index = lowered.indexOf(needle, restStart);
      if (index !== -1 && (eqIndex === -1 || index < eqIndex)) {
        eqIndex = index;
        eqLength = length;
      }
    }
    if (eqIndex === -1) break;
    const encodedName = value.slice(restStart, eqIndex);
    const encodedLower = encodedName.toLowerCase();
    if (
      !encodedLower.includes("%26") &&
      !encodedLower.includes("%2526") &&
      !encodedLower.includes("%252526") &&
      isSecretPdfParamName(decodePdfParamComponentRepeated(encodedName))
    ) {
      return `${prefix}${name}${eq}${value.slice(0, eqIndex)}[MASKED]`;
    }
    from = eqIndex + eqLength;
  }
  return `${prefix}${name}${eq}${value}`;
}

function maskPdfAnnotationUrl(url: string): string {
  const withoutUserinfo = url
    .replace(PDF_ANNOT_USERINFO, '$1[MASKED]@')
    .replace(PDF_ANNOT_USERINFO_ENCODED, '$1[MASKED]@');
  const withKnownTokens = withoutUserinfo
    .replace(PDF_ANNOT_BEARER_TOKEN, (_match: string, scheme: string, separator: string): string => `${scheme}${separator}[MASKED]`)
    .replace(PDF_ANNOT_JWT_TOKEN, '[MASKED]')
    .replace(PDF_ANNOT_KNOWN_TOKEN, '[MASKED]');
  const maskedParams = withKnownTokens.replace(
    PDF_ANNOT_PARAM,
    (_match: string, prefix: string, name: string, eq: string, value: string): string =>
      maskPdfAnnotationParam(prefix, name, eq, value),
  );
  // Bare encoded form, mirroring the shared matcher (AK263).
  return maskedParams.replace(
    PDF_ANNOT_BARE_PARAM,
    (_match: string, prefix: string, name: string, eq: string, value: string): string => {
      if ((!name.includes("%") && !eq.includes("%")) || value.length === 0) return _match;
      return maskPdfAnnotationParam(prefix, name, eq, value);
    },
  );
}

function pdfUriString(url: string): string {
  let result = '';
  for (const character of url) {
    const code = character.codePointAt(0);
    if (character === '(' || character === ')' || character === '\\') result += `\\${character}`;
    else if (code !== undefined && code >= 0x21 && code <= 0x7e) result += character;
    else for (const byte of Buffer.from(character, 'utf8')) result += `%${byte.toString(16).toUpperCase().padStart(2, '0')}`;
  }
  return result;
}

function utf16Hex(value: string): string {
  return Buffer.from(value, 'utf16le').swap16().toString('hex');
}

function textLine(value: string, x: number, y: number, size: number, { bold = false }: { bold?: boolean } = {}): string {
  const runs = value.match(/[ -~]+|[^ -~]+/gu) ?? [];
  let offset = x;
  return runs.map((run) => {
    // Standard Courier gives ASCII values predictable glyph widths across PDF viewers.
    const ascii = /^[ -~]/.test(run);
    const encoded = ascii ? Buffer.from(run, 'ascii').toString('hex') : utf16Hex(run);
    const command = `BT /${ascii ? 'F2' : 'F1'} ${size} Tf${bold ? ' 2 Tr 0.3 w' : ''} 1 0 0 1 ${offset.toFixed(2)} ${y.toFixed(2)} Tm <${encoded}> Tj${bold ? ' 0 Tr' : ''} ET\n`;
    offset += Array.from(run).length * size * (ascii ? 0.6 : 1);
    return command;
  }).join('');
}

const INK: string = '0.08 0.17 0.19';
const ACCENT: string = '0.04 0.41 0.39';
const HAIRLINE: string = '0.74 0.83 0.82';
const TONES: Record<string, string> = {
  P1: '0.58 0.15 0.11', P2: '0.48 0.33 0', P3: '0.16 0.32 0.43', observed: '0.09 0.4 0.25', missing: '0.61 0.26 0.09',
  review: '0.36 0.31 0.53', unconfirmed: '0.33 0.39 0.42', 'not-applicable': '0.54 0.6 0.62',
};

function createPdfLayout(title: string): PdfLayout {
  const pages: string[] = [];
  const links: PdfLinkLike[][] = [];
  let y = 0;
  const out = (command: string): void => {
    const lastIndex = pages.length - 1;
    pages[lastIndex] = (pages[lastIndex] ?? 'undefined') + command;
  };
  const newPage = ({ cover = false }: { cover?: boolean } = {}): void => {
    pages.push('');
    links.push([]);
    if (cover) {
      out(`${INK} rg 0 655 595 187 re f\n`);
      out(`${ACCENT} rg 45 692 38 3 re f\n`);
      out('0.78 0.96 0.93 rg 0.78 0.96 0.93 RG\n' + textLine('SECURI / AIGENT ACE', 45, 790, 10, { bold: true }));
      out('1 1 1 rg 1 1 1 RG\n' + textLine(title, 45, 739, 25, { bold: true }));
      out(`${INK} rg ${INK} RG\n`);
      y = 632;
      return;
    }
    out(`${INK} rg ${INK} RG\n` + textLine(title, 45, 800, 15, { bold: true }));
    out(`${ACCENT} RG 0.8 w 45 790 m 550 790 l S\n${INK} RG\n`);
    y = 770;
  };
  const ensure = (height: number): void => {
    if (y - height < 58) newPage();
  };
  const write = (value: string, { size = 9.5, indent = 0, width = 505 - indent, bold = false, gap = 5, tone = INK }: PdfWriteOptions = {}): void => {
    const limit = Math.max(8, Math.floor((2 * width) / size) - 1);
    const lines = wrappedLines(value, limit);
    const urls = findPdfUrls(value);
    const height = lines.length * (size + gap);
    if (height <= 712) ensure(height);
    for (const line of lines) {
      ensure(size + gap);
      const baseline = y - size;
      const lineText = line.characters.map(sanitizedPdfChar).join('');
      out(`${tone} rg ${tone} RG\n` + textLine(lineText, 45 + indent, baseline, size, { bold }));
      // 折り返しで切れた URL の断片にも元の URL への矩形を付ける（表示位置は変えない）。
      for (const { start, end, url } of urls) {
        const fragmentStart = Math.max(start, line.start);
        const fragmentEnd = Math.min(end, line.start + line.characters.length);
        if (fragmentStart >= fragmentEnd) continue;
        const prefixWidth = (to: number): number => line.characters.slice(0, to - line.start)
          .reduce((total, character) => total + pdfCharWidth(character, size), 0);
        const x = 45 + indent;
        const currentLinks = links[links.length - 1];
        if (currentLinks !== undefined) {
          currentLinks.push({
            url,
            rect: [x + prefixWidth(fragmentStart), baseline - 2, x + prefixWidth(fragmentEnd), baseline + size],
          });
        }
      }
      y -= size + gap;
    }
  };
  const heading = (value: string): void => {
    ensure(64);
    y -= 8;
    write(value, { size: 13, bold: true, gap: 4, tone: ACCENT });
    out(`${HAIRLINE} RG 0.5 w 45 ${(y + 1).toFixed(1)} m 550 ${(y + 1).toFixed(1)} l S\n${INK} RG\n`);
    y -= 6;
  };
  // 直前の行の下に、文字と重ならない位置で棒を描く（行送りの余白の下）。
  const bar = (x: number, value: number, width = 160): void => {
    ensure(10);
    const bottom = y - 7;
    out(`0.84 0.9 0.88 rg ${x} ${bottom.toFixed(1)} ${width} 5 re f\n`);
    if (value > 0) out(`0.13 0.42 0.35 rg ${x} ${bottom.toFixed(1)} ${(width * value / 100).toFixed(1)} 5 re f\n`);
    out(`${INK} rg\n`);
    y = bottom - 5;
  };
  const cards = (list: readonly PdfCardLike[], columns: number): void => {
    const height = 44;
    ensure(height + 8);
    const width = (505 - (columns - 1) * 8) / columns;
    list.forEach((card, index) => {
      const x = 45 + index * (width + 8);
      const tone = (card.key !== undefined ? TONES[card.key] : undefined) ?? '0.62 0.7 0.69';
      out(`0.95 0.97 0.97 rg ${HAIRLINE} RG 0.6 w ${x.toFixed(1)} ${(y - height).toFixed(1)} ${width.toFixed(1)} ${height} re B\n`);
      out(`${tone} rg ${x.toFixed(1)} ${(y - 3).toFixed(1)} ${width.toFixed(1)} 3 re f\n${INK} rg ${INK} RG\n`);
      out(textLine(card.title, x + 6, y - 15, 8.5));
      out(textLine(String(card.count), x + 6, y - 36, 16, { bold: true }));
      out(textLine(card.unit ?? '件', x + 8 + String(card.count).length * 9.6 + 4, y - 36, 8.5));
    });
    y -= height + 10;
  };
  return {
    pages, links, out, newPage, ensure, write, heading, bar, cards,
    get y() { return y; },
    set y(value) { y = value; },
  };
}

function pdfRadar(axes: readonly RadarAxisLike[] | null | undefined, centerX: number, centerY: number): string {
  const geometry = radarGeometry(axes);
  if (!geometry) return '';
  const mapPoint = ([x, y]: readonly [number, number]): string[] => [centerX + 62 * x, centerY - 62 * y].map((n) => n.toFixed(1));
  const path = (points: readonly (readonly [number, number])[]): string => points.map((point, i) => mapPoint(point).join(' ') + (i ? ' l' : ' m')).join(' ') + ' h';
  const rings = geometry.rings.map((ring) => path(ring) + ' S\n').join('');
  const spokes = geometry.spokes.map((point) => `${centerX} ${centerY} m ${mapPoint(point).join(' ')} l S\n`).join('');
  const labels = geometry.labels.map(({ point, label }) => {
    const [x = 0, y = 0] = mapPoint(point).map(Number);
    return textLine(label, x - label.length * 2.7, y - 3, 9);
  }).join('');
  return '0.95 0.97 0.97 rg 381 ' + String(centerY - 91) + ' 169 182 re f\n'
    + '0.77 0.84 0.83 RG 0.6 w\n' + rings + spokes + `0.67 0.84 0.81 rg ${ACCENT} RG 1.4 w\n`
    + path(geometry.plot) + ` B\n${INK} rg ${INK} RG\n` + labels;
}

function pdfCover(doc: PdfLayout, model: ReportModel): void {
  const criteria = '評価基準｜OWASPのHTTPヘッダー資料・IETF RFCなどを参考。'
    + (model.showScores ? '等級付けはSecuri独自。' : '');
  doc.out('1 1 1 rg 1 1 1 RG\n' + textLine(criteria, 45, 712, 9));
  doc.out(`${INK} rg ${INK} RG\n`);
  const view = model.summary;
  for (const [label, value] of model.meta) doc.write(`${label}　${value}`, { size: 10, gap: 6 });
  doc.heading('経営者向け要約');
  if (model.showScores && model.showScore && view) {
    doc.write(view.headline, { size: 24, bold: true, tone: ACCENT, gap: 8 });
    doc.write(`${view.statusLabel}　${view.note}`, { size: 10.5, gap: 6 });
  } else if (model.publicLookup && view) {
    // 公開情報の点検では総合点・等級を出さず、理由だけを示す（仕様08）。
    doc.write(view.note, { size: 10.5, gap: 6 });
    // 簡易PDFには要約ページが無いため件数と優先度の行を表紙に載せる（詳細は pdfSummary が載せる）。
    if (model.mode === 'simple') {
      doc.write(view.countsLine, { size: 10 });
      doc.write(view.priorityLine, { size: 10 });
    }
  }
  const coverageLine = model.mode
    ? model.coverageLine.replace(' ／ 診断カバー率 ', ' ／\n 診断カバー率 ')
    : model.coverageLine;
  doc.write(coverageLine, { size: 10.5, bold: true, gap: 6 });
  const projectionLine = modeProjectionLine(model.modeProjection);
  if (projectionLine) doc.write(projectionLine, { size: 10, gap: 6 });
  doc.write(model.intro, { size: 10 });
  doc.write(model.disclaimer, { size: 9 });
  if (model.vulnerabilityLine) doc.write(model.vulnerabilityLine, { size: 9 });
  if (!model.showScores && !model.publicLookup) {
    for (const reason of model.gradeReasons ?? []) doc.write(reason, { size: 9 });
  }
  doc.heading('優先する改善');
  if (!model.executive.actions.length) {
    doc.write('今回の診断で改善優先度が付いた項目はありません。');
  }
  for (const finding of model.executive.actions) {
    doc.ensure(68);
    doc.write(`${finding.priority}　${finding.title}（${finding.statusLabel}）`,
      { size: 11, bold: true, tone: finding.priority ? TONES[finding.priority] : undefined });
    if (finding.impact) {
      doc.write(`想定される事業上の影響　${finding.impact}`, { size: 9, indent: 8, gap: 4 });
    }
    doc.write(`改善方法　${finding.recommendation}`,
      { size: 9, indent: 8, gap: 5 });
  }
}

function pdfModeComparison(doc: PdfLayout, publicLookup: boolean): void {
  const columns: readonly number[] = [245, 130, 130];
  const size = 9;
  const comparison = publicLookup ? PUBLIC_MODE_COMPARISON_ROWS : MODE_COMPARISON_ROWS;
  const rows: string[][] = [['診断項目', '簡易診断', '詳細診断'], ...comparison];
  const prepared = rows.map((row) => {
    const lines = row.map((cell, i) => wrap(cell, Math.floor(2 * ((columns[i] ?? 0) - 16) / size)));
    return { lines, height: 6 + Math.max(...lines.map((cell) => cell.length)) * 12 };
  });
  doc.ensure(100 + prepared.reduce((sum, row) => sum + row.height, 0));
  doc.heading(publicLookup ? '一般の公開ドメインで確認できる項目' : '簡易診断と詳細診断の比較');
  for (const [index, { lines, height }] of prepared.entries()) {
    const bottom = doc.y - height;
    const background = index === 0 ? '0.86 0.93 0.91' : (index % 2 ? '1 1 1' : '0.96 0.98 0.97');
    doc.out(`${background} rg 45 ${bottom} 505 ${height} re f\n`);
    doc.out(`${HAIRLINE} RG 0.5 w 45 ${bottom} m 550 ${bottom} l S\n${INK} rg ${INK} RG\n`);
    let x = 45;
    for (const [column, cell] of lines.entries()) {
      for (const [line, value] of cell.entries()) {
        doc.out(textLine(value, x + 8, doc.y - 12 - line * 12, size, { bold: index === 0 }));
      }
      x += columns[column] ?? 0;
    }
    doc.y = bottom;
  }
  doc.y -= 6;
  doc.write(publicLookup ? PUBLIC_MODE_COMPARISON_NOTE : MODE_COMPARISON_NOTE, { size: 8.5, gap: 3 });
  doc.write('失効確認は署名を検証済みの保存CRLと、診断時に観測したOCSP情報に限ります。', { size: 8.5, gap: 5 });
}

function pdfSummary(doc: PdfLayout, model: ReportModel): void {
  const view = model.summary;
  doc.heading('改善優先度と判定の内訳');
  doc.cards(model.riskCards.map((card) => ({ key: card.key, title: `${card.key} ${card.label}`, count: card.count })), 3);
  for (const card of model.riskCards) doc.write(`${card.key} ${card.label}：${card.description}`, { size: 9 });
  doc.write(model.coverageLine);
  doc.cards(model.statusCards.map((card) => ({ key: card.key, title: card.label, count: card.count })), 5);
  if (!model.showScores) {
    // 公開情報の点検では採点の理由・カード・行を出さない。件数と優先度の行だけを示す（仕様08）。
    if (model.publicLookup && view) {
      doc.write(view.countsLine);
      doc.write(view.priorityLine);
      doc.write(view.methodLine + (view.notesLine ? ` ／ ${view.notesLine}` : ''));
    }
    return;
  }
  if (!view) return;
  for (const reason of view.reasons) doc.write(`・${reason}`, { indent: 8 });
  doc.cards(view.scoringCards.map(([title, value]) => ({ title, count: value, unit: '項目' })), 7);
  for (const line of [view.scoringLine, view.countsLine, view.priorityLine,
    view.methodLine + (view.notesLine ? ` ／ ${view.notesLine}` : '')]) doc.write(line);
}

function pdfCategories(doc: PdfLayout, model: ReportModel): void {
  const view = model.summary;
  if (!view) return;
  // 見出しとレーダーが改ページで分かれないよう、図の高さを含めて先に確保する。図と一覧が同じページの場合だけ図の下へ進める。
  doc.ensure(view.radar ? 250 : 90);
  doc.heading('分野別等級');
  const top = doc.y;
  const page = doc.pages.length;
  doc.out(pdfRadar(view.radar, 465, top - 94));
  for (const category of view.categories) {
    doc.write(`${category.index}. ${category.label}　${category.text}`, { size: 9, width: 322 });
    if (category.score !== null) doc.bar(45, category.score, 220);
    if (category.contributors.length) doc.write(`採点に使った証跡：${category.contributors.join('、')}`, { size: 7.5, indent: 10, width: 320 });
  }
  if (view.radar && doc.pages.length === page && doc.y > top - 192) doc.y = top - 192;
  if (view.unscoredLine) doc.write(view.unscoredLine, { size: 9 });
  doc.heading('項目別判定');
  for (const group of model.itemScores) {
    doc.write(group.label, { size: 10, bold: true });
    for (const row of group.rows) {
      if (row.points === null) continue;
      doc.write(`${row.title}（${row.id}）　${row.points} 点（${row.status}）`, { size: 9, indent: 8 });
      doc.bar(53, row.points);
    }
    if (group.absent) doc.write(`所見なし ${group.absent} 項目　未確認（採点から除外）`, { size: 9, indent: 8 });
  }
}

function pdfInventory(doc: PdfLayout, model: ReportModel): void {
  doc.heading('検出した製品・版');
  doc.write('公開 HTML から読み取った手がかりです。稼働中の構成と版は管理側で確認してください。', { size: 9 });
  if (!model.products.length) doc.write('製品・版の手がかりは確認できませんでした（製品が無いことを確認したものではありません）。');
  for (const row of model.products) {
    doc.write(`${row.kind}｜${row.name}｜${row.version}｜${row.confidence}｜根拠 ${row.basis}｜証跡 ${row.id}`, { indent: 8 });
  }
  const { rows, eol, summaries, truncated } = model.advisories;
  doc.heading('既知の脆弱性情報・サポート終了の照合');
  doc.write('公開 HTML から推定した版を照合データと比べた候補です。実際に配布しているファイル、パッチの適用、影響の有無は未確認です。', { size: 9 });
  for (const row of summaries) doc.write(`${row.title}（${row.status}）　${row.value}`);
  doc.write(`CVE 候補（${rows.length}件）`, { size: 10, bold: true });
  if (!rows.length) doc.write('照合で一致した CVE 候補はありません（照合できなかった製品・版は未確認です）。');
  for (const row of rows) {
    doc.write(`${row.component} ${row.version}｜${row.cve}${row.kev ? `｜CISA KEV（内部用）：${row.kev}` : ''}｜${row.href}`, { indent: 8 });
  }
  if (truncated) doc.write('CVE 候補の一部だけを表示しています。全件は照合元のデータで確認してください。');
  doc.write(`サポート終了（EOL）の照合（${eol.length}件）`, { size: 10, bold: true });
  if (!eol.length) doc.write('照合できた製品・版はありません（未確認）。');
  for (const row of eol) doc.write(`${row.product} ${row.version}｜${row.state}`, { indent: 8 });
}

function findingLines(finding: FindingView): string[] {
  const rows = finding.details
    .filter(([label]) => !['判定', '改善優先度', '取得日時'].includes(label))
    .map(([label, value]) => `${label}　${value}`);
  if (finding.reference) rows.push(`判定時の参考資料　${finding.reference.label} ${finding.reference.href}`);
  if (finding.sources.length) rows.push(`出典　${finding.sources.map((source) => source.href && source.label !== source.href ? `${source.label} ${source.href}` : source.text).join(' ／ ')}`);
  return rows;
}

function pdfFindings(doc: PdfLayout, groups: readonly FindingGroupLike[], title = '診断所見（判定根拠別）'): void {
  // 状態が判定済みでも根拠の確度の記録がない所見（unknown）は HTML と同じく判定済み側に載せる。未確認・対象外は末尾の一覧に残す。
  const visibleGroups = groups.flatMap((group) => {
    if (group.id === 'verified' || group.id === 'inferred') return [group];
    if (group.id !== 'unknown') return [];
    const findings = group.findings.filter((finding) => ['observed', 'missing', 'review'].includes(finding.status));
    return findings.length ? [{
      ...group, title: '確認できた設定（確度の記録なし）',
      description: '設定の有無は判定できましたが、根拠の確度の記録がありません。',
      findings,
    }] : [];
  });
  doc.heading(title);
  if (!visibleGroups.length) doc.write('取得できた所見はありません。');
  for (const group of visibleGroups) {
    doc.ensure(82);
    doc.write(`${group.title}（${group.findings.length}件）`, { size: 10.5, bold: true });
    doc.write(group.description, { size: 8.5 });
    for (const finding of group.findings) {
      const lines = findingLines(finding);
      const height = lines.reduce((total, line) => total + wrap(line, 109).length * 14, 38);
      if (height <= 640) doc.ensure(height);
      doc.y -= 4;
      // PDF は根拠を常に展開して示すため、観測値と改善方法は明細の行だけに載せる（結果画面の要約行と同じ値）。
      doc.write(`${finding.priority ? `[${finding.priority}] ` : ''}${finding.title}（${finding.statusLabel}）`,
        { size: 10.5, bold: true, tone: finding.priority ? (TONES[finding.priority] ?? INK) : INK });
      if (finding.summary && !finding.details.some(([, value]) => value === finding.summary)) doc.write(finding.summary, { indent: 8 });
      for (const line of lines) doc.write(line, { size: 9, indent: 8 });
    }
  }
}

function pdfSimpleResults(doc: PdfLayout, model: ReportModel): void {
  doc.heading('診断所見の一覧');
  const determined = model.findings.filter((finding) => ['observed', 'missing', 'review'].includes(finding.status));
  for (const finding of determined) {
    const heading = `${finding.title}（${finding.statusLabel}）`;
    const options = { size: 9, indent: 8 };
    const criterion = finding.details.find(([label]) => label === '判定基準')?.[1];
    const reference = finding.reference ?? finding.sources.find((source) => source.href);
    const referenceText = reference?.label === reference?.href ? reference?.href
      : reference && `${reference.label} ${reference.href}`;
    const lines = [
      finding.summary,
      criterion && `判定基準　${criterion}`,
      referenceText && `参考資料　${referenceText}`,
      finding.fixLabel && finding.recommendation ? `${finding.fixLabel}　${finding.recommendation}` : null,
    ].filter((line): line is string => Boolean(line));
    const rowHeight = lines.reduce((height, line) => height + wrap(line, 109).length * 14, 28);
    if (rowHeight <= 640) doc.ensure(rowHeight);
    doc.write(heading, { size: 10, bold: true, gap: 2 });
    for (const line of lines) doc.write(line, options);
  }
  pdfGaps(doc, model);
}

function pdfGaps(doc: PdfLayout, model: ReportModel): void {
  doc.heading('未確認・対象外・診断範囲外');
  const list = (title: string, rows: readonly GapRowLike[]): void => {
    doc.write(`${title}（${rows.length}件）`, { size: 10, bold: true });
    if (!rows.length) doc.write('該当なし', { indent: 8 });
    for (const row of rows) {
      doc.write(`${row.title}（${row.id}）：${row.reason}`, { indent: 8 });
      if (row.fixLabel && row.recommendation) doc.write(`${row.fixLabel}　${row.recommendation}`, { indent: 16, size: 9 });
      if (row.sourceLabel) doc.write(`参照先　${row.sourceHref ? `${row.sourceLabel} ${row.sourceHref}` : row.sourceLabel}`, { indent: 16, size: 9 });
    }
  };
  list('未確認の項目', model.unconfirmed);
  list('対象外の項目', model.notApplicable);
  doc.write('診断範囲外', { size: 10, bold: true });
  for (const row of model.outOfScope) doc.write(`・${row}`, { indent: 8 });
  for (const evidence of [model.offlineReplay, model.offlineRevocation, model.tlsReference].filter((evidence): evidence is OfflineEvidenceLike => Boolean(evidence))) {
    doc.heading(evidence.title);
    doc.write(evidence.note);
    for (const [label, value] of evidence.details) doc.write(`${label}　${value}`);
  }
  doc.heading('診断範囲');
  for (const [label, value] of model.scope) doc.write(`${label}　${value}`);
  pdfMethod(doc, model);
}

function pdfMethod(doc: PdfLayout, model: ReportModel): void {
  const methodLines = model.method.map(([label, value]) => `${label}　${value}`);
  doc.ensure(112);
  doc.heading(model.showScores ? '評価基準' : '判定基準');
  doc.write(model.standards.explanation, { size: 9 });
  for (const line of methodLines) doc.write(line, { size: 9 });
  doc.ensure(64);
  doc.heading('判定で参照する主な資料');
  for (const { label, href, scope } of model.standards.references) {
    doc.write(`${label}　${scope}　${href}`, { size: 9 });
  }
}

// 仕様08のフッター: 全ページに対象ホスト・観測日時（JST）・ルール版・ページ番号を置く。
function pdfFooterHost(target: unknown): string {
  const raw = displayString(target).trim();
  if (!raw) return '対象ホスト記録なし';
  try {
    const host = new URL(raw).hostname;
    if (host) return host;
  } catch {
    // URL として解釈できない入力は、スキームとパスを落とした先頭だけを出す。
  }
  return raw.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0] || '対象ホスト記録なし';
}

function pdfFooterObserved(meta: readonly StringPair[] | undefined): string {
  const value = meta?.find(([label]) => label === '診断日時（取得日時）')?.[1] ?? '';
  const time = Date.parse(value);
  if (Number.isNaN(time)) return value || '診断日時記録なし';
  const jst = new Date(time + 9 * 3600_000);
  const pad = (n: number): string => String(n).padStart(2, '0');
  return `${jst.getUTCFullYear()}-${pad(jst.getUTCMonth() + 1)}-${pad(jst.getUTCDate())} ${pad(jst.getUTCHours())}:${pad(jst.getUTCMinutes())} JST`;
}

function pdfFooterLine(model: ReportModel): string {
  const host = pdfFooterHost(model.target);
  const observed = pdfFooterObserved(model.meta);
  const versionRow = model.meta?.find(([label]) => label === '評価基準')?.[1];
  const version = versionRow ? versionRow.replace(/（[^）]*）$/, '') : WEB_SCORE_METHOD.version;
  const widthOf = (text: string): number => Array.from(text).reduce((total, character) => total + pdfCharWidth(character, 8), 0);
  const limit = 298;
  const full = `${host} / ${observed} / ${version}`;
  if (widthOf(full) <= limit) return full;
  const shorter = `${host} / ${observed}`;
  if (widthOf(shorter) <= limit) return shorter;
  let truncated = shorter;
  while (truncated.length > 1 && widthOf(`${truncated}…`) > limit) truncated = truncated.slice(0, -1);
  return `${truncated}…`;
}

function pdfPages(model: ReportModel): { links: PdfLinkLike[][]; pages: string[] } {
  const doc = createPdfLayout(model.title);
  doc.newPage({ cover: true });
  pdfCover(doc, model);
  doc.newPage();
  if (model.mode === 'simple') {
    pdfSimpleResults(doc, model);
  } else {
    pdfSummary(doc, model);
    if (model.showScores) pdfCategories(doc, model);
    pdfInventory(doc, model);
    const detailed = model.mode === 'detailed';
    pdfFindings(doc, detailed ? (model.commonFindingGroups ?? model.findingGroups) : model.findingGroups);
    if (detailed && model.additionalFindingGroups) pdfFindings(doc, model.additionalFindingGroups, '詳細モードの追加診断');
    pdfGaps(doc, model);
  }
  if (model.mode) pdfModeComparison(doc, model.publicLookup);
  return {
    links: doc.links,
    pages: doc.pages.map((page, index) => page + `${HAIRLINE} RG 0.5 w 45 49 m 550 49 l S\n${INK} rg\n` + textLine(`${index + 1} / ${doc.pages.length}`, 500, 34, 9)
      + textLine(model.audienceLabel, 45, 34, 8) + textLine(pdfFooterLine(model), 198, 34, 8)),
  };
}

export function renderAuditPdf(report: unknown, { audience }: { audience?: string } = {}): BufferBytes {
  const model = withCheckLabels(buildAuditReportModel(report, { audience }));
  const { pages, links } = pdfPages(model);
  return buildPdf(pages, links);
}

// 証跡 PDF の本文は復号可能な16進文字列で埋め込むだけのため、描画前にマスクする。
function maskEvidenceText(value: string): string {
  return maskSecrets(value).maskedText;
}

export function renderExecutionEvidencePdf(title: string, sections: readonly { readonly heading: string; readonly lines: readonly string[] }[]): BufferBytes {
  const doc = createPdfLayout(maskEvidenceText(title));
  doc.newPage();
  // Mask the lines of all sections as one document so a PEM block split
  // across sections fails closed instead of leaking the next section
  // (AK263). A spanning block collapses the affected lines into the
  // placeholder, so later sections simply render fewer body lines.
  const segmentCounts = sections.map((section) =>
    section.lines.length === 0 ? 0 : section.lines.join('\n').split('\n').length);
  const allLines = sections.flatMap((section) => [...section.lines]).join('\n');
  const maskedSegments = allLines.length === 0 ? [] : maskEvidenceText(allLines).split('\n');
  let cursor = 0;
  for (let index = 0; index < sections.length; index += 1) {
    const section = sections[index];
    if (section === undefined) continue;
    doc.heading(maskEvidenceText(section.heading));
    if (section.lines.length === 0) continue;
    const group = maskedSegments.slice(cursor, cursor + (segmentCounts[index] ?? 0));
    cursor += group.length;
    for (const line of group) doc.write(line);
  }
  for (const line of maskedSegments.slice(cursor)) doc.write(line);
  return buildPdf(doc.pages, doc.links);
}

// F1 の各実行で使われた文字を集める。/ToUnicode の対象は実際に描画した文字だけにする。
function pdfF1Characters(pages: readonly string[]): string[] {
  const characters: Set<string> = new Set();
  for (const page of pages) {
    for (const [, hex] of page.matchAll(/BT \/F1 [\d.]+ Tf(?: 2 Tr 0\.3 w)? 1 0 0 1 [\d.]+ [\d.]+ Tm <([0-9a-f]*)> Tj/g)) {
      if (hex === undefined) continue;
      const text = Buffer.from(hex, 'hex').swap16().toString('utf16le');
      for (const character of text) characters.add(character);
    }
  }
  return [...characters].sort((a, b) => (a.codePointAt(0) ?? 0) - (b.codePointAt(0) ?? 0));
}

// UniJIS-UTF16-H では文字列内の文字コード自体が UTF-16BE のコード単位なので、
// /ToUnicode は文字コードから Unicode への恒等写像でよい（CID からではない）。
// 代理文字対（4 バイトの項）は Poppler が拒否し行の続きを落とすため外す。BMP の日本語が対象で、
// 対象外の文字は抽出器側のエンコーディング経由のフォールバックに委ねる。
function pdfToUnicodeCMap(characters: readonly string[]): string {
  const bmpCharacters = characters.filter((character) => {
    const codePoint = character.codePointAt(0);
    return codePoint !== undefined && codePoint <= 0xffff && !(codePoint >= 0xd800 && codePoint <= 0xdfff);
  });
  const blocks: string[] = [];
  for (let index = 0; index < bmpCharacters.length; index += 100) {
    const chunk = bmpCharacters.slice(index, index + 100);
    const entries = chunk.map((character) => {
      const hex = utf16Hex(character);
      return `<${hex}> <${hex}>`;
    }).join('\n');
    blocks.push(`${chunk.length} beginbfchar\n${entries}\nendbfchar`);
  }
  return [
    '/CIDInit /ProcSet findresource begin',
    '12 dict begin',
    'begincmap',
    '/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def',
    '/CMapName /Adobe-Identity-UCS def',
    '/CMapType 2 def',
    '3 begincodespacerange',
    '<0000> <D7FF>',
    '<D800DC00> <DBFFDFFF>',
    '<E000> <FFFF>',
    'endcodespacerange',
    ...blocks,
    'endcmap',
    'CMapName currentdict /CMap defineresource pop',
    'end',
    'end',
    '',
  ].join('\n');
}

/** Embedded subset font (AK310): Noto Sans JP subset under OFL 1.1; see data/fonts/SOURCE.json. */
interface PdfEmbeddedFont {
  readonly program: BufferBytes;
  readonly compressedProgram: BufferBytes;
  readonly compressedCidToGidMap: BufferBytes;
  /** Unicode codepoint (CID) -> advance in 1000-unit em, for every subset glyph. */
  readonly widths: ReadonlyMap<number, number>;
  readonly fontBBox: readonly number[];
  readonly ascent: number;
  readonly descent: number;
  readonly capHeight: number;
  readonly stemV: number;
}

let embeddedPdfFontCache: PdfEmbeddedFont | null | undefined;

function parseEmbeddedPdfFont(cidmapJson: string, program: BufferBytes): PdfEmbeddedFont | null {
  const parsed: unknown = JSON.parse(cidmapJson);
  if (!isRecord(parsed)) return null;
  const metrics: unknown = parsed['metrics'];
  if (!isRecord(metrics)) return null;
  const bboxValue: unknown = metrics['fontBBox'];
  if (!Array.isArray(bboxValue) || bboxValue.length !== 4
    || bboxValue.some((value: unknown) => typeof value !== 'number')) return null;
  const ascent: unknown = metrics['ascent'];
  const descent: unknown = metrics['descent'];
  const capHeight: unknown = metrics['capHeight'];
  const stemV: unknown = metrics['stemV'];
  if (typeof ascent !== 'number' || typeof descent !== 'number'
    || typeof capHeight !== 'number' || typeof stemV !== 'number') return null;
  const glyphsValue: unknown = parsed['glyphs'];
  if (!isRecord(glyphsValue)) return null;
  const widths = new Map<number, number>();
  const cidToGidMap = new Uint8Array(65536 * 2);
  for (const [key, value] of Object.entries(glyphsValue)) {
    const codepoint = Number(key);
    if (!Number.isInteger(codepoint) || codepoint < 0 || codepoint > 0xffff || !isRecord(value)) continue;
    const gid: unknown = value['gid'];
    const width: unknown = value['width'];
    if (typeof gid !== 'number' || typeof width !== 'number') continue;
    widths.set(codepoint, width);
    cidToGidMap[codepoint * 2] = (gid >> 8) & 0xff;
    cidToGidMap[codepoint * 2 + 1] = gid & 0xff;
  }
  if (!widths.size) return null;
  return {
    program,
    compressedProgram: deflateSync(program, { level: 9 }),
    compressedCidToGidMap: deflateSync(Buffer.from(cidToGidMap), { level: 9 }),
    widths,
    fontBBox: bboxValue as readonly number[],
    ascent,
    descent,
    capHeight,
    stemV,
  };
}

// Lazy, cached load of the vendored subset (data/fonts/ next to src/).
// Any failure (missing files in a partial deploy artifact, malformed map)
// returns null and buildPdf falls back to the predefined CID font below.
// The fallback must not be silent: warn once per process so a partial
// deployment is visible in the logs instead of degrading every PDF.
let embeddedPdfFontLoadWarned = false;

function warnEmbeddedPdfFontFallbackOnce(reason: string): void {
  if (embeddedPdfFontLoadWarned) return;
  embeddedPdfFontLoadWarned = true;
  console.warn(`[securi] PDF埋め込みフォント (NotoSansJP-Regular-subset.ttf / cidmap.json) を読み込めないため、非埋め込みフォントにフォールバックします: ${reason}`);
}

function loadEmbeddedPdfFont(): PdfEmbeddedFont | null {
  if (embeddedPdfFontCache !== undefined) return embeddedPdfFontCache;
  let loaded: PdfEmbeddedFont | null = null;
  try {
    const base = new URL('../data/fonts/', import.meta.url);
    const program = readFileSync(new URL('NotoSansJP-Regular-subset.ttf', base));
    const cidmap = readFileSync(new URL('cidmap.json', base)).toString('utf8');
    loaded = parseEmbeddedPdfFont(cidmap, program);
    if (loaded === null) {
      warnEmbeddedPdfFontFallbackOnce('埋め込みフォントの解析に失敗しました (cidmap.json / metrics)');
    }
  } catch (error) {
    loaded = null;
    warnEmbeddedPdfFontFallbackOnce(error instanceof Error ? error.message : String(error));
  }
  embeddedPdfFontCache = loaded;
  return loaded;
}

// /W entries for every CID whose real advance differs from the /DW default
// (1000), grouping consecutive CIDs that share one width.
function pdfEmbeddedWidths(widths: ReadonlyMap<number, number>): string {
  const entries = [...widths.entries()]
    .filter(([, width]) => width !== 1000)
    .sort((a, b) => a[0] - b[0]);
  const parts: string[] = [];
  let runStart = -1;
  let runWidth = -1;
  let run: number[] = [];
  const flush = (): void => {
    if (run.length) parts.push(`${runStart} [${run.join(' ')}]`);
    run = [];
  };
  for (const [cid, width] of entries) {
    if (run.length && width === runWidth && cid === runStart + run.length) {
      run.push(width);
    } else {
      flush();
      runStart = cid;
      runWidth = width;
      run = [width];
    }
  }
  flush();
  return parts.join(' ');
}

function buildPdf(pages: readonly string[], linksByPage: readonly (readonly PdfLinkLike[])[] = []): BufferBytes {
  // F1 is an embedded Noto Sans JP subset (Identity-H, CID = Unicode
  // codepoint, /CIDToGIDMap to subset GIDs, real /W advances) when the
  // vendored font assets are present; otherwise the predefined Japan1
  // CID font is referenced and a viewer substitutes its Japanese fonts.
  // Either way /ToUnicode 7 0 R maps every F1 code to Unicode so extractors
  // without either font still recover the text, and the content streams
  // (UTF-16BE hex), layout metrics, links and pagination are identical.
  const toUnicode = pdfToUnicodeCMap(pdfF1Characters(pages));
  const embedded = loadEmbeddedPdfFont();
  const text = (value: string): BufferBytes => Buffer.from(value, 'ascii');
  // Text streams keep the historical byte layout (data already ends in \n);
  // binary streams get the separating EOL before endstream.
  const stream = (dictionary: string, data: BufferBytes, binary: boolean): BufferBytes =>
    Buffer.concat([text(`${dictionary}\nstream\n`), data, text(binary ? '\nendstream' : 'endstream')]);
  const objects: BufferBytes[] = [
    text('<< /Type /Catalog /Pages 2 0 R /Lang (ja-JP) >>'),
    text(''),
    embedded
      ? text('<< /Type /Font /Subtype /Type0 /BaseFont /NOTOJP+NotoSansJP-Regular /Encoding /Identity-H /DescendantFonts [4 0 R] /ToUnicode 7 0 R >>')
      : text('<< /Type /Font /Subtype /Type0 /BaseFont /HeiseiKakuGo-W5-UniJIS-UTF16-H /Encoding /UniJIS-UTF16-H /DescendantFonts [4 0 R] /ToUnicode 7 0 R >>'),
    embedded
      ? text(`<< /Type /Font /Subtype /CIDFontType2 /BaseFont /NOTOJP+NotoSansJP-Regular /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor 5 0 R /DW 1000 /W [${pdfEmbeddedWidths(embedded.widths)}] /CIDToGIDMap 9 0 R >>`)
      : text('<< /Type /Font /Subtype /CIDFontType0 /BaseFont /HeiseiKakuGo-W5 /CIDSystemInfo << /Registry (Adobe) /Ordering (Japan1) /Supplement 5 >> /FontDescriptor 5 0 R /DW 1000 /W [1 95 500] >>'),
    embedded
      ? text(`<< /Type /FontDescriptor /FontName /NOTOJP+NotoSansJP-Regular /Flags 4 /FontBBox [${embedded.fontBBox.join(' ')}] /ItalicAngle 0 /Ascent ${embedded.ascent} /Descent ${embedded.descent} /CapHeight ${embedded.capHeight} /StemV ${embedded.stemV} /FontFile2 8 0 R >>`)
      : text('<< /Type /FontDescriptor /FontName /HeiseiKakuGo-W5 /Flags 4 /FontBBox [-92 -250 1010 922] /ItalicAngle 0 /Ascent 752 /Descent -221 /CapHeight 737 /StemV 114 >>'),
    text('<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>'),
    stream(`<< /Length ${Buffer.byteLength(toUnicode)} >>`, text(toUnicode), false),
  ];
  if (embedded) {
    objects.push(
      stream(`<< /Length ${embedded.compressedProgram.length} /Length1 ${embedded.program.length} /Filter /FlateDecode >>`, embedded.compressedProgram, true),
      stream(`<< /Length ${embedded.compressedCidToGidMap.length} /Filter /FlateDecode >>`, embedded.compressedCidToGidMap, true),
    );
  }
  const kids: string[] = [];
  // リンク注釈はページと本文の後ろに置く。表示レイアウトとは独立なのでページ数は変わらない。
  const annotations: { pageId: number; rect: readonly number[]; url: string }[] = [];
  let annotationId = objects.length + pages.length * 2 + 1;
  for (const [pageIndex, content] of pages.entries()) {
    const pageId = objects.length + 1;
    kids.push(`${pageId} 0 R`);
    const annotRefs: string[] = [];
    for (const { rect, url } of linksByPage[pageIndex] ?? []) {
      annotRefs.push(`${annotationId} 0 R`);
      annotations.push({ pageId, rect, url });
      annotationId += 1;
    }
    objects.push(
      text(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 6 0 R >> >> /Contents ${pageId + 1} 0 R${annotRefs.length ? ` /Annots [${annotRefs.join(' ')}]` : ''} >>`),
      stream(`<< /Length ${Buffer.byteLength(content)} >>`, text(content), false),
    );
  }
  for (const { pageId, rect, url } of annotations) {
    const safeRect = rect.map((value, index) => {
      const max = index % 2 === 0 ? 595 : 842;
      return Math.max(0, Math.min(max, value)).toFixed(1);
    }).join(' ');
    objects.push(text(`<< /Type /Annot /Subtype /Link /Rect [${safeRect}] /Border [0 0 0] /P ${pageId} 0 R /A << /S /URI /URI (${pdfUriString(maskPdfAnnotationUrl(url))}) >> >>`));
  }
  objects[1] = text(`<< /Type /Pages /Kids [${kids.join(' ')}] /Count ${kids.length} >>`);

  // Document syntax and text runs are ASCII (UTF-16BE hexadecimal); the
  // only binary parts are the FlateDecode font streams appended above.
  const parts: BufferBytes[] = [text('%PDF-1.7\n')];
  let length = parts[0]?.length ?? 0;
  const offsets = objects.map((object, index) => {
    const offset = String(length).padStart(10, '0') + ' 00000 n \n';
    const header = text(`${index + 1} 0 obj\n`);
    const footer = text('\nendobj\n');
    parts.push(header, object, footer);
    length += header.length + object.length + footer.length;
    return offset;
  });
  const xref = length;
  parts.push(text(`xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${offsets.join('')}trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`));
  return Buffer.concat(parts);
}
