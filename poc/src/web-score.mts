import { getOwnHost, getOwnTarget } from './own-host.mjs';
// Web 簡易診断（公開設定評価）の採点。結果画面・HTML・PDF は、この関数の結果だけを使って表示する。
// 配点・等級・判定不能と上限・除外の規則は WEB_SCORE_METHOD に明文化し、版を付ける。
import { selectModeChecks } from './web-mode-policy.mjs';
import { maskSecrets } from './web-assets.mjs';
import { maskSecretValues } from './web-js-analysis.mjs';
import { lintProspectText, REPORT_DISCLAIMER } from './policy.mjs';
import { isRecord } from './web-types.mjs';
import type { WebCheck, WebCheckStatus } from './web-types.mts';

/* ------------------------------------------------------------------ */
/* 型（ローカル）。実行時の値は従来の .mjs と同一に保ち、型だけを付ける。 */
/* ------------------------------------------------------------------ */

export type ScoreGrade = 'S' | 'A' | 'B' | 'C' | 'D';
export type ScorePriority = 'P1' | 'P2' | 'P3';
export type GradeStatus = 'withheld' | 'capped' | 'final';
export type ScoreKind = 'scored' | 'unconfirmed' | 'not-applicable' | 'unscored';
export type SpecStatus = 'OBSERVED_OK' | 'REVIEW' | 'CONFIRMED' | 'UNKNOWN' | 'NOT_APPLICABLE' | 'NOT_RUN';
export type FindingGroupId = 'verified' | 'inferred' | 'unknown' | 'not-applicable';
export type ReportAudience = 'internal' | 'external';


export interface DetectionLike {
  readonly version?: unknown;
  readonly basis?: unknown;
  readonly confidence?: unknown;
  readonly kind?: unknown;
  readonly name?: unknown;
  readonly product?: unknown;
  readonly versionBasis?: unknown;
  readonly [key: string]: unknown;
}

export interface ProductRow {
  kind: string;
  name: string;
  version: string;
  confidence: string;
  basis: string;
  readonly id: string;
}

export interface CveCandidateRow {
  component: string;
  version: string;
  cve: string;
}

export interface EolRow {
  product: string;
  version: string;
  state: string;
}

export interface AdvisorySummaryRow {
  readonly id: string;
  title: string;
  status: string;
  value: string;
}

export interface AdvisoryRow extends CveCandidateRow {
  href: string;
  kev?: string;
}

export interface AdvisoryView {
  readonly rows: readonly AdvisoryRow[];
  readonly truncated: boolean;
  readonly eol: readonly EolRow[];
  readonly summaries: readonly AdvisorySummaryRow[];
}

export interface SpecStatusView {
  readonly specStatus: SpecStatus;
  readonly specStatusLabel: string;
}

export interface FindingView {
  readonly id: string;
  readonly anchor: string | undefined;
  title: string;
  readonly category: string;
  categoryLabel: string;
  readonly status: WebCheckStatus;
  readonly statusLabel: string;
  readonly specStatus: SpecStatus;
  readonly specStatusLabel: string;
  readonly group: FindingGroupId;
  readonly priority: ScorePriority | null;
  readonly points?: number | null;
  readonly scoreKind?: ScoreKind;
  summary: string;
  recommendation: string;
  fixLabel: string;
  details: readonly (readonly [string, string])[];
  sources: readonly SourceEntry[];
  reference: StandardReference | null;
  impact?: string;
}

export interface EvidenceTextView {
  title: string;
  note: string;
  details: [string, string][];
}

export interface SummaryCategoryView {
  readonly index: number;
  readonly id: string;
  label: string;
  text: string;
  readonly score: number | null;
  readonly required: boolean;
  readonly included: boolean;
  contributors: readonly string[];
}

export interface UnscoredCategoryView {
  readonly id: string;
  label: string;
  readonly total: number | null;
}

export interface SummaryView {
  readonly grade: ScoreGrade | null;
  readonly score: number | null;
  readonly status: GradeStatus;
  headline: string;
  statusLabel: string;
  note: string;
  reasons: string[];
  readonly scoringCards: readonly (readonly [string, number])[];
  scoringLine: string;
  countsLine: string;
  priorityLine: string;
  methodLine: string;
  readonly methodVersion: string;
  notesLine: string;
  readonly categories: readonly SummaryCategoryView[];
  readonly unscoredCategories: readonly UnscoredCategoryView[];
  unscoredLine: string;
  readonly radar: readonly { readonly index: number; readonly label: string; readonly score: number }[] | null;
}

/** describeSummary の入力（summarizeWebAudit の戻り値。手組みの一部だけの値も許す）。 */
export interface ScoreSummaryInput {
  readonly scoring?: {
    readonly planned?: unknown; readonly evaluated?: unknown; readonly unconfirmed?: unknown;
    readonly absent?: unknown; readonly included?: unknown; readonly notApplicable?: unknown;
    readonly unscored?: unknown; readonly duplicates?: unknown; readonly invalid?: unknown;
    readonly [key: string]: unknown;
  };
  readonly counts?: { readonly observed?: unknown; readonly missing?: unknown; readonly review?: unknown; readonly unconfirmed?: unknown; readonly notApplicable?: unknown; readonly [key: string]: unknown };
  readonly priorityCounts?: { readonly P1?: unknown; readonly P2?: unknown; readonly P3?: unknown; readonly [key: string]: unknown };
  readonly score?: unknown;
  readonly grade?: unknown;
  readonly gradeStatus?: string;
  readonly gradeCap?: unknown;
  readonly rawGrade?: unknown;
  readonly capApplied?: boolean;
  readonly categories?: readonly {
    readonly id?: unknown; readonly label?: unknown; readonly planned?: unknown; readonly evaluated?: unknown;
    readonly score?: unknown; readonly grade?: unknown; readonly required?: unknown; readonly included?: unknown;
    readonly contributors?: unknown; readonly total?: unknown; readonly unconfirmed?: unknown; readonly absent?: unknown;
    readonly [key: string]: unknown;
  }[];
  readonly gradeReasons?: unknown;
  readonly methodVersion?: unknown;
  readonly coverage?: { readonly planned?: unknown; readonly evaluated?: unknown; readonly included?: unknown; readonly [key: string]: unknown };
  readonly [key: string]: unknown;
}

export interface CategoryTextInput {
  readonly planned?: unknown;
  readonly evaluated?: unknown;
  readonly score?: unknown;
  readonly grade?: unknown;
  readonly unconfirmed?: unknown;
  readonly absent?: unknown;
  readonly [key: string]: unknown;
}

export interface FindingListRow {
  readonly id: string;
  readonly anchor: string | undefined;
  title: string;
  reason: string;
  fixLabel: string;
  recommendation: string;
  readonly specStatus: SpecStatus;
  readonly specStatusLabel: string;
  sourceLabel: string;
  sourceHref: string;
}

export interface FindingGroupView {
  readonly id: string;
  readonly title: string;
  readonly description: string;
  readonly findings: readonly FindingView[];
}

export interface ExecutiveAction extends FindingView {
  impact: string;
}

export interface ItemScoreRow {
  readonly id: string;
  readonly anchor: string | undefined;
  title: string;
  readonly points: number | null | undefined;
  readonly status: string;
  readonly specStatus: SpecStatus;
  readonly specStatusLabel: string;
  note: string | undefined;
}

export interface ItemScoreGroup {
  readonly id: string;
  label: string;
  readonly absent: number;
  readonly rows: readonly ItemScoreRow[];
}

/** 分野別の件数内訳（グラフの正本。等級・点数は持たない）。 */
export interface ChartCategory {
  readonly id: string;
  readonly label: string;
  readonly total: number;
  readonly observed: number;
  readonly missing: number;
  readonly review: number;
  readonly unconfirmed: number;
  readonly notApplicable: number;
  readonly notRun: number;
}

/** buildAuditReportModel の共通表示モデル。maskReportModel が書き換えるため可変。 */
export interface ReportModel {
  title: string;
  audience: string;
  audienceLabel: string;
  mode: string | null;
  modeLabel: string;
  modeProjection?: ModeProjection;
  publicLookup: boolean;
  showScore: boolean;
  showScores: boolean;
  disclaimer: string;
  intro: string;
  target: string;
  meta: [string, string][];
  summary: SummaryView | null;
  executive: { actions: ExecutiveAction[] };
  offlineReplay: EvidenceTextView | null;
  offlineRevocation: EvidenceTextView | null;
  tlsReference: EvidenceTextView | null;
  coverage: CoverageSummary;
  specStatusCounts: Record<string, number>;
  specStatusLabels: Readonly<Record<SpecStatus, string>>;
  coverageLine: string;
  charts: readonly ChartCategory[];
  vulnerabilityLine: string;
  gradeReasons: readonly string[];
  riskCards: { readonly key: string; readonly label: string; readonly description: string; readonly count: number }[];
  statusCards: { readonly key: WebCheckStatus; readonly label: string; readonly count: number }[];
  itemScores: ItemScoreGroup[];
  products: readonly (ProductRow & { readonly anchor: string | undefined })[];
  advisories: AdvisoryView;
  findings: FindingView[];
  findingGroups: FindingGroupView[];
  commonFindingGroups?: FindingGroupView[];
  additionalFindingGroups?: FindingGroupView[];
  unconfirmed: FindingListRow[];
  notApplicable: FindingListRow[];
  outOfScope: readonly string[];
  scope: [string, string][];
  method: [string, string][];
  standards: { explanation: string; references: readonly StandardReference[] };
}

export interface OfflineReplayRequests {
  readonly document?: unknown;
  readonly asset?: unknown;
  readonly scripts?: unknown;
  readonly runtimeInitiatedScripts?: unknown;
  readonly crossOrigin?: unknown;
  readonly missingAsset?: unknown;
  readonly method?: unknown;
  readonly navigation?: unknown;
  readonly webSocket?: unknown;
  readonly overBudget?: unknown;
  readonly [key: string]: unknown;
}

export interface OfflineReplayCookie {
  readonly secure?: unknown;
  readonly httpOnly?: unknown;
  readonly persistent?: unknown;
  readonly sameSite?: unknown;
}

export interface OfflineReplayInput {
  readonly schemaVersion?: unknown;
  readonly mode?: unknown;
  readonly status?: unknown;
  readonly observedMsAfterCommit?: unknown;
  readonly requestLimit?: unknown;
  readonly requests?: OfflineReplayRequests;
  readonly cookies?: { readonly total?: unknown; readonly attributes?: unknown; readonly truncated?: unknown; readonly [key: string]: unknown };
  readonly capabilities?: { readonly processGuard?: unknown; readonly networkGuard?: unknown; readonly chromiumSandbox?: unknown; readonly [key: string]: unknown };
  readonly [key: string]: unknown;
}

export interface OfflineRevocationInput {
  readonly kind?: unknown;
  readonly status?: unknown;
  readonly archiveObservedAt?: unknown;
  readonly verifiedAt?: unknown;
  readonly archiveSha256?: unknown;
  readonly leafSha256?: unknown;
  readonly responseSha256?: unknown;
  readonly rootsSha256?: unknown;
  readonly verifierImage?: unknown;
  readonly [key: string]: unknown;
}

export interface TlsReferenceInput {
  readonly host?: unknown;
  readonly observedAt?: unknown;
  readonly protocols?: unknown;
  readonly leafSha256?: unknown;
  readonly crl?: { readonly status?: unknown; readonly sha256?: unknown; readonly verifiedAt?: unknown; readonly expiresAt?: unknown; readonly [key: string]: unknown };
  readonly [key: string]: unknown;
}

export interface WebScoreMethod {
  readonly version: string;
  readonly effectiveDate: string;
  readonly points: { readonly observed: number; readonly review: number; readonly missing: number; readonly [key: string]: number };
  readonly thresholds: readonly (readonly [ScoreGrade, number])[];
  readonly requiredCategories: readonly string[];
  readonly optionalCategories: readonly string[];
  readonly cap: ScoreGrade;
  readonly scoring: string;
  readonly categories: string;
  readonly grades: string;
  readonly limits: string;
  readonly statuses: string;
  readonly duplicates: string;
  readonly scope: string;
  readonly coverage: string;
  readonly changes: readonly string[];
}

export interface StandardReference {
  readonly label: string;
  readonly href: string;
  readonly scope?: string | undefined;
}

export interface ScoreConflict {
  readonly status: WebCheckStatus;
  readonly observedValue: unknown;
  readonly evidence: unknown;
  readonly source: unknown;
}

/** 診断レポートの検査結果1件（実行時検証前の生の形）。 */
export interface ScoreCheckInput {
  readonly id?: string;
  readonly category?: unknown;
  readonly status?: unknown;
  readonly scoreable?: boolean;
  readonly observedValue?: unknown;
  readonly evidence?: unknown;
  readonly priority?: unknown;
  readonly source?: unknown;
  readonly [key: string]: unknown;
}

/** 重複を統合した検査結果。id は文字列で確定している。 */
export interface MergedCheck extends ScoreCheckInput {
  readonly id: string;
  readonly duplicateCount?: number;
  readonly conflicts?: readonly ScoreConflict[];
}

/** 分野を確定し status を正規化した検査結果（採点の入力）。 */
export interface NormalizedCheck extends WebCheck {
  readonly id: string;
  readonly category: string;
  readonly status: WebCheckStatus;
  readonly scoreable?: boolean;
  readonly duplicateCount?: number;
  readonly conflicts?: readonly ScoreConflict[];
  readonly [key: string]: unknown;
}

export interface ScoreCategory {
  readonly id: string;
  readonly label: string;
  readonly score: number | null;
  readonly grade: ScoreGrade | null;
  readonly evaluated: number;
  readonly planned: number;
  readonly complete: boolean;
  readonly included: boolean;
  readonly required: boolean;
  readonly scored: boolean;
  readonly unconfirmed: number;
  readonly absent: number;
  readonly notApplicable: number;
  readonly unscored: number;
  readonly total: number;
  readonly statusCounts: StatusCounts;
  readonly contributors: readonly string[];
  readonly [key: string]: unknown;
}

interface DraftCategory extends ScoreCategory {
  readonly sum: number;
}

export interface GroupSpec {
  readonly id: string;
  readonly label: string;
  readonly minimum?: number;
  readonly scored?: boolean;
  readonly required?: boolean;
}

export interface StatusCounts {
  observed: number;
  missing: number;
  review: number;
  unconfirmed: number;
  notApplicable: number;
  readonly [key: string]: number;
}

export interface PriorityCounts {
  P1: number;
  P2: number;
  P3: number;
  readonly [key: string]: number;
}

/** summarizeWebAudit の出力行。正規化済み検査に採点の付随情報を足した形。 */
export interface ScoreOutputCheck extends NormalizedCheck {
  readonly points: number | null;
  readonly scored: boolean;
  readonly scoreKind: ScoreKind;
  readonly scoreNote: string;
  readonly priority?: ScorePriority;
}

export interface ScoringSummary {
  readonly planned: number;
  readonly evaluated: number;
  readonly included: number;
  readonly unconfirmed: number;
  readonly absent: number;
  readonly notApplicable: number;
  readonly unscored: number;
  readonly total: number;
  readonly invalid: number;
  readonly duplicates: number;
  readonly [key: string]: unknown;
}

export interface CoverageSummary {
  readonly total: number;
  readonly applicable: number;
  readonly denominator: number;
  readonly determined: number;
  readonly percent: number | null;
  readonly unconfirmed: number;
  readonly notApplicable: number;
  readonly eligible: number;
  readonly attempted: number;
  readonly unknown: number;
  readonly excluded: number;
  readonly notRun: number;
  readonly invalid: number;
  readonly evaluated: number;
  readonly planned: number;
  readonly included: number;
  readonly [key: string]: unknown;
}

export interface PriorityEntry {
  readonly check: ScoreOutputCheck;
  readonly priority: ScorePriority;
}

export interface ScoreSummary {
  readonly methodVersion: string;
  readonly method: WebScoreMethod;
  readonly publicLookup: boolean;
  readonly grade: ScoreGrade | null;
  readonly rawGrade: ScoreGrade | null;
  readonly score: number | null;
  readonly gradeStatus: GradeStatus;
  readonly gradeCap: ScoreGrade | null;
  readonly capApplied: boolean;
  readonly gradeReasons: readonly string[];
  readonly counts: StatusCounts;
  readonly priorityCounts: PriorityCounts;
  readonly checks: ScoreOutputCheck[];
  readonly scoring: ScoringSummary;
  readonly coverage: CoverageSummary;
  readonly categories: readonly ScoreCategory[];
  readonly priorities: readonly PriorityEntry[];
  readonly [key: string]: unknown;
}

/** summarizeWebAudit / buildAuditReportModel の入力レポート。 */
export interface ScoreReportInput {
  readonly checks?: unknown;
  readonly publicLookup?: unknown;
  readonly modeProjection?: unknown;
  readonly auditMode?: unknown;
  readonly target?: unknown;
  readonly observedAt?: unknown;
  readonly httpStatus?: unknown;
  readonly durationMs?: unknown;
  readonly offlineReplay?: unknown;
  readonly offlineRevocation?: unknown;
  readonly tlsReference?: unknown;
  readonly [key: string]: unknown;
}

/** 未実施（簡易表示で伏せた項目）1件の表示用写し。検証済みの写しだけを載せる。 */
export interface WithheldItemView {
  readonly id: string;
  readonly category: string;
  title: string;
}

export interface ModeProjection {
  readonly total: number;
  readonly displayedCount: number;
  readonly withheldCounts: Readonly<Record<string, number>>;
  readonly withheldItems?: readonly WithheldItemView[];
}

export interface SourceEntry {
  readonly text: string;
  readonly label: string;
  readonly href: string | null;
}

/** 表示モデルが扱う検査行（正規化済み＋採点付随情報。未知欄は未知のまま）。 */
export interface FindingCheck extends NormalizedCheck {
  readonly title?: unknown;
  readonly observedValue?: unknown;
  readonly evidence?: unknown;
  readonly recommendation?: unknown;
  readonly verify?: unknown;
  readonly criterion?: unknown;
  readonly field?: unknown;
  readonly evidenceLevel?: unknown;
  readonly sourceUrl?: unknown;
  readonly detections?: unknown;
  readonly components?: unknown;
  readonly candidates?: unknown;
  readonly listed?: unknown;
  readonly matches?: unknown;
  readonly priority?: ScorePriority;
  readonly conflicts?: readonly ScoreConflict[];
  readonly points?: number | null;
  readonly scoreKind?: ScoreKind;
  readonly scoreNote?: string;
}


export const WEB_SCORE_METHOD: WebScoreMethod = Object.freeze({
  version: '公開設定評価 v3',
  effectiveDate: '2026-12-14',
  points: Object.freeze({ observed: 100, review: 50, missing: 0 }),
  thresholds: Object.freeze([['S', 95], ['A', 85], ['B', 70], ['C', 50], ['D', 0]] as const),
  requiredCategories: Object.freeze(['tls', 'https', 'headers']),
  optionalCategories: Object.freeze(['mail', 'mixed']),
  cap: 'A',
  scoring: '分野等級は、確認できた項目の内部基準で求めます。総合等級は分野等級のうち最も低いものに合わせます。未確認・対象外・採点外（参考）の項目は等級に含めず、欠損として扱います。項目ごとの規則は各項目の判定基準に示します。',
  categories: 'SSL・TLS、HTTPS転送、HTTPヘッダー、メール認証、混在コンテンツのうち、確認できた項目がある分野を総合等級に含めます。採点外（参考・棚卸し）の分野は含めません。',
  grades: '総合等級は分野等級のうち最も低いものに合わせます。Sはすべての分野がSで未確認・所見不足がない場合だけに付けます。未確認・所見不足がある場合は上限をAとし、Sの場合だけAに制限します。',
  limits: '必須分野（SSL・TLS、HTTPS転送、HTTPヘッダー）に確認できた項目がない場合、総合等級は判定不能です。採点対象分野に未確認・所見不足がある場合、その分野の確認できた項目で等級を求めたうえで、総合等級の上限をAとします。',
  statuses: '判定の状態は 設定を確認・設定なし・管理者による確認が必要・未確認・対象外 の5種類です。「設定を確認」は設定の有無を確認できたことを示し、安全性を保証するものではありません。これ以外の値は未確認として扱い、安全とも設定なしとも判定しません。',
  duplicates: '同じ項目IDの結果が複数あり内容が一致する場合は1件に統合します。内容が異なる場合は未確認として判定を保留し、元の結果を証跡に残します。',
  scope: '公開設定の観測に基づく評価です。CMS・JavaScriptの棚卸し、既知の脆弱性情報・サポート終了の照合、ブラックリストの照合は総合等級に含めません。',
  coverage: '判定済み ÷（対象かつ実行許可された項目 − 対象外）。未確認・未実施（簡易表示で伏せた項目）・項目IDのない結果は分母に残し、対象外だけを除きます。分母0では割合を表示せず件数だけを示します。サイト全体の安全度ではありません。',
  changes: Object.freeze([
    'v3（2026-12-14）：総合等級を項目平均から分野等級の最も低いものに合わせる方式へ変更。分野等級は確認できた項目から求め、未確認・所見不足がある場合は上限A。必須分野に確認できた項目がない場合だけ判定不能。表示は数値の総合点・分野点・項目点を表示せず等級だけを示す（内部集計スコアは残す）。',
    'v2（2026-12-13）：カバー率の分母に未実施（modeProjection の非表示件数）と項目IDのない結果を含める。対象外だけを除く。',
    'v2（2026-12-13）：カバー率の分母は対象外を除く（分母0は割合なし）。',
    'v2（2026-12-12）：採点対象分野の未確認・不足による上限 A、契約外の状態値の未確認扱い、同一内容の重複の統合、項目IDからの分野の補完、採点対象数・未確認数・対象外数の内訳を追加。',
    'v1：確認100点・要確認50点・設定なし0点の平均。必須3分野の未完了で総合等級を保留。',
  ]),
});

const STANDARDS_SCOPE: string = '国際的な規格や公的な脆弱性情報を参考に、外部から観測できた設定を点検します。';
const STANDARDS_LIMIT: string = '公開情報の点検であり、規格全体の準拠、認定、安全性を保証するものではありません。';
const STANDARDS_OVERVIEW = STANDARDS_SCOPE + '等級はSecuriの独自基準で決めます。' + STANDARDS_LIMIT;

const HTTP_HEADER_REFERENCE: StandardReference = { label: 'OWASP Secure Headers Project', href: 'https://owasp.org/projects/secure-headers-project', scope: 'ブラウザーの保護に使うHTTPヘッダー' };
const MIXED_REFERENCE: StandardReference = { label: 'W3C Mixed Content（2023年勧告候補草案）', href: 'https://www.w3.org/TR/2023/CRD-mixed-content-20230223/', scope: '暗号化されていない参照の扱い' };
const COOKIE_REFERENCE: StandardReference = { label: 'MDN Set-Cookie', href: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie', scope: 'Cookie属性の意味とブラウザーでの制約' };
const STANDARDS_REFERENCES: readonly StandardReference[] = Object.freeze([
  HTTP_HEADER_REFERENCE,
  { label: 'RFC 9325（2022）', href: 'https://www.rfc-editor.org/rfc/rfc9325.html', scope: '暗号化通信の推奨設定' },
  { label: 'RFC 5280（2008）', href: 'https://www.rfc-editor.org/rfc/rfc5280.html', scope: '証明書と失効リスト' },
  { label: 'RFC 6960（2013）', href: 'https://www.rfc-editor.org/rfc/rfc6960.html', scope: 'OCSPによる失効情報' },
  { label: 'RFC 7208（2014）', href: 'https://www.rfc-editor.org/rfc/rfc7208.html', scope: 'SPFの送信元認証' },
  { label: 'RFC 6376（2011）', href: 'https://www.rfc-editor.org/rfc/rfc6376.html', scope: 'DKIMの電子署名' },
  { label: 'RFC 9989（2026）', href: 'https://www.rfc-editor.org/rfc/rfc9989.html', scope: 'DMARCのなりすまし対策' },
  MIXED_REFERENCE, COOKIE_REFERENCE,
]);

const sourceRfc = (number: number, section: string, name: string): StandardReference => ({ label: `RFC ${String(number)} §${section}（${name}）`, href: `https://www.rfc-editor.org/rfc/rfc${String(number)}.html#section-${section}` });
const ITEM_REFERENCES: ReadonlyMap<string, StandardReference> = new Map([
  ...['hsts', 'csp', 'nosniff', 'referrer', 'frame'].map((id): [string, StandardReference] => [id, HTTP_HEADER_REFERENCE]),
  ['tls-protocols', sourceRfc(9325, '3.1', 'TLSのバージョン')],
  ['tls-negotiated', sourceRfc(9325, '3.1', 'TLSのバージョン')],
  ['tls-cipher-suites', sourceRfc(9325, '4.2', '暗号スイート')],
  ['tls-negotiated-cipher-policy', sourceRfc(9325, '4.2', '暗号スイート')],
  ['tls-cert-chain', sourceRfc(5280, '6.1', '証明書チェーン')],
  ['tls-cert-expiry', sourceRfc(5280, '4.1.2.5', '有効期間')], // secretscan:allow RFC 5280 section numbers
  ['tls-cert-signature-algorithm', sourceRfc(5280, '4.1.1.2', '署名アルゴリズム')], // secretscan:allow RFC 5280 section numbers
  ['tls-revocation', sourceRfc(6960, '3.2', 'OCSP応答の検証条件')],
  ...['tls-revocation-leaf-crl', 'tls-revocation-intermediate-crl'].map((id): [string, StandardReference] => [id, sourceRfc(5280, '6.3', '失効リスト')]),
  ['tls-revocation-leaf-ocsp-staple', sourceRfc(6960, '3.2', 'OCSP応答の検証条件')],
  ['spf', sourceRfc(7208, '4.6.4', 'SPFのDNS照会制限')],
  ['dmarc', sourceRfc(9989, '4.10', 'DMARCポリシーの取得')],
  ...['dkim', 'dkim-1', 'dkim-2', 'dkim-3'].map((id): [string, StandardReference] => [id, sourceRfc(6376, '3.6.2', 'DKIM公開鍵の取得')]),
  ['dns-dnssec', sourceRfc(4035, '5', 'DNSSECの応答検証')],
  ...['mixed-content', 'mixed-content-extra'].map((id): [string, StandardReference] => [id, MIXED_REFERENCE]),
  ...['cookie-flags', 'dynamic-cookies'].map((id): [string, StandardReference] => [id, COOKIE_REFERENCE]),
]);

export const WEB_STATUSES: readonly WebCheckStatus[] = Object.freeze(['observed', 'missing', 'review', 'unconfirmed', 'not-applicable']);
export const WEB_STATUS_LABELS: Readonly<Record<WebCheckStatus, string>> = Object.freeze({
  observed: '設定を確認', missing: '設定なし', review: '管理者による確認が必要', unconfirmed: '未確認', 'not-applicable': '対象外',
});
const STATUS_ALIASES: ReadonlyMap<string, WebCheckStatus> = new Map([['unverified', 'unconfirmed']]);
const WEB_STATUS_SET: ReadonlySet<string> = new Set(WEB_STATUSES);
function isWebCheckStatus(value: string): value is WebCheckStatus {
  return WEB_STATUS_SET.has(value);
}
const SCORE_GRADE_SET: ReadonlySet<string> = new Set(WEB_SCORE_METHOD.thresholds.map(([grade]) => grade));
function isScoreGrade(value: unknown): value is ScoreGrade {
  return typeof value === 'string' && SCORE_GRADE_SET.has(value);
}
const GRADE_STATUS_SET: ReadonlySet<string> = new Set(['withheld', 'capped', 'final']);
function isGradeStatus(value: unknown): value is GradeStatus {
  return typeof value === 'string' && GRADE_STATUS_SET.has(value);
}

const HEADER_IDS: readonly string[] = ['hsts', 'csp', 'nosniff', 'referrer', 'frame'];
const GROUPS: readonly GroupSpec[] = [
  { id: 'tls', label: 'SSL・TLS', minimum: 1, scored: true, required: true },
  { id: 'https', label: 'HTTPS・リダイレクト', minimum: 1, scored: true, required: true },
  { id: 'headers', label: 'HTTPヘッダー', minimum: HEADER_IDS.length, scored: true, required: true },
  { id: 'mail', label: 'メール認証', minimum: 1, scored: true },
  { id: 'mixed', label: '混在コンテンツ', minimum: 1, scored: true },
  { id: 'cms', label: 'CMS・WordPress' },
  { id: 'js', label: 'JavaScript' },
  { id: 'cve', label: '既知の脆弱性' },
  { id: 'dns', label: '公開 DNS' },
  { id: 'cookies', label: 'Cookie 設定' },
  { id: 'server', label: 'Web サーバー・配信経路' },
  { id: 'external', label: '外部スクリプト' },
  { id: 'kev', label: 'CISA KEV 照合' },
  { id: 'eol', label: 'サポート終了' },
  { id: 'blacklist', label: 'ブラックリスト' },
  { id: 'other', label: 'その他（分類なし）' },
];
const VALID_GROUPS: ReadonlySet<string> = new Set(GROUPS.map(({ id }) => id));
// 分野の指定がない結果を、既知の項目IDから分類する（分類漏れで採点から黙って落とさない）。
const CATEGORY_BY_ID: ReadonlyMap<string, string> = new Map([
  ...HEADER_IDS.map((id): [string, string] => [id, 'headers']), ['head-response', 'headers'],
  ['tls-certificate', 'tls'], ['tls-negotiated', 'tls'], ['https-redirect', 'https'],
  ['spf', 'mail'], ['dmarc', 'mail'], ['dkim', 'mail'], ['mail-dns-unavailable', 'mail'],
  ['mixed-content', 'mixed'], ['cms', 'cms'], ['wp-themes', 'cms'], ['wp-plugins', 'cms'], ['js-inventory', 'js'],
  ['server-software', 'server'],
  ['cve-correlation', 'cve'], ['kev-correlation', 'kev'], ['eol', 'eol'],
  ['dns-mx', 'dns'], ['dns-caa', 'dns'], ['dns-a', 'dns'], ['dns-aaaa', 'dns'], ['dns-cname', 'dns'], ['dns-ns', 'dns'], ['public-dns-unavailable', 'dns'], ['limited-scope', 'dns'],
  ['cookie-flags', 'cookies'], ['external-scripts', 'external'], ['blacklist', 'blacklist'], ['blacklist-feodo', 'blacklist'],
]);
const PRIORITIES: readonly ScorePriority[] = ['P1', 'P2', 'P3'];
const PRIORITY_SET: ReadonlySet<string> = new Set(PRIORITIES);
function isScorePriority(value: unknown): value is ScorePriority {
  return typeof value === 'string' && PRIORITY_SET.has(value);
}

/**
 * Contract (D09-05): an unknown status collapses to 'unconfirmed' because
 * WebCheckStatus is a closed union that contains an explicit unknown
 * value, which is neither observed nor missing. This intentionally
 * differs from normalizeSeverity (normalize/common.mts), whose closed
 * FindingSeverity union has no 'unknown' member and collapses to 'info';
 * the axes are different (status vs severity) and must not be aligned by
 * mapping one collapse onto the other.
 */
export function normalizeWebStatus(status: unknown): WebCheckStatus {
  if (typeof status !== 'string') return 'unconfirmed';
  if (isWebCheckStatus(status)) return status;
  return STATUS_ALIASES.get(status) ?? 'unconfirmed';
}

export function gradeForScore(score: unknown): ScoreGrade | null {
  if (typeof score !== 'number' || !Number.isFinite(score)) return null;
  return WEB_SCORE_METHOD.thresholds.find(([, minimum]) => score >= minimum)?.[0] ?? null;
}

function resolveCategory(check: ScoreCheckInput & { readonly id: string }): string {
  if (typeof check.category === 'string' && VALID_GROUPS.has(check.category) && check.category !== 'other') {
    return check.category;
  }
  const categoryById: string | undefined = CATEGORY_BY_ID.get(check.id);
  if (categoryById !== undefined) return categoryById;
  return /^dkim-\d{1,2}$/.test(check.id) ? 'mail' : 'other';
}

function comparable(check: ScoreCheckInput & { readonly id: string }): string {
  return JSON.stringify([resolveCategory(check), normalizeWebStatus(check.status), check.scoreable !== false,
    check.observedValue ?? null, check.evidence ?? null, check.priority ?? null]);
}

// 同じ項目IDの結果は、内容が一致すれば統合し、異なれば未確認にする。元の結果は conflicts に残す。
function mergeDuplicates(report: ScoreReportInput | null | undefined): { checks: MergedCheck[]; invalid: number } {
  const byId = new Map<string, MergedCheck[]>();
  let invalid = 0;
  const rawChecks: unknown[] = Array.isArray(report?.checks) ? report.checks : [];
  for (const rawCheck of rawChecks) {
    if (!isRecord(rawCheck)) {
      invalid += 1;
      continue;
    }
    const rawId: unknown = rawCheck['id'];
    if (typeof rawId !== 'string' || rawId === '') {
      invalid += 1;
      continue;
    }
    const rawScoreable: unknown = rawCheck['scoreable'];
    const check: MergedCheck = {
      ...rawCheck, id: rawId,
      ...(typeof rawScoreable === 'boolean' ? { scoreable: rawScoreable } : {}),
    };
    byId.set(check.id, [...(byId.get(check.id) ?? []), check]);
  }
  const checks: MergedCheck[] = [];
  for (const group of byId.values()) {
    const first: MergedCheck | undefined = group[0];
    if (first === undefined) {
      invalid += 1;
      continue;
    }
    const rest: MergedCheck[] = group.slice(1);
    if (!rest.length) {
      checks.push(first);
      continue;
    }
    if (rest.every((check) => comparable(check) === comparable(first))) {
      checks.push({ ...first, duplicateCount: rest.length });
      continue;
    }
    checks.push({
      ...first, status: 'unconfirmed', observedValue: undefined, recommendation: undefined, verify: undefined,
      priority: undefined, duplicateCount: rest.length,
      evidence: '同じ診断項目に異なる結果が複数あり、判定を保留しました。',
      conflicts: [first, ...rest].map((check) => ({
        status: normalizeWebStatus(check.status), observedValue: check.observedValue, evidence: check.evidence, source: check.source,
      })),
    });
  }
  return { checks, invalid };
}

function normalizeCheck(check: MergedCheck): NormalizedCheck {
  const status = normalizeWebStatus(check.status);
  const rawStatus = typeof check.status === 'string' ? check.status
    : typeof check.status === 'number' || typeof check.status === 'boolean' || typeof check.status === 'bigint'
      ? String(check.status) : '';
  const normalized: NormalizedCheck = {
    ...check,
    category: resolveCategory(check),
    status,
    ...(check.status !== status ? { rawStatus } : {}),
  };
  return normalized;
}

function summarizeCategory(spec: GroupSpec, checks: readonly NormalizedCheck[]): DraftCategory {
  const members = checks.filter((check) => check.category === spec.id);
  const applicable = members.filter((check) => check.status !== 'not-applicable');
  const scoreable = spec.scored === true ? applicable.filter((check) => check.scoreable !== false) : [];
  const evaluated = scoreable.filter((check) => Object.hasOwn(WEB_SCORE_METHOD.points, check.status));
  const headerShortfall = spec.id === 'headers'
    ? HEADER_IDS.filter((id) => !scoreable.some((check) => check.id === id)).length
    : 0;
  const planned = spec.scored === true ? Math.max(spec.minimum ?? 0, scoreable.length + headerShortfall) : 0;
  const complete = planned > 0 && evaluated.length === planned;
  const sum = evaluated.reduce((total, check) => total + (WEB_SCORE_METHOD.points[check.status] ?? 0), 0);
  const score = evaluated.length ? Math.round(sum / evaluated.length) : null;
  const statusCounts: StatusCounts = { observed: 0, missing: 0, review: 0, unconfirmed: 0, notApplicable: 0 };
  for (const check of members) {
    statusCounts[check.status === 'not-applicable' ? 'notApplicable' : check.status] += 1;
  }
  return {
    id: spec.id,
    label: spec.label,
    score,
    grade: gradeForScore(score),
    evaluated: evaluated.length,
    planned,
    complete,
    included: false,
    required: spec.required === true,
    scored: spec.scored === true,
    unconfirmed: scoreable.filter((check) => check.status === 'unconfirmed').length,
    absent: planned - scoreable.length,
    notApplicable: members.length - applicable.length,
    unscored: applicable.length - scoreable.length,
    total: members.length,
    statusCounts,
    contributors: evaluated.map((check) => check.id),
    sum,
  };
}

// 採点外（参考）の「設定なし」には改善優先度を付けない。状態別の件数とカバー率には残るが、
// P1〜P3の改善推奨には数えない（宣言なしの参考項目＝W4-49の混入を防ぐ）。
// 採点外でも「要確認」は対応すべき所見（失効した証明書・CAA・転送アラート等）なので、
// 明示された優先度を保ち、無ければ要確認の既定（P3）に数える。採点（scoreKind）は採点外のまま。
// クロール参考項目は scoreable: false で供給されるためこの規則に含まれるが、
// IDによる除外は供給側の旗が欠けた場合も404等を推奨に数えない多重防御として残す。
const CRAWL_REFERENCE_IDS: ReadonlySet<string> = new Set(['robots-txt', 'sitemap-xml', 'subpage-headers']);

function priorityOf(check: NormalizedCheck): ScorePriority | null {
  if (check.status !== 'missing' && check.status !== 'review') return null;
  if (CRAWL_REFERENCE_IDS.has(check.id)) return null;
  if (check.scoreable === false && check.status === 'missing') return null;
  const baseline: ScorePriority = check.status === 'missing' && ['tls', 'https'].includes(check.category)
    ? 'P1' : check.status === 'missing' ? 'P2' : 'P3';
  const declaredPriority: unknown = check['priority'];
  if (!isScorePriority(declaredPriority)) return baseline;
  // 宣言優先度の整合検証（T-045）: 状態・区分から決まる既定より格上（P1方向）の宣言は、
  // 根拠（証跡・観測値・判定基準）の記録がある場合だけ採用する。根拠のない格上宣言で
  // 経営者向けの上位表示が埋まらないようにする。既定と同じか格下の宣言は従来どおり採用する。
  if (declaredPriority >= baseline) return declaredPriority;
  const hasBasis = [check['evidence'], check['observedValue'], check['criterion']]
    .some((value: unknown) => typeof value === 'string' && value.trim() !== '');
  return hasBasis ? declaredPriority : baseline;
}

// scoreKind：scored（採点）・unconfirmed（採点対象だが未確認）・not-applicable（対象外）・unscored（採点外の参考・棚卸し）。
function scoreNote(check: NormalizedCheck, category: ScoreCategory): { points: number | null; scored: boolean; scoreKind: ScoreKind; scoreNote: string } {
  const excluded = (scoreKind: ScoreKind, note: string): { points: number | null; scored: boolean; scoreKind: ScoreKind; scoreNote: string } => ({ points: null, scored: false, scoreKind, scoreNote: note });
  if (check.status === 'not-applicable') return excluded('not-applicable', '対象外のため採点から除外');
  if (!category.scored) return excluded('unscored', '採点外（参考・棚卸し）');
  if (check.scoreable === false) return excluded('unscored', '採点外（参考）');
  if (check.status === 'unconfirmed') return excluded('unconfirmed', '未確認のため採点から除外（0点にしない）');
  return {
    points: WEB_SCORE_METHOD.points[check.status],
    scored: true,
    scoreKind: 'scored',
    scoreNote: category.included ? '採点（総合に含む）' : '採点（分野または総合の判定が未完了のため総合に含めない）',
  };
}

function gradeDecision(categories: readonly DraftCategory[]): { status: GradeStatus; cap: ScoreGrade | null; reasons: string[] } {
  const shortText = (category: DraftCategory): string => `${category.label}：採点対象 ${String(category.planned)} 項目のうち確認 ${String(category.evaluated)} 項目`
    + `（未確認 ${String(category.unconfirmed)}・所見なし ${String(category.absent)}）`;
  const noGradedRequired = categories.filter((category) => category.required && category.evaluated === 0);
  if (noGradedRequired.length) {
    return { status: 'withheld', cap: null, reasons: noGradedRequired.map((category) => `${shortText(category)}。必須分野に確認できた項目がないため、総合等級は判定不能です。`) };
  }
  const limited = categories.filter((category) => category.scored && !category.complete);
  if (limited.length) {
    return {
      status: 'capped', cap: WEB_SCORE_METHOD.cap,
      reasons: limited.map((category) => category.evaluated > 0
        ? `${shortText(category)}。確認できた項目で分野等級を求め、総合等級の上限を ${WEB_SCORE_METHOD.cap} とします。`
        : `${shortText(category)}。総合に含めず、総合等級の上限を ${WEB_SCORE_METHOD.cap} とします。`),
    };
  }
  return { status: 'final', cap: null, reasons: [] };
}

function rank(grade: ScoreGrade): number {
  return WEB_SCORE_METHOD.thresholds.findIndex(([name]) => name === grade);
}

export function summarizeWebAudit(report: ScoreReportInput | null | undefined): ScoreSummary {
  const { checks: merged, invalid } = mergeDuplicates(report);
  // a9-6b 多重防御：簡易診断ではクロール参考項目を収集しない（投影で除去済みが通常）。
  // 手渡しの簡易レポートに混ざった場合も、集計とカバー率に残さない。詳細側はそのまま。
  const kept = report?.auditMode === 'simple'
    ? merged.filter((check) => !CRAWL_REFERENCE_IDS.has(check.id))
    : merged;
  const normalized = kept.map(normalizeCheck);
  const drafts = GROUPS.map((spec) => summarizeCategory(spec, normalized));
  const decision = gradeDecision(drafts);
  const included = decision.status === 'withheld' ? [] : drafts.filter((category) => category.grade !== null);
  const includedCount = included.reduce((total, category) => total + category.evaluated, 0);
  const includedSum = included.reduce((total, category) => total + category.sum, 0);
  const score = includedCount ? Math.round(includedSum / includedCount) : null;
  let rawGrade: ScoreGrade | null = null;
  for (const category of included) {
    const grade: ScoreGrade | null = category.grade;
    if (grade !== null && (rawGrade === null || rank(grade) > rank(rawGrade))) rawGrade = grade;
  }
  const capApplied = decision.cap !== null && rawGrade !== null && rank(rawGrade) < rank(decision.cap);
  const includedIds = new Set(included.map(({ id }) => id));
  const categories: ScoreCategory[] = drafts.map((draft) => ({
    id: draft.id, label: draft.label, score: draft.score, grade: draft.grade,
    evaluated: draft.evaluated, planned: draft.planned, complete: draft.complete,
    included: includedIds.has(draft.id), required: draft.required, scored: draft.scored,
    unconfirmed: draft.unconfirmed, absent: draft.absent, notApplicable: draft.notApplicable,
    unscored: draft.unscored, total: draft.total, statusCounts: draft.statusCounts, contributors: draft.contributors,
  }));
  const byCategory = new Map(categories.map((category) => [category.id, category]));
  const counts: StatusCounts = { observed: 0, missing: 0, review: 0, unconfirmed: 0, notApplicable: 0 };
  const priorityCounts: PriorityCounts = { P1: 0, P2: 0, P3: 0 };
  const checks = normalized.map((check) => {
    counts[check.status === 'not-applicable' ? 'notApplicable' : check.status] += 1;
    const priority = priorityOf(check);
    if (priority !== null) priorityCounts[priority] += 1;
    const category = byCategory.get(check.category);
    if (category === undefined) throw new Error(`Unknown category: ${check.category}`);
    const rest: NormalizedCheck & { priority?: ScorePriority } = { ...check };
    delete rest.priority;
    return { ...rest, ...(priority !== null ? { priority } : {}), ...scoreNote(check, category) };
  });
  const priorities: PriorityEntry[] = [];
  for (const check of checks) {
    const checkPriority: unknown = check.priority;
    if (isScorePriority(checkPriority)) priorities.push({ check, priority: checkPriority });
  }
  priorities.sort((a, b) => a.priority.localeCompare(b.priority));
  const scoredCategories = categories.filter((category) => category.scored);
  const sumOf = (list: readonly ScoreCategory[], key: 'planned' | 'evaluated' | 'absent'): number => list.reduce((total: number, category: ScoreCategory) => total + category[key], 0);
  const kindCount = (kind: ScoreKind): number => checks.filter((check) => check.scoreKind === kind).length;
  // 診断カバー率（仕様08）：判定済み ÷（対象かつ実行許可された項目 − 対象外）。対象外だけを分母から除き、
  // 未確認・未実施は分母に残す。分母0では割合を出さず null にする（0%とも100%とも言わない）。
  // 未実施は簡易モードで伏せた項目（modeProjection の withheld 件数。検証済みの写しだけを数える）。
  // 項目IDのない結果（invalid）も判定不能として分母に残す。表示件数（total）とは分母が別の値である。
  const projection = modeProjectionView(report?.modeProjection);
  const coverageNotRun = projection
    ? Object.values(projection.withheldCounts).reduce((sum, value) => sum + value, 0) : 0;
  const coverageDenominator = checks.length - counts.notApplicable + coverageNotRun + invalid;
  const coverageDetermined = counts.observed + counts.missing + counts.review;
  const coveragePercent = coverageDenominator > 0
    ? Number((100 * coverageDetermined / coverageDenominator).toFixed(1)) : null;
  return {
    methodVersion: WEB_SCORE_METHOD.version,
    method: WEB_SCORE_METHOD,
    publicLookup: report?.publicLookup === true,
    grade: capApplied ? decision.cap : rawGrade,
    rawGrade,
    score,
    gradeStatus: rawGrade === null ? 'withheld' : decision.status,
    gradeCap: decision.cap,
    capApplied,
    gradeReasons: rawGrade === null && !decision.reasons.length ? ['採点できた項目がありません。総合等級は判定不能です。'] : decision.reasons,
    counts,
    priorityCounts,
    checks,
    scoring: {
      planned: sumOf(scoredCategories, 'planned'),
      evaluated: sumOf(scoredCategories, 'evaluated'),
      included: includedCount,
      unconfirmed: kindCount('unconfirmed'),
      absent: sumOf(scoredCategories, 'absent'),
      notApplicable: kindCount('not-applicable'),
      unscored: kindCount('unscored'),
      total: checks.length,
      invalid,
      duplicates: checks.reduce((total, check) => total + (check.duplicateCount ?? 0), 0),
    },
    coverage: {
      total: checks.length,
      applicable: coverageDenominator,
      denominator: coverageDenominator,
      determined: coverageDetermined,
      percent: coveragePercent,
      unconfirmed: counts.unconfirmed,
      notApplicable: counts.notApplicable,
      // 仕様の件数内訳（表示用）。eligible=分母、attempted=採点に届いた表示項目＋IDなし結果、
      // unknown=未確認＋未実施＋IDなし、excluded=対象外。evaluated/planned/included は従来の
      // 採点対象分野の内訳として残す（全項目の判定済みは determined）。
      eligible: coverageDenominator,
      attempted: checks.length + invalid,
      unknown: counts.unconfirmed + coverageNotRun + invalid,
      excluded: counts.notApplicable,
      notRun: coverageNotRun,
      invalid,
      evaluated: sumOf(categories, 'evaluated'),
      planned: sumOf(categories, 'planned'),
      included: includedCount,
    },
    categories,
    priorities,
  };
}

// ---- 表示モデル（結果画面・HTML・PDF の共通の入力）----
// 表示する値と文言は、ここで一度だけ作る。各形式はこのモデルを描画するだけにして、情報量と点数を揃える。
// Cloud Run のイメージは src のファイルを個別に複製するため、表示モデルは既存のこのファイルに置く。

const REPORT_TITLE: string = 'Web セキュリティ設定レポート';
// 免責文の正本は policy.mjs の REPORT_DISCLAIMER（T-045で一本化。ここでは複製しない）。
const REPORT_AUDIENCES: Readonly<Record<string, string>> = Object.freeze({
  internal: '内部用（CISA KEV の照合結果を含む）',
  external: '外部提示用',
});
const AUDIT_MODE_LABELS: Readonly<Record<string, string>> = Object.freeze({ simple: '簡易診断', detailed: '詳細診断', honkaku: '本格診断' });
const PRIORITY_CARDS = Object.freeze([
  ['P1', '優先対応', '通信の暗号化（SSL・TLS、HTTPS転送）の設定なし、証明書検証の拒否、平文の成功応答'] as const,
  ['P2', '改善推奨', 'その他の項目で、設定なしまたは管理者による確認が必要なもの'] as const,
  ['P3', '確認推奨', '設定はあるが、値の見直しや管理側の確認が必要な項目'] as const,
]);
const FINDING_GROUPS = Object.freeze([
  ['verified', '観測できた項目', '公開応答、証明書、公開 DNS などで設定の有無を確認できた所見です。安全性を保証するものではありません。'] as const,
  ['inferred', '観測情報・参考情報（公開情報から推定）', '公開情報と照合データに基づく手がかりです。対象の構成や影響は管理側で確認してください。'] as const,
  ['unknown', '未確認', '得られた情報だけでは判定できなかった項目です。安全とも設定なしとも判定していません。'] as const,
  ['not-applicable', '対象外', '今回の公開応答では判定条件に該当しなかった項目です。'] as const,
]);
const EVIDENCE_LABELS = Object.freeze({
  verified: '観測（直接確認）', inferred: '推定（公開情報・照合データ）', unknown: '未確認', 'not-applicable': '対象外',
});

const BUSINESS_IMPACT: Readonly<Record<string, string>> = Object.freeze({
  tls: '証明書や暗号化の問題があると、利用者がサイトに接続できない場合があります。',
  https: '暗号化されていない経路で利用者の情報が送信されるおそれがあります。',
  headers: 'ブラウザー側の保護が不足すると、別の問題が生じた際に利用者への影響が広がる場合があります。',
  cookies: 'Cookie の保護が不足すると、ログイン状態や利用者の情報が悪用されるおそれがあります。',
  mail: 'ドメインをかたるメールが取引先や利用者に届くおそれがあります。',
  mixed: '暗号化されない素材が改変されたり、ブラウザーに遮断されてページの一部が表示できなくなったりする場合があります。',
  cve: '影響対象の版を稼働させている場合、公開済みの問題によってサービスやデータに影響が及ぶおそれがあります。',
  eol: 'サポート終了後は修正を受け取れず、障害やセキュリティ上の問題への対応が難しくなる場合があります。',
  cms: '使われている製品が分かると、更新情報の確認先を絞れます。',
  js: 'ライブラリーの種類や版は、更新が必要か調べる手がかりになります。',
  server: '配信経路が分かると、通信や応答ヘッダーの設定を確認する担当を特定しやすくなります。',
  external: '第三者のサービスから読み込むファイルには、自社と異なる管理者や提供条件があります。',
  dns: '公開DNSの情報は、サイトやメールがどのように公開されているかを把握する手がかりになります。',
  kev: '既知の悪用情報は、候補の中から先に確認する項目を決める手がかりになります。',
  blacklist: '公開リストの掲載情報は、接続先を追加調査する手がかりになります。',
});
const INFERRED_CATEGORIES: ReadonlySet<string> = new Set(['cms', 'js', 'cve', 'kev', 'eol', 'server']);
// 製品の識別結果（detections）の種別と確度の表示名。未知の種別は項目名で示す。
const DETECTION_KINDS: Readonly<Record<string, string>> = Object.freeze({
  cms: 'CMS', 'site-builder': 'サイト作成サービス', ec: 'EC プラットフォーム', framework: 'フレームワーク',
  ssg: '静的サイト生成ツール', 'wordpress-theme': 'WordPress テーマ', 'wordpress-plugin': 'WordPress プラグイン',
  server: 'Web サーバー', cdn: '配信経路の CDN・プロキシ', hosting: 'ホスティング', runtime: '実行環境', panel: 'サーバー管理ツール',
});
const DETECTION_CONFIDENCE: Readonly<Record<string, string>> = Object.freeze({ low: '低', medium: '中', high: '高' });
const VERSION_BASIS: Readonly<Record<string, string>> = Object.freeze({
  declared: '宣言された版', 'declared-and-asset': '宣言された版（資産の ver と一致）', asset: '資産の版候補',
  conflict: '版未確認（複数の値）', unparsed: '版未確認（解釈できない表記）', 'core-default': '版未確認（WordPress 本体と同じ ver 値）',
});
const OUT_OF_SCOPE = Object.freeze([
  'ログイン後の画面とフォームの動作（公開ページの応答を確認します。詳細診断では許可範囲と上限の範囲内（最大6〜10ページ・robots遵守）で同一サイトの下層ページの応答ヘッダーを確認する場合があります。初期設定ではトップページ中心で、確認しない場合もあります）',
  '外部スクリプト・転送先・CSS 内部の資産の実体（接続していません）',
  'JavaScript の実行結果と、動的に読み込まれる資産',
  '攻撃を用いた動作確認（能動的な検査は行っていません）',
  '実際のメール送受信での認証結果',
  'サーバーが提供するTLSバージョンと暗号方式の全体。保存証跡と照合できない証明書の失効状態',
]);
const LINK_ORIGINS = new Set([
  'https://abuse.ch', 'https://feodotracker.abuse.ch', 'https://developer.mozilla.org', 'https://developer.wordpress.org',
  'https://nodejs.org', 'https://www.rfc-editor.org', 'https://www.cisa.gov', 'https://endoflife.date', 'https://psbl.org',
  'https://www.cve.org',
]);
const RETIRE_SOURCE_URL = /^https:\/\/github\.com\/RetireJS\/retire\.js\/blob\/[a-f0-9]{40}\/repository\/jsrepository-v6\.json$/;
const CVE_ID = /^CVE-\d{4}-\d{4,10}$/;

function text(value: unknown): string {
  if (typeof value === 'string') return value.trim();
  return typeof value === 'number' && Number.isFinite(value) ? String(value) : '';
}

function count(value: unknown): number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : 0;
}

function textPair(label: string, value: string): [string, string] {
  return [label, value];
}

function isNonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

function isSafeNonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isSha256HexText(value: unknown): value is string {
  return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
}

function isIsoUtcMillisText(value: unknown): value is string {
  return typeof value === 'string'
    && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}

function sourceEntry(source: unknown): SourceEntry | null {
  const reference: unknown = typeof source === 'string' ? { url: source } : source;
  if (!isRecord(reference)) return null;
  const url = text(reference['url']);
  const label = text(reference['label']) || text(reference['title']);
  const parsed = /^https:\/\/[^\s\\<>"']+$/u.test(url) ? URL.parse(url) : null;
  const href = parsed !== null && parsed.username === '' && parsed.password === ''
    && (LINK_ORIGINS.has(parsed.origin) || RETIRE_SOURCE_URL.test(url)) ? parsed.href : null;
  const display = label && url && label !== url ? `${label} ${url}` : (label || url);
  return display ? { text: display, label: label || url, href } : null;
}

function sourcesOf(check: FindingCheck): SourceEntry[] {
  return [check['source'], check.sourceUrl].flat().map(sourceEntry)
    .filter((entry): entry is SourceEntry => entry !== null);
}

function findingGroup(check: NormalizedCheck): FindingGroupId {
  if (check.status === 'not-applicable') return 'not-applicable';
  if (!['observed', 'missing', 'review'].includes(check.status) || check['evidenceLevel'] === 'unknown') return 'unknown';
  const evidenceLevel: unknown = check['evidenceLevel'];
  const evidenceLevelAbsent = evidenceLevel === undefined || evidenceLevel === null
    || evidenceLevel === '' || evidenceLevel === false || evidenceLevel === 0;
  if (evidenceLevel === 'inferred' || (evidenceLevelAbsent && INFERRED_CATEGORIES.has(check.category))) return 'inferred';
  return 'verified';
}

function anchorsFor(checks: readonly { readonly id: string }[]): Map<string, string> {
  const used = new Set<string>();
  return new Map(checks.map((check): [string, string] => {
    const base = 'check-' + (check.id.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').slice(0, 60) || 'item');
    let anchor = base;
    for (let suffix = 2; used.has(anchor); suffix += 1) anchor = `${base}-${String(suffix)}`;
    used.add(anchor);
    return [check.id, anchor];
  }));
}

function durationText(durationMs: unknown): string {
  if (!(typeof durationMs === 'number' && Number.isFinite(durationMs) && durationMs >= 0)) return '記録なし';
  return durationMs < 100 ? '0.1 秒未満（実測）' : `${(durationMs / 1000).toFixed(1)} 秒（実測）`;
}

function categoryText(category: CategoryTextInput): string {
  if (!count(category.planned)) return '採点対象外（参考・棚卸し）';
  const items = `${String(count(category.evaluated))} / ${String(count(category.planned))} 項目`;
  const grade = text(category.grade);
  if (grade) return `${grade}｜ ${items}`;
  return `未評価（未確認 ${String(count(category.unconfirmed))}・所見なし ${String(count(category.absent))}）｜ ${items}`;
}

// 集計の結果（summarizeWebAudit の戻り値。手で組んだ一部だけの値も許す）から、総合評価の文言と分野の表示を作る。
export function describeSummary(summary: ScoreSummaryInput | null | undefined, { publicLookup = false }: { publicLookup?: boolean } = {}): SummaryView {
  const scoring = summary?.scoring ?? {};
  const counts = summary?.counts ?? {};
  const priorities = summary?.priorityCounts ?? {};
  const gradeText = typeof summary?.grade === 'string' ? summary.grade : '';
  const graded = typeof summary?.grade === 'string' && summary.grade !== '';
  // 公開情報の点検（publicLookup）では総合点・等級を表示しない（仕様08）。算出自体は変えず、表示だけ伏せる。
  const shownGraded = graded && !publicLookup;
  const status: GradeStatus = shownGraded ? (isGradeStatus(summary.gradeStatus) ? summary.gradeStatus : 'final') : 'withheld';
  const statusLabels: Readonly<Record<GradeStatus, string>> = { withheld: '判定不能', capped: '上限あり', final: '確定' };
  const notes: Record<GradeStatus, string> = {
    withheld: publicLookup
      ? 'この点検は公開情報の範囲です。総合等級を付けず、確認できた設定と見直し方を項目ごとに示します。'
      : '必須分野に確認できた項目がないため、総合等級を付けていません。',
    capped: `採点対象の分野に未確認・不足があるため、総合等級の上限を ${text(summary?.gradeCap) || 'A'} としています`
      + (summary?.capApplied === true ? `（算出した等級 ${text(summary.rawGrade)} を制限）。` : '。'),
    final: '採点対象の分野をすべて確認して、総合等級を付けました。',
  };
  const all: NonNullable<ScoreSummaryInput['categories']> = Array.isArray(summary?.categories) ? summary.categories : [];
  // 採点対象の分野は番号付きで点数を示す。採点外の分野は所見の件数だけを1行にまとめ、所見の無い分野は示さない。
  const categories: SummaryCategoryView[] = all.filter((category) => count(category.planned) > 0).map((category, index) => ({
    index: index + 1,
    id: text(category.id),
    label: text(category.label),
    // 公開情報の点検では分野の点数も出さない（仕様08: 項目ごとの配点も同じ規則）。件数だけを示す。
    text: publicLookup
      ? `${String(count(category.evaluated))} / ${String(count(category.planned))} 項目`
      : categoryText(category),
    score: null,
    required: category.required === true,
    included: category.included === true,
    contributors: Array.isArray(category.contributors) ? category.contributors.map(text).filter(Boolean) : [],
  }));
  const unscoredCategories: UnscoredCategoryView[] = all.filter((category) => !count(category.planned) && category.total !== 0)
    .map((category) => ({ id: text(category.id), label: text(category.label), total: typeof category.total === 'number' && Number.isInteger(category.total) ? category.total : null }));
  const scored = categories.filter((category) => category.score !== null);
  const numbers = {
    planned: count(scoring.planned ?? summary?.coverage?.planned),
    evaluated: count(scoring.evaluated ?? summary?.coverage?.evaluated),
    unconfirmed: count(scoring.unconfirmed),
    absent: count(scoring.absent),
    included: count(scoring.included ?? summary?.coverage?.included),
    notApplicable: count(scoring.notApplicable ?? counts.notApplicable),
    unscored: count(scoring.unscored),
  };
  return {
    grade: shownGraded ? (isScoreGrade(gradeText) ? gradeText : null) : null,
    score: null,
    status,
    headline: shownGraded ? `総合評価：${gradeText}`
      : publicLookup ? '項目ごとの点検結果' : '総合評価：判定不能',
    statusLabel: statusLabels[status],
    note: notes[status],
    reasons: publicLookup ? []
      : (Array.isArray(summary?.gradeReasons) ? summary.gradeReasons : []).map(text).filter(Boolean),
    // 公開情報の点検では採点の内訳（対象・済み・総合に含む）も出さない（仕様08）。
    scoringCards: publicLookup ? [] : [
      ['採点対象', numbers.planned], ['採点済み', numbers.evaluated], ['未確認', numbers.unconfirmed],
      ['所見なし', numbers.absent], ['総合に含む', numbers.included], ['対象外', numbers.notApplicable],
      ['採点外', numbers.unscored],
    ],
    scoringLine: publicLookup ? ''
      : `採点対象 ${String(numbers.planned)} 項目（採点 ${String(numbers.evaluated)}・未確認 ${String(numbers.unconfirmed)}・所見なし ${String(numbers.absent)}）`
      + ` ／ 総合に含む ${String(numbers.included)} 項目 ／ 対象外 ${String(numbers.notApplicable)} 項目 ／ 採点外（参考・棚卸し） ${String(numbers.unscored)} 項目`,
    countsLine: `設定を確認 ${String(count(counts.observed))} ／ 設定なし ${String(count(counts.missing))} ／ 管理者による確認が必要 ${String(count(counts.review))}`
      + ` ／ 未確認 ${String(count(counts.unconfirmed))} ／ 対象外 ${String(count(counts.notApplicable))}`,
    priorityLine: `改善優先度 P1 ${String(count(priorities.P1))}件 ／ P2 ${String(count(priorities.P2))}件 ／ P3 ${String(count(priorities.P3))}件`,
    methodLine: `評価基準 ${text(summary?.methodVersion) || WEB_SCORE_METHOD.version}（${WEB_SCORE_METHOD.effectiveDate} 適用）`,
    methodVersion: `${text(summary?.methodVersion) || WEB_SCORE_METHOD.version}（${WEB_SCORE_METHOD.effectiveDate} 適用）`,
    notesLine: [count(scoring.duplicates) !== 0 ? `同一内容の重複 ${String(count(scoring.duplicates))} 件を統合` : '',
      count(scoring.invalid) !== 0 ? `項目IDのない結果 ${String(count(scoring.invalid))} 件を未確認として集計` : ''].filter(Boolean).join(' ／ '),
    categories,
    unscoredCategories,
    unscoredLine: unscoredCategories.length
      ? `採点対象外の分野（参考・棚卸し。総合等級に含めない）：${unscoredCategories
        .map(({ label, total }) => (total === null ? label : `${label} ${String(total)}件`)).join('、')}`
      : '',
    radar: scored.length >= 3
      ? scored.flatMap(({ index, label, score }): { readonly index: number; readonly label: string; readonly score: number }[] => (score === null ? [] : [{ index, label, score }]))
      : null,
  };
}

function listEntries(value: unknown, separator: string = '、'): string[] {
  return text(value).split(separator).map((entry) => entry.trim()).filter(Boolean);
}

// 構造化された識別結果（detections）の1件を、製品の行にする。版は候補が一つのときだけ示す。
function detectionRow(check: FindingCheck, detection: unknown): ProductRow {
  const det: Record<string, unknown> = isRecord(detection) ? detection : {};
  const version = text(det['version']);
  const basisEntries: readonly unknown[] = Array.isArray(det['basis']) ? det['basis'] : [];
  const basis = basisEntries.map((entry) => text(isRecord(entry) ? entry['label'] : undefined)).filter(Boolean);
  const confidenceKey: unknown = det['confidence'];
  const confidence = typeof confidenceKey === 'string' ? DETECTION_CONFIDENCE[confidenceKey] : undefined;
  const kindKey: unknown = det['kind'];
  const kind = typeof kindKey === 'string' ? DETECTION_KINDS[kindKey] : undefined;
  const versionBasisKey: unknown = det['versionBasis'];
  const versionBasis = typeof versionBasisKey === 'string' ? VERSION_BASIS[versionBasisKey] : undefined;
  return {
    kind: kind ?? (text(check.title) || check.id),
    name: text(det['name']) || text(det['product']) || '名称不明',
    version: version !== '' ? `${version}（${versionBasis ?? '版の候補'}）` : (versionBasis ?? '版未確認'),
    confidence: confidence !== undefined ? `推定（確度 ${confidence}）` : '推定',
    basis: basis.join('、') || '記録なし',
    id: check.id,
  };
}

// 検出した製品・版。構造化された detections と components を優先し、無い場合だけ既知の表示形式を読む（読めなければ原文）。
function productRows(checks: readonly FindingCheck[]): ProductRow[] {
  const rows: ProductRow[] = [];
  const structured = checks.filter((check) => Array.isArray(check.detections) && check.status === 'observed');
  for (const check of structured) {
    const detectionValues: readonly unknown[] = Array.isArray(check.detections) ? check.detections : [];
    for (const detection of detectionValues) rows.push(detectionRow(check, detection));
  }
  const legacy = (id: string): boolean => !checks.some((check) => check.id === id && Array.isArray(check.detections));
  const js = checks.find((check) => check.id === 'js-inventory');
  const componentValues: readonly unknown[] = Array.isArray(js?.components) ? js.components : [];
  const unique = new Set(componentValues.map((component) => {
    const componentRecord: Record<string, unknown> = isRecord(component) ? component : {};
    return `${text(componentRecord['name'])} ${text(componentRecord['version'])}`;
  }));
  const observed: string = text(js?.observedValue).split('。')[0] ?? '';
  for (const entry of /確認できませんでした/.test(observed) ? [] : listEntries(observed)) {
    const match = /^(.+?) (\S+)$/.exec(entry);
    if (!match) {
      rows.push({ kind: 'JavaScript', name: entry, version: '未確定', confidence: '推定（形式を解釈できず原文を表示）', id: 'js-inventory', basis: '公開 HTML の script src のファイル名' });
      continue;
    }
    const name: string | undefined = match[1];
    const version: string | undefined = match[2];
    if (name === undefined || version === undefined) {
      rows.push({ kind: 'JavaScript', name: entry, version: '未確定', confidence: '推定（形式を解釈できず原文を表示）', id: 'js-inventory', basis: '公開 HTML の script src のファイル名' });
      continue;
    }
    rows.push({
      kind: 'JavaScript', name, version, id: 'js-inventory', basis: '公開 HTML の script src のファイル名',
      confidence: unique.has(entry) ? '推定（版の候補が一つ）' : version === '版不明' ? '推定（名称のみ）' : '推定（版の候補が複数）',
    });
  }
  const cms = checks.find((check) => check.id === 'cms' && check.status === 'observed');
  if (cms && legacy('cms')) {
    rows.push({
      kind: 'CMS', name: 'WordPress', id: 'cms', confidence: '推定', basis: text(cms.observedValue),
      version: /WordPress の版候補 (\d{1,3}(?:\.\d{1,3}){1,2})/.exec(text(cms.observedValue))?.[1] ?? '版未確認',
    });
  }
  const plugins = checks.find((check) => check.id === 'wp-plugins' && check.status === 'observed');
  if (plugins && legacy('wp-plugins')) {
    const body = text(plugins.observedValue).replace(/^\d+ 件の候補。/, '').replace(/（先頭 \d+ 件を表示）$/, '');
    for (const entry of listEntries(body)) {
      const match = /^([a-z0-9_-]+)（(?:資産の版候補 (\d{1,3}(?:\.\d{1,3}){1,2})|版未確認)）$/.exec(entry);
      rows.push({
        kind: 'WordPress プラグイン', name: match?.[1] ?? entry, version: match?.[2] ?? '版未確認', id: 'wp-plugins',
        confidence: match ? '推定' : '推定（形式を解釈できず原文を表示）', basis: '同一オリジンの静的資産の参照',
      });
    }
  }
  return rows;
}

function cveCandidates(check: FindingCheck | null | undefined): { rows: CveCandidateRow[]; truncated: boolean } {
  if (!check || check.status !== 'review') return { rows: [], truncated: false };
  if (Array.isArray(check.candidates)) {
    const candidateValues: readonly unknown[] = check.candidates;
    const rows = candidateValues.flatMap((row) => {
      const rowRecord: Record<string, unknown> = isRecord(row) ? row : {};
      const rawCve: unknown = rowRecord['cve'];
      const cveText = text(rawCve);
      if (!CVE_ID.test(cveText)) return [];
      return [{ component: text(rowRecord['component']), version: text(rowRecord['version']), cve: typeof rawCve === 'string' ? rawCve : cveText }];
    });
    return { rows, truncated: false };
  }
  const value = text(check.observedValue);
  const truncated = /（全\d+件中\d+件表示）$/.test(value);
  const rows = listEntries(value.replace(/（全\d+件中\d+件表示）$/, '')).flatMap((entry) => {
    const match = /^([a-z][a-z0-9-]*) (\d+\.\d+\.\d+) → (CVE-\d{4}-\d{4,10})$/.exec(entry);
    const component: string | undefined = match?.[1];
    const matchedVersion: string | undefined = match?.[2];
    const cve: string | undefined = match?.[3];
    return component !== undefined && matchedVersion !== undefined && cve !== undefined
      ? [{ component, version: matchedVersion, cve }] : [];
  });
  return { rows, truncated };
}

function kevListed(check: FindingCheck | null | undefined): Set<string> | null {
  if (!check) return null;
  if (check.status === 'review') {
    let ids: string[] = [];
    if (Array.isArray(check.listed)) {
      const listedValues: readonly unknown[] = check.listed;
      ids = listedValues.map((value) => (typeof value === 'string' ? value : ''));
    } else {
      ids = text(check.observedValue).match(/CVE-\d{4}-\d{4,10}/g) ?? [];
    }
    return new Set(ids.filter((id) => CVE_ID.test(id)));
  }
  return /収載を確認した CVE 0件/.test(text(check.observedValue)) ? new Set() : null;
}

function eolRows(check: FindingCheck | null | undefined): EolRow[] {
  if (!check || !['observed', 'review'].includes(check.status)) return [];
  if (Array.isArray(check.matches)) {
    const matchValues: readonly unknown[] = check.matches;
    return matchValues.map((row) => {
      const rowRecord: Record<string, unknown> = isRecord(row) ? row : {};
      return { product: text(rowRecord['name']), version: text(rowRecord['version']), state: text(rowRecord['state']) };
    });
  }
  return listEntries(check.observedValue, '／').map((entry) => {
    const match = /^([a-z][a-z0-9-]*) (\d+\.\d+\.\d+)：(.+)$/.exec(entry);
    const product: string | undefined = match?.[1];
    const matchedVersion: string | undefined = match?.[2];
    const state: string | undefined = match?.[3];
    return product !== undefined && matchedVersion !== undefined && state !== undefined
      ? { product, version: matchedVersion, state } : { product: entry, version: '', state: '原文を表示' };
  });
}

function advisoryView(checks: readonly FindingCheck[], internal: boolean): AdvisoryView {
  const byId = (id: string): FindingCheck | undefined => checks.find((check) => check.id === id);
  const cve = byId('cve-correlation');
  const productCve = byId('product-cve-correlation');
  const kev = internal ? byId('kev-correlation') : undefined;
  const listed = internal ? kevListed(kev) : null;
  const candidates = cveCandidates(cve);
  const productCandidates = cveCandidates(productCve);
  const summaryRow = (check: FindingCheck | undefined, title: string): AdvisorySummaryRow => ({
    id: check?.id ?? '', title,
    status: check ? WEB_STATUS_LABELS[check.status] : '未確認',
    value: check ? (text(check.observedValue) || text(check.evidence)) : '照合結果がありません（未確認）。',
  });
  return {
    rows: [...candidates.rows, ...productCandidates.rows].map((row) => ({
      ...row,
      href: `https://www.cve.org/CVERecord?id=${row.cve}`,
      ...(internal ? { kev: listed ? (listed.has(row.cve) ? 'CISA KEV 収載' : 'このカタログ版に収載なし') : '未照合' } : {}),
    })),
    truncated: candidates.truncated || productCandidates.truncated,
    eol: eolRows(byId('eol')),
    summaries: [
      summaryRow(cve, '既知の CVE 照合'),
      summaryRow(productCve, 'CMS・プラグイン・Web サーバーの CVE 照合'),
      ...(internal ? [summaryRow(kev, 'CISA KEV 収載状況')] : []),
      summaryRow(byId('eol'), 'サポート終了（EOL）'),
    ],
  };
}

const PUBLIC_HEADER_IMPACT: Readonly<Record<string, string>> = Object.freeze({
  hsts: 'ブラウザーが暗号化通信へ切り替える前に、暗号化されていない接続が残る場合があります。',
  csp: '意図しないプログラムが混入したとき、ブラウザーの読み込みを抑える対策が一つ減ります。',
  nosniff: 'ブラウザーがファイルの種類を推測すると、本来実行しないデータを処理するおそれがあります。',
  referrer: '他のサイトに移動する際、元のページのアドレスが送られる範囲に影響します。',
  frame: '他のサイトが自サイトのページを枠内に表示できると、利用者が気付かないまま意図しない操作をさせられる場合があります。',
});
const PUBLIC_ACTION_TITLES: Readonly<Record<string, string>> = Object.freeze({
  hsts: '暗号化された通信を使う設定',
  csp: 'ページが読み込むプログラムの制限',
  nosniff: 'ブラウザーによるファイルの種類の推測を制限',
  referrer: '別のサイトに渡す閲覧元の情報',
  frame: '他のサイトからページを枠内に表示されない設定',
});

function impactOf(check: { readonly id: string; readonly category: string; readonly businessImpact?: unknown }): string {
  // 所見固有の事業影響（変換層が運ぶ businessImpact）があればカテゴリ定型文より優先する（T-046）。
  const ownImpact: string = text(check.businessImpact);
  if (ownImpact !== '' && ownImpact !== '未確認') return ownImpact;
  const headerImpact: string | undefined = PUBLIC_HEADER_IMPACT[check.id];
  if (headerImpact !== undefined) return headerImpact;
  return BUSINESS_IMPACT[check.category] ?? '';
}

// 仕様04の判定状態（表示モデル専用。内部の status 値は変えない。HTML・PDF・結果画面の表示名は従来どおり）。
// missing は採点対象（scoreKind 'scored'）だけ CONFIRMED とし、採点外（参考）は REVIEW（要確認・参考）とする。
// CONFIRMED は「その応答で設定が見つからなかった」事実の確認であり、サイト全体の設定なしを断定しない。
export const SPEC_STATUS_LABELS: Readonly<Record<SpecStatus, string>> = Object.freeze({
  OBSERVED_OK: '確認済み', REVIEW: '要確認', CONFIRMED: '問題を確認',
  UNKNOWN: '未確認', NOT_APPLICABLE: '対象外', NOT_RUN: '未実施',
});

export function specStatusOf(check: { readonly status?: unknown; readonly scoreKind?: unknown; readonly scoreable?: unknown } | null | undefined): SpecStatusView {
  const of = (specStatus: SpecStatus, specStatusLabel: string): SpecStatusView => ({ specStatus, specStatusLabel });
  switch (check?.status) {
    case 'observed': return of('OBSERVED_OK', SPEC_STATUS_LABELS.OBSERVED_OK);
    case 'review': return of('REVIEW', SPEC_STATUS_LABELS.REVIEW);
    case 'missing': {
      const scored = check.scoreKind !== undefined ? check.scoreKind === 'scored' : check.scoreable !== false;
      return scored ? of('CONFIRMED', SPEC_STATUS_LABELS.CONFIRMED) : of('REVIEW', '要確認・参考');
    }
    case 'not-applicable': return of('NOT_APPLICABLE', SPEC_STATUS_LABELS.NOT_APPLICABLE);
    default: return of('UNKNOWN', SPEC_STATUS_LABELS.UNKNOWN);
  }
}

function findingView(check: FindingCheck, { anchors, categoryLabels, showScores }: { anchors: ReadonlyMap<string, string>; categoryLabels: ReadonlyMap<string, string>; showScores: boolean }): FindingView {
  const recommendation = check.id === 'cookie-flags' && check.status === 'not-applicable'
    ? 'この応答で変更が必要なCookieは確認されませんでした。ログイン後などのCookieを点検するときは、その操作後の応答を確認してください。'
    : text(check.recommendation);
  const fixLabel = check.status === 'not-applicable'
    ? (check.id === 'cookie-flags' ? '追加確認方法' : '')
    : check.status === 'unconfirmed' ? '追加確認方法' : '改善方法';
  const shownRecommendation = fixLabel ? recommendation : '';
  const group = findingGroup(check);
  const statusLabel = group === 'inferred' && check.status === 'observed' ? '手がかりあり' : WEB_STATUS_LABELS[check.status];
  const conflictRows: readonly ScoreConflict[] = Array.isArray(check.conflicts) ? check.conflicts : [];
  const conflicts = conflictRows.map((row) => `${WEB_STATUS_LABELS[row.status]}：${text(row.observedValue) || text(row.evidence) || '値なし'}`
    + (text(row.source) ? `（${text(row.source)}）` : '')).join(' ／ ');
  const detailRows: [string, string][] = [
    ['証跡ID', check.id],
    // 区分は数値の点数を示さず、採点外（参考）の区分は表示可否に依らず示す（a9-4）。
    ...(showScores || check.scoreKind === 'unscored' ? [textPair('区分', text(check.scoreNote))] : []),
    ['確度', EVIDENCE_LABELS[group]],
    ['確認した設定・照会先', text(check.field)],
    ['なぜ重要か', impactOf(check) || '公開情報から確認できる範囲と、見直しや追加確認が必要な範囲を区別します。'],
    ['観測値', text(check.observedValue)],
    ['判定の根拠', text(check.evidence)],
    ['判定基準', text(check.criterion)],
    // 影響条件が入力にある場合は伝搬し（変換層止まりにしない）、再現手順は受動確認のため未実施を明示する（T-046）。
    ['影響条件', ((): string => { const conditions: string = text(check['impactConditions']); return conditions !== '' && conditions !== '未確認' ? conditions : ''; })()],
    ['再現手順', '未実施（受動確認）'],
    [fixLabel, shownRecommendation],
    ['再確認方法', text(check.verify)],
    ['重複した結果', conflicts],
  ];
  const details: [string, string][] = detailRows.filter(([, value]) => value !== '');
  const { specStatus, specStatusLabel } = specStatusOf(check);
  return {
    id: check.id, anchor: anchors.get(check.id), title: text(check.title) || check.id,
    category: check.category, categoryLabel: categoryLabels.get(check.category) ?? check.category,
    status: check.status, statusLabel, specStatus, specStatusLabel, group, priority: check.priority ?? null,
    ...(showScores ? { points: null, scoreKind: check.scoreKind } : {}),
    summary: text(check.observedValue) || text(check.evidence),
    recommendation: shownRecommendation, fixLabel, details, sources: sourcesOf(check),
    reference: ITEM_REFERENCES.get(check.id) ?? null,
  };
}

export function auditScope(internal: boolean = true, publicLookup: boolean = false): [string, string][] {
  return [
    ['SSL・TLS と HTTPS', publicLookup ? '通常のHTTPS接続で観測した証明書とTLS情報' : '接続時の証明書、TLS バージョン、HTTP からの転送'],
    ['HTTP ヘッダーと Cookie', 'HSTS・CSP などのヘッダーと Set-Cookie の属性'],
    ['公開 DNS とメール認証', publicLookup ? '公開レコードの応答とSPF・DMARC。DKIMはセレクター不明の場合に未確認' : '公開レコードの応答、SPF・DMARC、登録済み DKIM セレクタ'],
    ['CMS と静的な資産参照', '公開 HTML に現れる CMS・JavaScript の手がかり、外部スクリプト参照、混在コンテンツ。簡易診断はトップページのみを確認します。詳細診断では、許可範囲と上限の範囲内で同一オリジンの下層ページを確認する場合があります（最大6〜10ページ・robots遵守。初期設定ではトップページ中心で、確認しない場合もあります）'],
    ['既知情報との照合', internal ? '取得できた版の手がかりと、利用できる CVE・CISA KEV・サポート終了データ'
      : '取得できた版の手がかりと、利用できる CVE・サポート終了データ'],
  ];
}

function methodRows(): [string, string][] {
  return [
    ['評価基準の版', `${WEB_SCORE_METHOD.version}（${WEB_SCORE_METHOD.effectiveDate} 適用）`],
    ['等級の決め方', '総合等級は分野等級の最も低いものに合わせます。未確認・所見不足がある分野がある場合は上限をAとし、Sはすべての分野がSで未確認・所見不足がない場合だけに付けます。'],
    ['採点の方法', WEB_SCORE_METHOD.scoring],
    ['等級', WEB_SCORE_METHOD.grades],
    ['総合に含める分野', WEB_SCORE_METHOD.categories],
    ['判定不能と上限', WEB_SCORE_METHOD.limits],
    ['判定の状態', WEB_SCORE_METHOD.statuses],
    ['重複の扱い', WEB_SCORE_METHOD.duplicates],
    ['総合等級の範囲', WEB_SCORE_METHOD.scope],
    ['診断カバー率', WEB_SCORE_METHOD.coverage],
    ['改善優先度', PRIORITY_CARDS.map(([key, label, description]) => `${key} ${label}：${description}`).join(' ／ ')],
    ['変更履歴', WEB_SCORE_METHOD.changes.join(' ／ ')],
  ];
}

export function offlineReplayView(replay: unknown, { counted = false }: { counted?: boolean } = {}): EvidenceTextView | null {
  if (!isRecord(replay)) return null;
  if (replay['schemaVersion'] !== 1 || replay['mode'] !== 'offline-fixture-replay' || replay['status'] !== 'observed') return null;
  const observedMsAfterCommit: unknown = replay['observedMsAfterCommit'];
  const requestLimit: unknown = replay['requestLimit'];
  const requests: unknown = replay['requests'];
  const cookies: unknown = replay['cookies'];
  if (observedMsAfterCommit !== 600 || requestLimit !== 100) return null;
  if (!isRecord(requests)) return null;
  const overBudget: unknown = requests['overBudget'];
  if (typeof overBudget !== 'boolean') return null;
  const replayCount = (value: unknown): number | null => (isSafeNonNegativeInteger(value) && value <= requestLimit ? value : null);
  const documentCount = replayCount(requests['document']);
  const assetCount = replayCount(requests['asset']);
  const scriptsCount = replayCount(requests['scripts']);
  const runtimeInitiatedScriptsCount = replayCount(requests['runtimeInitiatedScripts']);
  const crossOriginCount = replayCount(requests['crossOrigin']);
  const missingAssetCount = replayCount(requests['missingAsset']);
  const methodCount = replayCount(requests['method']);
  const navigationCount = replayCount(requests['navigation']);
  const webSocketCount = replayCount(requests['webSocket']);
  if (documentCount === null || assetCount === null || scriptsCount === null || runtimeInitiatedScriptsCount === null
    || crossOriginCount === null || missingAssetCount === null || methodCount === null || navigationCount === null
    || webSocketCount === null) return null;
  if (documentCount !== 1
    || documentCount + assetCount + crossOriginCount + missingAssetCount + methodCount + navigationCount > requestLimit) return null;
  if (!isRecord(cookies)) return null;
  const totalValue: unknown = cookies['total'];
  if (!isSafeNonNegativeInteger(totalValue)) return null;
  const attributesValue: unknown = cookies['attributes'];
  if (!Array.isArray(attributesValue)) return null;
  const truncatedValue: unknown = cookies['truncated'];
  if (typeof truncatedValue !== 'boolean') return null;
  if (attributesValue.length !== Math.min(totalValue, 32) || truncatedValue !== (totalValue > 32)) return null;
  const attributeValues: readonly unknown[] = attributesValue;
  const cookieAttrs: { secure: boolean; httpOnly: boolean; persistent: boolean; sameSite: string }[] = [];
  for (const cookie of attributeValues) {
    if (!isRecord(cookie)) return null;
    const secure: unknown = cookie['secure'];
    const httpOnly: unknown = cookie['httpOnly'];
    const persistent: unknown = cookie['persistent'];
    const sameSite: unknown = cookie['sameSite'];
    if (typeof secure !== 'boolean' || typeof httpOnly !== 'boolean' || typeof persistent !== 'boolean'
      || typeof sameSite !== 'string' || !['Strict', 'Lax', 'None'].includes(sameSite)) return null;
    cookieAttrs.push({ secure, httpOnly, persistent, sameSite });
  }
  const blocked = crossOriginCount + missingAssetCount + methodCount + navigationCount;
  const sampleSize = cookieAttrs.length;
  const cookieAttributeSummary = sampleSize > 0 ? [
    `Secure なし ${String(cookieAttrs.filter((cookie) => !cookie.secure).length)}/${String(sampleSize)}`,
    `HttpOnly なし ${String(cookieAttrs.filter((cookie) => !cookie.httpOnly).length)}/${String(sampleSize)}`,
    `SameSite=None ${String(cookieAttrs.filter((cookie) => cookie.sameSite === 'None').length)}/${String(sampleSize)}`,
  ].join('、') : '';
  const capabilities: unknown = replay['capabilities'];
  const localGuards = isRecord(capabilities)
    && capabilities['processGuard'] === 'non-root-capabilities-empty-no-new-privileges-seccomp-filter'
    && capabilities['networkGuard'] === 'loopback-only-at-start' && capabilities['chromiumSandbox'] === 'disabled';
  if (counted && !localGuards) return null;
  return {
    title: 'オフラインのブラウザー再生（参考）',
    note: counted
      ? '保存素材を外部通信なしで再生した結果です。再生結果の取得を詳細診断の1項目として記録します。実サイトの動作は未確認で、採点には反映しません。'
      : '保存素材を外部通信なしで再生した結果です。実サイトの動作、今回の診断カバー率、採点には反映しません。',
    details: [
      ['観測時間・上限', `ページ応答の確定後 ${String(observedMsAfterCommit)} ms、HTTP 要求 ${String(requestLimit)} 件${overBudget ? '（上限超過で遮断）' : ''}`],
      ['再生した素材', `文書 ${String(documentCount)} 件、資産 ${String(assetCount)} 件`],
      ['スクリプト要求', `全 ${String(scriptsCount)} 件、実行時のスクリプト起点 ${String(runtimeInitiatedScriptsCount)} 件`],
      ['遮断した HTTP 要求（集計範囲内）', `${String(blocked)} 件（他オリジン ${String(crossOriginCount)}、素材なし ${String(missingAssetCount)}、メソッド ${String(methodCount)}、画面遷移 ${String(navigationCount)}）`],
      ['遮断した WebSocket', `${String(webSocketCount)} 件`],
      ['ブラウザーの Cookie', `${String(totalValue)} 件、属性を記録 ${String(cookieAttrs.length)} 件${truncatedValue ? '（上限あり）' : ''}。公開応答の Set-Cookie とは別の観測です。`],
      ...(cookieAttributeSummary !== '' ? [textPair('記録した Cookie の属性', `${cookieAttributeSummary}。観測終了時点の集計です。`)] : []),
      ...(localGuards ? [textPair('起動時の隔離設定', '非 root、Linux capabilities なし、no-new-privileges、seccomp、ループバックのみ。Chromium 内蔵のサンドボックスは無効。')] : []),
    ],
  };
}


function offlineRevocationView(evidenceInput: unknown): EvidenceTextView | null {
  const labels = new Map<string, string>([
    ['verified-good', '署名済み OCSP が対象証明書を正常と報告'],
    ['verified-not-listed', '適用可能な署名済み CRL に対象証明書の掲載なし'],
    ['verified-revoked', '署名済み証跡に対象証明書の失効記録あり'],
    ['unverified', '提出された証跡では失効状態を確認できませんでした'],
  ]);
  const evidenceRecord: Record<string, unknown> = isRecord(evidenceInput) ? evidenceInput : {};
  const kind: unknown = evidenceRecord['kind'];
  const status: unknown = evidenceRecord['status'];
  const archiveObservedAt: unknown = evidenceRecord['archiveObservedAt'];
  const verifiedAt: unknown = evidenceRecord['verifiedAt'];
  const archiveSha256: unknown = evidenceRecord['archiveSha256'];
  const leafSha256: unknown = evidenceRecord['leafSha256'];
  const responseSha256: unknown = evidenceRecord['responseSha256'];
  const rootsSha256: unknown = evidenceRecord['rootsSha256'];
  const verifierImage: unknown = evidenceRecord['verifierImage'];
  if (typeof kind !== 'string' || (kind !== 'ocsp' && kind !== 'crl')) return null;
  const statusText = typeof status === 'string' ? status : '';
  const statusLabel: string | undefined = labels.get(statusText);
  if (statusLabel === undefined) return null;
  if ((kind === 'ocsp' && statusText === 'verified-not-listed') || (kind === 'crl' && statusText === 'verified-good')) return null;
  if (!isSha256HexText(archiveSha256) || !isSha256HexText(leafSha256)
    || !isSha256HexText(responseSha256) || !isSha256HexText(rootsSha256)) return null;
  if (typeof verifierImage !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(verifierImage)) return null;
  if (!isIsoUtcMillisText(archiveObservedAt) || !isIsoUtcMillisText(verifiedAt)) return null;
  if (Date.parse(archiveObservedAt) > Date.parse(verifiedAt)) return null;
  return {
    title: '対象証明書に対応付けたオフライン失効証跡',
    note: '保存済みの TLS 測定に記録されたサーバー証明書に限る検証です。現在配信中の証明書、中間証明書、元の採点・カバー率は変更しません。',
    details: [
      ['方式', kind === 'ocsp' ? 'OCSP' : 'CRL'],
      ['証跡の判定', statusLabel],
      ['TLS 測定時刻', archiveObservedAt],
      ['証跡の検証時刻', verifiedAt],
      ['TLS 原本 SHA-256', archiveSha256],
      ['対象証明書 SHA-256', leafSha256],
      ['署名済み証跡 SHA-256', responseSha256],
      ['信頼ルート束（正規化済み PEM）SHA-256', rootsSha256],
      ['検証コンテナイメージ ID', verifierImage],
    ],
  };
}


const TLS_REFERENCE_PROTOCOLS = [
  ['SSLv2', 'SSL 2.0'] as const, ['SSLv3', 'SSL 3.0'] as const, ['TLS1', 'TLS 1.0'] as const,
  ['TLS1_1', 'TLS 1.1'] as const, ['TLS1_2', 'TLS 1.2'] as const, ['TLS1_3', 'TLS 1.3'] as const,
];
const TLS_REFERENCE_LABELS: ReadonlyMap<string, string> = new Map([
  ['offered', '提供あり'], ['not-offered', '提供なし'], ['unverified', '未確認'],
]);
const TLS_REFERENCE_CRL_LABELS: ReadonlyMap<string, string> = new Map([
  ['verified-not-listed', '署名済み CRL に対象のサーバー証明書の掲載なし'],
  ['verified-revoked', '署名済み CRL に対象のサーバー証明書の失効記録あり'],
]);

function tlsReferenceTime(value: unknown): number {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value)) return NaN;
  const date = new Date(value);
  const canonical = value.length === 20 ? value.slice(0, -1) + '.000Z' : value;
  return Number.isFinite(date.getTime()) && date.toISOString() === canonical ? date.getTime() : NaN;
}

function tlsReferenceView(referenceInput: unknown, target: unknown): EvidenceTextView | null {
  const reference: Record<string, unknown> = isRecord(referenceInput) ? referenceInput : {};
  const host: unknown = reference['host'];
  const observedAt: unknown = reference['observedAt'];
  const protocols: unknown = reference['protocols'];
  const leafSha256: unknown = reference['leafSha256'];
  const crl: unknown = reference['crl'];
  if (target !== getOwnTarget() || host !== getOwnHost()) return null;
  if (typeof observedAt !== 'string') return null;
  if (!isRecord(protocols)) return null;
  if (Object.keys(protocols).length !== TLS_REFERENCE_PROTOCOLS.length) return null;
  const protocolsOk = TLS_REFERENCE_PROTOCOLS.every(([key]) => {
    const protoValue: unknown = protocols[key];
    return Object.hasOwn(protocols, key) && typeof protoValue === 'string' && TLS_REFERENCE_LABELS.has(protoValue);
  });
  if (!protocolsOk) return null;
  if (!isRecord(crl)) return null;
  const crlStatus: unknown = crl['status'];
  if (typeof crlStatus !== 'string') return null;
  const crlLabel: string | undefined = TLS_REFERENCE_CRL_LABELS.get(crlStatus);
  if (crlLabel === undefined) return null;
  const crlSha256: unknown = crl['sha256'];
  const crlVerifiedAt: unknown = crl['verifiedAt'];
  const crlExpiresAt: unknown = crl['expiresAt'];
  if (!isSha256HexText(leafSha256) || !isSha256HexText(crlSha256)) return null;
  if (typeof crlVerifiedAt !== 'string' || typeof crlExpiresAt !== 'string') return null;
  const measured = tlsReferenceTime(observedAt);
  const verified = tlsReferenceTime(crlVerifiedAt);
  const expires = tlsReferenceTime(crlExpiresAt);
  if (![measured, verified, expires].every(Number.isFinite) || verified >= expires) return null;
  return {
    title: '今回の接続と同じサーバー証明書に対応付けた保存済み TLS 証跡（参考）',
    note: '今回の接続のサーバー証明書と SHA-256 で対応付けた参考情報です。プロトコルの提供状況は記載した観測時点と接続先の結果です。現在の全構成、別の IP、中間証明書の失効状態、採点・カバー率は対象外です。',
    details: [
      ['対象ホスト', host],
      ['プロトコル観測日時', observedAt],
      ...TLS_REFERENCE_PROTOCOLS.map(([key, label]): [string, string] => {
        const protoValue: unknown = protocols[key];
        const protoLabel = typeof protoValue === 'string' ? TLS_REFERENCE_LABELS.get(protoValue) : undefined;
        return textPair(label, protoLabel ?? '');
      }),
      ['サーバー証明書 SHA-256', leafSha256],
      ['保存済み CRL の判定', crlLabel],
      ['CRL の検証日時', crlVerifiedAt],
      ['CRL の有効期限', crlExpiresAt],
      ['CRL SHA-256', crlSha256],
    ],
  };
}


// 簡易モードの内部検査数の内訳（web-audit の modeProjection）。形と合計が合うときだけ写しを載せる。
// withheldItems がある場合は項目ごとの分類件数が withheldCounts と一致するときだけ載せる（推測しない）。
function modeProjectionView(value: unknown): ModeProjection | null {
  if (!isRecord(value)) return null;
  const total: unknown = value['total'];
  const displayedCount: unknown = value['displayedCount'];
  const withheldCountsValue: unknown = value['withheldCounts'];
  if (!isNonNegativeInteger(total) || !isNonNegativeInteger(displayedCount)) return null;
  if (!isRecord(withheldCountsValue)) return null;
  const entries = Object.entries(withheldCountsValue);
  const withheldCounts: Record<string, number> = {};
  const countEntries = new Map<string, number>();
  let withheldSum = 0;
  for (const [category, countValue] of entries) {
    if (category === '' || !isNonNegativeInteger(countValue)) return null;
    withheldCounts[category] = countValue;
    countEntries.set(category, countValue);
    withheldSum += countValue;
  }
  if (displayedCount + withheldSum !== total) return null;
  const withheldItemsValue: unknown = value['withheldItems'];
  if (withheldItemsValue === undefined) return { total, displayedCount, withheldCounts };
  if (!Array.isArray(withheldItemsValue)) return null;
  const withheldItems: WithheldItemView[] = [];
  const itemCounts = new Map<string, number>();
  for (const entry of withheldItemsValue) {
    if (!isRecord(entry)) return null;
    const id: unknown = entry['id'];
    const category: unknown = entry['category'];
    const title: unknown = entry['title'];
    if (typeof id !== 'string' || typeof category !== 'string' || category === '' || typeof title !== 'string') return null;
    withheldItems.push({ id, category, title });
    itemCounts.set(category, (itemCounts.get(category) ?? 0) + 1);
  }
  if (withheldItems.length !== withheldSum) return null;
  if (itemCounts.size !== countEntries.size) return null;
  for (const [category, count] of itemCounts) {
    if (countEntries.get(category) !== count) return null;
  }
  return { total, displayedCount, withheldCounts, withheldItems };
}

// 外部提示用は内部専用の KEV 件数と項目を除く（表示項目とカバー率の分母を同じ範囲に揃える）。
function externalModeProjection(projection: ModeProjection): ModeProjection {
  if (projection.withheldItems !== undefined) {
    const withheldItems = projection.withheldItems.filter((item) => item.category !== 'kev' && item.id !== 'kev-correlation');
    const counts = new Map<string, number>();
    for (const item of withheldItems) counts.set(item.category, (counts.get(item.category) ?? 0) + 1);
    return {
      total: projection.displayedCount + withheldItems.length,
      displayedCount: projection.displayedCount,
      withheldCounts: Object.fromEntries(counts),
      withheldItems,
    };
  }
  const kevWithheldCount: number | undefined = projection.withheldCounts['kev'];
  if (kevWithheldCount === undefined || kevWithheldCount === 0) {
    return { total: projection.total, displayedCount: projection.displayedCount, withheldCounts: projection.withheldCounts };
  }
  const filteredWithheldCounts: Record<string, number> = {};
  for (const [name, withheldCount] of Object.entries(projection.withheldCounts)) {
    if (name !== 'kev') filteredWithheldCounts[name] = withheldCount;
  }
  return {
    total: projection.total - kevWithheldCount,
    displayedCount: projection.displayedCount,
    withheldCounts: filteredWithheldCounts,
  };
}


// モデルが運ぶテキスト（観測値・根拠・推奨・出典など）には対象サイト由来の文字列が
// 含まれる。機密らしき文字列はこの層で置換し、HTML・PDF 本文・PDF リンク注釈の
// どれにも平文が残らないようにする（既存マスクの全置換を合成して使う）。
function maskReportText(value: string): string {
  if (typeof value !== 'string' || value === '') return value;
  return maskSecretValues(maskSecrets(value).maskedText);
}

// 構造マスク: 列挙でなくモデル全体を辿り、文字列値と記録キーを1回だけ伏せる。
// maskReportText は冪等でない（伏せた `key=[MASKED]` を再処理すると `]` が増える）ため、
// 共有オブジェクトは visited で1回だけ処理する。凍結した共有定数（標準ラベル・参照・範囲外）
// は対象サイト由来の文字列を持たないため辿らない。
// ID 自体が機密らしい文字列の場合がある（AK132）。anchor は元の文字列のマスクではなく、
// 伏せた id から anchorsFor と同じ slug+接尾辞で再導出する（異なるIDが同じ伏せ文字列に
// なっても衝突しないよう一意化する）。元の id が変わらない行は既存 anchor を保持し、
// 写し同士は元の id で対応づけて同じ anchor を共有する（リンク先の維持）。
function maskReportModel(model: ReportModel): ReportModel {
  if (model.audience === 'external') {
    // 外部提示ではKEV照合の分野自体を見せない（既存の等級・KEV非表示と同規則）。
    model.charts = model.charts.filter((category) => category.id !== 'kev');
  }
  const anchoredRows: { id: string; anchor: string | undefined }[] = [
    ...model.findings,
    ...model.executive.actions,
    ...model.unconfirmed,
    ...model.notApplicable,
    ...model.itemScores.flatMap((group) => group.rows),
    ...model.products,
  ];
  const originalAnchors = anchoredRows.map((row) => ({ row, id: row.id, anchor: row.anchor }));
  const usedAnchors = new Set<string>();
  const anchorByOriginalId = new Map<string, string>();
  for (const original of originalAnchors) {
    if (original.anchor !== undefined && maskReportText(original.id) === original.id) {
      usedAnchors.add(original.anchor);
      if (!anchorByOriginalId.has(original.id)) anchorByOriginalId.set(original.id, original.anchor);
    }
  }
  const seen = new WeakSet();
  const walk = (value: unknown): unknown => {
    if (typeof value === 'string') return maskReportText(value);
    if (value === null || typeof value !== 'object') return value;
    if (seen.has(value)) return value;
    seen.add(value);
    if (Object.isFrozen(value)) return value;
    if (Array.isArray(value)) {
      for (let index = 0; index < value.length; index += 1) {
        const item: unknown = value[index];
        value[index] = walk(item);
      }
      return value;
    }
    if (!isRecord(value)) return value;
    for (const key of Object.keys(value)) value[key] = walk(value[key]);
    const entries = Object.entries(value);
    if (!entries.some(([key]) => maskReportText(key) !== key)) return value;
    const merged = new Map<string, unknown>();
    for (const [key, entryValue] of entries) {
      const maskedKey = maskReportText(key);
      if (!merged.has(maskedKey)) {
        merged.set(maskedKey, entryValue);
      } else {
        const existing = merged.get(maskedKey);
        if (typeof existing === 'number' && typeof entryValue === 'number') merged.set(maskedKey, existing + entryValue);
        else if (Array.isArray(existing) && Array.isArray(entryValue)) {
          const mergedArray: unknown[] = [];
          for (const item of existing) {
            const entry: unknown = item;
            mergedArray.push(entry);
          }
          for (const item of entryValue) {
            const entry: unknown = item;
            mergedArray.push(entry);
          }
          merged.set(maskedKey, mergedArray);
        }
      }
    }
    return Object.fromEntries(merged);
  };
  walk(model);
  for (const original of originalAnchors) {
    const known = anchorByOriginalId.get(original.id);
    if (known !== undefined) {
      original.row.anchor = known;
      continue;
    }
    if (original.row.anchor === undefined) continue;
    if (original.row.id !== original.id) {
      const base = 'check-' + (original.row.id.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').slice(0, 60) || 'item');
      let anchor = base;
      for (let suffix = 2; usedAnchors.has(anchor); suffix += 1) anchor = `${base}-${String(suffix)}`;
      original.row.anchor = anchor;
      usedAnchors.add(anchor);
    }
    anchorByOriginalId.set(original.id, original.row.anchor);
  }
  return model;
}



// 結果画面・HTML・PDF の共通モデル。外部提示用は採点と CISA KEV を伏せる。
// Audience default (T-044): omitting `audience` now yields the external model
// (scores and KEV hidden), so a new caller that forgets to name its audience
// fails closed instead of leaking internal fields. Production callers already
// pass audience explicitly (web-audit-routes passes the validated
// reportAudience; bin/diagnose-shared passes its setting). Local operator
// callers that need the internal model must pass { audience: 'internal' }.
export function buildAuditReportModel(report: ScoreReportInput | null | undefined, { audience = 'external' }: { audience?: string } = {}): ReportModel {
  if (!Object.hasOwn(REPORT_AUDIENCES, audience)) throw new Error('Unknown report audience.');
  const internal = audience === 'internal';
  const publicLookup = report?.publicLookup === true;
  const audienceLabel = publicLookup && internal ? '公開情報の点検結果（ログイン利用者向け）' : REPORT_AUDIENCES[audience] ?? audience;
  const auditMode: unknown = report?.auditMode;
  const mode: string | null = auditMode === 'simple' || auditMode === 'detailed' || auditMode === 'honkaku' ? auditMode : null;
  // ラベルは実行された監査モードから決める（フォームの選択値は使わない）。
  // public-simple/public-detailed は実行系で simple/detailed と記録されるが、素の値でも同じティアに寄せる。
  // モードの無い旧形式（verified 等）は詳細側の実行になるため詳細診断に寄せ、未実装ティアの名称は出さない。
  // mode 自体は従来どおり明示モードだけにし、カバー率の分母とレイアウトの判定は変えない。
  const modeLabel = report?.auditMode === 'honkaku'
    ? AUDIT_MODE_LABELS['honkaku'] ?? '本格診断'
    : report?.auditMode === 'simple' || report?.auditMode === 'public-simple'
    ? AUDIT_MODE_LABELS['simple'] ?? '簡易診断'
    : AUDIT_MODE_LABELS['detailed'] ?? '詳細診断';
  const modeProjection = modeProjectionView(report?.modeProjection);
  const checks: readonly unknown[] = Array.isArray(report?.checks) ? report.checks : [];
  // 外部提示用は CISA KEV の結果を入力の段階で除く（KEV は採点外のため、点数と等級は変わらない）。
  const visible = internal ? checks : checks.filter((check) => !(isRecord(check) && (check['category'] === 'kev' || check['id'] === 'kev-correlation')));
  // 外部提示用は伏せた KEV の未実施件数もカバー率の分母に残さない（表示項目と同じ範囲に揃える）。
  // モデルが運ぶ投影も同じ濾過済みにし、表示行と分母が食い違わないようにする。
  let summaryProjection: ModeProjection | null = modeProjection;
  let modelProjection: ModeProjection | null = modeProjection;
  if (!internal && modeProjection !== null) {
    summaryProjection = externalModeProjection(modeProjection);
    modelProjection = summaryProjection;
  }
  const summary = summarizeWebAudit({
    ...(report ?? {}), checks: visible, ...(summaryProjection ? { modeProjection: summaryProjection } : {}),
  });
  const view = internal ? describeSummary(summary, { publicLookup }) : null;
  // 仕様08: 一般サイト（publicLookup）では総合点だけでなく項目・分野の配点も伏せる。内部の自社ホストだけ採点を示す。
  const showScores = internal && !publicLookup;
  const observedAt = text(report?.observedAt) || '記録なし';
  const anchors = anchorsFor(summary.checks);
  const categoryLabels = new Map<string, string>(summary.categories.map(({ id, label }): [string, string] => [id, label]));
  const findings = summary.checks.map((check) => findingView(check, { anchors, categoryLabels, showScores }))
    .sort((left, right) => (left.priority ?? 'P4').localeCompare(right.priority ?? 'P4'));
  const listOf = (status: WebCheckStatus): FindingListRow[] => findings.filter((finding) => finding.status === status)
    .map(({ id, anchor, title, summary: reason, fixLabel, recommendation, specStatus, specStatusLabel, sources }) => {
      const primary = sources.find((source) => source.href !== null && source.href !== '') ?? sources[0];
      return {
        id, anchor, title, reason: reason || '理由の記録なし', fixLabel, recommendation, specStatus, specStatusLabel,
        sourceLabel: primary?.label ?? '', sourceHref: primary?.href ?? '',
      };
    });
  const findingGroups = (rows: readonly FindingView[]): FindingGroupView[] => FINDING_GROUPS.map(([id, title, description]) => ({
    id, title, description, findings: rows.filter((finding) => finding.group === id),
  })).filter((group) => group.findings.length);
  const commonIds = mode === 'detailed' || mode === 'honkaku' ? new Set(selectModeChecks(summary.checks, 'simple').map(({ id }) => id)) : null;
  const {
    total, applicable, determined, unconfirmed, notApplicable, denominator, percent,
    eligible, attempted, unknown, excluded, notRun, invalid, evaluated, planned, included,
  } = summary.coverage;
  // カバー率は全モード共通の定義（分母 = 対象かつ実行許可された項目 − 対象外。未確認・未実施・IDなし結果は分母に残す）。
  // 分母0（percent null）では % を出さず件数だけを示す。
  const coverageLine = `診断結果 ${String(total)} 項目 ／ 判定済み ${String(determined)} 項目 ／ 未確認 ${String(unconfirmed)} 項目 ／ 対象外 ${String(notApplicable)} 項目`
    + (notRun !== 0 ? ` ／ 未実施 ${String(notRun)} 項目` : '')
    + (invalid !== 0 ? ` ／ 項目IDなし ${String(invalid)} 項目` : '')
    + (percent === null ? ''
      : ` ／ 診断カバー率 ${percent.toFixed(1)}%（判定済み ${String(determined)} ÷ 対象 ${String(denominator)} 項目）`)
    + (publicLookup ? '。確認できた割合で、安全性の点数ではありません。' : '');
  const advisories = advisoryView(summary.checks, internal);
  const securityEnded = advisories.eol.filter((row) => row.state.startsWith('セキュリティサポート終了')).length;
  // 照合の未完了は表示用サマリではなく元の所見（全観測）で判定する（KEVは外部表示の集計から除外されるため）。
  const correlationStatus = (id: string): unknown => {
    const found = checks.find((check) => isRecord(check) && check['id'] === id);
    return isRecord(found) ? found['status'] : undefined;
  };
  const advisoryUnconfirmed = correlationStatus('cve-correlation') === 'unconfirmed'
    || correlationStatus('cve-correlation') === undefined
    || normalizeWebStatus(correlationStatus('product-cve-correlation')) === 'unconfirmed'
    || correlationStatus('kev-correlation') === 'unconfirmed'
    || correlationStatus('eol') === 'unconfirmed'
    || correlationStatus('eol') === undefined;
  const vulnerabilityLine = [
    advisories.rows.length !== 0 ? `既知の脆弱性候補 ${String(advisories.rows.length)}${advisories.truncated ? '件以上' : '件'}（製品・版の一致による候補です。実際に影響があるかは管理側の確認が必要です${advisories.truncated ? '。候補が多いため一覧は一部を表示しています' : ''}）` : '',
    securityEnded !== 0 ? `セキュリティサポート終了の製品 ${String(securityEnded)}件` : '',
    advisoryUnconfirmed
      ? '脆弱性情報の照合が未完了の項目があり、脆弱性が無いことを確認したものではありません' : '',
    !advisories.rows.length && advisories.summaries.length && !advisoryUnconfirmed
      ? '既知の脆弱性情報との照合が完了し、一致する候補はありませんでした' : '',
  ].filter(Boolean).join(' ／ ');
  const specStatusCounts: Record<string, number> = { OBSERVED_OK: 0, REVIEW: 0, CONFIRMED: 0, UNKNOWN: 0, NOT_APPLICABLE: 0 };
  for (const finding of findings) specStatusCounts[finding.specStatus] = (specStatusCounts[finding.specStatus] ?? 0) + 1;
  // NOT_RUN はモデルの投影（外部提示用は濾過済み）から数える。項目名は withheldItems がある場合だけ載せる。
  if (modelProjection) {
    specStatusCounts['NOT_RUN'] = Object.values(modelProjection.withheldCounts).reduce((sum, value) => sum + value, 0);
  }
  const model: ReportModel = {
    title: REPORT_TITLE,
    audience,
    audienceLabel,
    mode,
    modeLabel,
    ...(modelProjection ? { modeProjection: modelProjection } : {}),
    publicLookup,
    // showScore は総合点・等級の表示可否。showScores は項目・分野の配点と採点内訳の表示可否。
    // 公開情報の点検ではどちらも常に伏せる（仕様08: 項目ごとの配点も同じ規則）。
    showScore: internal && !publicLookup,
    showScores,
    disclaimer: REPORT_DISCLAIMER,
    intro: (publicLookup ? (mode === 'detailed'
      ? '公開ルート（/）のHTTPS応答と公開DNSを確認し、HTMLの記述は静的に解析します。詳細診断では同一オリジン内の参照ファイルの本体取得や、許可範囲と上限の範囲内での下層ページ確認を行う場合があります（最大6〜10ページ・robots遵守。初期設定ではトップページ中心）。JavaScriptの実行は範囲外です。'
      : '公開ルート（/）のHTTPS応答と公開DNSを確認し、HTMLの記述は静的に解析します。参照先のファイル取得やJavaScriptの実行は範囲外です。')
      : '対象ホストの公開ルート（/）への応答と公開 DNS のうち、各項目に出典を記載した範囲を評価します。')
      + (showScores ? '未確認の項目は等級を付けず、欠損として扱います。' : ''),
    target: text(report?.target),
    meta: [
      ['対象', text(report?.target) || '記録なし'],
      ['診断日時（取得日時）', observedAt],
      ['HTTPS 応答', typeof report?.httpStatus === 'number' && Number.isInteger(report.httpStatus) ? `HTTP ${String(report.httpStatus)}` : '未確認'],
      ['診断処理の所要時間', durationText(report?.durationMs)],
      ...(modeLabel !== '' ? [textPair('診断モード', modeLabel)] : []),
      ...(publicLookup ? [textPair('診断範囲', mode === 'detailed' ? '公開ルートのHTTPS応答と公開DNS（詳細診断では同一オリジン内の追加確認を行う場合があります）' : '公開ルートのHTTPS応答と公開DNS')] : []),
      ...(view !== null ? [textPair('評価基準', view.methodVersion)] : []),
      ['報告の区分', audienceLabel],
    ],
    summary: view,
    executive: {
      actions: findings.filter((finding) => finding.priority).slice(0, 3).map((finding) => ({
        ...finding,
        title: publicLookup && Object.hasOwn(PUBLIC_ACTION_TITLES, finding.id) ? PUBLIC_ACTION_TITLES[finding.id] ?? finding.title : finding.title,
        impact: impactOf(finding),
        recommendation: finding.recommendation || '担当者が判定根拠を確認し、必要な対応を決めてください。',
      })),
    },
    offlineReplay: internal ? offlineReplayView(report?.offlineReplay, { counted: summary.checks.some(
      ({ id, status }) => id === 'offline-isolated-browser' && status === 'observed',
    ) }) : null,
    offlineRevocation: internal ? offlineRevocationView(report?.offlineRevocation) : null,
    tlsReference: internal ? tlsReferenceView(report?.tlsReference, report?.target) : null,
    coverage: {
      total, applicable, denominator, determined, percent, unconfirmed, notApplicable,
      eligible, attempted, unknown, excluded, notRun, invalid, evaluated, planned, included,
    },
    specStatusCounts,
    specStatusLabels: SPEC_STATUS_LABELS,
    coverageLine,
    charts: summary.categories.filter((category) => category.total + category.absent > 0).map((category) => ({
      id: category.id, label: category.label, total: category.total + category.absent,
      observed: category.statusCounts.observed, missing: category.statusCounts.missing,
      review: category.statusCounts.review, unconfirmed: category.statusCounts.unconfirmed,
      notApplicable: category.statusCounts.notApplicable, notRun: category.absent,
    })),
    vulnerabilityLine,
    // 等級の判定理由は自社ホストの内部モデルだけが運ぶ（公開・外部提示では伏せる）。
    gradeReasons: showScores ? summary.gradeReasons : [],
    riskCards: PRIORITY_CARDS.map(([key, label, description]) => ({ key, label, description, count: count(summary.priorityCounts[key]) })),
    statusCards: WEB_STATUSES.map((status) => ({
      key: status, label: WEB_STATUS_LABELS[status],
      count: count(summary.counts[status === 'not-applicable' ? 'notApplicable' : status]),
    })),
    itemScores: showScores ? summary.categories.filter((category) => category.scored).map((category) => ({
      id: category.id, label: category.label, absent: category.absent,
      rows: summary.checks.filter((check) => check.category === category.id && ['scored', 'unconfirmed'].includes(check.scoreKind))
        .map((check) => ({
          id: check.id, anchor: anchors.get(check.id), title: text(check['title']) || check.id,
          points: null, status: WEB_STATUS_LABELS[check.status],
          specStatus: specStatusOf(check).specStatus, specStatusLabel: specStatusOf(check).specStatusLabel,
          note: check.scoreNote,
        })),
    })) : [],
    products: productRows(summary.checks).map((row) => ({ ...row, anchor: anchors.get(row.id) })),
    advisories,
    findings,
    findingGroups: findingGroups(findings),
    ...(commonIds && {
      commonFindingGroups: findingGroups(findings.filter(({ id }) => commonIds.has(id))),
      additionalFindingGroups: findingGroups(findings.filter(({ id }) => !commonIds.has(id))),
    }),
    unconfirmed: listOf('unconfirmed'),
    notApplicable: listOf('not-applicable'),
    outOfScope: publicLookup ? [
      ...OUT_OF_SCOPE.slice(0, -1),
      mode === 'detailed' || mode === 'honkaku'
        ? '提供される暗号方式の総覧、認証局への新たな失効情報の照会（追加のTLS接続は条件を満たす場合に実施します）'
        : '追加のTLS接続、提供される暗号方式の総覧、認証局への新たな失効情報の照会',
    ] : OUT_OF_SCOPE,
    scope: auditScope(internal, publicLookup),
    method: showScores ? methodRows() : [
      ['判定の状態', WEB_SCORE_METHOD.statuses],
      ['重複の扱い', WEB_SCORE_METHOD.duplicates],
    ],
    standards: { explanation: showScores ? STANDARDS_OVERVIEW : STANDARDS_SCOPE + STANDARDS_LIMIT, references: STANDARDS_REFERENCES },
  };
  const masked = maskReportModel(model);
  // 外部境界の検査（T-044）: 外部提示用モデルに含まれる所見由来の文面を lint し、
  // 禁止語・断定・点数の言い換えがあれば例外にする。検査対象は所見の文面に限る
  // （対象URL・識別子・出典リンクは誤検知の源になるため含めない）。モデル自身の
  // 定型文（確度・区分・証跡ID）は対象外で、正本免責文は lint 側で除外される。
  // 件名は技術用語を含みうるため断定語幹を除く検査にし、本文は全検査にする。
  if (audience === 'external') lintExternalModel(masked);
  return masked;
}

function lintExternalModel(model: ReportModel): void {
  const issues: Set<string> = new Set();
  const offenders: string[] = [];
  const lint = (value: string, descriptive: boolean): void => {
    if (value === '') return;
    for (const issue of lintProspectText(value, { descriptive })) {
      issues.add(issue);
      if (offenders.length < 3) offenders.push(value.slice(0, 120));
    }
  };
  for (const finding of model.findings) {
    lint(finding.title, false);
    lint(finding.summary, true);
    lint(finding.recommendation, true);
    for (const [label, value] of finding.details) {
      if (label === '証跡ID' || label === '区分' || label === '確度') continue;
      lint(value, true);
    }
    // 出典の自由文（check.source 由来のラベル・表示文）も外部提示の対象として見る（T-043残余）。
    for (const source of finding.sources) {
      lint(source.label, false);
      lint(source.text, false);
    }
  }
  for (const row of model.products) {
    lint(row.name, false);
    lint(row.version, false);
  }
  if (issues.size > 0) {
    throw new Error(`外部提示用のレポートに禁止語・断定表現が含まれています: ${[...issues].join(', ')}（検出箇所: ${offenders.join(' / ')}）`);
  }
}
