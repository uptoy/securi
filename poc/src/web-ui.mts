// 入力画面・進捗・結果画面。結果画面は HTML・PDF レポートと同じ表示モデルと本文の部品を使う。
// 実行時動作は従来の web-ui.mjs と同一に保つ。
// 移行済みの web-report.mjs / web-score.mjs / web-audit.mjs / own-host.mjs /
// web-mode-comparison.mjs / web-types.mjs は実行時 import のまま型ごと受ける。
import { MODE_COMPARISON_NOTE, MODE_COMPARISON_ROWS, PUBLIC_MODE_COMPARISON_NOTE, PUBLIC_MODE_COMPARISON_ROWS } from './web-mode-comparison.mjs';
import { checkDisplayLabel, isRecord } from './web-types.mjs';
import { AUDIT_SUMMARY_CSS, escapeHtml, renderMetaList, renderReportSections } from './web-report.mjs';
import { auditScope, buildAuditReportModel } from './web-score.mjs';
import type { FindingView, FindingListRow, ItemScoreRow, ReportModel, ScoreReportInput } from './web-score.mjs';
import { WEB_DIAGNOSTIC_PHASES } from './web-audit.mjs';
import { REPORT_DISCLAIMER } from './policy.mjs';

/** 診断ジョブ（入力画面・進捗・結果画面が読む形）。レポート本体は未検証のまま保持する。 */
interface AuditJobLike {
  readonly id: string;
  readonly state: string;
  readonly phase?: string;
  readonly mode?: string | null;
  readonly target: string;
  readonly verificationLevel?: string;
  readonly error?: string | null;
  readonly report?: unknown;
}

/** DNS所有権チャレンジ（challengeSection が読む形）。 */
interface ChallengeLike {
  readonly name: string;
  readonly value: string;
  readonly target: string;
}

/** 最近の診断（本人のジョブだけ。ルート側で所有者で絞る）。 */
interface RecentJobLike {
  readonly id: string;
  readonly target: string;
  readonly mode?: string | null;
  readonly state: string;
  readonly createdAt?: number;
  readonly verificationLevel?: string;
}

/** 同意の検証水準の表示文。none は「申告のみ」ではなく gate 未実行（確認なし）と区別する。 */
function verificationLevelLabel(level: string | undefined): string {
  if (level === 'proof') return 'DNS証明で確認';
  if (level === 'attestation') return '申告の記録（証明なし）';
  if (level === 'none') return '確認なし';
  return '';
}

/** 受け付け失敗時にフォームへ戻す利用者自身の入力（再入力の手間を省く表示専用）。 */
interface PreservedFormLike {
  readonly url?: string;
  readonly mode?: string;
}

/** renderAuditPage の受け口。 */
interface RenderAuditPageOptions {
  readonly job?: AuditJobLike | null;
  readonly error?: string;
  readonly allowedHosts?: readonly string[] | null;
  readonly csrfToken?: string;
  readonly allowPublicChecks?: boolean;
  readonly allowPublicLookup?: boolean;
  readonly consentEnabled?: boolean;
  readonly challenge?: ChallengeLike;
  readonly audience?: string;
  readonly recentJobs?: readonly RecentJobLike[];
  readonly preserved?: PreservedFormLike;
  /** 診断結果の保存期間表記 (例: 30分 / 30日)。既定は30分。 */
  readonly retentionLabel?: string;
  /** サイト種別の推定 (完了時のみ渡される)。 */
  readonly siteKind?: {
    readonly label: string;
    readonly confidence: string;
    readonly evidence: readonly string[];
    readonly focusHints?: readonly string[];
  };
  /** 前回診断からの変化 (同一条件で比較できたときだけ渡される)。 */
  readonly comparison?: {
    readonly entries: readonly string[];
    readonly coverageBefore: number;
    readonly coverageAfter: number;
    readonly truncated: number;
  };
}

const DURATION_ESTIMATE = '所要時間の目安は数秒〜1分程度です。対象の応答時間などによって変わります。';

const PHASES: Record<string, readonly [string, number]> = Object.fromEntries(Object.entries(WEB_DIAGNOSTIC_PHASES)
  .map(([phase, label], index): [string, readonly [string, number]] => [phase, [label, index + 1]]));
const PHASE_NAMES: Record<string, string> = {
  resolving: '接続先の確認',
  requesting: 'HTTPS応答と証明書',
  dns: 'DNSとメール認証',
  assets: 'HTMLとJavaScript',
  tls: '追加TLSの確認',
  evaluating: '判定根拠の照合',
  reporting: 'レポートの準備',
};

const CSS = `
  :root {
    color-scheme: light;
    --accent: #185e57;
    --line: #d4e1df;
    font-family: "Hiragino Sans", "Yu Gothic", Meiryo, system-ui, sans-serif;
    line-height: 1.6;
    color: #18303a;
    background: #edf2f5;
  }
  * { box-sizing: border-box; }
  body { margin: 0; }
  main { width: min(100% - 1.5rem, 64rem); margin: clamp(1rem, 4vw, 3rem) auto; }
  header, section {
    background: #fff;
    border: 1px solid var(--line);
    border-radius: .8rem;
    padding: clamp(1rem, 3vw, 1.75rem);
  }
  header { border-top: 5px solid var(--accent); }
  section { margin-top: .85rem; }
  h1, h2, h3, h4 { margin: 0 0 .6rem; line-height: 1.35; }
  h1 { font-size: clamp(1.45rem, 4vw, 2.35rem); }
  h2 { font-size: 1.15rem; }
  h3, h4 { font-size: 1.05rem; }
  h3 { margin-top: .9rem; }
  p { margin: .45rem 0; }
  a { color: var(--accent); text-underline-offset: .18em; }
  form { margin-top: 1.25rem; }
  label { display: block; margin-bottom: .3rem; font-weight: 700; }
  input, button { font: inherit; padding: .65rem .8rem; border-radius: .35rem; }
  input { width: 100%; border: 1px solid #657f83; background: #fff; color: inherit; }
  button { background: var(--accent); border: 1px solid var(--accent); color: #fff; cursor: pointer; font-weight: 700; }
  button:hover { background: #124a45; }
  :focus-visible { outline: 3px solid #2677b8; outline-offset: 3px; }
  .row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: .65rem; }
  .mode-field { min-width: 0; margin: 0 0 1rem; padding: 0; border: 0; }
  .mode-field legend { margin-bottom: .35rem; padding: 0; font-weight: 700; }
  .mode-options { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: .65rem; }
  .mode-option { display: grid; grid-template-columns: auto minmax(0, 1fr); align-items: start; gap: .55rem; padding: .65rem .75rem; background: #fff; border: 1px solid var(--line); border-radius: .5rem; }
  .mode-option:has(input:checked) { border-color: var(--accent); background: #e9f5f1; }
  .mode-option input { width: auto; margin: .32rem 0 0; padding: 0; accent-color: var(--accent); }
  .mode-option label { margin: 0; cursor: pointer; }
  .mode-option p { margin: .12rem 0 0; }
  .mode-details { display: grid; gap: .3rem; margin-top: .5rem; font-size: .88rem; line-height: 1.6; color: #354d42; }
  .mode-option:has(input:disabled) { background: #f2f4f3; border-style: dashed; cursor: not-allowed; }
  .hint { color: #435a63; font-size: .9rem; }
  .feedback { color: #702602; background: #fff4e5; border-left: 4px solid #ad5b11; padding: .65rem .9rem; }
  progress { display: block; accent-color: var(--accent); width: 100%; margin: .85rem 0; height: 1.15rem; }
  .target { overflow-wrap: anywhere; font-weight: 700; }
  code { overflow-wrap: anywhere; }
  .diagnosis-mode { color: var(--accent); font-size: .9rem; font-weight: 700; }
  .rpt-meta { margin-top: .8rem; font-size: .92rem; }
  .toolbar, .actions { display: flex; align-items: center; flex-wrap: wrap; gap: .5rem .75rem; }
  .toolbar { margin-top: 1.15rem; }
  .retry-form { margin: 0; }
  .toolbar-completed .retry-form button { background: #fff; color: var(--accent); }
  .toolbar-completed .retry-form button:hover { background: #e9f5f1; }
  .actions a {
    padding: .55rem .75rem;
    border: 1px solid var(--line);
    border-radius: .35rem;
    font-size: .92rem;
    font-weight: 700;
    text-decoration: none;
  }
  .actions a:hover { background: #e9f5f1; text-decoration: underline; }
  .actions .download-report { background: var(--accent); border-color: var(--accent); color: #fff; }
  .actions .download-report:hover { background: #124a45; }
  .categories { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .8rem; margin: .85rem 0 0; }
  .categories > div { padding: 1rem 1.1rem; background: #f0f5f5; border-radius: .5rem; }
  .categories dt { font-size: .92rem; color: #435a63; }
  .categories dd { margin: .2rem 0 0; font-weight: 700; line-height: 1.65; }
  .landing {
    --accent: #146044;
    --line: #d1dacf;
    width: min(100% - 2rem, 74rem);
    margin: 0 auto 3rem;
    color: #172a22;
  }
  body:has(.landing) { background: #f6f7f1; }
  .lp-nav { display: flex; justify-content: space-between; align-items: center; gap: .75rem 1.25rem; flex-wrap: wrap; padding: 1rem 0; }
  .lp-brand { font-size: 1.3rem; font-weight: 850; color: #172a22; text-decoration: none; letter-spacing: -.045em; }
  .lp-nav-links { display: flex; gap: 1rem; flex-wrap: wrap; font-size: .88rem; }
  .lp-nav-links a { text-decoration: none; display: inline-flex; align-items: center; min-height: 44px; }
  .lp-nav-links a:hover { text-decoration: underline; }
  .lp-hero { display: grid; grid-template-columns: minmax(0, 1fr); gap: .8rem; width: min(100%, 50rem); margin-inline: auto; padding: clamp(.75rem, 2.5vw, 1.75rem) 0; background: none; border: 0; border-top: 2px solid #1a6047; border-bottom: 1px solid var(--line); border-radius: 0; color: #172a22; }
  .lp-hero h1 { line-break: strict; text-wrap: balance; font-size: clamp(1.5rem, 3.2vw, 2.7rem); font-weight: 760; letter-spacing: -.035em; line-height: 1.25; margin: 0 0 .65rem; }
  .lp-lead { color: #354d42; font-size: clamp(.9rem, 1.8vw, 1.1rem); line-height: 1.6; }
  .lp-chips { display: flex; flex-wrap: wrap; gap: .4rem; justify-content: center; list-style: none; margin: .6rem 0 0; padding: 0; }
  .lp-chips li { border: 1px solid var(--line); background: #fff; border-radius: 999px; padding: .2rem .7rem; font-size: .85rem; font-weight: 700; color: #354d42; }
  .lp-mechanism ol { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: .65rem; list-style: none; margin: 0; padding: 0; }
  .lp-mechanism li { border: 1px solid var(--line); border-radius: .5rem; background: #fff; padding: .8rem; display: grid; gap: .3rem; align-content: start; }
  .lp-mechanism .mech-icon { color: #146044; }
  .lp-mechanism .mech-icon svg { width: 1.6rem; height: 1.6rem; vertical-align: middle; }
  .mode-option .mode-icon { color: #146044; }
  .mode-option .mode-icon svg { width: 1.35rem; height: 1.35rem; vertical-align: middle; }
  .lp-steps { counter-reset: step; list-style: none; padding: 0; margin: .6rem 0; }
  .lp-steps li { counter-increment: step; position: relative; padding-left: 2.2rem; margin-top: .5rem; }
  .lp-steps li::before { content: counter(step); position: absolute; left: 0; top: .1rem; width: 1.6rem; height: 1.6rem; border-radius: 50%; background: var(--accent); color: #fff; font-weight: 700; font-size: .9rem; display: flex; align-items: center; justify-content: center; }
  .lp-hero > div { text-align: center; }
  .landing #diagnosis { margin: 0; color: #172a22; background: #fff; border: 1px solid #bccbc0; border-radius: .25rem; padding: clamp(.75rem, 2.5vw, 1.6rem); }
  .landing #diagnosis form { margin-top: .9rem; }
  .landing #target-url { font-size: 1rem; min-height: 2.75rem; }
  .landing #diagnosis .hint { color: #426054; }
  .landing .mode-field { margin: 1rem 0; }
  .landing .mode-options { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .landing .mode-option { margin: 0; min-height: 44px; padding: .8rem .9rem; font-weight: 400; cursor: pointer; border-radius: .2rem; }
  .landing .mode-option:has(input:checked) { background: #e6f3ec; box-shadow: inset 0 0 0 2px var(--accent); }
  .landing .mode-option:has(input:focus-visible) { outline: 3px solid #2677b8; outline-offset: 3px; }
  .landing .mode-option:has(input:checked) strong::after { content: "選択中"; display: inline-block; margin-left: .5rem; padding: .05rem .45rem; border-radius: 999px; background: var(--accent); color: #fff; font-size: .72rem; font-weight: 700; vertical-align: .12rem; }
  .landing .mode-option strong { display: block; font-size: 1.02rem; }
  .landing .mode-option .hint { display: block; margin-top: .2rem; font-size: .95rem; font-weight: 600; line-height: 1.55; }
  .lp-consent { display: flex; align-items: flex-start; gap: .55rem; padding-block: .35rem; min-height: 44px; font-size: .9rem; line-height: 1.6; cursor: pointer; }
  .lp-consent input { width: auto; margin: .37em 0 0; padding: 0; accent-color: var(--accent); }
  .lp-consent-reason { margin: 0 0 .35rem; font-size: .84rem; line-height: 1.65; color: #405d50; }
  .lp-consent-details { font-size: .88rem; line-height: 1.65; color: #405d50; }
  .lp-consent-details p { margin: .25rem 0 .5rem; }
  .lp-skip { position: absolute; top: .5rem; left: 1rem; z-index: 1; padding: .55rem; background: #fff; }
  .lp-skip:not(:focus) { width: 1px; height: 1px; padding: 0; clip-path: inset(50%); overflow: hidden; }
  .lp-submit { min-height: 3rem; width: 100%; }
  .lp-mode-details { font-size: .9rem; }
  .lp-mode-details h3 { margin: .55rem 0 .25rem; }
  .lp-table-scroll { overflow-x: auto; }
  .lp-outcome { margin-top: 1rem; font-size: .9rem; }
  .lp-secondary { margin-top: .65rem; background: transparent; color: var(--accent); }
  .lp-secondary:hover { background: #eaf4df; }
  .lp-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1.5rem; }
  .lp-grid > * { min-width: 0; }
  .landing > section, .lp-grid > section { margin-top: 1.5rem; border-radius: 0; border: 0; border-top: 1px solid var(--line); background: transparent; padding: clamp(1.25rem, 3.5vw, 2.25rem) 0; font-size: .97rem; line-height: 1.75; }
  .landing > #sample { background: #fff; border: 1px solid var(--line); padding: clamp(1.25rem, 3vw, 2rem); }
  .landing > section h2, .lp-grid h2 { font-size: clamp(1.2rem, 2.4vw, 1.65rem); line-height: 1.4; margin-bottom: .8rem; }
  .lp-grid li + li { margin-top: .6rem; }
  .lp-mode-comparison { width: 100%; table-layout: fixed; border-collapse: collapse; font-size: .95rem; line-height: 1.65; }
  .lp-mode-comparison th, .lp-mode-comparison td { padding: .7rem .8rem; text-align: left; vertical-align: top; border-bottom: 1px solid var(--line); overflow-wrap: anywhere; }
  .lp-mode-comparison thead { background: #eaf4df; }
  .lp-mode-comparison th:first-child { width: 38%; }
  .lp-actions { margin-top: 1.25rem; }
  .lp-footer { border-top: 1px solid var(--line); margin-top: 1.5rem; padding: 1.25rem 0; color: #426054; font-size: .95rem; line-height: 1.7; }
  .landing details + details { border-top: 1px solid var(--line); }
  .landing details > summary { padding-block: .8rem; }
  .audit-stage { padding-left: 1.45rem; }
  .audit-stage li { color: #435a63; padding-block: .15rem; }
  .audit-stage li[aria-current="step"] { color: var(--accent); font-weight: 750; }
  summary { display: list-item; cursor: pointer; color: var(--accent); font-weight: 700; padding: .55rem 0; }
  @media (max-width: 39rem) {
    .row, .mode-options, .landing .mode-options, .categories, .lp-grid, .lp-mechanism ol { grid-template-columns: minmax(0, 1fr); }
    .retry-form, .retry-form button { width: 100%; }
    .lp-nav { min-height: 44px; padding: .25rem 0; gap: .5rem; }
    .lp-nav-links { gap: .65rem; }
    .lp-hero { padding: .65rem 0; gap: .45rem; }
    .lp-hero h1 { font-size: clamp(1.4rem, 6vw, 1.7rem); margin-bottom: .4rem; }
    .lp-lead { font-size: .875rem; line-height: 1.5; margin-block: 0; }
    .landing #diagnosis { padding: .75rem; }
    .landing #diagnosis form { margin-top: .45rem; }
    .landing .mode-field { margin: .5rem 0; }
    .landing .mode-options { gap: .5rem; }
    .landing .mode-option { gap: .4rem; padding: .55rem .6rem; }
    .landing .mode-option .hint { font-size: .85rem; }
    .lp-submit { min-height: 44px; padding-block: .45rem; }
    .lp-mode-comparison { font-size: .88rem; }
    .lp-mode-comparison thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
    .lp-mode-comparison tbody tr { display: block; border-bottom: 1px solid var(--line); padding-block: .35rem; }
    .lp-mode-comparison th, .lp-mode-comparison td { display: flex; gap: .75rem; border-bottom: 0; padding: .3rem .45rem; }
    .lp-mode-comparison td::before { content: attr(data-label); font-weight: 700; flex: 0 0 5.5rem; }
  }
  @media (max-width: 22rem) {
    .landing { width: calc(100% - 1rem); }
    .lp-nav { flex-wrap: nowrap; }
    .lp-nav-links { gap: .45rem; font-size: .78rem; }
    .lp-hero { padding: .45rem 0; }
    .landing #diagnosis { padding: .5rem; }
    .landing .mode-field legend { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
    .landing .mode-field { margin: .3rem 0; }
    .landing .mode-options { gap: .35rem; }
    .landing .mode-option { align-items: start; padding: .45rem .5rem; min-height: 44px; }
    .landing .mode-option input { margin: 0; }
    .landing .mode-option > span { display: grid; grid-template-columns: minmax(0, 1fr); align-items: start; gap: .2rem; min-width: 0; }
    .landing .mode-option > span > * { min-width: 0; overflow-wrap: anywhere; }
    .landing .mode-option .hint { margin: 0; overflow-wrap: anywhere; }
    .lp-nav-links a { display: inline-flex; align-items: center; min-height: 44px; }
    .landing a[href="#mode-comparison"] { display: inline-flex; align-items: center; min-height: 44px; }
  }
  @media (pointer: coarse) {
    .lp-brand, .lp-nav-links a, .landing a, .actions a, .rpt-jump a, .recovery-link {
      display: inline-flex; align-items: center; min-height: 44px;
    }
    summary { min-height: 44px; padding-block: .65rem; }
  }
  @media print {
    :root { background: white; font-size: 10pt; }
    main { width: 100%; margin: 0; }
    header, section { padding: .65rem; border: none; }
    .toolbar, .rpt-nav, form { display: none; }
  }
`;

function frame(title: string, contents: string, pending: boolean = false, landing: boolean = false): string {
  return `<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <meta name="description" content="SecuriはWebサイトの公開設定を点検し、確認できたことと判断できなかったことを分け、結果をPDFで共有できる診断サービスです。">
  <meta name="theme-color" content="#146044">
  ${landing ? `<meta property="og:type" content="website">
  <meta property="og:site_name" content="Securi">
  <meta property="og:title" content="Securi｜Webサイトセキュリティ診断">
  <meta property="og:description" content="SecuriはWebサイトの公開設定を点検し、確認できたことと判断できなかったことを分け、結果をPDFで共有できる診断サービスです。">` : ''}
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%23146044'/%3E%3Ctext x='16' y='22' font-size='17' text-anchor='middle' fill='%23ffffff' font-family='sans-serif' font-weight='700'%3ES%3C/text%3E%3C/svg%3E">
  ${pending ? '<script src="/assets/audit-progress.js" defer></script>' : ''}
  <title>${escapeHtml(title)}</title>
  <style>${CSS}${landing ? '' : AUDIT_SUMMARY_CSS}</style>
</head>
<body>
  ${landing ? '' : '<a class="lp-skip" href="#content">本文へ移動</a>'}
  <main id="content"${landing ? ' class="landing"' : ''}>${contents}</main>
  ${landing ? '' : '<script src="/assets/audit-focus.js" defer></script>'}
</body>
</html>`;
}

function csrfField(csrfToken: string | undefined): string {
  return csrfToken !== undefined && csrfToken !== '' ? `<input type="hidden" name="csrf" value="${escapeHtml(csrfToken)}">` : '';
}

const MODE_LABELS: Readonly<Record<'simple' | 'detailed' | 'honkaku', string>> = Object.freeze({ simple: '簡易診断', detailed: '詳細診断', honkaku: '本格診断' });
// 本格診断は簡易診断と詳細診断の確認項目をすべて受動的に確認する方式です。フォームから選択でき、
// サーバーでは public-honkaku（publicOnly + honkaku 実行系）に解決します。
// 能動的な検査は事前許可済みの対象に限るためこのフォームでは実施せず、
// 報告書に未実施項目として表示します。
const ICON_PATHS = {
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a15 15 0 0 1 0 18"/><path d="M12 3a15 15 0 0 0 0 18"/>',
  shield: '<path d="M12 3l7 3v5c0 5-3.5 8-7 10-3.5-2-7-5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/>',
  layers: '<path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 13l9 5 9-5"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  doc: '<path d="M7 3h7l4 4v14H7z"/><path d="M14 3v4h4"/><path d="M9.5 12h5M9.5 15.5h5"/>',
  check: '<path d="M5 12.5l4 4L19 6.5"/>',
} as const;

function icon(name: keyof typeof ICON_PATHS): string {
  return `<span class="mode-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" focusable="false">${ICON_PATHS[name]}</svg></span>`;
}

function mechanismDiagram(): string {
  const steps: ReadonlyArray<readonly [keyof typeof ICON_PATHS, string, string]> = [
    ['globe', 'URLを入力する', '調べたいサイトのアドレスと同意チェックだけです'],
    ['shield', '公開情報を確認する', 'ページを壊さず、公開されている設定だけを読み取ります'],
    ['check', '判定と未確認を分ける', '確認できた項目と判断できない項目を分けます'],
    ['doc', '結果をPDFで共有する', '改善の優先順位つきで制作会社と共有できます'],
  ];
  return `<section class="lp-mechanism" aria-labelledby="lp-mechanism-title">
  <h2 id="lp-mechanism-title">診断の仕組み</h2>
  <ol>${steps.map(([name, title, desc]) => `<li><span class="mech-icon">${icon(name)}</span><strong>${title}</strong><span>${desc}</span></li>`).join('')}</ol>
</section>`;
}

const HONKAKU_LABEL = '本格診断';
const HONKAKU_REASON = '本格診断は、詳細診断と同じ項目を公開されている情報の読み取りだけで確認します。他のページは見て回りません。サイトに強く働きかける検査（能動検査）は、この画面では行いません。能動検査は事前に許可を得た対象に限って管理者が行い、この画面の報告書では「未実施」と表示します。「本格」という名前ですが、深さは詳細診断と同じです。';

function modeChoice(detailedAllowed: boolean, selectedMode?: string): string {
  const detailedChecked = selectedMode === 'detailed' && detailedAllowed;
  const honkakuChecked = selectedMode === 'honkaku';
  return `<fieldset class="mode-field">
      <legend>診断方法</legend>
      <div class="mode-options">
        <label class="mode-option" for="mode-simple">
          <input id="mode-simple" type="radio" name="mode" value="simple" aria-labelledby="mode-simple-title" aria-describedby="mode-simple-summary"${detailedChecked || honkakuChecked ? '' : ' checked'}>
          <span>${icon('globe')}<strong id="mode-simple-title">${MODE_LABELS.simple}</strong><span id="mode-simple-summary" class="hint">トップページの基本的な公開設定を確認<br>数秒〜1分程度<br>無料</span></span>
        </label>
        <label class="mode-option" for="mode-detailed">
          <input id="mode-detailed" type="radio" name="mode" value="detailed" aria-labelledby="mode-detailed-title" aria-describedby="mode-detailed-summary"${detailedChecked ? ' checked' : ''}${detailedAllowed ? '' : ' disabled'}>
          <span>${icon('shield')}<strong id="mode-detailed-title">${MODE_LABELS.detailed}</strong><span id="mode-detailed-summary" class="hint">${detailedAllowed ? 'トップページに加え、証明書や公開ファイルも確認<br>数十秒かかる場合があります<br>無料' : '現在の登録先では利用できません。'}</span></span>
        </label>
        <label class="mode-option" for="mode-honkaku">
          <input id="mode-honkaku" type="radio" name="mode" value="honkaku" aria-labelledby="mode-honkaku-title" aria-describedby="mode-honkaku-summary"${honkakuChecked ? ' checked' : ''}>
          <span>${icon('layers')}<strong id="mode-honkaku-title">${MODE_LABELS.honkaku}</strong><span id="mode-honkaku-summary" class="hint">詳細診断と同じ項目を確認。他のページは見て回りません<br>詳細診断と同程度かかる場合があります<br>無料</span></span>
        </label>
      </div>
    </fieldset>`;
}

function modeDetails(consentEnabled: boolean): string {
  return `<details class="lp-mode-details"><summary>診断方法の補足と用語の説明</summary>
    <p>証明書はサイトの身元を証明する電子証明書です。DNSはドメイン名をIPアドレスに変換する仕組みです。オリジンは同じサイトの範囲を指します。robotsは検索エンジン向けの訪問ルールを書いたファイルです。能動診断はサイトに負荷をかける検査で、このフォームでは実施しません。所有権はサイトを管理する権利の確認で、DNS TXT（ドメインの公開情報に置く確認文字列）などで確認します。</p>
    <h3>上限と権限の補足</h3><div id="mode-detailed-details" class="mode-details"><span>簡易：トップページのみ（下層ページの巡回なし）。自分で管理するか、点検の許可を得たサイトのみ</span><span>詳細：同一オリジンのみ。外部サイトのファイル本体は取得しません。ログイン後の画面は対象外です。巡回が有効な環境では、同一オリジン内の下層ページの応答ヘッダーを上限内・robots遵守で確認する場合があります（初期設定ではトップページ中心です）</span><span>権限：${consentEnabled ? 'URL入力とチェックのみで開始できます。公開ドメインの詳細診断は公開情報の確認のみで、確認できない項目は未確認と表示します。自社ドメインの深い詳細確認にはDNS TXT等の所有権の確認記録が必要です。' : 'URL入力とチェックのみで開始できます（公開検索が有効な場合は公開ドメインも対象）。公開ドメインの詳細診断は公開情報の確認のみで、確認できない項目は未確認と表示します。'}</span></div>
    <h3 id="mode-honkaku-details">${HONKAKU_LABEL}</h3><p>${HONKAKU_REASON}</p>
    <a href="#mode-comparison">診断項目の比較表を見る</a>
  </details>`;
}

function modeComparison(publicLookup: boolean | undefined): string {
  const isPublicLookup = publicLookup === true;
  const rows = isPublicLookup ? PUBLIC_MODE_COMPARISON_ROWS : MODE_COMPARISON_ROWS;
  const note = isPublicLookup ? PUBLIC_MODE_COMPARISON_NOTE : MODE_COMPARISON_NOTE;
  return `<section id="mode-comparison" aria-labelledby="mode-comparison-title">
  <h2 id="mode-comparison-title">${isPublicLookup ? '一般の公開ドメインで確認できる項目' : '診断方法の比較（簡易診断・詳細診断・本格診断）'}</h2>
  <p>3つの違いは、<strong>どこまで見て回るか</strong>です。<strong>簡易診断</strong>はトップページだけを見ます。<strong>詳細診断</strong>は、それに加えて証明書とサイトが読み込むファイルも確認します。<strong>本格診断</strong>は詳細診断と同じ項目を確認しますが、他のページは見て回りません。どれも公開されている情報を読むだけで、この画面ではサイトに強く働きかける検査は行いません。</p>
  <div class="lp-table-scroll" role="region" aria-label="診断方法の違い" tabindex="0"><table class="lp-mode-comparison" aria-label="診断方法の違い（簡易診断・詳細診断・本格診断）">
    <thead><tr><th scope="col">項目</th><th scope="col">簡易診断</th><th scope="col">詳細診断</th><th scope="col">本格診断</th></tr></thead>
    <tbody>
      <tr><th scope="row">一言で</th><td data-label="簡易診断">まずざっと確認したいとき</td><td data-label="詳細診断">証明書や関連ファイルまで詳しく確認したいとき</td><td data-label="本格診断">詳細診断と同じ項目を確認し、他のページは見て回らないとき</td></tr>
      <tr><th scope="row">対象サイト</th><td data-label="簡易診断">${isPublicLookup ? '登録不要の公開サイト' : '管理者が許可したサイト'}</td><td data-label="詳細診断">${isPublicLookup ? '登録不要の公開サイト' : '登録済みの自社ドメイン'}</td><td data-label="本格診断">${isPublicLookup ? '登録不要の公開サイト' : '管理者が許可したサイト'}</td></tr>
      <tr><th scope="row">確認範囲</th><td data-label="簡易診断">トップページ1ページだけ（公開ルートの応答と公開DNS）</td><td data-label="詳細診断">トップページに加えて、証明書の追加情報と同一サイト内の参照ファイル。巡回が有効な環境では同一オリジン内の下層ページを上限（最大6ページ）まで確認する場合があります</td><td data-label="本格診断">詳細診断と同じ項目を確認。他のページは見て回りません</td></tr>
      <tr><th scope="row">項目数の目安</th><td data-label="簡易診断">24項目程度（サイトの応答で変わります）</td><td data-label="詳細診断">51項目程度（サイトの応答で変わります）</td><td data-label="本格診断">詳細診断と同範囲（項目数はサイトの応答で変わります）</td></tr>
      <tr><th scope="row">料金</th><td data-label="簡易診断">無料</td><td data-label="詳細診断">無料</td><td data-label="本格診断">無料</td></tr>
      <tr><th scope="row">所要時間の目安</th><td data-label="簡易診断">数秒〜1分程度</td><td data-label="詳細診断">数十秒かかる場合があります</td><td data-label="本格診断">詳細診断と同程度かかる場合があります</td></tr>
      <tr><th scope="row">制限事項</th><td data-label="簡易診断">下層ページの巡回なし。ログイン後の画面は対象外です</td><td data-label="詳細診断">同一オリジンのみ。外部サイトのファイル本体は取得しません。ログイン後の画面は対象外です</td><td data-label="本格診断">同一オリジンのみ。外部サイトのファイル本体は取得しません。ログイン後の画面は対象外です。サイトに強く働きかける検査（能動検査）は含みません</td></tr>
      <tr><th scope="row">結果の出し方</th><td data-label="簡易診断">項目別の結果と簡易版のPDF</td><td data-label="詳細診断">項目別の結果と詳細版のPDF。確認できない項目は未確認と表示します</td><td data-label="本格診断">項目別の結果と詳細版のPDF。サイトに強く働きかける検査の項目は「未実施」と表示します</td></tr>
      <tr><th scope="row">事前準備</th><td data-label="簡易診断">URL入力とチェックのみ</td><td data-label="詳細診断">URL入力とチェックのみ（自社ドメインで深い確認をする場合は所有権の確認が必要です）</td><td data-label="本格診断">URL入力とチェックのみ。会員登録やドメイン事前登録は不要です</td></tr>
    </tbody>
  </table></div>
  <p class="hint">項目数と所要時間は目安です。実測例（example.com、2026年12月13日）では簡易24項目、詳細51項目で、サイトの応答によって変わります。確認できない項目は未確認と表示し、安全とは扱いません。</p>
  <details><summary>項目ごとの違いを表示</summary>
  <div class="lp-table-scroll" role="region" aria-label="診断項目の比較表" tabindex="0"><table class="lp-mode-comparison" aria-labelledby="mode-comparison-title" aria-describedby="mode-comparison-note">
    <thead><tr><th scope="col">診断項目</th><th scope="col">簡易診断</th><th scope="col">詳細診断</th><th scope="col">本格診断</th></tr></thead>
    <tbody>${rows.map(([label, simple, detailed]) => `<tr><th scope="row">${escapeHtml(label)}</th><td data-label="簡易診断">${escapeHtml(simple)}</td><td data-label="詳細診断">${escapeHtml(detailed)}</td><td data-label="本格診断">${label.includes('Playwright') && !isPublicLookup ? '対象外' : '詳細診断と同じ'}</td></tr>`).join('')}</tbody>
  </table></div>
  <p id="mode-comparison-note" class="hint">${escapeHtml(note)}</p></details>
  <details><summary>表の用語を日常の言葉で読む</summary>
    <dl>
      <dt>OCSP・CRL</dt><dd>サイトの証明書が取り消されていないか確認するための情報です。</dd>
      <dt>Mixed Content</dt><dd>暗号化されたページが、暗号化されていない画像などを参照する状態です。</dd>
      <dt>KEV</dt><dd>実際に悪用が確認された弱点をまとめた公開リストです。</dd>
      <dt>DKIM・SPF・DMARC</dt><dd>そのドメインから送られたメールが本物らしいか確認する設定です。</dd>
      <dt>CAA・DNSSEC</dt><dd>証明書を発行してよい業者を絞ったり、DNSの応答が改ざんされていないか確認したりする設定です。</dd>
      <dt>HSTS・CSP・SRI</dt><dd>暗号化通信を強制したり、ページが読み込む内容や外部ファイルを制限したりする設定です。</dd>
      <dt>CVE</dt><dd>公表されたソフトウェアの弱点に付けられる番号です。</dd>
    </dl>
  </details>
  <p><a href="#diagnosis">診断フォームに戻る</a></p>
</section>`;
}

function targetForm(allowedHosts: readonly string[] | null | undefined, csrfToken: string | undefined, allowPublicChecks: boolean | undefined, allowPublicLookup: boolean | undefined, consentEnabled: boolean = false, preserved?: PreservedFormLike, error?: string): string {
  const hosts = Array.from(allowedHosts ?? [], escapeHtml);
  const publicChecks = allowPublicChecks === true;
  const publicLookup = allowPublicLookup === true;
  if (!hosts.length) {
    return '<section id="diagnosis" tabindex="-1"><h2>診断対象</h2><p>管理者が診断対象ドメインを登録すると、ここから診断できます。簡易診断・詳細診断・本格診断が選べます。本格診断では簡易診断と詳細診断の確認項目をすべて受動的に確認します。能動的な検査は事前許可済みの対象に限ります。</p></section>';
  }
  return `<section id="diagnosis" tabindex="-1" aria-label="診断フォーム">
  <h2>診断対象</h2>
  ${publicLookup ? '' : `<p id="targets" class="hint">${publicChecks ? '一般の公開サイトも簡易確認できます。' : '診断対象は管理者が許可したサイトです。'}</p>`}
  <form method="post" action="/diagnosis">
    ${csrfField(csrfToken)}
    <label for="target-url">調べたいサイトのアドレス</label>
    <input id="target-url" name="url" type="text" inputmode="url" required maxlength="2048"
      autocomplete="off" autocapitalize="none" spellcheck="false"${error !== undefined && error !== '' ? ' aria-invalid="true"' : ''} aria-describedby="targets${publicChecks ? ' diagnosis-estimate' : publicLookup ? '' : ' registered-hosts'}${error !== undefined && error !== '' ? ' form-error' : ''} diagnosis-confirm"
      placeholder="例：example.com"${(preserved?.url ?? '') !== '' ? ` value="${escapeHtml(preserved?.url)}"` : ''}${publicChecks || publicLookup ? '' : ' list="registered-urls"'}>
    <p class="hint">例：example.com の形式で入力してください</p>
    ${publicChecks || publicLookup ? '' : `<datalist id="registered-urls">${hosts.map(host => `<option value="https://${host}/"></option>`).join('')}</datalist>
    <p id="registered-hosts" class="hint">登録済み　${hosts.join('、')}</p>`}
    ${publicChecks ? `<p id="diagnosis-estimate" class="hint">${DURATION_ESTIMATE}</p>` : ''}${modeChoice(true, preserved?.mode)}
    <label class="lp-consent"><input type="checkbox" name="consent" value="1" required><span>必須　自分で管理するか、点検の許可を得たサイトです。</span></label>
    <details class="lp-consent-details"><summary>同意と診断範囲について</summary><p class="lp-consent-reason">${consentEnabled ? '診断は公開情報の確認のみです。簡易診断と公開ドメインの詳細診断は、このチェックで開始できます。確認できない項目は未確認と表示します。自社ドメインの詳細診断には、DNS TXTなどによる所有権の確認記録が必要です。DNSで所有権を確認する場合は、実行時にDNS TXTで確認します。' : '診断は公開情報の確認のみです。このチェックは、対象サイトを管理しているか点検の許可を得ていることの申告です。'}</p></details>
    <p class="hint" id="diagnosis-confirm">送信前に、入力したアドレスと診断方法をご確認ください。</p>
    <button class="lp-submit" type="submit">診断を開始する</button>
    ${publicLookup ? '<p id="targets" class="hint">点検するサイトは登録不要です。</p>' : ''}
    <details class="lp-consent-details"><summary>同意と診断範囲について</summary><p class="lp-consent-reason">${consentEnabled ? '診断は公開情報の確認のみです。簡易診断・詳細診断・本格診断は、このチェックで開始できます。確認できない項目は未確認と表示します。自社ドメインの深い詳細確認には、DNS TXTなどによる所有権の確認記録が必要です。DNSで所有権を確認する場合は、実行時にDNS TXTで確認します。' : '診断は公開情報の確認のみです。このチェックは、対象サイトを管理しているか点検の許可を得ていることの申告です。'}</p></details>
    ${modeDetails(consentEnabled)}
    ${publicChecks ? '<button class="lp-secondary" type="submit" name="mode" value="challenge">DNSで所有権を確認する</button>' : ''}
  </form>
</section>`;
}

function landingSample(allowPublicChecks: boolean | undefined, allowPublicLookup: boolean | undefined): string {
  const publicChecks = allowPublicChecks === true;
  const publicLookup = allowPublicLookup === true;
  return `<section id="sample">
  <h2>診断結果の見本</h2>
  <p><code>example.com</code> の実際の診断結果から、見直しを依頼するまでの例です。</p>
  <dl class="categories">
    <div><dt>確認できたこと</dt><dd>トップページを暗号化された通信で開けました。接続先の証明書も確認できました。</dd></div>
    <div><dt>見直す箇所</dt><dd>ページが読み込むプログラムの配信元を制限する設定（CSP）が、トップページの応答では見つかりませんでした。</dd></div>
    <div><dt>なぜ見直すのか</dt><dd>万が一、意図しないプログラムがページに混入したとき、読み込みを抑える対策の一つが使えません。今回の診断で被害の有無は確認していません。</dd></div>
    <div><dt>制作会社や管理会社への依頼例</dt><dd>「トップページのCSP設定を確認してください。必要な配信元を洗い出し、普段の操作に影響がないか確認したうえで、許可する配信元を絞れますか。」</dd></div>
  </dl>
  <p class="hint">${publicLookup || publicChecks ? '一般の公開ドメインの診断では、確認できた項目ごとに結果を表示します。総合点は付けません。' : '結果は確認できた公開設定の範囲を示します。'}</p>
  <nav class="actions lp-actions" aria-label="サンプルレポート">
    <a href="/report.html">帳票の書式見本を見る</a>
    <a href="/report.pdf" download>書式見本のPDFを保存</a>
  </nav>
</section>`;
}

function landingDetails(internal: boolean, allowPublicChecks: boolean | undefined, allowPublicLookup: boolean | undefined, retentionLabel = '30分'): string {
  const publicChecks = allowPublicChecks === true;
  const publicLookup = allowPublicLookup === true;
  return `<div class="lp-grid">
  <section id="how"><h2>使い方</h2>
    <ol class="lp-steps"><li>許可されたサイトのURLを入力します。</li><li>診断方法を選び、公開設定の確認を開始します。</li><li>優先順位と改善方法を読み、必要に応じてPDFを共有します。</li></ol>
    <p>サイト公開前の確認や、リニューアル後に制作会社へ修正を依頼するときに使えます。</p>
    <p><a href="#diagnosis">診断フォームに戻る</a></p>
  </section>
  <section id="faq"><h2>よくある質問</h2>
    <details><summary>費用と所要時間は？</summary><p>簡易診断・詳細診断・本格診断の利用料は無料です。${DURATION_ESTIMATE}${publicChecks ? '' : ' 詳細診断は追加確認があるため、簡易診断より時間がかかり、数十秒かかる場合があります。'}</p></details>
    ${publicChecks
      ? '<details><summary>攻撃や侵入を伴いますか？</summary><p>公開ルートと公開DNSの読み取りで確認します。本格診断でも能動的な検査は含みません。事前許可済みの対象への能動検査は管理者向けLab環境でのみ実施し、未実施項目として報告書に表示します。Webの詳細診断も受動的な確認のみで、侵入や悪用の再現は行いません。</p></details>'
      : `<details><summary>簡易診断と詳細診断の違いは？</summary><p>${publicLookup ? '一般の公開ドメインでは、両モードで公開設定と公開ページの手がかりを確認します。詳細では追加のHTTPSヘッダー、証明書、静的な混在コンテンツを確認します。' : '簡易診断では、サイトの公開設定を中心に点検します。詳細診断では、証明書や公開リソースを追加で確認し、条件に合う保存素材を隔離ブラウザーで再生します。'} 本格診断は、詳細診断と同じ項目を公開されている情報の読み取りだけで確認します（他のページは見て回りません）。サイトに強く働きかける検査は行わず、報告書では「未実施」と表示します。確認できない項目は未確認と表示します。</p></details>
    <details><summary>カバー率は何を表しますか？</summary><p>選んだ診断で対象になる項目のうち、判定できた割合です。未確認は分母に含み、対象外は除きます。</p></details>`}
    <details><summary>結果でサイトの安全性を判断できますか？</summary><p>結果は観測できた公開設定の評価です。取得できなかった情報と、版などから推定した候補は分けて表示します。</p></details>
    <p><a href="#diagnosis">診断フォームに戻る</a></p>
  </section>
</div>
${scopeSummary(internal, publicLookup)}
<footer class="lp-footer">
  <h2>運営・利用条件・データの取り扱い</h2>
  <p>${publicLookup || publicChecks ? '点検できるサイトの範囲は診断フォームの案内をご確認ください。' : '本サービスは招待制です。'} 本サービスは一般公開のPoCです。ログインや会員登録は不要です。</p>
  <details><summary>診断対象の許可と免責</summary><p>許可されたサイトだけを診断してください。公開設定の結果は観測した範囲に限ります。${escapeHtml(REPORT_DISCLAIMER)}</p></details>
  <details><summary>取得するデータと保存期間</summary><p>入力URL、公開応答・DNSから得た所見、実行時刻を診断結果に使います。実行した利用者が、診断終了後${escapeHtml(retentionLabel)}間、結果を閲覧・ダウンロードできます。ダウンロード後のファイルはご自身で管理してください。</p></details>
</footer>`;
}

function statusMessage(job: AuditJobLike, jobPath: string, retentionLabel = '30分'): string {
  if (job.state === 'failed') {
    const connectionIssue = job.error === undefined || job.error === null || job.error === '' || /応答|接続/u.test(job.error);
    return `<section><h2>診断を完了できませんでした</h2>
  <p class="feedback" role="alert">${escapeHtml(job.error ?? 'サイトから応答を確認できませんでした。')}</p>
  ${connectionIssue ? `<h3>点検し直す前に確認すること</h3>
  <ol><li>サイトのアドレスに入力間違いがないか。</li><li>ブラウザーで、そのサイトのトップページを開けるか。</li><li>社内ネットワークやログインを必要とするページになっていないか。</li></ol>` : ''}
  <p><a class="recovery-link" href="/#diagnosis">アドレスを入力し直す</a></p></section>`;
  }
  const phaseStep: readonly [string, number] | undefined = job.phase !== undefined && Object.hasOwn(PHASES, job.phase) ? PHASES[job.phase] : undefined;
  const step: readonly [string, number] = phaseStep ?? ['診断の実行枠を確認しています。', 0];
  const [phase, value]: readonly [string, number] = job.state === 'queued' ? ['受付済み', 0] : step;
  const steps = Object.entries(PHASES).filter(([key]) => key !== 'tls' || job.mode === 'detailed' || job.mode === 'public-detailed' || job.mode === 'public-honkaku');
  const completedSteps = steps.filter(([, [, step]]) => step < value).length;
  return `<section data-audit-progress="${escapeHtml(job.state)}">
  <h2>診断状況</h2>
  <p id="phase" role="status">${phase}</p>
  ${job.state === 'queued' ? '<p class="hint">順番待ちです。診断は1件ずつ実行されます。</p>' : ''}
  ${job.verificationLevel !== undefined ? `<p class="hint">所有権の確認方法: ${escapeHtml(verificationLevelLabel(job.verificationLevel))}</p>` : ''}
  ${(job.state === 'queued' || job.state === 'running') ? `<noscript><form method="post" action="${jobPath}/cancel"><button type="submit">診断をキャンセルする</button></form></noscript>` : ''}
  <progress aria-labelledby="phase" value="${String(completedSteps)}" max="${String(steps.length)}"></progress>
  <p class="hint" data-audit-count>${String(completedSteps)}／${String(steps.length)} 段階が完了</p>
  <p class="hint" data-audit-elapsed>経過時間 0秒</p>
  <ol class="audit-stage">${steps.map(([key, [label, step]]) => {
    const stepLabel = PHASE_NAMES[key] ?? escapeHtml(label);
    return `<li data-audit-step="${String(step)}" data-audit-step-label="${escapeHtml(stepLabel)}"${step === value ? ' aria-current="step"' : ''}>${step < value ? '✓ ' : ''}${stepLabel}${step === value ? '（現在）' : ''}</li>`;
  }).join('')}</ol>
  ${job.mode === 'detailed' || job.mode === 'public-detailed' || job.mode === 'public-honkaku' ? '<p class="hint">所要時間の目安は数秒〜数十秒程度です。対象の応答時間などによって変わります。</p>' : `<p class="hint">${DURATION_ESTIMATE}</p>`}
  ${job.state === 'queued' ? `<noscript><form method="post" action="${jobPath}/run"><button type="submit">診断を開始</button></form></noscript>` : ''}
  <p class="hint">この画面を閉じても診断は続きます。結果は保存期限内（${escapeHtml(retentionLabel)}）に開けます。</p>
  <p>状況は自動で更新されます。 <a href="${jobPath}">表示が変わらないときは更新する</a></p>
</section>`;
}

function scopeSummary(internal: boolean, publicLookup: boolean | undefined): string {
  const menu = `<dl class="categories">${auditScope(internal, publicLookup).map(([name, value]) =>
    `<div><dt>${escapeHtml(name)}</dt><dd>${escapeHtml(value)}</dd></div>`).join('')}</dl>`;
  return `<section aria-labelledby="audit-scope">
  <h2 id="audit-scope">診断範囲</h2>
  <p>対象ホストの公開ルート（/）への応答と公開 DNS を確認します。簡易診断はトップページのみを確認します。詳細診断では、許可範囲と上限の範囲内で同一オリジンの下層ページを確認する場合があります（最大6〜10ページ・robots遵守。初期設定ではトップページ中心で、確認しない場合もあります）。</p>
  <p class="hint">ログイン後の画面、外部オリジンのファイル本体、攻撃を用いた動作確認は診断範囲外です。本格診断でも能動的な検査は実施しません。事前許可済みの対象への能動検査は管理者向けLab環境でのみ行い、未実施項目として報告書に表示します。</p>
  ${menu}
  <p><a href="#diagnosis">診断フォームに戻る</a></p>
</section>`;
}

function challengeSection(challenge: ChallengeLike, csrfToken: string | undefined): string {
  return `<section>
  <h2>DNSで所有権を確認</h2>
  <p>次の名前と値で TXT レコードを追加し、DNS が反映されたら診断を開始してください。</p>
  <dl><dt>名前</dt><dd><code>${escapeHtml(challenge.name)}</code></dd>
      <dt>値</dt><dd><code>${escapeHtml(challenge.value)}</code></dd></dl>
  <form method="post" action="/diagnosis">
    ${csrfField(csrfToken)}
    <input type="hidden" name="url" value="${escapeHtml(challenge.target)}">
    <button type="submit" name="mode" value="verified">DNSを確認して診断する</button>
  </form>
  <p><a class="recovery-link" href="/">別のURLを入力する</a></p>
</section>`;
}

function retryForm(target: string, mode: string | null | undefined, csrfToken: string | undefined): string {
  return `<form class="retry-form" method="post" action="/diagnosis">
      ${csrfField(csrfToken)}
      <input type="hidden" name="url" value="${escapeHtml(target)}">
      ${mode !== undefined && mode !== null && mode !== '' ? `<input type="hidden" name="mode" value="${escapeHtml(mode.replace(/^public-(?=simple$|detailed$)/u, ''))}">` : ''}
      <button type="submit">この URL を再診断</button>
    </form>`;
}

function toolbar(job: AuditJobLike, jobPath: string, csrfToken: string | undefined, completed: boolean, location = '診断ページ'): string {
  const canRetry = completed || job.state === 'failed';
  return `<div class="toolbar${completed ? ' toolbar-completed' : ''}">
    <nav class="actions" aria-label="${location}">
      ${completed ? `<a class="download-report" href="${jobPath}/report.pdf" download>PDF をダウンロード</a>` : ''}
      <a href="/">新しい診断</a>
    </nav>
    ${canRetry ? retryForm(job.target, job.mode, csrfToken) : ''}
  </div>`;
}

const RECENT_STATE_LABELS: Readonly<Record<string, string>> = Object.freeze({
  queued: '受付済み', running: '診断中', completed: '完了', failed: '失敗',
});

function recentModeLabel(mode: string | null | undefined): string {
  if (mode === undefined || mode === null || mode === '') return '';
  const normalized = mode.replace(/^public-(?=simple$|detailed$)/u, '');
  if (normalized === 'simple' || normalized === 'public') return '簡易診断';
  if (normalized === 'detailed') return '詳細診断';
  if (normalized === 'verified') return 'DNS所有権の確認';
  return normalized;
}

function recentJobsSection(recentJobs: readonly RecentJobLike[] | undefined, csrfToken: string | undefined, retentionLabel = '30分'): string {
  if (recentJobs === undefined || recentJobs.length === 0) return '';
  const rows = recentJobs.map((job) => {
    const stateLabel = RECENT_STATE_LABELS[job.state] ?? job.state;
    const modeLabel = recentModeLabel(job.mode);
    const created = job.createdAt !== undefined ? `<time datetime="${new Date(job.createdAt).toISOString()}">${escapeHtml(new Date(job.createdAt).toLocaleString('ja-JP'))}</time>` : '';
    const levelLabel: string = verificationLevelLabel(job.verificationLevel);
    return `<li><span class="target">${escapeHtml(job.target)}</span> <span>${escapeHtml(stateLabel)}</span>${modeLabel !== '' ? ` <span>${escapeHtml(modeLabel)}</span>` : ''}${levelLabel !== '' ? ` <span>${escapeHtml(levelLabel)}</span>` : ''} ${created} <a href="/results/${encodeURIComponent(job.id)}">診断結果を見る</a> ${retryForm(job.target, job.mode, csrfToken)}</li>`;
  }).join('');
  return `<section id="recent-jobs"><h2>最近の診断</h2><p class="hint">保存期限内（${escapeHtml(retentionLabel)}）の、あなたが診断した結果です。他の人には表示されません。</p><ul>${rows}</ul></section>`;
}

// 所見タイトルが項目IDのまま（タイトル欠落時の表示フォールバック）なら、項目ラベル辞書の日本語名に置く。
// HTML・PDF レポート（web-report の withCheckLabels）と同じ条件・対象にそろえる。
// 件数・判定・順序には触れない。表示モデルは結果画面用に組み立てたばかりのため、その場で直してよい。
/** 公開 API の unknown 入力を web-score の入力形へ寄せる。記録でない値は null と同義（web-report.mts と同じ作法）。 */
function scoreReportInput(value: unknown): ScoreReportInput | null {
  return isRecord(value) ? value : null;
}

/** 内部検査数の行を持たない表示モデル（簡易診断の結果画面用）。 */
function withoutModeProjection(model: ReportModel): ReportModel {
  const copy: ReportModel = { ...model };
  delete copy.modeProjection;
  return copy;
}

function applyCheckLabels(model: ReportModel): ReportModel {
  const fix = (row: FindingView | FindingListRow | ItemScoreRow): void => {
    if (row.title === row.id) row.title = checkDisplayLabel(row.id, row.title);
  };
  for (const finding of model.findings) fix(finding);
  for (const action of model.executive.actions) fix(action);
  for (const group of model.findingGroups) for (const finding of group.findings) fix(finding);
  for (const group of model.commonFindingGroups ?? []) for (const finding of group.findings) fix(finding);
  for (const group of model.additionalFindingGroups ?? []) for (const finding of group.findings) fix(finding);
  for (const group of model.itemScores) for (const row of group.rows) fix(row);
  for (const row of model.unconfirmed) fix(row);
  for (const row of model.notApplicable) fix(row);
  return model;
}

export function renderAuditPage({ job, error, allowedHosts, csrfToken, allowPublicChecks, allowPublicLookup, consentEnabled = false, challenge, audience = 'internal', recentJobs, preserved, siteKind, comparison, retentionLabel = '30分' }: RenderAuditPageOptions = {}): string {
  if (!job && !challenge) {
    const internal = audience === 'internal';
    return frame('Securi｜Webサイトセキュリティ診断', `
<a class="lp-skip" href="#diagnosis">診断フォームへ移動</a>
<nav class="lp-nav" aria-label="ページ内メニュー">
  <a class="lp-brand" href="/">Securi</a>
  <div class="lp-nav-links"><a href="#how">使い方</a><a href="#faq">よくある質問</a><a href="#audit-scope">診断範囲</a></div>
</nav>
${error !== undefined && error !== '' ? `<p id="form-error" class="feedback" role="alert" tabindex="-1">${escapeHtml(error)}</p>` : ''}
<header class="lp-hero">
  <div>
    <h1>自社サイトのセキュリティ設定を点検</h1>
    <p class="lp-lead">公開設定の改善点が分かります。結果はPDFで制作会社と共有できます。</p>
    <ul class="lp-chips"><li>対象は${allowPublicLookup === true ? '登録不要の公開サイト' : '許可を得たサイト'}</li><li>目安は数秒〜1分程度</li><li>結果はPDFで共有できます</li></ul>
  </div>
  ${targetForm(allowedHosts, csrfToken, allowPublicChecks, allowPublicLookup, consentEnabled, preserved, error)}
</header>
${mechanismDiagram()}
${recentJobsSection(recentJobs, csrfToken, retentionLabel)}
${allowPublicLookup === true ? '<p class="lp-outcome">お客様のサイトは誰でも見られるページだけを点検します。結果は項目別に表示します。</p>' : ''}
${internal ? landingSample(allowPublicChecks, allowPublicLookup) : ''}
${(allowedHosts?.length ?? 0) > 0 ? modeComparison(allowPublicLookup) : ''}
<section id="evaluation-criteria" aria-labelledby="evaluation-criteria-title">
  <h2 id="evaluation-criteria-title">診断の評価基準</h2>
  <p>国際的なセキュリティ基準や公的機関の情報を参考に、Webサイトの公開設定を点検します。確認できたことと、情報が足りず判断できなかったことを分け、見直す方法を示します。</p>
  <p>一般の公開サイトには総合点を付けません。運営元サイトで総合点を表示する場合は、Securi独自の基準で算出します。点数でサイト全体の安全性を保証することはできません。</p>
  <details><summary>参照資料と採点の考え方</summary>
    <ul>
      <li><a href="https://owasp.org/projects/secure-headers-project" rel="noopener noreferrer">OWASP Secure Headers Project</a>（Webの応答設定）</li>
      <li><a href="https://www.rfc-editor.org/rfc/rfc5280.html#section-6" rel="noopener noreferrer">RFC 5280</a>（証明書の信頼性と失効情報）</li>
      <li><a href="https://www.rfc-editor.org/rfc/rfc7208.html#section-4" rel="noopener noreferrer">RFC 7208</a>（送信元を確認するメール設定）</li>
      <li><a href="https://www.rfc-editor.org/rfc/rfc6265.html#section-4.1.2" rel="noopener noreferrer">RFC 6265</a>（Cookieの属性）と<a href="https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie" rel="noopener noreferrer">MDNの解説</a></li>
    </ul>
    <p>公開情報から確認できる部分に限って資料を参照します。規格への準拠や認定を判定するサービスではありません。未確認と対象外は採点の対象に含めません。</p>
  </details>
  <p><a href="#diagnosis">診断フォームに戻る</a></p>
</section>
${landingDetails(internal, allowPublicChecks, allowPublicLookup, retentionLabel)}`, false, true);
  }
  const jobPath = job ? `/results/${encodeURIComponent(job.id)}` : '';
  const completed = job?.state === 'completed';
  const pending = job?.state === 'queued' || job?.state === 'running';
  // 結果画面は HTML・PDF と同じ表示モデル（同じ評価関数の結果）を表示する。audience は HTML・PDF と同じ値を渡す。
  // タイトル欠落の項目IDは HTML・PDF と同じ辞書ラベルに置く（applyCheckLabels）。
  const builtModel = completed ? applyCheckLabels(buildAuditReportModel(scoreReportInput(job.report), { audience })) : null;
  const displayMode = job?.mode?.replace(/^public-(?=simple$|detailed$)/u, '');
  // 内部検査数の行は簡易診断の結果画面だけに載せる。行の書式はレポート側の共通部品が作る。
  const model: ReportModel | null = builtModel && displayMode !== 'simple' && builtModel.mode !== 'simple'
    ? withoutModeProjection(builtModel)
    : builtModel;
  // 結果ヘッダーのラベルは実行済みレポートのモードからだけ決める（フォーム／ジョブの選択値は使わない）。
  const modeLabel = model?.modeLabel ?? null;
  const header = `<header>
  <h1>${pending ? 'セキュリティ診断中' : job ? 'セキュリティ診断結果' : 'Webサイトセキュリティ診断'}</h1>
  ${job ? `<p class="target">${escapeHtml(job.target)}</p>` : ''}
  ${completed && job.verificationLevel !== undefined ? `<p class="hint">所有権の確認方法: ${escapeHtml(verificationLevelLabel(job.verificationLevel))}</p>` : ''}
  ${modeLabel !== null && modeLabel !== '' ? `<p class="diagnosis-mode">${escapeHtml(modeLabel)}</p>` : ''}
  ${completed && siteKind ? `<p class="site-kind">サイトの種類の推定: ${escapeHtml(siteKind.label)}<details><summary>根拠（確度: ${escapeHtml(siteKind.confidence)}）</summary><ul>${siteKind.evidence.map((entry) => `<li>${escapeHtml(entry)}</li>`).join('')}</ul><p class="hint">公開情報からの推定です。共通の検査項目は省略していません。</p>${siteKind.focusHints !== undefined && siteKind.focusHints.length > 0 ? `<p class="hint">重点観点: ${siteKind.focusHints.map((hint) => escapeHtml(hint)).join(' ')}</p>` : ''}</details></p>` : ''}
  ${job ? toolbar(job, jobPath, csrfToken, completed) : ''}
  ${model ? `<details><summary>診断条件と評価基準</summary><p><span class="rpt-badge">${escapeHtml(model.audienceLabel)}</span></p>${renderMetaList(model.meta)}<p class="hint">${escapeHtml(model.intro)}</p></details>` : ''}
</header>`;
  let body: string;
  const comparisonSection: string = comparison !== undefined ? `<section><h2>前回診断からの変化</h2><p class="hint">同じ診断方式・同じ評価基準で比較しました。診断カバー率: 前回 ${String(Math.round(comparison.coverageBefore * 100))}% → 今回 ${String(Math.round(comparison.coverageAfter * 100))}%</p>${comparison.entries.length > 0 ? `<ul>${comparison.entries.map((entry) => `<li>${escapeHtml(entry)}</li>`).join('')}</ul>` : '<p>前回からの変化はありませんでした。</p>'}${comparison.truncated > 0 ? `<p class="hint">ほか ${String(comparison.truncated)} 件の変化があります。</p>` : ''}</section>` : '';
  if (model && completed) body = `${renderReportSections(model, { collapsible: true })}
    ${comparisonSection}
    <footer>${toolbar(job, jobPath, csrfToken, completed, '結果末尾の操作')}</footer>`;
  else if (job) body = statusMessage(job, jobPath, retentionLabel);
  else if (challenge) body = challengeSection(challenge, csrfToken);
  else body = '';
  return frame('Web セキュリティ診断', `${header}${body}`, pending);
}
