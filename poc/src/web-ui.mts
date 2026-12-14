// 入力画面・進捗・結果画面。結果画面は HTML・PDF レポートと同じ表示モデルと本文の部品を使う。
// 実行時動作は従来の web-ui.mjs と同一に保つ。
// 移行済みの web-report.mjs / web-score.mjs / web-audit.mjs / own-host.mjs /
// web-mode-comparison.mjs / web-types.mjs は実行時 import のまま型ごと受ける。
import { getOwnHost } from './own-host.mjs';
import { MODE_COMPARISON_NOTE, MODE_COMPARISON_ROWS, PUBLIC_MODE_COMPARISON_NOTE, PUBLIC_MODE_COMPARISON_ROWS } from './web-mode-comparison.mjs';
import { checkDisplayLabel, isRecord } from './web-types.mjs';
import { AUDIT_SUMMARY_CSS, escapeHtml, renderMetaList, renderReportSections } from './web-report.mjs';
import { auditScope, buildAuditReportModel } from './web-score.mjs';
import type { FindingView, FindingListRow, ItemScoreRow, ReportModel, ScoreReportInput } from './web-score.mjs';
import { WEB_DIAGNOSTIC_PHASES } from './web-audit.mjs';

/** 診断ジョブ（入力画面・進捗・結果画面が読む形）。レポート本体は未検証のまま保持する。 */
interface AuditJobLike {
  readonly id: string;
  readonly state: string;
  readonly phase?: string;
  readonly mode?: string | null;
  readonly target: string;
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
  .mode-option-disabled { background: #f2f4f3; border-style: dashed; color: #5a6b63; }
  .mode-option-disabled label, .mode-option-disabled input { cursor: not-allowed; }
  .mode-badge { display: inline-block; margin-left: .3rem; padding: .05rem .4rem; border: 1px solid #93a496; border-radius: 999px; font-size: .72rem; font-weight: 700; color: #435a63; vertical-align: .1rem; }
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
  .lp-nav-links a { text-decoration: none; }
  .lp-nav-links a:hover { text-decoration: underline; }
  .lp-hero { display: grid; grid-template-columns: minmax(0, .92fr) minmax(0, 1.28fr); gap: clamp(1rem, 3vw, 2.5rem); align-items: start; padding: clamp(.75rem, 2.5vw, 1.75rem) 0; background: none; border: 0; border-top: 2px solid #1a6047; border-bottom: 1px solid var(--line); border-radius: 0; color: #172a22; }
  .lp-hero h1 { max-width: 12em; line-break: strict; font-size: clamp(1.5rem, 3.2vw, 2.7rem); font-weight: 760; letter-spacing: -.035em; line-height: 1.25; margin: 0 0 .65rem; }
  .lp-lead { color: #354d42; font-size: clamp(.9rem, 1.8vw, 1.1rem); max-width: 34em; line-height: 1.7; }
  .lp-hero-notes { border-top: 1px solid var(--line); margin-top: 1.15rem; padding-top: .65rem; font-size: .9rem; line-height: 1.65; }
  .landing #diagnosis { margin: 0; color: #172a22; background: #fff; border: 1px solid #bccbc0; border-radius: .25rem; padding: clamp(.75rem, 2.5vw, 1.6rem); }
  .landing #diagnosis form { margin-top: .9rem; }
  .landing #target-url { font-size: 1rem; min-height: 2.75rem; }
  .landing #diagnosis .hint { color: #426054; }
  .landing .mode-field { margin: 1rem 0; }
  .landing .mode-options { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .landing .mode-option-disabled { grid-column: 1 / -1; }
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
  .landing form:has(.lp-consent input:not(:checked)) .lp-submit { background: #e3e9e2; border-color: #93a496; color: #263c31; }
  .lp-result-note { color: #426054; font-size: .88rem; line-height: 1.6; margin-top: .65rem; }
  .lp-access-note { display: flex; flex-wrap: wrap; column-gap: .8rem; }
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
  @media (max-width: 51rem) {
    .lp-hero { display: flex; flex-direction: column; }
    .lp-hero > #diagnosis { order: -1; }
  }
  @media (max-width: 39rem) {
    .row, .mode-options, .categories, .lp-grid { grid-template-columns: minmax(0, 1fr); }
    .retry-form, .retry-form button { width: 100%; }
    .lp-nav { min-height: 44px; padding: .25rem 0; gap: .5rem; }
    .lp-nav-links { gap: .65rem; }
    .lp-hero { padding: .65rem 0; gap: .45rem; }
    .lp-hero h1 { font-size: clamp(1.2rem, 5.15vw, 1.65rem); margin-bottom: .4rem; }
    .lp-lead { font-size: .875rem; line-height: 1.5; margin-block: 0; }
    .lp-hero-notes { display: none; }
    .landing #diagnosis { padding: .75rem; }
    .landing #diagnosis form { margin-top: .45rem; }
    .landing .mode-field { margin: .5rem 0; }
    .landing .mode-options { grid-template-columns: minmax(0, 1fr); gap: .5rem; }
    .landing .mode-option { gap: .4rem; padding: .55rem .6rem; }
    .landing .mode-option .hint { font-size: .85rem; }
    .lp-submit { min-height: 44px; padding-block: .45rem; }
    .lp-mode-comparison { font-size: .88rem; }
    .lp-mode-comparison th, .lp-mode-comparison td { padding: .5rem .45rem; }
  }
  @media (max-width: 22rem) {
    .landing { width: calc(100% - 1rem); }
    .lp-nav { flex-wrap: nowrap; }
    .lp-nav-links { gap: .45rem; font-size: .78rem; }
    .lp-hero { padding: .45rem 0; }
    .landing #diagnosis { padding: .5rem; }
    .landing .mode-field legend { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
    .landing .mode-field { margin: .3rem 0; }
    .landing .mode-options { grid-template-columns: 1fr; gap: .25rem; }
    .landing .mode-option { align-items: start; padding: .45rem .5rem; min-height: 44px; }
    .landing .mode-option input { margin: 0; }
    .landing .mode-option > span { display: grid; grid-template-columns: minmax(0, 1fr); align-items: start; gap: .2rem; min-width: 0; }
    .landing .mode-option > span > * { min-width: 0; overflow-wrap: anywhere; }
    .landing .mode-option .mode-badge { justify-self: start; margin-left: 0; }
    .landing .mode-option .mode-details > * { min-width: 0; overflow-wrap: anywhere; }
    .landing .mode-option .hint { margin: 0; overflow-wrap: anywhere; }
    .lp-nav-links a { display: inline-flex; align-items: center; min-height: 44px; }
    .landing a[href="#mode-comparison"] { display: inline-flex; align-items: center; min-height: 44px; }
  }
  @media (pointer: coarse) {
    .lp-brand, .lp-nav-links a, .landing a[href="#mode-comparison"], .actions a, .rpt-jump a {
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
  ${pending ? '<script src="/assets/audit-progress.js" defer></script>' : ''}
  <title>${escapeHtml(title)}</title>
  <style>${CSS}${AUDIT_SUMMARY_CSS}</style>
</head>
<body>
  <main${landing ? ' class="landing"' : ''}>${contents}</main>
</body>
</html>`;
}

function csrfField(csrfToken: string | undefined): string {
  return csrfToken !== undefined && csrfToken !== '' ? `<input type="hidden" name="csrf" value="${escapeHtml(csrfToken)}">` : '';
}

const MODE_LABELS: Readonly<Record<'simple' | 'detailed', string>> = Object.freeze({ simple: '簡易診断', detailed: '詳細診断' });
// 本格診断は表示専用の案内です。フォームの mode 値にもジョブモードにもならず、
// サーバーの許可リスト (simple/detailed/public/verified/challenge) の外にあるため、
// 送信されても拒否されます。能動診断は管理者向けLab環境でのみ実施します。
const HONKAKU_LABEL = '本格診断';
const HONKAKU_REASON = '許可されたサイトへの能動診断は厳格な所有権確認が必要で、現在は管理者向けLab環境でのみ実施し一般公開フォームからは利用できません。';

function modeChoice(detailedAllowed: boolean, consentEnabled: boolean = false, selectedMode?: string): string {
  const detailedChecked = selectedMode === 'detailed' && detailedAllowed;
  return `<fieldset class="mode-field">
      <legend>診断方法</legend>
      <div class="mode-options">
        <label class="mode-option" for="mode-simple">
          <input id="mode-simple" type="radio" name="mode" value="simple" aria-labelledby="mode-simple-title" aria-describedby="mode-simple-summary mode-simple-details"${detailedChecked ? '' : ' checked'}>
          <span><strong id="mode-simple-title">${MODE_LABELS.simple}</strong><span id="mode-simple-summary" class="hint">迷ったらこちら。通信などの基本を確認</span><span id="mode-simple-details" class="mode-details"><span>費用：無料</span><span>範囲：トップページの公開設定</span><span>時間：数秒〜1分程度</span><span>権限：自分で管理するか、点検の許可を得たサイトのみ</span><span>上限：トップページのみ（下層ページの巡回なし）</span></span></span>
        </label>
        <label class="mode-option" for="mode-detailed">
          <input id="mode-detailed" type="radio" name="mode" value="detailed" aria-labelledby="mode-detailed-title" aria-describedby="mode-detailed-summary mode-detailed-details"${detailedChecked ? ' checked' : ''}${detailedAllowed ? '' : ' disabled'}>
          <span><strong id="mode-detailed-title">${MODE_LABELS.detailed}</strong><span id="mode-detailed-summary" class="hint">${detailedAllowed ? '証明書と公開リソースの追加確認（受動）' : '現在の登録先では利用できません。'}</span><span id="mode-detailed-details" class="mode-details"><span>範囲：簡易に加えて、証明書の追加情報と同一サイト内の参照を確認</span><span>巡回：巡回が有効な環境では、同一オリジン内の下層ページの応答ヘッダーを確認する場合があります（上限内・robots遵守。初期設定ではトップページ中心で、確認しない場合もあります）</span><span>時間：簡易より長時間（数十秒かかる場合があります）</span><span>権限：${consentEnabled ? '自社ドメインは登録済みのみ。同意記録がある環境では、自社ドメインの詳細診断にDNS TXT等の所有権の確認記録が必要です。公開ドメインの詳細診断は公開情報の確認のみで、確認できない項目は未確認と表示します。' : '登録済みの自社ドメインに限ります（公開検索が有効な場合は公開ドメインも対象）。公開ドメインの詳細診断は公開情報の確認のみで、確認できない項目は未確認と表示します。'}</span><span>上限：同一オリジンのみ。ログイン後の画面は対象外です</span></span></span>
        </label>
        <!-- 本格診断は表示専用です。name と value を持たないため送信されません。 -->
        <label class="mode-option mode-option-disabled" for="mode-honkaku">
          <input id="mode-honkaku" type="radio" disabled aria-disabled="true" aria-labelledby="mode-honkaku-title" aria-describedby="mode-honkaku-summary mode-honkaku-details">
          <span><strong id="mode-honkaku-title">${HONKAKU_LABEL}</strong><span class="mode-badge">利用できません</span><span id="mode-honkaku-summary" class="hint">${HONKAKU_REASON}</span><span id="mode-honkaku-details" class="mode-details"><span>範囲：許可されたサイトへの能動的な検査</span><span>時間：フォームからは実行できません</span><span>利用条件：厳格な所有権確認と事前承認が必要です</span><span>上限：このフォームから選択・送信できません</span></span></span>
        </label>
      </div>
    </fieldset>`;
}

function modeComparison(publicLookup: boolean | undefined): string {
  const isPublicLookup = publicLookup === true;
  const rows = isPublicLookup ? PUBLIC_MODE_COMPARISON_ROWS : MODE_COMPARISON_ROWS;
  const note = isPublicLookup ? PUBLIC_MODE_COMPARISON_NOTE : MODE_COMPARISON_NOTE;
  return `<section id="mode-comparison" aria-labelledby="mode-comparison-title">
  <h2 id="mode-comparison-title">${isPublicLookup ? '一般の公開ドメインで確認できる項目' : '診断方法の比較（簡易診断・詳細診断・本格診断）'}</h2>
  <p>まずは簡易で公開設定を確認できます。詳細では、証明書の追加情報と、ページに書かれた画像などの読み込み先を確認します。${isPublicLookup ? '外部サイトのファイル本体は取得しません。同一サイト内のファイルは詳細診断で上限の範囲で取得します。' : ''}ソフトウェアの手がかりは両方で確認します。本格診断（能動診断）は厳格な所有権確認が必要で、このフォームからは利用できません。</p>
  ${isPublicLookup ? '<p class="hint">実測例（example.com、2026年12月13日）では簡易24項目、詳細51項目。項目数はサイトの応答によって変わります。</p>' : ''}
  <table class="lp-mode-comparison" aria-labelledby="mode-comparison-title" aria-describedby="mode-comparison-note">
    <thead><tr><th scope="col">診断項目</th><th scope="col">簡易診断</th><th scope="col">詳細診断</th><th scope="col">本格診断</th></tr></thead>
    <tbody>${rows.map(([label, simple, detailed]) => `<tr><th scope="row">${escapeHtml(label)}</th><td>${escapeHtml(simple)}</td><td>${escapeHtml(detailed)}</td><td>利用できません</td></tr>`).join('')}</tbody>
  </table>
  <p id="mode-comparison-note" class="hint">${escapeHtml(note)}</p>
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
</section>`;
}

function targetForm(allowedHosts: readonly string[] | null | undefined, csrfToken: string | undefined, allowPublicChecks: boolean | undefined, allowPublicLookup: boolean | undefined, consentEnabled: boolean = false, preserved?: PreservedFormLike): string {
  const hosts = Array.from(allowedHosts ?? [], escapeHtml);
  const publicChecks = allowPublicChecks === true;
  const publicLookup = allowPublicLookup === true;
  if (!hosts.length) {
    return '<section id="diagnosis" tabindex="-1"><h2>診断対象</h2><p>管理者が診断対象ドメインを登録すると、ここから診断できます。簡易診断と詳細診断が選べます。本格診断（能動診断）は厳格な所有権確認が必要で、現在は管理者向けLab環境でのみ実施し一般公開フォームからは利用できません。</p></section>';
  }
  return `<section id="diagnosis" tabindex="-1" aria-label="診断フォーム">
  <p id="targets" class="hint lp-access-note">${publicLookup ? '<span>Securiにログイン済み</span><span>点検するサイトは登録不要</span>' : publicChecks ? '一般の公開サイトも簡易確認できます。' : '診断対象は管理者が許可したサイトです。'}</p>
  <form method="post" action="/diagnosis">
    ${csrfField(csrfToken)}
    <label for="target-url">調べたいサイトのアドレス</label>
    <input id="target-url" name="url" type="text" inputmode="url" required maxlength="2048"
      autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="targets${publicChecks ? ' diagnosis-estimate' : publicLookup ? '' : ' registered-hosts'}"
      placeholder="${publicLookup ? '例：example.com' : 'https://' + (hosts[0] ?? '') + '/'}"${(preserved?.url ?? '') !== '' ? ` value="${escapeHtml(preserved?.url)}"` : !publicChecks && !publicLookup && hosts.length === 1 ? ` value="https://${hosts[0] ?? ''}/"` : ''}${publicChecks || publicLookup ? '' : ' list="registered-urls"'}>
    ${publicChecks || publicLookup ? '' : `<datalist id="registered-urls">${hosts.map(host => `<option value="https://${host}/"></option>`).join('')}</datalist>
    <p id="registered-hosts" class="hint">登録済み　${hosts.join('、')}</p>`}
    ${publicChecks ? `<p id="diagnosis-estimate" class="hint">${DURATION_ESTIMATE} ${HONKAKU_REASON}</p>` : modeChoice(publicLookup || hosts.includes(getOwnHost()), consentEnabled, preserved?.mode)}
    <label class="lp-consent"><input type="checkbox" name="consent" value="1" required><span>必須　自分で管理するか、点検の許可を得たサイトです。</span></label>
    <details class="lp-consent-details"><summary>同意と診断範囲について</summary><p class="lp-consent-reason">${consentEnabled ? '診断は公開情報の確認のみです。簡易診断と公開ドメインの詳細診断は、このチェックで開始できます。確認できない項目は未確認と表示します。自社ドメインの詳細診断には、DNS TXTなどによる所有権の確認記録が必要です。DNSで所有権を確認する場合は、実行時にDNS TXTで確認します。' : '診断は公開情報の確認のみです。このチェックは、対象サイトを管理しているか点検の許可を得ていることの申告です。'}</p></details>
    <button class="lp-submit" type="submit">診断を開始する</button>
    ${!publicChecks ? `<p class="lp-result-note">${publicLookup ? 'アドレスは https:// を省略できます。簡易診断はトップページのみを確認します。詳細診断では、許可範囲と上限の範囲内で同一オリジンの下層ページを確認する場合があります（最大6〜10ページ・robots遵守。初期設定ではトップページ中心で、確認しない場合もあります）。 ' : ''}<a href="#mode-comparison">診断項目の違いを見る</a></p>` : ''}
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

function landingDetails(internal: boolean, allowPublicChecks: boolean | undefined, allowPublicLookup: boolean | undefined): string {
  const publicChecks = allowPublicChecks === true;
  const publicLookup = allowPublicLookup === true;
  return `<div class="lp-grid">
  <section id="how"><h2>使い方</h2>
    <ol><li>許可されたサイトのURLを入力します。</li><li>診断方法を選び、公開設定の確認を開始します。</li><li>優先順位と改善方法を読み、必要に応じてPDFを共有します。</li></ol>
    <p>サイト公開前の確認や、リニューアル後に制作会社へ修正を依頼するときに使えます。</p>
  </section>
  <section id="faq"><h2>よくある質問</h2>
    <details><summary>費用と所要時間は？</summary><p>簡易診断の利用料は無料です。詳細診断の利用料は未定です。${DURATION_ESTIMATE}${publicChecks ? '' : ' 詳細診断は追加確認があるため、簡易診断より時間がかかり、数十秒かかる場合があります。'}</p></details>
    ${publicChecks
      ? '<details><summary>攻撃や侵入を伴いますか？</summary><p>公開ルートと公開DNSの読み取りで確認します。本格診断（能動的な検査）は含みません。Webの詳細診断も受動的な確認のみで、侵入や悪用の再現は行いません。</p></details>'
      : `<details><summary>簡易診断と詳細診断の違いは？</summary><p>${publicLookup ? '一般の公開ドメインでは、両モードで公開設定と公開ページの手がかりを確認します。詳細では追加のHTTPSヘッダー、証明書、静的な混在コンテンツを確認します。' : '簡易診断では、サイトの公開設定を中心に点検します。詳細診断では、証明書や公開リソースを追加で確認し、条件に合う保存素材を隔離ブラウザーで再生します。'} 本格診断（能動診断）は厳格な所有権確認が必要で、現在は管理者向けLab環境でのみ実施し一般公開フォームからは利用できません。確認できない項目は未確認と表示します。</p></details>
    <details><summary>カバー率は何を表しますか？</summary><p>選んだ診断で対象になる項目のうち、判定できた割合です。未確認は分母に含み、対象外は除きます。</p></details>`}
    <details><summary>結果でサイトの安全性を判断できますか？</summary><p>結果は観測できた公開設定の評価です。取得できなかった情報と、版などから推定した候補は分けて表示します。</p></details>
  </section>
</div>
${scopeSummary(internal, publicLookup)}
<footer class="lp-footer">
  <h2>運営・利用条件・データの取り扱い</h2>
  <p>運営は AIGENT ACE株式会社です。本サービスは招待制です。</p>
  <details><summary>診断対象の許可と免責</summary><p>許可されたサイトだけを診断してください。公開設定の結果は観測した範囲に限り、サイト全体の安全性を保証しません。</p></details>
  <details><summary>取得するデータと保存期間</summary><p>入力URL、公開応答・DNSから得た所見、実行時刻を診断結果に使います。実行した利用者が、診断終了後30分間、結果を閲覧・ダウンロードできます。ダウンロード後のファイルはご自身で管理してください。</p></details>
</footer>`;
}

function statusMessage(job: AuditJobLike, jobPath: string): string {
  if (job.state === 'failed') {
    const connectionIssue = job.error === undefined || job.error === null || job.error === '' || /応答|接続/u.test(job.error);
    return `<section><h2>診断を完了できませんでした</h2>
  <p class="feedback" role="alert">${escapeHtml(job.error ?? 'サイトから応答を確認できませんでした。')}</p>
  ${connectionIssue ? `<h3>点検し直す前に確認すること</h3>
  <ol><li>サイトのアドレスに入力間違いがないか。</li><li>ブラウザーで、そのサイトのトップページを開けるか。</li><li>社内ネットワークやログインを必要とするページになっていないか。</li></ol>` : ''}
  <p><a href="/#diagnosis">アドレスを入力し直す</a></p></section>`;
  }
  const phaseStep: readonly [string, number] | undefined = job.phase !== undefined && Object.hasOwn(PHASES, job.phase) ? PHASES[job.phase] : undefined;
  const step: readonly [string, number] = phaseStep ?? ['診断の実行枠を確認しています。', 0];
  const [phase, value]: readonly [string, number] = job.state === 'queued' ? ['受付済み', 0] : step;
  const steps = Object.entries(PHASES).filter(([key]) => key !== 'tls' || job.mode === 'detailed');
  const completedSteps = steps.filter(([, [, step]]) => step < value).length;
  return `<section data-audit-progress="${escapeHtml(job.state)}">
  <h2>診断状況</h2>
  <p id="phase" role="status">${phase}</p>
  <progress aria-labelledby="phase" value="${String(completedSteps)}" max="${String(steps.length)}"></progress>
  <ol class="audit-stage">${steps.map(([key, [label, step]]) =>
    `<li data-audit-step="${String(step)}"${step === value ? ' aria-current="step"' : ''}>${PHASE_NAMES[key] ?? escapeHtml(label)}</li>`).join('')}</ol>
  ${job.mode === 'detailed' ? '' : `<p class="hint">${DURATION_ESTIMATE}</p>`}
  ${job.state === 'queued' ? `<noscript><form method="post" action="${jobPath}/run"><button type="submit">診断を開始</button></form></noscript>` : ''}
  <p>状況は自動で更新されます。 <a href="${jobPath}">表示が変わらないときは更新する</a></p>
</section>`;
}

function scopeSummary(internal: boolean, publicLookup: boolean | undefined): string {
  const menu = `<dl class="categories">${auditScope(internal, publicLookup).map(([name, value]) =>
    `<div><dt>${escapeHtml(name)}</dt><dd>${escapeHtml(value)}</dd></div>`).join('')}</dl>`;
  return `<section aria-labelledby="audit-scope">
  <h2 id="audit-scope">診断範囲</h2>
  <p>対象ホストの公開ルート（/）への応答と公開 DNS を確認します。簡易診断はトップページのみを確認します。詳細診断では、許可範囲と上限の範囲内で同一オリジンの下層ページを確認する場合があります（最大6〜10ページ・robots遵守。初期設定ではトップページ中心で、確認しない場合もあります）。</p>
  <p class="hint">ログイン後の画面、外部オリジンのファイル本体、攻撃を用いた動作確認は診断範囲外です。本格診断（能動診断）はこのフォームからは利用できません。</p>
  ${menu}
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
  <p><a href="/">別のURLを入力する</a></p>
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

function toolbar(job: AuditJobLike, jobPath: string, csrfToken: string | undefined, completed: boolean): string {
  const canRetry = completed || job.state === 'failed';
  return `<div class="toolbar${completed ? ' toolbar-completed' : ''}">
    <nav class="actions" aria-label="診断ページ">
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

function recentJobsSection(recentJobs: readonly RecentJobLike[] | undefined, csrfToken: string | undefined): string {
  if (recentJobs === undefined || recentJobs.length === 0) return '';
  const rows = recentJobs.map((job) => {
    const stateLabel = RECENT_STATE_LABELS[job.state] ?? job.state;
    const modeLabel = recentModeLabel(job.mode);
    const created = job.createdAt !== undefined ? `<time datetime="${new Date(job.createdAt).toISOString()}">${escapeHtml(new Date(job.createdAt).toLocaleString('ja-JP'))}</time>` : '';
    return `<li><span class="target">${escapeHtml(job.target)}</span> <span>${escapeHtml(stateLabel)}</span>${modeLabel !== '' ? ` <span>${escapeHtml(modeLabel)}</span>` : ''} ${created} <a href="/results/${encodeURIComponent(job.id)}">診断結果を見る</a> ${retryForm(job.target, job.mode, csrfToken)}</li>`;
  }).join('');
  return `<section id="recent-jobs"><h2>最近の診断</h2><p class="hint">保存期限内（30分）のあなたの診断です。</p><ul>${rows}</ul></section>`;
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

export function renderAuditPage({ job, error, allowedHosts, csrfToken, allowPublicChecks, allowPublicLookup, consentEnabled = false, challenge, audience = 'internal', recentJobs, preserved }: RenderAuditPageOptions = {}): string {
  if (!job && !challenge) {
    const internal = audience === 'internal';
    return frame('Securi｜Webサイトセキュリティ診断', `
<a class="lp-skip" href="#diagnosis">診断フォームへ移動</a>
<nav class="lp-nav" aria-label="ページ内メニュー">
  <a class="lp-brand" href="/">Securi</a>
  <div class="lp-nav-links"><a href="#how">使い方</a><a href="#audit-scope">診断範囲</a><a href="#faq">よくある質問</a></div>
</nav>
${error !== undefined && error !== '' ? `<p class="feedback" role="alert">${escapeHtml(error)}</p>` : ''}
<header class="lp-hero">
  <div>
    <h1>自社サイトのセキュリティ設定を点検</h1>
    <p class="lp-lead">ホームページのアドレスから公開設定を確認します。直したい箇所と改善方法を画面で確認し、制作会社にはPDFで伝えられます。</p>
    ${internal ? '<div class="lp-hero-notes"><p>サイト公開後やリニューアル後の確認に使えます。</p><a href="#sample">実際の結果に基づく見本を見る</a></div>' : ''}
  </div>
  ${targetForm(allowedHosts, csrfToken, allowPublicChecks, allowPublicLookup, consentEnabled, preserved)}
</header>
${recentJobsSection(recentJobs, csrfToken)}
${allowPublicLookup === true ? '<p class="lp-outcome">お客様のサイトは誰でも見られるページだけを点検します。結果は項目別で、総合点はありません。</p>' : ''}
${internal ? landingSample(allowPublicChecks, allowPublicLookup) : ''}
${allowPublicChecks !== true && (allowedHosts?.length ?? 0) > 0 ? modeComparison(allowPublicLookup) : ''}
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
    <p>公開情報から確認できる部分に限って資料を参照します。規格への準拠や認定を判定するサービスではありません。未確認と対象外は0点にせず、採点から除きます。</p>
  </details>
</section>
${landingDetails(internal, allowPublicChecks, allowPublicLookup)}`, false, true);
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
  ${modeLabel !== null && modeLabel !== '' ? `<p class="diagnosis-mode">${escapeHtml(modeLabel)}</p>` : ''}
  ${job ? toolbar(job, jobPath, csrfToken, completed) : ''}
  ${model ? `<details><summary>診断条件と評価基準</summary><p><span class="rpt-badge">${escapeHtml(model.audienceLabel)}</span></p>${renderMetaList(model.meta)}<p class="hint">${escapeHtml(model.intro)}</p></details>` : ''}
</header>`;
  let body: string;
  if (model) body = renderReportSections(model, { collapsible: true });
  else if (job) body = statusMessage(job, jobPath);
  else if (challenge) body = challengeSection(challenge, csrfToken);
  else body = '';
  return frame('Web セキュリティ診断', `${header}${body}`, pending);
}
