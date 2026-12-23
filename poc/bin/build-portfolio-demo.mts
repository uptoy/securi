#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { esc } from '../src/render.mjs';
import { describeSummary, summarizeWebAudit } from '../src/web-score.mjs';
import { renderAuditHtml, renderAuditPdf } from '../src/web-report.mjs';

// Product renderers fail closed without SECURI_OWN_HOST (src/own-host.mjs,
// resolved lazily). This synthetic demo targets portfolio.example, so
// default to the test own-host, as AK261-gen and the package test script do.
const ownHostEnv: string | undefined = process.env['SECURI_OWN_HOST'];
if (ownHostEnv === undefined || ownHostEnv.trim() === '') process.env['SECURI_OWN_HOST'] = 'example.test';

const observedAt = '2026-12-12 10:00 JST（見本の日時）';
const observations: readonly (readonly [string, string, string, string, string, string])[] = [
  ['DEMO-01', '優先1', '確認済み', '読み込み元の許可範囲', '見本の応答でスクリプトの許可範囲が広い。', '必要な配信元を棚卸しし、許可範囲の縮小を検証する。'],
  ['DEMO-02', '優先2', '確認済み', '暗号化通信への転送', '見本の応答で HTTPS への転送を確認。', '設定を維持し、変更時に転送を再確認する。'],
  ['DEMO-03', '確認待ち', '未確認', '管理画面の設定', '認証が必要なページは確認対象外。', '確認の要否を管理者と判断する。'],
];

interface DemoCheck {
  readonly id: string;
  readonly category: string;
  readonly status: string;
}

const demoCheckSeeds: readonly (readonly [string, string, string])[] = [
  ['tls-certificate', 'tls', 'observed'],
  ['https-redirect', 'https', 'observed'],
  ['hsts', 'headers', 'observed'],
  ['csp', 'headers', 'review'],
  ['nosniff', 'headers', 'observed'],
  ['referrer', 'headers', 'observed'],
  ['frame', 'headers', 'observed'],
  ['spf', 'mail', 'unconfirmed'],
  ['mixed-content', 'mixed', 'unconfirmed'],
];

const demoChecks: DemoCheck[] = demoCheckSeeds.map(
  ([id, category, status]): DemoCheck => ({ id, category, status }),
);

// Product-path demo report (AK261-gen): same 9 checks and target, rendered
// by renderAuditHtml + renderAuditPdf from src/web-report.mjs.
export interface DemoReport {
  readonly target: string;
  readonly observedAt: string;
  readonly httpStatus: number;
  readonly checks: readonly DemoCheck[];
}

export const demoReport: DemoReport = {
  target: 'https://portfolio.example/',
  observedAt: '2026-12-12T01:00:00.000Z',
  httpStatus: 200,
  checks: demoChecks,
};

export function renderPortfolioDemo({ pdf = true }: { readonly pdf?: boolean } = {}): string {
  const evaluation = describeSummary(summarizeWebAudit({ checks: demoChecks }));
  const rows: string = observations.map((row) => {
    const [id = '', priority = '', status = '', title = '', evidence = '', action = ''] = row.map(esc);
    return `<tr><th scope="row">${id}<span>${priority}</span></th><td data-label="項目と状態">${title}<span>${status}</span></td><td data-label="観測の根拠">${evidence}</td><td data-label="次の対応">${action}</td></tr>`;
  }).join('\n');
  return `<!doctype html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>サイト設定診断レポート｜ポートフォリオ見本</title>
<style>
:root { color-scheme: light; font-family: "Hiragino Sans", "Yu Gothic", sans-serif; line-height: 1.65; color: #172b3a }
body { margin: 0; padding: clamp(1rem, 4vw, 3rem); background: #edf3f6 }
main { max-width: 60rem; margin: auto; background: white; padding: clamp(1rem, 4vw, 3rem); border-top: .35rem solid #16646c }
h1, h2 { line-height: 1.35; margin-bottom: .55em }
h1 { font-size: clamp(1.5rem, 5vw, 2.25rem) }
h2 { font-size: 1.25rem; margin-top: 1.6em }
p { margin: .5em 0 }
.notice { padding: .7rem .9rem; background: #e8f4f2; border-left: .25rem solid #16646c }
dl { display: grid; grid-template-columns: auto 1fr; gap: .2em .8em }
dt { font-weight: bold }
dd { margin: 0 }
table { width: 100%; border-collapse: collapse; font-size: .9rem }
th, td { text-align: start; vertical-align: top; padding: .55em; border-bottom: 1px solid #b9c9d1; overflow-wrap: anywhere }
thead { background: #edf3f6 }
th[scope="row"] { white-space: nowrap }
td span, th span { display: block; color: #435966; font-size: .85em }
@media (max-width: 39rem) {
 thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%) }
 tbody tr { display: block; border-bottom: 1px solid #b9c9d1; padding-block: .35rem }
 th, td { display: block; border-bottom: 0; padding: .3rem 0 }
 th[scope="row"] { white-space: normal }
 td::before { content: attr(data-label) "："; font-weight: bold; display: block }
}
@page { size: A4; margin: 15mm }
@media print {
 body, main { padding: 0; background: white }
 main { border-top: 0 }
 .pdf-link { display: none }
 h2 { break-after: avoid }
 tr { break-inside: avoid }
 thead { display: table-header-group }
}
</style></head>
<body><main>
<h1>サイト設定診断レポート</h1>
<p class="notice"><strong>ポートフォリオ見本</strong>。このページの判定と根拠はすべて架空です。</p>
${pdf ? '<p class="pdf-link"><a href="./report.pdf" download>レポートを PDF で取得</a></p>' : ''}
<h2>改善の要点</h2>
<p>最初に、スクリプトの読み込みを許可する配信元を整理します。管理画面については、追加の確認が必要か管理者が判断します。</p>
<dl><dt>対象</dt><dd>portfolio.example（架空のサイト）</dd>
<dt>範囲</dt><dd>公開ページの HTTP 応答設定</dd>
<dt>取得日時</dt><dd>${observedAt}</dd></dl>
<h2>公開設定の評価（架空データ）</h2>
<p><strong>${esc(evaluation.headline)}</strong></p>
<p>${esc(evaluation.note)} ${esc(evaluation.methodLine)}</p>
<h2>観測結果と対応</h2>
<table><thead><tr><th scope="col">根拠 ID</th><th scope="col">項目と状態</th><th scope="col">観測の根拠</th><th scope="col">次の対応</th></tr></thead>
<tbody>${rows}</tbody></table>
<h2>評価の範囲</h2>
<p>見本は、観測から対応方針までを追うためのものです。表には改善の説明に使う所見を抜粋しています。</p>
</main></body></html>`;
}

function renderDemoPdf() {
  const pdf = renderAuditPdf(demoReport);
  if (pdf.length < 100 || pdf.subarray(0, 8).toString() !== '%PDF-1.7') {
    throw new Error('PDF 出力が確認できませんでした。');
  }
  return pdf;
}

async function main(args: readonly string[]): Promise<void> {
  const [destination, option] = args;
  if (destination === undefined || destination === '' || destination.startsWith('-') || args.length > 2
    || (option !== undefined && option !== '' && option !== '--html-only')) {
    throw new Error('使い方: node bin/build-portfolio-demo.mjs <新規の出力ディレクトリ> [--html-only]');
  }
  const output = resolve(destination);
  await mkdir(output, { mode: 0o700 });
  if (option !== undefined && option !== '') {
    // --html-only keeps the legacy portfolio sample HTML path unchanged.
    const html = renderPortfolioDemo({ pdf: false });
    await writeFile(join(output, 'report.html'), html, { flag: 'wx', mode: 0o600 });
    return;
  }
  const html = renderAuditHtml(demoReport);
  const pdf = renderDemoPdf();
  await writeFile(join(output, 'report.html'), html, { flag: 'wx', mode: 0o600 });
  await writeFile(join(output, 'report.pdf'), pdf, { flag: 'wx', mode: 0o600 });
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (entry === undefined || entry === '') return false;
  let entryPath: string;
  try {
    entryPath = realpathSync(entry);
  } catch {
    entryPath = resolve(entry);
  }
  const modulePath = fileURLToPath(import.meta.url);
  let realModulePath = modulePath;
  try {
    realModulePath = realpathSync(modulePath);
  } catch {
    // Fall back to the unresolved module path when it cannot be read.
  }
  return entryPath === realModulePath;
}

if (isMainModule()) {
  main(process.argv.slice(2)).catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    console.error(message.split('\n')[0]);
    process.exitCode = 1;
  });
}
