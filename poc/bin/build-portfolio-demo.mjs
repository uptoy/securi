#!/usr/bin/env node
import { execFile } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { esc } from '../src/render.mjs';
import { describeSummary, summarizeWebAudit } from '../src/web-score.mjs';

const run = promisify(execFile);
const chrome = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const observedAt = '2026-12-12 10:00 JST（見本の日時）';
const observations = [
  ['DEMO-01', '優先1', '確認済み', '読み込み元の許可範囲', '見本の応答でスクリプトの許可範囲が広い。', '必要な配信元を棚卸しし、許可範囲の縮小を検証する。'],
  ['DEMO-02', '優先2', '確認済み', '暗号化通信への転送', '見本の応答で HTTPS への転送を確認。', '設定を維持し、変更時に転送を再確認する。'],
  ['DEMO-03', '確認待ち', '未確認', '管理画面の設定', '認証が必要なページは確認対象外。', '確認の要否を管理者と判断する。'],
];

const demoChecks = [
  ['tls-certificate', 'tls', 'observed'],
  ['https-redirect', 'https', 'observed'],
  ['hsts', 'headers', 'observed'],
  ['csp', 'headers', 'review'],
  ['nosniff', 'headers', 'observed'],
  ['referrer', 'headers', 'observed'],
  ['spf', 'mail', 'unconfirmed'],
  ['mixed-content', 'mixed', 'unconfirmed'],
].map(([id, category, status]) => ({ id, category, status }));

export function renderPortfolioDemo({ pdf = true } = {}) {
  const evaluation = describeSummary(summarizeWebAudit({ checks: demoChecks }));
  const rows = observations.map((row) => {
    const [id, priority, status, title, evidence, action] = row.map(esc);
    return `<tr><th scope="row">${id}<span>${priority}</span></th><td>${title}<span>${status}</span></td><td>${evidence}</td><td>${action}</td></tr>`;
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

async function printPdf(html) {
  if (process.platform !== 'darwin') throw new Error('PDF 生成は macOS が必要です。');
  const profile = await mkdtemp(join(tmpdir(), 'portfolio-chrome-'));
  try {
    const htmlPath = join(profile, 'source.html');
    const pdfPath = join(profile, 'rendered.pdf');
    await writeFile(htmlPath, html, { flag: 'wx', mode: 0o600 });
    // Chrome cannot stack its native sandbox here. Render only the built-in
    // static fixture inside a macOS sandbox that permits local Unix sockets.
    await run('/usr/bin/sandbox-exec', [
      '-p', '(version 1)(allow default)(deny network-outbound (remote ip))(deny network-inbound (local ip))',
      chrome, '--headless=new', '--no-sandbox', '--disable-background-networking', '--disable-component-update',
      '--proxy-server=http://127.0.0.1:9', '--host-resolver-rules=MAP * ~NOTFOUND',
      '--disable-sync', '--no-first-run', '--no-pdf-header-footer', '--disable-gpu',
      `--user-data-dir=${profile}`, `--print-to-pdf=${pdfPath}`, pathToFileURL(htmlPath).href,
    ], { timeout: 60_000, maxBuffer: 1024 * 1024 });
    const pdf = await readFile(pdfPath);
    if (pdf.length < 100 || pdf.subarray(0, 5).toString() !== '%PDF-') {
      throw new Error('PDF 出力が確認できませんでした。');
    }
    return pdf;
  } finally {
    await rm(profile, { recursive: true, force: true });
  }
}

async function main(args) {
  const [destination, option] = args;
  if (!destination || destination.startsWith('-') || args.length > 2 || (option && option !== '--html-only')) {
    throw new Error('使い方: node bin/build-portfolio-demo.mjs <新規の出力ディレクトリ> [--html-only]');
  }
  const output = resolve(destination);
  await mkdir(output, { mode: 0o700 });
  const html = renderPortfolioDemo({ pdf: !option });
  await writeFile(join(output, 'report.html'), html, { flag: 'wx', mode: 0o600 });
  if (!option) {
    const pdf = await printPdf(html);
    await writeFile(join(output, 'report.pdf'), pdf, { flag: 'wx', mode: 0o600 });
  }
}

function isMainModule() {
  if (!process.argv[1]) return false;
  let entryPath;
  try {
    entryPath = realpathSync(process.argv[1]);
  } catch {
    entryPath = resolve(process.argv[1]);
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
  main(process.argv.slice(2)).catch((error) => {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 1;
  });
}
