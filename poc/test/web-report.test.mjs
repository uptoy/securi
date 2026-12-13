import test from 'node:test';
import assert from 'node:assert/strict';
import { renderAuditHtml, renderAuditPdf, renderAuditSummary, renderExecutionEvidencePdf, renderReportSections } from '../src/web-report.mjs';
import { buildAuditReportModel, summarizeWebAudit } from '../src/web-score.mjs';
import { selectModeChecks } from '../src/web-mode-policy.mjs';
import { MODE_COMPARISON_ROWS, PUBLIC_MODE_COMPARISON_ROWS } from '../src/web-mode-comparison.mjs';

const report = {
  target: 'https://example.invalid/',
  observedAt: '2026-12-12T00:00:00.000Z',
  checks: [{
    id: 'REQ-01',
    title: '公開ヘッダー確認',
    status: 'review',
    evidence: '表示あり <img src=x onerror=alert(1)>',
    recommendation: '更新してください',
  }],
};

// 合成データ（実在のサイトの観測ではない）。全分野の表示を確かめるための値。
const RETIRE = 'https://github.com/RetireJS/retire.js/blob/' + 'a'.repeat(40) + '/repository/jsrepository-v6.json';
const full = {
  target: 'https://synthetic.example/',
  observedAt: '2026-12-12T01:02:03.000Z',
  httpStatus: 200,
  durationMs: 812,
  checks: [
    { id: 'hsts', category: 'headers', title: 'HTTPS の強制（HSTS）', status: 'observed', field: 'strict-transport-security',
      observedValue: 'max-age=31536000 秒 / includeSubDomains: あり', evidence: '有効期間を確認しました。', source: '公開 HTTPS ルートの GET 応答',
      criterion: 'max-age が約6か月以上なら推奨範囲。', recommendation: 'HSTS を設定します。', verify: '再診断で確認します。' },
    { id: 'csp', category: 'headers', title: 'コンテンツ読み込みの制限（CSP）', status: 'missing', field: 'content-security-policy',
      observedValue: '応答ヘッダーにありません。', evidence: 'content-security-policy を確認できませんでした。',
      recommendation: '配信元を棚卸しし、必要な範囲に制限します。', sourceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy' },
    { id: 'nosniff', category: 'headers', title: 'コンテンツ種別の推測を抑止', status: 'observed', observedValue: 'nosniff' },
    { id: 'referrer', category: 'headers', title: '参照元情報の送信制限', status: 'review', observedValue: 'origin', recommendation: 'strict-origin-when-cross-origin を指定します。' },
    { id: 'cookie-flags', category: 'cookies', title: '公開ルートの Cookie 属性', status: 'not-applicable', scoreable: false,
      observedValue: 'Set-Cookie 0 件', evidence: '取得した応答に Set-Cookie はありませんでした。' },
    { id: 'https-redirect', category: 'https', title: '公開ルートの HTTP → HTTPS 転送', status: 'observed', observedValue: 'HTTP 301 / 同一ホストの HTTPS を指定',
      sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.2' },
    { id: 'tls-certificate', category: 'tls', title: 'TLS 証明書の検証・発行元・有効期限', status: 'observed', observedValue: '発行元: Synthetic CA / 残り 200 日' },
    { id: 'tls-negotiated', category: 'tls', title: '接続で選択された TLS バージョンと暗号スイート', status: 'observed', observedValue: 'TLSv1.3 / 暗号スイート TLS_AES_128_GCM_SHA256' },
    { id: 'spf', category: 'mail', title: 'SPF（送信元の認証）', status: 'review', observedValue: '~all', source: 'https://www.rfc-editor.org/rfc/rfc7208.html' },
    { id: 'dmarc', category: 'mail', title: 'DMARC（なりすまし対策）', status: 'review', observedValue: 'p=none / t=n' },
    { id: 'dkim', category: 'mail', title: 'DKIM（公開鍵）', status: 'unverified', scoreable: false, observedValue: 'セレクタ未登録',
      evidence: '管理者の指定がないため、DKIM の DNS 照会は行っていません。' },
    { id: 'dns-caa', category: 'dns', title: 'CAA（証明書発行の認可）', status: 'observed', scoreable: false, observedValue: 'CAA 0 件' },
    { id: 'cms', category: 'cms', title: 'CMS・WordPress の公開情報', status: 'observed', evidenceLevel: 'inferred',
      observedValue: 'generator メタタグ（WordPress の版候補 6.4.2）、同一オリジンの wp-content / wp-includes 参照' },
    { id: 'wp-plugins', category: 'cms', title: 'WordPress プラグインの手がかり', status: 'observed', evidenceLevel: 'inferred',
      observedValue: '2 件の候補。contact-form-7（資産の版候補 5.9.3）、sample-plugin（版未確認）' },
    { id: 'js-inventory', category: 'js', title: '公開 JavaScript のライブラリ名とバージョンの手がかり', status: 'observed', evidenceLevel: 'inferred',
      components: [{ name: 'jQuery', version: '1.12.4' }], observedValue: 'jQuery 1.12.4、Bootstrap 版不明' },
    { id: 'mixed-content', category: 'mixed', title: '暗号化されていないコンテンツの参照', status: 'unverified',
      observedValue: '確認した静的な HTTP 参照 0 件 ／ 未解析 1 件', evidence: '解析できなかった資産参照があるため、HTTP 参照の有無を判定できません。' },
    { id: 'cve-correlation', category: 'cve', title: '既知の CVE 照合', status: 'review', scoreable: false,
      observedValue: 'jquery 1.12.4 → CVE-2099-10001、jquery 1.12.4 → CVE-2099-10002', sourceUrl: RETIRE },
    { id: 'kev-correlation', category: 'kev', title: 'CISA KEV 収載状況', status: 'review', scoreable: false, observedValue: 'CVE-2099-10002',
      sourceUrl: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' },
    { id: 'eol', category: 'eol', title: 'JavaScript のサポート終了', status: 'review', scoreable: false, evidenceLevel: 'inferred',
      observedValue: 'jquery 1.12.4：セキュリティサポート終了（2099-01-01）', sourceUrl: ['https://endoflife.date/jquery'] },
    { id: 'blacklist', category: 'blacklist', title: 'ブラックリスト照合（PSBL）', status: 'unverified', scoreable: false, observedValue: '未照合',
      evidence: '最新48時間以内の端末用データか、照合対象の公開IPv4を確認できませんでした。', sourceUrl: 'https://psbl.org/howto/' },
  ],
};

function htmlText(html) {
  return html.replace(/<style[\s\S]*?<\/style>/g, '').replace(/<[^>]+>/g, '')
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
}

// PDF の本文（Courier の ASCII と、UTF-16BE の日本語）を描画順に取り出す。折り返しは連結して元の文字列に戻す。
function pdfText(buffer) {
  const pdf = buffer.toString('latin1');
  const runs = [...pdf.matchAll(/BT \/(F[12]) [\d.]+ Tf(?: 2 Tr 0\.3 w)? 1 0 0 1 [\d.]+ [\d.]+ Tm <([0-9a-f]*)> Tj(?: 0 Tr)? ET/g)];
  return runs.map(([, font, hex]) => {
    const bytes = Buffer.from(hex, 'hex');
    return font === 'F2' ? bytes.toString('latin1') : bytes.swap16().toString('utf16le');
  }).join('');
}

// 最初のストリームは /ToUnicode CMap なので、本文ストリーム（BT を含む最初のもの）を返す。
function firstPageContent(pdf) {
  return [...pdf.matchAll(/stream\n([\s\S]*?)endstream/g)]
    .map(([, stream]) => stream)
    .find((stream) => stream.includes('BT /F1')) ?? '';
}

test('explicit modes share their report totals and detailed-only findings have a separate section', () => {
  const additional = {
    id: 'tls-cipher-suites', category: 'tls', scoreable: false, status: 'unverified',
    title: '追加暗号方式の棚卸し', observedValue: '全暗号方式の検査は未確認',
  };
  const checks = [...full.checks, additional];
  const simple = { ...full, checks: selectModeChecks(checks, 'simple'), auditMode: 'simple' };
  const detailed = { ...full, checks, auditMode: 'detailed' };
  const simpleHtml = renderAuditHtml(simple);
  const detailedHtml = renderAuditHtml(detailed);
  const simplePdf = renderAuditPdf(simple);
  const detailedPdf = renderAuditPdf(detailed);
  const simpleText = pdfText(simplePdf);
  const detailedText = pdfText(detailedPdf);
  for (const pdf of [simplePdf, detailedPdf]) {
    const firstPage = firstPageContent(pdf.toString('latin1'));
    assert.ok(firstPage);
    const coverText = pdfText(Buffer.from(firstPage, 'latin1'));
    assert.match(coverText, /OWASPのHTTPヘッダー資料・IETF RFCなどを参考/);
  }
  for (const text of [simpleText, detailedText]) {
    assert.match(text, /簡易診断と詳細診断の比較/);
    for (const row of MODE_COMPARISON_ROWS) {
      for (const cell of row) assert.ok(text.includes(cell), cell);
    }
  }
  assert.match(simpleText, /診断所見の一覧/);
  assert.match(simpleText, /判定基準\s*max-age が約6か月以上なら推奨範囲/);
  assert.ok(simpleText.includes(RETIRE), 'simple PDF should retain the CVE finding source');
  assert.doesNotMatch(simpleHtml, /追加暗号方式の棚卸し/);
  assert.doesNotMatch(simpleText, /追加暗号方式の棚卸し/);
  assert.match(detailedHtml, /id="rpt-gaps"[\s\S]+追加暗号方式の棚卸し/);
  assert.match(detailedText, /詳細モードの追加診断[\s\S]+追加暗号方式の棚卸し/);
  assert.equal(buildAuditReportModel(simple).summary.headline, buildAuditReportModel(detailed).summary.headline);
  for (const [report, html, pdf] of [[simple, simpleHtml, simpleText], [detailed, detailedHtml, detailedText]]) {
    const model = buildAuditReportModel(report);
    const { total, applicable, determined, unconfirmed, notApplicable } = model.coverage;
    assert.equal(notApplicable, 1);
    assert.equal(applicable, total - notApplicable);
    assert.equal(applicable, determined + unconfirmed);
    assert.ok(htmlText(html).includes(model.coverageLine));
    assert.ok(pdf.includes(model.coverageLine));
    assert.match(html, /href="https:\/\/owasp\.org\/projects\/secure-headers-project"/);
    assert.match(html, /総合点と配点はSecuriの独自評価/);
    assert.match(pdf, /総合点と配点はSecuriの独自評価/);
    assert.match(pdf, /なぜ重要か|診断所見の一覧/);
  }
  const pages = (pdf) => [...pdf.toString('latin1').matchAll(/\/Type \/Page\b/g)].length;
  assert.ok(pages(simplePdf) < pages(detailedPdf));
});

test('public-mode report preserves its limited scope in HTML and PDF', () => {
  for (const auditMode of ['simple', 'detailed']) {
    const publicReport = { ...full, auditMode, publicLookup: true };
    const model = buildAuditReportModel(publicReport);
    const html = htmlText(renderAuditHtml(publicReport));
    const pdf = renderAuditPdf(publicReport);
    const firstPage = firstPageContent(pdf.toString('latin1'));
    assert.ok(firstPage);
    const cover = pdfText(Buffer.from(firstPage, 'latin1'));
    const pdfAll = pdfText(pdf);
    assert.match(pdfAll, /一般の公開ドメインで確認できる項目/);
    for (const [label] of PUBLIC_MODE_COMPARISON_ROWS) assert.ok(pdfAll.includes(label), label);
    assert.match(cover, /公開ルートのHTTPS応答と公開DNS/);
    assert.match(html, /参照先のファイル取得やJavaScriptの実行は範囲外です/);
    assert.ok(html.includes(model.coverageLine));
    assert.ok(pdfText(pdf).includes(model.coverageLine));
  }
});

function sharedFacts(model, { determinedOnly = false } = {}) {
  const view = model.summary;
  return [
    model.title, model.intro, model.disclaimer, model.audienceLabel, ...model.meta.flat(),
    ...model.executive.actions.flatMap(({ title, recommendation, impact }) => [title, recommendation, impact]),
    view.headline, view.statusLabel, view.note, ...view.reasons, view.scoringLine, view.countsLine, view.priorityLine, view.methodLine,
    ...(model.vulnerabilityLine ? [model.vulnerabilityLine] : []),
    ...view.scoringCards.map(([label]) => label),
    ...view.categories.flatMap((category) => [category.label, category.text, ...category.contributors]), view.unscoredLine,
    ...model.riskCards.flatMap((card) => [`${card.key} ${card.label}`, card.description]),
    ...model.statusCards.map((card) => card.label),
    ...model.itemScores.flatMap((group) => [group.label, ...group.rows.filter((row) => row.points !== null)
      .flatMap((row) => [row.id, `${row.points} 点（${row.status}）`])]),
    ...model.products.flatMap((row) => [row.kind, row.name, row.version, row.confidence, row.basis]),
    ...model.advisories.summaries.flatMap((row) => [row.title, row.value]),
    ...model.advisories.rows.flatMap((row) => [row.cve, row.component, row.version, ...(row.kev ? [row.kev] : [])]),
    ...model.advisories.eol.flatMap((row) => [row.product, row.state]),
    ...model.findings.flatMap((finding) => (determinedOnly && ['unconfirmed', 'not-applicable'].includes(finding.status)
      ? [finding.title]
      : [finding.title, finding.statusLabel, ...finding.details.flat(),
        ...finding.sources.map((source) => source.label)])),
    ...model.unconfirmed.flatMap((row) => [row.id, row.reason]),
    ...model.notApplicable.flatMap((row) => [row.id, row.reason]),
    ...model.outOfScope, ...model.scope.flat(), ...model.method.flat(),
  ].filter(Boolean);
}

test('audit HTML preserves observations as text and never loads remote resources', () => {
  const html = renderAuditHtml(report);
  assert.match(html, /公開ヘッダー確認/);
  assert.match(html, /管理者による確認が必要/);
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.doesNotMatch(html, /<img|<script|<iframe|<link\b/);
  assert.match(html, /<meta name="robots" content="noindex,nofollow">/);
});

test('audit PDF encodes evidence as UTF-16BE and paginates without breaking its cross-reference table', () => {
  const many = {
    ...report,
    checks: Array.from({ length: 20 }, (_, index) => ({ ...report.checks[0], id: 'REQ-' + index })),
  };
  const pdf = renderAuditPdf(many).toString('ascii');
  const japaneseEvidence = Buffer.from('表示あり', 'utf16le').swap16().toString('hex');
  assert.match(pdf, /^%PDF-1\.7/);
  assert.match(pdf, /\/Type \/Pages .* \/Count [2-9]/);
  assert.ok(pdf.includes(japaneseEvidence));
  assert.ok(!pdf.includes('<img'));
  const xref = Number(/startxref\n(\d+)\n%%EOF/.exec(pdf)[1]);
  assert.equal(pdf.slice(xref, xref + 4), 'xref');
  const offsets = [...pdf.slice(xref).matchAll(/^(\d{10}) 00000 n /gm)].map((entry) => Number(entry[1]));
  for (const [index, offset] of offsets.entries()) {
    assert.ok(pdf.slice(offset).startsWith(`${index + 1} 0 obj\n`));
  }
  for (const [, length, stream] of pdf.matchAll(/<< \/Length (\d+) >>\nstream\n([\s\S]*?)endstream/g)) {
    assert.equal(Buffer.byteLength(stream), Number(length));
  }
});

test('audit PDF carries /URI link annotations for printed URLs with a valid cross-reference table', () => {
  const model = buildAuditReportModel(full);
  const pdf = renderAuditPdf(full).toString('ascii');
  const expectedUrls = [
    ...model.standards.references.map(({ href }) => href),
    ...model.advisories.rows.map(({ href }) => href),
  ];
  assert.ok(expectedUrls.length > 0);
  for (const url of expectedUrls) {
    const escaped = url.replace(/([()\\])/g, '\\$1');
    assert.ok(pdf.includes(`/URI (${escaped})`), url);
  }
  assert.match(pdf, /\/Annots \[/);
  const annotRefs = [...pdf.matchAll(/\/Annots \[([^\]]*)\]/g)]
    .flatMap(([, refs]) => [...refs.matchAll(/(\d+) 0 R/g)].map(([, id]) => Number(id)));
  const linkObjects = [...pdf.matchAll(/(\d+) 0 obj\n<< \/Type \/Annot \/Subtype \/Link /g)].map(([, id]) => Number(id));
  assert.ok(linkObjects.length > 0);
  assert.deepEqual(annotRefs.sort((a, b) => a - b), linkObjects.sort((a, b) => a - b));
  assert.equal((pdf.match(/\/S \/URI \/URI \(/g) ?? []).length, linkObjects.length);
  // xref のオフセットが各オブジェクトを指すこと（注釈オブジェクトを含む）。
  const xref = Number(/startxref\n(\d+)\n%%EOF/.exec(pdf)[1]);
  assert.equal(pdf.slice(xref, xref + 4), 'xref');
  const offsets = [...pdf.slice(xref).matchAll(/^(\d{10}) 00000 n /gm)].map((entry) => Number(entry[1]));
  assert.equal(offsets.length, linkObjects.length + 7 + 8 * 2);
  for (const [index, offset] of offsets.entries()) {
    assert.ok(pdf.slice(offset).startsWith(`${index + 1} 0 obj\n`), `object ${index + 1}`);
  }
  // 注釈を足してもページ数は変わらない（リンク対応前の合成フィクスチャの値）。
  assert.equal(Number(/\/Count (\d+)/.exec(pdf)[1]), 8);
  assert.equal([...pdf.matchAll(/\/Type \/Page\b/g)].length, 8);
  const pageObjects = (buffer) => [...buffer.matchAll(/\/Type \/Page\b/g)].length;
  const simplePdf = renderAuditPdf({ ...full, checks: selectModeChecks(full.checks, 'simple'), auditMode: 'simple' }).toString('ascii');
  const detailedPdf = renderAuditPdf({ ...full, auditMode: 'detailed' }).toString('ascii');
  assert.equal(pageObjects(simplePdf), 4);
  assert.equal(pageObjects(detailedPdf), 9);
  assert.match(simplePdf, /\/Annots \[/);
  assert.match(detailedPdf, /\/Annots \[/);
});

test('audit PDF emits a /ToUnicode CMap that maps every F1 character code to itself, with a valid xref', () => {
  const pdf = renderAuditPdf(full).toString('ascii');
  assert.match(pdf, /<< \/Type \/Font \/Subtype \/Type0 \/BaseFont \/HeiseiKakuGo-W5-UniJIS-UTF16-H \/Encoding \/UniJIS-UTF16-H \/DescendantFonts \[4 0 R\] \/ToUnicode 7 0 R >>/);
  const toUnicode = /^7 0 obj\n<< \/Length (\d+) >>\nstream\n([\s\S]*?)endstream\nendobj$/m.exec(pdf);
  assert.ok(toUnicode, 'object 7 should be the /ToUnicode stream');
  assert.equal(Buffer.byteLength(toUnicode[2]), Number(toUnicode[1]));
  const cmap = toUnicode[2];
  assert.match(cmap, /3 begincodespacerange\n<0000> <D7FF>\n<D800DC00> <DBFFDFFF>\n<E000> <FFFF>\nendcodespacerange/);
  const blocks = [...cmap.matchAll(/(\d+) beginbfchar\n([\s\S]*?)\nendbfchar/g)];
  const entries = new Map(blocks.flatMap(([, , block]) =>
    [...block.matchAll(/<([0-9a-f]+)> <([0-9a-f]+)>/g)].map(([, src, dst]) => [src, dst])));
  // UniJIS-UTF16-H では文字コードがそのまま Unicode なので、写像は恒等でなければならない。
  for (const [src, dst] of entries) assert.equal(dst, src, `<${src}>`);
  for (const [, count, block] of blocks) {
    assert.ok(Number(count) <= 100);
    assert.equal([...block.matchAll(/<[0-9a-f]+> <[0-9a-f]+>/g)].length, Number(count));
  }
  assert.ok(entries.size > 100, 'fixture should exercise more than one bfchar block');
  // 描画された F1 の文字はすべて /ToUnicode に含まれ、その逆も成り立つ。
  const f1Characters = new Set();
  for (const [, hex] of pdf.matchAll(/BT \/F1 [\d.]+ Tf(?: 2 Tr 0\.3 w)? 1 0 0 1 [\d.]+ [\d.]+ Tm <([0-9a-f]*)> Tj/g)) {
    for (const character of Buffer.from(hex, 'hex').swap16().toString('utf16le')) f1Characters.add(character);
  }
  assert.ok(f1Characters.size > 0);
  for (const character of f1Characters) {
    const hex = Buffer.from(character, 'utf16le').swap16().toString('hex');
    assert.ok(entries.has(hex), `missing /ToUnicode entry for ${character}`);
  }
  assert.equal(entries.size, f1Characters.size);
  for (const text of ['有効期間を確認しました', '公開情報', '未確認']) {
    for (const character of text) {
      assert.ok(entries.has(Buffer.from(character, 'utf16le').swap16().toString('hex')), character);
    }
  }
  const xref = Number(/startxref\n(\d+)\n%%EOF/.exec(pdf)[1]);
  assert.equal(pdf.slice(xref, xref + 4), 'xref');
  const offsets = [...pdf.slice(xref).matchAll(/^(\d{10}) 00000 n /gm)].map((entry) => Number(entry[1]));
  for (const [index, offset] of offsets.entries()) {
    assert.ok(pdf.slice(offset).startsWith(`${index + 1} 0 obj\n`), `object ${index + 1}`);
  }
  assert.equal(Number(/\/Count (\d+)/.exec(pdf)[1]), 8);
  // 共有する buildPdf 経由の証跡 PDF にも /ToUnicode が付く。
  const evidence = renderExecutionEvidencePdf('証跡', [
    { heading: '見出し', lines: ['これは日本語の証跡です。'] },
  ]).toString('ascii');
  assert.match(evidence, /\/ToUnicode 7 0 R/);
  assert.ok(evidence.includes(`<${Buffer.from('証', 'utf16le').swap16().toString('hex')}> <${Buffer.from('証', 'utf16le').swap16().toString('hex')}>`));
});

test('execution evidence PDF links printed URLs and omits /Annots when there are none', () => {
  const linked = renderExecutionEvidencePdf('証跡', [
    { heading: '見出し', lines: ['参照 https://www.rfc-editor.org/rfc/rfc9110.html を確認しました。'] },
  ]).toString('ascii');
  assert.match(linked, /\/Annots \[/);
  assert.ok(linked.includes('/URI (https://www.rfc-editor.org/rfc/rfc9110.html)'));
  const plain = renderExecutionEvidencePdf('証跡', [
    { heading: '見出し', lines: ['リンクはありません'] },
  ]).toString('ascii');
  assert.doesNotMatch(plain, /\/Annots|\/URI/);
});

test('HTML and PDF share score, coverage, radar and evidence metadata', () => {
  const checks = [
    { id: 'certificate', status: 'observed', category: 'tls' },
    { id: 'redirect', status: 'observed', category: 'https' },
    { id: 'hsts', status: 'observed', category: 'headers' },
    { id: 'csp', status: 'observed', category: 'headers' },
    { id: 'nosniff', status: 'observed', category: 'headers' },
    { id: 'referrer', status: 'missing', category: 'headers' },
    { id: 'dmarc', status: 'unconfirmed', category: 'mail' },
  ].map((check) => ({
    title: check.id,
    evidence: 'フィクスチャのみ',
    source: '公開応答ヘッダー',
    ...check,
  }));
  const complete = { ...report, checks };
  const html = renderAuditHtml(complete);
  const pdf = renderAuditPdf(complete).toString('ascii');
  assert.match(html, /総合評価：B（83 \/ 100）/);
  assert.match(html, /<svg[^>]+レーダーチャート/);
  assert.match(html, /メール認証<\/strong> 未評価/);
  assert.match(html, /改善優先度 P2/);
  assert.match(html, /出典<\/dt><dd>公開応答ヘッダー/);
  for (const text of ['総合評価：', 'メール認証', '公開応答ヘッダー']) {
    assert.ok(pdf.includes(Buffer.from(text, 'utf16le').swap16().toString('hex')));
  }
  for (const text of ['83 / 100', 'P2']) {
    assert.ok(pdf.includes(Buffer.from(text, 'ascii').toString('hex')));
  }
  assert.match(pdf, / h B\n/);
});

test('HTML と PDF は同じ評価関数の結果（同じ表示モデル）を、同じ情報量で表示する', () => {
  const model = buildAuditReportModel(full);
  const summary = summarizeWebAudit(full);
  assert.equal(model.summary.grade, summary.grade);
  assert.equal(model.summary.score, summary.score);
  assert.equal(model.summary.headline, '総合評価：B（72 / 100）');
  const html = htmlText(renderAuditHtml(full));
  const pdf = pdfText(renderAuditPdf(full));
  const facts = sharedFacts(model);
  assert.ok(facts.length > 150, `比較する値が少なすぎる: ${facts.length}`);
  for (const fact of facts) {
    assert.ok(html.includes(fact), `HTML にない: ${fact}`);
  }
  for (const fact of sharedFacts(model, { determinedOnly: true })) {
    assert.ok(pdf.includes(fact), `PDF にない: ${fact}`);
  }
});

test('未確認は 0 点として表示せず、採点対象数・未確認数・対象外数と上限・判定不能を HTML と PDF に示す', () => {
  const html = htmlText(renderAuditHtml(full));
  const pdf = pdfText(renderAuditPdf(full));
  for (const text of [
    '採点対象 10 項目（採点 9・未確認 1・所見なし 0） ／ 総合に含む 9 項目 ／ 対象外 1 項目 ／ 採点外（参考・棚卸し） 9 項目',
    '設定を確認 9 ／ 設定なし 1 ／ 管理者による確認が必要 6 ／ 未確認 3 ／ 対象外 1',
    '混在コンテンツ：採点対象 1 項目のうち確認 0 項目（未確認 1・所見なし 0）。総合に含めず、総合等級の上限を A とします。',
    '未評価（未確認 1・所見なし 0）｜ 0 / 1 項目',
    '0 点（設定なし）',
  ]) {
    assert.ok(html.includes(text), `HTML にない: ${text}`);
    assert.ok(pdf.includes(text), `PDF にない: ${text}`);
  }
  assert.ok(html.includes('未確認のため採点から除外（0点にしない）'), 'HTML に未確認の配点注記がない');
  assert.ok(!html.includes('mixed-content 0 点') && !pdf.includes('mixed-content）　0 点'));
  const withheld = { ...full, checks: full.checks.filter((check) => check.category !== 'tls') };
  for (const output of [htmlText(renderAuditHtml(withheld)), pdfText(renderAuditPdf(withheld))]) {
    assert.ok(output.includes('総合評価：判定不能'));
    assert.ok(output.includes('SSL・TLS：採点対象 1 項目のうち確認 0 項目（未確認 0・所見なし 1）。必須分野のため総合等級は判定不能です。'));
    assert.ok(!/総合評価：[SABCD]/.test(output));
  }
});

test('HTML レポートでは未確認・対象外の詳細を折りたたみ、確認できた所見とカバー率は展開し、PDF の一覧は末尾に集約する', () => {
  const html = renderAuditHtml(full);
  const sectionOf = (markup, label) =>
    markup.match(new RegExp(`<section aria-labelledby="${label}">[\\s\\S]*?(?=<section|$)`))?.[0] ?? '';
  const gaps = sectionOf(html, 'rpt-gaps');
  assert.match(gaps, /^<section aria-labelledby="rpt-gaps"><details class="fold-section"><summary id="rpt-gaps">未確認・対象外（未確認 3件・対象外 1件）<\/summary>/);
  assert.ok(!/<details[^>]*\bopen\b/.test(gaps.split('</summary>')[0]), '未確認・対象外の詳細が HTML レポートで展開されている');
  for (const title of ['DKIM（公開鍵）', '公開ルートの Cookie 属性']) {
    assert.ok(gaps.includes(title), `折りたたんだ詳細にない: ${title}`);
  }
  assert.doesNotMatch(gaps, /根拠・判定基準・出典（DKIM（公開鍵））/, 'HTML レポートでは内側の所見の根拠まで折りたたんでいる');
  const confirmed = sectionOf(html, 'rpt-confirmed');
  assert.ok(confirmed.includes('HTTPS の強制（HSTS）'));
  assert.doesNotMatch(confirmed, /<details\b/, '確認できた設定が HTML レポートで折りたたまれている');
  const findings = sectionOf(html, 'rpt-findings');
  assert.ok(findings.includes('コンテンツ読み込みの制限（CSP）'));
  assert.doesNotMatch(findings, /<details\b/, '診断所見が HTML レポートで折りたたまれている');
  assert.doesNotMatch(sectionOf(html, 'rpt-risk'), /<details\b/, '判定の内訳（カバー率）が折りたたまれている');
  assert.match(html, /class="rpt-coverage"/);
  assert.ok(htmlText(html).includes('設定を確認 9 ／ 設定なし 1 ／ 管理者による確認が必要 6 ／ 未確認 3 ／ 対象外 1'));
  // 結果画面（collapsible）は従来どおり所見ごとの根拠も折りたたむ。
  const screenGaps = sectionOf(renderReportSections(buildAuditReportModel(full), { collapsible: true }), 'rpt-gaps');
  assert.match(screenGaps, /^<section aria-labelledby="rpt-gaps"><details class="fold-section">/);
  assert.ok(screenGaps.includes('根拠・判定基準・出典（DKIM（公開鍵））'), '結果画面で所見の根拠が折りたたまれていない');
  // PDF は折りたたみに相当する要素がなく、一覧をそのまま末尾に集約する。
  const pdf = pdfText(renderAuditPdf(full));
  assert.ok(pdf.includes('未確認の項目（3件）'));
  assert.ok(pdf.includes('対象外の項目（1件）'));
  assert.ok(pdf.indexOf('未確認・対象外・診断範囲外') > pdf.indexOf('診断所見（判定根拠別）'));
});

test('検出した製品・版、CVE 候補、KEV（内部用のみ）、EOL、未確認・範囲外の一覧を示す', () => {
  const model = buildAuditReportModel(full);
  assert.deepEqual(model.products.map((row) => [row.kind, row.name, row.version]), [
    ['JavaScript', 'jQuery', '1.12.4'], ['JavaScript', 'Bootstrap', '版不明'], ['CMS', 'WordPress', '6.4.2'],
    ['WordPress プラグイン', 'contact-form-7', '5.9.3'], ['WordPress プラグイン', 'sample-plugin', '版未確認'],
  ]);
  assert.deepEqual(model.advisories.rows.map((row) => [row.cve, row.kev]), [
    ['CVE-2099-10001', 'このカタログ版に収載なし'], ['CVE-2099-10002', 'CISA KEV 収載'],
  ]);
  assert.deepEqual(model.advisories.eol, [{ product: 'jquery', version: '1.12.4', state: 'セキュリティサポート終了（2099-01-01）' }]);
  assert.deepEqual(model.unconfirmed.map((row) => row.id), ['dkim', 'mixed-content', 'blacklist']);
  assert.deepEqual(model.notApplicable.map((row) => row.id), ['cookie-flags']);
  const html = renderAuditHtml(full);
  assert.match(html, /<a href="https:\/\/www\.cve\.org\/CVERecord\?id=CVE-2099-10002" target="_blank" rel="noopener noreferrer">CVE-2099-10002<\/a>/);
  assert.match(html, /CISA KEV（内部用）/);
  assert.match(html, /<a href="https:\/\/psbl\.org\/howto\/"/);
  assert.match(html, /href="#check-js-inventory"/);
  assert.match(html, /id="check-js-inventory"/);
});

test('外部提示用（external）は HTML・PDF の等級・点数・配点・CISA KEV を非表示にする', () => {
  const internal = buildAuditReportModel(full);
  const external = buildAuditReportModel(full, { audience: 'external' });
  assert.match(internal.summary.headline, /総合評価/);
  assert.equal(external.summary, null);
  assert.doesNotMatch(JSON.stringify(external), /KEV/i);
  const hidden = /KEV|総合評価|分野別スコア|項目別スコア|配点|\d+\s*\/\s*100/i;
  assert.doesNotMatch(htmlText(renderAuditHtml(full, { audience: 'external' })), hidden);
  assert.doesNotMatch(pdfText(renderAuditPdf(full, { audience: 'external' })), hidden);
  assert.match(htmlText(renderAuditHtml(full)), /CISA KEV/);
  assert.throws(() => buildAuditReportModel(full, { audience: 'sales' }), /audience/);
});

test('出典は許可した一次資料のオリジンだけをリンクにし、値は属性やタグにならない', () => {
  const hostile = {
    ...full,
    checks: [
      ...full.checks.filter((check) => check.id !== 'hsts'),
      { ...full.checks[0], title: '"><svg onload=alert(1)>', observedValue: '</dd><script>alert(1)</script>',
        source: { label: '<b>label</b>', url: 'javascript:alert(1)' },
        sourceUrl: ['https://evil.example/x', 'https://user:pass@www.rfc-editor.org/rfc/rfc6797.html', 'https://www.rfc-editor.org/rfc/rfc6797.html'] },
    ],
  };
  const html = renderAuditHtml(hostile);
  assert.doesNotMatch(html, /<script>|<svg onload|<b>label/);
  assert.doesNotMatch(html, /href="javascript:|href="https:\/\/evil\.example|href="https:\/\/user:pass@/);
  assert.match(html, /<a href="https:\/\/www\.rfc-editor\.org\/rfc\/rfc6797\.html"/);
  assert.match(htmlText(html), /https:\/\/evil\.example\/x/);
});

test('manipulated chart scores are text only and do not become HTML attributes or coordinates', () => {
  const unsafe = '88" data-unexpected="test';
  const summary = {
    grade: null, score: null, coverage: { evaluated: 0, planned: 1, included: 0 },
    counts: { observed: 0, missing: 0, review: 0, unconfirmed: 1, notApplicable: 0 },
    priorityCounts: { P1: 0, P2: 0, P3: 0 },
    categories: [{ label: 'fixture', planned: 1, evaluated: 0, score: unsafe }],
  };
  const html = renderAuditSummary(summary);
  assert.doesNotMatch(html, /data-unexpected|<meter|NaN/);
  assert.match(html, /未評価/);
  assert.match(html, /総合評価：判定不能/);
});


test('製品・版は構造化された識別結果（detections）を優先し、確度・根拠・版の由来を示す', () => {
  const detections = {
    ...full,
    checks: [
      ...full.checks.filter((check) => !['cms', 'wp-plugins'].includes(check.id)),
      { id: 'cms', category: 'cms', title: 'CMS・サイト構築基盤の公開情報', status: 'observed', evidenceLevel: 'inferred',
        observedValue: '（表示用の文）', detections: [{ kind: 'cms', product: 'wordpress', name: 'WordPress', version: '6.8.1',
          versionBasis: 'declared', confidence: 'high', basis: [{ code: 'generator', label: 'generator メタタグ' }] }] },
      { id: 'wp-plugins', category: 'cms', title: 'WordPress プラグインの手がかり', status: 'observed', evidenceLevel: 'inferred',
        observedValue: '（表示用の文）', detections: [{ kind: 'wordpress-plugin', product: 'sample-form', name: null, version: null,
          versionBasis: 'conflict', confidence: 'low', basis: [{ code: 'componentAsset', label: '同一オリジンの資産参照' }] }] },
      { id: 'server-software', category: 'server', title: 'Web サーバー・配信経路の公開情報', status: 'observed', scoreable: false,
        evidenceLevel: 'inferred', observedValue: '（表示用の文）', detections: [{ kind: 'cdn', product: 'example-cdn', name: 'Example CDN',
          version: null, versionBasis: 'none', confidence: 'medium', basis: [{ code: 'server', label: 'Server ヘッダー' }] }] },
    ],
  };
  const model = buildAuditReportModel(detections);
  const rows = model.products.map((row) => [row.kind, row.name, row.version, row.confidence, row.basis]);
  assert.deepEqual(rows.slice(0, 3), [
    ['CMS', 'WordPress', '6.8.1（宣言された版）', '推定（確度 高）', 'generator メタタグ'],
    ['WordPress プラグイン', 'sample-form', '版未確認（複数の値）', '推定（確度 低）', '同一オリジンの資産参照'],
    ['配信経路の CDN・プロキシ', 'Example CDN', '版未確認', '推定（確度 中）', 'Server ヘッダー'],
  ]);
  assert.ok(!model.products.some((row) => row.name === '（表示用の文）'), '構造化データがあれば表示用の文を解析しない');
  assert.equal(summarizeWebAudit(detections).checks.find((check) => check.id === 'server-software').category, 'server');
  const pdf = pdfText(renderAuditPdf(detections));
  const html = htmlText(renderAuditHtml(detections));
  for (const value of rows.flat()) assert.ok(html.includes(value) && pdf.includes(value), value);
});

test('simple mode HTML and PDF summaries show internal total, displayed and withheld counts by category', () => {
  const displayed = selectModeChecks(full.checks, 'simple');
  const withheldCounts = {};
  for (const check of full.checks) {
    if (displayed.includes(check)) continue;
    const category = check.category ?? 'unknown';
    withheldCounts[category] = (withheldCounts[category] ?? 0) + 1;
  }
  const withheld = Object.values(withheldCounts).reduce((sum, count) => sum + count, 0);
  const detail = Object.entries(withheldCounts).sort(([left], [right]) => left.localeCompare(right))
    .map(([category, count]) => `${category} ${count} 件`).join('・');
  const line = `内部検査 ${full.checks.length} 項目中 ${displayed.length} 項目を表示 ／ 非表示 ${withheld} 項目（${detail}）`;
  const simple = {
    ...full, checks: displayed, auditMode: 'simple',
    modeProjection: { total: full.checks.length, displayedCount: displayed.length, withheldCounts },
  };
  const html = htmlText(renderAuditHtml(simple));
  const pdf = pdfText(renderAuditPdf(simple));
  assert.ok(html.includes(line), `HTML にない: ${line}`);
  assert.ok(pdf.includes(line), `PDF にない: ${line}`);
  assert.equal(html.split(line).length - 1, 1);
  assert.equal(pdf.split(line).length - 1, 1);
});

test('detailed mode and reports without modeProjection are unchanged', () => {
  const detailed = { ...full, auditMode: 'detailed' };
  const simpleWithoutProjection = {
    ...full, checks: selectModeChecks(full.checks, 'simple'), auditMode: 'simple',
  };
  for (const fixture of [detailed, simpleWithoutProjection]) {
    assert.doesNotMatch(htmlText(renderAuditHtml(fixture)), /内部検査 \d+ 項目中/);
    assert.doesNotMatch(pdfText(renderAuditPdf(fixture)), /内部検査 \d+ 項目中/);
  }
});

test('buildAuditReportModel copies a valid modeProjection and omits absent or invalid ones', () => {
  const valid = { total: 8, displayedCount: 6, withheldCounts: { other: 2 } };
  const model = buildAuditReportModel({ ...full, auditMode: 'simple', modeProjection: valid });
  assert.deepEqual(model.modeProjection, valid);
  assert.notEqual(model.modeProjection, valid);
  assert.notEqual(model.modeProjection.withheldCounts, valid.withheldCounts);
  model.modeProjection.withheldCounts.other = 99;
  assert.equal(valid.withheldCounts.other, 2, 'model carries a copy, not the report object');

  assert.ok(!('modeProjection' in buildAuditReportModel({ ...full, auditMode: 'simple' })));
  const invalid = [
    null, 'x', [], {},
    { total: 8, displayedCount: 6 },
    { total: -1, displayedCount: 0, withheldCounts: {} },
    { total: 8.5, displayedCount: 6, withheldCounts: { other: 2 } },
    { total: '8', displayedCount: 6, withheldCounts: { other: 2 } },
    { total: 8, displayedCount: 6, withheldCounts: [] },
    { total: 8, displayedCount: 6, withheldCounts: { other: -1 } },
    { total: 8, displayedCount: 6, withheldCounts: { other: '2' } },
    { total: 8, displayedCount: 6, withheldCounts: { other: 1 } },
    { total: 8, displayedCount: 9, withheldCounts: {} },
  ];
  for (const modeProjection of invalid) {
    const invalidModel = buildAuditReportModel({ ...full, auditMode: 'simple', modeProjection });
    assert.ok(!('modeProjection' in invalidModel), JSON.stringify(modeProjection));
  }
});

test('rendered reports snapshot modeProjection instead of aliasing the caller object', () => {
  const valid = { total: 8, displayedCount: 6, withheldCounts: { other: 2 } };
  const model = buildAuditReportModel({ ...full, auditMode: 'simple', modeProjection: valid });
  assert.notEqual(model.modeProjection, valid);
  assert.notEqual(model.modeProjection.withheldCounts, valid.withheldCounts);
  valid.total = 999;
  valid.withheldCounts.other = 99;
  assert.equal(model.modeProjection.total, 8, 'mutating the report object does not leak into the model');
  assert.equal(model.modeProjection.withheldCounts.other, 2);

  // buildAuditReportModel の検証済み写しの後で値が変わる getter は、HTML・PDF に漏れない。
  const snapshotLine = '内部検査 8 項目中 6 項目を表示';
  const sneakyProjection = () => {
    let totalReads = 0;
    return {
      get total() { return totalReads++ === 0 ? 8 : 999; },
      displayedCount: 6,
      withheldCounts: { other: 2 },
    };
  };
  const html = htmlText(renderAuditHtml({ ...full, auditMode: 'simple', modeProjection: sneakyProjection() }));
  assert.ok(html.includes(snapshotLine), 'HTML uses the validated snapshot');
  assert.ok(!html.includes('内部検査 999 項目中'), 'HTML does not alias report.modeProjection');
  const pdf = pdfText(renderAuditPdf({ ...full, auditMode: 'simple', modeProjection: sneakyProjection() }));
  assert.ok(pdf.includes(snapshotLine), 'PDF uses the validated snapshot');
  assert.ok(!pdf.includes('内部検査 999 項目中'), 'PDF does not alias report.modeProjection');
});
