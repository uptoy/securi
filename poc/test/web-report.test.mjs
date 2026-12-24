import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inflateSync } from 'node:zlib';
import { AUDIT_SUMMARY_CSS, renderAuditHtml as renderAuditHtmlImpl, renderAuditPdf as renderAuditPdfImpl, renderAuditSummary, renderExecutionEvidencePdf, renderReportSections } from '../src/web-report.mjs';
import { buildAuditReportModel as buildAuditReportModelImpl, summarizeWebAudit } from '../src/web-score.mjs';
// 既存の各テストは内部モデルを前提に書かれているため、省略時の既定を内部へ寄せる写しで受ける。
// 省略時の既定（external）そのものは実装を直接呼ぶ検証で確かめる（T-044。web-score.test 参照）。
const buildAuditReportModel = (report, options) => buildAuditReportModelImpl(report, options ?? { audience: 'internal' });
const renderAuditHtml = (report, options) => renderAuditHtmlImpl(report, options ?? { audience: 'internal' });
const renderAuditPdf = (report, options) => renderAuditPdfImpl(report, options ?? { audience: 'internal' });
import { selectModeChecks } from '../src/web-mode-policy.mjs';
import { MODE_COMPARISON_ROWS, PUBLIC_MODE_COMPARISON_NOTE, PUBLIC_MODE_COMPARISON_ROWS } from '../src/web-mode-comparison.mjs';
import { isRecord } from '../src/web-types.mjs';
function requireDefined(value) {
    if (value === undefined)
        throw new Error('見つからない値がありました');
    return value;
}
function recordOf(value) {
    if (!isRecord(value))
        throw new Error('レコードでない値がありました');
    return value;
}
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
        { id: 'frame', category: 'headers', title: 'フレーム埋め込みの制限', status: 'observed', observedValue: 'X-Frame-Options: SAMEORIGIN' },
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
        const bytes = Buffer.from(requireDefined(hex), 'hex');
        return font === 'F2' ? bytes.toString('latin1') : bytes.swap16().toString('utf16le');
    }).join('');
}
// 最初のストリームは /ToUnicode CMap なので、本文ストリーム（BT を含む最初のもの）を返す。
function firstPageContent(pdf) {
    return [...pdf.matchAll(/stream\n([\s\S]*?)endstream/g)]
        .map(([, stream]) => requireDefined(stream))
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
        assert.match(text, /簡易診断・詳細診断・本格診断の比較/);
        for (const row of MODE_COMPARISON_ROWS) {
            for (const cell of row)
                assert.ok(text.includes(cell), cell);
        }
    }
    assert.match(simpleText, /診断所見の一覧/);
    assert.match(simpleText, /判定基準\s*max-age が約6か月以上なら推奨範囲/);
    assert.ok(simpleText.includes(RETIRE), 'simple PDF should retain the CVE finding source');
    assert.doesNotMatch(simpleHtml, /追加暗号方式の棚卸し/);
    assert.doesNotMatch(simpleText, /追加暗号方式の棚卸し/);
    assert.match(detailedHtml, /id="rpt-gaps"[\s\S]+追加暗号方式の棚卸し/);
    assert.match(detailedText, /詳細モードの追加診断[\s\S]+追加暗号方式の棚卸し/);
    const honkaku = { ...full, checks, auditMode: 'honkaku' };
    assert.match(renderAuditHtml(honkaku), /id="rpt-gaps"[\s\S]+追加暗号方式の棚卸し/);
    assert.match(pdfText(renderAuditPdf(honkaku)), /本格モードの追加診断[\s\S]+追加暗号方式の棚卸し/);
    const simpleSummary = buildAuditReportModel(simple).summary;
    const detailedSummary = buildAuditReportModel(detailed).summary;
    assert.ok(simpleSummary);
    assert.ok(detailedSummary);
    assert.equal(simpleSummary.headline, detailedSummary.headline);
    const pairs = [
        [simple, simpleHtml, simpleText],
        [detailed, detailedHtml, detailedText],
    ];
    for (const [report, html, pdf] of pairs) {
        const model = buildAuditReportModel(report);
        const { total, applicable, determined, unconfirmed, notApplicable } = model.coverage;
        assert.equal(notApplicable, 1);
        assert.equal(applicable, total - notApplicable);
        assert.equal(applicable, determined + unconfirmed);
        assert.ok(htmlText(html).includes(model.coverageLine));
        assert.ok(pdf.includes(model.coverageLine));
        assert.match(html, /href="https:\/\/owasp\.org\/projects\/secure-headers-project"/);
        assert.match(html, /等級はSecuriの独自基準で決めます/);
        assert.match(pdf, /等級はSecuriの独自基準で決めます/);
        assert.match(pdf, /なぜ重要か|診断所見の一覧/);
    }
    const pages = (pdf) => [...pdf.toString('latin1').matchAll(/\/Type \/Page\b/g)].length;
    assert.ok(pages(simplePdf) < pages(detailedPdf));
});
test('simple PDF carries the product inventory and CVE/EOL sections like HTML (R19-01)', () => {
    const simple = { ...full, checks: selectModeChecks(full.checks, 'simple'), auditMode: 'simple' };
    const text = pdfText(renderAuditPdf(simple));
    assert.ok(text.includes('検出した製品・版'), 'simple PDF shows detected products');
    assert.ok(text.includes('jQuery'), 'simple PDF lists product names');
    assert.ok(text.includes('CVE 候補（2件）'), 'simple PDF shows CVE candidate count');
    assert.ok(text.includes('CVE-2099-10001'), 'simple PDF lists CVE candidates');
    assert.ok(text.includes('サポート終了（EOL）の照合（1件）'), 'simple PDF shows EOL matches');
    // 順序は HTML と同じく所見 → 製品・版 → 未確認・対象外。
    assert.ok(text.indexOf('診断所見の一覧') < text.indexOf('検出した製品・版'));
    assert.ok(text.indexOf('検出した製品・版') < text.indexOf('未確認・対象外・診断範囲外'));
    // 外部提示では CISA KEV（内部用）の行が出ない（詳細PDFと同じモデル側の制御）。
    const externalText = pdfText(renderAuditPdf(simple, { audience: 'external' }));
    assert.ok(externalText.includes('検出した製品・版'));
    assert.doesNotMatch(externalText, /CISA KEV（内部用）/);
});
test('detailed-only observed findings sit in the additional section in both HTML and PDF (a9-2)', () => {
    const detailed = {
        ...full,
        auditMode: 'detailed',
        checks: [...full.checks,
            { id: 'subpage-headers', category: 'other', title: '下層ページのセキュリティヘッダー', status: 'observed', scoreable: false,
                observedValue: '下層ページも確認しました', evidence: '同一オリジンの下層ページでヘッダーを確認しました。' },
            { id: 'robots-txt', category: 'other', title: 'robots.txt の公開', status: 'missing', scoreable: false,
                observedValue: 'robots.txt はありませんでした', evidence: '取得できませんでした。' }],
    };
    const html = renderAuditHtml(detailed);
    const sectionOf = (markup, label) => markup.match(new RegExp(`<section aria-labelledby="${label}">[\\s\\S]*?(?=<section|$)`))?.[0] ?? '';
    const confirmed = sectionOf(html, 'rpt-confirmed');
    const findings = sectionOf(html, 'rpt-findings');
    const additional = sectionOf(html, 'rpt-additional');
    assert.ok(confirmed.includes('HTTPS の強制（HSTS）'), 'common observed stays in rpt-confirmed');
    assert.doesNotMatch(confirmed, /下層ページのセキュリティヘッダー|robots\.txt の公開/, 'detailed-only findings must not merge into the screen confirmed section');
    assert.ok(findings.includes('コンテンツ読み込みの制限（CSP）'), 'common missing stays in rpt-findings');
    assert.ok(additional.includes('下層ページのセキュリティヘッダー'), 'detailed-only observed belongs to the additional section on screen, as in PDF');
    assert.ok(additional.includes('robots.txt の公開'), 'detailed-only missing belongs to the additional section');
    assert.equal(html.split('下層ページのセキュリティヘッダー').length - 1, 1, 'subpage finding rendered once');
    assert.equal(html.split('robots.txt の公開').length - 1, 1, 'robots finding rendered once');
    const pdf = pdfText(renderAuditPdf(detailed));
    const heading = pdf.indexOf('詳細モードの追加診断');
    assert.ok(heading >= 0, 'PDF additional heading present');
    assert.ok(pdf.indexOf('HTTPS の強制（HSTS）') < heading, 'PDF keeps common observed before the additional heading');
    assert.ok(pdf.indexOf('下層ページのセキュリティヘッダー') > heading, 'PDF scopes observed additional finding under the heading');
    assert.ok(pdf.indexOf('robots.txt の公開') > heading, 'PDF scopes missing additional finding under the heading');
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
        for (const [label] of PUBLIC_MODE_COMPARISON_ROWS)
            assert.ok(pdfAll.includes(label), label);
        // W5-17: the comparison note must stay conditional — same-origin bodies are
        // fetched within limits in detailed mode; external bodies never are.
        assert.match(PUBLIC_MODE_COMPARISON_NOTE, /外部サイトのファイル本体は取得しません/);
        assert.match(PUBLIC_MODE_COMPARISON_NOTE, /同一サイト内のスクリプト等は上限の範囲で取得します（詳細診断のみ）/);
        assert.doesNotMatch(PUBLIC_MODE_COMPARISON_NOTE, /参照先のファイルは追加取得しません/);
        assert.doesNotMatch(pdfAll, /参照先のファイルは追加取得しません/);
        const jsRow = PUBLIC_MODE_COMPARISON_ROWS.find(([label]) => label === 'JavaScriptライブラリ');
        assert.ok(jsRow);
        assert.match(jsRow[2], /同一サイト内資産の本体取得/);
        assert.match(cover, /公開ルートのHTTPS応答と公開DNS/);
        if (auditMode === 'detailed') {
            assert.match(html, /同一オリジン内の参照ファイルの本体取得/);
            assert.doesNotMatch(html, /参照先のファイル取得やJavaScriptの実行は範囲外です/);
        }
        else {
            assert.match(html, /参照先のファイル取得やJavaScriptの実行は範囲外です/);
        }
        assert.ok(html.includes(model.coverageLine));
        assert.ok(pdfText(pdf).includes(model.coverageLine));
    }
});
test('public-lookup reports never show the overall grade or score, own-host reports still do (spec 08)', () => {
    const own = buildAuditReportModel(full);
    assert.equal(own.showScore, true);
    const ownSummary = own.summary;
    assert.ok(ownSummary);
    assert.equal(ownSummary.headline, '総合評価：C');
    const publicReport = { ...full, publicLookup: true };
    const pub = buildAuditReportModel(publicReport);
    assert.equal(pub.showScore, false);
    const pubSummary = pub.summary;
    assert.ok(pubSummary);
    assert.equal(pubSummary.grade, null);
    assert.equal(pubSummary.score, null);
    assert.equal(pubSummary.headline, '項目ごとの点検結果');
    // 件数・カバー率・優先度の集計は公開点検でも変えない。
    assert.deepEqual(pub.coverage, own.coverage);
    assert.ok(pub.coverageLine.startsWith(own.coverageLine), 'coverage counts unchanged (public suffix may follow)');
    assert.deepEqual(pub.riskCards, own.riskCards);
    assert.equal(pubSummary.countsLine, ownSummary.countsLine);
    assert.equal(pubSummary.priorityLine, ownSummary.priorityLine);
    const html = htmlText(renderAuditHtml(publicReport));
    const pdf = pdfText(renderAuditPdf(publicReport));
    for (const output of [html, pdf]) {
        assert.doesNotMatch(output, /総合評価：[SABCD]/);
        assert.ok(output.includes(pub.coverageLine), 'coverage line remains');
        assert.ok(output.includes(pubSummary.countsLine), 'counts line remains');
        assert.ok(output.includes(pubSummary.priorityLine), 'priority line remains');
    }
    assert.match(html, /結果の読み方/);
    // 自社ホスト（publicLookup なし）は従来どおり総合評価を表示する。
    assert.match(htmlText(renderAuditHtml(full)), /総合評価：C/);
    assert.match(pdfText(renderAuditPdf(full)), /総合評価：C/);
});
test('public reports hide category and per-item scores and scoring cards in HTML and PDF (spec 08)', () => {
    const publicReport = { ...full, publicLookup: true };
    for (const auditMode of [undefined, 'simple', 'detailed']) {
        const report = auditMode !== undefined && auditMode !== '' ? { ...publicReport, auditMode } : publicReport;
        const html = htmlText(renderAuditHtml(report));
        const pdf = pdfText(renderAuditPdf(report));
        for (const output of [html, pdf]) {
            assert.doesNotMatch(output, /総合評価：[SABCD]/, `composite leaked (${String(auditMode)})`);
            assert.doesNotMatch(output, /分野別等級|項目別等級/, `score sections leaked (${String(auditMode)})`);
            assert.doesNotMatch(output, /採点対象 \d+ 項目（採点/, `scoring line leaked (${String(auditMode)})`);
            assert.doesNotMatch(output, /総合に含む \d+ 項目/, `scoring cards leaked (${String(auditMode)})`);
            assert.doesNotMatch(output, /上限を [SABCD] とします/, `grade cap reason leaked (${String(auditMode)})`);
            assert.doesNotMatch(output, /\d+ 点（設定を確認）/, `per-item points leaked (${String(auditMode)})`);
        }
    }
    // 自社ホストの内部レポートは従来どおり分野・項目スコアと採点内訳を示す。
    const ownHtml = htmlText(renderAuditHtml(full));
    const ownPdf = pdfText(renderAuditPdf(full));
    for (const output of [ownHtml, ownPdf]) {
        assert.match(output, /分野別等級|項目別等級/);
    }
});
test('legacy renderAuditSummary suppresses scores for public summaries', () => {
    const publicSummary = summarizeWebAudit({ ...full, publicLookup: true });
    for (const legacy of [
        renderAuditSummary(publicSummary),
        renderAuditSummary(publicSummary, { publicLookup: true }),
        renderAuditSummary(summarizeWebAudit(full), { publicLookup: true }),
    ]) {
        const text = htmlText(legacy);
        assert.doesNotMatch(text, /総合評価：[SABCD]/);
        assert.doesNotMatch(text, /分野別等級/);
        assert.doesNotMatch(text, /採点対象 \d+ 項目（採点/);
    }
    // 自社ホストの要約は従来どおり。
    assert.match(htmlText(renderAuditSummary(summarizeWebAudit(full))), /総合評価：C/);
    assert.match(htmlText(renderAuditSummary(summarizeWebAudit(full))), /分野別等級/);
});
test('executed tier label appears in the HTML header and on the PDF first page', () => {
    const cases = [
        // 簡易（実行系の記録値 simple）と詳細（detailed）の実フィクスチャ
        [{ ...full, checks: selectModeChecks(full.checks, 'simple'), auditMode: 'simple' }, '簡易診断'],
        [{ ...full, auditMode: 'simple', publicLookup: true }, '簡易診断'],
        [{ ...full, auditMode: 'detailed' }, '詳細診断'],
        [{ ...full, auditMode: 'detailed', publicLookup: true }, '詳細診断'],
        // verified 等の旧形式（実行系は auditMode を記録しない）: 詳細ティアとしてラベルだけ付く
        [{ ...full }, '詳細診断'],
    ];
    for (const [report, label] of cases) {
        const model = buildAuditReportModel(report);
        assert.equal(model.modeLabel, label);
        const html = renderAuditHtml(report);
        assert.match(html, new RegExp(`<dt>診断モード</dt><dd>${label}</dd>`), `HTMLヘッダーに ${label}`);
        assert.doesNotMatch(html, /本格診断/);
        const pdf = renderAuditPdf(report);
        const firstPage = firstPageContent(pdf.toString('latin1'));
        assert.ok(firstPage);
        const cover = pdfText(Buffer.from(firstPage, 'latin1'));
        assert.ok(cover.includes(`診断モード\u3000${label}`), `PDF 1ページ目に ${label}: ${cover.slice(0, 200)}`);
        const all = pdfText(pdf);
        assert.ok(all.includes(model.coverageLine));
        assert.doesNotMatch(all, /本格モードの追加診断/, 'simple/detailed reports must not claim honkaku additional findings');
        if (model.mode !== null) {
            assert.match(all, model.publicLookup ? /一般の公開ドメインで確認できる項目/ : /簡易診断・詳細診断・本格診断の比較/, 'comparison table heading per lookup mode');
        }
    }
    // ラベル追加でレイアウト（詳細の分割表示・比較ページ）は変えない。
    const legacy = { ...full };
    assert.equal(buildAuditReportModel(legacy).mode, null);
    assert.doesNotMatch(pdfText(renderAuditPdf(legacy)), /詳細モードの追加診断/);
    assert.doesNotMatch(pdfText(renderAuditPdf(legacy)), /簡易診断・詳細診断・本格診断の比較/);
});
function sharedFacts(model, { determinedOnly = false } = {}) {
    const view = model.summary;
    assert.ok(view);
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
                .flatMap((row) => [row.id, `${String(row.points)} 点（${row.status}）`])]),
        ...model.products.flatMap((row) => [row.kind, row.name, row.version, row.confidence, row.basis]),
        ...model.advisories.summaries.flatMap((row) => [row.title, row.value]),
        ...model.advisories.rows.flatMap((row) => [row.cve, row.component, row.version, ...(row.kev !== undefined && row.kev !== '' ? [row.kev] : [])]),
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
        checks: Array.from({ length: 20 }, (_, index) => ({ ...report.checks[0], id: 'REQ-' + String(index) })),
    };
    const pdf = renderAuditPdf(many).toString('ascii');
    const japaneseEvidence = Buffer.from('表示あり', 'utf16le').swap16().toString('hex');
    assert.match(pdf, /^%PDF-1\.7/);
    assert.match(pdf, /\/Type \/Pages .* \/Count [2-9]/);
    assert.ok(pdf.includes(japaneseEvidence));
    assert.ok(!pdf.includes('<img'));
    const xref = Number(requireDefined(/startxref\n(\d+)\n%%EOF/.exec(pdf)?.[1]));
    assert.equal(pdf.slice(xref, xref + 4), 'xref');
    const offsets = [...pdf.slice(xref).matchAll(/^(\d{10}) 00000 n /gm)].map((entry) => Number(entry[1]));
    for (const [index, offset] of offsets.entries()) {
        assert.ok(pdf.slice(offset).startsWith(`${String(index + 1)} 0 obj\n`));
    }
    for (const [, length, stream] of pdf.matchAll(/<< \/Length (\d+) >>\nstream\n([\s\S]*?)endstream/g)) {
        assert.equal(Buffer.byteLength(requireDefined(stream)), Number(length));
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
        .flatMap(([, refs]) => [...requireDefined(refs).matchAll(/(\d+) 0 R/g)].map(([, id]) => Number(id)));
    const linkObjects = [...pdf.matchAll(/(\d+) 0 obj\n<< \/Type \/Annot \/Subtype \/Link /g)].map(([, id]) => Number(id));
    assert.ok(linkObjects.length > 0);
    assert.deepEqual(annotRefs.sort((a, b) => a - b), linkObjects.sort((a, b) => a - b));
    assert.equal((pdf.match(/\/S \/URI \/URI \(/g) ?? []).length, linkObjects.length);
    // xref のオフセットが各オブジェクトを指すこと（注釈オブジェクトを含む）。
    const xref = Number(requireDefined(/startxref\n(\d+)\n%%EOF/.exec(pdf)?.[1]));
    assert.equal(pdf.slice(xref, xref + 4), 'xref');
    const offsets = [...pdf.slice(xref).matchAll(/^(\d{10}) 00000 n /gm)].map((entry) => Number(entry[1]));
    // 固定オブジェクト9個（目録・ページ一覧・フォント3・Courier・ToUnicode・FontFile2・CIDToGIDMap）+ ページ×2 + 注釈 + しおり（Outlines項目・ルート・Info）。
    const outlineObjects = [...pdf.matchAll(/\/Parent \d+ 0 R \/Dest \[/g)].length
        + (pdf.includes('/Type /Outlines') ? 1 : 0) + (pdf.includes('/Producer (Securi)') ? 1 : 0);
    const pdfPageCount = Number(requireDefined(/\/Count (\d+)/.exec(pdf)?.[1]));
    assert.equal(offsets.length, linkObjects.length + 9 + pdfPageCount * 2 + outlineObjects);
    for (const [index, offset] of offsets.entries()) {
        assert.ok(pdf.slice(offset).startsWith(`${String(index + 1)} 0 obj\n`), `object ${String(index + 1)}`);
    }
    // 注釈を足してもページ数は変わらない。legacy 8→9 ページについては、frame チェックの追加（web-score.mjs:72 の HEADER_IDS への 'frame' 追加とフィクスチャ側の追加）と採点外の区分行（a9-4、PDF 上 7 行 × 14pt = 98pt）のどちらも単独で十分で、どちらか一方を取り除くだけで 8 ページに戻る（AK149 の反実仮想で確認済み）。片方だけが主因とはいえない。
    assert.equal(Number(requireDefined(/\/Count (\d+)/.exec(pdf)?.[1])), 10);
    assert.equal([...pdf.matchAll(/\/Type \/Page\b/g)].length, 10);
    const pageObjects = (buffer) => [...buffer.matchAll(/\/Type \/Page\b/g)].length;
    const simplePdf = renderAuditPdf({ ...full, checks: selectModeChecks(full.checks, 'simple'), auditMode: 'simple' }).toString('ascii');
    const detailedPdf = renderAuditPdf({ ...full, auditMode: 'detailed' }).toString('ascii');
    assert.equal(pageObjects(simplePdf), 7); // 分野別の内訳（件数）節の追加で 5→7 ページ。 // simple 4→5 ページについては、frame チェックの取り除きでも区分行の取り除きでもページ数は変わらない（simple の PDF に区分行はない）ため、単一の原因は特定できていない。候補はモード比較表を ensure() で丸ごと次ページへ押し出す処理（web-report.mjs:824、HEAD 時から存在）とフィクスチャ側の変化の組み合わせであり、証明された単一の原因ではない（AK149）。
    assert.equal(pageObjects(detailedPdf), 10); // 分野別の内訳（件数）節の追加で 9→10 ページ。
    assert.match(simplePdf, /\/Annots \[/);
    assert.match(detailedPdf, /\/Annots \[/);
});
test('PDF link annotations mask known tokens (AKIA/JWT/Bearer) and keep [MASKED] placeholders intact (AL13 F8)', () => {
    const akia = 'AKIA' + 'IOSFODNN7EXAMPLE';
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const bearerCanary = 'canaryBearerTok777';
    const pdf = renderExecutionEvidencePdf('証跡', [{ heading: 'リンク', lines: [
                `path https://h.test/${akia} end`,
                `jwt https://h.test/cb?ref=${jwt}&ok=1 end`,
                `bearer https://h.test/cb?x=Bearer%20${bearerCanary}&ok=1 end`,
                `bearerplus https://h.test/cb?x=Bearer+${bearerCanary} end`,
            ] }]);
    const raw = pdf.toString('latin1');
    const annotations = [...raw.matchAll(/\/URI \(((?:\\.|[^\\()])*)\)/g)]
        .map(([, url]) => requireDefined(url).replace(/\\(.)/g, '$1'));
    assert.ok(annotations.length >= 4, annotations.join(' '));
    for (const secret of [akia, jwt, bearerCanary]) {
        assert.ok(!annotations.some((url) => url.includes(secret)), `annotation leaked: ${secret.slice(0, 12)}`);
    }
    // 末尾のプレースホルダの ] が URL 走査で落ちないこと。
    assert.ok(annotations.includes('https://h.test/[MASKED]'), annotations.join(' '));
    // 途中にあるプレースホルダで ] が二重にならず、続きのパラメータが残ること。
    assert.ok(annotations.includes('https://h.test/cb?ref=[MASKED]&ok=1'), annotations.join(' '));
    // 本文側で取りこぼす符号化区切りの Bearer も注釈側で伏せること。
    assert.ok(annotations.includes('https://h.test/cb?x=Bearer%20[MASKED]&ok=1'), annotations.join(' '));
    assert.ok(annotations.includes('https://h.test/cb?x=Bearer+[MASKED]'), annotations.join(' '));
});
test('audit PDF embeds the OFL Noto Sans JP subset and emits a /ToUnicode CMap that maps every F1 character code to itself, with a valid xref', () => {
    const pdfBuffer = renderAuditPdf(full);
    const pdf = pdfBuffer.toString('latin1');
    assert.match(pdf, /<< \/Type \/Font \/Subtype \/Type0 \/BaseFont \/NOTOJP\+NotoSansJP-Regular \/Encoding \/Identity-H \/DescendantFonts \[4 0 R\] \/ToUnicode 7 0 R >>/);
    assert.match(pdf, /<< \/Type \/Font \/Subtype \/CIDFontType2 \/BaseFont \/NOTOJP\+NotoSansJP-Regular \/CIDSystemInfo << \/Registry \(Adobe\) \/Ordering \(Identity\) \/Supplement 0 >> \/FontDescriptor 5 0 R \/DW 1000 \/W \[/);
    assert.match(pdf, /\/CIDToGIDMap 9 0 R >>/);
    assert.match(pdf, /<< \/Type \/FontDescriptor \/FontName \/NOTOJP\+NotoSansJP-Regular \/Flags 4 \/FontBBox \[[^\]]*\] \/ItalicAngle 0 \/Ascent -?\d+ \/Descent -?\d+ \/CapHeight -?\d+ \/StemV -?\d+ \/FontFile2 8 0 R >>/);
    // Object 8 is the embedded subset program: inflating it must reproduce
    // the vendored subset font byte for byte, and /Length1 is its raw size.
    const fontStream = /^8 0 obj\n<< \/Length (\d+) \/Length1 (\d+) \/Filter \/FlateDecode >>\nstream\n/m.exec(pdf);
    assert.ok(fontStream, 'object 8 should be the /FontFile2 stream');
    const programStart = fontStream.index + fontStream[0].length;
    const program = inflateSync(pdfBuffer.subarray(programStart, programStart + Number(fontStream[1])));
    const vendored = readFileSync(new URL('../data/fonts/NotoSansJP-Regular-subset.ttf', import.meta.url));
    assert.equal(program.length, Number(fontStream[2]));
    assert.ok(program.equals(vendored), 'embedded /FontFile2 must equal poc/data/fonts/NotoSansJP-Regular-subset.ttf');
    // Object 9 is the /CIDToGIDMap (2 bytes per BMP CID, CID = Unicode):
    // covered codepoints point at their subset GID, uncovered ones at 0.
    const mapStream = /^9 0 obj\n<< \/Length (\d+) \/Filter \/FlateDecode >>\nstream\n/m.exec(pdf);
    assert.ok(mapStream, 'object 9 should be the /CIDToGIDMap stream');
    const mapStart = mapStream.index + mapStream[0].length;
    const cidToGidMap = inflateSync(pdfBuffer.subarray(mapStart, mapStart + Number(mapStream[1])));
    assert.equal(cidToGidMap.length, 65536 * 2);
    const cidmap = JSON.parse(readFileSync(new URL('../data/fonts/cidmap.json', import.meta.url), 'utf8'));
    const glyphs = recordOf(recordOf(cidmap)['glyphs']);
    const gidOf = (codepoint) => requireDefined(cidToGidMap[codepoint * 2]) * 256 + requireDefined(cidToGidMap[codepoint * 2 + 1]);
    for (const character of ['証', '日', 'あ']) {
        const codepoint = requireDefined(character.codePointAt(0));
        assert.equal(gidOf(codepoint), recordOf(glyphs[String(codepoint)])['gid'], character);
    }
    assert.equal(gidOf(0xd83d), 0, 'uncovered CID (surrogate half) must map to .notdef');
    // /W carries the real advances that differ from the /DW 1000 default.
    const halfwidth = Object.entries(glyphs).find(([, glyph]) => isRecord(glyph) && glyph['width'] === 500);
    assert.ok(halfwidth, 'fixture map should contain a 500-width glyph');
    assert.ok(pdf.includes(`/W [`) && pdf.includes(`${halfwidth[0]} [500`), 'non-1000 advances must appear in /W');
    const toUnicode = /^7 0 obj\n<< \/Length (\d+) >>\nstream\n([\s\S]*?)endstream\nendobj$/m.exec(pdf);
    assert.ok(toUnicode, 'object 7 should be the /ToUnicode stream');
    assert.equal(Buffer.byteLength(requireDefined(toUnicode[2])), Number(toUnicode[1]));
    const cmap = requireDefined(toUnicode[2]);
    assert.match(cmap, /3 begincodespacerange\n<0000> <D7FF>\n<D800DC00> <DBFFDFFF>\n<E000> <FFFF>\nendcodespacerange/);
    const blocks = [...cmap.matchAll(/(\d+) beginbfchar\n([\s\S]*?)\nendbfchar/g)];
    const entries = new Map(blocks.flatMap(([, , block]) => [...requireDefined(block).matchAll(/<([0-9a-f]+)> <([0-9a-f]+)>/g)].map(([, src, dst]) => [src, dst])));
    // UniJIS-UTF16-H では文字コードがそのまま Unicode なので、写像は恒等でなければならない。
    for (const [src, dst] of entries)
        assert.equal(dst, src, `<${String(src)}>`);
    for (const [, count, block] of blocks) {
        assert.ok(Number(count) <= 100);
        assert.equal([...requireDefined(block).matchAll(/<[0-9a-f]+> <[0-9a-f]+>/g)].length, Number(count));
    }
    assert.ok(entries.size > 100, 'fixture should exercise more than one bfchar block');
    // 描画された F1 の文字はすべて /ToUnicode に含まれ、その逆も成り立つ。
    const f1Characters = new Set();
    for (const [, hex] of pdf.matchAll(/BT \/F1 [\d.]+ Tf(?: 2 Tr 0\.3 w)? 1 0 0 1 [\d.]+ [\d.]+ Tm <([0-9a-f]*)> Tj/g)) {
        for (const character of Buffer.from(requireDefined(hex), 'hex').swap16().toString('utf16le'))
            f1Characters.add(character);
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
    const xref = Number(requireDefined(/startxref\n(\d+)\n%%EOF/.exec(pdf)?.[1]));
    assert.equal(pdf.slice(xref, xref + 4), 'xref');
    const offsets = [...pdf.slice(xref).matchAll(/^(\d{10}) 00000 n /gm)].map((entry) => Number(entry[1]));
    for (const [index, offset] of offsets.entries()) {
        assert.ok(pdf.slice(offset).startsWith(`${String(index + 1)} 0 obj\n`), `object ${String(index + 1)}`);
    }
    assert.equal(Number(requireDefined(/\/Count (\d+)/.exec(pdf)?.[1])), 10);
    // 共有する buildPdf 経由の証跡 PDF にも /ToUnicode が付く。
    const evidence = renderExecutionEvidencePdf('証跡', [
        { heading: '見出し', lines: ['これは日本語の証跡です。'] },
    ]).toString('ascii');
    assert.match(evidence, /\/ToUnicode 7 0 R/);
    assert.ok(evidence.includes(`<${Buffer.from('証', 'utf16le').swap16().toString('hex')}> <${Buffer.from('証', 'utf16le').swap16().toString('hex')}>`));
});
test('missing embedded font assets warn once and fall back instead of failing silently (AL13 F7)', () => {
    // 本物のフォントを消さず、font 資産の無いコピーへ子プロセスで描画する。
    const tempRoot = mkdtempSync(join(tmpdir(), 'securi-font-missing-'));
    try {
        cpSync(fileURLToPath(new URL('../src', import.meta.url)), join(tempRoot, 'src'), { recursive: true });
        const script = join(tempRoot, 'run.mjs');
        writeFileSync(script, `
      import { renderExecutionEvidencePdf } from './src/web-report.mjs';
      const first = renderExecutionEvidencePdf('t', [{ heading: 'h', lines: ['hello'] }]).toString('latin1');
      const second = renderExecutionEvidencePdf('t', [{ heading: 'h', lines: ['hello again'] }]).toString('latin1');
      console.log('fallback=' + first.includes('HeiseiKakuGo') + ',' + second.includes('HeiseiKakuGo'));
    `);
        const result = spawnSync(process.execPath, [script], { encoding: 'utf8' });
        assert.equal(result.status, 0, result.stderr);
        assert.equal(result.stdout.trim(), 'fallback=true,true');
        assert.equal(result.stderr.split('PDF埋め込みフォント').length - 1, 1, result.stderr);
        assert.match(result.stderr, /非埋め込みフォントにフォールバック/);
    }
    finally {
        rmSync(tempRoot, { recursive: true, force: true });
    }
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
test('execution evidence PDF masks secrets in the decoded body, benign evidence unchanged', () => {
    const canary = 'evidenceCanaryValue99';
    const pemBody = 'evidencePemBodySecret99';
    const pdf = renderExecutionEvidencePdf('証跡 password=hunterEvidence99', [
        { heading: `checks sessionid=${canary}`, lines: [
                `Cookie: sessionid=${canary}; Path=/`,
                '-----BEGIN PRIVATE-KEY-----',
                pemBody,
                '-----END PRIVATE-KEY-----',
                'plain benign line',
            ] },
    ]);
    const text = pdfText(pdf);
    assert.ok(!text.includes(canary), text);
    assert.ok(!text.includes('hunterEvidence99'), text);
    assert.ok(!text.includes(pemBody), text);
    assert.ok(text.includes('plain benign line'), text);
    assert.ok(text.includes('[MASKED]'), text);
    const benign = pdfText(renderExecutionEvidencePdf('証跡', [
        { heading: '見出し', lines: ['これは日本語の証跡です。', 'all checks passed'] },
    ]));
    assert.ok(benign.includes('これは日本語の証跡です。'), benign);
    assert.ok(benign.includes('all checks passed'), benign);
});
test('execution evidence PDF masks PEM split across sections and prefixed session names (AK263)', () => {
    const pemBody = 'xSectionPemBodySecret263';
    const split = pdfText(renderExecutionEvidencePdf('証跡', [
        { heading: 's1', lines: ['-----BEGIN PRIVATE KEY-----'] },
        { heading: 's2', lines: [pemBody, '-----END PRIVATE KEY-----', 'benign-tail-marker'] },
    ]));
    assert.ok(!split.includes(pemBody), split);
    assert.ok(split.includes('[MASKED]'), split);
    assert.ok(split.includes('benign-tail-marker'), split);
    assert.ok(split.includes('s1') && split.includes('s2'), split);
    const jsess = 'JSESSIONIDCANARY263';
    const phpsess = 'PHPSESSIDCANARY263';
    const text = pdfText(renderExecutionEvidencePdf(`証跡 JSESSIONID=${jsess}`, [
        { heading: `h PHPSESSID=${phpsess}`, lines: [
                `Cookie: JSESSIONID=${jsess}; Path=/`,
                `Cookie: phpsessid=${phpsess}; Path=/`,
                'sessiondata=keepSessionData263',
                'token：fullWidthPdfCanary263',
            ] },
    ]));
    assert.ok(!text.includes(jsess), text);
    assert.ok(!text.includes(phpsess), text);
    assert.ok(!text.includes('fullWidthPdfCanary263'), text);
    assert.ok(text.includes('sessiondata=keepSessionData263'), text);
});
test('execution evidence PDF annotations align with body masking (AK263)', () => {
    const pdf = renderExecutionEvidencePdf('証跡', [
        { heading: 'h', lines: [
                'see https://h.test/?JSESSIONID=ANNJSESSION263 end',
                'see https://h.test/?a=1%252526token%25253DANNTRIPLESEP263 end',
                'see https://h.test/?token%25253DANNTRIPLEEQ263 end',
                'see https://user:ANNTRIPLEUI263%252540h.test/ end',
                'see https://h.test/?sessiondata=keepSessionData263 end',
            ] },
    ]);
    const raw = pdf.toString('latin1');
    const annotations = [...raw.matchAll(/\/URI \(((?:\\.|[^\\()])*)\)/g)]
        .map((m) => requireDefined(m[1]).replace(/\\(.)/g, '$1'));
    assert.ok(annotations.length > 0, 'expected link annotations');
    for (const secret of ['ANNJSESSION263', 'ANNTRIPLESEP263', 'ANNTRIPLEEQ263', 'ANNTRIPLEUI263']) {
        assert.ok(!annotations.some((url) => url.includes(secret)), `annotation leaked ${secret}: ${annotations.join(' ')}`);
    }
    assert.ok(annotations.some((url) => url.includes('sessiondata=keepSessionData263')), `sessiondata annotation should stay unmasked: ${annotations.join(' ')}`);
});
test('HTML and PDF share grade, coverage and evidence metadata', () => {
    const checks = [
        { id: 'certificate', status: 'observed', category: 'tls' },
        { id: 'redirect', status: 'observed', category: 'https' },
        { id: 'hsts', status: 'observed', category: 'headers' },
        { id: 'csp', status: 'observed', category: 'headers' },
        { id: 'nosniff', status: 'observed', category: 'headers' },
        { id: 'referrer', status: 'missing', category: 'headers' },
        { id: 'frame', status: 'observed', category: 'headers' },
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
    assert.match(html, /総合評価：B/);
    assert.doesNotMatch(html, /<svg[^>]+レーダーチャート/, 'numeric radar is not shown (letter radar rendering is follow-up work)');
    assert.match(html, /メール認証<\/strong> 未評価/);
    assert.match(html, /改善優先度 P2/);
    assert.match(html, /出典<\/dt><dd>公開応答ヘッダー/);
    for (const text of ['総合評価：', 'メール認証', '公開応答ヘッダー']) {
        assert.ok(pdf.includes(Buffer.from(text, 'utf16le').swap16().toString('hex')));
    }
    for (const text of ['P2']) {
        assert.ok(pdf.includes(Buffer.from(text, 'ascii').toString('hex')));
    }
    assert.match(pdf, /BT \/F2 24 Tf(?: 2 Tr 0\.3 w)? 1 0 0 1 [\d.]+ [\d.]+ Tm <42> Tj/);
});
test('HTML と PDF は同じ評価関数の結果（同じ表示モデル）を、同じ情報量で表示する', () => {
    const model = buildAuditReportModel(full);
    const summary = summarizeWebAudit(full);
    const modelView = model.summary;
    assert.ok(modelView);
    assert.equal(modelView.grade, summary.grade);
    assert.equal(modelView.score, null, '表示モデルは数値スコアを示さず、内部スコアは集計側に残る');
    assert.equal(summary.score, 75, '内部の集計スコアは従来どおり平均で残す');
    assert.equal(modelView.headline, '総合評価：C');
    const html = htmlText(renderAuditHtml(full));
    const pdf = pdfText(renderAuditPdf(full));
    const facts = sharedFacts(model);
    assert.ok(facts.length > 150, `比較する値が少なすぎる: ${String(facts.length)}`);
    for (const fact of facts) {
        assert.ok(html.includes(fact), `HTML にない: ${fact}`);
    }
    for (const fact of sharedFacts(model, { determinedOnly: true })) {
        assert.ok(pdf.includes(fact), `PDF にない: ${fact}`);
    }
});
test('確度の記録がない判定済み所見は HTML と PDF の両方に同じ集合で載る', () => {
    // 状態は判定済みでも evidenceLevel が unknown の所見は unknown グループに入る。
    // HTML は残余所見として載せるため、PDF の判定根拠別の一覧でも落とさない（末尾の未確認一覧とも重ねない）。
    const edge = {
        target: 'https://synthetic.example/',
        observedAt: '2026-12-12T00:00:00.000Z',
        checks: [
            { id: 'hsts', category: 'headers', title: 'HTTPS の強制（HSTS）', status: 'observed', evidenceLevel: 'unknown', observedValue: 'max-age=100' },
            { id: 'csp', category: 'headers', title: 'コンテンツ読み込みの制限（CSP）', status: 'missing' },
            { id: 'dmarc', category: 'mail', title: 'DMARC（なりすまし対策）', status: 'unconfirmed' },
        ],
    };
    const edgeReports = [edge, { ...edge, auditMode: 'detailed' }];
    for (const report of edgeReports) {
        const model = buildAuditReportModel(report);
        assert.equal(model.coverage.determined, 2);
        const html = htmlText(renderAuditHtml(report));
        const pdf = pdfText(renderAuditPdf(report));
        for (const finding of model.findings) {
            assert.ok(html.includes(finding.title), `HTML にない: ${finding.id}`);
            assert.ok(pdf.includes(finding.title), `PDF にない: ${finding.id}`);
        }
        assert.ok(pdf.includes(model.coverageLine), 'PDF にカバー率の行がない');
        assert.ok(pdf.includes('証跡ID\u3000hsts'), 'PDF の判定済み一覧に hsts の証跡がない');
        assert.match(pdf, /確認できた設定（確度の記録なし）/);
        // 未確認は確定側の見出しには載せず、末尾の一覧だけに残す。
        assert.doesNotMatch(pdf, /確認できた設定（確度の記録なし）[\s\S]*DMARC（なりすまし対策）（未確認）/);
    }
});
test('未確認は 0 点として表示せず、採点対象数・未確認数・対象外数と上限・判定不能を HTML と PDF に示す', () => {
    const html = htmlText(renderAuditHtml(full));
    const pdf = pdfText(renderAuditPdf(full));
    for (const text of [
        '採点対象 11 項目（採点 10・未確認 1・所見なし 0） ／ 総合に含む 10 項目 ／ 対象外 1 項目 ／ 採点外（参考・棚卸し） 9 項目',
        '設定を確認 10 ／ 設定なし 1 ／ 管理者による確認が必要 6 ／ 未確認 3 ／ 対象外 1',
        '混在コンテンツ：採点対象 1 項目のうち確認 0 項目（未確認 1・所見なし 0）。総合に含めず、総合等級の上限を A とします。',
        '未評価（未確認 1・所見なし 0）｜ 0 / 1 項目',
        '採点（総合に含む）',
    ]) {
        assert.ok(html.includes(text), `HTML にない: ${text}`);
        assert.ok(pdf.includes(text), `PDF にない: ${text}`);
    }
    assert.ok(html.includes('未確認のため採点から除外（0点にしない）'), 'HTML に未確認の配点注記がない');
    assert.ok(!html.includes('mixed-content 0 点') && !pdf.includes('mixed-content）\u30000 点'));
    const withheld = { ...full, checks: full.checks.filter((check) => check.category !== 'tls') };
    for (const output of [htmlText(renderAuditHtml(withheld)), pdfText(renderAuditPdf(withheld))]) {
        assert.ok(output.includes('総合評価：判定不能'));
        assert.ok(output.includes('SSL・TLS：採点対象 1 項目のうち確認 0 項目（未確認 0・所見なし 1）。必須分野に確認できた項目がないため、総合等級は判定不能です。'));
        assert.ok(!/総合評価：[SABCD]/.test(output));
    }
});
test('分野別・項目別の説明文は数値の得点を示さず等級で説明し、配点の語も出さない（AK318 F1）', () => {
    const html = htmlText(renderAuditHtml(full));
    const pdf = pdfText(renderAuditPdf(full));
    const oldProse = [
        '0点は「設定なし」',
        '設定なしは0点',
        '各項目の得点です',
        '未確認は 0 点にせず',
        '外周が100点',
        '外周 100 点',
        '評価基準と配点',
        '配点はSecuri独自',
    ];
    // 分野別・項目別の節は等級の見出しで示す（AK324/AK325 で数値説明文を撤去）。
    const rawHtml = renderAuditHtml(full);
    assert.match(rawHtml, /<h2 id="rpt-categories">分野別等級<\/h2>/, 'HTML に分野別等級の見出しがない');
    assert.match(rawHtml, /<h2 id="rpt-items">項目別判定<\/h2>/, 'HTML に項目別判定の見出しがない');
    // 表紙の基準文は PDF だけにある。
    assert.ok(pdf.includes('等級付けはSecuri独自。'), 'PDF に新しい表紙の説明文がない');
    for (const output of [html, pdf]) {
        for (const stale of oldProse)
            assert.ok(!output.includes(stale), `数値の得点を示す古い説明文が残っている: ${stale}`);
        assert.ok(output.includes('評価基準'), '評価基準の見出しがない');
        // 数値ではない件数・カバー率の表示は残る。
        assert.ok(output.includes('設定を確認 10'), '件数の表示が消えている');
    }
});
test('HTML レポートでは未確認・対象外を常時表示し、確認できた所見とカバー率は展開し、PDF の一覧は末尾に集約する', () => {
    const html = renderAuditHtml(full);
    const sectionOf = (markup, label) => markup.match(new RegExp(`<section aria-labelledby="${label}">[\\s\\S]*?(?=<section|$)`))?.[0] ?? '';
    const gaps = sectionOf(html, 'rpt-gaps');
    assert.match(gaps, /^<section aria-labelledby="rpt-gaps"><h2 id="rpt-gaps">未確認・対象外（未確認 3件・対象外 1件）<\/h2>/);
    assert.ok(!gaps.startsWith('<section aria-labelledby="rpt-gaps"><details'), '未確認・対象外が折りたたまれている');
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
    assert.ok(htmlText(html).includes('設定を確認 10 ／ 設定なし 1 ／ 管理者による確認が必要 6 ／ 未確認 3 ／ 対象外 1'));
    // 結果画面（collapsible）でも未確認・対象外の節自体は常時表示し、所見ごとの根拠だけを折りたたむ。
    const screenGaps = sectionOf(renderReportSections(buildAuditReportModel(full), { collapsible: true }), 'rpt-gaps');
    assert.match(screenGaps, /^<section aria-labelledby="rpt-gaps"><h2 id="rpt-gaps">/);
    assert.ok(screenGaps.includes('根拠・判定基準・出典（DKIM（公開鍵））'), '結果画面で所見の根拠が折りたたまれていない');
    // PDF は折りたたみに相当する要素がなく、一覧をそのまま末尾に集約する。
    const pdf = pdfText(renderAuditPdf(full));
    assert.ok(pdf.includes('未確認の項目（3件）'));
    assert.ok(pdf.includes('対象外の項目（1件）'));
    assert.ok(pdf.indexOf('未確認・対象外・診断範囲外') > pdf.indexOf('診断所見（判定根拠別）'));
});
test('結果画面は結論を先に示し、未確認・対象外を常時表示し、技術項目への移動先を折りたたみの内側に置く', () => {
    const screen = renderReportSections(buildAuditReportModel(full), { collapsible: true });
    assert.ok(screen.startsWith('<section class="rpt-overview"'), '結果画面の先頭は結論（総合評価）');
    assert.ok(screen.indexOf('id="rpt-actions"') < screen.indexOf('id="rpt-risk"'));
    assert.ok(screen.includes('<h2 id="rpt-gaps">'), '未確認・対象外の見出しが常時表示される');
    assert.ok(screen.includes('href="#rpt-gaps"'), '未確認・対象外への移動リンク');
    for (const id of ['risk', 'confirmed', 'categories', 'items', 'findings', 'products', 'advisories', 'scope', 'method']) {
        const details = `<details class="fold-section"><summary id="rpt-${id}">`;
        assert.ok(screen.includes(details), `初期状態で閉じていない技術項目: ${id}`);
        assert.ok(screen.includes(`</summary><div id="rpt-${id}-content">`), `折りたたみの内側に移動先がない: ${id}`);
        if (id !== 'items')
            assert.ok(screen.includes(`href="#rpt-${id}-content"`), `移動リンクがない: ${id}`);
    }
});
test('UI/UX batch B: priority evidence and request text stay visible in every view; status badges carry symbols', () => {
    const screen = renderReportSections(buildAuditReportModel(full), { collapsible: true });
    assert.ok(!screen.includes('class="rpt-web"'), 'summary is not limited to the web view');
    assert.ok(!screen.includes('<details class="rpt-executive">'), 'request text is not executive-only');
    assert.ok(screen.includes('data-status="'), 'status badges carry data-status for symbol encoding');
    assert.ok(screen.includes('P1 優先対応'), 'dashboard counts carry the P1 prefix');
    assert.ok(AUDIT_SUMMARY_CSS.includes('--tone: #5f6f77'), 'not-applicable tone meets AA contrast');
    assert.ok(AUDIT_SUMMARY_CSS.includes('.rpt-summary-cards { grid-template-columns: minmax(0, 1fr) }'), 'summary cards stack on narrow screens');
    assert.ok(AUDIT_SUMMARY_CSS.includes(':focus-visible'), 'standalone report CSS defines focus visibility');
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
    const internalView = internal.summary;
    assert.ok(internalView);
    assert.match(internalView.headline, /総合評価/);
    assert.equal(external.summary, null);
    assert.doesNotMatch(JSON.stringify(external), /KEV/i);
    const hidden = /KEV|総合評価|分野別等級|項目別等級|配点|\d+\s*\/\s*100/i;
    assert.doesNotMatch(htmlText(renderAuditHtml(full, { audience: 'external' })), hidden);
    assert.doesNotMatch(pdfText(renderAuditPdf(full, { audience: 'external' })), hidden);
    assert.match(htmlText(renderAuditHtml(full)), /CISA KEV/);
    assert.throws(() => buildAuditReportModel(full, { audience: 'sales' }), /audience/);
});
test('external and public reports mark unscored crawl findings as reference without leaking points (a9-4)', () => {
    const withCrawl = {
        ...full,
        auditMode: 'detailed',
        checks: [...full.checks,
            { id: 'subpage-headers', category: 'other', title: '下層ページのセキュリティヘッダー', status: 'observed', scoreable: false,
                observedValue: '下層ページも確認しました', evidence: '同一オリジンの下層ページでヘッダーを確認しました。' },
            { id: 'robots-txt', category: 'other', title: 'robots.txt の公開', status: 'missing', scoreable: false,
                observedValue: 'robots.txt はありませんでした', evidence: '取得できませんでした。' }],
    };
    const crawlCases = [
        [withCrawl, { audience: 'external' }],
        [{ ...withCrawl, publicLookup: true }, undefined],
    ];
    for (const [report, options] of crawlCases) {
        const html = htmlText(renderAuditHtml(report, options));
        const pdf = pdfText(renderAuditPdf(report, options));
        const outputs = [['HTML', html], ['PDF', pdf]];
        for (const [medium, output] of outputs) {
            assert.ok(output.includes('下層ページのセキュリティヘッダー'), `${medium} shows the crawl finding`);
            assert.ok(output.includes('採点外（参考'), `${medium} shows the reference marker`);
            assert.doesNotMatch(output, /配点/, `${medium} leaks no points label`);
            assert.doesNotMatch(output, /\d+ 点（/, `${medium} leaks no per-item points`);
            assert.doesNotMatch(output, /総合評価：[SABCD]/, `${medium} leaks no overall grade`);
        }
    }
    assert.match(htmlText(renderAuditHtml(withCrawl)), /採点（総合に含む）/, 'internal report keeps the category row');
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
    const serverSoftware = summarizeWebAudit(detections).checks.find((check) => check.id === 'server-software');
    assert.ok(serverSoftware);
    assert.equal(serverSoftware.category, 'server');
    const pdf = pdfText(renderAuditPdf(detections));
    const html = htmlText(renderAuditHtml(detections));
    for (const value of rows.flat())
        assert.ok(html.includes(value) && pdf.includes(value), value);
});
test('simple mode HTML and PDF summaries show internal total, displayed and withheld counts by category', () => {
    const displayed = selectModeChecks(full.checks, 'simple');
    const withheldCounts = {};
    for (const check of full.checks) {
        if (displayed.includes(check))
            continue;
        const category = check.category ?? 'unknown';
        withheldCounts[category] = (withheldCounts[category] ?? 0) + 1;
    }
    const withheld = Object.values(withheldCounts).reduce((sum, count) => sum + count, 0);
    const detail = Object.entries(withheldCounts).sort(([left], [right]) => left.localeCompare(right))
        .map(([category, count]) => `${category} ${String(count)} 件`).join('・');
    const line = `内部検査 ${String(full.checks.length)} 項目中 ${String(displayed.length)} 項目を表示 ／ 非表示 ${String(withheld)} 項目（${detail}）`;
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
    const projection = model.modeProjection;
    assert.ok(projection);
    assert.notEqual(projection, valid);
    assert.notEqual(projection.withheldCounts, valid.withheldCounts);
    valid.total = 999;
    valid.withheldCounts.other = 99;
    assert.equal(projection.total, 8, 'mutating the report object does not leak into the model');
    assert.equal(projection.withheldCounts['other'], 2);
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
test('診断カバー率は件数と併記して HTML・PDF に出る。分母0では % を出さず件数だけにする', () => {
    // full 実測：全21項目・対象外1・未確認3・判定済み17 → 分母20、85.0%。
    const model = buildAuditReportModel(full);
    assert.equal(model.coverage.percent, 85);
    assert.equal(model.coverage.denominator, 20);
    const ratio = '診断カバー率 85.0%（判定済み 17 ÷ 対象 20 項目）';
    assert.ok(htmlText(renderAuditHtml(full)).includes(ratio), 'HTML に件数付きカバー率');
    assert.ok(pdfText(renderAuditPdf(full)).includes(ratio), 'PDF に件数付きカバー率');
    // 全項目が対象外（分母0）：HTML・PDF とも % なし・件数のみ。非表示件数（modeProjection）とは別軸のまま。
    const allNa = {
        target: 'https://synthetic.example/',
        observedAt: '2026-12-12T01:02:03.000Z',
        checks: [
            { id: 'cookie-flags', category: 'cookies', title: 'Cookie 属性', status: 'not-applicable', scoreable: false },
            { id: 'dns-caa', category: 'dns', title: 'CAA', status: 'not-applicable', scoreable: false },
        ],
    };
    const naModel = buildAuditReportModel(allNa);
    assert.equal(naModel.coverage.percent, null);
    const countsOnly = '診断結果 2 項目 ／ 判定済み 0 項目 ／ 未確認 0 項目 ／ 対象外 2 項目';
    for (const output of [htmlText(renderAuditHtml(allNa)), pdfText(renderAuditPdf(allNa))]) {
        assert.ok(output.includes(countsOnly), '分母0でも件数は示す');
        assert.doesNotMatch(output, /診断カバー率 [\d.]+%/, '分母0では % を出さない（基準の定義文は方法節に残る）');
    }
});
test('PDF footer carries target host, JST observed date and rule version on every page', () => {
    for (const report of [
        { ...full, checks: selectModeChecks(full.checks, 'simple'), auditMode: 'simple' },
        { ...full, auditMode: 'detailed' },
    ]) {
        const pdf = renderAuditPdf(report);
        const all = pdfText(pdf);
        const pages = [...pdf.toString('latin1').matchAll(/\/Type \/Page\b/g)].length;
        // JST表記はフッターだけに出る（本文の診断日時は ISO 表記のまま）ため、ページ数と一致する。
        assert.equal(all.split('2026-12-12 10:02 JST').length - 1, pages, 'observed JST footer');
        assert.ok(all.split('synthetic.example').length - 1 >= pages, 'target host footer');
        assert.ok(all.split('公開設定評価 v3').length - 1 >= pages, 'rule version footer');
    }
});
// R19-02/R19-03/D14-02: 外部提示用モデルは等級理由と KEV の投影件数・項目を持たず、
// 未実施の一覧は検証済みの写しがある場合だけ項目名で示す。自社ホストは従来どおり。
test('external model hides grade reasons and KEV projection; not-run items are listed by name', () => {
    const projection = {
        total: full.checks.length + 2,
        displayedCount: full.checks.length,
        withheldCounts: { kev: 1, other: 1 },
        withheldItems: [
            { id: 'kev-correlation', category: 'kev', title: 'KEV照合（内部）' },
            { id: 'robots-txt', category: 'other', title: 'robots.txt の公開' },
        ],
    };
    const simple = { ...full, auditMode: 'simple', modeProjection: projection };
    const own = buildAuditReportModel(simple);
    assert.ok(own.gradeReasons.length > 0, 'own-host model keeps grade reasons');
    const ownProjection = own.modeProjection;
    assert.ok(ownProjection);
    assert.equal(ownProjection.withheldCounts['kev'], 1);
    const ownItems = ownProjection.withheldItems;
    assert.ok(ownItems);
    assert.equal(ownItems.length, 2);
    assert.equal(own.specStatusCounts['NOT_RUN'], 2);
    assert.equal(own.coverage.notRun, 2);
    const external = buildAuditReportModel(simple, { audience: 'external' });
    assert.deepEqual(external.gradeReasons, [], 'external model carries no grade reasons');
    const externalProjection = external.modeProjection;
    assert.ok(externalProjection);
    assert.equal(externalProjection.withheldCounts['kev'], undefined);
    assert.equal(externalProjection.total, full.checks.length + 1);
    const externalItems = externalProjection.withheldItems;
    assert.ok(externalItems);
    assert.deepEqual(externalItems.map((item) => item.id), ['robots-txt']);
    assert.equal(external.specStatusCounts['NOT_RUN'], 1);
    assert.equal(external.coverage.notRun, 1);
    const ownHtml = htmlText(renderAuditHtml(simple));
    const ownPdf = pdfText(renderAuditPdf(simple));
    for (const output of [ownHtml, ownPdf]) {
        assert.ok(output.includes('未実施の項目（2件）'), 'internal list heading with count');
        assert.ok(output.includes('robots.txt の公開'), 'internal list shows withheld item name');
    }
    const extHtml = htmlText(renderAuditHtml(simple, { audience: 'external' }));
    const extPdf = pdfText(renderAuditPdf(simple, { audience: 'external' }));
    for (const output of [extHtml, extPdf]) {
        assert.ok(output.includes('未実施の項目（1件）'), 'external list heading excludes KEV');
        assert.ok(output.includes('robots.txt の公開'), 'external list keeps non-KEV item name');
        assert.doesNotMatch(output, /KEV照合/, 'external list hides KEV item');
        assert.doesNotMatch(output, /kev \d+ 件/, 'external projection line hides KEV count');
        assert.ok(!output.includes(requireDefined(own.gradeReasons[0])), 'external output hides grade reasons');
    }
    const countsOnly = {
        ...full, auditMode: 'simple',
        modeProjection: { total: full.checks.length + 2, displayedCount: full.checks.length, withheldCounts: { other: 2 } },
    };
    for (const output of [htmlText(renderAuditHtml(countsOnly)), pdfText(renderAuditPdf(countsOnly))]) {
        assert.ok(output.includes('未実施の内訳：other 2 件'), 'counts-only fallback lists the category breakdown');
    }
});
