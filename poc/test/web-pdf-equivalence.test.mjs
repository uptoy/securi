import { Buffer } from 'node:buffer';
import test from 'node:test';
import assert from 'node:assert/strict';
import { renderAuditHtml, renderAuditPdf } from '../src/web-report.mjs';
import { buildAuditReportModel } from '../src/web-score.mjs';
// T10 (spec-v3 §10): the HTML report and the PDF report must be two renderings
// of the same snapshot. Earlier PDF evidence only checked the %PDF- magic and
// byte stability across runs; this test extracts the PDF text through the
// product's own /ToUnicode map and compares the target, the executed plan
// (mode label) and the counts against the HTML text.
//
// Secret masking itself happens upstream of the report model (asset scan and
// normalization), so the canaries below are planted where the model contract
// says values must not surface: fields the model never consumes (raw response,
// stack, raw Set-Cookie header, report-level credentials) and a recommendation
// that is suppressed for not-applicable findings. Neither rendering may leak
// them, in plain or hex-encoded form.
const SECRET_IN_UNMODELED_FIELDS = 'CANARYUNMODELEDSECRET999';
const SECRET_IN_SUPPRESSED_RECOMMENDATION = 'CANARYSUPPRESSEDREC888';
const SECRET_AT_REPORT_LEVEL = 'CANARYREPORTLEVELSECRET777';
const SECRET_SAMPLES = ['TOPSECRETVALUE999', 'hunter2secret', 'canarySecret99', 'supersecretvalue123'];
const NORMAL_EVIDENCE = '有効期間を確認しました。通常の証跡文です。';
const MODELED_SECRET_SAMPLES = [
    'TOPSECRETVALUE999',
    'hunter2secret',
    'canaryBearerToken777',
    'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3AAAA',
    'AKIAIOSFODNN7EXAMPLE',
    'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456',
    'URLSECRETVALUE77',
];
// Synthetic audit report (no real site was observed). Shape follows the
// `full` fixture in web-report.test.mjs / spec04-status.test.mjs.
const report = {
    target: 'https://synthetic.example/',
    observedAt: '2026-12-12T01:02:03.000Z',
    httpStatus: 200,
    durationMs: 812,
    auditMode: 'detailed',
    rawResponse: SECRET_AT_REPORT_LEVEL,
    authorization: 'Bearer ' + SECRET_AT_REPORT_LEVEL,
    checks: [
        { id: 'hsts', category: 'headers', title: 'HTTPS の強制（HSTS）', status: 'observed', field: 'strict-transport-security',
            observedValue: 'max-age=31536000 秒 / includeSubDomains: あり', evidence: '有効期間を確認しました。', source: '公開 HTTPS ルートの GET 応答',
            criterion: 'max-age が約6か月以上なら推奨範囲。', recommendation: 'HSTS を設定します。', verify: '再診断で確認します。',
            rawBody: SECRET_IN_UNMODELED_FIELDS, stack: SECRET_IN_UNMODELED_FIELDS,
            rawHeaders: { 'set-cookie': 'sid=' + SECRET_IN_UNMODELED_FIELDS } },
        { id: 'csp', category: 'headers', title: 'コンテンツ読み込みの制限（CSP）', status: 'missing', field: 'content-security-policy',
            observedValue: '応答ヘッダーにありません。', evidence: 'content-security-policy を確認できませんでした。',
            recommendation: '配信元を棚卸しし、必要な範囲に制限します。',
            sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.2' },
        { id: 'nosniff', category: 'headers', title: 'コンテンツ種別の推測を抑止', status: 'observed', observedValue: 'nosniff' },
        { id: 'referrer', category: 'headers', title: '参照元情報の送信制限', status: 'review', observedValue: 'origin',
            recommendation: 'strict-origin-when-cross-origin を指定します。' },
        { id: 'cve-correlation', category: 'cve', title: '既知の CVE 照合', status: 'review', scoreable: false,
            observedValue: 'jquery 1.12.4 → CVE-2099-10001、jquery 1.12.4 → CVE-2099-10002',
            candidates: [{ cve: 'CVE-2099-10001' }, { cve: 'CVE-2099-10002' }] },
        { id: 'dmarc', category: 'mail', title: 'DMARC（なりすまし対策）', status: 'unconfirmed', scoreable: false, observedValue: '未確認' },
        { id: 'dkim', category: 'mail', title: 'DKIM（公開鍵）', status: 'unverified', scoreable: false, observedValue: 'セレクタ未登録',
            evidence: '管理者の指定がないため、DKIM の DNS 照会は行っていません。' },
        { id: 'cookie-flags', category: 'cookies', title: '公開ルートの Cookie 属性', status: 'not-applicable', scoreable: false,
            observedValue: 'Set-Cookie 0 件', evidence: '取得した応答に Set-Cookie はありませんでした。' },
        { id: 'dns-caa', category: 'dns', title: 'CAA（証明書発行の認可）', status: 'not-applicable', scoreable: false,
            observedValue: 'CAA 0 件', evidence: '公開 DNS の CAA レコードを確認できませんでした。',
            recommendation: '改善方法に秘密 ' + SECRET_IN_SUPPRESSED_RECOMMENDATION + ' を含む文' },
    ],
};
function htmlText(html) {
    return html.replace(/<style[\s\S]*?<\/style>/g, '').replace(/<[^>]+>/g, '')
        .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
}
// Parse the product /ToUnicode CMap (bfchar identity entries) into a
// char-code -> Unicode string map, resolving the font's /ToUnicode reference
// instead of assuming an object number.
function toUnicodeMap(pdf) {
    const ref = /\/ToUnicode (\d+) 0 R/.exec(pdf);
    assert.ok(ref !== null, 'PDF should carry a /ToUnicode map');
    const refNum = ref[1];
    assert.ok(refNum !== undefined, 'PDF should carry a /ToUnicode map');
    const stream = new RegExp(`^${refNum} 0 obj\\n<< /Length (\\d+) >>\\nstream\\n([\\s\\S]*?)endstream`, 'm').exec(pdf);
    assert.ok(stream !== null, 'ToUnicode object should be a plain stream');
    const streamLen = stream[1];
    const streamBody = stream[2];
    assert.ok(streamLen !== undefined && streamBody !== undefined, 'ToUnicode object should be a plain stream');
    assert.equal(Buffer.byteLength(streamBody), Number(streamLen));
    const map = new Map();
    for (const [, block] of streamBody.matchAll(/\d+ beginbfchar\n([\s\S]*?)\nendbfchar/g)) {
        if (block === undefined)
            continue;
        for (const [, src, dst] of block.matchAll(/<([0-9a-f]+)> <([0-9a-f]+)>/g)) {
            if (src === undefined || dst === undefined)
                continue;
            let text = '';
            for (let index = 0; index < dst.length; index += 4) {
                text += String.fromCharCode(Number.parseInt(dst.slice(index, index + 4), 16));
            }
            map.set(src, text);
        }
    }
    assert.ok(map.size > 0, 'ToUnicode map should have entries');
    return map;
}
// Extract PDF text in render order. F1 (Japanese) codes are decoded through
// the /ToUnicode map above; F2 (Courier ASCII) runs are latin1, as in the
// existing pdfText helpers in web-report.test.mjs. Wrapped lines join back
// together because Tj runs are concatenated without separators.
function pdfTextViaToUnicode(buffer) {
    const pdf = Buffer.from(buffer).toString('latin1');
    const map = toUnicodeMap(pdf);
    const missing = new Set();
    const runs = [...pdf.matchAll(/BT \/(F[12]) [\d.]+ Tf(?: 2 Tr 0\.3 w)? 1 0 0 1 [\d.]+ [\d.]+ Tm <([0-9a-f]*)> Tj(?: 0 Tr)? ET/g)];
    const text = runs.map((match) => {
        const font = match[1];
        const hex = match[2];
        if (hex === undefined)
            return '';
        if (font === 'F2')
            return Buffer.from(hex, 'hex').toString('latin1');
        let out = '';
        for (let index = 0; index < hex.length; index += 4) {
            const code = hex.slice(index, index + 4);
            const decoded = map.get(code);
            if (decoded === undefined) {
                missing.add(code);
                out += String.fromCharCode(Number.parseInt(code, 16));
            }
            else {
                out += decoded;
            }
        }
        return out;
    }).join('');
    return { text, missing };
}
test('T10: HTML and PDF show the same target, plan and counts from one model, with no secret samples', () => {
    const model = buildAuditReportModel(report, { audience: 'internal' });
    // Fixture pins: 9 checks = 5 determined + 2 unknown (unconfirmed) + 2 not applicable.
    const { total, applicable, denominator, determined, unconfirmed, notApplicable } = model.coverage;
    assert.deepEqual({ total, applicable, denominator, determined, unconfirmed, notApplicable }, { total: 9, applicable: 7, denominator: 7, determined: 5, unconfirmed: 2, notApplicable: 2 });
    const percent = model.coverage.percent;
    assert.ok(percent !== null, 'coverage percent should be present');
    assert.equal(percent.toFixed(1), '71.4');
    assert.equal(model.specStatusCounts['CONFIRMED'], 1, 'scored missing CSP is the one CONFIRMED');
    assert.equal(model.specStatusCounts['UNKNOWN'], unconfirmed);
    assert.equal(model.advisories.rows.length, 2, 'two CVE candidates');
    assert.ok(model.vulnerabilityLine.includes('既知の脆弱性候補 2件'));
    assert.equal(model.mode, 'detailed');
    assert.equal(model.modeLabel, '詳細診断');
    const htmlRaw = renderAuditHtml(report, { audience: 'internal' });
    const html = htmlText(htmlRaw);
    const pdfBuffer = renderAuditPdf(report, { audience: 'internal' });
    assert.equal(Buffer.from(pdfBuffer.subarray(0, 8)).toString('ascii'), '%PDF-1.7');
    const pdfRaw = pdfBuffer.toString('latin1');
    const { text: pdf, missing } = pdfTextViaToUnicode(pdfBuffer);
    assert.deepEqual([...missing], [], 'every rendered F1 code must be in the /ToUnicode map');
    // Same snapshot, field by field: target, plan label, and every count line
    // derived from the shared model must appear verbatim in both renderings.
    // confirmed = determined / observed counts, candidate = CVE candidate
    // count, unknown = unconfirmed count, coverage = coverageLine.
    const summary = model.summary;
    assert.ok(summary !== null, 'summary should be present');
    const statusCount = (key) => {
        const card = model.statusCards.find((c) => c.key === key);
        assert.ok(card !== undefined, `status card should exist: ${key}`);
        return card.count;
    };
    const shared = [
        model.target,
        model.modeLabel,
        model.coverageLine,
        summary.countsLine,
        summary.headline,
        model.vulnerabilityLine,
        `判定済み ${String(determined)} 項目`,
        `未確認 ${String(unconfirmed)} 項目`,
        `対象外 ${String(notApplicable)} 項目`,
        `診断カバー率 ${percent.toFixed(1)}%`,
        `既知の脆弱性候補 ${String(model.advisories.rows.length)}件`,
        `CVE 候補（${String(model.advisories.rows.length)}件）`,
        `設定を確認 ${String(statusCount('observed'))}`,
        `設定なし ${String(statusCount('missing'))}`,
        `管理者による確認が必要 ${String(statusCount('review'))}`,
    ].filter(Boolean);
    assert.ok(shared.length >= 15);
    for (const value of shared) {
        assert.ok(html.includes(value), `HTML text missing: ${value}`);
        assert.ok(pdf.includes(value), `PDF text missing: ${value}`);
    }
    // The plan label is bound to its label in each rendering, not just present.
    assert.match(htmlRaw, /<dt>診断モード<\/dt><dd>詳細診断<\/dd>/);
    assert.ok(pdf.includes(`診断モード\u3000${model.modeLabel}`), 'PDF cover should bind 診断モード to the plan label');
    // The finding whose recommendation is suppressed still renders in both.
    assert.ok(html.includes('CAA（証明書発行の認可）'));
    assert.ok(pdf.includes('CAA（証明書発行の認可）'));
    // No secret sample strings in either rendering: check the HTML source, the
    // extracted HTML/PDF text, and the raw PDF in plain, UTF-16BE-hex (F1) and
    // ASCII-hex (F2) forms.
    const planted = [SECRET_IN_UNMODELED_FIELDS, SECRET_IN_SUPPRESSED_RECOMMENDATION, SECRET_AT_REPORT_LEVEL, ...SECRET_SAMPLES];
    for (const secret of planted) {
        assert.ok(!htmlRaw.includes(secret), `HTML source leaked: ${secret}`);
        assert.ok(!html.includes(secret), `HTML text leaked: ${secret}`);
        assert.ok(!pdf.includes(secret), `PDF text leaked: ${secret}`);
        assert.ok(!pdfRaw.includes(secret), `raw PDF leaked: ${secret}`);
        assert.ok(!pdfRaw.includes(Buffer.from(secret, 'utf16le').swap16().toString('hex')), `raw PDF (UTF-16 hex) leaked: ${secret}`);
        assert.ok(!pdfRaw.includes(Buffer.from(secret, 'ascii').toString('hex')), `raw PDF (ASCII hex) leaked: ${secret}`);
    }
});
test('secret-like values planted in modeled report fields are masked at the model layer in HTML and PDF', () => {
    const [apiKey, password, bearer, jwt, awsKey, githubToken, urlSecret] = MODELED_SECRET_SAMPLES;
    const modeledReport = {
        target: 'https://synthetic.example/',
        observedAt: '2026-12-12T01:02:03.000Z',
        httpStatus: 200,
        durationMs: 812,
        auditMode: 'detailed',
        checks: [
            { id: 'hsts', category: 'headers', title: 'HTTPS の強制（HSTS）', status: 'missing', field: 'strict-transport-security',
                observedValue: `api_key=${apiKey} / aws ${awsKey}`,
                evidence: `${NORMAL_EVIDENCE} password: "${password}" github ${githubToken}`,
                criterion: `基準 token=${jwt}`,
                recommendation: `Authorization: Bearer ${bearer} を使わないでください。`,
                verify: `確認 https://example.test/cb?token=${urlSecret}&ok=1`,
                sourceUrl: `https://www.rfc-editor.org/rfc/rfc9110.html?token=${urlSecret}` },
            { id: 'csp', category: 'headers', title: `コンテンツ制限 ${githubToken}`, status: 'missing',
                observedValue: '応答ヘッダーにありません。', evidence: NORMAL_EVIDENCE },
            { id: 'nosniff', category: 'headers', title: '種別の推測を抑止', status: 'observed', observedValue: 'nosniff',
                evidence: NORMAL_EVIDENCE },
        ],
    };
    const model = buildAuditReportModel(modeledReport);
    const modelJson = JSON.stringify(model);
    for (const secret of MODELED_SECRET_SAMPLES) {
        assert.ok(!modelJson.includes(secret), `model leaked: ${secret.slice(0, 12)}`);
    }
    assert.ok(modelJson.includes('[MASKED]'), 'model should carry the full-replacement placeholder');
    const hsts = model.findings.find((finding) => finding.id === 'hsts');
    assert.ok(hsts !== undefined, 'hsts finding should exist');
    assert.ok(hsts.details.some(([label, value]) => label === '判定の根拠' && value.includes(NORMAL_EVIDENCE)), 'normal evidence text must survive masking unchanged');
    const csp = model.findings.find((finding) => finding.id === 'csp');
    assert.ok(csp !== undefined, 'csp finding should exist');
    assert.ok(csp.title.includes('コンテンツ制限'), 'non-secret title text must survive masking');
    const htmlRaw = renderAuditHtml(modeledReport);
    const html = htmlText(htmlRaw);
    const pdfBuffer = renderAuditPdf(modeledReport);
    const pdfRaw = pdfBuffer.toString('latin1');
    const { text: pdf } = pdfTextViaToUnicode(pdfBuffer);
    for (const secret of MODELED_SECRET_SAMPLES) {
        assert.ok(!htmlRaw.includes(secret), `HTML source leaked: ${secret.slice(0, 12)}`);
        assert.ok(!html.includes(secret), `HTML text leaked: ${secret.slice(0, 12)}`);
        assert.ok(!pdf.includes(secret), `PDF text leaked: ${secret.slice(0, 12)}`);
        assert.ok(!pdfRaw.includes(secret), `raw PDF leaked: ${secret.slice(0, 12)}`);
        assert.ok(!pdfRaw.includes(Buffer.from(secret, 'utf16le').swap16().toString('hex')), `raw PDF (UTF-16 hex) leaked: ${secret.slice(0, 12)}`);
        assert.ok(!pdfRaw.includes(Buffer.from(secret, 'ascii').toString('hex')), `raw PDF (ASCII hex) leaked: ${secret.slice(0, 12)}`);
    }
    assert.ok(html.includes(NORMAL_EVIDENCE), 'HTML text should keep normal evidence verbatim');
    assert.ok(pdf.includes(NORMAL_EVIDENCE), 'PDF text should keep normal evidence verbatim');
    // The printed source URL becomes a link annotation; its secret query value
    // must be replaced there as well as in the body.
    assert.ok(pdfRaw.includes('/URI (https://www.rfc-editor.org/rfc/rfc9110.html?token=[MASKED])'), 'PDF link annotation should carry the masked URL');
});
test('AK263 prefixed session names and triple-encoded forms stay masked in model, PDF and annotations', () => {
    const secrets = ['JSESSCANARY263', 'PHPSESSCANARY263', 'TRIPLESEPCANARY263', 'TRIPLEEQCANARY263'];
    const report263 = {
        target: 'https://synthetic.example/',
        observedAt: '2026-12-12T01:02:03.000Z',
        httpStatus: 200,
        durationMs: 812,
        auditMode: 'detailed',
        checks: [
            { id: 'hsts', category: 'headers', title: 'HTTPS の強制（HSTS）', status: 'missing',
                evidence: 'Cookie: JSESSIONID=JSESSCANARY263; PHPSESSID=PHPSESSCANARY263',
                sourceUrl: 'https://h.test/?JSESSIONID=JSESSCANARY263' },
            { id: 'csp', category: 'headers', title: 'コンテンツ読み込みの制限（CSP）', status: 'missing',
                observedValue: 'urls: https://h.test/?a=1%252526token%25253DTRIPLESEPCANARY263 https://h.test/?token%25253DTRIPLEEQCANARY263 https://h.test/?sessiondata=keepData263',
                evidence: NORMAL_EVIDENCE,
                sourceUrl: 'https://h.test/?a=1%252526token%25253DTRIPLESEPCANARY263' },
        ],
    };
    const modelJson = JSON.stringify(buildAuditReportModel(report263));
    for (const secret of secrets) {
        assert.ok(!modelJson.includes(secret), `model leaked: ${secret}`);
    }
    assert.ok(modelJson.includes('sessiondata=keepData263'), 'model should keep benign sessiondata');
    const pdfBuffer = renderAuditPdf(report263);
    const pdfRaw = pdfBuffer.toString('latin1');
    const { text: pdf } = pdfTextViaToUnicode(pdfBuffer);
    for (const secret of secrets) {
        assert.ok(!pdf.includes(secret), `PDF text leaked: ${secret}`);
        assert.ok(!pdfRaw.includes(secret), `raw PDF leaked: ${secret}`);
        assert.ok(!pdfRaw.includes(Buffer.from(secret, 'utf16le').swap16().toString('hex')), `raw PDF (UTF-16 hex) leaked: ${secret}`);
    }
    const annotations = [...pdfRaw.matchAll(/\/URI \(((?:\\.|[^\\()])*)\)/g)]
        .flatMap((match) => {
        const uri = match[1];
        return uri === undefined ? [] : [uri.replace(/\\(.)/g, '$1')];
    });
    assert.ok(annotations.length > 0, 'PDF should carry link annotations');
    for (const secret of secrets) {
        assert.ok(!annotations.some((url) => url.includes(secret)), `annotation leaked: ${secret}`);
    }
});
test('adversarial masking forms stay masked in model, HTML, PDF text and annotations', () => {
    // Adversarial variants that bypassed plain assignment/URL masking: nested
    // JSON quoted keys, the second line of a double-quoted multiline value, a
    // bare backtick template with no separator, a bare sid cookie, userinfo
    // passwords, and percent-encoded parameter names/separators.
    const adversarialSecrets = [
        'NESTEDSECRET999',
        'CANARYSECONDLINE999',
        'CANARYBACKTICK999',
        'SIDCANARYSECRET999',
        'USERINFOSECRET999',
        'ENCNAMESECRETVALUE',
        'ENCSEPSECRETVALUE',
        'PKPARAMSECRETVALUE',
    ];
    const googleKey = 'AIza' + 'B'.repeat(35);
    const adversarialReport = {
        target: 'https://synthetic.example/',
        observedAt: '2026-12-12T01:02:03.000Z',
        httpStatus: 200,
        durationMs: 812,
        auditMode: 'detailed',
        checks: [
            { id: 'hsts', category: 'headers', title: 'HTTPS の強制（HSTS）', status: 'missing',
                observedValue: `max-age=31536000 google ${googleKey}`,
                evidence: 'password: "innocent\nCANARYSECONDLINE999\nend" nested {"auth":{"token":"NESTEDSECRET999"}}',
                recommendation: 'token `line1\nCANARYBACKTICK999\nline3` done Set-Cookie: sid=SIDCANARYSECRET999; HttpOnly',
                sourceUrl: 'https://user:USERINFOSECRET999@www.rfc-editor.org/rfc/rfc9110.html#section-1' },
            { id: 'csp', category: 'headers', title: 'コンテンツ読み込みの制限（CSP）', status: 'missing',
                observedValue: 'urls: https://example.com/cb?%74oken=ENCNAMESECRETVALUE https://example.com/cb?a=1%26token%3DENCSEPSECRETVALUE https://example.com/cb?private_key=PKPARAMSECRETVALUE',
                evidence: NORMAL_EVIDENCE },
        ],
    };
    const model = buildAuditReportModel(adversarialReport);
    const modelJson = JSON.stringify(model);
    for (const secret of [...adversarialSecrets, googleKey]) {
        assert.ok(!modelJson.includes(secret), `model leaked: ${secret.slice(0, 12)}`);
    }
    assert.ok(!modelJson.includes('AIza********'), 'model must not carry the Google key head form');
    assert.ok(modelJson.includes('[MASKED]'), 'model should carry the full-replacement placeholder');
    assert.ok(modelJson.includes('max-age=31536000'), 'normal HSTS evidence must survive masking');
    const htmlRaw = renderAuditHtml(adversarialReport);
    const html = htmlText(htmlRaw);
    const pdfBuffer = renderAuditPdf(adversarialReport);
    const pdfRaw = pdfBuffer.toString('latin1');
    const { text: pdf } = pdfTextViaToUnicode(pdfBuffer);
    for (const secret of [...adversarialSecrets, googleKey]) {
        assert.ok(!htmlRaw.includes(secret), `HTML source leaked: ${secret.slice(0, 12)}`);
        assert.ok(!html.includes(secret), `HTML text leaked: ${secret.slice(0, 12)}`);
        assert.ok(!pdf.includes(secret), `PDF text leaked: ${secret.slice(0, 12)}`);
        assert.ok(!pdfRaw.includes(secret), `raw PDF leaked: ${secret.slice(0, 12)}`);
        assert.ok(!pdfRaw.includes(Buffer.from(secret, 'utf16le').swap16().toString('hex')), `raw PDF (UTF-16 hex) leaked: ${secret.slice(0, 12)}`);
        assert.ok(!pdfRaw.includes(Buffer.from(secret, 'ascii').toString('hex')), `raw PDF (ASCII hex) leaked: ${secret.slice(0, 12)}`);
    }
    // Link annotations get their own masking pass: encoded names/separators
    // and userinfo passwords must not survive there either.
    const annotations = [...pdfRaw.matchAll(/\/URI \(((?:\\.|[^\\()])*)\)/g)]
        .flatMap((match) => {
        const uri = match[1];
        return uri === undefined ? [] : [uri.replace(/\\(.)/g, '$1')];
    });
    assert.ok(annotations.length > 0, 'PDF should carry link annotations');
    for (const secret of [...adversarialSecrets, googleKey]) {
        assert.ok(!annotations.some((url) => url.includes(secret)), `annotation leaked: ${secret.slice(0, 12)}`);
    }
    assert.ok(annotations.includes('https://user:[MASKED]@www.rfc-editor.org/rfc/rfc9110.html#section-1'), 'userinfo password should be masked in the annotation');
    assert.ok(html.includes(NORMAL_EVIDENCE), 'HTML text should keep normal evidence verbatim');
    assert.ok(pdf.includes(NORMAL_EVIDENCE), 'PDF text should keep normal evidence verbatim');
});
