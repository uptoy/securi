import { getOwnTarget } from '../src/own-host.mjs';
// 所有：A5（診断精度）。分類の誤り、統合の反例（別の問題を統合しない）、ツールをまたぐ統合、深刻度、再現性、KEV（fixture のみ）。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { classifyText, classifyParts, classifyFromCwe, makeFinding, dedupe, sortFindings, normalizeSeverity, isKnownSeverity, redact, summarize, markKev, CONFIDENCE, normalizeZap, normalizeWapiti, normalizeNuclei, normalizeTrivy, normalizeTestssl, } from '../src/normalize.mjs';
import { parseKev, loadKev, loadKevIds, refreshKev, KEV_FEED_URL } from '../src/kev.mjs';
function required(value, message) {
    if (value === undefined || value === null)
        throw new Error(message);
    return value;
}
const f = (over) => makeFinding({ tool: 'zap', mode: 'detail', severity: 'medium', target: 'http://127.0.0.1:3000/', title: 'x', category: 'web-other', ...over });
// ---- 分類 ----
test('「Database SQL?」は SQL の語だけでは sqli にしない', () => {
    assert.equal(classifyText('Database SQL?.'), 'web-other');
});
test('NoSQL の注入は sqli として統合しない（別の問題）', () => {
    assert.equal(classifyText('NoSQL Injection'), 'nosqli');
    assert.equal(classifyText('SQL Injection - SQLite'), 'sqli');
});
test('SQL のエラー表示は注入ではなく情報漏えい', () => {
    assert.equal(classifyText('SQL error message disclosure'), 'info-leak');
});
test('X-XSS-Protection は xss ではなくヘッダ', () => {
    assert.equal(classifyText('Web Browser XSS Protection Not Enabled'), 'header:xss-protection');
    assert.equal(classifyText('X-XSS-Protection header missing'), 'header:xss-protection');
});
test('CSRF の正式名（Cross-Site Request Forgery）は csrf', () => {
    assert.equal(classifyText('Cross-Site Request Forgery'), 'csrf');
});
test('空白区切りのヘッダ名も拾う（ZAP の表記）', () => {
    assert.equal(classifyText('Permissions Policy Header Not Set'), 'header:permissions');
    assert.equal(classifyText('Strict Transport Security Header Not Set'), 'header:hsts');
    assert.equal(classifyText('Referrer Policy Header Not Set'), 'header:referrer');
});
test('クロスオリジン系のヘッダは、ヘッダごとに分ける（同じ header:other にしない）', () => {
    assert.equal(classifyText('Cross-Origin-Embedder-Policy'), 'header:coep');
    assert.equal(classifyText('cross-origin-opener-policy'), 'header:coop');
    assert.equal(classifyText('cross-origin-resource-policy'), 'header:corp');
    assert.equal(classifyText('x-permitted-cross-domain-policies'), 'header:xpcdp');
});
test('Nuclei の「HTTP Missing Security Headers」は一致箇所の名前でヘッダを分ける', () => {
    const tags = ['misconfig', 'headers', 'generic', 'vuln'];
    assert.equal(classifyParts({ title: 'HTTP Missing Security Headers', extra: 'http-missing-security-headers cross-origin-embedder-policy', tags }), 'header:coep');
    assert.equal(classifyParts({ title: 'HTTP Missing Security Headers', extra: 'http-missing-security-headers content-security-policy', tags }), 'header:csp');
});
test('略語の COEP・COOP・CORP は、クロスオリジンの語句が無ければヘッダにしない（Microsoft Corp など）', () => {
    assert.equal(classifyText('Microsoft Corp IIS'), 'web-other');
    assert.equal(classifyText('Oracle Corp'), 'web-other');
});
test('ヘッダ名が特定できない欠落は header:other', () => {
    assert.equal(classifyText('Cache-Control Header Not Set'), 'header:other');
    assert.equal(classifyText('Sec-Fetch-Dest Header is Missing'), 'header:other');
});
test('Cookie の指摘は分類名 cookie（属性による分けは統合の鍵で行う）', () => {
    assert.equal(classifyText('Cookie No HttpOnly Flag'), 'cookie');
    assert.equal(classifyText('Cookie Without Secure Flag'), 'cookie');
    assert.equal(classifyText('Cookie Without SameSite Attribute'), 'cookie');
});
test('version は開示の語と並ぶときだけ情報漏えいにする', () => {
    assert.equal(classifyText('Redirect to a versioned path'), 'web-other');
    assert.equal(classifyText('Server Version Disclosure'), 'info-leak');
    assert.equal(classifyText('Retrieved x-aspnet-version header'), 'info-leak');
});
test('版の範囲による既知の脆弱性の主張は古い部品として分類し、XSS と統合しない', () => {
    const text = 'JAMon - Java Application Monitor Admin interface identified. Versions 2.7 and earlier contain XSS vulnerabilities.';
    assert.equal(classifyText(text), 'outdated-component');
});
test('タグに xss が付く検出テンプレートは、名前を優先して xss にしない', () => {
    const tags = ['miscellaneous', 'xss', 'misc', 'vuln'];
    assert.equal(classifyParts({ title: 'Add DOM EventListener - Detection', extra: 'addeventlistener-detect', tags }), 'info-leak');
});
test('タグだけで分かる技術検出（tech、discovery）は情報漏えい', () => {
    assert.equal(classifyParts({ title: 'OWASP Juice Shop', extra: 'owasp-juice-shop-detect', tags: ['tech', 'owasp', 'discovery'] }), 'info-leak');
    assert.equal(classifyParts({ title: 'Some Template', extra: '', tags: ['tech'] }), 'info-leak');
    assert.equal(classifyParts({ title: 'Some Template', extra: '', tags: [] }), 'web-other');
});
test('CWE 番号から分類する（文字列の入力も受け付ける。未知の番号は null）', () => {
    assert.equal(classifyFromCwe('79'), 'xss');
    assert.equal(classifyFromCwe(89), 'sqli');
    assert.equal(classifyFromCwe('1004'), 'cookie');
    assert.equal(classifyFromCwe('999999'), null);
    assert.equal(classifyFromCwe('constructor'), null);
});
// ---- 秘密の伏せ字 ----
test('Authorization の値は、スキーム語（Bearer）の後も伏せる', () => {
    const out = redact('Authorization: Bearer abc.def');
    assert.equal(out, 'Authorization: Bearer [redacted]');
    assert.equal(out.includes('abc'), false);
});
test('Cookie は「名前=値」の値だけを伏せ、名前は残す（「;」で続く組も伏せる）', () => {
    const out = redact('Cookie: a=1; b=2');
    assert.equal(out, 'Cookie: a=[redacted]; b=[redacted]');
    assert.equal(out.includes('=1'), false);
    assert.equal(out.includes('=2'), false);
});
test('名前だけの Cookie 証拠は変えない（件数と信頼度の注記も残す）', () => {
    assert.equal(redact('[param: token] Set-Cookie: token（件数 4、ZAP の信頼度 2（中））'), '[param: token] Set-Cookie: token（件数 4、ZAP の信頼度 2（中））');
});
test('ZAP の Cookie の指摘は、証拠の注記（信頼度と件数）を失わない', () => {
    const bare = required(normalizeZap({
        '@version': '2.17.1',
        site: [{ '@name': 'http://127.0.0.1:3000', alerts: [{ name: 'Cookie No HttpOnly Flag', riskcode: '1', confidence: '2', count: 4, cweid: '1004', instances: [{ uri: 'http://127.0.0.1:3000/', param: 'token', evidence: 'Set-Cookie: token' }] }] }],
    }, SCAN_META)[0], 'ZAP Cookie の指摘がありません');
    assert.match(bare.evidence, /信頼度 2/);
    assert.match(bare.evidence, /件数 4/);
    assert.match(bare.evidence, /\[param: token\]/);
    const pair = required(normalizeZap({
        '@version': '2.17.1',
        site: [{ '@name': 'http://127.0.0.1:3000', alerts: [{ name: 'Cookie No HttpOnly Flag', riskcode: '1', confidence: '2', count: 1, cweid: '1004', instances: [{ uri: 'http://127.0.0.1:3000/', param: 'sid', evidence: 'Set-Cookie: sid=abc123; Path=/' }] }] }],
    }, SCAN_META)[0], 'ZAP Cookie（値あり）の指摘がありません');
    assert.equal(pair.evidence.includes('abc123'), false);
    assert.match(pair.evidence, /信頼度 2/);
});
test('Set-Cookie も伏せる', () => {
    const out = redact('Set-Cookie: sid=secret; Path=/');
    assert.equal(out.includes('secret'), false);
    assert.match(out, /\[redacted\]/);
});
test('正規形の PEM（RSA PRIVATE KEY）は本文まで伏せる', () => {
    const body1 = 'MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQ';
    const body2 = 'Dyn2Z0vW8xYz0123456789abcdefABCDEF+/0123456789abcd';
    const pem = `-----BEGIN RSA PRIVATE KEY-----\n${body1}\n${body2}\n-----END RSA PRIVATE KEY-----`;
    const out = redact(`head\n${pem}\ntail`);
    assert.equal(out, 'head\n[redacted]\ntail');
    assert.equal(out.includes(body1), false);
    assert.equal(out.includes(body2), false);
    assert.equal(out.includes('PRIVATE KEY'), false);
});
test('短い本文行だけの PEM も伏せる（1 行に潰れた形も）', () => {
    const shortLine = 'aB3dEf7hIjKl';
    const lastLine = 'xY9==';
    const pem = `-----BEGIN PRIVATE KEY-----\n${shortLine}\n${lastLine}\n-----END PRIVATE KEY-----`;
    const out = redact(pem);
    assert.equal(out, '[redacted]');
    assert.equal(out.includes(shortLine), false);
    assert.equal(out.includes(lastLine), false);
    assert.equal(redact(`-----BEGIN PRIVATE KEY----- ${shortLine} -----END PRIVATE KEY-----`), '[redacted]');
});
test('数字だけの本文行も伏せる（ブロック外の数字は残す）', () => {
    const digitsLine = '0123456789012345678901234567890123456789';
    const pem = `-----BEGIN PRIVATE KEY-----\n${digitsLine}\n-----END PRIVATE KEY-----`;
    const out = redact(pem);
    assert.equal(out, '[redacted]');
    assert.equal(out.includes(digitsLine), false);
    assert.equal(redact(`rows ${digitsLine}`), `rows ${digitsLine}`);
});
test('良性の CERTIFICATE ブロックは変えない', () => {
    const cert = '-----BEGIN CERTIFICATE-----\nQUJDREVGR0hJSg==\n-----END CERTIFICATE-----';
    assert.equal(redact(cert), cert);
    assert.equal(redact(`head\n${cert}\ntail`), `head\n${cert}\ntail`);
});
test('END の無い BEGIN は終端まで伏せる。BEGIN の密集でも出力は決定的（線形スキャン）', () => {
    assert.equal(redact('prefix -----BEGIN PRIVATE KEY----- sqr3t-body tail'), 'prefix [redacted]');
    const denseNoLabel = 'BEGIN '.repeat(20000);
    assert.equal(redact(denseNoLabel), denseNoLabel);
    assert.equal(redact(`${'BEGIN '.repeat(20000)}PRIVATE KEY leaked-body`), '[redacted]');
});
// AL80（AL59条件）: normalize 経路も web-assets の AL39/AL66 拡張へ同等化する。
// NBSP 等の Unicode 空白（BEGIN 直後・接頭辞直後・PRIVATE/KEY 区切り）と
// 英数字に挟まれた単一 '-'・'_' の接頭辞単語（FOO-BAR / FOO_BAR）の変種を伏せる。
test('NBSP・Unicode空白とハイフン/アンダースコア接頭辞単語のPEM変種は本文まで伏せる', () => {
    const canary = 'pemVariantCanaryAL80';
    const variants = [
        `before-----BEGIN\u00A0PRIVATE KEY-----\n${canary}\n-----END\u00A0PRIVATE KEY-----after`,
        `before-----BEGIN PRIVATE\u00A0KEY-----\n${canary}\n-----END PRIVATE\u00A0KEY-----after`,
        `before-----BEGIN FOO\u00A0PRIVATE KEY-----\n${canary}\n-----END FOO\u00A0PRIVATE KEY-----after`,
        `before-----BEGIN\u2003PRIVATE KEY-----\n${canary}\n-----END\u2003PRIVATE KEY-----after`,
        `before-----BEGIN PRIVATE\u3000KEY-----\n${canary}\n-----END PRIVATE\u3000KEY-----after`,
        `before-----BEGIN\u000BPRIVATE KEY-----\n${canary}\n-----END\u000BPRIVATE KEY-----after`,
        `before-----BEGIN FOO-BAR PRIVATE KEY-----\n${canary}\n-----END FOO-BAR PRIVATE KEY-----after`,
        `before-----BEGIN FOO_BAR PRIVATE KEY-----\n${canary}\n-----END FOO_BAR PRIVATE KEY-----after`,
        `before-----BEGIN\u00A0FOO-BAR\u00A0PRIVATE\u00A0KEY-----\n${canary}\n-----END\u00A0FOO-BAR\u00A0PRIVATE\u00A0KEY-----after`,
        `before-----begin foo-bar private key-----\n${canary}\n-----end foo-bar private key-----after`,
    ];
    for (const input of variants) {
        const out = redact(input);
        assert.equal(out, 'before[redacted]after', out);
        assert.equal(out.includes(canary), false, out);
    }
    // dangling（END なし）変種も終端まで伏せる（fail-closed）。
    assert.equal(redact(`before-----BEGIN\u00A0PRIVATE KEY-----\n${canary}\ntail`), 'before[redacted]');
    assert.equal(redact(`before-----BEGIN FOO-BAR PRIVATE KEY-----\n${canary}`), 'before[redacted]');
    assert.equal(redact(`before-----BEGIN FOO_BAR PRIVATE KEY-----\n${canary}tail`), 'before[redacted]');
    assert.equal(redact(`before-----BEGIN\u00A0FOO-BAR\u00A0PRIVATE\u00A0KEY-----\n${canary}`), 'before[redacted]');
});
test('NBSP・接頭辞単語の良性PEM様テキストとダッシュ連なりは変えない', () => {
    const canary = 'pemVariantCanaryAL80';
    const benign = [
        '-----BEGIN\u00A0CERTIFICATE-----\nMIIBfakecertdata\n-----END\u00A0CERTIFICATE-----',
        '-----BEGIN FOO-BAR CERTIFICATE-----\nMIIBfakecertdata\n-----END FOO-BAR CERTIFICATE-----\nthe PRIVATE KEY label is documented',
        `before-----BEGIN\u00A0PRIVATE KEYS-----\n${canary}\n-----END\u00A0PRIVATE KEYS-----after`,
        `before-----BEGIN FOO-BAR PRIVATE KEYS-----\n${canary}\n-----END FOO-BAR PRIVATE KEYS-----after`,
        'the PRIVATE\u00A0KEY label is documented here',
        // ダッシュの連なりはブレイカーのまま（CERTIFICATE 保護と同じ規則）。
        `before-----BEGIN FOO--BAR PRIVATE KEY-----\n${canary}\n-----END FOO--BAR PRIVATE KEY-----after`,
    ];
    for (const input of benign) {
        assert.equal(redact(input), input, input);
    }
});
// U+205F（中間スペース）と U+FEFF（BOM）も見出し空白として扱い、
// BEGIN 直後・接頭辞直後・PRIVATE/KEY 区切りの各位置で伏せる。
test('U+205F と U+FEFF の見出し空白のPEM変種は本文まで伏せる', () => {
    const canary = 'pemVariantCanaryAL80';
    const variants = [
        `before-----BEGIN\u205FPRIVATE KEY-----\n${canary}\n-----END\u205FPRIVATE KEY-----after`,
        `before-----BEGIN PRIVATE\u205FKEY-----\n${canary}\n-----END PRIVATE\u205FKEY-----after`,
        `before-----BEGIN FOO\u205FPRIVATE KEY-----\n${canary}\n-----END FOO\u205FPRIVATE KEY-----after`,
        `before-----BEGIN\uFEFFPRIVATE KEY-----\n${canary}\n-----END\uFEFFPRIVATE KEY-----after`,
        `before-----BEGIN PRIVATE\uFEFFKEY-----\n${canary}\n-----END PRIVATE\uFEFFKEY-----after`,
        `before-----BEGIN FOO\uFEFFPRIVATE KEY-----\n${canary}\n-----END FOO\uFEFFPRIVATE KEY-----after`,
    ];
    for (const input of variants) {
        const out = redact(input);
        assert.equal(out, 'before[redacted]after', out);
        assert.equal(out.includes(canary), false, out);
    }
    assert.equal(redact(`before-----BEGIN\u205FPRIVATE KEY-----\n${canary}\ntail`), 'before[redacted]');
    assert.equal(redact(`before-----BEGIN\uFEFFPRIVATE KEY-----\n${canary}\ntail`), 'before[redacted]');
});
// 数字に挟まれた単一 '-'・'_' の接頭辞単語（A1-BAR 等）はブレイカーにしない。
// 数字を英数字とみなさなければ接頭辞の途中で見出しが切れてしまう。
test('数字に挟まれたハイフン/アンダースコアの接頭辞単語のPEM変種は本文まで伏せる', () => {
    const canary = 'pemVariantCanaryAL80';
    const variants = [
        `before-----BEGIN A1-BAR PRIVATE KEY-----\n${canary}\n-----END A1-BAR PRIVATE KEY-----after`,
        `before-----BEGIN FOO-1BAR PRIVATE KEY-----\n${canary}\n-----END FOO-1BAR PRIVATE KEY-----after`,
        `before-----BEGIN A1_BAR PRIVATE KEY-----\n${canary}\n-----END A1_BAR PRIVATE KEY-----after`,
        `before-----BEGIN FOO_1BAR PRIVATE KEY-----\n${canary}\n-----END FOO_1BAR PRIVATE KEY-----after`,
    ];
    for (const input of variants) {
        const out = redact(input);
        assert.equal(out, 'before[redacted]after', out);
        assert.equal(out.includes(canary), false, out);
    }
    assert.equal(redact(`before-----BEGIN A1-BAR PRIVATE KEY-----\n${canary}`), 'before[redacted]');
});
test('NBSP・FOO-BAR 変種の密集BEGINでも線形時間で決定的（AL80）', () => {
    const canary = 'pemVariantCanaryAL80';
    const denseCases = [
        ['-----BEGIN\u00A0PRIVATE KEY-----'.repeat(20000), '[redacted]'],
        ['-----BEGIN FOO-BAR PRIVATE KEY-----'.repeat(20000), '[redacted]'],
        ['BEGIN\u00A0'.repeat(20000), 'BEGIN\u00A0'.repeat(20000)],
        ['BEGIN FOO-BAR '.repeat(10000), 'BEGIN FOO-BAR '.repeat(10000)],
        [`BEGIN ${'FOO-BAR\u00A0'.repeat(5000)}PRIVATE KEY\n${canary}`, '[redacted]'],
    ];
    for (const [input, expected] of denseCases) {
        const start = performance.now();
        const out = redact(input);
        const elapsedMs = performance.now() - start;
        assert.ok(elapsedMs < 1000, `elapsed=${String(elapsedMs)}ms`);
        assert.equal(out, expected);
        assert.equal(out.includes(canary), false);
    }
});
// ---- 統合の反例：別の問題を統合しない ----
test('同じパスの別のヘッダ欠落（COEP と COOP）は別の指摘のまま', () => {
    const out = dedupe([
        f({ tool: 'nuclei', category: 'header:coep', title: 'HTTP Missing Security Headers' }),
        f({ tool: 'nuclei', category: 'header:coop', title: 'HTTP Missing Security Headers' }),
    ]);
    assert.equal(out.length, 2);
});
test('同じパスの技術検出（別の技術）は別の指摘のまま', () => {
    const out = dedupe([
        f({ tool: 'nuclei', category: 'info-leak', title: 'FingerprintHub Technology Fingerprint' }),
        f({ tool: 'nuclei', category: 'info-leak', title: 'Wappalyzer Technology Detection' }),
    ]);
    assert.equal(out.length, 2);
});
test('Cookie の別の属性（HttpOnly と Secure）は別の指摘のまま', () => {
    const out = dedupe([
        f({ tool: 'zap', category: 'cookie', title: 'Cookie No HttpOnly Flag' }),
        f({ tool: 'wapiti', category: 'cookie', title: 'Cookie Without Secure Flag' }),
    ]);
    assert.equal(out.length, 2);
});
test('Cookie の同じ属性は、ツールをまたいで一つにまとめる', () => {
    const out = dedupe([
        f({ tool: 'zap', category: 'cookie', title: 'Cookie No HttpOnly Flag' }),
        f({ tool: 'wapiti', category: 'cookie', title: 'HttpOnly Flag' }),
    ]);
    assert.equal(out.length, 1);
    assert.deepEqual(required(out[0], 'Cookie の統合結果がありません').sources, ['wapiti', 'zap']);
});
test('Cookie の属性はタイトルに無ければ証拠の文面で決め、それでも決まらなければ別々に残す', () => {
    const differentFlags = dedupe([
        f({ tool: 'wapiti', category: 'cookie', title: 'Cookie flags', evidence: 'HttpOnly is missing' }),
        f({ tool: 'wapiti', category: 'cookie', title: 'Cookie flags', evidence: 'Secure is missing' }),
    ]);
    assert.equal(differentFlags.length, 2);
    const undetermined = dedupe([
        f({ tool: 'wapiti', category: 'cookie', title: 'Cookie check A', evidence: 'x' }),
        f({ tool: 'wapiti', category: 'cookie', title: 'Cookie check B', evidence: 'y' }),
    ]);
    assert.equal(undetermined.length, 2);
});
test('CVE が無い依存関係（GHSA のみ）は、同じ対象ファイルの中でも別々の指摘', () => {
    const out = dedupe([
        makeFinding({ tool: 'trivy', category: 'dependency', target: 'package-lock.json', title: 'lodash 4.17.0: GHSA-aaaa-1111', severity: 'high' }),
        makeFinding({ tool: 'trivy', category: 'dependency', target: 'package-lock.json', title: 'minimist 1.2.0: GHSA-bbbb-2222', severity: 'high' }),
    ]);
    assert.equal(out.length, 2);
});
test('同じ CVE でも別の部品なら統合しない', () => {
    const out = dedupe([
        makeFinding({ tool: 'trivy', category: 'dependency', target: 'package-lock.json', title: 'example 1.0.0: CVE-2024-0001', cve: ['CVE-2024-0001'] }),
        makeFinding({ tool: 'trivy', category: 'dependency', target: 'package-lock.json', title: 'other 2.0.0: CVE-2024-0001', cve: ['CVE-2024-0001'] }),
    ]);
    assert.equal(out.length, 2);
});
test('同じ CVE・同じ部品は、ツールをまたいで統合する', () => {
    const out = dedupe([
        makeFinding({ tool: 'trivy', category: 'dependency', target: 'package-lock.json', title: 'jquery 1.6.1: CVE-2011-4969', cve: ['CVE-2011-4969'] }),
        makeFinding({ tool: 'retire', category: 'js-lib', target: 'https://example.test/main.js', title: 'jquery 1.6.1', cve: ['CVE-2011-4969'] }),
    ]);
    assert.equal(out.length, 1);
    assert.deepEqual(required(out[0], 'CVE の統合結果がありません').sources, ['retire', 'trivy']);
});
test('XSS は別のパラメータなら別の指摘、同じパラメータなら統合する', () => {
    const diffParam = dedupe([
        f({ tool: 'zap', category: 'xss', title: 'XSS a', target: 'http://127.0.0.1:3000/search?q=x' }),
        f({ tool: 'zap', category: 'xss', title: 'XSS b', target: 'http://127.0.0.1:3000/search?id=1' }),
    ]);
    assert.equal(diffParam.length, 2);
    const sameParam = dedupe([
        f({ tool: 'zap', category: 'xss', title: 'XSS a', target: 'http://127.0.0.1:3000/search?q=x' }),
        f({ tool: 'wapiti', category: 'xss', title: 'XSS b', target: 'http://127.0.0.1:3000/search?q=' }),
    ]);
    assert.equal(sameParam.length, 1);
});
const SCAN_META = { mode: 'detail', version: 'test', target: 'http://127.0.0.1:3000/' };
// 実データと同じ形のツール出力を、そのまま正規化する（makeFinding を直接使わない）。
function zapSqli(uri, param) {
    return normalizeZap({
        '@version': '2.17.1',
        site: [{ '@name': 'http://127.0.0.1:3000', alerts: [{ name: 'SQL Injection', riskcode: '3', confidence: '2', count: 1, cweid: '89', instances: [{ uri, param, evidence: 'x' }] }] }],
    }, SCAN_META);
}
function wapitiSqli(parameter) {
    return normalizeWapiti({
        infos: { target: 'http://127.0.0.1:3000/', version: 'Wapiti 3.2.3' },
        vulnerabilities: {
            'SQL Injection': [{ module: 'sql', info: 'SQL Injection (DBMS: SQLite)', level: 4, path: '/rest/products/search', parameter, http_request: 'GET /rest/products/search?q= HTTP/1.1' }],
        },
    }, SCAN_META);
}
test('実データと同じ形：ZAP（URL に問い合わせを含む）と Wapiti（パスとパラメータ名に分ける）の同じ SQL 注入は一つにまとめる', () => {
    const out = dedupe([...zapSqli('http://127.0.0.1:3000/rest/products/search?q=', 'q'), ...wapitiSqli('q')]);
    assert.equal(out.length, 1);
    assert.deepEqual(required(out[0], 'SQL 注入の統合結果がありません').sources, ['wapiti', 'zap']);
});
test('実データと同じ形：同じ経路でもパラメータが違えば、別の SQL 注入として残す', () => {
    const out = dedupe([...zapSqli('http://127.0.0.1:3000/rest/products/search?q=', 'q'), ...wapitiSqli('id')]);
    assert.equal(out.length, 2);
});
test('ヘッダの欠落は問い合わせに依らず統合する（ヘッダは URL の問い合わせの性質ではない）', () => {
    const out = dedupe([
        f({ tool: 'zap', category: 'header:csp', target: 'http://127.0.0.1:3000/?a=1', title: 'CSP' }),
        f({ tool: 'wapiti', category: 'header:csp', target: 'http://127.0.0.1:3000/', title: 'CSP config' }),
    ]);
    assert.equal(out.length, 1);
});
test('注入の欄は、[param: X] の印を優先し、無ければ問い合わせのキーで比べる（ツールをまたいで統合）', () => {
    const out = dedupe([
        f({ tool: 'zap', category: 'xss', title: 'XSS a', target: 'http://127.0.0.1:3000/search?q=x', evidence: '[param: q] <script>' }),
        f({ tool: 'nuclei', category: 'xss', title: 'XSS b', target: 'http://127.0.0.1:3000/search?q=%22' }),
    ]);
    assert.equal(out.length, 1);
});
test('Juice Shop の経路（#/ の後）は別の経路として分ける', () => {
    const out = dedupe([
        f({ tool: 'zap', category: 'xss', title: 'XSS a', target: 'http://127.0.0.1:3000/#/login' }),
        f({ tool: 'zap', category: 'xss', title: 'XSS a', target: 'http://127.0.0.1:3000/#/search?q=x' }),
    ]);
    assert.equal(out.length, 2);
});
test('NoSQL と SQL は、同じパスでも別の指摘のまま', () => {
    const out = dedupe([
        f({ tool: 'zap', category: classifyText('NoSQL Injection'), title: 'NoSQL Injection' }),
        f({ tool: 'wapiti', category: classifyText('SQL Injection'), title: 'SQL Injection' }),
    ]);
    assert.equal(out.length, 2);
});
test('日本語だけのタイトルも、正規化で空になって統合されることはない', () => {
    const out = dedupe([
        f({ tool: 'zap', category: 'info-leak', title: '情報漏えい A' }),
        f({ tool: 'zap', category: 'info-leak', title: '情報漏えい B' }),
    ]);
    assert.equal(out.length, 2);
});
// ---- ツールをまたぐ統合（同じ問題は一つにする） ----
test('CSP の欠落は ZAP と Nuclei で一つにまとめ、深刻度は最大（medium）', () => {
    const out = dedupe([
        f({ tool: 'nuclei', severity: 'info', category: 'header:csp', target: 'http://127.0.0.1:3000', title: 'HTTP Missing Security Headers' }),
        f({ tool: 'zap', severity: 'medium', category: 'header:csp', target: 'http://127.0.0.1:3000/', title: 'Content Security Policy (CSP) Header Not Set' }),
    ]);
    assert.equal(out.length, 1);
    assert.equal(required(out[0], 'CSP の統合結果がありません').severity, 'medium');
    assert.deepEqual(required(out[0], 'CSP の統合結果がありません').sources, ['nuclei', 'zap']);
});
// ---- 深刻度の対応 ----
test('ZAP の riskcode 0〜3 は info〜high に写る', () => {
    const alerts = ['0', '1', '2', '3'].map((riskcode, i) => ({ name: `alert ${String(i)}`, riskcode, instances: [{ uri: `http://127.0.0.1:3000/${String(i)}` }] }));
    const out = normalizeZap({ '@version': '2.17.1', site: [{ '@name': 'http://127.0.0.1:3000', alerts }] }, { mode: 'detail', version: 'test' });
    assert.deepEqual(out.map((x) => x.severity), ['info', 'low', 'medium', 'high']);
});
test('Wapiti の level 0〜4 は info〜critical に写る（定数は wapitiCore の vulnerability.py で確認）', () => {
    const items = ['0', '1', '2', '3', '4'].map((level) => ({ module: 'x', info: 'x', level, path: '/', parameter: '' }));
    const out = normalizeWapiti({ infos: { target: 'http://127.0.0.1:3000/' }, vulnerabilities: { X: items } }, { mode: 'detail', version: 'test' });
    assert.deepEqual(out.map((x) => x.severity), ['info', 'low', 'medium', 'high', 'critical']);
});
test('Nuclei の severity と Trivy の Severity は、同じ 5 段階に写る', () => {
    const lines = ['info', 'low', 'medium', 'high', 'critical'].map((severity, i) => JSON.stringify({
        'template-id': `t${String(i)}`, 'matched-at': 'http://127.0.0.1:3000/', info: { name: `n${String(i)}`, severity, tags: [] },
    })).join('\n');
    const nuclei = normalizeNuclei(lines, { mode: 'detail', version: 'test' }).map((x) => x.severity);
    assert.deepEqual(nuclei, ['info', 'low', 'medium', 'high', 'critical']);
    const trivyReport = { Results: [{ Target: 'package-lock.json', Vulnerabilities: ['UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((Severity, i) => ({ VulnerabilityID: `GHSA-${String(i)}`, PkgName: `p${String(i)}`, InstalledVersion: '1.0.0', Severity })) }] };
    const trivy = normalizeTrivy(trivyReport, { mode: 'internal', version: 'test' }).map((x) => x.severity);
    assert.deepEqual(trivy, ['info', 'low', 'medium', 'high', 'critical']);
});
test('未知の値は info に寄せるが、isKnownSeverity で検出できる（寄せた事実を隠さない）', () => {
    assert.equal(isKnownSeverity('UNKNOWN'), false);
    assert.equal(normalizeSeverity('UNKNOWN'), 'info');
    assert.equal(isKnownSeverity('High'), true);
    assert.equal(normalizeSeverity('High'), 'high');
    assert.equal(isKnownSeverity('WARN'), false);
    assert.equal(normalizeSeverity('constructor'), 'info');
});
test('testssl の WARN は確認済みの設定、診断処理の問題、判定不能を区別する', () => {
    const out = normalizeTestssl([
        { id: 'scanTime', severity: 'INFO', finding: '5' },
        { id: 'cipher_order', severity: 'WARN', finding: 'no server order' },
        { id: 'HTTP_status_code', severity: 'WARN', finding: 'HTTP header request failed' },
        { id: 'unrecognized', severity: 'WARN', finding: 'unexpected results' },
    ]);
    assert.deepEqual(out.map((finding) => finding.dedupe_key), ['tls|cipher_order', 'tls|scan-status']);
    assert.equal(required(out[0], 'testssl の設定指摘がありません').severity, 'low');
    assert.equal(required(out[0], 'testssl の設定指摘がありません').confidence, CONFIDENCE.confirmed);
    assert.equal(required(out[1], 'testssl の走査状態の指摘がありません').confidence, CONFIDENCE.unverified);
    assert.match(required(out[1], 'testssl の走査状態の指摘がありません').evidence, /診断処理の問題: HTTP_status_code/);
    assert.match(required(out[1], 'testssl の走査状態の指摘がありません').evidence, /判定不能: unrecognized/);
});
test('Nuclei の検出テンプレート（タグに xss）は info-leak になる（nuclei.mjs は classifyParts を使う）', () => {
    const line = JSON.stringify({
        'template-id': 'addeventlistener-detect', 'matched-at': 'http://127.0.0.1:3000/',
        info: { name: 'Add DOM EventListener - Detection', severity: 'info', tags: ['miscellaneous', 'xss', 'misc', 'vuln'] },
    });
    const out = required(normalizeNuclei(line, { mode: 'detail', version: 'test' })[0], 'Nuclei の検出テンプレートの指摘がありません');
    assert.equal(out.category, 'info-leak');
});
test('確度の件数は、入力の順に依らず CONFIDENCE の定義順で並ぶ', () => {
    const a = f({ tool: 'zap', severity: 'low' });
    const b = makeFinding({ tool: 'testssl', category: 'tls', title: 't', severity: 'low', confidence: CONFIDENCE.confirmed, target: getOwnTarget() });
    assert.deepEqual(Object.keys(summarize([a, b]).byConfidence), Object.keys(summarize([b, a]).byConfidence));
    assert.deepEqual(Object.keys(summarize([a, b]).byConfidence), Object.values(CONFIDENCE));
});
// ---- 再現性 ----
function permutations(items) {
    if (items.length <= 1)
        return [[...items]];
    return items.flatMap((item, i) => permutations([...items.slice(0, i), ...items.slice(i + 1)]).map((rest) => [item, ...rest]));
}
test('同じ入力は、同じ id と同じ出力になる', () => {
    const input = () => [
        f({ tool: 'zap', severity: 'medium', category: 'header:csp', title: 'CSP', target: 'http://127.0.0.1:3000/', evidence: 'a' }),
        f({ tool: 'nuclei', severity: 'info', category: 'header:csp', title: 'HTTP Missing Security Headers', target: 'http://127.0.0.1:3000', evidence: 'b' }),
    ];
    assert.equal(JSON.stringify(dedupe(input())), JSON.stringify(dedupe(input())));
});
test('入力の順を変えても出力は同じ（全ての並べ替え）', () => {
    const items = [
        f({ tool: 'zap', severity: 'medium', category: 'header:csp', title: 'CSP', target: 'http://127.0.0.1:3000/', evidence: 'e1', confidence: CONFIDENCE.estimated }),
        f({ tool: 'nuclei', severity: 'info', category: 'header:csp', title: 'HTTP Missing Security Headers', target: 'http://127.0.0.1:3000', evidence: 'e2' }),
        f({ tool: 'wapiti', severity: 'low', category: 'header:coep', title: 'Cross-Origin-Embedder-Policy', target: 'http://127.0.0.1:3000/' }),
        makeFinding({ tool: 'trivy', category: 'dependency', target: 'package-lock.json', title: 'jquery 1.6.1: CVE-2011-4969', severity: 'medium', cve: ['CVE-2011-4969'] }),
    ];
    const reference = JSON.stringify(dedupe(items));
    for (const perm of permutations(items)) {
        assert.equal(JSON.stringify(dedupe(perm)), reference);
    }
});
test('ツール出力の行の順を逆にしても、統合後は同じ指摘になる', () => {
    const lines = [
        JSON.stringify({ 'template-id': 'http-missing-security-headers', 'matched-at': 'http://127.0.0.1:3000', info: { name: 'HTTP Missing Security Headers', severity: 'info', tags: ['headers'] }, 'matcher-name': 'cross-origin-opener-policy' }),
        JSON.stringify({ 'template-id': 'http-missing-security-headers', 'matched-at': 'http://127.0.0.1:3000', info: { name: 'HTTP Missing Security Headers', severity: 'info', tags: ['headers'] }, 'matcher-name': 'cross-origin-embedder-policy' }),
        JSON.stringify({ 'template-id': 'tech-detect', 'matched-at': 'http://127.0.0.1:3000', info: { name: 'Wappalyzer Technology Detection', severity: 'info', tags: ['tech'] }, 'matcher-name': 'x' }),
    ];
    const forward = dedupe(normalizeNuclei(lines.join('\n'), { mode: 'detail', version: 'test' }));
    const backward = dedupe(normalizeNuclei([...lines].reverse().join('\n'), { mode: 'detail', version: 'test' }));
    assert.equal(JSON.stringify(forward), JSON.stringify(backward));
    assert.equal(forward.length, 3);
});
test('id は、ツール・鍵・タイトル・対象で決まる（深刻度や証拠の変更では変わらない）', () => {
    const base = f({ tool: 'zap', category: 'header:csp', title: 'CSP', severity: 'low', evidence: 'one' });
    const changed = f({ tool: 'zap', category: 'header:csp', title: 'CSP', severity: 'high', evidence: 'two' });
    assert.equal(base.id, changed.id);
    assert.notEqual(base.id, f({ tool: 'zap', category: 'header:csp', title: 'CSP', target: 'http://127.0.0.1:3000/x' }).id);
});
test('統合のあとも KEV の印を失わない（どちらの順でも）', () => {
    const kev = required(markKev([f({ tool: 'trivy', category: 'dependency', target: 'p', title: 'a 1: CVE-2024-0001', cve: ['CVE-2024-0001'] })], ['CVE-2024-0001'])[0], 'KEV の印を付けた指摘がありません');
    const plain = makeFinding({ tool: 'retire', category: 'dependency', target: 'p', title: 'a 1: CVE-2024-0001', cve: ['CVE-2024-0001'] });
    assert.equal(required(dedupe([kev, plain])[0], 'KEV 統合結果（KEV 先行）がありません').kev, true);
    assert.equal(required(dedupe([plain, kev])[0], 'KEV 統合結果（KEV 後行）がありません').kev, true);
});
test('並べ替えは深刻度の高い順で、同じ入力なら同じ順', () => {
    const items = [f({ severity: 'low', title: 'b' }), f({ severity: 'high', title: 'a' }), f({ severity: 'low', title: 'a' })];
    assert.deepEqual(sortFindings(items).map((x) => x.severity), ['high', 'low', 'low']);
    assert.deepEqual(sortFindings(items), sortFindings([...items].reverse()));
});
// ---- KEV（fixture のみ。ネットワークは使わない） ----
const KEV_FIXTURE = {
    title: 'CISA Catalog of Known Exploited Vulnerabilities',
    catalogVersion: '2026.12.01',
    dateReleased: '2026-12-01T00:00:00.000Z',
    count: 2,
    vulnerabilities: [
        { cveID: 'CVE-2021-44228', vendorProject: 'example', product: 'example' },
        { cveID: ' cve-2024-0001 ', vendorProject: 'example', product: 'example' },
    ],
};
async function withTempDir(fn) {
    const dir = await mkdtemp(join(tmpdir(), 'a5-kev-'));
    try {
        return await fn(dir);
    }
    finally {
        await rm(dir, { recursive: true, force: true });
    }
}
test('KEV の形式を検査し、CVE を大文字にして集合にする', () => {
    const parsed = parseKev(KEV_FIXTURE);
    assert.deepEqual([...parsed.ids].sort(), ['CVE-2021-44228', 'CVE-2024-0001']);
    assert.equal(parsed.count, 2);
    assert.equal(parsed.catalogVersion, '2026.12.01');
});
test('KEV の形式が不正なら例外（不正な cveID、件数の不一致、配列の欠落）', () => {
    assert.throws(() => parseKev({ vulnerabilities: [{ cveID: 'CVE-XXXX-1' }] }), /cveID/);
    assert.throws(() => parseKev({ count: 3, vulnerabilities: [{ cveID: 'CVE-2021-44228' }] }), /件数/);
    assert.throws(() => parseKev({ count: 0 }), /形式/);
});
test('loadKev はファイルの sha256 を返し、loadKevIds は CVE の集合を返す', () => withTempDir(async (dir) => {
    const path = join(dir, 'kev.json');
    const text = JSON.stringify(KEV_FIXTURE);
    await writeFile(path, text);
    const meta = await loadKev(path);
    assert.equal(meta.sha256, createHash('sha256').update(text).digest('hex'));
    const ids = await loadKevIds(path);
    assert.equal(ids.has('CVE-2021-44228'), true);
    assert.equal(required(markKev([makeFinding({ tool: 'trivy', category: 'dependency', target: 'p', title: 'a 1: CVE-2021-44228', cve: ['CVE-2021-44228'] })], ids)[0], 'KEV の印を付けた指摘がありません').kev, true);
}));
test('loadKevIds は既存の診断を読むだけで、通信しない（global fetch を呼ばない）', () => withTempDir(async (dir) => {
    const path = join(dir, 'kev.json');
    await writeFile(path, JSON.stringify(KEV_FIXTURE));
    const original = globalThis.fetch;
    globalThis.fetch = () => {
        throw new Error('通信してはならない');
    };
    try {
        assert.equal((await loadKevIds(path)).size, 2);
    }
    finally {
        globalThis.fetch = original;
    }
}));
test('refreshKev は fetchImpl で取得し、検査に通った内容だけを保存する（通信なし）', () => withTempDir(async (dir) => {
    const path = join(dir, 'cache', 'kev.json');
    const body = JSON.stringify(KEV_FIXTURE);
    const calls = [];
    const fakeFetch = (url, options) => {
        calls.push({ url, options });
        return Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(body) });
    };
    const result = await refreshKev({ fetchImpl: fakeFetch, path, now: () => new Date('2026-12-12T00:00:00.000Z') });
    assert.equal(calls.length, 1);
    const firstCall = required(calls[0], 'fetchImpl の呼び出しがありません');
    assert.equal(firstCall.url, KEV_FEED_URL);
    const signal = firstCall.options.signal;
    assert.equal(signal instanceof AbortSignal, true);
    assert.equal(await readFile(path, 'utf8'), body);
    assert.equal(result.count, 2);
    assert.equal(result.fetchedAt, '2026-12-12T00:00:00.000Z');
    assert.equal(result.sha256, createHash('sha256').update(body).digest('hex'));
}));
test('refreshKev は fetchImpl がなければ動かない（既定の fetch は使わない）', () => withTempDir(async (dir) => {
    await assert.rejects(refreshKev({ path: join(dir, 'kev.json') }), /fetchImpl/);
}));
test('refreshKev が失敗したら、既存の一覧を壊さない（HTTP エラーと不正な本文の両方）', () => withTempDir(async (dir) => {
    const path = join(dir, 'kev.json');
    const original = JSON.stringify(KEV_FIXTURE);
    await writeFile(path, original);
    const notOk = () => Promise.resolve({ ok: false, status: 503, text: () => Promise.resolve('') });
    await assert.rejects(refreshKev({ fetchImpl: notOk, path }), /503/);
    const broken = () => Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve('{"vulnerabilities": [{"cveID": "bad"}]}') });
    await assert.rejects(refreshKev({ fetchImpl: broken, path }), /cveID/);
    assert.equal(await readFile(path, 'utf8'), original);
    assert.deepEqual((await readdir(dir)).sort(), ['kev.json']);
}));
test('同じ指摘キーでも実際の接続先が異なれば統合しない', () => {
    const first = f({ category: 'header:hsts', target: 'https://site-a.example/path' });
    const second = f({ category: 'header:hsts', target: 'https://site-b.example/path' });
    const unknown = f({ category: 'header:hsts', target: '/path' });
    assert.equal(dedupe([first, second, unknown]).length, 3);
    assert.equal(dedupe([first, unknown]).length, 1);
});
