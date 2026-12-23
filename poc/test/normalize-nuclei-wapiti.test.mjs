// Nuclei・Wapiti の変換テスト（所有：A1）。
// fixture は最新の詳細診断（Juice Shop）の実出力から、変換に使う項目だけを残した抜粋（a1-nuclei-juiceshop.jsonl・a1-wapiti-juiceshop.json）。
// a1-nuclei-cve-synthetic.jsonl と、anomalies の項目は合成（テンプレートの定義や Wapiti のソースから形を写した）で、実行結果ではない。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeNuclei, normalizeWapiti, dedupe, CONFIDENCE } from '../src/normalize.mjs';
import { readNucleiFindings } from '../src/normalize/nuclei.mjs';
function required(value, message) {
    if (value === undefined)
        throw new Error(message);
    return value;
}
const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), 'fixtures');
const NUCLEI_META = { mode: 'detail', version: 'nuclei 3.11.1', target: 'http://127.0.0.1:3000/' };
const WAPITI_META = { mode: 'detail', version: 'wapiti 3.2.3', target: 'http://127.0.0.1:3000/' };
const readNucleiFixture = () => readFile(join(FIXTURES, 'a1-nuclei-juiceshop.jsonl'), 'utf8');
const readWapitiFixture = async () => {
    const value = JSON.parse(await readFile(join(FIXTURES, 'a1-wapiti-juiceshop.json'), 'utf8'));
    return value;
};
test('Nuclei の実データ 11 行は 11 件になり、すべて推定・同じ対象・深刻度 info', async () => {
    const findings = normalizeNuclei(await readNucleiFixture(), NUCLEI_META);
    assert.equal(findings.length, 11);
    for (const f of findings) {
        assert.equal(f.tool, 'nuclei');
        assert.equal(f.mode, 'detail');
        assert.equal(f.confidence, CONFIDENCE.estimated);
        assert.equal(f.severity, 'info');
        assert.equal(f.target, 'http://127.0.0.1:3000/');
    }
});
test('Nuclei の source は「nuclei 版」の形で一度だけ書く（版が接頭辞なしでも同じ）', async () => {
    const [aFound] = normalizeNuclei(await readNucleiFixture(), NUCLEI_META);
    const a = required(aFound, 'Nuclei の指摘がありません');
    assert.equal(a.source, 'nuclei 3.11.1');
    const [bFound] = normalizeNuclei(await readNucleiFixture(), { ...NUCLEI_META, version: '3.11.1' });
    const b = required(bFound, 'Nuclei の指摘がありません');
    assert.equal(b.source, 'nuclei 3.11.1');
});
test('検出テンプレートのタグ xss で XSS にしない（addeventlistener-detect は検出であり脆弱性ではない）', async () => {
    const findings = normalizeNuclei(await readNucleiFixture(), NUCLEI_META);
    const dom = required(findings.find((f) => f.title === 'Add DOM EventListener - Detection'), '対象の行が見つからない');
    assert.notEqual(dom.category, 'xss');
    assert.equal(dom.category, 'info-leak');
});
test('ヘッダ不足はヘッダ名ごとに分類する（統合で別のヘッダを一つにしない）', async () => {
    const headers = normalizeNuclei(await readNucleiFixture(), NUCLEI_META)
        .filter((f) => f.title === 'HTTP Missing Security Headers')
        .map((f) => [f.evidence, f.category]);
    assert.deepEqual(headers.sort(), [
        ['content-security-policy', 'header:csp'],
        ['cross-origin-embedder-policy', 'header:coep'],
        ['cross-origin-opener-policy', 'header:coop'],
        ['cross-origin-resource-policy', 'header:corp'],
        ['referrer-policy', 'header:referrer'],
        ['strict-transport-security', 'header:hsts'],
        ['x-permitted-cross-domain-policies', 'header:xpcdp'],
    ]);
});
test('証拠は一致箇所の名前を使い、一致箇所が無ければテンプレート ID を使う', async () => {
    const findings = normalizeNuclei(await readNucleiFixture(), NUCLEI_META);
    const evidence = (title) => findings.filter((f) => f.title === title).map((f) => f.evidence);
    assert.ok(evidence('Wappalyzer Technology Detection').includes('google-font-api'));
    assert.ok(evidence('FingerprintHub Technology Fingerprint').includes('qm-system'));
    assert.deepEqual(evidence('OWASP Juice Shop'), ['owasp-juice-shop-detect']);
});
test('証拠に応答本文や要求の行は入らない', async () => {
    const findings = normalizeNuclei(await readNucleiFixture(), NUCLEI_META);
    assert.equal(/HTTP\/1\.1/.test(JSON.stringify(findings)), false);
});
test('Nuclei の 11 件は統合で減らない（別の検出を一つに潰さない）', async () => {
    const findings = normalizeNuclei(await readNucleiFixture(), NUCLEI_META);
    assert.equal(dedupe(findings).length, 11);
});
test('Nuclei の JSONL の壊れた行は、行番号を付けて失敗する', () => {
    assert.throws(() => normalizeNuclei('{"template-id":"a","info":{}}\n{"broken', NUCLEI_META), /2 行目/);
});
test('【合成】CVE は大文字にそろえ、CVSS は数値にする。分類の無い行は CVE・CVSS を空にする', async () => {
    const text = await readFile(join(FIXTURES, 'a1-nuclei-cve-synthetic.jsonl'), 'utf8');
    const [templateFound, casingFound, bareFound] = normalizeNuclei(text, NUCLEI_META);
    const template = required(templateFound, 'CVE の指摘がありません');
    const casing = required(casingFound, 'CVE の指摘がありません');
    const bare = required(bareFound, 'CVE の指摘がありません');
    assert.deepEqual(template.cve, ['CVE-2013-7240']);
    assert.equal(template.cvss, 5);
    assert.equal(template.severity, 'medium');
    assert.deepEqual(casing.cve, ['CVE-2021-41773']);
    assert.equal(casing.cvss, 7.5);
    assert.deepEqual(bare.cve, []);
    assert.equal(bare.cvss, null);
});
test('Wapiti の SQLi は level 4 で重大、対象は経路、証拠は param と要求の 1 行目（ヘッダは入れない）', async () => {
    const findings = normalizeWapiti(await readWapitiFixture(), WAPITI_META);
    const sqli = required(findings.find((f) => f.title === 'SQL Injection'), 'SQLi の指摘が無い');
    assert.equal(sqli.tool, 'wapiti');
    assert.equal(sqli.severity, 'critical');
    assert.equal(sqli.category, 'sqli');
    assert.equal(sqli.target, 'http://127.0.0.1:3000/rest/products/search');
    assert.equal(sqli.confidence, CONFIDENCE.estimated);
    assert.match(sqli.evidence, /\[param: q\]/);
    assert.match(sqli.evidence, /要求: GET \/rest\/products\/search\?q=apple%C2%BF%27%22%28 HTTP\/1\.1/);
    assert.doesNotMatch(sqli.evidence, /user-agent|accept/i);
    assert.notEqual(sqli.remediation, '');
});
test('Wapiti の CSP は level 1 で low、対象はルート、証拠は要求の 1 行目', async () => {
    const findings = normalizeWapiti(await readWapitiFixture(), WAPITI_META);
    const csp = required(findings.find((f) => f.title === 'Content Security Policy Configuration'), 'CSP の指摘が無い');
    assert.equal(csp.severity, 'low');
    assert.equal(csp.category, 'header:csp');
    assert.equal(csp.target, 'http://127.0.0.1:3000/');
    assert.equal(csp.evidence, 'CSP is not set 要求: GET / HTTP/1.1');
    assert.notEqual(csp.remediation, '');
});
test('Wapiti の source は「wapiti 版」の形（Nuclei と同じ小文字の接頭辞）', async () => {
    const findings = normalizeWapiti(await readWapitiFixture(), WAPITI_META);
    for (const f of findings)
        assert.equal(f.source, 'wapiti 3.2.3');
});
test('【合成】情報（info）の検出：タグの xss では分類しない。tech のタグは info-leak に残す', () => {
    // 行は合成（テンプレートの形を写した）。名前と ID に分類の語を入れず、タグだけで決まる場合を確かめる。
    const lines = [
        JSON.stringify({ 'template-id': 'synthetic-tag-only-check', info: { name: 'Plain check', severity: 'info', tags: ['xss', 'misc'] }, 'matched-at': 'http://127.0.0.1:3000/' }),
        JSON.stringify({ 'template-id': 'synthetic-tech-tag-only', info: { name: 'Nginx Version', severity: 'info', tags: ['tech'] }, 'matched-at': 'http://127.0.0.1:3000/' }),
    ].join('\n');
    const [xssFound, techFound] = normalizeNuclei(lines, NUCLEI_META);
    const xssTagOnly = required(xssFound, '合成 Nuclei の指摘がありません');
    const techTagOnly = required(techFound, '合成 Nuclei の指摘がありません');
    assert.equal(xssTagOnly.category, 'web-other');
    assert.equal(techTagOnly.category, 'info-leak');
});
test('Wapiti の level は 0〜4 の定数に写す。文字列の数字も読み、定数の外は info', () => {
    const item = { module: 'm', info: 'i', path: '/', parameter: '', http_request: '' };
    const report = {
        infos: { target: 'http://127.0.0.1:3000/', version: 'Wapiti 3.2.3' },
        vulnerabilities: { 'Synthetic level check': [0, 1, 2, 3, 4, '3', 9].map((level) => ({ ...item, level })) },
    };
    const severities = normalizeWapiti(report, WAPITI_META).map((f) => f.severity);
    assert.deepEqual(severities, ['info', 'low', 'medium', 'high', 'critical', 'high', 'info']);
});
test('Wapiti の anomalies と additionals は指摘にしない（形は jsonreportgenerator の add_anomaly から写した合成）', () => {
    const report = {
        infos: { target: 'http://127.0.0.1:3000/', version: 'Wapiti 3.2.3' },
        vulnerabilities: {},
        anomalies: {
            'Internal Server Error': [
                { method: 'GET', path: '/rest/products/search', info: 'Internal Server Error', level: 0, parameter: 'q', referer: '', module: 'sql', http_request: 'GET /rest/products/search?q=x HTTP/1.1', curl_command: 'curl "http://127.0.0.1:3000/rest/products/search?q=x"', wstg: null },
            ],
        },
        additionals: { 'Fingerprint web technology': [{ info: 'synthetic', level: 0 }] },
    };
    assert.equal(normalizeWapiti(report, WAPITI_META).length, 0);
});
test('Wapiti の分類が無くても落とさず、対処は空にする', () => {
    const report = {
        infos: { target: 'http://127.0.0.1:3000/', version: 'Wapiti 3.2.3' },
        vulnerabilities: { 'Synthetic without classification': [{ module: 'm', info: 'i', level: 2, path: '/', parameter: '', http_request: '' }] },
    };
    const [fFound] = normalizeWapiti(report, WAPITI_META);
    const f = required(fFound, 'Wapiti の指摘がありません');
    assert.equal(f.severity, 'medium');
    assert.equal(f.remediation, '');
});
test('Nuclei と Wapiti の CSP は同じ対象・分類で統合し、統合元は両方を残す', async () => {
    const nuclei = normalizeNuclei(await readNucleiFixture(), NUCLEI_META);
    const wapiti = normalizeWapiti(await readWapitiFixture(), WAPITI_META);
    const merged = dedupe([...nuclei, ...wapiti]);
    assert.equal(merged.length, 12);
    const csp = merged.filter((f) => f.category === 'header:csp');
    assert.equal(csp.length, 1);
    const cspFinding = required(csp[0], 'CSP の統合結果がありません');
    assert.deepEqual([...cspFinding.sources], ['nuclei', 'wapiti']);
    assert.equal(cspFinding.severity, 'low');
});
test('one corrupt output record cannot erase a separately readable finding', () => {
    const data = JSON.stringify({ info: { name: 'fixture', severity: 'info' }, 'template-id': 'fixture' });
    const result = readNucleiFindings(data + '\n{broken\n', NUCLEI_META);
    assert.equal(result.rejected, 1);
    assert.equal(result.findings.length, 1);
});
