import { getOwnTarget } from '../src/own-host.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifyText, makeFinding, normalizeNuclei, normalizeWapiti, normalizeNikto, normalizeZap, normalizeTrivy, normalizeRetire, normalizeTestssl, dedupe, markKev, redact, short, CONFIDENCE, } from '../src/normalize.mjs';
const META = { mode: 'detail', version: 'test', target: 'http://127.0.0.1:3000/' };
function required(value, message) {
    if (value === undefined)
        throw new Error(message);
    return value;
}
test('文面から分類を決め、ヘッダ名ごとに分ける', () => {
    assert.equal(classifyText('Cross Site Scripting (Reflected)'), 'xss');
    assert.equal(classifyText('SQL Injection - SQLite'), 'sqli');
    assert.equal(classifyText('CSP is not set'), 'header:csp');
    assert.equal(classifyText('Strict-Transport-Security missing'), 'header:hsts');
    assert.equal(classifyText('Missing Anti-CSRF tokens'), 'csrf');
    assert.equal(classifyText('something unusual'), 'web-other');
});
test('Nuclei の JSONL を指摘にし、CVE と深刻度を写す（確度は推定）', () => {
    const line = JSON.stringify({
        'template-id': 'http-missing-security-headers',
        'matcher-name': 'content-security-policy',
        'matched-at': 'http://127.0.0.1:3000',
        info: {
            name: 'HTTP Missing Security Headers',
            severity: 'info',
            tags: ['misconfig', 'headers'],
            classification: { 'cve-id': null, 'cvss-score': null },
        },
        request: 'GET / HTTP/1.1\r\nAuthorization: Bearer [REDACTED]',
    });
    const [rawFinding] = normalizeNuclei(line, META);
    const f = required(rawFinding, 'nuclei finding must exist');
    assert.equal(f.tool, 'nuclei');
    assert.equal(f.category, 'header:csp');
    assert.equal(f.severity, 'info');
    assert.equal(f.target, 'http://127.0.0.1:3000');
    assert.equal(f.confidence, CONFIDENCE.estimated);
    assert.deepEqual(f.cve, []);
    assert.equal(f.evidence, 'content-security-policy');
});
test('Wapiti のレベルを深刻度に写し、対象の URL を組み立てる', () => {
    const report = {
        infos: { target: 'http://127.0.0.1:3000/', version: 'Wapiti 3.2.3' },
        classifications: { 'Content Security Policy Configuration': { sol: 'CSP を設定する' } },
        vulnerabilities: {
            'Content Security Policy Configuration': [
                { module: 'csp', info: 'CSP is not set', level: '1', path: '/', method: 'GET', parameter: '' },
            ],
        },
    };
    const [rawFinding] = normalizeWapiti(report, META);
    const f = required(rawFinding, 'wapiti finding must exist');
    assert.equal(f.tool, 'wapiti');
    assert.equal(f.severity, 'low');
    assert.equal(f.category, 'header:csp');
    assert.equal(f.target, 'http://127.0.0.1:3000/');
    assert.equal(f.remediation, 'CSP を設定する');
});
test('Nikto の FAIL（接続失敗）は指摘にしない', () => {
    const reports = [
        {
            host: '127.0.0.1',
            port: 3000,
            vulnerabilities: [
                { id: 'FAIL', method: 'GET', msg: 'Unable to connect to 127.0.0.1:3000.', url: '/' },
                { id: '000287', method: 'GET', msg: 'Retrieved access-control-allow-origin header: *.', url: '/' },
            ],
        },
    ];
    const out = normalizeNikto(reports, META);
    assert.equal(out.length, 1);
    assert.equal(required(out[0], 'nikto finding must exist').title.startsWith('Nikto 000287'), true);
    assert.equal(required(out[0], 'nikto finding must exist').severity, 'info');
});
test('ZAP の riskcode を深刻度に写し、パラメータを証拠に含める', () => {
    const report = {
        '@version': '2.17.1',
        site: [
            {
                '@name': 'http://127.0.0.1:3000',
                alerts: [
                    {
                        name: 'Cross Site Scripting (Reflected)',
                        riskcode: '3',
                        confidence: '2',
                        count: 1,
                        cweid: '79',
                        solution: 'エスケープする',
                        instances: [{ uri: 'http://127.0.0.1:3000/search?q=x', param: 'q', evidence: '<script>' }],
                    },
                ],
            },
        ],
    };
    const [rawFinding] = normalizeZap(report, META);
    const f = required(rawFinding, 'zap finding must exist');
    assert.equal(f.tool, 'zap');
    assert.equal(f.severity, 'high');
    assert.equal(f.category, 'xss');
    assert.match(f.evidence, /\[param: q\]/);
    assert.match(f.evidence, /ZAP の信頼度 2/);
});
test('Trivy の CVE と CVSS を取り、修正版を助言に書く', () => {
    const report = {
        Results: [
            {
                Target: 'package-lock.json',
                Vulnerabilities: [
                    {
                        VulnerabilityID: 'CVE-2024-0001',
                        PkgName: 'example',
                        InstalledVersion: '1.0.0',
                        FixedVersion: '1.0.1',
                        Severity: 'HIGH',
                        Title: 'example の不具合',
                        CVSS: { nvd: { V3Score: 7.5 } },
                    },
                ],
            },
        ],
    };
    const [rawFinding] = normalizeTrivy(report, META);
    const f = required(rawFinding, 'trivy finding must exist');
    assert.equal(f.tool, 'trivy');
    assert.equal(f.severity, 'high');
    assert.deepEqual(f.cve, ['CVE-2024-0001']);
    assert.equal(f.cvss, 7.5);
    assert.equal(f.remediation, 'example を 1.0.1 以上へ更新');
    assert.equal(f.category, 'dependency');
});
test('Retire.js は脆弱性の付いた検出だけを指摘にする', () => {
    const report = {
        version: '6.1.2',
        data: [
            {
                file: 'http://127.0.0.1:3000/main.js',
                results: [
                    { component: 'jquery', version: '1.6.1', vulnerabilities: [{ severity: 'medium', identifiers: { CVE: ['CVE-2011-4969'], summary: 'XSS' } }] },
                    { component: 'angular', version: '1.8.0', vulnerabilities: [] },
                ],
            },
        ],
    };
    const out = normalizeRetire(report, META);
    assert.equal(out.length, 1);
    const first = required(out[0], 'retire finding must exist');
    assert.equal(first.title, 'jquery 1.6.1');
    assert.deepEqual(first.cve, ['CVE-2011-4969']);
    assert.equal(first.category, 'js-lib');
});
test('testssl は OK を除外し、設定値の指摘を確認済みとして作る', () => {
    const entries = [
        { id: 'scanTime', severity: 'INFO', finding: '5' },
        { id: 'SSLv3', severity: 'OK', finding: 'not offered' },
        { id: 'cipher_order', severity: 'WARN', finding: 'no server order', cve: '' },
        { id: 'BEAST', severity: 'MEDIUM', finding: 'VULNERABLE', cve: 'CVE-2011-3389' },
    ];
    const out = normalizeTestssl(entries, { ...META, target: getOwnTarget() });
    assert.equal(out.length, 2);
    assert.equal(required(out[0], 'testssl finding must exist').severity, 'low');
    const second = required(out[1], 'testssl finding must exist');
    assert.equal(second.severity, 'medium');
    assert.equal(second.confidence, CONFIDENCE.confirmed);
    assert.deepEqual(second.cve, ['CVE-2011-3389']);
});
test('同じ dedupe_key の指摘は一つにまとめ、深刻度は最大、統合元は和集合', () => {
    const a = makeFinding({ tool: 'zap', category: 'xss', severity: 'medium', target: 'http://127.0.0.1:3000/search?q=x', title: 'XSS a' });
    const b = makeFinding({ tool: 'wapiti', category: 'xss', severity: 'high', target: 'http://127.0.0.1:3000/search?q=y', title: 'XSS b' });
    const [rawMerged] = dedupe([a, b]);
    const merged = required(rawMerged, 'merged finding must exist');
    assert.equal(merged.severity, 'high');
    assert.deepEqual([...merged.sources].sort(), ['wapiti', 'zap']);
    // 両件とも確度を省略するため既定は未確認であり、統合でも推定へ書き上げない。
    assert.equal(merged.confidence, CONFIDENCE.unverified);
});
test('CVE が KEV の一覧にあれば kev を立てる（内部用）', () => {
    const f = makeFinding({ tool: 'trivy', category: 'dependency', cve: ['CVE-2024-0001'], title: 'x' });
    const [rawMarked] = markKev([f], ['CVE-2024-0001']);
    const marked = required(rawMarked, 'kev-marked finding must exist');
    assert.equal(marked.kev, true);
    assert.equal(required(markKev([f], [])[0], 'kev-marked finding must exist').kev, false);
});
test('証拠の秘密らしい値を伏せ、長さを制限する', () => {
    assert.equal(redact('token=abc123 rest'), 'token=[redacted] rest');
    assert.equal(short('a'.repeat(300), 10).length, 11);
});
