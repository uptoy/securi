// Tests for poc/tools/lab/lab-normalize-bridge.mjs and its default wiring
// in run-lab.mjs createDefaultRunners. All tool outputs are synthetic;
// binaries are never executed (runner exec/read functions are fakes).
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, test } from 'node:test';
import { LAB_NORMALIZE_ADAPTERS, attachFindings, normalizeNucleiResult, normalizeRetireResult, normalizeSemgrepResult, normalizeTestsslResult, normalizeToolResult, normalizeTrivyResult, normalizeWapitiResult, normalizeZapResult, } from '../tools/lab/lab-normalize-bridge.mjs';
import { runLab, summarizeForOutput, } from '../tools/lab/run-lab.mjs';
import { normalizeLabResult } from '../src/web-lab-result.mjs';
import { CONFIDENCE } from '../src/normalize/common.mjs';
// Real-runner testssl wiring consults policy.mjs classifyTarget, which
// resolves the own host lazily; default it (only when unset).
process.env['SECURI_OWN_HOST'] ??= 'example.test';
const tmpDirs = [];
function makeTmp() {
    const dir = mkdtempSync(path.join(tmpdir(), 'lab-bridge-test-'));
    tmpDirs.push(dir);
    return dir;
}
after(() => {
    for (const dir of tmpDirs)
        rmSync(dir, { recursive: true, force: true });
});
// ---- unknown-boundary helpers -------------------------------------------
// Bridge results are typed, but attachFindings / runLab results cross the
// boundary as unknown; every narrowing below is a runtime guard.
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function asRecord(value) {
    if (!isRecord(value))
        assert.fail('expected a record value');
    return value;
}
function listField(record, key) {
    const value = record[key];
    if (!Array.isArray(value))
        assert.fail(`expected an array field: ${key}`);
    const entries = value;
    return entries;
}
function recordAt(list, index) {
    const value = list[index];
    return asRecord(value);
}
function findingAt(result, index) {
    const finding = result.findings[index];
    if (finding === undefined)
        assert.fail(`expected a finding at index ${String(index)}`);
    return finding;
}
function expectString(value) {
    if (typeof value !== 'string')
        assert.fail('expected a string value');
    return value;
}
function inputLabel(value) {
    if (typeof value === 'string' || typeof value === 'number')
        return String(value);
    return typeof value;
}
function hasErrorCode(err, code) {
    return isRecord(err) && err['code'] === code;
}
function toolEntryAt(summary, index) {
    const entry = summary.tools[index];
    if (entry === undefined)
        assert.fail(`expected a tool entry at index ${String(index)}`);
    return entry;
}
function summarizedResultAt(output, index) {
    const entry = output.tools[index];
    if (entry === undefined)
        assert.fail(`expected a summarized entry at index ${String(index)}`);
    return asRecord(entry.result);
}
const TESTSSL_RECORDS = [
    { id: 'scanTime', ip: '93.184.216.34', port: '443', severity: 'INFO', finding: '38' },
    { id: 'protocol_TLS1_2', ip: '93.184.216.34', port: '443', severity: 'LOW', finding: 'TLS 1.2 offered (OK)' },
    { id: 'vuln_RSA_EXPORT', ip: '93.184.216.34', port: '443', severity: 'HIGH', finding: 'RSA EXPORT ciphers offered', cve: 'CVE-2015-0001' },
];
const TESTSSL_META = { mode: 'lab', version: '3.2.1', target: 'example.com' };
const TRIVY_REPORT = {
    SchemaVersion: 2,
    Results: [{
            Target: 'package-lock.json',
            Vulnerabilities: [{
                    VulnerabilityID: 'CVE-2024-1234',
                    PkgName: 'lodash',
                    InstalledVersion: '4.17.20',
                    FixedVersion: '4.17.21',
                    Severity: 'HIGH',
                    Title: 'Prototype pollution in lodash',
                    CVSS: { nvd: { V3Score: 7.5 } },
                }],
        }],
};
const WAPITI_REPORT = {
    infos: { version: '3.2.3', target: 'https://example.com/app/' },
    vulnerabilities: {
        'Cross Site Scripting': [{
                level: 2,
                module: 'xss',
                info: 'XSS found',
                path: '/search',
                parameter: 'q',
                http_request: 'GET /search?q=1 HTTP/1.1\r\nCookie: session=SECRET123',
            }],
    },
    classifications: { 'Cross Site Scripting': { sol: 'Escape output' } },
};
describe('bridge adapters: testssl / trivy / wapiti', () => {
    test('testssl records array -> 2 findings (scanTime excluded, completed scan)', () => {
        const out = normalizeTestsslResult(TESTSSL_RECORDS, TESTSSL_META);
        assert.equal(out.normalizeError, null);
        assert.equal(out.rejected, 0);
        assert.equal(out.findings.length, 2);
        assert.deepEqual(out.findings.map((f) => f.severity), ['low', 'high']);
        assert.equal(findingAt(out, 0).tool, 'testssl');
        assert.equal(findingAt(out, 0).mode, 'lab');
        assert.equal(findingAt(out, 0).target, 'example.com');
        assert.equal(findingAt(out, 0).source, 'testssl.sh 3.2.1');
        assert.equal(findingAt(out, 0).dedupe_key, 'tls|protocol_TLS1_2');
        assert.deepEqual(findingAt(out, 1).cve, ['CVE-2015-0001']);
    });
    test('testssl runner result unwraps records; not-installed yields empty', () => {
        const ok = normalizeTestsslResult({ status: 'ok', host: 'example.com', records: TESTSSL_RECORDS, raw: 'x' }, TESTSSL_META);
        assert.equal(ok.findings.length, 2);
        const missing = normalizeTestsslResult({ status: 'not-installed', host: 'example.com' }, TESTSSL_META);
        assert.deepEqual(missing, { findings: [], rejected: 0, normalizeError: null });
    });
    test('testssl invalid JSON text -> normalizeError instead of throwing', () => {
        const out = normalizeTestsslResult('{broken json', TESTSSL_META);
        assert.deepEqual(out.findings, []);
        assert.equal(typeof out.normalizeError, 'string');
        assert.ok(expectString(out.normalizeError).length > 0);
        const wrongType = normalizeTestsslResult(42, TESTSSL_META);
        assert.deepEqual(wrongType.findings, []);
        assert.match(expectString(wrongType.normalizeError), /testssl/);
    });
    test('trivy report and runner result -> 1 finding with CVE/CVSS/remediation', () => {
        const direct = normalizeTrivyResult(TRIVY_REPORT, { mode: 'lab', version: '0.58.0' });
        assert.equal(direct.normalizeError, null);
        assert.equal(direct.rejected, 0);
        assert.equal(direct.findings.length, 1);
        const f = findingAt(direct, 0);
        assert.equal(f.tool, 'trivy');
        assert.equal(f.mode, 'lab');
        assert.equal(f.source, 'trivy 0.58.0');
        assert.equal(f.target, 'package-lock.json');
        assert.equal(f.severity, 'high');
        assert.deepEqual(f.cve, ['CVE-2024-1234']);
        assert.equal(f.cvss, 7.5);
        assert.match(f.remediation, /4\.17\.21/);
        assert.equal(f.dedupe_key, 'dep|lodash|4.17.20|CVE-2024-1234');
        const runner = normalizeTrivyResult({ status: 'scanned', ok: true, trivyJson: TRIVY_REPORT }, { mode: 'lab' });
        assert.equal(runner.findings.length, 1);
        const notInstalled = normalizeTrivyResult({ status: 'not-installed', trivyJson: null }, {});
        assert.deepEqual(notInstalled, { findings: [], rejected: 0, normalizeError: null });
    });
    test('wapiti runner result -> 1 finding; evidence keeps request line only', () => {
        const out = normalizeWapitiResult({ status: 'ok', data: WAPITI_REPORT }, { mode: 'lab', target: 'https://example.com/' });
        assert.equal(out.normalizeError, null);
        assert.equal(out.findings.length, 1);
        const f = findingAt(out, 0);
        assert.equal(f.tool, 'wapiti');
        assert.equal(f.severity, 'medium');
        assert.equal(f.category, 'xss');
        assert.equal(f.target, 'https://example.com/search');
        assert.equal(f.source, 'wapiti 3.2.3');
        assert.equal(f.remediation, 'Escape output');
        assert.match(f.evidence, /\[param: q\]/);
        assert.match(f.evidence, /GET \/search\?q=1/);
        assert.equal(f.evidence.includes('SECRET123'), false);
    });
    test('wapiti without meta defaults safely; dry-run yields empty', () => {
        const noMeta = normalizeWapitiResult(WAPITI_REPORT);
        assert.equal(noMeta.normalizeError, null);
        assert.equal(noMeta.findings.length, 1);
        const dryRun = normalizeWapitiResult({ status: 'dry-run', data: null }, {});
        assert.deepEqual(dryRun, { findings: [], rejected: 0, normalizeError: null });
    });
});
const ZAP_REPORT = {
    '@version': '2.14.0',
    site: [{
            '@name': 'https://example.com/',
            '@host': 'example.com',
            alerts: [
                {
                    name: 'Cross Site Scripting (Reflected)',
                    riskcode: '3',
                    confidence: '3',
                    cweid: '79',
                    solution: '<p>Escape output</p>',
                    count: '1',
                    instances: [{ uri: 'https://example.com/search', param: 'q', evidence: '<script>alert(1)</script>' }],
                },
                {
                    name: 'False positive thing',
                    riskcode: '2',
                    confidence: '0',
                    instances: [{ uri: 'https://example.com/fp' }],
                },
            ],
        }],
};
const ZAP_META = { mode: 'ingest', version: '2.14.0', target: 'https://example.com/' };
const NUCLEI_ROW_1 = {
    'template-id': 'CVE-2024-1234-xss',
    'matched-at': 'https://example.com/search?q=1',
    'matcher-name': 'body',
    info: {
        name: 'Example XSS',
        severity: 'high',
        tags: ['xss', 'cve'],
        remediation: 'Escape output',
        classification: { 'cve-id': ['CVE-2024-1234'], 'cvss-score': 7.5 },
    },
    'extracted-results': ['reflected'],
};
const NUCLEI_ROW_2 = {
    'template-id': 'tech-detect',
    'matched-at': 'https://example.com/',
    'matcher-name': 'wappalyzer',
    info: { name: 'Tech Detect', severity: 'info', tags: ['tech', 'discovery'], classification: {} },
};
const NUCLEI_META = { mode: 'lab', version: '3.3.0', target: 'https://example.com/' };
const RETIRE_REPORT = {
    version: '4.0.0',
    data: [{
            file: '/srv/www/app.js',
            results: [{
                    component: 'jquery',
                    version: '1.6.1',
                    detection: 'filename',
                    vulnerabilities: [{
                            severity: 'HIGH',
                            below: '1.9.0',
                            identifiers: { CVE: ['CVE-2012-6708'], summary: 'Potential XSS vulnerability' },
                        }],
                }],
        }],
};
describe('bridge adapters: zap (with meta) / nuclei (JSONL) / retire', () => {
    test('zap report + meta {mode,version,target} -> 1 finding, false positive skipped', () => {
        const out = normalizeZapResult(ZAP_REPORT, ZAP_META);
        assert.equal(out.normalizeError, null);
        assert.equal(out.rejected, 0);
        assert.equal(out.findings.length, 1);
        const f = findingAt(out, 0);
        assert.equal(f.tool, 'zap');
        assert.equal(f.mode, 'ingest');
        assert.equal(f.source, 'zap 2.14.0');
        assert.equal(f.severity, 'high');
        assert.equal(f.category, 'xss');
        assert.equal(f.target, 'https://example.com/search');
        assert.equal(f.remediation, 'Escape output');
        assert.match(f.evidence, /\[param: q\]/);
        assert.match(f.evidence, /信頼度 3/);
    });
    test('zap meta.target is the fallback target; runner result unwraps report', () => {
        const fallbackReport = {
            '@version': '2.14.0',
            site: [{ alerts: [{ name: 'Missing Header', riskcode: '1', confidence: '2', instances: [{}] }] }],
        };
        const fallback = normalizeZapResult(fallbackReport, ZAP_META);
        assert.equal(fallback.findings.length, 1);
        assert.equal(findingAt(fallback, 0).target, 'https://example.com/');
        assert.equal(findingAt(fallback, 0).mode, 'ingest');
        const runner = normalizeZapResult({ status: 'ok', report: ZAP_REPORT, summary: {}, normalized: null }, ZAP_META);
        assert.equal(runner.findings.length, 1);
        const availability = normalizeZapResult({ status: 'not-installed', available: false }, ZAP_META);
        assert.deepEqual(availability, { findings: [], rejected: 0, normalizeError: null });
    });
    test('nuclei JSONL text -> findings via readNucleiFindings, bad lines rejected', () => {
        const text = [
            JSON.stringify(NUCLEI_ROW_1),
            JSON.stringify(NUCLEI_ROW_2),
            '{broken json',
            '{"template-id":"no-info-here"}',
        ].join('\n');
        const out = normalizeNucleiResult(text, NUCLEI_META);
        assert.equal(out.normalizeError, null);
        assert.equal(out.findings.length, 2);
        assert.equal(out.rejected, 2);
        const f = findingAt(out, 0);
        assert.equal(f.tool, 'nuclei');
        assert.equal(f.mode, 'lab');
        assert.equal(f.source, 'nuclei 3.3.0');
        assert.equal(f.severity, 'high');
        assert.equal(f.title, 'Example XSS');
        assert.equal(f.target, 'https://example.com/search?q=1');
        assert.deepEqual(f.cve, ['CVE-2024-1234']);
        assert.equal(f.cvss, 7.5);
        assert.match(f.evidence, /body/);
        assert.match(f.evidence, /reflected/);
        assert.equal(findingAt(out, 1).category, 'info-leak');
    });
    test('nuclei runner result re-serializes records to JSONL (never records array)', () => {
        const out = normalizeNucleiResult({
            status: 'ok',
            records: [NUCLEI_ROW_1],
            results: [{
                    target: 'https://example.com/search?q=1',
                    records: [NUCLEI_ROW_1, { bad: 'no-info' }],
                    errors: [{ line: 3, reason: 'invalid-json' }],
                }],
        }, NUCLEI_META);
        assert.equal(out.normalizeError, null);
        assert.equal(out.findings.length, 1);
        // 1 runner-reported parse error + 1 shape-rejected serialized record.
        assert.equal(out.rejected, 2);
        const emptyText = normalizeNucleiResult('', NUCLEI_META);
        assert.deepEqual(emptyText, { findings: [], rejected: 0, normalizeError: null });
        const wrongType = normalizeNucleiResult(42, NUCLEI_META);
        assert.deepEqual(wrongType.findings, []);
        assert.equal(typeof wrongType.normalizeError, 'string');
    });
    test('retire report -> 1 js-lib finding honoring urlByFile', () => {
        const meta = { mode: 'lab', target: 'https://example.com/', urlByFile: { '/srv/www/app.js': 'https://example.com/assets/app.js' } };
        const out = normalizeRetireResult(RETIRE_REPORT, meta);
        assert.equal(out.normalizeError, null);
        assert.equal(out.findings.length, 1);
        const f = findingAt(out, 0);
        assert.equal(f.tool, 'retire');
        assert.equal(f.mode, 'lab');
        assert.equal(f.category, 'js-lib');
        assert.equal(f.title, 'jquery 1.6.1');
        assert.equal(f.severity, 'high');
        assert.equal(f.target, 'https://example.com/assets/app.js');
        assert.deepEqual(f.cve, ['CVE-2012-6708']);
        assert.match(f.remediation, /1\.9\.0/);
        const noMap = normalizeRetireResult(RETIRE_REPORT, { mode: 'lab' });
        assert.equal(findingAt(noMap, 0).target, 'app.js');
    });
});
const SEMGREP_REPORT = {
    results: [
        {
            check_id: 'lab/no-eval',
            path: 'sample.php',
            start: { line: 3, column: 1 },
            end: { line: 3, column: 9 },
            extra: {
                message: 'avoid eval',
                severity: 'ERROR',
                lines: 'eval(SECRET_CODE_HERE)',
                metadata: { cwe: ['CWE-79: Improper Neutralization'] },
            },
        },
        {
            check_id: 'lab/hardcoded-password',
            path: 'config.js',
            start: { line: 7, column: 3 },
            end: { line: 7, column: 20 },
            extra: { message: 'hardcoded password', severity: 'WARNING', metadata: {} },
        },
        {
            path: 'no-check-id.js',
            start: { line: 1, column: 1 },
            end: { line: 1, column: 5 },
            extra: { message: 'skip me', severity: 'ERROR' },
        },
    ],
    errors: [{ message: 'target parse failed' }],
    paths: { scanned: ['sample.php', 'config.js'] },
};
const SEMGREP_META = { mode: 'lab', version: '1.100.0', target: 'fallback-target' };
describe('bridge adapters: semgrep', () => {
    test('semgrep report -> findings + scan-errors finding; bad check_id skipped, code snippet excluded', () => {
        const out = normalizeSemgrepResult(SEMGREP_REPORT, SEMGREP_META);
        assert.equal(out.normalizeError, null);
        assert.equal(out.rejected, 0);
        // 2 valid results (the check_id-less result is skipped) + 1 scan-errors finding.
        assert.equal(out.findings.length, 3);
        const f = findingAt(out, 0);
        assert.equal(f.tool, 'semgrep');
        assert.equal(f.mode, 'lab');
        assert.equal(f.source, 'semgrep 1.100.0');
        assert.equal(f.title, 'lab/no-eval');
        assert.equal(f.severity, 'high');
        assert.equal(f.category, 'xss');
        assert.equal(f.target, 'sample.php');
        assert.equal(f.evidence, 'sample.php:3 avoid eval');
        assert.equal(f.evidence.includes('SECRET_CODE_HERE'), false);
        assert.equal(f.dedupe_key, 'semgrep|lab/no-eval|sample.php|3');
        assert.equal(findingAt(out, 1).severity, 'medium');
        assert.equal(findingAt(out, 1).target, 'config.js');
        assert.equal(findingAt(out, 1).dedupe_key, 'semgrep|lab/hardcoded-password|config.js|7');
        const scanErrors = findingAt(out, 2);
        assert.equal(scanErrors.title, 'Semgrep scan errors');
        assert.equal(scanErrors.severity, 'info');
        assert.equal(scanErrors.target, 'fallback-target');
        assert.equal(scanErrors.dedupe_key, 'semgrep|scan-errors');
        assert.match(scanErrors.evidence, /target parse failed/);
    });
    test('semgrep runner result unwraps scan (raw findings field is not normalized directly)', () => {
        const runnerResult = {
            status: 'ok',
            findings: SEMGREP_REPORT.results,
            errors: SEMGREP_REPORT.errors,
            summary: { findings: 3, scanErrors: 1, scanned: 2 },
            semgrepPath: '/fake/semgrep',
            outputPath: null,
            exitCode: 1,
            scan: SEMGREP_REPORT,
        };
        const out = normalizeSemgrepResult(runnerResult, SEMGREP_META);
        assert.equal(out.normalizeError, null);
        assert.equal(out.rejected, 0);
        assert.equal(out.findings.length, 3);
        assert.equal(findingAt(out, 0).tool, 'semgrep');
        assert.equal(findingAt(out, 0).title, 'lab/no-eval');
    });
    test('semgrep status-only results yield empty findings (runner errors stay out)', () => {
        for (const result of [
            { status: 'not-installed', findings: [], errors: [], summary: null, outputPath: null, semgrepPath: null, message: 'not found' },
            { status: 'rejected', findings: [], errors: [], summary: null, violations: ['target is outside the allowed roots: x'] },
            { status: 'invalid-output', findings: [], errors: ['results[0].extra.message must be a string'], summary: { findings: 0, scanErrors: 0, scanned: null } },
            { status: 'error', findings: [], errors: [], summary: null, message: 'failed to execute semgrep' },
        ]) {
            assert.deepEqual(normalizeSemgrepResult(result, SEMGREP_META), { findings: [], rejected: 0, normalizeError: null }, result.status);
        }
    });
    test('semgrep adapter never throws on non-record input', () => {
        // No payload (null/undefined) yields empty findings, like the sibling
        // adapters; any other non-record or malformed report is delegated to
        // normalizeSemgrep, which surfaces it as one unverified finding.
        for (const input of [null, undefined]) {
            const out = normalizeSemgrepResult(input, SEMGREP_META);
            assert.deepEqual(out, { findings: [], rejected: 0, normalizeError: null });
        }
        for (const input of [42, 'garbage', [], {}, { results: 'nope' }, { results: null }]) {
            const out = normalizeSemgrepResult(input, SEMGREP_META);
            assert.equal(out.normalizeError, null, inputLabel(input));
            assert.equal(out.rejected, 0, inputLabel(input));
            assert.equal(out.findings.length, 1, inputLabel(input));
            const f = findingAt(out, 0);
            assert.equal(f.tool, 'semgrep');
            assert.equal(f.title, 'Malformed Semgrep report');
            assert.equal(f.dedupe_key, 'semgrep|malformed-report');
            assert.equal(f.severity, 'info');
            assert.equal(f.confidence, CONFIDENCE.unverified);
            assert.equal(f.category, 'web-other');
            assert.equal(f.target, 'fallback-target');
            assert.equal(f.source, 'semgrep 1.100.0');
            assert.match(f.evidence, /malformed \(results missing or not an array\)/);
        }
    });
    test('attachFindings semgrep overwrites raw findings on a copy only', () => {
        const original = {
            status: 'ok',
            findings: SEMGREP_REPORT.results,
            errors: SEMGREP_REPORT.errors,
            summary: { findings: 3, scanErrors: 1, scanned: 2 },
            scan: SEMGREP_REPORT,
        };
        const attached = attachFindings('semgrep', original, SEMGREP_META);
        assert.notEqual(attached, original);
        const attachedRecord = asRecord(attached);
        assert.equal(listField(attachedRecord, 'findings').length, 3);
        assert.equal(recordAt(listField(attachedRecord, 'findings'), 0)['tool'], 'semgrep');
        assert.equal(attachedRecord['rejected'], 0);
        assert.equal(attachedRecord['normalizeError'], null);
        assert.equal(attachedRecord['scan'], SEMGREP_REPORT);
        assert.equal(recordAt(listField(asRecord(original), 'findings'), 0)['check_id'], 'lab/no-eval');
    });
});
describe('bridge dispatcher / attachFindings / envelope separation', () => {
    test('adapter map covers seven tools; dispatcher rejects unknown tools', () => {
        assert.deepEqual(Object.keys(LAB_NORMALIZE_ADAPTERS).sort(), ['nuclei', 'retire', 'semgrep', 'testssl', 'trivy', 'wapiti', 'zap']);
        assert.equal(normalizeToolResult('zap', ZAP_REPORT, ZAP_META).findings.length, 1);
        assert.equal(normalizeToolResult('semgrep', SEMGREP_REPORT, SEMGREP_META).findings.length, 3);
        assert.throws(() => normalizeToolResult('bogus', {}, {}), (err) => err instanceof RangeError && hasErrorCode(err, 'UNKNOWN_TOOL'));
    });
    test('attachFindings copies without mutating; non-adapter tools unchanged', () => {
        const original = { status: 'ok', host: 'example.com', records: TESTSSL_RECORDS };
        const attached = attachFindings('testssl', original, TESTSSL_META);
        const attachedRecord = asRecord(attached);
        assert.equal(listField(attachedRecord, 'findings').length, 2);
        assert.equal(attachedRecord['rejected'], 0);
        assert.equal(attachedRecord['normalizeError'], null);
        assert.equal(attachedRecord['records'], TESTSSL_RECORDS);
        assert.equal('findings' in original, false);
        assert.strictEqual(attachFindings('playwright', original, {}), original);
        assert.strictEqual(attachFindings('testssl', null, {}), null);
    });
    test('web-lab-result envelope stays separate from bridge findings', () => {
        const attached = attachFindings('testssl', { status: 'ok', records: TESTSSL_RECORDS }, TESTSSL_META);
        const attachedRecord = asRecord(attached);
        assert.equal(attachedRecord['status'], 'ok');
        assert.equal('outputRef' in attachedRecord, false);
        const envelope = normalizeLabResult({ tool: 'testssl', status: 'succeeded', exitCode: 0 });
        assert.deepEqual(Object.keys(envelope).sort(), ['durationMs', 'exitCode', 'message', 'outputRef', 'status', 'tool']);
        assert.equal('findings' in envelope, false);
    });
});
// Runner-valid ZAP shape: zap-runner validateZapReport requires
// alert/pluginId identity (the direct bridge tests above use name-based
// alerts, which normalizeZap accepts but the ingest gate rejects).
const ZAP_RUNNER_REPORT = {
    '@version': '2.14.0',
    site: [{
            '@name': 'https://example.com/',
            '@host': 'example.com',
            alerts: [
                {
                    alert: 'Cross Site Scripting (Reflected)',
                    pluginId: '40012',
                    riskcode: '3',
                    confidence: '3',
                    cweid: '79',
                    solution: '<p>Escape output</p>',
                    instances: [{ uri: 'https://example.com/search', param: 'q', evidence: '<script>alert(1)</script>' }],
                },
                {
                    alert: 'False positive thing',
                    pluginId: '99999',
                    riskcode: '2',
                    confidence: '0',
                    instances: [{ uri: 'https://example.com/fp' }],
                },
            ],
        }],
};
describe('run-lab default wiring (real runners, fake exec only)', () => {
    test('testssl ok carries findings in result and in summarizeForOutput', async () => {
        const summary = await runLab({
            host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['testssl'],
            testssl: {
                mode: 'lab',
                locateImpl: () => '/fake/testssl.sh',
                execImpl: () => Promise.resolve({ exitCode: 0, stdout: JSON.stringify(TESTSSL_RECORDS), stderr: '', timedOut: false, overflow: false, aborted: false }),
            },
        });
        const entry = toolEntryAt(summary, 0);
        assert.equal(entry.status, 'ok');
        const result = asRecord(entry.result);
        assert.equal(listField(result, 'records').length, 3);
        const findings = listField(result, 'findings');
        assert.equal(findings.length, 2);
        assert.equal(recordAt(findings, 0)['mode'], 'lab');
        assert.equal(recordAt(findings, 0)['target'], '127.0.0.1');
        assert.equal(result['rejected'], 0);
        assert.equal(result['normalizeError'], null);
        const output = summarizeForOutput(summary);
        const summarized = summarizedResultAt(output, 0);
        assert.equal(listField(summarized, 'findings').length, 2);
        assert.equal(summarized['recordCount'], 3);
        assert.equal(summarized['records'], undefined);
    });
    test('testssl not-installed carries empty findings', async () => {
        const summary = await runLab({
            host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['testssl'],
            testssl: { locateImpl: () => null },
        });
        const entry = toolEntryAt(summary, 0);
        assert.equal(entry.status, 'not-installed');
        const result = asRecord(entry.result);
        assert.deepEqual(result['findings'], []);
        assert.equal(result['rejected'], 0);
    });
    test('nuclei ok via fake exec carries JSONL-derived findings', async () => {
        const jsonl = `${JSON.stringify(NUCLEI_ROW_1)}\n${JSON.stringify(NUCLEI_ROW_2)}\n`;
        const summary = await runLab({
            // Real nuclei runner launches only against loopback targets (§3.3).
            host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['nuclei'],
            nuclei: {
                tags: ['cve'],
                resolveBinary: () => '/fake/nuclei',
                execFileFn: () => Promise.resolve({ stdout: jsonl, stderr: '' }),
            },
        });
        const entry = toolEntryAt(summary, 0);
        assert.equal(entry.status, 'ok');
        const result = asRecord(entry.result);
        const findings = listField(result, 'findings');
        assert.equal(findings.length, 2);
        assert.equal(recordAt(findings, 0)['tool'], 'nuclei');
        assert.equal(result['rejected'], 0);
        const output = summarizeForOutput(summary);
        const summarized = summarizedResultAt(output, 0);
        assert.equal(listField(summarized, 'findings').length, 2);
        assert.equal(recordAt(listField(summarized, 'results'), 0)['recordCount'], 2);
    });
    test('caller normalizeFn keeps legacy normalized channel (nuclei and zap)', async () => {
        const jsonl = `${JSON.stringify(NUCLEI_ROW_1)}\n`;
        const nucleiSummary = await runLab({
            host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['nuclei'],
            nuclei: {
                tags: ['cve'],
                normalizeFn: () => ['custom'],
                resolveBinary: () => '/fake/nuclei',
                execFileFn: () => Promise.resolve({ stdout: jsonl, stderr: '' }),
            },
        });
        const nucleiResult = asRecord(toolEntryAt(nucleiSummary, 0).result);
        assert.deepEqual(recordAt(listField(nucleiResult, 'results'), 0)['normalized'], ['custom']);
        assert.equal('findings' in nucleiResult, false);
        const zapSummary = await runLab({
            allowedHosts: ['example.com'], tools: ['zap'],
            zap: { inputPath: '/fake/zap.json', normalizeFn: () => ['custom'], readFileFn: () => Promise.resolve(JSON.stringify(ZAP_RUNNER_REPORT)) },
        });
        const zapResult = asRecord(toolEntryAt(zapSummary, 0).result);
        assert.deepEqual(zapResult['normalized'], ['custom']);
        assert.equal('findings' in zapResult, false);
    });
    test('zap ingest default carries findings with wired meta; summary keeps them', async () => {
        const summary = await runLab({
            allowedHosts: ['example.com'], tools: ['zap'],
            zap: {
                inputPath: '/fake/zap.json', mode: 'ingest', version: '2.14.0',
                readFileFn: () => Promise.resolve(JSON.stringify(ZAP_RUNNER_REPORT)),
            },
        });
        const entry = toolEntryAt(summary, 0);
        assert.equal(entry.status, 'ok');
        const result = asRecord(entry.result);
        const findings = listField(result, 'findings');
        assert.equal(findings.length, 1);
        assert.equal(recordAt(findings, 0)['mode'], 'ingest');
        assert.equal(recordAt(findings, 0)['source'], 'zap 2.14.0');
        const output = summarizeForOutput(summary);
        const summarized = summarizedResultAt(output, 0);
        assert.equal(listField(summarized, 'findings').length, 1);
        assert.equal(summarized['reportPresent'], true);
        assert.equal(summarized['report'], undefined);
    });
    test('zap availability (not-installed) carries empty findings', async () => {
        const summary = await runLab({
            allowedHosts: ['example.com'], tools: ['zap'],
            zap: { execFileFn: () => Promise.reject(Object.assign(new Error('spawn zap-baseline.py ENOENT'), { code: 'ENOENT' })) },
        });
        const entry = toolEntryAt(summary, 0);
        assert.equal(entry.status, 'not-installed');
        assert.deepEqual(asRecord(entry.result)['findings'], []);
    });
    test('trivy scanned via fake exec carries findings', async () => {
        const root = makeTmp();
        writeFileSync(path.join(root, 'package-lock.json'), '{}', 'utf8');
        const summary = await runLab({
            tools: ['trivy'],
            trivy: {
                targetPath: 'package-lock.json',
                allowedRoot: root,
                cacheDir: path.join(root, 'cache'),
                execFileImpl: (_file, args) => {
                    if (args[0] === '--version')
                        return Promise.resolve({ stdout: 'trivy version', stderr: '', exitCode: 0 });
                    return Promise.resolve({ stdout: JSON.stringify(TRIVY_REPORT), stderr: '', exitCode: 0 });
                },
            },
        });
        const entry = toolEntryAt(summary, 0);
        assert.equal(entry.status, 'ok');
        const result = asRecord(entry.result);
        const findings = listField(result, 'findings');
        assert.equal(findings.length, 1);
        assert.deepEqual(recordAt(findings, 0)['cve'], ['CVE-2024-1234']);
        const output = summarizeForOutput(summary);
        const summarized = summarizedResultAt(output, 0);
        assert.equal(listField(summarized, 'findings').length, 1);
        assert.equal(summarized['trivyJsonPresent'], true);
        assert.equal(summarized['trivyJson'], undefined);
    });
    test('wapiti ok via fake exec/readReport carries findings', async () => {
        const summary = await runLab({
            // Real wapiti runner launches only against loopback targets (§3.3).
            host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['wapiti'],
            targetUrl: 'http://127.0.0.1:8080/',
            wapiti: {
                execFileFn: () => Promise.resolve({ stdout: '', stderr: '' }),
                readReport: () => Promise.resolve(WAPITI_REPORT),
            },
        });
        const entry = toolEntryAt(summary, 0);
        assert.equal(entry.status, 'ok');
        const result = asRecord(entry.result);
        const findings = listField(result, 'findings');
        assert.equal(findings.length, 1);
        assert.equal(recordAt(findings, 0)['severity'], 'medium');
        const output = summarizeForOutput(summary);
        const summarized = summarizedResultAt(output, 0);
        assert.equal(listField(summarized, 'findings').length, 1);
        assert.equal(summarized['dataPresent'], true);
        assert.equal(summarized['data'], undefined);
    });
});
