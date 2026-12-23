// 所有：W3-06 schema P0。web-types.mts の診断スキーマ型と parse* 検証（unknown → 型 | null）のテスト。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DIAGNOSTIC_SCHEMA_VERSION, SCAN_JOB_STATES, parseAsset, parseComponent, parseScope, parseEvidence, parseDiagnosticFinding, parseCoverage, parseScanJob, isAsset, isComponent, isScope, isEvidence, isDiagnosticFinding, isCoverage, isScanJob, } from '../src/web-types.mjs';
const T = '2026-12-13T09:00:00+09:00';
const ASSET = { id: 'asset-1', scopeId: 'scope-1', origin: 'https://example.com', observedAt: T };
const EVIDENCE = {
    id: 'ev-1',
    source: 'zap',
    toolVersion: '2.16.0',
    observedAt: T,
    digest: 'sha256:abc',
    redactedSummary: 'header missing',
};
const FINDING = {
    id: 'finding-1',
    assetId: 'asset-1',
    classification: '設定不備',
    confidence: 'confirmed',
    evidenceIds: ['ev-1'],
    references: ['https://example.com/policy'],
    remediation: 'HSTS を有効化する',
};
test('DIAGNOSTIC_SCHEMA_VERSION は初版の 1', () => {
    assert.equal(DIAGNOSTIC_SCHEMA_VERSION, 1);
});
test('SCAN_JOB_STATES は6状態の一覧', () => {
    assert.deepEqual([...SCAN_JOB_STATES], [
        'queued',
        'running',
        'completed',
        'partial',
        'failed',
        'cancelled',
    ]);
});
test('parseAsset は正常な入力を受け取り余分なキーを捨てる', () => {
    const input = { ...ASSET, extra: 'drop-me' };
    const parsed = parseAsset(input);
    assert.deepEqual(parsed, ASSET);
    assert.notEqual(parsed, input);
});
test('parseAsset は文字列の前後空白を取り除く', () => {
    assert.deepEqual(parseAsset({ ...ASSET, id: ' asset-1 ' }), ASSET);
});
test('parseAsset は不正な入力に null を返す', () => {
    assert.equal(parseAsset(null), null);
    assert.equal(parseAsset(undefined), null);
    assert.equal(parseAsset('asset'), null);
    assert.equal(parseAsset(42), null);
    assert.equal(parseAsset([]), null);
    assert.equal(parseAsset({}), null);
    assert.equal(parseAsset({ id: 'a', scopeId: 's', origin: 'o' }), null);
    assert.equal(parseAsset({ ...ASSET, id: '' }), null);
    assert.equal(parseAsset({ ...ASSET, id: '   ' }), null);
    assert.equal(parseAsset({ ...ASSET, scopeId: 1 }), null);
    assert.equal(parseAsset({ ...ASSET, origin: null }), null);
});
test('parseEvidence は正常な入力を受け取る（要約が空文字でも可）', () => {
    assert.deepEqual(parseEvidence(EVIDENCE), EVIDENCE);
    assert.deepEqual(parseEvidence({ ...EVIDENCE, redactedSummary: '' }), {
        ...EVIDENCE,
        redactedSummary: '',
    });
});
test('parseEvidence は不正な入力に null を返す', () => {
    assert.equal(parseEvidence(null), null);
    assert.equal(parseEvidence(undefined), null);
    const { digest: _digest, ...noDigest } = EVIDENCE;
    assert.equal(parseEvidence(noDigest), null);
    assert.equal(parseEvidence({ ...EVIDENCE, toolVersion: 2 }), null);
    assert.equal(parseEvidence({ ...EVIDENCE, digest: '' }), null);
    assert.equal(parseEvidence({ ...EVIDENCE, redactedSummary: null }), null);
    const { redactedSummary: _redactedSummary, ...noSummary } = EVIDENCE;
    assert.equal(parseEvidence(noSummary), null);
});
test('parseComponent は版あり・版 null・版欠落（→null）を受け取る', () => {
    const base = { assetId: 'asset-1', product: 'nginx', evidenceIds: ['ev-1'] };
    assert.deepEqual(parseComponent({ ...base, version: '1.27.0' }), { ...base, version: '1.27.0' });
    assert.deepEqual(parseComponent({ ...base, version: null }), { ...base, version: null });
    assert.deepEqual(parseComponent(base), { ...base, version: null });
});
test('parseComponent は不正な入力に null を返す', () => {
    const base = { assetId: 'asset-1', product: 'nginx', version: null, evidenceIds: [] };
    assert.equal(parseComponent(null), null);
    assert.equal(parseComponent({ ...base, version: 42 }), null);
    assert.equal(parseComponent({ ...base, version: '' }), null);
    const { evidenceIds: _evidenceIds, ...noIds } = base;
    assert.equal(parseComponent(noIds), null);
    assert.equal(parseComponent({ ...base, evidenceIds: 'ev-1' }), null);
    assert.equal(parseComponent({ ...base, evidenceIds: [42] }), null);
    assert.equal(parseComponent({ ...base, evidenceIds: [''] }), null);
    assert.equal(parseComponent({ ...base, evidenceIds: [null] }), null);
    assert.equal(parseComponent({ ...base, product: '' }), null);
});
test('parseScope は正常な入力を受け取る', () => {
    const scope = {
        id: 'scope-1',
        allowedHosts: [{ host: 'example.com', includeSubdomains: true }],
        allowedOrigins: ['https://example.com'],
        mode: 'detailed',
    };
    assert.deepEqual(parseScope(scope), scope);
    assert.deepEqual(parseScope({ ...scope, allowedHosts: [], allowedOrigins: [], mode: 'simple' }), {
        ...scope,
        allowedHosts: [],
        allowedOrigins: [],
        mode: 'simple',
    });
});
test('parseScope は不正な入力に null を返す', () => {
    const scope = {
        id: 'scope-1',
        allowedHosts: [{ host: 'example.com', includeSubdomains: false }],
        allowedOrigins: ['https://example.com'],
        mode: 'public',
    };
    assert.equal(parseScope(null), null);
    assert.equal(parseScope({ ...scope, mode: 'bogus' }), null);
    const { mode: _mode, ...noMode } = scope;
    assert.equal(parseScope(noMode), null);
    assert.equal(parseScope({ ...scope, allowedHosts: [{ host: 'example.com' }] }), null);
    assert.equal(parseScope({ ...scope, allowedHosts: [{ host: 'example.com', includeSubdomains: 'yes' }] }), null);
    assert.equal(parseScope({ ...scope, allowedHosts: [{ host: '', includeSubdomains: true }] }), null);
    const { allowedOrigins: _allowedOrigins, ...noOrigins } = scope;
    assert.equal(parseScope(noOrigins), null);
    assert.equal(parseScope({ ...scope, allowedOrigins: [1] }), null);
    assert.equal(parseScope({ ...scope, id: '' }), null);
});
test('parseDiagnosticFinding は正常な入力を受け取る', () => {
    assert.deepEqual(parseDiagnosticFinding(FINDING), FINDING);
    assert.deepEqual(parseDiagnosticFinding({ ...FINDING, remediation: '' }), {
        ...FINDING,
        remediation: '',
    });
});
test('parseDiagnosticFinding は日本語ラベルの確度をキーへ寄せる', () => {
    assert.equal(parseDiagnosticFinding({ ...FINDING, confidence: '確認済み' })?.confidence, 'confirmed');
    assert.equal(parseDiagnosticFinding({ ...FINDING, confidence: '推定' })?.confidence, 'estimated');
    assert.equal(parseDiagnosticFinding({ ...FINDING, confidence: '未確認' })?.confidence, 'unverified');
});
test('parseDiagnosticFinding は不正な入力に null を返す', () => {
    assert.equal(parseDiagnosticFinding(null), null);
    assert.equal(parseDiagnosticFinding({ ...FINDING, confidence: 'high' }), null);
    assert.equal(parseDiagnosticFinding({ ...FINDING, confidence: 42 }), null);
    const { confidence: _confidence, ...noConfidence } = FINDING;
    assert.equal(parseDiagnosticFinding(noConfidence), null);
    assert.equal(parseDiagnosticFinding({ ...FINDING, classification: '' }), null);
    const { evidenceIds: _evidenceIds2, ...noIds } = FINDING;
    assert.equal(parseDiagnosticFinding(noIds), null);
    const { remediation: _remediation, ...noRemediation } = FINDING;
    assert.equal(parseDiagnosticFinding(noRemediation), null);
    assert.equal(parseDiagnosticFinding({ ...FINDING, remediation: 42 }), null);
});
test('parseDiagnosticFinding はプロトタイプ名の確度を拒否する', () => {
    for (const confidence of ['toString', '__proto__', 'constructor']) {
        assert.equal(parseDiagnosticFinding({ ...FINDING, confidence }), null);
        assert.equal(isDiagnosticFinding({ ...FINDING, confidence }), false);
    }
});
test('parseCoverage は正常な入力を受け取る（0も可）', () => {
    const coverage = { eligible: 10, attempted: 8, evaluated: 7, unknown: 1, excluded: 2, reasons: ['timeout'] };
    assert.deepEqual(parseCoverage(coverage), coverage);
    const zeros = { eligible: 0, attempted: 0, evaluated: 0, unknown: 0, excluded: 0, reasons: [] };
    assert.deepEqual(parseCoverage(zeros), zeros);
});
test('parseCoverage は不正な入力に null を返す', () => {
    const coverage = { eligible: 10, attempted: 8, evaluated: 7, unknown: 1, excluded: 2, reasons: [] };
    assert.equal(parseCoverage(null), null);
    assert.equal(parseCoverage(undefined), null);
    assert.equal(parseCoverage({ ...coverage, eligible: -1 }), null);
    assert.equal(parseCoverage({ ...coverage, attempted: 1.5 }), null);
    assert.equal(parseCoverage({ ...coverage, evaluated: '7' }), null);
    assert.equal(parseCoverage({ ...coverage, unknown: Number.NaN }), null);
    const { excluded: _excluded, ...noExcluded } = coverage;
    assert.equal(parseCoverage(noExcluded), null);
    assert.equal(parseCoverage({ ...coverage, reasons: 'timeout' }), null);
    assert.equal(parseCoverage({ ...coverage, reasons: [1] }), null);
    assert.equal(parseCoverage({ ...coverage, reasons: [''] }), null);
});
const job = (over) => ({ id: 'job-1', scopeId: 'scope-1', ...over });
test('parseScanJob は queued を受ける（null 明示でも欠落でも）', () => {
    const expected = { ...job({}), state: 'queued', startedAt: null, endedAt: null, errorCode: null };
    assert.deepEqual(parseScanJob(job({ state: 'queued', startedAt: null, endedAt: null, errorCode: null })), expected);
    assert.deepEqual(parseScanJob(job({ state: 'queued' })), expected);
});
test('parseScanJob は queued の矛盾した部分状態を拒否する', () => {
    assert.equal(parseScanJob(job({ state: 'queued', startedAt: T })), null);
    assert.equal(parseScanJob(job({ state: 'queued', endedAt: T })), null);
    assert.equal(parseScanJob(job({ state: 'queued', errorCode: 'E1' })), null);
});
test('parseScanJob は running を受ける', () => {
    assert.deepEqual(parseScanJob(job({ state: 'running', startedAt: T })), {
        ...job({}),
        state: 'running',
        startedAt: T,
        endedAt: null,
        errorCode: null,
    });
});
test('parseScanJob は running の矛盾した部分状態を拒否する', () => {
    assert.equal(parseScanJob(job({ state: 'running' })), null);
    assert.equal(parseScanJob(job({ state: 'running', startedAt: null })), null);
    assert.equal(parseScanJob(job({ state: 'running', startedAt: T, endedAt: T })), null);
    assert.equal(parseScanJob(job({ state: 'running', startedAt: T, errorCode: 'E1' })), null);
});
test('parseScanJob は completed を受ける', () => {
    assert.deepEqual(parseScanJob(job({ state: 'completed', startedAt: T, endedAt: T })), {
        ...job({}),
        state: 'completed',
        startedAt: T,
        endedAt: T,
        errorCode: null,
    });
});
test('parseScanJob は completed の矛盾した部分状態を拒否する', () => {
    assert.equal(parseScanJob(job({ state: 'completed', startedAt: T })), null);
    assert.equal(parseScanJob(job({ state: 'completed', startedAt: T, endedAt: T, errorCode: 'E1' })), null);
});
test('parseScanJob は partial を受ける（errorCode は文字列でも null でも）', () => {
    assert.deepEqual(parseScanJob(job({ state: 'partial', startedAt: T, endedAt: T, errorCode: null })), {
        ...job({}),
        state: 'partial',
        startedAt: T,
        endedAt: T,
        errorCode: null,
    });
    assert.deepEqual(parseScanJob(job({ state: 'partial', startedAt: T, endedAt: T, errorCode: 'E_PARTIAL' })), {
        ...job({}),
        state: 'partial',
        startedAt: T,
        endedAt: T,
        errorCode: 'E_PARTIAL',
    });
});
test('parseScanJob は partial の矛盾した部分状態を拒否する', () => {
    assert.equal(parseScanJob(job({ state: 'partial', startedAt: T })), null);
    assert.equal(parseScanJob(job({ state: 'partial', startedAt: T, endedAt: T, errorCode: 42 })), null);
    assert.equal(parseScanJob(job({ state: 'partial', startedAt: T, endedAt: T, errorCode: '' })), null);
});
test('parseScanJob は failed を受ける（時刻は null でも文字列でも、errorCode は必須）', () => {
    assert.deepEqual(parseScanJob(job({ state: 'failed', startedAt: null, endedAt: null, errorCode: 'E_BOOM' })), {
        ...job({}),
        state: 'failed',
        startedAt: null,
        endedAt: null,
        errorCode: 'E_BOOM',
    });
    assert.deepEqual(parseScanJob(job({ state: 'failed', startedAt: T, endedAt: T, errorCode: 'E_BOOM' })), {
        ...job({}),
        state: 'failed',
        startedAt: T,
        endedAt: T,
        errorCode: 'E_BOOM',
    });
});
test('parseScanJob は failed の矛盾した部分状態を拒否する', () => {
    assert.equal(parseScanJob(job({ state: 'failed', startedAt: T, endedAt: T })), null);
    assert.equal(parseScanJob(job({ state: 'failed', errorCode: null })), null);
    assert.equal(parseScanJob(job({ state: 'failed', errorCode: '' })), null);
    assert.equal(parseScanJob(job({ state: 'failed', errorCode: 42 })), null);
    assert.equal(parseScanJob(job({ state: 'failed', startedAt: 42, errorCode: 'E1' })), null);
});
test('parseScanJob は cancelled を受ける', () => {
    assert.deepEqual(parseScanJob(job({ state: 'cancelled', startedAt: T, endedAt: null })), {
        ...job({}),
        state: 'cancelled',
        startedAt: T,
        endedAt: null,
        errorCode: null,
    });
});
test('parseScanJob は cancelled の矛盾した部分状態を拒否する', () => {
    assert.equal(parseScanJob(job({ state: 'cancelled', errorCode: 'E1' })), null);
    assert.equal(parseScanJob(job({ state: 'cancelled', startedAt: 42 })), null);
});
test('parseScanJob は未知の状態と不正な入力に null を返す', () => {
    assert.equal(parseScanJob(null), null);
    assert.equal(parseScanJob(undefined), null);
    assert.equal(parseScanJob('job'), null);
    assert.equal(parseScanJob([]), null);
    assert.equal(parseScanJob(job({ state: 'done' })), null);
    assert.equal(parseScanJob(job({})), null);
    assert.equal(parseScanJob(job({ state: 'queued', id: '' })), null);
    assert.equal(parseScanJob({ id: 'job-1', state: 'queued' }), null);
});
test('is* ガードは parse と同じ判定をする', () => {
    assert.equal(isAsset(ASSET), true);
    assert.equal(isAsset(null), false);
    assert.equal(isAsset(EVIDENCE), false);
    assert.equal(isEvidence(EVIDENCE), true);
    assert.equal(isEvidence(undefined), false);
    assert.equal(isComponent({ assetId: 'a', product: 'p', version: null, evidenceIds: [] }), true);
    assert.equal(isComponent({ assetId: 'a', product: 'p', version: 1, evidenceIds: [] }), false);
    assert.equal(isScope({ id: 's', allowedHosts: [], allowedOrigins: [], mode: 'verified' }), true);
    assert.equal(isScope({ id: 's', allowedHosts: [], allowedOrigins: [], mode: 'bogus' }), false);
    assert.equal(isDiagnosticFinding(FINDING), true);
    assert.equal(isDiagnosticFinding({ ...FINDING, confidence: 'high' }), false);
    const coverage = { eligible: 1, attempted: 1, evaluated: 1, unknown: 0, excluded: 0, reasons: [] };
    assert.equal(isCoverage(coverage), true);
    assert.equal(isCoverage({ ...coverage, eligible: -1 }), false);
    assert.equal(isScanJob(job({ state: 'queued' })), true);
    assert.equal(isScanJob(job({ state: 'running' })), false);
    assert.equal(isScanJob(null), false);
});
test('parse 結果は入力と独立した凍結オブジェクト（配列も複製される）', () => {
    const ids = ['ev-1'];
    const parsed = parseComponent({ assetId: 'a', product: 'p', version: null, evidenceIds: ids });
    ids.push('ev-2');
    assert.deepEqual(parsed?.evidenceIds, ['ev-1']);
    assert.equal(Object.isFrozen(parsed), true);
    assert.equal(Object.isFrozen(parsed.evidenceIds), true);
});
