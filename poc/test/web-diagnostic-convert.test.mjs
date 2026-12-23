// web-diagnostic-convert.mts のテスト。Finding <-> DiagnosticFinding の変換、
// 確度のラベル<->キー、往復一致、未知欄の破棄、写さない欄の明示的な既定値を検証する。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CONFIDENCE, makeFinding } from '../src/normalize/common.mjs';
import { isDiagnosticFinding, isRecord, parseDiagnosticFinding } from '../src/web-types.mjs';
import { confidenceKeyToLabel, confidenceLabelToKey, diagnosticToFinding, findingToDiagnostic, } from '../src/web-diagnostic-convert.mjs';
const FINDING = makeFinding({
    tool: 'zap',
    source: 'zap',
    mode: 'detailed',
    category: 'header:hsts',
    title: 'Strict-Transport-Security header missing',
    severity: 'medium',
    target: 'https://example.com/',
    evidence: 'header absent',
    confidence: CONFIDENCE.confirmed,
    cve: ['CVE-2024-0001'],
    cvss: 5.3,
    remediation: 'HSTS を有効化する',
});
const DIAGNOSTIC = {
    id: 'finding-1',
    assetId: 'asset-1',
    classification: '設定不備',
    confidence: 'estimated',
    evidenceIds: ['ev-1'],
    references: ['https://example.com/policy'],
    remediation: 'HSTS を有効化する',
};
const FINDING_KEYS = [
    'id', 'tool', 'source', 'mode', 'category', 'title', 'severity', 'target',
    'evidence', 'confidence', 'cve', 'cvss', 'kev', 'remediation', 'dedupe_key', 'sources',
];
const DIAGNOSTIC_KEYS = ['id', 'assetId', 'classification', 'confidence', 'evidenceIds', 'references', 'remediation'];
function callUnknown(fn, args) {
    if (typeof fn !== 'function')
        assert.fail('call target must be a function');
    const result = Reflect.apply(fn, undefined, [...args]);
    return result;
}
function isConfidenceKey(value) {
    return value === 'confirmed' || value === 'estimated' || value === 'unverified';
}
function requiredDiagnostic(value) {
    if (value === null) {
        throw new Error('expected a DiagnosticFinding');
    }
    return value;
}
function isFinding(value) {
    if (!isRecord(value))
        return false;
    return (typeof value['id'] === 'string'
        && typeof value['tool'] === 'string'
        && typeof value['source'] === 'string'
        && typeof value['mode'] === 'string'
        && typeof value['category'] === 'string'
        && typeof value['title'] === 'string'
        && typeof value['severity'] === 'string'
        && typeof value['target'] === 'string'
        && typeof value['evidence'] === 'string'
        && typeof value['confidence'] === 'string'
        && Array.isArray(value['cve'])
        && (typeof value['cvss'] === 'number' || value['cvss'] === null)
        && typeof value['kev'] === 'boolean'
        && typeof value['remediation'] === 'string'
        && typeof value['dedupe_key'] === 'string'
        && Array.isArray(value['sources']));
}
function diagnosticToFindingUnknown(value, options) {
    const result = options === undefined
        ? callUnknown(diagnosticToFinding, [value])
        : callUnknown(diagnosticToFinding, [value, options]);
    if (!isFinding(result)) {
        throw new Error('expected a Finding');
    }
    return result;
}
// ---- 確度 ----
test('confidenceKeyToLabel は CONFIDENCE のキー->ラベルを再利用する', () => {
    assert.equal(confidenceKeyToLabel('confirmed'), CONFIDENCE.confirmed);
    assert.equal(confidenceKeyToLabel('estimated'), CONFIDENCE.estimated);
    assert.equal(confidenceKeyToLabel('unverified'), CONFIDENCE.unverified);
    assert.equal(confidenceKeyToLabel('confirmed'), '確認済み');
    assert.equal(confidenceKeyToLabel('estimated'), '推定');
    assert.equal(confidenceKeyToLabel('unverified'), '未確認');
});
test('confidenceKeyToLabel は未知のキーに TypeError を投げる（undefined を返さない）', () => {
    const expected = { name: 'TypeError', message: /unknown confidence key/ };
    const invalidKeys = ['bogus', 'toString', '', null, 42];
    for (const invalidKey of invalidKeys) {
        assert.throws(() => {
            callUnknown(confidenceKeyToLabel, [invalidKey]);
        }, invalidKey === 'bogus' ? expected : TypeError);
    }
});
test('confidenceLabelToKey は日本語ラベルと英語キーの両方をキーへ寄せる', () => {
    assert.equal(confidenceLabelToKey('確認済み'), 'confirmed');
    assert.equal(confidenceLabelToKey('推定'), 'estimated');
    assert.equal(confidenceLabelToKey('未確認'), 'unverified');
    assert.equal(confidenceLabelToKey('confirmed'), 'confirmed');
    assert.equal(confidenceLabelToKey('estimated'), 'estimated');
    assert.equal(confidenceLabelToKey('unverified'), 'unverified');
    assert.equal(confidenceLabelToKey(' 推定 '), 'estimated');
});
test('confidenceLabelToKey は未知の文字列に TypeError を投げる（推測で寄せない）', () => {
    const expected = { name: 'TypeError', message: /unknown confidence label/ };
    assert.throws(() => confidenceLabelToKey('high'), expected);
    assert.throws(() => confidenceLabelToKey('bogus'), TypeError);
    assert.throws(() => confidenceLabelToKey(''), TypeError);
    assert.throws(() => confidenceLabelToKey('  '), TypeError);
    assert.throws(() => confidenceLabelToKey('toString'), TypeError);
    assert.throws(() => confidenceLabelToKey('constructor'), TypeError);
    const invalidLabels = [42, null];
    for (const invalidLabel of invalidLabels) {
        assert.throws(() => {
            callUnknown(confidenceLabelToKey, [invalidLabel]);
        }, TypeError);
    }
});
// ---- Finding -> DiagnosticFinding ----
test('findingToDiagnostic は写す欄を写し、残りは捨てて evidenceIds / references を空にする', () => {
    const converted = requiredDiagnostic(findingToDiagnostic(FINDING, { assetId: 'asset-1' }));
    assert.deepEqual(converted, {
        id: FINDING.id,
        assetId: 'asset-1',
        classification: 'header:hsts',
        confidence: 'confirmed',
        evidenceIds: [],
        references: [],
        remediation: 'HSTS を有効化する',
    });
    assert.equal(isDiagnosticFinding(converted), true);
    assert.equal(Object.isFrozen(converted), true);
    assert.equal(Object.isFrozen(converted.evidenceIds), true);
});
test('findingToDiagnostic は確度の3バリアントをすべてキーへ寄せる', () => {
    for (const [key, label] of Object.entries(CONFIDENCE)) {
        if (!isConfidenceKey(key)) {
            throw new Error(`unexpected confidence key: ${key}`);
        }
        const finding = { ...FINDING, confidence: label };
        assert.equal(findingToDiagnostic(finding, { assetId: 'asset-1' })?.confidence, key);
    }
});
test('findingToDiagnostic は evidenceIds / references の options を写す', () => {
    const converted = requiredDiagnostic(findingToDiagnostic(FINDING, {
        assetId: 'asset-1',
        evidenceIds: ['ev-1', 'ev-2'],
        references: ['https://example.com/policy'],
    }));
    assert.deepEqual(converted.evidenceIds, ['ev-1', 'ev-2']);
    assert.deepEqual(converted.references, ['https://example.com/policy']);
});
test('findingToDiagnostic は変換できない入力に null を返す', () => {
    assert.equal(findingToDiagnostic(null, { assetId: 'asset-1' }), null);
    assert.equal(findingToDiagnostic({ ...FINDING, confidence: 'bogus' }, { assetId: 'asset-1' }), null);
    assert.equal(findingToDiagnostic({ ...FINDING, category: '' }, { assetId: 'asset-1' }), null);
    assert.equal(findingToDiagnostic({ ...FINDING, category: '   ' }, { assetId: 'asset-1' }), null);
    assert.equal(findingToDiagnostic(FINDING, { assetId: '' }), null);
    assert.equal(findingToDiagnostic(FINDING, { assetId: '  ' }), null);
    assert.equal(callUnknown(findingToDiagnostic, [FINDING, {}]), null);
    assert.equal(findingToDiagnostic(FINDING), null);
    assert.equal(findingToDiagnostic(FINDING, { assetId: 'asset-1', evidenceIds: [''] }), null);
    assert.equal(callUnknown(findingToDiagnostic, [FINDING, { assetId: 'asset-1', references: [42] }]), null);
});
test('findingToDiagnostic は未知欄を出力に含めない', () => {
    const converted = requiredDiagnostic(findingToDiagnostic({ ...FINDING, extra: 'drop-me', assetId: 'forged' }, { assetId: 'asset-1' }));
    assert.deepEqual(Object.keys(converted).sort(), [...DIAGNOSTIC_KEYS].sort());
    assert.deepEqual(parseDiagnosticFinding(converted), converted);
});
// ---- DiagnosticFinding -> Finding ----
test('diagnosticToFinding は写す欄を写し、残りは文書化した既定値にする', () => {
    const converted = diagnosticToFinding(DIAGNOSTIC);
    assert.deepEqual(converted, {
        id: 'finding-1',
        tool: '',
        source: '',
        mode: '',
        category: '設定不備',
        title: '',
        severity: 'info',
        target: '',
        evidence: '',
        confidence: '推定',
        cve: [],
        cvss: null,
        kev: false,
        remediation: 'HSTS を有効化する',
        dedupe_key: '設定不備|finding-1',
        sources: [],
    });
    assert.equal(Object.isFrozen(converted), true);
    assert.equal(Object.isFrozen(converted.cve), true);
    assert.equal(Object.isFrozen(converted.sources), true);
});
test('diagnosticToFinding は確度の3キーをすべてラベルへ寄せる', () => {
    for (const [key, label] of Object.entries(CONFIDENCE)) {
        if (!isConfidenceKey(key)) {
            throw new Error(`unexpected confidence key: ${key}`);
        }
        assert.equal(diagnosticToFinding({ ...DIAGNOSTIC, confidence: key }).confidence, label);
    }
});
test('diagnosticToFinding は options の欄を写し、sources 省略時は [tool] にする', () => {
    const converted = diagnosticToFinding(DIAGNOSTIC, {
        tool: 'zap',
        source: 'zap',
        mode: 'detailed',
        title: 'title',
        severity: 'high',
        target: 'https://example.com/',
        evidence: 'ev',
        cve: ['CVE-2024-0001'],
        cvss: 7.5,
        kev: true,
        dedupeKey: 'custom-key',
    });
    assert.equal(converted.tool, 'zap');
    assert.equal(converted.severity, 'high');
    assert.equal(converted.cvss, 7.5);
    assert.equal(converted.kev, true);
    assert.equal(converted.dedupe_key, 'custom-key');
    assert.deepEqual(converted.sources, ['zap']);
    const withSources = diagnosticToFinding(DIAGNOSTIC, { tool: 'zap', sources: ['zap', 'nuclei'] });
    assert.deepEqual(withSources.sources, ['zap', 'nuclei']);
});
test('diagnosticToFinding は options の配列を複製して凍結する（入力と独立）', () => {
    const cve = ['CVE-2024-0001'];
    const sources = ['zap'];
    const converted = diagnosticToFinding(DIAGNOSTIC, { cve, sources });
    cve.push('CVE-2024-0002');
    sources.push('nuclei');
    assert.deepEqual(converted.cve, ['CVE-2024-0001']);
    assert.deepEqual(converted.sources, ['zap']);
    assert.equal(Object.isFrozen(converted.cve), true);
    assert.throws(() => converted.cve.push('CVE-2024-0002'), TypeError);
});
test('diagnosticToFinding は null や不正な入力に TypeError を投げる（黙って進めない）', () => {
    const expected = { name: 'TypeError', message: /valid DiagnosticFinding/ };
    const garbageInputs = [null, undefined, 42, 'garbage', [], {}];
    for (const garbage of garbageInputs) {
        assert.throws(() => {
            callUnknown(diagnosticToFinding, [garbage]);
        }, expected);
    }
    assert.throws(() => {
        callUnknown(diagnosticToFinding, [{ ...DIAGNOSTIC, confidence: 'bogus' }]);
    }, expected);
    assert.throws(() => diagnosticToFinding({ ...DIAGNOSTIC, id: '' }), expected);
    assert.throws(() => diagnosticToFinding({ ...DIAGNOSTIC, classification: '   ' }), expected);
    const noAssetId = { ...DIAGNOSTIC };
    delete noAssetId['assetId'];
    assert.throws(() => {
        callUnknown(diagnosticToFinding, [noAssetId]);
    }, expected);
});
test('diagnosticToFinding は未知欄を出力に含めず、assetId / evidenceIds / references を捨てる', () => {
    const converted = diagnosticToFindingUnknown({ ...DIAGNOSTIC, extra: 'drop-me', title: 'forged' });
    assert.deepEqual(Object.keys(converted).sort(), [...FINDING_KEYS].sort());
});
// ---- 往復 ----
test('往復 Diagnostic -> Finding -> Diagnostic は全欄一致する（assetId と配列を戻した場合）', () => {
    const finding = diagnosticToFinding(DIAGNOSTIC);
    const back = findingToDiagnostic(finding, {
        assetId: DIAGNOSTIC.assetId,
        evidenceIds: DIAGNOSTIC.evidenceIds,
        references: DIAGNOSTIC.references,
    });
    assert.deepEqual(back, DIAGNOSTIC);
});
test('往復 Diagnostic -> Finding -> Diagnostic は配列を戻さなければ空配列になる（明示的な破棄）', () => {
    const back = findingToDiagnostic(diagnosticToFinding(DIAGNOSTIC), { assetId: DIAGNOSTIC.assetId });
    assert.deepEqual(back, { ...DIAGNOSTIC, evidenceIds: [], references: [] });
});
test('往復 Finding -> Diagnostic -> Finding は写す欄だけ一致し、残りは既定値になる', () => {
    const diagnostic = requiredDiagnostic(findingToDiagnostic(FINDING, { assetId: 'asset-1' }));
    const back = diagnosticToFinding(diagnostic);
    assert.equal(back.id, FINDING.id);
    assert.equal(back.category, FINDING.category);
    assert.equal(back.confidence, FINDING.confidence);
    assert.equal(back.remediation, FINDING.remediation);
    assert.equal(back.tool, '');
    assert.equal(back.severity, 'info');
    assert.equal(back.cvss, null);
    assert.equal(back.kev, false);
    assert.deepEqual(back.cve, []);
});
test('往復 Finding -> Diagnostic -> Finding は捨てた欄を options で戻せば元の Finding と一致する', () => {
    const back = diagnosticToFinding(requiredDiagnostic(findingToDiagnostic(FINDING, { assetId: 'asset-1' })), {
        tool: FINDING.tool,
        source: FINDING.source,
        mode: FINDING.mode,
        title: FINDING.title,
        severity: FINDING.severity,
        target: FINDING.target,
        evidence: FINDING.evidence,
        cve: FINDING.cve,
        cvss: FINDING.cvss,
        kev: FINDING.kev,
        dedupeKey: FINDING.dedupe_key,
        sources: FINDING.sources,
    });
    assert.deepEqual(back, FINDING);
});
test('分類文字列は両方向でそのまま保持される', () => {
    for (const classification of ['header:csp', '設定不備', 'js-lib', 'xss']) {
        const diagnostic = { ...DIAGNOSTIC, classification };
        assert.equal(diagnosticToFinding(diagnostic).category, classification);
        assert.equal(findingToDiagnostic({ ...FINDING, category: classification }, { assetId: 'asset-1' })?.classification, classification);
    }
});
test('長い remediation も往復で切り捨てられない（makeFinding を経由しない）', () => {
    const long = '修正'.repeat(300);
    const diagnostic = { ...DIAGNOSTIC, remediation: long };
    const finding = diagnosticToFinding(diagnostic);
    assert.equal(finding.remediation, long);
    assert.equal(findingToDiagnostic(finding, { assetId: DIAGNOSTIC.assetId })?.remediation, long);
});
