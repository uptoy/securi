// T-006/T-011（深刻度部分）: 未知の深刻度を info へ黙って潰さず severityRaw で保持する。
// makeFinding → convertFinding の連鎖、統合（dedupe）、Lab 変換を固定する。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CONFIDENCE, countUnknownSeverity, dedupe, isSeverityPending, makeFinding, severityRawOf, } from '../src/normalize/common.mjs';
import { convertFinding } from '../src/web-finding-normalize.mjs';
import { labFindingsToChecks } from '../src/web-active-findings.mjs';
function required(value, message) {
    if (value === undefined)
        throw new Error(message);
    return value;
}
const baseInput = (over = {}) => ({
    tool: 'zap',
    category: 'xss',
    title: 'Cross Site Scripting (Reflected)',
    severity: 'high',
    target: 'https://example.com/search?q=test',
    evidence: 'reflection observed',
    confidence: '推定',
    remediation: 'escape',
    ...over,
});
test('makeFinding: 未知の深刻度は severityRaw を保持し、確認済みを名乗っても未確認に寄る', () => {
    const finding = makeFinding({
        tool: 'zap', category: 'xss', title: 'x', target: 'http://127.0.0.1:3000/',
        severity: 'UNKNOWN', confidence: CONFIDENCE.confirmed,
    });
    assert.equal(finding.severity, 'info');
    assert.equal(severityRawOf(finding), 'UNKNOWN');
    assert.equal(isSeverityPending(finding), true);
    assert.equal(finding.confidence, CONFIDENCE.unverified);
});
test('makeFinding: 既知の深刻度は従来の形（severityRaw 欄なし）を保つ', () => {
    const finding = makeFinding({
        tool: 'zap', category: 'xss', title: 'x', target: 'http://127.0.0.1:3000/',
        severity: 'High', confidence: CONFIDENCE.estimated,
    });
    assert.equal(finding.severity, 'high');
    assert.equal('severityRaw' in finding, false);
    assert.equal(finding.confidence, CONFIDENCE.estimated);
    assert.equal(isSeverityPending(finding), false);
});
test('makeFinding: 確度省略は推定で埋めず未確認、深刻度欠落は原文（空）付きで保留', () => {
    const noConfidence = makeFinding({
        tool: 'zap', category: 'xss', title: 'x', target: 'http://127.0.0.1:3000/', severity: 'low',
    });
    assert.equal(noConfidence.confidence, CONFIDENCE.unverified);
    const missing = makeFinding({ tool: 'zap', category: 'xss', title: 'x', target: 'http://127.0.0.1:3000/' });
    assert.equal(severityRawOf(missing), '');
    assert.equal(isSeverityPending(missing), true);
    assert.equal(countUnknownSeverity([noConfidence, missing]), 1);
});
test('makeFinding: 原文と正規化値の矛盾は保留にする', () => {
    const finding = makeFinding({
        tool: 'zap', category: 'xss', title: 'x', target: 'http://127.0.0.1:3000/',
        severity: 'high', severityRaw: 'low', confidence: CONFIDENCE.confirmed,
    });
    assert.equal(finding.severity, 'high');
    assert.equal(severityRawOf(finding), 'low');
    assert.equal(finding.confidence, CONFIDENCE.unverified);
});
test('dedupe: 確度は弱い方へ寄せ、未知の原文は統合でも消えない', () => {
    const known = makeFinding({
        tool: 'zap', category: 'xss', title: 'XSS', target: 'http://127.0.0.1:3000/search?q=x',
        severity: 'high', confidence: CONFIDENCE.confirmed, dedupe_key: 'xss|/search|q',
    });
    const weaker = makeFinding({
        tool: 'wapiti', category: 'xss', title: 'XSS', target: 'http://127.0.0.1:3000/search?q=x',
        severity: 'medium', confidence: CONFIDENCE.estimated, dedupe_key: 'xss|/search|q',
    });
    const mergedKnown = required(dedupe([known, weaker])[0], 'merged known finding must exist');
    assert.equal(mergedKnown.confidence, CONFIDENCE.estimated);
    assert.equal('severityRaw' in mergedKnown, false);
    const unknown = makeFinding({
        tool: 'nuclei', category: 'xss', title: 'XSS', target: 'http://127.0.0.1:3000/search?q=x',
        severity: 'severe-ish', confidence: CONFIDENCE.confirmed, dedupe_key: 'xss|/search|q',
    });
    const mergedUnknown = required(dedupe([known, unknown])[0], 'merged unknown finding must exist');
    assert.equal(mergedUnknown.severity, 'high');
    assert.equal(severityRawOf(mergedUnknown), 'severe-ish');
    assert.equal(mergedUnknown.confidence, CONFIDENCE.unverified);
    assert.equal(isSeverityPending(mergedUnknown), true);
});
test('連鎖: makeFinding の未知深刻度は convertFinding で info にならず保留になる', () => {
    const finding = makeFinding({
        tool: 'zap', category: 'xss', title: 'XSS', target: 'https://example.com/search?q=x',
        evidence: 'reflection observed', severity: 'UNKNOWN', confidence: CONFIDENCE.confirmed,
        remediation: 'escape',
    });
    const out = convertFinding(finding);
    assert.equal(out.severity, null);
    assert.equal(out.severityRaw, 'UNKNOWN');
    assert.equal(out.evidenceConfidence, 'unverified');
    assert.equal(out.pending, true);
    assert.ok(out.pendingReasons.some((r) => r.startsWith('severity保留:未知表記')));
});
test('連鎖: makeFinding の既知 info は convertFinding でも Info として確定する', () => {
    const finding = makeFinding({
        tool: 'zap', category: 'xss', title: 'XSS', target: 'https://example.com/search?q=x',
        evidence: 'reflection observed', severity: 'info', confidence: CONFIDENCE.estimated,
        remediation: 'escape',
    });
    const out = convertFinding(finding);
    assert.equal(out.severity, 'Info');
    assert.equal(out.severityRaw, 'info');
    assert.equal(out.evidenceConfidence, 'estimated');
});
test('convertFinding: severityRaw があれば潰れた severity より原文を信じ、矛盾は保留にする', () => {
    const collapsed = convertFinding(baseInput({ severity: 'info', severityRaw: 'UNKNOWN', confidence: '確認済み' }));
    assert.equal(collapsed.severity, null);
    assert.equal(collapsed.severityRaw, 'UNKNOWN');
    assert.equal(collapsed.evidenceConfidence, 'unverified');
    const conflict = convertFinding(baseInput({ severity: 'high', severityRaw: 'low' }));
    assert.equal(conflict.severity, null);
    assert.equal(conflict.severityRaw, 'low');
    assert.ok(conflict.pendingReasons.some((r) => r.startsWith('severity保留:正規化値と原文の矛盾')));
    const emptyRaw = convertFinding(baseInput({ severity: 'info', severityRaw: '' }));
    assert.equal(emptyRaw.severity, null);
    assert.equal(emptyRaw.severityRaw, '');
    const numericRaw = { ...baseInput(), severityRaw: '9.8' };
    Reflect.deleteProperty(numericRaw, 'severity');
    const recovered = convertFinding(numericRaw);
    assert.equal(recovered.severity, 'Critical');
    assert.equal(recovered.severityRaw, '9.8');
});
test('labFindingsToChecks: 未知は rawSeverity / severityRaw 付きで unconfirmed、既知は従来形', () => {
    const unknown = required(labFindingsToChecks([
        { id: 'u1', tool: 'nuclei', category: 'xss', title: 'Mystery', severity: 'severe', evidence: 'e' },
    ]).checks[0], 'unknown lab check must exist');
    assert.equal(unknown.severity, 'info');
    assert.equal(unknown.status, 'unconfirmed');
    assert.equal(unknown.rawSeverity, 'severe');
    assert.equal(unknown.severityRaw, 'severe');
    assert.equal(unknown.confidence, 'low');
    const known = required(labFindingsToChecks([
        { id: 'k1', tool: 'nuclei', category: 'xss', title: 'Known', severity: 'high', evidence: 'e' },
    ]).checks[0], 'known lab check must exist');
    assert.equal(known.status, 'review');
    assert.equal('rawSeverity' in known, false);
    assert.equal('severityRaw' in known, false);
    const viaRaw = required(labFindingsToChecks([
        { id: 'r1', tool: 'nuclei', category: 'xss', title: 'Via raw', severity: 'info', severityRaw: 'weird', evidence: 'e' },
    ]).checks[0], 'raw lab check must exist');
    assert.equal(viaRaw.status, 'unconfirmed');
    assert.equal(viaRaw.severityRaw, 'weird');
    const recovered = required(labFindingsToChecks([
        { id: 'r2', tool: 'nuclei', category: 'xss', title: 'Recovered', severity: 'info', severityRaw: 'high', evidence: 'e' },
    ]).checks[0], 'recovered lab check must exist');
    assert.equal(recovered.severity, 'high');
    assert.equal(recovered.status, 'review');
});
// 再監査是正: 深刻度欠落でも確度は未確認へ寄る／矛盾した原文は保留として数える。
test('makeFinding: 深刻度欠落は確度指定があっても未確認、矛盾原文は保留', () => {
    const missing = makeFinding({
        tool: 'retire', category: 'xss', title: 'x', target: 'http://127.0.0.1:3000/',
        confidence: CONFIDENCE.estimated,
    });
    assert.equal(missing.confidence, CONFIDENCE.unverified);
    assert.equal(isSeverityPending(missing), true);
    assert.equal(countUnknownSeverity([missing]), 1);
    const contradiction = makeFinding({
        tool: 'zap', category: 'xss', title: 'x', target: 'http://127.0.0.1:3000/',
        severity: 'info', severityRaw: 'high', confidence: CONFIDENCE.estimated,
    });
    assert.equal(isSeverityPending(contradiction), true);
    assert.equal(countUnknownSeverity([contradiction]), 1);
});
