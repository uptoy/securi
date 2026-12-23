// Goal3 共通所見（web-types.mts）の実行時検証のみをテストする。型自体の検証は typecheck で担保する。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseWebFinding, FINDING_CLASSIFICATIONS, WEB_FINDING_SEVERITIES } from '../src/web-types.mjs';
const valid = (over = {}) => ({
    itemId: 'header:hsts',
    targetUrl: 'https://example.com/',
    detectedBy: 'testssl',
    vulnerabilityName: 'Strict-Transport-Security ヘッダなし',
    cveId: null,
    cweId: null,
    cvssScore: null,
    severity: 'Medium',
    severityBasis: '対象URLへの応答に Strict-Transport-Security が無かったため設定不備として Medium とした',
    evidence: 'https://example.com/ の応答ヘッダに Strict-Transport-Security が無い',
    evidenceConfidence: 'confirmed',
    impactConditions: 'HTTP へのダウングレードが可能な経路がある場合',
    businessImpact: '通信の傍受・改ざんの可能性',
    recommendedAction: 'Strict-Transport-Security を設定する',
    fixedVersion: null,
    officialSource: null,
    diagnosedAt: '2026-12-13T09:00:00+09:00',
    classification: '設定不備',
    ...over,
});
test('正常な最小入力を通し、省略した任意欄を null にし、結果を凍結する', () => {
    const finding = parseWebFinding(valid({ cveId: undefined, cweId: undefined, cvssScore: undefined, fixedVersion: undefined, officialSource: undefined }));
    assert.equal(finding.itemId, 'header:hsts');
    assert.equal(finding.cveId, null);
    assert.equal(finding.cweId, null);
    assert.equal(finding.cvssScore, null);
    assert.equal(finding.fixedVersion, null);
    assert.equal(finding.officialSource, null);
    assert.equal('improvementPriority' in finding, false);
    assert.equal(Object.isFrozen(finding), true);
});
test('完全な入力は値が保持され、CVE / CWE は大文字へ正規化される', () => {
    const finding = parseWebFinding(valid({
        itemId: 'sqli-search',
        targetUrl: 'https://example.com/search?q=test',
        detectedBy: 'zap',
        vulnerabilityName: 'SQL Injection',
        cveId: 'cve-2026-12345',
        cweId: 'cwe-89',
        cvssScore: 9.8,
        severity: 'Critical',
        severityBasis: 'SQL エラーの応答と注入確認の根拠による',
        evidenceConfidence: '確認済み',
        impactConditions: '検索パラメータ q を制御できる場合',
        businessImpact: 'データベース情報の漏えい',
        recommendedAction: 'パラメータ化クエリへ変更する',
        fixedVersion: '2.4.1',
        officialSource: 'https://nvd.nist.gov/vuln/detail/CVE-2026-12345',
        diagnosedAt: '2026-12-13T09:00:00Z',
        classification: '確認された脆弱性',
        improvementPriority: 'P1',
    }));
    assert.equal(finding.cveId, 'CVE-2026-12345');
    assert.equal(finding.cweId, 'CWE-89');
    assert.equal(finding.cvssScore, 9.8);
    assert.equal(finding.evidenceConfidence, 'confirmed');
    assert.equal(finding.improvementPriority, 'P1');
    assert.equal(finding.classification, '確認された脆弱性');
});
test('CWE は数値でも受け付け文字列へ変換する。深刻度は小文字でも受け付け大文字始まりへ正規化する', () => {
    const finding = parseWebFinding(valid({ cweId: 79, severity: 'high' }));
    assert.equal(finding.cweId, 'CWE-79');
    assert.equal(finding.severity, 'High');
});
test('判定分類の8区分をすべて受理し、区分一覧と深刻度一覧が型の列挙と一致する', () => {
    assert.deepEqual([...FINDING_CLASSIFICATIONS], ['確認された脆弱性', '脆弱性候補', '設定不備', 'サポート終了', '追加確認必要', '推奨設定確認', '未確認', '対象外']);
    assert.deepEqual([...WEB_FINDING_SEVERITIES], ['Critical', 'High', 'Medium', 'Low', 'Info']);
    for (const classification of FINDING_CLASSIFICATIONS) {
        assert.equal(parseWebFinding(valid({ classification })).classification, classification);
    }
});
test('余分なキーは結果に含めない', () => {
    const finding = parseWebFinding(valid({ unexpected: 'x', kev: true }));
    assert.equal('unexpected' in finding, false);
    assert.equal('kev' in finding, false);
});
test('オブジェクトでない入力を拒否する', () => {
    for (const input of [null, undefined, 42, 'finding', [], true]) {
        assert.throws(() => parseWebFinding(input), TypeError);
    }
});
test('必須文字列の欠落・空文字・空白だけを拒否する', () => {
    assert.throws(() => parseWebFinding(valid({ itemId: undefined })), TypeError);
    assert.throws(() => parseWebFinding(valid({ itemId: '' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ detectedBy: '   ' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ vulnerabilityName: 123 })), TypeError);
});
test('対象URLは http / https の絶対URLだけを認める', () => {
    assert.throws(() => parseWebFinding(valid({ targetUrl: 'not a url' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ targetUrl: '/relative/path' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ targetUrl: 'ftp://example.com/' })), TypeError);
    assert.equal(parseWebFinding(valid({ targetUrl: 'http://127.0.0.1:3000/' })).targetUrl, 'http://127.0.0.1:3000/');
});
test('深刻度の根拠（severityBasis）が必須で、空欄を拒否する', () => {
    assert.throws(() => parseWebFinding(valid({ severityBasis: undefined })), TypeError);
    assert.throws(() => parseWebFinding(valid({ severityBasis: '' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ severityBasis: '  ' })), TypeError);
});
test('未知の深刻度を拒否し、改善優先度と混同した値を深刻度に与えても拒否する', () => {
    assert.throws(() => parseWebFinding(valid({ severity: 'severe' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ severity: 'P1' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ severity: undefined })), TypeError);
    assert.throws(() => parseWebFinding(valid({ severity: 3 })), TypeError);
});
test('深刻度と証拠信頼度は継承プロパティ名を拒否する', () => {
    for (const key of ['__proto__', 'constructor', 'toString', 'prototype']) {
        assert.throws(() => parseWebFinding(valid({ severity: key })), TypeError);
        assert.throws(() => parseWebFinding(valid({ evidenceConfidence: key })), TypeError);
    }
});
test('CVSSスコアは 0.0〜10.0 の数値だけを認め、文字列や範囲外を拒否する', () => {
    assert.equal(parseWebFinding(valid({ cvssScore: 0 })).cvssScore, 0);
    assert.equal(parseWebFinding(valid({ cvssScore: 10 })).cvssScore, 10);
    assert.throws(() => parseWebFinding(valid({ cvssScore: -0.1 })), TypeError);
    assert.throws(() => parseWebFinding(valid({ cvssScore: 10.1 })), TypeError);
    assert.throws(() => parseWebFinding(valid({ cvssScore: Number.NaN })), TypeError);
    assert.throws(() => parseWebFinding(valid({ cvssScore: '7.5' })), TypeError);
});
test('CVE / CWE の形式が不正な値を拒否する', () => {
    assert.throws(() => parseWebFinding(valid({ cveId: 'CVE-2026-123' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ cveId: 'CVE202612345' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ cweId: 'CWE-X' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ cweId: 0 })), TypeError);
    assert.throws(() => parseWebFinding(valid({ cweId: 7.5 })), TypeError);
});
test('証拠信頼度は confirmed / estimated / unverified と日本語ラベルだけを認める', () => {
    assert.equal(parseWebFinding(valid({ evidenceConfidence: 'estimated' })).evidenceConfidence, 'estimated');
    assert.equal(parseWebFinding(valid({ evidenceConfidence: '推定' })).evidenceConfidence, 'estimated');
    assert.equal(parseWebFinding(valid({ evidenceConfidence: '未確認' })).evidenceConfidence, 'unverified');
    assert.throws(() => parseWebFinding(valid({ evidenceConfidence: 'sure' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ evidenceConfidence: undefined })), TypeError);
});
test('本文欄（証拠・影響条件・事業上の影響・推奨対応）は文字列を必須とし、空文字は認める', () => {
    const finding = parseWebFinding(valid({ evidence: '', impactConditions: '', businessImpact: '', recommendedAction: '' }));
    assert.equal(finding.evidence, '');
    assert.throws(() => parseWebFinding(valid({ evidence: undefined })), TypeError);
    assert.throws(() => parseWebFinding(valid({ recommendedAction: null })), TypeError);
});
test('公式情報源は http / https のURLだけを認め、null は認める', () => {
    assert.equal(parseWebFinding(valid({ officialSource: null })).officialSource, null);
    assert.throws(() => parseWebFinding(valid({ officialSource: 'not a url' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ officialSource: 'ftp://example.com/' })), TypeError);
});
test('診断日時は ISO 8601 の日時だけを認める', () => {
    assert.equal(parseWebFinding(valid({ diagnosedAt: '2026-12-13T09:00:00.123+09:00' })).diagnosedAt, '2026-12-13T09:00:00.123+09:00');
    assert.throws(() => parseWebFinding(valid({ diagnosedAt: '2026-12-13' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ diagnosedAt: '2026-13-01T00:00:00Z' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ diagnosedAt: 'yesterday' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ diagnosedAt: undefined })), TypeError);
});
test('判定分類が8区分以外なら拒否する', () => {
    assert.throws(() => parseWebFinding(valid({ classification: 'vulnerable' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ classification: undefined })), TypeError);
});
test('改善優先度は P1 / P2 / P3 / null だけを認め、深刻度の語を拒否する', () => {
    assert.equal(parseWebFinding(valid({ improvementPriority: 'P2' })).improvementPriority, 'P2');
    assert.equal(parseWebFinding(valid({ improvementPriority: null })).improvementPriority, null);
    assert.throws(() => parseWebFinding(valid({ improvementPriority: 'P4' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ improvementPriority: 'High' })), TypeError);
    assert.throws(() => parseWebFinding(valid({ improvementPriority: 'high' })), TypeError);
});
