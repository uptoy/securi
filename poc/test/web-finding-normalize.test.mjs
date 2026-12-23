// web-finding-normalize.mts（生成物 web-finding-normalize.mjs）の変換規則のテスト。
// 入力は normalize/common.mjs の makeFinding 形を基礎とし、材料の任意欄を足した形。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { convertFinding, convertFindings } from '../src/web-finding-normalize.mjs';
function mustString(value, label) {
    if (value === null)
        assert.fail(label);
    return value;
}
const base = (over = {}) => ({
    id: 'abc123def456',
    tool: 'zap',
    source: 'zap 2.14.0',
    mode: 'passive',
    category: 'xss',
    title: 'Cross Site Scripting (Reflected)',
    severity: 'high',
    target: 'https://example.com/search?q=test',
    evidence: "[param: q] <script>alert(1)</script> の反射を確認（件数 3、ZAP の信頼度 3（高））",
    confidence: '推定',
    cve: [],
    cvss: null,
    kev: false,
    remediation: '入力値をエスケープする',
    dedupe_key: 'xss|/search|q',
    sources: ['zap'],
    ...over,
});
test('makeFinding形＋材料欄を共通所見へ写し、深刻度は根拠付きで確定する', () => {
    const out = convertFinding(base({
        cve: ['cve-2026-12345'],
        cwe: ['CWE-79'],
        cvss: 6.1,
        references: ['https://owasp.org/www-community/attacks/xss/'],
        fixedVersion: '2.4.1',
        scannedAt: '2026-12-13T09:00:00+09:00',
        impactConditions: '検索パラメータ q を制御できる場合',
        businessImpact: '利用者のセッション hijack の可能性',
        classification: '確認された脆弱性',
    }));
    assert.equal(out.itemId, 'xss');
    assert.equal(out.targetUrl, 'https://example.com/search?q=test');
    assert.equal(out.rawTarget, 'https://example.com/search?q=test');
    assert.equal(out.detectedBy, 'zap');
    assert.equal(out.vulnerabilityName, 'Cross Site Scripting (Reflected)');
    assert.equal(out.cveId, 'CVE-2026-12345');
    assert.deepEqual(out.cveIds, ['CVE-2026-12345']);
    assert.equal(out.cweId, 'CWE-79');
    assert.deepEqual(out.cweIds, ['CWE-79']);
    assert.equal(out.cvssScore, 6.1);
    assert.equal(out.cvssRaw, '6.1');
    assert.equal(out.severity, 'High');
    assert.equal(out.severityRaw, 'high');
    assert.ok(mustString(out.severityBasis, 'severityBasis must not be null').includes('深刻度表記「high」を「High」へ正規化'));
    assert.ok(mustString(out.severityBasis, 'severityBasis must not be null').includes('CVSSスコア: 6.1'));
    assert.equal(out.evidenceConfidence, 'estimated');
    assert.equal(out.impactConditions, '検索パラメータ q を制御できる場合');
    assert.equal(out.businessImpact, '利用者のセッション hijack の可能性');
    assert.equal(out.recommendedAction, '入力値をエスケープする');
    assert.equal(out.fixedVersion, '2.4.1');
    assert.equal(out.officialSource, 'https://owasp.org/www-community/attacks/xss/');
    assert.deepEqual(out.references, ['https://owasp.org/www-community/attacks/xss/']);
    assert.equal(out.diagnosedAt, '2026-12-13T09:00:00+09:00');
    assert.equal(out.classification, '確認された脆弱性');
    assert.equal(out.pending, false);
    assert.deepEqual(out.pendingReasons, []);
    assert.equal(out.legacyId, 'abc123def456');
    assert.equal(out.dedupeKey, 'xss|/search|q');
    assert.deepEqual(out.sources, ['zap']);
    assert.equal(Object.isFrozen(out), true);
    assert.equal(Object.isFrozen(out.cveIds), true);
});
test('深刻度の別名は正規化規則どおり写す', () => {
    assert.equal(convertFinding(base({ severity: 'moderate' })).severity, 'Medium');
    assert.equal(convertFinding(base({ severity: 'important' })).severity, 'High');
    assert.equal(convertFinding(base({ severity: 'informational' })).severity, 'Info');
    assert.equal(convertFinding(base({ severity: 'CRITICAL' })).severity, 'Critical');
    assert.equal(convertFinding(base({ severity: 9.8 })).severity, 'Critical');
    assert.equal(convertFinding(base({ severity: 0 })).severity, 'Info');
});
test('不明な深刻度表記は info へ寄せず保留にし、表記を残す', () => {
    for (const raw of ['WARN', 'UNKNOWN', '严重度不明']) {
        const out = convertFinding(base({ severity: raw }));
        assert.equal(out.severity, null);
        assert.equal(out.severityBasis, null);
        assert.equal(out.severityRaw, raw);
        assert.equal(out.pending, true);
        assert.ok(out.pendingReasons.some((r) => r.startsWith('severity保留:未知表記')));
    }
    const outOfRange = convertFinding(base({ severity: 42 }));
    assert.equal(outOfRange.severity, null);
    assert.equal(outOfRange.severityRaw, '42');
});
test('深刻度名が既知でも根拠（evidence / severityBasis）が無ければ確定しない', () => {
    const noEvidence = convertFinding(base({ severity: 'high', evidence: '' }));
    assert.equal(noEvidence.severity, null);
    assert.ok(noEvidence.pendingReasons.some((r) => r.startsWith('severity保留:根拠未確認')));
    const missingInput = { ...base() };
    delete missingInput.severity;
    const missing = convertFinding(missingInput);
    assert.equal(missing.severity, null);
    assert.equal(missing.severityRaw, null);
    assert.ok(missing.pendingReasons.some((r) => r.startsWith('severity保留:欠落')));
    const explicit = convertFinding(base({ severity: 'low', evidence: '', severityBasis: '応答ヘッダの照合で確認したため Low とした' }));
    assert.equal(explicit.severity, 'Low');
    assert.equal(explicit.severityBasis, '応答ヘッダの照合で確認したため Low とした');
});
test('CWE は数値・文字列・配列・別名から数値順の一覧へ寄せ、読めない値は残す', () => {
    const out = convertFinding(base({ cwe: ['79', 'CWE-352', 89], cweid: 'cwe-79' }));
    assert.deepEqual(out.cweIds, ['CWE-79', 'CWE-89', 'CWE-352']);
    assert.equal(out.cweId, 'CWE-79');
    const bad = convertFinding(base({ cwe: '不明な値' }));
    assert.deepEqual(bad.cweIds, []);
    assert.equal(bad.cweId, null);
    assert.deepEqual(bad.unparsedIdentifiers, ['不明な値']);
    assert.ok(bad.pendingReasons.includes('cwe解析不能（未確認）'));
    const absent = convertFinding(base());
    assert.deepEqual(absent.cweIds, []);
    assert.equal(absent.cweId, null);
});
test('CVE は大文字化してソートし、形式の合わない値は原文で残す', () => {
    const out = convertFinding(base({ cve: ['CVE-2026-9999', 'cve-2021-44228', 'GHSA-xxxx-yyyy'], cveId: 'CVE-2026-9999' }));
    assert.deepEqual(out.cveIds, ['CVE-2021-44228', 'CVE-2026-9999']);
    assert.equal(out.cveId, 'CVE-2021-44228');
    assert.deepEqual(out.unparsedIdentifiers, ['GHSA-xxxx-yyyy']);
    assert.ok(out.pendingReasons.includes('cve解析不能（未確認）'));
});
test('CVSS 生値はスコアと保持欄へ分け、範囲外やベクトルは原文を残す', () => {
    const numericString = convertFinding(base({ cvss: '7.5' }));
    assert.equal(numericString.cvssScore, 7.5);
    assert.equal(numericString.cvssRaw, '7.5');
    const vector = convertFinding(base({
        cvss: { score: '9.8', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', version: '3.1', source: 'NVD' },
    }));
    assert.equal(vector.cvssScore, 9.8);
    assert.equal(vector.cvssVector, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
    assert.equal(vector.cvssVersion, '3.1');
    assert.equal(vector.cvssSource, 'NVD');
    assert.ok(mustString(vector.cvssRaw, 'cvssRaw must not be null').includes('CVSS:3.1/AV:N'));
    const outOfRange = convertFinding(base({ cvss: 11 }));
    assert.equal(outOfRange.cvssScore, null);
    assert.equal(outOfRange.cvssRaw, '11');
    assert.ok(outOfRange.pendingReasons.includes('cvss解析不能（未確認）'));
    const vectorOnly = convertFinding(base({ cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N' }));
    assert.equal(vectorOnly.cvssScore, null);
    assert.equal(vectorOnly.cvssRaw, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N');
});
test('参照URLはソートして公式情報源に先頭を置き、URLでない値は注記として残す', () => {
    const out = convertFinding(base({
        references: ['https://example.com/b', 'https://example.com/a'],
        info: ['not a url', 'https://example.com/a'],
        primaryUrl: 'https://example.com/c',
    }));
    assert.deepEqual(out.references, ['https://example.com/a', 'https://example.com/b', 'https://example.com/c']);
    assert.equal(out.officialSource, 'https://example.com/a');
    assert.deepEqual(out.referenceNotes, ['not a url']);
    assert.ok(out.pendingReasons.includes('referencesにURLでない値（未確認）'));
});
test('対象が http(s) 絶対URLでなければ targetUrl は null とし原文を残す', () => {
    const file = convertFinding(base({ target: 'package-lock.json' }));
    assert.equal(file.targetUrl, null);
    assert.equal(file.rawTarget, 'package-lock.json');
    assert.ok(file.pendingReasons.includes('targetUrl未確認'));
    const relative = convertFinding(base({ target: '/login' }));
    assert.equal(relative.targetUrl, null);
    assert.equal(relative.rawTarget, '/login');
});
test('診断日時は ISO 8601 のときだけ採用し、読めなければ原文を残して未確認とする', () => {
    const ok = convertFinding(base({ scannedAt: '2026-12-13T09:00:00Z' }));
    assert.equal(ok.diagnosedAt, '2026-12-13T09:00:00Z');
    const bad = convertFinding(base({ diagnosedAt: '2026/12/13 09:00' }));
    assert.equal(bad.diagnosedAt, null);
    assert.equal(bad.diagnosedAtRaw, '2026/12/13 09:00');
    assert.ok(bad.pendingReasons.includes('diagnosedAt未確認'));
    const absent = convertFinding(base());
    assert.equal(absent.diagnosedAt, null);
    assert.equal(absent.diagnosedAtRaw, null);
    assert.ok(absent.pendingReasons.includes('diagnosedAt未確認'));
});
test('信頼度ラベルを英語キーへ写し、不明な表記は unverified として未確認に残す', () => {
    assert.equal(convertFinding(base({ confidence: '確認済み' })).evidenceConfidence, 'confirmed');
    assert.equal(convertFinding(base({ confidence: '未確認' })).evidenceConfidence, 'unverified');
    assert.equal(convertFinding(base({ confidence: 'confirmed' })).evidenceConfidence, 'confirmed');
    const unknown = convertFinding(base({ confidence: 'たぶん' }));
    assert.equal(unknown.evidenceConfidence, 'unverified');
    assert.ok(unknown.pendingReasons.includes('confidence未確認'));
});
test('修正済み版は below などの別名から写し、複数あればソートして残す', () => {
    assert.equal(convertFinding(base({ below: '1.2.3' })).fixedVersion, '1.2.3');
    assert.equal(convertFinding(base({ fixedVersions: ['2.0.0', '1.0.0'], fixedVersion: '2.0.0' })).fixedVersion, '1.0.0, 2.0.0');
    assert.equal(convertFinding(base()).fixedVersion, null);
});
test('判定分類は正しい区分があるときだけ写し、無ければ未確認として保留に残す', () => {
    assert.equal(convertFinding(base({ classification: '設定不備' })).classification, '設定不備');
    const absent = convertFinding(base());
    assert.equal(absent.classification, '未確認');
    assert.ok(absent.pendingReasons.includes('classification未確認'));
    const invalid = convertFinding(base({ classification: '重大' }));
    assert.equal(invalid.classification, '未確認');
});
test('欠落は推測で埋めず未確認として明示する', () => {
    const out = convertFinding({ tool: 'nikto' });
    assert.equal(out.itemId, '');
    assert.equal(out.vulnerabilityName, '');
    assert.equal(out.severity, null);
    assert.equal(out.pending, true);
    assert.ok(out.pendingReasons.includes('itemId未確認'));
    assert.ok(out.pendingReasons.includes('vulnerabilityName未確認'));
    assert.ok(out.pendingReasons.includes('targetUrl未確認'));
    assert.ok(out.pendingReasons.includes('evidence未確認'));
    assert.ok(out.pendingReasons.includes('impactConditions未確認'));
    assert.ok(out.pendingReasons.includes('businessImpact未確認'));
    assert.ok(out.pendingReasons.includes('recommendedAction未確認'));
    assert.deepEqual(out.sources, ['nikto']);
});
test('複数件の出力は入力順に依らず読み替えても同じ決定的な順序になる', () => {
    const inputs = [
        base({ title: 'B low', severity: 'low', target: 'https://example.com/b' }),
        base({ title: 'A critical', severity: 'critical', target: 'https://example.com/a' }),
        base({ title: 'C unknown', severity: 'WARN', target: 'https://example.com/c' }),
        base({ title: 'D medium', severity: 'medium', target: 'https://example.com/d' }),
    ];
    const forward = convertFindings(inputs);
    const reversed = convertFindings([...inputs].reverse());
    assert.deepEqual(forward.map((f) => f.vulnerabilityName), ['A critical', 'D medium', 'B low', 'C unknown']);
    assert.deepEqual(reversed, forward);
});
test('変換は入力を書き換えない', () => {
    const input = base({ cve: ['CVE-2026-12345'], references: ['https://example.com/ref'], sources: ['zap', 'nuclei'] });
    const snapshot = JSON.stringify(input);
    convertFinding(input);
    convertFindings([input]);
    assert.equal(JSON.stringify(input), snapshot);
});
