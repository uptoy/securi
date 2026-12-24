// 深刻度表示ヘルパーと項目ラベル辞書（web-types.mts）のテスト。
// 併せて、表示消費者（render.mjs の深刻度件数と web-report.mjs の所見見出し）が
// ヘルパーを使うことと、件数（数値）が変わらないことを確かめる。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CHECK_LABELS, SEVERITY_LABELS, canonicalSeverityKey, checkLabel, compareSeverityDesc, parseWebFinding, severityLabel, severityRank, toWebFindingSeverity, } from '../src/web-types.mjs';
import { renderFindingsReport } from '../src/render.mjs';
import { renderAuditHtml, renderAuditPdf } from '../src/web-report.mjs';
import { renderAuditPage } from '../src/web-ui.mjs';
function required(value, message) {
    if (value === undefined)
        throw new Error(message);
    return value;
}
test('深刻度ラベルは小文字・大文字・別名・日本語を同じ日本語ラベルへ寄せる', () => {
    assert.deepEqual({ ...SEVERITY_LABELS }, { critical: '重大', high: '高', medium: '中', low: '低', info: '情報' });
    for (const value of ['critical', 'Critical', ' CRITICAL '])
        assert.equal(severityLabel(value), '重大');
    assert.equal(severityLabel('high'), '高');
    assert.equal(severityLabel('High'), '高');
    assert.equal(severityLabel('important'), '高');
    assert.equal(severityLabel('medium'), '中');
    assert.equal(severityLabel('moderate'), '中');
    assert.equal(severityLabel('low'), '低');
    assert.equal(severityLabel('info'), '情報');
    assert.equal(severityLabel('informational'), '情報');
    assert.equal(severityLabel('重大'), '重大');
    assert.equal(severityLabel('情報'), '情報');
});
test('未知の深刻度は原文のまま見せ、値が無ければ「不明」とする（info へ寄せない）', () => {
    assert.equal(severityLabel('severe'), 'severe');
    assert.equal(severityLabel(''), '不明');
    assert.equal(severityLabel(null), '不明');
    assert.equal(severityLabel(undefined), '不明');
    assert.equal(severityLabel(3), '不明');
    assert.equal(canonicalSeverityKey('severe'), null);
    assert.equal(canonicalSeverityKey(3), null);
    assert.equal(toWebFindingSeverity('severe'), null);
});
test('深刻度の順位は Critical > High > Medium > Low > Info > 未知で、降順比較に使える', () => {
    assert.equal(severityRank('critical'), 4);
    assert.equal(severityRank('High'), 3);
    assert.equal(severityRank('medium'), 2);
    assert.equal(severityRank('low'), 1);
    assert.equal(severityRank('info'), 0);
    assert.equal(severityRank('severe'), -1);
    assert.equal(severityRank(null), -1);
    const sorted = ['info', 'critical', 'low', 'medium', 'high', 'severe'].sort(compareSeverityDesc);
    assert.deepEqual(sorted, ['critical', 'high', 'medium', 'low', 'info', 'severe']);
    assert.ok(compareSeverityDesc('critical', 'info') < 0);
    assert.ok(compareSeverityDesc('info', 'critical') > 0);
    assert.equal(compareSeverityDesc('high', 'HIGH'), 0);
});
test('表示キーと共通所見の深刻度表記（大文字始まり）を相互に寄せられる', () => {
    assert.equal(canonicalSeverityKey('Critical'), 'critical');
    assert.equal(canonicalSeverityKey(' important '), 'high');
    assert.equal(toWebFindingSeverity('critical'), 'Critical');
    assert.equal(toWebFindingSeverity('Info'), 'Info');
    assert.equal(toWebFindingSeverity('moderate'), 'Medium');
});
test('表示ヘルパーが別名を受けても、parseWebFinding の厳格検証は変わらない', () => {
    const valid = {
        itemId: 'header:hsts', targetUrl: 'https://example.com/', detectedBy: 'test',
        vulnerabilityName: 'x', cveId: null, cweId: null, cvssScore: null,
        severityBasis: '根拠', evidence: '', evidenceConfidence: 'confirmed',
        impactConditions: '', businessImpact: '', recommendedAction: '', fixedVersion: null,
        officialSource: null, diagnosedAt: '2026-12-13T09:00:00+09:00', classification: '設定不備',
    };
    assert.equal(parseWebFinding({ ...valid, severity: 'high' }).severity, 'High');
    assert.throws(() => parseWebFinding({ ...valid, severity: 'moderate' }), TypeError);
    assert.throws(() => parseWebFinding({ ...valid, severity: 'severe' }), TypeError);
});
test('項目ラベル辞書は凍結され、生成側のタイトルと同じ日本語名を持つ', () => {
    // 件数64は producer-verified（AK7/AK30）: web-types.mjs の
    // Object.keys(CHECK_LABELS).length を実測した値であり、旧主張の65は誤り。
    // 本アサーションは件数だけを固定し、ラベル内容は変更しない。
    assert.equal(Object.keys(CHECK_LABELS).length, 64);
    assert.equal(Object.isFrozen(CHECK_LABELS), true);
    assert.equal(Object.isFrozen(SEVERITY_LABELS), true);
    assert.equal(CHECK_LABELS['hsts'], 'HTTPS の強制（HSTS）');
    assert.equal(CHECK_LABELS['csp'], 'コンテンツ読み込みの制限（CSP）');
    assert.equal(CHECK_LABELS['tls-certificate'], 'TLS 証明書の検証・発行元・有効期限');
    assert.equal(CHECK_LABELS['sp'], undefined);
    assert.equal(CHECK_LABELS['spf'], 'SPF（送信元の認証）');
    assert.equal(CHECK_LABELS['dkim'], 'DKIM（公開鍵）');
    for (const [id, label] of Object.entries(CHECK_LABELS)) {
        assert.ok(id !== '' && typeof label === 'string' && label.trim() !== '', `empty label for ${id}`);
        assert.ok(label !== id, `label equals id for ${id}`);
    }
});
test('checkLabel は辞書ラベルを返し、DKIM のセレクタ付きIDも寄せ、未知IDはそのまま残す', () => {
    assert.equal(checkLabel('hsts'), 'HTTPS の強制（HSTS）');
    assert.equal(checkLabel('dkim'), 'DKIM（公開鍵）');
    assert.equal(checkLabel('dkim-2'), 'DKIM（公開鍵）');
    assert.equal(checkLabel('dkim-12'), 'DKIM（公開鍵）');
    assert.equal(checkLabel('unknown-check-xyz'), 'unknown-check-xyz');
    assert.equal(checkLabel('unknown-check-xyz', '代替名'), '代替名');
    assert.equal(checkLabel(''), '');
    assert.equal(checkLabel(null), '');
    assert.equal(checkLabel(undefined, '代替名'), '代替名');
    assert.equal(checkLabel(42), '');
});
const mkFinding = (severity, title) => ({
    id: `test-${title}`,
    tool: 'test', source: 'test', mode: 'detail',
    severity, title, category: 'web-other', target: 'https://example.invalid/',
    confidence: '推定', sources: ['test'], cve: [], cvss: null, kev: false,
    evidence: '証拠', remediation: '対処', dedupe_key: title,
});
test('render の深刻度件数はヘルパーのラベルで表示され、件数と並び順は従来どおり', () => {
    const html = renderFindingsReport({
        title: '内部', target: 'https://example.invalid/', runId: 'r', runs: [],
        findings: [
            mkFinding('info', 'aaa-info'),
            mkFinding('critical', 'zzz-critical'),
            mkFinding('high', 'mmm-high-1'),
            mkFinding('high', 'mmm-high-2'),
        ],
    });
    // 件数表：ラベルは日本語、数値は従来どおり（critical 1、high 2、他は各件数、合計 4）。
    assert.match(html, /<td class="sev-critical">重大<\/td><td>1<\/td>/);
    assert.match(html, /<td class="sev-high">高<\/td><td>2<\/td>/);
    assert.match(html, /<td class="sev-medium">中<\/td><td>0<\/td>/);
    assert.match(html, /<td class="sev-low">低<\/td><td>0<\/td>/);
    assert.match(html, /<td class="sev-info">情報<\/td><td>1<\/td>/);
    assert.match(html, /<th>合計<\/th><th>4<\/th>/);
    // 指摘行も日本語ラベルで、並びは深刻度の重い順（critical が info より前）。
    assert.match(html, /<td class="sev-critical">重大<\/td>\s*<td>zzz-critical<\/td>/);
    assert.ok(html.indexOf('zzz-critical') < html.indexOf('mmm-high-1'));
    assert.ok(html.indexOf('mmm-high-1') < html.indexOf('aaa-info'));
});
const labelReport = {
    target: 'https://example.invalid/',
    observedAt: '2026-12-12T00:00:00.000Z',
    checks: [
        { id: 'hsts', status: 'missing', evidence: 'ヘッダーなし', recommendation: '設定します' },
        { id: 'csp', title: '明示タイトル（CSP）', status: 'observed', evidence: '制限あり' },
        { id: 'unknown-check-xyz', status: 'review', evidence: '要確認' },
    ],
};
test('web-report はタイトル欠落の所見見出しを項目ラベル辞書に置き、件数行の数値は変えない', () => {
    const html = renderAuditHtml(labelReport, { audience: 'internal' });
    assert.ok(html.includes('<h3>暗号化通信の強制（HSTS）</h3>'), 'hsts heading uses the plain headline display');
    assert.doesNotMatch(html, /<h3>hsts<\/h4>/);
    // 明示タイトルと辞書外IDは従来どおり。
    assert.ok(html.includes('<h3>明示タイトル（CSP）</h3>'));
    assert.ok(html.includes('<h3>unknown-check-xyz</h3>'));
    // 件数行（設定を確認／設定なし／管理者による確認が必要）は従来の数値のまま。
    assert.ok(html.includes('設定を確認 1 ／ 設定なし 1 ／ 管理者による確認が必要 1 ／ 未確認 0 ／ 対象外 0'));
});
function pdfText(buffer) {
    const pdf = Buffer.from(buffer).toString('latin1');
    const runs = [...pdf.matchAll(/BT \/(F[12]) [\d.]+ Tf(?: 2 Tr 0\.3 w)? 1 0 0 1 [\d.]+ [\d.]+ Tm <([0-9a-f]*)> Tj(?: 0 Tr)? ET/g)];
    return runs.map(([, font, hex]) => {
        const bytes = Buffer.from(required(hex, 'pdf text run hex must be present'), 'hex');
        return font === 'F2' ? bytes.toString('latin1') : bytes.swap16().toString('utf16le');
    }).join('');
}
test('結果画面でもタイトル欠落の所見見出しは項目ラベル辞書に置く（HTML・PDF と同じ表示）', () => {
    const page = renderAuditPage({
        job: { id: 'demo', target: labelReport.target, state: 'completed', report: labelReport },
    });
    assert.ok(page.includes('<h3>暗号化通信の強制（HSTS）</h3>'), 'result page heading uses the plain headline display');
    assert.doesNotMatch(page, /<h3>hsts<\/h4>/);
    // 明示タイトルと辞書外IDは従来どおりで、件数行の数値も変えない。
    assert.ok(page.includes('<h3>明示タイトル（CSP）</h3>'));
    assert.ok(page.includes('<h3>unknown-check-xyz</h3>'));
    assert.ok(page.includes('設定を確認 1 ／ 設定なし 1 ／ 管理者による確認が必要 1 ／ 未確認 0 ／ 対象外 0'));
});
test('web-report の PDF でもタイトル欠落の見出しは項目ラベル辞書の名前になる', () => {
    const text = pdfText(renderAuditPdf(labelReport));
    assert.ok(text.includes('暗号化通信の強制（HSTS）'));
    assert.ok(text.includes('明示タイトル（CSP）'));
});
