import assert from 'node:assert/strict';
import test from 'node:test';
import { auditScope, buildAuditReportModel as buildAuditReportModelImpl, gradeForScore, normalizeWebStatus, summarizeWebAudit, WEB_SCORE_METHOD } from '../src/web-score.mjs';
// 既存の各テストは内部モデルを前提に書かれているため、省略時の既定を内部へ寄せる写しで受ける。
// 省略時の既定（external）そのものを検証するテストは buildAuditReportModelImpl を直接使う（T-044）。
const buildAuditReportModel = (report, options) => buildAuditReportModelImpl(report, options ?? { audience: 'internal' });
import { renderAuditHtml } from '../src/web-report.mjs';
const headers = ['hsts', 'csp', 'nosniff', 'referrer', 'frame'].map(id => ({ id, status: 'observed' }));
const core = [
    ...headers,
    { id: 'tls-cert', category: 'tls', status: 'observed' },
    { id: 'redirect', category: 'https', status: 'observed' },
];
const mailComplete = [
    { id: 'spf', category: 'mail', status: 'observed' },
    { id: 'dmarc', category: 'mail', status: 'observed' },
];
const mixedComplete = [{ id: 'mixed-content', category: 'mixed', status: 'observed' }];
function requireDefined(value) {
    if (value === null || value === undefined) {
        throw new Error('見つからない値がありました');
    }
    return value;
}
const category = (result, id) => requireDefined(result.categories.find((item) => item.id === id));
const check = (result, id) => requireDefined(result.checks.find((item) => item.id === id));
test('legacy header checks retain a category score but cannot establish an overall grade', () => {
    const result = summarizeWebAudit({ checks: headers });
    const headerCategory = category(result, 'headers');
    assert.equal(result.grade, null);
    assert.equal(result.score, null);
    assert.equal(result.gradeStatus, 'withheld');
    assert.equal(result.methodVersion, WEB_SCORE_METHOD.version);
    assert.deepEqual({ ...headerCategory, contributors: undefined }, {
        id: 'headers', label: 'HTTPヘッダー', score: 100, grade: 'S', evaluated: 5, planned: 5, complete: true,
        included: false, required: true, scored: true, unconfirmed: 0, absent: 0, notApplicable: 0, unscored: 0,
        total: 5, statusCounts: { observed: 5, missing: 0, review: 0, unconfirmed: 0, notApplicable: 0 }, contributors: undefined,
    });
    assert.deepEqual(headerCategory.contributors, ['hsts', 'csp', 'nosniff', 'referrer', 'frame']);
    assert.equal(result.coverage.included, 0);
});
test('only completed, eligible categories contribute to the grade', () => {
    const result = summarizeWebAudit({ checks: [
            ...core,
            { id: 'spf', category: 'mail', status: 'observed' },
            { id: 'dmarc', category: 'mail', status: 'review' },
            { id: 'dkim', category: 'mail', status: 'unconfirmed', scoreable: false },
            { id: 'unknown-mixed', category: 'mixed', status: 'unconfirmed' },
            { id: 'wordpress', category: 'cms', status: 'observed' },
            { id: 'inventory-cve', category: 'cve', status: 'missing' },
        ] });
    assert.equal(result.score, 94);
    assert.equal(result.grade, 'B', '総合は最も低い分野等級（メール認証 B）に合わせる。内部スコアは従来どおり平均');
    assert.equal(result.coverage.included, 9);
    assert.deepEqual(result.counts, { observed: 9, missing: 1, review: 1, unconfirmed: 2, notApplicable: 0 });
    assert.equal(category(result, 'mail').score, 75);
    assert.equal(category(result, 'mixed').score, null);
    assert.equal(category(result, 'cms').score, null);
    assert.deepEqual(result.priorities.map(({ check: row, priority }) => [row.id, priority]), [
        ['inventory-cve', 'P2'], ['dmarc', 'P3'],
    ]);
});
test('未確認は0点にしない：未確認の項目は採点から除外され、分野と総合の点数を下げない', () => {
    const result = summarizeWebAudit({ checks: [
            ...core, ...mailComplete,
            { id: 'mixed-content', category: 'mixed', status: 'unverified', evidence: 'HTML 未取得' },
        ] });
    const unconfirmed = check(result, 'mixed-content');
    assert.equal(unconfirmed.points, null);
    assert.equal(unconfirmed.scored, false);
    assert.equal(unconfirmed.scoreKind, 'unconfirmed');
    assert.match(unconfirmed.scoreNote, /0点にしない/);
    assert.equal(category(result, 'mixed').score, null, '未確認の分野は 0 点ではなく未評価');
    assert.equal(result.score, 100, '総合点は採点できた 9 項目だけの平均');
    assert.equal(result.scoring.included, 9);
    // 同じ分野が「設定なし」なら 0 点として採点され、未確認とは区別される。
    const missing = summarizeWebAudit({ checks: [...core, ...mailComplete, { id: 'mixed-content', category: 'mixed', status: 'missing' }] });
    assert.equal(check(missing, 'mixed-content').points, 0);
    assert.equal(category(missing, 'mixed').score, 0);
    assert.equal(missing.score, 90);
});
test('未確認を安全と判定しない：採点対象分野の未確認・不足は総合等級を A までに制限する', () => {
    const capped = summarizeWebAudit({ checks: [
            ...core, ...mailComplete,
            { id: 'mixed-content', category: 'mixed', status: 'unconfirmed' },
        ] });
    assert.equal(capped.rawGrade, 'S');
    assert.equal(capped.score, 100);
    assert.equal(capped.grade, 'A');
    assert.equal(capped.gradeStatus, 'capped');
    assert.equal(capped.capApplied, true);
    assert.equal(capped.gradeCap, 'A');
    assert.match(capped.gradeReasons.join(), /混在コンテンツ：採点対象 1 項目のうち確認 0 項目（未確認 1・所見なし 0）/);
    // 分野の所見そのものが無い場合も、不足として上限 A を適用する。
    const absent = summarizeWebAudit({ checks: [...core, ...mailComplete] });
    assert.equal(absent.grade, 'A');
    assert.equal(absent.gradeStatus, 'capped');
    assert.equal(category(absent, 'mixed').absent, 1);
    // 上限より低い等級は変えないが、上限の理由は残す。
    const lower = summarizeWebAudit({ checks: [
            ...core.map(row => row.id === 'csp' || row.id === 'hsts' ? { ...row, status: 'missing' } : row), ...mailComplete,
        ] });
    assert.equal(lower.grade, 'C', 'HTTPヘッダー分野の等級 C が総合になる（旧平均方式では B）');
    assert.equal(lower.capApplied, false);
    assert.equal(lower.gradeStatus, 'capped');
});
test('採点外の棚卸し・照合の未確認は上限に影響しない（S に到達できる）', () => {
    const result = summarizeWebAudit({ checks: [
            ...core, ...mailComplete, ...mixedComplete,
            { id: 'dkim', category: 'mail', status: 'unverified', scoreable: false },
            { id: 'cve-correlation', category: 'cve', status: 'unverified', scoreable: false },
            { id: 'kev-correlation', category: 'kev', status: 'unconfirmed', scoreable: false },
            { id: 'blacklist', category: 'blacklist', status: 'unverified', scoreable: false },
        ] });
    assert.equal(result.grade, 'S');
    assert.equal(result.gradeStatus, 'final');
    assert.deepEqual(result.gradeReasons, []);
    assert.equal(result.counts.unconfirmed, 4, '状態の件数には未確認として残す');
    assert.equal(result.scoring.unconfirmed, 0);
    assert.equal(result.scoring.unscored, 4);
});
test('判定不能：必須分野（SSL・TLS、HTTPS転送、HTTPヘッダー）が未完了なら等級も点数も付けない', () => {
    const result = summarizeWebAudit({ checks: [
            ...headers, ...mailComplete, ...mixedComplete,
            { id: 'tls-certificate', category: 'tls', status: 'unverified' },
            { id: 'https-redirect', category: 'https', status: 'observed' },
        ] });
    assert.equal(result.grade, null);
    assert.equal(result.score, null);
    assert.equal(result.gradeStatus, 'withheld');
    assert.match(requireDefined(result.gradeReasons[0]), /SSL・TLS：.*判定不能/);
    assert.ok(result.categories.every(row => !row.included));
    assert.ok(result.checks.filter(row => row.scored).every(row => /総合に含めない/.test(row.scoreNote)));
});
test('採点対象数・未確認数・対象外数・採点外数を内訳として返す', () => {
    const result = summarizeWebAudit({ checks: [
            ...core,
            { id: 'spf', category: 'mail', status: 'observed' },
            { id: 'dmarc', category: 'mail', status: 'unverified' },
            { id: 'dkim', category: 'mail', status: 'unverified', scoreable: false },
            { id: 'cookie-flags', category: 'cookies', status: 'not-applicable', scoreable: false },
            { id: 'cms', category: 'cms', status: 'observed' },
            { id: 'blacklist', category: 'blacklist', status: 'unverified', scoreable: false },
        ] });
    assert.deepEqual(result.scoring, {
        planned: 10, evaluated: 8, included: 8, unconfirmed: 1, absent: 1, notApplicable: 1, unscored: 3,
        total: 13, invalid: 0, duplicates: 0,
    });
    assert.equal(result.gradeStatus, 'capped');
});
test('契約外の状態値は未確認として扱い、安全判定・優先度・点数にしない', () => {
    for (const status of ['pass', 'ok', 'fail', 'warn', 'unknown', undefined, 1]) {
        assert.equal(normalizeWebStatus(status), 'unconfirmed', String(status));
    }
    assert.equal(normalizeWebStatus('unverified'), 'unconfirmed');
    const result = summarizeWebAudit({ checks: [
            ...core.filter(row => row.id !== 'redirect'),
            { id: 'redirect', category: 'https', status: 'pass', priority: 'P1' },
        ] });
    const row = check(result, 'redirect');
    assert.equal(row.status, 'unconfirmed');
    assert.equal(row['rawStatus'], 'pass');
    assert.equal(row.priority, undefined);
    assert.equal(result.grade, null);
    assert.equal(result.priorityCounts.P1, 0);
});
test('重複：同じ内容は1件に統合し、異なる内容は未確認にして元の結果を残す', () => {
    const same = summarizeWebAudit({ checks: [...core, ...mailComplete, ...mixedComplete, { id: 'spf', category: 'mail', status: 'observed' }] });
    assert.equal(check(same, 'spf').status, 'observed');
    assert.equal(check(same, 'spf').duplicateCount, 1);
    assert.equal(same.grade, 'S');
    assert.equal(same.scoring.duplicates, 1);
    const conflict = summarizeWebAudit({ checks: [
            ...core,
            { id: 'redirect', category: 'https', status: 'review', observedValue: 'HTTP 200', source: 'HEAD 応答（2回目）' },
        ] });
    const redirect = check(conflict, 'redirect');
    assert.equal(redirect.status, 'unconfirmed');
    assert.equal(conflict.grade, null);
    assert.equal(conflict.counts.unconfirmed, 1);
    assert.equal(conflict.priorities.length, 0);
    const conflicts = requireDefined(redirect.conflicts);
    assert.deepEqual(conflicts.map(row => row.status), ['observed', 'review']);
    assert.equal(requireDefined(conflicts[1]).observedValue, 'HTTP 200');
    assert.equal(requireDefined(conflicts[1]).source, 'HEAD 応答（2回目）');
});
test('分野の指定がない既知の項目は項目IDで分類し、IDのない結果は件数として残す', () => {
    const result = summarizeWebAudit({ checks: [
            ...core, { id: 'spf', status: 'observed' }, { id: 'dkim-1', status: 'missing' }, ...mixedComplete,
            { title: 'IDなし', status: 'observed' }, null, { id: 'vendor-extra', status: 'observed' },
        ] });
    assert.equal(check(result, 'spf').category, 'mail');
    assert.equal(check(result, 'dkim-1').category, 'mail');
    assert.equal(category(result, 'mail').score, 50);
    assert.equal(check(result, 'vendor-extra').category, 'other');
    assert.equal(check(result, 'vendor-extra').scoreKind, 'unscored');
    assert.equal(result.scoring.invalid, 2);
});
test('a missing setting is measured zero, while missing evidence and contradictory duplicates withhold grade', () => {
    const missing = summarizeWebAudit({ checks: [
            ...headers.map(row => ({ ...row, status: 'missing' })),
            { id: 'cert', category: 'tls', status: 'missing' },
            { id: 'redirect', category: 'https', status: 'missing' },
        ] });
    assert.equal(missing.score, 0);
    assert.equal(missing.grade, 'D');
    assert.equal(requireDefined(missing.priorities[0]).priority, 'P1');
    const ambiguous = summarizeWebAudit({ checks: [
            ...core, { id: 'redirect', category: 'https', status: 'review' },
        ] });
    assert.equal(ambiguous.grade, null);
    assert.equal(ambiguous.counts.unconfirmed, 1);
    assert.equal(ambiguous.priorities.length, 0);
});
test('unexpected header rows cannot stand in for a required core check: the field grades from confirmed items and the overall is capped at A', () => {
    const result = summarizeWebAudit({ checks: [
            ...core.filter(row => row.id !== 'hsts'),
            { id: 'extra', category: 'headers', status: 'observed' },
        ] });
    const headerCategory = category(result, 'headers');
    assert.equal(result.grade, 'A', 'missing required header id caps the overall at A instead of withholding');
    assert.equal(result.gradeStatus, 'capped');
    assert.equal(headerCategory.evaluated, 5);
    assert.equal(headerCategory.planned, 6);
    assert.equal(headerCategory.score, 100);
});
test('対象外は採点から除外し、採点外の「設定なし」は優先度なし・採点外の「要確認」は優先度を保つ', () => {
    const result = summarizeWebAudit({ checks: [
            ...core, { id: 'cookies', category: 'cookies', status: 'not-applicable' },
            { id: 'redirect-alert', category: 'https', status: 'review', priority: 'P1', scoreable: false, evidence: '転送先の応答を確認しました' },
        ] });
    assert.equal(result.score, 100);
    assert.equal(result.counts.notApplicable, 1);
    assert.equal(result.counts.unconfirmed, 0);
    assert.equal(result.counts.review, 1, '参考行も状態別の件数には残す');
    assert.equal(result.scoring.notApplicable, 1);
    assert.equal(check(result, 'cookies').scoreKind, 'not-applicable');
    assert.equal(check(result, 'redirect-alert').scoreKind, 'unscored', '採点には入れない');
    assert.equal(check(result, 'redirect-alert').priority, 'P1', '採点外の要確認は明示した優先度を保つ');
    assert.deepEqual(result.priorities.map(({ check: row, priority }) => [row.id, priority]), [['redirect-alert', 'P1']]);
    assert.deepEqual(result.priorityCounts, { P1: 1, P2: 0, P3: 0 });
});
test('詳細ページで宣言のない参考項目は優先度に数えず、件数とカバー率には残す', async () => {
    const { inspectPublicHtml } = await import('../src/web-signals.mjs');
    const produced = inspectPublicHtml('<html><head><title>x</title></head><body>x</body></html>', { target: 'https://example.invalid/' })
        .filter((row) => ['meta-description', 'meta-viewport', 'html-lang', 'document-charset'].includes(row.id));
    assert.equal(produced.length, 4);
    assert.ok(produced.every((row) => row.scoreable === false && row.status === 'missing'));
    const result = summarizeWebAudit({ checks: [...core, ...produced] });
    assert.deepEqual(result.priorities, []);
    assert.deepEqual(result.priorityCounts, { P1: 0, P2: 0, P3: 0 });
    assert.equal(result.counts.missing, 4, '設定なしの件数には残す');
    assert.equal(result.scoring.unscored, 4);
    assert.equal(result.coverage.total, 11);
    assert.equal(result.coverage.determined, 11, '判定済みの件数にも残す');
    for (const row of produced) {
        assert.equal(check(result, row.id).priority, undefined, row.id);
        assert.equal(check(result, row.id).scoreKind, 'unscored', row.id);
    }
    // 採点対象の「設定なし」は従来どおり優先度が付く。
    const scored = summarizeWebAudit({
        checks: [...core.map((row) => row.id === 'csp' ? { ...row, status: 'missing' } : row), ...produced],
    });
    assert.deepEqual(scored.priorities.map(({ check: row, priority }) => [row.id, priority]), [['csp', 'P2']]);
    assert.equal(scored.counts.missing, 5);
});
test('優先度の精密化プローブ：採点外missingは無し（明示があっても）、採点外reviewの失効はP1、CAA様式のreviewはP3、採点対象missing（csp）はP2', () => {
    const result = summarizeWebAudit({ checks: [
            ...core.map((row) => row.id === 'csp' ? { ...row, status: 'missing' } : row),
            { id: 'meta-description', category: 'meta', status: 'missing', priority: 'P2', scoreable: false },
            { id: 'tls-revocation-leaf-crl', category: 'tls', status: 'review', priority: 'P1', scoreable: false, evidence: '失効の照合で結果を確認しました' },
            { id: 'dns-caa', category: 'dns', status: 'review', scoreable: false },
        ] });
    assert.equal(check(result, 'meta-description').priority, undefined, '採点外missingは明示した優先度でも付けない');
    assert.equal(check(result, 'meta-description').scoreKind, 'unscored');
    assert.equal(check(result, 'tls-revocation-leaf-crl').priority, 'P1', '失効（採点外review）はP1を保つ');
    assert.equal(check(result, 'tls-revocation-leaf-crl').scoreKind, 'unscored', '採点には入れない');
    assert.equal(check(result, 'dns-caa').priority, 'P3', '明示の無い採点外reviewは既定P3');
    assert.equal(check(result, 'csp').priority, 'P2', '採点対象missingは従来どおり');
    assert.deepEqual(result.priorities.map(({ check: row, priority }) => [row.id, priority]), [
        ['tls-revocation-leaf-crl', 'P1'], ['csp', 'P2'], ['dns-caa', 'P3'],
    ]);
    assert.deepEqual(result.priorityCounts, { P1: 1, P2: 1, P3: 1 });
});
test('DNS-01 rows without a category resolve to the dns group by ID', () => {
    const result = summarizeWebAudit({ checks: [
            ...core,
            { id: 'dns-a', status: 'unverified', scoreable: false },
            { id: 'dns-aaaa', status: 'observed', scoreable: false },
            { id: 'dns-cname', status: 'observed', scoreable: false },
            { id: 'dns-ns', status: 'observed', scoreable: false },
        ] });
    for (const id of ['dns-a', 'dns-aaaa', 'dns-cname', 'dns-ns']) {
        assert.equal(check(result, id).category, 'dns', id);
        assert.equal(check(result, id).scoreKind, 'unscored', id);
    }
});
test('評価基準は版・配点・閾値・規則を明文化し、等級の境界は閾値の表と一致する', () => {
    assert.equal(WEB_SCORE_METHOD.version, '公開設定評価 v3');
    assert.ok(Object.isFrozen(WEB_SCORE_METHOD) && Object.isFrozen(WEB_SCORE_METHOD.points));
    assert.deepEqual(WEB_SCORE_METHOD.points, { observed: 100, review: 50, missing: 0 });
    const texts = ['scoring', 'categories', 'grades', 'limits', 'statuses', 'duplicates', 'scope'];
    for (const text of texts) {
        assert.ok(WEB_SCORE_METHOD[text].length > 20, text);
    }
    assert.match(requireDefined(WEB_SCORE_METHOD.changes[0]), /^v3/);
    for (const [grade, minimum] of WEB_SCORE_METHOD.thresholds) {
        assert.equal(gradeForScore(minimum), grade);
        if (minimum > 0)
            assert.notEqual(gradeForScore(minimum - 1), grade);
    }
    assert.equal(gradeForScore(null), null);
    assert.equal(gradeForScore(Number.NaN), null);
});
test('診断範囲の下層ページ確認は条件付きで、初期設定はトップページ中心と書く', () => {
    const scopeRow = auditScope(true, false).find(([name]) => name === 'CMS と静的な資産参照')?.[1] ?? '';
    assert.match(scopeRow, /簡易診断はトップページのみを確認します/);
    assert.match(scopeRow, /詳細診断では、許可範囲と上限の範囲内で同一オリジンの下層ページを確認する場合があります/);
    assert.match(scopeRow, /最大6〜10ページ・robots遵守/);
    assert.match(scopeRow, /初期設定ではトップページ中心で、確認しない場合もあります/);
    assert.doesNotMatch(scopeRow, /下層ページの応答ヘッダーも確認します/);
    const model = buildAuditReportModel({ target: 'https://example.invalid/', checks: [] });
    const outOfScope = model.outOfScope.join('\n');
    assert.match(outOfScope, /確認する場合があります。初期設定ではトップページ中心で、確認しない場合もあります/);
    assert.doesNotMatch(outOfScope, /下層ページの応答ヘッダーも確認します/);
    const publicSimple = buildAuditReportModel({ target: 'https://example.invalid/', checks: [], publicLookup: true, auditMode: 'simple' });
    assert.match(publicSimple.intro, /参照先のファイル取得やJavaScriptの実行は範囲外です/);
    assert.equal(publicSimple.meta.find(([label]) => label === '診断範囲')?.[1], '公開ルートのHTTPS応答と公開DNS');
    const publicDetailed = buildAuditReportModel({ target: 'https://example.invalid/', checks: [], publicLookup: true, auditMode: 'detailed' });
    assert.match(publicDetailed.intro, /同一オリジン内の参照ファイルの本体取得/);
    assert.match(publicDetailed.intro, /初期設定ではトップページ中心/);
    assert.doesNotMatch(publicDetailed.intro, /参照先のファイル取得やJavaScriptの実行は範囲外です/);
    assert.match(publicDetailed.meta.find(([label]) => label === '診断範囲')?.[1] ?? '', /詳細診断では同一オリジン内の追加確認を行う場合があります/);
    assert.match(publicDetailed.outOfScope.join('\n'), /追加のTLS接続は条件を満たす場合に実施します/);
});
test('診断モードのラベルは実行された監査モードのティアで決まる（フォーム値は使わない）', () => {
    // auditMode: 実行系がレポートに記録した値。public 系は実行時に simple/detailed へ正規化される。
    const cases = [
        // [auditMode, 期待ラベル, 期待する明示モード（カバー率・レイアウト判定用）]
        ['simple', '簡易診断', 'simple'],
        ['public-simple', '簡易診断', null],
        ['detailed', '詳細診断', 'detailed'],
        ['public-detailed', '詳細診断', null],
        [undefined, '詳細診断', null],
        ['verified', '詳細診断', null],
        ['public', '詳細診断', null],
        ['unknown-mode', '詳細診断', null],
    ];
    const models = cases.map(([auditMode]) => buildAuditReportModel({
        checks: core,
        ...(auditMode === undefined ? {} : { auditMode }),
    }));
    for (const [auditMode, label, mode] of cases) {
        const model = buildAuditReportModel({
            checks: core,
            ...(auditMode === undefined ? {} : { auditMode }),
        });
        assert.equal(model.modeLabel, label, `auditMode=${String(auditMode)}`);
        assert.equal(model.mode, mode, `auditMode=${String(auditMode)} の明示モードは従来どおり`);
        assert.ok(model.meta.some(([name, value]) => name === '診断モード' && value === label), `auditMode=${String(auditMode)} の meta に診断モード行`);
        assert.doesNotMatch(JSON.stringify(model.meta), /本格診断/, '未実装ティアの名称は出さない');
        assert.notEqual(model.modeLabel, '本格診断');
    }
    // 件数とカバー率の集計値はティアで変えない（分母の扱いも従来どおり）。
    const firstModel = requireDefined(models[0]);
    for (const model of models) {
        assert.deepEqual(model.coverage, firstModel.coverage);
        assert.deepEqual(model.statusCards, firstModel.statusCards);
        assert.deepEqual(model.riskCards, firstModel.riskCards);
    }
    const noMode = requireDefined(models.find(({ mode }) => mode === null));
    const explicit = requireDefined(models.find(({ mode }) => mode === 'simple'));
    // 仕様08に統一：分母はモードによらず「全項目 − 対象外」。同じ検査なら行も一致する。
    assert.match(noMode.coverageLine, /診断カバー率 [\d.]+%（判定済み \d+ ÷ 対象 \d+ 項目/);
    assert.equal(noMode.coverageLine, explicit.coverageLine);
});
test('診断カバー率の定義：判定済み ÷（全項目−対象外）、未確認は分母に残し分母0は算出不可', () => {
    const mixed = {
        checks: [
            ...core,
            { id: 'cookie-flags', category: 'cookies', status: 'not-applicable' },
            { id: 'mixed-content', category: 'mixed', status: 'unconfirmed' },
        ],
    };
    const mixedSummary = summarizeWebAudit(mixed);
    assert.equal(mixedSummary.coverage.total, 9);
    assert.equal(mixedSummary.coverage.notApplicable, 1);
    assert.equal(mixedSummary.coverage.denominator, 8, '対象外だけを分母から除く');
    assert.equal(mixedSummary.coverage.applicable, 8);
    assert.equal(mixedSummary.coverage.determined, 7);
    assert.equal(mixedSummary.coverage.percent, 87.5);
    for (const report of [mixed, { ...mixed, auditMode: 'simple' }, { ...mixed, auditMode: 'detailed' }]) {
        const model = buildAuditReportModel(report);
        assert.equal(model.coverage.percent, 87.5);
        assert.match(model.coverageLine, /診断カバー率 87\.5%（判定済み 7 ÷ 対象 8 項目）/);
    }
    // 全項目が対象外：分母0は算出不可。%も「集計対象なし」の置き換えも出さず、件数だけを示す。
    const allNa = {
        checks: [
            { id: 'a', category: 'cookies', status: 'not-applicable' },
            { id: 'b', category: 'dns', status: 'not-applicable' },
        ],
    };
    const naSummary = summarizeWebAudit(allNa);
    assert.equal(naSummary.coverage.denominator, 0);
    assert.equal(naSummary.coverage.percent, null);
    for (const report of [allNa, { ...allNa, auditMode: 'simple' }]) {
        const model = buildAuditReportModel(report);
        assert.equal(model.coverage.percent, null);
        assert.doesNotMatch(model.coverageLine, /診断カバー率|%/);
        assert.match(model.coverageLine, /診断結果 2 項目 ／ 判定済み 0 項目 ／ 未確認 0 項目 ／ 対象外 2 項目$/);
    }
    // 項目なしも分母0で算出不可。
    assert.equal(summarizeWebAudit({ checks: [] }).coverage.percent, null);
    assert.equal(buildAuditReportModel({ checks: [] }).coverage.percent, null);
    // 全て設定なし：判定済みには数えるため coverage は100%。安全度ではなく「判定できた割合」であること（等級Dと併記）。
    const allMissing = summarizeWebAudit({ checks: core.map((row) => ({ ...row, status: 'missing' })) });
    assert.equal(allMissing.coverage.percent, 100);
    assert.equal(allMissing.grade, 'D');
    // 全て未確認：分母はあるため 0%（算出不可の null と区別する）。
    const allUnconfirmed = summarizeWebAudit({
        checks: [
            { id: 'a', category: 'tls', status: 'unconfirmed' },
            { id: 'b', category: 'https', status: 'unconfirmed' },
        ],
    });
    assert.equal(allUnconfirmed.coverage.denominator, 2);
    assert.equal(allUnconfirmed.coverage.percent, 0);
});
test('カバー率：未実施（簡易表示で伏せた項目）は分母に残し、検証済みの投影だけを数える', () => {
    const displayed = Array.from({ length: 9 }, (_, index) => ({ id: `c${String(index)}`, category: 'tls', status: 'observed' }));
    const withheld = { checks: displayed, modeProjection: { total: 30, displayedCount: 9, withheldCounts: { tls: 21 } } };
    const summary = summarizeWebAudit(withheld);
    assert.equal(summary.coverage.total, 9);
    assert.equal(summary.coverage.denominator, 30, '未実施21件を分母に残す（従来は9で100%になっていた）');
    assert.equal(summary.coverage.percent, 30);
    assert.deepEqual({
        eligible: summary.coverage.eligible, attempted: summary.coverage.attempted,
        unknown: summary.coverage.unknown, excluded: summary.coverage.excluded,
        notRun: summary.coverage.notRun, invalid: summary.coverage.invalid,
    }, { eligible: 30, attempted: 9, unknown: 21, excluded: 0, notRun: 21, invalid: 0 });
    const model = buildAuditReportModel(withheld);
    assert.equal(model.coverage.percent, 30);
    assert.match(model.coverageLine, /未実施 21 項目 ／ 診断カバー率 30\.0%（判定済み 9 ÷ 対象 30 項目）/);
    // 投影データが不正な場合は数えない（表示項目だけが分母）。
    const invalidProjection = summarizeWebAudit({
        checks: displayed,
        modeProjection: { total: 30, displayedCount: 9, withheldCounts: { tls: 20 } },
    });
    assert.equal(invalidProjection.coverage.denominator, 9);
    assert.equal(invalidProjection.coverage.percent, 100);
    assert.equal(invalidProjection.coverage.notRun, 0);
});
test('カバー率：項目IDのない結果は判定不能として分母に残す', () => {
    const summary = summarizeWebAudit({
        checks: [
            { id: 'a', category: 'tls', status: 'observed' },
            { title: 'IDなし', status: 'observed' },
        ],
    });
    assert.equal(summary.coverage.total, 1);
    assert.equal(summary.coverage.invalid, 1);
    assert.equal(summary.coverage.denominator, 2);
    assert.equal(summary.coverage.percent, 50);
    assert.equal(summary.coverage.unknown, 1);
    assert.equal(summary.coverage.attempted, 2);
});
test('公開情報の点検では分野・項目の配点も採点内訳も表示モデルに出さない（仕様08）', () => {
    const complete = [...core, ...mailComplete, ...mixedComplete];
    const own = buildAuditReportModel({ checks: complete });
    assert.equal(own.showScores, true);
    assert.ok(own.itemScores.length > 0);
    const pub = buildAuditReportModel({ checks: complete, publicLookup: true });
    assert.ok(own.summary !== null);
    assert.ok(pub.summary !== null);
    assert.equal(pub.showScore, false);
    assert.equal(pub.showScores, false);
    assert.deepEqual(pub.itemScores, []);
    assert.equal(pub.summary.radar, null);
    assert.deepEqual(pub.summary.scoringCards, []);
    assert.equal(pub.summary.scoringLine, '');
    assert.deepEqual(pub.summary.reasons, []);
    assert.ok(pub.summary.categories.every((row) => row.score === null));
    assert.ok(pub.findings.every((finding) => !('points' in finding)));
    assert.ok(pub.findings.every((finding) => !finding.details.some(([label]) => label === '配点')));
    // 件数・優先度・カバー率は公開でも従来どおり。
    assert.equal(pub.summary.countsLine, own.summary.countsLine);
    assert.equal(pub.summary.priorityLine, own.summary.priorityLine);
    assert.deepEqual(pub.coverage, own.coverage);
});
test('採点外（参考）項目は配点が伏せられる外部・公開表示でも区分を示す（a9-4）', () => {
    const checks = [
        { id: 'hsts', category: 'headers', title: 'HTTPS の強制（HSTS）', status: 'observed', observedValue: 'max-age=31536000 秒' },
        { id: 'subpage-headers', category: 'other', title: '下層ページのセキュリティヘッダー', status: 'observed', scoreable: false, observedValue: '確認しました' },
        { id: 'robots-txt', category: 'other', title: 'robots.txt の公開', status: 'missing', scoreable: false, observedValue: 'ありませんでした' },
        { id: 'sitemap-xml', category: 'other', title: 'sitemap.xml の公開', status: 'observed', scoreable: false, observedValue: '3件を確認しました' },
    ];
    const report = { target: 'https://synthetic.example/', auditMode: 'detailed', checks };
    const kubunOf = (model, id) => model.findings.find((finding) => finding.id === id)?.details.find(([label]) => label === '区分')?.[1];
    for (const model of [buildAuditReportModel(report, { audience: 'external' }), buildAuditReportModel({ ...report, publicLookup: true })]) {
        assert.equal(model.showScores, false);
        for (const id of ['subpage-headers', 'robots-txt', 'sitemap-xml']) {
            const finding = model.findings.find((row) => row.id === id);
            assert.ok(finding, `${id} finding exists`);
            assert.equal(kubunOf(model, id), '採点外（参考・棚卸し）', `${id} carries the reference marker`);
            assert.ok(!('points' in finding) && !('scoreKind' in finding), `${id} leaks no score fields`);
            assert.ok(!finding.details.some(([label]) => label === '配点'), `${id} shows no points row`);
        }
        assert.equal(kubunOf(model, 'hsts'), undefined, 'scored findings carry no reference marker');
    }
    const own = buildAuditReportModel(report);
    assert.equal(kubunOf(own, 'subpage-headers'), '採点外（参考・棚卸し）');
    const ownSubpage = requireDefined(own.findings.find((row) => row.id === 'subpage-headers'));
    assert.ok(ownSubpage.details.some(([label, value]) => label === '区分' && value === '採点外（参考・棚卸し）'), 'internal category-row wording matches the marker (single scoreNote source)');
});
test('frame row carries a standards reference like the other header rows', () => {
    const model = buildAuditReportModel({ checks: core });
    const finding = (id) => requireDefined(model.findings.find((row) => row.id === id));
    const frame = finding('frame');
    assert.notEqual(frame.reference, null, 'frame reference is non-null');
    const frameReference = requireDefined(frame.reference);
    assert.equal(typeof frameReference.label, 'string');
    assert.ok(frameReference.label.length > 0);
    assert.match(frameReference.href, /^https:\/\//);
    assert.deepEqual(frameReference, finding('hsts').reference, 'frame reference matches the sibling header citation');
});
test('public frame action uses frame-specific impact and title (clickjacking / frame embedding)', () => {
    const report = {
        publicLookup: true,
        checks: [
            { id: 'frame', category: 'headers', title: 'フレーム埋め込みの制限', status: 'missing', observedValue: 'X-Frame-Options・frame-ancestors なし' },
        ],
    };
    const model = buildAuditReportModel(report);
    const action = model.executive.actions.find((row) => row.id === 'frame');
    assert.ok(action, 'frame action exists in the public model');
    assert.equal(action.title, '他のサイトからページを枠内に表示されない設定');
    assert.notEqual(action.title, 'フレーム埋め込みの制限', 'public title replaces the internal title');
    assert.match(action.impact, /枠内に表示/);
    assert.match(action.impact, /意図しない操作/);
    assert.doesNotMatch(action.impact, /暗号化されていない接続|ファイルの種類を推測|ページのアドレスが送られる/, 'frame impact is not a sibling header impact');
});
// AK132: 項目ID自体が機密らしい文字列でも、モデル（findings・優先対応・未確認/対象外・
// 項目別行・製品行の id と anchor）にも HTML にも平文が残らない。通常IDは従来どおり。
test('secret-like check ids are masked in every model id and anchor field (AK132)', () => {
    const ghp = 'ghp_' + 'Ab1'.repeat(12);
    const ghp2 = 'ghp_' + 'Cd2'.repeat(12);
    const aiza = 'AIza' + 'B'.repeat(35);
    const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const mk = (id, extra = {}) => ({ id, category: 'headers', status: 'observed', title: 'SafeTitle', observedValue: 'safe', evidence: 'safe', recommendation: 'safe', ...extra });
    const report = {
        target: 'https://synthetic.example/', observedAt: '2026-12-12T01:02:03.000Z', httpStatus: 200, durationMs: 100, auditMode: 'detailed',
        checks: [
            mk('hsts'),
            mk(ghp, { status: 'missing', priority: 'P1', title: 'TitleOne' }),
            mk(ghp2, { title: 'TitleTwo' }),
            mk(aiza, { status: 'unconfirmed' }),
            mk(jwt, { status: 'not-applicable' }),
            mk('AIza' + 'C'.repeat(35), { detections: [{ kind: 'CMS', name: 'WordPress', version: '6.0', confidence: '推定', basis: 'safe' }] }),
        ],
    };
    const model = buildAuditReportModel(report);
    const html = renderAuditHtml(report);
    for (const canary of [ghp, ghp2, aiza, jwt]) {
        assert.ok(!JSON.stringify(model).includes(canary), 'model JSON leaks no canary id');
        assert.ok(!html.includes(canary) && !html.includes(canary.toLowerCase()), 'HTML leaks no canary id');
    }
    const one = requireDefined(model.findings.find((row) => row.title === 'TitleOne'));
    const two = requireDefined(model.findings.find((row) => row.title === 'TitleTwo'));
    assert.notEqual(one.anchor, two.anchor, 'distinct secret ids masking to one text keep distinct anchors');
    assert.equal(model.executive.actions.find((row) => row.title === 'TitleOne')?.anchor, one.anchor, 'executive action anchor matches its finding');
    assert.equal(model.unconfirmed[0]?.anchor, model.findings.find((row) => row.status === 'unconfirmed')?.anchor, 'unconfirmed anchor matches its finding');
    assert.ok(model.products.length >= 1 && model.products.every((row) => row.id !== aiza), 'product ids masked');
    const hsts = model.findings.find((row) => row.id === 'hsts');
    assert.equal(hsts?.anchor, 'check-hsts', 'normal id and anchor unchanged');
});
// AK132: modeProjection.withheldCounts のキーも伏せる。伏せたキーが衝突したら件数を合計する。
test('modeProjection withheldCounts keys are masked and summed on collision (AK132)', () => {
    const ghp = 'ghp_' + 'Ab1'.repeat(12);
    const ghp2 = 'ghp_' + 'Cd2'.repeat(12);
    const sk = 'sk-proj-' + 'Ab1_'.repeat(12);
    const model = buildAuditReportModel({
        target: 'https://synthetic.example/', observedAt: '2026-12-12T01:02:03.000Z', httpStatus: 200, durationMs: 100, auditMode: 'detailed',
        modeProjection: { total: 7, displayedCount: 2, withheldCounts: { [ghp]: 1, [ghp2]: 2, [sk]: 1, headers: 1 } },
        checks: [{ id: 'hsts', category: 'headers', status: 'observed', title: 'SafeTitle' }],
    });
    const projection = requireDefined(model.modeProjection);
    const keys = Object.keys(projection.withheldCounts);
    for (const canary of [ghp, ghp2, sk])
        assert.ok(!keys.includes(canary), 'withheldCounts key masked');
    assert.equal(projection.withheldCounts['headers'], 1, 'normal key unchanged');
    assert.equal(Object.values(projection.withheldCounts).reduce((sum, v) => sum + v, 0), 5, 'withheld total preserved (collision summed)');
    assert.ok(Object.values(projection.withheldCounts).includes(4), 'colliding masked keys summed (1+2+1)');
});
test('総合等級は最も低い分野等級に合わせる（最低値方式）: SとAの混合はA、Dを含めばD、すべてSならS', () => {
    const mixed = summarizeWebAudit({ checks: [
            ...Array.from({ length: 10 }, (_, index) => ({ id: `tls-${String(index)}`, category: 'tls', status: 'observed' })),
            { id: 'redirect', category: 'https', status: 'observed' },
            ...headers.map((row) => row.id === 'csp' ? { ...row, status: 'review' } : row),
            ...mailComplete, ...mixedComplete,
        ] });
    assert.equal(category(mixed, 'headers').grade, 'A');
    assert.equal(mixed.grade, 'A', '旧の平均方式では S になる混合でも、最も低い分野等級 A に合わせる');
    assert.equal(mixed.gradeStatus, 'final');
    const withD = summarizeWebAudit({ checks: [
            ...core,
            { id: 'spf', category: 'mail', status: 'missing' },
            { id: 'dmarc', category: 'mail', status: 'missing' },
            ...mixedComplete,
        ] });
    assert.equal(category(withD, 'mail').grade, 'D');
    assert.equal(withD.grade, 'D', 'D の分野があれば総合も D（旧平均方式では B）。等級に F は無い');
    const allS = summarizeWebAudit({ checks: [...core, ...mailComplete, ...mixedComplete] });
    assert.equal(allS.grade, 'S');
    assert.equal(allS.gradeStatus, 'final');
});
test('必須分野の一部が未確認でも確認できた項目から上限A付きで等級を付ける。必須分野に項目が無ければ判定不能', () => {
    const partial = summarizeWebAudit({ checks: [
            ...core.filter((row) => row.id !== 'hsts'),
            { id: 'extra', category: 'headers', status: 'observed' },
        ] });
    assert.equal(partial.grade, 'A', '分野等級はすべて S だが所見不足のため上限 A');
    assert.equal(partial.gradeStatus, 'capped');
    const none = buildAuditReportModel({ checks: [
            ...headers, ...mailComplete, ...mixedComplete,
            { id: 'tls-certificate', category: 'tls', status: 'unverified' },
            { id: 'https-redirect', category: 'https', status: 'observed' },
        ] });
    assert.ok(none.summary !== null);
    assert.equal(none.summary.headline, '総合評価：判定不能');
    assert.equal(none.summary.grade, null);
});
test('表示モデルは数値の総合点・分野点・項目点を表示せず等級だけを示す（内部の集計値は残す）', () => {
    const model = buildAuditReportModel({ checks: [...core, ...mailComplete, ...mixedComplete] });
    assert.ok(model.summary !== null);
    assert.equal(model.summary.headline, '総合評価：S');
    assert.equal(model.summary.score, null);
    assert.equal(model.summary.radar, null);
    assert.ok(model.summary.categories.every((row) => row.score === null));
    assert.ok(model.summary.categories.filter((row) => row.text.includes('｜')).every((row) => !/点|100/.test(row.text)));
    assert.ok(model.itemScores.every((group) => group.rows.every((row) => row.points === null)));
    assert.ok(model.findings.every((finding) => !/^\d+ 点/.test(finding.details.find(([label]) => label === '区分')?.[1] ?? '')));
    const summary = summarizeWebAudit({ checks: [...core, ...mailComplete, ...mixedComplete] });
    assert.equal(summary.score, 100, '内部の集計スコアは従来どおり残す');
});
// T-044: audience 省略時は外部モデル（fail-closed）。明示の内部モデルは従来どおり。
test('buildAuditReportModel の audience 省略時は外部提示用モデルになる', () => {
    const report = { target: 'https://example.invalid/', checks: [...core, ...mailComplete, ...mixedComplete] };
    const omitted = buildAuditReportModelImpl(report);
    assert.equal(omitted.audience, 'external');
    assert.equal(omitted.showScore, false);
    assert.equal(omitted.summary, null);
    const internal = buildAuditReportModelImpl(report, { audience: 'internal' });
    assert.equal(internal.audience, 'internal');
    assert.equal(internal.showScore, true);
});
// T-044: 外部境界で所見文面に断定・点数の言い換えがあれば例外。否定文は許容する。
test('外部提示用モデルは断定・点数入り所見を例外にする（否定文は許容）', () => {
    const bad = { target: 'https://example.invalid/', checks: [
            { id: 'hsts', category: 'headers', status: 'missing', title: 'HSTS', evidence: 'このサイトは完全に安全です。' },
        ] };
    assert.throws(() => buildAuditReportModelImpl(bad), /禁止語・断定表現/);
    const scored = { target: 'https://example.invalid/', checks: [
            { id: 'hsts', category: 'headers', status: 'missing', title: 'HSTS', evidence: 'スコアは85です。' },
        ] };
    assert.throws(() => buildAuditReportModelImpl(scored), /禁止語・断定表現/);
    const negated = { target: 'https://example.invalid/', checks: [
            { id: 'hsts', category: 'headers', status: 'missing', title: 'HSTS', evidence: '危険であると断定できません。' },
        ] };
    assert.doesNotThrow(() => buildAuditReportModelImpl(negated));
    // 内部モデルは外部境界の検査をしない（従来どおり生成できる）。
    assert.doesNotThrow(() => buildAuditReportModelImpl(bad, { audience: 'internal' }));
});
// T-045: 根拠のない格上宣言は既定へ戻し、根拠のある宣言は採用する。
test('宣言優先度は根拠のない格上を既定へ戻す', () => {
    const noBasis = summarizeWebAudit({ checks: [
            ...core.filter((row) => row.id !== 'hsts'),
            { id: 'hsts', category: 'headers', status: 'missing', priority: 'P1' },
        ] });
    assert.equal(check(noBasis, 'hsts').priority, 'P2', 'missing（headers）の既定P2へ戻す');
    const withBasis = summarizeWebAudit({ checks: [
            ...core.filter((row) => row.id !== 'hsts'),
            { id: 'hsts', category: 'headers', status: 'missing', priority: 'P1', evidence: '応答ヘッダーにありませんでした' },
        ] });
    assert.equal(check(withBasis, 'hsts').priority, 'P1', '根拠があれば宣言P1を採用する');
});
// T-046: 詳細行に再現手順（未実施・受動確認）を載せ、影響条件があれば伝搬する。
test('詳細行に再現手順行があり影響条件を伝搬する', () => {
    const model = buildAuditReportModel({ target: 'https://example.invalid/', checks: [
            { id: 'hsts', category: 'headers', status: 'missing', title: 'HSTS', impactConditions: 'HTTPS の応答で確認した場合' },
        ] });
    const finding = requireDefined(model.findings.find((row) => row.id === 'hsts'));
    assert.ok(finding.details.some(([label, value]) => label === '再現手順' && value === '未実施（受動確認）'));
    assert.ok(finding.details.some(([label, value]) => label === '影響条件' && value === 'HTTPS の応答で確認した場合'));
});
