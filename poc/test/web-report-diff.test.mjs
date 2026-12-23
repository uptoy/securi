import { test } from 'node:test';
import assert from 'node:assert/strict';
import { diffReports, parseReport } from '../src/web-report-diff.mjs';
const report = (checks) => ({ checks });
function deepFreeze(value) {
    if (value !== null && typeof value === 'object') {
        for (const child of Object.values(value))
            deepFreeze(child);
        Object.freeze(value);
    }
    return value;
}
test('added: after にだけある項目を列挙する', () => {
    const result = diffReports(report([{ id: 'a', status: 'observed' }]), report([
        { id: 'a', status: 'observed' },
        { id: 'b', status: 'missing', severity: 'high' },
    ]));
    assert.deepEqual(result.changes, [
        { id: 'b', kind: 'added', status: 'missing', severity: 'high' },
    ]);
});
test('resolved: before にだけあった項目を列挙する', () => {
    const result = diffReports(report([
        { id: 'a', status: 'observed' },
        { id: 'b', status: 'review', severity: 'low' },
    ]), report([{ id: 'a', status: 'observed' }]));
    assert.deepEqual(result.changes, [
        { id: 'b', kind: 'resolved', status: 'review', severity: 'low' },
    ]);
});
test('status-change: observed/missing/review/unconfirmed/not-applicable 間の遷移', () => {
    const result = diffReports(report([
        { id: 'a', status: 'observed' },
        { id: 'b', status: 'missing' },
        { id: 'c', status: 'review' },
        { id: 'd', status: 'unconfirmed' },
        { id: 'e', status: 'not-applicable' },
        { id: 'f', status: 'observed' },
    ]), report([
        { id: 'a', status: 'missing' },
        { id: 'b', status: 'observed' },
        { id: 'c', status: 'unconfirmed' },
        { id: 'd', status: 'review' },
        { id: 'e', status: 'observed' },
        { id: 'f', status: 'not-applicable' },
    ]));
    assert.deepEqual(result.changes, [
        { id: 'a', kind: 'status-change', from: 'observed', to: 'missing' },
        { id: 'b', kind: 'status-change', from: 'missing', to: 'observed' },
        { id: 'c', kind: 'status-change', from: 'review', to: 'unconfirmed' },
        { id: 'd', kind: 'status-change', from: 'unconfirmed', to: 'review' },
        { id: 'e', kind: 'status-change', from: 'not-applicable', to: 'observed' },
        { id: 'f', kind: 'status-change', from: 'observed', to: 'not-applicable' },
    ]);
});
test('severity-change: 深刻度の変化 (欠損は null として扱う)', () => {
    const result = diffReports(report([
        { id: 'a', status: 'missing', severity: 'high' },
        { id: 'b', status: 'missing' },
        { id: 'c', status: 'observed', severity: 'none' },
    ]), report([
        { id: 'a', status: 'missing', severity: 'critical' },
        { id: 'b', status: 'missing', severity: 'medium' },
        { id: 'c', status: 'observed' },
    ]));
    assert.deepEqual(result.changes, [
        { id: 'a', kind: 'severity-change', from: 'high', to: 'critical' },
        { id: 'b', kind: 'severity-change', from: null, to: 'medium' },
        { id: 'c', kind: 'severity-change', from: 'none', to: null },
    ]);
});
test('status と severity が同時に変わったら両方を列挙し、順序は決定的', () => {
    const result = diffReports(report([
        { id: 'z', status: 'observed', severity: 'low' },
        { id: 'a', status: 'missing', severity: 'high' },
    ]), report([
        { id: 'a', status: 'observed', severity: 'low' },
        { id: 'm', status: 'review' },
    ]));
    assert.deepEqual(result.changes, [
        { id: 'a', kind: 'status-change', from: 'missing', to: 'observed' },
        { id: 'a', kind: 'severity-change', from: 'high', to: 'low' },
        { id: 'm', kind: 'added', status: 'review', severity: null },
        { id: 'z', kind: 'resolved', status: 'observed', severity: 'low' },
    ]);
});
test('変化なし: changes は空で、入力順に依存しない', () => {
    const a = report([
        { id: 'b', status: 'observed', severity: 'none' },
        { id: 'a', status: 'not-applicable' },
    ]);
    const b = report([
        { id: 'a', status: 'not-applicable', severity: null },
        { id: 'b', status: 'observed', severity: 'none' },
    ]);
    assert.deepEqual(diffReports(a, b).changes, []);
});
test('集計変化: 件数・状態別件数・カバー率相当の数値と差分', () => {
    const result = diffReports(report([
        { id: 'a', status: 'observed' },
        { id: 'b', status: 'observed' },
        { id: 'c', status: 'missing' },
        { id: 'd', status: 'not-applicable' },
    ]), report([
        { id: 'a', status: 'observed' },
        { id: 'b', status: 'missing' },
        { id: 'c', status: 'missing' },
        { id: 'd', status: 'not-applicable' },
        { id: 'e', status: 'review' },
    ]));
    assert.deepEqual(result.summary.before, {
        total: 4,
        byStatus: { observed: 2, missing: 1, review: 0, unconfirmed: 0, 'not-applicable': 1 },
        applicable: 3,
        observed: 2,
        coverage: 2 / 3,
    });
    assert.deepEqual(result.summary.after, {
        total: 5,
        byStatus: { observed: 1, missing: 2, review: 1, unconfirmed: 0, 'not-applicable': 1 },
        applicable: 4,
        observed: 1,
        coverage: 1 / 4,
    });
    assert.deepEqual(result.summary.delta, {
        total: 1,
        byStatus: { observed: -1, missing: 1, review: 1, unconfirmed: 0, 'not-applicable': 0 },
        applicable: 1,
        observed: -1,
        coverage: 1 / 4 - 2 / 3,
    });
});
test('両方空: changes 空、カバー率は 0', () => {
    const result = diffReports(report([]), report([]));
    assert.deepEqual(result.changes, []);
    assert.equal(result.summary.before.coverage, 0);
    assert.equal(result.summary.after.coverage, 0);
    assert.equal(result.summary.delta.coverage, 0);
});
test('機密文字列が結果に含まれない (観測値全文を転載しない)', () => {
    const secret = 'SECRET-TOKEN-VALUE-12345';
    const result = diffReports(report([{ id: 'a', status: 'observed', value: secret, detail: `token=${secret}` }]), report([
        { id: 'a', status: 'missing', value: `other-${secret}`, note: secret },
        { id: 'b', status: 'review', observedValue: secret },
    ]));
    const serialized = JSON.stringify(result);
    assert.equal(serialized.includes(secret), false);
    assert.equal(serialized.includes('other-'), false);
    assert.deepEqual(result.changes, [
        { id: 'a', kind: 'status-change', from: 'observed', to: 'missing' },
        { id: 'b', kind: 'added', status: 'review', severity: null },
    ]);
});
test('入力を破壊しない (凍結した入力でも動く)', () => {
    const before = deepFreeze(report([{ id: 'a', status: 'observed' }]));
    const after = deepFreeze(report([{ id: 'a', status: 'missing' }]));
    assert.deepEqual(diffReports(before, after).changes, [
        { id: 'a', kind: 'status-change', from: 'observed', to: 'missing' },
    ]);
});
test('parseReport は余分なフィールドを捨て、id 順に並べる', () => {
    const parsed = parseReport(report([
        { id: 'b', status: 'missing', severity: 'low', value: 'x' },
        { id: 'a', status: 'observed' },
    ]));
    assert.deepEqual(parsed, {
        checks: [
            { id: 'a', status: 'observed', severity: null },
            { id: 'b', status: 'missing', severity: 'low' },
        ],
    });
});
const invalidCases = [
    ['null レポート', null, report([])],
    ['配列レポート', [], report([])],
    ['文字列レポート', 'x', report([])],
    ['checks 欠損', {}, report([])],
    ['checks が配列でない', { checks: {} }, report([])],
    ['check がオブジェクトでない', report(['a']), report([])],
    ['check が null', report([null]), report([])],
    ['id 欠損', report([{ status: 'observed' }]), report([])],
    ['id が空文字', report([{ id: '', status: 'observed' }]), report([])],
    ['id が空白のみ', report([{ id: '  ', status: 'observed' }]), report([])],
    ['id が文字列でない', report([{ id: 1, status: 'observed' }]), report([])],
    ['status 欠損', report([{ id: 'a' }]), report([])],
    ['status が未知の値', report([{ id: 'a', status: 'ok' }]), report([])],
    ['status が文字列でない', report([{ id: 'a', status: 1 }]), report([])],
    ['severity が未知の値', report([{ id: 'a', status: 'observed', severity: 'fatal' }]), report([])],
    ['severity が文字列でない', report([{ id: 'a', status: 'observed', severity: 3 }]), report([])],
    [
        'id の重複',
        report([
            { id: 'a', status: 'observed' },
            { id: 'a', status: 'missing' },
        ]),
        report([]),
    ],
    ['after 側が壊れている', report([]), { checks: 'nope' }],
    ['after 側の status が不正', report([]), report([{ id: 'a', status: 'done' }])],
];
test('カバレッジゲート: after で評価されなかった消失項目は resolved でなく unverified', () => {
    const result = diffReports(report([
        { id: 'a', status: 'observed' },
        { id: 'b', status: 'review', severity: 'low' },
        { id: 'c', status: 'missing', severity: 'high' },
    ]), report([{ id: 'a', status: 'observed' }]), { afterEvaluatedIds: ['a', 'c'] });
    assert.deepEqual(result.changes, [
        { id: 'b', kind: 'unverified', status: 'review', severity: 'low' },
        { id: 'c', kind: 'resolved', status: 'missing', severity: 'high' },
    ]);
});
test('カバレッジゲート: afterUnevaluatedIds 指定時はそちらが優先される', () => {
    const result = diffReports(report([
        { id: 'a', status: 'observed' },
        { id: 'b', status: 'missing' },
    ]), report([{ id: 'a', status: 'observed' }]), { afterEvaluatedIds: ['a', 'b'], afterUnevaluatedIds: ['b'] });
    assert.deepEqual(result.changes, [
        { id: 'b', kind: 'unverified', status: 'missing', severity: null },
    ]);
});
test('カバレッジゲート未指定時は従来どおり resolved (後方互換)', () => {
    const result = diffReports(report([
        { id: 'a', status: 'observed' },
        { id: 'b', status: 'missing' },
    ]), report([{ id: 'a', status: 'observed' }]));
    assert.deepEqual(result.changes, [
        { id: 'b', kind: 'resolved', status: 'missing', severity: null },
    ]);
});
for (const [name, before, after] of invalidCases) {
    test(`不正入力を拒否する: ${name}`, () => {
        assert.throws(() => diffReports(before, after), TypeError);
    });
}
