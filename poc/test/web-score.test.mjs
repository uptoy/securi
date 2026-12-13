import assert from 'node:assert/strict';
import test from 'node:test';
import { gradeForScore, normalizeWebStatus, summarizeWebAudit, WEB_SCORE_METHOD } from '../src/web-score.mjs';

const headers = ['hsts', 'csp', 'nosniff', 'referrer'].map(id => ({ id, status: 'observed' }));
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
const category = (result, id) => result.categories.find(item => item.id === id);
const check = (result, id) => result.checks.find(item => item.id === id);

test('legacy header checks retain a category score but cannot establish an overall grade', () => {
  const result = summarizeWebAudit({ checks: headers });
  const headerCategory = category(result, 'headers');
  assert.equal(result.grade, null);
  assert.equal(result.score, null);
  assert.equal(result.gradeStatus, 'withheld');
  assert.equal(result.methodVersion, WEB_SCORE_METHOD.version);
  assert.deepEqual(
    { ...headerCategory, contributors: undefined },
    {
      id: 'headers', label: 'HTTPヘッダー', score: 100, grade: 'S', evaluated: 4, planned: 4, complete: true,
      included: false, required: true, scored: true, unconfirmed: 0, absent: 0, notApplicable: 0, unscored: 0,
      total: 4, contributors: undefined,
    },
  );
  assert.deepEqual(headerCategory.contributors, ['hsts', 'csp', 'nosniff', 'referrer']);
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
  assert.equal(result.grade, 'A');
  assert.equal(result.coverage.included, 8);
  assert.deepEqual(result.counts, { observed: 8, missing: 1, review: 1, unconfirmed: 2, notApplicable: 0 });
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
  assert.equal(result.score, 100, '総合点は採点できた 8 項目だけの平均');
  assert.equal(result.scoring.included, 8);
  // 同じ分野が「設定なし」なら 0 点として採点され、未確認とは区別される。
  const missing = summarizeWebAudit({ checks: [...core, ...mailComplete, { id: 'mixed-content', category: 'mixed', status: 'missing' }] });
  assert.equal(check(missing, 'mixed-content').points, 0);
  assert.equal(category(missing, 'mixed').score, 0);
  assert.equal(missing.score, 89);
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
  assert.equal(lower.grade, 'B');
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
  assert.match(result.gradeReasons[0], /SSL・TLS：.*判定不能/);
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
    planned: 9, evaluated: 7, included: 6, unconfirmed: 1, absent: 1, notApplicable: 1, unscored: 3,
    total: 12, invalid: 0, duplicates: 0,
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
  assert.equal(row.rawStatus, 'pass');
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
  assert.deepEqual(redirect.conflicts.map(row => row.status), ['observed', 'review']);
  assert.equal(redirect.conflicts[1].observedValue, 'HTTP 200');
  assert.equal(redirect.conflicts[1].source, 'HEAD 応答（2回目）');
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
  assert.equal(missing.priorities[0].priority, 'P1');
  const ambiguous = summarizeWebAudit({ checks: [
    ...core, { id: 'redirect', category: 'https', status: 'review' },
  ] });
  assert.equal(ambiguous.grade, null);
  assert.equal(ambiguous.counts.unconfirmed, 1);
  assert.equal(ambiguous.priorities.length, 0);
});

test('unexpected header rows cannot stand in for a required core check', () => {
  const result = summarizeWebAudit({ checks: [
    ...core.filter(row => row.id !== 'hsts'),
    { id: 'extra', category: 'headers', status: 'observed' },
  ] });
  const headerCategory = category(result, 'headers');
  assert.equal(result.grade, null);
  assert.equal(headerCategory.evaluated, 4);
  assert.equal(headerCategory.planned, 5);
  assert.equal(headerCategory.score, null);
});

test('not-applicable is excluded from grading and explicit severity-derived priority is available', () => {
  const result = summarizeWebAudit({ checks: [
    ...core, { id: 'cookies', category: 'cookies', status: 'not-applicable' },
    { id: 'redirect-alert', category: 'https', status: 'review', priority: 'P1', scoreable: false },
  ] });
  assert.equal(result.score, 100);
  assert.equal(result.counts.notApplicable, 1);
  assert.equal(result.counts.unconfirmed, 0);
  assert.equal(result.scoring.notApplicable, 1);
  assert.equal(check(result, 'cookies').scoreKind, 'not-applicable');
  assert.deepEqual(result.priorityCounts, { P1: 1, P2: 0, P3: 0 });
});

test('評価基準は版・配点・閾値・規則を明文化し、等級の境界は閾値の表と一致する', () => {
  assert.equal(WEB_SCORE_METHOD.version, '公開設定評価 v2');
  assert.ok(Object.isFrozen(WEB_SCORE_METHOD) && Object.isFrozen(WEB_SCORE_METHOD.points));
  assert.deepEqual(WEB_SCORE_METHOD.points, { observed: 100, review: 50, missing: 0 });
  for (const text of ['scoring', 'categories', 'grades', 'limits', 'statuses', 'duplicates', 'scope']) {
    assert.ok(WEB_SCORE_METHOD[text].length > 20, text);
  }
  assert.match(WEB_SCORE_METHOD.changes[0], /^v2/);
  for (const [grade, minimum] of WEB_SCORE_METHOD.thresholds) {
    assert.equal(gradeForScore(minimum), grade);
    if (minimum > 0) assert.notEqual(gradeForScore(minimum - 1), grade);
  }
  assert.equal(gradeForScore(null), null);
  assert.equal(gradeForScore(Number.NaN), null);
});
