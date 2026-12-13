// web-check-adapter.mts（ブリッジ Finding → 監査の検査行）に対する単体テスト。
// Finding はブリッジの純粋変換 mapWebCheckPayload で作る（実サーバー不要）。
// .mts を直接 import する（node26 の型除去。生成物 .mjs は web-audit 側で使う）。
import assert from 'node:assert/strict';
import test from 'node:test';
import { mapWebCheckPayload } from '../src/web-check-bridge.mts';
import {
  WEB_CHECK_HANDLER_CATEGORIES,
  adaptWebCheckFinding,
  adaptWebCheckFindings,
  unconfirmedWebCheckChecks,
  webCheckHandlerFromFinding,
} from '../src/web-check-adapter.mts';

const TARGET = 'https://example.com/';
const VALID_CATEGORIES = new Set([
  'tls', 'https', 'headers', 'mail', 'mixed', 'cms', 'js', 'cve',
  'dns', 'cookies', 'server', 'external', 'kev', 'eol', 'blacklist', 'other',
]);

const dnsFinding = () => mapWebCheckPayload('dns', TARGET, {
  A: ['93.184.216.34'], AAAA: [], MX: [], TXT: [['v=spf1 -all']], NS: ['a.example.com'], CNAME: [],
});
const hstsMissingFinding = () => mapWebCheckPayload('hsts', TARGET, {
  message: 'Site does not serve any HSTS headers.', compatible: false, hstsHeader: null,
});
const breachesFinding = () => mapWebCheckPayload('breaches-local-filter', TARGET, {
  domain: 'example.com',
  breaches: [{ name: 'FooBreach', domain: 'example.com' }],
});
const skippedFinding = () => mapWebCheckPayload('sitemap', TARGET, {
  skipped: 'No sitemap found for this site',
});

test('確認済み・info は observed になり、名前空間化した id と scoreable: false を持つ', () => {
  const finding = dnsFinding();
  const row = adaptWebCheckFinding(finding);
  assert.equal(row.id, 'web-check-dns');
  assert.equal(row.category, 'dns');
  assert.equal(row.status, 'observed');
  assert.equal(row.scoreable, false);
  assert.equal(row.webCheckHandler, 'dns');
  assert.equal(row.webCheckConfidence, '確認済み');
  assert.equal(row.webCheckSeverity, 'info');
  assert.equal(row.evidence, finding.evidence);
  assert.equal(row.recommendation, finding.remediation);
  assert.equal(row.source, finding.source);
  assert.equal(row.webCheckTitle, finding.title);
  assert.equal(row.mode, finding.mode);
  assert.ok(VALID_CATEGORIES.has(row.category));
  assert.match(row.title, /Web-Check/);
});

test('明示的な不在（HSTS なし・medium）は未確認にせず observed のまま深刻度を残す', () => {
  const finding = hstsMissingFinding();
  assert.equal(finding.confidence, '確認済み');
  assert.equal(finding.severity, 'medium');
  const row = adaptWebCheckFinding(finding);
  assert.equal(row.id, 'web-check-hsts');
  assert.equal(row.category, 'headers');
  assert.equal(row.status, 'observed');
  assert.notEqual(row.status, 'unconfirmed');
  assert.equal(row.webCheckSeverity, 'medium');
  assert.equal(row.evidence, finding.evidence);
  assert.equal(row.recommendation, finding.remediation);
});

test('推定（breaches）は observed になり、確度ラベルを残す', () => {
  const finding = breachesFinding();
  assert.equal(finding.confidence, '推定');
  const row = adaptWebCheckFinding(finding);
  assert.equal(row.id, 'web-check-breaches-local-filter');
  assert.equal(row.status, 'observed');
  assert.equal(row.webCheckConfidence, '推定');
  assert.equal(row.webCheckSeverity, 'medium');
  assert.equal(row.category, 'other');
});

test('未確認は unconfirmed になり、evidence と remediation をそのまま運ぶ', () => {
  const finding = skippedFinding();
  assert.equal(finding.confidence, '未確認');
  const row = adaptWebCheckFinding(finding);
  assert.equal(row.id, 'web-check-sitemap');
  assert.equal(row.status, 'unconfirmed');
  assert.notEqual(row.status, 'unverified');
  assert.equal(row.evidence, finding.evidence);
  assert.match(row.evidence, /not confirmed: No sitemap found/);
  assert.equal(row.recommendation, finding.remediation);
  assert.equal(row.scoreable, false);
});

test('全ハンドラの分類は採点分野に収まり、id は原生の id と衝突しない', () => {
  const rows = unconfirmedWebCheckChecks(
    Object.keys(WEB_CHECK_HANDLER_CATEGORIES),
    'stage down',
  );
  assert.equal(rows.length, 13);
  for (const row of rows) {
    assert.match(row.id, /^web-check-[a-z-]+$/);
    assert.ok(VALID_CATEGORIES.has(row.category), row.id);
    assert.equal(row.scoreable, false);
    assert.equal(row.status, 'unconfirmed');
  }
  const nativeIds = new Set(['hsts', 'mixed-content', 'dns-caa', 'dns', 'ssl', 'spf', 'dmarc']);
  for (const row of rows) assert.ok(!nativeIds.has(row.id), row.id);
});

test('ハンドラは dedupe_key から戻り、要求一覧に無いハンドラは TypeError', () => {
  assert.equal(webCheckHandlerFromFinding(hstsMissingFinding()), 'hsts');
  assert.equal(webCheckHandlerFromFinding(skippedFinding()), 'sitemap');
  assert.throws(
    () => adaptWebCheckFindings([hstsMissingFinding()], { handlers: ['dns'] }),
    TypeError,
  );
  assert.throws(
    () => adaptWebCheckFindings([dnsFinding()], { handlers: ['whois'] }),
    /not allowed/,
  );
});

test('壊れた dedupe_key・未知の確度・重複ハンドラは TypeError', () => {
  const bogus = { ...dnsFinding(), dedupe_key: 'web-check:dns' };
  assert.throws(() => adaptWebCheckFinding(bogus), TypeError);
  const unknownHandler = { ...dnsFinding(), dedupe_key: 'web-check:whois:observed' };
  assert.throws(() => adaptWebCheckFinding(unknownHandler), TypeError);
  const unknownConfidence = { ...dnsFinding(), confidence: 'たぶん' };
  assert.throws(() => adaptWebCheckFinding(unknownConfidence), TypeError);
  assert.throws(
    () => adaptWebCheckFindings([dnsFinding(), dnsFinding()]),
    /Duplicate/,
  );
  assert.throws(() => adaptWebCheckFindings('nope'), TypeError);
  assert.throws(() => adaptWebCheckFinding(null), TypeError);
});

test('mode は実行時値で上書きされ、凍結された入力は書き換えない', () => {
  const finding = mapWebCheckPayload('ssl', TARGET, {
    subject: { CN: 'example.com' }, isValid: false, authError: 'self-signed certificate',
  }, { mode: 'factory-mode' });
  assert.ok(Object.isFrozen(finding));
  const before = JSON.stringify(finding);
  const [simpleRow] = adaptWebCheckFindings([finding], { mode: 'simple' });
  const [detailedRow] = adaptWebCheckFindings([finding], { mode: 'detailed' });
  assert.equal(simpleRow.mode, 'simple');
  assert.equal(detailedRow.mode, 'detailed');
  assert.equal(simpleRow.status, 'observed');
  assert.equal(simpleRow.webCheckSeverity, 'high');
  assert.equal(JSON.stringify(finding), before);
  assert.equal(finding.mode, 'factory-mode');
  const [keptRow] = adaptWebCheckFindings([finding]);
  assert.equal(keptRow.mode, 'factory-mode');
});

test('段階失敗の合成行はハンドラごとに未確認行を作り、理由を evidence に残す', () => {
  const rows = unconfirmedWebCheckChecks(['dns', 'hsts', 'dns'], 'connect ECONNREFUSED', { mode: 'detailed' });
  assert.deepEqual(rows.map((row) => row.id), ['web-check-dns', 'web-check-hsts']);
  for (const row of rows) {
    assert.equal(row.status, 'unconfirmed');
    assert.equal(row.scoreable, false);
    assert.equal(row.mode, 'detailed');
    assert.equal(row.webCheckConfidence, '未確認');
    assert.equal(row.webCheckSeverity, 'info');
    assert.match(row.evidence, /^not confirmed: connect ECONNREFUSED$/);
    assert.match(row.recommendation, /do not treat as pass/);
    assert.match(row.source, /^web-check 2\.4\.7 local /);
  }
  assert.throws(() => unconfirmedWebCheckChecks(['whois'], 'down'), TypeError);
});

test('未知の深刻度は TypeError で、全語彙はそのまま通る', () => {
  assert.throws(
    () => adaptWebCheckFinding({ ...dnsFinding(), severity: 'catastrophic' }),
    /unknown severity catastrophic/,
  );
  assert.throws(() => adaptWebCheckFinding({ ...dnsFinding(), severity: 'INFO' }), TypeError);
  for (const severity of ['info', 'low', 'medium', 'high', 'critical']) {
    assert.equal(adaptWebCheckFinding({ ...dnsFinding(), severity }).webCheckSeverity, severity);
  }
});

test('mode が文字列でなければ TypeError', () => {
  assert.throws(() => adaptWebCheckFinding(dnsFinding(), { mode: 42 }), TypeError);
  assert.throws(() => adaptWebCheckFindings([dnsFinding()], { mode: {} }), TypeError);
  assert.throws(() => unconfirmedWebCheckChecks(['dns'], 'down', { mode: 42 }), TypeError);
});

test('変換行は凍結され、呼び出しごとに新しいコピーとして返る', () => {
  const finding = dnsFinding();
  const row = adaptWebCheckFinding(finding);
  assert.ok(Object.isFrozen(row));
  assert.throws(() => { row.title = '書き換え'; }, TypeError);
  const [first] = adaptWebCheckFindings([finding]);
  const [second] = adaptWebCheckFindings([finding]);
  assert.notEqual(first, second);
  assert.ok(Object.isFrozen(first));
  assert.ok(Object.isFrozen(second));
  const [synthesised] = unconfirmedWebCheckChecks(['dns'], 'down');
  assert.ok(Object.isFrozen(synthesised));
});
