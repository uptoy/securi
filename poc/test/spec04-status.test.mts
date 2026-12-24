import test from 'node:test';
import assert from 'node:assert/strict';
import { renderAuditHtml, renderAuditPdf } from '../src/web-report.mjs';
import {
  buildAuditReportModel, specStatusOf, summarizeWebAudit, SPEC_STATUS_LABELS,
  type FindingView, type ReportModel,
} from '../src/web-score.mjs';

// 仕様04の判定状態は表示モデル（buildAuditReportModel）だけに付け、内部 status と集計は変えない。
// CONFIRMED は「その応答で設定が見つからなかった」事実の確認であり、サイト全体の設定なしを断定しない。
const report = {
  target: 'https://synthetic.example/',
  observedAt: '2026-12-12T01:02:03.000Z',
  httpStatus: 200,
  checks: [
    { id: 'hsts', category: 'headers', status: 'observed' },
    { id: 'csp', category: 'headers', status: 'missing' },
    { id: 'nosniff', category: 'headers', status: 'observed' },
    { id: 'referrer', category: 'headers', status: 'review' },
    { id: 'ref-missing', category: 'headers', status: 'missing', scoreable: false },
    { id: 'spf', category: 'mail', status: 'observed' },
    { id: 'dmarc', category: 'mail', status: 'unconfirmed' },
    { id: 'dkim', category: 'mail', status: 'unverified', scoreable: false },
    { id: 'cookie-flags', category: 'cookies', status: 'not-applicable', scoreable: false },
    { id: 'dns-caa', category: 'dns', status: 'observed', scoreable: false },
    { id: 'cms', category: 'cms', status: 'missing', scoreable: false },
    { id: 'cve-correlation', category: 'cve', status: 'review', scoreable: false },
    { id: 'tls-revocation-leaf-crl', category: 'tls', status: 'review', scoreable: false, priority: 'P1' },
    { id: 'weird-status', category: 'other', status: 'pass' },
  ],
};

// [id, 内部 status（正規化後）, specStatus, specStatusLabel, 既存の statusLabel]
const MATRIX: readonly (readonly [string, string, string, string, string])[] = [
  ['hsts', 'observed', 'OBSERVED_OK', '確認済み', '設定を確認'],
  ['csp', 'missing', 'CONFIRMED', '問題を確認', '設定なし'],
  ['nosniff', 'observed', 'OBSERVED_OK', '確認済み', '設定を確認'],
  ['referrer', 'review', 'REVIEW', '要確認', '管理者による確認が必要'],
  ['ref-missing', 'missing', 'REVIEW', '要確認・参考', '設定なし'],
  ['spf', 'observed', 'OBSERVED_OK', '確認済み', '設定を確認'],
  ['dmarc', 'unconfirmed', 'UNKNOWN', '未確認', '未確認'],
  ['dkim', 'unconfirmed', 'UNKNOWN', '未確認', '未確認'],
  ['cookie-flags', 'not-applicable', 'NOT_APPLICABLE', '対象外', '対象外'],
  ['dns-caa', 'observed', 'OBSERVED_OK', '確認済み', '設定を確認'],
  ['cms', 'missing', 'REVIEW', '要確認・参考', '設定なし'],
  ['cve-correlation', 'review', 'REVIEW', '要確認', '管理者による確認が必要'],
  ['tls-revocation-leaf-crl', 'review', 'REVIEW', '要確認', '管理者による確認が必要'],
  ['weird-status', 'unconfirmed', 'UNKNOWN', '未確認', '未確認'],
];

const byId = (model: ReportModel): Map<string, FindingView> => {
  const map = new Map<string, FindingView>();
  for (const finding of model.findings) map.set(finding.id, finding);
  return map;
};

function mustGet(map: Map<string, FindingView>, id: string): FindingView {
  const finding = map.get(id);
  if (finding === undefined) assert.fail(`missing finding: ${id}`);
  return finding;
}

function mustFind<T extends { readonly id: string }>(list: readonly T[], id: string): T {
  const found = list.find((item) => item.id === id);
  if (found === undefined) assert.fail(`missing row: ${id}`);
  return found;
}

function firstOf<T>(list: readonly T[]): T {
  const value: T | undefined = list[0];
  if (value === undefined) assert.fail('expected a non-empty list');
  return value;
}

function requiredString(value: string | undefined, label: string): string {
  if (value === undefined) assert.fail(`missing ${label}`);
  return value;
}

function pdfText(buffer: ReturnType<typeof renderAuditPdf>): string {
  const pdf = buffer.toString('latin1');
  const runs = [...pdf.matchAll(/BT \/(F[12]) [\d.]+ Tf(?: 2 Tr 0\.3 w)? 1 0 0 1 [\d.]+ [\d.]+ Tm <([0-9a-f]*)> Tj(?: 0 Tr)? ET/g)];
  return runs.map(([, font, hex]) => {
    const fontName = requiredString(font, 'pdf font');
    const hexText = requiredString(hex, 'pdf hex');
    const bytes = Buffer.from(hexText, 'hex');
    return fontName === 'F2' ? bytes.toString('latin1') : bytes.swap16().toString('utf16le');
  }).join('');
}

test('spec04 matrix: every internal status maps to its spec state and label, internal status unchanged', () => {
  const model = buildAuditReportModel(report);
  const findings = byId(model);
  assert.equal(findings.size, MATRIX.length);
  for (const [id, status, specStatus, specStatusLabel, statusLabel] of MATRIX) {
    const finding = findings.get(id);
    assert.ok(finding, id);
    assert.equal(finding.status, status, `${id} internal status`);
    assert.equal(finding.specStatus, specStatus, `${id} specStatus`);
    assert.equal(finding.specStatusLabel, specStatusLabel, `${id} specStatusLabel`);
    assert.equal(finding.statusLabel, statusLabel, `${id} existing statusLabel kept`);
  }
  // 契約外の状態値は従来どおり未確認として残り（rawStatus は元の集計側）、安全とも設定なしともしない。
  assert.equal(mustFind(summarizeWebAudit(report).checks, 'weird-status')['rawStatus'], 'pass');
});

test('spec04 scored vs unscored missing: scored missing is CONFIRMED, unscored missing is REVIEW (reference)', () => {
  const model = buildAuditReportModel(report);
  const findings = byId(model);
  assert.equal(mustGet(findings, 'csp').specStatus, 'CONFIRMED', 'scored missing (no flag)');
  assert.equal(mustGet(findings, 'ref-missing').specStatus, 'REVIEW', 'missing + scoreable:false');
  assert.equal(mustGet(findings, 'ref-missing').specStatusLabel, '要確認・参考');
  assert.equal(mustGet(findings, 'cms').specStatusLabel, '要確認・参考', 'unscored category missing');

  // 旗の無い採点外分野の missing も、採点外（scoreKind unscored）として参考側に倒す。
  const bare = buildAuditReportModel({
    target: 'https://synthetic.example/',
    checks: [{ id: 'cms', category: 'cms', status: 'missing' }],
  });
  assert.equal(firstOf(bare.findings).specStatus, 'REVIEW');
  assert.equal(firstOf(bare.findings).specStatusLabel, '要確認・参考');
});

test('specStatusOf helper pins the flag fallback and scoreKind precedence', () => {
  assert.deepEqual(SPEC_STATUS_LABELS, {
    OBSERVED_OK: '確認済み', REVIEW: '要確認', CONFIRMED: '問題を確認',
    UNKNOWN: '未確認', NOT_APPLICABLE: '対象外', NOT_RUN: '未実施',
  });
  assert.ok(Object.isFrozen(SPEC_STATUS_LABELS));
  assert.deepEqual(specStatusOf({ status: 'missing' }), { specStatus: 'CONFIRMED', specStatusLabel: '問題を確認' });
  assert.deepEqual(specStatusOf({ status: 'missing', scoreable: false }), { specStatus: 'REVIEW', specStatusLabel: '要確認・参考' });
  assert.deepEqual(
    specStatusOf({ status: 'missing', scoreable: false, scoreKind: 'scored' }),
    { specStatus: 'CONFIRMED', specStatusLabel: '問題を確認' },
    'scoreKind present (model path) wins over the flag',
  );
  assert.deepEqual(specStatusOf({ status: 'observed', scoreable: false }), { specStatus: 'OBSERVED_OK', specStatusLabel: '確認済み' });
  assert.deepEqual(specStatusOf({ status: 'unverified' }), { specStatus: 'UNKNOWN', specStatusLabel: '未確認' });
  assert.deepEqual(specStatusOf(null), { specStatus: 'UNKNOWN', specStatusLabel: '未確認' });
});

test('counts invariant: prior coverage, status cards, summary counts and priorities are unchanged', () => {
  const model = buildAuditReportModel(report);
  assert.deepEqual(
    {
      total: model.coverage.total, applicable: model.coverage.applicable,
      determined: model.coverage.determined, unconfirmed: model.coverage.unconfirmed,
      notApplicable: model.coverage.notApplicable,
    },
    { total: 14, applicable: 13, determined: 10, unconfirmed: 3, notApplicable: 1 },
  );
  assert.deepEqual(model.statusCards, [
    { key: 'observed', label: '設定を確認', count: 4 },
    { key: 'missing', label: '設定なし', count: 3 },
    { key: 'review', label: '管理者による確認が必要', count: 3 },
    { key: 'unconfirmed', label: '未確認', count: 3 },
    { key: 'not-applicable', label: '対象外', count: 1 },
  ]);
  assert.deepEqual(summarizeWebAudit(report).counts, { observed: 4, missing: 3, review: 3, unconfirmed: 3, notApplicable: 1 });
  assert.deepEqual(
    Object.fromEntries(model.riskCards.map((card) => [card.key, card.count])),
    { P1: 0, P2: 1, P3: 3 },
  );
  // specStatus は表示モデルだけの付加情報で、集計側の checks には付けない。
  assert.ok(summarizeWebAudit(report).checks.every((check) => !('specStatus' in check)));
});

test('specStatusCounts partitions the findings and preserves severity independence', () => {
  const model = buildAuditReportModel(report);
  assert.deepEqual(model.specStatusCounts, {
    OBSERVED_OK: 4, REVIEW: 5, CONFIRMED: 1, UNKNOWN: 3, NOT_APPLICABLE: 1,
  });
  const counts = summarizeWebAudit(report).counts;
  assert.equal(model.specStatusCounts['OBSERVED_OK'], counts.observed);
  assert.equal(model.specStatusCounts['UNKNOWN'], counts.unconfirmed);
  assert.equal(model.specStatusCounts['NOT_APPLICABLE'], counts.notApplicable);
  assert.equal(model.specStatusCounts.REVIEW + model.specStatusCounts.CONFIRMED, counts.review + counts.missing);
  assert.equal(
    Object.values(model.specStatusCounts).reduce((sum, value) => sum + value, 0),
    model.findings.length,
  );
  assert.equal(model.specStatusLabels, SPEC_STATUS_LABELS);

  // T-045: 根拠記録の無い宣言優先度の格上げは既定へ戻す（明示 P1 でも証跡が無ければ P3）。
  const findings = byId(model);
  assert.equal(mustGet(findings, 'tls-revocation-leaf-crl').priority, 'P3');
  assert.equal(mustGet(findings, 'tls-revocation-leaf-crl').specStatus, 'REVIEW');
  assert.equal(mustGet(findings, 'referrer').priority, 'P3');
  assert.equal(mustGet(findings, 'referrer').specStatus, 'REVIEW');
  assert.equal(mustGet(findings, 'csp').priority, 'P2');
  assert.equal(mustGet(findings, 'csp').specStatus, 'CONFIRMED');
});

test('spec fields ride along on item-score rows and status lists, with existing labels kept', () => {
  const model = buildAuditReportModel(report, { audience: 'internal' });
  const headers = mustFind(model.itemScores, 'headers');
  const csp = mustFind(headers.rows, 'csp');
  assert.equal(csp.status, '設定なし');
  assert.equal(csp.specStatus, 'CONFIRMED');
  assert.equal(csp.specStatusLabel, '問題を確認');
  assert.equal(csp.points, null, 'display rows carry no numeric points');
  const mail = mustFind(model.itemScores, 'mail');
  const dmarc = mustFind(mail.rows, 'dmarc');
  assert.equal(dmarc.specStatus, 'UNKNOWN');
  assert.equal(dmarc.points, null, 'unconfirmed stays out of scoring');

  assert.equal(mustFind(model.unconfirmed, 'dkim').specStatus, 'UNKNOWN');
  assert.equal(mustFind(model.notApplicable, 'cookie-flags').specStatus, 'NOT_APPLICABLE');

  const external = buildAuditReportModel(report, { audience: 'external' });
  assert.equal(mustFind(external.findings, 'csp').specStatus, 'CONFIRMED');
  assert.doesNotMatch(JSON.stringify(external), /KEV/i);
});

test('NOT_RUN is counted only when projection data determines it, and never guessed per check', () => {
  const valid = { total: 16, displayedCount: 14, withheldCounts: { other: 2 } };
  const simple = buildAuditReportModel({ ...report, auditMode: 'simple', modeProjection: valid });
  assert.equal(simple.specStatusCounts['NOT_RUN'], 2);
  assert.equal(
    Object.values(simple.specStatusCounts).reduce((sum, value) => sum + value, 0),
    valid.total,
    'displayed findings + withheld count = projection total',
  );
  // 投影データは件数だけを持ち項目IDを含まないため、個別行の NOT_RUN は特定できず付けない。
  assert.ok(simple.findings.every((finding) => finding.specStatus !== 'NOT_RUN'));

  const detailed = buildAuditReportModel({ ...report, auditMode: 'detailed' });
  assert.ok(!('NOT_RUN' in detailed.specStatusCounts), 'no projection: NOT_RUN is not determinable');

  const invalid = buildAuditReportModel({
    ...report, auditMode: 'simple',
    modeProjection: { total: 16, displayedCount: 14, withheldCounts: { other: 1 } },
  });
  assert.ok(!('modeProjection' in invalid));
  assert.ok(!('NOT_RUN' in invalid.specStatusCounts), 'invalid projection is not trusted');
});

test('HTML and PDF keep the existing status labels this wave (no display rename)', () => {
  const html = renderAuditHtml(report);
  for (const label of ['設定を確認', '設定なし', '管理者による確認が必要', '未確認', '対象外']) {
    assert.ok(html.includes(label), `HTML keeps ${label}`);
  }
  assert.doesNotMatch(html, /問題を確認/, 'new spec label is data-only this wave');
  const pdf = pdfText(renderAuditPdf(report));
  assert.ok(pdf.includes('設定なし'), 'PDF keeps the existing label');
  assert.doesNotMatch(pdf, /問題を確認/, 'new spec label is data-only this wave');
});
