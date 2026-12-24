import { getOwnTarget } from '../src/own-host.mjs';
// A7 のレビュー（2026-12-12）で見つかった問題の修正を確かめる。
// D-08：DNS の一時的な失敗は「未確認」（記録なしと混同しない）。
// L-02：未知のツール名は、どのツールも実行する前に拒否する。
// A6 の指摘：「放置すると」は禁止語。D-10：0 件の通信は「観測なし」（通信しなかった証明ではない）。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateDmarc, evaluateSpf, evaluateDkim, evaluateSite, UNCONFIRMED } from '../src/evaluate.mjs';
import { lintProspectText } from '../src/policy.mjs';
import { runDetailLab } from '../src/modes.mjs';
import { renderFindingsReport } from '../src/render.mjs';
import type { EvaluationItem, ReferenceItem } from '../src/evaluate.mjs';

function required<T>(value: T | undefined | null, message: string): T {
  if (value === undefined || value === null) throw new Error(message);
  return value;
}

test('DNS の失敗（null）は、DMARC・SPF・DKIM で「未確認」になる（記録なしの C とは別）', () => {
  assert.equal(evaluateDmarc(null).grade, UNCONFIRMED);
  assert.equal(evaluateDmarc([]).grade, 'C', '記録なし（[]）は C のまま');
  assert.equal(evaluateSpf(null, { dmarcPolicy: null }).grade, UNCONFIRMED);
  assert.equal(evaluateSpf([], { dmarcPolicy: null }).grade, 'C', '記録なし（[]）は C のまま');
  assert.equal(evaluateDkim({ selector: 'sel1', records: null }).grade, UNCONFIRMED);
  assert.equal(evaluateDkim({ selector: 'sel1', records: [] }).grade, 'C');
});

test('~all は DMARC を確認できないとき、A か B を決めず未確認にする', () => {
  const soft: string = 'v=spf1 include:_spf.example.invalid ~all';
  assert.equal(evaluateSpf([soft], { dmarcPolicy: null, dmarcUnconfirmed: true }).grade, UNCONFIRMED);
  assert.equal(evaluateSpf([soft], { dmarcPolicy: 'reject', dmarcUnconfirmed: false }).grade, 'A');
  assert.equal(evaluateSpf([soft], { dmarcPolicy: null, dmarcUnconfirmed: false }).grade, 'B');
});

test('サイト全体の評価で、DNS が確認できなければ CAA は「確認できず」と表示し、総合は未確認にならず A 以下になる', () => {
  const result = evaluateSite({
    now: new Date('2026-12-12T00:00:00Z'),
    isHttps: true,
    headers: { 'strict-transport-security': 'max-age=31536000', 'content-security-policy': "default-src 'self'" },
    setCookies: [],
    httpRedirect: { status: 301, location: getOwnTarget() },
    cert: { validTo: new Date('2027-06-01T00:00:00Z'), authorized: true, error: null },
    html: { externalScripts: [], sameOriginScripts: [], mixedContent: [] },
    dns: { spf: null, dmarc: null, caa: null, dkim: [] },
    retire: { data: [] },
    jsFetched: 0,
  });
  const spf: EvaluationItem = required(result.items.find((i) => i.id === 'spf'), 'spf 項目がありません');
  assert.equal(spf.grade, UNCONFIRMED);
  const caa: ReferenceItem = required(result.references.find((r) => r.label === 'CAA'), 'CAA 参照項目がありません');
  const caaValue: unknown = caa.value;
  if (typeof caaValue !== 'string') throw new Error('CAA 参照値が文字列ではありません');
  assert.match(caaValue, /確認できず/);
  assert.notEqual(result.overall, 'S');
});

test('禁止語「放置すると」は見込み向けの文章で検出される', () => {
  const issues: string[] = lintProspectText('この状態を放置すると問題になります。');
  assert.ok(issues.includes('禁止語（語幹）: 放置すると'), `検出されるべき: ${issues.join(', ')}`);
  assert.deepEqual(lintProspectText('対策の優先順位を示します。'), []);
});

test('未知のツール名は、どのツールも実行する前に拒否する', async () => {
  await assert.rejects(
    runDetailLab({ target: 'http://127.0.0.1:3000/', runDir: '/nonexistent-run-dir', tools: ['nuclei', 'bogus'] }),
    /未知のツールです: bogus/,
  );
});

test('通信の表：0 件は「観測なし」と書き、外部宛ては「観測された外部宛て」と書く', () => {
  const none: string = renderFindingsReport({ title: 't', target: 'x', runId: 'r', findings: [], runs: [{ label: 'nuclei', egress: [] }] });
  assert.match(none, /観測なし/);
  assert.doesNotMatch(none, /通信なし/);
  const external: string = renderFindingsReport({
    title: 't', target: 'x', runId: 'r', findings: [],
    runs: [{ label: 'nuclei', egress: [{ remote: '203.0.113.5:443', samples: 2, loopback: false }] }],
  });
  assert.match(external, /観測された外部宛て/);
});
