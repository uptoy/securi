// Offline tests for the headline/coverage extraction in
// bin/verify-cloud-run.mjs (metrics + formatText). No network: the report
// text fixtures below use the exact headline and coverage strings emitted
// by the v3 web-report output (see web-score headline: `総合評価：<letter>`,
// numeric-free since AK306), so a pre-v3 numeric headline
// `総合評価：A（93/100）` is rejected on purpose: the verifier pins the
// currently deployed format and a stale pre-v3 deployment must fail.
// A withheld headline (`総合評価：判定不能`) also fails, preserving the
// pre-v3 semantics that a withheld result has no assessment to verify.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { formatText, metrics } from '../bin/verify-cloud-run.mjs';
import { getOwnTarget } from '../src/own-host.mjs';
const TARGET = getOwnTarget();
// Exact coverage line shape from the v3 report (9 = 7 + 2 + 0, 77.8% of 9).
const COVERAGE = '診断結果 9 項目 ／ 判定済み 7 項目 ／ 未確認 2 項目 ／ 対象外 0 項目 ／ 診断カバー率 77.8%（判定済み 7 ÷ 対象 9 項目）';
const MISSING = /Report target, assessment or coverage is missing/;
const INCONSISTENT = /Report metrics are inconsistent/;
const reportText = (headline) => `${TARGET} ${headline} ${COVERAGE}`;
test('verifier accepts every v3 letter-only headline grade', () => {
    for (const grade of ['S', 'A', 'B', 'C', 'D']) {
        const result = metrics(reportText(`総合評価：${grade}`), undefined);
        assert.equal(result.grade, grade, `grade ${grade}`);
        assert.equal('score' in result, false, 'v3 display model carries no numeric score');
        assert.deepEqual({
            total: result.total, determined: result.determined, unconfirmed: result.unconfirmed,
            notApplicable: result.notApplicable, percent: result.percent,
        }, { total: 9, determined: 7, unconfirmed: 2, notApplicable: 0, percent: 77.8 }, `coverage beside grade ${grade}`);
        // The emitted fraction `（判定済み 7 ÷ 対象 9 項目）` is captured (AL82):
        // its denominator is the applicable count.
        assert.equal(result.applicable, 9, `applicable beside grade ${grade}`);
    }
});
test('verifier accepts a v3 headline extracted from report HTML', () => {
    const html = `<main><p>対象 ${TARGET}</p><p class="rpt-headline">総合評価：B</p><p>${COVERAGE}</p></main>`;
    const result = metrics(formatText(html), undefined);
    assert.equal(result.grade, 'B');
});
test('verifier rejects the pre-v3 numeric headline', () => {
    for (const headline of ['総合評価：A（93/100）', '総合評価：A(93/100)']) {
        assert.throws(() => metrics(reportText(headline), undefined), MISSING, headline);
    }
});
test('verifier rejects a missing, malformed, or withheld headline', () => {
    for (const headline of ['', '総合評価：X', '総合評価：判定不能', '総合評価 A', '総合評価：a']) {
        assert.throws(() => metrics(reportText(headline), undefined), MISSING, headline || '(missing)');
    }
    // Headline present but the coverage line is gone.
    assert.throws(() => metrics(`${TARGET} 総合評価：A`, undefined), MISSING, 'missing coverage');
});
test('verifier rejects numeric headlines regardless of digit counts (AL13 F4)', () => {
    for (const headline of [
        '総合評価：A（93/1000）',
        '総合評価：A(93/1000)',
        '総合評価：A（1000/100）',
        '総合評価：A（93／1000）',
        '総合評価：A（93 / 1000）',
        '総合評価：A （93/1000）',
    ]) {
        assert.throws(() => metrics(reportText(headline), undefined), MISSING, headline);
    }
});
test('verifier rejects a grade followed by a token-continuing character (AL13 F4)', () => {
    for (const headline of ['総合評価：AB（93/100）', '総合評価：A点（93/100）', '総合評価：AB', '総合評価：A点', '総合評価：A1']) {
        assert.throws(() => metrics(reportText(headline), undefined), MISSING, headline);
    }
});
test('verifier anchors to the first headline and does not skip to a later one (AL13 F4)', () => {
    for (const headline of [
        '総合評価：A（93/100）総合評価：B',
        '総合評価：判定不能 総合評価：A',
        '総合評価：X 総合評価：A',
    ]) {
        assert.throws(() => metrics(reportText(headline), undefined), MISSING, headline);
    }
});
test('verifier accepts a grade at end of text and after a bare section title', () => {
    assert.equal(metrics(`${TARGET} ${COVERAGE} 総合評価：B`, undefined).grade, 'B', 'grade at end');
    // Real HTML shape: a bare `総合評価` heading and the large grade precede
    // the headline; the heading declares no grade, so the headline is used.
    const html = `<h2>総合評価</h2><p aria-hidden="true">A</p><p>総合評価：A</p><p>${TARGET} ${COVERAGE}</p>`;
    assert.equal(metrics(formatText(html), undefined).grade, 'A', 'bare heading before headline');
});
test('verifier rejects fractions pushed past the old 12-char window (AL73, ex-AL64)', () => {
    for (const headline of [
        '総合評価：A ' + 'x'.repeat(12) + '93/100',
        '総合評価：A（' + 'x'.repeat(12) + '93/100）',
        '総合評価：A（1234567890/100）',
        '総合評価：A（1234567890123/100）',
        '総合評価：A（参考情報として表示93/100）',
        '総合評価：A（参考情報として表示される93/100）',
        '総合評価：A 補足情報として表示する93/100',
        // Fraction right after a dummy parenthetical is still in the interval.
        '総合評価：A（優）93/100',
        // Filler inside an immediate parenthetical may exceed 200 characters.
        '総合評価：A（' + 'x'.repeat(250) + '93/100）',
    ]) {
        assert.throws(() => metrics(reportText(headline), undefined), MISSING, headline);
    }
});
test('verifier strips invisible characters before parsing the headline (AL73, ex-AL64)', () => {
    for (const headline of [
        '総合評価：A（93/\u200b100）',
        '総合評価：A（9\u200b3/100）',
        '総合評価：A 93/\u200b100',
        '総合評価：A\u200b（93/100）',
        '総\u200b合評価：A（93/100） 総合評価：B',
        '総合評価：A 総\u200b合評価：B',
        '総合評価：A\u200b点',
        '総合評価：A\u0301',
    ]) {
        assert.throws(() => metrics(reportText(headline), undefined), MISSING, JSON.stringify(headline));
    }
});
test('verifier rejects a second headline inside the headline interval (AL73, ex-AL64)', () => {
    for (const headline of [
        '総合評価：A 総合評価：B',
        '総合評価：A 総合評価：判定不能',
        '総合評価：A総合評価：B',
        '総合評価：A 偽見出し 総合評価：B（93/100）',
        '総合評価：A ' + '偽'.repeat(8) + ' 総合評価：B（93/100）',
    ]) {
        assert.throws(() => metrics(reportText(headline), undefined), MISSING, headline);
    }
});
test('verifier rejects grade continuation across a separator (AL73, ex-AL64)', () => {
    for (const headline of ['総合評価：A 点', '総合評価：A-点', '総合評価：A（点）', '総合評価：A。点', '総合評価：A 1']) {
        assert.throws(() => metrics(reportText(headline), undefined), MISSING, headline);
    }
    // Tag boundaries become spaces in formatText and must not split the token.
    for (const html of [
        `<main><p>対象 ${TARGET}</p><p>総合評価：<span>A</span>点</p><p>${COVERAGE}</p></main>`,
        `<main><p>対象 ${TARGET}</p><p>総合評価：A<br>点</p><p>${COVERAGE}</p></main>`,
    ]) {
        assert.throws(() => metrics(formatText(html), undefined), MISSING, 'html separator continuation');
    }
});
test('verifier still accepts legitimate headline suffixes and bare mentions (AL73)', () => {
    assert.equal(metrics(reportText('総合評価：A（優）'), undefined).grade, 'A', 'non-numeric parenthetical');
    assert.equal(metrics(reportText('総合評価：A。'), undefined).grade, 'A', 'period suffix');
    // A bare `総合評価の内訳` mention (no colon) declares no second grade.
    assert.equal(metrics(reportText('総合評価：A 総合評価の内訳'), undefined).grade, 'A', 'bare mention');
});
test('verifier accepts the real v3 report headline blocks (HTML and PDF shapes)', () => {
    // HTML overview block as emitted by web-report overviewSection: bare
    // section heading, large grade glyph, `rpt-headline`, badge + note, then
    // the scoring/count lines with the coverage line in a later section.
    const html = `<section class="rpt-overview" aria-labelledby="rpt-overall">
  <h2 id="rpt-overall">総合評価</h2>
  <div class="rpt-grade-row">
    <p class="rpt-grade g-C" aria-hidden="true">C</p>
    <div><p class="rpt-headline">総合評価：C</p>
      <p><span class="rpt-badge">上限あり</span> 採点対象の分野に未確認・不足があるため、総合等級の上限を A としています。</p></div>
  </div>
  <p>採点対象 11 項目（採点 10・未確認 1・所見なし 0） ／ 総合に含む 10 項目 ／ 対象外 1 項目 ／ 採点外（参考・棚卸し） 9 項目</p>
  <p>対象 ${TARGET}</p>
  <p>${COVERAGE}</p></section>`;
    assert.equal(metrics(formatText(html), undefined).grade, 'C', 'real HTML overview block');
    // PDF cover text as extracted by pdftotext -layout: headline line, then
    // status label + note, then the coverage line immediately after.
    const pdfText = `${TARGET}\n\n経営者向け要約\n\n総合評価：C\n上限あり     採点対象の分野に未確認・不足があるため、総合等級の上限を A としています。\n${COVERAGE}\n`;
    assert.equal(metrics(pdfText, undefined).grade, 'C', 'real PDF cover block (capped note)');
    const pdfFinal = `${TARGET}\n\n経営者向け要約\n\n総合評価：S\n確定 採点対象の分野をすべて確認して、総合等級を付けました。\n${COVERAGE}\n`;
    assert.equal(metrics(pdfFinal, undefined).grade, 'S', 'real PDF cover block (final note)');
});
test('verifier captures applicable from the real coverage fraction and accepts requested modes (AL82)', () => {
    // COVERAGE carries the exact emitted fraction `（判定済み 7 ÷ 対象 9 項目）`;
    // with a mode requested the verifier requires that captured denominator.
    const simple = metrics(`${TARGET} 総合評価：A ${COVERAGE} 診断モード 簡易診断`, 'simple');
    assert.equal(simple.applicable, 9, 'simple applicable is the fraction denominator');
    assert.equal(simple.mode, 'simple');
    const detailed = metrics(`${TARGET} 総合評価：A ${COVERAGE} 診断モード 詳細診断 詳細モードの追加診断`, 'detailed');
    assert.equal(detailed.applicable, 9, 'detailed applicable is the fraction denominator');
    assert.equal(detailed.mode, 'detailed');
    // Not-run (withheld) counts stay in the denominator: 9 ÷ 30 with 未実施 21.
    const notRunCoverage = '診断結果 9 項目 ／ 判定済み 9 項目 ／ 未確認 0 項目 ／ 対象外 0 項目 ／ 未実施 21 項目 ／ 診断カバー率 30.0%（判定済み 9 ÷ 対象 30 項目）';
    assert.equal(metrics(`${TARGET} 総合評価：A ${notRunCoverage} 診断モード 簡易診断`, 'simple').applicable, 30, 'not-run applicable includes withheld items');
    // PDF extraction may split the fraction across whitespace/newlines.
    const pdfLike = `${TARGET}\n総合評価：A\n診断結果 9 項目 ／ 判定済み 7 項目 ／ 未確認 2 項目 ／ 対象外 0 項目 ／ 診断カバー率 77.8%（判定済み\n7 ÷\n対象 9 項目）\n診断モード 簡易診断\n`;
    assert.equal(metrics(pdfLike, 'simple').applicable, 9, 'PDF-whitespace fraction');
    // Fraction-free line keeps the pre-existing fallback denominator.
    const noFraction = metrics(`${TARGET} 総合評価：A ${COVERAGE.replace(/（判定済み.*項目）$/, '')}`, undefined);
    assert.equal(noFraction.applicable, undefined, 'fraction-free line reports no applicable');
    assert.equal(noFraction.percent, 77.8, 'fraction-free percent uses the fallback denominator');
});
test('verifier rejects tampered coverage numbers in the real fraction (AL82)', () => {
    const text = (coverage) => `${TARGET} 総合評価：A ${coverage} 診断モード簡易診断`;
    for (const coverage of [
        // Denominator 9 -> 8: no longer determined + unconfirmed + notRun.
        COVERAGE.replace('対象 9 項目', '対象 8 項目'),
        // Fraction numerator 7 -> 6: no longer the determined count.
        COVERAGE.replace('（判定済み 7 ÷', '（判定済み 6 ÷'),
        // Percent 77.8 -> 77.9: no longer 100 * 7 / 9 to one decimal place.
        COVERAGE.replace('77.8%', '77.9%'),
        // Determined count 7 -> 6 in the main line: total 9 != 6 + 2 + 0.
        COVERAGE.replace('判定済み 7 項目', '判定済み 6 項目'),
    ]) {
        assert.throws(() => metrics(text(coverage), 'simple'), INCONSISTENT, coverage);
        assert.throws(() => metrics(text(coverage), undefined), INCONSISTENT, coverage);
    }
});
