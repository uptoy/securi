// Semgrep の変換テスト（V07）。fixture は合成 JSON（runner の検証形を写した）。
// 実行時の import はビルド後の semgrep.mjs（他の normalize アダプタと同じ形）。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { normalizeSemgrep } from '../src/normalize/semgrep.mjs';
import { CONFIDENCE, dedupe } from '../src/normalize/common.mjs';
const META = { mode: 'detail', version: '1.100.0' };
function semgrepResult(overrides = {}) {
    return {
        check_id: 'lab/no-eval',
        path: 'src/app.ts',
        start: { line: 12, column: 1 },
        end: { line: 12, column: 9 },
        extra: { message: 'avoid eval', severity: 'ERROR', metadata: {} },
        ...overrides,
    };
}
function reportWith(results, extra = {}) {
    return { results, errors: [], ...extra };
}
function firstFinding(findings) {
    const finding = findings[0];
    if (finding === undefined)
        throw new Error('expected at least one finding');
    return finding;
}
test('Semgrep の深刻度を写す（ERROR 高、WARNING 中、INFO 低、未知や欠落は info）', () => {
    const out = normalizeSemgrep(reportWith([
        semgrepResult({ check_id: 'lab/a', extra: { message: 'm', severity: 'ERROR' } }),
        semgrepResult({ check_id: 'lab/b', extra: { message: 'm', severity: 'WARNING' } }),
        semgrepResult({ check_id: 'lab/c', extra: { message: 'm', severity: 'INFO' } }),
        semgrepResult({ check_id: 'lab/d', extra: { message: 'm', severity: 'CRITICAL' } }),
        semgrepResult({ check_id: 'lab/e', extra: { message: 'm' } }),
        semgrepResult({ check_id: 'lab/f', extra: { message: 'm', severity: 'error' } }),
    ]), META);
    assert.deepEqual(out.map((f) => f.severity), ['high', 'medium', 'low', 'info', 'info', 'high']);
});
test('基本の欄：tool・source・mode・title・target・確度（推定）', () => {
    const f = firstFinding(normalizeSemgrep(reportWith([semgrepResult()]), META));
    assert.equal(f.tool, 'semgrep');
    assert.equal(f.source, 'semgrep 1.100.0');
    assert.equal(f.mode, 'detail');
    assert.equal(f.title, 'lab/no-eval');
    assert.equal(f.target, 'src/app.ts');
    assert.equal(f.confidence, CONFIDENCE.estimated);
    assert.deepEqual(f.cve, []);
    assert.equal(f.cvss, null);
});
test('source は「semgrep 版」の形で一度だけ書く（版が接頭辞なしでも同じ）', () => {
    const a = firstFinding(normalizeSemgrep(reportWith([semgrepResult()]), { ...META, version: 'semgrep 1.100.0' }));
    assert.equal(a.source, 'semgrep 1.100.0');
    const b = firstFinding(normalizeSemgrep(reportWith([semgrepResult()]), { mode: 'detail' }));
    assert.equal(b.source, 'semgrep');
});
test('証拠は path:line とメッセージ。コード断片（extra.lines）は入れない', () => {
    const f = firstFinding(normalizeSemgrep(reportWith([
        semgrepResult({
            extra: { message: 'avoid eval', severity: 'ERROR', lines: 'eval(userInput)' },
        }),
    ]), META));
    assert.match(f.evidence, /^src\/app\.ts:12 /);
    assert.match(f.evidence, /avoid eval/);
    assert.doesNotMatch(f.evidence, /userInput/);
});
test('行は start を使い、start が読めなければ end を使う。どちらも無ければ行番号を付けない', () => {
    const byEnd = firstFinding(normalizeSemgrep(reportWith([semgrepResult({ start: { line: '12' }, end: { line: 20 } })]), META));
    assert.match(byEnd.evidence, /^src\/app\.ts:20 /);
    const noLine = firstFinding(normalizeSemgrep(reportWith([semgrepResult({ start: { line: 0 }, end: {} })]), META));
    assert.match(noLine.evidence, /^src\/app\.ts /);
    assert.doesNotMatch(noLine.evidence, /src\/app\.ts:/);
});
test('メッセージの認証情報らしい値と長いリテラルは証拠に残さない', () => {
    const longLiteral = 'Ab3dEf7hIjKlMnOpQrStUvWxYz0123456789abcd';
    const f = firstFinding(normalizeSemgrep(reportWith([
        semgrepResult({
            extra: { message: `token=supersecretvalue123 leaked ${longLiteral}`, severity: 'ERROR' },
        }),
    ]), META));
    assert.doesNotMatch(f.evidence, /supersecretvalue123/);
    assert.doesNotMatch(f.evidence, new RegExp(longLiteral));
    assert.match(f.evidence, /\[redacted\]/);
});
test('PEM の短い本文行と数字だけの行も証拠に残さない（長いリテラルの偶然一致に依存しない）', () => {
    const shortLine = 'aB3dEf7hIjKl';
    const digitsLine = '0123456789012345678901234567890123456789';
    const pem = `-----BEGIN PRIVATE KEY-----\n${shortLine}\n${digitsLine}\n-----END PRIVATE KEY-----`;
    const f = firstFinding(normalizeSemgrep(reportWith([
        semgrepResult({
            extra: { message: `hardcoded key material:\n${pem}`, severity: 'ERROR' },
        }),
    ]), META));
    assert.doesNotMatch(f.evidence, new RegExp(shortLine));
    assert.doesNotMatch(f.evidence, new RegExp(digitsLine));
    assert.doesNotMatch(f.evidence, /PRIVATE KEY/);
    assert.match(f.evidence, /\[redacted\]/);
});
test('良性の CERTIFICATE は証拠に残す', () => {
    const body = 'QUJDREVGR0hJSg==';
    const cert = `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----`;
    const f = firstFinding(normalizeSemgrep(reportWith([
        semgrepResult({
            extra: { message: `server cert:\n${cert}`, severity: 'INFO' },
        }),
    ]), META));
    assert.match(f.evidence, /BEGIN CERTIFICATE/);
    assert.ok(f.evidence.includes(body), `CERTIFICATE 本文が証拠から消えた: ${f.evidence}`);
});
test('長いメッセージは短くする（証拠は 240 字以内）', () => {
    const f = firstFinding(normalizeSemgrep(reportWith([semgrepResult({ extra: { message: 'x'.repeat(500), severity: 'INFO' } })]), META));
    assert.ok(f.evidence.length <= 240, `証拠が長すぎる: ${String(f.evidence.length)}`);
});
test('分類：CWE 番号を先に使い、無ければ文面から決める', () => {
    const out = normalizeSemgrep(reportWith([
        semgrepResult({
            check_id: 'lab/plain',
            extra: { message: 'generic message', severity: 'WARNING', metadata: { cwe: 'CWE-79: Improper Neutralization' } },
        }),
        semgrepResult({
            check_id: 'lab/plain2',
            extra: { message: 'generic message', severity: 'WARNING', metadata: { cwe: ['CWE-89: SQL Injection'] } },
        }),
        semgrepResult({
            check_id: 'lab/plain3',
            extra: { message: 'generic message', severity: 'WARNING', metadata: { cwe: '79' } },
        }),
        semgrepResult({
            check_id: 'lab/sql',
            extra: { message: 'Possible SQL injection via string concatenation', severity: 'WARNING' },
        }),
        semgrepResult({
            check_id: 'lab/unknown-thing',
            extra: { message: 'something else entirely', severity: 'INFO' },
        }),
    ]), META);
    assert.deepEqual(out.map((f) => f.category), ['xss', 'sqli', 'xss', 'sqli', 'web-other']);
});
test('統合：同じ検査・同じ対象・同じ行の重複は一つ。行や検査が違えば別々', () => {
    const same = semgrepResult();
    assert.equal(dedupe(normalizeSemgrep(reportWith([same, { ...same }]), META)).length, 1);
    const otherLine = semgrepResult({ start: { line: 13 }, end: { line: 13 } });
    assert.equal(dedupe(normalizeSemgrep(reportWith([same, otherLine]), META)).length, 2);
    const otherCheck = semgrepResult({ check_id: 'lab/other' });
    assert.equal(dedupe(normalizeSemgrep(reportWith([same, otherCheck]), META)).length, 2);
});
test('壊れた報告は未確認の指摘を 1 件出す（例外にしない）。空の正しい報告は 0 件のまま', () => {
    for (const bad of [null, undefined, 'garbage', 42, [], {}, { results: 'nope' }, { results: null }, { errors: [{ message: 'x' }] }]) {
        const out = normalizeSemgrep(bad, META);
        assert.equal(out.length, 1, `壊れた報告で 1 件にならない: ${bad === undefined ? 'undefined' : JSON.stringify(bad)}`);
        assert.equal(firstFinding(out).confidence, CONFIDENCE.unverified);
        assert.equal(firstFinding(out).severity, 'info');
    }
    assert.deepEqual(normalizeSemgrep({ results: [] }, META), []);
    assert.deepEqual(normalizeSemgrep({ results: [], errors: [] }, META), []);
});
test('欄の欠けた結果：check_id が読めない行は捨て、読める行は既定値に寄せる', () => {
    const out = normalizeSemgrep(reportWith([
        null,
        'junk',
        {},
        { path: 'src/no-check.ts' },
        { check_id: '' },
        { check_id: 123, path: 'src/num.ts' },
        { check_id: 'lab/only-id' },
    ]), { ...META, target: 'fallback-target' });
    assert.equal(out.length, 1);
    assert.equal(firstFinding(out).title, 'lab/only-id');
    assert.equal(firstFinding(out).target, 'fallback-target');
    assert.equal(firstFinding(out).severity, 'info');
    assert.equal(firstFinding(out).category, 'web-other');
});
test('errors だけの報告は未確認の指摘を 1 件出す（結果なしと区別する）', () => {
    const out = normalizeSemgrep({ results: [], errors: [{ message: 'rule parse failed for lab/no-eval' }] }, META);
    assert.equal(out.length, 1);
    assert.equal(firstFinding(out).confidence, CONFIDENCE.unverified);
    assert.equal(firstFinding(out).severity, 'info');
    assert.match(firstFinding(out).title, /scan errors/i);
    assert.match(firstFinding(out).evidence, /rule parse failed/);
    assert.equal(firstFinding(out).dedupe_key, 'semgrep|scan-errors');
});
test('errors の文字列の行も数え、形の読めない行でも件数は残す', () => {
    const out = normalizeSemgrep({ results: [], errors: ['boom', null, {}] }, META);
    assert.equal(out.length, 1);
    assert.equal(firstFinding(out).confidence, CONFIDENCE.unverified);
    assert.match(firstFinding(out).evidence, /3 error\(s\)/);
    assert.match(firstFinding(out).evidence, /boom/);
});
test('結果と errors が両方あれば、結果の指摘に未確認を 1 件添える', () => {
    const out = normalizeSemgrep({ results: [semgrepResult()], errors: [{ message: 'one file skipped' }] }, META);
    assert.equal(out.length, 2);
    assert.equal(out.filter((f) => f.confidence === CONFIDENCE.unverified).length, 1);
    assert.equal(out.filter((f) => f.confidence === CONFIDENCE.estimated).length, 1);
});
test('errors が空・欠落・配列でなければ未確認の指摘は出さない', () => {
    assert.equal(normalizeSemgrep(reportWith([semgrepResult()]), META).length, 1);
    assert.equal(normalizeSemgrep({ results: [semgrepResult()] }, META).length, 1);
    assert.equal(normalizeSemgrep({ results: [semgrepResult()], errors: 'oops' }, META).length, 1);
    assert.deepEqual(normalizeSemgrep({ results: [], errors: [] }, META), []);
});
const JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
const JWT_PAYLOAD = 'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ';
test('タイトル・対象・出典・統合鍵の秘密も証拠と同じ伏せ方にする（JWT／token <値>／長いリテラル）', () => {
    const secretWord = 'supersecretvalue123';
    const longLiteral = 'Ab3dEf7hIjKlMnOpQrStUvWxYz0123456789abcd';
    const [jwtTitle, tokenTitle, longTitle] = normalizeSemgrep(reportWith([
        semgrepResult({ check_id: JWT }),
        semgrepResult({ check_id: `token ${secretWord}` }),
        semgrepResult({ check_id: `lab/${longLiteral}` }),
    ]), META);
    assert.ok(jwtTitle !== undefined && tokenTitle !== undefined && longTitle !== undefined);
    assert.doesNotMatch(jwtTitle.title, /eyJzdWIiOiIxMjM0NTY3ODkw/);
    assert.match(jwtTitle.title, /\[redacted\]/);
    assert.equal(tokenTitle.title, 'token [redacted]');
    assert.doesNotMatch(longTitle.title, new RegExp(longLiteral));
    assert.doesNotMatch(tokenTitle.dedupe_key, new RegExp(secretWord));
    const f = firstFinding(normalizeSemgrep(reportWith([semgrepResult({ check_id: 'lab/x', path: `src/${JWT_PAYLOAD}.ts` })]), { ...META, version: `token ${secretWord}` }));
    assert.doesNotMatch(f.target, /eyJzdWIiOiIxMjM0NTY3ODkw/);
    assert.match(f.target, /\[redacted\]/);
    assert.equal(f.source, 'semgrep token [redacted]');
    assert.doesNotMatch(f.source, new RegExp(secretWord));
    assert.doesNotMatch(f.dedupe_key, /eyJzdWIiOiIxMjM0NTY3ODkw/);
    assert.doesNotMatch(f.evidence, /eyJzdWIiOiIxMjM0NTY3ODkw/);
    const ev = firstFinding(normalizeSemgrep(reportWith([semgrepResult({ extra: { message: `leaked ${JWT_PAYLOAD} here`, severity: 'INFO' } })]), META));
    assert.doesNotMatch(ev.evidence, /eyJzdWIiOiIxMjM0NTY3ODkw/);
    assert.match(ev.evidence, /\[redacted\]/);
});
test('統合：パスや行の欠けた結果は重複として潰さず、./src と src は同じ鍵にする', () => {
    const noPathNoLine = { check_id: 'lab/a' };
    assert.equal(dedupe(normalizeSemgrep(reportWith([noPathNoLine, { ...noPathNoLine }]), META)).length, 2);
    const noLine = semgrepResult({ start: {}, end: {} });
    assert.equal(dedupe(normalizeSemgrep(reportWith([noLine, { ...noLine }]), META)).length, 2);
    const dotSlash = semgrepResult({ path: './src/app.ts' });
    const plain = semgrepResult({ path: 'src/app.ts' });
    assert.equal(dedupe(normalizeSemgrep(reportWith([dotSlash, plain]), META)).length, 1);
});
test('深く入れ子した metadata.cwe でも例外にせず分類できる', () => {
    let cwe = 'CWE-79: Improper Neutralization';
    for (let i = 0; i < 2000; i++)
        cwe = [cwe];
    const f = firstFinding(normalizeSemgrep(reportWith([
        semgrepResult({
            extra: { message: 'generic message', severity: 'WARNING', metadata: { cwe } },
        }),
    ]), META));
    assert.equal(f.category, 'xss');
});
test('version がオブジェクトなら semgrep unknown。semgrep の重複接頭辞を付けない', () => {
    for (const version of [{}, { version: '1.0' }, ['1.0'], true]) {
        const f = firstFinding(normalizeSemgrep(reportWith([semgrepResult()]), { ...META, version }));
        assert.equal(f.source, 'semgrep unknown', `version=${JSON.stringify(version)}`);
    }
    const dup = firstFinding(normalizeSemgrep(reportWith([semgrepResult()]), { ...META, version: 'semgrep semgrep 1.100.0' }));
    assert.equal(dup.source, 'semgrep 1.100.0');
    const spaced = firstFinding(normalizeSemgrep(reportWith([semgrepResult()]), { ...META, version: '  Semgrep 1.100.0 ' }));
    assert.equal(spaced.source, 'semgrep 1.100.0');
});
test('証拠が空なら check_id の文面を証拠にする（伏せた後で）', () => {
    const f = firstFinding(normalizeSemgrep(reportWith([{ check_id: 'lab/only-id' }]), META));
    assert.equal(f.evidence, 'lab/only-id');
    const g = firstFinding(normalizeSemgrep(reportWith([{ check_id: 'token supersecretvalue123' }]), META));
    assert.equal(g.evidence, 'token [redacted]');
    assert.doesNotMatch(g.evidence, /supersecretvalue123/);
});
