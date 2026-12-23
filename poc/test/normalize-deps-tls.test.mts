// 所有：A3。Trivy・testssl・Retire.js の変換を確かめる。入力は test/fixtures/ の実際の出力（一部は書式の見本）だけ。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeRetire, normalizeTrivy, normalizeTestssl, dedupe, CONFIDENCE } from '../src/normalize.mjs';
import type { Finding } from '../src/normalize.mjs';
import { testsslScanStatus, isLocalWarning } from '../src/normalize/testssl.mjs';
import { pickCvssV3, remediationText } from '../src/normalize/trivy.mjs';
import { cveIdsOf, retireDedupeKey } from '../src/normalize/retire.mjs';

const FIXTURES: string = join(dirname(fileURLToPath(import.meta.url)), 'fixtures');
const load = (rel: string): unknown => {
  const parsed: unknown = JSON.parse(readFileSync(join(FIXTURES, rel), 'utf8'));
  return parsed;
};

function required<T>(value: T | undefined | null, message: string): T {
  if (value === undefined || value === null) throw new Error(message);
  return value;
}

function requiredAt<T>(items: readonly T[], index: number): T {
  const value: T | undefined = items[index];
  if (value === undefined) throw new Error(`missing item at index ${String(index)}`);
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isUnknownArray(value: unknown): value is unknown[] {
  return Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  if (!isUnknownArray(value)) return false;
  return value.every((item: unknown): item is string => typeof item === 'string');
}

function isFinding(value: unknown): value is Finding {
  if (!isRecord(value)) return false;
  return typeof value['id'] === 'string'
    && typeof value['tool'] === 'string'
    && typeof value['source'] === 'string'
    && typeof value['mode'] === 'string'
    && typeof value['category'] === 'string'
    && typeof value['title'] === 'string'
    && typeof value['severity'] === 'string'
    && typeof value['target'] === 'string'
    && typeof value['evidence'] === 'string'
    && typeof value['confidence'] === 'string'
    && isStringArray(value['cve'])
    && (typeof value['cvss'] === 'number' || value['cvss'] === null)
    && typeof value['kev'] === 'boolean'
    && typeof value['remediation'] === 'string'
    && typeof value['dedupe_key'] === 'string'
    && isStringArray(value['sources']);
}

function findingsFrom(value: unknown): Finding[] {
  if (!isUnknownArray(value)) throw new Error('normalizeRetire result must be an array');
  const out: Finding[] = [];
  for (const item of value) {
    if (!isFinding(item)) throw new Error('normalizeRetire result entries must be findings');
    out.push(item);
  }
  return out;
}

// 型の外の meta（null・数値・非文字列の urlByFile/target）を実行時に検証する retire の
// 契約どおりに渡すための境界。戻り値は Finding として検証してから返す。
function normalizeRetireLoose(report: unknown, meta: unknown): Finding[] {
  const result: unknown = Reflect.apply(normalizeRetire, undefined, [report, meta]);
  return findingsFrom(result);
}

function retireDedupeKeyLoose(input: unknown): string {
  const result: unknown = Reflect.apply(retireDedupeKey, undefined, [input]);
  if (typeof result !== 'string') throw new Error('retireDedupeKey result must be a string');
  return result;
}

// ---- Retire.js ----

test('Retire.js：脆弱性の一致ごとに指摘を作り、CVE・確度・取得元を付ける', () => {
  const findings: Finding[] = normalizeRetire(load('retire/retire-detected-jquery-1.6.1.json'), { mode: 'simple', version: '6.1.2' });
  assert.equal(findings.length, 7);
  assert.ok(findings.every((f) => f.tool === 'retire' && f.category === 'js-lib'));
  assert.ok(findings.every((f) => f.confidence === CONFIDENCE.estimated));
  const first: Finding = requiredAt(findings, 0);
  assert.equal(first.target, 'control-banner.js');
  assert.deepEqual(first.cve, ['CVE-2011-4969']);
  assert.equal(first.remediation, 'jquery を 1.6.3 以上へ更新');
  assert.equal(first.source, 'retire 6.1.2');
});

test('Retire.js：CVE が無い項目（EOL）は、要約で区別し、サポート終了として助言する', () => {
  const findings: Finding[] = normalizeRetire(load('retire/retire-detected-jquery-1.6.1.json'));
  const eol = findings.find((f) => /End-of-Life/.test(f.evidence));
  assert.ok(eol, 'EOL の項目がある');
  assert.deepEqual(eol.cve, []);
  assert.match(eol.remediation, /サポートが終了/);
  assert.equal(new Set(findings.map((f) => f.dedupe_key)).size, 7, '鍵は項目ごとに異なる');
});

test('Retire.js：urlByFile があれば、対象を取得元の URL にする', () => {
  const url: string = 'https://example.test/assets/js/control.js';
  const findings: Finding[] = normalizeRetire(load('retire/retire-detected-jquery-1.6.1.json'), {
    mode: 'simple',
    version: '6.1.2',
    urlByFile: { 'test/fixtures/retire/control-banner.js': url },
  });
  assert.ok(findings.every((f) => f.target === url));
});

test('Retire.js：urlByFile のパスは、相対と絶対の違いがあっても対応する', () => {
  const url: string = 'https://example.test/assets/js/control.js';
  const findings: Finding[] = normalizeRetire(load('retire/retire-detected-jquery-1.6.1.json'), {
    urlByFile: { [resolve('test/fixtures/retire/control-banner.js')]: url },
  });
  assert.ok(findings.length > 0 && findings.every((f) => f.target === url));
});

test('Retire.js：脆弱性の無い検出・結果なし・エラーは、指摘を作らない', () => {
  assert.equal(normalizeRetire(load('retire/retire-clean-jquery-3.7.1.json')).length, 0);
  assert.equal(normalizeRetire(load('retire/retire-no-detection.json')).length, 0);
  assert.equal(normalizeRetire(load('retire/retire-error-cache-dir.json')).length, 0);
});

test('Retire.js：CVE は CVE 形式の ID だけを取り、文字列でも配列でも扱う', () => {
  assert.deepEqual(cveIdsOf({ CVE: ['CVE-2011-4969', 'not-a-cve', 'GHSA-xxxx'] }), ['CVE-2011-4969']);
  assert.deepEqual(cveIdsOf({ CVE: 'CVE-2020-7656' }), ['CVE-2020-7656']);
  assert.deepEqual(cveIdsOf(undefined), []);
});

test('Retire.js：統合の鍵は CVE、GitHub ID、要約、順番の順に区別する', () => {
  assert.equal(retireDedupeKey({ component: 'x', version: '1', cve: ['CVE-1'], identifiers: {}, index: 0 }), 'dep|x|1|CVE-1');
  assert.equal(retireDedupeKey({ component: 'x', version: '1', cve: [], identifiers: { githubID: 'GHSA-1' }, index: 0 }), 'dep|x|1|GHSA-1');
  assert.equal(retireDedupeKey({ component: 'x', version: '1', cve: [], identifiers: { summary: 'sum' }, index: 0 }), 'dep|x|1|sum');
  assert.equal(retireDedupeKey({ component: 'x', version: '1', cve: [], identifiers: {}, index: 3 }), 'dep|x|1|#3');
});

test('Retire.js：不正な meta や鍵の引数でも例外にせず、欠けた欄と同じ扱いにする', () => {
  const fixture: unknown = load('retire/retire-detected-jquery-1.6.1.json');
  const plain: Finding[] = normalizeRetire(fixture);
  assert.ok(plain.length > 0);
  assert.deepEqual(normalizeRetireLoose(fixture, null).map((f) => f.dedupe_key), plain.map((f) => f.dedupe_key));
  assert.deepEqual(normalizeRetireLoose(fixture, 42).map((f) => f.dedupe_key), plain.map((f) => f.dedupe_key));
  assert.deepEqual(normalizeRetireLoose(fixture, { urlByFile: null }).map((f) => f.dedupe_key), plain.map((f) => f.dedupe_key));
  assert.deepEqual(normalizeRetire(null), []);
  assert.deepEqual(cveIdsOf(null), []);
  assert.equal(retireDedupeKeyLoose(null), 'dep|undefined|undefined|#undefined');
  assert.equal(retireDedupeKeyLoose({}), 'dep|undefined|undefined|#undefined');
});

test('Retire.js：非文字列の対象は指摘の対象に入れず、文字列で得られなければ未確認にする (L7)', () => {
  const reportWith = (file: unknown): unknown => ({
    version: '6.1.2',
    data: [{
      ...(file === undefined ? {} : { file }),
      results: [{ component: 'jquery', version: '1.6.1', vulnerabilities: [{ severity: 'high', identifiers: { CVE: ['CVE-2011-4969'], summary: 'XSS' } }] }],
    }],
  });
  // urlByFile の値が数値・オブジェクト・配列・null の項目は落とし、ファイル名へ寄せる（文字列の対象のまま）。
  const badUrlValues: unknown[] = [456, { href: 'https://example.test/x.js' }, ['https://example.test/x.js'], null];
  for (const bad of badUrlValues) {
    const findings: Finding[] = normalizeRetireLoose(reportWith('/tmp/assets/lib.js'), { urlByFile: { '/tmp/assets/lib.js': bad } });
    assert.equal(findings.length, 1);
    assert.equal(requiredAt(findings, 0).target, 'lib.js');
    assert.equal(requiredAt(findings, 0).confidence, CONFIDENCE.estimated);
  }
  // 空文字列の URL も項目として使わず、ファイル名へ寄せる。
  const emptyUrl: Finding[] = normalizeRetire(reportWith('/tmp/assets/lib.js'), { urlByFile: { '/tmp/assets/lib.js': '' } });
  assert.equal(requiredAt(emptyUrl, 0).target, 'lib.js');
  // ファイルが無く meta.target が非文字列・空のときは、捨てずに空の対象で未確認にする。
  const badTargets: unknown[] = [123, { url: 'x' }, ['https://example.test/x.js'], null, undefined, ''];
  for (const bad of badTargets) {
    const findings: Finding[] = normalizeRetireLoose(reportWith(undefined), { target: bad });
    assert.equal(findings.length, 1);
    assert.equal(requiredAt(findings, 0).target, '');
    assert.equal(typeof requiredAt(findings, 0).target, 'string');
    assert.equal(requiredAt(findings, 0).confidence, CONFIDENCE.unverified);
    assert.ok(!JSON.stringify(requiredAt(findings, 0)).includes('[object Object]'));
  }
  // file 自体が非文字列で meta.target も非文字列なら、同じく空の対象で未確認にする。
  const badFile: Finding[] = normalizeRetireLoose(reportWith(789), { target: { url: 'x' } });
  assert.equal(requiredAt(badFile, 0).target, '');
  assert.equal(requiredAt(badFile, 0).confidence, CONFIDENCE.unverified);
  // 通常の文字列はそのまま使われ、優先順位（URL > ファイル名 > meta.target）も変わらない。
  const byMeta: Finding[] = normalizeRetire(reportWith(undefined), { target: 'https://example.test/lib.js' });
  assert.equal(requiredAt(byMeta, 0).target, 'https://example.test/lib.js');
  assert.equal(requiredAt(byMeta, 0).confidence, CONFIDENCE.estimated);
  const byUrl: Finding[] = normalizeRetire(reportWith('/tmp/assets/lib.js'), {
    urlByFile: { '/tmp/assets/lib.js': 'https://example.test/lib.js' },
    target: 'https://example.test/other.js',
  });
  assert.equal(requiredAt(byUrl, 0).target, 'https://example.test/lib.js');
  const byFile: Finding[] = normalizeRetire(reportWith('/tmp/assets/lib.js'), { target: 'https://example.test/other.js' });
  assert.equal(requiredAt(byFile, 0).target, 'lib.js');
  assert.equal(requiredAt(byFile, 0).confidence, CONFIDENCE.estimated);
});

// ---- Trivy ----

test('Trivy：依存の脆弱性を指摘にし、CVE・CVSS（NVD 優先）・修正版を取る', () => {
  const findings: Finding[] = normalizeTrivy(load('trivy/trivy-include-dev-deps.json'), { mode: 'internal', version: 'trivy 0.77.0' });
  assert.equal(findings.length, 8);
  const cve26: Finding = required(findings.find((f) => f.title.includes('CVE-2026-4800')), 'CVE-2026-4800 の指摘がありません');
  assert.equal(cve26.cvss, 9.8, 'NVD の値（GHSA は 8.1）');
  assert.deepEqual(cve26.cve, ['CVE-2026-4800']);
  assert.equal(cve26.remediation, 'lodash を 4.18.0 以上へ更新');
  assert.equal(cve26.source, 'trivy 0.77.0');
  assert.equal(cve26.category, 'dependency');
});

test('Trivy：CVE でない ID（NSWG）は cve が空で、同じパッケージの別の項目と鍵が区別される', () => {
  const findings: Finding[] = normalizeTrivy(load('trivy/trivy-include-dev-deps.json'), { mode: 'internal', version: 'trivy 0.77.0' });
  const nswg: Finding = required(findings.find((f) => f.title.includes('NSWG-ECO-516')), 'NSWG-ECO-516 の指摘がありません');
  assert.deepEqual(nswg.cve, []);
  assert.equal(nswg.remediation, 'lodash を 4.17.19 以上へ更新');
  assert.equal(new Set(findings.map((f) => f.dedupe_key)).size, 8);
});

test('Trivy：同じパッケージの別の脆弱性が、dedupe で一つに潰れない', () => {
  const findings: Finding[] = normalizeTrivy(load('trivy/trivy-include-dev-deps.json'), { mode: 'internal', version: 'trivy 0.77.0' });
  assert.equal(dedupe(findings).length, 8);
});

test('Trivy：修正版が複数のときは、いずれかと書く', () => {
  const findings: Finding[] = normalizeTrivy(load('trivy/trivy-include-dev-deps.json'), { mode: 'internal', version: 'trivy 0.77.0' });
  const minimist: Finding = required(findings.find((f) => f.title.includes('CVE-2021-44906')), 'CVE-2021-44906 の指摘がありません');
  assert.equal(minimist.remediation, 'minimist を 1.2.6、0.2.4 のいずれかの修正版へ更新');
});

test('Trivy：Vulnerabilities が無い結果（既定の実行、開発依存を除外）は指摘 0 件', () => {
  assert.equal(normalizeTrivy(load('trivy/trivy-default-runtime-only.json'), { mode: 'internal', version: 'trivy 0.77.0' }).length, 0);
});

test('Trivy：CVSS は NVD を優先し、無ければ他の出典、どちらも無ければ null', () => {
  assert.equal(pickCvssV3({ ghsa: { V3Score: 8.1 }, nvd: { V2Score: 5 } }), 8.1);
  assert.equal(pickCvssV3({ ghsa: { V3Score: 8.1 }, nvd: { V3Score: 9.8 } }), 9.8);
  assert.equal(pickCvssV3({}), null);
  assert.equal(pickCvssV3(undefined), null);
});

test('Trivy：修正版の文は、単一・範囲（>=）・複数・無しを区別する', () => {
  assert.equal(remediationText('x', '2.0.0'), 'x を 2.0.0 以上へ更新');
  assert.equal(remediationText('x', '>=2.0.0'), 'x を 2.0.0 以上へ更新');
  assert.equal(remediationText('x', '1.2.6, 0.2.4'), 'x を 1.2.6、0.2.4 のいずれかの修正版へ更新');
  assert.equal(remediationText('x', undefined), '修正版は未確認');
});

test('Trivy：source は、版の文字列が既にツール名を含めば二重にしない', () => {
  assert.equal(requiredAt(normalizeTrivy(load('trivy/trivy-include-dev-deps.json'), { version: 'trivy 0.77.0' }), 0).source, 'trivy 0.77.0');
  assert.equal(requiredAt(normalizeTrivy(load('trivy/trivy-include-dev-deps.json'), { version: '0.77.0' }), 0).source, 'trivy 0.77.0');
});

// ---- testssl ----

test('testssl：実行が中断した実際の出力は、対象の指摘を作らず、中断の未確認を一件だけ残す', () => {
  const entries: unknown = load('testssl/testssl-closed-port-failure.json');
  const findings: Finding[] = normalizeTestssl(entries, { mode: 'tls', version: 'testssl.sh 3.3dev', target: 'https://example.test/' });
  assert.equal(findings.length, 1, 'engine_problem などの対象外の警告は含めない');
  assert.equal(requiredAt(findings, 0).dedupe_key, 'tls|scan-status');
  assert.equal(requiredAt(findings, 0).confidence, CONFIDENCE.unverified, '「指摘なし」と見せない');
  assert.match(requiredAt(findings, 0).evidence, /Can't connect/);
  assert.match(requiredAt(findings, 0).evidence, /Scan interrupted/);
  const status = testsslScanStatus(entries);
  assert.equal(status.state, 'interrupted');
  const reasons: readonly string[] = required(status.reasons, 'testsslScanStatus reasons がありません');
  assert.ok(reasons.some((r) => /Can't connect/.test(r)), '接続失敗の文面を残す');
  assert.ok(reasons.includes('Scan interrupted'));
  assert.deepEqual(status.localWarnings, ['engine_problem', 'cmdline_ip-target']);
});

test('testssl：完了済みの書式見本は、対象の指摘と診断処理の問題を区別する', () => {
  const entries: unknown = load('testssl/target-writer-format.json');
  const findings: Finding[] = normalizeTestssl(entries, { mode: 'tls', version: 'testssl.sh 3.3dev', target: 'https://example.test/' });
  assert.deepEqual(findings.map((f) => f.dedupe_key), ['tls|cipher_order', 'tls|BEAST', 'tls|DROWN', 'tls|HSTS', 'tls|scan-status']);
  assert.equal(requiredAt(findings, 0).severity, 'low', 'WARN は low');
  assert.equal(requiredAt(findings, 0).cve.length, 0, 'cve のキーが無いときは空');
  assert.equal(requiredAt(findings, 1).cve[0], 'CVE-2011-3389');
  assert.deepEqual(requiredAt(findings, 2).cve, ['CVE-2016-0703', 'CVE-2016-0800'], '空白区切りの複数の CVE（共通部品の makeFinding が並べ替える）');
  assert.equal(requiredAt(findings, 2).severity, 'high');
  assert.equal(requiredAt(findings, 3).evidence, 'max-age=31536000 "quoted" next line', 'エスケープされた改行と引用符を読める');
  assert.equal(requiredAt(findings, 3).confidence, CONFIDENCE.confirmed);
  assert.equal(requiredAt(findings, 0).source, 'testssl.sh 3.3dev');
  assert.equal(requiredAt(findings, 4).confidence, CONFIDENCE.unverified);
  assert.match(requiredAt(findings, 4).evidence, /診断処理の問題: engine_problem/);
});

test('testssl：完了の印（scanTime の秒数）があれば completed。ローカルの警告は別に返す', () => {
  const status = testsslScanStatus(load('testssl/target-writer-format.json'));
  assert.equal(status.state, 'completed');
  assert.equal(status.scanSeconds, 23);
  assert.deepEqual(status.localWarnings, ['engine_problem']);
});

test('testssl：結果が空・配列でない・完了の印も中断の印も無い場合は、それぞれ empty・unknown', () => {
  assert.equal(testsslScanStatus([]).state, 'empty');
  assert.equal(testsslScanStatus(undefined).state, 'empty');
  assert.equal(testsslScanStatus('x').state, 'empty');
  assert.equal(testsslScanStatus([{ id: 'cipher_order', severity: 'WARN', finding: 'x' }]).state, 'unknown');
});

test('testssl：ローカル環境の警告（engine_problem、cmdline_*、clientProblem*）は対象の指摘にしない', () => {
  assert.equal(isLocalWarning({ id: 'engine_problem' }), true);
  assert.equal(isLocalWarning({ id: 'cmdline_fast_depreciation' }), true);
  assert.equal(isLocalWarning({ id: 'clientProblem2' }), true);
  assert.equal(isLocalWarning({ id: 'cipher_order' }), false);
  const findings: Finding[] = normalizeTestssl([{ id: 'engine_problem', severity: 'WARN', finding: 'x' }]);
  assert.deepEqual(findings.map((f) => f.dedupe_key), ['tls|scan-status']);
  assert.equal(requiredAt(findings, 0).confidence, CONFIDENCE.unverified);
});

test('testssl：FATAL・DEBUG・OK・scanTime は個別の指摘にしない（FATAL は実行の状態に入る）', () => {
  const entries = [
    { id: 'scanProblem', severity: 'FATAL', finding: 'Fatal' },
    { id: 'x', severity: 'DEBUG', finding: 'x' },
    { id: 'y', severity: 'OK', finding: 'y' },
    { id: 'scanTime', severity: 'INFO', finding: '5' },
  ];
  assert.deepEqual(normalizeTestssl(entries).map((f) => f.dedupe_key), ['tls|scan-status']);
});

test('testssl：結果が無い（空の配列）は、「指摘なし」にせず未確認の一件を残す', () => {
  const findings: Finding[] = normalizeTestssl([], { mode: 'tls', version: 'testssl.sh 3.3dev' });
  assert.equal(findings.length, 1);
  assert.equal(requiredAt(findings, 0).dedupe_key, 'tls|scan-status');
  assert.equal(requiredAt(findings, 0).confidence, CONFIDENCE.unverified);
  assert.match(requiredAt(findings, 0).evidence, /JSON の結果がない/);
});

test('testssl：上流にある STARTTLS ダウングレードの固定文言を設定の警告として扱う', () => {
  const findings: Finding[] = normalizeTestssl([
    { id: 'scanTime', severity: 'INFO', finding: '5' },
    { id: 'TLS1', severity: 'WARN', finding: 'TLS downgraded to STARTTLS plaintext' },
    { id: 'TLS1_1', severity: 'WARN', finding: 'not tested due to lack of local support' },
  ]);
  assert.deepEqual(findings.map((f) => f.dedupe_key), ['tls|TLS1', 'tls|scan-status']);
  assert.equal(requiredAt(findings, 0).confidence, CONFIDENCE.confirmed);
  assert.equal(requiredAt(findings, 1).confidence, CONFIDENCE.unverified);
});

test('testssl：完了の印の欠落・未知の文言・不正な項目を判定不能として残す', () => {
  const findings: Finding[] = normalizeTestssl([
    { id: 'cipher_order', severity: 'WARN', finding: 'x' },
    { id: 'unknown_severity', severity: 'new', finding: 'x' },
    null,
  ]);
  assert.deepEqual(findings.map((f) => f.dedupe_key), ['tls|scan-status']);
  assert.match(requiredAt(findings, 0).evidence, /完了の印/);
  assert.match(requiredAt(findings, 0).evidence, /判定不能: cipher_order/);
  assert.match(requiredAt(findings, 0).evidence, /判定不能: unknown_severity/);
  assert.match(requiredAt(findings, 0).evidence, /不正な結果項目/);
});
