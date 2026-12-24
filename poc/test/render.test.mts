import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { radarSvg, renderProspectText, renderSimpleReport, renderFindingsReport, esc, DISCLAIMER } from '../src/render.mjs';
import { evaluateSite } from '../src/evaluate.mjs';
import type { SiteInput, SiteResult } from '../src/evaluate.mjs';
import { lintProspectText, REPORT_DISCLAIMER } from '../src/policy.mjs';
import {
  renderSalesReport,
  salesInputFromSimpleRun,
  salesLabFromDetail,
  lintSalesText,
  SALES_SOURCES,
  SALES_TEXT,
  SALES_LAB_CATEGORIES,
  SALES_ID_SOURCES,
  SALES_SAMPLE_LABEL,
} from '../src/sales.mjs';
import type {
  SalesFinding,
  SalesInputResult,
  SalesRequestLogEntry,
} from '../src/sales.mjs';
import type { Finding } from '../src/web-types.mjs';

const NOW: Date = new Date('2026-12-12T00:00:00Z');

const SAMPLE: SiteInput = {
  now: NOW,
  isHttps: true,
  headers: {
    'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
    'content-security-policy': "default-src 'self'; script-src 'self' 'nonce-x'; style-src 'self' 'unsafe-inline'",
    'x-frame-options': 'SAMEORIGIN',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
  },
  setCookies: [],
  httpRedirect: { status: 301, location: getOwnTarget() },
  cert: { validTo: new Date(NOW.getTime() + 80 * 86400000), authorized: true },
  html: { externalScripts: [], mixedContent: [], sameOriginScripts: [] },
  dns: { spf: ['v=spf1 ~all'], dmarc: ['v=DMARC1; p=none'], dkim: [], caa: [] },
  dkimSelector: undefined,
  retire: null,
};

function firstFinding(findings: readonly SalesFinding[]): SalesFinding {
  const finding: SalesFinding | undefined = findings[0];
  if (finding === undefined) assert.fail('expected a sales finding');
  return finding;
}

test('レーダー：軸の数だけラベルがあり、未確認は欠けて表示される', () => {
  const axes = [
    { label: 'SPF', grade: 'B' },
    { label: 'DKIM', grade: '未確認' },
    { label: 'HSTS', grade: 'S' },
  ];
  const svg: string = radarSvg(axes);
  assert.match(svg, /^<svg /);
  assert.match(svg, />DKIM</);
  assert.match(svg, />未確認</);
  assert.match(svg, /<\/svg>$/);
});

test('レーダーの目盛り：外側が S、内側が D の文字を併記する', () => {
  const svg: string = radarSvg([{ label: 'x', grade: 'A' }, { label: 'y', grade: 'A' }, { label: 'z', grade: 'A' }]);
  for (const g of ['S', 'A', 'B', 'C', 'D']) assert.match(svg, new RegExp(`>${g}</text>`));
});

test('見込み向けの文章：等級・点数・CVSS を含まず、禁止語もない', () => {
  const evaluation: SiteResult = evaluateSite(SAMPLE);
  const text: string = renderProspectText({ target: getOwnTarget(), date: '2026-12-12', evaluation });
  assert.deepEqual(lintProspectText(text), []);
  assert.doesNotMatch(text, /総合|等級|点数|CVSS/);
  assert.match(text, /確認できなかったこと/);
  assert.match(text, /安全性を保証するものではありません/);
});

test('内部用の報告書：免責と総合等級を含み、外部のスクリプトを読み込まない', () => {
  const evaluation: SiteResult = evaluateSite(SAMPLE);
  const html: string = renderSimpleReport({
    target: getOwnTarget(),
    runId: 'test-run',
    evaluation,
    findings: [],
    hoReference: { tests: [] },
    log: [],
    timings: [],
    egress: [],
  });
  assert.match(html, /安全性を保証するものではありません/);
  assert.match(html, /総合等級/);
  assert.doesNotMatch(html, /<script\b[^>]*\bsrc=/i);
  assert.doesNotMatch(html, /<link\b[^>]*\bhref=["']https?:/i);
});

test('HTML のエスケープ：特殊文字を無害化する', () => {
  assert.equal(esc('<a href="x">&</a>'), '&lt;a href=&quot;x&quot;&gt;&amp;&lt;/a&gt;');
});

// ---- 営業向けの報告書（src/sales.mjs）----

const SALES_REQUEST_LOG: SalesRequestLogEntry[] = [
  { kind: 'http', method: 'GET', target: getOwnTarget(), status: 200 },
  { kind: 'http', method: 'GET', target: 'http://example.test/', status: 301 },
  { kind: 'http', method: 'GET', target: 'https://example.test/wp-content/themes/t/assets/js/a.js?ver=1', status: 200 },
  { kind: 'dns', method: 'resolveTxt', target: getOwnHost() },
  { kind: 'dns', method: 'resolveTxt', target: '_dmarc.example.test' },
  { kind: 'dns', method: 'resolveMx', target: getOwnHost() },
  { kind: 'dns', method: 'resolveCaa', target: getOwnHost() },
  { kind: 'tls', method: 'CONNECT', target: 'example.test:443' },
];

function salesItemsOf(evaluation: SiteResult): {
  readonly items: SiteResult['items'];
  readonly references: { readonly label: string; readonly value: string }[];
} {
  return {
    items: evaluation.items,
    references: evaluation.references.map((r) => {
      if (typeof r.value !== 'string') assert.fail(`expected a string reference value: ${r.label}`);
      return { label: r.label, value: r.value };
    }),
  };
}

function salesFixture(evaluation: SiteResult = evaluateSite(SAMPLE)): SalesInputResult {
  const items = salesItemsOf(evaluation);
  return salesInputFromSimpleRun({
    items,
    findings: { findings: [] },
    requestLog: SALES_REQUEST_LOG,
    target: getOwnTarget(),
    date: '2026-12-12',
  });
}

test('営業向け：入力に等級・点数・CVSS・KEV の項目があれば例外にする', () => {
  const input: SalesInputResult = salesFixture();
  const bad = { ...input, findings: [{ ...firstFinding(input.findings), grade: 'B' }, ...input.findings.slice(1)] };
  assert.throws(() => renderSalesReport(bad), /内部項目/);
  const badFact = { ...input, facts: [{ group: 'result', label: 'x', value: 'y', scope: 'z', unknown: 'w', cvss: 9.8 }] };
  assert.throws(() => renderSalesReport(badFact), /内部項目/);
});

test('営業向け：禁止語と、不安を煽る語を含む入力は例外にする', () => {
  const input: SalesInputResult = salesFixture();
  const f: SalesFinding = firstFinding(input.findings);
  const bad = { ...input, findings: [{ ...f, impact: '放置すると危険です。' }, ...input.findings.slice(1)] };
  assert.throws(() => renderSalesReport(bad), /禁止語/);
});

test('営業向け：出力に等級・点数・CVSS・KEV・総合・S〜D の記号がない', () => {
  const html: string = renderSalesReport(salesFixture());
  assert.doesNotMatch(html, /総合|等級|点数|スコア|CVSS|cvss|KEV|S〜D/);
  assert.deepEqual(lintSalesText(html), []);
});

// T-043: 営業追加語はゼロ幅文字を挟んでも検出する（正規化して検査するため）。
test('営業向け：禁止語へのゼロ幅文字の挿入は検出される', () => {
  assert.ok(lintSalesText('スコ​アは高いです').length > 0);
  assert.ok(lintSalesText('危​険です').length > 0);
});

// T-045: 免責文は policy の正本と render の公開名が一致する。
test('免責文の正本（REPORT_DISCLAIMER）と render の DISCLAIMER が一致する', () => {
  assert.equal(DISCLAIMER, REPORT_DISCLAIMER);
});

// T-047: 営業レポートには見本専用のラベルが載る。
test('営業向け：出力に見本専用のラベルが載る', () => {
  const html: string = renderSalesReport(salesFixture());
  assert.ok(html.includes(SALES_SAMPLE_LABEL), '見本専用ラベルがない');
});

test('営業向け：各指摘に一次資料のリンクが付き、リンク先は定数の URL と一致する', () => {
  const input: SalesInputResult = salesFixture();
  const html: string = renderSalesReport(input);
  const sections: string[] = html.split('<section class="finding"').slice(1).map((s: string): string => {
    const part: string | undefined = s.split('</section>')[0];
    if (part === undefined) assert.fail('expected a finding section');
    return part;
  });
  assert.equal(sections.length, input.findings.length);
  input.findings.forEach((f: SalesFinding, i: number): void => {
    assert.ok(f.sourceKeys.length > 0, `指摘 ${f.id} に一次資料がない`);
    const section: string | undefined = sections[i];
    assert.ok(section !== undefined, `指摘 ${f.id} の節がない`);
    for (const key of f.sourceKeys) {
      const source = SALES_SOURCES[key];
      assert.ok(source !== undefined, `指摘 ${f.id} の一次資料キーが未知: ${key}`);
      assert.ok(section.includes(`href="${source.url}"`), `指摘 ${f.id} に ${key} のリンクがない`);
    }
  });
});

test('営業向け：各指摘に、事実・推測・未確認の区別がある', () => {
  const html: string = renderSalesReport(salesFixture());
  const sections: string[] = html.split('<section class="finding"').slice(1);
  assert.ok(sections.length > 0);
  for (const s of sections) {
    assert.match(s, /事実（確認できた値）/);
    assert.match(s, /推測（スキャナの警告・照合）/);
    assert.match(s, /未確認（確認しなかったこと）/);
  }
});

test('営業向け：外部のスタイル・スクリプト・フォントを読み込まない', () => {
  const html: string = renderSalesReport(salesFixture());
  assert.doesNotMatch(html, /<link\b/i);
  assert.doesNotMatch(html, /<script\b/i);
  assert.doesNotMatch(html, /@import|@font-face|url\(\s*["']?https?:/i);
  assert.doesNotMatch(html, /src=["']https?:/i);
});

test('営業向け：文面の定数（URL を含む）に禁止語・点数・等級の記号がない', () => {
  const strings: string[] = [
    ...Object.values(SALES_SOURCES).flatMap((s) => [s.label, s.url]),
    ...Object.values(SALES_LAB_CATEGORIES).flatMap((c) => [c.title, c.improvement]),
    ...Object.values(SALES_TEXT).flat(),
  ];
  for (const s of strings) assert.deepEqual(lintSalesText(s), [], s);
});

test('営業向け：簡易診断のすべての項目 id と、検証環境のすべての区分に一次資料が対応する', () => {
  const simpleIds: string[] = ['spf', 'dmarc', 'dkim', 'https', 'cert', 'mixed', 'hsts', 'csp', 'frame', 'nosniff', 'referrer', 'js', 'cookie', 'permissions-policy', 'caa'];
  for (const id of simpleIds) {
    const keys = SALES_ID_SOURCES[id];
    assert.ok(keys !== undefined && keys.length > 0, `項目 ${id} に一次資料がない`);
    for (const key of keys) {
      const source = SALES_SOURCES[key];
      assert.ok(source !== undefined, `項目 ${id} の一次資料キーが未知: ${key}`);
    }
  }
  const categories: string[] = ['info-leak', 'xss', 'sqli', 'header:hsts', 'header:csp', 'header:referrer', 'header:other', 'web-other'];
  for (const c of categories) {
    const category = SALES_LAB_CATEGORIES[c];
    assert.ok(category !== undefined && category.sourceKeys.length > 0, `区分 ${c} に一次資料がない`);
    for (const key of category.sourceKeys) {
      const source = SALES_SOURCES[key];
      assert.ok(source !== undefined, `区分 ${c} の一次資料キーが未知: ${key}`);
    }
  }
  assert.throws(() => salesLabFromDetail({ findings: [{ category: 'header:unknown', title: 'x' }] }), /未対応の区分/);
});

test('営業向け：未知の一次資料キー、または一次資料のない指摘は例外にする', () => {
  const input: SalesInputResult = salesFixture();
  const f: SalesFinding = firstFinding(input.findings);
  const unknownKey = { ...input, findings: [{ ...f, sourceKeys: ['no-such-key'] }, ...input.findings.slice(1)] };
  assert.throws(() => renderSalesReport(unknownKey), /一次資料/);
  const noKey = { ...input, findings: [{ ...f, sourceKeys: [] }, ...input.findings.slice(1)] };
  assert.throws(() => renderSalesReport(noKey), /一次資料/);
});

test('営業向け：Permissions-Policy の同じ指定の重複を、指摘として示す', () => {
  const evaluation: SiteResult = evaluateSite(SAMPLE);
  const references = evaluation.references.map((r) =>
    r.label === 'Permissions-Policy'
      ? { ...r, value: 'geolocation=(), microphone=(), camera=(), geolocation=(), microphone=(), camera=()' }
      : r,
  );
  const input: SalesInputResult = salesFixture({ ...evaluation, references });
  const pp: SalesFinding | undefined = input.findings.find((f: SalesFinding): boolean => f.id === 'permissions-policy');
  assert.ok(pp, '重複の指摘がない');
  assert.match(pp.fact, /geolocation、microphone、camera/);
  assert.match(pp.fact, /2 回/);
});

test('営業向け：読み取り以外の操作や、対象外のホストの記録を含む入力は例外にする', () => {
  const evaluation: SiteResult = evaluateSite(SAMPLE);
  const post: SalesRequestLogEntry[] = [...SALES_REQUEST_LOG, { kind: 'http', method: 'POST', target: 'https://example.test/login', status: 200 }];
  assert.throws(
    () => salesInputFromSimpleRun({ items: salesItemsOf(evaluation), findings: { findings: [] }, requestLog: post, target: getOwnTarget(), date: '2026-12-12' }),
    /読み取り/,
  );
  const foreign: SalesRequestLogEntry[] = [...SALES_REQUEST_LOG, { kind: 'http', method: 'GET', target: 'https://example.com/', status: 200 }];
  assert.throws(
    () => salesInputFromSimpleRun({ items: salesItemsOf(evaluation), findings: { findings: [] }, requestLog: foreign, target: getOwnTarget(), date: '2026-12-12' }),
    /対象外/,
  );
});

test('営業向け：検証環境の結果は区分ごとに件数を示し、未知の区分は例外にする', () => {
  const findings = [
    { category: 'xss', title: 'x', severity: 'info' },
    { category: 'xss', title: 'y', severity: 'low' },
    { category: 'header:hsts', title: 'z', severity: 'info' },
  ];
  const lab = salesLabFromDetail({ findings });
  assert.equal(lab.rows.reduce((n: number, r): number => n + r.count, 0), 3);
  assert.doesNotMatch(JSON.stringify(lab), /severity|critical|high|medium/i);
  assert.throws(() => salesLabFromDetail({ findings: [{ category: 'unknown-x', title: 'q' }] }), /未対応の区分/);
  const html: string = renderSalesReport({ ...salesFixture(), lab });
  assert.match(html, /見込み先の結果ではない/);
  assert.doesNotMatch(html, /critical|severity/i);
});

test('営業向け：免責と、確認できなかったことの節を含む', () => {
  const html: string = renderSalesReport(salesFixture());
  assert.ok(html.includes(DISCLAIMER));
  assert.match(html, /確認できなかったこと/);
  assert.match(html, /DKIM/);
});

test('見込み向けの文章：CSP が A のとき、「限定されています」と言い切らない', () => {
  const evaluation: SiteResult = evaluateSite(SAMPLE);
  const text: string = renderProspectText({ target: getOwnTarget(), date: '2026-12-12', evaluation });
  assert.doesNotMatch(text, /読み込むスクリプトの範囲が限定/);
  assert.match(text, /読み込みの許可の範囲（CSP）に、広めの指定があります/);
});


test('内部用の報告書：総合等級の状態・理由・内訳（等級付き・未確認・対象外・参考）と評価規則の版を示す', () => {
  const render = (evaluation: SiteResult): string => renderSimpleReport({
    target: getOwnTarget(), runId: 'test-run', evaluation, findings: [], hoReference: { tests: [] }, log: [], timings: [], egress: [],
  });
  const capped: string = render(evaluateSite(SAMPLE));
  assert.match(capped, /判定の状態：<strong>上限あり（A まで）<\/strong>/);
  assert.match(capped, /未確認の項目がある分野（メール認証）のため、総合等級の上限を A とします。/);
  assert.match(capped, /等級付き 10 項目 ／ 未確認 1 項目（等級の計算に入れない。0 や D として扱わない） ／ 対象外 2 項目 ／ 参考 0 項目/);
  assert.match(capped, /評価規則：簡易診断の評価規則 v2/);
  const withheldInput: SiteInput = { ...SAMPLE };
  delete withheldInput.headers;
  const withheld: string = render(evaluateSite(withheldInput));
  assert.match(withheld, /<span class="grade big g-u">判定不能<\/span>/);
  assert.match(withheld, /判定の状態：<strong>判定不能<\/strong>/);
});

test('CISA KEV は内部用の報告書にだけ示し、営業向けの入力・文面では拒否する', () => {
  const finding: Finding = {
    id: '', tool: '', source: '', mode: '', category: 'web-other', title: 'x', severity: 'high',
    target: 't', evidence: '', confidence: '推定', cve: ['CVE-2099-0001'], cvss: null, kev: true,
    remediation: '', dedupe_key: '', sources: [],
  };
  const internal: string = renderFindingsReport({
    title: '内部', target: 'http://127.0.0.1:3000/', runId: 'r', runs: [],
    findings: [finding],
  });
  assert.match(internal, /KEV 掲載（内部のみ）/);
  const input: SalesInputResult = salesFixture();
  assert.throws(() => renderSalesReport({ ...input, findings: [{ ...firstFinding(input.findings), kev: true }, ...input.findings.slice(1)] }), /内部項目/);
  assert.ok(lintSalesText('CISA KEV に収載').length > 0);
  assert.doesNotMatch(renderSalesReport(input), /KEV/i);
});

test('OSS 表：ライセンス限定詞と DB 条件、追加候補、完全な一覧ではない注記を固定する', () => {
  const html: string = renderFindingsReport({
    title: '内部', target: 'http://127.0.0.1:3000/', runId: 'r', runs: [], findings: [],
  });
  // Wapiti／testssl.sh の限定詞（旧表記 GPL-2.0 単独に戻らないこと）
  assert.match(html, /Wapiti[\s\S]*?GPL-2\.0-or-later/);
  assert.match(html, /testssl\.sh[\s\S]*?GPL-2\.0-only/);
  assert.doesNotMatch(html, />GPL-2\.0</);
  // Nikto：コードと DB を分け、商用ライセンスの条件は未確認と明示する（旧文言に戻らないこと）
  assert.match(html, /Nikto[\s\S]*?GPL-3\.0-only/);
  assert.match(html, /公式パッケージの一部としてのみ配布可/);
  assert.match(html, /official-package-only/);
  assert.match(html, /他のソフトウェア製品で使うには作者の商用ライセンスが必要/);
  assert.match(html, /商用ライセンスの条件・料金は未確認/);
  assert.doesNotMatch(html, /商用利用の方針は未確認/);
  // Trivy：コードと DB を分け、DB はソースごと（per-source）と明示する
  assert.match(html, /Trivy[\s\S]*?コードは Apache-2\.0/);
  assert.match(html, /Trivy[\s\S]*?per-source/);
  // 追加候補（参考のみ／採用保留／未導入）
  for (const name of ['WebAppAnalyzer', 'enthec', 'Web-Check', 'Semgrep', 'OSV-Scanner', 'Playwright', 'Chromium', 'WPScan']) {
    assert.ok(html.includes(name), `${name} が OSS 表にない`);
  }
  assert.match(html, /WebAppAnalyzer[\s\S]*?unconfirmed/);
  assert.match(html, /Semgrep（採用保留・held）/);
  assert.match(html, /WPScan（未導入・not adopted）/);
  assert.match(html, /reference-only/);
  assert.match(html, /OSV-Scanner[\s\S]*?per-source/);
  // この表が完全な一覧ではない注記
  assert.match(html, /完全な一覧（not a full inventory）ではない/);
});
