import { getOwnTarget } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  LAB_ORIGIN, browserIsolationArgs, createRequestPolicy, inspectResourceLoading, normalizeDynamicObservation, runDynamicAnalysis,
} from '../src/web-dynamic.mjs';
import type { DynamicCheck, DynamicObserver, InspectResourceLoadingOptions } from '../src/web-dynamic.mjs';
import { summarizeWebAudit } from '../src/web-score.mjs';
import type { ScoreSummary } from '../src/web-score.mjs';
import { inspectPublicHtml } from '../src/web-signals.mjs';

// ブラウザーは起動しない。HTML 文字列と観測結果のフィクスチャだけで検証する。
const target = 'https://owner.example/';
const lab = `${LAB_ORIGIN}/`;
const byId = (checks: readonly DynamicCheck[]): Record<string, DynamicCheck> => Object.fromEntries(checks.map((check) => [check.id, check]));
const inspect = (html: unknown, options: Partial<InspectResourceLoadingOptions> = {}): Record<string, DynamicCheck> => byId(inspectResourceLoading(html, { target, ...options }));
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function reqString(value: unknown): string {
  if (typeof value !== 'string') throw new Error('expected a string field');
  return value;
}
function reqNumber(value: unknown): number {
  if (typeof value !== 'number') throw new Error('expected a number field');
  return value;
}
function reqRecord(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) throw new Error('expected an object field');
  return value;
}
function dynAt(checks: Readonly<Record<string, DynamicCheck>>, id: string): DynamicCheck {
  const check: DynamicCheck | undefined = checks[id];
  if (check === undefined) throw new Error(`missing dynamic check: ${id}`);
  return check;
}
function metricOf(check: DynamicCheck, key: string): number {
  return reqNumber(reqRecord(check['metrics'])[key]);
}
function stateOf(value: unknown): unknown {
  return reqRecord(value)['state'];
}
const SHA256 = `sha256-${'A'.repeat(43)}=`;
const SHA384 = `sha384-${'B'.repeat(64)}`;
const SHA512 = `sha512-${'C'.repeat(86)}==`;
const IDS = ['sri-coverage', 'external-domains', 'mixed-content-extra', 'dynamic-loads', 'dynamic-cookies'];

test('SRI counts only cross-origin scripts and stylesheets and never treats a malformed or blocked integrity as protected', () => {
  const sri = dynAt(inspect(`
    <script src="https://cdn.example/protected.js" integrity="${SHA384}" crossorigin="anonymous"></script>
    <script type="module" src="https://cdn.example/module.js" integrity="${SHA512}"></script>
    <link rel="stylesheet" href="https://cdn.example/style.css" integrity="${SHA256}" crossorigin>
    <script src="https://cdn.example/missing.js?token=private-token"></script>
    <script src="https://cdn.example/empty.js" integrity=""></script>
    <script src="https://cdn.example/weak.js" integrity="sha1-abc md5-def" crossorigin></script>
    <script src="https://cdn.example/short.js" integrity="sha384-short" crossorigin></script>
    <script src="https://cdn.example/no-cors.js" integrity="${SHA384}"></script>
    <script src="/same-origin.js"></script>
    <script type="text/template" src="https://cdn.example/data.js"></script>
    <template><script src="https://template.example/hidden.js"></script></template>
  `), 'sri-coverage');
  assert.equal(sri['status'], 'review');
  assert.equal(sri['analysis'], 'static');
  assert.equal(sri['scoreable'], false);
  assert.deepEqual(sri['metrics'], {
    externalScripts: 7, externalStylesheets: 1, protected: 3, missing: 2, invalid: 1, unmatchable: 1, noCors: 1,
    unresolved: 0, unresolvedScripts: 0,
  });
  assert.match(reqString(sri['observedValue']), /^静的解析: /);
  assert.match(reqString(sri['observedValue']), /integrity なし 2 件 ／ 書式が無効（検証されない） 1 件 ／ ハッシュ長が不正（読み込みが止まる） 1 件 ／ crossorigin なし（読み込みが止まる） 1 件/);
  assert.match(reqString(sri['observedValue']), /動的に追加されるスクリプト: 未確認/);
  assert.match(reqString(sri['source']), /^静的解析/);
  assert.doesNotMatch(JSON.stringify(sri), /private-token|cdn\.example|template\.example|missing\.js/);
});

test('SRI is not applicable without cross-origin references, observed when all are protected, and unverified when a reference cannot be read', () => {
  assert.equal(dynAt(inspect('<script src="/local.js"></script><link rel="stylesheet" href="/local.css">'), 'sri-coverage')['status'], 'not-applicable');
  assert.equal(dynAt(inspect(`<script src="https://cdn.example/a.js" integrity="${SHA384}" crossorigin="anonymous"></script>`), 'sri-coverage')['status'], 'observed');
  // 数値の文字参照は復号する。未対応の名前付き参照は「書式が無効」と断定せず、未解析にする。
  const numeric = `<script src="https://cdn.example/a.js" integrity="sha384-${'B'.repeat(63)}&#43;" crossorigin></script>`;
  assert.equal(dynAt(inspect(numeric), 'sri-coverage')['status'], 'observed');
  const named = dynAt(inspect(`<script src="https://cdn.example/a.js" integrity="sha384-${'B'.repeat(63)}&plus;" crossorigin></script>`), 'sri-coverage');
  assert.equal(named['status'], 'unverified');
  assert.equal(metricOf(named, 'unresolved'), 1);
  for (const html of [
    '<script src="https://user:secret@cdn.example/a.js"></script>',
    '<link rel="style&unknown;sheet" href="https://cdn.example/a.css">',
    '<base href="https://owner.example/&unknown;"><script src="relative.js"></script>',
  ]) {
    assert.equal(dynAt(inspect(html), 'sri-coverage')['status'], 'unverified', html);
  }
});

test('external domains are listed per host and kind without paths, queries, fragments, credentials or same-host references', () => {
  const domains = dynAt(inspect(`
    <link rel="preconnect" href="https://fonts.gstatic.com">
    <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Hidden&amp;display=swap">
    <script async src="https://www.googletagmanager.com/gtag/js?id=G-HIDDEN"></script>
    <img src="https://img.example/photo.png#fragment-hidden" srcset="https://img.example/photo-2x.png 2x">
    <iframe src="https://video.example/embed/hidden-id"></iframe>
    <form action="https://forms.example/submit?session=hidden"></form>
    <div style="background:url('https://css.example/bg.png')"></div>
    <img src="/local.png"><script src="https://owner.example/same-host.js"></script>
    <!-- <script src="https://comment.example/x.js"></script> -->
    <script>const s = '<img src="https://string.example/x.png">';</script>
  `), 'external-domains');
  assert.equal(domains['status'], 'observed');
  assert.equal(domains['analysis'], 'static');
  assert.equal(metricOf(domains, 'hosts'), 7);
  for (const expected of [/img\.example（画像 2）/, /fonts\.gstatic\.com（接続ヒント 1）/, /forms\.example（フォーム送信先 1）/,
    /css\.example（CSS 内の参照 1）/, /video\.example（iframe 1）/, /実行時の通信先: 未確認（dynamic-loads を参照）/]) {
    assert.match(reqString(domains['observedValue']), expected);
  }
  assert.doesNotMatch(JSON.stringify(domains), /hidden|Hidden|HIDDEN|photo|submit|comment\.example|string\.example|owner\.example/);
});

test('the external host list is bounded and incomplete parsing is never reported as a complete list', () => {
  const many = Array.from({ length: 25 }, (_, index) => `<img src="https://host-${String(index).padStart(2, '0')}.example/a.png">`).join('');
  const bounded = dynAt(inspect(many), 'external-domains');
  assert.equal(metricOf(bounded, 'hosts'), 25);
  assert.match(reqString(bounded['observedValue']), /host-19\.example（画像 1）、ほか 5 件/);
  assert.doesNotMatch(reqString(bounded['observedValue']), /host-2[0-4]\.example/);
  const partial = dynAt(inspect('<img src="https://a.example/x.png"><img src="https://user:pw@b.example/y.png">'), 'external-domains');
  assert.equal(partial['status'], 'unverified');
  assert.match(reqString(partial['observedValue']), /未解析 1 件/);
  assert.doesNotMatch(JSON.stringify(partial), /b\.example|user:pw/);
});

test('HTTP references outside the scored mixed-content check are counted and classified by browser handling', () => {
  const extra = dynAt(inspect(`
    <form action="http://forms.example/submit"></form>
    <button formaction="http://forms.example/alt">送信</button>
    <object data="http://plugin.example/app.swf"></object>
    <embed src="http://plugin.example/app2.swf">
    <link rel="preload" as="script" href="http://cdn.example/preload.js">
    <link rel="icon" href="http://cdn.example/favicon.ico">
    <link rel="dns-prefetch" href="http://hint.example">
    <meta http-equiv="refresh" content="30; url=http://old.example/">
    <style>@import "http://css.example/import.css"; .a { background: url(http://css.example/bg.png) } /* url(http://comment.example/x.png) */</style>
    <img src="http://img.example/a.png">
    <script src="http://cdn.example/app.js"></script>
  `, { upgradeInsecureRequests: false }), 'mixed-content-extra');
  assert.equal(extra['status'], 'review');
  assert.equal(extra.category, 'mixed');
  assert.equal(extra['scoreable'], false);
  assert.deepEqual(extra['metrics'], { extraHttp: 9, blockable: 4, upgradable: 1, form: 2, other: 4, unresolved: 0 });
  assert.match(reqString(extra['observedValue']), /フォーム・埋め込み・先読み・CSS などの HTTP 参照 9 件（object・embed 2、フォーム送信先 2、先読み 1、アイコン・マニフェスト 1、CSS 内の参照 2、転送（meta refresh） 1）/);
  assert.match(reqString(extra['observedValue']), /HTML 上の HTTP 参照: 画像 1 件、スクリプト 1 件、スタイルシート 0 件、iframe 0 件、その他 9 件/);
  assert.match(reqString(extra['observedValue']), /upgrade-insecure-requests: 応答ヘッダー なし、meta なし/);
  assert.doesNotMatch(JSON.stringify(extra), /comment\.example|hint\.example|forms\.example|submit/);
});

test('mixed-content breakdown separates clean, unreadable, mitigated and non-HTTPS pages', () => {
  const clean = dynAt(inspect('<form action="/search"></form><link rel="icon" href="https://cdn.example/i.ico"><img src="http://img.example/a.png">'), 'mixed-content-extra');
  assert.equal(clean['status'], 'observed');
  assert.match(reqString(clean['observedValue']), /HTTP 参照 0 件 ／ HTTP 参照の種類別（既存項目の対象を含む）: ブラウザーが遮断する種類 0 件、自動で HTTPS 化を試みる種類（img・audio・video の src） 1 件/);
  const escaped = dynAt(inspect('<style>.a { background: url(http\\3a //css.example/x.png) }</style>'), 'mixed-content-extra');
  assert.equal(escaped['status'], 'unverified');
  assert.match(reqString(escaped['observedValue']), /未解析 1 件/);
  const mitigated = dynAt(inspect('<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests"><object data="http://plugin.example/x"></object>',
    { upgradeInsecureRequests: true }), 'mixed-content-extra');
  assert.equal(mitigated['status'], 'review');
  assert.match(reqString(mitigated['observedValue']), /応答ヘッダー あり、meta あり/);
  assert.match(reqString(mitigated['evidence']), /upgrade-insecure-requests の記載を確認しました。.*書き換え.*未確認/);
  assert.match(reqString(dynAt(inspect('<p>x</p>'), 'mixed-content-extra')['observedValue']), /応答ヘッダー 未確認/);
  const plain = dynAt(byId(inspectResourceLoading('<form action="http://forms.example/"></form>', { target: 'http://owner.example/' })), 'mixed-content-extra');
  assert.equal(plain['status'], 'not-applicable');
});

test('runtime-built load targets and script-set cookies stay unverified while bounded static hints are listed', () => {
  const checks = inspect(`
    <script async src="https://www.googletagmanager.com/gtm.js?id=GTM-HIDDEN"></script>
    <script>
      window._wpemojiSettings = {"baseUrl":"https:\\/\\/s.w.org\\/images\\/core\\/emoji\\/","concatemoji":"https:\\/\\/owner.example\\/wp-includes\\/js\\/wp-emoji-release.min.js?ver=hidden"};
      var s = document.createElement('script'); s.src = 'https://loader.example/hidden-path.js';
      document.head.appendChild(s); fetch('/api/hidden-endpoint'); document.cookie = 'hidden_name=hidden_value';
      import('https://module.example/hidden-module.js'); var ns = 'http://www.w3.org/2000/svg';
      if (s.src == '') {}
    </script>
    <script type="application/ld+json">{"@context":"https://schema.org"}</script>
    <button onclick="track('hidden-handler')">x</button>
  `);
  const loads = dynAt(checks, 'dynamic-loads');
  assert.equal(loads['status'], 'unverified');
  assert.equal(loads['analysis'], 'dynamic');
  assert.equal(loads['dynamicState'], 'not-run');
  assert.equal(loads['scoreable'], false);
  assert.match(reqString(loads['observedValue']), /^動的解析: 未実施（実行時に決まる読み込み先は未確認）/);
  assert.match(reqString(loads['observedValue']), /外部スクリプト 1 件、同一オリジンのスクリプト 0 件、インラインスクリプト 1 件、実行されない script 1 件、イベント属性 1 件/);
  assert.match(reqString(loads['observedValue']), /script などの要素の生成 1、動的 import\(\) 1、fetch・XMLHttpRequest・sendBeacon・WebSocket 1、src への代入・Image の生成 1/);
  assert.match(reqString(loads['observedValue']), /URL 文字列のホスト（候補・未確認）: loader\.example、module\.example、s\.w\.org/);
  assert.match(reqString(loads['evidence']), /ブラウザーでの実行が必要なため未確認/);
  const cookies = dynAt(checks, 'dynamic-cookies');
  assert.deepEqual([cookies['status'], cookies['analysis'], cookies.category], ['unverified', 'dynamic', 'cookies']);
  assert.match(reqString(cookies['observedValue']), /document\.cookie への代入の記述 1 件/);
  assert.doesNotMatch(JSON.stringify(checks), /hidden|GTM-|schema\.org|www\.w3\.org|wp-emoji/);
});

test('missing or oversized HTML leaves every static check unverified and keeps the dynamic checks explicit', () => {
  for (const html of [null, undefined, '', '   ', 'x'.repeat(524_289), 'あ'.repeat(174_763)]) {
    const checks = inspectResourceLoading(html, { target });
    assert.deepEqual(checks.map(({ id, status, analysis }) => [id, status, analysis]), [
      ['sri-coverage', 'unverified', 'static'], ['external-domains', 'unverified', 'static'], ['mixed-content-extra', 'unverified', 'static'],
      ['dynamic-loads', 'unverified', 'dynamic'], ['dynamic-cookies', 'unverified', 'dynamic'],
    ]);
  }
});

const PARITY_FIXTURES = [
  `<base href="https://base.example/subdir/">
   <script src="relative-file.js?access_token=x"></script><script src="https://owner.example/local.js"></script>
   <script src="https://owner.example:8443/port.js"></script><script src="http://base.example/plain.js"></script>
   <script src="&#x2f;&#47;encoded.example/encoded-path.js"></script><script src="//user:password@credentials.example/a.js"></script>
   <script src="data:text/javascript,ignore"></script><script src=" "></script>
   <template><script src="https://ignored.example/hidden.js"></script></template>`,
  `<div title="<script src='https://cdn.example/x.js'>"></div><script>const t = '<script src="https://cdn.example/y.js">';</script>
   <!-- <script src="https://cdn.example/z.js"></script> --><textarea><script src="https://cdn.example/t.js"></script></textarea>`,
  `<svg><base href="http://foreign.example/" /></svg><script src="jquery-3.7.1.js"></script>
   <script type="text/java&#x73;cript" src="http://assets.example/custom.js"></script>
   <script type="application/x-javascript" src="http://assets.example/legacy.js"></script>
   <script type="module; variant=demo" src="http://assets.example/vue.js"></script>`,
  '<script src="http&colon;&sol;&sol;cdn.example/jquery-3.7.1.js"></script>',
  '<base href="https://owner.example/&unknown;"><script src="relative.js"></script>',
  '<script type="application/json" src="http://cdn.example/data.js"></script><svg><script src="https://svg.example/s.js"/></svg>',
  '<script src="https://cdn.example/a.js"></script>'.repeat(2049),
  '<img src="/image.png">'.repeat(2048) + '<script src="https://cdn.example/after-limit.js"></script>',
  '<img srcset="https://a.example/1.png 1x, https://a.example/2.png 2x">'.repeat(1100) + '<script src="https://cdn.example/s.js"></script>',
];

test('external script and unresolved script counts match the existing external-scripts check on the same HTML', () => {
  for (const html of PARITY_FIXTURES) {
    const signals = Object.fromEntries(inspectPublicHtml(html, { target }).map((check) => [check.id, check]));
    const sriMetrics = reqRecord(dynAt(inspect(html), 'sri-coverage')['metrics']);
    const signalsCheck: unknown = signals['external-scripts'];
    const signalsRecord = reqRecord(signalsCheck);
    const match: RegExpExecArray | null = /外部オリジンへの静的参照 (\d+) 件/.exec(reqString(signalsRecord['observedValue']));
    if (match === null) throw new Error('external-scripts observedValue has no static-reference count');
    const expected = Number(match[1]);
    assert.equal(reqNumber(sriMetrics['externalScripts']), expected, html.slice(0, 120));
    assert.equal(reqNumber(sriMetrics['unresolvedScripts']) > 0, signalsRecord['status'] === 'unverified', html.slice(0, 120));
  }
});

test('adding these checks never changes the score, the grade or any scoring denominator', () => {
  const core = [
    { id: 'tls-certificate', category: 'tls', status: 'observed' }, { id: 'tls-negotiated', category: 'tls', status: 'observed' },
    { id: 'https-redirect', category: 'https', status: 'observed' }, { id: 'hsts', category: 'headers', status: 'observed' },
    { id: 'csp', category: 'headers', status: 'observed' }, { id: 'nosniff', category: 'headers', status: 'missing' },
    { id: 'referrer', category: 'headers', status: 'review' }, { id: 'spf', category: 'mail', status: 'observed' },
    { id: 'mixed-content', category: 'mixed', status: 'observed' },
    { id: 'cookie-flags', category: 'cookies', status: 'review', scoreable: false },
  ];
  const rich = `<form action="http://forms.example/"></form><script src="https://cdn.example/a.js"></script>
    <script src="https://cdn.example/b.js" integrity="${SHA384}" crossorigin></script><script>fetch('/x')</script>`;
  const scoring = (summary: ScoreSummary) => ({
    score: summary.score, grade: summary.grade, rawGrade: summary.rawGrade, gradeStatus: summary.gradeStatus,
    planned: summary.coverage.planned, included: summary.coverage.included, evaluated: summary.coverage.evaluated,
    categories: summary.categories.map(({ id, score, evaluated, planned, complete, included }) => ({ id, score, evaluated, planned, complete, included })),
  });
  const before = summarizeWebAudit({ target, checks: core });
  for (const html of [rich, '<p>plain</p>', null]) {
    const added = inspectResourceLoading(html, { target });
    assert.deepEqual(added.map(({ id }) => id), IDS);
    const after = summarizeWebAudit({ target, checks: [...core, ...added] });
    assert.deepEqual(scoring(after), scoring(before));
    assert.equal(new Set(after.checks.map(({ id }) => id)).size, after.checks.length);
    for (const check of after.checks.filter(({ id }) => IDS.includes(id))) {
      assert.notEqual(check.scoreKind, 'scored', check.id);
    }
  }
});

test('the request policy approves only the lab origin and denies everything else by default', () => {
  for (const unapproved of [getOwnTarget(), target, 'http://localhost:3000/', 'http://127.0.0.1:3001/',
    'https://127.0.0.1:3000/', 'http://user:pw@127.0.0.1:3000/', 'not a url', undefined]) {
    assert.throws(() => createRequestPolicy({ target: unapproved }), { code: 'not-approved' });
    assert.throws(() => {
      const applied: unknown = Reflect.apply(browserIsolationArgs, undefined, [unapproved]);
      assert.equal(typeof applied, 'undefined');
    }, { code: 'not-approved' });
  }
  assert.throws(() => createRequestPolicy({ target: lab, maxRequests: 0 }), { code: 'invalid-limit' });
  const policy = createRequestPolicy({ target: lab, maxRequests: 2 });
  for (const [url, method, expected] of [
    ['https://cdn.example/x.js', 'GET', 'origin-not-allowed'], ['http://localhost:3000/', 'GET', 'origin-not-allowed'],
    ['wss://evil.example/socket', 'GET', 'origin-not-allowed'], ['http://user:pw@127.0.0.1:3000/', 'GET', 'credentials'],
    ['file:///etc/hosts', 'GET', 'scheme-not-allowed'], ['not a url', 'GET', 'invalid-url'],
    ['http://127.0.0.1:3000/rest/user/login', 'POST', 'method-not-allowed'],
  ]) {
    assert.deepEqual(policy.permits(url, method), { allow: false, reason: expected }, url);
  }
  assert.deepEqual(policy.permits('ws://127.0.0.1:3000/socket.io/'), { allow: true, reason: 'approved-origin' });
  assert.equal(policy.decide('http://127.0.0.1:3000/a').allow, true);
  assert.equal(policy.decide('http://127.0.0.1:3000/b', { method: 'HEAD' }).allow, true);
  assert.deepEqual(policy.decide('http://127.0.0.1:3000/c'), { allow: false, reason: 'budget-exceeded' });
  assert.deepEqual(policy.decide('data:text/plain,x'), { allow: true, reason: 'no-network' });
  const args = browserIsolationArgs(lab);
  assert.ok(args.includes('--proxy-server=http://127.0.0.1:9'));
  assert.ok(args.includes('--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'));
  assert.ok(Object.isFrozen(args) && Object.isFrozen(policy));
});

test('dynamic analysis degrades to explicit reasons and never surfaces raw errors', async () => {
  assert.equal((await runDynamicAnalysis(target)).state, 'not-run');
  let calls = 0;
  const counting: DynamicObserver = { observe: () => { calls += 1; return Promise.resolve({ requests: [] }); } };
  assert.equal((await runDynamicAnalysis(getOwnTarget(), { observer: counting })).state, 'not-approved');
  assert.equal(calls, 0);
  assert.equal((await runDynamicAnalysis(lab, { observer: counting, maxRequests: 5000 })).state, 'invalid');
  const noObserve: unknown = await Reflect.apply(runDynamicAnalysis, undefined, [lab, { observer: {} }]);
  assert.equal(stateOf(noObserve), 'invalid');
  for (const raw of [null, { requests: 'x' }, { requests: [{ url: 'http://127.0.0.1:3000/' }] }, { requests: [], cookies: [{ secure: 'yes' }] }]) {
    assert.equal((await runDynamicAnalysis(lab, { observer: { observe: () => Promise.resolve(raw) } })).state, 'invalid');
  }
  const failed = await runDynamicAnalysis(lab, { observer: { observe() { throw new Error('hidden raw failure'); } } });
  assert.equal(failed.state, 'failed');
  assert.doesNotMatch(JSON.stringify(failed), /hidden raw failure/);
});

test('a hung observer is aborted at the deadline and its late failure cannot crash the process', async () => {
  const unhandled: unknown[] = [];
  const listener = (reason: unknown): void => { unhandled.push(reason); };
  process.on('unhandledRejection', listener);
  let aborted = false;
  try {
    const result = await runDynamicAnalysis(lab, { timeoutMs: 10, observer: { observe: ({ signal }) => new Promise((_resolve, reject) => {
      signal.addEventListener('abort', () => { aborted = true; });
      setTimeout(() => { reject(new Error('late failure')); }, 40);
    }) } });
    assert.equal(result.state, 'timeout');
    assert.equal(aborted, true);
    await new Promise<void>((resolve) => { setTimeout(() => { resolve(); }, 80); });
    assert.deepEqual(unhandled, []);
  } finally {
    process.off('unhandledRejection', listener);
  }
});

const observerFor = (urls: readonly string[], cookies: readonly Record<string, unknown>[] = [], extra: Readonly<Record<string, unknown>> = {}): DynamicObserver => ({
  observe: ({ target: url, decide, signal }) => {
    assert.equal(url, lab);
    assert.equal(signal.aborted, false);
    return Promise.resolve({
      engine: 'chromium 143 (fixture)', observedAt: '2026-12-12T00:00:00Z', cookies, ...extra,
      requests: urls.map((request: string) => ({ url: request, method: 'GET', resourceType: 'Script', blocked: !decide(request).allow })),
    });
  },
});

test('an unblocked request to an unapproved destination voids the observation as an isolation breach', async () => {
  const breach = await runDynamicAnalysis(lab, { observer: { observe: () => Promise.resolve({ requests: [{ url: 'https://tracker.example/p?id=hidden', blocked: false }] }) } });
  assert.equal(breach.state, 'isolation-breach');
  assert.doesNotMatch(JSON.stringify(breach), /tracker|hidden/);
  const checks = byId(inspectResourceLoading('<p>x</p>', { target: lab, dynamic: breach }));
  const breachLoads = dynAt(checks, 'dynamic-loads');
  assert.deepEqual([breachLoads['status'], breachLoads['dynamicState']], ['unverified', 'isolation-breach']);
  assert.match(reqString(breachLoads['evidence']), /隔離の設定を確認/);
});

test('dynamic observations keep only hosts, resource types and cookie attributes, separately from static results', async () => {
  const observed = await runDynamicAnalysis(lab, { observer: observerFor(
    ['http://127.0.0.1:3000/main.js?session=hidden', 'https://cdn.example/lib.js?key=hidden', 'data:image/png;base64,AAAA'],
    [{ name: 'hidden_name', value: 'hidden_value', secure: false, httpOnly: false, sameSite: 'Lax' }],
  ) });
  assert.equal(observed.state, 'observed');
  assert.equal(observed.analysis, 'dynamic');
  assert.equal(observed.requests.length, 3);
  assert.doesNotMatch(JSON.stringify(observed), /hidden|AAAA|main\.js|lib\.js/);
  const checks = byId(inspectResourceLoading('<script src="/main.js"></script>', { target: lab, dynamic: observed }));
  const loads = dynAt(checks, 'dynamic-loads');
  assert.deepEqual([loads['status'], loads['analysis'], loads['dynamicState']], ['unverified', 'dynamic', 'observed']);
  assert.match(reqString(loads['observedValue']), /要求 2 件（取得 1 件、遮断 1 件） ／ 取得した通信先: 127\.0\.0\.1（script 1） ／ 遮断した要求の宛先（未取得）: cdn\.example（script 1）/);
  assert.match(reqString(loads['source']), /^動的解析（chromium 143 \(fixture\)、2026-12-12T00:00:00\.000Z/);
  const cookies = dynAt(checks, 'dynamic-cookies');
  assert.deepEqual([cookies['status'], cookies['analysis']], ['review', 'dynamic']);
  assert.match(reqString(cookies['observedValue']), /^動的解析: Cookie 1 件 \/ Secure なし 1\/1 件/);
  assert.equal(dynAt(checks, 'sri-coverage')['analysis'], 'static');
  assert.doesNotMatch(JSON.stringify(checks), /hidden|lib\.js/);

  const complete = await runDynamicAnalysis(lab, { observer: observerFor(['http://127.0.0.1:3000/a.js']) });
  const completeChecks = byId(inspectResourceLoading('<p>x</p>', { target: lab, dynamic: complete }));
  assert.equal(dynAt(completeChecks, 'dynamic-loads')['status'], 'observed');
  assert.equal(dynAt(completeChecks, 'dynamic-cookies')['status'], 'not-applicable');
  const truncated = await runDynamicAnalysis(lab, { observer: observerFor(['http://127.0.0.1:3000/a.js'], [], { truncated: true }) });
  assert.equal(dynAt(byId(inspectResourceLoading('<p>x</p>', { target: lab, dynamic: truncated })), 'dynamic-loads')['status'], 'unverified');
  const mismatch = dynAt(byId(inspectResourceLoading('<p>x</p>', { target, dynamic: complete })), 'dynamic-loads');
  assert.deepEqual([mismatch['status'], mismatch['dynamicState']], ['unverified', 'target-mismatch']);
});

test('observation normalization bounds untrusted input and drops what it cannot validate', () => {
  const policy = createRequestPolicy({ target: lab });
  const many = Array.from({ length: 1001 }, () => ({ url: 'https://cdn.example/x', blocked: true }));
  const bounded = normalizeDynamicObservation({ engine: '<img src=x>', observedAt: 'not a date', requests: many }, policy);
  assert.equal(bounded.state, 'observed');
  assert.equal(bounded.requests.length, 1000);
  assert.equal(bounded.truncated, true);
  assert.equal(bounded.engine, 'ブラウザー（名称不明）');
  assert.equal(bounded.observedAt, null);
  assert.equal(normalizeDynamicObservation({ requests: [{ url: 'x'.repeat(8193), blocked: true }] }, policy).state, 'invalid');
  const cookie = normalizeDynamicObservation({ requests: [], cookies: [{ secure: true, httpOnly: true, sameSite: 'Unknown' }] }, policy);
  assert.deepEqual(cookie.cookies, [{ secure: true, httpOnly: true, sameSite: null }]);
});

test('pathological markup stays within linear-time parsing at the HTML size limit', () => {
  const started = performance.now();
  for (const html of [
    `<style>${'/*'.repeat(200_000)}</style>`, '<a "'.repeat(100_000), `<div style="${'url('.repeat(100_000)}">`,
    `<script>${'https:\\/'.repeat(50_000)}</script>`, `<meta http-equiv="refresh" content="${' '.repeat(400_000)}">`,
  ]) {
    inspectResourceLoading(html, { target });
  }
  assert.ok(performance.now() - started < 5_000);
});
