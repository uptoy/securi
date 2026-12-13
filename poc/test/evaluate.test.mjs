import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  evaluateHsts,
  evaluateCsp,
  evaluateFrame,
  evaluateNosniff,
  evaluateReferrer,
  evaluateCookies,
  evaluateDmarc,
  evaluateSpf,
  evaluateDkim,
  evaluateHttpsRedirect,
  evaluateCert,
  evaluateMixed,
  evaluateJsLibraries,
  aggregate,
  evaluateSite,
  UNCONFIRMED,
  NOT_APPLICABLE,
  WITHHELD,
  EVALUATION_METHOD,
} from '../src/evaluate.mjs';

const NOW = new Date('2026-12-12T00:00:00Z');
const daysFromNow = (n) => new Date(NOW.getTime() + n * 86400000);

test('HSTS：1 年以上かつ includeSubDomains は S、6 か月以上は A、短い値は B、無しは C', () => {
  assert.equal(evaluateHsts('max-age=31536000; includeSubDomains; preload').grade, 'S');
  assert.equal(evaluateHsts('max-age=15768000').grade, 'A');
  assert.equal(evaluateHsts('max-age=3600').grade, 'B');
  assert.equal(evaluateHsts(undefined).grade, 'C');
  assert.equal(evaluateHsts('max-age=abc').grade, 'D');
});

test('CSP：過剰な許可がなければ S、style-src だけの unsafe-inline は A、script の unsafe は B、無しは C', () => {
  assert.equal(evaluateCsp("default-src 'self'; script-src 'self'").grade, 'S');
  assert.equal(evaluateCsp("default-src 'self'; script-src 'self' 'nonce-abc'; style-src 'self' 'unsafe-inline'").grade, 'A');
  assert.equal(evaluateCsp("script-src 'self' 'unsafe-inline'").grade, 'B');
  assert.equal(evaluateCsp("script-src 'self' https://*.example.com").grade, 'B');
  assert.equal(evaluateCsp("default-src 'self'; connect-src https://*.example.com; script-src 'self'").grade, 'A');
  assert.equal(evaluateCsp(undefined).grade, 'C');
});

test('埋め込み制限：frame-ancestors は S、X-Frame-Options は DENY か SAMEORIGIN なら A、無しは C', () => {
  assert.equal(evaluateFrame({ xfo: undefined, csp: { hasFrameAncestors: true } }).grade, 'S');
  assert.equal(evaluateFrame({ xfo: 'SAMEORIGIN', csp: { hasFrameAncestors: false } }).grade, 'A');
  assert.equal(evaluateFrame({ xfo: undefined, csp: { hasFrameAncestors: false } }).grade, 'C');
});

test('nosniff と Referrer-Policy の規則', () => {
  assert.equal(evaluateNosniff('nosniff').grade, 'S');
  assert.equal(evaluateNosniff(undefined).grade, 'C');
  assert.equal(evaluateReferrer('strict-origin-when-cross-origin').grade, 'S');
  assert.equal(evaluateReferrer('origin').grade, 'A');
  assert.equal(evaluateReferrer(undefined).grade, 'C');
});

test('Cookie：対象外、三つ揃えば S、SameSite なしは B、https で Secure なしは C', () => {
  assert.equal(evaluateCookies([], { isHttps: true }).grade, '対象外');
  assert.equal(evaluateCookies(['a=1; Secure; HttpOnly; SameSite=Lax'], { isHttps: true }).grade, 'S');
  assert.equal(evaluateCookies(['a=1; Secure; HttpOnly'], { isHttps: true }).grade, 'B');
  assert.equal(evaluateCookies(['a=1; HttpOnly; SameSite=Lax'], { isHttps: true }).grade, 'C');
});

test('DMARC：reject は S、quarantine は A、none は B、無しは C、不正な p と複数は D', () => {
  assert.equal(evaluateDmarc(['v=DMARC1; p=reject']).grade, 'S');
  assert.equal(evaluateDmarc(['v=DMARC1; p=quarantine']).grade, 'A');
  assert.equal(evaluateDmarc(['v=DMARC1; p=none; rua=mailto:x@example.com']).grade, 'B');
  assert.equal(evaluateDmarc([]).grade, 'C');
  assert.equal(evaluateDmarc(['v=DMARC1; p=weird']).grade, 'D');
  assert.equal(evaluateDmarc(['v=DMARC1; p=none', 'v=DMARC1; p=reject']).grade, 'D');
});

test('SPF：-all は S、~all は DMARC の値で A か B、+all は C、無しは C、複数は D', () => {
  assert.equal(evaluateSpf(['v=spf1 include:x -all'], { dmarcPolicy: 'none' }).grade, 'S');
  assert.equal(evaluateSpf(['v=spf1 ~all'], { dmarcPolicy: 'none' }).grade, 'B');
  assert.equal(evaluateSpf(['v=spf1 ~all'], { dmarcPolicy: 'reject' }).grade, 'A');
  assert.equal(evaluateSpf(['v=spf1 +all'], { dmarcPolicy: 'reject' }).grade, 'C');
  assert.equal(evaluateSpf([], { dmarcPolicy: null }).grade, 'C');
  assert.equal(evaluateSpf(['v=spf1 -all', 'v=spf1 ~all'], { dmarcPolicy: null }).grade, 'D');
});

test('DKIM：セレクタ未指定は未確認（推測で探さない）、鍵ありは S、鍵なしは C', () => {
  assert.equal(evaluateDkim({ selector: undefined, records: [] }).grade, UNCONFIRMED);
  assert.equal(evaluateDkim({ selector: 'sel1', records: ['v=DKIM1; k=rsa; p=MIIBIjANBg'] }).grade, 'S');
  assert.equal(evaluateDkim({ selector: 'sel1', records: [] }).grade, 'C');
});

test('HTTPS 転送：301・308 は S、302・307 は A、転送なしは C、確認できなければ未確認', () => {
  assert.equal(evaluateHttpsRedirect({ status: 301, location: 'https://aigent-ace.com/' }).grade, 'S');
  assert.equal(evaluateHttpsRedirect({ status: 307, location: 'https://aigent-ace.com/' }).grade, 'A');
  assert.equal(evaluateHttpsRedirect({ status: 200, location: undefined }).grade, 'C');
  assert.equal(evaluateHttpsRedirect(null).grade, UNCONFIRMED);
});

test('証明書：残り 60 日以上は S、30〜59 日は B、30 日未満は C、期限切れ・検証失敗は D', () => {
  assert.equal(evaluateCert({ validTo: daysFromNow(100), authorized: true }, NOW).grade, 'S');
  assert.equal(evaluateCert({ validTo: daysFromNow(45), authorized: true }, NOW).grade, 'B');
  assert.equal(evaluateCert({ validTo: daysFromNow(10), authorized: true }, NOW).grade, 'C');
  assert.equal(evaluateCert({ validTo: daysFromNow(-1), authorized: true }, NOW).grade, 'D');
  assert.equal(evaluateCert({ error: 'CERT_HAS_EXPIRED', authorized: false }, NOW).grade, 'D');
});

test('混在コンテンツ：無しは S、1 件以上は C', () => {
  assert.equal(evaluateMixed([]).grade, 'S');
  assert.equal(evaluateMixed(['http://example.com/a.js']).grade, 'C');
});

test('JS ライブラリ：検査結果なしは未確認、脆弱性の一致は C、版はあって一致しなければ A', () => {
  assert.equal(evaluateJsLibraries(null).grade, UNCONFIRMED);
  const vulnerable = { data: [{ file: 'a.js', results: [{ component: 'jquery', version: '1.6.1', vulnerabilities: [{ severity: 'medium' }] }] }] };
  assert.equal(evaluateJsLibraries(vulnerable).grade, 'C');
  const clean = { data: [{ file: 'a.js', results: [{ component: 'jquery', version: '3.7.1', vulnerabilities: [] }] }] };
  assert.equal(evaluateJsLibraries(clean).grade, 'A');
});

test('集約：分野は最も低い等級、未確認が一つでもあれば A が上限', () => {
  const items = [
    { area: 'X', grade: 'S' },
    { area: 'X', grade: 'B' },
    { area: 'Y', grade: 'S' },
    { area: 'Y', grade: UNCONFIRMED },
    { area: 'Z', grade: '対象外' },
  ];
  const result = aggregate(items);
  const x = result.areas.find((a) => a.name === 'X');
  const y = result.areas.find((a) => a.name === 'Y');
  assert.equal(x.grade, 'B');
  assert.equal(y.grade, 'A');
  assert.equal(result.overall, 'B');
  assert.equal(result.unconfirmedCount, 1);
});

test('観測値（aigent-ace.com の 2026-12-12 の値）を入れると、総合は B になる', () => {
  const result = evaluateSite({
    now: NOW,
    isHttps: true,
    headers: {
      'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
      'content-security-policy': "default-src 'self'; script-src 'self' 'nonce-x'; style-src 'self' 'unsafe-inline'; connect-src 'self' https://*.clarity.ms",
      'x-frame-options': 'SAMEORIGIN',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
      server: 'nginx',
    },
    setCookies: [],
    httpRedirect: { status: 301, location: 'https://aigent-ace.com/' },
    cert: { validTo: daysFromNow(200), authorized: true },
    html: { externalScripts: [], mixedContent: [] },
    dns: { spf: ['v=spf1 ~all'], dmarc: ['v=DMARC1; p=none'], dkim: [], caa: [] },
    dkimSelector: undefined,
    retire: { data: [{ file: 'a.js', results: [{ component: 'jquery', version: '3.7.1', vulnerabilities: [] }] }] },
  });
  const byId = Object.fromEntries(result.items.map((i) => [i.id, i.grade]));
  assert.equal(byId.hsts, 'S');
  assert.equal(byId.csp, 'A');
  assert.equal(byId.frame, 'A');
  assert.equal(byId.spf, 'B');
  assert.equal(byId.dmarc, 'B');
  assert.equal(byId.dkim, UNCONFIRMED);
  assert.equal(result.overall, 'B');
  assert.ok(result.references.some((r) => r.label === 'DNSSEC'));
});


// ---- 未確認を安全・設定なしと扱わない（完成指示 §6）----

const BASE_SITE = {
  now: NOW,
  host: 'aigent-ace.com',
  isHttps: true,
  headers: {
    'strict-transport-security': 'max-age=31536000; includeSubDomains',
    'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
  },
  setCookies: [],
  httpRedirect: { status: 301, location: 'https://aigent-ace.com/' },
  cert: { validTo: daysFromNow(200), authorized: true },
  html: { externalScripts: [], mixedContent: [], sameOriginScripts: [] },
  dns: { spf: ['v=spf1 -all'], dmarc: ['v=DMARC1; p=reject'], dkim: ['v=DKIM1; k=rsa; p=MIIBIjANBg'], caa: [] },
  dkimSelector: 'sel1',
  retire: null,
};

test('混在コンテンツ：HTML を走査していなければ S ではなく未確認', () => {
  assert.equal(evaluateMixed(undefined).grade, UNCONFIRMED);
  assert.equal(evaluateMixed(null).grade, UNCONFIRMED);
  assert.equal(evaluateMixed(Object.freeze([])).grade, 'S');
});

test('Cookie：値が無い（取得していない）ことは Set-Cookie なし（対象外）と区別して未確認', () => {
  assert.equal(evaluateCookies(undefined, { isHttps: true }).grade, UNCONFIRMED);
  assert.equal(evaluateCookies(null, { isHttps: true }).grade, UNCONFIRMED);
  assert.equal(evaluateCookies([], { isHttps: true }).grade, NOT_APPLICABLE);
});

test('evaluateSite：すべて確認できれば総合 S（確定）。内訳は等級付き・未確認・対象外・参考を数える', () => {
  const result = evaluateSite(BASE_SITE);
  assert.equal(result.overall, 'S');
  assert.equal(result.overallStatus, 'final');
  assert.deepEqual(result.overallReasons, []);
  assert.deepEqual(result.coverage, { graded: 11, unconfirmed: 0, notApplicable: 2, reference: 0, total: 13 });
  assert.equal(result.method, EVALUATION_METHOD.version);
});

test('evaluateSite：応答ヘッダーを取得していない場合、ヘッダーは「なし（C）」ではなく未確認で、総合は判定不能', () => {
  const result = evaluateSite({ ...BASE_SITE, headers: undefined, html: undefined });
  const byId = Object.fromEntries(result.items.map((i) => [i.id, i.grade]));
  for (const id of ['hsts', 'csp', 'frame', 'nosniff', 'referrer', 'mixed']) assert.equal(byId[id], UNCONFIRMED, id);
  assert.ok(!result.items.some((i) => i.grade === 'C'), '取得していない値を設定なし（C）にしない');
  assert.equal(result.overall, WITHHELD);
  assert.equal(result.overallStatus, 'withheld');
  assert.match(result.overallReasons.join(), /安全なブラウザ設定に未確認の項目があるため、総合等級は判定不能/);
  assert.equal(result.references.find((r) => r.label === 'Server').value, '未確認（応答ヘッダーを取得できず）');
});

test('evaluateSite：証明書の接続失敗は D でも S でもなく未確認で、総合は判定不能', () => {
  const result = evaluateSite({ ...BASE_SITE, cert: { validTo: null, authorized: false, error: 'ETIMEDOUT' } });
  assert.equal(result.items.find((i) => i.id === 'cert').grade, UNCONFIRMED);
  assert.equal(result.overall, WITHHELD);
  assert.match(result.overallReasons[0], /通信の暗号化/);
});

test('evaluateSite：必須分野以外の未確認は総合を A までに制限し、理由と件数を残す（0 点・D にしない）', () => {
  const result = evaluateSite({ ...BASE_SITE, dkimSelector: undefined });
  assert.equal(result.items.find((i) => i.id === 'dkim').grade, UNCONFIRMED);
  assert.equal(result.overall, 'A');
  assert.equal(result.overallStatus, 'capped');
  assert.match(result.overallReasons[0], /メール認証/);
  assert.equal(result.coverage.unconfirmed, 1);
  assert.equal(result.areas.find((a) => a.name === 'メール認証').grade, 'A');
});

test('集約：等級を付けられる項目が無ければ未確認のまま判定不能の状態にする', () => {
  const result = aggregate([{ area: 'X', grade: UNCONFIRMED }, { area: 'Y', grade: NOT_APPLICABLE }]);
  assert.equal(result.overall, UNCONFIRMED);
  assert.equal(result.overallStatus, 'withheld');
  assert.deepEqual(result.coverage, { graded: 0, unconfirmed: 1, notApplicable: 1, reference: 0, total: 2 });
});

test('評価規則は版と規則の本文を持つ', () => {
  assert.match(EVALUATION_METHOD.version, /v2/);
  assert.ok(EVALUATION_METHOD.rules.some((rule) => /判定不能/.test(rule)));
  assert.ok(EVALUATION_METHOD.rules.some((rule) => /最低等級として扱わず/.test(rule)));
});
