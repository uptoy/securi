// web-check-bridge.mts（Web-Check 2.4.7 ローカル版へのブリッジ）に対する単体テスト。
// fetchJson は差し替え式のモックで、実サーバーは起動しない。
// src の生成物 .mjs を import する（型は .mts 双子から解決する）。
import assert from 'node:assert/strict';
import test from 'node:test';
import { ALLOWED_WEB_CHECK_HANDLERS, WEB_CHECK_DEFAULT_BASE_URL, createWebCheckBridge, isAllowedWebCheckHandler, mapWebCheckPayload, webCheckEndpointFor, } from '../src/web-check-bridge.mjs';
const TARGET = 'https://example.com/';
const recorder = (impl) => {
    const calls = [];
    const fetchJson = (url, init) => {
        calls.push(url);
        return impl(url, init);
    };
    return { calls, fetchJson };
};
const bridgeWith = (impl, options = {}) => {
    const { calls, fetchJson } = recorder(impl);
    return { calls, bridge: createWebCheckBridge({ fetchJson, ...options }) };
};
// 不正な型の引数テスト用: 型検査を通さず実行時にそのまま渡す。
function createBridgeUnchecked(options) {
    const target = createWebCheckBridge;
    if (typeof target !== 'function')
        assert.fail('createWebCheckBridge must be a function');
    const result = Reflect.apply(target, undefined, [options]);
    return result;
}
test('成功: dns ペイロードは確認済みの Finding になり、既定宛先の個別エンドポイントを呼ぶ', async () => {
    const { calls, bridge } = bridgeWith(() => Promise.resolve({
        A: ['93.184.216.34'],
        AAAA: [],
        MX: [{ exchange: 'mail.example.com', priority: 10 }],
        TXT: [['v=spf1 -all']],
        NS: ['a.example.com'],
        CNAME: [],
        SOA: null,
        SRV: [],
        PTR: [],
    }));
    const finding = await bridge.fetchCheck('dns', TARGET);
    assert.equal(bridge.baseUrl, WEB_CHECK_DEFAULT_BASE_URL);
    assert.equal(bridge.baseUrl, 'http://127.0.0.1:3000');
    assert.deepEqual(calls, [
        `http://127.0.0.1:3000/api/dns?url=${encodeURIComponent(TARGET)}`,
    ]);
    assert.equal(finding.tool, 'web-check');
    assert.equal(finding.mode, '');
    assert.equal(finding.category, 'dns');
    assert.equal(finding.severity, 'info');
    assert.equal(finding.confidence, '確認済み');
    assert.equal(finding.target, TARGET);
    assert.match(finding.id, /^[0-9a-f]{12}$/);
    assert.equal(finding.dedupe_key, 'web-check:dns:observed');
    assert.match(finding.evidence, /A=1 AAAA=0 MX=1 NS=1 TXT=1 CNAME=0/);
});
test('成功（明示的な否定）: HSTS なしは未確認にせず観測済みの指摘として残す', async () => {
    const { bridge } = bridgeWith(() => Promise.resolve({
        message: 'Site does not serve any HSTS headers.',
        compatible: false,
        hstsHeader: null,
    }));
    const finding = await bridge.fetchCheck('hsts', TARGET);
    assert.equal(finding.confidence, '確認済み');
    assert.equal(finding.severity, 'medium');
    assert.match(finding.title, /HSTS header missing/);
    assert.match(finding.evidence, /does not serve any HSTS/);
});
test('成功（明示的な否定）: security.txt の isPresent=false は低深刻度の観測済みとして残す', async () => {
    const { bridge } = bridgeWith(() => Promise.resolve({ isPresent: false }));
    const finding = await bridge.fetchCheck('security-txt', TARGET);
    assert.equal(finding.confidence, '確認済み');
    assert.equal(finding.severity, 'low');
    assert.match(finding.evidence, /isPresent=false/);
});
test('skipped エンベロープは未確認になり、理由を evidence に残す', async () => {
    const { bridge } = bridgeWith(() => Promise.resolve({ skipped: 'No sitemap found for this site' }));
    const finding = await bridge.fetchCheck('sitemap', TARGET);
    assert.equal(finding.confidence, '未確認');
    assert.equal(finding.severity, 'info');
    assert.equal(finding.dedupe_key, 'web-check:sitemap:unverified');
    assert.match(finding.evidence, /not confirmed: No sitemap found for this site/);
    assert.match(finding.title, /sitemap check not confirmed/);
});
test('error エンベロープは未確認になる', async () => {
    const { bridge } = bridgeWith(() => Promise.resolve({
        error: 'Headers fetch failed: getaddrinfo ENOTFOUND example.com',
    }));
    const finding = await bridge.fetchCheck('headers', TARGET);
    assert.equal(finding.confidence, '未確認');
    assert.match(finding.evidence, /Headers fetch failed/);
    assert.equal(finding.dedupe_key, 'web-check:headers:unverified');
});
test('bot-check エンベロープは合格扱いにせず未確認にする', async () => {
    const { bridge } = bridgeWith(() => Promise.resolve({
        error: "Site returned a bot check, so couldn't be checked",
    }));
    const finding = await bridge.fetchCheck('http-security', TARGET);
    assert.equal(finding.confidence, '未確認');
    assert.match(finding.evidence, /bot check/);
    assert.doesNotMatch(finding.title, /present|complete|compatible/i);
});
test('許可外ハンドラは取得せず拒否する（単独・混在どちらの場合も）', async () => {
    const { calls, bridge } = bridgeWith(() => Promise.resolve({ A: [] }));
    await assert.rejects(() => bridge.fetchCheck('shodan', TARGET), TypeError);
    await assert.rejects(() => bridge.fetchCheck('breaches', TARGET), TypeError);
    await assert.rejects(() => bridge.fetchChecks(TARGET, ['dns', 'whois']), TypeError);
    assert.throws(() => bridge.endpointFor('tls-labs', TARGET), TypeError);
    assert.throws(() => mapWebCheckPayload('subdomains', TARGET, {}), TypeError);
    assert.deepEqual(calls, []);
    assert.equal(isAllowedWebCheckHandler('dns'), true);
    assert.equal(isAllowedWebCheckHandler('breaches-local-filter'), true);
    assert.equal(isAllowedWebCheckHandler('breaches'), false);
    assert.equal(isAllowedWebCheckHandler(42), false);
    assert.equal(ALLOWED_WEB_CHECK_HANDLERS.length, 13);
});
test('集約 /api は呼ばず、チェックごとに個別エンドポイントを順に1件ずつ呼ぶ', async () => {
    let inFlight = 0;
    let maxInFlight = 0;
    const payloads = {
        dns: { A: [], AAAA: [], MX: [], TXT: [], NS: [], CNAME: [] },
        hsts: { message: 'Site is compatible with the HSTS preload list!', compatible: true, hstsHeader: 'max-age=63072000; includeSubDomains; preload' },
        redirects: { redirects: [TARGET] },
    };
    const { calls, bridge } = bridgeWith(async (url) => {
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        await new Promise((resolve) => {
            setTimeout(() => { resolve(undefined); }, 5);
        });
        inFlight -= 1;
        const name = new URL(url).pathname.split('/').pop();
        return payloads[name ?? ''];
    });
    const findings = await bridge.fetchChecks(TARGET, ['redirects', 'dns', 'hsts']);
    assert.equal(maxInFlight, 1);
    assert.deepEqual(calls.map((url) => new URL(url).pathname), ['/api/redirects', '/api/dns', '/api/hsts']);
    for (const url of calls) {
        assert.doesNotMatch(url, /\/api\?url=/);
        assert.equal(new URL(url).searchParams.get('url'), TARGET);
    }
    assert.deepEqual(findings.map((finding) => finding.dedupe_key), [
        'web-check:redirects:observed',
        'web-check:dns:observed',
        'web-check:hsts:observed',
    ]);
});
test('タイムアウトは未確認になる（signal を無視して固まる取得でも打ち切る）', async () => {
    const { bridge } = bridgeWith(() => new Promise(() => undefined), { timeoutMs: 20 });
    const started = Date.now();
    const finding = await bridge.fetchCheck('ssl', TARGET);
    assert.ok(Date.now() - started < 1000);
    assert.equal(finding.confidence, '未確認');
    assert.match(finding.evidence, /timed out after 20 ms/);
});
test('取得失敗（fetchJson が投げる）は未確認になる', async () => {
    const { bridge } = bridgeWith(() => Promise.reject(new Error('connect ECONNREFUSED 127.0.0.1:3000')));
    const finding = await bridge.fetchCheck('dns', TARGET);
    assert.equal(finding.confidence, '未確認');
    assert.match(finding.evidence, /request failed: connect ECONNREFUSED/);
});
test('異形ペイロードは未確認になる（配列・未知の形・必須欄欠落）', async () => {
    const asArray = bridgeWith(() => Promise.resolve(['not', 'an', 'object'])).bridge;
    const arrayFinding = await asArray.fetchCheck('dns', TARGET);
    assert.equal(arrayFinding.confidence, '未確認');
    assert.match(arrayFinding.evidence, /invalid payload: expected JSON object, got array/);
    const missing = bridgeWith(() => Promise.resolve({ unexpected: true })).bridge;
    const missingFinding = await missing.fetchCheck('dns', TARGET);
    assert.equal(missingFinding.confidence, '未確認');
    assert.match(missingFinding.evidence, /invalid payload shape for dns check/);
});
test('breaches-local-filter: /api/breaches を呼び、対象ドメインで再フィルタする', async () => {
    const { calls, bridge } = bridgeWith(() => Promise.resolve({
        domain: 'example.com',
        breaches: [
            { name: 'FooBreach', title: 'Foo', domain: 'example.com', date: '2020-01-01', accounts: 10, exposed: [], verified: true },
            { name: 'SubBreach', title: 'Sub', domain: 'sub.example.com', date: '2021-01-01', accounts: 5, exposed: [], verified: true },
            { name: 'OtherBreach', title: 'Other', domain: 'other.example.net', date: '2022-01-01', accounts: 7, exposed: [], verified: true },
        ],
    }));
    const finding = await bridge.fetchCheck('breaches-local-filter', TARGET);
    assert.deepEqual(calls, [
        `http://127.0.0.1:3000/api/breaches?url=${encodeURIComponent(TARGET)}`,
    ]);
    assert.equal(finding.severity, 'medium');
    assert.equal(finding.confidence, '推定');
    assert.match(finding.evidence, /breaches=2 totalReturned=3/);
    assert.match(finding.evidence, /FooBreach/);
    assert.match(finding.evidence, /SubBreach/);
    assert.doesNotMatch(finding.evidence, /OtherBreach/);
    assert.equal(bridge.endpointFor('breaches-local-filter', TARGET), `http://127.0.0.1:3000/api/breaches?url=${encodeURIComponent(TARGET)}`);
});
test('http-security: false のヘッダーは欠落として明示し、観測済みにする', async () => {
    const { bridge } = bridgeWith(() => Promise.resolve({
        contentSecurityPolicy: false,
        strictTransportPolicy: 'max-age=63072000',
        xContentTypeOptions: 'nosniff',
    }));
    const finding = await bridge.fetchCheck('http-security', TARGET);
    assert.equal(finding.confidence, '確認済み');
    assert.equal(finding.severity, 'medium');
    assert.match(finding.evidence, /Content-Security-Policy/);
    assert.doesNotMatch(finding.evidence, /Strict-Transport-Security/);
});
test('宛先と注入の検証: ループバック以外・注入なし・空の対象を拒否する', async () => {
    assert.throws(() => createWebCheckBridge({ fetchJson: () => Promise.resolve({}), baseUrl: 'https://example.com:3001' }), TypeError);
    assert.throws(() => {
        createBridgeUnchecked({});
    }, TypeError);
    assert.throws(() => createWebCheckBridge({ fetchJson: () => Promise.resolve({}), timeoutMs: 0 }), TypeError);
    const { calls, bridge } = bridgeWith(() => Promise.resolve({}));
    await assert.rejects(() => bridge.fetchCheck('dns', '  '), TypeError);
    assert.deepEqual(calls, []);
    assert.equal(webCheckEndpointFor('caa-records', 'example.com', 'http://localhost:3001/'), 'http://localhost:3001/api/caa-records?url=example.com');
});
test('純粋変換: mapWebCheckPayload は取得なしに成功・未確認を切り替える', () => {
    const observed = mapWebCheckPayload('robots-txt', TARGET, {
        robots: [{ lbl: 'User-agent', val: '*' }, { lbl: 'Disallow', val: '/admin' }],
        llmsTxt: false,
    }, { mode: 'public' });
    assert.equal(observed.confidence, '確認済み');
    assert.equal(observed.mode, 'public');
    assert.match(observed.evidence, /rules=2/);
    const sslGood = mapWebCheckPayload('ssl', TARGET, {
        subject: { CN: 'example.com' },
        isValid: true,
        authError: null,
        valid_to: 'Jan  1 00:00:00 2027 GMT',
    });
    assert.equal(sslGood.severity, 'info');
    assert.match(sslGood.evidence, /CN=example\.com/);
    const sslBad = mapWebCheckPayload('ssl', TARGET, {
        subject: { CN: 'example.com' },
        isValid: false,
        authError: 'self-signed certificate',
    });
    assert.equal(sslBad.severity, 'high');
    const skipped = mapWebCheckPayload('mixed-content', TARGET, {
        skipped: 'Page is not HTML, so has no resources to check',
    });
    assert.equal(skipped.confidence, '未確認');
    assert.match(skipped.evidence, /not HTML/);
});
test('breaches-local-filter: ドメインの大文字小文字の違いで落とさない（N3a）', () => {
    const finding = mapWebCheckPayload('breaches-local-filter', TARGET, {
        domain: 'Example.COM',
        breaches: [
            { name: 'LowerBreach', title: 'Lower', domain: 'example.com', date: '2020-01-01', accounts: 10, exposed: [], verified: true },
            { name: 'UpperBreach', title: 'Upper', domain: 'EXAMPLE.COM', date: '2020-01-01', accounts: 10, exposed: [], verified: true },
            { name: 'SubBreach', title: 'Sub', domain: 'Sub.Example.Com', date: '2021-01-01', accounts: 5, exposed: [], verified: true },
            { name: 'DotBreach', title: 'Dot', domain: 'sub.example.com.', date: '2021-01-01', accounts: 5, exposed: [], verified: true },
            { name: 'SuffixBreach', title: 'Suffix', domain: 'notexample.com', date: '2022-01-01', accounts: 7, exposed: [], verified: true },
            { name: 'EvilBreach', title: 'Evil', domain: 'example.com.evil.com', date: '2022-01-01', accounts: 7, exposed: [], verified: true },
            { name: 'OtherBreach', title: 'Other', domain: 'other.example.net', date: '2022-01-01', accounts: 7, exposed: [], verified: true },
        ],
    });
    assert.equal(finding.severity, 'medium');
    assert.equal(finding.confidence, '推定');
    assert.match(finding.evidence, /breaches=4 totalReturned=7/);
    assert.match(finding.evidence, /LowerBreach/);
    assert.match(finding.evidence, /UpperBreach/);
    assert.match(finding.evidence, /SubBreach/);
    assert.match(finding.evidence, /DotBreach/);
    assert.doesNotMatch(finding.evidence, /SuffixBreach/);
    assert.doesNotMatch(finding.evidence, /EvilBreach/);
    assert.doesNotMatch(finding.evidence, /OtherBreach/);
    assert.doesNotMatch(finding.title, /No known breaches/);
    const probe = mapWebCheckPayload('breaches-local-filter', TARGET, {
        domain: 'Example.COM',
        breaches: [
            { name: 'LowerBreach', title: 'Lower', domain: 'example.com', date: '2020-01-01', accounts: 10, exposed: [], verified: true },
            { name: 'UpperBreach', title: 'Upper', domain: 'EXAMPLE.COM', date: '2020-01-01', accounts: 10, exposed: [], verified: true },
        ],
    });
    assert.match(probe.evidence, /breaches=2 totalReturned=2/);
    assert.equal(probe.severity, 'medium');
});
test('timeoutMs は正の整数だけを受け付ける（0.5 が 0 に切り下がらない）（N3b）', () => {
    for (const timeoutMs of [0.5, 0.9, 1.5, 0, -1, NaN, Infinity, -Infinity]) {
        assert.throws(() => createWebCheckBridge({ fetchJson: () => Promise.resolve({}), timeoutMs }), TypeError, `timeoutMs=${String(timeoutMs)} should be rejected`);
        assert.throws(() => createWebCheckBridge({ fetchJson: () => Promise.resolve({}), timeoutMs }), /timeoutMs must be a positive finite integer/, `timeoutMs=${String(timeoutMs)} message`);
    }
    assert.equal(createWebCheckBridge({ fetchJson: () => Promise.resolve({}) }).timeoutMs, 20000);
    assert.equal(createWebCheckBridge({ fetchJson: () => Promise.resolve({}), timeoutMs: 1 }).timeoutMs, 1);
    assert.equal(createWebCheckBridge({ fetchJson: () => Promise.resolve({}), timeoutMs: 20 }).timeoutMs, 20);
});
