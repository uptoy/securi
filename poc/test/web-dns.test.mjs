import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ancestorNames, classifyDnsError, inspectPublicDns } from '../src/web-dns.mjs';

const HOST = 'www.shop.example';
const error = (code) => Object.assign(new Error('DNS error'), code === undefined ? {} : { code });

function answer(value) {
  if (value === undefined) throw error('ENODATA');
  if (value instanceof Error) throw value;
  return value;
}

function fakeResolver({ mx = {}, caa = {}, a = {}, aaaa = {}, cname = {}, ns = {} }, queries = []) {
  return () => ({
    cancel() {},
    async resolveMx(name) {
      queries.push(['MX', name]);
      return answer(mx[name]);
    },
    async resolveCaa(name) {
      queries.push(['CAA', name]);
      return answer(caa[name]);
    },
    async resolve4(name) {
      queries.push(['A', name]);
      return answer(a[name]);
    },
    async resolve6(name) {
      queries.push(['AAAA', name]);
      return answer(aaaa[name]);
    },
    async resolveCname(name) {
      queries.push(['CNAME', name]);
      return answer(cname[name]);
    },
    async resolveNs(name) {
      queries.push(['NS', name]);
      return answer(ns[name]);
    },
  });
}

const rows = (checks) => checks.map(({ id, status, observedValue }) => [id, status, observedValue]);

test('DNS inventory queries MX, CAA, A, AAAA, CNAME and NS for the registered name and reports counts without raw values', async () => {
  const queries = [];
  const checks = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
    mx: { [`${HOST}.`]: [{ priority: 10, exchange: 'mx1.private.example' }, { priority: 20, exchange: 'mx2.private.example' }] },
    caa: { [`${HOST}.`]: [{ critical: 0, issue: 'ca.private.example' }, { critical: 0, iodef: 'mailto:pki@private.example' }] },
    a: { [`${HOST}.`]: ['203.0.113.10', '203.0.113.11'] },
    aaaa: { [`${HOST}.`]: ['2001:db8::1'] },
    cname: { [`${HOST}.`]: ['alias.private.example'] },
    ns: { [`${HOST}.`]: ['ns1.private.example', 'ns2.private.example'] },
  }, queries) });
  assert.deepEqual(queries, [
    ['MX', `${HOST}.`], ['CAA', `${HOST}.`],
    ['A', `${HOST}.`], ['AAAA', `${HOST}.`], ['CNAME', `${HOST}.`], ['NS', `${HOST}.`],
  ]);
  assert.deepEqual(rows(checks), [
    ['dns-mx', 'observed', 'MX 2 件'],
    ['dns-caa', 'observed', 'CAA 2 件（issue 1・iodef 1）'],
    ['dns-a', 'observed', 'A 2 件'],
    ['dns-aaaa', 'observed', 'AAAA 1 件'],
    ['dns-cname', 'observed', 'CNAME 1 件'],
    ['dns-ns', 'observed', 'NS 2 件'],
    ['dns-dnssec', 'unverified', '未確認（照会していません）'],
  ]);
  assert.ok(checks.every((check) => check.category === 'dns' && check.scoreable === false && check.source && check.criterion));
  assert.doesNotMatch(JSON.stringify(checks), /private\.example|pki@|203\.0\.113|2001:db8/);
  const inventory = checks.filter((check) => ['dns-a', 'dns-aaaa', 'dns-cname', 'dns-ns'].includes(check.id));
  assert.ok(inventory.every((check) => typeof check.observedAt === 'string'
    && new Date(check.observedAt).toISOString() === check.observedAt));
  assert.equal(new Set(inventory.map((check) => check.observedAt)).size, 1, 'one observation time for the batch');
  assert.deepEqual(inventory.map((check) => check.field), [`${HOST}. A`, `${HOST}. AAAA`, `${HOST}. CNAME`, `${HOST}. NS`]);
});

test('Node no-record codes mean absence; every other DNS error is a failure, never a zero count', async () => {
  for (const code of ['ENODATA', 'ENOTFOUND']) assert.equal(classifyDnsError(error(code)), 'no-record');
  for (const code of ['ESERVFAIL', 'ETIMEOUT', 'EREFUSED', 'ECONNREFUSED', 'ECANCELLED', 'EBADRESP', 'SERVFAIL', undefined]) {
    assert.equal(classifyDnsError(error(code)), 'failed', String(code));
  }
  assert.equal(classifyDnsError(null), 'failed');

  const failed = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
    mx: { [`${HOST}.`]: error('ETIMEOUT') }, caa: { [`${HOST}.`]: error('ESERVFAIL') },
    a: { [`${HOST}.`]: error('ETIMEOUT') }, aaaa: { [`${HOST}.`]: error('ESERVFAIL') },
    cname: { [`${HOST}.`]: error('EREFUSED') }, ns: { [`${HOST}.`]: error('EBADRESP') },
  }) });
  assert.deepEqual(rows(failed).slice(0, 6), [
    ['dns-mx', 'unverified', 'DNS 応答を確認できず'], ['dns-caa', 'unverified', 'DNS 応答を確認できず'],
    ['dns-a', 'unverified', 'DNS 応答を確認できず'], ['dns-aaaa', 'unverified', 'DNS 応答を確認できず'],
    ['dns-cname', 'unverified', 'DNS 応答を確認できず'], ['dns-ns', 'unverified', 'DNS 応答を確認できず'],
  ]);
  assert.ok(failed.slice(2, 6).every((check) => typeof check.observedAt === 'string'), 'failures stay unverified with an observation time, never a zero count');
  const absent = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
    mx: { [`${HOST}.`]: error('ENOTFOUND') }, caa: { [`${HOST}.`]: error('ENOTFOUND'), 'shop.example.': [] },
  }) });
  assert.deepEqual(rows(absent).slice(0, 2), [['dns-mx', 'observed', 'MX 0 件'], ['dns-caa', 'missing', 'CAA なし']]);
  assert.equal(absent[1].priority, 'P3');
  assert.deepEqual(rows(absent).slice(2, 6), [
    ['dns-a', 'observed', 'A 0 件'], ['dns-aaaa', 'observed', 'AAAA 0 件'],
    ['dns-cname', 'observed', 'CNAME 0 件'], ['dns-ns', 'observed', 'NS 0 件'],
  ]);
});

test('CAA climbs to the closest non-empty parent set, stops before the TLD, and a failed level is not absence', async () => {
  const queries = [];
  const inherited = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
    caa: { 'shop.example.': [{ critical: 0, issue: 'ca.private.example' }] },
  }, queries) });
  assert.deepEqual(queries.filter(([type]) => type === 'CAA'), [['CAA', `${HOST}.`], ['CAA', 'shop.example.']]);
  assert.equal(inherited[1].status, 'observed');
  assert.match(inherited[1].observedValue, /適用元 shop\.example\./);
  assert.match(inherited[1].evidence, /親ドメイン/);

  const none = [];
  const missing = await inspectPublicDns(HOST, { makeResolver: fakeResolver({}, none) });
  assert.equal(missing[1].status, 'missing');
  assert.ok(!none.some(([, name]) => name === 'example.'), 'the TLD is never queried');
  assert.match(missing[1].evidence, /TLD は照会していません/);

  const interrupted = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
    caa: { 'shop.example.': error('ETIMEOUT') },
  }) });
  assert.equal(interrupted[1].status, 'unverified');
  assert.match(interrupted[1].evidence, /shop\.example\./);
  assert.deepEqual(ancestorNames('a.b.example'), ['a.b.example', 'b.example']);
});

test('CAA sets without issue tags or with an unknown critical tag need review', async () => {
  const onlyReport = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
    caa: { [`${HOST}.`]: [{ critical: 0, iodef: 'mailto:pki@private.example' }] },
  }) });
  assert.deepEqual(rows(onlyReport)[1], ['dns-caa', 'review', 'CAA 1 件（iodef 1）']);
  assert.match(onlyReport[1].evidence, /限定していません/);
  const onlyWildcard = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
    caa: { [`${HOST}.`]: [{ critical: 0, issuewild: 'ca.private.example' }] },
  }) });
  assert.deepEqual(rows(onlyWildcard)[1], ['dns-caa', 'review', 'CAA 1 件（issuewild 1）']);
  assert.match(onlyWildcard[1].evidence, /ワイルドカード証明書専用/);
  assert.doesNotMatch(JSON.stringify(onlyWildcard), /ca\.private/);
  const critical = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
    caa: { [`${HOST}.`]: [{ critical: 128, tbs: 'private-value' }, { critical: 0, issue: 'ca.private.example' }] },
  }) });
  assert.deepEqual(rows(critical)[1], ['dns-caa', 'review', 'CAA 2 件（その他 1・issue 1）']);
  assert.doesNotMatch(JSON.stringify(critical), /private/);
});

test('Null MX is recognised for either root spelling, and a mixed Null MX needs review', async () => {
  for (const exchange of ['', '.']) {
    const checks = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
      mx: { [`${HOST}.`]: [{ priority: 0, exchange }] },
    }) });
    assert.deepEqual(rows(checks)[0], ['dns-mx', 'observed', 'Null MX（メールを受信しない宣言）']);
  }
  const mixed = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
    mx: { [`${HOST}.`]: [{ priority: 0, exchange: '' }, { priority: 10, exchange: 'mx.private.example' }] },
  }) });
  assert.equal(mixed[0].status, 'review');
});

test('DNSSEC is an explicit unverified, unscored row and never triggers a query', async () => {
  const methods = [];
  const checks = await inspectPublicDns(HOST, { makeResolver: () => new Proxy({}, {
    get(_, property) {
      if (property === 'then') return undefined;
      methods.push(property);
      return async () => [];
    },
  }) });
  assert.deepEqual([...new Set(methods)].sort(), ['resolve4', 'resolve6', 'resolveCaa', 'resolveCname', 'resolveMx', 'resolveNs']);
  const dnssec = checks.find((check) => check.id === 'dns-dnssec');
  assert.equal(dnssec.status, 'unverified');
  assert.equal(dnssec.scoreable, false);
  assert.match(dnssec.evidence, /設定なしとは判定しません/);
  assert.match(dnssec.verify, /dig \+dnssec/);
});

test('a shared DNS deadline cancels pending queries without losing completed observations', async () => {
  let canceled = 0;
  const checks = await inspectPublicDns(HOST, {
    timeoutMs: 5,
    makeResolver: () => ({
      async resolveMx() { return [{ priority: 10, exchange: 'mx.shop.example' }]; },
      resolveCaa() { return new Promise(() => {}); },
      async resolve4() { return ['203.0.113.10']; },
      async resolve6() { return []; },
      async resolveCname() { return []; },
      async resolveNs() { return ['ns1.shop.example']; },
      cancel() { canceled += 1; },
    }),
  });
  assert.equal(canceled, 1);
  assert.deepEqual(checks.map(({ status }) => status), ['observed', 'unverified', 'observed', 'observed', 'observed', 'observed', 'unverified']);
  assert.ok(checks.slice(2, 6).every((check) => typeof check.observedAt === 'string'));
});

test('DNSSEC distinguishes a validated denial from an authenticated address and a resolver failure', async () => {
  for (const [value, status, message] of [
    ['secure', 'observed', /署名を検証済み/],
    ['secure-denial', 'observed', /A レコードがない応答を検証済み/],
    ['unsigned-denial', 'review', /A レコードがない応答に署名の保護なし/],
    ['error', 'unverified', /検証結果を取得できず/],
  ]) {
    const checks = await inspectPublicDns(HOST, {
      makeResolver: fakeResolver({}),
      validateDnssec: async (name) => {
        assert.equal(name, `${HOST}.`);
        return value;
      },
    });
    const dnssec = checks.find(check => check.id === 'dns-dnssec');
    assert.equal(dnssec.status, status);
    assert.match(dnssec.observedValue, message);
    assert.equal(dnssec.scoreable, false);
  }
});

test('resolver setup failures leave every record type unverified', async () => {
  const checks = await inspectPublicDns(HOST, { makeResolver() { throw new Error('internal diagnostic'); } });
  assert.deepEqual(checks.map(({ status }) => status), ['unverified', 'unverified', 'unverified', 'unverified', 'unverified', 'unverified', 'unverified']);
  assert.ok(checks.slice(2, 6).every((check) => typeof check.observedAt === 'string'));
  assert.doesNotMatch(JSON.stringify(checks), /internal diagnostic/);
});

test('DNS-01 rows query the exact host only, and a non-array answer is unverified rather than absent', async () => {
  const queries = [];
  const checks = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
    a: { [`${HOST}.`]: '203.0.113.99' },
    aaaa: { [`${HOST}.`]: error('ENOTFOUND') },
    cname: { [`${HOST}.`]: error('ESERVFAIL') },
    ns: { [`${HOST}.`]: ['ns1.private.example'] },
  }, queries) });
  const byId = Object.fromEntries(checks.map((check) => [check.id, check]));
  assert.equal(byId['dns-a'].status, 'unverified');
  assert.equal(byId['dns-aaaa'].status, 'observed');
  assert.equal(byId['dns-aaaa'].observedValue, 'AAAA 0 件');
  assert.equal(byId['dns-cname'].status, 'unverified');
  assert.equal(byId['dns-ns'].status, 'observed');
  assert.equal(byId['dns-ns'].observedValue, 'NS 1 件');
  for (const id of ['dns-a', 'dns-aaaa', 'dns-cname', 'dns-ns']) {
    assert.equal(byId[id].scoreable, false);
    assert.equal(byId[id].category, 'dns');
    assert.ok(typeof byId[id].observedAt === 'string' && byId[id].verify);
  }
  assert.deepEqual(queries.filter(([type]) => ['A', 'AAAA', 'CNAME', 'NS'].includes(type)), [
    ['A', `${HOST}.`], ['AAAA', `${HOST}.`], ['CNAME', `${HOST}.`], ['NS', `${HOST}.`],
  ]);
  assert.doesNotMatch(JSON.stringify(checks), /203\.0\.113\.99|ns1\.private/);
});

test('bad DNS input is rejected before resolver construction', async () => {
  let constructed = false;
  const makeResolver = () => { constructed = true; };
  for (const host of [`https://${HOST}`, `${HOST}.`, `${HOST}\n`, '_mx.example', 'shop..example', '127.0.0.1']) {
    await assert.rejects(inspectPublicDns(host, { makeResolver }));
  }
  await assert.rejects(inspectPublicDns(HOST, { makeResolver, timeoutMs: 5001 }));
  assert.equal(constructed, false);
});
