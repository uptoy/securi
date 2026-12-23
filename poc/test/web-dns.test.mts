import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ancestorNames, classifyDnsError, inspectPublicDns } from '../src/web-dns.mjs';
import type { DnsCheck } from '../src/web-dns.mjs';

const HOST = 'www.shop.example';

/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined<T>(value: T | undefined, label: string): T {
  if (value === undefined) assert.fail(`${label} must be defined`);
  return value;
}

/** 文字列のはずの値を表明付きで取り出す。 */
function requireString(value: unknown, label: string): string {
  if (typeof value !== 'string') assert.fail(`${label} must be a string`);
  return value;
}

function error(code: string | undefined): Error & { code?: string } {
  const result: Error & { code?: string } = Object.assign(new Error('DNS error'), code === undefined ? {} : { code });
  return result;
}

function answer(value: unknown): unknown {
  if (value === undefined) throw error('ENODATA');
  if (value instanceof Error) throw value;
  return value;
}

/** テスト用フェイクresolver（web-dns.mts の DnsResolverLike と同形）。 */
interface FakeDnsResolver {
  resolveMx(name: string): Promise<unknown>;
  resolveCaa(name: string): Promise<unknown>;
  resolve4(name: string): Promise<unknown>;
  resolve6(name: string): Promise<unknown>;
  resolveCname(name: string): Promise<unknown>;
  resolveNs(name: string): Promise<unknown>;
  cancel(): void;
}

interface FakeDnsMaps {
  readonly mx?: Readonly<Record<string, unknown>>;
  readonly caa?: Readonly<Record<string, unknown>>;
  readonly a?: Readonly<Record<string, unknown>>;
  readonly aaaa?: Readonly<Record<string, unknown>>;
  readonly cname?: Readonly<Record<string, unknown>>;
  readonly ns?: Readonly<Record<string, unknown>>;
}

type DnsQueryLog = [string, string][];

function fakeResolver(
  { mx = {}, caa = {}, a = {}, aaaa = {}, cname = {}, ns = {} }: FakeDnsMaps,
  queries: DnsQueryLog = [],
): () => FakeDnsResolver {
  return () => ({
    cancel(): void {},
    resolveMx(name: string): Promise<unknown> {
      queries.push(['MX', name]);
      return Promise.resolve().then(() => answer(mx[name]));
    },
    resolveCaa(name: string): Promise<unknown> {
      queries.push(['CAA', name]);
      return Promise.resolve().then(() => answer(caa[name]));
    },
    resolve4(name: string): Promise<unknown> {
      queries.push(['A', name]);
      return Promise.resolve().then(() => answer(a[name]));
    },
    resolve6(name: string): Promise<unknown> {
      queries.push(['AAAA', name]);
      return Promise.resolve().then(() => answer(aaaa[name]));
    },
    resolveCname(name: string): Promise<unknown> {
      queries.push(['CNAME', name]);
      return Promise.resolve().then(() => answer(cname[name]));
    },
    resolveNs(name: string): Promise<unknown> {
      queries.push(['NS', name]);
      return Promise.resolve().then(() => answer(ns[name]));
    },
  });
}

const rows = (checks: readonly DnsCheck[]): (string | undefined)[][] => checks.map(({ id, status, observedValue }) => [id, status, observedValue]);

test('DNS inventory queries MX, CAA, A, AAAA, CNAME and NS for the registered name and reports counts without raw values', async () => {
  const queries: DnsQueryLog = [];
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
  assert.ok(checks.every((check) => check.category === 'dns' && check.scoreable === false && Boolean(check['source']) && Boolean(check['criterion'])));
  assert.doesNotMatch(JSON.stringify(checks), /private\.example|pki@|203\.0\.113|2001:db8/);
  const inventory = checks.filter((check) => ['dns-a', 'dns-aaaa', 'dns-cname', 'dns-ns'].includes(check.id));
  assert.ok(inventory.every((check) => typeof check.observedAt === 'string'
    && new Date(check.observedAt).toISOString() === check.observedAt));
  assert.equal(new Set(inventory.map((check) => check.observedAt)).size, 1, 'one observation time for the batch');
  assert.deepEqual(inventory.map((check) => check['field']), [`${HOST}. A`, `${HOST}. AAAA`, `${HOST}. CNAME`, `${HOST}. NS`]);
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
  assert.equal(requireDefined(absent[1], 'absent CAA row').priority, 'P3');
  assert.deepEqual(rows(absent).slice(2, 6), [
    ['dns-a', 'observed', 'A 0 件'], ['dns-aaaa', 'observed', 'AAAA 0 件'],
    ['dns-cname', 'observed', 'CNAME 0 件'], ['dns-ns', 'observed', 'NS 0 件'],
  ]);
});

test('CAA climbs to the closest non-empty parent set, stops before the TLD, and a failed level is not absence', async () => {
  const queries: DnsQueryLog = [];
  const inherited = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
    caa: { 'shop.example.': [{ critical: 0, issue: 'ca.private.example' }] },
  }, queries) });
  assert.deepEqual(queries.filter(([type]) => type === 'CAA'), [['CAA', `${HOST}.`], ['CAA', 'shop.example.']]);
  const inheritedCaa = requireDefined(inherited[1], 'inherited CAA row');
  assert.equal(inheritedCaa.status, 'observed');
  assert.match(inheritedCaa.observedValue, /適用元 shop\.example\./);
  assert.match(inheritedCaa.evidence, /親ドメイン/);

  const none: DnsQueryLog = [];
  const missing = await inspectPublicDns(HOST, { makeResolver: fakeResolver({}, none) });
  const missingCaa = requireDefined(missing[1], 'missing CAA row');
  assert.equal(missingCaa.status, 'missing');
  assert.ok(!none.some(([, name]) => name === 'example.'), 'the TLD is never queried');
  assert.match(missingCaa.evidence, /TLD は照会していません/);

  const interrupted = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
    caa: { 'shop.example.': error('ETIMEOUT') },
  }) });
  const interruptedCaa = requireDefined(interrupted[1], 'interrupted CAA row');
  assert.equal(interruptedCaa.status, 'unverified');
  assert.match(interruptedCaa.evidence, /shop\.example\./);
  assert.deepEqual(ancestorNames('a.b.example'), ['a.b.example', 'b.example']);
});

test('CAA sets without issue tags or with an unknown critical tag need review', async () => {
  const onlyReport = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
    caa: { [`${HOST}.`]: [{ critical: 0, iodef: 'mailto:pki@private.example' }] },
  }) });
  assert.deepEqual(rows(onlyReport)[1], ['dns-caa', 'review', 'CAA 1 件（iodef 1）']);
  assert.match(requireDefined(onlyReport[1], 'iodef-only CAA row').evidence, /限定していません/);
  const onlyWildcard = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
    caa: { [`${HOST}.`]: [{ critical: 0, issuewild: 'ca.private.example' }] },
  }) });
  assert.deepEqual(rows(onlyWildcard)[1], ['dns-caa', 'review', 'CAA 1 件（issuewild 1）']);
  assert.match(requireDefined(onlyWildcard[1], 'issuewild-only CAA row').evidence, /ワイルドカード証明書専用/);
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
  assert.equal(requireDefined(mixed[0], 'mixed Null MX row').status, 'review');
});

test('DNSSEC is an explicit unverified, unscored row and never triggers a query', async () => {
  const methods: string[] = [];
  const checks = await inspectPublicDns(HOST, { makeResolver: () => {
    const base: FakeDnsResolver = {
      cancel(): void {},
      resolveMx(): Promise<unknown[]> { return Promise.resolve([]); },
      resolveCaa(): Promise<unknown[]> { return Promise.resolve([]); },
      resolve4(): Promise<unknown[]> { return Promise.resolve([]); },
      resolve6(): Promise<unknown[]> { return Promise.resolve([]); },
      resolveCname(): Promise<unknown[]> { return Promise.resolve([]); },
      resolveNs(): Promise<unknown[]> { return Promise.resolve([]); },
    };
    return new Proxy<FakeDnsResolver>(base, {
      get(target, property, receiver) {
        if (property === 'then') return undefined;
        methods.push(String(property));
        const value: unknown = Reflect.get(target, property, receiver);
        return value;
      },
    });
  } });
  assert.deepEqual([...new Set(methods)].sort(), ['resolve4', 'resolve6', 'resolveCaa', 'resolveCname', 'resolveMx', 'resolveNs']);
  const dnssec = requireDefined(checks.find((check) => check.id === 'dns-dnssec'), 'dnssec row');
  assert.equal(dnssec.status, 'unverified');
  assert.equal(dnssec.scoreable, false);
  assert.match(dnssec.evidence, /設定なしとは判定しません/);
  assert.match(requireString(dnssec['verify'], 'dnssec verify'), /dig \+dnssec/);
});

test('a shared DNS deadline cancels pending queries without losing completed observations', async () => {
  let canceled = 0;
  const checks = await inspectPublicDns(HOST, {
    timeoutMs: 5,
    makeResolver: () => ({
      resolveMx() { return Promise.resolve([{ priority: 10, exchange: 'mx.shop.example' }]); },
      resolveCaa() { return new Promise(() => {}); },
      resolve4() { return Promise.resolve(['203.0.113.10']); },
      resolve6() { return Promise.resolve([]); },
      resolveCname() { return Promise.resolve([]); },
      resolveNs() { return Promise.resolve(['ns1.shop.example']); },
      cancel() { canceled += 1; },
    }),
  });
  assert.equal(canceled, 1);
  assert.deepEqual(checks.map(({ status }) => status), ['observed', 'unverified', 'observed', 'observed', 'observed', 'observed', 'unverified']);
  assert.ok(checks.slice(2, 6).every((check) => typeof check.observedAt === 'string'));
});

test('DNSSEC distinguishes a validated denial from an authenticated address and a resolver failure', async () => {
  const cases: readonly (readonly [string, string, RegExp])[] = [
    ['secure', 'observed', /署名を検証済み/],
    ['secure-denial', 'observed', /A レコードがない応答を検証済み/],
    ['unsigned-denial', 'review', /A レコードがない応答に署名の保護なし/],
    ['error', 'unverified', /検証結果を取得できず/],
  ];
  for (const [value, status, message] of cases) {
    const checks = await inspectPublicDns(HOST, {
      makeResolver: fakeResolver({}),
      validateDnssec: (name) => {
        assert.equal(name, `${HOST}.`);
        return Promise.resolve(value);
      },
    });
    const dnssec = requireDefined(checks.find(check => check.id === 'dns-dnssec'), 'dnssec row');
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
  const queries: DnsQueryLog = [];
  const checks = await inspectPublicDns(HOST, { makeResolver: fakeResolver({
    a: { [`${HOST}.`]: '203.0.113.99' },
    aaaa: { [`${HOST}.`]: error('ENOTFOUND') },
    cname: { [`${HOST}.`]: error('ESERVFAIL') },
    ns: { [`${HOST}.`]: ['ns1.private.example'] },
  }, queries) });
  const byId: Readonly<Record<string, DnsCheck>> = Object.fromEntries(checks.map((check) => [check.id, check]));
  assert.equal(requireDefined(byId['dns-a'], 'dns-a row').status, 'unverified');
  const dnsAaaa = requireDefined(byId['dns-aaaa'], 'dns-aaaa row');
  assert.equal(dnsAaaa.status, 'observed');
  assert.equal(dnsAaaa.observedValue, 'AAAA 0 件');
  assert.equal(requireDefined(byId['dns-cname'], 'dns-cname row').status, 'unverified');
  const dnsNs = requireDefined(byId['dns-ns'], 'dns-ns row');
  assert.equal(dnsNs.status, 'observed');
  assert.equal(dnsNs.observedValue, 'NS 1 件');
  for (const id of ['dns-a', 'dns-aaaa', 'dns-cname', 'dns-ns']) {
    const rowForId = requireDefined(byId[id], `${id} row`);
    assert.equal(rowForId.scoreable, false);
    assert.equal(rowForId.category, 'dns');
    assert.ok(typeof rowForId.observedAt === 'string' && Boolean(rowForId['verify']));
  }
  assert.deepEqual(queries.filter(([type]) => ['A', 'AAAA', 'CNAME', 'NS'].includes(type)), [
    ['A', `${HOST}.`], ['AAAA', `${HOST}.`], ['CNAME', `${HOST}.`], ['NS', `${HOST}.`],
  ]);
  assert.doesNotMatch(JSON.stringify(checks), /203\.0\.113\.99|ns1\.private/);
});

test('bad DNS input is rejected before resolver construction', async () => {
  let constructed = false;
  const makeResolver = (): FakeDnsResolver => { constructed = true; throw new Error('makeResolver must not be called for bad input'); };
  for (const host of [`https://${HOST}`, `${HOST}.`, `${HOST}\n`, '_mx.example', 'shop..example', '127.0.0.1']) {
    await assert.rejects(inspectPublicDns(host, { makeResolver }));
  }
  await assert.rejects(inspectPublicDns(HOST, { makeResolver, timeoutMs: 5001 }));
  assert.equal(constructed, false);
});
