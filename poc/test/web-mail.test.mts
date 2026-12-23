import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { dmarcSearchNames, inspectMailDns, validateDkimSelectors } from '../src/web-mail.mjs';
import type { MailCheck } from '../src/web-mail.mjs';

const HOST = 'shop.example';
const DNS = HOST + '.';
const dmarcName = '_dmarc.' + DNS;
const dkimName = 'mail1._domainkey.' + DNS;
const SUB = 'www.shop.example';
const error = (code: string): Error => Object.assign(new Error('DNS error'), { code });
// テスト中に生成した公開鍵だけを使う（秘密鍵は保存しない）。
const rsaKey = (bits: number): string => generateKeyPairSync('rsa', { modulusLength: bits }).publicKey
  .export({ type: 'spki', format: 'der' }).toString('base64');
const RSA_2048 = rsaKey(2048);
const RSA_1024 = rsaKey(1024);
const RSA_512 = rsaKey(512);

type DnsValue = string[][] | Error;
type DnsValues = Readonly<Record<string, DnsValue>>;

interface FakeResolver {
  cancel(): void;
  resolveTxt(name: string): Promise<string[][]>;
}

interface AuditCallOptions {
  readonly selectors?: unknown;
  readonly queries?: string[] | undefined;
}

function fakeResolver(values: DnsValues, queries: string[] = []): () => FakeResolver {
  return () => ({
    cancel() {},
    resolveTxt(name: string): Promise<string[][]> {
      queries.push(name);
      const value: DnsValue = values[name] ?? error('ENODATA');
      return value instanceof Error ? Promise.reject(value) : Promise.resolve(value);
    },
  });
}

const audit = (values: DnsValues, options: AuditCallOptions = {}, host: string = HOST): Promise<MailCheck[]> => inspectMailDns(host, { ...options, makeResolver: fakeResolver(values, options.queries) });

function byId(checks: readonly MailCheck[], id: string): MailCheck {
  const found: MailCheck | undefined = checks.find(check => check.id === id);
  if (found === undefined) assert.fail(`missing check: ${id}`);
  return found;
}

test('mail audit queries only absolute approved names and omits raw TXT data', async () => {
  const queries: string[] = [];
  const checks = await audit({
    [DNS]: [['v=spf1 include:private.example', ' ~all']],
    [dmarcName]: [['v=DMARC1; p=quarantine; rua=mailto:private@private.example']],
    [dkimName]: [['v=DKIM1; k=rsa; p=' + RSA_2048]],
  }, { selectors: ['mail1', 'mail1'], queries });
  assert.deepEqual(queries, [DNS, dmarcName, dkimName]);
  assert.deepEqual(checks.map(check => [check.id, check.status, check.observedValue]), [
    ['spf', 'observed', '~all'],
    ['dmarc', 'observed', 'p=quarantine / t=n'],
    ['dkim-1', 'observed', 'RSA 2048 ビットの公開鍵'],
  ]);
  assert.ok(checks.every(check => check.category === 'mail' && Boolean(check['source']) && Boolean(check['criterion']) && Boolean(check['verify'])));
  assert.match(byId(checks, 'dmarc').evidence, /集計報告（rua）の指定あり/);
  assert.doesNotMatch(JSON.stringify(checks), /private\.example/);
  assert.ok(!JSON.stringify(checks).includes(RSA_2048.slice(40, 80)), 'the published key is not echoed');
});

test('absence and DNS failure are distinct, and unspecified DKIM never causes an extra query', async () => {
  const queries: string[] = [];
  const checks = await audit({ [DNS]: error('ENOTFOUND'), [dmarcName]: error('ESERVFAIL') }, { queries });
  assert.deepEqual(queries, [DNS, dmarcName]);
  assert.deepEqual(checks.map(check => [check.id, check.status]), [
    ['spf', 'missing'], ['dmarc', 'unverified'], ['dkim', 'unverified'],
  ]);
  assert.equal(byId(checks, 'dkim').scoreable, false);
  assert.match(byId(checks, 'dkim').evidence, /設定なしとは扱いません/);
  for (const code of ['ETIMEOUT', 'EREFUSED', 'ECONNREFUSED', 'ECANCELLED', 'EBADRESP']) {
    assert.equal(byId(await audit({ [DNS]: error(code) }), 'spf').status, 'unverified', code);
  }
});

test('recognizes DMARC RFC 9989 p default and test mode; rejects duplicates and revoked DKIM', async () => {
  const checks = await audit({
    [DNS]: [['v=spf1 -all'], ['v=spf1 +all']],
    [dmarcName]: [['v=DMARC1; t=y;']],
    [dkimName]: [['v=DKIM1; p=']],
  }, { selectors: ['mail1'] });
  assert.deepEqual(checks.map(check => check.status), ['review', 'review', 'review']);
  assert.equal(byId(checks, 'spf').priority, 'P2');
  assert.match(byId(checks, 'dmarc').observedValue, /p=none（省略時の扱い）/);
  assert.match(byId(checks, 'dkim-1').observedValue, /失効/);
  const testing = await audit({ [DNS]: [['v=spf1 ~all']], [dmarcName]: [['v=DMARC1; p=quarantine; t=y']] });
  assert.deepEqual(testing.map(check => check.status), ['review', 'review', 'unverified']);
});

test('DMARC follows the RFC 9989 tree walk to a parent and applies sp, or p, to an existing subdomain', async () => {
  const queries: string[] = [];
  const sp = await audit({
    [`_dmarc.${DNS}`]: [['v=DMARC1; p=reject; sp=quarantine; rua=mailto:x@private.example']],
    [`${SUB}.`]: [['v=spf1 -all']],
  }, { queries }, SUB);
  assert.deepEqual(queries, [`${SUB}.`, `_dmarc.${SUB}.`, `_dmarc.${DNS}`]);
  const dmarc = byId(sp, 'dmarc');
  assert.deepEqual([dmarc.status, dmarc['field']], ['observed', '_dmarc.shop.example']);
  assert.match(dmarc.observedValue, /^shop\.example から継承：sp=quarantine \/ t=n$/);
  assert.doesNotMatch(JSON.stringify(sp), /private\.example/);

  const p = byId(await audit({ [`_dmarc.${DNS}`]: [['v=DMARC1; p=reject']] }, {}, SUB), 'dmarc');
  assert.equal(p.status, 'observed');
  assert.match(p.observedValue, /p=reject（sp なし）/);
  const relaxed = byId(await audit({ [`_dmarc.${DNS}`]: [['v=DMARC1; p=reject; sp=none']] }, {}, SUB), 'dmarc');
  assert.equal(relaxed.status, 'review');

  assert.deepEqual(dmarcSearchNames('a.b.c.d.e.f.g.h.example'), [
    'a.b.c.d.e.f.g.h.example', 'c.d.e.f.g.h.example', 'd.e.f.g.h.example', 'e.f.g.h.example', 'f.g.h.example',
    'g.h.example', 'h.example',
  ]);
});

test('a DMARC walk stops at a failed level, and no record up to the registrable name is missing', async () => {
  const queries: string[] = [];
  const failed = await audit({
    [`_dmarc.${SUB}.`]: error('ENODATA'), [`_dmarc.${DNS}`]: error('ETIMEOUT'), [`${SUB}.`]: [['v=spf1 ~all']],
  }, { queries }, SUB);
  assert.equal(byId(failed, 'dmarc').status, 'unverified');
  assert.equal(byId(failed, 'dmarc')['field'], '_dmarc.shop.example');
  assert.equal(byId(failed, 'spf').status, 'unverified', '~all cannot be graded without the DMARC policy');

  const none: string[] = [];
  const missing = await audit({}, { queries: none }, SUB);
  assert.equal(byId(missing, 'dmarc').status, 'missing');
  assert.ok(!none.includes('_dmarc.example.'), 'the TLD policy is never queried');
  assert.match(byId(missing, 'dmarc').evidence, /_dmarc\.www\.shop\.example → _dmarc\.shop\.example/);

  const duplicated = await audit({ [dmarcName]: [['v=DMARC1; p=reject'], ['v=DMARC1; p=none']] });
  assert.deepEqual([byId(duplicated, 'dmarc').status, byId(duplicated, 'dmarc').priority], ['review', 'P2']);
});

test('DMARC does not select a closer unmarked parent before completing the organization walk', async () => {
  const host = 'a.mail.shop.example';
  const parent = '_dmarc.mail.shop.example.';
  const root = '_dmarc.shop.example.';
  const inspect = async (closer: string, upper: string | Error): Promise<MailCheck> => byId(await audit({
    [parent]: [[closer]], [root]: upper instanceof Error ? upper : [[upper]],
  }, {}, host), 'dmarc');
  const shortest = await inspect('v=DMARC1; p=reject', 'v=DMARC1; p=none');
  assert.deepEqual([shortest.status, shortest['field']], ['review', '_dmarc.shop.example']);
  const marked = await inspect('v=DMARC1; p=reject; psd=n', error('ETIMEOUT'));
  assert.deepEqual([marked.status, marked['field']], ['observed', '_dmarc.mail.shop.example']);
  const belowPsd = await inspect('v=DMARC1; p=reject', 'v=DMARC1; p=none; psd=y');
  assert.deepEqual([belowPsd.status, belowPsd['field']], ['observed', '_dmarc.mail.shop.example']);
  const unresolved = await inspect('v=DMARC1; p=reject', error('ETIMEOUT'));
  assert.equal(unresolved.status, 'unverified');
});

test('DMARC tag names and policy values are case-insensitive, the version is exact, and pct or psd need review', async () => {
  const status = async (record: string, host: string = HOST, at: string = dmarcName): Promise<MailCheck> => byId(await audit({ [at]: [[record]] }, {}, host), 'dmarc');
  assert.equal((await status('v=DMARC1; P=Reject')).status, 'observed');
  assert.equal((await status('V=DMARC1; p=reject')).status, 'observed');
  assert.equal((await status('v=dmarc1; p=reject')).status, 'missing');
  assert.equal((await status('v=DMARC10; p=reject')).status, 'missing');
  const partial = await status('v=DMARC1; p=reject; pct=50');
  assert.equal(partial.status, 'review');
  assert.match(partial.observedValue, /pct=50/);
  assert.equal((await status('v=DMARC1; p=reject; p=none')).status, 'review');
  assert.match((await status('v=DMARC1; p=reject; t=y')).evidence, /reject を quarantine/);
  assert.equal((await status('v=DMARC1; p=reject; aspf=broken')).status, 'review');
  assert.equal((await status('v=DMARC1; p=reject; psd=bad')).status, 'review');
  assert.equal((await status('v=DMARC1; p=reject; psd=y', SUB, `_dmarc.${DNS}`)).status, 'review');
  const inheritedNp = await status('v=DMARC1; p=reject; sp=reject; np=none', SUB, `_dmarc.${DNS}`);
  assert.equal(inheritedNp.status, 'unverified');
  assert.match(inheritedNp.observedValue, /sp=reject.*np=none/);
  assert.match(inheritedNp.evidence, /DNS 名の存在を確定していない/);
});

test('SPF redirect without all is unverified, and permerror patterns are flagged as P2', async () => {
  const spf = async (record: string): Promise<MailCheck> => byId(await audit({ [DNS]: [[record]], [dmarcName]: [['v=DMARC1; p=reject']] }), 'spf');
  const redirected = await spf('v=spf1 redirect=_spf.private.example');
  assert.deepEqual([redirected.status, redirected.observedValue], ['unverified', 'redirect のみ（all 指定なし）']);
  assert.doesNotMatch(JSON.stringify(redirected), /private/);
  const ignored = await spf('v=spf1 include:a.example redirect=_spf.example -all');
  assert.equal(ignored.status, 'observed');
  assert.match(ignored.evidence, /redirect は無視/);
  const elevenIncludes = Array.from({ length: 11 }, (_, index: number) => `include:i${String(index)}.example`).join(' ');
  assert.match((await spf(`v=spf1 ${elevenIncludes} -all`)).evidence, /可能性/);
  const afterAll = await spf(`v=spf1 -all ${elevenIncludes} redirect=_spf.example`);
  assert.equal(afterAll.status, 'observed');
  assert.match(afterAll.evidence, /項目 0 件/);
  for (const record of ['v=spf1 +all', 'v=spf1 inclde:a.example -all', 'v=spf1 ip4 -all',
    'v=spf1 ip4:192.0.2.1/33 -all', 'v=spf1 ip6:192.0.2.1 -all', 'v=spf1 ip6:fe80::1%eth0/64 -all',
    'v=spf1 a/999 -all', 'v=spf1 mx//129 -all', 'v=spf1 include:: -all',
    `v=spf1 ${elevenIncludes} -all`,
    'v=spf1 redirect=a.example redirect=b.example']) {
    const result = await spf(record);
    assert.deepEqual([result.status, result.priority], ['review', 'P2'], record);
  }
  assert.equal((await spf('v=spf1 mx')).status, 'review');
  assert.equal((await spf('v=spf1 ?all')).status, 'review');
  assert.equal((await spf(' v=spf1 -all')).status, 'missing', 'a record that does not begin with v=spf1 is discarded');
  assert.equal((await spf('v=spf1 a/24 mx:mail.example ip6:2001:db8::/32 -all')).status, 'observed');
  assert.equal((await spf('v=spf1 a:mail.example/32//128 mx//64 exists:%{ir}.spf.example -all')).status, 'observed');
});

test('a registered DKIM selector without a key is reviewed, never missing, and does not lower the score when another selector is valid', async () => {
  const both = await audit({
    [DNS]: [['v=spf1 -all']], [dmarcName]: [['v=DMARC1; p=reject']],
    ['mail2._domainkey.' + DNS]: [['v=DKIM1; p=' + RSA_2048]],
  }, { selectors: ['mail1', 'mail2'] });
  assert.ok(both.every(check => check.status !== 'missing'));
  const [old, current] = [byId(both, 'dkim-1'), byId(both, 'dkim-2')];
  assert.deepEqual([old.status, old.scoreable, current.status, current.scoreable], ['review', false, 'observed', undefined]);
  assert.match(old.evidence, /設定なしとは判定しません.*採点に含めません/);

  const alone = byId(await audit({}, { selectors: ['mail1'] }), 'dkim-1');
  assert.deepEqual([alone.status, alone.scoreable, alone.observedValue], ['review', undefined, '指定セレクタに TXT なし']);
  if (alone.recommendation === undefined) assert.fail('recommendation must be defined');
  assert.match(alone.recommendation, /s= と d=/);
  const wildcard = byId(await audit({ [dkimName]: [['v=spf1 -all']] }, { selectors: ['mail1'] }), 'dkim-1');
  assert.deepEqual([wildcard.status, wildcard.observedValue], ['review', 'DKIM の鍵レコードではない TXT のみ']);

  const outage = await audit({ [dkimName]: error('ETIMEOUT') }, { selectors: ['mail1', 'mail2'] });
  assert.deepEqual(outage.slice(2).map(check => [check.status, check.scoreable]), [['unverified', undefined], ['review', false]]);
});

test('DKIM key records are parsed: folded keys, test mode, weak hashes, RSA size, Ed25519 and malformed keys', async () => {
  const dkim = async (record: string | string[][]): Promise<MailCheck> => byId(await audit({ [dkimName]: Array.isArray(record) ? record : [[record]] }, { selectors: ['mail1'] }), 'dkim-1');
  const foldedParts: string[] | null = RSA_2048.match(/.{1,60}/g);
  if (foldedParts === null) assert.fail('RSA 2048 key must fold into parts');
  const folded = foldedParts.join(' ');
  assert.equal((await dkim(`v=DKIM1; k=rsa; p=${folded}`)).observedValue, 'RSA 2048 ビットの公開鍵');
  assert.equal((await dkim(`k=rsa; p=${RSA_2048}`)).status, 'observed', 'v is optional');
  for (const record of [`v=DKIM1; t=y; p=${RSA_2048}`, `v=DKIM1; h=sha1; p=${RSA_2048}`, `v=DKIM1; s=other; p=${RSA_2048}`,
    `v=DKIM1; p=${RSA_1024}`, `v=DKIM1; k=ed25519; p=${RSA_2048}`, 'v=DKIM1; p=@@@@', 'v=DKIM1; p=QUJDRA==',
    `v=DKIM1; p=${RSA_2048}; p=${RSA_2048}`, [[`v=DKIM1; p=${RSA_2048}`], [`v=DKIM1; p=${RSA_1024}`]]]) {
    assert.equal((await dkim(record)).status, 'review', String(record).slice(0, 24));
  }
  assert.equal((await dkim(`v=DKIM1; p=${RSA_1024}`)).observedValue, 'RSA 1024 ビットの公開鍵');
  assert.equal((await dkim(`v=DKIM1; p=${RSA_512}`)).priority, 'P2');
  assert.equal((await dkim(`v=DKIM1; k=ed25519; p=${randomBytes(32).toString('base64')}`)).observedValue, 'Ed25519 の公開鍵');
  const dangling = Buffer.alloc(32).toString('base64').replace(/=$/, 'A');
  assert.equal((await dkim(`v=DKIM1; k=ed25519; p=${dangling.slice(0, -2)}B=`)).status, 'review');
  assert.equal((await dkim(`p=${RSA_2048}; v=DKIM1`)).observedValue, 'DKIM の鍵レコードではない TXT のみ', 'v must come first');
});

test('expired DNS queries cancel once and resolve as unverified', async () => {
  let canceled = 0;
  const checks = await inspectMailDns(HOST, {
    timeoutMs: 5,
    makeResolver: () => ({
      cancel() { canceled++; },
      resolveTxt(): Promise<never> { return new Promise<never>(() => {}); },
    }),
  });
  assert.equal(canceled, 1);
  assert.ok(checks.every(check => check.status === 'unverified'));
});

test('rejects invalid DNS names and selectors before resolver construction', async () => {
  let constructed = false;
  const makeResolver = (): FakeResolver => {
    constructed = true;
    return {
      cancel() {},
      resolveTxt: (): Promise<string[][]> => Promise.resolve([]),
    };
  };
  for (const name of ['http://shop.example', '127.0.0.1', 'shop.example.', 'shop..example']) {
    await assert.rejects(inspectMailDns(name, { makeResolver }));
  }
  for (const value of [['test/abc'], ['..'], ['mail1', 'mail2', 'mail3', 'mail4'], 'mail1']) {
    assert.throws(() => validateDkimSelectors(value));
    await assert.rejects(inspectMailDns(HOST, { selectors: value, makeResolver }));
  }
  assert.equal(constructed, false);
});
