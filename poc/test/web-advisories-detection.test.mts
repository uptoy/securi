// 所有：S2。Retire.js 互換の版の比較・抽出（ファイル名・URL・実ファイル）と、同一オリジンの JS の取得範囲を確かめる。
// 通信しない。取得は偽の fetchScript で代替する。
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import {
  classifyVersion, collectScriptEvidence, detectContentComponents, detectReferenceComponents,
  detectReferenceComponentsDetailed, inspectAdvisories, isRetireAtOrAbove,
  prepareRetireCatalog, projectRetireRepository, RETIRE_FORMAT, selectSameOriginScripts,
} from '../src/web-advisories.mjs';

type PreparedRetireCatalog = ReturnType<typeof projectRetireRepository>;

const SOURCE: string = 'https://github.com/RetireJS/retire.js/blob/' + 'a'.repeat(40) + '/repository/jsrepository-v6.json';
const DIGEST: string = 'b'.repeat(64);
const PUBLISHED: string = '2026-12-11T13:17:20Z';
const DOJO_BODY: string = 'dojo.provide("dojo.test.body");\r\n';
const sha1 = (text: string): string => createHash('sha1').update(text).digest('hex');

const REPOSITORY = {
  'retire-example': {
    vulnerabilities: [{ below: '0.0.2', identifiers: { CVE: ['CVE-2000-0001'] } }],
    extractors: { filecontent: ['/\\*!? Retire-example v(§§version§§)'] },
  },
  'dont check': { extractors: { uri: ['^https://example.test/skip.js'] } },
  jquery: {
    vulnerabilities: [
      { below: '1.6.3', identifiers: { CVE: ['CVE-2011-4969'], githubID: 'GHSA-579v-mp3v-rrw5', summary: 'discard-this' }, info: ['https://discard.example/'] },
      { below: '1.9.0b1', identifiers: { CVE: ['CVE-2012-6708'], githubID: 'GHSA-2pqj-h3vj-pqgw' } },
      { atOrAbove: '1.12.3', below: '3.0.0-beta1', excludes: ['1.12.4-aem'], identifiers: { CVE: ['CVE-2015-9251'], githubID: 'GHSA-rmxg-73gg-4p98' } },
      { atOrAbove: '1.1.4', below: '3.4.0', identifiers: { CVE: ['CVE-2019-11358'], githubID: 'GHSA-6c3j-c64m-qhgq' }, details: 'discard-this' },
      { below: '2.999.999', excludes: ['1.12.4-aem'], identifiers: { summary: 'discard-this', retid: '73' } },
    ],
    extractors: {
      uri: ['/(§§version§§)/jquery(\\.min)?\\.js'],
      filename: ['jquery-(§§version§§)(\\.min)?\\.js'],
      filecontent: ['/\\*!? jQuery v(§§version§§)', '[^a-z.]jquery:[ ]?"(§§version§§)"'],
      filecontentreplace: ['/var [a-z]=[a-z]\\.document,([a-z])="(§§version§§)",([a-z])=.{0,20};\\3\\.fn=\\3\\.prototype=\\{jquery:\\1/$2/'],
      func: ['jQuery.fn.jquery'],
      ast: ['//discard-this'],
    },
  },
  handlebars: {
    vulnerabilities: [{ below: '4.6.0', identifiers: { githubID: 'GHSA-q42p-pg8m-cqh6', summary: 'discard-this' } }],
    extractors: { filecontent: ['Handlebars.VERSION = "(§§version§§)"'] },
  },
  dojo: {
    vulnerabilities: [{ below: '1.4.2', identifiers: { CVE: ['CVE-2010-2276'] } }],
    extractors: { hashes: { [sha1(DOJO_BODY.replace(/\r\n/g, '\n'))]: '1.4.1', 'not-a-hash': '1.0.0' } },
  },
  DWR: { vulnerabilities: [{ below: '1.1.4', identifiers: { CVE: ['CVE-2007-01-09'] } }], extractors: {} },
};
const snapshot: PreparedRetireCatalog = projectRetireRepository(REPOSITORY, SOURCE, DIGEST, PUBLISHED);

// ---- unknown-boundary helpers for the prepared repository shape ----------
interface PreparedRuleLike {
  readonly atOrAbove?: string | undefined;
  readonly below?: string | undefined;
  readonly excludes: readonly string[];
  readonly cve: readonly string[];
  readonly ghsa: readonly string[];
}
interface PreparedExtractorsLike {
  readonly filename: readonly string[];
  readonly uri: readonly string[];
  readonly filecontent: readonly string[];
  readonly filecontentreplace: readonly string[];
  readonly hashes: Readonly<Record<string, string>>;
}
interface PreparedComponentLike {
  readonly name: string;
  readonly rules: readonly PreparedRuleLike[];
  readonly extractors: PreparedExtractorsLike;
}
interface PreparedRepositoryLike {
  readonly format: string;
  readonly publishedAt: string;
  readonly identifiers: readonly string[];
  readonly dropped: Readonly<Record<string, number>>;
  readonly components: readonly PreparedComponentLike[];
}

function isRecordValue(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is readonly string[] {
  return Array.isArray(value) && value.every((entry: unknown): boolean => typeof entry === 'string');
}

function isPreparedRule(value: unknown): value is PreparedRuleLike {
  if (!isRecordValue(value)) return false;
  const atOrAbove: unknown = value['atOrAbove'];
  const below: unknown = value['below'];
  return (atOrAbove === undefined || typeof atOrAbove === 'string')
    && (below === undefined || typeof below === 'string')
    && isStringArray(value['excludes'])
    && isStringArray(value['cve'])
    && isStringArray(value['ghsa']);
}

function isPreparedComponent(value: unknown): value is PreparedComponentLike {
  if (!isRecordValue(value)) return false;
  if (typeof value['name'] !== 'string') return false;
  const rules: unknown = value['rules'];
  if (!Array.isArray(rules) || !rules.every((rule: unknown): boolean => isPreparedRule(rule))) return false;
  const extractors: unknown = value['extractors'];
  if (!isRecordValue(extractors)) return false;
  if (!isStringArray(extractors['filename']) || !isStringArray(extractors['uri'])
    || !isStringArray(extractors['filecontent']) || !isStringArray(extractors['filecontentreplace'])) return false;
  const hashes: unknown = extractors['hashes'];
  if (!isRecordValue(hashes)) return false;
  return Object.values(hashes).every((hashVersion: unknown): boolean => typeof hashVersion === 'string');
}

function isPreparedRepository(value: unknown): value is PreparedRepositoryLike {
  if (!isRecordValue(value)) return false;
  if (typeof value['format'] !== 'string' || typeof value['publishedAt'] !== 'string') return false;
  if (!isStringArray(value['identifiers'])) return false;
  const dropped: unknown = value['dropped'];
  if (!isRecordValue(dropped)) return false;
  if (!Object.values(dropped).every((dropCount: unknown): boolean => typeof dropCount === 'number')) return false;
  const components: unknown = value['components'];
  return Array.isArray(components)
    && components.every((component: unknown): boolean => isPreparedComponent(component));
}

function preparedRepository(value: unknown): PreparedRepositoryLike {
  if (!isPreparedRepository(value)) assert.fail('expected a prepared repository catalog');
  return value;
}

function componentByName(
  prepared: PreparedRepositoryLike,
  name: string,
): PreparedComponentLike {
  const component: PreparedComponentLike | undefined = prepared.components.find(
    (entry: PreparedComponentLike): boolean => entry.name === name,
  );
  if (component === undefined) assert.fail(`expected prepared component: ${name}`);
  return component;
}

function ruleAt(component: PreparedComponentLike, index: number): PreparedRuleLike {
  const rule: PreparedRuleLike | undefined = component.rules[index];
  if (rule === undefined) assert.fail(`expected prepared rule at index ${String(index)}`);
  return rule;
}

function asRecord(value: unknown): Record<string, unknown> {
  if (!isRecordValue(value)) assert.fail('expected a record value');
  return value;
}

function componentRecordAt(copy: Record<string, unknown>, index: number): Record<string, unknown> {
  const components: unknown = copy['components'];
  if (!Array.isArray(components)) assert.fail('expected components array');
  const entry: unknown = components[index];
  return asRecord(entry);
}

function ruleRecordAt(component: Record<string, unknown>, index: number): Record<string, unknown> {
  const rules: unknown = component['rules'];
  if (!Array.isArray(rules)) assert.fail('expected rules array');
  const entry: unknown = rules[index];
  return asRecord(entry);
}

test('version comparison follows Retire.js isAtOrAbove, including pre-release and distributor suffixes', () => {
  const cases: readonly (readonly [string, string, boolean])[] = [
    ['1.9.0', '1.9.0b1', true], ['1.8.3', '1.9.0b1', false], ['3.0.0-rc.1', '3.0.0', false], ['3.0.0', '3.0.0-rc.1', true],
    ['1.12.4-wp', '1.12.4', false], ['1.12.4-wp', '1.12.3', true], ['2.10.0', '2.9.9', true], ['1.0', '1.0.0', true],
    ['3.4.0', '3.4.0', true], ['999.0.0', '3.4.0', true], ['1.2', '1.10', false],
  ];
  for (const [left, right, expected] of cases) {
    assert.equal(isRetireAtOrAbove(left, right), expected, `${left} >= ${right}`);
  }
});

test('version classes separate upstream releases, pre-releases and distributor builds', () => {
  assert.deepEqual({ ...classifyVersion('3.4.1') }, { kind: 'release', version: '3.4.1', base: '3.4.1' });
  const classified = classifyVersion('3.4.1');
  if (classified.kind === 'invalid') assert.fail('expected a classified version');
  assert.equal(classified.version, '3.4.1');
  for (const version of ['1.9.0b1', '3.0.0-rc.1', '3.0.0-beta1', '15.0.0-canary.206', '1.0.0.beta.3']) {
    assert.equal(classifyVersion(version).kind, 'prerelease', version);
  }
  for (const version of ['1.12.4-wp', '1.12.4-aem', '2.2.4-patched']) {
    const info = classifyVersion(version);
    assert.equal(info.kind, 'distributor', version);
    assert.equal(info.base, version.split('-')[0]);
  }
  for (const version of [undefined, '', 'v1.2.3', '1.2.3 ', 'a.b.c', 'X'.repeat(70)]) {
    assert.equal(classifyVersion(version).kind, 'invalid', String(version));
  }
});

test('the repository projection keeps extractors, pre-release bounds, excludes and public IDs only', () => {
  const prepared: PreparedRepositoryLike = preparedRepository(snapshot);
  assert.equal(prepared.format, RETIRE_FORMAT);
  assert.equal(prepared.publishedAt, '2026-12-11T13:17:20.000Z');
  // DWR only has a malformed CVE ID and no extractor, so nothing usable remains for it.
  assert.deepEqual(prepared.components.map(({ name }) => name), ['jquery', 'handlebars', 'dojo']);
  const jquery: PreparedComponentLike = componentByName(prepared, 'jquery');
  assert.equal(jquery.rules.length, 4);
  assert.deepEqual(ruleAt(jquery, 1), { below: '1.9.0b1', excludes: [], cve: ['CVE-2012-6708'], ghsa: ['GHSA-2pqj-h3vj-pqgw'] });
  assert.deepEqual(ruleAt(jquery, 2).excludes, ['1.12.4-aem']);
  assert.deepEqual(Object.keys(jquery.extractors), ['filename', 'uri', 'filecontent', 'filecontentreplace', 'hashes']);
  assert.deepEqual(prepared.dropped, { unidentified: 2, ghsaOnly: 0, invalidRange: 0 });
  assert.equal(Object.keys(componentByName(prepared, 'dojo').extractors.hashes).length, 1);
  assert.doesNotMatch(JSON.stringify(snapshot), /discard-this|discard\.example|Retire-example|skip\.js/);
  assert.ok(Object.isFrozen(ruleAt(jquery, 0).cve));
  const roundTrip: unknown = JSON.parse(JSON.stringify(snapshot));
  assert.deepEqual(prepareRetireCatalog(roundTrip), snapshot);
  const cveOnly: PreparedRetireCatalog = projectRetireRepository(REPOSITORY, SOURCE, DIGEST, PUBLISHED, { includeGhsa: false });
  const cveOnlyPrepared: PreparedRepositoryLike = preparedRepository(cveOnly);
  assert.deepEqual(cveOnlyPrepared.identifiers, ['CVE']);
  assert.equal(cveOnlyPrepared.dropped['ghsaOnly'], 1);
  assert.doesNotMatch(JSON.stringify(cveOnly), /GHSA-/);
});

test('the repository projection rejects unverifiable provenance and unsafe or malformed entries', () => {
  assert.throws(() => projectRetireRepository(REPOSITORY, SOURCE.replace('a'.repeat(40), 'main'), DIGEST, PUBLISHED), /provenance/);
  assert.throws(() => projectRetireRepository(REPOSITORY, SOURCE, DIGEST, undefined), /repository projection/);
  const valid: unknown = JSON.parse(JSON.stringify(snapshot));
  const jquery: PreparedComponentLike = componentByName(preparedRepository(valid), 'jquery');
  const jqueryRule0: PreparedRuleLike = ruleAt(jquery, 0);
  const mutators: readonly ((copy: Record<string, unknown>) => void)[] = [
    (copy: Record<string, unknown>): void => {
      const extractors: Record<string, unknown> = asRecord(componentRecordAt(copy, 0)['extractors']);
      extractors['filecontent'] = ['jQuery v([0-9]+)'];
    },
    (copy: Record<string, unknown>): void => {
      const extractors: Record<string, unknown> = asRecord(componentRecordAt(copy, 0)['extractors']);
      extractors['filecontent'] = ['(§§version§§)['];
    },
    (copy: Record<string, unknown>): void => {
      const extractors: Record<string, unknown> = asRecord(componentRecordAt(copy, 0)['extractors']);
      extractors['filecontentreplace'] = ['/a(b)/$2;alert(1)/'];
    },
    (copy: Record<string, unknown>): void => {
      ruleRecordAt(componentRecordAt(copy, 0), 0)['cve'] = ['CVE-XXXX-1'];
    },
    (copy: Record<string, unknown>): void => {
      ruleRecordAt(componentRecordAt(copy, 0), 0)['below'] = '1.0 <script>';
    },
    (copy: Record<string, unknown>): void => {
      const component: Record<string, unknown> = componentRecordAt(copy, 0);
      const rules: unknown = component['rules'];
      if (!Array.isArray(rules)) assert.fail('expected rules array');
      rules[0] = { ...jqueryRule0, cve: [], ghsa: [] };
    },
    (copy: Record<string, unknown>): void => {
      copy['identifiers'] = ['CVE'];
    },
    (copy: Record<string, unknown>): void => {
      const components: unknown = copy['components'];
      if (!Array.isArray(components)) assert.fail('expected components array');
      components.push({ ...jquery });
    },
    (copy: Record<string, unknown>): void => {
      componentRecordAt(copy, 0)['name'] = 'dont check';
    },
    (copy: Record<string, unknown>): void => {
      copy['publishedAt'] = 'not-a-date';
    },
    (copy: Record<string, unknown>): void => {
      const extractors: Record<string, unknown> = asRecord(componentRecordAt(copy, 0)['extractors']);
      extractors['filecontent'] = Array.from({ length: 65 }, (): string => 'v(§§version§§)');
    },
  ];
  for (const mutate of mutators) {
    const copyUnknown: unknown = JSON.parse(JSON.stringify(valid));
    const copy: Record<string, unknown> = asRecord(copyUnknown);
    mutate(copy);
    assert.throws(() => prepareRetireCatalog(copy), /repository projection/);
  }
});

test('file name and URI extraction follows Retire.js and ignores query strings, hashes and non-HTTP references', () => {
  const found = detectReferenceComponents([
    'https://owner.example/assets/jquery-1.6.1.min.js?ver=9.9.9#x',
    'https://cdn.example/libs/3.3.1/jquery.min.js',
    'https://owner.example/assets/jquery-3f2a9c1b.js',
    'javascript:alert(1)',
    'https://user:pass@owner.example/jquery-1.2.3.js',
  ], snapshot);
  assert.deepEqual(found.map(({ name, version, method, reference }) => [name, version, method, reference]), [
    ['jquery', '1.6.1', 'filename', 0], ['jquery', '3.3.1', 'uri', 1],
  ]);
  assert.deepEqual(detectReferenceComponents(['https://owner.example/a.js'], { rules: [] }), []);
});

test('a contradictory filename and URI on one asset cannot supply a version for advisory matching', () => {
  const fixture = structuredClone(REPOSITORY);
  fixture.jquery.extractors.uri.push('/libs/(§§version§§)/jquery');
  const catalog: PreparedRetireCatalog = projectRetireRepository(fixture, SOURCE, DIGEST, PUBLISHED);
  const found = detectReferenceComponents([
    'https://cdn.example/libs/3.3.1/jquery-1.6.1.min.js',
    'https://cdn.example/libs/3.3.1/jquery-3.3.1.min.js',
    'https://cdn.example/libs/3.7.1/jquery.min.js',
  ], catalog);
  assert.deepEqual(found.map(({ version, reference }) => [version, reference]), [['3.3.1', 1], ['3.7.1', 2]]);
});

test('file content detection uses banners, then replacement patterns, then the SHA-1 of the normalized body', () => {
  const banner = detectContentComponents('/*! jQuery v1.6.1 | (c) example */\nvar a=1;', snapshot);
  assert.equal(banner.state, 'inspected');
  assert.deepEqual(banner.detections.map(({ name, version, method }) => [name, version, method]), [['jquery', '1.6.1', 'filecontent']]);
  const replaced = detectContentComponents('var e=t.document,n="1.4.2",r=abc;r.fn=r.prototype={jquery:n', snapshot);
  assert.deepEqual(replaced.detections.map(({ version, method }) => [version, method]), [['1.4.2', 'filecontentreplace']]);
  const hashed = detectContentComponents(Buffer.from(DOJO_BODY), snapshot);
  assert.deepEqual(hashed.detections.map(({ name, version, method }) => [name, version, method]), [['dojo', '1.4.1', 'hash']]);
  const minified = detectContentComponents('x={jquery:"3.3.1-min"}', snapshot);
  assert.deepEqual(minified.detections.map(({ version }) => version), ['3.3.1']);
  assert.deepEqual(detectContentComponents('/* no library */', snapshot), { state: 'inspected', detections: [] });
});

test('oversized bodies and slow patterns are reported as not inspected instead of clean', () => {
  assert.deepEqual(detectContentComponents('x'.repeat(20), snapshot, { maxBytes: 10 }), { state: 'too-large', detections: [] });
  assert.equal(detectContentComponents(42, snapshot).state, 'invalid');
  assert.equal(detectContentComponents('x', { rules: [] }).state, 'no-data');
  const slow: PreparedRetireCatalog = projectRetireRepository({
    slowlib: {
      vulnerabilities: [{ below: '9.0.0', identifiers: { CVE: ['CVE-2099-0001'] } }],
      extractors: { filecontent: ['^(?:a|aa)+(§§version§§)$'] },
    },
  }, SOURCE, DIGEST, PUBLISHED);
  const started: number = performance.now();
  assert.deepEqual(detectContentComponents('a'.repeat(48) + '!', slow, { timeoutMs: 50 }), { state: 'timeout', detections: [] });
  assert.ok(performance.now() - started < 5_000);
  assert.deepEqual(detectContentComponents('aaaa1.2.3', slow, { timeoutMs: 50 }).detections.map(({ version }) => version), ['1.2.3']);
});

test('only HTTPS scripts on the audited origin are selected, deduplicated and capped', () => {
  const result = selectSameOriginScripts('https://owner.example/', [
    'https://owner.example/a.js#one', 'https://owner.example/a.js#two', 'http://owner.example/b.js',
    'https://owner.example:8443/c.js', 'https://cdn.example/d.js', 'https://user:pass@owner.example/e.js',
    'https://owner.example/f.js', 'https://owner.example/g.js', 'not a url', '/relative.js',
  ], { maxFiles: 2 });
  assert.deepEqual(result.selected, ['https://owner.example/a.js', 'https://owner.example/f.js']);
  assert.equal(result.rejected, 6);
  assert.equal(result.overflow, 1);
  assert.equal(result.unique, 3);
  assert.throws(() => selectSameOriginScripts('https://owner.example/', [], { maxFiles: 50 }), /limit/);
});

test('script evidence fetches only same-origin bodies, lets the body supersede the file name and counts every gap', async () => {
  const calls: string[] = [];
  const bodies = new Map<string, { readonly status: number; readonly contentType: string; readonly body: string | Buffer }>([
    ['https://owner.example/js/jquery-3.7.1.min.js', { status: 200, contentType: 'application/javascript; charset=utf-8', body: Buffer.from('/*! jQuery v1.6.1 | x */') }],
    ['https://owner.example/js/app.js?ver=2', { status: 200, contentType: 'text/javascript', body: '/*! jQuery v1.12.4-wp | x */' }],
    ['https://owner.example/js/missing.js', { status: 404, contentType: 'text/html', body: '<html>' }],
    ['https://owner.example/js/page.js', { status: 200, contentType: 'text/html', body: '/*! jQuery v1.0.0 */' }],
    ['https://owner.example/js/big.js', { status: 200, contentType: 'text/javascript', body: 'x'.repeat(64) }],
  ]);
  const evidence = await collectScriptEvidence({
    target: 'https://owner.example/', allowedHosts: ['owner.example'], snapshot, maxBytes: 32,
    sameOriginScripts: [...bodies.keys(), 'https://owner.example/js/error.js', 'http://owner.example/js/plain.js'],
    externalScripts: [{ url: 'https://cdn.example/libs/3.3.1/jquery.min.js', integrity: false }, 'https://cdn.example/jquery-1.2.6.js'],
    fetchScript(url: string): Promise<unknown> {
      calls.push(url);
      if (url.endsWith('/error.js')) return Promise.reject(new Error('raw network error'));
      return Promise.resolve(bodies.get(url));
    },
  });
  assert.ok(calls.every((url: string): boolean => url.startsWith('https://owner.example/')));
  assert.equal(calls.length, 6);
  assert.deepEqual(evidence.detections.map(({ name, version, method, origin }) => [name, version, method, origin]), [
    ['jquery', '3.3.1', 'uri', 'external'], ['jquery', '1.2.6', 'filename', 'external'],
    ['jquery', '1.6.1', 'filecontent', 'same-origin'], ['jquery', '1.12.4-wp', 'filecontent', 'same-origin'],
  ]);
  assert.deepEqual({ ...evidence.summary }, {
    sameOrigin: 6, selected: 6, inspected: 2, failed: 2, rejectedType: 1, tooLarge: 1, timedOut: 0, notFetched: 0, rejected: 1,
  });
  assert.doesNotMatch(JSON.stringify(evidence), /ver=2|raw network error|owner\.example/);
});

test('script evidence refuses unapproved targets and never fetches without a transport or extractor data', async () => {
  await assert.rejects(collectScriptEvidence({ target: 'https://other.example/', allowedHosts: ['owner.example'], snapshot }), /allowed HTTPS target/);
  await assert.rejects(collectScriptEvidence({ target: 'http://owner.example/', allowedHosts: ['owner.example'], snapshot }), /allowed HTTPS target/);
  const withoutTransport = await collectScriptEvidence({
    target: 'https://owner.example/', allowedHosts: ['owner.example'], snapshot,
    sameOriginScripts: ['https://owner.example/jquery-1.6.1.js'],
  });
  assert.deepEqual(withoutTransport.detections.map(({ version, method }) => [version, method]), [['1.6.1', 'filename']]);
  assert.equal(withoutTransport.summary.notFetched, 1);
  let called: boolean = false;
  const legacy = await collectScriptEvidence({
    target: 'https://owner.example/', allowedHosts: ['owner.example'], snapshot: { rules: [] },
    sameOriginScripts: ['https://owner.example/jquery-1.6.1.js'], fetchScript(): Promise<void> { called = true; return Promise.resolve(); },
  });
  assert.equal(called, false);
  assert.deepEqual(legacy.detections, []);
  assert.equal(legacy.summary.notFetched, 1);
});

test('content evidence replaces only the matching asset reference and suppresses an ambiguous body', async () => {
  const confirmed: string = 'https://owner.example/jquery-1.6.1.js';
  const ambiguous: string = 'https://owner.example/jquery-1.2.6.js';
  const stock: string = 'https://owner.example/wp-includes/js/jquery/jquery.js?ver=3.3.1';
  const evidence = await collectScriptEvidence({
    target: 'https://owner.example/', allowedHosts: ['owner.example'], snapshot,
    sameOriginScripts: [confirmed, ambiguous, stock],
    referenceHints: [
      { url: confirmed, name: 'jquery', version: '1.6.1' },
      { url: ambiguous, name: 'jquery', version: '1.2.6' },
      { url: stock, name: 'jquery', version: '3.3.1' },
    ],
    fetchScript(url: string): Promise<unknown> {
      if (url === stock) return Promise.resolve({ status: 404 });
      return Promise.resolve({ status: 200, contentType: 'application/javascript',
        body: url === confirmed ? '/*! jQuery v3.7.1 | fixture */' : '/*! jQuery v1.2.6 | fixture */ x={jquery:"1.6.1"}' });
    },
  });
  assert.deepEqual(evidence.detections.map(({ version, method }) => [version, method]), [
    ['3.3.1', 'reference'], ['3.7.1', 'filecontent'],
  ]);
  assert.equal(evidence.summary.ambiguous, 1);
});

test('structurally invalid catalogs yield no detections and no fetches instead of throwing', async () => {
  const mutateRepo = (mutator: (copy: Record<string, unknown>) => void): Record<string, unknown> => {
    const copyUnknown: unknown = JSON.parse(JSON.stringify(snapshot));
    const copy: Record<string, unknown> = asRecord(copyUnknown);
    mutator(copy);
    return copy;
  };
  const throwingFormat: Record<string, unknown> = new Proxy<Record<string, unknown>>({}, {
    get: (target: Record<string, unknown>, key: string | symbol): unknown => {
      if (key === 'format') throw new Error('boom');
      return Reflect.get(target, key);
    },
  });
  const invalidShapes: readonly unknown[] = [
    null, 42, 'catalog', [], {}, { format: RETIRE_FORMAT },
    mutateRepo((copy: Record<string, unknown>): void => { copy['components'] = 'x'; }),
    mutateRepo((copy: Record<string, unknown>): void => {
      ruleRecordAt(componentRecordAt(copy, 0), 0)['below'] = '1.0 <script>';
    }),
    mutateRepo((copy: Record<string, unknown>): void => {
      const extractors: Record<string, unknown> = asRecord(componentRecordAt(copy, 0)['extractors']);
      extractors['filecontent'] = ['(§§version§§)['];
    }),
    throwingFormat,
  ];
  for (const shape of invalidShapes) {
    assert.deepEqual(detectReferenceComponents(['https://owner.example/jquery-1.6.1.min.js'], shape), []);
    assert.deepEqual(detectContentComponents('/*! jQuery v1.6.1 */', shape), { state: 'no-data', detections: [] });
    let fetched: boolean = false;
    const evidence = await collectScriptEvidence({
      target: 'https://owner.example/', allowedHosts: ['owner.example'], snapshot: shape,
      sameOriginScripts: ['https://owner.example/jquery-1.6.1.min.js'],
      fetchScript(): Promise<unknown> { fetched = true; return Promise.resolve({ status: 200, contentType: 'text/javascript', body: 'x' }); },
    });
    assert.equal(fetched, false);
    assert.deepEqual(evidence.detections, []);
    assert.equal(evidence.summary.notFetched, 1);
  }
  // Junk conflict/hint entries are ignored; valid detections still work.
  const ref: string = 'https://owner.example/jquery-1.6.1.min.js';
  assert.equal(detectReferenceComponents([ref], snapshot, { referenceConflicts: [null, 42, 'x'] }).length, 1);
  assert.equal(detectReferenceComponents([ref], snapshot, { referenceConflicts: 'x' }).length, 1);
  const hinted = await collectScriptEvidence({
    target: 'https://owner.example/', allowedHosts: ['owner.example'], snapshot,
    sameOriginScripts: [ref], referenceHints: 42,
    fetchScript(): Promise<unknown> { return Promise.resolve({ status: 200, contentType: 'text/javascript', body: 'x' }); },
  });
  assert.deepEqual(hinted.detections.map(({ version }) => version), ['1.6.1']);
  const junkHints = await collectScriptEvidence({
    target: 'https://owner.example/', allowedHosts: ['owner.example'], snapshot,
    sameOriginScripts: [ref],
    referenceHints: [null, 42, { url: ref, name: 'jquery', version: '1.6.1' }],
    fetchScript(): Promise<unknown> { return Promise.resolve({ status: 200, contentType: 'text/javascript', body: '/*! jQuery v3.7.1 */' }); },
  });
  assert.deepEqual(junkHints.detections.map(({ version }) => version), ['3.7.1']);
});

test('reference scan timeouts stay unknown in the summary and coverage text instead of empty detections (T-008)', async () => {
  const slowRef: PreparedRetireCatalog = projectRetireRepository({
    slowlib: {
      vulnerabilities: [{ below: '9.0.0', identifiers: { CVE: ['CVE-2099-0001'] } }],
      extractors: { filename: ['^(?:a|aa)+(§§version§§)'] },
    },
  }, SOURCE, DIGEST, PUBLISHED);
  const ref: string = 'https://owner.example/' + 'a'.repeat(48) + '!.js';
  const detailed = detectReferenceComponentsDetailed([ref], slowRef, { timeoutMs: 50 });
  assert.equal(detailed.state, 'timeout');
  assert.deepEqual(detailed.detections, []);
  assert.deepEqual(detectReferenceComponents([ref], slowRef, { timeoutMs: 50 }), []);
  const evidence = await collectScriptEvidence({
    target: 'https://owner.example/', allowedHosts: ['owner.example'],
    sameOriginScripts: [ref], externalScripts: [], snapshot: slowRef,
  });
  assert.equal(evidence.summary.referenceTimedOut, 1);
  const check = inspectAdvisories([{ name: 'slowlib', version: '1.0.0', method: 'filename' }], slowRef,
    { now: new Date(PUBLISHED), scripts: evidence.summary });
  assert.match(check.observedValue, /参照スキャンの上限超過（未確認） 1件/);
});
