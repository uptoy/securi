// Deterministic seeded mutation fuzz for the normalize adapters and the
// URL/target validators (normalize/*, nonpublic, policy).
//
// No dependencies: a mulberry32 PRNG with fixed seeds drives structural
// mutations (delete / replace / wrap / duplicate) of valid fixture inputs.
// Every run therefore replays the exact same cases and any failure message
// carries the seed and case index needed to reproduce it.
//
// Invariants asserted (the contract the adapters already document):
//  1. No adapter throws on malformed input, except normalizeNuclei, the
//     strict entry point documented to throw a clean Error for malformed
//     JSONL -- readNucleiFindings is the tolerant variant and never throws.
//  2. Every returned finding is well-formed: string fields, severity in
//     SEVERITIES, confidence a CONFIDENCE label, cve a string array,
//     cvss null or a finite number in [0, 10], kev boolean, sources a
//     non-empty string array, title/evidence/remediation length caps from
//     makeFinding (short 160/240/300 plus the ellipsis), and no
//     "[object Object]" leak from String() coercion of object fields
//     (common.mts textValue is fail-closed: non-scalars become '').
//  3. No adapter fabricates CONFIRMED findings from garbage. Only testssl
//     may emit confirmed, and only for an input entry that still has a
//     non-empty string id (not a status/local-warning id) and a string
//     severity in its map -- verified against the mutated input itself.
//  4. No case hangs: per-call wall time is measured and must stay < 250 ms
//     (inputs are size/depth bounded; a sync infinite loop would block the
//     runner, so the bound also guards quadratic blow-ups).
//  5. isPublicIPv4 never throws on string input, always returns boolean,
//     returns false for non-strict-quad spellings, and agrees with an
//     independent BigInt CIDR oracle over random and boundary addresses.
//  6. classifyTarget never throws, always returns own/lab/refused, and
//     "own" is only reachable for the exact own hosts over http/https with
//     default port and no credentials; unparseable input is refused.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

process.env.SECURI_OWN_HOST ??= 'example.test';

const { normalizeZap, normalizeNikto, normalizeWapiti, normalizeTrivy, normalizeRetire, normalizeTestssl, normalizeSemgrep, normalizeNuclei, CONFIDENCE } =
  await import('../src/normalize.mjs');
const { readNucleiFindings } = await import('../src/normalize/nuclei.mjs');
const { isPublicIPv4, NONPUBLIC_CIDRS } = await import('../src/nonpublic.mjs');
const { classifyTarget, getOwnHosts } = await import('../src/policy.mjs');

const HERE = dirname(fileURLToPath(import.meta.url));
const fx = (rel) => JSON.parse(readFileSync(join(HERE, 'fixtures', rel), 'utf8'));
const fxText = (rel) => readFileSync(join(HERE, 'fixtures', rel), 'utf8');

// ---- seeded PRNG + structural mutation ----
function mulberry32(seed) {
  let a = seed | 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const SCALARS = [null, true, false, 0, -1, 3.14, 1e9, NaN, Infinity, 999, -5, 7.5,
  '', 'x', 'CVE-2024-0001', 'https://example.test/a?b=c', 'http://127.0.0.1:3000/x',
  'HIGH', 'critical', 'ERROR', '0', '3', '\u0000control', 'a'.repeat(500)];
function randValue(rng, depth) {
  const r = rng();
  if (depth > 3 || r < 0.55) return SCALARS[(rng() * SCALARS.length) | 0];
  if (r < 0.75) {
    const arr = [];
    const n = (rng() * 3) | 0;
    for (let i = 0; i < n; i++) arr.push(randValue(rng, depth + 1));
    return arr;
  }
  const obj = {};
  const n = (rng() * 3) | 0;
  for (let i = 0; i < n; i++) obj[`k${(rng() * 5) | 0}`] = randValue(rng, depth + 1);
  return obj;
}
function collectPaths(value, path, out) {
  out.push(path);
  if (Array.isArray(value)) value.forEach((c, i) => collectPaths(c, [...path, i], out));
  else if (value && typeof value === 'object') Object.keys(value).forEach((k) => collectPaths(value[k], [...path, k], out));
  return out;
}
const at = (v, p) => p.reduce((acc, k) => acc?.[k], v);
function mutate(rng, base) {
  const copy = structuredClone(base);
  const paths = collectPaths(copy, [], []).filter((p) => p.length > 0);
  const ops = 1 + ((rng() * 3) | 0);
  for (let i = 0; i < ops; i++) {
    if (paths.length === 0) break;
    const p = paths[(rng() * paths.length) | 0];
    const op = rng();
    try {
      const parent = at(copy, p.slice(0, -1));
      const key = p[p.length - 1];
      if (op < 0.45) parent[key] = randValue(rng, 0);
      else if (op < 0.7) { if (Array.isArray(parent)) parent.splice(key, 1); else delete parent[key]; }
      else if (op < 0.85) { const cur = parent[key]; parent[key] = Array.isArray(cur) ? cur.slice(0, 1) : { v: cur }; }
      else { const cur = parent[key]; if (cur && typeof cur === 'object') parent[key] = [cur, cur]; }
    } catch { /* path raced an earlier op; skip */ }
  }
  return copy;
}

// ---- finding invariants ----
const SEVERITIES = new Set(['info', 'low', 'medium', 'high', 'critical']);
const CONFIDENCES = new Set([CONFIDENCE.confirmed, CONFIDENCE.estimated, CONFIDENCE.unverified]);
const MAX_MS = 250;
function checkFinding(f, label, violations) {
  if (!f || typeof f !== 'object') { violations.push(`${label}: finding is not an object`); return; }
  if (!/^[0-9a-f]{12}$/.test(f.id ?? '')) violations.push(`${label}: bad id ${JSON.stringify(f.id)}`);
  for (const k of ['tool', 'source', 'mode', 'category', 'title', 'target', 'evidence', 'remediation', 'dedupe_key']) {
    if (typeof f[k] !== 'string') violations.push(`${label}: ${k} is ${typeof f[k]} (${JSON.stringify(f[k])?.slice(0, 60)})`);
  }
  if (!SEVERITIES.has(f.severity)) violations.push(`${label}: severity ${JSON.stringify(f.severity)}`);
  if (!CONFIDENCES.has(f.confidence)) violations.push(`${label}: confidence ${JSON.stringify(f.confidence)}`);
  if (!Array.isArray(f.cve) || f.cve.some((c) => typeof c !== 'string')) violations.push(`${label}: cve ${JSON.stringify(f.cve)?.slice(0, 80)}`);
  if (!(f.cvss === null || (typeof f.cvss === 'number' && Number.isFinite(f.cvss) && f.cvss >= 0 && f.cvss <= 10))) {
    violations.push(`${label}: cvss ${String(f.cvss)} (want null or finite in [0,10])`);
  }
  if (typeof f.kev !== 'boolean') violations.push(`${label}: kev is ${typeof f.kev}`);
  if (!Array.isArray(f.sources) || f.sources.length === 0 || f.sources.some((s) => typeof s !== 'string')) {
    violations.push(`${label}: sources ${JSON.stringify(f.sources)?.slice(0, 60)}`);
  }
  if (typeof f.title === 'string' && f.title.length > 161) violations.push(`${label}: title length ${f.title.length}`);
  if (typeof f.evidence === 'string' && f.evidence.length > 241) violations.push(`${label}: evidence length ${f.evidence.length}`);
  if (typeof f.remediation === 'string' && f.remediation.length > 301) violations.push(`${label}: remediation length ${f.remediation.length}`);
  const json = JSON.stringify(f);
  if (json.includes('[object Object]')) violations.push(`${label}: "[object Object]" leak in ${json.slice(0, 220)}`);
}
// testssl confirmed provenance: dedupe tls|<id> must trace to a surviving
// entry with string id (not status/local) and string severity in the map.
const TESTSSL_SEV = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'WARN', 'INFO']);
const TESTSSL_LOCAL = /^(engine_problem|cmdline_.*|clientProblem\d*|old_fart|too_old_openssl|hostname_problem)$/;
function testsslConfirmedViolations(input, findings, label) {
  const violations = [];
  if (!Array.isArray(input)) return violations;
  const okIds = new Set();
  for (const e of input) {
    if (!e || typeof e !== 'object' || typeof e.id !== 'string' || e.id === '') continue;
    if (e.id === 'scanTime' || e.id === 'scanProblem' || TESTSSL_LOCAL.test(e.id)) continue;
    if (typeof e.severity === 'string' && TESTSSL_SEV.has(e.severity.toUpperCase())) okIds.add(e.id);
  }
  for (const f of findings) {
    if (f.confidence !== CONFIDENCE.confirmed) continue;
    const id = String(f.dedupe_key ?? '').replace(/^tls\|/, '');
    if (f.tool !== 'testssl' || !okIds.has(id)) violations.push(`${label}: confirmed without provenance (dedupe=${f.dedupe_key})`);
  }
  return violations;
}

const META = { mode: 'detail', version: 'test 1.0', target: 'http://127.0.0.1:3000/' };
const ADAPTERS = [
  ['zap', (v) => normalizeZap(v, META), { '@version': '2.17.1', site: [{ '@name': 'http://127.0.0.1:3000', alerts: [{ name: 'Cross Site Scripting (Reflected)', riskcode: '3', confidence: '2', count: 1, cweid: '79', solution: 'fix', instances: [{ uri: 'http://127.0.0.1:3000/search?q=x', param: 'q', evidence: '<script>' }] }] }] }],
  ['nikto', (v) => normalizeNikto(v, META), [{ host: '127.0.0.1', port: 3000, vulnerabilities: [{ id: '000287', method: 'GET', msg: 'Retrieved access-control-allow-origin header: *.', url: '/' }] }]],
  ['wapiti', (v) => normalizeWapiti(v, META), fx('a1-wapiti-juiceshop.json')],
  ['trivy', (v) => normalizeTrivy(v, META), fx('trivy/trivy-include-dev-deps.json')],
  ['retire', (v) => normalizeRetire(v, META), fx('retire/retire-detected-jquery-1.6.1.json')],
  ['testssl', (v) => normalizeTestssl(v, { ...META, target: 'https://example.test/' }), fx('testssl/target-writer-format.json')],
  ['semgrep', (v) => normalizeSemgrep(v, { mode: 'detail', version: '1.100.0' }), { results: [{ check_id: 'lab/no-eval', path: 'src/app.ts', start: { line: 12 }, extra: { message: 'avoid eval', severity: 'ERROR', metadata: { cwe: 'CWE-79: x' } } }], errors: [] }],
];

for (const [name, fn, base] of ADAPTERS) {
  test(`fuzz ${name}: mutated fixtures never throw, stay well-formed, never fabricate confirmed`, { timeout: 60000 }, (t) => {
    const seed = 12345;
    const rng = mulberry32(seed);
    const baseCount = fn(structuredClone(base)).length;
    assert.ok(baseCount > 0, `${name}: base fixture must yield findings (fuzz would be vacuous)`);
    const violations = [];
    let maxMs = 0;
    const CASES = 400;
    for (let i = 0; i < CASES; i++) {
      const input = mutate(rng, base);
      const t0 = performance.now();
      let out;
      try { out = fn(input); } catch (e) {
        violations.push(`${name}#${i} THROWS ${e.constructor.name}: ${e.message.slice(0, 100)} input=${JSON.stringify(input)?.slice(0, 300)}`);
        continue;
      }
      maxMs = Math.max(maxMs, performance.now() - t0);
      if (!Array.isArray(out)) { violations.push(`${name}#${i}: non-array output`); continue; }
      for (const f of out) checkFinding(f, `${name}#${i}`, violations);
      if (name !== 'testssl') {
        for (const f of out) if (f.confidence === CONFIDENCE.confirmed) violations.push(`${name}#${i}: CONFIRMED fabrication ${JSON.stringify(f).slice(0, 200)}`);
      } else {
        violations.push(...testsslConfirmedViolations(input, out, `${name}#${i}`));
      }
      if (violations.length > 40) break;
    }
    t.diagnostic(`${name}: ${CASES} cases, seed=${seed}, baseFindings=${baseCount}, maxMs=${maxMs.toFixed(1)}, violations=${violations.length}`);
    assert.ok(maxMs < MAX_MS, `${name}: slowest case ${maxMs.toFixed(1)}ms >= ${MAX_MS}ms`);
    assert.deepEqual(violations.slice(0, 5), [], `${name} invariant violations (first 5 of ${violations.length})`);
  });
}

// ---- nuclei JSONL: tolerant reader never throws; strict reader only cleans ----
test('fuzz nuclei: readNucleiFindings tolerates mutated JSONL, normalizeNuclei rejects cleanly', { timeout: 60000 }, (t) => {
  const rng = mulberry32(999);
  const lines = fxText('a1-nuclei-juiceshop.jsonl').split('\n').filter(Boolean);
  const violations = [];
  let rejectedTotal = 0;
  let cleanRejects = 0;
  const CASES = 400;
  for (let i = 0; i < CASES; i++) {
    const ls = [...lines];
    const ops = 1 + ((rng() * 3) | 0);
    for (let j = 0; j < ops; j++) {
      const idx = (rng() * ls.length) | 0;
      const op = rng();
      if (op < 0.3) ls[idx] = ls[idx].slice(0, (rng() * ls[idx].length) | 0);
      else if (op < 0.5) ls.splice(idx, 1);
      else if (op < 0.65) ls.splice(idx, 0, ls[idx]);
      else if (op < 0.8) ls[idx] = `garbage{${idx}`;
      else {
        const obj = JSON.parse(lines[(rng() * lines.length) | 0]);
        const keys = Object.keys(obj);
        delete obj[keys[(rng() * keys.length) | 0]];
        ls[idx] = JSON.stringify(obj);
      }
    }
    const text = ls.join('\n');
    try {
      const r = readNucleiFindings(text, META);
      rejectedTotal += r.rejected;
      assert.ok(Number.isInteger(r.rejected) && r.rejected >= 0);
      for (const f of r.findings) {
        checkFinding(f, `nuclei-read#${i}`, violations);
        if (f.confidence === CONFIDENCE.confirmed) violations.push(`nuclei-read#${i}: CONFIRMED fabrication`);
      }
    } catch (e) {
      violations.push(`nuclei-read#${i} THROWS ${e.constructor.name}: ${e.message.slice(0, 100)}`);
    }
    try {
      const out = normalizeNuclei(text, META);
      for (const f of out) {
        checkFinding(f, `nuclei#${i}`, violations);
        if (f.confidence === CONFIDENCE.confirmed) violations.push(`nuclei#${i}: CONFIRMED fabrication`);
      }
    } catch (e) {
      // Documented strictness: clean rejection means Error/TypeError only.
      if (!(e instanceof Error)) violations.push(`nuclei#${i}: non-Error thrown`);
      else cleanRejects++;
    }
    if (violations.length > 40) break;
  }
  t.diagnostic(`nuclei: ${CASES} cases, seed=999, rejectedLinesTotal=${rejectedTotal}, strictCleanRejects=${cleanRejects}, violations=${violations.length}`);
  assert.deepEqual(violations.slice(0, 5), [], `nuclei invariant violations (first 5 of ${violations.length})`);
});

// ---- pure garbage: random values in, zero confirmed / no throw out ----
test('fuzz garbage: random scalar/structure inputs to every adapter', { timeout: 60000 }, (t) => {
  const rng = mulberry32(4242);
  const violations = [];
  let calls = 0;
  for (const [name, fn] of ADAPTERS) {
    for (let i = 0; i < 60; i++) {
      const input = randValue(rng, 0);
      calls++;
      try {
        const out = fn(input);
        for (const f of out) {
          checkFinding(f, `garbage-${name}#${i}`, violations);
          if (f.confidence === CONFIDENCE.confirmed) violations.push(`garbage-${name}#${i}: CONFIRMED from garbage ${JSON.stringify(input)?.slice(0, 120)}`);
        }
      } catch (e) {
        violations.push(`garbage-${name}#${i} THROWS ${e.constructor.name}: ${e.message.slice(0, 100)} input=${JSON.stringify(input)?.slice(0, 200)}`);
      }
    }
    if (violations.length > 40) break;
  }
  t.diagnostic(`garbage: ${calls} adapter calls, seed=4242, violations=${violations.length}`);
  assert.deepEqual(violations.slice(0, 5), [], `garbage invariant violations (first 5 of ${violations.length})`);
});

// ---- deeply nested input must terminate promptly (quadratic guard) ----
test('fuzz depth: 500-deep nested values terminate promptly', { timeout: 60000 }, () => {
  let deep = 'CWE-79: Improper Neutralization';
  for (let i = 0; i < 500; i++) deep = [deep];
  let nest = { a: 1 };
  for (let i = 0; i < 500; i++) nest = { a: nest };
  const t0 = performance.now();
  const out = normalizeSemgrep({ results: [{ check_id: 'lab/x', extra: { message: 'm', severity: 'WARNING', metadata: { cwe: deep } } }] }, { mode: 'detail', version: '1.0' });
  normalizeZap(nest, META);
  normalizeTrivy(nest, META);
  normalizeRetire(nest, META);
  const ms = performance.now() - t0;
  assert.ok(ms < 5000, `deep nesting took ${ms.toFixed(0)}ms`);
  assert.equal(out[0]?.category, 'xss');
});

// ---- isPublicIPv4: independent BigInt CIDR oracle ----
test('fuzz isPublicIPv4: random + boundary addresses agree with CIDR oracle', { timeout: 60000 }, (t) => {
  const oracleRanges = NONPUBLIC_CIDRS.map(([addr, prefix]) => {
    const base = addr.split('.').reduce((acc, p) => (acc << 8n) + BigInt(p), 0n);
    return [base, BigInt(prefix)];
  });
  const oracle = (dotted) => {
    const parts = dotted.split('.');
    if (parts.length !== 4 || parts.some((p) => !/^(0|[1-9][0-9]{0,2})$/.test(p) || Number(p) > 255)) return false;
    const ip = parts.reduce((acc, p) => (acc << 8n) + BigInt(p), 0n);
    return !oracleRanges.some(([base, prefix]) => {
      const shift = 32n - prefix;
      return (ip >> shift) === (base >> shift);
    });
  };
  const toDotted = (n) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  const rng = mulberry32(777);
  const cases = [];
  for (let i = 0; i < 1500; i++) cases.push(toDotted((rng() * 0x100000000) >>> 0));
  for (const [base, prefix] of oracleRanges) {
    const b = Number(base);
    const last = b + 2 ** (32 - Number(prefix)) - 1;
    for (const v of [b - 1, b, b + 1, last - 1, last, last + 1]) {
      if (v >= 0 && v <= 0xffffffff) cases.push(toDotted(v));
    }
  }
  cases.push('', 'not-an-ip', '01.2.3.4', '256.1.1.1', '1.2.3', '1.2.3.4.5', '1.2.3.4 ', ' 1.2.3.4', '0x08080808', '8.8.8.8', '1..2.3', '-1.2.3.4', '１.2.3.4');
  const violations = [];
  for (const c of cases) {
    let got;
    try { got = isPublicIPv4(c); } catch (e) { violations.push(`${JSON.stringify(c)} THROWS ${e.constructor.name}`); continue; }
    if (typeof got !== 'boolean') violations.push(`${JSON.stringify(c)} -> non-boolean ${typeof got}`);
    else if (got !== oracle(c)) violations.push(`${JSON.stringify(c)} -> ${got}, oracle=${oracle(c)}`);
  }
  t.diagnostic(`isPublicIPv4: ${cases.length} cases, seed=777, violations=${violations.length}`);
  assert.deepEqual(violations.slice(0, 5), [], `isPublicIPv4 violations (first 5 of ${violations.length})`);
});

// ---- classifyTarget: own only via exact own-host http(s) default-port no-creds ----
test('fuzz classifyTarget: mutated URLs never throw; own requires exact host/credential/port guards', { timeout: 60000 }, (t) => {
  const ownHosts = new Set(getOwnHosts());
  const seeds = ['https://example.test/', 'http://www.example.test/path?q=1', 'http://127.0.0.1:3000/', 'http://localhost:9999/x', 'https://third.example/', 'ftp://example.test/', 'garbage', ''];
  const hostile = ['user:pass@', 'admin@', ':8443', ':443', ':80', '.evil.test', 'evil-example.test', 'EXAMPLE.TEST', 'exampl\u0435.test', '\u0435xample.test', 'example.test.', 'example.test\\@evil.test', 'javascript:', 'http://', '\u0000', ' ', '%2e%2e', '#@example.test/'];
  const rng = mulberry32(31337);
  const violations = [];
  const CASES = 600;
  for (let i = 0; i < CASES; i++) {
    let url = seeds[(rng() * seeds.length) | 0];
    const op = rng();
    if (op < 0.35) url = url.replace(/^(https?:\/\/)/, `${hostile[(rng() * hostile.length) | 0]}$1`);
    else if (op < 0.6) url += hostile[(rng() * hostile.length) | 0];
    else if (op < 0.8) url = url.slice(0, (rng() * url.length) | 0);
    else url = hostile[(rng() * hostile.length) | 0] + url;
    let result;
    try { result = classifyTarget(url); } catch (e) { violations.push(`#${i} ${JSON.stringify(url)} THROWS ${e.constructor.name}: ${e.message.slice(0, 80)}`); continue; }
    if (!['own', 'lab', 'refused'].includes(result.kind)) violations.push(`#${i} ${JSON.stringify(url)} bad kind ${JSON.stringify(result.kind)}`);
    let parsed = null;
    try { parsed = new URL(url); } catch { /* unparseable */ }
    if (parsed === null) {
      if (result.kind !== 'refused') violations.push(`#${i} ${JSON.stringify(url)} unparseable but kind=${result.kind}`);
      continue;
    }
    if ((parsed.username !== '' || parsed.password !== '') && result.kind === 'own') violations.push(`#${i} ${JSON.stringify(url)} credentials yet kind=own`);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:' && result.kind === 'own') violations.push(`#${i} ${JSON.stringify(url)} non-http(s) yet kind=own`);
    if (result.kind === 'own' && !(ownHosts.has(parsed.hostname.toLowerCase()) && parsed.port === '')) {
      violations.push(`#${i} ${JSON.stringify(url)} kind=own but host=${parsed.hostname} port=${parsed.port} ownHosts=${[...ownHosts].join(',')}`);
    }
    if (result.kind === 'lab' && !['127.0.0.1', 'localhost'].includes(parsed.hostname.toLowerCase())) {
      violations.push(`#${i} ${JSON.stringify(url)} kind=lab but host=${parsed.hostname}`);
    }
  }
  t.diagnostic(`classifyTarget: ${CASES} cases, seed=31337, violations=${violations.length}`);
  assert.deepEqual(violations.slice(0, 5), [], `classifyTarget violations (first 5 of ${violations.length})`);
});


