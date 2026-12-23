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
function isRecordValue(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function isObjectRecord(value) {
    return typeof value === 'object' && value !== null;
}
function isUnknownArray(value) {
    return Array.isArray(value);
}
function errorName(error) {
    return error instanceof Error ? error.name : typeof error;
}
function errorMessage(error) {
    return error instanceof Error ? error.message : String(error);
}
function jsonText(value) {
    const text = JSON.stringify(value);
    return typeof text === 'string' ? text : 'undefined';
}
function scalarText(value) {
    if (typeof value === 'string')
        return value;
    if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint')
        return String(value);
    return '';
}
process.env['SECURI_OWN_HOST'] ??= 'example.test';
const { normalizeZap, normalizeNikto, normalizeWapiti, normalizeTrivy, normalizeRetire, normalizeTestssl, normalizeSemgrep, normalizeNuclei, CONFIDENCE } = await import('../src/normalize.mjs');
const { readNucleiFindings } = await import('../src/normalize/nuclei.mjs');
const { isPublicIPv4, NONPUBLIC_CIDRS } = await import('../src/nonpublic.mjs');
const { classifyTarget, getOwnHosts } = await import('../src/policy.mjs');
const HERE = dirname(fileURLToPath(import.meta.url));
const fx = (rel) => {
    const parsed = JSON.parse(readFileSync(join(HERE, 'fixtures', rel), 'utf8'));
    return parsed;
};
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
    if (depth > 3 || r < 0.55)
        return SCALARS[(rng() * SCALARS.length) | 0];
    if (r < 0.75) {
        const arr = [];
        const n = (rng() * 3) | 0;
        for (let i = 0; i < n; i++)
            arr.push(randValue(rng, depth + 1));
        return arr;
    }
    const obj = {};
    const n = (rng() * 3) | 0;
    for (let i = 0; i < n; i++)
        obj[`k${String((rng() * 5) | 0)}`] = randValue(rng, depth + 1);
    return obj;
}
function collectPaths(value, path, out) {
    out.push([...path]);
    if (isUnknownArray(value)) {
        value.forEach((c, i) => {
            collectPaths(c, [...path, i], out);
        });
    }
    else if (isRecordValue(value)) {
        Object.keys(value).forEach((k) => {
            collectPaths(value[k], [...path, k], out);
        });
    }
    return out;
}
function at(v, p) {
    let acc = v;
    for (const k of p) {
        if (isUnknownArray(acc) && typeof k === 'number') {
            acc = acc[k];
        }
        else if (isRecordValue(acc) && typeof k === 'string') {
            acc = acc[k];
        }
        else {
            return undefined;
        }
    }
    return acc;
}
function mutate(rng, base) {
    const copy = structuredClone(base);
    const paths = collectPaths(copy, [], []).filter((p) => p.length > 0);
    const ops = 1 + ((rng() * 3) | 0);
    for (let i = 0; i < ops; i++) {
        if (paths.length === 0)
            break;
        const p = paths[(rng() * paths.length) | 0];
        if (p === undefined)
            continue;
        const op = rng();
        try {
            const parent = at(copy, p.slice(0, -1));
            const key = p[p.length - 1];
            if (key === undefined)
                continue;
            if (isUnknownArray(parent) && typeof key === 'number') {
                if (op < 0.45)
                    parent[key] = randValue(rng, 0);
                else if (op < 0.7)
                    parent.splice(key, 1);
                else if (op < 0.85) {
                    const cur = parent[key];
                    parent[key] = isUnknownArray(cur) ? cur.slice(0, 1) : { v: cur };
                }
                else {
                    const cur = parent[key];
                    if (cur !== null && typeof cur === 'object')
                        parent[key] = [cur, cur];
                }
            }
            else if (isRecordValue(parent) && typeof key === 'string') {
                if (op < 0.45)
                    parent[key] = randValue(rng, 0);
                else if (op < 0.7)
                    Reflect.deleteProperty(parent, key);
                else if (op < 0.85) {
                    const cur = parent[key];
                    parent[key] = isUnknownArray(cur) ? cur.slice(0, 1) : { v: cur };
                }
                else {
                    const cur = parent[key];
                    if (cur !== null && typeof cur === 'object')
                        parent[key] = [cur, cur];
                }
            }
        }
        catch { /* path raced an earlier op; skip */ }
    }
    return copy;
}
// ---- finding invariants ----
const SEVERITIES = new Set(['info', 'low', 'medium', 'high', 'critical']);
const CONFIDENCES = new Set([CONFIDENCE.confirmed, CONFIDENCE.estimated, CONFIDENCE.unverified]);
const MAX_MS = 250;
function checkFinding(f, label, violations) {
    if (!isObjectRecord(f)) {
        violations.push(`${label}: finding is not an object`);
        return;
    }
    const rec = f;
    if (!/^[0-9a-f]{12}$/.test(scalarText(rec['id'])))
        violations.push(`${label}: bad id ${jsonText(rec['id'])}`);
    for (const k of ['tool', 'source', 'mode', 'category', 'title', 'target', 'evidence', 'remediation', 'dedupe_key']) {
        if (typeof rec[k] !== 'string')
            violations.push(`${label}: ${k} is ${typeof rec[k]} (${jsonText(rec[k]).slice(0, 60)})`);
    }
    const severity = rec['severity'];
    if (typeof severity !== 'string' || !SEVERITIES.has(severity))
        violations.push(`${label}: severity ${jsonText(severity)}`);
    const confidence = rec['confidence'];
    if (typeof confidence !== 'string' || !CONFIDENCES.has(confidence))
        violations.push(`${label}: confidence ${jsonText(confidence)}`);
    const cve = rec['cve'];
    if (!isUnknownArray(cve) || cve.some((c) => typeof c !== 'string'))
        violations.push(`${label}: cve ${jsonText(cve).slice(0, 80)}`);
    const cvss = rec['cvss'];
    if (!(cvss === null || (typeof cvss === 'number' && Number.isFinite(cvss) && cvss >= 0 && cvss <= 10))) {
        violations.push(`${label}: cvss ${jsonText(cvss)} (want null or finite in [0,10])`);
    }
    if (typeof rec['kev'] !== 'boolean')
        violations.push(`${label}: kev is ${typeof rec['kev']}`);
    const sources = rec['sources'];
    if (!isUnknownArray(sources) || sources.length === 0 || sources.some((s) => typeof s !== 'string')) {
        violations.push(`${label}: sources ${jsonText(sources).slice(0, 60)}`);
    }
    const title = rec['title'];
    if (typeof title === 'string' && title.length > 161)
        violations.push(`${label}: title length ${String(title.length)}`);
    const evidence = rec['evidence'];
    if (typeof evidence === 'string' && evidence.length > 241)
        violations.push(`${label}: evidence length ${String(evidence.length)}`);
    const remediation = rec['remediation'];
    if (typeof remediation === 'string' && remediation.length > 301)
        violations.push(`${label}: remediation length ${String(remediation.length)}`);
    const json = jsonText(rec);
    if (json.includes('[object Object]'))
        violations.push(`${label}: "[object Object]" leak in ${json.slice(0, 220)}`);
}
// testssl confirmed provenance: dedupe tls|<id> must trace to a surviving
// entry with string id (not status/local) and string severity in the map.
const TESTSSL_SEV = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'WARN', 'INFO']);
const TESTSSL_LOCAL = /^(engine_problem|cmdline_.*|clientProblem\d*|old_fart|too_old_openssl|hostname_problem)$/;
function testsslConfirmedViolations(input, findings, label) {
    const violations = [];
    if (!isUnknownArray(input))
        return violations;
    const okIds = new Set();
    for (const e of input) {
        if (!isRecordValue(e))
            continue;
        const entryId = e['id'];
        if (typeof entryId !== 'string' || entryId === '')
            continue;
        if (entryId === 'scanTime' || entryId === 'scanProblem' || TESTSSL_LOCAL.test(entryId))
            continue;
        const entrySeverity = e['severity'];
        if (typeof entrySeverity === 'string' && TESTSSL_SEV.has(entrySeverity.toUpperCase()))
            okIds.add(entryId);
    }
    for (const f of findings) {
        if (f.confidence !== CONFIDENCE.confirmed)
            continue;
        const id = f.dedupe_key.replace(/^tls\|/, '');
        if (f.tool !== 'testssl' || !okIds.has(id))
            violations.push(`${label}: confirmed without provenance (dedupe=${f.dedupe_key})`);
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
            try {
                out = fn(input);
            }
            catch (e) {
                violations.push(`${name}#${String(i)} THROWS ${errorName(e)}: ${errorMessage(e).slice(0, 100)} input=${jsonText(input).slice(0, 300)}`);
                continue;
            }
            maxMs = Math.max(maxMs, performance.now() - t0);
            for (const f of out)
                checkFinding(f, `${name}#${String(i)}`, violations);
            if (name !== 'testssl') {
                for (const f of out)
                    if (f.confidence === CONFIDENCE.confirmed)
                        violations.push(`${name}#${String(i)}: CONFIRMED fabrication ${JSON.stringify(f).slice(0, 200)}`);
            }
            else {
                violations.push(...testsslConfirmedViolations(input, out, `${name}#${String(i)}`));
            }
            if (violations.length > 40)
                break;
        }
        t.diagnostic(`${name}: ${String(CASES)} cases, seed=${String(seed)}, baseFindings=${String(baseCount)}, maxMs=${maxMs.toFixed(1)}, violations=${String(violations.length)}`);
        assert.ok(maxMs < MAX_MS, `${name}: slowest case ${maxMs.toFixed(1)}ms >= ${String(MAX_MS)}ms`);
        assert.deepEqual(violations.slice(0, 5), [], `${name} invariant violations (first 5 of ${String(violations.length)})`);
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
            const current = ls[idx];
            if (current === undefined)
                continue;
            const op = rng();
            if (op < 0.3)
                ls[idx] = current.slice(0, (rng() * current.length) | 0);
            else if (op < 0.5)
                ls.splice(idx, 1);
            else if (op < 0.65)
                ls.splice(idx, 0, current);
            else if (op < 0.8)
                ls[idx] = `garbage{${String(idx)}`;
            else {
                const picked = lines[(rng() * lines.length) | 0];
                if (picked === undefined)
                    continue;
                const parsedObj = JSON.parse(picked);
                if (!isRecordValue(parsedObj))
                    continue;
                const keys = Object.keys(parsedObj);
                const delKey = keys[(rng() * keys.length) | 0];
                if (delKey === undefined)
                    continue;
                Reflect.deleteProperty(parsedObj, delKey);
                ls[idx] = JSON.stringify(parsedObj);
            }
        }
        const text = ls.join('\n');
        try {
            const r = readNucleiFindings(text, META);
            rejectedTotal += r.rejected;
            assert.ok(Number.isInteger(r.rejected) && r.rejected >= 0);
            for (const f of r.findings) {
                checkFinding(f, `nuclei-read#${String(i)}`, violations);
                if (f.confidence === CONFIDENCE.confirmed)
                    violations.push(`nuclei-read#${String(i)}: CONFIRMED fabrication`);
            }
        }
        catch (e) {
            violations.push(`nuclei-read#${String(i)} THROWS ${errorName(e)}: ${errorMessage(e).slice(0, 100)}`);
        }
        try {
            const out = normalizeNuclei(text, META);
            for (const f of out) {
                checkFinding(f, `nuclei#${String(i)}`, violations);
                if (f.confidence === CONFIDENCE.confirmed)
                    violations.push(`nuclei#${String(i)}: CONFIRMED fabrication`);
            }
        }
        catch (e) {
            // Documented strictness: clean rejection means Error/TypeError only.
            if (!(e instanceof Error))
                violations.push(`nuclei#${String(i)}: non-Error thrown`);
            else
                cleanRejects++;
        }
        if (violations.length > 40)
            break;
    }
    t.diagnostic(`nuclei: ${String(CASES)} cases, seed=999, rejectedLinesTotal=${String(rejectedTotal)}, strictCleanRejects=${String(cleanRejects)}, violations=${String(violations.length)}`);
    assert.deepEqual(violations.slice(0, 5), [], `nuclei invariant violations (first 5 of ${String(violations.length)})`);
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
                    checkFinding(f, `garbage-${name}#${String(i)}`, violations);
                    if (f.confidence === CONFIDENCE.confirmed)
                        violations.push(`garbage-${name}#${String(i)}: CONFIRMED from garbage ${jsonText(input).slice(0, 120)}`);
                }
            }
            catch (e) {
                violations.push(`garbage-${name}#${String(i)} THROWS ${errorName(e)}: ${errorMessage(e).slice(0, 100)} input=${jsonText(input).slice(0, 200)}`);
            }
        }
        if (violations.length > 40)
            break;
    }
    t.diagnostic(`garbage: ${String(calls)} adapter calls, seed=4242, violations=${String(violations.length)}`);
    assert.deepEqual(violations.slice(0, 5), [], `garbage invariant violations (first 5 of ${String(violations.length)})`);
});
// ---- deeply nested input must terminate promptly (quadratic guard) ----
test('fuzz depth: 500-deep nested values terminate promptly', { timeout: 60000 }, () => {
    let deep = 'CWE-79: Improper Neutralization';
    for (let i = 0; i < 500; i++)
        deep = [deep];
    let nest = { a: 1 };
    for (let i = 0; i < 500; i++)
        nest = { a: nest };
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
        if (parts.length !== 4 || parts.some((p) => !/^(0|[1-9][0-9]{0,2})$/.test(p) || Number(p) > 255))
            return false;
        const ip = parts.reduce((acc, p) => (acc << 8n) + BigInt(p), 0n);
        return !oracleRanges.some(([base, prefix]) => {
            const shift = 32n - prefix;
            return (ip >> shift) === (base >> shift);
        });
    };
    const toDotted = (n) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
    const rng = mulberry32(777);
    const cases = [];
    for (let i = 0; i < 1500; i++)
        cases.push(toDotted((rng() * 0x100000000) >>> 0));
    for (const [base, prefix] of oracleRanges) {
        const b = Number(base);
        const last = b + 2 ** (32 - Number(prefix)) - 1;
        for (const v of [b - 1, b, b + 1, last - 1, last, last + 1]) {
            if (v >= 0 && v <= 0xffffffff)
                cases.push(toDotted(v));
        }
    }
    cases.push('', 'not-an-ip', '01.2.3.4', '256.1.1.1', '1.2.3', '1.2.3.4.5', '1.2.3.4 ', ' 1.2.3.4', '0x08080808', '8.8.8.8', '1..2.3', '-1.2.3.4', '１.2.3.4');
    const violations = [];
    for (const c of cases) {
        let got;
        try {
            got = isPublicIPv4(c);
        }
        catch (e) {
            violations.push(`${JSON.stringify(c)} THROWS ${errorName(e)}`);
            continue;
        }
        if (typeof got !== 'boolean')
            violations.push(`${JSON.stringify(c)} -> non-boolean ${typeof got}`);
        else if (got !== oracle(c))
            violations.push(`${JSON.stringify(c)} -> ${String(got)}, oracle=${String(oracle(c))}`);
    }
    t.diagnostic(`isPublicIPv4: ${String(cases.length)} cases, seed=777, violations=${String(violations.length)}`);
    assert.deepEqual(violations.slice(0, 5), [], `isPublicIPv4 violations (first 5 of ${String(violations.length)})`);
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
        const pickedSeed = seeds[(rng() * seeds.length) | 0];
        assert.ok(pickedSeed !== undefined, 'seed pick should exist');
        let url = pickedSeed;
        const op = rng();
        if (op < 0.35) {
            const pick = hostile[(rng() * hostile.length) | 0];
            assert.ok(pick !== undefined, 'hostile pick should exist');
            url = url.replace(/^(https?:\/\/)/, `${pick}$1`);
        }
        else if (op < 0.6) {
            const pick = hostile[(rng() * hostile.length) | 0];
            assert.ok(pick !== undefined, 'hostile pick should exist');
            url += pick;
        }
        else if (op < 0.8)
            url = url.slice(0, (rng() * url.length) | 0);
        else {
            const pick = hostile[(rng() * hostile.length) | 0];
            assert.ok(pick !== undefined, 'hostile pick should exist');
            url = pick + url;
        }
        let result;
        try {
            result = classifyTarget(url);
        }
        catch (e) {
            violations.push(`#${String(i)} ${JSON.stringify(url)} THROWS ${errorName(e)}: ${errorMessage(e).slice(0, 80)}`);
            continue;
        }
        if (!['own', 'lab', 'refused'].includes(result.kind))
            violations.push(`#${String(i)} ${JSON.stringify(url)} bad kind ${JSON.stringify(result.kind)}`);
        let parsed = null;
        try {
            parsed = new URL(url);
        }
        catch { /* unparseable */ }
        if (parsed === null) {
            if (result.kind !== 'refused')
                violations.push(`#${String(i)} ${JSON.stringify(url)} unparseable but kind=${result.kind}`);
            continue;
        }
        if ((parsed.username !== '' || parsed.password !== '') && result.kind === 'own')
            violations.push(`#${String(i)} ${JSON.stringify(url)} credentials yet kind=own`);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:' && result.kind === 'own')
            violations.push(`#${String(i)} ${JSON.stringify(url)} non-http(s) yet kind=own`);
        if (result.kind === 'own' && !(ownHosts.has(parsed.hostname.toLowerCase()) && parsed.port === '')) {
            violations.push(`#${String(i)} ${JSON.stringify(url)} kind=own but host=${parsed.hostname} port=${parsed.port} ownHosts=${[...ownHosts].join(',')}`);
        }
        if (result.kind === 'lab' && !['127.0.0.1', 'localhost'].includes(parsed.hostname.toLowerCase())) {
            violations.push(`#${String(i)} ${JSON.stringify(url)} kind=lab but host=${parsed.hostname}`);
        }
    }
    t.diagnostic(`classifyTarget: ${String(CASES)} cases, seed=31337, violations=${String(violations.length)}`);
    assert.deepEqual(violations.slice(0, 5), [], `classifyTarget violations (first 5 of ${String(violations.length)})`);
});
