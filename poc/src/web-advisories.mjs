// Retire.js・CISA KEV の照合。Web 簡易診断の判定と、CLI の Retire.js 結果の分類で同じ規則を使う。所有：S2。
// 取り込むのは部品名・版の抽出パターン・影響範囲・公開識別子（CVE、GHSA）だけ。説明文と参照リンクは取り込まない。
// 版の根拠で分ける：同一オリジンの実ファイル（版の宣言・ハッシュ）で確かめた版は「確認済み」、
// ファイル名・URL・ver からの推定版は「CVE 候補」。配布元独自の版表記（例：1.12.4-wp）はバックポートの有無を
// 判定できないため「未確認」に分け、データが修正版として除外した版（例：1.12.4-aem）は候補から外す。
import { createHash } from 'node:crypto';
import vm from 'node:vm';

const VERSION = /^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/;
const MARKUP_COMPONENTS = new Set(['jquery', 'jquery-migrate', 'bootstrap', 'vue', 'react', 'react-dom', 'lodash', 'angularjs']);
const CVE = /^CVE-\d{4}-\d{4,10}$/;
const GHSA = /^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const SHA1 = /^[a-f0-9]{40}$/;
const SOURCE = /^https:\/\/github\.com\/RetireJS\/retire\.js\/blob\/[a-f0-9]{40}\/repository\/jsrepository-v6\.json$/;
const KEV_SOURCE = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
const KEV_VERSION = /^(\d{4})\.(0[1-9]|1[0-2])\.(0[1-9]|[12]\d|3[01])$/;
// GitHub Advisory Database is CC BY 4.0 (LICENSE.md, checked 2026-12-12). Only GHSA identifiers are used.
export const GHSA_LICENSE_URL = 'https://github.com/github/advisory-database/blob/main/LICENSE.md';
export const MAX_DATA_AGE_DAYS = 45;
const DISPLAY_LIMIT = 12;
const DAY_MS = 86_400_000;
const MAX_AGE_MS = MAX_DATA_AGE_DAYS * DAY_MS;
const MAX_ENTRIES = 40;

export const RETIRE_FORMAT = 'retire-v2';
const PLACEHOLDER = '§§version§§';
// Same substitution as Retire.js replaceVersion().
const VERSION_CLASS = '[0-9][0-9.a-z_\\-]+';
const COMPONENT_NAME = /^[@A-Za-z0-9][A-Za-z0-9@._/ -]{0,63}$/;
const SKIPPED_COMPONENTS = new Set(['retire-example', 'dont check']);
const RULE_VERSION = /^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$/;
const DETECTED_VERSION = /^[0-9][0-9.a-z_-]{0,63}$/;
const REPLACE_FORMAT = /^\/(.*[^\\])\/([^/]+)\/$/;
const REPLACEMENT = /^(?:\$[1-9]|[0-9.]){1,16}$/;
const MIN_SUFFIX = /(\.|-)min$/;
const HASH_LIKE = /^[0-9a-f]{7,}$/;
const BUILD_VARIANT = /(?:[.-](?:min|slim|bundle|esm|global|prod|production|runtime|common|umd|cjs|full|pack|packed))+$/;
const RELEASE = /^\d{1,9}(?:\.\d{1,9}){0,3}$/;
const PRERELEASE = /^\d{1,9}(?:\.\d{1,9}){0,3}(?:[-.]?(?:alpha|beta|rc|pre|preview|dev|canary|next|nightly|snapshot|a|b)(?:[-.]?\d{1,9})*)+$/;
const RELEASE_PREFIX = /^\d{1,9}(?:\.\d{1,9}){0,3}/;
const CONTENT_METHODS = new Set(['filecontent', 'filecontentreplace', 'hash', 'ast', 'license-banner']);
const IDENTIFIER_TYPES = new Set(['CVE', 'GHSA']);
const LIMITS = Object.freeze({
  components: 200, patterns: 64, patternLength: 2000, rules: 600, totalRules: 6000, ids: 50, ghsa: 5, excludes: 50, hashes: 5000,
});
const MATCH_LIMIT = 32;
const MAX_REFERENCES = 80;
const BANNER_SCAN_CHARS = 4_096;
const BANNER_HEADER = /^(?:@license[ \t]+)?(jQuery Migrate|jQuery|Bootstrap|Vue(?:\.js)?|ReactDOM|React|Lodash|AngularJS)[ \t]+v(\d{1,6}\.\d{1,6}\.\d{1,6}[a-z0-9._-]{0,40})(?=$|[ \t|])/i;
const BANNER_COMPONENTS = new Map([
  ['jquery migrate', 'jquery-migrate'], ['jquery', 'jquery'], ['bootstrap', 'bootstrap'], ['vue.js', 'vue'],
  ['vue', 'vue'], ['reactdom', 'react-dom'], ['react', 'react'], ['lodash', 'lodash'], ['angularjs', 'angularjs'],
]);
const KNOWN_SCRIPT_FILE = /^(?:jquery(?:-migrate)?|bootstrap|vue|react(?:-dom)?|lodash|angular(?:js)?)(?:[.-](\d{1,6}\.\d{1,6}\.\d{1,6}))?(?:[.-](?:slim|bundle|esm|global|prod|production|runtime|common|umd|cjs|min))*\.(?:js|mjs)$/i;
export const SCRIPT_LIMITS = Object.freeze({ maxFiles: 8, maxBytes: 1_048_576, timeoutMs: 750, budgetMs: 8_000 });
const SCRIPT_MEDIA = new Set([
  'application/javascript', 'text/javascript', 'application/x-javascript', 'text/x-javascript',
  'application/ecmascript', 'text/ecmascript', 'text/plain', 'application/octet-stream',
]);

function isCve(id) {
  return typeof id === 'string' && CVE.test(id);
}

function isRecord(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function strings(value) {
  return Array.isArray(value) ? value.filter(item => typeof item === 'string') : [];
}

function parseDateOrNaN(value) {
  try { return Date.parse(value); } catch { return Number.NaN; }
}

// ---- Versions (Retire.js semantics) ----

function comparable(part) {
  if (part === undefined) return 0;
  return /^[0-9]+$/.test(part) ? Number.parseInt(part, 10) : part;
}

// Port of isAtOrAbove() from Retire.js 6.1.2 (lib/retire.js) so range decisions match the CLI.
export function isRetireAtOrAbove(left, right) {
  const a = String(left).split(/[.\-+]/);
  const b = String(right).split(/[.\-+]/);
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
    const x = comparable(a[index]);
    const y = comparable(b[index]);
    if (typeof x !== typeof y) return typeof x === 'number';
    if (x > y) return true;
    if (x < y) return false;
  }
  return true;
}

// release / prerelease are upstream versions. Any other suffix marks a distributor build whose backports are unknown.
export function classifyVersion(raw) {
  if (typeof raw !== 'string' || !DETECTED_VERSION.test(raw)) return Object.freeze({ kind: 'invalid' });
  const version = raw.replace(BUILD_VARIANT, '').replace(/[._-]+$/, '');
  const base = RELEASE_PREFIX.exec(version)?.[0];
  if (!base) return Object.freeze({ kind: 'invalid' });
  const kind = RELEASE.test(version) ? 'release' : (PRERELEASE.test(version) ? 'prerelease' : 'distributor');
  return Object.freeze({ kind, version, base });
}

export function isContentMethod(method) {
  return CONTENT_METHODS.has(method);
}

function inRange(version, rule) {
  if (rule.below !== undefined && isRetireAtOrAbove(version, rule.below)) return false;
  return rule.atOrAbove === undefined || isRetireAtOrAbove(version, rule.atOrAbove);
}

// ---- Legacy projection (stable X.Y.Z ranges of eight libraries, CVE IDs only) ----

// This projection retains only component names, stable numeric bounds and public CVE identifiers.
export function projectRetireAdvisories(data, source, digest, publishedAt) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('Invalid Retire.js advisory data.');
  if (typeof source !== 'string' || !SOURCE.test(source) || typeof digest !== 'string' || !SHA256.test(digest)) throw new Error('Invalid advisory provenance.');
  const rules = [];
  for (const [name, component] of Object.entries(data)) {
    if (!MARKUP_COMPONENTS.has(name) || !Array.isArray(component?.vulnerabilities)) continue;
    for (const item of component.vulnerabilities) {
      if (!VERSION.test(item?.below ?? '') || (item.atOrAbove !== undefined && !VERSION.test(item.atOrAbove))
          || item.excludes !== undefined || !Array.isArray(item.identifiers?.CVE)) continue;
      const ids = item.identifiers.CVE.filter(isCve);
      if (ids.length) rules.push({ name, below: item.below, from: item.atOrAbove ?? null, ids });
    }
  }
  return prepareRetireCatalog({ source, digest, rules, publishedAt });
}

function prepareLegacyCatalog(snapshot) {
  if (typeof snapshot?.source !== 'string' || !SOURCE.test(snapshot.source) || typeof snapshot?.digest !== 'string' || !SHA256.test(snapshot.digest) || !Array.isArray(snapshot.rules)
    || snapshot.rules.length > 2000 || (snapshot.publishedAt !== undefined && !Number.isFinite(parseDateOrNaN(snapshot.publishedAt)))) {
    throw new Error('Invalid Retire.js advisory projection.');
  }
  const rules = snapshot.rules.map(rule => {
    if (!MARKUP_COMPONENTS.has(rule?.name) || !VERSION.test(rule.below ?? '')
      || (rule.from !== null && !VERSION.test(rule.from ?? ''))
      || !Array.isArray(rule.ids) || !rule.ids.length || rule.ids.length > 50 || !rule.ids.every(isCve)) {
      throw new Error('Invalid Retire.js version range.');
    }
    return Object.freeze({ ...rule, ids: Object.freeze([...rule.ids]) });
  });
  return Object.freeze({ ...snapshot, rules: Object.freeze(rules) });
}

export function prepareRetireCatalog(snapshot) {
  return snapshot?.format !== undefined ? prepareRepository(snapshot) : prepareLegacyCatalog(snapshot);
}

function legacyIndex(snapshot) {
  if (!Array.isArray(snapshot?.rules) || !snapshot.rules.length) return null;
  // Present-but-non-string provenance/date metadata makes the whole index unusable (null),
  // instead of throwing on conversion downstream. Absent fields keep the legacy fallbacks.
  const { publishedAt, source, digest } = snapshot;
  if ((publishedAt !== undefined && typeof publishedAt !== 'string')
      || (source !== undefined && typeof source !== 'string')
      || (digest !== undefined && typeof digest !== 'string')) return null;
  const byName = new Map();
  for (const rule of snapshot.rules) {
    if (typeof rule?.name !== 'string' || typeof rule.below !== 'string' || !VERSION.test(rule.below)
        || !(rule.from == null || (typeof rule.from === 'string' && VERSION.test(rule.from))) || !Array.isArray(rule.ids)) continue;
    const cve = rule.ids.filter(isCve);
    if (!cve.length) continue;
    byName.set(rule.name, [...(byName.get(rule.name) ?? []),
      { below: rule.below, ...(rule.from ? { atOrAbove: rule.from } : {}), excludes: [], cve, ghsa: [] }]);
  }
  return byName.size ? { byName, publishedAt, source, digest, legacy: true } : null;
}

// ---- Repository projection v2 (all Retire.js components, extractors, full ranges, CVE and GHSA IDs) ----

const repositories = new WeakMap();

function invalidRepository() {
  return new Error('Invalid Retire.js repository projection.');
}

function compilePattern(kind, raw) {
  if (typeof raw !== 'string' || !raw || raw.length > LIMITS.patternLength) throw invalidRepository();
  let source;
  let replacement = null;
  if (kind === 'filecontentreplace') {
    const parts = REPLACE_FORMAT.exec(raw);
    if (!parts || !REPLACEMENT.test(parts[2])) throw invalidRepository();
    source = parts[1].replaceAll(PLACEHOLDER, VERSION_CLASS);
    replacement = parts[2];
  } else {
    if (!raw.includes(`(${PLACEHOLDER})`)) throw invalidRepository();
    const body = raw.replaceAll(PLACEHOLDER, VERSION_CLASS);
    // Retire.js anchors file name patterns to the last path segment (splitAndMatchAll).
    source = kind === 'filename' ? `^${body}$` : body;
  }
  try {
    new RegExp(source, 'g');
  } catch {
    throw invalidRepository();
  }
  return { source, replacement };
}

function freezeRule(rule, allowGhsa) {
  if (!isRecord(rule)) throw invalidRepository();
  const { atOrAbove, below, excludes = [], cve = [], ghsa = [] } = rule;
  const validBound = bound => bound === undefined || (typeof bound === 'string' && RULE_VERSION.test(bound));
  if (!validBound(atOrAbove) || !validBound(below)
      || !Array.isArray(excludes) || excludes.length > LIMITS.excludes || !excludes.every(value => typeof value === 'string' && RULE_VERSION.test(value))
      || !Array.isArray(cve) || cve.length > LIMITS.ids || !cve.every(isCve)
      || !Array.isArray(ghsa) || ghsa.length > LIMITS.ghsa || !ghsa.every(id => typeof id === 'string' && GHSA.test(id))
      || (!allowGhsa && ghsa.length) || (!cve.length && !ghsa.length)) {
    throw invalidRepository();
  }
  return Object.freeze({
    ...(atOrAbove !== undefined && { atOrAbove }), ...(below !== undefined && { below }),
    excludes: Object.freeze([...excludes]), cve: Object.freeze([...cve]), ghsa: Object.freeze([...ghsa]),
  });
}

function prepareRepository(snapshot) {
  const { format, source, digest, publishedAt, identifiers, dropped, components } = snapshot ?? {};
  if (format !== RETIRE_FORMAT || typeof source !== 'string' || !SOURCE.test(source) || typeof digest !== 'string' || !SHA256.test(digest)
      || typeof publishedAt !== 'string' || !Number.isFinite(Date.parse(publishedAt))
      || !Array.isArray(identifiers) || !identifiers.includes('CVE') || !identifiers.every(type => IDENTIFIER_TYPES.has(type))
      || !Array.isArray(components) || components.length > LIMITS.components) {
    throw invalidRepository();
  }
  const allowGhsa = identifiers.includes('GHSA');
  const index = {
    byName: new Map(), contentJobs: [], referenceJobs: [], hashes: new Map(), allowGhsa, legacy: false,
    source, digest, publishedAt: new Date(Date.parse(publishedAt)).toISOString(),
  };
  const names = new Set();
  let totalRules = 0;
  const prepared = components.map((component) => {
    const { name, extractors, rules } = component ?? {};
    if (typeof name !== 'string' || !COMPONENT_NAME.test(name) || SKIPPED_COMPONENTS.has(name) || names.has(name)
        || !isRecord(extractors) || !Array.isArray(rules) || rules.length > LIMITS.rules) {
      throw invalidRepository();
    }
    names.add(name);
    const copy = {};
    for (const kind of ['filename', 'uri', 'filecontent', 'filecontentreplace']) {
      const list = extractors[kind] ?? [];
      if (!Array.isArray(list) || list.length > LIMITS.patterns) throw invalidRepository();
      copy[kind] = Object.freeze(list.map((raw) => {
        const target = kind === 'filename' || kind === 'uri' ? kind : 'content';
        (target === 'content' ? index.contentJobs : index.referenceJobs).push({ name, method: kind, target, ...compilePattern(kind, raw) });
        return raw;
      }));
    }
    const hashes = extractors.hashes ?? {};
    if (!isRecord(hashes)) throw invalidRepository();
    for (const [hash, version] of Object.entries(hashes)) {
      if (!SHA1.test(hash) || typeof version !== 'string' || !DETECTED_VERSION.test(version) || index.hashes.size >= LIMITS.hashes) {
        throw invalidRepository();
      }
      if (!index.hashes.has(hash)) index.hashes.set(hash, Object.freeze({ name, version }));
    }
    copy.hashes = Object.freeze({ ...hashes });
    totalRules += rules.length;
    if (totalRules > LIMITS.totalRules) throw invalidRepository();
    const frozenRules = Object.freeze(rules.map(rule => freezeRule(rule, allowGhsa)));
    if (frozenRules.length) index.byName.set(name, frozenRules);
    return Object.freeze({ name, extractors: Object.freeze(copy), rules: frozenRules });
  });
  const counts = isRecord(dropped)
    ? Object.fromEntries(Object.entries(dropped).filter(([key, value]) => /^[a-zA-Z]{1,32}$/.test(key) && Number.isSafeInteger(value) && value >= 0))
    : undefined;
  index.contentScan = index.contentJobs.map(({ source: pattern, replacement }) => [pattern, replacement, 'content']);
  index.referenceScan = index.referenceJobs.map(({ source: pattern, target }) => [pattern, null, target]);
  const result = Object.freeze({
    format, source, digest, publishedAt: index.publishedAt, identifiers: Object.freeze([...identifiers]),
    ...(counts && { dropped: Object.freeze(counts) }),
    components: Object.freeze(prepared),
  });
  repositories.set(result, index);
  if (snapshot !== result && typeof snapshot === 'object') repositories.set(snapshot, index);
  return result;
}

// Inspection fails soft like kevIndex(): invalid projections map to a null index, cached by
// identity in the WeakMap. prepareRetireCatalog stays fail-closed; only inspection is softened.
function repositoryIndex(snapshot) {
  try {
    if (snapshot?.format !== RETIRE_FORMAT) return null;
    if (repositories.has(snapshot)) return repositories.get(snapshot);
    try {
      return repositories.get(prepareRepository(snapshot)) ?? null;
    } catch {
      if (snapshot !== null && (typeof snapshot === 'object' || typeof snapshot === 'function')) {
        repositories.set(snapshot, null);
      }
      return null;
    }
  } catch {
    return null;
  }
}

function retireIndex(snapshot) {
  try {
    return repositoryIndex(snapshot) ?? legacyIndex(snapshot);
  } catch {
    return null;
  }
}

// Projects the local Retire.js jsrepository-v6.json: extractors, ranges (pre-release bounds and excludes included)
// and public identifiers. Summaries, details, links and CWE/severity text are not copied.
export function projectRetireRepository(data, source, digest, publishedAt, { includeGhsa = true } = {}) {
  if (!isRecord(data)) throw new Error('Invalid Retire.js advisory data.');
  if (typeof source !== 'string' || !SOURCE.test(source) || typeof digest !== 'string' || !SHA256.test(digest)) throw new Error('Invalid advisory provenance.');
  const dropped = { unidentified: 0, ghsaOnly: 0, invalidRange: 0 };
  const components = [];
  for (const [name, component] of Object.entries(data)) {
    if (SKIPPED_COMPONENTS.has(name) || !COMPONENT_NAME.test(name) || !isRecord(component)) continue;
    const rules = [];
    for (const item of Array.isArray(component.vulnerabilities) ? component.vulnerabilities : []) {
      const cve = [...new Set(strings(item?.identifiers?.CVE).filter(isCve))];
      const githubId = item?.identifiers?.githubID;
      const ghsa = typeof githubId === 'string' && GHSA.test(githubId) ? [githubId] : [];
      if (!cve.length && !ghsa.length) {
        dropped.unidentified += 1;
        continue;
      }
      if (!cve.length && !includeGhsa) {
        dropped.ghsaOnly += 1;
        continue;
      }
      const excludes = item.excludes ?? [];
      const bounds = [item.atOrAbove, item.below].filter(bound => bound !== undefined);
      if (!bounds.every(bound => typeof bound === 'string' && RULE_VERSION.test(bound))
          || !Array.isArray(excludes) || !excludes.every(value => typeof value === 'string' && RULE_VERSION.test(value))) {
        dropped.invalidRange += 1;
        continue;
      }
      rules.push({
        ...(item.atOrAbove !== undefined && { atOrAbove: item.atOrAbove }), ...(item.below !== undefined && { below: item.below }),
        excludes: [...excludes], cve, ghsa: includeGhsa ? ghsa : [],
      });
    }
    const extractors = isRecord(component.extractors) ? component.extractors : {};
    const hashes = Object.fromEntries(Object.entries(isRecord(extractors.hashes) ? extractors.hashes : {})
      .filter(([hash, version]) => SHA1.test(hash) && typeof version === 'string' && DETECTED_VERSION.test(version)));
    const projected = {
      filename: strings(extractors.filename), uri: strings(extractors.uri), filecontent: strings(extractors.filecontent),
      filecontentreplace: strings(extractors.filecontentreplace), hashes,
    };
    const detectable = Object.values(projected).some(value => (Array.isArray(value) ? value.length : Object.keys(value).length));
    if (detectable || rules.length) components.push({ name, extractors: projected, rules });
  }
  return prepareRetireCatalog({
    format: RETIRE_FORMAT, source, digest, publishedAt,
    identifiers: includeGhsa ? ['CVE', 'GHSA'] : ['CVE'], dropped, components,
  });
}

// ---- Detection from script references and same-origin script bodies ----

// Runs in a separate context only to enforce a hard time limit on Retire.js patterns. It is not a security sandbox.
const SCANNER = new vm.Script(`(() => {
  'use strict';
  const found = [];
  for (let t = 0; t < texts.length; t += 1) {
    const kind = texts[t][0];
    const text = texts[t][1];
    for (let j = 0; j < jobs.length; j += 1) {
      if (jobs[j][2] !== kind) continue;
      const pattern = new RegExp(jobs[j][0], 'g');
      let count = 0;
      for (let match = pattern.exec(text); match !== null && count < limit; match = pattern.exec(text)) {
        if (match[0] === '') pattern.lastIndex += 1;
        const value = jobs[j][1] === null ? match[1] : match[0].replace(new RegExp(jobs[j][0]), jobs[j][1]);
        if (typeof value === 'string') found.push([t, j, value]);
        count += 1;
      }
    }
  }
  return found;
})()`, { filename: 'web-advisories-scan.js' });

function runScanner(jobs, texts, timeoutMs) {
  const context = vm.createContext({ jobs, texts, limit: MATCH_LIMIT }, { codeGeneration: { strings: false, wasm: false } });
  const found = SCANNER.runInContext(context, { timeout: timeoutMs });
  const results = [];
  for (let index = 0; index < found.length && results.length < 4096; index += 1) {
    const [text, job, value] = found[index];
    if (Number.isInteger(text) && Number.isInteger(job) && typeof value === 'string' && value.length <= 128) {
      results.push([text, job, value]);
    }
  }
  return results;
}

function boundedInteger(value, fallback, minimum, maximum) {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) throw new Error('Invalid script inspection limit.');
  return value;
}

function httpReference(reference) {
  const raw = typeof reference === 'string' ? reference : reference?.url;
  if (typeof raw !== 'string' || raw.length > 2048) return null;
  try {
    const url = new URL(raw);
    return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password ? url : null;
  } catch {
    return null;
  }
}

function retireVersion(value) {
  const version = value.replace(MIN_SUFFIX, '');
  return classifyVersion(version).kind === 'invalid' ? null : version;
}

// Retire.js scanFileName + scanUri on script URLs. Query strings and fragments are not used.
export function detectReferenceComponents(references, snapshot, { timeoutMs = 250, referenceConflicts = [] } = {}) {
  const index = repositoryIndex(snapshot);
  const list = (Array.isArray(references) ? references : [references]).slice(0, MAX_REFERENCES);
  if (!index || !index.referenceScan.length) return [];
  const texts = [];
  const owners = [];
  const conflictList = Array.isArray(referenceConflicts) ? referenceConflicts : [];
  const conflicts = new Set(conflictList.flatMap((entry) => {
    const { url, name } = entry ?? {};
    const parsed = httpReference(url);
    if (!parsed) return [];
    parsed.hash = '';
    return [`${parsed.href}\u0000${name}`];
  }));
  const urls = new Map();
  list.forEach((reference, position) => {
    const url = httpReference(reference);
    if (!url) return;
    url.hash = '';
    urls.set(position, url.href);
    texts.push(['filename', url.pathname.split('/').at(-1)], ['uri', url.origin + url.pathname]);
    owners.push(position, position);
  });
  if (!texts.length) return [];
  let found;
  try {
    found = runScanner(index.referenceScan, texts, timeoutMs);
  } catch {
    return [];
  }
  const detections = new Map();
  for (const [text, job, value] of found) {
    const version = retireVersion(value);
    if (!version || HASH_LIKE.test(version)) continue;
    const { name, method } = index.referenceJobs[job];
    const reference = owners[text];
    if (conflicts.has(`${urls.get(reference)}\u0000${name}`)) continue;
    const key = `${reference}|${name}`;
    const previous = detections.get(key);
    if (previous === undefined) detections.set(key, Object.freeze({ name, version, method, reference }));
    else if (previous?.version !== version) detections.set(key, null);
  }
  return [...detections.values()].filter(Boolean);
}

// Only leading license comments can independently declare a package version.
function licenseBannerDetections(content) {
  let prefix = content.slice(0, BANNER_SCAN_CHARS).trimStart();
  const detections = [];
  for (let comment = 0; comment < 4 && prefix.startsWith('/*'); comment += 1) {
    const end = prefix.indexOf('*/', 2);
    if (end < 0) break;
    const licensed = prefix.startsWith('/*!') || prefix.startsWith('/**');
    const lines = prefix.slice(2, end).replace(/^[!*]/, '').split('\n')
      .map((line) => line.trim().replace(/^\*[ \t]*/, '')).filter(Boolean);
    prefix = prefix.slice(end + 2).trimStart();
    const first = lines[0] ?? '';
    if (!licensed && !first.startsWith('@license')) continue;
    const header = first === '@license' ? (lines[1] ?? '') : first;
    const match = BANNER_HEADER.exec(header);
    if (!match) continue;
    const name = BANNER_COMPONENTS.get(match[1].toLowerCase());
    // React's shared license banner can describe another distribution such as react-dom.
    if (name === 'react' && lines.some((line) => /^react-(?:dom|server-dom)(?:\W|$)/i.test(line))) continue;
    const version = retireVersion(match[2]);
    if (version) detections.push({ name, version, method: 'license-banner' });
  }
  return detections;
}

// Preserve Retire.js precedence and check it against explicit leading license declarations.
export function detectContentComponents(body, snapshot, { maxBytes = SCRIPT_LIMITS.maxBytes, timeoutMs = SCRIPT_LIMITS.timeoutMs } = {}) {
  const index = repositoryIndex(snapshot);
  if (!index) return { state: 'no-data', detections: [] };
  const bytes = Buffer.isBuffer(body) ? body : (typeof body === 'string' ? Buffer.from(body, 'utf8') : null);
  if (!bytes) return { state: 'invalid', detections: [] };
  if (bytes.length > maxBytes) return { state: 'too-large', detections: [] };
  const content = bytes.toString('utf8').replace(/\r\n|\r/g, '\n');
  let found;
  try {
    found = runScanner(index.contentScan, [['content', content]], timeoutMs);
  } catch (error) {
    return { state: error?.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT' ? 'timeout' : 'error', detections: [] };
  }
  const hits = { filecontent: [], filecontentreplace: [] };
  for (const [, job, value] of found) {
    const { name, method } = index.contentJobs[job];
    const version = retireVersion(value);
    if (version) hits[method].push({ name, version, method });
  }
  let chosen = hits.filecontent.length ? hits.filecontent : hits.filecontentreplace;
  if (!chosen.length) {
    const hashed = index.hashes.get(createHash('sha1').update(content).digest('hex'));
    if (hashed) chosen = [{ name: hashed.name, version: hashed.version, method: 'hash' }];
  }
  const versionsByName = new Map();
  for (const detection of [...chosen, ...licenseBannerDetections(content)]) {
    const { name, version } = detection;
    const normalized = classifyVersion(version).version;
    const versions = versionsByName.get(name) ?? new Map();
    if (!versions.has(normalized)) versions.set(normalized, detection);
    versionsByName.set(name, versions);
  }
  const detections = [];
  const ambiguous = [];
  for (const [name, versions] of versionsByName) {
    // Distinct markers in one body can be stale or bundled. They do not establish one served version.
    if (versions.size > 1) ambiguous.push(name);
    else detections.push(Object.freeze(versions.values().next().value));
  }
  return { state: 'inspected', detections: detections.slice(0, MATCH_LIMIT), ...(ambiguous.length && { ambiguous }) };
}

// Only absolute HTTPS script URLs on the audited origin are eligible for body inspection.
export function selectSameOriginScripts(target, urls, { maxFiles = SCRIPT_LIMITS.maxFiles } = {}) {
  const page = new URL(target);
  const limit = boundedInteger(maxFiles, SCRIPT_LIMITS.maxFiles, 1, 20);
  const seen = new Set();
  const ranked = [[], [], []];
  let rejected = 0;
  for (const raw of Array.isArray(urls) ? urls : []) {
    const url = typeof raw === 'string' ? httpReference(raw) : null;
    if (url?.protocol !== 'https:' || url.origin !== page.origin) {
      rejected += 1;
      continue;
    }
    url.hash = '';
    if (seen.has(url.href)) continue;
    seen.add(url.href);
    const library = KNOWN_SCRIPT_FILE.exec(url.pathname.split('/').at(-1));
    // Rank exact basenames for body inspection. Query parameters do not establish the version.
    const priority = library?.[1] ? 0 : library ? 1 : 2;
    ranked[priority].push(url);
  }
  const paths = new Set();
  const preferred = [];
  const variants = [];
  for (const url of ranked.flat()) {
    (paths.has(url.pathname) ? variants : preferred).push(url.href);
    paths.add(url.pathname);
  }
  const selected = [...preferred, ...variants].slice(0, limit);
  return { selected, unique: seen.size, rejected, overflow: seen.size - selected.length };
}

function distinctReferences(references, include) {
  const urls = new Set();
  for (const raw of Array.isArray(references) ? references : []) {
    const url = httpReference(raw);
    if (!url || !include(url)) continue;
    url.hash = '';
    urls.add(url.href);
  }
  return [...urls];
}

function responseBody(response) {
  if (Buffer.isBuffer(response?.body)) return response.body;
  if (response?.body instanceof Uint8Array) return Buffer.from(response.body);
  return typeof response?.body === 'string' ? Buffer.from(response.body, 'utf8') : null;
}

// Collects version evidence for the CVE/EOL checks. fetchScript is the caller's pinned, same-host HTTPS transport;
// it is called only for same-origin URLs of an allowed HTTPS target. External URLs are read as strings, never fetched.
export async function collectScriptEvidence({
  target, allowedHosts, sameOriginScripts = [], externalScripts = [], referenceHints = [], referenceConflicts = [], fetchScript, snapshot,
  maxFiles, maxBytes, timeoutMs, budgetMs,
} = {}) {
  const page = new URL(target);
  if (page.protocol !== 'https:' || page.username || page.password
      || !Array.isArray(allowedHosts) || !allowedHosts.includes(page.hostname)) {
    throw new Error('Script inspection requires an allowed HTTPS target.');
  }
  const bytesLimit = boundedInteger(maxBytes, SCRIPT_LIMITS.maxBytes, 1, 2 * 1_048_576);
  const scanLimit = boundedInteger(timeoutMs, SCRIPT_LIMITS.timeoutMs, 10, 5_000);
  const budget = boundedInteger(budgetMs, SCRIPT_LIMITS.budgetMs, 100, 60_000);
  const { selected, unique, rejected, overflow } = selectSameOriginScripts(target, sameOriginScripts, { maxFiles });
  const summary = {
    sameOrigin: unique, selected: selected.length, inspected: 0, failed: 0, rejectedType: 0, tooLarge: 0, timedOut: 0,
    notFetched: overflow, rejected,
  };
  if (!repositoryIndex(snapshot)) return { detections: [], summary: { ...summary, notFetched: unique } };
  const sameOrigin = distinctReferences(sameOriginScripts, (url) => url.origin === page.origin);
  const external = distinctReferences(externalScripts, (url) => url.origin !== page.origin);
  const referenced = [...sameOrigin, ...external];
  const positions = new Map(referenced.map((href, reference) => [href, reference]));
  const references = detectReferenceComponents(referenced, snapshot, { referenceConflicts });
  const hints = Array.isArray(referenceHints) ? referenceHints : [];
  for (const hint of hints) {
    const { url, name, version } = hint ?? {};
    const parsed = httpReference(url);
    if (!parsed || typeof name !== 'string' || !COMPONENT_NAME.test(name) || classifyVersion(version).kind === 'invalid') continue;
    parsed.hash = '';
    const reference = positions.get(parsed.href);
    if (reference !== undefined) references.push({ name, version, method: 'reference', reference });
  }
  const content = new Map();
  if (typeof fetchScript !== 'function') {
    summary.notFetched += selected.length;
  } else {
    const started = performance.now();
    for (const url of selected) {
      if (performance.now() - started > budget) {
        summary.notFetched += 1;
        continue;
      }
      let response;
      try {
        response = await fetchScript(url);
      } catch {
        summary.failed += 1;
        continue;
      }
      const media = String(response?.contentType ?? '').split(';')[0].trim().toLowerCase();
      const body = responseBody(response);
      if (response?.status !== 200 || !body) summary.failed += 1;
      else if (media && !SCRIPT_MEDIA.has(media)) summary.rejectedType += 1;
      else if (response.truncated === true || body.length > bytesLimit) summary.tooLarge += 1;
      else {
        const result = detectContentComponents(body, snapshot, { maxBytes: bytesLimit, timeoutMs: scanLimit });
        if (result.state === 'inspected') {
          summary.inspected += 1;
          content.set(url, result);
          if (result.ambiguous) summary.ambiguous = (summary.ambiguous ?? 0) + 1;
        } else if (result.state === 'timeout') summary.timedOut += 1;
        else if (result.state === 'too-large') summary.tooLarge += 1;
        else summary.failed += 1;
      }
    }
  }
  const detections = [];
  const seenReferences = new Set();
  for (const detection of references) {
    const href = referenced[detection.reference];
    const url = new URL(href);
    const body = content.get(href);
    // The served body supersedes the file name for the same component.
    if (body?.detections.some(({ name }) => name === detection.name) || body?.ambiguous?.includes(detection.name)) continue;
    const key = `${detection.reference}|${detection.name}|${classifyVersion(detection.version).version}`;
    if (seenReferences.has(key)) continue;
    seenReferences.add(key);
    detections.push(Object.freeze({ name: detection.name, version: detection.version, method: detection.method,
      origin: url.origin === page.origin ? 'same-origin' : 'external' }));
  }
  for (const body of content.values()) {
    for (const detection of body.detections) detections.push(Object.freeze({ ...detection, origin: 'same-origin' }));
  }
  return { detections, summary: Object.freeze(summary) };
}

// ---- Correlation ----

function collectEntries(components) {
  const entries = new Map();
  let inputs = 0;
  for (const component of Array.isArray(components) ? components : []) {
    inputs += 1;
    const { name, version, method } = component ?? {};
    const info = classifyVersion(version);
    if (typeof name !== 'string' || !COMPONENT_NAME.test(name) || info.kind === 'invalid') continue;
    const key = `${name}\u0000${info.version}`;
    const entry = entries.get(key) ?? { name, info };
    if (isContentMethod(method) && (!entry.bodyMethod || entry.bodyMethod === 'license-banner')) entry.bodyMethod = method;
    entries.set(key, entry);
  }
  const list = [...entries.values()];
  return { entries: list.slice(0, MAX_ENTRIES), inputs, overflow: Math.max(0, list.length - MAX_ENTRIES) };
}

function rowsFor(name, version, rules, extra = {}) {
  const rows = [];
  for (const rule of rules) {
    const [ghsa] = rule.ghsa;
    if (rule.cve.length) {
      for (const cve of rule.cve) rows.push({ component: name, version, cve, ...(ghsa && { ghsa }), ...extra });
    } else if (ghsa) {
      rows.push({ component: name, version, ghsa, ...extra });
    }
  }
  return rows;
}

function uniqueRows(rows) {
  const seen = new Set();
  return rows.filter(row => {
    const key = `${row.component}|${row.version}|${row.cve ?? row.ghsa}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).map(row => Object.freeze(row));
}

function correlate(entries, byName) {
  const confirmed = [];
  const candidates = [];
  const indeterminate = [];
  const excluded = [];
  let covered = 0;
  for (const { name, info, bodyMethod } of entries) {
    const rules = byName.get(name);
    if (!rules?.length) continue;
    covered += 1;
    const matched = [];
    const patched = [];
    for (const rule of rules) {
      const affected = inRange(info.version, rule) || (info.kind === 'distributor' && inRange(info.base, rule));
      if (affected) (rule.excludes.includes(info.version) ? patched : matched).push(rule);
    }
    const matchedIds = new Set(matched.flatMap(rule => [...rule.cve, ...rule.ghsa]));
    excluded.push(...rowsFor(name, info.version, patched).filter(row => !matchedIds.has(row.cve ?? row.ghsa)));
    if (!matched.length) continue;
    if (info.kind === 'distributor') indeterminate.push(...rowsFor(name, info.version, matched));
    else if (bodyMethod) confirmed.push(...rowsFor(name, info.version, matched, {
      basis: 'confirmed',
      basisLabel: bodyMethod === 'license-banner' ? '版確認済み（実ファイルのライセンス表記）' : '版確認済み（実ファイルの版）',
    }));
    else candidates.push(...rowsFor(name, info.version, matched, { basis: 'candidate', basisLabel: 'CVE 候補（推定版）' }));
  }
  return {
    confirmed: uniqueRows(confirmed), candidates: uniqueRows(candidates),
    indeterminate: uniqueRows(indeterminate), excluded: uniqueRows(excluded), covered,
  };
}

function summarizeMatches(values) {
  const text = values.slice(0, DISPLAY_LIMIT).join('、');
  return values.length > DISPLAY_LIMIT ? `${text}（全${values.length}件中${DISPLAY_LIMIT}件表示）` : text;
}

function pairLabels(rows) {
  return rows.map(row => `${row.component} ${row.version} → ${row.cve ?? row.ghsa}`);
}

function scriptCoverage(summary) {
  if (!isRecord(summary)) return '';
  const count = key => (Number.isSafeInteger(summary[key]) && summary[key] >= 0 ? summary[key] : 0);
  const gaps = [['取得失敗', 'failed'], ['対象外の形式', 'rejectedType'], ['上限超過', 'tooLarge'], ['解析時間の上限', 'timedOut'],
    ['同じファイル内で版候補が矛盾', 'ambiguous'], ['未取得', 'notFetched']]
    .filter(([, key]) => count(key)).map(([label, key]) => `${label} ${count(key)}件`);
  return [`同一オリジンの JS ${count('sameOrigin')}件中 実体を確認 ${count('inspected')}件`, ...gaps].join('、');
}

const CVE_COMMON = {
  id: 'cve-correlation', category: 'cve', title: '既知の CVE 照合', scoreable: false,
  criterion: '識別した版をローカルの Retire.js データの影響範囲（プレリリース境界と除外を含む）と照合します。同一オリジンの実ファイルの版宣言・ハッシュで確かめた版は「版確認済みの照合候補」、ファイル名・URL から推定した版は「推定版の照合候補」として表示します。配布元独自の版表記はバックポートの有無を判定できないため未確認に分けます。',
  verify: '管理側で実際に配布しているファイルの出所、バージョン、パッチ適用状況を確認し、再診断してください。',
  recommendation: '版が未確認の場合は、まず管理画面や配布元で使用中の版を確認してください。照合候補があれば、提供元の修正版と移行手順を確認してください。',
};

function isFresh(publishedAt, now, legacy) {
  // Legacy projections without a date keep their previous behaviour. Repository projections always carry one.
  if (publishedAt === undefined) return legacy;
  const age = now.getTime() - Date.parse(publishedAt);
  return age >= 0 && age <= MAX_AGE_MS;
}

function cveEvidence(result) {
  const { confirmed, candidates, indeterminate } = result;
  const backport = indeterminate.length ? '配布元独自の版表記の版はバックポートの有無を判定できないため未確認として分けました。' : '';
  if (confirmed.length) {
    return '版確認済みの照合候補は同一オリジンの実ファイルの版宣言またはハッシュで版を確かめたものです。推定版の照合候補はファイル名・URL が根拠です。'
      + backport + '版を変えない個別の修正（バックポート）、サイト上での利用箇所と悪用可能性は未確認です。';
  }
  if (candidates.length) return '公開ファイル名やURLから推定した版が既知の影響範囲と一致した候補です。実ファイルやパッチの有無は未確認です。' + backport;
  if (indeterminate.length) return '影響範囲に入る版がありますが、配布元独自の版表記のためバックポートの有無を判定できず、未確認とします。';
  return '照合対象で候補は見つかりませんでした。該当情報がない製品や未対応の版範囲は未確認です。';
}

function evaluateAdvisories(components, snapshot, { now = new Date(), scripts } = {}) {
  const index = retireIndex(snapshot);
  const none = { confirmedCves: [], candidateCves: [], indeterminate: 0 };
  const coverage = scriptCoverage(scripts);
  const sourceUrl = SOURCE.test(index?.source ?? '') ? index.source : undefined;
  const dataset = sourceUrl ? {
    sourceUrl,
    source: `Retire.js（Apache-2.0、影響範囲と公開 ID の抜粋） ${sourceUrl} / 版の日付 ${index.publishedAt ?? '未設定'} / 元データ SHA-256 ${index.digest}`,
  } : {};
  if (index && !isFresh(index.publishedAt, now, index.legacy)) {
    return { check: { ...CVE_COMMON, ...dataset, status: 'unverified',
      evidence: `データの公開日が鮮度の条件（${MAX_DATA_AGE_DAYS}日以内）を満たしません。`,
      observedValue: coverage ? `未照合 ／ ${coverage}` : '未照合' }, ...none };
  }
  if (!index || !Array.isArray(components) || !components.length) {
    return {
      check: { ...CVE_COMMON, ...dataset, status: 'unverified', evidence: index
        ? '照合対象となるバージョンを確認できませんでした。'
        : '利用範囲を確認済みの照合データがありません。',
        observedValue: coverage ? `未照合 ／ ${coverage}` : '未照合' },
      ...none,
    };
  }
  const { entries, inputs, overflow } = collectEntries(components);
  const result = correlate(entries, index.byName);
  const { confirmed, candidates, indeterminate, excluded } = result;
  const segments = [
    ...(confirmed.length ? [`版確認済みの照合候補 ${confirmed.length}件：${summarizeMatches(pairLabels(confirmed))}`] : []),
    ...(candidates.length ? [`推定版の照合候補 ${candidates.length}件：${summarizeMatches(pairLabels(candidates))}`] : []),
    ...(indeterminate.length ? [`バックポート判定不能（未確認） ${indeterminate.length}件：${summarizeMatches(pairLabels(indeterminate))}`] : []),
    ...(excluded.length ? [`修正版としてデータで除外 ${excluded.length}件：${summarizeMatches(pairLabels(excluded))}`] : []),
    ...(!confirmed.length && !candidates.length ? [`同梱データで照合した識別候補 ${result.covered}件 / 検出候補 ${inputs}件`] : []),
    ...(overflow ? [`照合の上限（${MAX_ENTRIES}件）を超えた ${overflow}件は未照合`] : []),
    ...(coverage ? [coverage] : []),
  ];
  const usesGhsa = [confirmed, candidates, indeterminate, excluded].some(rows => rows.some(row => row.ghsa));
  const cves = rows => [...new Set(rows.map(row => row.cve).filter(Boolean))];
  return {
    check: {
      ...CVE_COMMON,
      status: confirmed.length || candidates.length ? 'review' : 'unverified',
      evidence: cveEvidence(result) + 'この照合データは CVSS 深刻度や提供元が指定した修正版を収録していません。',
      observedValue: segments.join(' ／ '),
      sourceUrl: usesGhsa && sourceUrl ? [sourceUrl, GHSA_LICENSE_URL] : sourceUrl,
      source: dataset.source && (dataset.source
        + (usesGhsa ? ` ／ GHSA ID：GitHub Advisory Database（CC BY 4.0、ID のみ抜粋） ${GHSA_LICENSE_URL}` : '')),
      // Rows for the report tables: matched rows carry basis (confirmed / candidate). Backport-unknown rows stay apart.
      candidates: [...confirmed, ...candidates],
      indeterminate,
      excluded,
      counts: { confirmed: confirmed.length, candidate: candidates.length, indeterminate: indeterminate.length, excluded: excluded.length },
    },
    confirmedCves: cves(confirmed),
    candidateCves: cves(candidates),
    indeterminate: indeterminate.length,
  };
}

// ---- CISA KEV ----

// Prepared catalogs and the invalid marker (null) are cached by identity, mirroring the
// Retire.js repository index. prepareKevCatalog stays fail-closed; only inspection fails soft.
const kevCatalogs = new WeakMap();

export function prepareKevCatalog(catalog) {
  const cacheable = catalog !== null && typeof catalog === 'object';
  if (cacheable && kevCatalogs.has(catalog)) {
    const cached = kevCatalogs.get(catalog);
    if (cached) return cached;
    throw new Error('Invalid CISA KEV catalog projection.');
  }
  try {
    const { catalogVersion, sha256, ids } = catalog ?? {};
    if (typeof catalogVersion !== 'string' || !KEV_VERSION.test(catalogVersion)
        || typeof sha256 !== 'string' || !SHA256.test(sha256) || !Array.isArray(ids) || !ids.length) {
      throw new Error('Invalid CISA KEV catalog projection.');
    }
    const entries = [...ids];
    if (!entries.every(isCve) || new Set(entries).size !== entries.length) {
      throw new Error('Invalid CISA KEV catalog identifiers.');
    }
    const prepared = Object.freeze({ catalogVersion, sha256, ids: Object.freeze(entries) });
    if (cacheable) kevCatalogs.set(catalog, prepared);
    return prepared;
  } catch (error) {
    if (cacheable) kevCatalogs.set(catalog, null);
    throw error;
  }
}

function kevIndex(catalog) {
  try {
    return prepareKevCatalog(catalog);
  } catch {
    return null;
  }
}

// Verify the original feed bytes against the separately recorded digest before extracting IDs.
export function projectKevCatalog(content, expectedSha256) {
  if (!Buffer.isBuffer(content) || typeof expectedSha256 !== 'string' || !SHA256.test(expectedSha256)) {
    throw new Error('A local CISA KEV catalog and its recorded SHA-256 are required.');
  }
  const sha256 = createHash('sha256').update(content).digest('hex');
  if (sha256 !== expectedSha256) throw new Error('CISA KEV catalog digest mismatch.');
  const data = JSON.parse(content);
  if (!Array.isArray(data?.vulnerabilities) || data.count !== data.vulnerabilities.length) {
    throw new Error('Invalid CISA KEV catalog count.');
  }
  return prepareKevCatalog({
    catalogVersion: data.catalogVersion, sha256,
    ids: data.vulnerabilities.map(entry => entry?.cveID),
  });
}

// The catalog version (YYYY.MM.DD) must be a real date within the freshness window (one day of clock skew allowed).
export function isKevCatalogFresh(catalogVersion, now = new Date(), maxAgeDays = MAX_DATA_AGE_DAYS) {
  const match = KEV_VERSION.exec(typeof catalogVersion === 'string' ? catalogVersion : '');
  if (!match || !Number.isFinite(now?.getTime?.())) return false;
  const released = Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
  if (new Date(released).getUTCDate() !== Number(match[3])) return false;
  const age = now.getTime() - released;
  return age >= -DAY_MS && age <= maxAgeDays * DAY_MS;
}

const KEV_COMMON = {
  id: 'kev-correlation', category: 'kev', title: 'CISA KEV 収載状況', scoreable: false,
  criterion: `版確認済みまたは推定版の照合候補に含まれる CVE ID を、カタログ版の日付から${MAX_DATA_AGE_DAYS}日以内のローカルの CISA KEV カタログと照合します。バックポート判定不能の候補は照合しません。`,
  verify: '管理側で配布中の実ファイルの版とパッチ適用状況を確認してください。',
  recommendation: '収載された CVE 候補の影響範囲と提供元の修正情報を優先して確認してください。',
};

function inspectKev(evaluation, catalog, now) {
  if (catalog === undefined) {
    return { ...KEV_COMMON, status: 'unconfirmed', evidence: '照合用の CISA KEV カタログが構成されていません。', observedValue: '未照合' };
  }
  const prepared = kevIndex(catalog);
  if (!prepared) {
    return { ...KEV_COMMON, status: 'unconfirmed', evidence: 'CISA KEV カタログの形式が不正なため照合できませんでした。', observedValue: '未照合' };
  }
  const { catalogVersion, sha256, ids } = prepared;
  const base = { ...KEV_COMMON, source: `CISA KEV ${KEV_SOURCE} / カタログ版 ${catalogVersion} / 元データ SHA-256 ${sha256}`, sourceUrl: KEV_SOURCE };
  if (!isKevCatalogFresh(catalogVersion, now)) {
    return { ...base, status: 'unconfirmed', evidence: `カタログ版が鮮度の条件（${MAX_DATA_AGE_DAYS}日以内）を満たしません。`, observedValue: '未照合' };
  }
  const skipped = evaluation.indeterminate ? `バックポート判定不能の ${evaluation.indeterminate}件は照合していません。` : '';
  const matched = [...new Set([...evaluation.confirmedCves, ...evaluation.candidateCves])];
  if (!matched.length) {
    return { ...base, status: 'unconfirmed', evidence: '観測した範囲で照合対象となる CVE 候補を確認できませんでした。' + skipped, observedValue: '未照合' };
  }
  const known = new Set(ids);
  const fromConfirmed = evaluation.confirmedCves.filter(id => known.has(id));
  const fromCandidates = evaluation.candidateCves.filter(id => known.has(id) && !fromConfirmed.includes(id));
  const listed = [...fromConfirmed, ...fromCandidates];
  if (!listed.length) {
    return {
      ...base, status: 'unconfirmed', listed: [],
      evidence: 'このカタログ版に収載された CVE 候補はありません。対象ホストへの影響と悪用の有無は未確認です。' + skipped,
      observedValue: `収載を確認した CVE 0件 / 照合した CVE 候補 ${matched.length}件`,
    };
  }
  return {
    ...base, status: 'review', listed,
    evidence: 'CISA KEV に収載された CVE です。対象ホストへの影響と悪用の有無は未確認です。' + skipped,
    observedValue: [
      ...(fromConfirmed.length ? [`確認済みの版 ${fromConfirmed.length}件：${summarizeMatches(fromConfirmed)}`] : []),
      ...(fromCandidates.length ? [`CVE 候補 ${fromCandidates.length}件：${summarizeMatches(fromCandidates)}`] : []),
    ].join(' ／ '),
  };
}

export function inspectAdvisories(components, snapshot, options) {
  return evaluateAdvisories(components, snapshot, options).check;
}

// options.now: judgment time (freshness). options.scripts: summary returned by collectScriptEvidence().
export function inspectAdvisoryChecks(components, snapshot, kevCatalog, options = {}) {
  const now = options.now ?? new Date();
  const evaluation = evaluateAdvisories(components, snapshot, { ...options, now });
  const productCves = Array.isArray(options.productCandidates) ? options.productCandidates.map(row => row?.cve).filter(isCve) : [];
  const candidateCves = [...new Set([...evaluation.candidateCves, ...productCves])];
  return [evaluation.check, inspectKev({ ...evaluation, candidateCves }, kevCatalog, now)];
}

// ---- CLI: classify Retire.js CLI results with the same rules (detection method and version suffix) ----

export function classifyRetireResults(report) {
  const groups = new Map();
  let unversioned = 0;
  let unidentified = 0;
  for (const file of Array.isArray(report?.data) ? report.data : []) {
    for (const result of Array.isArray(file?.results) ? file.results : []) {
      const vulnerabilities = Array.isArray(result?.vulnerabilities) ? result.vulnerabilities : [];
      if (!vulnerabilities.length || typeof result.component !== 'string') continue;
      const info = classifyVersion(typeof result.version === 'string' ? result.version.replace(MIN_SUFFIX, '') : undefined);
      if (info.kind === 'invalid') {
        unversioned += 1;
        continue;
      }
      const ids = [];
      for (const vulnerability of vulnerabilities) {
        const identifiers = vulnerability?.identifiers;
        const cve = strings(identifiers?.CVE).filter(isCve);
        const githubId = identifiers?.githubID;
        if (cve.length) ids.push(...cve);
        else if (typeof githubId === 'string' && GHSA.test(githubId)) ids.push(githubId);
        else unidentified += 1;
      }
      const basis = info.kind === 'distributor' ? 'indeterminate' : (isContentMethod(result.detection) ? 'confirmed' : 'candidate');
      const key = `${basis}|${result.component}|${info.version}`;
      const entry = groups.get(key) ?? { component: result.component, version: info.version, basis, methods: new Set(), ids: new Set() };
      if (typeof result.detection === 'string') entry.methods.add(result.detection);
      for (const id of ids) entry.ids.add(id);
      groups.set(key, entry);
    }
  }
  const rows = basis => [...groups.values()].filter(entry => entry.basis === basis).map(({ component, version, methods, ids }) =>
    Object.freeze({ component, version, methods: Object.freeze([...methods]), ids: Object.freeze([...ids]) }));
  return Object.freeze({
    confirmed: Object.freeze(rows('confirmed')), candidates: Object.freeze(rows('candidate')),
    indeterminate: Object.freeze(rows('indeterminate')), unversioned, unidentified,
  });
}
