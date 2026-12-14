#!/usr/bin/env node
// Nuclei conditional runner for lab use only.
// Runs Nuclei only when every target host is loopback (127.0.0.1 /
// localhost / ::1) and explicitly allowlisted, only with explicitly
// selected template tags/ids, serially, with timeout.
// Two distinct timeouts (W5-02): per-request `-timeout` argv seconds
// (perRequestTimeoutMs, default 10s) vs the outer exec kill timeout
// (execTimeoutMs, default 300s per target). They were conflated in
// one `timeoutMs`, so an outer budget such as 120s also became a
// 120s per-request wait and the lightest loopback subset (~39s
// wall) timed out. Legacy `timeoutMs` stays accepted: in runNuclei
// and the CLI it is the outer exec alias; buildNucleiArgs keeps its
// historical argv meaning when perRequestTimeoutMs is absent.
// Tag deny-list and -ni mirror poc/src/modes.mjs; dns/ssl/javascript
// template trees are opt-in passive extras (default: http subset only).
// When the nuclei binary is absent it reports "not-installed" and exits
// normally; it never falls back to an alternative scan.

import { execFile as execFileCb } from 'node:child_process';
import { accessSync, constants, statSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import { validateBoundedInt } from './lib/validate-bounded-int.mjs';
import { isLoopbackHost } from './lib/loopback-host.mjs';
import { isAbortError } from '../../src/web-abort.mjs';
import { classifyTarget } from '../../src/policy.mjs';

export { validateBoundedInt } from './lib/validate-bounded-int.mjs';

const execFileAsync = promisify(execFileCb);

export const DEFAULT_TIMEOUT_MS = 300_000;
export const MIN_TIMEOUT_MS = 1;
export const MAX_TIMEOUT_MS = 1_800_000;
// Outer exec kill timeout (child_process `timeout` option), per target.
export const DEFAULT_EXEC_TIMEOUT_MS = DEFAULT_TIMEOUT_MS;
// Per-request template timeout, emitted as nuclei `-timeout` seconds.
export const DEFAULT_PER_REQUEST_TIMEOUT_MS = 10_000;
export const MIN_PER_REQUEST_TIMEOUT_MS = MIN_TIMEOUT_MS;
export const MAX_PER_REQUEST_TIMEOUT_MS = MAX_TIMEOUT_MS;
export const DEFAULT_RATE_LIMIT = 10;
// Repo-local template root, mirroring TOOLS.nucleiTemplates in
// poc/src/modes.mjs. Nuclei v3.11.1 selects template directories with
// -t/-templates; a -templates-directory flag does not exist there.
export const TEMPLATES_ROOT = fileURLToPath(
  new URL('../../../tools/nuclei-templates', import.meta.url),
);
export const DEFAULT_TEMPLATES_DIR = path.join(TEMPLATES_ROOT, 'http');
// Tag deny-list mirroring NUCLEI_EXCLUDED_TAGS in poc/src/modes.mjs:
// active/OAST/exposure tags are refused as selections and always passed
// via -etags so id-selected templates carrying them stay filtered out.
export const NUCLEI_EXCLUDED_TAGS = Object.freeze([
  'dos', 'fuzz', 'intrusive', 'brute-force', 'default-login', 'token-spray', 'oast',
  'exposure', 'panel', 'ssrf', 'lfi', 'rce', 'file-upload',
]);
const EXCLUDED_TAG_SET = new Set(NUCLEI_EXCLUDED_TAGS);
// Opt-in passive template trees. Measured NO-GO as modes passive
// (securi-oss-audit-v2/NUCLEI-N1-SPIKE.md §4/§6; see README-nuclei.md):
// ssl + -passive executes 0 templates and exits 1, and the javascript
// tree is template code execution, not passive. They remain opt-in
// lab-runner extras with that caveat. Passing any of these adds
// -passive plus one extra -t directory per tree; the default stays
// the http subset only.
export const PASSIVE_TEMPLATE_TREES = Object.freeze(['dns', 'ssl', 'javascript']);
const TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

const DEFAULT_PORT_BY_PROTOCOL = {
  'http:': 80,
  'https:': 443,
  'ws:': 80,
  'wss:': 443,
  'ftp:': 21,
};

// Explicit-port detection from the raw authority. URL.port is empty both
// when no port is written and when the scheme-default port is written
// explicitly (e.g. http://host:80/); the gate must tell those apart.
function explicitPortFromRaw(raw) {
  const schemeEnd = raw.indexOf('//');
  if (schemeEnd < 0) return null;
  const authority = raw.slice(schemeEnd + 2).split(/[/?#]/)[0];
  const hostPort = authority.slice(authority.lastIndexOf('@') + 1);
  if (hostPort.startsWith('[')) {
    const close = hostPort.indexOf(']');
    if (close < 0) return null;
    const match = /^:(\d+)$/.exec(hostPort.slice(close + 1));
    return match ? Number(match[1]) : null;
  }
  const colon = hostPort.lastIndexOf(':');
  if (colon < 0) return null;
  const digits = hostPort.slice(colon + 1);
  return /^\d+$/.test(digits) ? Number(digits) : null;
}

/**
 * Internal parse retaining the normalized URL object (for rebuilding the
 * -u argument). Returns null for empty/malformed input and for URLs with
 * credentials (username/password), which must never reach nuclei argv.
 */
function parseTargetUrl(input) {
  if (typeof input !== 'string') return null;
  const s = input.trim();
  if (!s || /\s/.test(s)) return null;
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(s);
  const raw = hasScheme ? s : `http://${s}`;
  let url;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.username || url.password) return null;
  let host = url.hostname.toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  host = host.replace(/\.$/, '');
  if (!host) return null;
  // Hostname labels, IPv4, or IPv6 (contains ':'). No wildcards.
  if (!/^[a-z0-9.-]+$/.test(host) && !host.includes(':')) return null;
  if (host.includes('..') || host.startsWith('.') || host.startsWith('-')) return null;
  const port = explicitPortFromRaw(raw);
  // Normalize the URL itself (trailing-dot host, fragments) so callers
  // rebuilding an argument from url.href never reuse the raw input.
  url.hostname = host;
  url.username = '';
  url.password = '';
  url.hash = '';
  const origin = url.origin !== 'null'
    ? url.origin
    : `${url.protocol}//${host.includes(':') ? `[${host}]` : host}${port != null ? `:${port}` : ''}`;
  const effectivePort = port ?? DEFAULT_PORT_BY_PROTOCOL[url.protocol] ?? null;
  return { host, port, origin, effectivePort, url };
}

/**
 * Extract { host, port, origin } from a URL or bare host[:port][/path].
 * `port` is the explicitly written port, or null when none was written;
 * `origin` is the normalized URL origin. Returns null for empty,
 * malformed, or credential-bearing input. Pure function.
 */
export function parseTargetHost(input) {
  const parsed = parseTargetUrl(input);
  if (!parsed) return null;
  return { host: parsed.host, port: parsed.port, origin: parsed.origin };
}

function toList(value) {
  if (value == null) return [];
  const items = Array.isArray(value) ? value : [value];
  const out = [];
  for (const item of items) {
    if (typeof item !== 'string') continue;
    for (const part of item.split(',')) {
      const t = part.trim();
      if (t) out.push(t);
    }
  }
  return out;
}

/**
 * Normalize allowlist entries to parsed { host, port, origin } objects.
 * Entries with credentials or malformed values are dropped (they can
 * never match); duplicates by host+port collapse.
 */
export function normalizeAllowedHosts(allowedHosts) {
  const parsed = toList(allowedHosts).map(parseTargetHost).filter(Boolean);
  const seen = new Set();
  const out = [];
  for (const entry of parsed) {
    const key = `${entry.host}|${entry.port ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(entry);
  }
  return out;
}

/**
 * Allowlist gate. Loopback hosts only (127.0.0.1 / localhost / ::1):
 * a non-loopback target is denied even when allowlisted. Exact hostname
 * match only: no wildcards, no parent-domain implication, empty
 * allowlist denies everything. When an entry carries
 * an explicit port, the target's effective port must equal it; entries
 * without a port match any port on that host. Pure function.
 * @returns {{allowed:boolean, host:string|null, reason:string}}
 */
export function evaluateGate({ target, allowedHosts } = {}) {
  const parsed = parseTargetUrl(target);
  if (!parsed) return { allowed: false, host: null, reason: 'invalid-target' };
  const host = parsed.host;
  // Loopback-only launch (§3.3): a public host is refused even when the
  // operator allowlist names it; wildcards never reach this exact match.
  if (!isLoopbackHost(host)) return { allowed: false, host, reason: 'non-loopback-host' };
  const allowed = normalizeAllowedHosts(allowedHosts);
  if (allowed.length === 0) return { allowed: false, host, reason: 'allowlist-empty' };
  const hostMatches = allowed.filter((entry) => entry.host === host);
  if (hostMatches.length === 0) return { allowed: false, host, reason: 'host-not-allowed' };
  const portOk = hostMatches.some(
    (entry) => entry.port == null || entry.port === parsed.effectivePort,
  );
  if (!portOk) return { allowed: false, host, reason: 'port-not-allowed' };
  // Shared-policy reference (policy.mjs classifyTarget), defense in depth
  // behind the loopback + allowlist gate above. Classification uses an
  // http URL rebuilt from the parsed host so non-http lab schemes keep
  // their existing behaviour. policy.mjs LOOPBACK_HOSTS omits ::1, so a
  // refused verdict for ::1 alone does not deny; a classification error
  // (classifyTarget resolves SECURI_OWN_HOST lazily and throws when it is
  // unset) likewise falls back to the loopback predicate already enforced
  // above rather than widening the gate. 127.0.0.1/localhost classify lab.
  const authority = host.includes(':') ? `[${host}]` : host;
  let kind = null;
  try { kind = classifyTarget(`http://${authority}/`).kind; } catch { kind = null; }
  if (kind === 'refused' && host !== '::1') {
    return { allowed: false, host, reason: 'policy-classified-refused' };
  }
  return { allowed: true, host, reason: 'allowed' };
}

/**
 * Template selection gate: at least one explicit tag or id is required.
 * Wildcards, paths, and traversal tokens are rejected. Tags on the
 * NUCLEI_EXCLUDED_TAGS deny-list (mirroring poc/src/modes.mjs,
 * case-insensitive) are rejected even alongside allowed tags; ids are
 * not deny-listed by string because -etags (always emitted) filters
 * excluded-tag templates an id might otherwise select. Pure function.
 */
export function validateTemplateSelection({ tags, ids } = {}) {
  const clean = (v) => [...new Set(toList(v))];
  const tagList = clean(tags);
  const idList = clean(ids);
  for (const token of [...tagList, ...idList]) {
    if (token === '*' || !TOKEN_RE.test(token)) {
      return { ok: false, reason: 'invalid-template-token', token, tags: tagList, ids: idList };
    }
  }
  for (const token of tagList) {
    if (EXCLUDED_TAG_SET.has(token.toLowerCase())) {
      return { ok: false, reason: 'excluded-tag', token, tags: tagList, ids: idList };
    }
  }
  if (tagList.length === 0 && idList.length === 0) {
    return { ok: false, reason: 'no-template-selected', tags: tagList, ids: idList };
  }
  return { ok: true, reason: 'selected', tags: tagList, ids: idList };
}

/**
 * Validate opt-in passive template trees. Only dns/ssl/javascript are
 * accepted, as opt-in lab extras; measured NO-GO as modes passive
 * (ssl + -passive runs 0 templates; javascript tree is code
 * execution; see securi-oss-audit-v2/NUCLEI-N1-SPIKE.md §4/§6 and
 * README-nuclei.md). Input may be a single
 * name, a comma-separated string, or an array; matching is
 * case-insensitive. Returns the trees de-duplicated in canonical
 * PASSIVE_TEMPLATE_TREES order; empty input is ok with no trees.
 * Pure function.
 */
export function validatePassiveTrees(value) {
  const requested = toList(value).map((t) => t.toLowerCase());
  for (const token of requested) {
    if (!PASSIVE_TEMPLATE_TREES.includes(token)) {
      return { ok: false, reason: 'invalid-passive-tree', token, trees: [] };
    }
  }
  const wanted = new Set(requested);
  return { ok: true, reason: 'selected', trees: PASSIVE_TEMPLATE_TREES.filter((t) => wanted.has(t)) };
}

/**
 * Absolute vendored directory for a passive template tree, or null when
 * the name is not an allowed passive tree. Pure function.
 */
export function passiveTemplateDir(tree) {
  if (typeof tree !== 'string') return null;
  const name = tree.trim().toLowerCase();
  if (!PASSIVE_TEMPLATE_TREES.includes(name)) return null;
  return path.join(TEMPLATES_ROOT, name);
}

function codedError(message, code, reason) {
  const err = new RangeError(message);
  err.code = code;
  err.reason = reason;
  return err;
}

/**
 * Build the nuclei argument array. Pure function (no execution).
 * Never emits a bare run or an all-templates default: throws when no
 * tag/id selection is given. The template directory always goes out as
 * -t (templatesDir when given, else the repo http subset,
 * DEFAULT_TEMPLATES_DIR). Always emits -etags (NUCLEI_EXCLUDED_TAGS)
 * and -ni (no interactsh), mirroring poc/src/modes.mjs. Opt-in
 * passiveTrees (dns/ssl/javascript only) adds -passive plus one extra
 * vendored -t directory per tree; absent/empty keeps the http-only
 * default. Throws RangeError with .code on bad input.
 *
 * `-timeout` (seconds, ceil of ms) is the per-request template
 * timeout: perRequestTimeoutMs, default 10s. Legacy `timeoutMs` is
 * still accepted here as its alias (its historical argv meaning in
 * this pure builder) when perRequestTimeoutMs is absent; explicit
 * null for either omits `-timeout`. The outer exec kill timeout is
 * not an argv concern and is not accepted here (see runNuclei).
 */
export function buildNucleiArgs({
  target,
  tags,
  ids,
  outputPath,
  timeoutMs,
  perRequestTimeoutMs,
  rateLimit = DEFAULT_RATE_LIMIT,
  templatesDir,
  passiveTrees,
} = {}) {
  if (typeof target !== 'string' || !target.trim()) {
    throw codedError('target is required', 'INVALID_TARGET', 'invalid-target');
  }
  const parsedTarget = parseTargetUrl(target);
  if (!parsedTarget) {
    throw codedError('target is invalid', 'INVALID_TARGET', 'invalid-target');
  }
  const sel = validateTemplateSelection({ tags, ids });
  if (!sel.ok) {
    throw codedError(`template selection rejected: ${sel.reason}`, 'INVALID_TEMPLATE_SELECTION', sel.reason);
  }
  const passive = validatePassiveTrees(passiveTrees);
  if (!passive.ok) {
    throw codedError(`passive template tree rejected: ${passive.reason}`, 'INVALID_PASSIVE_TREES', passive.reason);
  }
  if (rateLimit != null) {
    validateBoundedInt(rateLimit, {
      label: 'rateLimit', min: 1, max: Number.MAX_SAFE_INTEGER,
      code: 'INVALID_RATE_LIMIT', reason: 'invalid-rate-limit',
    });
  }
  const effectivePerRequestTimeoutMs = perRequestTimeoutMs !== undefined
    ? perRequestTimeoutMs
    : (timeoutMs !== undefined ? timeoutMs : DEFAULT_PER_REQUEST_TIMEOUT_MS);
  if (effectivePerRequestTimeoutMs != null) {
    // Keep the legacy error identity when the value arrived via timeoutMs.
    const legacy = perRequestTimeoutMs === undefined;
    validateBoundedInt(effectivePerRequestTimeoutMs, {
      label: legacy ? 'timeoutMs' : 'perRequestTimeoutMs',
      min: MIN_PER_REQUEST_TIMEOUT_MS, max: MAX_PER_REQUEST_TIMEOUT_MS,
      code: legacy ? 'INVALID_TIMEOUT' : 'INVALID_PER_REQUEST_TIMEOUT',
      reason: legacy ? 'invalid-timeout' : 'invalid-per-request-timeout',
    });
  }
  // Rebuild -u from the parsed, normalized URL (path/query preserved,
  // credentials and fragment stripped) instead of passing raw input.
  const args = ['-u', parsedTarget.url.href];
  if (sel.ids.length > 0) args.push('-id', sel.ids.join(','));
  if (sel.tags.length > 0) args.push('-tags', sel.tags.join(','));
  args.push('-etags', NUCLEI_EXCLUDED_TAGS.join(','));
  args.push('-ni'); // no interactsh: never contact external OAST servers
  if (passive.trees.length > 0) args.push('-passive');
  args.push('-jsonl');
  if (outputPath) args.push('-o', String(outputPath));
  args.push('-t', templatesDir ? String(templatesDir) : DEFAULT_TEMPLATES_DIR);
  for (const tree of passive.trees) args.push('-t', passiveTemplateDir(tree));
  args.push('-c', '1'); // serial within a single run
  if (rateLimit != null) args.push('-rate-limit', String(rateLimit));
  if (effectivePerRequestTimeoutMs != null) args.push('-timeout', String(Math.ceil(effectivePerRequestTimeoutMs / 1000)));
  args.push('-disable-update-check');
  return args;
}

function recordTemplateId(rec) {
  return rec['template-id'] ?? rec.templateID ?? rec.templateId ?? rec.template_id ?? null;
}
function recordHostLike(rec) {
  return rec.host ?? rec['matched-at'] ?? rec.matchedAt ?? rec.url ?? null;
}

/**
 * Validate parsed nuclei records (already-decoded JSON values).
 * A record must be a plain object carrying a template id and a
 * host/matched-at/url field. Pure function.
 */
export function validateNucleiRecords(records) {
  if (!Array.isArray(records)) {
    return { ok: false, errors: [{ index: -1, reason: 'not-an-array' }] };
  }
  const errors = [];
  records.forEach((rec, index) => {
    if (!rec || typeof rec !== 'object' || Array.isArray(rec)) {
      errors.push({ index, reason: 'not-an-object' });
    } else if (!recordTemplateId(rec) || !recordHostLike(rec)) {
      errors.push({ index, reason: 'missing-required-field' });
    }
  });
  return { ok: errors.length === 0, errors };
}

/**
 * Parse nuclei JSONL output. Records are passed through unchanged
 * (all original fields preserved) so downstream normalizers such as
 * poc/src/normalize/nuclei.mjs receive exactly what nuclei emitted.
 * Invalid lines are reported in errors and excluded; parsing continues.
 * Pure function.
 */
export function parseNucleiOutput(text) {
  if (typeof text !== 'string') {
    return { ok: false, records: [], errors: [{ line: 0, reason: 'not-text' }] };
  }
  const records = [];
  const errors = [];
  text.split(/\r?\n/).forEach((line, i) => {
    if (!line.trim()) return;
    let rec;
    try {
      rec = JSON.parse(line);
    } catch {
      errors.push({ line: i + 1, reason: 'invalid-json', snippet: line.slice(0, 120) });
      return;
    }
    const v = validateNucleiRecords([rec]);
    if (!v.ok) {
      errors.push({ line: i + 1, reason: v.errors[0].reason });
      return;
    }
    records.push(rec);
  });
  return { ok: errors.length === 0, records, errors };
}

function isExecutableFile(p) {
  try {
    if (!statSync(p).isFile()) return false;
    if (process.platform !== 'win32') accessSync(p, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Locate the nuclei binary without executing it: explicit path,
 * then $NUCLEI_BIN, then PATH entries. Returns null when absent.
 */
export function findNucleiBinary({ explicitPath, env = process.env } = {}) {
  const names = process.platform === 'win32' ? ['nuclei.exe', 'nuclei'] : ['nuclei'];
  const candidates = [];
  if (explicitPath) candidates.push(String(explicitPath));
  if (env?.NUCLEI_BIN) candidates.push(String(env.NUCLEI_BIN));
  for (const dir of String(env?.PATH ?? '').split(path.delimiter)) {
    if (!dir) continue;
    for (const name of names) candidates.push(path.join(dir, name));
  }
  for (const c of candidates) {
    if (isExecutableFile(c)) return c;
  }
  return null;
}

const NORMALIZE_EXPORTS = ['normalizeNuclei', 'normalizeNucleiOutput', 'normalize', 'default'];

/**
 * Best-effort dynamic import of poc/src/normalize/nuclei.mjs when it exists
 * (it did not exist in this worktree at implementation time). Returns
 * { normalize } with the first recognized function export, or null.
 * Never throws; the runner works standalone without it.
 */
export async function loadOptionalNormalize() {
  try {
    const mod = await import(new URL('../../src/normalize/nuclei.mjs', import.meta.url));
    for (const name of NORMALIZE_EXPORTS) {
      if (typeof mod[name] === 'function') return { normalize: mod[name] };
    }
    return null;
  } catch {
    return null;
  }
}

function assertSignalLike(signal) {
  if (signal == null) return;
  if (typeof signal !== 'object' || typeof signal.aborted !== 'boolean'
    || typeof signal.addEventListener !== 'function' || typeof signal.removeEventListener !== 'function') {
    const err = new TypeError('signal は AbortSignal を指定してください');
    err.reason = 'invalid-signal';
    throw err;
  }
}

function isAbortedRun(signal, err) {
  return signal?.aborted === true || isAbortError(err);
}

function isTimeoutError(err) {
  return Boolean(err) && (err.killed === true || err.code === 'ETIMEDOUT' || err.signal === 'SIGTERM' && /timed?\s?out/i.test(String(err.message ?? '')));
}

/**
 * Serial, gated nuclei run. Dependencies are injectable for tests:
 * deps.execFileFn(file,args,opts), deps.resolveBinary(opts),
 * deps.readOutputFile(path), deps.normalizeFn(records).
 * Order is deliberate: gate -> template selection -> binary lookup -> exec.
 * Any denied target refuses the whole run before anything executes.
 * Fail-fast: a timeout/failure stops later targets.
 * options.execTimeoutMs (outer exec kill, default 300s; legacy alias
 * options.timeoutMs) and options.perRequestTimeoutMs (argv `-timeout`,
 * default 10s) are independent; see buildNucleiArgs.
 */
export async function runNuclei(options = {}, deps = {}) {
  const signal = options.signal ?? deps.signal ?? null;
  const execFileFn = deps.execFileFn ?? execFileAsync;
  const resolveBinary = deps.resolveBinary ?? ((o) => findNucleiBinary(o));
  const readOutputFile = deps.readOutputFile ?? ((p) => readFile(p, 'utf8'));
  const targets = [...(options.targets ?? (options.target ? [options.target] : []))].map(String);

  if (targets.length === 0) {
    return { status: 'invalid', reason: 'no-target', targets, results: [], records: [] };
  }
  const gate = targets.map((target) => ({ target, ...evaluateGate({ target, allowedHosts: options.allowedHosts }) }));
  const denied = gate.filter((g) => !g.allowed);
  if (denied.length > 0) {
    return { status: 'denied', reason: denied[0].reason, gate, denied, targets, results: [], records: [] };
  }

  const sel = validateTemplateSelection({ tags: options.tags, ids: options.ids });
  if (!sel.ok) {
    return { status: 'invalid', reason: sel.reason, gate, targets, results: [], records: [] };
  }

  const passive = validatePassiveTrees(options.passiveTrees);
  if (!passive.ok) {
    return { status: 'invalid', reason: passive.reason, gate, targets, results: [], records: [] };
  }

  // Outer exec kill timeout: execTimeoutMs wins, legacy timeoutMs is
  // its alias. Per-request argv timeout is separate (default 10s;
  // explicit null omits `-timeout`) and never derives from the outer
  // budget, so a deadline-derived timeoutMs cannot inflate it (W5-02).
  const execTimeoutMs = options.execTimeoutMs ?? options.timeoutMs ?? DEFAULT_EXEC_TIMEOUT_MS;
  const perRequestTimeoutMs = options.perRequestTimeoutMs !== undefined
    ? options.perRequestTimeoutMs
    : DEFAULT_PER_REQUEST_TIMEOUT_MS;
  try {
    assertSignalLike(signal);
    validateBoundedInt(execTimeoutMs, {
      label: 'execTimeoutMs', min: MIN_TIMEOUT_MS, max: MAX_TIMEOUT_MS,
      code: 'INVALID_TIMEOUT', reason: 'invalid-timeout',
    });
    if (options.timeoutMs != null && options.execTimeoutMs != null) {
      validateBoundedInt(options.timeoutMs, {
        label: 'timeoutMs', min: MIN_TIMEOUT_MS, max: MAX_TIMEOUT_MS,
        code: 'INVALID_TIMEOUT', reason: 'invalid-timeout',
      });
    }
    if (perRequestTimeoutMs != null) {
      validateBoundedInt(perRequestTimeoutMs, {
        label: 'perRequestTimeoutMs', min: MIN_PER_REQUEST_TIMEOUT_MS, max: MAX_PER_REQUEST_TIMEOUT_MS,
        code: 'INVALID_PER_REQUEST_TIMEOUT', reason: 'invalid-per-request-timeout',
      });
    }
    if (options.rateLimit != null) {
      validateBoundedInt(options.rateLimit, {
        label: 'rateLimit', min: 1, max: Number.MAX_SAFE_INTEGER,
        code: 'INVALID_RATE_LIMIT', reason: 'invalid-rate-limit',
      });
    }
  } catch (err) {
    return { status: 'invalid', reason: err.reason ?? 'invalid-timeout', gate, targets, results: [], records: [] };
  }

  let normalizeFn = deps.normalizeFn ?? options.normalizeFn ?? null;
  if (!normalizeFn && options.useExistingNormalize) {
    normalizeFn = (await loadOptionalNormalize())?.normalize ?? null;
  }

  if (signal?.aborted) {
    return { status: 'aborted', reason: 'aborted', binary: null, gate, targets, results: [], records: [] };
  }

  const binary = resolveBinary({ explicitPath: options.binaryPath, env: options.env });
  if (!binary) {
    return { status: 'not-installed', reason: 'nuclei-binary-not-found', binary: null, gate, targets, results: [], records: [] };
  }

  const single = targets.length === 1;
  const results = [];
  let overall = 'ok';

  for (const target of targets) {
    if (signal?.aborted) { overall = 'aborted'; break; }
    const outputPath = single ? options.outputPath : undefined;
    const args = buildNucleiArgs({
      target, tags: sel.tags, ids: sel.ids, outputPath,
      perRequestTimeoutMs, rateLimit: options.rateLimit, templatesDir: options.templatesDir,
      passiveTrees: passive.trees,
    });
    let text = '';
    let failure = null;
    try {
      const out = await execFileFn(binary, args, { shell: false, timeout: execTimeoutMs, maxBuffer: 10 * 1024 * 1024, ...(signal != null ? { signal } : {}) });
      text = typeof out?.stdout === 'string' ? out.stdout : '';
    } catch (err) {
      failure = err;
      text = typeof err?.stdout === 'string' ? err.stdout : '';
    }
    if (outputPath) {
      try {
        const fromFile = await readOutputFile(outputPath);
        if (typeof fromFile === 'string' && fromFile.length > 0) text = fromFile;
      } catch { /* fall back to stdout */ }
    }
    const parsed = parseNucleiOutput(text);
    const result = {
      target, args, outputPath: outputPath ?? null,
      records: parsed.records, errors: parsed.errors,
      status: failure ? (isAbortedRun(signal, failure) ? 'aborted' : (isTimeoutError(failure) ? 'timeout' : 'failed')) : (parsed.ok ? 'ok' : 'invalid-output'),
    };
    if (failure) result.error = String(failure.message ?? failure.code ?? failure);
    if (normalizeFn && result.records.length > 0) {
      try { result.normalized = normalizeFn(result.records); }
      catch (err) { result.normalizeError = String(err?.message ?? err); }
    }
    results.push(result);
    if (result.status !== 'ok') { overall = result.status; break; }
  }

  return {
    status: overall, binary, gate, targets, results,
    records: results.flatMap((r) => r.records),
  };
}

const USAGE = `Usage (lab only; loopback targets must be allowlisted):
  node poc/tools/lab/nuclei-runner.mjs --target <url> --allow-host <host>
    [--tag <tag>]... [--id <template-id>]... [--out <file.jsonl>]
    [--exec-timeout-ms <n>] [--per-request-timeout-ms <n>] [--rate-limit <n>]
    [--templates-dir <dir>] [--passive-tree <dns|ssl|javascript>]... [--passive]
    [--binary <path>] [--dry-run] [--normalize]
  Timeouts: --per-request-timeout-ms sets nuclei argv -timeout seconds
  (default ${DEFAULT_PER_REQUEST_TIMEOUT_MS}ms); --exec-timeout-ms sets the outer
  exec kill timeout per target (default ${DEFAULT_EXEC_TIMEOUT_MS}ms).
  Legacy --timeout-ms remains as an alias for --exec-timeout-ms only;
  it no longer sets the per-request -timeout value (W5-02).
Exit codes: 0 ok / not-installed / dry-run, 2 denied / invalid, 1 failed / timeout`;

export function parseCliArgs(argv = []) {
  const o = { targets: [], allowedHosts: [], tags: [], ids: [], passiveTrees: [], dryRun: false, normalize: false, help: false };
  const take = (i, flag) => {
    if (i + 1 >= argv.length) throw codedError(`missing value for ${flag}`, 'INVALID_CLI', 'missing-value');
    return argv[i + 1];
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--target') { o.targets.push(take(i, a)); i++; }
    else if (a === '--allow-host') { o.allowedHosts.push(...toList(take(i, a))); i++; }
    else if (a === '--tag') { o.tags.push(take(i, a)); i++; }
    else if (a === '--id') { o.ids.push(take(i, a)); i++; }
    else if (a === '--out') { o.outputPath = take(i, a); i++; }
    else if (a === '--templates-dir') { o.templatesDir = take(i, a); i++; }
    else if (a === '--binary') { o.binaryPath = take(i, a); i++; }
    else if (a === '--timeout-ms') {
      // Legacy alias for the outer exec timeout (not per-request; W5-02).
      o.timeoutMs = validateBoundedInt(Number(take(i, a)), {
        label: '--timeout-ms', min: MIN_TIMEOUT_MS, max: MAX_TIMEOUT_MS,
        code: 'INVALID_TIMEOUT', reason: 'invalid-timeout',
      });
      i++;
    }
    else if (a === '--exec-timeout-ms') {
      o.execTimeoutMs = validateBoundedInt(Number(take(i, a)), {
        label: '--exec-timeout-ms', min: MIN_TIMEOUT_MS, max: MAX_TIMEOUT_MS,
        code: 'INVALID_TIMEOUT', reason: 'invalid-timeout',
      });
      i++;
    }
    else if (a === '--per-request-timeout-ms') {
      o.perRequestTimeoutMs = validateBoundedInt(Number(take(i, a)), {
        label: '--per-request-timeout-ms', min: MIN_PER_REQUEST_TIMEOUT_MS, max: MAX_PER_REQUEST_TIMEOUT_MS,
        code: 'INVALID_PER_REQUEST_TIMEOUT', reason: 'invalid-per-request-timeout',
      });
      i++;
    }
    else if (a === '--rate-limit') {
      o.rateLimit = validateBoundedInt(Number(take(i, a)), {
        label: '--rate-limit', min: 1, max: Number.MAX_SAFE_INTEGER,
        code: 'INVALID_RATE_LIMIT', reason: 'invalid-rate-limit',
      });
      i++;
    }
    else if (a === '--passive-tree') { o.passiveTrees.push(...toList(take(i, a))); i++; }
    else if (a === '--passive') o.passiveTrees = [...PASSIVE_TEMPLATE_TREES];
    else if (a === '--dry-run') o.dryRun = true;
    else if (a === '--normalize') o.normalize = true;
    else if (a === '--help' || a === '-h') o.help = true;
    else throw codedError(`unknown argument: ${a}`, 'INVALID_CLI', 'unknown-argument');
  }
  return o;
}

export async function main(argv = process.argv.slice(2), deps = {}) {
  let o;
  try {
    o = parseCliArgs(argv);
  } catch (err) {
    console.error(`${err.message}\n${USAGE}`);
    return 2;
  }
  if (o.help) { console.log(USAGE); return 0; }

  const common = {
    targets: o.targets, allowedHosts: o.allowedHosts, tags: o.tags, ids: o.ids,
    outputPath: o.outputPath, timeoutMs: o.timeoutMs, execTimeoutMs: o.execTimeoutMs,
    perRequestTimeoutMs: o.perRequestTimeoutMs, rateLimit: o.rateLimit,
    templatesDir: o.templatesDir, passiveTrees: o.passiveTrees, binaryPath: o.binaryPath,
    useExistingNormalize: o.normalize, signal: deps.signal ?? null,
  };

  if (o.dryRun) {
    const gate = o.targets.map((target) => ({ target, ...evaluateGate({ target, allowedHosts: o.allowedHosts }) }));
    const bad = gate.find((g) => !g.allowed);
    if (o.targets.length === 0 || bad) {
      console.log(JSON.stringify({ status: 'denied', reason: bad?.reason ?? 'no-target', gate }, null, 2));
      return 2;
    }
    const sel = validateTemplateSelection({ tags: o.tags, ids: o.ids });
    if (!sel.ok) {
      console.log(JSON.stringify({ status: 'invalid', reason: sel.reason, gate }, null, 2));
      return 2;
    }
    let argsList;
    try {
      argsList = o.targets.map((target) => buildNucleiArgs({
        target, tags: sel.tags, ids: sel.ids, outputPath: o.targets.length === 1 ? o.outputPath : undefined,
        perRequestTimeoutMs: o.perRequestTimeoutMs, rateLimit: o.rateLimit ?? DEFAULT_RATE_LIMIT,
        templatesDir: o.templatesDir, passiveTrees: o.passiveTrees,
      }));
    } catch (err) {
      console.log(JSON.stringify({ status: 'invalid', reason: err.reason ?? 'invalid-target', gate }, null, 2));
      return 2;
    }
    console.log(JSON.stringify({
      status: 'dry-run', gate,
      execTimeoutMs: o.execTimeoutMs ?? o.timeoutMs ?? DEFAULT_EXEC_TIMEOUT_MS,
      perRequestTimeoutMs: o.perRequestTimeoutMs ?? DEFAULT_PER_REQUEST_TIMEOUT_MS,
      argsList,
    }, null, 2));
    return 0;
  }

  const r = await runNuclei(common);
  const summary = {
    status: r.status, reason: r.reason ?? null, binary: r.binary ?? null,
    ...(r.status === 'not-installed' ? { message: 'Nuclei 未導入のためスキャンを実行しませんでした (not-installed)' } : {}),
    gate: r.gate ?? [],
    results: (r.results ?? []).map((x) => ({
      target: x.target, status: x.status, args: x.args, outputPath: x.outputPath,
      recordCount: x.records.length, errors: x.errors,
      ...(x.error ? { error: x.error } : {}),
      ...(x.normalized !== undefined ? { normalized: x.normalized } : {}),
    })),
    records: r.records ?? [],
  };
  console.log(JSON.stringify(summary, null, 2));
  if (r.status === 'denied' || r.status === 'invalid') return 2;
  if (r.status === 'failed' || r.status === 'timeout' || r.status === 'invalid-output' || r.status === 'aborted') return 1;
  return 0;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  main().then((code) => { process.exitCode = code; }).catch((err) => {
    console.error(String(err?.stack ?? err));
    process.exitCode = 1;
  });
}
