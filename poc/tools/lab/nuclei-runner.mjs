#!/usr/bin/env node
// Nuclei conditional runner for lab use only.
// Runs Nuclei only when every target host is loopback (127.0.0.1 / secretscan:allow
// localhost / ::1) and explicitly allowlisted, only with explicitly
// selected template tags/ids, serially, with timeout.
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
export { validateBoundedInt } from './lib/validate-bounded-int.mjs';
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
// 旧来の真値判定（missing-required-field の検査）に対応する存在チェック。
function isPresent(value) {
    return value !== null && value !== undefined && value !== false && value !== 0 && value !== ''
        && !(typeof value === 'number' && Number.isNaN(value));
}
// 文字列・数値・真理値・bigint だけを文字列にする（従来の String 呼び出しのうち型安全な範囲）。
function scalarText(value) {
    if (typeof value === 'string' || typeof value === 'number'
        || typeof value === 'boolean' || typeof value === 'bigint') {
        return String(value);
    }
    return undefined;
}
// 従来の String(value) を写す。オブジェクトの既定の文字列化だけはその結果を返す。
function objectText(value) {
    return scalarText(value) ?? '[object Object]';
}
function reasonText(err, fallback) {
    if (isRecord(err)) {
        const reason = err['reason'];
        if (typeof reason === 'string')
            return reason;
    }
    return fallback;
}
function stdoutText(value) {
    if (isRecord(value)) {
        const stdout = value['stdout'];
        if (typeof stdout === 'string')
            return stdout;
    }
    return '';
}
function describeFailure(err) {
    if (isRecord(err)) {
        const message = err['message'];
        if (message !== null && message !== undefined)
            return objectText(message);
        const code = err['code'];
        if (code !== null && code !== undefined)
            return objectText(code);
    }
    return String(err);
}
function messageOrSelf(err) {
    if (isRecord(err)) {
        const message = err['message'];
        if (message !== null && message !== undefined)
            return objectText(message);
    }
    return String(err);
}
function stackOrSelf(err) {
    if (isRecord(err)) {
        const stack = err['stack'];
        if (stack !== null && stack !== undefined)
            return objectText(stack);
    }
    return String(err);
}
class CodedRangeError extends RangeError {
    code;
    reason;
    constructor(message, code, reason) {
        super(message);
        this.code = code;
        this.reason = reason;
    }
}
function codedError(message, code, reason) {
    return new CodedRangeError(message, code, reason);
}
class CodedTypeError extends TypeError {
    reason;
    constructor(message, reason) {
        super(message);
        this.reason = reason;
    }
}
const execFileAsync = promisify(execFileCb);
export const DEFAULT_TIMEOUT_MS = 180_000;
export const MIN_TIMEOUT_MS = 1;
export const MAX_TIMEOUT_MS = 1_800_000;
export const DEFAULT_RATE_LIMIT = 10;
// Repo-local template root, mirroring TOOLS.nucleiTemplates in
// poc/src/modes.mjs. Nuclei v3.11.1 selects template directories with
// -t/-templates; a -templates-directory flag does not exist there.
export const TEMPLATES_ROOT = fileURLToPath(new URL('../../../tools/nuclei-templates', import.meta.url));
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
    if (schemeEnd < 0)
        return null;
    const authority = raw.slice(schemeEnd + 2).split(/[/?#]/)[0] ?? '';
    const hostPort = authority.slice(authority.lastIndexOf('@') + 1);
    if (hostPort.startsWith('[')) {
        const close = hostPort.indexOf(']');
        if (close < 0)
            return null;
        const match = /^:(\d+)$/.exec(hostPort.slice(close + 1));
        if (match === null)
            return null;
        const digits = match[1];
        return digits !== undefined ? Number(digits) : null;
    }
    const colon = hostPort.lastIndexOf(':');
    if (colon < 0)
        return null;
    const digits = hostPort.slice(colon + 1);
    return /^\d+$/.test(digits) ? Number(digits) : null;
}
/**
 * Internal parse retaining the normalized URL object (for rebuilding the
 * -u argument). Returns null for empty/malformed input and for URLs with
 * credentials (username/password), which must never reach nuclei argv.
 */
function parseTargetUrl(input) {
    if (typeof input !== 'string')
        return null;
    const s = input.trim();
    if (s === '' || /\s/.test(s))
        return null;
    const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(s);
    const raw = hasScheme ? s : `http://${s}`;
    let url;
    try {
        url = new URL(raw);
    }
    catch {
        return null;
    }
    if (url.username !== '' || url.password !== '')
        return null;
    let host = url.hostname.toLowerCase();
    if (host.startsWith('[') && host.endsWith(']'))
        host = host.slice(1, -1);
    host = host.replace(/\.$/, '');
    if (host === '')
        return null;
    // Hostname labels, IPv4, or IPv6 (contains ':'). No wildcards.
    if (!/^[a-z0-9.-]+$/.test(host) && !host.includes(':'))
        return null;
    if (host.includes('..') || host.startsWith('.') || host.startsWith('-'))
        return null;
    const port = explicitPortFromRaw(raw);
    // Normalize the URL itself (trailing-dot host, fragments) so callers
    // rebuilding an argument from url.href never reuse the raw input.
    url.hostname = host;
    url.username = '';
    url.password = '';
    url.hash = '';
    const origin = url.origin !== 'null'
        ? url.origin
        : `${url.protocol}//${host.includes(':') ? `[${host}]` : host}${port !== null ? `:${String(port)}` : ''}`;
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
    if (parsed === null)
        return null;
    return { host: parsed.host, port: parsed.port, origin: parsed.origin };
}
function toList(value) {
    if (value === null || value === undefined)
        return [];
    const items = Array.isArray(value) ? value : [value];
    const out = [];
    for (const item of items) {
        if (typeof item !== 'string')
            continue;
        for (const part of item.split(',')) {
            const t = part.trim();
            if (t !== '')
                out.push(t);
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
    const parsed = [];
    for (const item of toList(allowedHosts)) {
        const entry = parseTargetHost(item);
        if (entry !== null)
            parsed.push(entry);
    }
    const seen = new Set();
    const out = [];
    for (const entry of parsed) {
        const key = `${entry.host}|${entry.port !== null ? String(entry.port) : ''}`;
        if (seen.has(key))
            continue;
        seen.add(key);
        out.push(entry);
    }
    return out;
}
/**
 * Allowlist gate. Loopback hosts only (127.0.0.1 / localhost / ::1): secretscan:allow
 * a non-loopback target is denied even when allowlisted. Exact hostname
 * match only: no wildcards, no parent-domain implication, empty
 * allowlist denies everything. When an entry carries
 * an explicit port, the target's effective port must equal it; entries
 * without a port match any port on that host. Pure function.
 * @returns {{allowed:boolean, host:string|null, reason:string}}
 */
export function evaluateGate({ target, allowedHosts } = {}) {
    const parsed = parseTargetUrl(target);
    if (parsed === null)
        return { allowed: false, host: null, reason: 'invalid-target' };
    const host = parsed.host;
    // Loopback-only launch (§3.3): a public host is refused even when the
    // operator allowlist names it; wildcards never reach this exact match.
    if (!isLoopbackHost(host))
        return { allowed: false, host, reason: 'non-loopback-host' };
    const allowed = normalizeAllowedHosts(allowedHosts);
    if (allowed.length === 0)
        return { allowed: false, host, reason: 'allowlist-empty' };
    const hostMatches = allowed.filter((entry) => entry.host === host);
    if (hostMatches.length === 0)
        return { allowed: false, host, reason: 'host-not-allowed' };
    const portOk = hostMatches.some((entry) => entry.port === null || entry.port === parsed.effectivePort);
    if (!portOk)
        return { allowed: false, host, reason: 'port-not-allowed' };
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
    if (typeof tree !== 'string')
        return null;
    const name = tree.trim().toLowerCase();
    if (!PASSIVE_TEMPLATE_TREES.includes(name))
        return null;
    return path.join(TEMPLATES_ROOT, name);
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
 */
export function buildNucleiArgs({ target, tags, ids, outputPath, timeoutMs = DEFAULT_TIMEOUT_MS, rateLimit = DEFAULT_RATE_LIMIT, templatesDir, passiveTrees, } = {}) {
    if (typeof target !== 'string' || target.trim() === '') {
        throw codedError('target is required', 'INVALID_TARGET', 'invalid-target');
    }
    const parsedTarget = parseTargetUrl(target);
    if (parsedTarget === null) {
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
    if (rateLimit !== null) {
        validateBoundedInt(rateLimit, {
            label: 'rateLimit', min: 1, max: Number.MAX_SAFE_INTEGER,
            code: 'INVALID_RATE_LIMIT', reason: 'invalid-rate-limit',
        });
    }
    if (timeoutMs !== null) {
        validateBoundedInt(timeoutMs, {
            label: 'timeoutMs', min: MIN_TIMEOUT_MS, max: MAX_TIMEOUT_MS,
            code: 'INVALID_TIMEOUT', reason: 'invalid-timeout',
        });
    }
    // Rebuild -u from the parsed, normalized URL (path/query preserved,
    // credentials and fragment stripped) instead of passing raw input.
    const args = ['-u', parsedTarget.url.href];
    if (sel.ids.length > 0)
        args.push('-id', sel.ids.join(','));
    if (sel.tags.length > 0)
        args.push('-tags', sel.tags.join(','));
    args.push('-etags', NUCLEI_EXCLUDED_TAGS.join(','));
    args.push('-ni'); // no interactsh: never contact external OAST servers
    if (passive.trees.length > 0)
        args.push('-passive');
    args.push('-jsonl');
    if (outputPath !== undefined && outputPath !== '')
        args.push('-o', outputPath);
    args.push('-t', templatesDir !== undefined && templatesDir !== '' ? templatesDir : DEFAULT_TEMPLATES_DIR);
    for (const tree of passive.trees) {
        const dir = passiveTemplateDir(tree);
        if (dir !== null)
            args.push('-t', dir);
    }
    args.push('-c', '1'); // serial within a single run
    if (rateLimit !== null)
        args.push('-rate-limit', String(rateLimit));
    if (timeoutMs !== null)
        args.push('-timeout', String(Math.ceil(timeoutMs / 1000)));
    args.push('-disable-update-check');
    return args;
}
function recordTemplateId(rec) {
    return rec['template-id'] ?? rec['templateID'] ?? rec['templateId'] ?? rec['template_id'] ?? null;
}
function recordHostLike(rec) {
    return rec['host'] ?? rec['matched-at'] ?? rec['matchedAt'] ?? rec['url'] ?? null;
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
    const list = records;
    const errors = [];
    list.forEach((rec, index) => {
        if (!isRecord(rec)) {
            errors.push({ index, reason: 'not-an-object' });
        }
        else if (!isPresent(recordTemplateId(rec)) || !isPresent(recordHostLike(rec))) {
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
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i] ?? '';
        if (line.trim() === '')
            continue;
        let rec;
        try {
            rec = JSON.parse(line);
        }
        catch {
            errors.push({ line: i + 1, reason: 'invalid-json', snippet: line.slice(0, 120) });
            continue;
        }
        const v = validateNucleiRecords([rec]);
        if (!v.ok) {
            const first = v.errors[0];
            errors.push({ line: i + 1, reason: first !== undefined ? first.reason : 'missing-required-field' });
            continue;
        }
        if (isRecord(rec))
            records.push(rec);
    }
    return { ok: errors.length === 0, records, errors };
}
function isExecutableFile(p) {
    try {
        if (!statSync(p).isFile())
            return false;
        if (process.platform !== 'win32')
            accessSync(p, constants.X_OK);
        return true;
    }
    catch {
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
    if (explicitPath !== undefined && explicitPath !== '')
        candidates.push(explicitPath);
    const envBin = env?.['NUCLEI_BIN'];
    if (envBin !== undefined && envBin !== '')
        candidates.push(envBin);
    const pathValue = env?.['PATH'] ?? '';
    for (const dir of pathValue.split(path.delimiter)) {
        if (dir === '')
            continue;
        for (const name of names)
            candidates.push(path.join(dir, name));
    }
    for (const c of candidates) {
        if (isExecutableFile(c))
            return c;
    }
    return null;
}
const NORMALIZE_EXPORTS = ['normalizeNuclei', 'normalizeNucleiOutput', 'normalize', 'default'];
function isNormalizeFn(value) {
    return typeof value === 'function';
}
/**
 * Best-effort dynamic import of poc/src/normalize/nuclei.mjs when it exists
 * (it did not exist in this worktree at implementation time). Returns
 * { normalize } with the first recognized function export, or null.
 * Never throws; the runner works standalone without it.
 */
export async function loadOptionalNormalize() {
    try {
        const specifier = new URL('../../src/normalize/nuclei.mjs', import.meta.url).href;
        const mod = await import(specifier);
        if (!isRecord(mod))
            return null;
        for (const name of NORMALIZE_EXPORTS) {
            const fn = mod[name];
            if (isNormalizeFn(fn))
                return { normalize: fn };
        }
        return null;
    }
    catch {
        return null;
    }
}
function assertSignalLike(signal) {
    if (signal === null || signal === undefined)
        return;
    if (!isRecord(signal)) {
        throw new CodedTypeError('signal は AbortSignal を指定してください', 'invalid-signal');
    }
    if (typeof signal['aborted'] !== 'boolean'
        || typeof signal['addEventListener'] !== 'function' || typeof signal['removeEventListener'] !== 'function') {
        throw new CodedTypeError('signal は AbortSignal を指定してください', 'invalid-signal');
    }
}
function isAbortedSignal(signal) {
    return signal?.aborted === true;
}
function isAbortedRun(signal, err) {
    return signal?.aborted === true || isAbortError(err);
}
function isTimeoutError(err) {
    if (!isRecord(err))
        return false;
    const message = err['message'];
    const messageText = scalarText(message) ?? '';
    return err['killed'] === true || err['code'] === 'ETIMEDOUT'
        || (err['signal'] === 'SIGTERM' && /timed?\s?out/i.test(messageText));
}
/**
 * Serial, gated nuclei run. Dependencies are injectable for tests:
 * deps.execFileFn(file,args,opts), deps.resolveBinary(opts),
 * deps.readOutputFile(path), deps.normalizeFn(records).
 * Order is deliberate: gate -> template selection -> binary lookup -> exec.
 * Any denied target refuses the whole run before anything executes.
 * Fail-fast: a timeout/failure stops later targets.
 */
export async function runNuclei(options = {}, deps = {}) {
    const signal = options.signal ?? deps.signal ?? null;
    const execFileFn = deps.execFileFn ?? execFileAsync;
    const resolveBinary = deps.resolveBinary ?? ((o) => findNucleiBinary(o));
    const readOutputFile = deps.readOutputFile ?? ((p) => readFile(p, 'utf8'));
    const targets = [
        ...(options.targets ?? (options.target !== undefined && options.target !== '' ? [options.target] : [])),
    ];
    if (targets.length === 0) {
        return { status: 'invalid', reason: 'no-target', targets, results: [], records: [] };
    }
    const gate = targets.map((target) => ({ target, ...evaluateGate({ target, allowedHosts: options.allowedHosts }) }));
    const denied = gate.filter((g) => !g.allowed);
    const firstDenied = denied[0];
    if (firstDenied !== undefined) {
        return { status: 'denied', reason: firstDenied.reason, gate, denied, targets, results: [], records: [] };
    }
    const sel = validateTemplateSelection({ tags: options.tags, ids: options.ids });
    if (!sel.ok) {
        return { status: 'invalid', reason: sel.reason, gate, targets, results: [], records: [] };
    }
    const passive = validatePassiveTrees(options.passiveTrees);
    if (!passive.ok) {
        return { status: 'invalid', reason: passive.reason, gate, targets, results: [], records: [] };
    }
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    try {
        assertSignalLike(signal);
        validateBoundedInt(timeoutMs, {
            label: 'timeoutMs', min: MIN_TIMEOUT_MS, max: MAX_TIMEOUT_MS,
            code: 'INVALID_TIMEOUT', reason: 'invalid-timeout',
        });
        if (options.rateLimit !== null && options.rateLimit !== undefined) {
            validateBoundedInt(options.rateLimit, {
                label: 'rateLimit', min: 1, max: Number.MAX_SAFE_INTEGER,
                code: 'INVALID_RATE_LIMIT', reason: 'invalid-rate-limit',
            });
        }
    }
    catch (err) {
        return { status: 'invalid', reason: reasonText(err, 'invalid-timeout'), gate, targets, results: [], records: [] };
    }
    let normalizeFn = deps.normalizeFn ?? options.normalizeFn ?? null;
    if (normalizeFn === null && options.useExistingNormalize === true) {
        const loaded = await loadOptionalNormalize();
        normalizeFn = loaded !== null ? loaded.normalize : null;
    }
    if (isAbortedSignal(signal)) {
        return { status: 'aborted', reason: 'aborted', binary: null, gate, targets, results: [], records: [] };
    }
    const binary = resolveBinary({ explicitPath: options.binaryPath, env: options.env });
    if (binary === null) {
        return { status: 'not-installed', reason: 'nuclei-binary-not-found', binary: null, gate, targets, results: [], records: [] };
    }
    const single = targets.length === 1;
    const results = [];
    let overall = 'ok';
    for (const target of targets) {
        if (isAbortedSignal(signal)) {
            overall = 'aborted';
            break;
        }
        const outputPath = single ? options.outputPath : undefined;
        const args = buildNucleiArgs({
            target, tags: sel.tags, ids: sel.ids, outputPath,
            timeoutMs, rateLimit: options.rateLimit, templatesDir: options.templatesDir,
            passiveTrees: passive.trees,
        });
        let text = '';
        let failure = null;
        let failed = false;
        try {
            const out = await execFileFn(binary, args, {
                timeout: timeoutMs, maxBuffer: 10 * 1024 * 1024, ...(signal !== null ? { signal } : {}),
            });
            text = stdoutText(out);
        }
        catch (err) {
            failed = true;
            failure = err;
            text = stdoutText(err);
        }
        if (outputPath !== undefined && outputPath !== '') {
            try {
                const fromFile = await readOutputFile(outputPath);
                if (fromFile.length > 0)
                    text = fromFile;
            }
            catch { /* fall back to stdout */ }
        }
        const parsed = parseNucleiOutput(text);
        const result = {
            target, args, outputPath: outputPath ?? null,
            records: parsed.records, errors: parsed.errors,
            status: failed
                ? (isAbortedRun(signal, failure) ? 'aborted' : (isTimeoutError(failure) ? 'timeout' : 'failed'))
                : (parsed.ok ? 'ok' : 'invalid-output'),
        };
        if (failed)
            result.error = describeFailure(failure);
        if (normalizeFn !== null && result.records.length > 0) {
            try {
                result.normalized = normalizeFn(result.records);
            }
            catch (err) {
                result.normalizeError = messageOrSelf(err);
            }
        }
        results.push(result);
        if (result.status !== 'ok') {
            overall = result.status;
            break;
        }
    }
    return {
        status: overall, binary, gate, targets, results,
        records: results.flatMap((r) => r.records),
    };
}
const USAGE = `Usage (lab only; loopback targets must be allowlisted):
  node poc/tools/lab/nuclei-runner.mjs --target <url> --allow-host <host>
    [--tag <tag>]... [--id <template-id>]... [--out <file.jsonl>]
    [--timeout-ms <n>] [--rate-limit <n>] [--templates-dir <dir>]
    [--passive-tree <dns|ssl|javascript>]... [--passive]
    [--binary <path>] [--dry-run] [--normalize]
Exit codes: 0 ok / not-installed / dry-run, 2 denied / invalid, 1 failed / timeout`;
export function parseCliArgs(argv = []) {
    const o = {
        targets: [], allowedHosts: [], tags: [], ids: [], passiveTrees: [], dryRun: false, normalize: false, help: false,
    };
    const take = (i, flag) => {
        if (i + 1 >= argv.length)
            throw codedError(`missing value for ${flag}`, 'INVALID_CLI', 'missing-value');
        const value = argv[i + 1];
        if (value === undefined)
            throw codedError(`missing value for ${flag}`, 'INVALID_CLI', 'missing-value');
        return value;
    };
    for (let i = 0; i < argv.length; i += 1) {
        const a = argv[i] ?? '';
        if (a === '--target') {
            o.targets.push(take(i, a));
            i++;
        }
        else if (a === '--allow-host') {
            o.allowedHosts.push(...toList(take(i, a)));
            i++;
        }
        else if (a === '--tag') {
            o.tags.push(take(i, a));
            i++;
        }
        else if (a === '--id') {
            o.ids.push(take(i, a));
            i++;
        }
        else if (a === '--out') {
            o.outputPath = take(i, a);
            i++;
        }
        else if (a === '--templates-dir') {
            o.templatesDir = take(i, a);
            i++;
        }
        else if (a === '--binary') {
            o.binaryPath = take(i, a);
            i++;
        }
        else if (a === '--timeout-ms') {
            o.timeoutMs = validateBoundedInt(Number(take(i, a)), {
                label: '--timeout-ms', min: MIN_TIMEOUT_MS, max: MAX_TIMEOUT_MS,
                code: 'INVALID_TIMEOUT', reason: 'invalid-timeout',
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
        else if (a === '--passive-tree') {
            o.passiveTrees.push(...toList(take(i, a)));
            i++;
        }
        else if (a === '--passive')
            o.passiveTrees = [...PASSIVE_TEMPLATE_TREES];
        else if (a === '--dry-run')
            o.dryRun = true;
        else if (a === '--normalize')
            o.normalize = true;
        else if (a === '--help' || a === '-h')
            o.help = true;
        else
            throw codedError(`unknown argument: ${a}`, 'INVALID_CLI', 'unknown-argument');
    }
    return o;
}
async function main(argv = process.argv.slice(2), deps = {}) {
    let o;
    try {
        o = parseCliArgs(argv);
    }
    catch (err) {
        console.error(`${messageOrSelf(err)}\n${USAGE}`);
        return 2;
    }
    if (o.help) {
        console.log(USAGE);
        return 0;
    }
    const common = {
        targets: o.targets, allowedHosts: o.allowedHosts, tags: o.tags, ids: o.ids,
        outputPath: o.outputPath, timeoutMs: o.timeoutMs, rateLimit: o.rateLimit,
        templatesDir: o.templatesDir, passiveTrees: o.passiveTrees, binaryPath: o.binaryPath,
        useExistingNormalize: o.normalize, signal: deps.signal ?? null,
    };
    if (o.dryRun) {
        const gate = o.targets.map((target) => ({ target, ...evaluateGate({ target, allowedHosts: o.allowedHosts }) }));
        const bad = gate.find((g) => !g.allowed);
        if (o.targets.length === 0 || bad !== undefined) {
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
                timeoutMs: o.timeoutMs ?? DEFAULT_TIMEOUT_MS, rateLimit: o.rateLimit ?? DEFAULT_RATE_LIMIT,
                templatesDir: o.templatesDir, passiveTrees: o.passiveTrees,
            }));
        }
        catch (err) {
            console.log(JSON.stringify({ status: 'invalid', reason: reasonText(err, 'invalid-target'), gate }, null, 2));
            return 2;
        }
        console.log(JSON.stringify({ status: 'dry-run', gate, argsList }, null, 2));
        return 0;
    }
    const r = await runNuclei(common);
    const summary = {
        status: r.status, reason: r.reason ?? null, binary: r.binary ?? null,
        ...(r.status === 'not-installed' ? { message: 'Nuclei 未導入のためスキャンを実行しませんでした (not-installed)' } : {}),
        gate: r.gate ?? [],
        results: r.results.map((x) => ({
            target: x.target, status: x.status, args: x.args, outputPath: x.outputPath,
            recordCount: x.records.length, errors: x.errors,
            ...(x.error !== undefined && x.error !== '' ? { error: x.error } : {}),
            ...(x.normalized !== undefined ? { normalized: x.normalized } : {}),
        })),
        records: r.records,
    };
    console.log(JSON.stringify(summary, null, 2));
    if (r.status === 'denied' || r.status === 'invalid')
        return 2;
    if (r.status === 'failed' || r.status === 'timeout' || r.status === 'invalid-output' || r.status === 'aborted')
        return 1;
    return 0;
}
const entryPath = process.argv[1];
const isMain = entryPath !== undefined && entryPath !== ''
    && import.meta.url === pathToFileURL(path.resolve(entryPath)).href;
if (isMain) {
    main().then((code) => { process.exitCode = code; }, (err) => {
        console.error(stackOrSelf(err));
        process.exitCode = 1;
    });
}
