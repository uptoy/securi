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

/** `parseTargetHost` の戻り値。`port` は明示的に書かれたポート、無ければ null。 */
export interface ParsedTargetHost {
  readonly host: string;
  readonly port: number | null;
  readonly origin: string;
}

/** `parseTargetUrl` の内部形。実効ポートと正規化済み URL を保持する。 */
interface ParsedTargetUrl extends ParsedTargetHost {
  readonly effectivePort: number | null;
  readonly url: URL;
}

/** `evaluateGate` の戻り値。 */
export interface GateResult {
  readonly allowed: boolean;
  readonly host: string | null;
  readonly reason: string;
}

/** 対象ごとのゲート結果（`runNuclei` の `gate` 配列の要素）。 */
export interface GateEntry extends GateResult {
  readonly target: string;
}

/** `validateTemplateSelection` の引数。値は境界データとして検証する。 */
export interface TemplateSelectionInput {
  readonly tags?: unknown;
  readonly ids?: unknown;
}

/** `validateTemplateSelection` の戻り値。拒否時は `token` を持つ。 */
export interface TemplateSelectionResult {
  readonly ok: boolean;
  readonly reason: string;
  readonly token?: string | undefined;
  readonly tags: string[];
  readonly ids: string[];
}

/** `validatePassiveTrees` の戻り値。不正な木のときは `token` を持つ。 */
export interface PassiveTreesResult {
  readonly ok: boolean;
  readonly reason: string;
  readonly token?: string | undefined;
  readonly trees: string[];
}

/** `buildNucleiArgs` の引数。 */
export interface BuildNucleiArgsOptions {
  readonly target?: unknown;
  readonly tags?: unknown;
  readonly ids?: unknown;
  readonly outputPath?: string | undefined;
  readonly timeoutMs?: number | null | undefined;
  readonly rateLimit?: number | null | undefined;
  readonly templatesDir?: string | undefined;
  readonly passiveTrees?: unknown;
}

/** Nuclei が出す JSONL 1 行分のレコード（検証済みの素のオブジェクト）。 */
export type NucleiRecord = Record<string, unknown>;

/** `validateNucleiRecords` の行エラー。 */
export interface NucleiRecordError {
  readonly index: number;
  readonly reason: string;
}

/** `validateNucleiRecords` の戻り値。 */
export interface NucleiRecordsValidation {
  readonly ok: boolean;
  readonly errors: NucleiRecordError[];
}

/** `parseNucleiOutput` の行エラー。壊れた JSON の行だけ断片を持つ。 */
export interface NucleiParseError {
  readonly line: number;
  readonly reason: string;
  readonly snippet?: string | undefined;
}

/** `parseNucleiOutput` の戻り値。 */
export interface NucleiParseResult {
  readonly ok: boolean;
  readonly records: NucleiRecord[];
  readonly errors: NucleiParseError[];
}

/** 対象 1 件分の実行結果。 */
export interface NucleiResultEntry {
  target: string;
  args: string[];
  outputPath: string | null;
  records: NucleiRecord[];
  errors: NucleiParseError[];
  status: string;
  error?: string | undefined;
  normalized?: unknown;
  normalizeError?: string | undefined;
}

/** `runNuclei` の戻り値。 */
export interface RunNucleiResult {
  readonly status: string;
  readonly reason?: string | undefined;
  readonly binary?: string | null | undefined;
  readonly gate?: GateEntry[] | undefined;
  readonly denied?: GateEntry[] | undefined;
  readonly targets: string[];
  readonly results: NucleiResultEntry[];
  readonly records: NucleiRecord[];
}

/** レコード列を何らかの形へ変換する正規化関数。 */
export type NormalizeFn = (records: NucleiRecord[]) => unknown;

/** `execFileFn` の戻り値（文字列エンコーディングでの実行結果）。 */
export interface ExecFileResultLike {
  readonly stdout: string;
  readonly stderr?: string | undefined;
}

/** `execFileFn` のオプション（当ランナーが使う欄だけ）。 */
export interface ExecFileOptionsLike {
  readonly timeout?: number | undefined;
  readonly maxBuffer?: number | undefined;
  readonly signal?: AbortSignal | undefined;
}

/** 注入可能な実行関数。実物は `promisify(execFile)`。 */
export type ExecFileFn = (
  file: string,
  args: string[],
  options: ExecFileOptionsLike,
) => Promise<ExecFileResultLike>;

/** `findNucleiBinary` の引数。 */
export interface NucleiBinaryLookupOptions {
  readonly explicitPath?: string | undefined;
  readonly env?: Readonly<Record<string, string | undefined>> | null | undefined;
}

/** `runNuclei` の引数。 */
export interface RunNucleiOptions {
  readonly target?: string | undefined;
  readonly targets?: readonly string[] | undefined;
  readonly allowedHosts?: unknown;
  readonly tags?: unknown;
  readonly ids?: unknown;
  readonly passiveTrees?: unknown;
  readonly outputPath?: string | undefined;
  readonly timeoutMs?: number | null | undefined;
  readonly rateLimit?: number | null | undefined;
  readonly templatesDir?: string | undefined;
  readonly binaryPath?: string | undefined;
  readonly signal?: AbortSignal | null | undefined;
  readonly env?: Readonly<Record<string, string | undefined>> | null | undefined;
  readonly useExistingNormalize?: boolean | undefined;
  readonly normalizeFn?: NormalizeFn | undefined;
}

/** `runNuclei` の依存注入（テスト用）。 */
export interface RunNucleiDeps {
  readonly execFileFn?: ExecFileFn | undefined;
  readonly resolveBinary?: ((opts: NucleiBinaryLookupOptions) => string | null) | undefined;
  readonly readOutputFile?: ((filePath: string) => Promise<string>) | undefined;
  readonly normalizeFn?: NormalizeFn | undefined;
  readonly signal?: AbortSignal | null | undefined;
}

/** `parseCliArgs` の戻り値。 */
export interface CliOptions {
  targets: string[];
  allowedHosts: string[];
  tags: string[];
  ids: string[];
  passiveTrees: string[];
  dryRun: boolean;
  normalize: boolean;
  help: boolean;
  outputPath?: string | undefined;
  templatesDir?: string | undefined;
  binaryPath?: string | undefined;
  timeoutMs?: number | undefined;
  rateLimit?: number | undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// 旧来の真値判定（missing-required-field の検査）に対応する存在チェック。
function isPresent(value: unknown): boolean {
  return value !== null && value !== undefined && value !== false && value !== 0 && value !== ''
    && !(typeof value === 'number' && Number.isNaN(value));
}

// 文字列・数値・真理値・bigint だけを文字列にする（従来の String 呼び出しのうち型安全な範囲）。
function scalarText(value: unknown): string | undefined {
  if (typeof value === 'string' || typeof value === 'number'
    || typeof value === 'boolean' || typeof value === 'bigint') {
    return String(value);
  }
  return undefined;
}

// 従来の String(value) を写す。オブジェクトの既定の文字列化だけはその結果を返す。
function objectText(value: unknown): string {
  return scalarText(value) ?? '[object Object]';
}

function reasonText(err: unknown, fallback: string): string {
  if (isRecord(err)) {
    const reason: unknown = err['reason'];
    if (typeof reason === 'string') return reason;
  }
  return fallback;
}

function stdoutText(value: unknown): string {
  if (isRecord(value)) {
    const stdout: unknown = value['stdout'];
    if (typeof stdout === 'string') return stdout;
  }
  return '';
}

function describeFailure(err: unknown): string {
  if (isRecord(err)) {
    const message: unknown = err['message'];
    if (message !== null && message !== undefined) return objectText(message);
    const code: unknown = err['code'];
    if (code !== null && code !== undefined) return objectText(code);
  }
  return String(err);
}

function messageOrSelf(err: unknown): string {
  if (isRecord(err)) {
    const message: unknown = err['message'];
    if (message !== null && message !== undefined) return objectText(message);
  }
  return String(err);
}

function stackOrSelf(err: unknown): string {
  if (isRecord(err)) {
    const stack: unknown = err['stack'];
    if (stack !== null && stack !== undefined) return objectText(stack);
  }
  return String(err);
}

class CodedRangeError extends RangeError {
  readonly code: string;
  readonly reason: string;
  constructor(message: string, code: string, reason: string) {
    super(message);
    this.code = code;
    this.reason = reason;
  }
}

function codedError(message: string, code: string, reason: string): CodedRangeError {
  return new CodedRangeError(message, code, reason);
}

class CodedTypeError extends TypeError {
  readonly reason: string;
  constructor(message: string, reason: string) {
    super(message);
    this.reason = reason;
  }
}

const execFileAsync: ExecFileFn = promisify(execFileCb);

export const DEFAULT_TIMEOUT_MS = 180_000;
export const MIN_TIMEOUT_MS = 1;
export const MAX_TIMEOUT_MS = 1_800_000;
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
export const NUCLEI_EXCLUDED_TAGS: readonly string[] = Object.freeze([
  'dos', 'fuzz', 'intrusive', 'brute-force', 'default-login', 'token-spray', 'oast',
  'exposure', 'panel', 'ssrf', 'lfi', 'rce', 'file-upload',
]);
const EXCLUDED_TAG_SET: ReadonlySet<string> = new Set(NUCLEI_EXCLUDED_TAGS);
// Opt-in passive template trees. Measured NO-GO as modes passive
// (securi-oss-audit-v2/NUCLEI-N1-SPIKE.md §4/§6; see README-nuclei.md):
// ssl + -passive executes 0 templates and exits 1, and the javascript
// tree is template code execution, not passive. They remain opt-in
// lab-runner extras with that caveat. Passing any of these adds
// -passive plus one extra -t directory per tree; the default stays
// the http subset only.
export const PASSIVE_TEMPLATE_TREES: readonly string[] = Object.freeze(['dns', 'ssl', 'javascript']);
const TOKEN_RE: RegExp = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

const DEFAULT_PORT_BY_PROTOCOL: Readonly<Record<string, number>> = {
  'http:': 80,
  'https:': 443,
  'ws:': 80,
  'wss:': 443,
  'ftp:': 21,
};

// Explicit-port detection from the raw authority. URL.port is empty both
// when no port is written and when the scheme-default port is written
// explicitly (e.g. http://host:80/); the gate must tell those apart.
function explicitPortFromRaw(raw: string): number | null {
  const schemeEnd: number = raw.indexOf('//');
  if (schemeEnd < 0) return null;
  const authority: string = raw.slice(schemeEnd + 2).split(/[/?#]/)[0] ?? '';
  const hostPort: string = authority.slice(authority.lastIndexOf('@') + 1);
  if (hostPort.startsWith('[')) {
    const close: number = hostPort.indexOf(']');
    if (close < 0) return null;
    const match: RegExpExecArray | null = /^:(\d+)$/.exec(hostPort.slice(close + 1));
    if (match === null) return null;
    const digits: string | undefined = match[1];
    return digits !== undefined ? Number(digits) : null;
  }
  const colon: number = hostPort.lastIndexOf(':');
  if (colon < 0) return null;
  const digits: string = hostPort.slice(colon + 1);
  return /^\d+$/.test(digits) ? Number(digits) : null;
}

/**
 * Internal parse retaining the normalized URL object (for rebuilding the
 * -u argument). Returns null for empty/malformed input and for URLs with
 * credentials (username/password), which must never reach nuclei argv.
 */
function parseTargetUrl(input: unknown): ParsedTargetUrl | null {
  if (typeof input !== 'string') return null;
  const s: string = input.trim();
  if (s === '' || /\s/.test(s)) return null;
  const hasScheme: boolean = /^[a-z][a-z0-9+.-]*:\/\//i.test(s);
  const raw: string = hasScheme ? s : `http://${s}`;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.username !== '' || url.password !== '') return null;
  let host: string = url.hostname.toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  host = host.replace(/\.$/, '');
  if (host === '') return null;
  // Hostname labels, IPv4, or IPv6 (contains ':'). No wildcards.
  if (!/^[a-z0-9.-]+$/.test(host) && !host.includes(':')) return null;
  if (host.includes('..') || host.startsWith('.') || host.startsWith('-')) return null;
  const port: number | null = explicitPortFromRaw(raw);
  // Normalize the URL itself (trailing-dot host, fragments) so callers
  // rebuilding an argument from url.href never reuse the raw input.
  url.hostname = host;
  url.username = '';
  url.password = '';
  url.hash = '';
  const origin: string = url.origin !== 'null'
    ? url.origin
    : `${url.protocol}//${host.includes(':') ? `[${host}]` : host}${port !== null ? `:${String(port)}` : ''}`;
  const effectivePort: number | null = port ?? DEFAULT_PORT_BY_PROTOCOL[url.protocol] ?? null;
  return { host, port, origin, effectivePort, url };
}

/**
 * Extract { host, port, origin } from a URL or bare host[:port][/path].
 * `port` is the explicitly written port, or null when none was written;
 * `origin` is the normalized URL origin. Returns null for empty,
 * malformed, or credential-bearing input. Pure function.
 */
export function parseTargetHost(input: unknown): ParsedTargetHost | null {
  const parsed: ParsedTargetUrl | null = parseTargetUrl(input);
  if (parsed === null) return null;
  return { host: parsed.host, port: parsed.port, origin: parsed.origin };
}

function toList(value: unknown): string[] {
  if (value === null || value === undefined) return [];
  const items: readonly unknown[] = Array.isArray(value) ? value : [value];
  const out: string[] = [];
  for (const item of items) {
    if (typeof item !== 'string') continue;
    for (const part of item.split(',')) {
      const t: string = part.trim();
      if (t !== '') out.push(t);
    }
  }
  return out;
}

/**
 * Normalize allowlist entries to parsed { host, port, origin } objects.
 * Entries with credentials or malformed values are dropped (they can
 * never match); duplicates by host+port collapse.
 */
export function normalizeAllowedHosts(allowedHosts: unknown): ParsedTargetHost[] {
  const parsed: ParsedTargetHost[] = [];
  for (const item of toList(allowedHosts)) {
    const entry: ParsedTargetHost | null = parseTargetHost(item);
    if (entry !== null) parsed.push(entry);
  }
  const seen: Set<string> = new Set();
  const out: ParsedTargetHost[] = [];
  for (const entry of parsed) {
    const key: string = `${entry.host}|${entry.port !== null ? String(entry.port) : ''}`;
    if (seen.has(key)) continue;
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
export function evaluateGate(
  { target, allowedHosts }: { target?: unknown; allowedHosts?: unknown } = {},
): GateResult {
  const parsed: ParsedTargetUrl | null = parseTargetUrl(target);
  if (parsed === null) return { allowed: false, host: null, reason: 'invalid-target' };
  const host: string = parsed.host;
  // Loopback-only launch (§3.3): a public host is refused even when the
  // operator allowlist names it; wildcards never reach this exact match.
  if (!isLoopbackHost(host)) return { allowed: false, host, reason: 'non-loopback-host' };
  const allowed: ParsedTargetHost[] = normalizeAllowedHosts(allowedHosts);
  if (allowed.length === 0) return { allowed: false, host, reason: 'allowlist-empty' };
  const hostMatches: ParsedTargetHost[] = allowed.filter((entry) => entry.host === host);
  if (hostMatches.length === 0) return { allowed: false, host, reason: 'host-not-allowed' };
  const portOk: boolean = hostMatches.some(
    (entry) => entry.port === null || entry.port === parsed.effectivePort,
  );
  if (!portOk) return { allowed: false, host, reason: 'port-not-allowed' };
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
export function validateTemplateSelection(
  { tags, ids }: TemplateSelectionInput = {},
): TemplateSelectionResult {
  const clean = (v: unknown): string[] => [...new Set(toList(v))];
  const tagList: string[] = clean(tags);
  const idList: string[] = clean(ids);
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
export function validatePassiveTrees(value: unknown): PassiveTreesResult {
  const requested: string[] = toList(value).map((t) => t.toLowerCase());
  for (const token of requested) {
    if (!PASSIVE_TEMPLATE_TREES.includes(token)) {
      return { ok: false, reason: 'invalid-passive-tree', token, trees: [] };
    }
  }
  const wanted: Set<string> = new Set(requested);
  return { ok: true, reason: 'selected', trees: PASSIVE_TEMPLATE_TREES.filter((t) => wanted.has(t)) };
}

/**
 * Absolute vendored directory for a passive template tree, or null when
 * the name is not an allowed passive tree. Pure function.
 */
export function passiveTemplateDir(tree: unknown): string | null {
  if (typeof tree !== 'string') return null;
  const name: string = tree.trim().toLowerCase();
  if (!PASSIVE_TEMPLATE_TREES.includes(name)) return null;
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
export function buildNucleiArgs({
  target,
  tags,
  ids,
  outputPath,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  rateLimit = DEFAULT_RATE_LIMIT,
  templatesDir,
  passiveTrees,
}: BuildNucleiArgsOptions = {}): string[] {
  if (typeof target !== 'string' || target.trim() === '') {
    throw codedError('target is required', 'INVALID_TARGET', 'invalid-target');
  }
  const parsedTarget: ParsedTargetUrl | null = parseTargetUrl(target);
  if (parsedTarget === null) {
    throw codedError('target is invalid', 'INVALID_TARGET', 'invalid-target');
  }
  const sel: TemplateSelectionResult = validateTemplateSelection({ tags, ids });
  if (!sel.ok) {
    throw codedError(`template selection rejected: ${sel.reason}`, 'INVALID_TEMPLATE_SELECTION', sel.reason);
  }
  const passive: PassiveTreesResult = validatePassiveTrees(passiveTrees);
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
  const args: string[] = ['-u', parsedTarget.url.href];
  if (sel.ids.length > 0) args.push('-id', sel.ids.join(','));
  if (sel.tags.length > 0) args.push('-tags', sel.tags.join(','));
  args.push('-etags', NUCLEI_EXCLUDED_TAGS.join(','));
  args.push('-ni'); // no interactsh: never contact external OAST servers
  if (passive.trees.length > 0) args.push('-passive');
  args.push('-jsonl');
  if (outputPath !== undefined && outputPath !== '') args.push('-o', outputPath);
  args.push('-t', templatesDir !== undefined && templatesDir !== '' ? templatesDir : DEFAULT_TEMPLATES_DIR);
  for (const tree of passive.trees) {
    const dir: string | null = passiveTemplateDir(tree);
    if (dir !== null) args.push('-t', dir);
  }
  args.push('-c', '1'); // serial within a single run
  if (rateLimit !== null) args.push('-rate-limit', String(rateLimit));
  if (timeoutMs !== null) args.push('-timeout', String(Math.ceil(timeoutMs / 1000)));
  args.push('-disable-update-check');
  return args;
}

function recordTemplateId(rec: NucleiRecord): unknown {
  return rec['template-id'] ?? rec['templateID'] ?? rec['templateId'] ?? rec['template_id'] ?? null;
}
function recordHostLike(rec: NucleiRecord): unknown {
  return rec['host'] ?? rec['matched-at'] ?? rec['matchedAt'] ?? rec['url'] ?? null;
}

/**
 * Validate parsed nuclei records (already-decoded JSON values).
 * A record must be a plain object carrying a template id and a
 * host/matched-at/url field. Pure function.
 */
export function validateNucleiRecords(records: unknown): NucleiRecordsValidation {
  if (!Array.isArray(records)) {
    return { ok: false, errors: [{ index: -1, reason: 'not-an-array' }] };
  }
  const list: readonly unknown[] = records;
  const errors: NucleiRecordError[] = [];
  list.forEach((rec: unknown, index: number) => {
    if (!isRecord(rec)) {
      errors.push({ index, reason: 'not-an-object' });
    } else if (!isPresent(recordTemplateId(rec)) || !isPresent(recordHostLike(rec))) {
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
export function parseNucleiOutput(text: unknown): NucleiParseResult {
  if (typeof text !== 'string') {
    return { ok: false, records: [], errors: [{ line: 0, reason: 'not-text' }] };
  }
  const records: NucleiRecord[] = [];
  const errors: NucleiParseError[] = [];
  const lines: string[] = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line: string = lines[i] ?? '';
    if (line.trim() === '') continue;
    let rec: unknown;
    try {
      rec = JSON.parse(line);
    } catch {
      errors.push({ line: i + 1, reason: 'invalid-json', snippet: line.slice(0, 120) });
      continue;
    }
    const v: NucleiRecordsValidation = validateNucleiRecords([rec]);
    if (!v.ok) {
      const first: NucleiRecordError | undefined = v.errors[0];
      errors.push({ line: i + 1, reason: first !== undefined ? first.reason : 'missing-required-field' });
      continue;
    }
    if (isRecord(rec)) records.push(rec);
  }
  return { ok: errors.length === 0, records, errors };
}

function isExecutableFile(p: string): boolean {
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
export function findNucleiBinary(
  { explicitPath, env = process.env }: NucleiBinaryLookupOptions = {},
): string | null {
  const names: readonly string[] = process.platform === 'win32' ? ['nuclei.exe', 'nuclei'] : ['nuclei'];
  const candidates: string[] = [];
  if (explicitPath !== undefined && explicitPath !== '') candidates.push(explicitPath);
  const envBin: string | undefined = env?.['NUCLEI_BIN'];
  if (envBin !== undefined && envBin !== '') candidates.push(envBin);
  const pathValue: string = env?.['PATH'] ?? '';
  for (const dir of pathValue.split(path.delimiter)) {
    if (dir === '') continue;
    for (const name of names) candidates.push(path.join(dir, name));
  }
  for (const c of candidates) {
    if (isExecutableFile(c)) return c;
  }
  return null;
}

const NORMALIZE_EXPORTS: readonly string[] = ['normalizeNuclei', 'normalizeNucleiOutput', 'normalize', 'default'];

function isNormalizeFn(value: unknown): value is NormalizeFn {
  return typeof value === 'function';
}

/**
 * Best-effort dynamic import of poc/src/normalize/nuclei.mjs when it exists
 * (it did not exist in this worktree at implementation time). Returns
 * { normalize } with the first recognized function export, or null.
 * Never throws; the runner works standalone without it.
 */
export async function loadOptionalNormalize(): Promise<{ normalize: NormalizeFn } | null> {
  try {
    const specifier: string = new URL('../../src/normalize/nuclei.mjs', import.meta.url).href;
    const mod: unknown = await import(specifier);
    if (!isRecord(mod)) return null;
    for (const name of NORMALIZE_EXPORTS) {
      const fn: unknown = mod[name];
      if (isNormalizeFn(fn)) return { normalize: fn };
    }
    return null;
  } catch {
    return null;
  }
}

function assertSignalLike(signal: unknown): void {
  if (signal === null || signal === undefined) return;
  if (!isRecord(signal)) {
    throw new CodedTypeError('signal は AbortSignal を指定してください', 'invalid-signal');
  }
  if (typeof signal['aborted'] !== 'boolean'
    || typeof signal['addEventListener'] !== 'function' || typeof signal['removeEventListener'] !== 'function') {
    throw new CodedTypeError('signal は AbortSignal を指定してください', 'invalid-signal');
  }
}

function isAbortedSignal(signal: AbortSignal | null): boolean {
  return signal?.aborted === true;
}

function isAbortedRun(signal: AbortSignal | null, err: unknown): boolean {
  return signal?.aborted === true || isAbortError(err);
}

function isTimeoutError(err: unknown): boolean {
  if (!isRecord(err)) return false;
  const message: unknown = err['message'];
  const messageText: string = scalarText(message) ?? '';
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
export async function runNuclei(
  options: RunNucleiOptions = {},
  deps: RunNucleiDeps = {},
): Promise<RunNucleiResult> {
  const signal: AbortSignal | null = options.signal ?? deps.signal ?? null;
  const execFileFn: ExecFileFn = deps.execFileFn ?? execFileAsync;
  const resolveBinary: (opts: NucleiBinaryLookupOptions) => string | null
    = deps.resolveBinary ?? ((o: NucleiBinaryLookupOptions): string | null => findNucleiBinary(o));
  const readOutputFile: (filePath: string) => Promise<string>
    = deps.readOutputFile ?? ((p: string): Promise<string> => readFile(p, 'utf8'));
  const targets: string[] = [
    ...(options.targets ?? (options.target !== undefined && options.target !== '' ? [options.target] : [])),
  ];

  if (targets.length === 0) {
    return { status: 'invalid', reason: 'no-target', targets, results: [], records: [] };
  }
  const gate: GateEntry[] = targets.map(
    (target: string): GateEntry => ({ target, ...evaluateGate({ target, allowedHosts: options.allowedHosts }) }),
  );
  const denied: GateEntry[] = gate.filter((g: GateEntry): boolean => !g.allowed);
  const firstDenied: GateEntry | undefined = denied[0];
  if (firstDenied !== undefined) {
    return { status: 'denied', reason: firstDenied.reason, gate, denied, targets, results: [], records: [] };
  }

  const sel: TemplateSelectionResult = validateTemplateSelection({ tags: options.tags, ids: options.ids });
  if (!sel.ok) {
    return { status: 'invalid', reason: sel.reason, gate, targets, results: [], records: [] };
  }

  const passive: PassiveTreesResult = validatePassiveTrees(options.passiveTrees);
  if (!passive.ok) {
    return { status: 'invalid', reason: passive.reason, gate, targets, results: [], records: [] };
  }

  const timeoutMs: number = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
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
  } catch (err) {
    return { status: 'invalid', reason: reasonText(err, 'invalid-timeout'), gate, targets, results: [], records: [] };
  }

  let normalizeFn: NormalizeFn | null = deps.normalizeFn ?? options.normalizeFn ?? null;
  if (normalizeFn === null && options.useExistingNormalize === true) {
    const loaded: { normalize: NormalizeFn } | null = await loadOptionalNormalize();
    normalizeFn = loaded !== null ? loaded.normalize : null;
  }

  if (isAbortedSignal(signal)) {
    return { status: 'aborted', reason: 'aborted', binary: null, gate, targets, results: [], records: [] };
  }

  const binary: string | null = resolveBinary({ explicitPath: options.binaryPath, env: options.env });
  if (binary === null) {
    return { status: 'not-installed', reason: 'nuclei-binary-not-found', binary: null, gate, targets, results: [], records: [] };
  }

  const single: boolean = targets.length === 1;
  const results: NucleiResultEntry[] = [];
  let overall: string = 'ok';

  for (const target of targets) {
    if (isAbortedSignal(signal)) { overall = 'aborted'; break; }
    const outputPath: string | undefined = single ? options.outputPath : undefined;
    const args: string[] = buildNucleiArgs({
      target, tags: sel.tags, ids: sel.ids, outputPath,
      timeoutMs, rateLimit: options.rateLimit, templatesDir: options.templatesDir,
      passiveTrees: passive.trees,
    });
    let text: string = '';
    let failure: unknown = null;
    let failed: boolean = false;
    try {
      const out: ExecFileResultLike = await execFileFn(binary, args, {
        timeout: timeoutMs, maxBuffer: 10 * 1024 * 1024, ...(signal !== null ? { signal } : {}),
      });
      text = stdoutText(out);
    } catch (err) {
      failed = true;
      failure = err;
      text = stdoutText(err);
    }
    if (outputPath !== undefined && outputPath !== '') {
      try {
        const fromFile: string = await readOutputFile(outputPath);
        if (fromFile.length > 0) text = fromFile;
      } catch { /* fall back to stdout */ }
    }
    const parsed: NucleiParseResult = parseNucleiOutput(text);
    const result: NucleiResultEntry = {
      target, args, outputPath: outputPath ?? null,
      records: parsed.records, errors: parsed.errors,
      status: failed
        ? (isAbortedRun(signal, failure) ? 'aborted' : (isTimeoutError(failure) ? 'timeout' : 'failed'))
        : (parsed.ok ? 'ok' : 'invalid-output'),
    };
    if (failed) result.error = describeFailure(failure);
    if (normalizeFn !== null && result.records.length > 0) {
      try { result.normalized = normalizeFn(result.records); }
      catch (err) { result.normalizeError = messageOrSelf(err); }
    }
    results.push(result);
    if (result.status !== 'ok') { overall = result.status; break; }
  }

  return {
    status: overall, binary, gate, targets, results,
    records: results.flatMap((r: NucleiResultEntry): NucleiRecord[] => r.records),
  };
}

const USAGE = `Usage (lab only; loopback targets must be allowlisted):
  node poc/tools/lab/nuclei-runner.mjs --target <url> --allow-host <host>
    [--tag <tag>]... [--id <template-id>]... [--out <file.jsonl>]
    [--timeout-ms <n>] [--rate-limit <n>] [--templates-dir <dir>]
    [--passive-tree <dns|ssl|javascript>]... [--passive]
    [--binary <path>] [--dry-run] [--normalize]
Exit codes: 0 ok / not-installed / dry-run, 2 denied / invalid, 1 failed / timeout`;

export function parseCliArgs(argv: readonly string[] = []): CliOptions {
  const o: CliOptions = {
    targets: [], allowedHosts: [], tags: [], ids: [], passiveTrees: [], dryRun: false, normalize: false, help: false,
  };
  const take = (i: number, flag: string): string => {
    if (i + 1 >= argv.length) throw codedError(`missing value for ${flag}`, 'INVALID_CLI', 'missing-value');
    const value: string | undefined = argv[i + 1];
    if (value === undefined) throw codedError(`missing value for ${flag}`, 'INVALID_CLI', 'missing-value');
    return value;
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a: string = argv[i] ?? '';
    if (a === '--target') { o.targets.push(take(i, a)); i++; }
    else if (a === '--allow-host') { o.allowedHosts.push(...toList(take(i, a))); i++; }
    else if (a === '--tag') { o.tags.push(take(i, a)); i++; }
    else if (a === '--id') { o.ids.push(take(i, a)); i++; }
    else if (a === '--out') { o.outputPath = take(i, a); i++; }
    else if (a === '--templates-dir') { o.templatesDir = take(i, a); i++; }
    else if (a === '--binary') { o.binaryPath = take(i, a); i++; }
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
    else if (a === '--passive-tree') { o.passiveTrees.push(...toList(take(i, a))); i++; }
    else if (a === '--passive') o.passiveTrees = [...PASSIVE_TEMPLATE_TREES];
    else if (a === '--dry-run') o.dryRun = true;
    else if (a === '--normalize') o.normalize = true;
    else if (a === '--help' || a === '-h') o.help = true;
    else throw codedError(`unknown argument: ${a}`, 'INVALID_CLI', 'unknown-argument');
  }
  return o;
}

async function main(
  argv: readonly string[] = process.argv.slice(2),
  deps: { signal?: AbortSignal | null | undefined } = {},
): Promise<number> {
  let o: CliOptions;
  try {
    o = parseCliArgs(argv);
  } catch (err) {
    console.error(`${messageOrSelf(err)}\n${USAGE}`);
    return 2;
  }
  if (o.help) { console.log(USAGE); return 0; }

  const common: RunNucleiOptions = {
    targets: o.targets, allowedHosts: o.allowedHosts, tags: o.tags, ids: o.ids,
    outputPath: o.outputPath, timeoutMs: o.timeoutMs, rateLimit: o.rateLimit,
    templatesDir: o.templatesDir, passiveTrees: o.passiveTrees, binaryPath: o.binaryPath,
    useExistingNormalize: o.normalize, signal: deps.signal ?? null,
  };

  if (o.dryRun) {
    const gate: GateEntry[] = o.targets.map(
      (target: string): GateEntry => ({ target, ...evaluateGate({ target, allowedHosts: o.allowedHosts }) }),
    );
    const bad: GateEntry | undefined = gate.find((g: GateEntry): boolean => !g.allowed);
    if (o.targets.length === 0 || bad !== undefined) {
      console.log(JSON.stringify({ status: 'denied', reason: bad?.reason ?? 'no-target', gate }, null, 2));
      return 2;
    }
    const sel: TemplateSelectionResult = validateTemplateSelection({ tags: o.tags, ids: o.ids });
    if (!sel.ok) {
      console.log(JSON.stringify({ status: 'invalid', reason: sel.reason, gate }, null, 2));
      return 2;
    }
    let argsList: string[][];
    try {
      argsList = o.targets.map((target: string): string[] => buildNucleiArgs({
        target, tags: sel.tags, ids: sel.ids, outputPath: o.targets.length === 1 ? o.outputPath : undefined,
        timeoutMs: o.timeoutMs ?? DEFAULT_TIMEOUT_MS, rateLimit: o.rateLimit ?? DEFAULT_RATE_LIMIT,
        templatesDir: o.templatesDir, passiveTrees: o.passiveTrees,
      }));
    } catch (err) {
      console.log(JSON.stringify({ status: 'invalid', reason: reasonText(err, 'invalid-target'), gate }, null, 2));
      return 2;
    }
    console.log(JSON.stringify({ status: 'dry-run', gate, argsList }, null, 2));
    return 0;
  }

  const r: RunNucleiResult = await runNuclei(common);
  const summary = {
    status: r.status, reason: r.reason ?? null, binary: r.binary ?? null,
    ...(r.status === 'not-installed' ? { message: 'Nuclei 未導入のためスキャンを実行しませんでした (not-installed)' } : {}),
    gate: r.gate ?? [],
    results: r.results.map((x: NucleiResultEntry) => ({
      target: x.target, status: x.status, args: x.args, outputPath: x.outputPath,
      recordCount: x.records.length, errors: x.errors,
      ...(x.error !== undefined && x.error !== '' ? { error: x.error } : {}),
      ...(x.normalized !== undefined ? { normalized: x.normalized } : {}),
    })),
    records: r.records,
  };
  console.log(JSON.stringify(summary, null, 2));
  if (r.status === 'denied' || r.status === 'invalid') return 2;
  if (r.status === 'failed' || r.status === 'timeout' || r.status === 'invalid-output' || r.status === 'aborted') return 1;
  return 0;
}

const entryPath: string | undefined = process.argv[1];
const isMain: boolean = entryPath !== undefined && entryPath !== ''
  && import.meta.url === pathToFileURL(path.resolve(entryPath)).href;
if (isMain) {
  main().then((code: number) => { process.exitCode = code; }, (err: unknown) => {
    console.error(stackOrSelf(err));
    process.exitCode = 1;
  });
}
