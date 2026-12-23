#!/usr/bin/env node
/**
 * run-assets.mjs — JS/CSS asset-body synthetic benchmark (companion to run.mjs).
 *
 * What this scores:
 *   Per-file asset findings over vuln-assets/ and healthy-assets/, checked
 *   against ground-truth-assets.json (site-relative path x label id x
 *   expect present/absent). Prints raw TP/FP/FN/TN and precision/recall/F1
 *   per site and overall. Exit 0 = every entry matched, 1 = mismatch, 2 = fatal.
 *
 * Diagnosis source (in order):
 *   1. poc/src/web-js-analysis.mjs, when it exists and exports analyzeJsBody /
 *      analyzeCssBody / identifyLibraries. JS-body and inline-HTML analysis
 *      use analyzeJsBody; CSS bodies use analyzeCssBody (plus identifyLibraries
 *      for CSS library banners/filenames); HTML library labels come from
 *      identifyLibraries applied to each script/stylesheet reference filename.
 *   2. Otherwise (or when BENCH_ASSETS_FORCE_FALLBACK=1), a built-in string
 *      fallback re-implements the same label semantics with regular
 *      expressions over the local file text. The fallback prints a notice.
 *   As an unscored extra, when poc/src/web-assets.mjs (fetchSameOriginAssets)
 *   and poc/src/web-asset-checks.mjs (buildWebAssetChecksFromFetch) exist, the
 *   walked JS/CSS files are also fed through that pipeline with a LOCAL reader
 *   that maps URLs onto files under the site directory. Its check ids/statuses
 *   are printed for information only and do not affect the score or exit code.
 *
 * Label semantics (see ground-truth-assets.json labelDefinitions):
 *   VULN_LIB_VERSION is a bench-defined version-range list (jquery <3.0.0,
 *   bootstrap <4.0.0, lodash <4.17.16, moment <2.25.0, angular <1.6.0). It is
 *   identification of an explicit version, not a CVE/advisory match.
 *   DANGEROUS_API_* are presence candidates from findSecurityCandidates
 *   semantics, not confirmed vulnerabilities. Secret values are never printed.
 *
 * No network access: only local files under this directory are read. URLs in
 * fixtures (cdn.example.com etc.) and in the informational fetch pipeline are
 * never fetched. Fixture JS/CSS files are read as text, never executed.
 *
 * Usage:
 *   node poc/tools/bench-synth/run-assets.mjs
 *   BENCH_ASSETS_FORCE_FALLBACK=1 node poc/tools/bench-synth/run-assets.mjs
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import type {
  CssAnalysisResult,
  IdentifiedLibrary,
  JsAnalysisResult,
  SecurityCandidateKind,
} from '../../src/web-js-analysis.mjs';
import type {
  AssetReader,
  AssetRefInput,
  FetchSameOriginAssetsResult,
} from '../../src/web-assets.mjs';
import type { WebCheck } from '../../src/web-types.mjs';

const HERE: string = dirname(fileURLToPath(import.meta.url)); // poc/tools/bench-synth
const SRC_DIR: string = join(HERE, '..', '..', 'src'); // poc/src
const FORCE_FALLBACK: boolean = process.env['BENCH_ASSETS_FORCE_FALLBACK'] === '1';
const SCANNED_EXTS: ReadonlySet<string> = new Set(['.html', '.js', '.mjs', '.css']);

type VersionParts = readonly [number, number, number];

// Bench-defined vulnerable version ranges: version < bound (numeric compare).
const VULN_RANGES: ReadonlyMap<string, VersionParts> = new Map([
  ['jquery', [3, 0, 0]],
  ['bootstrap', [4, 0, 0]],
  ['lodash', [4, 17, 16]],
  ['moment', [2, 25, 0]],
  ['angular', [1, 6, 0]],
]);

const KIND_TO_ID: ReadonlyMap<SecurityCandidateKind, string> = new Map([
  ['eval', 'DANGEROUS_API_EVAL'],
  ['document-write', 'DANGEROUS_API_DOCUMENT_WRITE'],
  ['new-function', 'DANGEROUS_API_NEW_FUNCTION'],
  ['string-timer', 'DANGEROUS_API_STRING_TIMER'],
  ['inner-html', 'DANGEROUS_API_INNER_HTML'],
  ['outer-html', 'DANGEROUS_API_OUTER_HTML'],
  ['javascript-url', 'DANGEROUS_API_JAVASCRIPT_URL'],
]);

/** ライブラリ候補1件のうち、このベンチが読む欄だけの最小型。 */
interface LibraryVersionInfo {
  readonly name: string;
  readonly version: string | null;
}

interface FallbackLibrary {
  readonly name: string;
  readonly version: string;
}

/** 動的読込する poc/src モジュール3件の、使う関数だけの最小型。 */
interface WebJsAnalysisModule {
  readonly analyzeJsBody: (input: { readonly content: string; readonly filename: string }) => JsAnalysisResult;
  readonly analyzeCssBody: (input: { readonly content: string; readonly filename: string }) => CssAnalysisResult;
  readonly identifyLibraries: (input: { readonly content: string; readonly filename: string }) => readonly IdentifiedLibrary[];
}

interface WebAssetsModule {
  readonly fetchSameOriginAssets: (input: {
    readonly pageUrl: string;
    readonly assets: readonly AssetRefInput[];
    readonly reader: AssetReader;
  }) => Promise<FetchSameOriginAssetsResult>;
}

interface WebAssetChecksModule {
  readonly buildWebAssetChecksFromFetch: (fetchResult: FetchSameOriginAssetsResult) => readonly WebCheck[];
}

interface LoadedModules {
  readonly jsAnalysis: WebJsAnalysisModule | null;
  readonly webAssets: WebAssetsModule | null;
  readonly webAssetChecks: WebAssetChecksModule | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isWebJsAnalysisModule(value: unknown): value is WebJsAnalysisModule {
  if (!isRecord(value)) return false;
  return typeof value['analyzeJsBody'] === 'function'
    && typeof value['analyzeCssBody'] === 'function'
    && typeof value['identifyLibraries'] === 'function';
}

function isWebAssetsModule(value: unknown): value is WebAssetsModule {
  if (!isRecord(value)) return false;
  return typeof value['fetchSameOriginAssets'] === 'function';
}

function isWebAssetChecksModule(value: unknown): value is WebAssetChecksModule {
  if (!isRecord(value)) return false;
  return typeof value['buildWebAssetChecksFromFetch'] === 'function';
}

/**
 * 例外から欄を読む。従来の err.code / err.message と同じく、null／undefined への
 * アクセスは TypeError にし、記録でない値は undefined を返す。
 */
function thrownField(error: unknown, key: string): unknown {
  if (error === null || error === undefined) {
    throw new TypeError(`Cannot read properties of ${error === null ? 'null' : 'undefined'} (reading '${key}')`);
  }
  if (!isRecord(error)) return undefined;
  return error[key];
}

function parseVersion(version: unknown): VersionParts | null {
  if (typeof version !== 'string') return null;
  const m: RegExpMatchArray | null = version.match(/^v?(\d+)\.(\d+)\.(\d+)/);
  if (m === null) return null;
  const major: string | undefined = m[1];
  const minor: string | undefined = m[2];
  const patch: string | undefined = m[3];
  if (major === undefined || minor === undefined || patch === undefined) return null;
  return [Number(major), Number(minor), Number(patch)];
}

function isBelow(parts: VersionParts, bound: VersionParts): boolean {
  const [part0, part1, part2] = parts;
  const [bound0, bound1, bound2] = bound;
  if (part0 !== bound0) return part0 < bound0;
  if (part1 !== bound1) return part1 < bound1;
  if (part2 !== bound2) return part2 < bound2;
  return false;
}

function normalizeLibName(name: unknown): string {
  const lowered: string = String(name).toLowerCase().trim();
  if (lowered === 'angularjs' || lowered === 'angular.js') return 'angular';
  return lowered.replace(/\.js$/, '');
}

function isVulnLibrary(lib: LibraryVersionInfo): boolean {
  const bound: VersionParts | undefined = VULN_RANGES.get(normalizeLibName(lib.name));
  const parts: VersionParts | null = parseVersion(lib.version);
  return bound !== undefined && parts !== null && isBelow(parts, bound);
}

function extOf(relPath: string): string {
  const m: RegExpMatchArray | null = relPath.toLowerCase().match(/(\.[a-z0-9]+)$/);
  const ext: string | undefined = m?.[1];
  return ext ?? '';
}

function htmlRefs(html: string): string[] {
  return [...html.matchAll(/\b(?:src|href)\s*=\s*["']([^"']+)["']/gi)].flatMap((m): string[] => {
    const ref: string | undefined = m[1];
    return ref === undefined ? [] : [ref];
  });
}

function stripQueryHash(ref: string): string {
  return ref.split(/[?#]/)[0] ?? ref;
}

// ---------------------------------------------------------------------------
// Fallback string analyzer (same label semantics, regex only).
// Used only when web-js-analysis.mjs is unavailable or forced. It covers the
// fixture patterns: filename/banner library versions, the security-candidate
// regexes (with the same // and * line skip), external references, CSS
// url/@import, sourceMappingURL, and secret-shaped assignments.
// ---------------------------------------------------------------------------
const FALLBACK_LIB_RE: RegExp =
  /\b(jquery|lodash|underscore|moment|bootstrap|angularjs|angular|react-dom|react|vue|three|d3|gsap|backbone|handlebars|axios|chartjs|swiper|prototype|mootools|dojo)[^0-9A-Za-z]{0,4}v?(\d+\.\d+\.\d+)/gi;
const FALLBACK_CANDIDATES: readonly { readonly kind: SecurityCandidateKind; readonly regex: RegExp }[] = [
  { kind: 'eval', regex: /\beval\s*\(/g },
  { kind: 'document-write', regex: /\bdocument\s*\.\s*write(?:ln)?\s*\(/g },
  { kind: 'new-function', regex: /\b(?:new\s+)?Function\s*\(/g },
  { kind: 'string-timer', regex: /\bset(?:Timeout|Interval)\s*\(\s*["'`]/g },
  { kind: 'inner-html', regex: /\.innerHTML\s*=(?!=)/g },
  { kind: 'outer-html', regex: /\.outerHTML\s*=(?!=)/g },
  { kind: 'javascript-url', regex: /["'][^"'\n]*javascript\s*:/gi },
];
const FALLBACK_SECRET_RE: RegExp =
  /\b[A-Za-z0-9_$-]*(?:api[_-]?key|secret|token|password|passwd|credential|private[_-]?key|access[_-]?key)[A-Za-z0-9_$-]*\s*[:=]\s*["']([^"'\n]{8,})["']/i;

function fallbackLibraries(relPath: string, content: string): FallbackLibrary[] {
  const ext: string = extOf(relPath);
  const nameStrings: string[] = [];
  if (ext === '.html') {
    for (const ref of htmlRefs(content)) nameStrings.push(stripQueryHash(ref));
  } else {
    nameStrings.push(relPath);
  }
  const banners: string[] = [...content.slice(0, 16384).matchAll(/\/\*[\s\S]*?\*\//g)].map((m) => m[0]);
  nameStrings.push(...banners);
  const byKey: Map<string, FallbackLibrary> = new Map();
  for (const text of nameStrings) {
    FALLBACK_LIB_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = FALLBACK_LIB_RE.exec(text)) !== null) {
      const rawName: string | undefined = m[1];
      const rawVersion: string | undefined = m[2];
      if (rawName === undefined || rawVersion === undefined) continue;
      const name: string = normalizeLibName(rawName);
      byKey.set(`${name}@${rawVersion}`, { name, version: rawVersion });
    }
  }
  return [...byKey.values()];
}

function isExternalUrlText(raw: string): boolean {
  return /^(?:[a-z][a-z0-9+.-]*:)?\/\//i.test(raw.trim());
}

function fallbackHasExternal(content: string): boolean {
  if (/(?<![\w.-])(?:https?|wss?|ftp):\/\/[^\s"'`<>\\)\]}]+/i.test(content)) return true;
  if (/["'(=]\s*\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+/i.test(content)) return true;
  // Bare host in a quoted string, e.g. "legacy.example.org/socket".
  const bare: RegExpExecArray | null = /["']([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+\.[a-z]{2,}(?::\d{1,5})?(?:\/[^\s"'`]*)?)["']/i.exec(content);
  if (bare !== null) {
    const host: string = (bare[1] ?? '').split(/[:/]/)[0] ?? '';
    const tld: string = host.split('.').pop() ?? '';
    const nonHost: ReadonlySet<string> = new Set(['js', 'css', 'json', 'map', 'png', 'jpg', 'svg', 'html', 'txt', 'xml']);
    if (/^[a-z]{2,}$/i.test(tld) && !nonHost.has(tld.toLowerCase())) return true;
  }
  return false;
}

function fallbackCssHasExternal(content: string): boolean {
  const urlRe: RegExp = /url\(\s*(?:"([^"]*)"|'([^']*)'|([^)"'\s;]+))\s*\)/gi;
  let m: RegExpExecArray | null;
  while ((m = urlRe.exec(content)) !== null) {
    const raw: string = (m[1] ?? m[2] ?? m[3] ?? '').trim();
    if (raw.length > 0 && !raw.toLowerCase().startsWith('data:') && !raw.startsWith('#') && isExternalUrlText(raw)) return true;
  }
  const importRe: RegExp = /@import\s+(?:"([^"]*)"|'([^']*)')/gi;
  while ((m = importRe.exec(content)) !== null) {
    const raw: string = (m[1] ?? m[2] ?? '').trim();
    if (raw.length > 0 && isExternalUrlText(raw)) return true;
  }
  return false;
}

function fallbackSecurityKinds(content: string): Set<SecurityCandidateKind> {
  const kinds: Set<SecurityCandidateKind> = new Set();
  for (const line of content.split('\n')) {
    const trimmed: string = line.trimStart();
    if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
    for (const pattern of FALLBACK_CANDIDATES) {
      pattern.regex.lastIndex = 0;
      if (pattern.regex.test(line)) kinds.add(pattern.kind);
    }
  }
  return kinds;
}

// ---------------------------------------------------------------------------
// Module loading (all optional; runner still scores via the fallback).
// ---------------------------------------------------------------------------
interface TryImportResult {
  readonly mod: Record<string, unknown> | null;
  readonly note: string;
}

async function tryImport(relName: string, requiredExports: readonly string[]): Promise<TryImportResult> {
  if (FORCE_FALLBACK) return { mod: null, note: `${relName}: skipped (BENCH_ASSETS_FORCE_FALLBACK=1)` };
  const candidate: string = join(SRC_DIR, relName);
  if (!existsSync(candidate)) return { mod: null, note: `${relName}: not found` };
  try {
    const imported: unknown = await import(pathToFileURL(candidate).href);
    if (!isRecord(imported)) {
      return { mod: null, note: `${relName}: missing ${requiredExports.join(', ')}` };
    }
    const missing: string[] = requiredExports.filter((name) => typeof imported[name] !== 'function');
    if (missing.length > 0) return { mod: null, note: `${relName}: missing ${missing.join(', ')}` };
    return { mod: imported, note: `${relName}: loaded` };
  } catch (err) {
    return { mod: null, note: `${relName}: import failed (${String(thrownField(err, 'code') ?? thrownField(err, 'message'))})` };
  }
}

async function loadModules(): Promise<LoadedModules> {
  const js: TryImportResult = await tryImport('web-js-analysis.mjs', ['analyzeJsBody', 'analyzeCssBody', 'identifyLibraries']);
  const assets: TryImportResult = await tryImport('web-assets.mjs', ['fetchSameOriginAssets']);
  const checks: TryImportResult = await tryImport('web-asset-checks.mjs', ['buildWebAssetChecksFromFetch']);
  for (const loaded of [js, assets, checks]) console.log(`[bench-assets] ${loaded.note}`);
  const jsAnalysis: WebJsAnalysisModule | null = js.mod !== null && isWebJsAnalysisModule(js.mod) ? js.mod : null;
  const webAssets: WebAssetsModule | null = assets.mod !== null && isWebAssetsModule(assets.mod) ? assets.mod : null;
  const webAssetChecks: WebAssetChecksModule | null =
    checks.mod !== null && isWebAssetChecksModule(checks.mod) ? checks.mod : null;
  const mode: string = jsAnalysis !== null ? 'poc/src/web-js-analysis.mjs' : 'built-in string fallback (regex analyzer)';
  console.log(`[bench-assets] scoring analyzer: ${mode}`);
  return { jsAnalysis, webAssets, webAssetChecks };
}

// ---------------------------------------------------------------------------
// Per-file detection: returns the Set of label ids present in one file.
// ---------------------------------------------------------------------------
function detectWithModules(jsMod: WebJsAnalysisModule, relPath: string, content: string): Set<string> {
  const ext: string = extOf(relPath);
  const found: Set<string> = new Set();
  let libraries: IdentifiedLibrary[] = [];
  let securityKinds: Set<SecurityCandidateKind> = new Set();
  let secretPresent = false;
  let externalPresent = false;
  let cssExternalPresent = false;

  if (ext === '.js' || ext === '.mjs') {
    const analysis: JsAnalysisResult = jsMod.analyzeJsBody({ content, filename: relPath });
    libraries = [...analysis.libraries];
    securityKinds = new Set(analysis.securityCandidates.map((c) => c.kind));
    secretPresent = analysis.secretCandidates.length > 0;
    externalPresent = analysis.externalReferences.some((r) => r.external);
  } else if (ext === '.html') {
    // Inline scripts are covered by running the JS-body analysis on the page
    // text; libraries come from the referenced script/stylesheet filenames.
    const analysis: JsAnalysisResult = jsMod.analyzeJsBody({ content, filename: relPath });
    securityKinds = new Set(analysis.securityCandidates.map((c) => c.kind));
    secretPresent = analysis.secretCandidates.length > 0;
    externalPresent = analysis.externalReferences.some((r) => r.external);
    for (const ref of htmlRefs(content)) {
      libraries.push(...jsMod.identifyLibraries({ content: '', filename: stripQueryHash(ref) }));
    }
  } else if (ext === '.css') {
    const analysis: CssAnalysisResult = jsMod.analyzeCssBody({ content, filename: relPath });
    cssExternalPresent = analysis.externalReferences.some((r) => r.external);
    externalPresent = cssExternalPresent;
    libraries = [...jsMod.identifyLibraries({ content, filename: relPath })];
  }

  if (libraries.some((lib) => lib.version !== null && lib.version.length > 0)) found.add('LIBRARY_IDENTIFIED');
  if (libraries.some((lib) => isVulnLibrary(lib))) found.add('VULN_LIB_VERSION');
  for (const kind of securityKinds) {
    const id: string | undefined = KIND_TO_ID.get(kind);
    if (id !== undefined) found.add(id);
  }
  if (secretPresent) found.add('SECRET_CANDIDATE');
  if (externalPresent) found.add('EXTERNAL_REFERENCE');
  if (cssExternalPresent) found.add('CSS_EXTERNAL_REFERENCE');
  if (/sourceMappingURL\s*=/.test(content)) found.add('SOURCEMAP_REFERENCE');
  return found;
}

function detectWithFallback(relPath: string, content: string): Set<string> {
  const ext: string = extOf(relPath);
  const found: Set<string> = new Set();
  const libraries: FallbackLibrary[] = fallbackLibraries(relPath, content);
  if (libraries.length > 0) found.add('LIBRARY_IDENTIFIED');
  if (libraries.some((lib) => isVulnLibrary(lib))) found.add('VULN_LIB_VERSION');
  if (ext === '.js' || ext === '.mjs' || ext === '.html') {
    for (const kind of fallbackSecurityKinds(content)) {
      const id: string | undefined = KIND_TO_ID.get(kind);
      if (id !== undefined) found.add(id);
    }
    const secret: RegExpExecArray | null = FALLBACK_SECRET_RE.exec(content);
    if (secret !== null && !/^(your|example|placeholder|xxxx|\*+|redact|change|todo|dummy)/i.test(secret[1] ?? '')) {
      found.add('SECRET_CANDIDATE');
    }
    if (fallbackHasExternal(content)) found.add('EXTERNAL_REFERENCE');
  }
  if (ext === '.css') {
    if (fallbackCssHasExternal(content)) {
      found.add('CSS_EXTERNAL_REFERENCE');
      found.add('EXTERNAL_REFERENCE');
    }
  }
  if (/sourceMappingURL\s*=/.test(content)) found.add('SOURCEMAP_REFERENCE');
  return found;
}

function detectFile(jsMod: WebJsAnalysisModule | null, relPath: string, content: string): Set<string> {
  return jsMod !== null ? detectWithModules(jsMod, relPath, content) : detectWithFallback(relPath, content);
}

// ---------------------------------------------------------------------------
// Site walking (deterministic, sorted; only scanned extensions).
// ---------------------------------------------------------------------------
function walkSite(siteDir: string): string[] {
  const out: string[] = [];
  const visit = (dir: string): void => {
    const entries = readdirSync(dir, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full: string = join(dir, entry.name);
      if (entry.isDirectory()) visit(full);
      else if (entry.isFile() && SCANNED_EXTS.has(extOf(entry.name))) {
        out.push(relative(siteDir, full).split(sep).join('/'));
      }
    }
  };
  visit(siteDir);
  return out.sort();
}

function readSiteFile(siteDir: string, relPath: string): string {
  return readFileSync(join(siteDir, ...relPath.split('/')), 'utf8');
}

// ---------------------------------------------------------------------------
// Informational pipeline via web-assets + web-asset-checks (unscored).
// The reader is local-only: it maps the URL pathname onto the site dir and
// refuses anything outside it. Cross-origin references are never fetched.
// ---------------------------------------------------------------------------
async function runFetchPipeline(
  mods: LoadedModules,
  siteName: string,
  siteDir: string,
  walked: readonly string[],
): Promise<void> {
  const webAssets: WebAssetsModule | null = mods.webAssets;
  const webAssetChecks: WebAssetChecksModule | null = mods.webAssetChecks;
  if (webAssets === null || webAssetChecks === null) {
    console.log(`  ${siteName.padEnd(16)} pipeline skipped (web-assets/web-asset-checks unavailable)`);
    return;
  }
  const pageUrl: string = 'https://bench.example.test/index.html';
  const assets: AssetRefInput[] = [];
  for (const relPath of walked) {
    const ext: string = extOf(relPath);
    if (ext === '.js' || ext === '.mjs') assets.push({ url: relPath, kind: 'script' });
    else if (ext === '.css') assets.push({ url: relPath, kind: 'stylesheet' });
  }
  const indexPath: string = join(siteDir, 'index.html');
  if (existsSync(indexPath)) {
    for (const ref of htmlRefs(readFileSync(indexPath, 'utf8'))) {
      const clean: string = stripQueryHash(ref);
      if (clean.endsWith('.js')) assets.push({ url: ref, kind: 'script' });
      else if (clean.endsWith('.css')) assets.push({ url: ref, kind: 'stylesheet' });
    }
  }
  const reader: AssetReader = ({ url }) => {
    let pathname: string;
    try {
      pathname = decodeURIComponent(new URL(url).pathname);
    } catch {
      return Promise.resolve({ status: 400, bodyText: '' });
    }
    const relPath: string = pathname.replace(/^\/+/, '');
    const target: string = join(siteDir, ...relPath.split('/'));
    if (target !== siteDir && !target.startsWith(siteDir + sep)) return Promise.resolve({ status: 403, bodyText: '' });
    try {
      if (!statSync(target).isFile()) return Promise.resolve({ status: 404, bodyText: '' });
      return Promise.resolve({ status: 200, bodyText: readFileSync(target, 'utf8') });
    } catch {
      return Promise.resolve({ status: 404, bodyText: '' });
    }
  };
  try {
    const fetchResult: FetchSameOriginAssetsResult = await webAssets.fetchSameOriginAssets({ pageUrl, assets, reader });
    const checks: readonly WebCheck[] = webAssetChecks.buildWebAssetChecksFromFetch(fetchResult);
    const okCount: number = fetchResult.fetched.filter((f) => f.ok).length;
    console.log(
      `  ${siteName.padEnd(16)} fetched=${String(okCount)}/${String(fetchResult.fetched.length)} ` +
      `external=${String(fetchResult.external.length)} masked=${String(fetchResult.totalMaskedCount)}`,
    );
    for (const check of checks) {
      const detections: unknown = check['detections'];
      const detCount: number = Array.isArray(detections) ? detections.length : 0;
      console.log(`    ${check.id} status=${String(check.status)} detections=${String(detCount)}`);
    }
  } catch (err) {
    console.log(`  ${siteName.padEnd(16)} pipeline error (${String(thrownField(err, 'code') ?? thrownField(err, 'message'))}); scoring unaffected`);
  }
}

// ---------------------------------------------------------------------------
// Scoring against ground-truth-assets.json.
// ---------------------------------------------------------------------------
interface GroundTruthEntry {
  readonly id: string;
  readonly expect: string;
}

interface GroundTruth {
  readonly sites: Readonly<Record<string, Readonly<Record<string, readonly GroundTruthEntry[]>>>>;
}

/** ground-truth-assets.json の形（このベンチが読む欄だけ）を判定する型述語。 */
function isGroundTruthEntry(value: unknown): value is GroundTruthEntry {
  return isRecord(value) && typeof value['id'] === 'string' && typeof value['expect'] === 'string';
}

function isGroundTruth(value: unknown): value is GroundTruth {
  if (!isRecord(value)) return false;
  const sites: unknown = value['sites'];
  if (!isRecord(sites)) return false;
  return Object.values(sites).every(
    (pages) =>
      isRecord(pages)
      && Object.values(pages).every(
        (entries) => Array.isArray(entries) && entries.every((entry) => isGroundTruthEntry(entry)),
      ),
  );
}

interface Counts {
  tp: number;
  fp: number;
  fn: number;
  tn: number;
}

type Bucket = 'tp' | 'fp' | 'fn' | 'tn';

interface ScoreRow {
  readonly where: string;
  readonly id: string;
  readonly expect: string;
  readonly detected: string;
  readonly verdict: string;
}

function metrics({ tp, fp, fn }: { readonly tp: number; readonly fp: number; readonly fn: number }): {
  readonly precision: number;
  readonly recall: number;
  readonly f1: number;
} {
  const precision: number = tp + fp === 0 ? 1 : tp / (tp + fp);
  const recall: number = tp + fn === 0 ? 1 : tp / (tp + fn);
  const f1: number = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  return { precision, recall, f1 };
}

async function main(): Promise<void> {
  const mods: LoadedModules = await loadModules();
  const gtParsed: unknown = JSON.parse(readFileSync(join(HERE, 'ground-truth-assets.json'), 'utf8'));
  if (!isGroundTruth(gtParsed)) {
    throw new TypeError('ground-truth-assets.json: invalid shape');
  }
  const gt: GroundTruth = gtParsed;
  const cred = (): Counts => ({ tp: 0, fp: 0, fn: 0, tn: 0 });

  const walkedBySite: Map<string, string[]> = new Map();
  const detectedBySite: Map<string, Map<string, Set<string>>> = new Map();
  for (const site of Object.keys(gt.sites)) {
    const siteDir: string = join(HERE, site);
    const walked: string[] = walkSite(siteDir);
    walkedBySite.set(site, walked);
    const detected: Map<string, Set<string>> = new Map();
    for (const relPath of walked) {
      detected.set(relPath, detectFile(mods.jsAnalysis, relPath, readSiteFile(siteDir, relPath)));
    }
    detectedBySite.set(site, detected);
  }

  let tp = 0, fp = 0, fn = 0, tn = 0;
  const perSite: Record<string, Counts> = {};
  const rows: ScoreRow[] = [];
  for (const [site, pages] of Object.entries(gt.sites)) {
    const siteCounts: Counts = cred();
    perSite[site] = siteCounts;
    const detected: Map<string, Set<string>> | undefined = detectedBySite.get(site);
    if (detected === undefined) {
      throw new TypeError(`ground-truth-assets.json: site not walked: ${site}`);
    }
    for (const [relPath, entries] of Object.entries(pages)) {
      const found: Set<string> | undefined = detected.get(relPath);
      for (const entry of entries) {
        const expectedPresent: boolean = entry.expect === 'present';
        const actualPresent: boolean = found !== undefined && found.has(entry.id);
        let bucket: Bucket;
        if (expectedPresent && actualPresent) bucket = 'tp';
        else if (!expectedPresent && actualPresent) bucket = 'fp';
        else if (expectedPresent && !actualPresent) bucket = 'fn';
        else bucket = 'tn';
        siteCounts[bucket] += 1;
        if (bucket === 'tp') tp += 1;
        else if (bucket === 'fp') fp += 1;
        else if (bucket === 'fn') fn += 1;
        else tn += 1;
        const where: string = found !== undefined ? `${site}/${relPath}` : `${site}/${relPath} (FILE MISSING)`;
        rows.push({ where, id: entry.id, expect: entry.expect, detected: actualPresent ? 'present' : 'absent', verdict: bucket.toUpperCase() });
      }
    }
  }

  console.log('\n[bench-assets] per-entry results (TP=expected+detected, TN=neither, FP=unexpected, FN=missed)');
  for (const r of rows) {
    const mark: string = r.verdict === 'TP' || r.verdict === 'TN' ? 'PASS' : 'FAIL';
    console.log(`  [${mark}] ${r.where} ${r.id.padEnd(30)} expect=${r.expect.padEnd(6)} detected=${r.detected}`);
  }

  console.log('\n[bench-assets] detection difference (files with the label, by site)');
  const allIds: Set<string> = new Set();
  for (const detected of detectedBySite.values()) {
    for (const set of detected.values()) for (const id of set) allIds.add(id);
  }
  for (const id of [...allIds].sort()) {
    const counts: string = [...detectedBySite.entries()]
      .map(([site, detected]) => {
        let n = 0;
        for (const set of detected.values()) if (set.has(id)) n += 1;
        return `${site}=${String(n)}`;
      })
      .join(' ');
    console.log(`  ${id.padEnd(30)} ${counts}`);
  }

  console.log('\n[bench-assets] scores');
  for (const [site, s] of Object.entries(perSite)) {
    const m = metrics(s);
    console.log(`  ${site.padEnd(16)} TP=${String(s.tp)} FP=${String(s.fp)} FN=${String(s.fn)} TN=${String(s.tn)}  precision=${m.precision.toFixed(3)} recall=${m.recall.toFixed(3)} F1=${m.f1.toFixed(3)}`);
  }
  const overall = metrics({ tp, fp, fn });
  console.log(`  ${'OVERALL'.padEnd(16)} TP=${String(tp)} FP=${String(fp)} FN=${String(fn)} TN=${String(tn)} (n=${String(tp + fp + fn + tn)})  precision=${overall.precision.toFixed(3)} recall=${overall.recall.toFixed(3)} F1=${overall.f1.toFixed(3)}`);

  console.log('\n[bench-assets] informational fetch pipeline via web-assets/web-asset-checks (unscored, local reader only)');
  for (const [site, walked] of walkedBySite.entries()) {
    await runFetchPipeline(mods, site, join(HERE, site), walked);
  }

  const mismatches: number = fp + fn;
  if (mismatches > 0) {
    console.log(`\n[bench-assets] ${String(mismatches)} mismatched entr${mismatches === 1 ? 'y' : 'ies'}.`);
    process.exit(1);
  }
  console.log('\n[bench-assets] all ground-truth-asset entries matched.');
}

main().catch((err: unknown) => {
  console.error('[bench-assets] fatal:', err);
  process.exit(2);
});
