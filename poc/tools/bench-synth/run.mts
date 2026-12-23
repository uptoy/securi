#!/usr/bin/env node
/**
 * bench-synth runner: diagnose the two synthetic sites and score against ground-truth.json.
 *
 * Diagnosis source:
 *   1. If poc/src/web-signals.mjs exists and exports an `analyze(html)` (or `diagnose(html)`)
 *      function returning finding IDs, it is used.
 *   2. Otherwise, a built-in pure static analyzer over the HTML string is used. See README.md.
 *      In this checkout poc/src/web-signals.mjs exists but exports `inspectPublicHtml`
 *      (no `analyze`/`diagnose`), so the fallback applies.
 *
 * No network access: only local files under this directory are read.
 * URLs appearing inside the fixture HTML are never fetched.
 *
 * Usage:
 *   node poc/tools/bench-synth/run.mjs
 * Exit code: 0 when every ground-truth entry matches, 1 otherwise.
 */
import { readFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { headerDeclaresCharset } from './serve.mjs';

type AnalyzerFn = (html: string) => unknown;

interface BenchAnalyzer {
  name: string;
  analyze: (html: string, headerCharset?: boolean) => Set<string>;
}

interface GroundTruthEntry {
  id: string;
  expect: string;
}

interface GroundTruth {
  sites: Record<string, Record<string, GroundTruthEntry[]>>;
}

interface BenchScore {
  tp: number;
  fp: number;
  fn: number;
  tn: number;
}

interface BenchRow {
  site: string;
  page: string;
  id: string;
  expect: string;
  detected: string;
  verdict: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function isAnalyzerFn(value: unknown): value is AnalyzerFn {
  return typeof value === 'function';
}

function isRecordWithId(value: unknown): value is { id: string } {
  return isRecord(value) && 'id' in value && typeof value['id'] === 'string';
}

function isGroundTruth(value: unknown): value is GroundTruth {
  if (!isRecord(value)) return false;
  const sites: unknown = value['sites'];
  if (!isRecord(sites)) return false;
  for (const pages of Object.values(sites)) {
    if (!isRecord(pages)) return false;
    for (const entries of Object.values(pages)) {
      if (!Array.isArray(entries)) return false;
      for (const entry of entries) {
        if (!isRecord(entry)) return false;
        if (typeof entry['id'] !== 'string' || typeof entry['expect'] !== 'string') return false;
      }
    }
  }
  return true;
}

const HERE = dirname(fileURLToPath(import.meta.url));

// ---------------------------------------------------------------------------
// Built-in static analyzer (fallback). Pure string rules over one HTML page.
// Returns a Set of finding IDs (issue IDs; present = problem detected).
// ---------------------------------------------------------------------------

// Known-vulnerable library version patterns (filename fragments).
const VULN_LIB_PATTERNS: RegExp[] = [
  /jquery[-/.]1\./i,
  /jquery[-/.]2\./i,
  /bootstrap[-/.]3\./i,
  /moment[-/.]2\.(1\d|2[0-4])\./i,
  /lodash[-/.]4\.17\.(0|1[0-5])\b/i,
  /angular[-/.]1\.[0-5]\./i,
];

function tags(html: string, tagName: string): string[] {
  const re = new RegExp(`<${tagName}\\b[^>]*>`, 'gi');
  return html.match(re) ?? [];
}

function hasAttr(tag: string, name: string): boolean {
  return new RegExp(`\\b${name}\\s*=`, 'i').test(tag);
}

function attrValue(tag: string, name: string): string {
  const m = tag.match(new RegExp(`\\b${name}\\s*=\\s*["']([^"']*)["']`, 'i'));
  return m ? (m[1] ?? '') : '';
}

function analyzeHtmlBuiltIn(html: string, headerCharset: boolean = false): Set<string> {
  const found: Set<string> = new Set<string>();
  const add = (id: string): Set<string> => found.add(id);

  if (!/<meta[^>]+http-equiv\s*=\s*["']?Content-Security-Policy/i.test(html)) add('CSP_MISSING');
  if (!/<meta[^>]+http-equiv\s*=\s*["']?X-Content-Type-Options/i.test(html)) add('XCTO_MISSING');
  if (!/(X-Frame-Options|frame-ancestors)/i.test(html)) add('FRAME_PROTECTION_MISSING');
  if (!/<meta[^>]+name\s*=\s*["']?referrer/i.test(html)) add('REFERRER_MISSING');
  if (!/<meta[^>]+name\s*=\s*["']?description/i.test(html)) add('META_DESCRIPTION_MISSING');
  if (!/<meta[^>]+name\s*=\s*["']?viewport/i.test(html)) add('VIEWPORT_MISSING');
  // Amended GT definition (2026-12-13): missing only when NO source
  // declares a charset — neither a leading BOM, nor a meta declaration,
  // nor the served Content-Type header. headerCharset comes from
  // serve.mjs policy (headerDeclaresCharset), the same transport
  // contract run-loopback.mjs exercises over real HTTP; a file alone
  // cannot show its header. readFileSync(..., 'utf8') preserves a
  // leading BOM as U+FEFF at index 0, mirroring production captureHtml.
  // See BENCH-MISS-CLASSIFICATION.md.
  if (html.charCodeAt(0) !== 0xfeff && !/<meta[^>]+charset/i.test(html) && !headerCharset) add('CHARSET_MISSING');
  if (!/<html\b[^>]*\blang\s*=/i.test(html)) add('LANG_MISSING');
  if (!/<title>\s*\S/i.test(html)) add('TITLE_MISSING');
  if (/<(marquee|blink|font)\b/i.test(html)) add('DEPRECATED_TAG');

  // Mixed content: any src/href/action reference over plain http://
  if (/\b(?:src|href|action)\s*=\s*["']http:\/\//i.test(html)) add('MIXED_CONTENT');
  if (/<form\b[^>]*\baction\s*=\s*["']http:\/\//i.test(html)) add('FORM_HTTP_ACTION');

  // Known-vulnerable library versions referenced anywhere in the page.
  const libRefs: string[] = [...html.matchAll(/\b(?:src|href)\s*=\s*["']([^"']+)["']/gi)].map((m): string => m[1] ?? '');
  if (libRefs.some((ref) => VULN_LIB_PATTERNS.some((p) => p.test(ref)))) add('VULN_LIB_VERSION');

  // SRI: external (http/https/protocol-relative) script or stylesheet without integrity.
  const externalAssets: string[] = [
    ...tags(html, 'script').filter((t) => /^(https?:)?\/\//i.test(attrValue(t, 'src'))),
    ...tags(html, 'link')
      .filter((t) => /stylesheet/i.test(attrValue(t, 'rel')))
      .filter((t) => /^(https?:)?\/\//i.test(attrValue(t, 'href'))),
  ];
  if (externalAssets.some((t) => !hasAttr(t, 'integrity'))) add('SRI_MISSING');

  if (/\son(?:click|load|error|submit|change|input|mouseover|keydown|keyup|focus|blur)\s*=/i.test(html)) {
    add('INLINE_EVENT_HANDLER');
  }
  if (/<script\b(?![^>]*\bsrc\s*=)[^>]*>/i.test(html)) add('INLINE_SCRIPT');

  for (const a of tags(html, 'a')) {
    if (attrValue(a, 'target').toLowerCase() === '_blank') {
      const rel = attrValue(a, 'rel').toLowerCase();
      if (!/\bnoopener\b/.test(rel)) add('TARGET_BLANK_NOOPENER');
    }
  }

  for (const img of tags(html, 'img')) {
    if (attrValue(img, 'alt').trim() === '') add('IMG_ALT_MISSING');
    if (!hasAttr(img, 'width') || !hasAttr(img, 'height')) add('IMG_SIZE_MISSING');
  }

  for (const input of tags(html, 'input')) {
    if (attrValue(input, 'type').toLowerCase() === 'password' && !hasAttr(input, 'autocomplete')) {
      add('PASSWORD_AUTOCOMPLETE_MISSING');
    }
  }

  return found;
}

async function loadAnalyzer(): Promise<BenchAnalyzer> {
  const candidate = join(HERE, '..', '..', 'src', 'web-signals.mjs'); // poc/src/web-signals.mjs
  if (existsSync(candidate)) {
    try {
      const mod: unknown = await import(pathToFileURL(candidate).href);
      const fn: unknown = isRecord(mod) ? (mod['analyze'] ?? mod['diagnose'] ?? mod['analyzeHtml'] ?? null) : null;
      if (isAnalyzerFn(fn)) {
        return {
          name: 'poc/src/web-signals.mjs',
          analyze: (html: string): Set<string> => {
            const result: unknown = fn(html);
            if (result === null || result === undefined) return new Set<string>();
            if (!Array.isArray(result)) {
              throw new TypeError('poc/src/web-signals.mjs analyzer returned a non-array result');
            }
            return new Set<string>(result.map((x: unknown): string => {
              if (typeof x === 'string') return x;
              if (isRecordWithId(x)) return x.id;
              throw new TypeError('poc/src/web-signals.mjs analyzer returned a finding without a string id');
            }));
          },
        };
      }
      console.log('[bench-synth] poc/src/web-signals.mjs found but exports no analyze/diagnose; using built-in analyzer.');
    } catch (err: unknown) {
      const code: unknown = isRecord(err) ? err['code'] : undefined;
      const message: unknown = err instanceof Error ? err.message : undefined;
      const detail: string = typeof code === 'string' ? code : (typeof message === 'string' ? message : String(err));
      console.log(`[bench-synth] poc/src/web-signals.mjs import failed (${detail}); using built-in analyzer.`);
    }
  } else {
    console.log('[bench-synth] poc/src/web-signals.mjs not found in this checkout; using built-in static analyzer (see README.md).');
  }
  return { name: 'built-in static analyzer', analyze: analyzeHtmlBuiltIn };
}

// ---------------------------------------------------------------------------
// Scoring
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  const analyzer = await loadAnalyzer();
  console.log(`[bench-synth] analyzer: ${analyzer.name}`);

  const gtUnknown: unknown = JSON.parse(readFileSync(join(HERE, 'ground-truth.json'), 'utf8'));
  if (!isGroundTruth(gtUnknown)) {
    throw new Error('ground-truth.json has an unexpected shape');
  }
  const gt: GroundTruth = gtUnknown;

  const pageCache: Map<string, Set<string>> = new Map<string, Set<string>>();
  const findingsFor = (site: string, page: string): Set<string> => {
    const key = `${site}/${page}`;
    const cached: Set<string> | undefined = pageCache.get(key);
    if (cached !== undefined) return cached;
    const html: string = readFileSync(join(HERE, site, page), 'utf8');
    // Built-in analyzer takes the serve.mjs header policy as its second
    // argument; a production analyze(html) export, if one appears, is
    // still called with the HTML string only (extra arg ignored there).
    const found: Set<string> = analyzer.analyze(html, headerDeclaresCharset(site, page));
    pageCache.set(key, found);
    return found;
  };

  let tp = 0, fp = 0, fn = 0, tn = 0;
  const perSite: Record<string, BenchScore> = {};
  const rows: BenchRow[] = [];

  for (const [site, pages] of Object.entries(gt.sites)) {
    const siteScore: BenchScore = { tp: 0, fp: 0, fn: 0, tn: 0 };
    perSite[site] = siteScore;
    for (const [page, entries] of Object.entries(pages)) {
      const detected = findingsFor(site, page);
      for (const entry of entries) {
        const expectedPresent = entry.expect === 'present';
        const actualPresent = detected.has(entry.id);
        let bucket: keyof BenchScore;
        if (expectedPresent && actualPresent) bucket = 'tp';
        else if (!expectedPresent && actualPresent) bucket = 'fp';
        else if (expectedPresent && !actualPresent) bucket = 'fn';
        else bucket = 'tn';
        siteScore[bucket]++;
        if (bucket === 'tp') tp++;
        else if (bucket === 'fp') fp++;
        else if (bucket === 'fn') fn++;
        else tn++;
        rows.push({ site, page, id: entry.id, expect: entry.expect, detected: actualPresent ? 'present' : 'absent', verdict: bucket.toUpperCase() });
      }
    }
  }

  const metrics = ({ tp, fp, fn }: { tp: number; fp: number; fn: number }): { precision: number; recall: number; f1: number } => {
    const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
    const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
    const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
    return { precision, recall, f1 };
  };

  console.log('\n[bench-synth] per-entry results (TP=expected+detected, TN=neither, FP=unexpected detection, FN=missed detection)');
  for (const r of rows) {
    const mark = r.verdict === 'TP' || r.verdict === 'TN' ? 'PASS' : 'FAIL';
    console.log(`  [${mark}] ${r.site}/${r.page} ${r.id.padEnd(32)} expect=${r.expect.padEnd(6)} detected=${r.detected}`);
  }

  console.log('\n[bench-synth] scores');
  for (const [site, s] of Object.entries(perSite)) {
    const m = metrics(s);
    console.log(`  ${site.padEnd(12)} TP=${String(s.tp)} FP=${String(s.fp)} FN=${String(s.fn)} TN=${String(s.tn)}  precision=${m.precision.toFixed(3)} recall=${m.recall.toFixed(3)} F1=${m.f1.toFixed(3)}`);
  }
  const overall = metrics({ tp, fp, fn });
  const total = tp + fp + fn + tn;
  console.log(`  ${'OVERALL'.padEnd(12)} TP=${String(tp)} FP=${String(fp)} FN=${String(fn)} TN=${String(tn)} (n=${String(total)})  precision=${overall.precision.toFixed(3)} recall=${overall.recall.toFixed(3)} F1=${overall.f1.toFixed(3)}`);

  const mismatches = fp + fn;
  if (mismatches > 0) {
    console.log(`\n[bench-synth] ${String(mismatches)} mismatched entr${mismatches === 1 ? 'y' : 'ies'}.`);
    process.exit(1);
  }
  console.log('\n[bench-synth] all ground-truth entries matched.');
}

main().catch((err: unknown): void => {
  console.error('[bench-synth] fatal:', err);
  process.exit(2);
});
