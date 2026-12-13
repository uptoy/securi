// Lab normalization bridge: per-tool adapters from runner outputs to the
// common Finding[] shape produced by poc/src/normalize/*.mjs.
//
// Contract: every adapter returns { findings, rejected, normalizeError }
// and never throws. `findings` is a common Finding[] (possibly empty),
// `rejected` counts input items that could not be normalized (malformed
// Nuclei JSONL lines, bad runner-reported lines), and `normalizeError`
// is null on success or the failure message when normalization failed.
//
// Each adapter accepts either the raw tool output or the runner result
// object that carries it (testssl `records`, trivy `trivyJson`, wapiti
// `data`, zap `report`, nuclei `records`/`results`, semgrep `scan`).
// Status-only results
// (not-installed, rejected, dry-run, availability) yield empty findings.
// Nuclei is fed JSONL text through readNucleiFindings (never a records
// array); runner records are re-serialized to JSONL lines first.
//
// This bridge only produces Finding[]. The web-lab-result envelope
// (src/web-lab-result.mjs normalizeLabResult) is a separate layer and is
// deliberately not applied here.

import { normalizeTestssl } from '../../src/normalize/testssl.mjs';
import { normalizeTrivy } from '../../src/normalize/trivy.mjs';
import { normalizeWapiti } from '../../src/normalize/wapiti.mjs';
import { normalizeZap } from '../../src/normalize/zap.mjs';
import { readNucleiFindings } from '../../src/normalize/nuclei.mjs';
import { normalizeRetire } from '../../src/normalize/retire.mjs';
import { normalizeSemgrep } from '../../src/normalize/semgrep.mjs';

function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function errorText(err) {
  return String(err?.message ?? err).slice(0, 500);
}

function metaOf(meta) {
  const m = isRecord(meta) ? meta : {};
  return { mode: m.mode, version: m.version, target: m.target, urlByFile: m.urlByFile };
}

function ok(findings, rejected = 0) {
  return { findings, rejected, normalizeError: null };
}

function fail(err) {
  return { findings: [], rejected: 0, normalizeError: errorText(err) };
}

function empty() {
  return ok([]);
}

// Returns the testssl records array, or null for a status-only runner result.
function testsslEntries(input) {
  if (Array.isArray(input)) return input;
  if (typeof input === 'string') {
    const parsed = JSON.parse(input);
    if (!Array.isArray(parsed)) throw new TypeError('testssl input must be a JSON array of records');
    return parsed;
  }
  if (isRecord(input)) {
    if (Array.isArray(input.records)) return input.records;
    if (typeof input.raw === 'string' && input.raw.trim() !== '') {
      const parsed = JSON.parse(input.raw);
      if (!Array.isArray(parsed)) throw new TypeError('testssl raw output must be a JSON array of records');
      return parsed;
    }
    if ('status' in input) return null;
  }
  throw new TypeError('testssl input must be a records array or a runner result');
}

export function normalizeTestsslResult(input, meta = {}) {
  try {
    const entries = testsslEntries(input);
    if (entries === null) return empty();
    return ok(normalizeTestssl(entries, metaOf(meta)));
  } catch (err) {
    return fail(err);
  }
}

// Returns the trivy report object, or null when no scan payload is present.
function trivyReport(input) {
  if (input === null || input === undefined) return null;
  if (isRecord(input)) {
    if ('trivyJson' in input) return input.trivyJson ?? null;
    if ('Results' in input) return input;
    if ('status' in input) return null;
  }
  return input;
}

export function normalizeTrivyResult(input, meta = {}) {
  try {
    const report = trivyReport(input);
    if (report === null || report === undefined) return empty();
    return ok(normalizeTrivy(report, metaOf(meta)));
  } catch (err) {
    return fail(err);
  }
}

// Returns the wapiti report object, or null when no scan payload is present.
function wapitiReport(input) {
  if (isRecord(input) && 'data' in input) return input.data ?? null;
  return input ?? null;
}

export function normalizeWapitiResult(input, meta = {}) {
  try {
    const report = wapitiReport(input);
    if (report === null || report === undefined) return empty();
    return ok(normalizeWapiti(report, metaOf(meta)));
  } catch (err) {
    return fail(err);
  }
}

// Returns the zap report object, or null when no scan payload is present.
function zapReport(input) {
  if (input === null || input === undefined) return null;
  if (isRecord(input)) {
    if ('report' in input) return input.report ?? null;
    if ('site' in input) return input;
    if ('status' in input) return null;
  }
  return input;
}

export function normalizeZapResult(input, meta = {}) {
  try {
    const report = zapReport(input);
    if (report === null || report === undefined) return empty();
    return ok(normalizeZap(report, metaOf(meta)));
  } catch (err) {
    return fail(err);
  }
}

function recordsToJsonl(records) {
  const lines = [];
  let rejected = 0;
  for (const record of records) {
    let line;
    try {
      line = JSON.stringify(record);
    } catch {
      rejected += 1;
      continue;
    }
    if (typeof line !== 'string') {
      rejected += 1;
      continue;
    }
    lines.push(line);
  }
  return { text: lines.join('\n'), rejected };
}

// Nuclei input: JSONL text, a records array, or a runner result carrying
// records/results. Records are always re-serialized to JSONL text so the
// normalizer consumes text via readNucleiFindings, never an array.
function nucleiText(input) {
  if (typeof input === 'string') return { text: input, rejected: 0 };
  if (Array.isArray(input)) return recordsToJsonl(input);
  if (isRecord(input)) {
    if (typeof input.jsonl === 'string') return { text: input.jsonl, rejected: 0 };
    if (Array.isArray(input.results)) {
      const records = [];
      let rejected = 0;
      for (const item of input.results) {
        if (!isRecord(item)) continue;
        if (Array.isArray(item.errors)) rejected += item.errors.length;
        if (Array.isArray(item.records)) records.push(...item.records);
      }
      const converted = recordsToJsonl(records);
      return { text: converted.text, rejected: rejected + converted.rejected };
    }
    if (Array.isArray(input.records)) return recordsToJsonl(input.records);
    if (typeof input.text === 'string') return { text: input.text, rejected: 0 };
    return null;
  }
  if (input === null || input === undefined) return null;
  throw new TypeError('nuclei input must be JSONL text or a runner result');
}

export function normalizeNucleiResult(input, meta = {}) {
  try {
    const converted = nucleiText(input);
    if (converted === null) return empty();
    const { findings, rejected } = readNucleiFindings(converted.text, metaOf(meta));
    return ok(findings, converted.rejected + rejected);
  } catch (err) {
    return fail(err);
  }
}

export function normalizeRetireResult(input, meta = {}) {
  try {
    const report = isRecord(input) && 'report' in input ? input.report : input;
    if (report === null || report === undefined) return empty();
    return ok(normalizeRetire(report, metaOf(meta)));
  } catch (err) {
    return fail(err);
  }
}

// Returns the semgrep report object, or null when no scan payload is present.
// The runner's ok result carries the scan JSON in `scan`; its own `findings`
// field holds the raw semgrep results, not common findings, so it is the
// `scan` payload (never `findings`) that gets normalized.
function semgrepReport(input) {
  if (input === null || input === undefined) return null;
  if (isRecord(input)) {
    if ('scan' in input) return input.scan ?? null;
    if ('results' in input) return input;
    if ('status' in input) return null;
  }
  return input;
}

export function normalizeSemgrepResult(input, meta = {}) {
  try {
    const report = semgrepReport(input);
    if (report === null || report === undefined) return empty();
    return ok(normalizeSemgrep(report, metaOf(meta)));
  } catch (err) {
    return fail(err);
  }
}

export const LAB_NORMALIZE_ADAPTERS = Object.freeze({
  testssl: normalizeTestsslResult,
  trivy: normalizeTrivyResult,
  nuclei: normalizeNucleiResult,
  wapiti: normalizeWapitiResult,
  zap: normalizeZapResult,
  retire: normalizeRetireResult,
  semgrep: normalizeSemgrepResult,
});

/** Dispatch to the per-tool adapter. Throws RangeError for unknown tools. */
export function normalizeToolResult(tool, input, meta = {}) {
  const adapter = LAB_NORMALIZE_ADAPTERS[tool];
  if (typeof adapter !== 'function') {
    const err = new RangeError(`unknown lab tool: ${String(tool)}`);
    err.code = 'UNKNOWN_TOOL';
    throw err;
  }
  return adapter(input, meta);
}

/**
 * Return a copy of a runner result with bridge findings attached as
 * { findings, rejected, normalizeError }. Results for tools without an
 * adapter, and non-object results, are returned unchanged. The input
 * object is never mutated. Adapter failures surface as normalizeError
 * instead of throwing, so runner status and raw fields are preserved.
 */
export function attachFindings(tool, result, meta = {}) {
  const adapter = LAB_NORMALIZE_ADAPTERS[tool];
  if (typeof adapter !== 'function') return result;
  if (!isRecord(result)) return result;
  const { findings, rejected, normalizeError } = adapter(result, meta);
  return { ...result, findings, rejected, normalizeError };
}
