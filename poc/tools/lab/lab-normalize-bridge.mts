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
import type { Finding } from '../../src/normalize/common.mjs';
import type { TestsslNormalizeMeta } from '../../src/normalize/testssl.mjs';
import type { TrivyMeta } from '../../src/normalize/trivy.mjs';
import type { WapitiMeta } from '../../src/normalize/wapiti.mjs';
import type { RetireMeta } from '../../src/normalize/retire.mjs';
import type { SemgrepMeta } from '../../src/normalize/semgrep.mjs';

/** Result of one lab normalization adapter. Never throws. */
export interface LabNormalizeResult {
  readonly findings: Finding[];
  readonly rejected: number;
  readonly normalizeError: string | null;
}

export type LabNormalizeAdapter = (input: unknown, meta?: unknown) => LabNormalizeResult;

interface BridgeMetaParts {
  readonly mode: unknown;
  readonly version: unknown;
  readonly target: unknown;
  readonly urlByFile: unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asUnknownArray(value: unknown): readonly unknown[] | null {
  if (!Array.isArray(value)) return null;
  const entries: readonly unknown[] = value;
  return entries;
}

function errorText(err: unknown): string {
  const message: unknown = isRecord(err) ? err['message'] : undefined;
  return String(message ?? err).slice(0, 500);
}

function metaOf(meta: unknown): BridgeMetaParts {
  const m: Record<string, unknown> = isRecord(meta) ? meta : {};
  return { mode: m['mode'], version: m['version'], target: m['target'], urlByFile: m['urlByFile'] };
}

// Scalar values become text; anything else (objects, arrays, nullish) is ''.
function textOrEmpty(value: unknown): string {
  return typeof value === 'string'
    || typeof value === 'number'
    || typeof value === 'boolean'
    || typeof value === 'bigint'
    ? String(value)
    : '';
}

function stringOrUndefined(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

function stringRecordOrUndefined(value: unknown): Record<string, string> | undefined {
  if (!isRecord(value)) return undefined;
  const out: Record<string, string> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (typeof entry === 'string') out[key] = entry;
  }
  return out;
}

function testsslMeta(parts: BridgeMetaParts): TestsslNormalizeMeta {
  const mode = stringOrUndefined(parts.mode);
  const target = stringOrUndefined(parts.target);
  return {
    ...(mode !== undefined ? { mode } : {}),
    version: parts.version,
    ...(target !== undefined ? { target } : {}),
  };
}

function trivyMeta(parts: BridgeMetaParts): TrivyMeta {
  const mode = stringOrUndefined(parts.mode);
  return {
    ...(mode !== undefined ? { mode } : {}),
    version: parts.version,
  };
}

// Wapiti / Zap / Nuclei metas require string mode/version; the bridge
// contract passes possibly-undefined values, so scalars are textified
// and anything else becomes '' (the normalizers treat '' like missing).
// WapitiMeta / ZapMeta / NucleiMeta share this exact shape.
function diagnosticMeta(parts: BridgeMetaParts): WapitiMeta {
  const target = stringOrUndefined(parts.target);
  return {
    mode: textOrEmpty(parts.mode),
    version: textOrEmpty(parts.version),
    ...(target !== undefined ? { target } : {}),
  };
}

function retireMeta(parts: BridgeMetaParts): RetireMeta {
  const mode = stringOrUndefined(parts.mode);
  const target = stringOrUndefined(parts.target);
  const urlByFile = stringRecordOrUndefined(parts.urlByFile);
  return {
    ...(mode !== undefined ? { mode } : {}),
    version: parts.version,
    ...(target !== undefined ? { target } : {}),
    ...(urlByFile !== undefined ? { urlByFile } : {}),
  };
}

function semgrepMeta(parts: BridgeMetaParts): SemgrepMeta {
  const mode = stringOrUndefined(parts.mode);
  const target = stringOrUndefined(parts.target);
  return {
    ...(mode !== undefined ? { mode } : {}),
    version: parts.version,
    ...(target !== undefined ? { target } : {}),
  };
}

function ok(findings: Finding[], rejected: number = 0): LabNormalizeResult {
  return { findings, rejected, normalizeError: null };
}

function fail(err: unknown): LabNormalizeResult {
  return { findings: [], rejected: 0, normalizeError: errorText(err) };
}

function empty(): LabNormalizeResult {
  return ok([]);
}

// Returns the testssl records array, or null for a status-only runner result.
function testsslEntries(input: unknown): readonly unknown[] | null {
  const direct = asUnknownArray(input);
  if (direct !== null) return direct;
  if (typeof input === 'string') {
    const parsed: unknown = JSON.parse(input);
    const entries = asUnknownArray(parsed);
    if (entries === null) throw new TypeError('testssl input must be a JSON array of records');
    return entries;
  }
  if (isRecord(input)) {
    const records = asUnknownArray(input['records']);
    if (records !== null) return records;
    const raw: unknown = input['raw'];
    if (typeof raw === 'string' && raw.trim() !== '') {
      const parsed: unknown = JSON.parse(raw);
      const entries = asUnknownArray(parsed);
      if (entries === null) throw new TypeError('testssl raw output must be a JSON array of records');
      return entries;
    }
    if ('status' in input) return null;
  }
  throw new TypeError('testssl input must be a records array or a runner result');
}

export function normalizeTestsslResult(input: unknown, meta: unknown = {}): LabNormalizeResult {
  try {
    const entries = testsslEntries(input);
    if (entries === null) return empty();
    return ok(normalizeTestssl(entries, testsslMeta(metaOf(meta))));
  } catch (err) {
    return fail(err);
  }
}

// Returns the trivy report object, or null when no scan payload is present.
function trivyReport(input: unknown): unknown {
  if (input === null || input === undefined) return null;
  if (isRecord(input)) {
    if ('trivyJson' in input) return input['trivyJson'] ?? null;
    if ('Results' in input) return input;
    if ('status' in input) return null;
  }
  return input;
}

export function normalizeTrivyResult(input: unknown, meta: unknown = {}): LabNormalizeResult {
  try {
    const report = trivyReport(input);
    if (report === null || report === undefined) return empty();
    return ok(normalizeTrivy(report, trivyMeta(metaOf(meta))));
  } catch (err) {
    return fail(err);
  }
}

// Returns the wapiti report object, or null when no scan payload is present.
function wapitiReport(input: unknown): unknown {
  if (isRecord(input) && 'data' in input) return input['data'] ?? null;
  return input ?? null;
}

export function normalizeWapitiResult(input: unknown, meta: unknown = {}): LabNormalizeResult {
  try {
    const report = wapitiReport(input);
    if (report === null || report === undefined) return empty();
    return ok(normalizeWapiti(report, diagnosticMeta(metaOf(meta))));
  } catch (err) {
    return fail(err);
  }
}

// Returns the zap report object, or null when no scan payload is present.
function zapReport(input: unknown): unknown {
  if (input === null || input === undefined) return null;
  if (isRecord(input)) {
    if ('report' in input) return input['report'] ?? null;
    if ('site' in input) return input;
    if ('status' in input) return null;
  }
  return input;
}

export function normalizeZapResult(input: unknown, meta: unknown = {}): LabNormalizeResult {
  try {
    const report = zapReport(input);
    if (report === null || report === undefined) return empty();
    return ok(normalizeZap(report, diagnosticMeta(metaOf(meta))));
  } catch (err) {
    return fail(err);
  }
}

function recordsToJsonl(records: readonly unknown[]): { text: string; rejected: number } {
  const lines: string[] = [];
  let rejected = 0;
  for (const record of records) {
    let line: string;
    try {
      const serialized: unknown = JSON.stringify(record);
      if (typeof serialized !== 'string') {
        rejected += 1;
        continue;
      }
      line = serialized;
    } catch {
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
function nucleiText(input: unknown): { text: string; rejected: number } | null {
  if (typeof input === 'string') return { text: input, rejected: 0 };
  const direct = asUnknownArray(input);
  if (direct !== null) return recordsToJsonl(direct);
  if (isRecord(input)) {
    const jsonl: unknown = input['jsonl'];
    if (typeof jsonl === 'string') return { text: jsonl, rejected: 0 };
    const results = asUnknownArray(input['results']);
    if (results !== null) {
      const records: unknown[] = [];
      let rejected = 0;
      for (const item of results) {
        if (!isRecord(item)) continue;
        const errors = asUnknownArray(item['errors']);
        if (errors !== null) rejected += errors.length;
        const itemRecords = asUnknownArray(item['records']);
        if (itemRecords !== null) records.push(...itemRecords);
      }
      const converted = recordsToJsonl(records);
      return { text: converted.text, rejected: rejected + converted.rejected };
    }
    const recordsField = asUnknownArray(input['records']);
    if (recordsField !== null) return recordsToJsonl(recordsField);
    const text: unknown = input['text'];
    if (typeof text === 'string') return { text, rejected: 0 };
    return null;
  }
  if (input === null || input === undefined) return null;
  throw new TypeError('nuclei input must be JSONL text or a runner result');
}

export function normalizeNucleiResult(input: unknown, meta: unknown = {}): LabNormalizeResult {
  try {
    const converted = nucleiText(input);
    if (converted === null) return empty();
    const { findings, rejected } = readNucleiFindings(converted.text, diagnosticMeta(metaOf(meta)));
    return ok(findings, converted.rejected + rejected);
  } catch (err) {
    return fail(err);
  }
}

export function normalizeRetireResult(input: unknown, meta: unknown = {}): LabNormalizeResult {
  try {
    const report: unknown = isRecord(input) && 'report' in input ? input['report'] : input;
    if (report === null || report === undefined) return empty();
    return ok(normalizeRetire(report, retireMeta(metaOf(meta))));
  } catch (err) {
    return fail(err);
  }
}

// Returns the semgrep report object, or null when no scan payload is present.
// The runner's ok result carries the scan JSON in `scan`; its own `findings`
// field holds the raw semgrep results, not common findings, so it is the
// `scan` payload (never `findings`) that gets normalized.
function semgrepReport(input: unknown): unknown {
  if (input === null || input === undefined) return null;
  if (isRecord(input)) {
    if ('scan' in input) return input['scan'] ?? null;
    if ('results' in input) return input;
    if ('status' in input) return null;
  }
  return input;
}

export function normalizeSemgrepResult(input: unknown, meta: unknown = {}): LabNormalizeResult {
  try {
    const report = semgrepReport(input);
    if (report === null || report === undefined) return empty();
    return ok(normalizeSemgrep(report, semgrepMeta(metaOf(meta))));
  } catch (err) {
    return fail(err);
  }
}

export const LAB_NORMALIZE_ADAPTERS: Readonly<Record<string, LabNormalizeAdapter>> = Object.freeze({
  testssl: normalizeTestsslResult,
  trivy: normalizeTrivyResult,
  nuclei: normalizeNucleiResult,
  wapiti: normalizeWapitiResult,
  zap: normalizeZapResult,
  retire: normalizeRetireResult,
  semgrep: normalizeSemgrepResult,
});

/** Dispatch to the per-tool adapter. Throws RangeError for unknown tools. */
export function normalizeToolResult(tool: string, input: unknown, meta: unknown = {}): LabNormalizeResult {
  const adapter: LabNormalizeAdapter | undefined = LAB_NORMALIZE_ADAPTERS[tool];
  if (typeof adapter !== 'function') {
    const err: RangeError & { code: string } = Object.assign(
      new RangeError(`unknown lab tool: ${tool}`),
      { code: 'UNKNOWN_TOOL' },
    );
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
export function attachFindings(tool: string, result: unknown, meta: unknown = {}): unknown {
  const adapter: LabNormalizeAdapter | undefined = LAB_NORMALIZE_ADAPTERS[tool];
  if (typeof adapter !== 'function') return result;
  if (!isRecord(result)) return result;
  const { findings, rejected, normalizeError } = adapter(result, meta);
  return { ...result, findings, rejected, normalizeError };
}
