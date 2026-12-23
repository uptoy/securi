#!/usr/bin/env node
// Mutation-score ratchet (Q01 §3.3): compares the Stryker JSON report
// (reports/mutation/mutation.json by default) against the measured
// baseline in tools/mutation-baseline.json and fails if the scoped
// mutation score decreased. Same only-up pattern as
// tools/check-no-new-violations.mjs: the baseline only ever moves UP
// via a reviewed commit that updates it with fresh run evidence.
//
// Score = (Killed + Timeout) / (Killed + Survived + Timeout) * 100,
// rounded to 2 decimals. Mutants with other statuses (NoCoverage,
// CompileError, RuntimeError, Ignored) are excluded from both sides
// and reported as counts. With coverageAnalysis "off" there should
// be no NoCoverage mutants; any other status is an infra signal.
//
// Usage:
//   node tools/check-mutation-baseline.mjs [--report <path>] [--baseline <path>]
//
// Exit: 0 = score >= baseline, 1 = score decreased, 2 = input missing
// or malformed (never reported as a pass).
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const argv: readonly string[] = process.argv.slice(2);

/** コマンドライン引数の解析結果（レポートとベースラインのパス）。 */
interface MutationPaths {
  report: string;
  baseline: string;
}

/** ファイル単位の集計結果。score は集計対象が無いファイルで null。 */
interface PerFileRow {
  fileName: string;
  killed: number;
  survived: number;
  timeouts: number;
  score: number | null;
}

/** 境界データ（JSON）を Record へ絞る述語。配列は含まない。 */
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * 境界データを Record へ絞る述語（配列も含む。従来の
 * `typeof files === 'object' && files !== null` 判定と同じ範囲）。
 */
function isObjectRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

/** 境界データを unknown 配列へ絞る述語（要素の中身は絞り込み側で判定する）。 */
function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

const opts: MutationPaths = {
  report: join(root, 'reports/mutation/mutation.json'),
  baseline: join(root, 'tools/mutation-baseline.json'),
};

for (let i = 0; i < argv.length; i += 1) {
  const arg: string | undefined = argv[i];
  if (arg === '--report' || arg === '--baseline') {
    const value: string | undefined = argv[i + 1];
    if (value === undefined) {
      console.error(`missing value for ${arg}`);
      process.exit(2);
    }
    i += 1;
    if (arg === '--report') opts.report = value;
    else opts.baseline = value;
  } else {
    console.error(`unknown argument: ${String(arg)}`);
    process.exit(2);
  }
}

function loadJson(path: string, label: string): unknown {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch {
    console.error(`${label} not found: ${path}`);
    process.exit(2);
  }
  try {
    const parsed: unknown = JSON.parse(text);
    return parsed;
  } catch {
    console.error(`${label} is not valid JSON: ${path}`);
    process.exit(2);
  }
}

const baseline: unknown = loadJson(opts.baseline, 'baseline');
if (!isRecord(baseline)) {
  console.error('baseline has no numeric "score" field');
  process.exit(2);
}
const baselineScoreRaw: unknown = baseline['score'];
if (typeof baselineScoreRaw !== 'number') {
  console.error('baseline has no numeric "score" field');
  process.exit(2);
}
const baselineScoreValue: number = baselineScoreRaw;

const report: unknown = loadJson(opts.report, 'mutation report');
if (!isRecord(report)) {
  console.error('mutation report has no "files" object');
  process.exit(2);
}
const filesRaw: unknown = report['files'];
if (!isObjectRecord(filesRaw)) {
  console.error('mutation report has no "files" object');
  process.exit(2);
}

let killed = 0;
let survived = 0;
let timeouts = 0;
const other: Record<string, number> = {};
const perFile: PerFileRow[] = [];

for (const [fileName, fileReport] of Object.entries(filesRaw)) {
  const mutantsRaw: unknown = isObjectRecord(fileReport) ? fileReport['mutants'] : undefined;
  const mutants: readonly unknown[] = isUnknownArray(mutantsRaw) ? mutantsRaw : [];
  let fileKilled = 0;
  let fileSurvived = 0;
  let fileTimeouts = 0;
  for (const mutant of mutants) {
    const statusRaw: unknown = isObjectRecord(mutant) ? mutant['status'] : undefined;
    if (statusRaw === 'Killed') {
      killed += 1;
      fileKilled += 1;
    } else if (statusRaw === 'Survived') {
      survived += 1;
      fileSurvived += 1;
    } else if (statusRaw === 'Timeout') {
      timeouts += 1;
      fileTimeouts += 1;
    } else {
      let otherKey: string;
      if (typeof statusRaw === 'string') otherKey = statusRaw;
      else if (typeof statusRaw === 'number' || typeof statusRaw === 'boolean' || typeof statusRaw === 'bigint') otherKey = String(statusRaw);
      else otherKey = 'unknown';
      other[otherKey] = (other[otherKey] ?? 0) + 1;
    }
  }
  const fileCounted = fileKilled + fileSurvived + fileTimeouts;
  perFile.push({
    fileName,
    killed: fileKilled,
    survived: fileSurvived,
    timeouts: fileTimeouts,
    score: fileCounted === 0 ? null : ((fileKilled + fileTimeouts) / fileCounted) * 100,
  });
}

const counted = killed + survived + timeouts;
if (counted === 0) {
  console.error('mutation report contains no counted mutants (empty scope?)');
  process.exit(2);
}

const round2 = (value: number): number => Math.round(value * 100) / 100;
const score = round2(((killed + timeouts) / counted) * 100);
const baselineScore = round2(baselineScoreValue);

console.log(`mutation score: ${String(score)}% (killed ${String(killed)}, survived ${String(survived)}, timeout ${String(timeouts)}, counted ${String(counted)})`);
for (const [status, count] of Object.entries(other)) {
  console.log(`  note: ${String(count)} mutant(s) with status ${status} excluded from score`);
}
for (const row of perFile) {
  const pct = row.score === null ? 'n/a' : `${String(round2(row.score))}%`;
  console.log(`  ${row.fileName}: score ${pct} (killed ${String(row.killed)}, survived ${String(row.survived)}, timeout ${String(row.timeouts)})`);
}
console.log(`baseline score: ${String(baselineScore)}%`);

if (score < baselineScore) {
  console.error(`mutation-baseline gate FAILED: ${String(score)}% < baseline ${String(baselineScore)}%`);
  process.exit(1);
}
if (score > baselineScore) {
  console.log(`improved: ${String(score)}% > baseline ${String(baselineScore)}% (update tools/mutation-baseline.json in this commit)`);
}
console.log('mutation-baseline gate OK');
