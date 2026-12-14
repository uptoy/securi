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
const argv = process.argv.slice(2);
const opts = {
  report: join(root, 'reports/mutation/mutation.json'),
  baseline: join(root, 'tools/mutation-baseline.json'),
};

for (let i = 0; i < argv.length; i += 1) {
  const arg = argv[i];
  if (arg === '--report' || arg === '--baseline') {
    const value = argv[i + 1];
    if (value === undefined) {
      console.error(`missing value for ${arg}`);
      process.exit(2);
    }
    i += 1;
    opts[arg.slice(2)] = value;
  } else {
    console.error(`unknown argument: ${arg}`);
    process.exit(2);
  }
}

function loadJson(path, label) {
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch {
    console.error(`${label} not found: ${path}`);
    process.exit(2);
  }
  try {
    return JSON.parse(text);
  } catch {
    console.error(`${label} is not valid JSON: ${path}`);
    process.exit(2);
  }
}

const baseline = loadJson(opts.baseline, 'baseline');
if (typeof baseline?.score !== 'number') {
  console.error('baseline has no numeric "score" field');
  process.exit(2);
}

const report = loadJson(opts.report, 'mutation report');
const files = report?.files;
if (typeof files !== 'object' || files === null) {
  console.error('mutation report has no "files" object');
  process.exit(2);
}

let killed = 0;
let survived = 0;
let timeouts = 0;
const other = {};
const perFile = [];

for (const [fileName, fileReport] of Object.entries(files)) {
  const mutants = Array.isArray(fileReport?.mutants) ? fileReport.mutants : [];
  let fileKilled = 0;
  let fileSurvived = 0;
  let fileTimeouts = 0;
  for (const mutant of mutants) {
    if (mutant.status === 'Killed') {
      killed += 1;
      fileKilled += 1;
    } else if (mutant.status === 'Survived') {
      survived += 1;
      fileSurvived += 1;
    } else if (mutant.status === 'Timeout') {
      timeouts += 1;
      fileTimeouts += 1;
    } else {
      other[mutant.status ?? 'unknown'] = (other[mutant.status ?? 'unknown'] ?? 0) + 1;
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

const round2 = (value) => Math.round(value * 100) / 100;
const score = round2(((killed + timeouts) / counted) * 100);
const baselineScore = round2(baseline.score);

console.log(`mutation score: ${score}% (killed ${killed}, survived ${survived}, timeout ${timeouts}, counted ${counted})`);
for (const [status, count] of Object.entries(other)) {
  console.log(`  note: ${count} mutant(s) with status ${status} excluded from score`);
}
for (const row of perFile) {
  const pct = row.score === null ? 'n/a' : `${round2(row.score)}%`;
  console.log(`  ${row.fileName}: score ${pct} (killed ${row.killed}, survived ${row.survived}, timeout ${row.timeouts})`);
}
console.log(`baseline score: ${baselineScore}%`);

if (score < baselineScore) {
  console.error(`mutation-baseline gate FAILED: ${score}% < baseline ${baselineScore}%`);
  process.exit(1);
}
if (score > baselineScore) {
  console.log(`improved: ${score}% > baseline ${baselineScore}% (update tools/mutation-baseline.json in this commit)`);
}
console.log('mutation-baseline gate OK');
