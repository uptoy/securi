#!/usr/bin/env node
// Knip ratchet gate: runs knip (--include-entry-exports, JSON reporter, the
// same selection as `npm run check:unused`) and fails if any issue-category
// count exceeds tools/knip-baseline.json. Categories already clean at
// baseline (files, dependencies, devDependencies) are error severity in
// knip.json, so check:unused fails on them directly; this checker ratchets
// the warn-severity remainder (exports, duplicates, ...) that knip itself
// only reports. Counts may only move down, via a reviewed commit that
// updates the baseline with a fresh measurement — never edit a baseline
// value by hand to make the gate pass. Per-category dispositions
// (false-positive mechanisms fixed at root, Docker staging artifacts,
// intentional lab aliases) are recorded in tools/knip-baseline.json notes.
//
// Usage: node tools/check-knip-baseline.mjs [--baseline <path>]
// Exit codes: 0 = no regression, 1 = regression past baseline,
// 2 = measurement failure (knip run failed/unparseable or baseline
// malformed). A measurement failure is never reported as a pass.
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

const USAGE = `Usage: node tools/check-knip-baseline.mjs [--baseline <path>]

Runs knip --include-entry-exports --reporter json and compares each
issue-category count against tools/knip-baseline.json (or --baseline).
Fails (exit 1) if any category exceeds its baseline count. Prints
improvements with "update baseline in this commit".
Exit: 0 ok, 1 regression, 2 measurement failure.`;

function parseArgs(argv) {
  const opts = { baseline: join(root, 'tools/knip-baseline.json'), help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') opts.help = true;
    else if (arg === '--baseline') {
      const value = argv[(i += 1)];
      if (!value) throw new Error('missing value for --baseline');
      opts.baseline = resolve(process.cwd(), value);
    } else {
      const match = /^--baseline=(.*)$/.exec(arg);
      if (!match) throw new Error(`unknown argument: ${arg}`);
      opts.baseline = resolve(process.cwd(), match[1]);
    }
  }
  return opts;
}

function loadBaseline(baselinePath) {
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(baselinePath, 'utf8'));
  } catch (error) {
    console.error(`knip-baseline: could not read baseline ${baselinePath}: ${error.message}`);
    process.exit(2);
  }
  if (!parsed || typeof parsed !== 'object' || !parsed.counts || typeof parsed.counts !== 'object' || Array.isArray(parsed.counts)) {
    console.error(`knip-baseline: baseline ${baselinePath} has no counts object`);
    process.exit(2);
  }
  const map = new Map();
  for (const [name, value] of Object.entries(parsed.counts)) {
    if (!Number.isInteger(value) || value < 0) {
      console.error(`knip-baseline: malformed baseline count ${name}: ${JSON.stringify(value)}`);
      process.exit(2);
    }
    map.set(name, value);
  }
  return map;
}

function runKnip() {
  const knipBin = join(root, 'node_modules/knip/bin/knip.js');
  if (!existsSync(knipBin)) {
    console.error(`knip-baseline: measurement failure: knip binary not found at ${knipBin} (run npm ci)`);
    process.exit(2);
  }
  const result = spawnSync(
    process.execPath,
    [knipBin, '--include-entry-exports', '--reporter', 'json'],
    { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 },
  );
  if (result.error) {
    console.error(`knip-baseline: measurement failure: failed to run knip (${result.error.message})`);
    process.exit(2);
  }
  let report;
  try {
    report = JSON.parse(result.stdout);
  } catch {
    console.error(`knip-baseline: measurement failure: knip exited ${result.status} and its output is not JSON`);
    if (result.stderr) console.error(String(result.stderr).split('\n').slice(0, 10).join('\n'));
    process.exit(2);
  }
  if (!report || !Array.isArray(report.issues)) {
    console.error('knip-baseline: measurement failure: knip report has no issues array');
    process.exit(2);
  }
  if (result.status !== 0 && result.status !== 1) {
    // Exit 1 is knip reporting error-severity categories (files/deps);
    // those counts are compared below and fail as regressions, not here.
    console.error(`knip-baseline: measurement failure: knip exited ${result.status}`);
    process.exit(2);
  }
  const counts = new Map();
  for (const issue of report.issues) {
    if (!issue || typeof issue.file !== 'string') {
      console.error('knip-baseline: measurement failure: malformed issue entry (no file)');
      process.exit(2);
    }
    for (const [category, entries] of Object.entries(issue)) {
      if (category === 'file') continue;
      if (!Array.isArray(entries)) {
        console.error(`knip-baseline: measurement failure: malformed issue list ${category} in ${issue.file}`);
        process.exit(2);
      }
      // duplicates entries are groups (one group = one duplicate set);
      // every other category counts individual entries.
      counts.set(category, (counts.get(category) ?? 0) + entries.length);
    }
  }
  return counts;
}

function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (error) {
    console.error(`knip-baseline: ${error.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    console.log(USAGE);
    return 0;
  }
  const baseline = loadBaseline(opts.baseline);
  const current = runKnip();
  const failures = [];
  const categories = new Set([...baseline.keys(), ...current.keys()]);
  for (const category of [...categories].sort()) {
    const allowed = baseline.get(category) ?? 0;
    const count = current.get(category) ?? 0;
    if (count > allowed) {
      failures.push(`${category}: ${count} > baseline ${allowed}`);
    } else if (count < allowed) {
      console.log(`improved: ${category}: ${count} < baseline ${allowed} (update baseline in this commit)`);
    }
  }
  if (failures.length > 0) {
    console.error('knip-baseline gate FAILED:');
    for (const failure of failures) console.error(`  ${failure}`);
    return 1;
  }
  console.log('knip-baseline gate OK');
  return 0;
}

const invokedAsScript = process.argv[1]
  && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedAsScript) {
  process.exitCode = main(process.argv.slice(2));
}
