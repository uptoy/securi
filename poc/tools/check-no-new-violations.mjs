#!/usr/bin/env node
// No-new-violations gate (spec 10 exception ledger): runs typed ESLint with
// JSON output and fails if any rule count exceeds the ledger baseline in
// tools/lint-baseline.json, or a new rule appears. Baseline only ever moves
// DOWN via a reviewed commit that updates the ledger with evidence.
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const baseline = JSON.parse(readFileSync(join(root, 'tools/lint-baseline.json'), 'utf8'));

const result = spawnSync(
  process.execPath,
  // Node 22 では src/web-consent.mts の型付き構文解析が既定スタックであふれることがあるため広げる
  // （4000 KB は Linux/macOS の主スレッドの既定 8 MB 未満）。
  ['--stack-size=4000', join(root, 'node_modules/eslint/bin/eslint.js'), 'src/**/*.mts', '--format', 'json'],
  { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 },
);
if (result.error) throw result.error;
let report;
try {
  report = JSON.parse(result.stdout);
} catch {
  console.error(result.stderr);
  process.exit(2);
}
const counts = {};
for (const file of report) {
  for (const message of file.messages) {
    const key = `${message.ruleId}::${message.severity}`;
    counts[key] = (counts[key] ?? 0) + 1;
  }
}
const failures = [];
for (const [key, count] of Object.entries(counts)) {
  const allowed = baseline[key] ?? 0;
  if (count > allowed) failures.push(`${key}: ${count} > baseline ${allowed}`);
}
for (const [key, allowed] of Object.entries(baseline)) {
  if (allowed > 0 && (counts[key] ?? 0) < allowed) {
    console.log(`improved: ${key}: ${counts[key] ?? 0} < baseline ${allowed} (update ledger in this commit)`);
  }
}
if (failures.length) {
  console.error('no-new-violations gate FAILED:');
  for (const f of failures) console.error(`  ${f}`);
  process.exit(1);
}
console.log('no-new-violations gate OK');
