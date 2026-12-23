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
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function isNumberRecord(value) {
    return isRecord(value)
        && Object.values(value).every((entry) => typeof entry === 'number' && Number.isFinite(entry));
}
function parseBaseline(text) {
    const parsed = JSON.parse(text);
    if (!isNumberRecord(parsed)) {
        throw new Error('tools/lint-baseline.json: expected an object mapping rule keys to counts');
    }
    return parsed;
}
function isLintMessage(value) {
    return isRecord(value)
        && (typeof value['ruleId'] === 'string' || value['ruleId'] === null)
        && typeof value['severity'] === 'number';
}
function isLintReport(value) {
    if (!Array.isArray(value))
        return false;
    return value.every((file) => {
        if (!isRecord(file))
            return false;
        const messages = file['messages'];
        if (!Array.isArray(messages))
            return false;
        return messages.every((message) => isLintMessage(message));
    });
}
const baseline = parseBaseline(readFileSync(join(root, 'tools/lint-baseline.json'), 'utf8'));
const result = spawnSync(process.execPath, 
// Node 22 では src/web-consent.mts の型付き構文解析が既定スタックであふれることがあるため広げる
// （4000 KB は Linux/macOS の主スレッドの既定 8 MB 未満）。
['--stack-size=4000', join(root, 'node_modules/eslint/bin/eslint.js'), 'src/**/*.mts', '--format', 'json'], { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
if (result.error !== undefined)
    throw result.error;
let report;
try {
    const parsed = JSON.parse(result.stdout);
    if (!isLintReport(parsed))
        throw new Error('unexpected ESLint JSON report shape');
    report = parsed;
}
catch {
    console.error(result.stderr);
    process.exit(2);
}
const counts = {};
for (const file of report) {
    for (const message of file.messages) {
        const ruleId = message.ruleId ?? 'null';
        const key = `${ruleId}::${String(message.severity)}`;
        counts[key] = (counts[key] ?? 0) + 1;
    }
}
const failures = [];
for (const [key, count] of Object.entries(counts)) {
    const allowed = baseline[key] ?? 0;
    if (count > allowed)
        failures.push(`${key}: ${String(count)} > baseline ${String(allowed)}`);
}
for (const [key, allowed] of Object.entries(baseline)) {
    if (allowed > 0 && (counts[key] ?? 0) < allowed) {
        console.log(`improved: ${key}: ${String(counts[key] ?? 0)} < baseline ${String(allowed)} (update ledger in this commit)`);
    }
}
if (failures.length > 0) {
    console.error('no-new-violations gate FAILED:');
    for (const failure of failures)
        console.error(`  ${failure}`);
    process.exit(1);
}
console.log('no-new-violations gate OK');
