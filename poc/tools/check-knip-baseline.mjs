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
/** 境界データ（JSON）を Record へ絞る述語。配列は含まない。 */
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
/** 境界データを unknown 配列へ絞る述語（要素の中身は使わない）。 */
function isUnknownArray(value) {
    return Array.isArray(value);
}
/** catch の unknown から表示用のメッセージを取り出す。 */
function errorMessage(error) {
    return error instanceof Error ? error.message : String(error);
}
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
        if (arg === undefined)
            throw new Error('unknown argument: undefined');
        if (arg === '-h' || arg === '--help')
            opts.help = true;
        else if (arg === '--baseline') {
            const value = argv[(i += 1)];
            if (value === undefined || value === '')
                throw new Error('missing value for --baseline');
            opts.baseline = resolve(process.cwd(), value);
        }
        else {
            const match = /^--baseline=(.*)$/.exec(arg);
            if (match === null)
                throw new Error(`unknown argument: ${arg}`);
            const captured = match[1];
            if (captured === undefined)
                throw new Error(`unknown argument: ${arg}`);
            opts.baseline = resolve(process.cwd(), captured);
        }
    }
    return opts;
}
function loadBaseline(baselinePath) {
    let parsed;
    try {
        parsed = JSON.parse(readFileSync(baselinePath, 'utf8'));
    }
    catch (error) {
        console.error(`knip-baseline: could not read baseline ${baselinePath}: ${errorMessage(error)}`);
        process.exit(2);
    }
    if (!isRecord(parsed)) {
        console.error(`knip-baseline: baseline ${baselinePath} has no counts object`);
        process.exit(2);
    }
    const countsRaw = parsed['counts'];
    if (!isRecord(countsRaw)) {
        console.error(`knip-baseline: baseline ${baselinePath} has no counts object`);
        process.exit(2);
    }
    const map = new Map();
    for (const [name, value] of Object.entries(countsRaw)) {
        if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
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
    const result = spawnSync(process.execPath, [knipBin, '--include-entry-exports', '--reporter', 'json'], { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    if (result.error !== undefined) {
        console.error(`knip-baseline: measurement failure: failed to run knip (${result.error.message})`);
        process.exit(2);
    }
    let report;
    try {
        report = JSON.parse(result.stdout);
    }
    catch {
        console.error(`knip-baseline: measurement failure: knip exited ${String(result.status)} and its output is not JSON`);
        if (result.stderr !== '')
            console.error(result.stderr.split('\n').slice(0, 10).join('\n'));
        process.exit(2);
    }
    if (!isRecord(report)) {
        console.error('knip-baseline: measurement failure: knip report has no issues array');
        process.exit(2);
    }
    const issuesRaw = report['issues'];
    if (!isUnknownArray(issuesRaw)) {
        console.error('knip-baseline: measurement failure: knip report has no issues array');
        process.exit(2);
    }
    if (result.status !== 0 && result.status !== 1) {
        // Exit 1 is knip reporting error-severity categories (files/deps);
        // those counts are compared below and fail as regressions, not here.
        console.error(`knip-baseline: measurement failure: knip exited ${String(result.status)}`);
        process.exit(2);
    }
    const counts = new Map();
    for (const issue of issuesRaw) {
        if (!isRecord(issue)) {
            console.error('knip-baseline: measurement failure: malformed issue entry (no file)');
            process.exit(2);
        }
        const file = issue['file'];
        if (typeof file !== 'string') {
            console.error('knip-baseline: measurement failure: malformed issue entry (no file)');
            process.exit(2);
        }
        for (const [category, entries] of Object.entries(issue)) {
            if (category === 'file')
                continue;
            if (!isUnknownArray(entries)) {
                console.error(`knip-baseline: measurement failure: malformed issue list ${category} in ${file}`);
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
    }
    catch (error) {
        console.error(`knip-baseline: ${errorMessage(error)}\n\n${USAGE}`);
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
            failures.push(`${category}: ${String(count)} > baseline ${String(allowed)}`);
        }
        else if (count < allowed) {
            console.log(`improved: ${category}: ${String(count)} < baseline ${String(allowed)} (update baseline in this commit)`);
        }
    }
    if (failures.length > 0) {
        console.error('knip-baseline gate FAILED:');
        for (const failure of failures)
            console.error(`  ${failure}`);
        return 1;
    }
    console.log('knip-baseline gate OK');
    return 0;
}
const scriptPath = process.argv[1];
const invokedAsScript = scriptPath !== undefined && resolve(scriptPath) === fileURLToPath(import.meta.url);
if (invokedAsScript) {
    process.exitCode = main(process.argv.slice(2));
}
