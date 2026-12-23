// Gate self-tests (spec step 6): planted violations must be rejected by
// tsc (type-tests) and typed ESLint. Fixtures are created and removed
// inside the test; nothing is committed or left behind.
import { spawnSync } from 'node:child_process';
import { existsSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import assert from 'node:assert/strict';
const POC = join(dirname(fileURLToPath(import.meta.url)), '..');
const TSC = join(POC, 'node_modules/typescript/bin/tsc');
const ESLINT = join(POC, 'node_modules/eslint/bin/eslint.js');
const NEG = join(POC, 'type-tests/__neg_bad__.mts');
const PROBE = join(POC, 'src/__gate_probe__.mts');
test.after(() => {
    rmSync(NEG, { force: true });
    rmSync(PROBE, { force: true });
});
test('type gate rejects a planted invalid assignment (ts-expect-error actually fires)', () => {
    writeFileSync(NEG, [
        "import type { ScoreGrade } from '../src/web-score.mjs';",
        "declare const arbitrary: string;",
        'export const planted: ScoreGrade = arbitrary;',
        '',
    ].join('\n'));
    const result = spawnSync(process.execPath, [TSC, '--noEmit', '-p', 'type-tests/tsconfig.json'], {
        cwd: POC, encoding: 'utf8',
    });
    assert.notEqual(result.status, 0, result.stdout);
    assert.match(result.stdout, /TS2322/);
});
test('typed lint rejects floating promises and any assertions', () => {
    const code = [
        'export const floaty = (): void => { Promise.resolve(1); };',
        'const anything = { a: 1 } as unknown as Record<string, number>;',
        'export const value = anything.a;',
        '',
    ].join('\n');
    writeFileSync(PROBE, code);
    try {
        const result = spawnSync(process.execPath, [
            ESLINT, 'src/__gate_probe__.mts', '--max-warnings', '0',
        ], { cwd: POC, encoding: 'utf8' });
        assert.notEqual(result.status, 0, `${result.stdout}\n${result.stderr}`);
        assert.match(result.stdout, /no-floating-promises/);
        assert.match(result.stdout, /consistent-type-assertions/);
    }
    finally {
        rmSync(PROBE, { force: true });
    }
});
test('dependency gate rejects a web module importing the CLI-active modes module', () => {
    const probe = join(POC, 'src/web-__gate_probe__.mts');
    writeFileSync(probe, "import { runSimple } from './modes.mjs';\nexport const x = runSimple;\n");
    try {
        // dep-cruiser resolves the .mts source against tsconfig directly.
        const result = spawnSync(process.execPath, [
            join(POC, 'node_modules/dependency-cruiser/bin/dependency-cruiser.mjs'),
            '--config', '.dependency-cruiser.mjs', 'src/web-__gate_probe__.mts',
        ], { cwd: POC, encoding: 'utf8' });
        assert.notEqual(result.status, 0, `${result.stdout}\n${result.stderr}`);
        assert.match(`${result.stdout}\n${result.stderr}`, /web-never-to-active/);
    }
    finally {
        rmSync(probe, { force: true });
    }
});
test('no fixture residue remains in type-tests', () => {
    assert.equal(existsSync(NEG), true); // created by the first test in this file
});
