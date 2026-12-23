// Architecture fitness negative tests (spec 07): every fitness rule in
// .dependency-cruiser.mjs must reject a planted violation, and the real
// src+bin graph must stay clean. Fixture files live under
// test/fixtures/fitness/ (excluded from lint/typecheck/drift/depcruise
// scopes); their import specifiers are written for the mirrored
// location each case stages them at, because the rules anchor on
// ^src/ and ^bin/ paths that test/fixtures/... paths cannot match.
// Staging mirrors type-safety-gates.test.mjs probe idiom, but into a
// temp tree so no probe file ever lands in the real src/ or bin/.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';

const POC: string = join(dirname(fileURLToPath(import.meta.url)), '..');
const CONFIG: string = join(POC, '.dependency-cruiser.mjs');
const DEPCRUISE: string = join(POC, 'node_modules/dependency-cruiser/bin/dependency-cruiser.mjs');
const FIXTURES: string = join(POC, 'test/fixtures/fitness');

// Stub targets must exist as files: depcruise drops edges to unresolved
// specifiers before rule matching (measured: a probe importing a
// nonexistent type-tests/*.mjs passed clean).
const STUBS: readonly string[] = [
  'bin/portfolio.mjs',
  'bin/diagnose.mjs',
  'bin/revocation-process.mjs',
  'src/web-audit-routes.mjs',
  'src/web-consent-store.mjs',
  'src/normalize/common.mjs',
  'tools/__fitness_stub__.mjs',
  'type-tests/__fitness_stub__.mjs',
];

interface FitnessCase {
  readonly fixture: string;
  readonly staged: string;
  readonly rule: string;
}

const CASES: readonly FitnessCase[] = [
  { fixture: 'normalize-to-bin.mjs', staged: 'src/normalize/__fitness_probe__.mjs', rule: 'normalize-never-to-wiring' },
  { fixture: 'normalize-to-web-audit-routes.mjs', staged: 'src/normalize/__fitness_probe__.mjs', rule: 'normalize-never-to-wiring' },
  { fixture: 'src-to-type-tests.mjs', staged: 'src/__fitness_probe__.mjs', rule: 'src-never-to-type-tests' },
  { fixture: 'src-to-tools.mjs', staged: 'src/__fitness_probe__.mjs', rule: 'src-never-to-tools-or-test' },
  { fixture: 'web-types-to-bin.mjs', staged: 'src/web-types.mjs', rule: 'web-types-is-leaf' },
  { fixture: 'web-ui-to-bin.mjs', staged: 'src/web-ui.mjs', rule: 'web-ui-never-to-wiring' },
  { fixture: 'web-ui-to-consent-store.mjs', staged: 'src/web-ui.mjs', rule: 'web-ui-never-to-wiring' },
  { fixture: 'src-to-bin.mjs', staged: 'src/__fitness_probe__.mjs', rule: 'src-never-to-bin-except-ex-a1' },
  { fixture: 'modes-to-other-bin.mjs', staged: 'src/modes.mjs', rule: 'modes-never-to-other-bin' },
  { fixture: 'bin-to-normalize-internals.mjs', staged: 'bin/__fitness_probe__.mjs', rule: 'bin-never-to-normalize-internals' },
];

const EX_A1_CONTROL: { readonly fixture: string; readonly staged: string } = {
  fixture: 'modes-to-revocation-process.mjs',
  staged: 'src/modes.mjs',
};

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

interface DepcruiseResult {
  readonly status: number | null;
  readonly out: string;
}

function runDepcruise(cwd: string, ...targets: string[]): DepcruiseResult {
  const result = spawnSync(process.execPath, [DEPCRUISE, '--config', CONFIG, ...targets], {
    cwd,
    encoding: 'utf8',
  });
  return { status: result.status, out: `${result.stdout}\n${result.stderr}` };
}

function makeMirror(t: TestContext): string {
  const root: string = mkdtempSync(join(tmpdir(), 'fitness-fixture-'));
  t.after(() => { rmSync(root, { recursive: true, force: true }); });
  // Minimal tsconfig so depcruise TS handling finds inputs (TS18003
  // otherwise): one dummy .mts under src/, mirroring poc/tsconfig.json
  // include shape without copying its compilerOptions wholesale.
  mkdirSync(join(root, 'src'), { recursive: true });
  writeFileSync(
    join(root, 'tsconfig.json'),
    `${JSON.stringify({
      compilerOptions: { target: 'ES2022', module: 'NodeNext', moduleResolution: 'NodeNext' },
      include: ['src/**/*.mts'],
    }, null, 2)}\n`,
    'utf8',
  );
  writeFileSync(join(root, 'src/__fitness_input__.mts'), 'export const __fitness_input__: number = 1;\n', 'utf8');
  for (const stub of STUBS) {
    const abs: string = join(root, stub);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, 'export const __fitness_stub__ = 1;\n', 'utf8');
  }
  return root;
}

test('dependency gate passes on the real src+bin graph', () => {
  const result: DepcruiseResult = runDepcruise(POC, 'src', 'bin');
  assert.equal(result.status, 0, `expected exit 0, got ${String(result.status)}\n${result.out}`);
  assert.match(result.out, /no dependency violations found/);
});

test('fitness rules reject each planted fixture violation', (t) => {
  const root: string = makeMirror(t);
  for (const entry of CASES) {
    const stagedAbs: string = join(root, entry.staged);
    mkdirSync(dirname(stagedAbs), { recursive: true });
    writeFileSync(stagedAbs, readFileSync(join(FIXTURES, entry.fixture), 'utf8'), 'utf8');
    try {
      const result: DepcruiseResult = runDepcruise(root, entry.staged);
      assert.notEqual(result.status, 0, `${entry.fixture} (${entry.staged}) expected failure\n${result.out}`);
      assert.match(
        result.out,
        new RegExp(`${escapeRegExp(entry.rule)}:`),
        `${entry.fixture} expected rule ${entry.rule}\n${result.out}`,
      );
    } finally {
      rmSync(stagedAbs, { force: true });
    }
  }
});

test('EX-A1 control: modes -> bin/revocation-process trips only the warn tracker', (t) => {
  const root: string = makeMirror(t);
  const stagedAbs: string = join(root, EX_A1_CONTROL.staged);
  writeFileSync(stagedAbs, readFileSync(join(FIXTURES, EX_A1_CONTROL.fixture), 'utf8'), 'utf8');
  try {
    const result: DepcruiseResult = runDepcruise(root, EX_A1_CONTROL.staged);
    assert.equal(result.status, 0, `EX-A1 edge must pass the error gate\n${result.out}`);
    assert.match(result.out, /warn src-never-to-bin:/);
    assert.doesNotMatch(result.out, /src-never-to-bin-except-ex-a1:/);
    assert.doesNotMatch(result.out, /modes-never-to-other-bin:/);
  } finally {
    rmSync(stagedAbs, { force: true });
  }
});
