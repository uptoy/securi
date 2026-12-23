import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { copyFile, mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const GATE = fileURLToPath(new URL('../bin/check-ts-drift.mjs', import.meta.url));
const POC_ROOT = fileURLToPath(new URL('../', import.meta.url));
const TSC = join(POC_ROOT, 'node_modules', 'typescript', 'bin', 'tsc');

interface GateResult {
  readonly code: string | number;
  readonly stdout: string;
  readonly stderr: string;
}

interface Fixture {
  readonly root: string;
  readonly src: string;
  readonly buildConfig: string;
}

function runGate(args: readonly string[]): Promise<GateResult> {
  return new Promise<GateResult>((resolveRun, rejectRun) => {
    const child = execFile(process.execPath, [GATE, ...args], (error, stdout, stderr) => {
      const codeValue: string | number = error
        ? (typeof error.code === 'string' || typeof error.code === 'number' ? error.code : 1)
        : 0;
      resolveRun({ code: codeValue, stdout, stderr });
    });
    child.once('error', rejectRun);
  });
}

async function makeFixture(t: TestContext): Promise<Fixture> {
  const root = await mkdtemp(join(tmpdir(), 'ts-drift-fixture-'));
  t.after(async () => {
    await rm(root, { recursive: true, force: true });
  });
  const src = join(root, 'src');
  await mkdir(join(src, 'sub'), { recursive: true });

  // Fixture build config mirroring poc/tsconfig.build.json, rooted at the fixture.
  const buildConfig = join(root, 'tsconfig.build.json');
  await writeFile(buildConfig, `${JSON.stringify({
    extends: join(POC_ROOT, 'tsconfig.json'),
    compilerOptions: { noEmit: false, outDir: 'src', rootDir: 'src' },
    include: ['src/**/*.mts'],
    exclude: ['node_modules'],
  }, null, 2)}\n`, 'utf8');

  await writeFile(join(src, 'foo.mts'), 'export const answer: number = 42;\nexport function greet(name: string): string {\n  return `hi ${name}`;\n}\n', 'utf8');
  await writeFile(join(src, 'sub', 'bar.mts'), 'export const flag: boolean = true;\n', 'utf8');

  // Generate the committed .mjs siblings with tsc itself (independent oracle).
  // Pinned tsc is 5.9.3: file-mode invocation ignores any tsconfig.json,
  // and '--ignoreConfig' does not exist there (TS5023). Run with cwd set
  // to the fixture root (no tsconfig.json) so tsc 7's TS5112 file-mode
  // rejection also cannot trigger, keeping the suite cwd-independent.
  const buildOut = join(root, 'oracle-out');
  await execFileAsync(process.execPath, [
    TSC, join(src, 'foo.mts'), join(src, 'sub', 'bar.mts'),
    '--target', 'ES2022', '--module', 'NodeNext', '--moduleResolution', 'NodeNext',
    '--strict', '--skipLibCheck', '--outDir', buildOut, '--rootDir', src,
  ], { cwd: root });
  await copyFile(join(buildOut, 'foo.mjs'), join(src, 'foo.mjs'));
  await copyFile(join(buildOut, 'sub', 'bar.mjs'), join(src, 'sub', 'bar.mjs'));

  return { root, src, buildConfig };
}

test('ts-drift gate passes when committed .mjs matches a fresh build', async (t) => {
  const { src, buildConfig } = await makeFixture(t);
  const result = await runGate(['--src', src, '--build-config', buildConfig]);
  assert.equal(result.code, 0, `expected exit 0, got ${String(result.code)}\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`);
  assert.match(result.stdout, /checked 2 pair\(s\)/);
  assert.match(result.stdout, /ts-drift: OK/);
});

test('ts-drift gate reports DIFF and exits 1 when a committed .mjs drifts', async (t) => {
  const { src, buildConfig } = await makeFixture(t);
  const fooMjs = join(src, 'foo.mjs');
  const committed = await readFile(fooMjs, 'utf8');
  await writeFile(fooMjs, `${committed}// hand-edited drift\n`, 'utf8');

  const result = await runGate(['--src', src, '--build-config', buildConfig]);
  assert.equal(result.code, 1, `expected exit 1, got ${String(result.code)}\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`);
  assert.match(result.stdout, /DIFF foo\.mjs/);
  assert.match(result.stdout, /1 diff\(s\)/);
  assert.match(result.stdout, /ts-drift: FAIL/);
});

test('ts-drift gate reports ORPHAN and exits 1 when a .mts lacks its sibling .mjs', async (t) => {
  const { src, buildConfig } = await makeFixture(t);
  await writeFile(join(src, 'lonely.mts'), 'export const lonely: number = 1;\n', 'utf8');

  const result = await runGate(['--src', src, '--build-config', buildConfig]);
  assert.equal(result.code, 1, `expected exit 1, got ${String(result.code)}\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`);
  assert.match(result.stdout, /ORPHAN lonely\.mts/);
  assert.match(result.stdout, /1 orphan\(s\)/);
});

test('ts-drift gate reports ORPHAN and exits 1 when a .mjs lacks its sibling .mts', async (t) => {
  const { src, buildConfig } = await makeFixture(t);
  await writeFile(join(src, 'lonely.mjs'), 'export const lonely = 1;\n', 'utf8');

  const result = await runGate(['--src', src, '--build-config', buildConfig]);
  assert.equal(result.code, 1, `expected exit 1, got ${String(result.code)}\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`);
  assert.match(result.stdout, /ORPHAN lonely\.mjs \(no sibling \.mts\)/);
  assert.match(result.stdout, /1 reverse-orphan\(s\)/);
  assert.match(result.stdout, /ts-drift: FAIL/);
  assert.doesNotMatch(result.stdout, /ts-drift: OK/);
});

test('ts-drift gate exits 2 with BUILD-FAILED for a broken orphan .mts when no .mts is paired', async (t) => {
  const { src, buildConfig } = await makeFixture(t);
  // Remove every sibling so no .mts is paired: only the widened
  // any-.mts build trigger compiles lonely.mts, so its syntax error
  // must be fatal (exit 2), not masked by the orphan report (exit 1).
  await rm(join(src, 'foo.mjs'), { force: true });
  await rm(join(src, 'sub', 'bar.mjs'), { force: true });
  await writeFile(join(src, 'lonely.mts'), 'export const broken: number = ;\n', 'utf8');

  const result = await runGate(['--src', src, '--build-config', buildConfig]);
  assert.equal(result.code, 2, `expected exit 2, got ${String(result.code)}\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`);
  const combined = `${result.stdout}\n${result.stderr}`;
  assert.match(combined, /BUILD-FAILED/);
  assert.match(combined, /error TS/);
  assert.match(result.stdout, /ORPHAN lonely\.mts/);
  assert.match(result.stdout, /ts-drift: FAIL \(build failed\)/);
  assert.doesNotMatch(combined, /checked \d+ pair\(s\)/);
  assert.doesNotMatch(combined, /0 diff\(s\)/);
  assert.doesNotMatch(combined, /ts-drift: OK/);
});

test('ts-drift gate exits 2 with BUILD-FAILED (never 0 diffs) when a .mts has a syntax error', async (t) => {
  const { src, buildConfig } = await makeFixture(t);
  await writeFile(join(src, 'foo.mts'), 'export const broken: number = ;\n', 'utf8');

  const result = await runGate(['--src', src, '--build-config', buildConfig]);
  assert.equal(result.code, 2, `expected exit 2, got ${String(result.code)}\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`);
  const combined = `${result.stdout}\n${result.stderr}`;
  assert.match(combined, /BUILD-FAILED/);
  assert.match(combined, /error TS/);
  assert.doesNotMatch(combined, /0 diff\(s\)/);
  assert.doesNotMatch(combined, /ts-drift: OK/);
});

test('ts-drift gate exits 2 with BUILD-FAILED (never 0 diffs) when a .mts has a type error', async (t) => {
  const { src, buildConfig } = await makeFixture(t);
  await writeFile(join(src, 'foo.mts'), 'export const broken: number = "not a number";\n', 'utf8');

  const result = await runGate(['--src', src, '--build-config', buildConfig]);
  assert.equal(result.code, 2, `expected exit 2, got ${String(result.code)}\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`);
  const combined = `${result.stdout}\n${result.stderr}`;
  assert.match(combined, /BUILD-FAILED/);
  assert.match(combined, /error TS/);
  assert.doesNotMatch(combined, /0 diff\(s\)/);
  assert.doesNotMatch(combined, /ts-drift: OK/);
});

test('ts-drift gate bounds build-failure stderr to 11 lines and keeps stdout to FAIL (build failed)', async (t) => {
  const { src, buildConfig } = await makeFixture(t);
  // Many errors on purpose: the gate must cap the forwarded tsc output
  // at 10 error lines under its BUILD-FAILED header (11 lines total).
  const broken = Array.from({ length: 15 }, (_, i) => `export const bad${String(i)}: number = "x${String(i)}";\n`).join('');
  await writeFile(join(src, 'foo.mts'), broken, 'utf8');

  const result = await runGate(['--src', src, '--build-config', buildConfig]);
  assert.equal(result.code, 2, `expected exit 2, got ${String(result.code)}\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`);
  const stderrLines = result.stderr.split(/\r?\n/).filter((line) => line.trim().length > 0);
  assert.ok(stderrLines.length <= 11, `expected stderr <= 11 lines, got ${String(stderrLines.length)}:\n${result.stderr}`);
  assert.ok(stderrLines.length >= 2, `expected BUILD-FAILED header plus tsc error lines, got:\n${result.stderr}`);
  const firstLine: string | undefined = stderrLines[0];
  if (firstLine === undefined) assert.fail('stderr first line must exist');
  assert.match(firstLine, /^BUILD-FAILED/);
  assert.match(result.stderr, /error TS/);
  assert.equal(result.stdout, 'ts-drift: FAIL (build failed)\n');
});

test('ts-drift gate exits 2 on unknown arguments', async () => {
  const result = await runGate(['--bogus']);
  assert.equal(result.code, 2);
  assert.match(result.stderr, /unknown argument/);
});
