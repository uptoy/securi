// Drift gate for .mts/.mjs sibling pairs under poc/src.
//
// Each committed .mjs that has a .mts sibling must be byte-identical to a
// fresh build of that .mts. The build runs in a temp dir (a generated
// tsconfig extends the build config and overrides outDir/rootDir/include),
// so this script never writes to the source tree. Both orphan directions
// fail the gate: a .mts without its .mjs sibling, and a .mjs without its
// .mts sibling (which the .mts-only enumeration would never see).
//
// Usage:
//   node bin/check-ts-drift.mjs [--src <dir>] [--build-config <path>]
//
// Defaults: --src poc/src, --build-config poc/tsconfig.build.json
// (resolved relative to this file, not the cwd).
//
// Exit codes: 0 = no drift, 1 = drift / orphan (.mts or .mjs without sibling),
// 2 = build failure or usage/environment error (fatal).
// A failed build is never reported as a clean comparison: no diff
// summary is printed and the exit code is 2, not 0 or 1.
import { execFile } from 'node:child_process';
import { access, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const POC_ROOT = fileURLToPath(new URL('../', import.meta.url));
const DEFAULT_SRC = join(POC_ROOT, 'src');
const DEFAULT_BUILD_CONFIG = join(POC_ROOT, 'tsconfig.build.json');

const USAGE = `Usage: node bin/check-ts-drift.mjs [--src <dir>] [--build-config <path>]

Builds every .mts under the source tree to a temp dir via the build
config (outDir overridden) and byte-compares each generated .mjs
against its committed sibling. Prints DIFF / ORPHAN lines. A .mjs
without a .mts sibling is also an orphan and fails the gate.

Options:
  --src <dir>            Source root holding .mts/.mjs pairs (default: poc/src)
  --build-config <path>  tsconfig used for the build (default: poc/tsconfig.build.json)
  -h, --help             Show this help

Exit: 0 clean, 1 drift/orphan, 2 build failure/usage/environment error.`;

export function parseArgs(argv) {
  const opts = { src: DEFAULT_SRC, buildConfig: DEFAULT_BUILD_CONFIG, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') { opts.help = true; continue; }
    const match = /^--(src|build-config)(?:=(.*))?$/.exec(arg);
    if (!match) throw new Error(`unknown argument: ${arg}`);
    const value = match[2] ?? argv[(i += 1)];
    if (!value) throw new Error(`missing value for --${match[1]}`);
    if (match[1] === 'src') opts.src = resolve(process.cwd(), value);
    else opts.buildConfig = resolve(process.cwd(), value);
  }
  return opts;
}

async function findFilesByExtension(srcRoot, extension) {
  const found = [];
  async function walk(dir) {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) await walk(full);
      else if (entry.isFile() && entry.name.endsWith(extension)) found.push(full);
    }
  }
  await walk(srcRoot);
  return found.sort();
}

function findMtsFiles(srcRoot) {
  return findFilesByExtension(srcRoot, '.mts');
}

function findMjsFiles(srcRoot) {
  return findFilesByExtension(srcRoot, '.mjs');
}

function toDisplayPath(srcRoot, fullPath) {
  return relative(srcRoot, fullPath).split(sep).join('/');
}

function firstLines(text, maxLines = 10) {
  return String(text ?? '')
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0)
    .slice(0, maxLines);
}

async function locateTsc(buildConfigPath) {
  const candidates = [
    join(POC_ROOT, 'node_modules', 'typescript', 'bin', 'tsc'),
    join(POC_ROOT, 'node_modules', '.bin', 'tsc'),
    join(buildConfigPath, '..', 'node_modules', 'typescript', 'bin', 'tsc'),
  ];
  for (const candidate of candidates) {
    try {
      const info = await stat(candidate);
      if (info.isFile()) return candidate;
    } catch { /* try next candidate */ }
  }
  return null;
}

// Run tsc against a temp tsconfig that extends the build config and
// redirects output to tempOutDir. Returns { code, stdout, stderr }.
async function buildToTemp({ buildConfigPath, srcRoot, tempDir }) {
  const tempOutDir = join(tempDir, 'out');
  const tempConfigPath = join(tempDir, 'tsconfig.drift.json');
  const tempConfig = {
    extends: buildConfigPath,
    compilerOptions: {
      outDir: tempOutDir,
      rootDir: srcRoot,
      noEmit: false,
    },
    include: [join(srcRoot, '**/*.mts')],
    exclude: ['node_modules'],
  };
  await writeFile(tempConfigPath, `${JSON.stringify(tempConfig, null, 2)}\n`, 'utf8');

  const tscPath = await locateTsc(buildConfigPath);
  const [command, args] = tscPath
    ? [process.execPath, [tscPath, '-p', tempConfigPath]]
    : ['tsc', ['-p', tempConfigPath]];
  try {
    const { stdout, stderr } = await execFileAsync(command, args, { encoding: 'utf8' });
    return { code: 0, stdout, stderr, tempOutDir };
  } catch (error) {
    return {
      code: typeof error.code === 'number' ? error.code : 1,
      stdout: error.stdout ?? '',
      stderr: error.stderr ?? String(error.message ?? error),
      tempOutDir,
    };
  }
}

export async function checkDrift({ srcRoot, buildConfigPath, tempDir }) {
  let srcInfo;
  try {
    srcInfo = await stat(srcRoot);
  } catch {
    throw Object.assign(new Error(`source root not found: ${srcRoot}`), { exitCode: 2 });
  }
  if (!srcInfo.isDirectory()) {
    throw Object.assign(new Error(`source root is not a directory: ${srcRoot}`), { exitCode: 2 });
  }
  try {
    await access(buildConfigPath);
  } catch {
    throw Object.assign(new Error(`build config not found: ${buildConfigPath}`), { exitCode: 2 });
  }

  const mtsFiles = await findMtsFiles(srcRoot);
  const orphans = [];
  const pairs = [];
  for (const mtsPath of mtsFiles) {
    const siblingMjs = mtsPath.replace(/\.mts$/, '.mjs');
    try {
      await access(siblingMjs);
      pairs.push({ mtsPath, siblingMjs });
    } catch {
      orphans.push(mtsPath);
    }
  }

  // Reverse direction: a committed .mjs with no .mts sibling is an orphan
  // too (a hand-edited or build-orphaned .mjs the .mts scan never sees).
  const reverseOrphans = [];
  for (const mjsPath of await findMjsFiles(srcRoot)) {
    const siblingMts = mjsPath.replace(/\.mjs$/, '.mts');
    try {
      await access(siblingMts);
    } catch {
      reverseOrphans.push(mjsPath);
    }
  }

  const diffs = [];
  let buildError = null;
  // Build whenever any .mts exists, not only paired ones, so a syntax or
  // type error in an orphan .mts is also fatal (exit 2) instead of being
  // masked by the orphan report.
  if (mtsFiles.length > 0) {
    const build = await buildToTemp({ buildConfigPath, srcRoot, tempDir });
    if (build.code !== 0) {
      buildError = { code: build.code, stdout: build.stdout, stderr: build.stderr };
    } else {
      for (const { mtsPath, siblingMjs } of pairs) {
        const relMts = relative(srcRoot, mtsPath);
        const generatedMjs = join(build.tempOutDir, relMts.replace(/\.mts$/, '.mjs'));
        let generated;
        try {
          generated = await readFile(generatedMjs);
        } catch {
          diffs.push({ mtsPath, siblingMjs, reason: 'build produced no output' });
          continue;
        }
        const committed = await readFile(siblingMjs);
        if (!generated.equals(committed)) diffs.push({ mtsPath, siblingMjs });
      }
    }
  }

  return { checked: pairs.length, orphans, reverseOrphans, diffs, buildError };
}

async function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (error) {
    console.error(`check-ts-drift: ${error.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    console.log(USAGE);
    return 0;
  }

  let tempDir;
  try {
    tempDir = await mkdtemp(join(tmpdir(), 'ts-drift-'));
    const { checked, orphans, reverseOrphans, diffs, buildError } = await checkDrift({
      srcRoot: opts.src,
      buildConfigPath: opts.buildConfig,
      tempDir,
    });

    if (buildError) {
      // Fatal (exit 2): the comparison never ran, so printing a
      // "checked N, 0 diff(s)" summary would be a vacuous pass.
      console.error('BUILD-FAILED: tsc -p <build-config> (outDir overridden) exited non-zero; drift comparison skipped');
      const errorLines = [...firstLines(buildError.stdout), ...firstLines(buildError.stderr)]
        .slice(0, 10);
      if (errorLines.length > 0) {
        for (const line of errorLines) console.error(line);
      } else {
        console.error('BUILD-FAILED: no tsc output captured');
      }
      for (const mtsPath of orphans) {
        console.log(`ORPHAN ${toDisplayPath(opts.src, mtsPath)} (no sibling .mjs)`);
      }
      for (const mjsPath of reverseOrphans) {
        console.log(`ORPHAN ${toDisplayPath(opts.src, mjsPath)} (no sibling .mts)`);
      }
      console.log('ts-drift: FAIL (build failed)');
      return 2;
    }
    for (const mtsPath of orphans) {
      console.log(`ORPHAN ${toDisplayPath(opts.src, mtsPath)} (no sibling .mjs)`);
    }
    for (const mjsPath of reverseOrphans) {
      console.log(`ORPHAN ${toDisplayPath(opts.src, mjsPath)} (no sibling .mts)`);
    }
    for (const diff of diffs) {
      const suffix = diff.reason ? ` (${diff.reason})` : '';
      console.log(`DIFF ${toDisplayPath(opts.src, diff.siblingMjs)}${suffix}`);
    }
    console.log(
      `ts-drift: checked ${checked} pair(s), ${diffs.length} diff(s), ${orphans.length} orphan(s), ${reverseOrphans.length} reverse-orphan(s)`,
    );
    if (diffs.length > 0 || orphans.length > 0 || reverseOrphans.length > 0) {
      console.log('ts-drift: FAIL');
      return 1;
    }
    console.log('ts-drift: OK');
    return 0;
  } catch (error) {
    console.error(`check-ts-drift: ${error.message}`);
    return error.exitCode ?? 2;
  } finally {
    if (tempDir) await rm(tempDir, { recursive: true, force: true }).catch(() => {});
  }
}

const invokedAsScript = process.argv[1]
  && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedAsScript) {
  const code = await main(process.argv.slice(2));
  process.exitCode = code;
}
