// Drift gate for .mts/.mjs sibling pairs under each source root
// (default: poc/src; bin/tools/deploy/test join as their migrations
// complete them), or the roots named by repeated --src flags.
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
// Defaults: --src poc/src (see DEFAULT_ROOTS), --build-config
// poc/tsconfig.build.json (resolved relative to this file, not the cwd).
//
// Exit codes: 0 = no drift, 1 = drift / orphan (.mts or .mjs without sibling),
// 2 = build failure or usage/environment error (fatal).
// A failed build is never reported as a clean comparison: no diff
// summary is printed and the exit code is 2, not 0 or 1.
import { execFile } from 'node:child_process';
import { access, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function stringField(error, key) {
    if (!isRecord(error))
        return undefined;
    const value = error[key];
    return typeof value === 'string' ? value : undefined;
}
function errorMessage(error) {
    const message = stringField(error, 'message');
    return message ?? String(error);
}
function exitCodeOf(error) {
    if (!isRecord(error))
        return 2;
    const value = error['exitCode'];
    return typeof value === 'number' ? value : 2;
}
const execFileAsync = promisify(execFile);
const POC_ROOT = fileURLToPath(new URL('../', import.meta.url));
const REPO_ROOT = dirname(POC_ROOT);
const DEFAULT_SRC = join(POC_ROOT, 'src');
// Roots checked when --src is not given. A tree joins this list only
// after every hand-written .mjs in it has an .mts sibling (the
// reverse-orphan rule), so each migration wave stays gate-green.
const DEFAULT_ROOTS = [
    DEFAULT_SRC,
    join(POC_ROOT, 'bin'),
    join(POC_ROOT, 'tools'),
    join(POC_ROOT, 'deploy'),
    join(POC_ROOT, 'test'),
    join(REPO_ROOT, 'scripts'),
    join(REPO_ROOT, 'tools', 'lab'),
];
const DEFAULT_BUILD_CONFIG = join(POC_ROOT, 'tsconfig.build.json');
const USAGE = `Usage: node bin/check-ts-drift.mjs [--src <dir>] [--build-config <path>]

Builds every .mts under the source tree to a temp dir via the build
config (outDir overridden) and byte-compares each generated .mjs
against its committed sibling. Prints DIFF / ORPHAN lines. A .mjs
without a .mts sibling is also an orphan and fails the gate.

Options:
  --src <dir>            Source root holding .mts/.mjs pairs; repeatable.
                         Default: poc/src (more roots join as trees migrate)
  --build-config <path>  tsconfig used for the build (default: poc/tsconfig.build.json)
  -h, --help             Show this help

Exit: 0 clean, 1 drift/orphan, 2 build failure/usage/environment error.`;
export function parseArgs(argv) {
    const opts = { src: DEFAULT_SRC, roots: [...DEFAULT_ROOTS], buildConfig: DEFAULT_BUILD_CONFIG, help: false };
    const explicitSrcs = [];
    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === undefined)
            continue;
        if (arg === '-h' || arg === '--help') {
            opts.help = true;
            continue;
        }
        const match = /^--(src|build-config)(?:=(.*))?$/.exec(arg);
        if (match === null)
            throw new Error(`unknown argument: ${arg}`);
        const flag = match[1];
        const inlineValue = match[2];
        let value;
        if (inlineValue !== undefined) {
            value = inlineValue;
        }
        else {
            i += 1;
            value = argv[i];
        }
        if (value === undefined || value === '')
            throw new Error(`missing value for --${flag ?? ''}`);
        if (flag === 'src')
            explicitSrcs.push(resolve(process.cwd(), value));
        else
            opts.buildConfig = resolve(process.cwd(), value);
    }
    const firstSrc = explicitSrcs[0];
    if (explicitSrcs.length > 0 && firstSrc !== undefined) {
        opts.roots = explicitSrcs;
        opts.src = firstSrc;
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
            if (entry.isDirectory())
                await walk(full);
            else if (entry.isFile() && entry.name.endsWith(extension))
                found.push(full);
        }
    }
    await walk(srcRoot);
    return found.sort();
}
// Fixture data under a root's fixtures/ directory is hand-written test
// data (scan targets, intentional violations), not source pairs.
function isFixturePath(srcRoot, file) {
    return relative(srcRoot, file).split(sep)[0] === 'fixtures';
}
// Declaration-only (.d.mts) files emit no .mjs, so they are not pairs.
async function findMtsFiles(srcRoot) {
    const files = await findFilesByExtension(srcRoot, '.mts');
    return files.filter((file) => !file.endsWith('.d.mts') && !isFixturePath(srcRoot, file));
}
async function findMjsFiles(srcRoot) {
    const files = await findFilesByExtension(srcRoot, '.mjs');
    return files.filter((file) => !isFixturePath(srcRoot, file));
}
function toDisplayPath(srcRoot, fullPath) {
    return relative(srcRoot, fullPath).split(sep).join('/');
}
function firstLines(text, maxLines = 10) {
    return (text ?? '')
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
            if (info.isFile())
                return candidate;
        }
        catch { /* try next candidate */ }
    }
    return null;
}
// Run tsc against a temp tsconfig that extends the build config and
// redirects output to tempOutDir. Returns { code, stdout, stderr }.
async function buildToTemp({ buildConfigPath, srcRoot, tempDir }) {
    const tempOutDir = join(tempDir, 'out');
    const tempConfigPath = join(tempDir, 'tsconfig.drift.json');
    // rootDir is the build config's directory (the common ancestor of
    // every root), not srcRoot: roots import across trees (bin -> src),
    // and a per-root rootDir fails those programs with TS6059. Emitted
    // paths are therefore buildRoot-relative (see checkDrift).
    const buildRoot = dirname(buildConfigPath);
    const tempConfig = {
        extends: buildConfigPath,
        compilerOptions: {
            outDir: tempOutDir,
            rootDir: buildRoot,
            noEmit: false,
        },
        include: [join(srcRoot, '**/*.mts')],
        exclude: ['node_modules'],
    };
    await writeFile(tempConfigPath, `${JSON.stringify(tempConfig, null, 2)}\n`, 'utf8');
    const tscPath = await locateTsc(buildConfigPath);
    const command = tscPath !== null ? process.execPath : 'tsc';
    const args = tscPath !== null ? [tscPath, '-p', tempConfigPath] : ['-p', tempConfigPath];
    try {
        const { stdout, stderr } = await execFileAsync(command, args, { encoding: 'utf8' });
        return { code: 0, stdout, stderr, tempOutDir };
    }
    catch (error) {
        const codeValue = isRecord(error) ? error['code'] : undefined;
        return {
            code: typeof codeValue === 'number' ? codeValue : 1,
            stdout: stringField(error, 'stdout') ?? '',
            stderr: stringField(error, 'stderr') ?? errorMessage(error),
            tempOutDir,
        };
    }
}
export async function checkDrift({ srcRoot, buildConfigPath, tempDir }) {
    let srcInfo;
    try {
        srcInfo = await stat(srcRoot);
    }
    catch {
        throw Object.assign(new Error(`source root not found: ${srcRoot}`), { exitCode: 2 });
    }
    if (!srcInfo.isDirectory()) {
        throw Object.assign(new Error(`source root is not a directory: ${srcRoot}`), { exitCode: 2 });
    }
    try {
        await access(buildConfigPath);
    }
    catch {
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
        }
        catch {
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
        }
        catch {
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
        }
        else {
            for (const { mtsPath, siblingMjs } of pairs) {
                const relMts = relative(dirname(buildConfigPath), mtsPath);
                const generatedMjs = join(build.tempOutDir, relMts.replace(/\.mts$/, '.mjs'));
                let generated;
                try {
                    generated = await readFile(generatedMjs);
                }
                catch {
                    diffs.push({ mtsPath, siblingMjs, reason: 'build produced no output' });
                    continue;
                }
                const committed = await readFile(siblingMjs);
                if (!generated.equals(committed))
                    diffs.push({ mtsPath, siblingMjs });
            }
        }
    }
    return { checked: pairs.length, orphans, reverseOrphans, diffs, buildError };
}
async function main(argv) {
    let opts;
    try {
        opts = parseArgs(argv);
    }
    catch (error) {
        console.error(`check-ts-drift: ${errorMessage(error)}\n\n${USAGE}`);
        return 2;
    }
    if (opts.help) {
        console.log(USAGE);
        return 0;
    }
    // Display paths relative to the poc root once several roots are in
    // play; a single root keeps today's root-relative lines identical.
    const display = (root, fullPath) => toDisplayPath(opts.roots.length > 1 ? POC_ROOT : root, fullPath);
    let tempDir;
    try {
        tempDir = await mkdtemp(join(tmpdir(), 'ts-drift-'));
        const runs = [];
        for (const root of opts.roots) {
            // Roots outside poc/ belong to the repo-root build config (its
            // rootDir is the repo root); an explicit --build-config wins.
            const buildConfigPath = opts.buildConfig === DEFAULT_BUILD_CONFIG && !root.startsWith(POC_ROOT)
                ? join(REPO_ROOT, 'tsconfig.build.json')
                : opts.buildConfig;
            const result = await checkDrift({
                srcRoot: root,
                buildConfigPath,
                tempDir,
            });
            runs.push({ root, ...result });
        }
        const buildFailure = runs.find((run) => run.buildError !== null);
        if (buildFailure !== undefined && buildFailure.buildError !== null) {
            const buildError = buildFailure.buildError;
            // Fatal (exit 2): the comparison never ran for that root, so
            // printing a "checked N, 0 diff(s)" summary would be a vacuous
            // pass.
            console.error('BUILD-FAILED: tsc -p <build-config> (outDir overridden) exited non-zero; drift comparison skipped');
            const errorLines = [...firstLines(buildError.stdout), ...firstLines(buildError.stderr)]
                .slice(0, 10);
            if (errorLines.length > 0) {
                for (const line of errorLines)
                    console.error(line);
            }
            else {
                console.error('BUILD-FAILED: no tsc output captured');
            }
            for (const run of runs) {
                for (const mtsPath of run.orphans) {
                    console.log(`ORPHAN ${display(run.root, mtsPath)} (no sibling .mjs)`);
                }
                for (const mjsPath of run.reverseOrphans) {
                    console.log(`ORPHAN ${display(run.root, mjsPath)} (no sibling .mts)`);
                }
            }
            console.log('ts-drift: FAIL (build failed)');
            return 2;
        }
        let checked = 0;
        let diffCount = 0;
        let orphanCount = 0;
        let reverseOrphanCount = 0;
        for (const run of runs) {
            checked += run.checked;
            diffCount += run.diffs.length;
            orphanCount += run.orphans.length;
            reverseOrphanCount += run.reverseOrphans.length;
            for (const mtsPath of run.orphans) {
                console.log(`ORPHAN ${display(run.root, mtsPath)} (no sibling .mjs)`);
            }
            for (const mjsPath of run.reverseOrphans) {
                console.log(`ORPHAN ${display(run.root, mjsPath)} (no sibling .mts)`);
            }
            for (const diff of run.diffs) {
                const suffix = diff.reason !== undefined ? ` (${diff.reason})` : '';
                console.log(`DIFF ${display(run.root, diff.siblingMjs)}${suffix}`);
            }
        }
        console.log(`ts-drift: checked ${String(checked)} pair(s), ${String(diffCount)} diff(s), ${String(orphanCount)} orphan(s), ${String(reverseOrphanCount)} reverse-orphan(s)`);
        if (diffCount > 0 || orphanCount > 0 || reverseOrphanCount > 0) {
            console.log('ts-drift: FAIL');
            return 1;
        }
        console.log('ts-drift: OK');
        return 0;
    }
    catch (error) {
        console.error(`check-ts-drift: ${errorMessage(error)}`);
        return exitCodeOf(error);
    }
    finally {
        if (tempDir !== undefined)
            await rm(tempDir, { recursive: true, force: true }).catch(() => { });
    }
}
const scriptArg = process.argv[1];
const invokedAsScript = scriptArg !== undefined
    && resolve(scriptArg) === fileURLToPath(import.meta.url);
if (invokedAsScript) {
    const code = await main(process.argv.slice(2));
    process.exitCode = code;
}
