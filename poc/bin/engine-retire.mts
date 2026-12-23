import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { constants, realpathSync } from 'node:fs';
import { mkdir, mkdtemp, open, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { classifyRetireResults, MAX_DATA_AGE_DAYS } from '../src/web-advisories.mjs';
import { isRecord } from '../src/web-types.mjs';

const SECURI = fileURLToPath(new URL('../../', import.meta.url));
const TOOL_DIR = join(SECURI, 'tools/retire');
const MODULES = join(TOOL_DIR, 'node_modules');
const REPOSITORY_DIR = join(SECURI, 'retire.js');
const CLI = join(MODULES, 'retire/lib/cli.js');
const CLI_SHA256 = 'a3a72f80f3383c4a6226561b2eed24b0530ae57d7f2dd24d3ac54e3bb25d1f66';
const LOCK_SHA256 = '61979b5ed87dc94c6869079cca69476176559638600c3f5eb3c712b7e86c8fc6';
const REPO_RELATIVE = 'repository/jsrepository-v5.json';
const REPO_COMMIT = '432538543ac16b1ab3c1d22f89a103d50624a130';
const REPO_SHA256 = 'd715ddfe6ccdf167abcb74293a29a6d600e6292deed7fb19d1a68a90da334cd2';
const LICENSE_SHA256 = '2ff18fa9f273519cc9ebd6775b63b4c7b4925b4b91215bc9bbff43ea65d2640c';
const NOTICE_SHA256 = '5da1d2ddffe2c8286afc6d11fa6e6a0e6327ee7bc8f415771824081d81561d8e';
const VERSION = '6.1.2';
// Commit timestamp of the pinned REPO_COMMIT; the same value is recorded as
// publishedAt in poc/data/retire-projection.json (v6 projection of this commit).
// Re-pin together with REPO_COMMIT/REPO_SHA256 when the repository is refreshed.
const REPO_PUBLISHED_AT = '2026-12-11T13:17:20.000Z';
const MAX_AGE_MS = MAX_DATA_AGE_DAYS * 86_400_000;
const MAX_FILES = 16;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const VALID_EXTENSION: ReadonlySet<string> = new Set(['.js', '.mjs', '.cjs']);
const CVE = /^CVE-\d{4}-\d{4,10}$/;

const execFileAsync = promisify(execFile);
const sha256 = (data: Buffer): string => createHash('sha256').update(data).digest('hex');

export interface RetireSnapshotLike {
  readonly publishedAt?: unknown;
}

export type RetireSnapshotInput = string | RetireSnapshotLike | null | undefined;

export interface RetireSnapshotFreshness {
  readonly fresh: boolean;
  readonly status: 'fresh' | 'stale';
  readonly publishedAt: string | null;
}

// Freshness gate with no legacy exemption: a snapshot is fresh only when it
// carries a parseable publishedAt whose age is within [0, MAX_DATA_AGE_DAYS].
// Undated (legacy), unparseable, future-dated, or too-old snapshots are stale
// and callers must fail closed (review/unverified), never treat them as fresh.
// Accepts a snapshot object ({ publishedAt }) or a raw publishedAt value.
export function retireSnapshotFreshness(snapshot: RetireSnapshotInput, now: Date = new Date()): RetireSnapshotFreshness {
  const publishedAt: unknown = typeof snapshot === 'string' ? snapshot : snapshot?.publishedAt;
  const timestamp = typeof publishedAt === 'string' ? Date.parse(publishedAt) : NaN;
  const present = Number.isFinite(timestamp) && Number.isFinite(now.getTime());
  const age = present ? now.getTime() - timestamp : NaN;
  const fresh = present && age >= 0 && age <= MAX_AGE_MS;
  return Object.freeze({
    fresh,
    status: fresh ? 'fresh' : 'stale',
    publishedAt: typeof publishedAt === 'string' ? publishedAt : null,
  });
}

export function isRetireSnapshotFresh(snapshot: RetireSnapshotInput, now: Date = new Date()): boolean {
  return retireSnapshotFreshness(snapshot, now).fresh;
}

async function readBounded(path: string, maxBytes: number): Promise<Buffer> {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const metadata = await file.stat();
    if (!metadata.isFile() || !metadata.size || metadata.size > maxBytes) {
      throw new Error('Retire input must be a bounded, nonempty local regular file.');
    }
    const buffer = Buffer.alloc(metadata.size + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await file.read(buffer, offset, buffer.length - offset, offset);
      if (!bytesRead) break;
      offset += bytesRead;
    }
    if (offset !== metadata.size) throw new Error('Retire input changed while it was read.');
    return buffer.subarray(0, offset);
  } finally {
    await file.close();
  }
}

async function requireDigest(path: string, expected: string, maxBytes: number): Promise<Buffer> {
  const data = await readBounded(path, maxBytes);
  if (sha256(data) !== expected) throw new Error(`Pinned Retire input failed SHA-256 verification: ${basename(path)}.`);
  return data;
}

interface RetirePreparedInput {
  readonly input: number;
  readonly bytes: number;
  readonly sha256: string;
}

async function prepareInputs(files: readonly string[], uploadDir: string): Promise<RetirePreparedInput[]> {
  const results = await Promise.allSettled(files.map(async (file, index) => {
    if (!VALID_EXTENSION.has(extname(file)) || /^[a-z][a-z\d+.-]*:\/\//i.test(file)) {
      throw new Error('Retire accepts explicit local .js, .mjs, and .cjs filenames.');
    }
    const bytes = await readBounded(file, MAX_FILE_BYTES);
    const folder = join(uploadDir, String(index + 1));
    await mkdir(folder);
    await writeFile(join(folder, basename(file)), bytes, { flag: 'wx', mode: 0o600 });
    return { input: index + 1, bytes: bytes.length, sha256: sha256(bytes) };
  }));
  return results.map((result) => {
    if (result.status === 'rejected') throw result.reason;
    return result.value;
  });
}

type RetireGroupName = 'confirmed' | 'candidates' | 'indeterminate';

interface RetireObservation {
  readonly input: number;
  readonly component: string;
  readonly version: string;
  readonly methods: readonly string[];
  readonly cves: string[];
}

interface RetireSummary {
  detectedInputs: number[];
  confirmed: RetireObservation[];
  candidates: RetireObservation[];
  indeterminate: RetireObservation[];
  unversioned: number;
  withoutPublicCveId: number;
}

function isValidRetireFinding(value: unknown): boolean {
  if (!isRecord(value) || typeof value['component'] !== 'string') return false;
  const vulnerabilities: unknown = value['vulnerabilities'];
  return vulnerabilities === undefined
    || (Array.isArray(vulnerabilities)
      && vulnerabilities.every((item: unknown) => Boolean(item) && typeof item === 'object'));
}

function isStagedRetireRow(row: unknown, filesByPath: ReadonlyMap<string, number>): boolean {
  if (!isRecord(row)) return false;
  const file: unknown = row['file'];
  if (typeof file !== 'string' || !filesByPath.has(file)) return false;
  const results: unknown = row['results'];
  return Array.isArray(results)
    && results.every((finding: unknown) => isValidRetireFinding(finding));
}

function summarized(report: unknown, filesByPath: ReadonlyMap<string, number>): RetireSummary {
  const dataValue: unknown = isRecord(report) ? report['data'] : undefined;
  const errorsValue: unknown = isRecord(report) ? report['errors'] : undefined;
  if (!isRecord(report) || report['version'] !== VERSION || !Array.isArray(dataValue) || !Array.isArray(errorsValue)
      || errorsValue.length !== 0
      || dataValue.some((row: unknown) => !isStagedRetireRow(row, filesByPath))) {
    throw new Error('Retire.js did not produce a complete report from the staged files.');
  }
  const groups: readonly RetireGroupName[] = ['confirmed', 'candidates', 'indeterminate'];
  const summary: RetireSummary = { detectedInputs: [], confirmed: [], candidates: [], indeterminate: [], unversioned: 0, withoutPublicCveId: 0 };
  for (const [file, input] of filesByPath) {
    const rowsForFile: unknown[] = dataValue.filter((record: unknown) => isRecord(record) && record['file'] === file);
    if (rowsForFile.length !== 0) summary.detectedInputs.push(input);
    const observations = classifyRetireResults({ data: rowsForFile });
    summary.unversioned += observations.unversioned;
    summary.withoutPublicCveId += observations.unidentified;
    for (const group of groups) {
      for (const { component, version, methods, ids } of observations[group]) {
        const cves: string[] = ids.filter((id) => CVE.test(id));
        summary.withoutPublicCveId += ids.length - cves.length;
        if (cves.length !== 0) summary[group].push({ input, component, version, methods, cves });
      }
    }
  }
  return summary;
}

export interface RetireRunOptions {
  readonly publishedAt?: RetireSnapshotInput;
  readonly now?: Date;
}

export interface RetireOfflineResult extends RetireSummary {
  readonly engine: string;
  readonly version: string;
  readonly status: string;
  readonly inputs: readonly RetirePreparedInput[];
  readonly repository: {
    readonly source: string;
    readonly commit: string;
    readonly sha256: string;
    readonly publishedAt: string | null;
    readonly freshness: string;
    readonly license: string;
    readonly licenseSha256: string;
    readonly noticeSha256: string;
  };
  readonly tool: {
    readonly cliSha256: string;
    readonly lockSha256: string;
    readonly nodeNetworkDenied: boolean;
  };
}

export async function runRetireOffline(files: readonly string[], options: RetireRunOptions | null = {}): Promise<RetireOfflineResult> {
  if (files.length === 0 || files.length > MAX_FILES) {
    throw new Error(`Specify between 1 and ${String(MAX_FILES)} explicit local JavaScript files.`);
  }
  const opts: RetireRunOptions = options ?? {};
  const publishedAt: RetireSnapshotInput = 'publishedAt' in opts ? opts.publishedAt : REPO_PUBLISHED_AT;
  const freshness = retireSnapshotFreshness(publishedAt, opts.now ?? new Date());
  if (!freshness.fresh) {
    throw new Error('Retire repository snapshot is undated or outside the freshness window; refusing to run offline correlation (fail-closed).');
  }
  const [repository] = await Promise.all([
    requireDigest(join(REPOSITORY_DIR, REPO_RELATIVE), REPO_SHA256, 8 * 1024 * 1024),
    requireDigest(CLI, CLI_SHA256, 128 * 1024),
    requireDigest(join(TOOL_DIR, 'package-lock.json'), LOCK_SHA256, 128 * 1024),
    requireDigest(join(MODULES, 'retire/LICENSE.md'), LICENSE_SHA256, 32 * 1024),
    requireDigest(join(REPOSITORY_DIR, 'LICENSE.md'), LICENSE_SHA256, 32 * 1024),
    requireDigest(join(REPOSITORY_DIR, 'NOTICE.md'), NOTICE_SHA256, 32 * 1024),
  ]);

  const temporary = await mkdtemp(join(await realpath(tmpdir()), 'engine-retire-'));
  try {
    const scripts = join(temporary, 'scripts');
    const localRepo = join(temporary, 'repository.json');
    await mkdir(scripts);
    await writeFile(localRepo, repository, { flag: 'wx', mode: 0o600 });
    const inputs = await prepareInputs(files, scripts);
    const scopedRead: string[] = process.allowedNodeEnvironmentFlags.has('--allow-net')
      ? ['--permission', `--allow-fs-read=${await realpath(MODULES)}`, `--allow-fs-read=${temporary}`] : [];
    if (localRepo.includes(',')) throw new Error('Retire temporary repository path must not contain commas.');
    const { stdout } = await execFileAsync(process.execPath, [
      ...scopedRead, CLI, '--path', scripts, '--jsrepo', localRepo, '--ext', 'js,mjs,cjs',
      '--nocache', '-v', '--outputformat', 'json', '--exitwith', '0',
    ], { cwd: temporary, env: {}, timeout: 30_000, maxBuffer: 4 * 1024 * 1024 });
    const filesByPath: ReadonlyMap<string, number> = new Map(files.map((file, index) => [join(scripts, String(index + 1), basename(file)), index + 1]));
    const parsedReport: unknown = JSON.parse(stdout);
    return {
      engine: 'retire.js', version: VERSION, status: 'completed', inputs,
      repository: {
        source: `https://github.com/RetireJS/retire.js/blob/${REPO_COMMIT}/${REPO_RELATIVE}`,
        commit: REPO_COMMIT, sha256: REPO_SHA256,
        publishedAt: freshness.publishedAt, freshness: freshness.status,
        license: 'Apache-2.0', licenseSha256: LICENSE_SHA256, noticeSha256: NOTICE_SHA256,
      },
      tool: { cliSha256: CLI_SHA256, lockSha256: LOCK_SHA256, nodeNetworkDenied: scopedRead.length > 0 },
      ...summarized(parsedReport, filesByPath),
    };
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (entry === undefined || entry === '') return false;
  let entryPath: string;
  try {
    entryPath = realpathSync(entry);
  } catch {
    entryPath = resolve(entry);
  }
  const modulePath = fileURLToPath(import.meta.url);
  let realModulePath = modulePath;
  try {
    realModulePath = realpathSync(modulePath);
  } catch {
    // Fall back to the unresolved module path when it cannot be read.
  }
  return entryPath === realModulePath;
}

if (isMainModule()) {
  try {
    const result = await runRetireOffline(process.argv.slice(2));
    console.log(JSON.stringify(result, null, 2));
  } catch (error: unknown) {
    const code: unknown = isRecord(error) ? error['code'] : undefined;
    const codeLabel = typeof code === 'string' || typeof code === 'number' ? String(code) : 'unknown';
    const message = error instanceof Error ? error.message : String(error);
    console.error(code === undefined ? message : `Retire offline execution failed (${codeLabel}).`);
    process.exitCode = 1;
  }
}
