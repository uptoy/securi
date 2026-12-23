#!/usr/bin/env node
import { spawn, type ChildProcess } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { chmod, lstat, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import type { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { TRIVY_IMAGE, TRIVY_INPUT, trivyEvidence } from './trivy-config-evidence.mjs';

const ROOT: string = fileURLToPath(new URL('..', import.meta.url));
const MAX_OUTPUT_BYTES: number = 256 * 1024;
const PATH: string = '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin';
const CRYPTO_IMAGE: string = 'portfolio-crypto-tools:local';
const RETIRE_IMAGE: string = 'portfolio-retire-tools:local';
type CryptoEngine = 'ocsp-offline' | 'crl-offline';
const CRYPTO_TOOLS: ReadonlyMap<string, string> = new Map<string, string>([
  ['ocsp-offline', '/usr/local/bin/verify-ocsp-offline'],
  ['crl-offline', '/usr/local/bin/verify-crl-offline'],
]);
const CRYPTO_PATHS: readonly string[] = ['leaf.pem', 'issuer.pem', 'trusted-roots.pem', 'response.der'];
const READ_CONTAINER_METRICS: readonly string[] = [
  'duration=$(($(date +%s%N) - start))',
  'peak=$(cat /sys/fs/cgroup/memory.peak 2>/dev/null) || peak=unavailable',
  'limit=$(cat /sys/fs/cgroup/memory.max 2>/dev/null) || limit=unavailable',
  "cpu=$(awk '$1 == \"usage_usec\" { print $2; exit }' /sys/fs/cgroup/cpu.stat 2>/dev/null) || cpu=unavailable",
];
const CRYPTO_MEASURE: string = [
  'code=0',
  'start=$(date +%s%N)',
  'verdict=$("$@") || code=$?',
  ...READ_CONTAINER_METRICS,
  'printf "securi-crypto %s %s %s %s %s %s\\n" "$verdict" "$code" "$duration" "$peak" "$limit" "${cpu:-unavailable}"',
  'exit "$code"',
].join('\n');
const RETIRE_MEASURE: string = [
  'code=0',
  'start=$(date +%s%N)',
  '/usr/local/bin/node /securi/poc/bin/engine-retire.mjs "$@" || code=$?',
  ...READ_CONTAINER_METRICS,
  'printf "securi-retire %s %s %s %s\\n" "$duration" "$peak" "$limit" "${cpu:-unavailable}" >&2',
  'exit "$code"',
].join('\n');

type EngineKind = 'retire' | 'release-feeds' | 'tls-archive' | 'offline-report' | 'trivy-config' | CryptoEngine;
type TimingProvider = 'bsd-time' | 'gnu-time';

interface EngineImage {
  id: string;
  platform: string;
}

interface CommandSpec {
  program: string;
  args: string[];
  timeoutMs: number;
  containerName?: string | undefined;
  crypto?: boolean | undefined;
  retire?: boolean | undefined;
  trivyConfig?: boolean | undefined;
  success?: readonly number[] | undefined;
  engine?: CryptoEngine | undefined;
  image?: string | undefined;
  inputSha256?: string | undefined;
}

type WrappedCommand = { program: string; args: string[]; provider?: TimingProvider | undefined };

interface EnginePlan {
  engine: EngineKind;
  command: (round: number, cryptoImage: EngineImage | undefined, retireImage: EngineImage | undefined) => CommandSpec;
}

interface EngineEntry {
  engine?: unknown;
  files?: unknown;
  directory?: unknown;
  sha256?: unknown;
  tlsRun?: unknown;
  asOf?: unknown;
  leaf?: unknown;
  issuer?: unknown;
  roots?: unknown;
  response?: unknown;
  report?: unknown;
  approvedFixture?: unknown;
  dockerfile?: unknown;
}

interface CloudRunAssumptions {
  billedSecondsPerDiagnosis?: unknown;
  diagnoses?: unknown;
  vCpu?: unknown;
  memoryGiB?: unknown;
  requestsPerDiagnosis?: unknown;
  cpuUsdPerSecond?: unknown;
  memoryUsdPerGiBSecond?: unknown;
  requestsUsdPerMillion?: unknown;
  usdToJpy?: unknown;
}

interface CloudRunEstimate {
  cpuSeconds: number;
  memoryGiBSeconds: number;
  requests: number;
  cpuUsd: number;
  memoryUsd: number;
  requestsUsd: number;
  totalUsd: number;
  totalJpy: number;
  scope: string;
}

interface Manifest {
  engines?: unknown;
  rounds?: unknown;
  cloudRun?: CloudRunAssumptions | undefined;
}

interface LocalInputOptions {
  directory?: boolean | undefined;
  bytes?: number | undefined;
}

interface TimingResult {
  source: TimingProvider | undefined;
  userCpuMs: number;
  systemCpuMs: number;
  peakRssBytes: number;
}

interface ContainerResources {
  source: string;
  wallMs: number;
  cpuUsageMicroseconds: number | null;
  peakMemoryBytes: number | null;
  memoryLimitBytes: number | null;
}

interface CryptoEvidence {
  certificateStatus: string;
  image: string | undefined;
  containerResources: ContainerResources;
}

interface RetireToolEvidence {
  kind: string;
  inputs: number;
  detectedInputs: number;
  confirmedMatches: number;
  candidateMatches: number;
  indeterminateMatches: number;
  uniqueCveIds: number;
}

interface RetireEvidence {
  image: string | undefined;
  containerResources: ContainerResources;
  toolEvidence: RetireToolEvidence;
}

interface ProcessOutcome {
  outcome: 'completed' | 'failed';
  reason?: string | undefined;
  exitCode: number | null;
  signal: string | null;
  wallMs: number;
  resources?: TimingResult | null | undefined;
  toolEvidence?: unknown;
  certificateStatus?: string | undefined;
  image?: string | undefined;
  containerResources?: ContainerResources | undefined;
  stdout?: string | undefined;
}

interface EngineResult extends ProcessOutcome {
  engine: EngineKind;
  case: number;
  round: number;
}

interface RunProcessOptions {
  measure?: boolean | undefined;
  captureOutput?: boolean | undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validateKeys<T>(record: unknown, allowed: readonly (keyof T & string)[], label: string): asserts record is T {
  const allowedKeys: readonly string[] = allowed;
  if (typeof record !== 'object' || record === null || Array.isArray(record)
      || Object.keys(record).some((key: string): boolean => !allowedKeys.includes(key))) throw new Error(`${label}: invalid fields.`);
}

function number(value: unknown, name: string, maximum: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > maximum) throw new Error(`Invalid ${name}.`);
  return value;
}

export function estimateCloudRun({ billedSecondsPerDiagnosis, diagnoses, vCpu, memoryGiB, requestsPerDiagnosis,
  cpuUsdPerSecond, memoryUsdPerGiBSecond, requestsUsdPerMillion, usdToJpy }: CloudRunAssumptions = {}): CloudRunEstimate {
  const seconds: number = number(billedSecondsPerDiagnosis, 'billedSecondsPerDiagnosis', 3600);
  const runs: number = number(diagnoses, 'diagnoses', 1_000_000_000);
  const requests: number = number(requestsPerDiagnosis, 'requestsPerDiagnosis', 1000) * runs;
  if (!Number.isInteger(runs) || !Number.isInteger(requestsPerDiagnosis)) throw new Error('Diagnosis and request counts must be integers.');
  const cpuSeconds: number = seconds * runs * number(vCpu, 'vCpu', 32);
  const memoryGiBSeconds: number = seconds * runs * number(memoryGiB, 'memoryGiB', 128);
  const cpuUsd: number = cpuSeconds * number(cpuUsdPerSecond, 'cpuUsdPerSecond', 1);
  const memoryUsd: number = memoryGiBSeconds * number(memoryUsdPerGiBSecond, 'memoryUsdPerGiBSecond', 1);
  const requestsUsd: number = requests / 1_000_000 * number(requestsUsdPerMillion, 'requestsUsdPerMillion', 1000);
  const totalUsd: number = cpuUsd + memoryUsd + requestsUsd;
  return {
    cpuSeconds, memoryGiBSeconds, requests, cpuUsd, memoryUsd, requestsUsd, totalUsd,
    totalJpy: totalUsd * number(usdToJpy, 'usdToJpy', 1000),
    scope: 'caller-supplied Cloud Run billing assumptions before free tier. Excludes startup overhead beyond the stipulated duration, egress, registry, tax and retries.',
  };
}

function sha256(value: unknown): string {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) throw new Error('A recorded lowercase SHA-256 is required.');
  return value;
}

async function localInput(location: unknown, base: string, { directory = false, bytes = 16 * 1024 * 1024 }: LocalInputOptions = {}): Promise<string> {
  if (typeof location !== 'string' || location.length === 0 || location.length > 2048 || /[\p{C}]/u.test(location)) {
    throw new Error('Expected a local input path.');
  }
  const path: string = resolve(base, location);
  const info = await lstat(path);
  if (directory ? !info.isDirectory() : !info.isFile() || info.size === 0 || info.size > bytes) {
    throw new Error('Expected a regular local input of the requested type and size.');
  }
  return path;
}

function nodeTool(script: string, args: readonly string[], timeoutMs: number): CommandSpec {
  return { program: process.execPath, args: ['--max-old-space-size=192', join(ROOT, 'bin', script), ...args], timeoutMs };
}

function cryptoTool(engine: CryptoEngine, directory: string, image: EngineImage | undefined): CommandSpec {
  if (image === undefined) throw new Error('The locally built Linux image is required.');
  const { id, platform } = image;
  const toolPath: string | undefined = CRYPTO_TOOLS.get(engine);
  if (toolPath === undefined) throw new Error('Unsupported crypto engine.');
  const containerName: string = 'securi-' + engine + '-' + randomUUID();
  return {
    program: 'docker', containerName, timeoutMs: 18_000, crypto: true, success: [0, 1], engine, image: id,
    args: [
      'run', '--name', containerName, '--pull=never', '--rm', '--network', 'none', '--platform', platform,
      '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
      '--user', '1000:1000', '--pids-limit', '64', '--cpus', '1', '--memory', '512m', '--memory-swap', '512m',
      '--mount', `type=bind,source=${directory},target=/evidence,readonly`,
      '--entrypoint', '/bin/sh', id, '-eu', '-c', CRYPTO_MEASURE, 'crypto-profile',
      toolPath, ...CRYPTO_PATHS.map((name: string): string => '/evidence/' + name),
    ],
  };
}

function retireTool(directory: string, inputs: readonly string[], image: EngineImage | undefined): CommandSpec {
  if (image === undefined) throw new Error('The locally built Linux image is required.');
  const { id, platform } = image;
  const containerName: string = 'securi-retire-' + randomUUID();
  return {
    program: 'docker', containerName, timeoutMs: 39_000, retire: true, image: id,
    args: [
      'run', '--name', containerName, '--pull=never', '--rm', '--network', 'none', '--platform', platform,
      '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--user', '1000:1000',
      '--pids-limit', '64', '--cpus', '1', '--memory', '512m', '--memory-swap', '512m',
      '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=64m',
      '--mount', `type=bind,source=${directory},target=/evidence,readonly`,
      '--entrypoint', '/bin/sh', id, '-eu', '-c', RETIRE_MEASURE, 'retire-profile', ...inputs,
    ],
  };
}

function trivyConfig(dockerfile: string, inputSha256: string): CommandSpec {
  const containerName: string = 'securi-trivy-config-' + randomUUID();
  return {
    program: 'docker', containerName, timeoutMs: 35_000, trivyConfig: true, inputSha256,
    args: [
      'run', '--name', containerName, '--pull=never', '--rm', '--network', 'none', '--platform', 'linux/amd64',
      '--memory', '512m', '--memory-swap', '512m', '--cpus', '1', '--pids-limit', '96', '--cap-drop', 'ALL',
      '--security-opt', 'no-new-privileges', '--user', '65532:65532', '--read-only',
      '--tmpfs', '/tmp:rw,nosuid,nodev,size=64m', '-e', 'TRIVY_CACHE_DIR=/tmp/trivy',
      '--mount', `type=bind,source=${dockerfile},target=${TRIVY_INPUT},readonly`,
      TRIVY_IMAGE, 'config', '--disable-telemetry', '--skip-check-update', '--skip-version-check',
      '--misconfig-scanners', 'dockerfile', '--format', 'json', TRIVY_INPUT,
    ],
  };
}

async function prepareEntry(entry: unknown, base: string, temporary: string, index: number): Promise<EnginePlan> {
  validateKeys<EngineEntry>(entry, ['engine', 'files', 'directory', 'sha256', 'tlsRun', 'asOf', 'leaf', 'issuer',
    'roots', 'response', 'report', 'approvedFixture', 'dockerfile'], 'Engine');
  const path = (value: unknown, options?: LocalInputOptions): Promise<string> => localInput(value, base, options);
  const engineName: unknown = entry.engine;
  switch (engineName) {
    case 'retire': {
      validateKeys<EngineEntry>(entry, ['engine', 'files'], 'Retire');
      if (!Array.isArray(entry.files) || entry.files.length === 0 || entry.files.length > 16) throw new Error('Retire requires 1–16 JavaScript files.');
      const files: readonly unknown[] = entry.files;
      const directory: string = await mkdtemp(join(temporary, 'retire-'));
      await chmod(directory, 0o755);
      const inputs: string[] = await Promise.all(files.map(async (file: unknown, index: number): Promise<string> => {
        const bytes: number = 1024 * 1024;
        const input: string = await path(file, { bytes });
        const name: string = basename(input);
        if (!/^[A-Za-z0-9._-]{1,180}\.(?:js|mjs|cjs)$/.test(name)) throw new Error('Invalid JavaScript filename.');
        const contents: Buffer = await readFile(input);
        if (contents.length === 0 || contents.length > bytes) throw new Error('JavaScript input changed while reading.');
        const folder: string = String(index + 1);
        await mkdir(join(directory, folder), { mode: 0o755 });
        await writeFile(join(directory, folder, name), contents, { flag: 'wx', mode: 0o444 });
        return `/evidence/${folder}/${name}`;
      }));
      return { engine: engineName, command: (_round: number, _crypto: EngineImage | undefined, image: EngineImage | undefined): CommandSpec => retireTool(directory, inputs, image) };
    }
    case 'release-feeds': {
      validateKeys<EngineEntry>(entry, ['engine', 'directory', 'sha256'], 'Release feeds');
      const location: string = await path(entry.directory, { directory: true });
      const digest: string = sha256(entry.sha256);
      return { engine: engineName, command: (): CommandSpec => nodeTool('verify-release-feeds.mjs', [location, digest], 10_000) };
    }
    case 'tls-archive': {
      validateKeys<EngineEntry>(entry, ['engine', 'tlsRun', 'sha256', 'asOf', 'leaf'], 'TLS archive');
      const location: string = await path(entry.tlsRun, { directory: true });
      const asOf: unknown = entry.asOf;
      if (typeof asOf !== 'string'
          || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(asOf)
          || !Number.isFinite(Date.parse(asOf))) throw new Error('TLS archive requires an explicit UTC evaluation time.');
      const args: string[] = ['--tls-run', location, '--tls-sha256', sha256(entry.sha256), '--at', asOf];
      const leaf: unknown = entry.leaf;
      if (leaf !== undefined) args.push('--leaf', await path(leaf, { bytes: 256 * 1024 }));
      return { engine: engineName, command: (): CommandSpec => nodeTool('verify-tls-archive.mjs', args, 10_000) };
    }
    case 'offline-report': {
      validateKeys<EngineEntry>(entry, ['engine', 'report', 'approvedFixture', 'tlsRun', 'sha256'], 'Offline report');
      const [report, approvedFixture, tlsRun] = await Promise.all([
        path(entry.report, { bytes: 2 * 1024 * 1024 }), path(entry.approvedFixture, { bytes: 2 * 1024 * 1024 }), path(entry.tlsRun, { directory: true }),
      ]);
      const args: string[] = ['--report', report, '--approved-fixture', approvedFixture, '--tls-run', tlsRun, '--tls-sha256', sha256(entry.sha256)];
      return {
        engine: engineName,
        command: (round: number): CommandSpec => nodeTool('diagnose-offline.mjs', [...args, '--out', join(temporary, `report-${String(index)}-${String(round)}`)], 36_000),
      };
    }
    case 'trivy-config': {
      validateKeys<EngineEntry>(entry, ['engine', 'dockerfile', 'sha256'], 'Trivy config');
      const dockerfile: string = await path(entry.dockerfile, { bytes: 128 * 1024 });
      const contents: Buffer = await readFile(dockerfile);
      if (contents.length === 0 || contents.length > 128 * 1024 || contents.includes(0)) throw new Error('Invalid Dockerfile input.');
      const inputSha256: string = createHash('sha256').update(contents).digest('hex');
      if (entry.sha256 !== undefined && sha256(entry.sha256) !== inputSha256) {
        throw new Error('Trivy Dockerfile does not match its recorded SHA-256.');
      }
      const staged: string = join(temporary, `Dockerfile-${String(index)}`);
      await writeFile(staged, contents, { flag: 'wx', mode: 0o444 });
      return { engine: engineName, command: (): CommandSpec => trivyConfig(staged, inputSha256) };
    }
    case 'ocsp-offline':
    case 'crl-offline': {
      validateKeys<EngineEntry>(entry, ['engine', 'leaf', 'issuer', 'roots', 'response'], 'Certificate verification');
      const inputs: unknown[] = [entry.leaf, entry.issuer, entry.roots, entry.response];
      const limits: readonly number[] = [256 * 1024, 256 * 1024, 2 * 1024 * 1024, 16 * 1024 * 1024];
      const directory: string = await mkdtemp(join(temporary, 'evidence-'));
      await chmod(directory, 0o755);
      await Promise.all(inputs.map(async (file: unknown, part: number): Promise<void> => {
        const limit: number | undefined = limits[part];
        const evidenceName: string | undefined = CRYPTO_PATHS[part];
        if (limit === undefined || evidenceName === undefined) throw new Error('Expected public certificate or revocation evidence.');
        const contents: Buffer = await readFile(await path(file, { bytes: limit }));
        if (contents.length === 0 || contents.length > limit || contents.includes('PRIVATE KEY-----')) {
          throw new Error('Expected public certificate or revocation evidence.');
        }
        await writeFile(join(directory, evidenceName), contents, { flag: 'wx', mode: 0o444 });
      }));
      return { engine: engineName, command: (_round: number, image: EngineImage | undefined): CommandSpec => cryptoTool(engineName, directory, image) };
    }
    default:
      throw new Error('Unsupported engine. Only saved input, isolated replay and offline verification are available.');
  }
}

function timeCommand(program: string, args: string[]): { program: string; args: string[]; provider: TimingProvider } {
  if (process.platform === 'darwin') return { program: '/usr/bin/time', args: ['-lp', program, ...args], provider: 'bsd-time' };
  if (process.platform === 'linux') {
    return { program: '/usr/bin/time', args: ['-f', 'securi-profile user=%U sys=%S rssKiB=%M', program, ...args], provider: 'gnu-time' };
  }
  throw new Error('Engine profiling requires macOS or Linux.');
}

function parseTiming(output: string, provider: TimingProvider | undefined): TimingResult | null {
  const timing: readonly (string | undefined)[] | undefined = provider === 'bsd-time'
    ? [/^user (\d+(?:\.\d+)?)$/m.exec(output)?.[1], /^sys (\d+(?:\.\d+)?)$/m.exec(output)?.[1],
      /^\s*(\d+)\s+maximum resident set size$/m.exec(output)?.[1]]
    : /securi-profile user=(\d+(?:\.\d+)?) sys=(\d+(?:\.\d+)?) rssKiB=(\d+)/.exec(output)?.slice(1);
  if (timing === undefined || timing.some((value: string | undefined): boolean => value === undefined)) return null;
  const [user, system, rss] = timing.map(Number);
  if (user === undefined || system === undefined || rss === undefined) return null;
  return { source: provider, userCpuMs: Math.round(user * 1000), systemCpuMs: Math.round(system * 1000),
    peakRssBytes: rss * (provider === 'gnu-time' ? 1024 : 1) };
}

function cgroupResources(duration: string | undefined, peak: string | undefined, limit: string | undefined, cpu: string | undefined): ContainerResources | null {
  const measured = (value: string | undefined): number | null => typeof value === 'string' && /^\d+$/.test(value) && Number.isSafeInteger(Number(value)) ? Number(value) : null;
  const elapsedNs: number | null = measured(duration);
  return elapsedNs === null ? null : {
    source: 'container-cgroup-v2', wallMs: elapsedNs / 1_000_000,
    cpuUsageMicroseconds: measured(cpu), peakMemoryBytes: measured(peak), memoryLimitBytes: measured(limit),
  };
}

function cryptoEvidence(chunks: readonly Buffer[], command: CommandSpec, exitCode: number | null): CryptoEvidence | null {
  const output: string = Buffer.concat(chunks).toString('utf8').trim();
  const match: RegExpExecArray | null = /^securi-crypto (verified-good|verified-revoked|verified-not-listed|unverified) ([012]) (\d+) (\d+|max|unavailable) (\d+|max|unavailable) (\d+|unavailable)$/.exec(output);
  const positive: string = command.engine === 'ocsp-offline' ? 'verified-good' : 'verified-not-listed';
  if (match === null || exitCode === null || Number(match[2]) !== exitCode || match[1] !== [positive, 'verified-revoked', 'unverified'][exitCode]) return null;
  const [, certificateStatus, , duration, peak, limit, cpu] = match;
  const resources: ContainerResources | null = cgroupResources(duration, peak, limit, cpu);
  if (resources === null || certificateStatus === undefined) return null;
  return {
    certificateStatus, image: command.image, containerResources: resources,
  };
}

function retireEvidence(stdout: readonly Buffer[], stderr: string, image: string | undefined): RetireEvidence | null {
  const measurements: RegExpExecArray | null = /^securi-retire (\d+) (\d+|max|unavailable) (\d+|max|unavailable) (\d+|unavailable)$/m.exec(stderr);
  if (measurements === null) return null;
  const [, duration, peak, limit, cpu] = measurements;
  const resources: ContainerResources | null = cgroupResources(duration, peak, limit, cpu);
  if (resources === null) return null;
  let data: unknown;
  try {
    data = JSON.parse(Buffer.concat(stdout).toString('utf8'));
  } catch {
    return null;
  }
  if (!isRecord(data)) return null;
  if (data['engine'] !== 'retire.js' || data['version'] !== '6.1.2' || data['status'] !== 'completed') return null;
  const inputsValue: unknown = data['inputs'];
  if (!Array.isArray(inputsValue)) return null;
  const inputs: number = inputsValue.length;
  if (!Number.isInteger(inputs) || inputs < 1 || inputs > 16) return null;
  const detectedValue: unknown = data['detectedInputs'];
  if (!Array.isArray(detectedValue)) return null;
  const detectedInputs: readonly unknown[] = detectedValue;
  if (new Set(detectedInputs).size !== detectedInputs.length) return null;
  if (detectedInputs.some((input: unknown): boolean => typeof input !== 'number' || !Number.isInteger(input) || input < 1 || input > inputs)) return null;
  const parseGroup = (value: unknown): { count: number; cveIds: string[] } | null => {
    if (!Array.isArray(value) || value.length > 1024) return null;
    const rows: readonly unknown[] = value;
    const cveIds: string[] = [];
    for (const row of rows) {
      const rowCves: unknown = isRecord(row) ? row['cves'] : undefined;
      if (!Array.isArray(rowCves)) return null;
      const cveList: readonly unknown[] = rowCves;
      for (const cve of cveList) {
        if (typeof cve !== 'string' || !/^CVE-\d{4}-\d{4,10}$/.test(cve)) return null;
        cveIds.push(cve);
      }
    }
    return { count: rows.length, cveIds };
  };
  const confirmed = parseGroup(data['confirmed']);
  const candidates = parseGroup(data['candidates']);
  const indeterminate = parseGroup(data['indeterminate']);
  if (confirmed === null || candidates === null || indeterminate === null) return null;
  const cves: Set<string> = new Set<string>([...confirmed.cveIds, ...candidates.cveIds, ...indeterminate.cveIds]);
  return {
    image, containerResources: resources,
    toolEvidence: {
      kind: 'retire-js-offline', inputs, detectedInputs: detectedInputs.length,
      confirmedMatches: confirmed.count, candidateMatches: candidates.count,
      indeterminateMatches: indeterminate.count, uniqueCveIds: cves.size,
    },
  };
}

async function runProcess(command: CommandSpec, { measure = true, captureOutput = false }: RunProcessOptions = {}): Promise<ProcessOutcome> {
  const wrapped: WrappedCommand = measure ? timeCommand(command.program, command.args) : command;
  const start: number = performance.now();
  return new Promise<ProcessOutcome>((resolve) => {
    const child: ChildProcess = spawn(wrapped.program, wrapped.args, {
      cwd: ROOT, detached: true, stdio: ['ignore', 'pipe', 'pipe'],
      env: { PATH, HOME: process.env['HOME'], LANG: 'C', LC_ALL: 'C', TMPDIR: tmpdir() },
    });
    if (child.stdout === null || child.stderr === null) throw new Error('Failed to create child process pipes.');
    const stdoutStream: Readable = child.stdout;
    const stderrStream: Readable = child.stderr;
    const stderr: Buffer[] = [];
    const stdout: Buffer[] = [];
    let stdoutBytes: number = 0;
    let stderrBytes: number = 0;
    let stopReason: string | undefined;
    const stop = (reason: string): void => {
      if (stopReason !== undefined) return;
      stopReason = reason;
      if (child.pid !== undefined) {
        try { process.kill(-child.pid, 'SIGKILL'); } catch { /* The child process already exited. */ }
      }
    };
    const timeout: NodeJS.Timeout = setTimeout((): void => { stop('deadline'); }, command.timeoutMs);
    stdoutStream.on('data', (buffer: Buffer): void => {
      stdoutBytes += buffer.length;
      if (stdoutBytes + stderrBytes > MAX_OUTPUT_BYTES) stop('output-limit');
      else if (command.trivyConfig === true || command.crypto === true || command.retire === true || captureOutput) stdout.push(buffer);
    });
    stderrStream.on('data', (buffer: Buffer): void => {
      stderrBytes += buffer.length;
      if (stdoutBytes + stderrBytes > MAX_OUTPUT_BYTES) stop('output-limit');
      else stderr.push(buffer);
    });
    child.on('error', (): void => { stopReason ??= 'start-failed'; });
    child.on('close', (exitCode: number | null, signal: NodeJS.Signals | null): void => {
      clearTimeout(timeout);
      const diagnostic: string = Buffer.concat(stderr).toString('utf8');
      const trivy = command.trivyConfig === true && command.inputSha256 !== undefined
        ? trivyEvidence(stdout, command.inputSha256) : undefined;
      const crypto: CryptoEvidence | null | undefined = command.crypto === true ? cryptoEvidence(stdout, command, exitCode) : undefined;
      const retire: RetireEvidence | null | undefined = command.retire === true ? retireEvidence(stdout, diagnostic, command.image) : undefined;
      const accepted: boolean = stopReason === undefined && exitCode !== null
        && (command.success ?? [0]).includes(exitCode) && ![trivy, crypto, retire].includes(null);
      resolve({
        outcome: accepted ? 'completed' : 'failed',
        reason: stopReason ?? (accepted ? undefined : crypto?.certificateStatus === 'unverified' ? 'unverified-evidence'
          : exitCode === 0 ? 'invalid-tool-output' : 'nonzero-exit'),
        exitCode, signal,
        wallMs: Math.round((performance.now() - start) * 1000) / 1000,
        resources: measure ? parseTiming(diagnostic, wrapped.provider) : undefined,
        ...(accepted && trivy !== undefined && trivy !== null ? { toolEvidence: trivy } : {}),
        ...(crypto ?? {}),
        ...(accepted && retire !== undefined && retire !== null ? retire : {}),
        ...(captureOutput ? { stdout: Buffer.concat(stdout).toString('utf8') } : {}),
      });
    });
  });
}

async function localImage(tag: string, architectures: readonly string[]): Promise<EngineImage> {
  const image: ProcessOutcome = await runProcess({
    program: 'docker', args: ['image', 'inspect', '--format', '{{.Id}} {{.Os}} {{.Architecture}}', tag],
    timeoutMs: 3_000,
  }, { measure: false, captureOutput: true });
  const match: RegExpExecArray | null = /^(sha256:[0-9a-f]{64}) linux (amd64|arm64)$/.exec((image.stdout ?? '').trim());
  const imageId: string | undefined = match?.[1];
  const architecture: string | undefined = match?.[2];
  if (image.outcome !== 'completed' || imageId === undefined || architecture === undefined || !architectures.includes(architecture)) {
    throw new Error(`The locally built Linux image ${tag} is required.`);
  }
  return { id: imageId, platform: 'linux/' + architecture };
}

async function checkDocker(): Promise<void> {
  // The report runner uses only the local default Docker context. Clear ambient
  // Docker settings, then reject an active default context that points remotely.
  const docker: ChildProcess = spawn('docker', ['context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], {
    env: { PATH, HOME: process.env['HOME'] }, stdio: ['ignore', 'pipe', 'ignore'],
    signal: AbortSignal.timeout(3_000),
  });
  if (docker.stdout === null) throw new Error('Cannot inspect the local Docker context.');
  const dockerStdout: Readable = docker.stdout;
  let host: string = '';
  dockerStdout.setEncoding('utf8');
  dockerStdout.on('data', (chunk: string): void => {
    host += chunk;
    if (host.length > 2048) docker.kill('SIGKILL');
  });
  await new Promise<void>((resolve, reject) => {
    docker.on('error', (): void => { reject(new Error('Cannot inspect the local Docker context.')); });
    docker.on('close', (code: number | null): void => {
      if (code === 0) resolve();
      else reject(new Error('Cannot inspect the local Docker context.'));
    });
  });
  if (!/^unix:\/\/\/[\w./@ -]+\.sock$/.test(host.trim())) throw new Error('Offline replay requires a local Docker Unix socket.');
}

async function main(args: readonly string[]): Promise<void> {
  if (args.length !== 1) throw new Error('Usage: node bin/engine-profile.mjs <local benchmark manifest JSON>');
  const manifestPath: string = await localInput(args[0], process.cwd(), { bytes: 64 * 1024 });
  let manifest: unknown;
  try {
    manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  } catch {
    throw new Error('Invalid benchmark manifest JSON.');
  }
  validateKeys<Manifest>(manifest, ['engines', 'rounds', 'cloudRun'], 'Manifest');
  const rounds: unknown = manifest.rounds ?? 1;
  if (typeof rounds !== 'number' || !Number.isInteger(rounds) || rounds < 1 || rounds > 3 || !Array.isArray(manifest.engines)
      || manifest.engines.length === 0 || manifest.engines.length > 8) {
    throw new Error('Select 1–8 offline engine cases and 1–3 serial rounds.');
  }
  const engineEntries: readonly unknown[] = manifest.engines;
  const estimate: CloudRunEstimate | null = manifest.cloudRun === undefined ? null : estimateCloudRun(manifest.cloudRun);
  const temporary: string = await mkdtemp(join(tmpdir(), 'securi-engine-profile-'));
  try {
    const base: string = dirname(manifestPath);
    const plans: EnginePlan[] = await Promise.all(engineEntries.map((entry: unknown, index: number): Promise<EnginePlan> => prepareEntry(entry, base, temporary, index)));
    const cryptoNeeded: boolean = plans.some(({ engine }: EnginePlan): boolean => CRYPTO_TOOLS.has(engine));
    const retireNeeded: boolean = plans.some(({ engine }: EnginePlan): boolean => engine === 'retire');
    if (cryptoNeeded || retireNeeded || plans.some(({ engine }: EnginePlan): boolean => engine === 'offline-report' || engine === 'trivy-config')) await checkDocker();
    const cryptoImage: EngineImage | undefined = cryptoNeeded ? await localImage(CRYPTO_IMAGE, ['amd64']) : undefined;
    const retireImage: EngineImage | undefined = retireNeeded ? await localImage(RETIRE_IMAGE, ['amd64', 'arm64']) : undefined;
    const results: EngineResult[] = [];
    for (const [index, plan] of plans.entries()) {
      for (let round: number = 1; round <= rounds; round += 1) {
        const command: CommandSpec = plan.command(round, cryptoImage, retireImage);
        const result: ProcessOutcome = await runProcess(command);
        if (command.containerName !== undefined && result.outcome !== 'completed') await runProcess({
          program: 'docker', args: ['rm', '-f', command.containerName], timeoutMs: 4_000,
        }, { measure: false });
        results.push({ engine: plan.engine, case: index + 1, round, ...result });
      }
    }
    console.log(JSON.stringify({
      measuredAt: new Date().toISOString(), mode: 'serial-local-offline', results,
      resourceScope: 'Host wall clock and OS time counters. Container cgroup metrics are reported separately when available. Cloud Run billing is a separate estimate.',
      cloudRunEstimate: estimate,
    }, null, 2));
    if (results.some(({ outcome }) => outcome !== 'completed')) process.exitCode = 1;
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}

function isMainModule(): boolean {
  const entryPoint: string | undefined = process.argv[1];
  if (entryPoint === undefined) return false;
  let entryPath: string;
  try {
    entryPath = realpathSync(entryPoint);
  } catch {
    entryPath = resolve(entryPoint);
  }
  const modulePath: string = fileURLToPath(import.meta.url);
  let realModulePath: string = modulePath;
  try {
    realModulePath = realpathSync(modulePath);
  } catch {
    // Fall back to the unresolved module path when it cannot be read.
  }
  return entryPath === realModulePath;
}

if (isMainModule()) {
  main(process.argv.slice(2)).catch((error: unknown): void => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
