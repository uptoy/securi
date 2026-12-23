#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { chmod, lstat, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TRIVY_IMAGE, TRIVY_INPUT, trivyEvidence } from './trivy-config-evidence.mjs';
const ROOT = fileURLToPath(new URL('..', import.meta.url));
const MAX_OUTPUT_BYTES = 256 * 1024;
const PATH = '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin';
const CRYPTO_IMAGE = 'portfolio-crypto-tools:local';
const RETIRE_IMAGE = 'portfolio-retire-tools:local';
const CRYPTO_TOOLS = new Map([
    ['ocsp-offline', '/usr/local/bin/verify-ocsp-offline'],
    ['crl-offline', '/usr/local/bin/verify-crl-offline'],
]);
const CRYPTO_PATHS = ['leaf.pem', 'issuer.pem', 'trusted-roots.pem', 'response.der'];
const READ_CONTAINER_METRICS = [
    'duration=$(($(date +%s%N) - start))',
    'peak=$(cat /sys/fs/cgroup/memory.peak 2>/dev/null) || peak=unavailable',
    'limit=$(cat /sys/fs/cgroup/memory.max 2>/dev/null) || limit=unavailable',
    "cpu=$(awk '$1 == \"usage_usec\" { print $2; exit }' /sys/fs/cgroup/cpu.stat 2>/dev/null) || cpu=unavailable",
];
const CRYPTO_MEASURE = [
    'code=0',
    'start=$(date +%s%N)',
    'verdict=$("$@") || code=$?',
    ...READ_CONTAINER_METRICS,
    'printf "securi-crypto %s %s %s %s %s %s\\n" "$verdict" "$code" "$duration" "$peak" "$limit" "${cpu:-unavailable}"',
    'exit "$code"',
].join('\n');
const RETIRE_MEASURE = [
    'code=0',
    'start=$(date +%s%N)',
    '/usr/local/bin/node /securi/poc/bin/engine-retire.mjs "$@" || code=$?',
    ...READ_CONTAINER_METRICS,
    'printf "securi-retire %s %s %s %s\\n" "$duration" "$peak" "$limit" "${cpu:-unavailable}" >&2',
    'exit "$code"',
].join('\n');
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function validateKeys(record, allowed, label) {
    const allowedKeys = allowed;
    if (typeof record !== 'object' || record === null || Array.isArray(record)
        || Object.keys(record).some((key) => !allowedKeys.includes(key)))
        throw new Error(`${label}: invalid fields.`);
}
function number(value, name, maximum) {
    if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > maximum)
        throw new Error(`Invalid ${name}.`);
    return value;
}
export function estimateCloudRun({ billedSecondsPerDiagnosis, diagnoses, vCpu, memoryGiB, requestsPerDiagnosis, cpuUsdPerSecond, memoryUsdPerGiBSecond, requestsUsdPerMillion, usdToJpy } = {}) {
    const seconds = number(billedSecondsPerDiagnosis, 'billedSecondsPerDiagnosis', 3600);
    const runs = number(diagnoses, 'diagnoses', 1_000_000_000);
    const requests = number(requestsPerDiagnosis, 'requestsPerDiagnosis', 1000) * runs;
    if (!Number.isInteger(runs) || !Number.isInteger(requestsPerDiagnosis))
        throw new Error('Diagnosis and request counts must be integers.');
    const cpuSeconds = seconds * runs * number(vCpu, 'vCpu', 32);
    const memoryGiBSeconds = seconds * runs * number(memoryGiB, 'memoryGiB', 128);
    const cpuUsd = cpuSeconds * number(cpuUsdPerSecond, 'cpuUsdPerSecond', 1);
    const memoryUsd = memoryGiBSeconds * number(memoryUsdPerGiBSecond, 'memoryUsdPerGiBSecond', 1);
    const requestsUsd = requests / 1_000_000 * number(requestsUsdPerMillion, 'requestsUsdPerMillion', 1000);
    const totalUsd = cpuUsd + memoryUsd + requestsUsd;
    return {
        cpuSeconds, memoryGiBSeconds, requests, cpuUsd, memoryUsd, requestsUsd, totalUsd,
        totalJpy: totalUsd * number(usdToJpy, 'usdToJpy', 1000),
        scope: 'caller-supplied Cloud Run billing assumptions before free tier. Excludes startup overhead beyond the stipulated duration, egress, registry, tax and retries.',
    };
}
function sha256(value) {
    if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value))
        throw new Error('A recorded lowercase SHA-256 is required.');
    return value;
}
async function localInput(location, base, { directory = false, bytes = 16 * 1024 * 1024 } = {}) {
    if (typeof location !== 'string' || location.length === 0 || location.length > 2048 || /[\p{C}]/u.test(location)) {
        throw new Error('Expected a local input path.');
    }
    const path = resolve(base, location);
    const info = await lstat(path);
    if (directory ? !info.isDirectory() : !info.isFile() || info.size === 0 || info.size > bytes) {
        throw new Error('Expected a regular local input of the requested type and size.');
    }
    return path;
}
function nodeTool(script, args, timeoutMs) {
    return { program: process.execPath, args: ['--max-old-space-size=192', join(ROOT, 'bin', script), ...args], timeoutMs };
}
function cryptoTool(engine, directory, image) {
    if (image === undefined)
        throw new Error('The locally built Linux image is required.');
    const { id, platform } = image;
    const toolPath = CRYPTO_TOOLS.get(engine);
    if (toolPath === undefined)
        throw new Error('Unsupported crypto engine.');
    const containerName = 'securi-' + engine + '-' + randomUUID();
    return {
        program: 'docker', containerName, timeoutMs: 18_000, crypto: true, success: [0, 1], engine, image: id,
        args: [
            'run', '--name', containerName, '--pull=never', '--rm', '--network', 'none', '--platform', platform,
            '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
            '--user', '1000:1000', '--pids-limit', '64', '--cpus', '1', '--memory', '512m', '--memory-swap', '512m',
            '--mount', `type=bind,source=${directory},target=/evidence,readonly`,
            '--entrypoint', '/bin/sh', id, '-eu', '-c', CRYPTO_MEASURE, 'crypto-profile',
            toolPath, ...CRYPTO_PATHS.map((name) => '/evidence/' + name),
        ],
    };
}
function retireTool(directory, inputs, image) {
    if (image === undefined)
        throw new Error('The locally built Linux image is required.');
    const { id, platform } = image;
    const containerName = 'securi-retire-' + randomUUID();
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
function trivyConfig(dockerfile, inputSha256) {
    const containerName = 'securi-trivy-config-' + randomUUID();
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
async function prepareEntry(entry, base, temporary, index) {
    validateKeys(entry, ['engine', 'files', 'directory', 'sha256', 'tlsRun', 'asOf', 'leaf', 'issuer',
        'roots', 'response', 'report', 'approvedFixture', 'dockerfile'], 'Engine');
    const path = (value, options) => localInput(value, base, options);
    const engineName = entry.engine;
    switch (engineName) {
        case 'retire': {
            validateKeys(entry, ['engine', 'files'], 'Retire');
            if (!Array.isArray(entry.files) || entry.files.length === 0 || entry.files.length > 16)
                throw new Error('Retire requires 1–16 JavaScript files.');
            const files = entry.files;
            const directory = await mkdtemp(join(temporary, 'retire-'));
            await chmod(directory, 0o755);
            const inputs = await Promise.all(files.map(async (file, index) => {
                const bytes = 1024 * 1024;
                const input = await path(file, { bytes });
                const name = basename(input);
                if (!/^[A-Za-z0-9._-]{1,180}\.(?:js|mjs|cjs)$/.test(name))
                    throw new Error('Invalid JavaScript filename.');
                const contents = await readFile(input);
                if (contents.length === 0 || contents.length > bytes)
                    throw new Error('JavaScript input changed while reading.');
                const folder = String(index + 1);
                await mkdir(join(directory, folder), { mode: 0o755 });
                await writeFile(join(directory, folder, name), contents, { flag: 'wx', mode: 0o444 });
                return `/evidence/${folder}/${name}`;
            }));
            return { engine: engineName, command: (_round, _crypto, image) => retireTool(directory, inputs, image) };
        }
        case 'release-feeds': {
            validateKeys(entry, ['engine', 'directory', 'sha256'], 'Release feeds');
            const location = await path(entry.directory, { directory: true });
            const digest = sha256(entry.sha256);
            return { engine: engineName, command: () => nodeTool('verify-release-feeds.mjs', [location, digest], 10_000) };
        }
        case 'tls-archive': {
            validateKeys(entry, ['engine', 'tlsRun', 'sha256', 'asOf', 'leaf'], 'TLS archive');
            const location = await path(entry.tlsRun, { directory: true });
            const asOf = entry.asOf;
            if (typeof asOf !== 'string'
                || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(asOf)
                || !Number.isFinite(Date.parse(asOf)))
                throw new Error('TLS archive requires an explicit UTC evaluation time.');
            const args = ['--tls-run', location, '--tls-sha256', sha256(entry.sha256), '--at', asOf];
            const leaf = entry.leaf;
            if (leaf !== undefined)
                args.push('--leaf', await path(leaf, { bytes: 256 * 1024 }));
            return { engine: engineName, command: () => nodeTool('verify-tls-archive.mjs', args, 10_000) };
        }
        case 'offline-report': {
            validateKeys(entry, ['engine', 'report', 'approvedFixture', 'tlsRun', 'sha256'], 'Offline report');
            const [report, approvedFixture, tlsRun] = await Promise.all([
                path(entry.report, { bytes: 2 * 1024 * 1024 }), path(entry.approvedFixture, { bytes: 2 * 1024 * 1024 }), path(entry.tlsRun, { directory: true }),
            ]);
            const args = ['--report', report, '--approved-fixture', approvedFixture, '--tls-run', tlsRun, '--tls-sha256', sha256(entry.sha256)];
            return {
                engine: engineName,
                command: (round) => nodeTool('diagnose-offline.mjs', [...args, '--out', join(temporary, `report-${String(index)}-${String(round)}`)], 36_000),
            };
        }
        case 'trivy-config': {
            validateKeys(entry, ['engine', 'dockerfile', 'sha256'], 'Trivy config');
            const dockerfile = await path(entry.dockerfile, { bytes: 128 * 1024 });
            const contents = await readFile(dockerfile);
            if (contents.length === 0 || contents.length > 128 * 1024 || contents.includes(0))
                throw new Error('Invalid Dockerfile input.');
            const inputSha256 = createHash('sha256').update(contents).digest('hex');
            if (entry.sha256 !== undefined && sha256(entry.sha256) !== inputSha256) {
                throw new Error('Trivy Dockerfile does not match its recorded SHA-256.');
            }
            const staged = join(temporary, `Dockerfile-${String(index)}`);
            await writeFile(staged, contents, { flag: 'wx', mode: 0o444 });
            return { engine: engineName, command: () => trivyConfig(staged, inputSha256) };
        }
        case 'ocsp-offline':
        case 'crl-offline': {
            validateKeys(entry, ['engine', 'leaf', 'issuer', 'roots', 'response'], 'Certificate verification');
            const inputs = [entry.leaf, entry.issuer, entry.roots, entry.response];
            const limits = [256 * 1024, 256 * 1024, 2 * 1024 * 1024, 16 * 1024 * 1024];
            const directory = await mkdtemp(join(temporary, 'evidence-'));
            await chmod(directory, 0o755);
            await Promise.all(inputs.map(async (file, part) => {
                const limit = limits[part];
                const evidenceName = CRYPTO_PATHS[part];
                if (limit === undefined || evidenceName === undefined)
                    throw new Error('Expected public certificate or revocation evidence.');
                const contents = await readFile(await path(file, { bytes: limit }));
                if (contents.length === 0 || contents.length > limit || contents.includes('PRIVATE KEY-----')) {
                    throw new Error('Expected public certificate or revocation evidence.');
                }
                await writeFile(join(directory, evidenceName), contents, { flag: 'wx', mode: 0o444 });
            }));
            return { engine: engineName, command: (_round, image) => cryptoTool(engineName, directory, image) };
        }
        default:
            throw new Error('Unsupported engine. Only saved input, isolated replay and offline verification are available.');
    }
}
function timeCommand(program, args) {
    if (process.platform === 'darwin')
        return { program: '/usr/bin/time', args: ['-lp', program, ...args], provider: 'bsd-time' };
    if (process.platform === 'linux') {
        return { program: '/usr/bin/time', args: ['-f', 'securi-profile user=%U sys=%S rssKiB=%M', program, ...args], provider: 'gnu-time' };
    }
    throw new Error('Engine profiling requires macOS or Linux.');
}
function parseTiming(output, provider) {
    const timing = provider === 'bsd-time'
        ? [/^user (\d+(?:\.\d+)?)$/m.exec(output)?.[1], /^sys (\d+(?:\.\d+)?)$/m.exec(output)?.[1],
            /^\s*(\d+)\s+maximum resident set size$/m.exec(output)?.[1]]
        : /securi-profile user=(\d+(?:\.\d+)?) sys=(\d+(?:\.\d+)?) rssKiB=(\d+)/.exec(output)?.slice(1);
    if (timing === undefined || timing.some((value) => value === undefined))
        return null;
    const [user, system, rss] = timing.map(Number);
    if (user === undefined || system === undefined || rss === undefined)
        return null;
    return { source: provider, userCpuMs: Math.round(user * 1000), systemCpuMs: Math.round(system * 1000),
        peakRssBytes: rss * (provider === 'gnu-time' ? 1024 : 1) };
}
function cgroupResources(duration, peak, limit, cpu) {
    const measured = (value) => typeof value === 'string' && /^\d+$/.test(value) && Number.isSafeInteger(Number(value)) ? Number(value) : null;
    const elapsedNs = measured(duration);
    return elapsedNs === null ? null : {
        source: 'container-cgroup-v2', wallMs: elapsedNs / 1_000_000,
        cpuUsageMicroseconds: measured(cpu), peakMemoryBytes: measured(peak), memoryLimitBytes: measured(limit),
    };
}
function cryptoEvidence(chunks, command, exitCode) {
    const output = Buffer.concat(chunks).toString('utf8').trim();
    const match = /^securi-crypto (verified-good|verified-revoked|verified-not-listed|unverified) ([012]) (\d+) (\d+|max|unavailable) (\d+|max|unavailable) (\d+|unavailable)$/.exec(output);
    const positive = command.engine === 'ocsp-offline' ? 'verified-good' : 'verified-not-listed';
    if (match === null || exitCode === null || Number(match[2]) !== exitCode || match[1] !== [positive, 'verified-revoked', 'unverified'][exitCode])
        return null;
    const [, certificateStatus, , duration, peak, limit, cpu] = match;
    const resources = cgroupResources(duration, peak, limit, cpu);
    if (resources === null || certificateStatus === undefined)
        return null;
    return {
        certificateStatus, image: command.image, containerResources: resources,
    };
}
function retireEvidence(stdout, stderr, image) {
    const measurements = /^securi-retire (\d+) (\d+|max|unavailable) (\d+|max|unavailable) (\d+|unavailable)$/m.exec(stderr);
    if (measurements === null)
        return null;
    const [, duration, peak, limit, cpu] = measurements;
    const resources = cgroupResources(duration, peak, limit, cpu);
    if (resources === null)
        return null;
    let data;
    try {
        data = JSON.parse(Buffer.concat(stdout).toString('utf8'));
    }
    catch {
        return null;
    }
    if (!isRecord(data))
        return null;
    if (data['engine'] !== 'retire.js' || data['version'] !== '6.1.2' || data['status'] !== 'completed')
        return null;
    const inputsValue = data['inputs'];
    if (!Array.isArray(inputsValue))
        return null;
    const inputs = inputsValue.length;
    if (!Number.isInteger(inputs) || inputs < 1 || inputs > 16)
        return null;
    const detectedValue = data['detectedInputs'];
    if (!Array.isArray(detectedValue))
        return null;
    const detectedInputs = detectedValue;
    if (new Set(detectedInputs).size !== detectedInputs.length)
        return null;
    if (detectedInputs.some((input) => typeof input !== 'number' || !Number.isInteger(input) || input < 1 || input > inputs))
        return null;
    const parseGroup = (value) => {
        if (!Array.isArray(value) || value.length > 1024)
            return null;
        const rows = value;
        const cveIds = [];
        for (const row of rows) {
            const rowCves = isRecord(row) ? row['cves'] : undefined;
            if (!Array.isArray(rowCves))
                return null;
            const cveList = rowCves;
            for (const cve of cveList) {
                if (typeof cve !== 'string' || !/^CVE-\d{4}-\d{4,10}$/.test(cve))
                    return null;
                cveIds.push(cve);
            }
        }
        return { count: rows.length, cveIds };
    };
    const confirmed = parseGroup(data['confirmed']);
    const candidates = parseGroup(data['candidates']);
    const indeterminate = parseGroup(data['indeterminate']);
    if (confirmed === null || candidates === null || indeterminate === null)
        return null;
    const cves = new Set([...confirmed.cveIds, ...candidates.cveIds, ...indeterminate.cveIds]);
    return {
        image, containerResources: resources,
        toolEvidence: {
            kind: 'retire-js-offline', inputs, detectedInputs: detectedInputs.length,
            confirmedMatches: confirmed.count, candidateMatches: candidates.count,
            indeterminateMatches: indeterminate.count, uniqueCveIds: cves.size,
        },
    };
}
async function runProcess(command, { measure = true, captureOutput = false } = {}) {
    const wrapped = measure ? timeCommand(command.program, command.args) : command;
    const start = performance.now();
    return new Promise((resolve) => {
        const child = spawn(wrapped.program, wrapped.args, {
            cwd: ROOT, detached: true, stdio: ['ignore', 'pipe', 'pipe'],
            env: { PATH, HOME: process.env['HOME'], LANG: 'C', LC_ALL: 'C', TMPDIR: tmpdir() },
        });
        if (child.stdout === null || child.stderr === null)
            throw new Error('Failed to create child process pipes.');
        const stdoutStream = child.stdout;
        const stderrStream = child.stderr;
        const stderr = [];
        const stdout = [];
        let stdoutBytes = 0;
        let stderrBytes = 0;
        let stopReason;
        const stop = (reason) => {
            if (stopReason !== undefined)
                return;
            stopReason = reason;
            if (child.pid !== undefined) {
                try {
                    process.kill(-child.pid, 'SIGKILL');
                }
                catch { /* The child process already exited. */ }
            }
        };
        const timeout = setTimeout(() => { stop('deadline'); }, command.timeoutMs);
        stdoutStream.on('data', (buffer) => {
            stdoutBytes += buffer.length;
            if (stdoutBytes + stderrBytes > MAX_OUTPUT_BYTES)
                stop('output-limit');
            else if (command.trivyConfig === true || command.crypto === true || command.retire === true || captureOutput)
                stdout.push(buffer);
        });
        stderrStream.on('data', (buffer) => {
            stderrBytes += buffer.length;
            if (stdoutBytes + stderrBytes > MAX_OUTPUT_BYTES)
                stop('output-limit');
            else
                stderr.push(buffer);
        });
        child.on('error', () => { stopReason ??= 'start-failed'; });
        child.on('close', (exitCode, signal) => {
            clearTimeout(timeout);
            const diagnostic = Buffer.concat(stderr).toString('utf8');
            const trivy = command.trivyConfig === true && command.inputSha256 !== undefined
                ? trivyEvidence(stdout, command.inputSha256) : undefined;
            const crypto = command.crypto === true ? cryptoEvidence(stdout, command, exitCode) : undefined;
            const retire = command.retire === true ? retireEvidence(stdout, diagnostic, command.image) : undefined;
            const accepted = stopReason === undefined && exitCode !== null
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
async function localImage(tag, architectures) {
    const image = await runProcess({
        program: 'docker', args: ['image', 'inspect', '--format', '{{.Id}} {{.Os}} {{.Architecture}}', tag],
        timeoutMs: 3_000,
    }, { measure: false, captureOutput: true });
    const match = /^(sha256:[0-9a-f]{64}) linux (amd64|arm64)$/.exec((image.stdout ?? '').trim());
    const imageId = match?.[1];
    const architecture = match?.[2];
    if (image.outcome !== 'completed' || imageId === undefined || architecture === undefined || !architectures.includes(architecture)) {
        throw new Error(`The locally built Linux image ${tag} is required.`);
    }
    return { id: imageId, platform: 'linux/' + architecture };
}
async function checkDocker() {
    // The report runner uses only the local default Docker context. Clear ambient
    // Docker settings, then reject an active default context that points remotely.
    const docker = spawn('docker', ['context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], {
        env: { PATH, HOME: process.env['HOME'] }, stdio: ['ignore', 'pipe', 'ignore'],
        signal: AbortSignal.timeout(3_000),
    });
    if (docker.stdout === null)
        throw new Error('Cannot inspect the local Docker context.');
    const dockerStdout = docker.stdout;
    let host = '';
    dockerStdout.setEncoding('utf8');
    dockerStdout.on('data', (chunk) => {
        host += chunk;
        if (host.length > 2048)
            docker.kill('SIGKILL');
    });
    await new Promise((resolve, reject) => {
        docker.on('error', () => { reject(new Error('Cannot inspect the local Docker context.')); });
        docker.on('close', (code) => {
            if (code === 0)
                resolve();
            else
                reject(new Error('Cannot inspect the local Docker context.'));
        });
    });
    if (!/^unix:\/\/\/[\w./@ -]+\.sock$/.test(host.trim()))
        throw new Error('Offline replay requires a local Docker Unix socket.');
}
async function main(args) {
    if (args.length !== 1)
        throw new Error('Usage: node bin/engine-profile.mjs <local benchmark manifest JSON>');
    const manifestPath = await localInput(args[0], process.cwd(), { bytes: 64 * 1024 });
    let manifest;
    try {
        manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
    }
    catch {
        throw new Error('Invalid benchmark manifest JSON.');
    }
    validateKeys(manifest, ['engines', 'rounds', 'cloudRun'], 'Manifest');
    const rounds = manifest.rounds ?? 1;
    if (typeof rounds !== 'number' || !Number.isInteger(rounds) || rounds < 1 || rounds > 3 || !Array.isArray(manifest.engines)
        || manifest.engines.length === 0 || manifest.engines.length > 8) {
        throw new Error('Select 1–8 offline engine cases and 1–3 serial rounds.');
    }
    const engineEntries = manifest.engines;
    const estimate = manifest.cloudRun === undefined ? null : estimateCloudRun(manifest.cloudRun);
    const temporary = await mkdtemp(join(tmpdir(), 'securi-engine-profile-'));
    try {
        const base = dirname(manifestPath);
        const plans = await Promise.all(engineEntries.map((entry, index) => prepareEntry(entry, base, temporary, index)));
        const cryptoNeeded = plans.some(({ engine }) => CRYPTO_TOOLS.has(engine));
        const retireNeeded = plans.some(({ engine }) => engine === 'retire');
        if (cryptoNeeded || retireNeeded || plans.some(({ engine }) => engine === 'offline-report' || engine === 'trivy-config'))
            await checkDocker();
        const cryptoImage = cryptoNeeded ? await localImage(CRYPTO_IMAGE, ['amd64']) : undefined;
        const retireImage = retireNeeded ? await localImage(RETIRE_IMAGE, ['amd64', 'arm64']) : undefined;
        const results = [];
        for (const [index, plan] of plans.entries()) {
            for (let round = 1; round <= rounds; round += 1) {
                const command = plan.command(round, cryptoImage, retireImage);
                const result = await runProcess(command);
                if (command.containerName !== undefined && result.outcome !== 'completed')
                    await runProcess({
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
        if (results.some(({ outcome }) => outcome !== 'completed'))
            process.exitCode = 1;
    }
    finally {
        await rm(temporary, { recursive: true, force: true });
    }
}
function isMainModule() {
    const entryPoint = process.argv[1];
    if (entryPoint === undefined)
        return false;
    let entryPath;
    try {
        entryPath = realpathSync(entryPoint);
    }
    catch {
        entryPath = resolve(entryPoint);
    }
    const modulePath = fileURLToPath(import.meta.url);
    let realModulePath = modulePath;
    try {
        realModulePath = realpathSync(modulePath);
    }
    catch {
        // Fall back to the unresolved module path when it cannot be read.
    }
    return entryPath === realModulePath;
}
if (isMainModule()) {
    main(process.argv.slice(2)).catch((error) => {
        console.error(error instanceof Error ? error.message : String(error));
        process.exitCode = 1;
    });
}
