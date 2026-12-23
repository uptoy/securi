// VPS caps pins (VPS-LIMITS-AUDIT.md F1-F7, §11 closure):
// every in-tree production ceiling on the 2048 MiB host, the Docker
// daemon draft, the compose aux caps, and the Trivy lab-only exclusion.
// Values are parsed from the tree files, not restated, so a cap edit
// without a test update fails here first.
// AK104 strengthening: the app-container cap is parsed from its real
// source of truth (the Sakura install scripts' docker create/run
// sites — Dockerfiles carry no caps and there is no production
// compose), totals are computed from per-unit MemoryMax and per-site
// --memory parses, and F4 enumerates every Sakura docker create/run
// site plus the retire-tools smoke and compose aux logging/caps.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { isRecord } from '../src/web-types.mjs';
const read = (rel) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), 'utf8');
const sakura = (name) => read(`../deploy/sakura/${name}`);
function captureAt(m, index, label) {
    const value = m[index];
    if (value === undefined)
        assert.fail(`missing capture for ${label}`);
    return value;
}
function firstCapture(m, label) {
    if (m === null)
        assert.fail(`missing capture for ${label}`);
    return captureAt(m, 1, label);
}
const memMax = (text) => Number(firstCapture(/^MemoryMax=(\d+)M$/m.exec(text), 'MemoryMax'));
const count = (text, re) => (text.match(re) ?? []).length;
// Docker sizes: 512m = 512 MiB, 1g = 1024 MiB (audit §1 preamble).
function toMiB(value, unit) {
    const n = Number(value);
    if (unit === 'g')
        return n * 1024;
    if (unit === 'k')
        return n / 1024;
    return n;
}
// Works for shell `--memory 512m`, `--memory=512m`, and the broker's
// array form `'--memory', '512m'` (callers pass quote-stripped text).
function dockerFlagMiB(block, flag) {
    const m = new RegExp(`--${flag}[=,\\s]+(\\d+(?:\\.\\d+)?)([kmg])\\b`).exec(block);
    if (m === null)
        assert.fail(`missing --${flag} cap in docker site`);
    return toMiB(captureAt(m, 1, `--${flag} cap`), captureAt(m, 2, `--${flag} unit`));
}
function dockerFlagValue(block, flag) {
    const m = new RegExp(`--${flag}[=,\\s]+(\\d+(?:\\.\\d+)?)`).exec(block);
    if (m === null)
        assert.fail(`missing --${flag} in docker site`);
    return captureAt(m, 1, `--${flag} value`);
}
// A shell docker create/run invocation, including `\`-continued lines.
function shellBlock(text, anchor, label) {
    const m = anchor.exec(text);
    assert.ok(m, `docker site not found: ${label}`);
    const lines = text.slice(m.index).split('\n');
    const firstLine = lines[0];
    if (firstLine === undefined)
        assert.fail(`docker site not found: ${label}`);
    let block = firstLine;
    for (let i = 1; i < lines.length; i++) {
        const prevLine = lines[i - 1];
        const line = lines[i];
        if (prevLine === undefined || line === undefined)
            break;
        if (!prevLine.trimEnd().endsWith('\\'))
            break;
        block += `\n${line}`;
    }
    return block;
}
// The broker's array-form create: docker(['create', ..., IMAGE], {...}).
function brokerBlock(text) {
    const m = /'create', '--interactive'/.exec(text);
    assert.ok(m, 'broker worker docker create not found');
    const end = text.indexOf('\n    ],', m.index);
    assert.ok(end > m.index, 'broker worker docker create array not terminated');
    return text.slice(m.index, end);
}
function assertDockerCaps(block, expect, label, { logging = true } = {}) {
    const text = block.replaceAll("'", '');
    assert.equal(dockerFlagMiB(text, 'memory'), expect.mem, `${label}: --memory`);
    assert.equal(dockerFlagMiB(text, 'memory-swap'), expect.swap, `${label}: --memory-swap`);
    assert.equal(dockerFlagValue(text, 'cpus'), expect.cpus, `${label}: --cpus`);
    assert.equal(dockerFlagValue(text, 'pids-limit'), expect.pids, `${label}: --pids-limit`);
    if (logging) {
        assert.match(text, /--log-driver[=,\s]+json-file/, `${label}: --log-driver`);
        assert.match(text, /--log-opt[=,\s]+max-size=10m/, `${label}: --log-opt max-size`);
        assert.match(text, /--log-opt[=,\s]+max-file=3/, `${label}: --log-opt max-file`);
    }
}
// App container cap from both production create sites; they must agree.
// make_app serves both the preview and the active app container.
function parsedAppMiB() {
    const replay = shellBlock(sakura('install-public-replay.sh'), /docker create --name/, 'make_app app/preview');
    const egress = shellBlock(sakura('install-public-egress.sh'), /docker run -d --name/, 'egress app');
    const fromReplay = dockerFlagMiB(replay.replaceAll("'", ''), 'memory');
    const fromEgress = dockerFlagMiB(egress.replaceAll("'", ''), 'memory');
    assert.equal(fromEgress, fromReplay, 'app --memory must agree across make_app and egress docker run');
    return fromReplay;
}
test('F7+F1: egress oneshot is 64M with swap and task ceilings', () => {
    const unit = sakura('securi-egress.service');
    assert.equal(memMax(unit), 64);
    assert.match(unit, /^MemorySwapMax=0$/m);
    assert.match(unit, /^TasksMax=\d+$/m);
});
test('F1: wrapper client 128M, broker 256M, both swap-off with TasksMax', () => {
    const pub = sakura('securi-public.service');
    const replay = sakura('securi-replay.service');
    assert.equal(memMax(pub), 128);
    assert.equal(memMax(replay), 256);
    for (const unit of [pub, replay]) {
        assert.match(unit, /^MemorySwapMax=0$/m);
        assert.match(unit, /^TasksMax=\d+$/m);
    }
});
test('F2: Caddy draft drop-in caps MemoryMax with swap/task ceilings', () => {
    const caddy = sakura('caddy-securi-limits.conf');
    assert.equal(memMax(caddy), 256);
    assert.match(caddy, /^MemorySwapMax=0$/m);
    assert.match(caddy, /^TasksMax=\d+$/m);
});
test('F3: daemon draft pins log rotation and shm default only', () => {
    const daemonRaw = JSON.parse(sakura('docker-daemon-limits.json'));
    if (!isRecord(daemonRaw))
        assert.fail('docker daemon limits must be an object');
    const daemon = daemonRaw;
    assert.equal(daemon['log-driver'], 'json-file');
    const daemonLogOpts = daemon['log-opts'];
    if (!isRecord(daemonLogOpts))
        assert.fail('docker daemon log-opts must be an object');
    assert.equal(daemonLogOpts['max-size'], '10m');
    assert.equal(daemonLogOpts['max-file'], '3');
    assert.equal(daemon['default-shm-size'], '64m');
    // Docker rejects unrecognised daemon.json keys; no invented defaults.
    assert.deepEqual(Object.keys(daemon).sort(), ['default-shm-size', 'log-driver', 'log-opts']);
});
test('F4: every Sakura docker create/run carries memory caps', () => {
    const sites = [
        {
            file: 'install-public-replay.sh',
            id: 'node_source helper docker create',
            anchor: /node_source=\$\(docker create/,
            mem: 512, swap: 512, cpus: '1', pids: '128',
        },
        {
            file: 'install-public-replay.sh',
            id: 'make_app docker create (preview + active app)',
            anchor: /docker create --name/,
            mem: 512, swap: 512, cpus: '1', pids: '128',
        },
        {
            file: 'install-public-egress.sh',
            id: 'egress docker run (active app)',
            anchor: /docker run -d --name/,
            mem: 512, swap: 512, cpus: '1', pids: '128',
        },
        {
            file: 'inspect-approved-tls.sh',
            id: 'TLS probe docker create',
            anchor: /docker create --log-driver/,
            mem: 512, swap: 512, cpus: '1', pids: '128',
        },
        {
            // Lab-only exception (audit §10): 1g/2g, pinned distinct from 512m.
            file: 'run-trivy-advisories.sh',
            id: 'Trivy docker run (lab-only exception)',
            anchor: /docker run -d/,
            mem: 1024, swap: 2048, cpus: '1', pids: '128',
        },
        {
            file: 'replay-broker.mjs',
            id: 'broker worker docker create (array form)',
            broker: true,
            mem: 512, swap: 512, cpus: '1', pids: '128',
        },
    ];
    assert.equal(sites.length, 6, 'enumerated Sakura docker create/run sites');
    // Sweep every .sh/.mjs file in sakura/ so an unenumerated (or
    // uncapped) create/run site cannot slip in beside this list.
    // Shell form requires a following `-` flag, which excludes prose
    // mentions such as "at docker create (never hardcoded)".
    const dir = fileURLToPath(new URL('../deploy/sakura/', import.meta.url));
    const foundCounts = {};
    for (const name of readdirSync(dir).filter((n) => n.endsWith('.sh') || n.endsWith('.mjs')).sort()) {
        const text = sakura(name);
        const shell = count(text, /docker\s+(?:create|run)\s+-/g);
        const broker = count(text, /docker\(\[\s*'create',/g);
        if (shell + broker > 0)
            foundCounts[name] = shell + broker;
    }
    const enumeratedCounts = {};
    for (const site of sites)
        enumeratedCounts[site.file] = (enumeratedCounts[site.file] ?? 0) + 1;
    assert.deepEqual(foundCounts, enumeratedCounts, 'Sakura docker create/run inventory drift');
    for (const site of sites) {
        const text = sakura(site.file);
        const block = site.broker === true ? brokerBlock(text) : shellBlock(text, site.anchor, site.id);
        assertDockerCaps(block, site, site.id);
    }
    // Retire-tools smoke (outside sakura/): same mem/memswap/cpu/pid
    // discipline. It is a --rm run with stdout captured, and the tree
    // carries no log flags on it, so the logging pin covers the Sakura
    // sites above and the compose aux services in the next test.
    const smoke = read('../deploy/cloud-run/retire-tools/smoke.sh');
    const smokeBlock = shellBlock(smoke, /docker run --rm/, 'retire-tools smoke');
    assertDockerCaps(smokeBlock, { mem: 512, swap: 512, cpus: '1', pids: '64' }, 'retire-tools smoke docker run', { logging: false });
});
test('compose aux services carry mem, cpu, pid, and log caps', () => {
    const observatory = read('../../http-observatory/docker-compose.yml');
    // Two services (website, postgres): every cap key exactly twice,
    // and no other mem/memswap value in the file.
    const observatoryCaps = [
        [/mem_limit: 512m/g, 2],
        [/memswap_limit: 512m/g, 2],
        [/cpus: "1\.0"/g, 2],
        [/pids_limit: 128/g, 2],
        [/logging:/g, 2],
        [/driver: json-file/g, 2],
        [/max-size: "10m"/g, 2],
        [/max-file: "3"/g, 2],
    ];
    for (const [re, expected] of observatoryCaps) {
        assert.equal(count(observatory, re), expected, `observatory ${String(re)}`);
    }
    assert.equal(count(observatory, /mem_limit:/g), 2, 'observatory has no other mem_limit values');
    assert.equal(count(observatory, /memswap_limit:/g), 2, 'observatory has no other memswap values');
    const webCheck = read('../../web-check/docker-compose.yml');
    // One service (web-check): every cap key exactly once, no others.
    const webCheckCaps = [
        [/mem_limit: 512m/g, 1],
        [/memswap_limit: 512m/g, 1],
        [/cpus: "1\.0"/g, 1],
        [/pids_limit: 128/g, 1],
        [/logging:/g, 1],
        [/driver: json-file/g, 1],
        [/max-size: "10m"/g, 1],
        [/max-file: "3"/g, 1],
    ];
    for (const [re, expected] of webCheckCaps) {
        assert.equal(count(webCheck, re), expected, `web-check ${String(re)}`);
    }
    assert.equal(count(webCheck, /mem_limit:/g), 1, 'web-check has no other mem_limit values');
    assert.equal(count(webCheck, /memswap_limit:/g), 1, 'web-check has no other memswap values');
});
test('70% rule: Trivy advisories is lab-only, never scheduled in production', () => {
    const script = sakura('run-trivy-advisories.sh');
    assert.match(script, /LAB-ONLY/);
    assert.match(script, /90\.9%/);
    // R21-06 technical guard: refuse while securi-public.service is active
    // (systemd hosts only), fail-closed unless SECURI_TRIVY_OVERRIDE=1;
    // the flock singleton is retained and the guard runs before it.
    assert.match(script, /systemctl is-active --quiet securi-public\.service/);
    assert.match(script, /systemctl is-active --quiet securi-replay\.service/);
    assert.match(script, /SECURI_TRIVY_OVERRIDE/);
    assert.match(script, /SECURI_TRIVY_MAINTENANCE_EVIDENCE/);
    assert.match(script, /flock -w 180 9/);
    assert.ok(script.indexOf('systemctl is-active') < script.indexOf('flock -w 180 9'), 'guard precedes flock');
    const dir = fileURLToPath(new URL('../deploy/sakura/', import.meta.url));
    const names = readdirSync(dir);
    assert.deepEqual(names.filter((n) => n.endsWith('.timer')), []);
    for (const name of names.filter((n) => n.endsWith('.service'))) {
        assert.doesNotMatch(sakura(name), /run-trivy-advisories/);
    }
});
test('F1 totals: production cap sums stay inside 2048 MiB', () => {
    // Every input is parsed from its own source file/site below; the
    // totals are computed, so changing any single cap recomputes here.
    const egress = memMax(sakura('securi-egress.service'));
    const wrapper = memMax(sakura('securi-public.service'));
    const brokerUnit = memMax(sakura('securi-replay.service'));
    const caddy = memMax(sakura('caddy-securi-limits.conf'));
    assert.equal(egress, 64);
    assert.equal(wrapper, 128);
    assert.equal(brokerUnit, 256);
    assert.equal(caddy, 256);
    // App: parsed from the install scripts (see parsedAppMiB).
    const app = parsedAppMiB();
    assert.equal(app, 512, 'app container --memory pin');
    // Preview is a second concurrent instance of the same make_app
    // site (audit scenario C: preview runs while production is up).
    const installer = sakura('install-public-replay.sh');
    assert.match(installer, /make_app "\$preview" 18790/, 'preview make_app invocation');
    assert.match(installer, /make_app "\$active" 18789/, 'active make_app invocation');
    const preview = app;
    // Detailed-diagnosis worker: parsed from the broker's create array,
    // and cross-checked against its MEMORY limit constant.
    const brokerText = sakura('replay-broker.mjs');
    const workerBlock = brokerBlock(brokerText).replaceAll("'", '');
    const worker = dockerFlagMiB(workerBlock, 'memory');
    assert.equal(worker, 512, 'replay worker --memory pin');
    assert.equal(dockerFlagMiB(workerBlock, 'memory-swap'), worker, 'replay worker runs swap-off (--memory-swap == --memory)');
    const brokerMemoryConst = Number(firstCapture(/const MEMORY = (\d+) \* 1024 \* 1024;/.exec(brokerText), 'broker MEMORY constant'));
    assert.equal(brokerMemoryConst, worker, 'broker MEMORY constant tracks worker --memory');
    assert.match(workerBlock, /size=96m/, 'worker tmpfs is 96m (distinct from TLS probe)');
    // TLS probe: parsed from its own create site, distinct from the
    // worker above. Its in-script peak guard must track the same cap.
    const tlsText = sakura('inspect-approved-tls.sh');
    const tlsBlock = shellBlock(tlsText, /docker create --log-driver/, 'TLS probe').replaceAll("'", '');
    const tlsProbe = dockerFlagMiB(tlsBlock, 'memory');
    assert.equal(tlsProbe, 512, 'TLS probe --memory pin');
    assert.equal(dockerFlagMiB(tlsBlock, 'memory-swap'), tlsProbe, 'TLS probe runs swap-off (--memory-swap == --memory)');
    assert.match(tlsBlock, /size=32m/, 'TLS probe tmpfs is 32m (distinct from worker)');
    const tlsPeakGuard = Number(firstCapture(/peakBytes>(\d+)\*1024\*1024/.exec(tlsText), 'TLS peak guard'));
    assert.equal(tlsPeakGuard, tlsProbe, 'TLS peak guard tracks TLS probe --memory');
    const steady = wrapper + app + brokerUnit + caddy;
    assert.ok(steady <= 2048, 'steady state fits 2048 MiB');
    assert.equal(steady, 1152, 'steady state: wrapper + app + broker + caddy');
    const detailed = steady + worker;
    assert.ok(detailed <= 2048, 'detailed diagnosis (worker from replay-broker.mjs) fits');
    assert.equal(detailed, 1664, 'detailed diagnosis: steady + broker worker');
    const tlsScenario = steady + tlsProbe;
    assert.ok(tlsScenario <= 2048, 'TLS probe job (probe from inspect-approved-tls.sh) fits');
    assert.equal(tlsScenario, 1664, 'TLS probe job: steady + inspect-approved-tls probe');
    const previewScenario = steady + preview;
    assert.ok(previewScenario <= 2048, 'install-time preview (second make_app instance) fits');
    assert.equal(previewScenario, 1664, 'install-time preview: steady + preview app instance');
    const boot = egress + steady;
    assert.equal(boot, 1216, 'boot transient: egress + steady');
    const bootDiagnosis = boot + worker;
    assert.ok(bootDiagnosis <= 2048, 'boot + diagnosis fits 2048 MiB');
    assert.equal(bootDiagnosis, 1728, 'boot + immediate detailed diagnosis: egress + steady + worker');
});
