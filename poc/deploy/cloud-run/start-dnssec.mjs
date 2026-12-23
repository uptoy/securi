import { spawn } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { createConnection, isIP } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
const PLATFORM_DNS = '/etc/resolv.conf';
const RESOLVER_IP = '127.0.0.1';
const RESOLVER_PORT = 15353;
const RESOLVER_ENV = { PATH: '/usr/sbin:/usr/bin:/sbin:/bin', LANG: 'C' };
const children = new Set();
let stopping = false;
const isStopping = () => stopping;
async function writeConfig() {
    const mode = process.env['PORTFOLIO_DNSSEC_RESOLUTION'] ?? 'platform';
    if (mode !== 'platform' && mode !== 'recursive')
        throw new Error('Unknown DNS resolution mode.');
    const resolvConf = await readFile(PLATFORM_DNS, 'utf8');
    const addresses = [...new Set([...resolvConf.matchAll(/^\s*nameserver[ \t]+([^\s#;]+)/gm)].map(match => match[1]).filter((address) => address !== undefined && isIP(address) !== 0))];
    let resolverConfig;
    if (mode === 'recursive') {
        resolverConfig = [
            'include: "/app/dnssec/unbound-recursive.conf"',
            'server:',
            ...addresses.filter(address => isIP(address) === 4).map(address => `    do-not-query-address: ${address}/32`),
        ];
    }
    else {
        if (!addresses.length)
            throw new Error('Platform DNS nameservers are missing.');
        resolverConfig = [
            'server:',
            '    do-not-query-localhost: no',
            'forward-zone:',
            '    name: "."',
            '    forward-first: no',
            ...addresses.slice(0, 3).map(address => `    forward-addr: ${address}@53`),
        ];
    }
    const directory = await mkdtemp(join(tmpdir(), 'portfolio-unbound-'));
    const file = join(directory, 'unbound.conf');
    await writeFile(file, [
        'include: "/app/dnssec/unbound-portfolio.conf"',
        ...resolverConfig,
        '',
    ].join('\n'), { flag: 'wx', mode: 0o600 });
    return file;
}
function stop(code) {
    if (stopping)
        return;
    stopping = true;
    process.exitCode = code;
    for (const child of children)
        child.kill('SIGTERM');
    setTimeout(() => {
        for (const child of children)
            child.kill('SIGKILL');
    }, 3000).unref();
}
function start(command, args, options) {
    const child = spawn(command, args, options);
    children.add(child);
    const finished = () => {
        children.delete(child);
        if (!stopping) {
            console.error('Portfolio service process stopped.');
            stop(1);
        }
    };
    child.once('error', finished);
    child.once('exit', finished);
}
function listening() {
    return new Promise(resolve => {
        const connection = createConnection({ host: RESOLVER_IP, port: RESOLVER_PORT });
        const finish = (connected) => {
            connection.destroy();
            resolve(connected);
        };
        connection.once('connect', () => { finish(true); });
        connection.once('error', () => { finish(false); });
        connection.setTimeout(100, () => { finish(false); });
    });
}
async function waitForResolver() {
    for (let attempt = 0; attempt < 40 && !stopping; attempt += 1) {
        if (await listening())
            return;
        await delay(50);
    }
    throw new Error('Local DNS validator did not start.');
}
process.once('SIGTERM', () => { stop(0); });
process.once('SIGINT', () => { stop(0); });
try {
    const config = await writeConfig();
    if (!isStopping()) {
        start('/usr/sbin/unbound', ['-d', '-c', config], { env: RESOLVER_ENV, stdio: ['ignore', 'ignore', 'inherit'] });
        await waitForResolver();
        if (!isStopping())
            start(process.execPath, ['/app/bin/portfolio.mjs'], { stdio: 'inherit' });
    }
}
catch {
    if (!isStopping()) {
        console.error('Portfolio DNS validator could not start.');
        stop(1);
    }
}
