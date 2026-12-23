import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
// Binaries whose no-argument invocation only prints usage and exits 2,
// with no network or filesystem side effects.
const ENTRIES = [
    { rel: '../bin/dnssec-local.mjs', usage: '使い方' },
    { rel: '../bin/verify-site-sbom.mjs', usage: 'Usage:' },
    { rel: '../src/web-reputation-feodo.mjs', usage: '使い方' },
];
function runNode(args) {
    return new Promise((resolveRun, rejectRun) => {
        const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
        let stdout = '';
        let stderr = '';
        child.stdout.setEncoding('utf8').on('data', (chunk) => { stdout += chunk.toString(); });
        child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk.toString(); });
        child.once('error', rejectRun);
        child.once('close', (code) => { resolveRun({ code, stdout, stderr }); });
    });
}
test('main guard fires when invoked through a symlinked path', async (t) => {
    const directory = await mkdtemp(join(tmpdir(), 'main-guard-'));
    t.after(() => rm(directory, { recursive: true, force: true }));
    for (const { rel, usage } of ENTRIES) {
        const entry = fileURLToPath(new URL(rel, import.meta.url));
        const baseName = entry.split('/').pop();
        assert.ok(baseName !== undefined, `${rel} entry basename`);
        const linkPath = join(directory, `link-${baseName}`);
        await symlink(entry, linkPath);
        const direct = await runNode([entry]);
        assert.equal(direct.code, 2, `${rel} direct exit code`);
        assert.match(direct.stderr, new RegExp(usage), `${rel} direct usage`);
        const viaLink = await runNode([linkPath]);
        assert.equal(viaLink.code, 2, `${rel} symlinked exit code`);
        assert.match(viaLink.stderr, new RegExp(usage), `${rel} symlinked usage`);
    }
});
test('importing a guarded module does not run its main', async () => {
    const entry = fileURLToPath(new URL('../bin/dnssec-local.mjs', import.meta.url));
    const result = await runNode([
        '--input-type=module',
        '--eval',
        `await import(${JSON.stringify(entry)}); console.log('imported');`,
    ]);
    assert.equal(result.code, 0);
    assert.equal(result.stdout.trim(), 'imported');
    assert.doesNotMatch(result.stderr, /使い方/);
});
