import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

// Binaries whose no-argument invocation only prints usage and exits 2,
// with no network or filesystem side effects.
const ENTRIES: readonly { readonly rel: string; readonly usage: string }[] = [
  { rel: '../bin/dnssec-local.mjs', usage: '使い方' },
  { rel: '../bin/verify-site-sbom.mjs', usage: 'Usage:' },
  { rel: '../src/web-reputation-feodo.mjs', usage: '使い方' },
];

interface RunResult {
  readonly code: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

function runNode(args: string[]): Promise<RunResult> {
  return new Promise<RunResult>((resolveRun, rejectRun) => {
    const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout: string = '';
    let stderr: string = '';
    child.stdout.setEncoding('utf8').on('data', (chunk: Buffer): void => { stdout += chunk.toString(); });
    child.stderr.setEncoding('utf8').on('data', (chunk: Buffer): void => { stderr += chunk.toString(); });
    child.once('error', rejectRun);
    child.once('close', (code: number | null): void => { resolveRun({ code, stdout, stderr }); });
  });
}

test('main guard fires when invoked through a symlinked path', async (t) => {
  const directory: string = await mkdtemp(join(tmpdir(), 'main-guard-'));
  t.after(() => rm(directory, { recursive: true, force: true }));

  for (const { rel, usage } of ENTRIES) {
    const entry: string = fileURLToPath(new URL(rel, import.meta.url));
    const baseName: string | undefined = entry.split('/').pop();
    assert.ok(baseName !== undefined, `${rel} entry basename`);
    const linkPath: string = join(directory, `link-${baseName}`);
    await symlink(entry, linkPath);

    const direct: RunResult = await runNode([entry]);
    assert.equal(direct.code, 2, `${rel} direct exit code`);
    assert.match(direct.stderr, new RegExp(usage), `${rel} direct usage`);

    const viaLink: RunResult = await runNode([linkPath]);
    assert.equal(viaLink.code, 2, `${rel} symlinked exit code`);
    assert.match(viaLink.stderr, new RegExp(usage), `${rel} symlinked usage`);
  }
});

test('importing a guarded module does not run its main', async () => {
  const entry: string = fileURLToPath(new URL('../bin/dnssec-local.mjs', import.meta.url));
  const result: RunResult = await runNode([
    '--input-type=module',
    '--eval',
    `await import(${JSON.stringify(entry)}); console.log('imported');`,
  ]);
  assert.equal(result.code, 0);
  assert.equal(result.stdout.trim(), 'imported');
  assert.doesNotMatch(result.stderr, /使い方/);
});
