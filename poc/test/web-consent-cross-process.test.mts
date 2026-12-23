// R09-03 regression: two real processes writing the same file ledger
// must not lose each other's change. One process revokes a seeded
// record while the other adds a newcomer, released from a common
// start barrier so both read the same generation before either
// writes. Before the file lock (withWriteLock) the later writer
// silently overwrote the earlier one (revoke resurrection or lost
// add), both exiting 0. The ledger and head files use the production
// file adapters, and each child builds its own store from its own
// file I/O objects, so only the on-disk lock can serialize them.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { access, chmod, mkdtemp, rm, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { URL, fileURLToPath, pathToFileURL } from 'node:url';
import { test } from 'node:test';

import type { CreateConsentRecordInput } from '../src/web-consent.mjs';
import { createConsentStore, createFileConsentLedgerIO, type ConsentStore } from '../src/web-consent-store.mjs';

const POC_ROOT = fileURLToPath(new URL('..', import.meta.url));
const STORE_URL = pathToFileURL(join(POC_ROOT, 'src/web-consent-store.mjs')).href;

const WINDOW: Omit<CreateConsentRecordInput, 'id' | 'targetHosts'> = {
  consentedAt: '2020-01-01T00:00:00.000Z',
  expiresAt: '2099-01-01T00:00:00.000Z',
  consenterKind: 'site-owner',
  consenterId: 'owner-1',
  ownershipVerificationMethod: 'dns-txt',
  allowedDiagnosisKinds: ['passive-check'],
};

function fileStore(ledgerFile: string, headFile: string): ConsentStore {
  return createConsentStore({
    ledger: createFileConsentLedgerIO(ledgerFile),
    headLedger: createFileConsentLedgerIO(headFile),
  });
}

interface WriterRequest {
  readonly ledgerFile: string;
  readonly headFile: string;
  readonly barrierMs: number;
  readonly body: string;
}

interface WriterResult {
  readonly code: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

function runWriter({ ledgerFile, headFile, barrierMs, body }: WriterRequest): Promise<WriterResult> {
  return new Promise<WriterResult>((resolve) => {
    const source = `
      const { createConsentStore, createFileConsentLedgerIO } = await import(${JSON.stringify(STORE_URL)});
      const store = createConsentStore({
        ledger: createFileConsentLedgerIO(${JSON.stringify(ledgerFile)}),
        headLedger: createFileConsentLedgerIO(${JSON.stringify(headFile)}),
      });
      while (Date.now() < ${String(barrierMs)}) await new Promise((r) => setTimeout(r, 2));
      ${body}
    `;
    const child = spawn(process.execPath, ['--input-type=module', '-e', source], {
      env: process.env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => { stdout += chunk.toString(); });
    child.stderr.on('data', (chunk: Buffer) => { stderr += chunk.toString(); });
    child.on('close', (code: number | null) => { resolve({ code, stdout, stderr }); });
  });
}

test('R09-03: concurrent revoke and add in two processes both survive', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'r09-xproc-'));
  await chmod(directory, 0o700);
  t.after(() => rm(directory, { recursive: true, force: true }));
  const ledgerFile = join(directory, 'consent.json');
  const headFile = join(directory, 'consent.head.json');

  const seed = fileStore(ledgerFile, headFile);
  await seed.addInput({
    ...WINDOW,
    id: 'victim',
    targetHosts: [{ host: 'example.com', includeSubdomains: false }],
  });

  const barrierMs = Date.now() + 800;
  const [addResult, revokeResult] = await Promise.all([
    runWriter({
      ledgerFile, headFile, barrierMs,
      body: `
        await store.addInput({
          ...${JSON.stringify(WINDOW)},
          id: 'newcomer',
          targetHosts: [{ host: 'example.net', includeSubdomains: false }],
        });
        console.log('added');`,
    }),
    runWriter({
      ledgerFile, headFile, barrierMs,
      body: `
        await store.revoke('victim', { revokedAt: '2026-02-01T00:00:00.000Z', revokedBy: 'operator-xproc' });
        console.log('revoked');`,
    }),
  ]);
  assert.equal(addResult.code, 0, `add writer failed: ${addResult.stderr}`);
  assert.equal(revokeResult.code, 0, `revoke writer failed: ${revokeResult.stderr}`);

  const after = fileStore(ledgerFile, headFile);
  const records = await after.listAll();
  const victim = records.find((record) => record.id === 'victim');
  const newcomer = records.find((record) => record.id === 'newcomer');
  assert.equal(victim?.status, 'revoked', 'revocation must not be resurrected by the concurrent add');
  assert.equal(victim.revokedBy, 'operator-xproc');
  assert.ok(newcomer, 'concurrent add must not be lost to the revoke overwrite');
  // The lock file is released after each mutation.
  await assert.rejects(access(`${ledgerFile}.lock`));
});

test('R09-03: a stale lock file from a crashed writer is reclaimed', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'r09-xproc-stale-'));
  await chmod(directory, 0o700);
  t.after(() => rm(directory, { recursive: true, force: true }));
  const ledgerFile = join(directory, 'consent.json');
  const headFile = join(directory, 'consent.head.json');

  const store = fileStore(ledgerFile, headFile);
  await store.addInput({
    ...WINDOW,
    id: 'victim',
    targetHosts: [{ host: 'example.com', includeSubdomains: false }],
  });
  // Simulate a crashed holder: lock file with an old mtime.
  const lockFile = `${ledgerFile}.lock`;
  await writeFile(lockFile, 'dead-pid:stale\n', { mode: 0o600 });
  const longAgo = new Date(Date.now() - 120_000);
  await utimes(lockFile, longAgo, longAgo);

  const revoked = await store.revoke('victim', { revokedAt: '2026-02-01T00:00:00.000Z' });
  assert.equal(revoked.status, 'revoked');
  await assert.rejects(access(lockFile));
});
