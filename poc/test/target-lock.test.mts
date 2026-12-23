import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { claimTargetLock } from '../src/target-lock.mjs';
import type { TargetLockRelease } from '../src/target-lock.mjs';

test('an old release callback never removes a subsequently acquired lock', async (t) => {
  const out: string = await mkdtemp(join(tmpdir(), 'portfolio-lock-'));
  t.after(() => rm(out, { recursive: true, force: true }));
  const releaseOld: TargetLockRelease = await claimTargetLock(out);
  releaseOld();
  const releaseNew: TargetLockRelease = await claimTargetLock(out);
  releaseOld();
  assert.equal((await readdir(join(out, '.target-lock'))).length, 1);
  await assert.rejects(claimTargetLock(out, { waitMs: 0 }), /待ち時間/);
  releaseNew();
});

test('a stale unique marker can be reclaimed without removing a newer owner', async (t) => {
  const out: string = await mkdtemp(join(tmpdir(), 'portfolio-stale-lock-'));
  t.after(() => rm(out, { recursive: true, force: true }));
  const folder: string = join(out, '.target-lock');
  await mkdir(folder);
  await writeFile(join(folder, 'owner-123-' + 'a'.repeat(32)), '');
  const release: TargetLockRelease = await claimTargetLock(out, { isAlive: (pid: number): boolean => pid !== 123 });
  assert.equal((await readdir(folder)).length, 1);
  release();
});

test('a stale empty lock directory is reclaimed, a fresh one is not (R15-01)', async (t) => {
  const out: string = await mkdtemp(join(tmpdir(), 'portfolio-empty-lock-'));
  t.after(() => rm(out, { recursive: true, force: true }));
  const folder: string = join(out, '.target-lock');
  await mkdir(folder);
  // Fresh empty directory: must wait, not steal from an initializing owner.
  await assert.rejects(claimTargetLock(out, { waitMs: 0 }), /待ち時間/);
  // Backdate the directory and allow reclaim.
  const { utimes } = await import('node:fs/promises');
  const old: Date = new Date(Date.now() - 120_000);
  await utimes(folder, old, old);
  const release: TargetLockRelease = await claimTargetLock(out, { waitMs: 0 });
  assert.equal((await readdir(folder)).length, 1);
  release();
});

test('lock wait aborts promptly via signal and invalid waits are rejected (R15-02)', async (t) => {
  const out: string = await mkdtemp(join(tmpdir(), 'portfolio-abort-lock-'));
  t.after(() => rm(out, { recursive: true, force: true }));
  const held: TargetLockRelease = await claimTargetLock(out);
  const controller: AbortController = new AbortController();
  setTimeout((): void => { controller.abort(); }, 30);
  await assert.rejects(
    claimTargetLock(out, { signal: controller.signal, pollMs: 10 }),
    (err: unknown): boolean => err instanceof Error && err.name === 'AbortError',
  );
  await assert.rejects(claimTargetLock(out, { pollMs: 0 }), /不正です/);
  held();
});
