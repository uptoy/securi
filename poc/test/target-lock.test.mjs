import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { claimTargetLock } from '../src/target-lock.mjs';

test('an old release callback never removes a subsequently acquired lock', async t => {
  const out = await mkdtemp(join(tmpdir(), 'portfolio-lock-'));
  t.after(() => rm(out, { recursive: true, force: true }));
  const releaseOld = await claimTargetLock(out);
  releaseOld();
  const releaseNew = await claimTargetLock(out);
  releaseOld();
  assert.equal((await readdir(join(out, '.target-lock'))).length, 1);
  await assert.rejects(claimTargetLock(out, { waitMs: 0 }), /待ち時間/);
  releaseNew();
});

test('a stale unique marker can be reclaimed without removing a newer owner', async t => {
  const out = await mkdtemp(join(tmpdir(), 'portfolio-stale-lock-'));
  t.after(() => rm(out, { recursive: true, force: true }));
  const folder = join(out, '.target-lock');
  await mkdir(folder);
  await writeFile(join(folder, 'owner-123-' + 'a'.repeat(32)), '');
  const release = await claimTargetLock(out, { isAlive: pid => pid !== 123 });
  assert.equal((await readdir(folder)).length, 1);
  release();
});
