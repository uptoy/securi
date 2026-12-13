import { randomBytes } from 'node:crypto';
import { rmdirSync, unlinkSync } from 'node:fs';
import { lstat, mkdir, readFile, readdir, rmdir, unlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout } from 'node:timers/promises';

const OWNER = /^owner-(\d+)-[a-f0-9]{32}$/;

function processAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code !== 'ESRCH';
  }
}

async function reapStale(directory, isAlive) {
  const info = await lstat(directory).catch(error => {
    if (error.code === 'ENOENT') return null;
    throw error;
  });
  if (!info) return false;
  if (!info.isDirectory()) throw new Error('診断ロックのパスは実ディレクトリである必要があります。');
  const files = await readdir(directory).catch(error => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  if (files.length !== 1) return false;
  const [name] = files;
  const owner = OWNER.exec(name);
  if (!owner) {
    // Legacy owners have no unique marker. Never remove them while a prior CLI could be using the lock.
    if (name === 'pid') {
      const text = await readFile(join(directory, name), 'utf8').catch(() => '');
      const pid = Number(text.trim());
      if (Number.isSafeInteger(pid) && pid > 0 && !isAlive(pid)) {
        throw new Error('旧形式の診断ロックが残っています。持ち主が終了済みであることを確認してから整理してください。');
      }
    }
    return false;
  }
  if (isAlive(Number(owner[1]))) return false;
  try {
    // Only the contender that unlinks this exact owner token may remove the empty directory.
    await unlink(join(directory, name));
  } catch (error) {
    if (error.code === 'ENOENT') return false;
    throw error;
  }
  await rmdir(directory);
  return true;
}

export async function claimTargetLock(outDir, { waitMs = 2 * 60 * 60 * 1000, pollMs = 20_000, isAlive = processAlive } = {}) {
  const directory = join(outDir, '.target-lock');
  const marker = join(directory, `owner-${process.pid}-${randomBytes(16).toString('hex')}`);
  await mkdir(outDir, { recursive: true });
  if (!(await lstat(outDir)).isDirectory()) throw new Error('診断出力先は実ディレクトリである必要があります。');
  const started = performance.now();
  for (;;) {
    try {
      await mkdir(directory, { mode: 0o700 });
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      if (await reapStale(directory, isAlive)) continue;
      if (performance.now() - started >= waitMs) throw new Error('診断ロックの待ち時間が上限を超えました。');
      await setTimeout(pollMs);
      continue;
    }
    try {
      await writeFile(marker, '', { flag: 'wx', mode: 0o600 });
    } catch (error) {
      await rmdir(directory).catch(() => {});
      throw error;
    }
    return () => {
      try {
        unlinkSync(marker);
      } catch (error) {
        if (error.code === 'ENOENT') return;
        throw error;
      }
      rmdirSync(directory);
    };
  }
}
