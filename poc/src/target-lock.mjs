import { randomBytes } from 'node:crypto';
import { rmdirSync, unlinkSync } from 'node:fs';
import { lstat, mkdir, readFile, readdir, rmdir, unlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout } from 'node:timers/promises';
const OWNER = /^owner-(\d+)-[a-f0-9]{32}$/;
function errorCode(error) {
    return typeof error === 'object' && error !== null && 'code' in error ? error.code : undefined;
}
function isAborted(signal) {
    return signal?.aborted === true;
}
function processAlive(pid) {
    try {
        process.kill(pid, 0);
        return true;
    }
    catch (error) {
        return errorCode(error) !== 'ESRCH';
    }
}
async function reapStale(directory, isAlive, staleEmptyMs = 60_000) {
    const info = await lstat(directory).catch((error) => {
        if (errorCode(error) === 'ENOENT')
            return null;
        throw error;
    });
    if (!info)
        return false;
    if (!info.isDirectory())
        throw new Error('診断ロックのパスは実ディレクトリである必要があります。');
    const files = await readdir(directory).catch((error) => {
        if (errorCode(error) === 'ENOENT')
            return [];
        throw error;
    });
    if (files.length === 0) {
        // An owner killed between unlink and rmdir (or during init) leaves an
        // empty directory that no marker-based reap can ever clear (R15-01).
        // Only reclaim it once it is far older than the init window.
        if (Date.now() - info.mtimeMs < staleEmptyMs)
            return false;
        try {
            // Re-check identity right before rmdir so a freed-and-recreated
            // directory (new ino/mtime) is never stolen on stale evidence (V1-04).
            const again = await lstat(directory);
            if (again.ino !== info.ino || again.mtimeMs !== info.mtimeMs)
                return false;
            if ((await readdir(directory)).length !== 0)
                return false;
            await rmdir(directory);
            return true;
        }
        catch (error) {
            if (errorCode(error) === 'ENOENT' || errorCode(error) === 'ENOTEMPTY' || errorCode(error) === 'EEXIST')
                return false;
            throw error;
        }
    }
    if (files.length !== 1)
        return false;
    const [name] = files;
    if (name === undefined)
        return false;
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
    if (isAlive(Number(owner[1])))
        return false;
    try {
        // Only the contender that unlinks this exact owner token may remove the empty directory.
        await unlink(join(directory, name));
    }
    catch (error) {
        if (errorCode(error) === 'ENOENT')
            return false;
        throw error;
    }
    try {
        await rmdir(directory);
    }
    catch (error) {
        if (errorCode(error) === 'ENOENT')
            return true;
        if (errorCode(error) === 'ENOTEMPTY')
            return false;
        throw error;
    }
    return true;
}
export async function claimTargetLock(outDir, { waitMs = 2 * 60 * 60 * 1000, pollMs = 20_000, isAlive = processAlive, signal, staleEmptyMs = 60_000 } = {}) {
    for (const [name, value] of [['waitMs', waitMs], ['pollMs', pollMs], ['staleEmptyMs', staleEmptyMs]]) {
        if (!Number.isSafeInteger(value) || value < 0 || ((name === 'pollMs' || name === 'staleEmptyMs') && value < 1)) {
            throw new Error(`診断ロックの ${name} が不正です。`);
        }
    }
    const directory = join(outDir, '.target-lock');
    const marker = join(directory, `owner-${String(process.pid)}-${randomBytes(16).toString('hex')}`);
    await mkdir(outDir, { recursive: true });
    if (!(await lstat(outDir)).isDirectory())
        throw new Error('診断出力先は実ディレクトリである必要があります。');
    const started = performance.now();
    for (;;) {
        if (isAborted(signal))
            throw signal?.reason ?? new Error('AbortError');
        try {
            await mkdir(directory, { mode: 0o700 });
        }
        catch (error) {
            if (errorCode(error) !== 'EEXIST')
                throw error;
            if (await reapStale(directory, isAlive, staleEmptyMs))
                continue;
            if (performance.now() - started >= waitMs)
                throw new Error('診断ロックの待ち時間が上限を超えました。');
            await setTimeout(pollMs, undefined, signal ? { signal } : undefined);
            continue;
        }
        try {
            await writeFile(marker, '', { flag: 'wx', mode: 0o600 });
        }
        catch (error) {
            if (errorCode(error) === 'ENOENT' || errorCode(error) === 'EINVAL') {
                if (isAborted(signal))
                    throw signal?.reason ?? new Error('AbortError');
                if (performance.now() - started >= waitMs)
                    throw new Error('診断ロックの待ち時間が上限を超えました。');
                continue;
            }
            await rmdir(directory).catch(() => { });
            throw error;
        }
        const ownName = marker.slice(directory.length + 1);
        const entries = await readdir(directory).catch(() => null);
        if (entries === null || entries.length !== 1 || entries[0] !== ownName) {
            await unlink(marker).catch(() => { });
            await rmdir(directory).catch(() => { });
            if (isAborted(signal))
                throw signal?.reason ?? new Error('AbortError');
            if (performance.now() - started >= waitMs)
                throw new Error('診断ロックの待ち時間が上限を超えました。');
            continue;
        }
        return () => {
            try {
                unlinkSync(marker);
            }
            catch (error) {
                if (errorCode(error) === 'ENOENT')
                    return;
                throw error;
            }
            try {
                rmdirSync(directory);
            }
            catch (error) {
                if (errorCode(error) !== 'ENOENT')
                    throw error;
            }
        };
    }
}
