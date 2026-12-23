#!/usr/bin/env node
// SQLite監査DBの整合性あるバックアップ (運用者向け単発ツール)。
// WALチェックポイントで書込みを本体へ寄せてからDB一式を複製し、
// 世代管理 (keep) で古いバックアップを削除する。診断サーバーの
// 稼働中でも実行できるが、書込みと競合しない運用が望ましい。
// 出力は件数とバイト数のみ (中身・秘密は出さない)。
import { realpathSync } from 'node:fs';
import { copyFile, mkdir, readdir, rm, stat } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openAuditDatabaseIfAvailable } from '../src/web-db.mjs';
const USAGE = 'Usage: node bin/backup-audit-db.mjs <dbPath> <backupRoot> [--keep N]';
const DEFAULT_KEEP = 7;
const DB_SUFFIXES = ['', '-wal', '-shm'];
function usageError(message) {
    return Object.assign(new Error(message), { exitCode: 2 });
}
export function parseBackupArgs(args) {
    const positional = [];
    let keep = DEFAULT_KEEP;
    let keepSeen = false;
    for (let index = 0; index < args.length; index += 1) {
        const arg = args[index];
        if (arg === undefined)
            continue;
        if (arg === '--keep') {
            const next = args[index + 1];
            if (keepSeen || next === undefined || next === '' || next.startsWith('--'))
                throw usageError(USAGE);
            keepSeen = true;
            index += 1;
            if (!/^\d+$/.test(next))
                throw usageError('Backup keep count must be a positive integer (--keep).');
            keep = Number(next);
            if (!Number.isSafeInteger(keep) || keep < 1)
                throw usageError('Backup keep count must be a positive integer (--keep).');
        }
        else if (arg.startsWith('--keep=')) {
            if (keepSeen)
                throw usageError(USAGE);
            keepSeen = true;
            const value = arg.slice('--keep='.length);
            if (!/^\d+$/.test(value))
                throw usageError('Backup keep count must be a positive integer (--keep).');
            keep = Number(value);
            if (!Number.isSafeInteger(keep) || keep < 1)
                throw usageError('Backup keep count must be a positive integer (--keep).');
        }
        else if (arg.startsWith('--')) {
            throw usageError(USAGE);
        }
        else {
            positional.push(arg);
        }
    }
    if (positional.length !== 2)
        throw usageError(USAGE);
    const dbPath = positional[0];
    const backupRoot = positional[1];
    if (dbPath === undefined || backupRoot === undefined)
        throw usageError(USAGE);
    return { dbPath, backupRoot, keep };
}
function backupDirName(now) {
    return now.toISOString().replace(/[:.]/g, '-');
}
async function pruneOldBackups(backupRoot, keep) {
    const entries = (await readdir(backupRoot, { withFileTypes: true }))
        .filter((entry) => entry.isDirectory())
        .map((entry) => entry.name)
        .sort()
        .reverse();
    const removed = [];
    for (const name of entries.slice(keep)) {
        await rm(join(backupRoot, name), { recursive: true, force: true });
        removed.push(name);
    }
    return removed;
}
export async function runBackup({ dbPath, backupRoot, keep = DEFAULT_KEEP, now = new Date() }) {
    try {
        await stat(dbPath);
    }
    catch {
        throw usageError('Audit database file was not found at the given path.');
    }
    const database = await openAuditDatabaseIfAvailable(dbPath);
    if (database === null) {
        throw usageError('Audit database could not be opened (node:sqlite unavailable or path invalid).');
    }
    try {
        database.checkpoint();
    }
    finally {
        database.close();
    }
    const dirName = backupDirName(now);
    const targetDir = join(backupRoot, dirName);
    await mkdir(targetDir, { recursive: true, mode: 0o700 });
    let bytes = 0;
    const copied = [];
    for (const suffix of DB_SUFFIXES) {
        const source = `${dbPath}${suffix}`;
        try {
            await stat(source);
        }
        catch {
            continue;
        }
        const destination = join(targetDir, `audit.db${suffix}`);
        await copyFile(source, destination);
        bytes += (await stat(destination)).size;
        copied.push(`audit.db${suffix}`);
    }
    if (!copied.includes('audit.db')) {
        throw usageError('Audit database file was not found at the given path.');
    }
    const verifyDb = await openAuditDatabaseIfAvailable(join(targetDir, 'audit.db'));
    if (verifyDb === null) {
        throw new Error('Backup verification failed: copied database could not be opened.');
    }
    const jobCount = (() => {
        try {
            return verifyDb.loadJobStatisticsRows().length;
        }
        finally {
            verifyDb.close();
        }
    })();
    const removed = await pruneOldBackups(backupRoot, keep);
    return { backupDir: dirName, files: copied, bytes, jobCount, verified: true, removed };
}
function exitCodeOf(error) {
    if (error instanceof Error && 'exitCode' in error && typeof error.exitCode === 'number') {
        return error.exitCode;
    }
    return 1;
}
function isMainModule() {
    const entryArg = process.argv[1];
    if (entryArg === undefined || entryArg === '')
        return false;
    let entryPath;
    try {
        entryPath = realpathSync(entryArg);
    }
    catch {
        entryPath = resolve(entryArg);
    }
    return entryPath === realpathSync(fileURLToPath(import.meta.url));
}
if (isMainModule()) {
    const args = parseBackupArgs(process.argv.slice(2));
    void runBackup(args)
        .then((summary) => { console.log(JSON.stringify(summary)); })
        .catch((error) => {
        console.error(error instanceof Error ? error.message : String(error));
        process.exitCode = exitCodeOf(error);
    });
}
