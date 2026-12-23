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

type UsageError = Error & { readonly exitCode: number };

function usageError(message: string): UsageError {
  return Object.assign(new Error(message), { exitCode: 2 });
}

export interface BackupArgs {
  readonly dbPath: string;
  readonly backupRoot: string;
  readonly keep: number;
}

export function parseBackupArgs(args: readonly string[]): BackupArgs {
  const positional: string[] = [];
  let keep = DEFAULT_KEEP;
  let keepSeen = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === undefined) continue;
    if (arg === '--keep') {
      const next = args[index + 1];
      if (keepSeen || next === undefined || next === '' || next.startsWith('--')) throw usageError(USAGE);
      keepSeen = true;
      index += 1;
      if (!/^\d+$/.test(next)) throw usageError('Backup keep count must be a positive integer (--keep).');
      keep = Number(next);
      if (!Number.isSafeInteger(keep) || keep < 1) throw usageError('Backup keep count must be a positive integer (--keep).');
    } else if (arg.startsWith('--keep=')) {
      if (keepSeen) throw usageError(USAGE);
      keepSeen = true;
      const value = arg.slice('--keep='.length);
      if (!/^\d+$/.test(value)) throw usageError('Backup keep count must be a positive integer (--keep).');
      keep = Number(value);
      if (!Number.isSafeInteger(keep) || keep < 1) throw usageError('Backup keep count must be a positive integer (--keep).');
    } else if (arg.startsWith('--')) {
      throw usageError(USAGE);
    } else {
      positional.push(arg);
    }
  }
  if (positional.length !== 2) throw usageError(USAGE);
  const dbPath = positional[0];
  const backupRoot = positional[1];
  if (dbPath === undefined || backupRoot === undefined) throw usageError(USAGE);
  return { dbPath, backupRoot, keep };
}

function backupDirName(now: Date): string {
  return now.toISOString().replace(/[:.]/g, '-');
}

async function pruneOldBackups(backupRoot: string, keep: number): Promise<string[]> {
  const entries = (await readdir(backupRoot, { withFileTypes: true }))
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort()
    .reverse();
  const removed: string[] = [];
  for (const name of entries.slice(keep)) {
    await rm(join(backupRoot, name), { recursive: true, force: true });
    removed.push(name);
  }
  return removed;
}

export interface RunBackupOptions {
  readonly dbPath: string;
  readonly backupRoot: string;
  readonly keep?: number;
  readonly now?: Date;
}

export interface BackupSummary {
  readonly backupDir: string;
  readonly files: string[];
  readonly bytes: number;
  readonly jobCount: number;
  readonly verified: boolean;
  readonly removed: string[];
}

export async function runBackup({ dbPath, backupRoot, keep = DEFAULT_KEEP, now = new Date() }: RunBackupOptions): Promise<BackupSummary> {
  try {
    await stat(dbPath);
  } catch {
    throw usageError('Audit database file was not found at the given path.');
  }
  const database = await openAuditDatabaseIfAvailable(dbPath);
  if (database === null) {
    throw usageError('Audit database could not be opened (node:sqlite unavailable or path invalid).');
  }
  try {
    database.checkpoint();
  } finally {
    database.close();
  }
  const dirName = backupDirName(now);
  const targetDir = join(backupRoot, dirName);
  await mkdir(targetDir, { recursive: true, mode: 0o700 });
  let bytes = 0;
  const copied: string[] = [];
  for (const suffix of DB_SUFFIXES) {
    const source = `${dbPath}${suffix}`;
    try {
      await stat(source);
    } catch {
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
    } finally {
      verifyDb.close();
    }
  })();
  const removed = await pruneOldBackups(backupRoot, keep);
  return { backupDir: dirName, files: copied, bytes, jobCount, verified: true, removed };
}

function exitCodeOf(error: unknown): number {
  if (error instanceof Error && 'exitCode' in error && typeof error.exitCode === 'number') {
    return error.exitCode;
  }
  return 1;
}

function isMainModule(): boolean {
  const entryArg = process.argv[1];
  if (entryArg === undefined || entryArg === '') return false;
  let entryPath: string;
  try {
    entryPath = realpathSync(entryArg);
  } catch {
    entryPath = resolve(entryArg);
  }
  return entryPath === realpathSync(fileURLToPath(import.meta.url));
}

if (isMainModule()) {
  const args = parseBackupArgs(process.argv.slice(2));
  void runBackup(args)
    .then((summary) => { console.log(JSON.stringify(summary)); })
    .catch((error: unknown) => {
      console.error(error instanceof Error ? error.message : String(error));
      process.exitCode = exitCodeOf(error);
    });
}
