// SQLite監査DBバックアップ (bin/backup-audit-db.mjs) のテスト。
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, {} from 'node:test';
import { openAuditDatabaseIfAvailable } from '../src/web-db.mjs';
import { parseBackupArgs, runBackup } from '../bin/backup-audit-db.mjs';
function tmpRoot(t) {
    const dir = mkdtempSync(join(tmpdir(), 'securi-backup-'));
    t.after(() => { rmSync(dir, { recursive: true, force: true }); });
    return dir;
}
async function seedDb(path) {
    const db = await openAuditDatabaseIfAvailable(path);
    assert.ok(db);
    db.replaceConsentLedgerText('[{"id":"c1"}]');
    db.saveJob({
        id: '11111111-1111-4111-8111-111111111111', owner: 'owner-a',
        target: 'https://example.test/', state: 'completed',
        createdAt: Date.now(), expires: Date.now() + 60_000,
    });
    db.close();
}
test('backup: copies a consistent snapshot that reopens with the same data', async (t) => {
    const root = tmpRoot(t);
    const dbPath = join(root, 'audit.db');
    await seedDb(dbPath);
    const summary = await runBackup({
        dbPath,
        backupRoot: join(root, 'backups'),
        keep: 7,
        now: new Date('2026-12-14T00:00:00.000Z'),
    });
    assert.equal(summary.verified, true);
    assert.equal(summary.jobCount, 1);
    assert.ok(summary.files.includes('audit.db'));
    const reopened = await openAuditDatabaseIfAvailable(join(root, 'backups', summary.backupDir, 'audit.db'));
    assert.ok(reopened);
    t.after(() => { reopened.close(); });
    assert.equal(reopened.readConsentLedgerText(), '[{"id":"c1"}]');
    assert.equal(reopened.loadJobs().length, 1);
});
test('backup: keep pruning removes only older generations', async (t) => {
    const root = tmpRoot(t);
    const dbPath = join(root, 'audit.db');
    await seedDb(dbPath);
    const backupRoot = join(root, 'backups');
    const stamps = ['2026-12-10T00:00:00.000Z', '2026-12-11T00:00:00.000Z', '2026-12-12T00:00:00.000Z']
        .map((s) => new Date(s));
    for (const now of stamps) {
        await runBackup({ dbPath, backupRoot, keep: 2, now });
    }
    assert.equal(existsSync(join(backupRoot, '2026-12-10T00-00-00-000Z')), false);
    assert.equal(existsSync(join(backupRoot, '2026-12-11T00-00-00-000Z')), true);
    assert.equal(existsSync(join(backupRoot, '2026-12-12T00-00-00-000Z')), true);
});
test('backup: argument validation', () => {
    assert.throws(() => parseBackupArgs([]), /Usage/);
    assert.throws(() => parseBackupArgs(['only-one']), /Usage/);
    assert.throws(() => parseBackupArgs(['a.db', 'backups', '--keep', '0']), /positive integer/);
    assert.throws(() => parseBackupArgs(['a.db', 'backups', '--unknown']), /Usage/);
    assert.deepEqual(parseBackupArgs(['a.db', 'backups', '--keep=3']), {
        dbPath: 'a.db', backupRoot: 'backups', keep: 3,
    });
});
test('backup: nonexistent database path fails without creating a snapshot file set', async (t) => {
    const root = tmpRoot(t);
    writeFileSync(join(root, 'not-a-db.txt'), 'junk');
    await assert.rejects(() => runBackup({ dbPath: join(root, 'missing.db'), backupRoot: join(root, 'backups') }), /was not found/);
});
