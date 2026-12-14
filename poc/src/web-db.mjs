// SQLite 永続化基盤 (同意台帳・診断ジョブ)。
//
// 設計方針 (docs/additional-design-20261214/01-database.md 等):
// - Node 標準の node:sqlite (DatabaseSync) を使う。追加依存なし。
//   利用できない実行環境では openAuditDatabaseIfAvailable が null を返し、
//   呼び出し側は従来のファイル台帳 + インメモリジョブへフォールバックする。
// - WAL モード + busy_timeout。書き込み主体は単一プロセスを前提とする。
// - 所有者は生文字列を保存せず SHA-256 ハッシュで照合する (jobs)。
// - 同意台帳は既存ファイル形式 (レコード配列の JSON テキスト) と互換に
//   行単位で保存し、読み出し時に同一テキストへ復元する。台帳の検証・
//   署名・ロックの意味論は web-consent-store 側が従来どおり担う。
import { createHash } from 'node:crypto';
export const AUDIT_DB_SCHEMA_VERSION = 1;
/** ジョブ所有者の照合用ハッシュ。生の所有者文字列は DB に保存しない。 */
export function hashAuditOwner(owner) {
    return createHash('sha256').update(owner, 'utf8').digest('hex');
}
function isSqliteDatabaseCtor(value) {
    return typeof value === 'function';
}
const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS audit_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS consent_records (
  id TEXT PRIMARY KEY,
  host TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  expires_at TEXT NOT NULL DEFAULT '',
  payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS consent_denials (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL DEFAULT '',
  denied_at TEXT NOT NULL DEFAULT '',
  target_host TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  operator_hash TEXT NOT NULL DEFAULT '',
  payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_jobs (
  id TEXT PRIMARY KEY,
  owner_hash TEXT NOT NULL,
  target TEXT NOT NULL,
  mode TEXT,
  state TEXT NOT NULL,
  phase TEXT,
  error TEXT,
  consent_id TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  finished_at INTEGER,
  report_json TEXT,
  pdf BLOB
);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_expires ON scan_jobs(expires_at);
`;
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function textField(record, key) {
    const value = record[key];
    return typeof value === 'string' ? value : '';
}
function optionalTextField(record, key) {
    const value = record[key];
    return typeof value === 'string' && value !== '' ? value : undefined;
}
function rowToStoredJob(row) {
    const stored = {
        id: textField(row, 'id'),
        ownerHash: textField(row, 'owner_hash'),
        target: textField(row, 'target'),
        state: textField(row, 'state'),
        createdAt: typeof row['created_at'] === 'number' ? row['created_at'] : 0,
        expires: typeof row['expires_at'] === 'number' ? row['expires_at'] : 0,
    };
    const optionals = {
        mode: optionalTextField(row, 'mode'),
        phase: optionalTextField(row, 'phase'),
        error: optionalTextField(row, 'error'),
        consentId: optionalTextField(row, 'consent_id'),
        reportJson: optionalTextField(row, 'report_json'),
    };
    for (const [key, value] of Object.entries(optionals)) {
        if (value !== undefined)
            Object.assign(stored, { [key]: value });
    }
    const pdfValue = row['pdf'];
    if (pdfValue instanceof Uint8Array)
        Object.assign(stored, { pdf: pdfValue });
    if (typeof row['finished_at'] === 'number')
        Object.assign(stored, { finishedAt: row['finished_at'] });
    return stored;
}
function rowToStatisticsRow(row) {
    const base = {
        createdAt: typeof row['created_at'] === 'number' ? row['created_at'] : 0,
        state: textField(row, 'state'),
    };
    const mode = optionalTextField(row, 'mode');
    const withMode = mode !== undefined ? { ...base, mode } : base;
    return typeof row['finished_at'] === 'number'
        ? { ...withMode, finishedAt: row['finished_at'] }
        : withMode;
}
class SqliteAuditDatabase {
    #db;
    constructor(db) {
        this.#db = db;
    }
    replaceConsentLedgerText(text) {
        // 台帳テキストは封筒形式 ({schemaVersion, records, ...}) が正本。レコード
        // 配列だけの素のテキストも受け付ける。封筒全体を verbatim に保持し、
        // 行テーブルには検査用の写しを入れる (読み出しは封筒をそのまま返す)。
        const parsed = JSON.parse(text);
        const records = Array.isArray(parsed)
            ? parsed
            : isRecord(parsed) && Array.isArray(parsed['records'])
                ? parsed['records']
                : [];
        if (!Array.isArray(parsed) && !(isRecord(parsed) && Array.isArray(parsed['records']))) {
            throw new Error('Consent ledger text must be a ledger envelope or a JSON array.');
        }
        const insert = this.#db.prepare('INSERT INTO consent_records (id, host, owner, created_at, expires_at, payload) VALUES (?, ?, ?, ?, ?, ?)');
        this.#db.exec('BEGIN IMMEDIATE');
        try {
            this.#db.prepare('INSERT INTO audit_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run('ledger_text', text);
            this.#db.exec('DELETE FROM consent_records');
            records.forEach((entry, index) => {
                const record = isRecord(entry) ? entry : {};
                const id = textField(record, 'id') || `row-${String(index)}`;
                insert.run(id, textField(record, 'host'), textField(record, 'owner'), textField(record, 'createdAt'), textField(record, 'expiresAt'), JSON.stringify(entry));
            });
            this.#db.exec('COMMIT');
        }
        catch (error) {
            this.#db.exec('ROLLBACK');
            throw error;
        }
    }
    readConsentLedgerText() {
        const meta = this.#db.prepare('SELECT value FROM audit_meta WHERE key = ?').get('ledger_text');
        if (isRecord(meta) && typeof meta['value'] === 'string' && meta['value'] !== '') {
            return meta['value'];
        }
        const rows = this.#db.prepare('SELECT payload FROM consent_records ORDER BY rowid').all();
        if (rows.length === 0)
            return null;
        const payloads = rows.map((row) => (isRecord(row) && typeof row['payload'] === 'string' ? row['payload'] : 'null'));
        return `[${payloads.join(',')}]`;
    }
    appendConsentDenialText(line) {
        const payload = line.replace(/\n$/u, '');
        let parsed = {};
        try {
            const value = JSON.parse(payload);
            if (isRecord(value))
                parsed = value;
        }
        catch {
            parsed = {};
        }
        this.#db.prepare('INSERT INTO consent_denials (id, denied_at, target_host, reason, operator_hash, payload) VALUES (?, ?, ?, ?, ?, ?)').run(textField(parsed, 'id'), textField(parsed, 'deniedAt'), textField(parsed, 'targetHost'), textField(parsed, 'reason'), hashAuditOwner(textField(parsed, 'operator')), payload);
    }
    readConsentDenialTexts() {
        const rows = this.#db.prepare('SELECT payload FROM consent_denials ORDER BY seq').all();
        return rows.map((row) => (isRecord(row) && typeof row['payload'] === 'string' ? row['payload'] : ''));
    }
    saveJob(job) {
        this.#db.prepare(`
      INSERT INTO scan_jobs (
        id, owner_hash, target, mode, state, phase, error, consent_id,
        created_at, expires_at, finished_at, report_json, pdf
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        owner_hash = excluded.owner_hash,
        target = excluded.target,
        mode = excluded.mode,
        state = excluded.state,
        phase = excluded.phase,
        error = excluded.error,
        consent_id = excluded.consent_id,
        created_at = excluded.created_at,
        expires_at = excluded.expires_at,
        finished_at = excluded.finished_at,
        report_json = excluded.report_json,
        pdf = excluded.pdf
    `).run(job.id, job.ownerHash ?? hashAuditOwner(job.owner), job.target, job.mode ?? null, job.state, job.phase ?? null, job.error ?? null, job.consentId ?? null, job.createdAt, job.expires, job.finishedAt ?? null, job.reportJson ?? null, job.pdf ?? null);
    }
    loadJobs() {
        const rows = this.#db.prepare('SELECT * FROM scan_jobs ORDER BY created_at, id').all();
        return rows.filter(isRecord).map(rowToStoredJob);
    }
    loadJobStatisticsRows() {
        const rows = this.#db.prepare('SELECT created_at, finished_at, mode, state FROM scan_jobs ORDER BY created_at').all();
        return rows.filter(isRecord).map(rowToStatisticsRow);
    }
    purgeExpiredJobs(now) {
        const result = this.#db.prepare('DELETE FROM scan_jobs WHERE expires_at < ?').run(now);
        return typeof result.changes === 'number' ? result.changes : 0;
    }
    checkpoint() {
        this.#db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    }
    close() {
        this.#db.close();
    }
}
/**
 * DB を開く。node:sqlite が使えない環境では null を返す (フォールバック用)。
 * パスにはファイルパス、またはテスト用の ':memory:' を渡せる。
 * ':memory:' では WAL プラグマは無視されるためそのまま適用する。
 */
export async function openAuditDatabaseIfAvailable(path) {
    let moduleShape = null;
    try {
        const loaded = await import('node:sqlite');
        if (isRecord(loaded) && isSqliteDatabaseCtor(loaded['DatabaseSync'])) {
            moduleShape = { DatabaseSync: loaded['DatabaseSync'] };
        }
    }
    catch {
        return null;
    }
    if (moduleShape === null)
        return null;
    try {
        const db = new moduleShape.DatabaseSync(path);
        db.exec('PRAGMA journal_mode = WAL');
        db.exec('PRAGMA busy_timeout = 5000');
        db.exec('PRAGMA foreign_keys = ON');
        db.exec('PRAGMA synchronous = NORMAL');
        db.exec(SCHEMA_SQL);
        // 既存 DB (v1 初期版) への後方互換マイグレーション: finished_at 列が無ければ足す。
        const columns = db.prepare('PRAGMA table_info(scan_jobs)').all();
        const hasFinishedAt = columns.some((col) => isRecord(col) && col['name'] === 'finished_at');
        if (!hasFinishedAt)
            db.exec('ALTER TABLE scan_jobs ADD COLUMN finished_at INTEGER');
        db.prepare('INSERT INTO audit_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run('schema_version', String(AUDIT_DB_SCHEMA_VERSION));
        return new SqliteAuditDatabase(db);
    }
    catch {
        return null;
    }
}
