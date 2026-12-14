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
export function hashAuditOwner(owner: string): string {
  return createHash('sha256').update(owner, 'utf8').digest('hex');
}

/** DB へ保存する診断ジョブの形 (ルート層のレコードから写像する)。 */
export interface PersistedAuditJob {
  readonly id: string;
  readonly owner: string;
  /** 復旧済みレコードの再保存用。指定時は owner のハッシュ化より優先する。 */
  readonly ownerHash?: string;
  readonly target: string;
  readonly mode?: string;
  readonly state: string;
  readonly phase?: string;
  readonly error?: string;
  readonly consentId?: string;
  readonly createdAt: number;
  readonly expires: number;
  /** 終端状態 (completed/failed) になった時刻。集計の所要時間計算用。 */
  readonly finishedAt?: number;
  readonly reportJson?: string;
  readonly pdf?: Uint8Array;
}

/** DB から読み戻した診断ジョブ行。所有者はハッシュのみ。 */
export interface StoredAuditJob {
  readonly id: string;
  readonly ownerHash: string;
  readonly target: string;
  readonly mode?: string;
  readonly state: string;
  readonly phase?: string;
  readonly error?: string;
  readonly consentId?: string;
  readonly createdAt: number;
  readonly expires: number;
  readonly finishedAt?: number;
  readonly reportJson?: string;
  readonly pdf?: Uint8Array;
}

/** 管理者集計用の軽量行 (レポート・PDF 本体は含まない)。 */
export interface JobStatisticsRow {
  readonly createdAt: number;
  readonly finishedAt?: number;
  readonly mode?: string;
  readonly state: string;
}

export interface AuditDatabase {
  /** 同意台帳テキスト全体を置き換える (配列 JSON)。検証は呼び出し側。 */
  replaceConsentLedgerText(text: string): void;
  /** 保存済み台帳テキスト。行が無ければ null。 */
  readConsentLedgerText(): string | null;
  /** 拒否ログ1行を追記する (末尾改行は除去される)。 */
  appendConsentDenialText(line: string): void;
  /** 拒否ログの全行を追記順に返す。 */
  readConsentDenialTexts(): string[];
  /** ジョブを upsert する。所有者はハッシュ化して保存する。 */
  saveJob(job: PersistedAuditJob): void;
  /** 全ジョブ行を作成順に返す。 */
  loadJobs(): StoredAuditJob[];
  /** 集計用の軽量行 (作成・完了時刻・方式・状態のみ) を返す。 */
  loadJobStatisticsRows(): JobStatisticsRow[];
  /** 期限切れジョブを削除し、削除件数を返す。 */
  purgeExpiredJobs(now: number): number;
  /** WAL チェックポイント (ファイルコピー方式バックアップの前処理)。 */
  checkpoint(): void;
  close(): void;
}

interface SqliteStatement {
  run(...params: unknown[]): { changes?: number };
  get(...params: unknown[]): unknown;
  all(...params: unknown[]): unknown[];
}

interface SqliteDatabaseSync {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  close(): void;
}

interface SqliteModuleShape {
  DatabaseSync: new (path: string) => SqliteDatabaseSync;
}

function isSqliteDatabaseCtor(value: unknown): value is new (path: string) => SqliteDatabaseSync {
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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function textField(record: Record<string, unknown>, key: string): string {
  const value: unknown = record[key];
  return typeof value === 'string' ? value : '';
}

function optionalTextField(record: Record<string, unknown>, key: string): string | undefined {
  const value: unknown = record[key];
  return typeof value === 'string' && value !== '' ? value : undefined;
}

function rowToStoredJob(row: Record<string, unknown>): StoredAuditJob {
  const stored: StoredAuditJob = {
    id: textField(row, 'id'),
    ownerHash: textField(row, 'owner_hash'),
    target: textField(row, 'target'),
    state: textField(row, 'state'),
    createdAt: typeof row['created_at'] === 'number' ? row['created_at'] : 0,
    expires: typeof row['expires_at'] === 'number' ? row['expires_at'] : 0,
  };
  const optionals: Record<string, string | undefined> = {
    mode: optionalTextField(row, 'mode'),
    phase: optionalTextField(row, 'phase'),
    error: optionalTextField(row, 'error'),
    consentId: optionalTextField(row, 'consent_id'),
    reportJson: optionalTextField(row, 'report_json'),
  };
  for (const [key, value] of Object.entries(optionals)) {
    if (value !== undefined) Object.assign(stored, { [key]: value });
  }
  const pdfValue: unknown = row['pdf'];
  if (pdfValue instanceof Uint8Array) Object.assign(stored, { pdf: pdfValue });
  if (typeof row['finished_at'] === 'number') Object.assign(stored, { finishedAt: row['finished_at'] });
  return stored;
}

function rowToStatisticsRow(row: Record<string, unknown>): JobStatisticsRow {
  const base: JobStatisticsRow = {
    createdAt: typeof row['created_at'] === 'number' ? row['created_at'] : 0,
    state: textField(row, 'state'),
  };
  const mode: string | undefined = optionalTextField(row, 'mode');
  const withMode: JobStatisticsRow = mode !== undefined ? { ...base, mode } : base;
  return typeof row['finished_at'] === 'number'
    ? { ...withMode, finishedAt: row['finished_at'] }
    : withMode;
}

class SqliteAuditDatabase implements AuditDatabase {
  readonly #db: SqliteDatabaseSync;

  constructor(db: SqliteDatabaseSync) {
    this.#db = db;
  }

  replaceConsentLedgerText(text: string): void {
    // 台帳テキストは封筒形式 ({schemaVersion, records, ...}) が正本。レコード
    // 配列だけの素のテキストも受け付ける。封筒全体を verbatim に保持し、
    // 行テーブルには検査用の写しを入れる (読み出しは封筒をそのまま返す)。
    const parsed: unknown = JSON.parse(text);
    const records: unknown[] = Array.isArray(parsed)
      ? parsed
      : isRecord(parsed) && Array.isArray(parsed['records'])
        ? parsed['records']
        : [];
    if (!Array.isArray(parsed) && !(isRecord(parsed) && Array.isArray(parsed['records']))) {
      throw new Error('Consent ledger text must be a ledger envelope or a JSON array.');
    }
    const insert = this.#db.prepare(
      'INSERT INTO consent_records (id, host, owner, created_at, expires_at, payload) VALUES (?, ?, ?, ?, ?, ?)',
    );
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      this.#db.prepare(
        'INSERT INTO audit_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      ).run('ledger_text', text);
      this.#db.exec('DELETE FROM consent_records');
      records.forEach((entry: unknown, index: number) => {
        const record: Record<string, unknown> = isRecord(entry) ? entry : {};
        const id: string = textField(record, 'id') || `row-${String(index)}`;
        insert.run(
          id,
          textField(record, 'host'),
          textField(record, 'owner'),
          textField(record, 'createdAt'),
          textField(record, 'expiresAt'),
          JSON.stringify(entry),
        );
      });
      this.#db.exec('COMMIT');
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }

  readConsentLedgerText(): string | null {
    const meta: unknown = this.#db.prepare(
      'SELECT value FROM audit_meta WHERE key = ?',
    ).get('ledger_text');
    if (isRecord(meta) && typeof meta['value'] === 'string' && meta['value'] !== '') {
      return meta['value'];
    }
    const rows: unknown[] = this.#db.prepare(
      'SELECT payload FROM consent_records ORDER BY rowid',
    ).all();
    if (rows.length === 0) return null;
    const payloads: string[] = rows.map((row: unknown) => (
      isRecord(row) && typeof row['payload'] === 'string' ? row['payload'] : 'null'
    ));
    return `[${payloads.join(',')}]`;
  }

  appendConsentDenialText(line: string): void {
    const payload: string = line.replace(/\n$/u, '');
    let parsed: Record<string, unknown> = {};
    try {
      const value: unknown = JSON.parse(payload);
      if (isRecord(value)) parsed = value;
    } catch {
      parsed = {};
    }
    this.#db.prepare(
      'INSERT INTO consent_denials (id, denied_at, target_host, reason, operator_hash, payload) VALUES (?, ?, ?, ?, ?, ?)',
    ).run(
      textField(parsed, 'id'),
      textField(parsed, 'deniedAt'),
      textField(parsed, 'targetHost'),
      textField(parsed, 'reason'),
      hashAuditOwner(textField(parsed, 'operator')),
      payload,
    );
  }

  readConsentDenialTexts(): string[] {
    const rows: unknown[] = this.#db.prepare(
      'SELECT payload FROM consent_denials ORDER BY seq',
    ).all();
    return rows.map((row: unknown) => (
      isRecord(row) && typeof row['payload'] === 'string' ? row['payload'] : ''
    ));
  }

  saveJob(job: PersistedAuditJob): void {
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
    `).run(
      job.id,
      job.ownerHash ?? hashAuditOwner(job.owner),
      job.target,
      job.mode ?? null,
      job.state,
      job.phase ?? null,
      job.error ?? null,
      job.consentId ?? null,
      job.createdAt,
      job.expires,
      job.finishedAt ?? null,
      job.reportJson ?? null,
      job.pdf ?? null,
    );
  }

  loadJobs(): StoredAuditJob[] {
    const rows: unknown[] = this.#db.prepare(
      'SELECT * FROM scan_jobs ORDER BY created_at, id',
    ).all();
    return rows.filter(isRecord).map(rowToStoredJob);
  }

  loadJobStatisticsRows(): JobStatisticsRow[] {
    const rows: unknown[] = this.#db.prepare(
      'SELECT created_at, finished_at, mode, state FROM scan_jobs ORDER BY created_at',
    ).all();
    return rows.filter(isRecord).map(rowToStatisticsRow);
  }

  purgeExpiredJobs(now: number): number {
    const result: { changes?: number } = this.#db.prepare(
      'DELETE FROM scan_jobs WHERE expires_at < ?',
    ).run(now);
    return typeof result.changes === 'number' ? result.changes : 0;
  }

  checkpoint(): void {
    this.#db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  }

  close(): void {
    this.#db.close();
  }
}

/**
 * DB を開く。node:sqlite が使えない環境では null を返す (フォールバック用)。
 * パスにはファイルパス、またはテスト用の ':memory:' を渡せる。
 * ':memory:' では WAL プラグマは無視されるためそのまま適用する。
 */
export async function openAuditDatabaseIfAvailable(path: string): Promise<AuditDatabase | null> {
  let moduleShape: SqliteModuleShape | null = null;
  try {
    const loaded: unknown = await import('node:sqlite');
    if (isRecord(loaded) && isSqliteDatabaseCtor(loaded['DatabaseSync'])) {
      moduleShape = { DatabaseSync: loaded['DatabaseSync'] };
    }
  } catch {
    return null;
  }
  if (moduleShape === null) return null;
  try {
    const db: SqliteDatabaseSync = new moduleShape.DatabaseSync(path);
    db.exec('PRAGMA journal_mode = WAL');
    db.exec('PRAGMA busy_timeout = 5000');
    db.exec('PRAGMA foreign_keys = ON');
    db.exec('PRAGMA synchronous = NORMAL');
    db.exec(SCHEMA_SQL);
    // 既存 DB (v1 初期版) への後方互換マイグレーション: finished_at 列が無ければ足す。
    const columns: unknown[] = db.prepare('PRAGMA table_info(scan_jobs)').all();
    const hasFinishedAt: boolean = columns.some(
      (col: unknown) => isRecord(col) && col['name'] === 'finished_at',
    );
    if (!hasFinishedAt) db.exec('ALTER TABLE scan_jobs ADD COLUMN finished_at INTEGER');
    db.prepare(
      'INSERT INTO audit_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
    ).run('schema_version', String(AUDIT_DB_SCHEMA_VERSION));
    return new SqliteAuditDatabase(db);
  } catch {
    return null;
  }
}
