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
import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, existsSync, statSync } from 'node:fs';

const AUDIT_DB_SCHEMA_VERSION = 2;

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

/** 訪問イベント (収集は呼び出し側で既定無効のフラグ管理下。生IPは持たない)。 */
export interface UsageEventRecord {
  readonly ts: number;
  readonly sessionHash: string;
  readonly event: string;
  readonly mode?: string;
  readonly browserFamily?: string;
  readonly deviceKind?: string;
  readonly referrerHost?: string;
}

export interface CompanyRecord {
  readonly id: string;
  readonly domain: string;
  readonly registrableDomain: string;
  readonly name?: string | undefined;
  readonly corporateNumber?: string | undefined;
  readonly industry?: string | undefined;
  readonly location?: string | undefined;
  readonly businessSummary?: string | undefined;
  readonly publicWindow?: string | undefined;
  readonly needsReview: boolean;
  readonly sourceLabel?: string | undefined;
  readonly sourceUrl?: string | undefined;
  readonly confidence?: string | undefined;
  readonly fetchedAt?: number | undefined;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface CrmContactRecord {
  readonly id: string;
  readonly companyId: string;
  readonly label?: string | undefined;
  readonly channel?: string | undefined;
  readonly value?: string | undefined;
  readonly basis?: string | undefined;
  readonly basisUrl?: string | undefined;
  readonly contactable: boolean;
  readonly verifiedAt?: number | undefined;
}

export interface CrmScoreRecord {
  readonly id: string;
  readonly companyId: string;
  readonly rubricVersion: string;
  /** 未知は null。合計は呼び出し側の純関数で算出する (充足時のみ)。 */
  readonly improvementNeed?: number | null;
  readonly eol?: number | null;
  readonly refreshNeed?: number | null;
  readonly scaleFit?: number | null;
  readonly specialtyFit?: number | null;
  readonly explicitInterest?: number | null;
  readonly evidence?: string | undefined;
  readonly assessedBy?: string | undefined;
  readonly createdAt: number;
}

export interface CrmProposalRecord {
  readonly id: string;
  readonly companyId: string;
  readonly category: string;
  readonly status: string;
  readonly evidenceRef?: string | undefined;
  readonly reviewer?: string | undefined;
  readonly reviewedAt?: number | undefined;
  readonly createdAt: number;
}

export interface CrmDealRecord {
  readonly id: string;
  readonly companyId: string;
  readonly stage: string;
  readonly amount?: number | undefined;
  readonly outcome?: string | undefined;
  readonly lostReason?: string | undefined;
  readonly nextActionAt?: number | undefined;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface CrmActivityRecord {
  readonly id: string;
  readonly companyId: string;
  readonly note?: string | undefined;
  readonly channel?: string | undefined;
  readonly occurredAt: number;
  readonly outcome?: string | undefined;
  readonly nextAction?: string | undefined;
}

export interface AuditDatabase {
  /** 同意台帳テキスト全体を置き換える (配列 JSON)。検証は呼び出し側。 */
  replaceConsentLedgerText(text: string): void;
  /** 保存済み台帳テキスト。行が無ければ null。 */
  readConsentLedgerText(): string | null;
  /**
   * 拒否ログ1行を追記する (末尾改行は除去される)。行は JSON オブジェクト
   * でなければならない。不正な JSON / 非オブジェクトは例外になり、
   * 挿入は行われない。
   */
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
  /** 訪問イベントを1件記録する (収集の可否は呼び出し側のフラグで決める)。 */
  recordUsageEvent(event: UsageEventRecord): void;
  /** 指定時刻以降の訪問イベントを返す (管理集計用)。 */
  loadUsageEventsSince(sinceMs: number): UsageEventRecord[];
  /** 古い訪問イベントを削除し、削除件数を返す。 */
  purgeUsageEventsBefore(cutoffMs: number): number;
  /** 古い拒否ログ行 (ISO日時) を削除し、削除件数を返す。 */
  purgeConsentDenialsBefore(cutoffIso: string): number;
  /** 企業情報を行を upsert する (domain で重複排除)。保存行を返す。 */
  upsertCompany(company: Omit<CompanyRecord, 'id' | 'createdAt' | 'updatedAt'>): CompanyRecord;
  getCompany(id: string): CompanyRecord | null;
  listCompanies(): CompanyRecord[];
  /** 連絡先を1件追加する。拒否リスト照合済みの値を contactable に渡すこと。 */
  addCrmContact(contact: Omit<CrmContactRecord, 'id'>): CrmContactRecord;
  /** 営業拒否リストへ登録する (重複は無視)。 */
  addSuppression(entry: { keyValue: string; kind: string; reason?: string | undefined; source?: string | undefined }): void;
  isSuppressed(keyValue: string): boolean;
  saveLeadScore(score: Omit<CrmScoreRecord, 'id' | 'createdAt'>): CrmScoreRecord;
  loadLeadScores(companyId: string): CrmScoreRecord[];
  addProposal(proposal: Omit<CrmProposalRecord, 'id' | 'createdAt' | 'status' | 'reviewer' | 'reviewedAt'>): CrmProposalRecord;
  reviewProposal(id: string, status: string, reviewer: string): boolean;
  /** 商談を保存する (id があれば更新、無ければ新規)。 */
  saveDeal(deal: Omit<CrmDealRecord, 'id' | 'createdAt' | 'updatedAt'> & { id?: string }): CrmDealRecord;
  addActivity(activity: Omit<CrmActivityRecord, 'id'>): CrmActivityRecord;
  loadActivities(companyId: string): CrmActivityRecord[];
  /** DBファイルとWALのバイト数 (取得できなければ0)。 */
  storageInfo(): { dbBytes: number; walBytes: number };
  /** PRAGMA integrity_check の結果 (ok のとき true)。 */
  integrityCheck(): boolean;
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
CREATE INDEX IF NOT EXISTS idx_scan_jobs_owner ON scan_jobs(owner_hash);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_created ON scan_jobs(created_at);
CREATE TABLE IF NOT EXISTS usage_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  session_hash TEXT NOT NULL DEFAULT '',
  event TEXT NOT NULL,
  mode TEXT,
  browser_family TEXT,
  device_kind TEXT,
  referrer_host TEXT
);
CREATE INDEX IF NOT EXISTS idx_usage_events_ts ON usage_events(ts);
CREATE TABLE IF NOT EXISTS companies (
  id TEXT PRIMARY KEY,
  domain TEXT NOT NULL UNIQUE,
  registrable_domain TEXT NOT NULL DEFAULT '',
  name TEXT,
  corporate_number TEXT,
  industry TEXT,
  location TEXT,
  business_summary TEXT,
  public_window TEXT,
  needs_review INTEGER NOT NULL DEFAULT 0,
  source_label TEXT,
  source_url TEXT,
  confidence TEXT,
  fetched_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS crm_contacts (
  id TEXT PRIMARY KEY,
  company_id TEXT NOT NULL REFERENCES companies(id),
  label TEXT,
  channel TEXT,
  value TEXT,
  basis TEXT,
  basis_url TEXT,
  contactable INTEGER NOT NULL DEFAULT 0,
  verified_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_crm_contacts_company ON crm_contacts(company_id);
CREATE TABLE IF NOT EXISTS crm_suppressions (
  id TEXT PRIMARY KEY,
  key_value TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  reason TEXT,
  source TEXT,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS crm_scores (
  id TEXT PRIMARY KEY,
  company_id TEXT NOT NULL REFERENCES companies(id),
  rubric_version TEXT NOT NULL,
  improvement_need INTEGER,
  eol INTEGER,
  refresh_need INTEGER,
  scale_fit INTEGER,
  specialty_fit INTEGER,
  explicit_interest INTEGER,
  evidence TEXT,
  assessed_by TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_crm_scores_company ON crm_scores(company_id, created_at);
CREATE TABLE IF NOT EXISTS crm_proposals (
  id TEXT PRIMARY KEY,
  company_id TEXT NOT NULL REFERENCES companies(id),
  category TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'draft',
  evidence_ref TEXT,
  reviewer TEXT,
  reviewed_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS crm_deals (
  id TEXT PRIMARY KEY,
  company_id TEXT NOT NULL REFERENCES companies(id),
  stage TEXT NOT NULL,
  amount INTEGER,
  outcome TEXT,
  lost_reason TEXT,
  next_action_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS crm_activities (
  id TEXT PRIMARY KEY,
  company_id TEXT NOT NULL REFERENCES companies(id),
  note TEXT,
  channel TEXT,
  occurred_at INTEGER NOT NULL,
  outcome TEXT,
  next_action TEXT
);
CREATE INDEX IF NOT EXISTS idx_crm_activities_company ON crm_activities(company_id, occurred_at);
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

function numberField(record: Record<string, unknown>, key: string): number {
  const value: unknown = record[key];
  return typeof value === 'number' ? value : 0;
}

function optionalNumberField(record: Record<string, unknown>, key: string): number | undefined {
  const value: unknown = record[key];
  return typeof value === 'number' ? value : undefined;
}

function withOptionalText<T extends object>(base: T, key: string, value: string | undefined): T {
  return value !== undefined ? { ...base, [key]: value } : base;
}

function rowToCompany(row: Record<string, unknown>): CompanyRecord {
  let company: CompanyRecord = {
    id: textField(row, 'id'),
    domain: textField(row, 'domain'),
    registrableDomain: textField(row, 'registrable_domain'),
    needsReview: row['needs_review'] === 1,
    createdAt: numberField(row, 'created_at'),
    updatedAt: numberField(row, 'updated_at'),
  };
  company = withOptionalText(company, 'name', optionalTextField(row, 'name'));
  company = withOptionalText(company, 'corporateNumber', optionalTextField(row, 'corporate_number'));
  company = withOptionalText(company, 'industry', optionalTextField(row, 'industry'));
  company = withOptionalText(company, 'location', optionalTextField(row, 'location'));
  company = withOptionalText(company, 'businessSummary', optionalTextField(row, 'business_summary'));
  company = withOptionalText(company, 'publicWindow', optionalTextField(row, 'public_window'));
  company = withOptionalText(company, 'sourceLabel', optionalTextField(row, 'source_label'));
  company = withOptionalText(company, 'sourceUrl', optionalTextField(row, 'source_url'));
  company = withOptionalText(company, 'confidence', optionalTextField(row, 'confidence'));
  const fetchedAt: number | undefined = optionalNumberField(row, 'fetched_at');
  return fetchedAt !== undefined ? { ...company, fetchedAt } : company;
}

function rowToScore(row: Record<string, unknown>): CrmScoreRecord {
  const component = (key: string): number | null => optionalNumberField(row, key) ?? null;
  let score: CrmScoreRecord = {
    id: textField(row, 'id'),
    companyId: textField(row, 'company_id'),
    rubricVersion: textField(row, 'rubric_version'),
    improvementNeed: component('improvement_need'),
    eol: component('eol'),
    refreshNeed: component('refresh_need'),
    scaleFit: component('scale_fit'),
    specialtyFit: component('specialty_fit'),
    explicitInterest: component('explicit_interest'),
    createdAt: numberField(row, 'created_at'),
  };
  score = withOptionalText(score, 'evidence', optionalTextField(row, 'evidence'));
  score = withOptionalText(score, 'assessedBy', optionalTextField(row, 'assessed_by'));
  return score;
}

function rowToDeal(row: Record<string, unknown>): CrmDealRecord {
  let deal: CrmDealRecord = {
    id: textField(row, 'id'),
    companyId: textField(row, 'company_id'),
    stage: textField(row, 'stage'),
    createdAt: numberField(row, 'created_at'),
    updatedAt: numberField(row, 'updated_at'),
  };
  const amount: number | undefined = optionalNumberField(row, 'amount');
  if (amount !== undefined) deal = { ...deal, amount };
  deal = withOptionalText(deal, 'outcome', optionalTextField(row, 'outcome'));
  deal = withOptionalText(deal, 'lostReason', optionalTextField(row, 'lost_reason'));
  const nextAt: number | undefined = optionalNumberField(row, 'next_action_at');
  return nextAt !== undefined ? { ...deal, nextActionAt: nextAt } : deal;
}

function rowToActivity(row: Record<string, unknown>): CrmActivityRecord {
  let activity: CrmActivityRecord = {
    id: textField(row, 'id'),
    companyId: textField(row, 'company_id'),
    occurredAt: numberField(row, 'occurred_at'),
  };
  activity = withOptionalText(activity, 'note', optionalTextField(row, 'note'));
  activity = withOptionalText(activity, 'channel', optionalTextField(row, 'channel'));
  activity = withOptionalText(activity, 'outcome', optionalTextField(row, 'outcome'));
  activity = withOptionalText(activity, 'nextAction', optionalTextField(row, 'next_action'));
  return activity;
}

class SqliteAuditDatabase implements AuditDatabase {
  readonly #db: SqliteDatabaseSync;
  readonly #path: string;

  constructor(db: SqliteDatabaseSync, path: string) {
    this.#db = db;
    this.#path = path;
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
    // JSON不正・非オブジェクトを空レコードで挿入すると denied_at が空の
    // 異常行になり、purgeConsentDenialsBefore で永遠に消えない。挿入せず
    // 例外で通知する (台帳テキストの検証と同じ扱い)。
    const value: unknown = JSON.parse(payload);
    if (!isRecord(value)) {
      throw new TypeError('Consent denial line must be a JSON object.');
    }
    const parsed: Record<string, unknown> = value;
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

  recordUsageEvent(event: UsageEventRecord): void {
    this.#db.prepare(
      'INSERT INTO usage_events (ts, session_hash, event, mode, browser_family, device_kind, referrer_host) VALUES (?, ?, ?, ?, ?, ?, ?)',
    ).run(
      event.ts, event.sessionHash, event.event,
      event.mode ?? null, event.browserFamily ?? null, event.deviceKind ?? null, event.referrerHost ?? null,
    );
  }

  loadUsageEventsSince(sinceMs: number): UsageEventRecord[] {
    const rows: unknown[] = this.#db.prepare(
      'SELECT ts, session_hash, event, mode, browser_family, device_kind, referrer_host FROM usage_events WHERE ts >= ? ORDER BY ts',
    ).all(sinceMs);
    return rows.filter(isRecord).map((row) => {
      const base: UsageEventRecord = {
        ts: typeof row['ts'] === 'number' ? row['ts'] : 0,
        sessionHash: textField(row, 'session_hash'),
        event: textField(row, 'event'),
      };
      const mode: string | undefined = optionalTextField(row, 'mode');
      const withMode: UsageEventRecord = mode !== undefined ? { ...base, mode } : base;
      const browser: string | undefined = optionalTextField(row, 'browser_family');
      const withBrowser: UsageEventRecord = browser !== undefined ? { ...withMode, browserFamily: browser } : withMode;
      const device: string | undefined = optionalTextField(row, 'device_kind');
      const withDevice: UsageEventRecord = device !== undefined ? { ...withBrowser, deviceKind: device } : withBrowser;
      const referrer: string | undefined = optionalTextField(row, 'referrer_host');
      return referrer !== undefined ? { ...withDevice, referrerHost: referrer } : withDevice;
    });
  }

  purgeUsageEventsBefore(cutoffMs: number): number {
    const result: { changes?: number } = this.#db.prepare(
      'DELETE FROM usage_events WHERE ts < ?',
    ).run(cutoffMs);
    return typeof result.changes === 'number' ? result.changes : 0;
  }

  purgeConsentDenialsBefore(cutoffIso: string): number {
    const result: { changes?: number } = this.#db.prepare(
      "DELETE FROM consent_denials WHERE denied_at < ? AND denied_at <> ''",
    ).run(cutoffIso);
    return typeof result.changes === 'number' ? result.changes : 0;
  }

  upsertCompany(company: Omit<CompanyRecord, 'id' | 'createdAt' | 'updatedAt'>): CompanyRecord {
    const now: number = Date.now();
    const existing = this.getCompanyByDomain(company.domain);
    const id: string = existing?.id ?? randomUUID();
    this.#db.prepare(`
      INSERT INTO companies (
        id, domain, registrable_domain, name, corporate_number, industry, location,
        business_summary, public_window, needs_review, source_label, source_url,
        confidence, fetched_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(domain) DO UPDATE SET
        registrable_domain = excluded.registrable_domain,
        name = COALESCE(excluded.name, companies.name),
        corporate_number = COALESCE(excluded.corporate_number, companies.corporate_number),
        industry = COALESCE(excluded.industry, companies.industry),
        location = COALESCE(excluded.location, companies.location),
        business_summary = COALESCE(excluded.business_summary, companies.business_summary),
        public_window = COALESCE(excluded.public_window, companies.public_window),
        needs_review = excluded.needs_review,
        source_label = excluded.source_label,
        source_url = excluded.source_url,
        confidence = excluded.confidence,
        fetched_at = excluded.fetched_at,
        updated_at = excluded.updated_at
    `).run(
      id, company.domain, company.registrableDomain,
      company.name ?? null, company.corporateNumber ?? null, company.industry ?? null,
      company.location ?? null, company.businessSummary ?? null, company.publicWindow ?? null,
      company.needsReview ? 1 : 0, company.sourceLabel ?? null, company.sourceUrl ?? null,
      company.confidence ?? null, company.fetchedAt ?? null,
      existing?.createdAt ?? now, now,
    );
    const saved: CompanyRecord | null = this.getCompany(id);
    if (saved === null) throw new Error('Company upsert did not persist.');
    return saved;
  }

  getCompany(id: string): CompanyRecord | null {
    const row: unknown = this.#db.prepare('SELECT * FROM companies WHERE id = ?').get(id);
    return isRecord(row) ? rowToCompany(row) : null;
  }

  getCompanyByDomain(domain: string): CompanyRecord | null {
    const row: unknown = this.#db.prepare('SELECT * FROM companies WHERE domain = ?').get(domain);
    return isRecord(row) ? rowToCompany(row) : null;
  }

  listCompanies(): CompanyRecord[] {
    const rows: unknown[] = this.#db.prepare('SELECT * FROM companies ORDER BY domain').all();
    return rows.filter(isRecord).map(rowToCompany);
  }

  addCrmContact(contact: Omit<CrmContactRecord, 'id'>): CrmContactRecord {
    const id: string = randomUUID();
    this.#db.prepare(
      'INSERT INTO crm_contacts (id, company_id, label, channel, value, basis, basis_url, contactable, verified_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
    ).run(
      id, contact.companyId, contact.label ?? null, contact.channel ?? null,
      contact.value ?? null, contact.basis ?? null, contact.basisUrl ?? null,
      contact.contactable ? 1 : 0, contact.verifiedAt ?? null,
    );
    return { ...contact, id };
  }

  addSuppression(entry: { keyValue: string; kind: string; reason?: string; source?: string }): void {
    this.#db.prepare(
      'INSERT OR IGNORE INTO crm_suppressions (id, key_value, kind, reason, source, created_at) VALUES (?, ?, ?, ?, ?, ?)',
    ).run(randomUUID(), entry.keyValue, entry.kind, entry.reason ?? null, entry.source ?? null, Date.now());
  }

  isSuppressed(keyValue: string): boolean {
    const row: unknown = this.#db.prepare('SELECT 1 AS one FROM crm_suppressions WHERE key_value = ?').get(keyValue);
    return isRecord(row);
  }

  saveLeadScore(score: Omit<CrmScoreRecord, 'id' | 'createdAt'>): CrmScoreRecord {
    const created: CrmScoreRecord = { ...score, id: randomUUID(), createdAt: Date.now() };
    this.#db.prepare(
      'INSERT INTO crm_scores (id, company_id, rubric_version, improvement_need, eol, refresh_need, scale_fit, specialty_fit, explicit_interest, evidence, assessed_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
    ).run(
      created.id, created.companyId, created.rubricVersion,
      created.improvementNeed ?? null, created.eol ?? null, created.refreshNeed ?? null,
      created.scaleFit ?? null, created.specialtyFit ?? null, created.explicitInterest ?? null,
      created.evidence ?? null, created.assessedBy ?? null, created.createdAt,
    );
    return created;
  }

  loadLeadScores(companyId: string): CrmScoreRecord[] {
    const rows: unknown[] = this.#db.prepare(
      'SELECT * FROM crm_scores WHERE company_id = ? ORDER BY created_at',
    ).all(companyId);
    return rows.filter(isRecord).map(rowToScore);
  }

  addProposal(proposal: Omit<CrmProposalRecord, 'id' | 'createdAt' | 'status' | 'reviewer' | 'reviewedAt'>): CrmProposalRecord {
    const created: CrmProposalRecord = { ...proposal, id: randomUUID(), status: 'draft', createdAt: Date.now() };
    this.#db.prepare(
      'INSERT INTO crm_proposals (id, company_id, category, status, evidence_ref, created_at) VALUES (?, ?, ?, ?, ?, ?)',
    ).run(created.id, created.companyId, created.category, created.status, created.evidenceRef ?? null, created.createdAt);
    return created;
  }

  reviewProposal(id: string, status: string, reviewer: string): boolean {
    const result: { changes?: number } = this.#db.prepare(
      "UPDATE crm_proposals SET status = ?, reviewer = ?, reviewed_at = ? WHERE id = ?",
    ).run(status, reviewer, Date.now(), id);
    return typeof result.changes === 'number' && result.changes > 0;
  }

  saveDeal(deal: Omit<CrmDealRecord, 'id' | 'createdAt' | 'updatedAt'> & { id?: string }): CrmDealRecord {
    const now: number = Date.now();
    const existing: CrmDealRecord | null = deal.id !== undefined ? this.getDeal(deal.id) : null;
    const saved: CrmDealRecord = {
      ...deal,
      id: existing?.id ?? deal.id ?? randomUUID(),
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    };
    this.#db.prepare(`
      INSERT INTO crm_deals (id, company_id, stage, amount, outcome, lost_reason, next_action_at, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        stage = excluded.stage, amount = excluded.amount, outcome = excluded.outcome,
        lost_reason = excluded.lost_reason, next_action_at = excluded.next_action_at,
        updated_at = excluded.updated_at
    `).run(
      saved.id, saved.companyId, saved.stage, saved.amount ?? null, saved.outcome ?? null,
      saved.lostReason ?? null, saved.nextActionAt ?? null, saved.createdAt, saved.updatedAt,
    );
    return saved;
  }

  getDeal(id: string): CrmDealRecord | null {
    const row: unknown = this.#db.prepare('SELECT * FROM crm_deals WHERE id = ?').get(id);
    return isRecord(row) ? rowToDeal(row) : null;
  }

  addActivity(activity: Omit<CrmActivityRecord, 'id'>): CrmActivityRecord {
    const created: CrmActivityRecord = { ...activity, id: randomUUID() };
    this.#db.prepare(
      'INSERT INTO crm_activities (id, company_id, note, channel, occurred_at, outcome, next_action) VALUES (?, ?, ?, ?, ?, ?, ?)',
    ).run(
      created.id, created.companyId, created.note ?? null, created.channel ?? null,
      created.occurredAt, created.outcome ?? null, created.nextAction ?? null,
    );
    return created;
  }

  loadActivities(companyId: string): CrmActivityRecord[] {
    const rows: unknown[] = this.#db.prepare(
      'SELECT * FROM crm_activities WHERE company_id = ? ORDER BY occurred_at',
    ).all(companyId);
    return rows.filter(isRecord).map(rowToActivity);
  }

  storageInfo(): { dbBytes: number; walBytes: number } {
    const sizeOf = (path: string): number => {
      try { return statSync(path).size; } catch { return 0; }
    };
    return { dbBytes: sizeOf(this.#path), walBytes: sizeOf(`${this.#path}-wal`) };
  }

  integrityCheck(): boolean {
    const row: unknown = this.#db.prepare('PRAGMA integrity_check').get();
    return isRecord(row) && Object.values(row)[0] === 'ok';
  }

  checkpoint(): void {
    this.#db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  }

  close(): void {
    this.#db.close();
  }
}

/**
 * 新規作成した DB の権限を 0600 に寄せる best-effort (本体と WAL/SHM)。
 * Node 22 の DatabaseSync コンストラクタにはファイル権限のオプションが
 * 無く、未知のオプションは無視されるため、作成後に chmodSync で揃える。
 * 失敗 (存在しない・chmod不可) は無視する。既存ファイルには呼ばない。
 */
function tightenNewDatabaseFilePermissions(path: string): void {
  for (const candidate of [path, `${path}-wal`, `${path}-shm`]) {
    try {
      chmodSync(candidate, 0o600);
    } catch {
      // best-effort: 作成されていない/権限変更できない場合は無視する。
    }
  }
}

/**
 * DB を開く。node:sqlite が使えない環境では null を返す (フォールバック用)。
 * ファイルの破損・初期化失敗も null を返すが、その場合は初期化途中の
 * 接続を閉じ、使えない環境とは区別してエラーをログする。
 * パスにはファイルパス、またはテスト用の ':memory:' を渡せる。
 * ':memory:' では WAL プラグマは無視されるためそのまま適用する。
 * 新規作成の場合のみ、DB ファイルの権限を 0600 に寄せる (best-effort)。
 */
export async function openAuditDatabaseIfAvailable(path: string): Promise<AuditDatabase | null> {
  let moduleShape: SqliteModuleShape | null = null;
  try {
    const loaded: unknown = await import('node:sqlite');
    if (isRecord(loaded) && isSqliteDatabaseCtor(loaded['DatabaseSync'])) {
      moduleShape = { DatabaseSync: loaded['DatabaseSync'] };
    }
  } catch {
    moduleShape = null;
  }
  if (moduleShape === null) return null;
  const isMemoryPath: boolean = path === ':memory:';
  const existedBeforeOpen: boolean = isMemoryPath || existsSync(path);
  let db: SqliteDatabaseSync | null = null;
  try {
    db = new moduleShape.DatabaseSync(path);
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
    if (!existedBeforeOpen) tightenNewDatabaseFilePermissions(path);
    return new SqliteAuditDatabase(db, path);
  } catch (error) {
    // 初期化途中で失敗した接続を閉じて fd リークを防ぐ。
    if (db !== null) {
      try {
        db.close();
      } catch {
        // 二重クローズ等は無視する。
      }
    }
    if (!existedBeforeOpen) tightenNewDatabaseFilePermissions(path);
    console.error(
      `[securi] audit database initialization failed for ${path}: ${error instanceof Error ? error.message : String(error)}`,
    );
    return null;
  }
}
