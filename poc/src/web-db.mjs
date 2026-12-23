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
function numberField(record, key) {
    const value = record[key];
    return typeof value === 'number' ? value : 0;
}
function optionalNumberField(record, key) {
    const value = record[key];
    return typeof value === 'number' ? value : undefined;
}
function withOptionalText(base, key, value) {
    return value !== undefined ? { ...base, [key]: value } : base;
}
function rowToCompany(row) {
    let company = {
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
    const fetchedAt = optionalNumberField(row, 'fetched_at');
    return fetchedAt !== undefined ? { ...company, fetchedAt } : company;
}
function rowToScore(row) {
    const component = (key) => optionalNumberField(row, key) ?? null;
    let score = {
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
function rowToDeal(row) {
    let deal = {
        id: textField(row, 'id'),
        companyId: textField(row, 'company_id'),
        stage: textField(row, 'stage'),
        createdAt: numberField(row, 'created_at'),
        updatedAt: numberField(row, 'updated_at'),
    };
    const amount = optionalNumberField(row, 'amount');
    if (amount !== undefined)
        deal = { ...deal, amount };
    deal = withOptionalText(deal, 'outcome', optionalTextField(row, 'outcome'));
    deal = withOptionalText(deal, 'lostReason', optionalTextField(row, 'lost_reason'));
    const nextAt = optionalNumberField(row, 'next_action_at');
    return nextAt !== undefined ? { ...deal, nextActionAt: nextAt } : deal;
}
function rowToActivity(row) {
    let activity = {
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
class SqliteAuditDatabase {
    #db;
    #path;
    constructor(db, path) {
        this.#db = db;
        this.#path = path;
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
        // JSON不正・非オブジェクトを空レコードで挿入すると denied_at が空の
        // 異常行になり、purgeConsentDenialsBefore で永遠に消えない。挿入せず
        // 例外で通知する (台帳テキストの検証と同じ扱い)。
        const value = JSON.parse(payload);
        if (!isRecord(value)) {
            throw new TypeError('Consent denial line must be a JSON object.');
        }
        const parsed = value;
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
    recordUsageEvent(event) {
        this.#db.prepare('INSERT INTO usage_events (ts, session_hash, event, mode, browser_family, device_kind, referrer_host) VALUES (?, ?, ?, ?, ?, ?, ?)').run(event.ts, event.sessionHash, event.event, event.mode ?? null, event.browserFamily ?? null, event.deviceKind ?? null, event.referrerHost ?? null);
    }
    loadUsageEventsSince(sinceMs) {
        const rows = this.#db.prepare('SELECT ts, session_hash, event, mode, browser_family, device_kind, referrer_host FROM usage_events WHERE ts >= ? ORDER BY ts').all(sinceMs);
        return rows.filter(isRecord).map((row) => {
            const base = {
                ts: typeof row['ts'] === 'number' ? row['ts'] : 0,
                sessionHash: textField(row, 'session_hash'),
                event: textField(row, 'event'),
            };
            const mode = optionalTextField(row, 'mode');
            const withMode = mode !== undefined ? { ...base, mode } : base;
            const browser = optionalTextField(row, 'browser_family');
            const withBrowser = browser !== undefined ? { ...withMode, browserFamily: browser } : withMode;
            const device = optionalTextField(row, 'device_kind');
            const withDevice = device !== undefined ? { ...withBrowser, deviceKind: device } : withBrowser;
            const referrer = optionalTextField(row, 'referrer_host');
            return referrer !== undefined ? { ...withDevice, referrerHost: referrer } : withDevice;
        });
    }
    purgeUsageEventsBefore(cutoffMs) {
        const result = this.#db.prepare('DELETE FROM usage_events WHERE ts < ?').run(cutoffMs);
        return typeof result.changes === 'number' ? result.changes : 0;
    }
    purgeConsentDenialsBefore(cutoffIso) {
        const result = this.#db.prepare("DELETE FROM consent_denials WHERE denied_at < ? AND denied_at <> ''").run(cutoffIso);
        return typeof result.changes === 'number' ? result.changes : 0;
    }
    upsertCompany(company) {
        const now = Date.now();
        const existing = this.getCompanyByDomain(company.domain);
        const id = existing?.id ?? randomUUID();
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
    `).run(id, company.domain, company.registrableDomain, company.name ?? null, company.corporateNumber ?? null, company.industry ?? null, company.location ?? null, company.businessSummary ?? null, company.publicWindow ?? null, company.needsReview ? 1 : 0, company.sourceLabel ?? null, company.sourceUrl ?? null, company.confidence ?? null, company.fetchedAt ?? null, existing?.createdAt ?? now, now);
        const saved = this.getCompany(id);
        if (saved === null)
            throw new Error('Company upsert did not persist.');
        return saved;
    }
    getCompany(id) {
        const row = this.#db.prepare('SELECT * FROM companies WHERE id = ?').get(id);
        return isRecord(row) ? rowToCompany(row) : null;
    }
    getCompanyByDomain(domain) {
        const row = this.#db.prepare('SELECT * FROM companies WHERE domain = ?').get(domain);
        return isRecord(row) ? rowToCompany(row) : null;
    }
    listCompanies() {
        const rows = this.#db.prepare('SELECT * FROM companies ORDER BY domain').all();
        return rows.filter(isRecord).map(rowToCompany);
    }
    addCrmContact(contact) {
        const id = randomUUID();
        this.#db.prepare('INSERT INTO crm_contacts (id, company_id, label, channel, value, basis, basis_url, contactable, verified_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(id, contact.companyId, contact.label ?? null, contact.channel ?? null, contact.value ?? null, contact.basis ?? null, contact.basisUrl ?? null, contact.contactable ? 1 : 0, contact.verifiedAt ?? null);
        return { ...contact, id };
    }
    addSuppression(entry) {
        this.#db.prepare('INSERT OR IGNORE INTO crm_suppressions (id, key_value, kind, reason, source, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(randomUUID(), entry.keyValue, entry.kind, entry.reason ?? null, entry.source ?? null, Date.now());
    }
    isSuppressed(keyValue) {
        const row = this.#db.prepare('SELECT 1 AS one FROM crm_suppressions WHERE key_value = ?').get(keyValue);
        return isRecord(row);
    }
    saveLeadScore(score) {
        const created = { ...score, id: randomUUID(), createdAt: Date.now() };
        this.#db.prepare('INSERT INTO crm_scores (id, company_id, rubric_version, improvement_need, eol, refresh_need, scale_fit, specialty_fit, explicit_interest, evidence, assessed_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').run(created.id, created.companyId, created.rubricVersion, created.improvementNeed ?? null, created.eol ?? null, created.refreshNeed ?? null, created.scaleFit ?? null, created.specialtyFit ?? null, created.explicitInterest ?? null, created.evidence ?? null, created.assessedBy ?? null, created.createdAt);
        return created;
    }
    loadLeadScores(companyId) {
        const rows = this.#db.prepare('SELECT * FROM crm_scores WHERE company_id = ? ORDER BY created_at').all(companyId);
        return rows.filter(isRecord).map(rowToScore);
    }
    addProposal(proposal) {
        const created = { ...proposal, id: randomUUID(), status: 'draft', createdAt: Date.now() };
        this.#db.prepare('INSERT INTO crm_proposals (id, company_id, category, status, evidence_ref, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(created.id, created.companyId, created.category, created.status, created.evidenceRef ?? null, created.createdAt);
        return created;
    }
    reviewProposal(id, status, reviewer) {
        const result = this.#db.prepare("UPDATE crm_proposals SET status = ?, reviewer = ?, reviewed_at = ? WHERE id = ?").run(status, reviewer, Date.now(), id);
        return typeof result.changes === 'number' && result.changes > 0;
    }
    saveDeal(deal) {
        const now = Date.now();
        const existing = deal.id !== undefined ? this.getDeal(deal.id) : null;
        const saved = {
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
    `).run(saved.id, saved.companyId, saved.stage, saved.amount ?? null, saved.outcome ?? null, saved.lostReason ?? null, saved.nextActionAt ?? null, saved.createdAt, saved.updatedAt);
        return saved;
    }
    getDeal(id) {
        const row = this.#db.prepare('SELECT * FROM crm_deals WHERE id = ?').get(id);
        return isRecord(row) ? rowToDeal(row) : null;
    }
    addActivity(activity) {
        const created = { ...activity, id: randomUUID() };
        this.#db.prepare('INSERT INTO crm_activities (id, company_id, note, channel, occurred_at, outcome, next_action) VALUES (?, ?, ?, ?, ?, ?, ?)').run(created.id, created.companyId, created.note ?? null, created.channel ?? null, created.occurredAt, created.outcome ?? null, created.nextAction ?? null);
        return created;
    }
    loadActivities(companyId) {
        const rows = this.#db.prepare('SELECT * FROM crm_activities WHERE company_id = ? ORDER BY occurred_at').all(companyId);
        return rows.filter(isRecord).map(rowToActivity);
    }
    storageInfo() {
        const sizeOf = (path) => {
            try {
                return statSync(path).size;
            }
            catch {
                return 0;
            }
        };
        return { dbBytes: sizeOf(this.#path), walBytes: sizeOf(`${this.#path}-wal`) };
    }
    integrityCheck() {
        const row = this.#db.prepare('PRAGMA integrity_check').get();
        return isRecord(row) && Object.values(row)[0] === 'ok';
    }
    checkpoint() {
        this.#db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    }
    close() {
        this.#db.close();
    }
}
/**
 * 新規作成した DB の権限を 0600 に寄せる best-effort (本体と WAL/SHM)。
 * Node 22 の DatabaseSync コンストラクタにはファイル権限のオプションが
 * 無く、未知のオプションは無視されるため、作成後に chmodSync で揃える。
 * 失敗 (存在しない・chmod不可) は無視する。既存ファイルには呼ばない。
 */
function tightenNewDatabaseFilePermissions(path) {
    for (const candidate of [path, `${path}-wal`, `${path}-shm`]) {
        try {
            chmodSync(candidate, 0o600);
        }
        catch {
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
export async function openAuditDatabaseIfAvailable(path) {
    let moduleShape = null;
    try {
        const loaded = await import('node:sqlite');
        if (isRecord(loaded) && isSqliteDatabaseCtor(loaded['DatabaseSync'])) {
            moduleShape = { DatabaseSync: loaded['DatabaseSync'] };
        }
    }
    catch {
        moduleShape = null;
    }
    if (moduleShape === null)
        return null;
    const isMemoryPath = path === ':memory:';
    const existedBeforeOpen = isMemoryPath || existsSync(path);
    let db = null;
    try {
        db = new moduleShape.DatabaseSync(path);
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
        if (!existedBeforeOpen)
            tightenNewDatabaseFilePermissions(path);
        return new SqliteAuditDatabase(db, path);
    }
    catch (error) {
        // 初期化途中で失敗した接続を閉じて fd リークを防ぐ。
        if (db !== null) {
            try {
                db.close();
            }
            catch {
                // 二重クローズ等は無視する。
            }
        }
        if (!existedBeforeOpen)
            tightenNewDatabaseFilePermissions(path);
        console.error(`[securi] audit database initialization failed for ${path}: ${error instanceof Error ? error.message : String(error)}`);
        return null;
    }
}
