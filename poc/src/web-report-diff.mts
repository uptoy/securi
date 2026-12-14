// 診断レポート差分: 2つのレポート (checks 配列を持つ素データ) の所見ごとの変化を列挙する純粋関数。
// 入力は unknown で受け取り実行時に検証する。観測値などの自由文字列は結果に含めない。
// 採点ロジックには依存しない独立モジュール。

export const CHECK_STATUSES = [
  'observed',
  'missing',
  'review',
  'unconfirmed',
  'not-applicable',
] as const;
export type CheckStatus = (typeof CHECK_STATUSES)[number];

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'none'] as const;
export type Severity = (typeof SEVERITIES)[number];

export interface ParsedCheck {
  id: string;
  status: CheckStatus;
  severity: Severity | null;
}

export interface ParsedReport {
  checks: ParsedCheck[];
}

export type DiffEntry =
  | { id: string; kind: 'added'; status: CheckStatus; severity: Severity | null }
  | { id: string; kind: 'resolved'; status: CheckStatus; severity: Severity | null }
  | { id: string; kind: 'unverified'; status: CheckStatus; severity: Severity | null }
  | { id: string; kind: 'status-change'; from: CheckStatus; to: CheckStatus }
  | { id: string; kind: 'severity-change'; from: Severity | null; to: Severity | null };

/**
 * Coverage gate for `resolved` (ASM-HISTORY-DESIGN §4.2). A check id that
 * disappears from `after` is `resolved` only when the after scan evaluated it;
 * otherwise it is `unverified`. Supply at least one set to enable the gate:
 * ids in `afterUnevaluatedIds` are unverified, and when `afterEvaluatedIds`
 * is supplied every disappeared id outside it is unverified. With neither
 * set supplied, the legacy 2-argument behaviour is preserved (see §6 note:
 * this module stays the primitive; the lifecycle differ owns gating).
 */
export interface DiffOptions {
  readonly afterEvaluatedIds?: readonly string[];
  readonly afterUnevaluatedIds?: readonly string[];
}

export interface ReportSummary {
  total: number;
  byStatus: Record<CheckStatus, number>;
  applicable: number;
  observed: number;
  coverage: number;
}

export interface SummaryDelta {
  total: number;
  byStatus: Record<CheckStatus, number>;
  applicable: number;
  observed: number;
  coverage: number;
}

export interface DiffResult {
  changes: DiffEntry[];
  summary: {
    before: ReportSummary;
    after: ReportSummary;
    delta: SummaryDelta;
  };
}

const STATUS_SET: ReadonlySet<string> = new Set(CHECK_STATUSES);
const SEVERITY_SET: ReadonlySet<string> = new Set(SEVERITIES);
const KIND_RANK: Record<DiffEntry['kind'], number> = {
  added: 0,
  resolved: 0,
  unverified: 0,
  'status-change': 0,
  'severity-change': 1,
};

function fail(label: string, path: string, reason: string): never {
  throw new TypeError(`web-report-diff: ${label}.${path} ${reason}`);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isCheckStatus(value: unknown): value is CheckStatus {
  return typeof value === 'string' && STATUS_SET.has(value);
}

function isSeverity(value: unknown): value is Severity {
  return typeof value === 'string' && SEVERITY_SET.has(value);
}

function parseCheck(raw: unknown, label: string, index: number): ParsedCheck {
  const path = `checks[${String(index)}]`;
  if (!isRecord(raw)) {
    fail(label, path, 'must be an object');
  }
  const id: unknown = raw['id'];
  if (typeof id !== 'string' || id.trim() === '') {
    fail(label, `${path}.id`, 'must be a non-empty string');
  }
  const status: unknown = raw['status'];
  if (!isCheckStatus(status)) {
    fail(label, `${path}.status`, 'must be one of the supported statuses');
  }
  const rawSeverity: unknown = raw['severity'];
  let severity: Severity | null = null;
  if (rawSeverity !== undefined && rawSeverity !== null) {
    if (!isSeverity(rawSeverity)) {
      fail(label, `${path}.severity`, 'must be one of the supported severities or null');
    }
    severity = rawSeverity;
  }
  return { id, status, severity };
}

// status / severity / id 以外のフィールド (観測値や詳細文など) は読み取らず結果に含めない。
export function parseReport(input: unknown, label: string = 'report'): ParsedReport {
  if (!isRecord(input)) {
    fail(label, '', 'must be an object');
  }
  const rawChecks: unknown = input['checks'];
  if (!Array.isArray(rawChecks)) {
    fail(label, 'checks', 'must be an array');
  }
  const checks: ParsedCheck[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < rawChecks.length; i += 1) {
    const check = parseCheck(rawChecks[i], label, i);
    if (seen.has(check.id)) {
      fail(label, `checks[${String(i)}].id`, 'duplicates an earlier check id');
    }
    seen.add(check.id);
    checks.push(check);
  }
  checks.sort(compareById);
  return { checks };
}

function compareById(a: ParsedCheck, b: ParsedCheck): number {
  if (a.id < b.id) return -1;
  if (a.id > b.id) return 1;
  return 0;
}

function compareEntries(a: DiffEntry, b: DiffEntry): number {
  if (a.id < b.id) return -1;
  if (a.id > b.id) return 1;
  return KIND_RANK[a.kind] - KIND_RANK[b.kind];
}

function summarize(report: ParsedReport): ReportSummary {
  const byStatus: Record<CheckStatus, number> = {
    observed: 0,
    missing: 0,
    review: 0,
    unconfirmed: 0,
    'not-applicable': 0,
  };
  for (const check of report.checks) {
    byStatus[check.status] += 1;
  }
  const total = report.checks.length;
  const applicable = total - byStatus['not-applicable'];
  const observed = byStatus['observed'];
  return {
    total,
    byStatus,
    applicable,
    observed,
    coverage: applicable === 0 ? 0 : observed / applicable,
  };
}

function toIndex(report: ParsedReport): Map<string, ParsedCheck> {
  const map = new Map<string, ParsedCheck>();
  for (const check of report.checks) {
    map.set(check.id, check);
  }
  return map;
}

function wasAfterEvaluated(id: string, options: DiffOptions): boolean {
  if (options.afterUnevaluatedIds?.includes(id) === true) return false;
  if (options.afterEvaluatedIds !== undefined) return options.afterEvaluatedIds.includes(id);
  return true;
}

export function diffReports(beforeInput: unknown, afterInput: unknown, options: DiffOptions = {}): DiffResult {
  const before = parseReport(beforeInput, 'before');
  const after = parseReport(afterInput, 'after');
  const beforeById = toIndex(before);
  const afterById = toIndex(after);
  const changes: DiffEntry[] = [];

  for (const afterCheck of after.checks) {
    const beforeCheck = beforeById.get(afterCheck.id);
    if (beforeCheck === undefined) {
      changes.push({
        id: afterCheck.id,
        kind: 'added',
        status: afterCheck.status,
        severity: afterCheck.severity,
      });
      continue;
    }
    if (beforeCheck.status !== afterCheck.status) {
      changes.push({
        id: afterCheck.id,
        kind: 'status-change',
        from: beforeCheck.status,
        to: afterCheck.status,
      });
    }
    if (beforeCheck.severity !== afterCheck.severity) {
      changes.push({
        id: afterCheck.id,
        kind: 'severity-change',
        from: beforeCheck.severity,
        to: afterCheck.severity,
      });
    }
  }
  for (const beforeCheck of before.checks) {
    if (!afterById.has(beforeCheck.id)) {
      changes.push({
        id: beforeCheck.id,
        kind: wasAfterEvaluated(beforeCheck.id, options) ? 'resolved' : 'unverified',
        status: beforeCheck.status,
        severity: beforeCheck.severity,
      });
    }
  }
  changes.sort(compareEntries);

  const beforeSummary = summarize(before);
  const afterSummary = summarize(after);
  const deltaByStatus: Record<CheckStatus, number> = {
    observed: 0,
    missing: 0,
    review: 0,
    unconfirmed: 0,
    'not-applicable': 0,
  };
  for (const status of CHECK_STATUSES) {
    deltaByStatus[status] = afterSummary.byStatus[status] - beforeSummary.byStatus[status];
  }
  return {
    changes,
    summary: {
      before: beforeSummary,
      after: afterSummary,
      delta: {
        total: afterSummary.total - beforeSummary.total,
        byStatus: deltaByStatus,
        applicable: afterSummary.applicable - beforeSummary.applicable,
        observed: afterSummary.observed - beforeSummary.observed,
        coverage: afterSummary.coverage - beforeSummary.coverage,
      },
    },
  };
}
