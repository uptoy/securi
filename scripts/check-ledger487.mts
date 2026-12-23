// Verifies CODE-REVIEW-FINDINGS.json (487-row audit ledger):
// - row count, unique ids, id order identical to the base commit ledger
// - summary and priority_counts recomputed from status_updated x priority
// - status_updated values within the allowed classification set
// - refresh.head exists in git and is an ancestor of HEAD (or HEAD itself)
// Exit 0 only when every check passes. Read-only: never rewrites the ledger.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ledgerPath = resolve(root, 'CODE-REVIEW-FINDINGS.json');
const ALLOWED: ReadonlySet<unknown> = new Set([
  'RESOLVED', 'OPEN', 'OWNER-GATED', 'DUPLICATE',
  'FALSE-POSITIVE', 'DEFERRED-BY-DESIGN', 'UNVERIFIED',
]);
// (base ledger = earliest tracked version of CODE-REVIEW-FINDINGS.json)

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

// Reads one field of a JSON row. A non-record row has no fields.
function rowValue(row: unknown, key: string): unknown {
  return isRecord(row) ? row[key] : undefined;
}

const failures: string[] = [];
const fail = (msg: string): void => {
  failures.push(msg);
};

const ledger: unknown = JSON.parse(readFileSync(ledgerPath, 'utf8'));
if (!isRecord(ledger)) {
  console.error('ledger487: findings is not an array');
  process.exit(1);
}
const findings: unknown = ledger['findings'];
if (!isUnknownArray(findings)) {
  console.error('ledger487: findings is not an array');
  process.exit(1);
}
const rows: readonly unknown[] = findings;
if (rows.length !== 487) fail(`row count ${String(rows.length)} !== 487`);

const ids: unknown[] = rows.map((r) => rowValue(r, 'id'));
if (new Set(ids).size !== ids.length) fail('duplicate finding ids');

try {
  // The ledger file was first tracked after the audit commit recorded in
  // its `commit` field; use the earliest tracked version as the order base.
  const firstCommit = execFileSync('git', ['log', '--reverse', '--format=%H', '-1', '--', 'CODE-REVIEW-FINDINGS.json'], {
    cwd: root, encoding: 'utf8',
  }).trim();
  const baseRaw = execFileSync('git', ['show', `${firstCommit}:CODE-REVIEW-FINDINGS.json`], {
    cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024,
  });
  const baseLedger: unknown = JSON.parse(baseRaw);
  const baseFindings: unknown = isRecord(baseLedger) ? baseLedger['findings'] : undefined;
  if (!isUnknownArray(baseFindings)) {
    throw new Error('base ledger findings is not an array');
  }
  const baseIds: unknown[] = baseFindings.map((r) => rowValue(r, 'id'));
  if (baseIds.length !== ids.length || baseIds.some((id, i) => id !== ids[i])) {
    fail(`finding id order differs from earliest tracked ledger (${firstCommit.slice(0, 8)})`);
  }
} catch (err) {
  const detail: string = err instanceof Error ? (err.message.split('\n')[0] ?? '') : String(err);
  fail(`cannot read base ledger from git: ${detail}`);
}

for (const row of rows) {
  if (!ALLOWED.has(rowValue(row, 'status_updated'))) {
    fail(`${String(rowValue(row, 'id'))}: status_updated "${String(rowValue(row, 'status_updated'))}" not in allowed set`);
  }
  if (rowValue(row, 'updatedAt') !== '2026-12-14') fail(`${String(rowValue(row, 'id'))}: updatedAt "${String(rowValue(row, 'updatedAt'))}" !== 2026-12-14`);
}

// Recompute summary from status_updated x priority.
const recomputed: Record<string, Record<string, number>> = {};
const totals: Record<string, number> = {};
for (const row of rows) {
  const priority = String(rowValue(row, 'priority'));
  const statusUpdated = String(rowValue(row, 'status_updated'));
  recomputed[priority] ??= {};
  recomputed[priority][statusUpdated] = (recomputed[priority][statusUpdated] ?? 0) + 1;
  totals[statusUpdated] = (totals[statusUpdated] ?? 0) + 1;
}
const expectedPriorityCounts: Record<string, number> = {};
for (const row of rows) {
  const priority = String(rowValue(row, 'priority'));
  expectedPriorityCounts[priority] = (expectedPriorityCounts[priority] ?? 0) + 1;
}
const priorityCountsRaw: unknown = ledger['priority_counts'];
const priorityCounts: Readonly<Record<string, unknown>> = isRecord(priorityCountsRaw) ? priorityCountsRaw : {};
for (const [sev, count] of Object.entries(expectedPriorityCounts)) {
  if (priorityCounts[sev] !== count) {
    fail(`priority_counts.${sev}=${String(priorityCounts[sev])} !== recomputed ${String(count)}`);
  }
}
recomputed['TOTAL'] = totals;
const summaryRaw: unknown = ledger['summary'];
const summary: Readonly<Record<string, unknown>> = isRecord(summaryRaw) ? summaryRaw : {};
const allSev = new Set([...Object.keys(recomputed), ...Object.keys(summary)]);
for (const sev of allSev) {
  const exp: Readonly<Record<string, number>> = recomputed[sev] ?? {};
  const actRaw: unknown = summary[sev];
  const act: Readonly<Record<string, unknown>> = isRecord(actRaw) ? actRaw : {};
  const keys = new Set([...Object.keys(exp), ...Object.keys(act)]);
  for (const status of keys) {
    if ((exp[status] ?? 0) !== (act[status] ?? 0)) {
      fail(`summary.${sev}.${status}=${String(act[status] ?? 0)} !== recomputed ${String(exp[status] ?? 0)}`);
    }
  }
}

// refresh.head must exist and be reachable from HEAD.
const refresh: unknown = ledger['refresh'];
const head: unknown = isRecord(refresh) ? refresh['head'] : undefined;
if (!head) {
  fail('refresh.head is missing');
} else {
  try {
    execFileSync('git', ['rev-parse', '--verify', `${String(head)}^{commit}`], { cwd: root, stdio: 'pipe' });
    try {
      execFileSync('git', ['merge-base', '--is-ancestor', String(head), 'HEAD'], { cwd: root, stdio: 'pipe' });
    } catch {
      fail(`refresh.head ${String(head).slice(0, 8)} is not an ancestor of HEAD`);
    }
  } catch {
    fail(`refresh.head ${String(head).slice(0, 8)} does not exist in git`);
  }
}

if (failures.length > 0) {
  console.error(`ledger487: ${String(failures.length)} check(s) failed`);
  for (const f of failures.slice(0, 30)) console.error(`  - ${f}`);
  process.exit(1);
}
const p0open = rows.filter((r) => rowValue(r, 'priority') === 'P0' && rowValue(r, 'status_updated') === 'OPEN').length;
const p1open = rows.filter((r) => rowValue(r, 'priority') === 'P1' && rowValue(r, 'status_updated') === 'OPEN').length;
const gated = rows.filter((r) => rowValue(r, 'status_updated') === 'OWNER-GATED').length;
console.log(`ledger487: OK rows=487 P0-OPEN=${String(p0open)} P1-OPEN=${String(p1open)} OWNER-GATED=${String(gated)} refresh.head=${String(head).slice(0, 8)}`);
