// Deterministic fault injection for the consent store: the ledger write
// fails on every third attempt (counter-based, no timers/randomness), so
// concurrent writers race a failing sink exactly the same way every run.
//
// Invariants (order-independent, so they hold whether or not the store
// retries internally):
//  - every fulfilled add is present in the final ledger, exactly once;
//  - no rejected add is present (a failed write never lands);
//  - the ledger text always parses and equals listAll();
//  - once faults stop, the change queue has recovered (next add succeeds);
//  - a revoke is reflected iff it fulfilled.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createConsentRecord } from '../src/web-consent.mjs';
import type { ConsentRecord, CreateConsentRecordInput } from '../src/web-consent.mjs';
import { createConsentStore, parseConsentLedgerText } from '../src/web-consent-store.mjs';
import type { ConsentStoreDeps } from '../src/web-consent-store.mjs';

/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined<T>(value: T | undefined, label: string): T {
  if (value === undefined) assert.fail(`${label} must be defined`);
  return value;
}

function validRecord(overrides: Partial<CreateConsentRecordInput> = {}): ConsentRecord {
  return createConsentRecord({
    id: 'consent-001',
    targetHosts: [{ host: 'example.com', includeSubdomains: false }],
    excludedHosts: [],
    consentedAt: '2026-01-01T00:00:00.000Z',
    expiresAt: '2026-07-01T00:00:00.000Z',
    consenterKind: 'site-owner',
    consenterId: 'owner-1',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds: ['passive-check', 'header-check'],
    ...overrides,
  });
}

interface FaultyMemory {
  readonly deps: ConsentStoreDeps;
  readonly text: () => string | null;
  readonly stopFaults: () => void;
  readonly attempts: () => number;
}

function faultyMemory(): FaultyMemory {
  let ledgerText: string | null = null;
  let attempts = 0;
  let faultsOn = true;
  const deps: ConsentStoreDeps = {
    ledger: {
      read(): Promise<string | null> { return Promise.resolve(ledgerText); },
      write(text: string): Promise<void> {
        attempts++;
        if (faultsOn && attempts % 3 === 2) return Promise.reject(new Error('EIO (injected)'));
        ledgerText = text;
        return Promise.resolve();
      },
    },
  };
  return { deps, text: () => ledgerText, stopFaults: () => { faultsOn = false; }, attempts: () => attempts };
}

test('concurrent adds under deterministic write faults lose nothing fulfilled', async () => {
  const mem = faultyMemory();
  const store = createConsentStore(mem.deps);
  const ids = Array.from({ length: 12 }, (_, i) => `fault-${String(i)}`);
  const settled = await Promise.allSettled(ids.map((id) => store.add(validRecord({ id }))));
  const fulfilled = ids.filter((_, i) => requireDefined(settled[i], `settled ${String(i)}`).status === 'fulfilled');
  const rejected = ids.filter((_, i) => requireDefined(settled[i], `settled ${String(i)}`).status === 'rejected');
  assert.ok(mem.attempts() >= 12, 'fault injection must actually engage');
  const records = await store.listAll();
  const present = records.map((r) => r.id);
  assert.equal(new Set(present).size, present.length, 'duplicate ids in ledger');
  for (const id of fulfilled) assert.ok(present.includes(id), `fulfilled add ${id} lost`);
  for (const id of rejected) assert.ok(!present.includes(id), `rejected add ${id} landed anyway`);
  assert.deepEqual(parseConsentLedgerText(mem.text()), records);
  // Queue recovery: with faults off, the next add succeeds and persists.
  mem.stopFaults();
  await store.add(validRecord({ id: 'fault-recovery' }));
  assert.ok((await store.listAll()).some((r) => r.id === 'fault-recovery'));
});

test('concurrent add+revoke under write faults: revoke reflected iff fulfilled', async () => {
  const fresh = faultyMemory();
  const s = createConsentStore(fresh.deps);
  await s.add(validRecord({ id: 'victim' }));
  const [addRes, revokeRes] = await Promise.allSettled([
    s.add(validRecord({ id: 'newcomer' })),
    s.revoke('victim', { revokedAt: '2026-02-01T00:00:00.000Z' }),
  ]);
  const records = await s.listAll();
  const byId: Readonly<Record<string, ConsentRecord>> = Object.fromEntries(records.map((r) => [r.id, r]));
  if (revokeRes.status === 'fulfilled') assert.equal(byId['victim']?.status, 'revoked');
  else assert.equal(byId['victim']?.status, 'active');
  if (addRes.status === 'fulfilled') assert.ok(byId['newcomer'], 'fulfilled add lost');
  else assert.ok(!byId['newcomer'], 'rejected add landed');
  assert.deepEqual(parseConsentLedgerText(fresh.text()), records);
});
