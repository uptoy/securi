import { describe, test } from "node:test";
import assert from "node:assert/strict";

import {
  ConsentValidationError,
  createConsentRecord,
  createDiagnosisAuditEntry,
  revokeConsent,
  serializeConsentRecord,
} from "../src/web-consent.mjs";
import {
  ConsentStoreError,
  createConsentDenialLog,
  createConsentStore,
  parseConsentDenialLog,
  parseConsentLedgerText,
  serializeConsentLedger,
} from "../src/web-consent-store.mjs";

const CONSENTED_AT = "2026-01-01T00:00:00.000Z";
const EXPIRES_AT = "2026-07-01T00:00:00.000Z";
const NOW_VALID = "2026-03-01T12:00:00.000Z";

function validInput(overrides = {}) {
  return {
    id: "consent-001",
    targetHosts: [{ host: "example.com", includeSubdomains: false }],
    excludedHosts: [],
    consentedAt: CONSENTED_AT,
    expiresAt: EXPIRES_AT,
    consenterKind: "site-owner",
    consenterId: "owner-1",
    ownershipVerificationMethod: "dns-txt",
    allowedDiagnosisKinds: ["passive-check", "header-check"],
    ...overrides,
  };
}

function validRecord(overrides = {}) {
  return createConsentRecord(validInput(overrides));
}

/** 注入 I/O のメモリ実装。書き込み回数と追記行を観測できるようにする。 */
function createMemory(initialLedgerText = null) {
  let ledgerText = initialLedgerText;
  const writes = [];
  const auditLines = [];
  const denialLines = [];
  const deps = {
    ledger: {
      async read() {
        return ledgerText;
      },
      async write(text) {
        writes.push(text);
        ledgerText = text;
      },
    },
    auditHistory: {
      async appendLine(line) {
        auditLines.push(line);
      },
    },
    denialLog: {
      async appendLine(line) {
        denialLines.push(line);
      },
    },
  };
  return {
    deps,
    writes,
    auditLines,
    denialLines,
    ledgerText: () => ledgerText,
  };
}

function assertStoreError(fnOrPromise, code) {
  const check = (err) => {
    assert.ok(err instanceof ConsentStoreError, `expected ConsentStoreError, got ${err}`);
    assert.equal(err.code, code);
    return true;
  };
  if (typeof fnOrPromise === "function") {
    assert.throws(fnOrPromise, check);
  } else {
    return assert.rejects(fnOrPromise, check);
  }
}

function ids(records) {
  return records.map((record) => record.id);
}

describe("追加 / 取得 / 全件取得", () => {
  test("add したレコードを getById と listAll で取得できる (別ストアでも読める)", async () => {
    const memory = createMemory();
    const store = createConsentStore(memory.deps);
    const record = validRecord();
    const added = await store.add(record);
    assert.deepEqual(added, record);
    assert.deepEqual(await store.getById("consent-001"), record);
    assert.deepEqual(ids(await store.listAll()), ["consent-001"]);
    assert.equal(await store.getById("missing"), null);

    // 同じ保存先を共有する別ストアからも同じ内容が読める (永続化相当)。
    const reopened = createConsentStore(memory.deps);
    assert.deepEqual(await reopened.getById("consent-001"), record);
  });

  test("add は書き込みを 1 回だけ行い、保存テキストを再検証できる", async () => {
    const memory = createMemory();
    const store = createConsentStore(memory.deps);
    const record = validRecord();
    await store.add(record);
    assert.equal(memory.writes.length, 1);
    assert.deepEqual(parseConsentLedgerText(memory.ledgerText()), [record]);
  });

  test("addInput でレコードを作成して追加できる", async () => {
    const memory = createMemory();
    const store = createConsentStore(memory.deps);
    const added = await store.addInput(validInput({ id: "consent-input" }));
    assert.equal(added.id, "consent-input");
    assert.equal(added.status, "active");
    assert.deepEqual(ids(await store.listAll()), ["consent-input"]);
  });

  test("未検証の生入力も検証・正規化されて保存される", async () => {
    const memory = createMemory();
    const store = createConsentStore(memory.deps);
    const raw = {
      ...validInput({
        targetHosts: [{ host: "EXAMPLE.com.", includeSubdomains: false }],
      }),
      schemaVersion: 1,
      status: "active",
    };
    delete raw.id;
    raw.id = "consent-raw";
    const added = await store.add(raw);
    assert.equal(added.targetHosts[0].host, "example.com");
    assert.equal((await store.getById("consent-raw")).targetHosts[0].host, "example.com");
  });

  test("重複 id の追加は duplicate-id で拒否され、既存データを壊さない", async () => {
    const memory = createMemory();
    const store = createConsentStore(memory.deps);
    await store.add(validRecord());
    const before = memory.ledgerText();
    const writeCount = memory.writes.length;
    await assertStoreError(store.add(validRecord()), "duplicate-id");
    assert.equal(memory.ledgerText(), before);
    assert.equal(memory.writes.length, writeCount);
    assert.deepEqual(ids(await store.listAll()), ["consent-001"]);
  });
});

describe("失効", () => {
  test("revoke でレコードが失効状態になり、再取得できる", async () => {
    const memory = createMemory();
    const store = createConsentStore(memory.deps);
    await store.add(validRecord());
    const revoked = await store.revoke("consent-001", {
      revokedAt: "2026-02-01T00:00:00.000Z",
      revocationReason: "contract terminated",
    });
    assert.equal(revoked.status, "revoked");
    assert.equal(revoked.revokedAt, "2026-02-01T00:00:00.000Z");
    assert.equal(revoked.revocationReason, "contract terminated");
    assert.deepEqual(await store.getById("consent-001"), revoked);
    // 失効後も台帳には残り、範囲検索には現れるが有効検索には現れない。
    assert.deepEqual(ids(await store.listInScopeByHost("example.com")), ["consent-001"]);
    assert.deepEqual(await store.loadByHost("example.com", NOW_VALID), []);
  });

  test("存在しない id の失効は not-found で、書き込みを行わない", async () => {
    const memory = createMemory();
    const store = createConsentStore(memory.deps);
    await store.add(validRecord());
    const before = memory.ledgerText();
    await assertStoreError(
      store.revoke("missing", { revokedAt: "2026-02-01T00:00:00.000Z" }),
      "not-found",
    );
    assert.equal(memory.ledgerText(), before);
  });

  test("再失効と不正な失効日時は拒否され、既存データを壊さない", async () => {
    const memory = createMemory();
    const store = createConsentStore(memory.deps);
    await store.add(validRecord());
    await assert.rejects(
      store.revoke("consent-001", { revokedAt: "bogus" }),
      ConsentValidationError,
    );
    await assert.rejects(
      store.revoke("consent-001", { revokedAt: "2025-12-31T00:00:00.000Z" }),
      ConsentValidationError,
    );
    assert.equal((await store.getById("consent-001")).status, "active");

    await store.revoke("consent-001", { revokedAt: "2026-02-01T00:00:00.000Z" });
    const before = memory.ledgerText();
    await assert.rejects(
      store.revoke("consent-001", { revokedAt: "2026-02-02T00:00:00.000Z" }),
      (err) => err instanceof ConsentValidationError && err.code === "already-revoked",
    );
    assert.equal(memory.ledgerText(), before);
  });
});

describe("ホスト検索と期限切れ除外", () => {
  async function seededStore() {
    const memory = createMemory();
    const store = createConsentStore(memory.deps);
    await store.add(validRecord({ id: "consent-valid" }));
    await store.add(
      validRecord({
        id: "consent-valid-newer",
        consentedAt: "2026-02-01T00:00:00.000Z",
        expiresAt: "2026-08-01T00:00:00.000Z",
      }),
    );
    await store.add(
      validRecord({
        id: "consent-expired",
        expiresAt: "2026-02-01T00:00:00.000Z",
      }),
    );
    await store.add(
      validRecord({
        id: "consent-not-yet",
        consentedAt: "2026-04-01T00:00:00.000Z",
        expiresAt: "2026-10-01T00:00:00.000Z",
      }),
    );
    await store.add(
      revokeConsent(validRecord({ id: "consent-revoked" }), {
        revokedAt: "2026-02-01T00:00:00.000Z",
      }),
    );
    await store.add(
      validRecord({
        id: "consent-sub",
        targetHosts: [{ host: "example.net", includeSubdomains: true }],
        excludedHosts: [{ host: "admin.example.net", includeSubdomains: false }],
      }),
    );
    return { memory, store };
  }

  test("loadByHost は期限切れ・未発効・失効を除外し、consentedAt の新しい順に返す", async () => {
    const { store } = await seededStore();
    assert.deepEqual(ids(await store.loadByHost("example.com", NOW_VALID)), [
      "consent-valid-newer",
      "consent-valid",
    ]);
  });

  test("loadByHost は expiresAt ちょうどの時刻で期限切れを除外する (半開区間)", async () => {
    const { store } = await seededStore();
    // consent-valid は 2026-07-01T00:00:00.000Z が期限。ちょうどその時刻は期限切れ。
    // consent-not-yet (2026-04-01 発効) はこの時刻では有効で先頭に来る。
    assert.deepEqual(
      ids(await store.loadByHost("example.com", "2026-07-01T00:00:00.000Z")),
      ["consent-not-yet", "consent-valid-newer"],
    );
    // 直前は consent-valid も有効。
    assert.deepEqual(
      ids(await store.loadByHost("example.com", "2026-06-30T23:59:59.999Z")),
      ["consent-not-yet", "consent-valid-newer", "consent-valid"],
    );
  });

  test("loadByHost はホスト範囲と除外ホストを判定に含める", async () => {
    const { store } = await seededStore();
    assert.deepEqual(ids(await store.loadByHost("www.example.net", NOW_VALID)), [
      "consent-sub",
    ]);
    assert.deepEqual(await store.loadByHost("admin.example.net", NOW_VALID), []);
    assert.deepEqual(await store.loadByHost("other.example.org", NOW_VALID), []);
    // サブドメインを許可しないレコードではサブドメイン対象にならない。
    assert.deepEqual(await store.loadByHost("sub.example.com", NOW_VALID), []);
  });

  test("不正なホスト・不正な now の検索は空配列を返す (fail-closed)", async () => {
    const { store } = await seededStore();
    assert.deepEqual(await store.loadByHost("*.example.com", NOW_VALID), []);
    assert.deepEqual(await store.loadByHost("example.com", "not-a-time"), []);
    assert.deepEqual(await store.loadByHost("", NOW_VALID), []);
  });

  test("listInScopeByHost は期限・失効を見ず範囲一致だけを返す (台帳順)", async () => {
    const { store } = await seededStore();
    assert.deepEqual(ids(await store.listInScopeByHost("example.com")), [
      "consent-valid",
      "consent-valid-newer",
      "consent-expired",
      "consent-not-yet",
      "consent-revoked",
    ]);
    assert.deepEqual(ids(await store.listInScopeByHost("admin.example.net")), []);
    assert.deepEqual(ids(await store.listInScopeByHost("www.example.net")), [
      "consent-sub",
    ]);
  });
});

describe("壊れた入力と書き込みの原子性", () => {
  test("壊れた入力での追加は一切書き込まず、既存データを保持する", async () => {
    const memory = createMemory();
    const store = createConsentStore(memory.deps);
    const seed = validRecord();
    await store.add(seed);
    const before = memory.ledgerText();
    const writeCount = memory.writes.length;

    const brokenInputs = [
      null,
      undefined,
      "consent-002",
      [],
      { id: "consent-broken" },
      { ...seed, id: "consent-extra", extra: 1 },
      { ...seed, id: "consent-bad-duration", expiresAt: seed.consentedAt },
      { ...seed, id: "consent-bad-host", targetHosts: [{ host: "*.example.com", includeSubdomains: true }] },
    ];
    for (const broken of brokenInputs) {
      await assert.rejects(store.add(broken), ConsentValidationError);
    }
    await assert.rejects(
      store.addInput(validInput({ id: "consent-bad-input", allowedDiagnosisKinds: [] })),
      ConsentValidationError,
    );

    assert.equal(memory.writes.length, writeCount);
    assert.equal(memory.ledgerText(), before);
    // バイト単位で同一であるだけでなく、既存レコードが引き続き有効である。
    assert.deepEqual(await store.getById("consent-001"), seed);
    assert.deepEqual(ids(await store.loadByHost("example.com", NOW_VALID)), [
      "consent-001",
    ]);
  });

  test("serializeConsentLedger は全体を検証し、重複・壊れたレコードを拒否する", () => {
    const record = validRecord();
    assert.deepEqual(parseConsentLedgerText(serializeConsentLedger([record])), [record]);
    assertStoreError(() => serializeConsentLedger([record, record]), "duplicate-id");
    assert.throws(
      () => serializeConsentLedger([{ id: "broken" }]),
      ConsentValidationError,
    );
    assert.deepEqual(parseConsentLedgerText(serializeConsentLedger([])), []);
    assert.deepEqual(parseConsentLedgerText(null), []);
    assert.deepEqual(parseConsentLedgerText("  \n"), []);
  });

  test("保存先 write が失敗した場合は例外が伝播し、データは差し替わらない", async () => {
    let stored = null;
    const failingDeps = {
      ledger: {
        async read() {
          return stored;
        },
        async write() {
          throw new Error("disk full");
        },
      },
    };
    const store = createConsentStore(failingDeps);
    await assert.rejects(store.add(validRecord()), /disk full/);
    assert.equal(stored, null);
    assert.deepEqual(await store.listAll(), []);
  });
});

describe("壊れた保存データ", () => {
  test("不正な JSON の台帳は invalid-ledger になり、上書きされない", async () => {
    const memory = createMemory("{not json");
    const store = createConsentStore(memory.deps);
    await assertStoreError(store.listAll(), "invalid-ledger");
    await assertStoreError(store.loadByHost("example.com", NOW_VALID), "invalid-ledger");
    await assertStoreError(store.getById("consent-001"), "invalid-ledger");
    await assertStoreError(store.add(validRecord()), "invalid-ledger");
    assert.equal(memory.ledgerText(), "{not json");
    assert.equal(memory.writes.length, 0);
  });

  test("形式が不正な台帳 (版・封筒・重複 id) は invalid-ledger になる", async () => {
    const record = validRecord();
    const rawRecord = JSON.parse(serializeConsentRecord(record));
    const cases = [
      JSON.stringify({ schemaVersion: 2, records: [] }),
      JSON.stringify({ records: [] }),
      JSON.stringify({ schemaVersion: 1, records: {}, extra: true }),
      JSON.stringify({ schemaVersion: 1, records: [rawRecord, rawRecord] }),
      JSON.stringify({ schemaVersion: 1, records: [{ id: "broken" }] }),
      "null",
      "[]",
    ];
    for (const text of cases) {
      const memory = createMemory(text);
      const store = createConsentStore(memory.deps);
      await assertStoreError(store.listAll(), "invalid-ledger");
      await assertStoreError(store.add(validRecord({ id: "consent-new" })), "invalid-ledger");
      assert.equal(memory.ledgerText(), text);
      assert.equal(memory.writes.length, 0);
    }
  });
});

describe("診断実行履歴の追記", () => {
  const START_INPUT = {
    id: "audit-001",
    executedAt: "2026-03-01T12:00:00.000Z",
    consentRecordId: "consent-001",
    targetHost: "example.com",
    diagnosisKind: "header-check",
    tools: ["curl-headers"],
    resultSummaryRef: "job-001",
  };
  const END_INPUT = {
    ...START_INPUT,
    executedAt: "2026-03-01T12:05:00.000Z",
    tools: ["curl-headers", "lighthouse"],
    resultSummaryRef: "summary-20260301-001",
  };

  test("開始行と終了行を順に追記でき、各行は検証済みエントリと一致する", async () => {
    const memory = createMemory();
    const store = createConsentStore(memory.deps);
    const start = await store.appendAuditStart(START_INPUT);
    const end = await store.appendAuditEnd(END_INPUT);
    assert.deepEqual(start, createDiagnosisAuditEntry(START_INPUT));
    assert.deepEqual(end, createDiagnosisAuditEntry(END_INPUT));
    assert.equal(memory.auditLines.length, 2);
    assert.ok(memory.auditLines[0].endsWith("\n"));
    assert.deepEqual(JSON.parse(memory.auditLines[0]), start);
    assert.deepEqual(JSON.parse(memory.auditLines[1]), end);
  });

  test("appendAuditEntry は既成エントリも受け付け、壊れた行は追記しない", async () => {
    const memory = createMemory();
    const store = createConsentStore(memory.deps);
    const entry = createDiagnosisAuditEntry(START_INPUT);
    assert.deepEqual(await store.appendAuditEntry(entry), entry);
    await assert.rejects(store.appendAuditEntry({ id: "broken" }), ConsentValidationError);
    await assert.rejects(
      store.appendAuditStart({ ...START_INPUT, tools: [] }),
      ConsentValidationError,
    );
    assert.equal(memory.auditLines.length, 1);
  });

  test("履歴シンクが未設定のストアは sink-not-configured を投げる", async () => {
    const memory = createMemory();
    const store = createConsentStore({ ledger: memory.deps.ledger });
    await assertStoreError(store.appendAuditStart(START_INPUT), "sink-not-configured");
    assert.equal(memory.auditLines.length, 0);
  });
});

describe("拒否ログの追記", () => {
  const DENIAL_INPUT = {
    id: "denial-001",
    deniedAt: "2026-03-01T12:00:00.000Z",
    targetHost: "EXAMPLE.com.",
    reason: "expired",
    operator: "admin-1",
  };
  // appendDenial は保存形式 (schemaVersion 込み) の行を受け付ける。
  const DENIAL_LOG = { schemaVersion: 1, ...DENIAL_INPUT };

  test("検証・正規化した拒否行を 1 行追記できる", async () => {
    const memory = createMemory();
    const store = createConsentStore(memory.deps);
    const log = await store.appendDenial(DENIAL_LOG);
    assert.equal(log.targetHost, "example.com");
    assert.equal(log.reason, "expired");
    assert.deepEqual(log, createConsentDenialLog(DENIAL_INPUT));
    assert.equal(memory.denialLines.length, 1);
    assert.ok(memory.denialLines[0].endsWith("\n"));
    assert.deepEqual(JSON.parse(memory.denialLines[0]), log);
  });

  test("壊れた拒否行は拒否され、追記しない", async () => {
    const memory = createMemory();
    const store = createConsentStore(memory.deps);
    const brokenLogs = [
      { ...DENIAL_LOG, reason: "port-scan" },
      { ...DENIAL_LOG, deniedAt: "2026-02-30T00:00:00Z" },
      { ...DENIAL_LOG, deniedAt: "2026/03/01" },
      { ...DENIAL_LOG, operator: "  " },
      { ...DENIAL_LOG, extra: 1 },
      { ...DENIAL_LOG, schemaVersion: 2 },
      null,
    ];
    for (const broken of brokenLogs) {
      await assert.rejects(store.appendDenial(broken), ConsentValidationError);
    }
    assert.throws(() => parseConsentDenialLog({ id: "x" }), ConsentValidationError);
    assert.equal(memory.denialLines.length, 0);
  });

  test("拒否ログシンクが未設定のストアは sink-not-configured を投げる", async () => {
    const memory = createMemory();
    const store = createConsentStore({ ledger: memory.deps.ledger });
    await assertStoreError(store.appendDenial(DENIAL_LOG), "sink-not-configured");
    assert.equal(memory.denialLines.length, 0);
  });
});
