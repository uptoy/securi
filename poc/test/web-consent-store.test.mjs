import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { chmod, mkdtemp, open, readFile, readdir, rm, stat, symlink, writeFile, } from "node:fs/promises";
import { promisify } from "node:util";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ConsentValidationError, createConsentRecord, createDiagnosisAuditEntry, revokeConsent, serializeConsentRecord, } from "../src/web-consent.mjs";
import { ConsentStoreError, createConsentDenialLog, createConsentStore, createFileConsentAppendSinkIO, createFileConsentLedgerIO, parseConsentDenialLog, parseConsentLedgerText, serializeConsentLedger, } from "../src/web-consent-store.mjs";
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
            read() {
                return Promise.resolve(ledgerText);
            },
            write(text) {
                writes.push(text);
                ledgerText = text;
                return Promise.resolve();
            },
        },
        auditHistory: {
            appendLine(line) {
                auditLines.push(line);
                return Promise.resolve();
            },
        },
        denialLog: {
            appendLine(line) {
                denialLines.push(line);
                return Promise.resolve();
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
        if (!(err instanceof ConsentStoreError)) {
            assert.fail(`expected ConsentStoreError, got ${String(err)}`);
        }
        assert.equal(err.code, code);
        return true;
    };
    if (typeof fnOrPromise === "function") {
        assert.throws(fnOrPromise, check);
    }
    else {
        return assert.rejects(fnOrPromise, check);
    }
}
function hasErrorCode(err, code) {
    return err instanceof Error && "code" in err && err.code === code;
}
function isPrunePromise(value) {
    return value instanceof Promise;
}
/**
 * 型に合わない引数で pruneExpired を呼ぶための境界。
 * 実行時検証 (invalid-timestamp / invalid-input / unknown-field) を
 * 固定するテスト専用。不正な引数は unknown のまま渡し、戻り値が
 * Promise であることだけを確認する。
 */
function pruneWithInvalidArgs(store, ...args) {
    const pruneExpired = Reflect.get(store, "pruneExpired");
    if (typeof pruneExpired !== "function") {
        assert.fail("pruneExpired must be a function");
    }
    const result = Reflect.apply(pruneExpired, store, [...args]);
    if (!isPrunePromise(result)) {
        assert.fail("pruneExpired must return a Promise");
    }
    return result;
}
/**
 * 型に合わないレコード列で serializeConsentLedger を呼ぶための境界。
 * 実行時の検証拒否を固定するテスト専用。
 */
function serializeLedgerWithInvalidRecords(records) {
    const result = Reflect.apply(serializeConsentLedger, undefined, [records]);
    if (typeof result !== "string") {
        assert.fail("serializeConsentLedger must return a string");
    }
    return result;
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
        delete raw["id"];
        raw["id"] = "consent-raw";
        const added = await store.add(raw);
        assert.equal(added.targetHosts[0]?.host, "example.com");
        assert.equal((await store.getById("consent-raw"))?.targetHosts[0]?.host, "example.com");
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
        await assertStoreError(store.revoke("missing", { revokedAt: "2026-02-01T00:00:00.000Z" }), "not-found");
        assert.equal(memory.ledgerText(), before);
    });
    test("再失効と不正な失効日時は拒否され、既存データを壊さない", async () => {
        const memory = createMemory();
        const store = createConsentStore(memory.deps);
        await store.add(validRecord());
        await assert.rejects(store.revoke("consent-001", { revokedAt: "bogus" }), ConsentValidationError);
        await assert.rejects(store.revoke("consent-001", { revokedAt: "2025-12-31T00:00:00.000Z" }), ConsentValidationError);
        assert.equal((await store.getById("consent-001"))?.status, "active");
        await store.revoke("consent-001", { revokedAt: "2026-02-01T00:00:00.000Z" });
        const before = memory.ledgerText();
        await assert.rejects(store.revoke("consent-001", { revokedAt: "2026-02-02T00:00:00.000Z" }), (err) => err instanceof ConsentValidationError && err.code === "already-revoked");
        assert.equal(memory.ledgerText(), before);
    });
});
describe("ホスト検索と期限切れ除外", () => {
    async function seededStore() {
        const memory = createMemory();
        const store = createConsentStore(memory.deps);
        await store.add(validRecord({ id: "consent-valid" }));
        await store.add(validRecord({
            id: "consent-valid-newer",
            consentedAt: "2026-02-01T00:00:00.000Z",
            expiresAt: "2026-08-01T00:00:00.000Z",
        }));
        await store.add(validRecord({
            id: "consent-expired",
            expiresAt: "2026-02-01T00:00:00.000Z",
        }));
        await store.add(validRecord({
            id: "consent-not-yet",
            consentedAt: "2026-04-01T00:00:00.000Z",
            expiresAt: "2026-10-01T00:00:00.000Z",
        }));
        await store.add(revokeConsent(validRecord({ id: "consent-revoked" }), {
            revokedAt: "2026-02-01T00:00:00.000Z",
        }));
        await store.add(validRecord({
            id: "consent-sub",
            targetHosts: [{ host: "example.net", includeSubdomains: true }],
            excludedHosts: [{ host: "admin.example.net", includeSubdomains: false }],
        }));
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
        assert.deepEqual(ids(await store.loadByHost("example.com", "2026-07-01T00:00:00.000Z")), ["consent-not-yet", "consent-valid-newer"]);
        // 直前は consent-valid も有効。
        assert.deepEqual(ids(await store.loadByHost("example.com", "2026-06-30T23:59:59.999Z")), ["consent-not-yet", "consent-valid-newer", "consent-valid"]);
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
        await assert.rejects(store.addInput(validInput({ id: "consent-bad-input", allowedDiagnosisKinds: [] })), ConsentValidationError);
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
        assert.throws(() => serializeLedgerWithInvalidRecords([{ id: "broken" }]), ConsentValidationError);
        assert.deepEqual(parseConsentLedgerText(serializeConsentLedger([])), []);
        assert.deepEqual(parseConsentLedgerText(null), []);
        assert.deepEqual(parseConsentLedgerText("  \n"), []);
    });
    test("保存先 write が失敗した場合は例外が伝播し、データは差し替わらない", async () => {
        const stored = null;
        const failingDeps = {
            ledger: {
                read() {
                    return Promise.resolve(stored);
                },
                write() {
                    return Promise.reject(new Error("disk full"));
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
        const firstAuditLine = memory.auditLines[0];
        const secondAuditLine = memory.auditLines[1];
        assert.ok(firstAuditLine !== undefined, "expected audit line 0");
        assert.ok(secondAuditLine !== undefined, "expected audit line 1");
        assert.ok(firstAuditLine.endsWith("\n"));
        assert.deepEqual(JSON.parse(firstAuditLine), start);
        assert.deepEqual(JSON.parse(secondAuditLine), end);
    });
    test("appendAuditEntry は既成エントリも受け付け、壊れた行は追記しない", async () => {
        const memory = createMemory();
        const store = createConsentStore(memory.deps);
        const entry = createDiagnosisAuditEntry(START_INPUT);
        assert.deepEqual(await store.appendAuditEntry(entry), entry);
        await assert.rejects(store.appendAuditEntry({ id: "broken" }), ConsentValidationError);
        await assert.rejects(store.appendAuditStart({ ...START_INPUT, tools: [] }), ConsentValidationError);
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
        const denialLine = memory.denialLines[0];
        assert.ok(denialLine !== undefined, "expected denial line 0");
        assert.ok(denialLine.endsWith("\n"));
        assert.deepEqual(JSON.parse(denialLine), log);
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
describe("並行書込み (同一ストア内直列化, AL06)", () => {
    // 読み書きに遅延を挟み、同一ストアへの並行 add / revoke が
    // 直列キューで処理され台帳が破損・欠落しないことを固定する。
    // 別ストアインスタンス間は後続の AL22 describe、プロセス間は対象外。
    function createDelayedMemory() {
        let ledgerText = null;
        const tick = () => new Promise((resolve) => setTimeout(resolve, 1));
        const deps = {
            ledger: {
                async read() { await tick(); return ledgerText; },
                async write(text) { await tick(); ledgerText = text; },
            },
            denialLog: { async appendLine() { } },
        };
        return { deps, ledgerText: () => ledgerText };
    }
    test("並行 add がすべて保持され、台帳テキストが検証可能で失効記録も残る", async () => {
        const memory = createDelayedMemory();
        const store = createConsentStore(memory.deps);
        const jobs = [];
        for (let index = 0; index < 20; index += 1) {
            jobs.push(store.add(validRecord({ id: `conc-${String(index)}` })));
        }
        jobs.push(store.add(revokeConsent(validRecord({ id: "conc-revoked" }), {
            revokedAt: "2026-02-01T00:00:00.000Z",
        })));
        const results = await Promise.allSettled(jobs);
        assert.ok(results.every((result) => result.status === "fulfilled"));
        const records = await store.listAll();
        assert.equal(records.length, 21);
        assert.deepEqual(parseConsentLedgerText(memory.ledgerText()), records);
        assert.equal(records.find((record) => record.id === "conc-revoked")?.status, "revoked");
        const validIds = ids(await store.loadByHost("example.com", NOW_VALID));
        assert.equal(validIds.length, 20);
        assert.ok(!validIds.includes("conc-revoked"));
    });
    test("同一レコードへの並行 revoke は一方だけが成功し、並行 add は保持される", async () => {
        const memory = createDelayedMemory();
        const store = createConsentStore(memory.deps);
        await store.add(validRecord({ id: "conc-target" }));
        const results = await Promise.allSettled([
            store.revoke("conc-target", { revokedAt: "2026-02-01T00:00:00.000Z" }),
            store.revoke("conc-target", { revokedAt: "2026-02-02T00:00:00.000Z" }),
            store.add(validRecord({ id: "conc-other" })),
        ]);
        const revokeResults = results.slice(0, 2);
        assert.equal(revokeResults.filter((result) => result.status === "fulfilled").length, 1);
        const rejected = revokeResults.find((result) => result.status === "rejected");
        assert.ok(rejected?.status === "rejected"
            && rejected.reason instanceof ConsentValidationError
            && rejected.reason.code === "already-revoked");
        assert.equal(results[2].status, "fulfilled");
        const records = await store.listAll();
        assert.deepEqual(ids(records).sort(), ["conc-other", "conc-target"]);
        assert.equal(records.find((record) => record.id === "conc-target")?.status, "revoked");
        assert.deepEqual(parseConsentLedgerText(memory.ledgerText()), records);
    });
});
/* ------------------------------------------------------------------ */
/* AL22: 同一台帳を共有する別ストアインスタンス間の直列化              */
/*                                                                     */
/* 従来の変更キューはストア生成ごとだったため、遅延を挟んだ競合では    */
/* 一方の追記・失効が他方の古いスナップショットで上書きされ消失した    */
/* (AL06 検証: 12 回中両方保持 3 回、失効消失 6 回、追加消失 3 回)。   */
/* プロセスを跨ぐ排他は対象外 (台帳ファイルにつき書き込みは 1 プロセス)*/
/* ------------------------------------------------------------------ */
describe("別ストア並行書込み (台帳共有時の直列化, AL22)", () => {
    const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
    // 読み取りはスナップショット取得後に遅延し、読み-書込みの競合期間を広げる。
    function createRacySharedLedger(initialText) {
        let text = initialText;
        const ledger = {
            async read() {
                const snapshot = text;
                await sleep(5);
                return snapshot;
            },
            async write(next) {
                await sleep(5);
                text = next;
            },
        };
        return {
            ledger,
            text: () => text,
        };
    }
    test("同じ ledger を共有する 2 ストアの add と revoke が両方保持される (12 回)", async () => {
        for (let iteration = 0; iteration < 12; iteration += 1) {
            const shared = createRacySharedLedger(serializeConsentLedger([validRecord({ id: "victim" })]));
            const storeA = createConsentStore({ ledger: shared.ledger });
            const storeB = createConsentStore({ ledger: shared.ledger });
            const newcomer = validRecord({ id: "newcomer" });
            const revokeInput = { revokedAt: "2026-02-01T00:00:00.000Z" };
            // 起動順を交互に変え、add 側・revoke 側の双方が先行する形を固定する。
            let addPromise;
            let revokePromise;
            if (iteration % 2 === 0) {
                addPromise = storeA.add(newcomer);
                revokePromise = storeB.revoke("victim", revokeInput);
            }
            else {
                revokePromise = storeB.revoke("victim", revokeInput);
                addPromise = storeA.add(newcomer);
            }
            const settled = await Promise.allSettled([addPromise, revokePromise]);
            assert.ok(settled.every((result) => result.status === "fulfilled"), `iteration ${String(iteration)}: both inter-instance writes must succeed`);
            const records = parseConsentLedgerText(shared.text());
            assert.deepEqual(ids(records).sort(), ["newcomer", "victim"], `iteration ${String(iteration)}: add must not be lost`);
            assert.equal(records.find((record) => record.id === "victim")?.status, "revoked", `iteration ${String(iteration)}: revocation must not be lost`);
            assert.deepEqual(await storeA.listAll(), records);
        }
    });
    test("同じ台帳パスを共有する別々のファイル I/O ストアでも add と revoke が両方保持される", async (t) => {
        const dir = await mkdtemp(join(tmpdir(), "consent-store-al22-"));
        await chmod(dir, 0o700);
        t.after(async () => {
            await rm(dir, { recursive: true, force: true });
        });
        const ledgerPath = join(dir, "consent.json");
        const seedText = serializeConsentLedger([validRecord({ id: "victim" })]);
        // ファイル I/O インスタンスごとに別オブジェクトとし、read へ遅延を挟む。
        function delayedFileStore() {
            const io = createFileConsentLedgerIO(ledgerPath);
            return createConsentStore({
                ledger: {
                    ...io,
                    async read() {
                        const text = await io.read();
                        await sleep(5);
                        return text;
                    },
                },
            });
        }
        for (let iteration = 0; iteration < 12; iteration += 1) {
            await writeFile(ledgerPath, seedText, { mode: 0o600 });
            const storeA = delayedFileStore();
            const storeB = delayedFileStore();
            const newcomer = validRecord({ id: "newcomer" });
            const revokeInput = { revokedAt: "2026-02-01T00:00:00.000Z" };
            let addPromise;
            let revokePromise;
            if (iteration % 2 === 0) {
                addPromise = storeA.add(newcomer);
                revokePromise = storeB.revoke("victim", revokeInput);
            }
            else {
                revokePromise = storeB.revoke("victim", revokeInput);
                addPromise = storeA.add(newcomer);
            }
            const settled = await Promise.allSettled([addPromise, revokePromise]);
            assert.ok(settled.every((result) => result.status === "fulfilled"), `iteration ${String(iteration)}: both file-backed writes must succeed`);
            const records = parseConsentLedgerText(await readFile(ledgerPath, "utf8"));
            assert.deepEqual(ids(records).sort(), ["newcomer", "victim"], `iteration ${String(iteration)}: add must not be lost`);
            assert.equal(records.find((record) => record.id === "victim")?.status, "revoked", `iteration ${String(iteration)}: revocation must not be lost`);
        }
        assert.equal((await stat(ledgerPath)).mode & 0o777, 0o600);
        assert.deepEqual(await readdir(dir), ["consent.json"]);
    });
    test("別台帳のストア同士は互いの内容に影響しない", async () => {
        const memoryA = createMemory();
        const memoryB = createMemory();
        const storeA = createConsentStore(memoryA.deps);
        const storeB = createConsentStore(memoryB.deps);
        const settled = await Promise.allSettled([
            storeA.add(validRecord({ id: "ledger-a" })),
            storeB.add(validRecord({ id: "ledger-b" })),
        ]);
        assert.ok(settled.every((result) => result.status === "fulfilled"));
        assert.deepEqual(ids(await storeA.listAll()), ["ledger-a"]);
        assert.deepEqual(ids(await storeB.listAll()), ["ledger-b"]);
    });
});
/* ------------------------------------------------------------------ */
/* AL05: read 失敗の fail-closed と変更キューの回復                     */
/* ------------------------------------------------------------------ */
describe("読込み失敗時の fail-closed", () => {
    test("read が失敗したとき loadByHost は空を返さず例外を伝播する", async () => {
        const deps = {
            ledger: {
                read() {
                    return Promise.reject(new Error("EACCES: permission denied"));
                },
                async write() { },
            },
        };
        const store = createConsentStore(deps);
        // 空配列で誤魔化すと「同意なしで診断続行」に化けるため、例外で止める。
        await assert.rejects(store.loadByHost("example.com", NOW_VALID), /EACCES/);
        await assert.rejects(store.listAll(), /EACCES/);
    });
    test("write が一時失敗しても変更キューが回復し、後続の追加が成功する", async () => {
        let stored = null;
        let writeAttempts = 0;
        const deps = {
            ledger: {
                read() {
                    return Promise.resolve(stored);
                },
                write(text) {
                    writeAttempts += 1;
                    if (writeAttempts === 1)
                        return Promise.reject(new Error("ENOSPC: disk full"));
                    stored = text;
                    return Promise.resolve();
                },
            },
        };
        const store = createConsentStore(deps);
        await assert.rejects(store.add(validRecord({ id: "consent-first" })), /ENOSPC/);
        assert.equal(stored, null);
        const added = await store.add(validRecord({ id: "consent-second" }));
        assert.equal(added.id, "consent-second");
        assert.deepEqual(ids(await store.listAll()), ["consent-second"]);
    });
});
/* ------------------------------------------------------------------ */
/* 掃除 (pruneExpired, AL33 / AL11-F5)                                 */
/* ------------------------------------------------------------------ */
describe("掃除 (pruneExpired)", () => {
    async function assertValidationError(thunk, code) {
        await assert.rejects(thunk, (err) => {
            if (!(err instanceof ConsentValidationError)) {
                assert.fail(`expected ConsentValidationError, got ${String(err)}`);
            }
            assert.equal(err.code, code);
            return true;
        });
    }
    test("既定30日: 期限切れ30日未満は残し、ちょうど30日で掃除する (境界を含む)", async () => {
        const { CONSENT_PRUNE_DEFAULT_RETENTION_DAYS } = await import("../src/web-consent-store.mjs");
        assert.equal(CONSENT_PRUNE_DEFAULT_RETENTION_DAYS, 30);
        const memory = createMemory();
        const store = createConsentStore(memory.deps);
        await store.add(validRecord({ id: "consent-old", expiresAt: "2026-02-01T00:00:00.000Z" }));
        await store.add(validRecord({ id: "consent-fresh" }));
        const writesAfterAdds = memory.writes.length;
        // 2026-03-02 は期限切れから29日しか経っていない (cutoff 2026-01-31)。
        const early = await store.pruneExpired(Date.parse("2026-03-02T00:00:00.000Z"));
        assert.deepEqual(early.prunedIds, []);
        assert.equal(early.prunedCount, 0);
        assert.equal(early.keptCount, 2);
        assert.equal(memory.writes.length, writesAfterAdds, "対象なしでは書込みしない");
        assert.deepEqual(ids(await store.listAll()), ["consent-old", "consent-fresh"]);
        // 2026-03-03 は期限切れからちょうど30日 (cutoff 2026-02-01)。
        const result = await store.pruneExpired(new Date("2026-03-03T00:00:00.000Z"));
        assert.deepEqual(result.prunedIds, ["consent-old"]);
        assert.equal(result.prunedCount, 1);
        assert.equal(result.keptCount, 1);
        assert.ok(Object.isFrozen(result));
        assert.ok(Object.isFrozen(result.prunedIds));
        assert.equal(memory.writes.length, writesAfterAdds + 1);
        assert.deepEqual(ids(await store.listAll()), ["consent-fresh"]);
    });
    test("失効レコードは失効から30日で掃除し、期限切れが先でも最近失効したものは残す", async () => {
        const memory = createMemory();
        const store = createConsentStore(memory.deps);
        // 期限は未来でも、失効から30日経てば掃除する。
        await store.add(validRecord({ id: "consent-revoked-future" }));
        await store.revoke("consent-revoked-future", {
            revokedAt: "2026-01-15T00:00:00.000Z",
        });
        // 期限切れ (2026-02-01) の後に失効 (2026-02-20) したものは、
        // 期限からの経過だけでは掃除せず、失効から30日経つまで残す。
        await store.add(validRecord({ id: "consent-revoked-after-expiry", expiresAt: "2026-02-01T00:00:00.000Z" }));
        await store.revoke("consent-revoked-after-expiry", {
            revokedAt: "2026-02-20T00:00:00.000Z",
        });
        const kept29 = await store.pruneExpired("2026-02-13T00:00:00.000Z");
        assert.deepEqual(kept29.prunedIds, [], "失効から29日ではまだ残す");
        const at30 = await store.pruneExpired("2026-02-14T00:00:00.000Z");
        assert.deepEqual(at30.prunedIds, ["consent-revoked-future"]);
        assert.deepEqual(ids(await store.listAll()), ["consent-revoked-after-expiry"]);
        // 2026-03-10: 期限切れからは37日経っているが失効からは18日しか
        // 経っていないため残す。
        const stillKept = await store.pruneExpired("2026-03-10T00:00:00.000Z");
        assert.deepEqual(stillKept.prunedIds, []);
        assert.deepEqual(ids(await store.listAll()), ["consent-revoked-after-expiry"]);
        const afterRevoke30 = await store.pruneExpired("2026-03-22T00:00:00.000Z");
        assert.deepEqual(afterRevoke30.prunedIds, ["consent-revoked-after-expiry"]);
        assert.deepEqual(await store.listAll(), []);
    });
    test("retentionDays=0 でも有効・未発効レコードは消さず、期限切れだけを掃除する", async () => {
        const memory = createMemory();
        const store = createConsentStore(memory.deps);
        await store.add(validRecord({ id: "consent-old", expiresAt: "2026-02-01T00:00:00.000Z" }));
        await store.add(validRecord({ id: "consent-fresh" }));
        await store.add(validRecord({
            id: "consent-future",
            consentedAt: "2026-04-01T00:00:00.000Z",
            expiresAt: "2026-10-01T00:00:00.000Z",
        }));
        const result = await store.pruneExpired(NOW_VALID, { retentionDays: 0 });
        assert.deepEqual(result.prunedIds, ["consent-old"]);
        assert.equal(result.keptCount, 2);
        assert.deepEqual(ids(await store.listAll()), ["consent-fresh", "consent-future"]);
    });
    test("自動実行されない: 追加・読取りでは期限切れレコードが残り続ける", async () => {
        const memory = createMemory();
        const store = createConsentStore(memory.deps);
        await store.add(validRecord({ id: "consent-old", expiresAt: "2026-02-01T00:00:00.000Z" }));
        await store.add(validRecord({ id: "consent-fresh" }));
        assert.deepEqual(await store.loadByHost("example.com", NOW_VALID), [
            await store.getById("consent-fresh"),
        ]);
        await store.add(validRecord({ id: "consent-another" }));
        assert.deepEqual(ids(await store.listAll()), [
            "consent-old",
            "consent-fresh",
            "consent-another",
        ]);
    });
    test("空台帳の掃除は何も書かない", async () => {
        const memory = createMemory();
        const store = createConsentStore(memory.deps);
        const result = await store.pruneExpired(NOW_VALID);
        assert.deepEqual(result.prunedIds, []);
        assert.equal(result.prunedCount, 0);
        assert.equal(result.keptCount, 0);
        assert.equal(memory.writes.length, 0);
    });
    test("不正な now / retentionDays / 未知設定は例外で台帳を変えない", async () => {
        const memory = createMemory();
        const store = createConsentStore(memory.deps);
        await store.add(validRecord({ id: "consent-old", expiresAt: "2026-02-01T00:00:00.000Z" }));
        const writesBefore = memory.writes.length;
        const ledgerBefore = memory.ledgerText();
        const cases = [
            [() => store.pruneExpired("not-a-time"), "invalid-timestamp"],
            [() => pruneWithInvalidArgs(store), "invalid-timestamp"],
            [() => store.pruneExpired(Number.NaN), "invalid-timestamp"],
            [() => store.pruneExpired(NOW_VALID, { retentionDays: -1 }), "invalid-input"],
            [() => store.pruneExpired(NOW_VALID, { retentionDays: 1.5 }), "invalid-input"],
            [
                () => pruneWithInvalidArgs(store, NOW_VALID, { retentionDays: "30" }),
                "invalid-input",
            ],
            [() => store.pruneExpired(NOW_VALID, { retentionDays: Number.NaN }), "invalid-input"],
            [() => pruneWithInvalidArgs(store, NOW_VALID, null), "invalid-input"],
            [
                () => pruneWithInvalidArgs(store, NOW_VALID, { retentionDays: 30, extra: true }),
                "unknown-field",
            ],
        ];
        for (const [run, code] of cases) {
            await assertValidationError(run, code);
        }
        assert.equal(memory.writes.length, writesBefore);
        assert.equal(memory.ledgerText(), ledgerBefore);
        assert.deepEqual(ids(await store.listAll()), ["consent-old"]);
    });
    test("壊れた台帳では invalid-ledger で拒否し、書込みしない", async () => {
        const memory = createMemory("{not json");
        const store = createConsentStore(memory.deps);
        await assertStoreError(store.pruneExpired(NOW_VALID), "invalid-ledger");
        assert.equal(memory.writes.length, 0);
        assert.equal(memory.ledgerText(), "{not json");
    });
    test("同一台帳を共有する別ストアの並行追加と掃除が競合せず両方が反映される", async () => {
        const memory = createMemory();
        const storeA = createConsentStore(memory.deps);
        const storeB = createConsentStore(memory.deps);
        await storeA.add(validRecord({ id: "consent-old", expiresAt: "2026-02-01T00:00:00.000Z" }));
        await storeA.add(validRecord({ id: "consent-fresh" }));
        const [pruneResult] = await Promise.all([
            storeA.pruneExpired("2026-04-01T00:00:00.000Z"),
            storeB.add(validRecord({ id: "consent-newcomer" })),
        ]);
        assert.deepEqual(pruneResult.prunedIds, ["consent-old"]);
        assert.deepEqual(ids(await storeA.listAll()).sort(), [
            "consent-fresh",
            "consent-newcomer",
        ]);
    });
});
/* ------------------------------------------------------------------ */
/* AL05: ファイル I/O アダプタ (0700/0600 前提・原子性・fsync)          */
/* ------------------------------------------------------------------ */
describe("ファイル I/O アダプタ (権限・原子性)", () => {
    async function makeConsentDir(t) {
        const dir = await mkdtemp(join(tmpdir(), "consent-store-"));
        await chmod(dir, 0o700);
        t.after(async () => {
            await chmod(dir, 0o700).catch(() => undefined);
            await rm(dir, { recursive: true, force: true });
        });
        return dir;
    }
    function fileStore(ledgerPath) {
        return createConsentStore({ ledger: createFileConsentLedgerIO(ledgerPath) });
    }
    async function modeOf(path) {
        return (await stat(path)).mode & 0o777;
    }
    test("追加が 0600 の台帳ファイルを作り、別ストアで再読込でき、tmp 残骸が残らない", async (t) => {
        const dir = await makeConsentDir(t);
        const ledgerPath = join(dir, "consent.json");
        const store = fileStore(ledgerPath);
        const record = validRecord();
        await store.add(record);
        assert.equal(await modeOf(ledgerPath), 0o600);
        assert.equal(await modeOf(dir), 0o700);
        assert.deepEqual(await fileStore(ledgerPath).getById("consent-001"), record);
        assert.deepEqual(await readdir(dir), ["consent.json"]);
    });
    test("権限の緩い既存台帳 (0644) は読込みも追加も拒否し、内容を変えない (fail-closed)", async (t) => {
        const dir = await makeConsentDir(t);
        const ledgerPath = join(dir, "consent.json");
        const seedText = serializeConsentLedger([validRecord()]);
        await writeFile(ledgerPath, seedText, { mode: 0o600 });
        await chmod(ledgerPath, 0o644);
        const store = fileStore(ledgerPath);
        await assertStoreError(store.listAll(), "invalid-permissions");
        // 同意なしとして空を返して診断を進めず、例外で止める。
        await assertStoreError(store.loadByHost("example.com", NOW_VALID), "invalid-permissions");
        await assertStoreError(store.add(validRecord({ id: "consent-new" })), "invalid-permissions");
        assert.equal(await readFile(ledgerPath, "utf8"), seedText);
    });
    test("権限の緩いディレクトリ (0755) では書き込みを拒否し、台帳を作らない", async (t) => {
        const dir = await makeConsentDir(t);
        const ledgerPath = join(dir, "consent.json");
        await chmod(dir, 0o755);
        try {
            const store = fileStore(ledgerPath);
            await assertStoreError(store.add(validRecord()), "invalid-permissions");
            await assert.rejects(stat(ledgerPath), /ENOENT/);
            assert.deepEqual(await readdir(dir), []);
        }
        finally {
            await chmod(dir, 0o700);
        }
    });
    test("ディレクトリが無ければ書き込みは失敗し、自動作成しない", async (t) => {
        const dir = await makeConsentDir(t);
        const missingDir = join(dir, "missing");
        const store = fileStore(join(missingDir, "consent.json"));
        await assert.rejects(store.add(validRecord()), (err) => hasErrorCode(err, "ENOENT"));
        await assert.rejects(stat(missingDir), /ENOENT/);
    });
    test("書込み失敗時は既存台帳を壊さず tmp 残骸も残さない", async (t) => {
        const dir = await makeConsentDir(t);
        const ledgerPath = join(dir, "consent.json");
        const store = fileStore(ledgerPath);
        await store.add(validRecord());
        const before = await readFile(ledgerPath, "utf8");
        await chmod(dir, 0o500);
        try {
            await assert.rejects(store.add(validRecord({ id: "consent-002" })));
        }
        finally {
            await chmod(dir, 0o700);
        }
        assert.equal(await readFile(ledgerPath, "utf8"), before);
        assert.deepEqual(await readdir(dir), ["consent.json"]);
        assert.deepEqual(ids(await store.listAll()), ["consent-001"]);
    });
    test("symlink の台帳は読み取りを拒否し、リンク先も変更しない", async (t) => {
        const dir = await makeConsentDir(t);
        const victimPath = join(dir, "victim.txt");
        await writeFile(victimPath, "sentinel", { mode: 0o600 });
        const ledgerPath = join(dir, "consent.json");
        await symlink(victimPath, ledgerPath);
        const store = fileStore(ledgerPath);
        await assert.rejects(store.listAll());
        await assert.rejects(store.add(validRecord()));
        assert.equal(await readFile(victimPath, "utf8"), "sentinel");
    });
    test("拒否ログシンクは 0600 で作成でき、権限の緩い既存ファイルへの追記を拒否する", async (t) => {
        const dir = await makeConsentDir(t);
        const denialPath = join(dir, "denials.jsonl");
        const sink = createFileConsentAppendSinkIO(denialPath);
        await sink.appendLine('{"id":"d1"}\n');
        assert.equal(await modeOf(denialPath), 0o600);
        await chmod(denialPath, 0o644);
        await assertStoreError(sink.appendLine('{"id":"d2"}\n'), "invalid-permissions");
        assert.equal(await readFile(denialPath, "utf8"), '{"id":"d1"}\n');
    });
    test("実装はファイルとディレクトリの双方で fsync (handle.sync) を行う", async () => {
        const source = await readFile(new URL("../src/web-consent-store.mjs", import.meta.url), "utf8");
        const syncCalls = source.match(/\.sync\(\)/g) ?? [];
        // 台帳ファイル書込み / ディレクトリ同期 / ログ追記の 3 経路。
        assert.ok(syncCalls.length >= 3, `expected >= 3 sync() calls, got ${String(syncCalls.length)}`);
        assert.ok(source.includes('"wx"'), "temp file must be opened wx (exclusive)");
        assert.ok(source.includes("0o600"), "temp/denial files must use mode 0600");
    });
});
/* ------------------------------------------------------------------ */
/* AL52: 堅牢 IO (FIFO ハング / 必須定数 / 書込みサイズ上限)            */
/* ------------------------------------------------------------------ */
describe("堅牢 IO (AL52)", () => {
    const execFileAsync = promisify(execFile);
    async function makeHardenedDir(t) {
        const dir = await mkdtemp(join(tmpdir(), "consent-store-al52-"));
        await chmod(dir, 0o700);
        t.after(async () => {
            await chmod(dir, 0o700).catch(() => undefined);
            await rm(dir, { recursive: true, force: true });
        });
        return dir;
    }
    async function makeFifo(t) {
        const dir = await makeHardenedDir(t);
        const fifoPath = join(dir, "log.fifo");
        await execFileAsync("mkfifo", [fifoPath]);
        return { dir, fifoPath };
    }
    // 指摘1: O_NONBLOCK + isFile()。読者のいない FIFO への追記は
    // ブロッキング open でハングせず、即時に拒否されなければならない。
    test("追記シンクは読者のいない FIFO でハングせず即時拒否する", async (t) => {
        const { fifoPath } = await makeFifo(t);
        assert.ok((await stat(fifoPath)).isFIFO());
        const sink = createFileConsentAppendSinkIO(fifoPath);
        let timer;
        const timeoutOutcome = new Promise((resolve) => {
            timer = setTimeout(() => {
                resolve("timeout");
            }, 3000);
            timer.unref();
        });
        const outcome = await Promise.race([
            sink.appendLine('{"id":"d1"}\n').then(() => "resolved", (err) => err),
            timeoutOutcome,
        ]);
        clearTimeout(timer);
        assert.notEqual(outcome, "timeout", "FIFO への追記がハングした (O_NONBLOCK なし)");
        assert.ok(outcome instanceof Error, `expected rejection, got ${String(outcome)}`);
        assert.ok((await stat(fifoPath)).isFIFO(), "FIFO 自体は残る");
    });
    test("追記シンクは読者のいる FIFO も通常ファイルでないとして拒否する", async (t) => {
        const { fifoPath } = await makeFifo(t);
        const fsModule = await import("node:fs");
        const reader = await open(fifoPath, fsModule.constants.O_RDONLY | fsModule.constants.O_NONBLOCK);
        try {
            const sink = createFileConsentAppendSinkIO(fifoPath);
            await assertStoreError(sink.appendLine('{"id":"d1"}\n'), "invalid-ledger");
        }
        finally {
            await reader.close();
        }
        assert.ok((await stat(fifoPath)).isFIFO());
    });
    // 指摘2: O_NOFOLLOW / O_NONBLOCK は必須定数 (欠ければモジュール読込時
    // に失敗し、0 への fail-open fallback は無い)。node:fs の constants は
    // 書換え・削除できない (writable: false / configurable: false) ため
    // 欠落状態をその場で再現できない。代わりに、生成済みモジュールが必須
    // 取得を行い fallback が残っていないことと、現環境で定数が数値である
    // ことを固定する (代替証拠)。
    test("O_NOFOLLOW / O_NONBLOCK は必須取得され fail-open fallback が無い (代替証拠)", async () => {
        const source = await readFile(new URL("../src/web-consent-store.mjs", import.meta.url), "utf8");
        assert.match(source, /requireModuleNumber\(fsConstantsValue,\s*"O_NOFOLLOW"/);
        assert.match(source, /requireModuleNumber\(fsConstantsValue,\s*"O_NONBLOCK"/);
        assert.ok(!source.includes("optionalModuleNumber"), "fail-open fallback (optionalModuleNumber) が残っている");
        const fsModule = await import("node:fs");
        assert.equal(typeof fsModule.constants.O_NOFOLLOW, "number");
        assert.equal(typeof fsModule.constants.O_NONBLOCK, "number");
    });
    // 指摘3: 1 MiB 超の書込みは rename 前に拒否され、既存台帳と
    // ディレクトリ内容 (tmp 残骸なし) が保たれる。
    test("台帳書込みは 1 MiB 超を拒否し既存台帳を壊さない", async (t) => {
        const dir = await makeHardenedDir(t);
        const ledgerPath = join(dir, "consent.json");
        const io = createFileConsentLedgerIO(ledgerPath);
        const seedText = serializeConsentLedger([validRecord()]);
        await io.write(seedText);
        await assertStoreError(io.write("x".repeat(1024 * 1024 + 1)), "invalid-ledger");
        assert.equal(await readFile(ledgerPath, "utf8"), seedText);
        assert.deepEqual(await readdir(dir), ["consent.json"]);
    });
    test("ちょうど 1 MiB の書込みは成功し、サイズは UTF-8 バイト数で数える", async (t) => {
        const dir = await makeHardenedDir(t);
        const ledgerPath = join(dir, "consent.json");
        const io = createFileConsentLedgerIO(ledgerPath);
        await io.write("x".repeat(1024 * 1024));
        assert.equal((await stat(ledgerPath)).size, 1024 * 1024);
        // "あ" は 3 バイト。文字数は上限未満でもバイト数が超えれば拒否する。
        const before = await readFile(ledgerPath, "utf8");
        await assertStoreError(io.write("あ".repeat(400_000)), "invalid-ledger");
        assert.equal(await readFile(ledgerPath, "utf8"), before);
        assert.deepEqual(await readdir(dir), ["consent.json"]);
    });
});
/* ------------------------------------------------------------------ */
/* AL74: 拒否ログシンクのディレクトリ検証と ENOENT 時ディレクトリ検査  */
/*                                                                     */
/* 従来、拒否ログシンクは親ディレクトリを検証せず、台帳読取りが      */
/* ENOENT の場合はディレクトリ権限を見ずに空台帳を返していた。      */
/* 台帳側と揃えて 0700 を検証し、新規作成直後にディレクトリ fsync   */
/* を行う。台帳ディレクトリ自体が無い場合は従来どおり空台帳とし、   */
/* その区別を固定する。                                              */
/* ------------------------------------------------------------------ */
describe("AL74: 拒否ログシンクのディレクトリ検証と ENOENT 時検査", () => {
    async function makeAl74Dir(t) {
        const dir = await mkdtemp(join(tmpdir(), "consent-store-al74-"));
        await chmod(dir, 0o700);
        t.after(async () => {
            await chmod(dir, 0o700).catch(() => undefined);
            await rm(dir, { recursive: true, force: true });
        });
        return dir;
    }
    function al74FileStore(ledgerPath) {
        return createConsentStore({ ledger: createFileConsentLedgerIO(ledgerPath) });
    }
    async function al74ModeOf(path) {
        return (await stat(path)).mode & 0o777;
    }
    test("0755 ディレクトリでの拒否ログ新規作成を拒否し、ファイルを作らない", async (t) => {
        const dir = await makeAl74Dir(t);
        const denialPath = join(dir, "denials.jsonl");
        await chmod(dir, 0o755);
        try {
            const sink = createFileConsentAppendSinkIO(denialPath);
            await assertStoreError(sink.appendLine('{"id":"d1"}\n'), "invalid-permissions");
            await assert.rejects(stat(denialPath), /ENOENT/);
            assert.deepEqual(await readdir(dir), []);
        }
        finally {
            await chmod(dir, 0o700);
        }
    });
    test("0755 ディレクトリにある既存拒否ログへの追記も拒否し、中身を変えない", async (t) => {
        const dir = await makeAl74Dir(t);
        const denialPath = join(dir, "denials.jsonl");
        const sink = createFileConsentAppendSinkIO(denialPath);
        await sink.appendLine('{"id":"d1"}\n');
        await chmod(dir, 0o755);
        try {
            await assertStoreError(sink.appendLine('{"id":"d2"}\n'), "invalid-permissions");
        }
        finally {
            await chmod(dir, 0o700);
        }
        assert.equal(await readFile(denialPath, "utf8"), '{"id":"d1"}\n');
        assert.equal(await al74ModeOf(denialPath), 0o600);
    });
    test("台帳欠落 + 0755 ディレクトリでは空台帳で起動せず invalid-permissions で拒否する", async (t) => {
        const dir = await makeAl74Dir(t);
        const ledgerPath = join(dir, "consent.json");
        await chmod(dir, 0o755);
        try {
            const io = createFileConsentLedgerIO(ledgerPath);
            await assertStoreError(io.read(), "invalid-permissions");
            const store = al74FileStore(ledgerPath);
            await assertStoreError(store.listAll(), "invalid-permissions");
            await assertStoreError(store.loadByHost("example.com", NOW_VALID), "invalid-permissions");
            await assertStoreError(store.add(validRecord()), "invalid-permissions");
            await assert.rejects(stat(ledgerPath), /ENOENT/);
        }
        finally {
            await chmod(dir, 0o700);
        }
    });
    test("台帳欠落 + 0700 ディレクトリでは空台帳で起動でき、追記・追加もできる", async (t) => {
        const dir = await makeAl74Dir(t);
        const ledgerPath = join(dir, "consent.json");
        const store = al74FileStore(ledgerPath);
        assert.deepEqual(await store.listAll(), []);
        const denialPath = join(dir, "denials.jsonl");
        const sink = createFileConsentAppendSinkIO(denialPath);
        await sink.appendLine('{"id":"d1"}\n');
        await sink.appendLine('{"id":"d2"}\n');
        assert.equal(await al74ModeOf(denialPath), 0o600);
        assert.equal(await readFile(denialPath, "utf8"), '{"id":"d1"}\n{"id":"d2"}\n');
        await store.add(validRecord());
        assert.deepEqual(ids(await store.listAll()), ["consent-001"]);
    });
    test("台帳ディレクトリ自体が無ければ空台帳で起動できるが書込みは従来どおり失敗する", async (t) => {
        const dir = await makeAl74Dir(t);
        const missingDir = join(dir, "missing");
        const ledgerPath = join(missingDir, "consent.json");
        const store = al74FileStore(ledgerPath);
        // ディレクトリ不在は空台帳 (起動可) として区別する。
        assert.deepEqual(await store.listAll(), []);
        assert.deepEqual(await store.loadByHost("example.com", NOW_VALID), []);
        await assert.rejects(store.add(validRecord()), (err) => hasErrorCode(err, "ENOENT"));
        await assert.rejects(stat(missingDir), /ENOENT/);
        // 拒否ログシンクも自動作成せず ENOENT で失敗する。
        const sink = createFileConsentAppendSinkIO(join(missingDir, "denials.jsonl"));
        await assert.rejects(sink.appendLine('{"id":"d1"}\n'), (err) => hasErrorCode(err, "ENOENT"));
        await assert.rejects(stat(missingDir), /ENOENT/);
    });
    test("既存台帳のある 0755 ディレクトリでは読込みも拒否する", async (t) => {
        const dir = await makeAl74Dir(t);
        const ledgerPath = join(dir, "consent.json");
        await writeFile(ledgerPath, serializeConsentLedger([validRecord()]), { mode: 0o600 });
        await chmod(dir, 0o755);
        try {
            await assertStoreError(al74FileStore(ledgerPath).listAll(), "invalid-permissions");
        }
        finally {
            await chmod(dir, 0o700);
        }
    });
    test("拒否ログシンクは新規作成時にディレクトリ fsync を行う (台帳側と揃える)", async () => {
        const source = await readFile(new URL("../src/web-consent-store.mjs", import.meta.url), "utf8");
        const sinkStart = source.indexOf("export function createFileConsentAppendSinkIO");
        assert.ok(sinkStart >= 0, "追記シンクの実装が見つかる");
        const sinkBody = source.slice(sinkStart);
        assert.ok(sinkBody.includes("assertConsentDirHardened(dirPath"), "シンクが親ディレクトリを検証する");
        assert.ok(sinkBody.includes("syncDirectory(dirPath)"), "新規作成時にディレクトリ fsync を行う");
        assert.ok(sinkBody.includes("created"), "作成有無を判定して fsync を分ける");
    });
});
