// Tier A+B 台帳ヘッド連鎖の専用テスト (台帳形式 v2 + 分離ヘッドファイル)。
//
// 検証する攻撃と正規動作:
// - 台帳のみのロールバック (ヘッドが残る) / 単一レコード差し戻し /
//   レコード削除 / 切り詰め (レコード列・バイト列) は invalid-ledger。
// - v1 ダウングレード提示は読込み専用では拒否し、書込み時と
//   migrateLedger() でのみ検証を通った v1 を v2 第 1 世代へ移行する。
// - ヘッド欠落・空台帳時のヘッド残存・世代不一致・MAC 改竄を拒否する。
// - 正規の掃除 (pruneExpired) は新世代として正常に書かれる。
// - 台帳とヘッドの同時ロールバックは Tier C (外部アンカー) なしでは
//   検知できない (残存リスクとしてテストで固定する)。
import { describe, test } from "node:test";
import assert from "node:assert/strict";

import {
  checkConsent,
  createConsentRecord,
  isConsentRecord,
  revokeConsent,
  type ConsentRecord,
  type CreateConsentRecordInput,
} from "../src/web-consent.mjs";
import {
  ConsentStoreError,
  createConsentStore,
  parseConsentLedgerEnvelope,
  parseConsentLedgerHeadText,
  parseConsentLedgerText,
  serializeConsentLedger,
  serializeConsentLedgerHeadFile,
  type ConsentLedgerIO,
  type ConsentStoreDeps,
} from "../src/web-consent-store.mjs";

const KEY = "ledger-chain-test-key-for-unit-tests-32bytes!";
const ZERO = "0".repeat(64);

function validInput(
  overrides: Partial<CreateConsentRecordInput> = {},
): CreateConsentRecordInput {
  return {
    id: "consent-001",
    targetHosts: [{ host: "example.test", includeSubdomains: false }],
    excludedHosts: [],
    consentedAt: "2026-01-01T00:00:00.000Z",
    expiresAt: "2027-01-01T00:00:00.000Z",
    consenterKind: "site-owner",
    consenterId: "owner-1",
    ownershipVerificationMethod: "dns-txt",
    allowedDiagnosisKinds: ["passive-check"],
    ...overrides,
  };
}

function validRecord(
  overrides: Partial<CreateConsentRecordInput> = {},
): ConsentRecord {
  return createConsentRecord(validInput(overrides), KEY);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireText(text: string | null): string {
  if (text === null) {
    assert.fail("ledger/head text must exist");
  }
  return text;
}

function firstRecord(records: readonly ConsentRecord[]): ConsentRecord {
  const first: ConsentRecord | undefined = records[0];
  if (first === undefined) {
    assert.fail("record must exist");
  }
  return first;
}

interface MemoryPair {
  deps: ConsentStoreDeps;
  ledgerText(): string;
  headText(): string;
  setLedger(text: string | null): void;
  setHead(text: string | null): void;
  ledgerWrites: string[];
  headWrites: string[];
}

/** JSON.parse の封筒をテスト内で書き換えられる形へ絞る（検証済み台帳のみ）。 */
interface MutableLedgerEnvelope {
  schemaVersion: number;
  ledgerId: string;
  generation: number;
  prevHead: string;
  head: string;
  records: ConsentRecord[];
}

function isMutableLedgerEnvelope(value: unknown): value is MutableLedgerEnvelope {
  if (!isRecord(value)) return false;
  if (value["schemaVersion"] !== 2) return false;
  if (typeof value["ledgerId"] !== "string") return false;
  if (typeof value["generation"] !== "number") return false;
  if (typeof value["prevHead"] !== "string") return false;
  if (typeof value["head"] !== "string") return false;
  const records: unknown = value["records"];
  if (!Array.isArray(records)) return false;
  return records.every((entry: unknown) => isConsentRecord(entry, KEY));
}

/** 台帳とヘッドのメモリ I/O ペア。テキストを差し替えられる。 */
function createMemoryPair(
  initialLedgerText: string | null = null,
  initialHeadText: string | null = null,
): MemoryPair {
  let ledgerText: string | null = initialLedgerText;
  let headText: string | null = initialHeadText;
  const ledgerWrites: string[] = [];
  const headWrites: string[] = [];
  const deps: ConsentStoreDeps = {
    ledger: {
      read(): Promise<string | null> {
        return Promise.resolve(ledgerText);
      },
      write(text: string): Promise<void> {
        ledgerWrites.push(text);
        ledgerText = text;
        return Promise.resolve();
      },
    },
    headLedger: {
      read(): Promise<string | null> {
        return Promise.resolve(headText);
      },
      write(text: string): Promise<void> {
        headWrites.push(text);
        headText = text;
        return Promise.resolve();
      },
    },
    integrityKey: KEY,
  };
  return {
    deps,
    ledgerText: () => requireText(ledgerText),
    headText: () => requireText(headText),
    setLedger: (text: string | null): void => {
      ledgerText = text;
    },
    setHead: (text: string | null): void => {
      headText = text;
    },
    ledgerWrites,
    headWrites,
  };
}

function assertInvalidLedgerError(err: unknown): boolean {
  return err instanceof ConsentStoreError && err.code === "invalid-ledger";
}

function assertStoreInvalidLedger(promise: Promise<unknown>): Promise<void> {
  return assert.rejects(promise, assertInvalidLedgerError);
}

function assertTextInvalidLedger(fn: () => unknown): void {
  assert.throws(fn, assertInvalidLedgerError);
}

/** v1 形式の台帳テキストを作る (移行元・ダウングレード提示用)。 */
function v1Text(records: readonly unknown[]): string {
  return JSON.stringify({ schemaVersion: 1, records });
}

function envelopeOf(text: string | null): MutableLedgerEnvelope {
  const parsed: unknown = JSON.parse(requireText(text));
  if (!isMutableLedgerEnvelope(parsed)) {
    assert.fail("ledger envelope must have the v2 shape");
  }
  return parsed;
}

describe("正常系: 世代連鎖とヘッドファイル", () => {
  test("追加・失効で世代が増え prevHead が直前ヘッドを指し ledgerId は不変", async () => {
    const memory = createMemoryPair();
    const store = createConsentStore(memory.deps);
    const r1 = await store.add(validRecord({ id: "r1" }));
    const env1 = envelopeOf(memory.ledgerText());
    assert.equal(env1.schemaVersion, 2);
    assert.equal(env1.generation, 1);
    assert.equal(env1.prevHead, ZERO);
    assert.match(env1.head, /^[0-9a-f]{64}$/);
    const head1 = parseConsentLedgerHeadText(memory.headText(), KEY);
    assert.deepEqual(
      { ledgerId: head1.ledgerId, generation: head1.generation, head: head1.head },
      { ledgerId: env1.ledgerId, generation: 1, head: env1.head },
    );

    await store.add(validRecord({ id: "r2", targetHosts: [{ host: "other.test", includeSubdomains: false }] }));
    const env2 = envelopeOf(memory.ledgerText());
    assert.equal(env2.generation, 2);
    assert.equal(env2.ledgerId, env1.ledgerId);
    assert.equal(env2.prevHead, env1.head);

    const revoked = await store.revoke(r1.id, {
      revokedAt: "2026-03-01T00:00:00.000Z",
      revocationReason: "withdrawn",
    });
    const env3 = envelopeOf(memory.ledgerText());
    assert.equal(env3.generation, 3);
    assert.equal(env3.prevHead, env2.head);
    assert.equal(revoked.status, "revoked");
    assert.deepEqual((await store.listAll()).map((r) => r.id), ["r1", "r2"]);
    assert.equal(memory.ledgerWrites.length, 3);
    assert.equal(memory.headWrites.length, 3);
  });

  test("空台帳 (両方欠落) は空として読める", async () => {
    const store = createConsentStore(createMemoryPair().deps);
    assert.deepEqual(await store.listAll(), []);
  });

  test("serializeConsentLedger は v2 を出し、空は空テキスト (空互換)", () => {
    assert.equal(serializeConsentLedger([], KEY), "");
    assert.deepEqual(parseConsentLedgerText(""), []);
    assert.equal(parseConsentLedgerEnvelope(null), null);
    const record = validRecord();
    const text = serializeConsentLedger([record], KEY);
    const env = envelopeOf(text);
    assert.equal(env.schemaVersion, 2);
    assert.equal(env.generation, 1);
    assert.equal(env.prevHead, ZERO);
    assert.deepEqual(parseConsentLedgerText(text, KEY), [record]);
  });

  test("同一台帳への並行追加は直列化され両方が残る", async () => {
    const memory = createMemoryPair();
    const store = createConsentStore(memory.deps);
    await Promise.all([
      store.add(validRecord({ id: "a" })),
      store.add(validRecord({ id: "b" })),
    ]);
    assert.deepEqual((await store.listAll()).map((r) => r.id).sort(), ["a", "b"]);
    assert.equal(envelopeOf(memory.ledgerText()).generation, 2);
  });
});

describe("ロールバック・差し戻し・削除・切り詰めの検知", () => {
  test("台帳のみのロールバック (ヘッドは最新) を拒否し書き込まない", async () => {
    const memory = createMemoryPair();
    const store = createConsentStore(memory.deps);
    const r1 = await store.add(validRecord({ id: "r1" }));
    const gen1Ledger = memory.ledgerText();
    const activeR1 = firstRecord(await store.listAll());
    await store.revoke(r1.id, { revokedAt: "2026-03-01T00:00:00.000Z" });
    // 台帳だけを世代 1 へ差し戻す。
    memory.setLedger(gen1Ledger);
    await assertStoreInvalidLedger(store.listAll());
    const writesBefore = memory.ledgerWrites.length;
    await assertStoreInvalidLedger(store.add(validRecord({ id: "r3" })));
    assert.equal(memory.ledgerWrites.length, writesBefore);
    // 封筒自体は世代 1 として自己完結に妥当だが、ヘッド不一致で拒否される。
    const gen1Envelope = parseConsentLedgerEnvelope(gen1Ledger, KEY);
    if (gen1Envelope === null) {
      assert.fail("generation 1 envelope must parse");
    }
    assert.equal(firstRecord(gen1Envelope.records).status, "active");
    assert.equal(activeR1.status, "active");
  });

  test("単一レコード差し戻し (失効済みを旧 active へ戻す) を拒否する", async () => {
    const memory = createMemoryPair();
    const store = createConsentStore(memory.deps);
    const r1 = await store.add(validRecord({ id: "r1" }));
    const activeR1 = firstRecord(await store.listAll());
    await store.revoke(r1.id, { revokedAt: "2026-03-01T00:00:00.000Z" });
    const env = envelopeOf(memory.ledgerText());
    env.records[0] = activeR1;
    const spliced = JSON.stringify(env);
    assertTextInvalidLedger(() => parseConsentLedgerText(spliced, KEY));
    memory.setLedger(spliced);
    await assertStoreInvalidLedger(store.listAll());
    assert.equal(
      checkConsent(activeR1, "example.test", "2026-06-01T00:00:00.000Z", KEY).ok,
      true,
      "差し戻されたレコード単体は妥当であり、台帳ヘッドでの検知に依存する",
    );
  });

  test("レコード削除・レコード列切り詰め・並べ替えを拒否する", async () => {
    const memory = createMemoryPair();
    const store = createConsentStore(memory.deps);
    await store.add(validRecord({ id: "r1" }));
    await store.add(validRecord({ id: "r2" }));
    const base = envelopeOf(memory.ledgerText());

    const deleted = { ...base, records: base.records.slice(1) };
    assertTextInvalidLedger(() => parseConsentLedgerText(JSON.stringify(deleted), KEY));

    const emptied = { ...base, records: [] };
    assertTextInvalidLedger(() => parseConsentLedgerText(JSON.stringify(emptied), KEY));

    const reordered = { ...base, records: [...base.records].reverse() };
    assertTextInvalidLedger(() => parseConsentLedgerText(JSON.stringify(reordered), KEY));
  });

  test("バイト切り詰めと未知フィールド・世代改竄を拒否する", async () => {
    const memory = createMemoryPair();
    const store = createConsentStore(memory.deps);
    await store.add(validRecord({ id: "r1" }));
    const text = memory.ledgerText();
    assertTextInvalidLedger(() => parseConsentLedgerText(text.slice(0, 40), KEY));

    const env = envelopeOf(text);
    assertTextInvalidLedger(() =>
      parseConsentLedgerText(JSON.stringify({ ...env, extra: true }), KEY),
    );
    assertTextInvalidLedger(() =>
      parseConsentLedgerText(JSON.stringify({ ...env, generation: env.generation + 5 }), KEY),
    );
    assertTextInvalidLedger(() =>
      parseConsentLedgerText(
        JSON.stringify({ schemaVersion: 2, records: env.records }),
        KEY,
      ),
    );
  });
});

describe("ヘッドファイルの欠落・不一致・改竄", () => {
  test("ヘッド欠落を拒否する", async () => {
    const memory = createMemoryPair();
    const store = createConsentStore(memory.deps);
    await store.add(validRecord({ id: "r1" }));
    memory.setHead(null);
    await assertStoreInvalidLedger(store.listAll());
    memory.setHead("");
    await assertStoreInvalidLedger(store.listAll());
  });

  test("空台帳なのにヘッドが存在する場合は拒否する", async () => {
    const memory = createMemoryPair();
    const store = createConsentStore(memory.deps);
    await store.add(validRecord({ id: "r1" }));
    const headText = memory.headText();
    const fresh = createMemoryPair(null, headText);
    await assertStoreInvalidLedger(createConsentStore(fresh.deps).listAll());
  });

  test("世代後退したヘッド (旧世代の正規ヘッド) を拒否する", async () => {
    const memory = createMemoryPair();
    const store = createConsentStore(memory.deps);
    await store.add(validRecord({ id: "r1" }));
    const env1 = envelopeOf(memory.ledgerText());
    await store.add(validRecord({ id: "r2" }));
    // 台帳は世代 2 のまま、ヘッドだけ世代 1 の正規 MAC 付き内容へ差し戻す。
    memory.setHead(serializeConsentLedgerHeadFile(env1, KEY));
    await assertStoreInvalidLedger(store.listAll());
  });

  test("ヘッドの MAC 改竄と未知フィールドを拒否する", async () => {
    const memory = createMemoryPair();
    const store = createConsentStore(memory.deps);
    await store.add(validRecord({ id: "r1" }));
    const head = parseConsentLedgerHeadText(memory.headText(), KEY);
    const badMac = { ...head, mac: "0".repeat(64) };
    assertTextInvalidLedger(() =>
      parseConsentLedgerHeadText(JSON.stringify(badMac), KEY),
    );
    memory.setHead(JSON.stringify(badMac));
    await assertStoreInvalidLedger(store.listAll());

    memory.setHead(JSON.stringify({ ...head, extra: 1 }));
    await assertStoreInvalidLedger(store.listAll());
  });
});

describe("v1 ダウングレード拒否と移行", () => {
  test("v1 提示は読込み専用では拒否する (ヘッドの有無によらない)", async () => {
    const records = [validRecord({ id: "r1" }), validRecord({ id: "r2" })];
    const text = v1Text(records);
    assertTextInvalidLedger(() => parseConsentLedgerText(text, KEY));

    const memory = createMemoryPair(text);
    const store = createConsentStore(memory.deps);
    await assertStoreInvalidLedger(store.listAll());
    await assertStoreInvalidLedger(store.getById("r1"));

    const noHead = createConsentStore({
      ledger: memory.deps.ledger,
      integrityKey: KEY,
    });
    await assertStoreInvalidLedger(noHead.listAll());
  });

  test("migrateLedger は検証済み v1 を第 1 世代の v2 として書き直す", async () => {
    const records = [validRecord({ id: "r1" }), validRecord({ id: "r2" })];
    const memory = createMemoryPair(v1Text(records));
    const store = createConsentStore(memory.deps);
    await assertStoreInvalidLedger(store.listAll());

    const result = await store.migrateLedger();
    assert.equal(result.migrated, true);
    assert.equal(result.generation, 1);
    const env = envelopeOf(memory.ledgerText());
    assert.equal(env.schemaVersion, 2);
    assert.equal(env.generation, 1);
    assert.equal(env.prevHead, ZERO);
    assert.equal(env.ledgerId, result.ledgerId);
    assert.deepEqual(await store.listAll(), records);

    const again = await store.migrateLedger();
    assert.deepEqual(again, { migrated: false, generation: 1, ledgerId: result.ledgerId });

    // 移行後に旧 v1 コピーを提示してもダウングレードとして拒否される。
    memory.setLedger(v1Text(records));
    await assertStoreInvalidLedger(store.listAll());
  });

  test("書込み時の移行: v1 への追加と失効は次世代の v2 として書かれる", async () => {
    const r1 = validRecord({ id: "r1" });
    const memory = createMemoryPair(v1Text([r1]));
    const store = createConsentStore(memory.deps);
    await store.add(validRecord({ id: "r2" }));
    const env = envelopeOf(memory.ledgerText());
    assert.equal(env.schemaVersion, 2);
    assert.equal(env.generation, 2);
    assert.equal(env.prevHead.length, 64);
    assert.deepEqual((await store.listAll()).map((r) => r.id), ["r1", "r2"]);

    const memory2 = createMemoryPair(v1Text([r1]));
    const store2 = createConsentStore(memory2.deps);
    const revoked = revokeConsent(r1, { revokedAt: "2026-03-01T00:00:00.000Z" }, KEY);
    await store2.revoke("r1", { revokedAt: "2026-03-01T00:00:00.000Z" });
    assert.equal(envelopeOf(memory2.ledgerText()).generation, 2);
    assert.deepEqual(await store2.listAll(), [revoked]);
  });

  test("改竄された v1 は移行できない", async () => {
    const rawValue: unknown = JSON.parse(JSON.stringify(validRecord({ id: "r1" })));
    if (!isRecord(rawValue)) {
      assert.fail("record JSON must be an object");
    }
    const raw: Record<string, unknown> = { ...rawValue };
    raw["expiresAt"] = "2036-01-01T00:00:00.000Z";
    const memory = createMemoryPair(v1Text([raw]));
    const store = createConsentStore(memory.deps);
    await assertStoreInvalidLedger(store.migrateLedger());
    assert.equal(memory.ledgerWrites.length, 0);
    await assertStoreInvalidLedger(store.add(validRecord({ id: "r2" })));
    assert.equal(memory.ledgerWrites.length, 0);
  });

  test("空の v1 (records: []) は空台帳として受理し、追加で第 1 世代になる", async () => {
    const memory = createMemoryPair('{"schemaVersion":1,"records":[]}');
    const store = createConsentStore(memory.deps);
    assert.deepEqual(await store.listAll(), []);
    await store.add(validRecord({ id: "r1" }));
    assert.equal(envelopeOf(memory.ledgerText()).generation, 1);
    assert.deepEqual((await store.listAll()).map((r) => r.id), ["r1"]);
  });
});

describe("正規の掃除と Tier A のみ設定", () => {
  test("pruneExpired は新世代として書き、残存レコードは読める", async () => {
    const memory = createMemoryPair();
    const store = createConsentStore(memory.deps);
    await store.add(
      validRecord({
        id: "old",
        consentedAt: "2026-01-01T00:00:00.000Z",
        expiresAt: "2026-02-01T00:00:00.000Z",
      }),
    );
    await store.add(validRecord({ id: "keeper" }));
    const before = envelopeOf(memory.ledgerText());
    const result = await store.pruneExpired("2026-06-01T00:00:00.000Z");
    assert.deepEqual(result.prunedIds, ["old"]);
    assert.equal(result.keptCount, 1);
    const after = envelopeOf(memory.ledgerText());
    assert.equal(after.generation, before.generation + 1);
    assert.equal(after.prevHead, before.head);
    assert.deepEqual((await store.listAll()).map((r) => r.id), ["keeper"]);

    // 対象なしの掃除は書き込まない。
    const writes = memory.ledgerWrites.length;
    const noop = await store.pruneExpired("2026-06-01T00:00:00.000Z");
    assert.equal(noop.prunedCount, 0);
    assert.equal(memory.ledgerWrites.length, writes);
  });

  test("ヘッド未設定 (Tier A のみ) では台帳内ヘッドで部分改竄を検知する", async () => {
    let ledgerText: string | null = null;
    const ledger: ConsentLedgerIO = {
      read(): Promise<string | null> {
        return Promise.resolve(ledgerText);
      },
      write(text: string): Promise<void> {
        ledgerText = text;
        return Promise.resolve();
      },
    };
    const store = createConsentStore({ ledger, integrityKey: KEY });
    const r1 = await store.add(validRecord({ id: "r1" }));
    const gen1 = ledgerText;
    await store.revoke(r1.id, { revokedAt: "2026-03-01T00:00:00.000Z" });
    const env = envelopeOf(ledgerText);
    env.records = [];
    ledgerText = JSON.stringify(env);
    await assertStoreInvalidLedger(store.listAll());
    // 台帳ファイル自体の巻き戻しは Tier A では検知できない (Tier B で検知)。
    ledgerText = gen1;
    assert.deepEqual((await store.listAll()).map((r) => r.id), ["r1"]);
  });

  test("台帳とヘッドの同時ロールバックは検知できない (残存リスクの固定)", async () => {
    const memory = createMemoryPair();
    const store = createConsentStore(memory.deps);
    const r1 = await store.add(validRecord({ id: "r1" }));
    const gen1Ledger = memory.ledgerText();
    const gen1Head = memory.headText();
    await store.revoke(r1.id, { revokedAt: "2026-03-01T00:00:00.000Z" });
    memory.setLedger(gen1Ledger);
    memory.setHead(gen1Head);
    // Tier C の外部アンカーがないため受理される。攻撃者が両ファイルを
    // 書換えられる範囲では原理的に検知できないことを固定する。
    const records = await store.listAll();
    assert.equal(firstRecord(records).status, "active");
  });
});
