import { describe, test } from "node:test";
import assert from "node:assert/strict";

import {
  ConsentValidationError,
  checkConsent,
  checkConsentForDiagnosis,
  createConsentRecord,
  createDiagnosisAuditEntry,
  deserializeConsentRecord,
  deserializeDiagnosisAuditEntry,
  isConsentRecord,
  isConsentValidFor,
  isConsentValidForDiagnosis,
  isDiagnosisAuditEntry,
  isHostInConsentScope,
  isPublicSuffixHost,
  normalizeHostName,
  parseConsentRecord,
  parseConsentRecordBase,
  parseDiagnosisAuditEntry,
  revokeConsent,
  serializeConsentRecord,
  serializeDiagnosisAuditEntry,
  type ConsentCheckResult,
  type ConsentRecord,
  type ConsentTimeInput,
  type CreateConsentRecordInput,
  type CreateDiagnosisAuditEntryInput,
  type DiagnosisAuditEntry,
  type DiagnosisConsentCheckResult,
  type HostScopeEntry,
} from "../src/web-consent.mjs";

const CONSENTED_AT = "2026-01-01T00:00:00.000Z";
const EXPIRES_AT = "2026-07-01T00:00:00.000Z";
const NOW_VALID = "2026-03-01T12:00:00.000Z";

function validInput(
  overrides: Partial<CreateConsentRecordInput> = {},
): CreateConsentRecordInput {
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

function validRecord(
  overrides: Partial<CreateConsentRecordInput> = {},
): ConsentRecord {
  return createConsentRecord(validInput(overrides));
}

function assertValidationError(fn: () => unknown): void {
  assert.throws(fn, ConsentValidationError);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function firstTargetHost(record: ConsentRecord): HostScopeEntry {
  const entry: HostScopeEntry | undefined = record.targetHosts[0];
  if (entry === undefined) {
    assert.fail("record.targetHosts must not be empty");
  }
  return entry;
}

/**
 * 型に合わない作成入力で createConsentRecord を呼ぶための境界。
 * 実行時検証 (invalid-timestamp / invalid-input 等) を固定する
 * テスト専用。不正な値は Record<string, unknown> のまま渡す。
 */
function invalidInput(
  overrides: Record<string, unknown>,
): Record<string, unknown> {
  const base: Record<string, unknown> = { ...validInput() };
  return { ...base, ...overrides };
}

function createWithInvalidInput(input: Record<string, unknown>): ConsentRecord {
  const result: unknown = Reflect.apply(createConsentRecord, undefined, [input]);
  if (!isConsentRecord(result)) {
    assert.fail("createConsentRecord must return a ConsentRecord");
  }
  return result;
}

/** 型に合わない JSON 値で deserializeConsentRecord を呼ぶための境界。 */
function deserializeWithInvalidJson(json: unknown): ConsentRecord {
  const result: unknown = Reflect.apply(deserializeConsentRecord, undefined, [json]);
  if (!isConsentRecord(result)) {
    assert.fail("deserializeConsentRecord must return a ConsentRecord");
  }
  return result;
}

/** 型に合わないレコードで serializeConsentRecord を呼ぶための境界。 */
function serializeWithInvalidRecord(record: unknown): string {
  const result: unknown = Reflect.apply(serializeConsentRecord, undefined, [record]);
  if (typeof result !== "string") {
    assert.fail("serializeConsentRecord must return a string");
  }
  return result;
}

/** 型に合わない引数で isHostInConsentScope を呼ぶための境界。 */
function hostInScopeWithUnknownArgs(record: unknown, host: unknown): boolean {
  const result: unknown = Reflect.apply(isHostInConsentScope, undefined, [record, host]);
  if (typeof result !== "boolean") {
    assert.fail("isHostInConsentScope must return a boolean");
  }
  return result;
}

function isConsentCheckResult(value: unknown): value is ConsentCheckResult {
  return isRecord(value) && typeof value["ok"] === "boolean";
}

function isDiagnosisConsentCheckResult(
  value: unknown,
): value is DiagnosisConsentCheckResult {
  return isRecord(value) && typeof value["ok"] === "boolean";
}

/** 型に合わないレコードで checkConsent を呼ぶための境界。 */
function checkWithInvalidRecord(
  record: unknown,
  host: string,
  now: ConsentTimeInput,
): ConsentCheckResult {
  const result: unknown = Reflect.apply(checkConsent, undefined, [record, host, now]);
  if (!isConsentCheckResult(result)) {
    assert.fail("checkConsent must return a ConsentCheckResult");
  }
  return result;
}

/** 型に合わない時刻で isConsentValidFor を呼ぶための境界。 */
function isValidForWithUnknownNow(
  record: ConsentRecord,
  host: string,
  now: unknown,
): boolean {
  const result: unknown = Reflect.apply(isConsentValidFor, undefined, [record, host, now]);
  if (typeof result !== "boolean") {
    assert.fail("isConsentValidFor must return a boolean");
  }
  return result;
}

/** 型に合わない診断種別で checkConsentForDiagnosis を呼ぶための境界。 */
function checkForDiagnosisWithUnknownKind(
  record: ConsentRecord,
  host: string,
  diagnosisKind: unknown,
  now: ConsentTimeInput,
): DiagnosisConsentCheckResult {
  const result: unknown = Reflect.apply(
    checkConsentForDiagnosis,
    undefined,
    [record, host, diagnosisKind, now],
  );
  if (!isDiagnosisConsentCheckResult(result)) {
    assert.fail("checkConsentForDiagnosis must return a DiagnosisConsentCheckResult");
  }
  return result;
}

/** 型に合わない入力で createDiagnosisAuditEntry を呼ぶための境界。 */
function createAuditWithInvalidInput(
  input: Record<string, unknown>,
): DiagnosisAuditEntry {
  const result: unknown = Reflect.apply(createDiagnosisAuditEntry, undefined, [input]);
  if (!isDiagnosisAuditEntry(result)) {
    assert.fail("createDiagnosisAuditEntry must return a DiagnosisAuditEntry");
  }
  return result;
}

/** JSON 文字列を未検証のレコードオブジェクトとして読む境界 (改竄テスト用)。 */
function parseJsonRecord(json: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(json);
  if (!isRecord(parsed)) {
    assert.fail("JSON must parse to an object");
  }
  return parsed;
}

describe("createConsentRecord", () => {
  test("正規化して active レコードを作る (大文字・末尾ドット・オフセット時刻)", () => {
    const record = createConsentRecord(
      validInput({
        targetHosts: [{ host: "EXAMPLE.com.", includeSubdomains: false }],
        consentedAt: "2026-01-01T09:00:00+09:00",
      }),
    );
    assert.equal(record.status, "active");
    assert.equal(record.schemaVersion, 1);
    assert.equal(firstTargetHost(record).host, "example.com");
    assert.equal(record.consentedAt, "2026-01-01T00:00:00.000Z");
    assert.equal("revokedAt" in record, false);
  });

  test("入力配列を変更してもレコードは影響を受けず、レコードは凍結される", () => {
    const hosts = [{ host: "example.com", includeSubdomains: false }];
    const record = validRecord({ targetHosts: hosts });
    hosts.push({ host: "evil.example.com", includeSubdomains: true });
    const firstHost = hosts[0];
    if (firstHost === undefined) {
      assert.fail("hosts[0] must exist");
    }
    firstHost.host = "changed.example.com";
    assert.equal(record.targetHosts.length, 1);
    assert.equal(firstTargetHost(record).host, "example.com");
    assert.equal(Object.isFrozen(record), true);
    assert.equal(Object.isFrozen(record.targetHosts), true);
    assert.equal(Object.isFrozen(firstTargetHost(record)), true);
  });

  test("expiresAt が consentedAt 以前の入力を拒否する", () => {
    assertValidationError(() => validRecord({ expiresAt: CONSENTED_AT }));
    assertValidationError(() =>
      validRecord({ expiresAt: "2025-12-31T23:59:59.000Z" }),
    );
  });

  test("壊れた日時文字列を拒否する", () => {
    // Date.parse は素通りする形式も台帳入力としては拒否する。
    assertValidationError(() => validRecord({ consentedAt: "2026/01/01" }));
    assertValidationError(() => validRecord({ consentedAt: "2026-02-30T00:00:00Z" }));
    assertValidationError(() => validRecord({ consentedAt: "not-a-date" }));
    assertValidationError(() =>
      createWithInvalidInput(invalidInput({ expiresAt: 12345 })),
    );
  });

  test("対象ホストが空・重複・ワイルドカード文字列の入力を拒否する", () => {
    assertValidationError(() => validRecord({ targetHosts: [] }));
    assertValidationError(() =>
      validRecord({
        targetHosts: [
          { host: "example.com", includeSubdomains: false },
          { host: "EXAMPLE.com", includeSubdomains: true },
        ],
      }),
    );
    assertValidationError(() =>
      validRecord({ targetHosts: [{ host: "*.example.com", includeSubdomains: true }] }),
    );
  });

  test("不正なホスト表記の入力を拒否する", () => {
    const badHosts = [
      "https://example.com",
      "example.com:8080",
      "example.com/path",
      "bad_host.example.com",
      "-bad.example.com",
      "example..com",
      "localhost",
      "example.com ",
    ];
    for (const bad of badHosts.slice(0, 7)) {
      assertValidationError(() =>
        validRecord({ targetHosts: [{ host: bad, includeSubdomains: false }] }),
      );
    }
    // 前後空白は trim されるため正規化される。
    assert.equal(
      firstTargetHost(
        validRecord({ targetHosts: [{ host: " example.com ", includeSubdomains: false }] }),
      ).host,
      "example.com",
    );
  });

  test("未知の診断種別・重複した診断種別・空の許可一覧を拒否する", () => {
    assertValidationError(() => validRecord({ allowedDiagnosisKinds: [] }));
    assertValidationError(() =>
      createWithInvalidInput(invalidInput({ allowedDiagnosisKinds: ["port-scan"] })),
    );
    assertValidationError(() =>
      validRecord({ allowedDiagnosisKinds: ["passive-check", "passive-check"] }),
    );
  });

  test("未知の同意者種別・所有権確認方法・空IDを拒否する", () => {
    assertValidationError(() =>
      createWithInvalidInput(invalidInput({ consenterKind: "anyone" })),
    );
    assertValidationError(() =>
      createWithInvalidInput(invalidInput({ ownershipVerificationMethod: "phone-call" })),
    );
    assertValidationError(() => validRecord({ id: "  " }));
    assertValidationError(() => validRecord({ consenterId: "" }));
  });
});

describe("parseConsentRecord / isConsentRecord", () => {
  test("create → parse の往復で同値になる", () => {
    const record = validRecord();
    assert.deepEqual(parseConsentRecord(record), record);
    assert.equal(isConsentRecord(record), true);
  });

  test("null・配列・欠落フィールド・未知フィールドを拒否する", () => {
    const record = validRecord();
    assertValidationError(() => parseConsentRecord(null));
    assertValidationError(() => parseConsentRecord([]));
    assertValidationError(() => parseConsentRecord("consent-001"));
    const missing: Record<string, unknown> = { ...record };
    delete missing["expiresAt"];
    assertValidationError(() => parseConsentRecord(missing));
    assertValidationError(() => parseConsentRecord({ ...record, extra: 1 }));
    assert.equal(isConsentRecord({ ...record, extra: 1 }), false);
    assert.equal(isConsentRecord(null), false);
  });

  test("schemaVersion と status の不正値を拒否する", () => {
    const record = validRecord();
    assertValidationError(() => parseConsentRecord({ ...record, schemaVersion: 2 }));
    assertValidationError(() => parseConsentRecord({ ...record, schemaVersion: "1" }));
    assertValidationError(() => parseConsentRecord({ ...record, status: "pending" }));
  });

  test("status と失効フィールドの不整合を拒否する", () => {
    const record = validRecord();
    // active なのに revokedAt を持つ。
    assertValidationError(() =>
      parseConsentRecord({ ...record, revokedAt: "2026-02-01T00:00:00.000Z" }),
    );
    // revoked なのに revokedAt が無い。
    assertValidationError(() => parseConsentRecord({ ...record, status: "revoked" }));
    // revokedAt が同意日時より前。
    assertValidationError(() =>
      parseConsentRecord({
        ...record,
        status: "revoked",
        revokedAt: "2025-12-31T00:00:00.000Z",
      }),
    );
  });
});

describe("serialize / deserialize", () => {
  test("JSON 往復で同値になる", () => {
    const record = validRecord({
      targetHosts: [{ host: "example.com", includeSubdomains: true }],
      excludedHosts: [{ host: "admin.example.com", includeSubdomains: false }],
    });
    const json = serializeConsentRecord(record);
    assert.equal(typeof json, "string");
    assert.deepEqual(deserializeConsentRecord(json), record);
  });

  test("壊れた JSON を拒否する", () => {
    assertValidationError(() => deserializeConsentRecord("{"));
    assertValidationError(() => deserializeConsentRecord(""));
    assertValidationError(() => deserializeConsentRecord("not json"));
    assertValidationError(() => deserializeWithInvalidJson(null));
    assertValidationError(() => deserializeWithInvalidJson(42));
  });

  test("JSON として妥当でも台帳として不正な内容を拒否する", () => {
    assertValidationError(() => deserializeConsentRecord("null"));
    assertValidationError(() => deserializeConsentRecord("[]"));
    assertValidationError(() => deserializeConsentRecord('{"id":"x"}'));
    const tampered = parseJsonRecord(serializeConsentRecord(validRecord()));
    tampered["expiresAt"] = tampered["consentedAt"];
    assertValidationError(() => deserializeConsentRecord(JSON.stringify(tampered)));
    const tamperedHost = parseJsonRecord(serializeConsentRecord(validRecord()));
    tamperedHost["targetHosts"] = [{ host: "example.com.evil.com", includeSubdomains: false }];
    // AL11-F4: 形式妥当でも対象ホストの書き換えは完全性検証で拒否する
    // (従来は「台帳として妥当」と受理していた)。
    assertValidationError(() => deserializeConsentRecord(JSON.stringify(tamperedHost)));
  });

  test("壊れたレコードはシリアライズできない", () => {
    assertValidationError(() => serializeWithInvalidRecord({ id: "broken" }));
    assertValidationError(() => serializeWithInvalidRecord(null));
  });
});

describe("revokeConsent", () => {
  test("新しい失効レコードを返し、元レコードは active のまま", () => {
    const record = validRecord();
    const revoked = revokeConsent(record, {
      revokedAt: "2026-02-01T00:00:00.000Z",
      revocationReason: "contract terminated",
    });
    assert.equal(revoked.status, "revoked");
    assert.equal(revoked.revokedAt, "2026-02-01T00:00:00.000Z");
    assert.equal(revoked.revocationReason, "contract terminated");
    assert.equal(record.status, "active");
    assert.equal(isConsentRecord(revoked), true);
    assert.deepEqual(deserializeConsentRecord(serializeConsentRecord(revoked)), revoked);
  });

  test("revokedBy は失効レコードに保持され完全性で検証される (R09-09)", () => {
    const revoked = revokeConsent(validRecord(), {
      revokedAt: "2026-02-01T00:00:00.000Z",
      revokedBy: "operator-7",
    });
    assert.equal(revoked.revokedBy, "operator-7");
    assert.equal(parseConsentRecord(revoked).revokedBy, "operator-7");
    assert.deepEqual(deserializeConsentRecord(serializeConsentRecord(revoked)), revoked);
    // 改竄された revokedBy は integrity 不一致で拒否する。
    assertValidationError(() => parseConsentRecord({ ...revoked, revokedBy: "mallory" }));
    assert.equal(isConsentRecord({ ...revoked, revokedBy: "mallory" }), false);
    // active レコードに revokedBy は持てない。
    assertValidationError(() =>
      parseConsentRecord({ ...validRecord(), revokedBy: "operator-7", integrity: "0".repeat(64) }),
    );
    // revokedBy なしの失効 (従来形式) はそのまま受理する。
    const legacy = revokeConsent(validRecord(), { revokedAt: "2026-02-01T00:00:00.000Z" });
    assert.equal("revokedBy" in legacy, false);
    assert.equal(isConsentRecord(legacy), true);
  });

  test("再失効と同意前日時の失効を拒否する", () => {
    const revoked = revokeConsent(validRecord(), {
      revokedAt: "2026-02-01T00:00:00.000Z",
    });
    assertValidationError(() =>
      revokeConsent(revoked, { revokedAt: "2026-02-02T00:00:00.000Z" }),
    );
    assertValidationError(() =>
      revokeConsent(validRecord(), { revokedAt: "2025-12-31T00:00:00.000Z" }),
    );
    assertValidationError(() =>
      revokeConsent(validRecord(), { revokedAt: "bogus" }),
    );
  });
});

describe("ホスト範囲マッチ", () => {
  test("完全一致のみ (includeSubdomains: false ではサブドメインを含めない)", () => {
    const record = validRecord();
    assert.equal(isHostInConsentScope(record, "example.com"), true);
    assert.equal(isHostInConsentScope(record, "sub.example.com"), false);
    assert.equal(isHostInConsentScope(record, "a.b.example.com"), false);
  });

  test("includeSubdomains: true のときだけサブドメインを含める", () => {
    const record = validRecord({
      targetHosts: [{ host: "example.com", includeSubdomains: true }],
    });
    assert.equal(isHostInConsentScope(record, "example.com"), true);
    assert.equal(isHostInConsentScope(record, "sub.example.com"), true);
    assert.equal(isHostInConsentScope(record, "a.b.example.com"), true);
  });

  test("接頭辞・接尾辞の類似ホストを取り違えない", () => {
    const record = validRecord({
      targetHosts: [{ host: "example.com", includeSubdomains: true }],
    });
    assert.equal(isHostInConsentScope(record, "evil-example.com"), false);
    assert.equal(isHostInConsentScope(record, "example.com.evil.com"), false);
    assert.equal(isHostInConsentScope(record, "notexample.com"), false);
  });

  test("大文字と末尾ドットは正規化して一致する", () => {
    const record = validRecord();
    assert.equal(isHostInConsentScope(record, "EXAMPLE.COM"), true);
    assert.equal(isHostInConsentScope(record, "example.com."), true);
  });

  test("除外ホストは対象範囲より優先される", () => {
    const record = validRecord({
      targetHosts: [{ host: "example.com", includeSubdomains: true }],
      excludedHosts: [{ host: "admin.example.com", includeSubdomains: false }],
    });
    assert.equal(isHostInConsentScope(record, "admin.example.com"), false);
    assert.equal(isHostInConsentScope(record, "www.example.com"), true);
  });

  test("除外側でサブドメインを明示した場合も優先される", () => {
    const record = validRecord({
      targetHosts: [{ host: "example.com", includeSubdomains: true }],
      excludedHosts: [{ host: "staging.example.com", includeSubdomains: true }],
    });
    assert.equal(isHostInConsentScope(record, "staging.example.com"), false);
    assert.equal(isHostInConsentScope(record, "dev.staging.example.com"), false);
    assert.equal(isHostInConsentScope(record, "example.com"), true);
  });

  test("不正なホスト入力は範囲外として扱う (fail-closed)", () => {
    const record = validRecord();
    assert.equal(isHostInConsentScope(record, "https://example.com"), false);
    assert.equal(isHostInConsentScope(record, "example.com/path"), false);
    assert.equal(isHostInConsentScope(record, "*.example.com"), false);
    assert.equal(isHostInConsentScope(record, ""), false);
    assert.equal(hostInScopeWithUnknownArgs(record, null), false);
    assert.equal(hostInScopeWithUnknownArgs({ broken: true }, "example.com"), false);
  });
});

describe("有効性判定 (checkConsent)", () => {
  test("有効期間内で範囲内のホストは valid", () => {
    const record = validRecord();
    assert.deepEqual(checkConsent(record, "example.com", NOW_VALID), {
      ok: true,
      reason: "valid",
      host: "example.com",
    });
    assert.equal(isConsentValidFor(record, "example.com", NOW_VALID), true);
    // Date オブジェクトと epoch ms でも同じ判定になる。
    assert.equal(
      isConsentValidFor(record, "example.com", new Date(NOW_VALID)),
      true,
    );
    assert.equal(
      isConsentValidFor(record, "example.com", Date.parse(NOW_VALID)),
      true,
    );
  });

  test("同意直前 (consentedAt 未満) は not-yet-valid", () => {
    const record = validRecord();
    assert.deepEqual(checkConsent(record, "example.com", "2025-12-31T23:59:59.999Z"), {
      ok: false,
      reason: "not-yet-valid",
    });
    // consentedAt ちょうどは有効。
    assert.equal(isConsentValidFor(record, "example.com", CONSENTED_AT), true);
  });

  test("期限切れは expired (ちょうど expiresAt も期限切れ)", () => {
    const record = validRecord();
    assert.deepEqual(checkConsent(record, "example.com", EXPIRES_AT), {
      ok: false,
      reason: "expired",
    });
    assert.deepEqual(checkConsent(record, "example.com", "2026-07-01T00:00:00.001Z"), {
      ok: false,
      reason: "expired",
    });
    // 期限の直前は有効。
    assert.equal(
      isConsentValidFor(record, "example.com", "2026-06-30T23:59:59.999Z"),
      true,
    );
  });

  test("失効レコードは有効期間内でも revoked として拒否する", () => {
    const revoked = revokeConsent(validRecord(), {
      revokedAt: "2026-02-01T00:00:00.000Z",
    });
    assert.deepEqual(checkConsent(revoked, "example.com", NOW_VALID), {
      ok: false,
      reason: "revoked",
    });
    assert.equal(isConsentValidFor(revoked, "example.com", NOW_VALID), false);
  });

  test("範囲外ホストは host-not-in-scope、除外ホストは host-excluded", () => {
    const record = validRecord({
      targetHosts: [{ host: "example.com", includeSubdomains: true }],
      excludedHosts: [{ host: "admin.example.com", includeSubdomains: false }],
    });
    assert.deepEqual(checkConsent(record, "other.example.org", NOW_VALID), {
      ok: false,
      reason: "host-not-in-scope",
    });
    assert.deepEqual(checkConsent(record, "admin.example.com", NOW_VALID), {
      ok: false,
      reason: "host-excluded",
    });
    // サブドメイン未許可のレコードでサブドメインは範囲外。
    assert.deepEqual(checkConsent(validRecord(), "sub.example.com", NOW_VALID), {
      ok: false,
      reason: "host-not-in-scope",
    });
  });

  test("壊れたレコード・壊れた時刻は fail-closed で拒否する", () => {
    const record = validRecord();
    assert.deepEqual(checkWithInvalidRecord({ broken: true }, "example.com", NOW_VALID), {
      ok: false,
      reason: "invalid-record",
    });
    assert.deepEqual(checkConsent(record, "example.com", "not-a-time"), {
      ok: false,
      reason: "invalid-now",
    });
    assert.deepEqual(checkConsent(record, "example.com", Number.NaN), {
      ok: false,
      reason: "invalid-now",
    });
    assert.equal(isValidForWithUnknownNow(record, "example.com", undefined), false);
  });
});

describe("診断種別込み判定 (checkConsentForDiagnosis)", () => {
  test("許可診断種別は valid、許可外は diagnosis-kind-not-allowed", () => {
    const record = validRecord();
    assert.deepEqual(
      checkConsentForDiagnosis(record, "example.com", "header-check", NOW_VALID),
      { ok: true, reason: "valid", host: "example.com" },
    );
    assert.deepEqual(
      checkConsentForDiagnosis(record, "example.com", "performance-check", NOW_VALID),
      { ok: false, reason: "diagnosis-kind-not-allowed" },
    );
    assert.equal(
      isConsentValidForDiagnosis(record, "example.com", "passive-check", NOW_VALID),
      true,
    );
    assert.equal(
      isConsentValidForDiagnosis(record, "example.com", "link-check", NOW_VALID),
      false,
    );
  });

  test("同意自体が無効な場合は診断種別よりそちらの理由を優先する", () => {
    const record = validRecord();
    assert.deepEqual(
      checkConsentForDiagnosis(record, "example.com", "performance-check", EXPIRES_AT),
      { ok: false, reason: "expired" },
    );
    assert.deepEqual(
      checkConsentForDiagnosis(record, "other.example.org", "performance-check", NOW_VALID),
      { ok: false, reason: "host-not-in-scope" },
    );
    // 未知の診断種別文字列は許可一覧に無いので fail-closed で拒否される。
    assert.deepEqual(
      checkForDiagnosisWithUnknownKind(record, "example.com", "port-scan", NOW_VALID),
      { ok: false, reason: "diagnosis-kind-not-allowed" },
    );
  });
});

describe("normalizeHostName", () => {
  test("正規化し、不正なホストを例外で拒否する", () => {
    assert.equal(normalizeHostName("EXAMPLE.com."), "example.com");
    assert.equal(normalizeHostName("192.0.2.10"), "192.0.2.10");
    assertValidationError(() => normalizeHostName("*.example.com"));
    assertValidationError(() => normalizeHostName("bad_host.example.com"));
    assertValidationError(() => normalizeHostName(""));
  });
});

describe("公開サフィックス (R09-08)", () => {
  test("isPublicSuffixHost は PSL 規則・ワイルドカード・例外を判定する", () => {
    // 通常規則 (複数ラベルのサフィックス自体)。
    assert.equal(isPublicSuffixHost("co.uk"), true);
    assert.equal(isPublicSuffixHost("github.io"), true);
    assert.equal(isPublicSuffixHost("s3.amazonaws.com"), true);
    assert.equal(isPublicSuffixHost("example.co.uk"), false);
    assert.equal(isPublicSuffixHost("foo.github.io"), false);
    assert.equal(isPublicSuffixHost("example.com"), false);
    assert.equal(isPublicSuffixHost("example.test"), false);
    // ワイルドカード規則 (*.ck / *.run.app) では左 1 ラベル分もサフィックス。
    assert.equal(isPublicSuffixHost("foo.ck"), true);
    assert.equal(isPublicSuffixHost("foo.run.app"), true);
    assert.equal(isPublicSuffixHost("deep.foo.run.app"), false);
    // 例外規則 (!www.ck / !city.kawasaki.jp) は登録可能ドメイン。
    assert.equal(isPublicSuffixHost("www.ck"), false);
    assert.equal(isPublicSuffixHost("city.kawasaki.jp"), false);
    // IPv4 と不正な形式はサフィックスとして扱わない。
    assert.equal(isPublicSuffixHost("127.0.0.1"), false);
    assert.equal(isPublicSuffixHost("com"), false);
    assert.equal(isPublicSuffixHost("bad_host"), false);
  });

  test("公開サフィックスへの includeSubdomains は作成時に拒否する", () => {
    for (const host of ["co.uk", "github.io", "foo.ck", "s3.amazonaws.com"]) {
      assertValidationError(() =>
        createConsentRecord(validInput({ targetHosts: [{ host, includeSubdomains: true }] })),
      );
    }
    // 登録可能ドメインへの指定と、サフィックス自体の完全一致は受理する。
    createConsentRecord(validInput({ targetHosts: [{ host: "example.co.uk", includeSubdomains: true }] }));
    createConsentRecord(validInput({ targetHosts: [{ host: "co.uk", includeSubdomains: false }] }));
    createConsentRecord(validInput({ targetHosts: [{ host: "www.ck", includeSubdomains: true }] }));
    // 除外範囲でも同じ規則で拒否する。
    assertValidationError(() =>
      createConsentRecord(validInput({ excludedHosts: [{ host: "co.uk", includeSubdomains: true }] })),
    );
  });

  test("旧形式でサフィックス範囲を持つレコードは判定で invalid-record になる", () => {
    // 修正前の台帳に残った co.uk + includeSubdomains 記録は、本体検証で
    // 拒否され (完全性検証より前段)、判定でも invalid-record になる。
    const legacyBase = {
      ...validInput({ targetHosts: [{ host: "co.uk", includeSubdomains: true }] }),
      status: "active",
    };
    assertValidationError(() => parseConsentRecordBase(legacyBase));
    const legacyRecord = { ...legacyBase, integrity: "0".repeat(64) };
    assert.deepEqual(
      checkWithInvalidRecord(legacyRecord, "anything.co.uk", NOW_VALID),
      { ok: false, reason: "invalid-record" },
    );
  });
});

describe("診断監査ログ行", () => {
  const auditInput: CreateDiagnosisAuditEntryInput = {
    id: "audit-001",
    executedAt: "2026-03-01T12:00:00.000Z",
    consentRecordId: "consent-001",
    targetHost: "example.com",
    diagnosisKind: "header-check",
    tools: ["curl-headers", "lighthouse"],
    resultSummaryRef: "summary-20260301-001",
  };

  test("作成でき、正規化と凍結が行われる", () => {
    const entry = createDiagnosisAuditEntry({
      ...auditInput,
      targetHost: "EXAMPLE.com.",
      tools: [" lighthouse ", "curl-headers"],
    });
    assert.equal(entry.targetHost, "example.com");
    assert.deepEqual(entry.tools, ["lighthouse", "curl-headers"]);
    assert.equal(Object.isFrozen(entry), true);
    assert.equal(Object.isFrozen(entry.tools), true);
    assert.equal(isDiagnosisAuditEntry(entry), true);
  });

  test("JSON 往復で同値になる", () => {
    const entry = createDiagnosisAuditEntry(auditInput);
    assert.deepEqual(
      deserializeDiagnosisAuditEntry(serializeDiagnosisAuditEntry(entry)),
      entry,
    );
    assert.deepEqual(parseDiagnosisAuditEntry(entry), entry);
  });

  test("壊れた監査行と壊れた JSON を拒否する", () => {
    const entry = createDiagnosisAuditEntry(auditInput);
    assertValidationError(() => createDiagnosisAuditEntry({ ...auditInput, tools: [] }));
    assertValidationError(() =>
      createDiagnosisAuditEntry({ ...auditInput, tools: ["a", "a"] }),
    );
    assertValidationError(() =>
      createAuditWithInvalidInput({ ...auditInput, diagnosisKind: "port-scan" }),
    );
    assertValidationError(() =>
      createDiagnosisAuditEntry({ ...auditInput, executedAt: "2026-03-01" }),
    );
    assertValidationError(() =>
      createDiagnosisAuditEntry({ ...auditInput, resultSummaryRef: " " }),
    );
    assertValidationError(() => parseDiagnosisAuditEntry({ ...entry, extra: 1 }));
    assertValidationError(() => deserializeDiagnosisAuditEntry("{broken"));
    assertValidationError(() => deserializeDiagnosisAuditEntry("null"));
    assert.equal(isDiagnosisAuditEntry({ ...entry, tools: [] }), false);
  });
});
