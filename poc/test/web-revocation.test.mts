import { test } from "node:test";
import assert from "node:assert/strict";

import { isRecord } from "../src/web-types.mjs";
import {
  DEFAULT_REVOCATION_MAX_AGE_MS,
  fetchAndVerifyCrlRevocation,
  fetchAndVerifyOcspRevocation,
  fetchAndVerifyRevocation,
  normalizeSerialNumber,
  verifyCrlRevocation,
  verifyOcspRevocation,
  verifyRevocationEvidence,
} from "../src/web-revocation.mjs";
import type {
  CertificateRevocationRef,
  CrlEvidenceInput,
  CrlRevocationResult,
  CrlRevokedEntryInput,
  OcspEvidenceInput,
  OcspRevocationResult,
  RevocationFetchRequest,
} from "../src/web-revocation.mjs";

/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined<T>(value: T | undefined, label: string): T {
  if (value === undefined) assert.fail(`${label} must be defined`);
  return value;
}

function isStringArray(value: unknown): value is readonly string[] {
  return Array.isArray(value)
    && value.every((item: unknown): item is string => typeof item === "string");
}

function isCrlRevocationResult(value: unknown): value is CrlRevocationResult {
  return isRecord(value)
    && value["kind"] === "crl"
    && typeof value["status"] === "string"
    && typeof value["checkStatus"] === "string"
    && isStringArray(value["reasons"])
    && isStringArray(value["evidence"])
    && (typeof value["serialNumber"] === "string" || value["serialNumber"] === null)
    && (typeof value["thisUpdate"] === "string" || value["thisUpdate"] === null)
    && (typeof value["nextUpdate"] === "string" || value["nextUpdate"] === null)
    && (typeof value["checkedAt"] === "string" || value["checkedAt"] === null);
}

function isOcspRevocationResult(value: unknown): value is OcspRevocationResult {
  return isRecord(value)
    && value["kind"] === "ocsp"
    && typeof value["status"] === "string"
    && typeof value["checkStatus"] === "string"
    && isStringArray(value["reasons"])
    && isStringArray(value["evidence"])
    && (typeof value["serialNumber"] === "string" || value["serialNumber"] === null)
    && (typeof value["producedAt"] === "string" || value["producedAt"] === null)
    && (typeof value["thisUpdate"] === "string" || value["thisUpdate"] === null)
    && (typeof value["nextUpdate"] === "string" || value["nextUpdate"] === null)
    && (typeof value["checkedAt"] === "string" || value["checkedAt"] === null);
}

/**
 * 型に合わない引数で検証関数を呼ぶための境界。
 * 証跡不足・対象不正を固定するテスト専用で、引数は unknown のまま渡す。
 */
function verifyCrlWithUnknown(
  certificate: unknown,
  evidence: unknown,
  now: unknown,
): CrlRevocationResult {
  const result: unknown = Reflect.apply(verifyCrlRevocation, undefined, [certificate, evidence, now]);
  if (!isCrlRevocationResult(result)) assert.fail("verifyCrlRevocation must return a CRL result");
  return result;
}

/** 型に合わない引数で OCSP 検証関数を呼ぶための境界。 */
function verifyOcspWithUnknown(
  certificate: unknown,
  evidence: unknown,
  now: unknown,
): OcspRevocationResult {
  const result: unknown = Reflect.apply(verifyOcspRevocation, undefined, [certificate, evidence, now]);
  if (!isOcspRevocationResult(result)) assert.fail("verifyOcspRevocation must return an OCSP result");
  return result;
}

const NOW_MS = Date.parse("2026-01-15T12:00:00.000Z");
const NOW = new Date(NOW_MS);
const DAY_MS = 24 * 60 * 60 * 1000;
const iso = (ms: number): string => new Date(ms).toISOString();

const ISSUER = "CN=Example CA,O=Example";
const NAME_HASH = "a".repeat(40);
const KEY_HASH = "b".repeat(40);

const CERT: CertificateRevocationRef = {
  serialNumber: "00AB12",
  issuerName: ISSUER,
  issuerNameHash: NAME_HASH,
  issuerKeyHash: KEY_HASH,
};

/** goodCrl で差し替え可能な欄（本テストの呼び出し側が使う範囲）。 */
interface CrlOverrides {
  readonly issuerName?: string | undefined;
  readonly thisUpdate?: string | Date | number | undefined;
  readonly nextUpdate?: string | Date | number | null | undefined;
  readonly revokedEntries?: readonly CrlRevokedEntryInput[] | undefined;
  readonly signatureVerified?: boolean | undefined;
  readonly completeScope?: boolean | undefined;
}

function goodCrl(overrides: CrlOverrides = {}): CrlEvidenceInput {
  return {
    issuerName: overrides.issuerName ?? ISSUER,
    thisUpdate: overrides.thisUpdate ?? iso(NOW_MS - DAY_MS),
    nextUpdate: overrides.nextUpdate !== undefined ? overrides.nextUpdate : iso(NOW_MS + DAY_MS),
    revokedEntries: overrides.revokedEntries ?? [{ serialNumber: "9999" }],
    signatureVerified: overrides.signatureVerified ?? true,
    completeScope: overrides.completeScope ?? true,
  };
}

/** goodOcsp で差し替え可能な欄（本テストの呼び出し側が使う範囲）。 */
interface OcspOverrides {
  readonly serialNumber?: string | undefined;
  readonly issuerNameHash?: string | null | undefined;
  readonly issuerKeyHash?: string | null | undefined;
  readonly status?: string | undefined;
  readonly producedAt?: string | Date | number | undefined;
  readonly thisUpdate?: string | Date | number | undefined;
  readonly nextUpdate?: string | Date | number | null | undefined;
  readonly revocationTime?: string | Date | number | null | undefined;
  readonly signatureVerified?: boolean | undefined;
  readonly signerAuthorized?: boolean | undefined;
}

function goodOcsp(overrides: OcspOverrides = {}): OcspEvidenceInput {
  return {
    serialNumber: overrides.serialNumber ?? "ab12",
    issuerNameHash: overrides.issuerNameHash !== undefined ? overrides.issuerNameHash : NAME_HASH,
    issuerKeyHash: overrides.issuerKeyHash !== undefined ? overrides.issuerKeyHash : KEY_HASH,
    status: overrides.status ?? "good",
    producedAt: overrides.producedAt ?? iso(NOW_MS - 60_000),
    thisUpdate: overrides.thisUpdate ?? iso(NOW_MS - 120_000),
    nextUpdate: overrides.nextUpdate !== undefined ? overrides.nextUpdate : iso(NOW_MS + DAY_MS),
    ...(overrides.revocationTime !== undefined ? { revocationTime: overrides.revocationTime } : {}),
    signatureVerified: overrides.signatureVerified ?? true,
    signerAuthorized: overrides.signerAuthorized ?? true,
  };
}

// --- CRL ---

test("CRL good: valid window, issuer match, serial not listed", () => {
  const result = verifyCrlRevocation(CERT, goodCrl(), NOW);
  assert.equal(result.kind, "crl");
  assert.equal(result.status, "good");
  assert.equal(result.checkStatus, "observed");
  assert.deepEqual(result.reasons, ["serial-not-listed"]);
  assert.equal(result.serialNumber, "ab12");
  assert.equal(result.checkedAt, iso(NOW_MS));
  assert.ok(result.evidence.length > 0 && requireDefined(result.evidence[0], "evidence[0]").includes("掲載されていない"));
  assert.ok(Object.isFrozen(result));
});

test("CRL revoked: serial listed (format variants normalized)", () => {
  const result = verifyCrlRevocation(
    CERT,
    goodCrl({ revokedEntries: [{ serialNumber: "AB:12", revocationDate: iso(NOW_MS - 2 * DAY_MS) }] }),
    NOW,
  );
  assert.equal(result.status, "revoked");
  assert.equal(result.checkStatus, "review");
  assert.deepEqual(result.reasons, ["serial-listed"]);
});

test("CRL unknown: evidence missing never becomes good", () => {
  for (const missing of [null, undefined, {}, "nope", 42]) {
    const result = verifyCrlWithUnknown(CERT, missing, NOW);
    assert.equal(result.status, "unknown", JSON.stringify(missing));
    assert.equal(result.checkStatus, "unverified");
    assert.notEqual(result.status, "good");
  }
  const empty = verifyCrlRevocation(CERT, null, NOW);
  assert.ok(empty.reasons.includes("evidence-missing"));
});

test("CRL unknown: issuer mismatch, even when serial is listed", () => {
  const mismatch = verifyCrlRevocation(
    CERT,
    goodCrl({
      issuerName: "CN=Other CA,O=Example",
      revokedEntries: [{ serialNumber: "ab12" }],
    }),
    NOW,
  );
  assert.equal(mismatch.status, "unknown");
  assert.ok(mismatch.reasons.includes("issuer-mismatch"));
});

test("CRL unknown: signature not verified / scope incomplete attestation missing", () => {
  const noSig = verifyCrlRevocation(CERT, goodCrl({ signatureVerified: false }), NOW);
  assert.equal(noSig.status, "unknown");
  assert.ok(noSig.reasons.includes("signature-not-verified"));

  const { completeScope, ...withoutScope } = goodCrl();
  const noScope = verifyCrlWithUnknown(CERT, { ...withoutScope }, NOW);
  assert.equal(noScope.status, "unknown");
  assert.ok(noScope.reasons.includes("scope-incomplete"));
  assert.equal(completeScope, true);
});

test("CRL unknown: expired, not-yet-valid, stale boundaries", () => {
  const expired = verifyCrlRevocation(
    CERT,
    goodCrl({ nextUpdate: iso(NOW_MS) }),
    NOW,
  );
  assert.equal(expired.status, "unknown");
  assert.ok(expired.reasons.includes("expired"));

  const justValid = verifyCrlRevocation(
    CERT,
    goodCrl({ thisUpdate: iso(NOW_MS), nextUpdate: iso(NOW_MS + 1) }),
    NOW,
  );
  assert.equal(justValid.status, "good");

  const future = verifyCrlRevocation(
    CERT,
    goodCrl({ thisUpdate: iso(NOW_MS + 1000) }),
    NOW,
  );
  assert.equal(future.status, "unknown");
  assert.ok(future.reasons.includes("not-yet-valid"));

  const stale = verifyCrlRevocation(
    CERT,
    goodCrl({
      thisUpdate: iso(NOW_MS - 30 * DAY_MS),
      nextUpdate: iso(NOW_MS + DAY_MS),
    }),
    NOW,
  );
  assert.equal(stale.status, "unknown");
  assert.ok(stale.reasons.includes("stale"));

  const staleAllowed = verifyCrlRevocation(
    CERT,
    goodCrl({
      thisUpdate: iso(NOW_MS - 30 * DAY_MS),
      nextUpdate: iso(NOW_MS + DAY_MS),
    }),
    NOW,
    { maxAgeMs: 31 * DAY_MS },
  );
  assert.equal(staleAllowed.status, "good");
});

test("CRL unknown: missing nextUpdate, invalid dates, invalid now, invalid cert", () => {
  const noNext = verifyCrlRevocation(CERT, goodCrl({ nextUpdate: null }), NOW);
  assert.equal(noNext.status, "unknown");
  assert.ok(noNext.reasons.includes("next-update-missing"));

  const badNext = verifyCrlRevocation(CERT, goodCrl({ nextUpdate: "2026-01-16" }), NOW);
  assert.equal(badNext.status, "unknown");
  assert.ok(badNext.reasons.includes("invalid-next-update"));

  assert.equal(verifyCrlRevocation(CERT, goodCrl(), "not-a-date").status, "unknown");
  assert.equal(verifyCrlRevocation({ serialNumber: "zz", issuerName: ISSUER }, goodCrl(), NOW).status, "unknown");
  assert.equal(verifyCrlWithUnknown(null, goodCrl(), NOW).status, "unknown");
});

test("CRL unknown: duplicate target, entry after thisUpdate, malformed entry", () => {
  const dup = verifyCrlRevocation(
    CERT,
    goodCrl({ revokedEntries: [{ serialNumber: "ab12" }, { serialNumber: "00AB12" }] }),
    NOW,
  );
  assert.equal(dup.status, "unknown");
  assert.ok(dup.reasons.includes("duplicate-revoked-entry"));

  const after = verifyCrlRevocation(
    CERT,
    goodCrl({ revokedEntries: [{ serialNumber: "ab12", revocationDate: iso(NOW_MS) }] }),
    NOW,
  );
  assert.equal(after.status, "unknown");
  assert.ok(after.reasons.includes("revoked-entry-after-update"));

  const malformed = verifyCrlRevocation(
    CERT,
    goodCrl({ revokedEntries: [{ serialNumber: "not-hex!" }] }),
    NOW,
  );
  assert.equal(malformed.status, "unknown");
  assert.ok(malformed.reasons.includes("invalid-revoked-entry"));
});

// --- OCSP ---

test("OCSP good: serial and issuer hashes match, fresh, signer authorized", () => {
  const result = verifyOcspRevocation(CERT, goodOcsp(), NOW);
  assert.equal(result.kind, "ocsp");
  assert.equal(result.status, "good");
  assert.equal(result.checkStatus, "observed");
  assert.deepEqual(result.reasons, ["status-good"]);
  assert.equal(result.serialNumber, "ab12");
  assert.ok(Object.isFrozen(result));
});

test("OCSP revoked: fresh revoked status with revocation time", () => {
  const result = verifyOcspRevocation(
    CERT,
    goodOcsp({
      status: "revoked",
      revocationTime: iso(NOW_MS - 180_000),
    }),
    NOW,
  );
  assert.equal(result.status, "revoked");
  assert.equal(result.checkStatus, "review");
  assert.deepEqual(result.reasons, ["status-revoked"]);
});

test("OCSP unverified: evidence missing / malformed never becomes good", () => {
  for (const missing of [null, undefined, {}, "nope"]) {
    const result = verifyOcspWithUnknown(CERT, missing, NOW);
    assert.equal(result.status, "unverified", JSON.stringify(missing));
    assert.equal(result.checkStatus, "unverified");
  }
});

test("OCSP unverified: serial mismatch and issuer hash mismatch", () => {
  const serialOff = verifyOcspRevocation(CERT, goodOcsp({ serialNumber: "cd34" }), NOW);
  assert.equal(serialOff.status, "unverified");
  assert.ok(serialOff.reasons.includes("serial-mismatch"));

  const hashOff = verifyOcspRevocation(CERT, goodOcsp({ issuerKeyHash: "c".repeat(40) }), NOW);
  assert.equal(hashOff.status, "unverified");
  assert.ok(hashOff.reasons.includes("issuer-hash-mismatch"));

  const noExpected = verifyOcspRevocation(
    { serialNumber: "ab12", issuerName: ISSUER },
    goodOcsp(),
    NOW,
  );
  assert.equal(noExpected.status, "unverified");
  assert.ok(noExpected.reasons.includes("issuer-hash-missing"));
});

test("OCSP unverified: signature not verified / signer not authorized", () => {
  const noSig = verifyOcspRevocation(CERT, goodOcsp({ signatureVerified: false }), NOW);
  assert.equal(noSig.status, "unverified");
  assert.ok(noSig.reasons.includes("signature-not-verified"));

  const { signerAuthorized, ...withoutSigner } = goodOcsp();
  const noSigner = verifyOcspWithUnknown(CERT, { ...withoutSigner }, NOW);
  assert.equal(noSigner.status, "unverified");
  assert.ok(noSigner.reasons.includes("signer-not-authorized"));
  assert.equal(signerAuthorized, true);
});

test("OCSP unverified: expired, stale, future and out-of-order freshness", () => {
  const expired = verifyOcspRevocation(CERT, goodOcsp({ nextUpdate: iso(NOW_MS) }), NOW);
  assert.equal(expired.status, "unverified");
  assert.ok(expired.reasons.includes("expired"));

  const stale = verifyOcspRevocation(
    CERT,
    goodOcsp({
      thisUpdate: iso(NOW_MS - 30 * DAY_MS),
      producedAt: iso(NOW_MS - 29 * DAY_MS),
      nextUpdate: iso(NOW_MS + DAY_MS),
    }),
    NOW,
  );
  assert.equal(stale.status, "unverified");
  assert.ok(stale.reasons.includes("stale"));

  const futureProduced = verifyOcspRevocation(
    CERT,
    goodOcsp({ producedAt: iso(NOW_MS + 60_000) }),
    NOW,
  );
  assert.equal(futureProduced.status, "unverified");
  assert.ok(futureProduced.reasons.includes("produced-in-future"));

  const producedBefore = verifyOcspRevocation(
    CERT,
    goodOcsp({ producedAt: iso(NOW_MS - 300_000) }),
    NOW,
  );
  assert.equal(producedBefore.status, "unverified");
  assert.ok(producedBefore.reasons.includes("produced-before-update"));

  const notYet = verifyOcspRevocation(
    CERT,
    goodOcsp({
      thisUpdate: iso(NOW_MS + 60_000),
      producedAt: iso(NOW_MS + 120_000),
      nextUpdate: iso(NOW_MS + DAY_MS),
    }),
    NOW,
  );
  assert.equal(notYet.status, "unverified");
  assert.ok(notYet.reasons.includes("not-yet-valid"));
});

test("OCSP unverified: unknown status, revoked without valid revocation time", () => {
  const unknown = verifyOcspRevocation(CERT, goodOcsp({ status: "unknown" }), NOW);
  assert.equal(unknown.status, "unverified");
  assert.ok(unknown.reasons.includes("unknown-status"));

  const noRevTime = verifyOcspRevocation(CERT, goodOcsp({ status: "revoked" }), NOW);
  assert.equal(noRevTime.status, "unverified");
  assert.ok(noRevTime.reasons.includes("revocation-time-invalid"));

  const lateRevTime = verifyOcspRevocation(
    CERT,
    goodOcsp({ status: "revoked", revocationTime: iso(NOW_MS) }),
    NOW,
  );
  assert.equal(lateRevTime.status, "unverified");
  assert.ok(lateRevTime.reasons.includes("revocation-time-invalid"));
});

// --- 統合と取得 ---

test("combined: revoked wins over good, good beats missing, both missing is unknown", () => {
  const conflict = verifyRevocationEvidence({
    certificate: CERT,
    crl: goodCrl(),
    ocsp: goodOcsp({ status: "revoked", revocationTime: iso(NOW_MS - 180_000) }),
    now: NOW,
  });
  assert.equal(conflict.status, "revoked");
  assert.equal(conflict.checkStatus, "review");
  assert.ok(conflict.reasons.includes("ocsp:status-revoked"));

  const oneGood = verifyRevocationEvidence({
    certificate: CERT,
    crl: goodCrl(),
    now: NOW,
  });
  assert.equal(oneGood.status, "good");
  assert.equal(oneGood.ocsp.status, "unverified");

  const none = verifyRevocationEvidence({ certificate: CERT, now: NOW });
  assert.equal(none.status, "unknown");
  assert.equal(none.checkStatus, "unverified");
  assert.equal(none.crl.status, "unknown");
  assert.equal(none.ocsp.status, "unverified");
});

test("fetchAndVerify: fake fetchers supply evidence, urls pass through, no verdict on failure", async () => {
  const calls: RevocationFetchRequest[] = [];
  const crlResult = await fetchAndVerifyCrlRevocation({
    certificate: CERT,
    crlUrl: "https://ca.example.test/list.crl",
    fetchCrl: (request) => {
      calls.push(request);
      return Promise.resolve(goodCrl());
    },
    now: NOW,
  });
  assert.equal(crlResult.status, "good");
  assert.equal(calls.length, 1);
  const firstCall = requireDefined(calls[0], "fetch request");
  assert.equal(firstCall.url, "https://ca.example.test/list.crl");
  assert.equal(firstCall.certificate.serialNumber, "00AB12");

  const ocspResult = await fetchAndVerifyOcspRevocation({
    certificate: CERT,
    fetchOcsp: () => goodOcsp(),
    now: NOW,
  });
  assert.equal(ocspResult.status, "good");

  const throwing = await fetchAndVerifyCrlRevocation({
    certificate: CERT,
    fetchCrl: (): Promise<unknown> => Promise.reject(new Error("network down (fake)")),
    now: NOW,
  });
  assert.equal(throwing.status, "unknown");
  assert.ok(throwing.reasons.includes("fetch-failed"));

  const malformed = await fetchAndVerifyOcspRevocation({
    certificate: CERT,
    fetchOcsp: (): Promise<unknown> => Promise.resolve({ hello: "world" }),
    now: NOW,
  });
  assert.equal(malformed.status, "unverified");

  const noFetcher = await fetchAndVerifyRevocation({ certificate: CERT, now: NOW });
  assert.equal(noFetcher.status, "unknown");
  assert.ok(noFetcher.crl.reasons.includes("fetcher-missing"));
  assert.ok(noFetcher.ocsp.reasons.includes("fetcher-missing"));
});

test("fetchAndVerifyRevocation: one side failing does not hide the verified side", async () => {
  const combined = await fetchAndVerifyRevocation({
    certificate: CERT,
    fetchCrl: (): Promise<unknown> => Promise.reject(new Error("fake failure")),
    fetchOcsp: (): Promise<OcspEvidenceInput> => Promise.resolve(goodOcsp()),
    now: NOW,
  });
  assert.equal(combined.status, "good");
  assert.equal(combined.crl.status, "unknown");
  assert.equal(combined.ocsp.status, "good");
});

test("normalizeSerialNumber: variants and invalid values", () => {
  assert.equal(normalizeSerialNumber("00AB12"), "ab12");
  assert.equal(normalizeSerialNumber("AB:12"), "ab12");
  assert.equal(normalizeSerialNumber("0xab12"), "ab12");
  assert.equal(normalizeSerialNumber(" ab 12 "), "ab12");
  assert.equal(normalizeSerialNumber(""), null);
  assert.equal(normalizeSerialNumber("0"), null);
  assert.equal(normalizeSerialNumber("zz"), null);
  assert.equal(normalizeSerialNumber(123), null);
  assert.equal(normalizeSerialNumber(null), null);
  assert.equal(DEFAULT_REVOCATION_MAX_AGE_MS, 7 * DAY_MS);
});
