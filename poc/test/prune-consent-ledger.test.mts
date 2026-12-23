import { describe, test, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { execFile, type ExecFileException } from "node:child_process";
import { chmod, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

// テスト専用の鍵。子プロセスにも同じ値を渡す。
const TEST_KEY = "securi-test-only-consent-integrity-key-not-for-production";
process.env["SECURI_CONSENT_INTEGRITY_KEY"] = TEST_KEY;

import { createConsentRecord, type CreateConsentRecordInput } from "../src/web-consent.mjs";
import {
  createConsentStore,
  createFileConsentLedgerIO,
} from "../src/web-consent-store.mjs";

const TOOL_PATH = fileURLToPath(
  new URL("../bin/prune-consent-ledger.mjs", import.meta.url),
);
const DAY_MS = 24 * 60 * 60 * 1000;

function daysAgo(days: number): string {
  return new Date(Date.now() - days * DAY_MS).toISOString();
}

function recordInput(id: string, consentedDaysAgo: number, expiresDaysAgo: number): CreateConsentRecordInput {
  return {
    id,
    targetHosts: [{ host: "example.com", includeSubdomains: false }],
    excludedHosts: [],
    consentedAt: daysAgo(consentedDaysAgo),
    expiresAt: daysAgo(expiresDaysAgo),
    consenterKind: "site-owner",
    consenterId: "owner-1",
    ownershipVerificationMethod: "dns-txt",
    allowedDiagnosisKinds: ["passive-check", "header-check"],
  };
}

function productionStore(ledgerPath: string) {
  return createConsentStore({
    ledger: createFileConsentLedgerIO(ledgerPath),
    headLedger: createFileConsentLedgerIO(ledgerPath + ".head.json"),
    integrityKey: TEST_KEY,
  });
}

async function seedLedger(t: TestContext, inputs: readonly CreateConsentRecordInput[], { withHead = true }: { readonly withHead?: boolean } = {}): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "prune-consent-ledger-"));
  await chmod(dir, 0o700);
  t.after(async () => {
    await rm(dir, { recursive: true, force: true });
  });
  const ledgerPath = join(dir, "consent.json");
  const store = withHead
    ? productionStore(ledgerPath)
    : createConsentStore({
        ledger: createFileConsentLedgerIO(ledgerPath),
        integrityKey: TEST_KEY,
      });
  for (const input of inputs) {
    await store.add(createConsentRecord(input));
  }
  return ledgerPath;
}

interface ToolRunOptions {
  readonly args?: readonly string[];
  readonly env?: Readonly<Record<string, string>>;
}

interface ToolResult {
  readonly code: number | string;
  readonly stdout: string;
  readonly stderr: string;
}

function runTool({ args = [], env = {} }: ToolRunOptions = {}): Promise<ToolResult> {
  return new Promise<ToolResult>((resolvePromise) => {
    const childEnv: NodeJS.ProcessEnv = { ...process.env, ...env };
    execFile(
      process.execPath,
      [TOOL_PATH, ...args],
      { env: childEnv, encoding: "utf8" },
      (error: ExecFileException | null, stdout: string, stderr: string) => {
        resolvePromise({
          code: error !== null ? (error.code ?? 1) : 0,
          stdout,
          stderr,
        });
      },
    );
  });
}

function toolEnv(ledgerPath: string, overrides: Readonly<Record<string, string>> = {}): Record<string, string> {
  const env: Record<string, string> = {
    PORTFOLIO_CONSENT_FILE: ledgerPath,
    SECURI_CONSENT_INTEGRITY_KEY: TEST_KEY,
    ...overrides,
  };
  if (!("PORTFOLIO_CONSENT_HEAD_FILE" in overrides)) {
    delete env["PORTFOLIO_CONSENT_HEAD_FILE"];
  }
  if (!("PORTFOLIO_CONSENT_RETENTION_DAYS" in overrides)) {
    delete env["PORTFOLIO_CONSENT_RETENTION_DAYS"];
  }
  return env;
}

async function remainingIds(ledgerPath: string, { withHead = true }: { readonly withHead?: boolean } = {}): Promise<string[]> {
  const store = withHead
    ? productionStore(ledgerPath)
    : createConsentStore({
        ledger: createFileConsentLedgerIO(ledgerPath),
        integrityKey: TEST_KEY,
      });
  return (await store.listAll()).map((record) => record.id);
}

describe("prune-consent-ledger", () => {
  test("既定30日: 期限切れ60日の記録だけを掃除し件数だけを出力する (ヘッドも同期する)", async (t) => {
    const ledgerPath = await seedLedger(t, [
      recordInput("consent-old", 90, 60),
      recordInput("consent-recent", 40, 10),
      recordInput("consent-fresh", 1, -30),
    ]);

    const result = await runTool({ env: toolEnv(ledgerPath) });

    assert.equal(result.code, 0, result.stderr);
    const parsed: unknown = JSON.parse(result.stdout);
    assert.deepEqual(parsed, {
      prunedCount: 1,
      keptCount: 2,
    });
    // 本番配線 (台帳+ヘッド) で読み直せる = 世代が一致している。
    assert.deepEqual(await remainingIds(ledgerPath), [
      "consent-recent",
      "consent-fresh",
    ]);
  });

  test("保持日数は env より引数が優先し、--retention-days=0 で期限切れだけを掃除する", async (t) => {
    const ledgerPath = await seedLedger(t, [
      recordInput("consent-recent", 40, 10),
      recordInput("consent-fresh", 1, -30),
    ]);

    const viaEnv = await runTool({
      env: toolEnv(ledgerPath, { PORTFOLIO_CONSENT_RETENTION_DAYS: "30" }),
    });
    assert.equal(viaEnv.code, 0, viaEnv.stderr);
    const viaEnvParsed: unknown = JSON.parse(viaEnv.stdout);
    assert.deepEqual(viaEnvParsed, {
      prunedCount: 0,
      keptCount: 2,
    });

    const viaArg = await runTool({
      args: ["--retention-days=0"],
      env: toolEnv(ledgerPath, { PORTFOLIO_CONSENT_RETENTION_DAYS: "30" }),
    });
    assert.equal(viaArg.code, 0, viaArg.stderr);
    const viaArgParsed: unknown = JSON.parse(viaArg.stdout);
    assert.deepEqual(viaArgParsed, {
      prunedCount: 1,
      keptCount: 1,
    });
    assert.deepEqual(await remainingIds(ledgerPath), ["consent-fresh"]);
  });

  test("ヘッドファイルのない台帳 (Tier A のみ) でも掃除できる", async (t) => {
    const ledgerPath = await seedLedger(
      t,
      [
        recordInput("consent-old", 90, 60),
        recordInput("consent-fresh", 1, -30),
      ],
      { withHead: false },
    );

    const result = await runTool({ env: toolEnv(ledgerPath) });

    assert.equal(result.code, 0, result.stderr);
    const parsed: unknown = JSON.parse(result.stdout);
    assert.deepEqual(parsed, {
      prunedCount: 1,
      keptCount: 1,
    });
    assert.deepEqual(await remainingIds(ledgerPath, { withHead: false }), [
      "consent-fresh",
    ]);
  });

  test("必須 env が欠落したら名前だけを示して exit 2 にし、値は出さない", async (t) => {
    const ledgerPath = await seedLedger(t, [
      recordInput("consent-fresh", 1, -30),
    ]);

    const noFile = await runTool({
      env: toolEnv(ledgerPath, { PORTFOLIO_CONSENT_FILE: "" }),
    });
    assert.equal(noFile.code, 2);
    assert.ok(noFile.stderr.includes("PORTFOLIO_CONSENT_FILE"));
    assert.ok(!noFile.stderr.includes(TEST_KEY));
    assert.ok(!noFile.stdout.includes("PORTFOLIO_CONSENT_FILE"));

    const neither = await runTool({
      env: toolEnv(ledgerPath, {
        PORTFOLIO_CONSENT_FILE: "",
        SECURI_CONSENT_INTEGRITY_KEY: "",
      }),
    });
    assert.equal(neither.code, 2);
    assert.ok(neither.stderr.includes("PORTFOLIO_CONSENT_FILE"));
    assert.ok(neither.stderr.includes("SECURI" + "_CONSENT_INTEGRITY_KEY"));
    assert.deepEqual(await remainingIds(ledgerPath), ["consent-fresh"]);
  });

  test("不正な保持日数は exit 2 にし台帳を変えない", async (t) => {
    const ledgerPath = await seedLedger(t, [
      recordInput("consent-old", 90, 60),
    ]);

    const result = await runTool({
      args: ["--retention-days", "abc"],
      env: toolEnv(ledgerPath),
    });

    assert.equal(result.code, 2);
    assert.deepEqual(await remainingIds(ledgerPath), ["consent-old"]);
  });
});
