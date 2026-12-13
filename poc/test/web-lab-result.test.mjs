import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { CONFIDENCE, makeFinding } from "../src/normalize/common.mjs";
import {
  containsSecretLike,
  isLabResult,
  isLabToolId,
  normalizeLabResult,
  redactSecrets,
} from "../src/web-lab-result.mjs";

describe("normalizeLabResult: 基本形", () => {
  test("明示 status の成功結果を共通形にする", () => {
    const result = normalizeLabResult({
      tool: "nuclei",
      status: "succeeded",
      exitCode: 0,
      durationMs: 1234,
      outputRef: "reports/nuclei.json",
      message: "scan done",
    });
    assert.deepEqual(result, {
      tool: "nuclei",
      status: "succeeded",
      exitCode: 0,
      durationMs: 1234,
      outputRef: "reports/nuclei.json",
      message: "scan done",
    });
    assert.equal(Object.isFrozen(result), true);
  });

  test("省略時の既定値（exitCode/durationMs/outputRef=null、message補完）", () => {
    const result = normalizeLabResult({ tool: "zap", installed: false });
    assert.deepEqual(result, {
      tool: "zap",
      status: "not-installed",
      exitCode: null,
      durationMs: null,
      outputRef: null,
      message: "zap is not installed",
    });
  });

  test("defaultTool で tool を補う。toolもdefaultToolも無ければ例外", () => {
    const result = normalizeLabResult({ exitCode: 0 }, { defaultTool: "wapiti" });
    assert.equal(result.tool, "wapiti");
    assert.throws(() => normalizeLabResult({ exitCode: 0 }), TypeError);
  });

  test("別名フィールド（code / elapsedMs / outputPath / error）を吸収する", () => {
    const result = normalizeLabResult({
      tool: "testssl",
      code: 0,
      elapsedMs: 99.6,
      outputPath: "reports/testssl.txt",
      error: "2 warnings",
    });
    assert.equal(result.exitCode, 0);
    assert.equal(result.durationMs, 100);
    assert.equal(result.outputRef, "reports/testssl.txt");
    assert.equal(result.message, "2 warnings");
    assert.equal(result.status, "succeeded");
  });

  test("正規化結果は isLabResult を満たす", () => {
    const result = normalizeLabResult({ tool: "playwright", exitCode: 2, durationMs: 5 });
    assert.equal(isLabResult(result), true);
    assert.equal(result.status, "rejected");
  });
});

describe("分類の優先順位と終了コード対応表", () => {
  test("exitCode 0 → succeeded、2 → rejected、その他 → failed", () => {
    assert.equal(normalizeLabResult({ tool: "nuclei", exitCode: 0 }).status, "succeeded");
    assert.equal(normalizeLabResult({ tool: "nuclei", exitCode: 2 }).status, "rejected");
    assert.equal(normalizeLabResult({ tool: "nuclei", exitCode: 1 }).status, "failed");
    assert.equal(normalizeLabResult({ tool: "nuclei", exitCode: 127 }).status, "failed");
  });

  test("trivy / semgrep の終了コード1はスキャン完了として succeeded", () => {
    assert.equal(normalizeLabResult({ tool: "trivy", exitCode: 1 }).status, "succeeded");
    assert.equal(normalizeLabResult({ tool: "semgrep", exitCode: 1 }).status, "succeeded");
    assert.equal(normalizeLabResult({ tool: "wapiti", exitCode: 1 }).status, "failed");
  });

  test("明示 status が終了コードより優先される（0でも未導入を表せる）", () => {
    const result = normalizeLabResult({ tool: "testssl", status: "not-installed", exitCode: 0 });
    assert.equal(result.status, "not-installed");
    assert.equal(result.exitCode, 0);
  });

  test("installed フラグが status / not-installed へ変換される", () => {
    assert.equal(normalizeLabResult({ tool: "zap", installed: true }).status, "installed");
    assert.equal(normalizeLabResult({ tool: "zap", installed: false }).status, "not-installed");
  });

  test("status・installed・exitCode が全て無ければ分類できず例外", () => {
    assert.throws(() => normalizeLabResult({ tool: "zap" }), TypeError);
  });
});

describe("不正入力の拒否", () => {
  const invalidInputs = [
    ["null", null],
    ["配列", []],
    ["文字列", "ok"],
    ["未知ツール", { tool: "unknown-tool", exitCode: 0 }],
    ["tool が文字列でない", { tool: 1, exitCode: 0 }],
    ["未知 status", { tool: "zap", status: "done" }],
    ["exitCode が文字列", { tool: "zap", exitCode: "0" }],
    ["exitCode が範囲外", { tool: "zap", exitCode: 300 }],
    ["exitCode が負数", { tool: "zap", exitCode: -1 }],
    ["exitCode が小数", { tool: "zap", exitCode: 1.5 }],
    ["durationMs が負数", { tool: "zap", exitCode: 0, durationMs: -5 }],
    ["durationMs が NaN", { tool: "zap", exitCode: 0, durationMs: Number.NaN }],
    ["installed が真偽値でない", { tool: "zap", installed: "yes" }],
    ["outputRef に空白", { tool: "zap", exitCode: 0, outputRef: "a b.json" }],
    ["outputRef が URL", { tool: "zap", exitCode: 0, outputRef: "https://example.com/x.json" }],
    ["message が文字列でない", { tool: "zap", exitCode: 0, message: 42 }],
  ];
  for (const [name, input] of invalidInputs) {
    test(`例外: ${name}`, () => {
      assert.throws(() => normalizeLabResult(input), TypeError);
    });
  }

  test("message は200字までに切り詰められる", () => {
    const result = normalizeLabResult({
      tool: "nuclei",
      exitCode: 0,
      message: "x".repeat(500),
    });
    assert.equal(result.message.length, 200);
  });
});

describe("機密を結果に含めない", () => {
  test("引数・生出力中の秘密は結果に現れない", () => {
    const secret = ["sk", "liveSecretValue123"].join("-");
    const result = normalizeLabResult({
      tool: "nuclei",
      status: "failed",
      exitCode: 1,
      args: ["--token", secret, "--target", "https://example.com"],
      command: `nuclei --token ${secret}`,
      stdout: `api_key=${secret} found`,
      output: `password=hunter2secret`,
      message: "scan failed",
    });
    const serialized = JSON.stringify(result);
    assert.equal(serialized.includes(secret), false);
    assert.equal(serialized.includes("hunter2secret"), false);
    assert.equal(serialized.includes("args"), false);
    assert.equal(serialized.includes("stdout"), false);
  });

  test("message 中の秘密様式文字列は伏字化される", () => {
    const result = normalizeLabResult({
      tool: "zap",
      exitCode: 1,
      message: "login failed password=hunter2secret token: abc123456",
    });
    assert.equal(result.message.includes("hunter2secret"), false);
    assert.equal(result.message.includes("abc123456"), false);
    assert.match(result.message, /password=\[REDACTED\]/);
    assert.match(result.message, /token=\[REDACTED\]/);
  });

  test("outputRef に秘密様式が含まれる場合は例外（fail closed）", () => {
    assert.throws(
      () =>
        normalizeLabResult({
          tool: "nuclei",
          exitCode: 0,
          outputRef: "reports/api_key=supersecretvalue.json",
        }),
      TypeError,
    );
  });

  test("containsSecretLike / redactSecrets の代表パターン", () => {
    const positives = [
      "password=hunter2",
      "API_KEY: abc123",
      ("Author" + "ization=") + ("Bearer " + "abc.def"),
      "Bearer " + "abc.def.ghi",
      "key " + ("AKIA" + "IOSFODNN7EXAMPLE") + " end",
      "sk" + "-" + "abcdefgh12345678",
      "gh" + "p_" + "1234567890" + "abcdefghij",
      "-----BEGIN RSA PRIVATE KEY-----",
    ];
    for (const text of positives) {
      assert.equal(containsSecretLike(text), true, text);
      assert.equal(containsSecretLike(redactSecrets(text)), false, text);
    }
    const negatives = [
      "reports/nuclei.json",
      "tokenize the output file",
      "scan succeeded with 3 findings",
    ];
    for (const text of negatives) {
      assert.equal(containsSecretLike(text), false, text);
    }
  });
});

describe("isLabResult / isLabToolId", () => {
  test("妥当な共通形のみ true", () => {
    assert.equal(isLabToolId("trivy"), true);
    assert.equal(isLabToolId("unknown"), false);
    assert.equal(isLabToolId(42), false);

    const valid = {
      tool: "semgrep",
      status: "succeeded",
      exitCode: 1,
      durationMs: 250,
      outputRef: "reports/semgrep.json",
      message: "semgrep run succeeded",
    };
    assert.equal(isLabResult(valid), true);
    assert.equal(isLabResult({ ...valid, extra: 1 }), false);
    assert.equal(isLabResult({ ...valid, message: "password=hunter2" }), false);
    assert.equal(isLabResult({ ...valid, exitCode: 999 }), false);
    assert.equal(isLabResult({ ...valid, outputRef: "https://example.com/x" }), false);
    assert.equal(isLabResult({ tool: "semgrep", status: "succeeded" }), false);
    assert.equal(isLabResult(null), false);
  });
});

describe("diagnosticFindings: Finding から診断スキーマ形への変換", () => {
  const BASE_KEYS = ["tool", "status", "exitCode", "durationMs", "outputRef", "message"];

  function labFinding(overrides = {}) {
    return makeFinding({
      tool: "nuclei",
      source: "nuclei",
      mode: "detailed",
      category: "header:hsts",
      title: "Strict-Transport-Security header missing",
      severity: "medium",
      target: "https://example.com/",
      evidence: "header absent",
      confidence: CONFIDENCE.confirmed,
      remediation: "HSTS を有効化する",
      ...overrides,
    });
  }

  test("target を assetId にして各所見を変換する（既存欄は不変）", () => {
    const finding = labFinding();
    const other = labFinding({
      category: "header:csp",
      title: "Content-Security-Policy header missing",
      confidence: CONFIDENCE.estimated,
      remediation: "CSP を設定する",
    });
    const result = normalizeLabResult({
      tool: "nuclei",
      status: "succeeded",
      exitCode: 0,
      durationMs: 42,
      outputRef: "reports/nuclei.json",
      message: "scan done",
      target: "example.com",
      findings: [finding, other],
    });
    assert.deepEqual(result.diagnosticFindings, [
      {
        id: finding.id,
        assetId: "example.com",
        classification: "header:hsts",
        confidence: "confirmed",
        evidenceIds: [],
        references: [],
        remediation: "HSTS を有効化する",
      },
      {
        id: other.id,
        assetId: "example.com",
        classification: "header:csp",
        confidence: "estimated",
        evidenceIds: [],
        references: [],
        remediation: "CSP を設定する",
      },
    ]);
    assert.equal(result.tool, "nuclei");
    assert.equal(result.status, "succeeded");
    assert.equal(result.exitCode, 0);
    assert.equal(result.durationMs, 42);
    assert.equal(result.outputRef, "reports/nuclei.json");
    assert.equal(result.message, "scan done");
    assert.equal(Object.isFrozen(result), true);
    assert.equal(Object.isFrozen(result.diagnosticFindings), true);
    assert.equal(isLabResult(result), true);
  });

  test("host だけでも assetId にでき、target があれば target を優先する", () => {
    const finding = labFinding();
    const byHost = normalizeLabResult({
      tool: "zap",
      exitCode: 0,
      host: "example.org",
      findings: [finding],
    });
    assert.equal(byHost.diagnosticFindings[0].assetId, "example.org");

    const byTarget = normalizeLabResult({
      tool: "zap",
      exitCode: 0,
      target: " example.net ",
      host: "example.org",
      findings: [finding],
    });
    assert.equal(byTarget.diagnosticFindings[0].assetId, "example.net");
  });

  test("options.assetId でも変換できる", () => {
    const finding = labFinding();
    const result = normalizeLabResult(
      { tool: "zap", exitCode: 0, findings: [finding] },
      { assetId: "asset-9" },
    );
    assert.equal(result.diagnosticFindings[0].assetId, "asset-9");
    assert.equal(result.diagnosticFindings[0].id, finding.id);
  });

  test("assetId の材料が無ければ diagnosticFindings 欄ごと省略される", () => {
    const finding = labFinding();
    for (const input of [
      { tool: "zap", exitCode: 0, findings: [finding] },
      { tool: "zap", exitCode: 0, target: "", findings: [finding] },
      { tool: "zap", exitCode: 0, target: "   ", host: "", findings: [finding] },
    ]) {
      const result = normalizeLabResult(input);
      assert.equal("diagnosticFindings" in result, false);
      assert.deepEqual(Object.keys(result).sort(), [...BASE_KEYS].sort());
      assert.equal(isLabResult(result), true);
    }
  });

  test("findings が無い・空なら省略され、変換できない所見は取り除かれる", () => {
    const withTarget = (extra) => ({ tool: "zap", exitCode: 0, target: "example.com", ...extra });
    assert.equal("diagnosticFindings" in normalizeLabResult(withTarget({})), false);
    assert.equal(
      "diagnosticFindings" in normalizeLabResult(withTarget({ findings: [] })),
      false,
    );

    const good = labFinding();
    const bogusConfidence = { ...good, confidence: "bogus" };
    const mixed = normalizeLabResult(
      withTarget({ findings: [bogusConfidence, null, good] }),
    );
    assert.deepEqual(
      mixed.diagnosticFindings.map((entry) => entry.id),
      [good.id],
    );

    const allInvalid = normalizeLabResult(withTarget({ findings: [bogusConfidence, null] }));
    assert.equal("diagnosticFindings" in allInvalid, false);
  });

  test("不正な findings / assetId 材料は例外（fail closed）", () => {
    const finding = labFinding();
    assert.throws(
      () => normalizeLabResult({ tool: "zap", exitCode: 0, target: "example.com", findings: "x" }),
      TypeError,
    );
    assert.throws(
      () => normalizeLabResult({ tool: "zap", exitCode: 0, target: 42, findings: [finding] }),
      TypeError,
    );
  });

  test("封筒のキーは後方互換: 従来形は6欄のまま、新形は任意欄を1つ足すだけ", () => {
    const legacy = normalizeLabResult({ tool: "zap", installed: false });
    assert.deepEqual(Object.keys(legacy).sort(), [...BASE_KEYS].sort());
    assert.equal(isLabResult(legacy), true);
    assert.equal(
      isLabResult({
        tool: "semgrep",
        status: "succeeded",
        exitCode: 1,
        durationMs: 250,
        outputRef: "reports/semgrep.json",
        message: "semgrep run succeeded",
      }),
      true,
    );

    const finding = labFinding();
    const extended = normalizeLabResult({
      tool: "nuclei",
      exitCode: 0,
      target: "example.com",
      findings: [finding],
    });
    assert.deepEqual(
      Object.keys(extended).sort(),
      [...BASE_KEYS, "diagnosticFindings"].sort(),
    );
    assert.equal(isLabResult(extended), true);
    assert.equal(isLabResult({ ...extended, diagnosticFindings: [] }), false);
    assert.equal(isLabResult({ ...extended, diagnosticFindings: "x" }), false);
    assert.equal(
      isLabResult({
        ...extended,
        diagnosticFindings: [{ ...extended.diagnosticFindings[0], extra: 1 }],
      }),
      false,
    );
    assert.equal(
      isLabResult({
        ...extended,
        diagnosticFindings: [{ ...extended.diagnosticFindings[0], confidence: "high" }],
      }),
      false,
    );
  });
});
