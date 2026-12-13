import { test } from "node:test";
import assert from "node:assert/strict";
import {
  analyzeCssBody,
  analyzeJsBody,
  findPossibleSecrets,
  maskSecretValues,
} from "../src/web-js-analysis.mjs";

test("identifies library and explicit version from filename", () => {
  const result = analyzeJsBody({
    content: "var x = 1;",
    filename: "jquery-3.6.0.min.js",
  });
  assert.equal(result.libraries.length, 1);
  const lib = result.libraries[0];
  assert.equal(lib.name, "jquery");
  assert.equal(lib.version, "3.6.0");
  assert.equal(lib.confidence, "high");
  assert.ok(lib.evidence.some((e) => e.kind === "filename"));
});

test("identifies library and version from @preserve banner comment", () => {
  const content = [
    "/*! jQuery v3.7.1 | (c) JS Foundation | jquery.org/license */",
    "(function (global) { global.jQuery = {}; })(window);",
  ].join("\n");
  const result = analyzeJsBody({ content, filename: "jquery.min.js" });
  const lib = result.libraries.find((l) => l.name === "jquery");
  assert.ok(lib);
  assert.equal(lib.version, "3.7.1");
  assert.equal(lib.confidence, "high");
  assert.ok(lib.evidence.some((e) => e.kind === "banner-comment"));
});

test("does not guess a version from a global variable alone", () => {
  const result = analyzeJsBody({ content: "window.Vue = { mount() {} };" });
  assert.equal(result.libraries.length, 1);
  const lib = result.libraries[0];
  assert.equal(lib.name, "vue");
  assert.equal(lib.version, null);
  assert.equal(lib.confidence, "medium");
  assert.ok(lib.evidence.some((e) => e.kind === "global-variable"));
});

test("filename without explicit version yields null version", () => {
  const result = analyzeJsBody({ content: "", filename: "lodash.min.js" });
  const lib = result.libraries.find((l) => l.name === "lodash");
  assert.ok(lib);
  assert.equal(lib.version, null);
});

test("extracts absolute, protocol-relative and bare-host external references", () => {
  const content = [
    'const a = "https://cdn.example.com/lib.js";',
    'const b = "//fonts.gstatic.com/s/roboto.woff2";',
    'const c = "api.example.org/v1/items";',
  ].join("\n");
  const result = analyzeJsBody({ content });
  const urls = result.externalReferences.map((r) => r.url);
  assert.ok(urls.includes("https://cdn.example.com/lib.js"));
  assert.ok(urls.includes("//fonts.gstatic.com/s/roboto.woff2"));
  assert.ok(urls.includes("api.example.org/v1/items"));
  assert.deepEqual(result.externalOrigins, [
    "//api.example.org",
    "//fonts.gstatic.com",
    "https://cdn.example.com",
  ]);
});

test("masks secret-like query parameters in external reference urls", () => {
  const secret = "TOPSECRETVALUE123456";
  const content = `fetch("https://api.example.com/data?api_key=${secret}&x=1");`;
  const result = analyzeJsBody({ content });
  assert.equal(result.externalReferences.length, 1);
  assert.ok(!result.externalReferences[0].url.includes(secret));
  assert.ok(result.externalReferences[0].url.includes("********"));
});

test("lists dangerous legacy APIs as candidates, not confirmed vulnerabilities", () => {
  const content = [
    "const userInput = location.hash;",
    "eval(userInput);",
    "document.write(userInput);",
    "new Function(userInput)();",
    'setTimeout("alert(1)", 100);',
    "el.innerHTML = userInput;",
  ].join("\n");
  const result = analyzeJsBody({ content });
  const kinds = result.securityCandidates.map((c) => c.kind);
  assert.ok(kinds.includes("eval"));
  assert.ok(kinds.includes("document-write"));
  assert.ok(kinds.includes("new-function"));
  assert.ok(kinds.includes("string-timer"));
  assert.ok(kinds.includes("inner-html"));
  for (const candidate of result.securityCandidates) {
    assert.equal(candidate.status, "candidate");
    assert.equal(candidate.confirmedVulnerability, false);
  }
  const evalCandidate = result.securityCandidates.find((c) => c.kind === "eval");
  assert.equal(evalCandidate.line, 2);
  assert.ok(evalCandidate.column >= 1);
});

test("masks possible secrets and never emits plaintext", () => {
  const secret = "sk-live-1234567890abcdefghij";
  const content = [
    `const apiKey = "${secret}";`,
    'const token = "your-token-here";',
  ].join("\n");
  const result = analyzeJsBody({ content });
  assert.ok(result.secretCandidates.length >= 1);
  const serialized = JSON.stringify(result);
  assert.ok(!serialized.includes(secret));
  assert.ok(!serialized.includes("your-token-here") || result.secretCandidates.length === 1);
  for (const candidate of result.secretCandidates) {
    assert.ok(candidate.maskedValue.includes("********"));
  }
});

test("maskSecretValues replaces secret assignments", () => {
  const masked = maskSecretValues('password: "supersecretpassword123"');
  assert.ok(!masked.includes("supersecretpassword123"));
  assert.ok(masked.includes("********"));
});

test("detects and masks backtick-quoted testing credential pair", () => {
  const content = [
    "const testingUsername = `testuser12345`;",
    "const testingPassword = `testpass12345`;",
  ].join("\n");
  const result = analyzeJsBody({ content });
  const keys = result.secretCandidates.map((c) => c.key);
  assert.ok(keys.includes("testingUsername"), `keys=${keys}`);
  assert.ok(keys.includes("testingPassword"), `keys=${keys}`);
  const serialized = JSON.stringify(result.secretCandidates);
  assert.ok(!serialized.includes("testuser12345"));
  assert.ok(!serialized.includes("testpass12345"));
  for (const candidate of result.secretCandidates) {
    assert.equal(candidate.maskedValue, "********[len=13]");
  }
  const masked = maskSecretValues(content);
  assert.ok(!masked.includes("testuser12345"));
  assert.ok(!masked.includes("testpass12345"));
  assert.ok(masked.includes("`********`"));
});

test("ordinary template literals without credential keys are not flagged", () => {
  const content = [
    "const greeting = `Hello there, welcome back`;",
    "const message = `Your session token expires soon`;",
  ].join("\n");
  const result = analyzeJsBody({ content });
  assert.deepEqual(result.secretCandidates, []);
  assert.equal(maskSecretValues(content), content);
});

test("secret scan: keyword-dense separator-free input completes in linear time", () => {
  for (const size of [100_000, 512_000]) {
    const input = "token".repeat(Math.ceil(size / 5)).slice(0, size);
    const start = performance.now();
    const candidates = findPossibleSecrets(input);
    const masked = maskSecretValues(input);
    const elapsedMs = performance.now() - start;
    assert.ok(elapsedMs < 1000, `size=${size} elapsed=${elapsedMs}ms`);
    assert.deepEqual(candidates, []);
    assert.equal(masked, input);
  }
});

test("secret scan: unterminated backtick value is masked and reported, still fast", () => {
  const filler = "a1B2c3D4".repeat(23750);
  const input = "const testingPassword = `" + filler;
  const start = performance.now();
  const candidates = findPossibleSecrets(input);
  const masked = maskSecretValues(input);
  const elapsedMs = performance.now() - start;
  assert.ok(elapsedMs < 1000, `elapsed=${elapsedMs}ms`);
  assert.equal(candidates.length, 1);
  assert.equal(candidates[0].kind, "secret-assignment");
  assert.equal(candidates[0].maskedValue, "********[len=190000]");
  assert.equal(masked, "const testingPassword = `********`");
});

test("secret scan: unterminated values at EOF are masked, candidates need 8+ chars", () => {
  for (const quote of ['"', "'", "`"]) {
    const canary = `eofCanary${quote === '"' ? 1 : quote === "'" ? 2 : 3}Value`;
    const input = `password=${quote}${canary}`;
    assert.equal(maskSecretValues(input), `password=${quote}********${quote}`);
    assert.equal(findPossibleSecrets(input).length, 1);
  }
  const shortInput = 'password="short12';
  assert.equal(maskSecretValues(shortInput), 'password="********"');
  assert.deepEqual(findPossibleSecrets(shortInput), []);
});

test("secret scan: other quote and escaped quote inside value do not end it early", () => {
  const maskedOther = maskSecretValues('const password = "it\'s canarySecret99";');
  assert.ok(!maskedOther.includes("canarySecret99"), maskedOther);
  const maskedEscaped = maskSecretValues('const password = "ab\\"cdSecret99";');
  assert.ok(!maskedEscaped.includes("cdSecret99"), maskedEscaped);
});

test("secret scan: closing-quote search cap boundary 1024/1025", () => {
  const kept = maskSecretValues(`const password = "${"x".repeat(1024)}";TAIL`);
  assert.ok(kept.includes('";TAIL'), kept.slice(-20));
  const swallowed = maskSecretValues(`const password = "${"x".repeat(1025)}";TAIL`);
  assert.ok(!swallowed.includes("TAIL"), swallowed.slice(-20));
});

test("secret scan: unterminated multiline backtick masks to EOF, len covers whole span", () => {
  const value = "canaryLine1Value\ncanaryLine2Value\ncanaryLine3Value";
  const input = "const password = `" + value;
  const masked = maskSecretValues(input);
  assert.equal(masked, "const password = `********`");
  for (const canary of ["canaryLine1Value", "canaryLine2Value", "canaryLine3Value"]) {
    assert.ok(!masked.includes(canary), canary);
  }
  const candidates = findPossibleSecrets(input);
  assert.equal(candidates.length, 1);
  assert.equal(candidates[0].line, 1);
  assert.equal(candidates[0].maskedValue, `********[len=${value.length}]`);
});

test("secret scan: backtick closing beyond cap on later line masks whole, len covers whole span", () => {
  const value = "canaryHeadValue\n" + "b".repeat(2000);
  const input = "const token = `" + value + "`;TAIL";
  const masked = maskSecretValues(input);
  assert.equal(masked, "const token = `********`;TAIL");
  assert.ok(!masked.includes("canaryHeadValue"));
  assert.ok(!masked.includes("b".repeat(2000)));
  const candidates = findPossibleSecrets(input);
  assert.equal(candidates.length, 1);
  assert.equal(candidates[0].maskedValue, `********[len=${value.length}]`);
});

test("secret scan: unterminated single-quoted value still masks to end of line only", () => {
  const input = "const password = 'canarySecret99\nconst keep = 1;";
  const masked = maskSecretValues(input);
  assert.ok(!masked.includes("canarySecret99"), masked);
  assert.ok(masked.includes("const keep = 1;"), masked);
  const candidates = findPossibleSecrets(input);
  assert.equal(candidates.length, 1);
  assert.equal(candidates[0].line, 1);
});

test("security candidates: snippet hides unterminated secret on eval line", () => {
  const canary = "snippetCanaryValue123456";
  const result = analyzeJsBody({ content: `eval(password = "${canary}` });
  assert.ok(result.securityCandidates.length >= 1);
  for (const candidate of result.securityCandidates) {
    assert.ok(!candidate.snippet.includes(canary), candidate.snippet);
  }
  assert.ok(!JSON.stringify(result).includes(canary));
});

test("secret scan: PEM block masks full body, dangling BEGIN masks to EOF", () => {
  const canary = "pemBodyCanarySecret99";
  const terminated = `a-----BEGIN PRIVATE KEY-----${canary}-----END PRIVATE KEY-----b`;
  const maskedTerminated = maskSecretValues(terminated);
  assert.ok(!maskedTerminated.includes(canary), maskedTerminated);
  assert.ok(!maskedTerminated.includes("BEGIN PRIVATE KEY"), maskedTerminated);
  assert.equal(
    maskedTerminated,
    `a********[len=${terminated.length - 2}]b`,
  );
  const termCandidates = findPossibleSecrets(terminated).filter(
    (c) => c.kind === "private-key-block",
  );
  assert.equal(termCandidates.length, 1);
  assert.equal(termCandidates[0].maskedValue, `********[len=${terminated.length - 2}]`);

  const dangling = `before\n-----BEGIN RSA PRIVATE KEY-----\n${canary}\ntail`;
  const maskedDangling = maskSecretValues(dangling);
  assert.ok(!maskedDangling.includes(canary), maskedDangling);
  assert.ok(!maskedDangling.includes("BEGIN RSA PRIVATE KEY"), maskedDangling);
  const span = dangling.length - "before\n".length;
  assert.equal(maskedDangling, `before\n********[len=${span}]`);
  const dangleCandidates = findPossibleSecrets(dangling).filter(
    (c) => c.kind === "private-key-block",
  );
  assert.equal(dangleCandidates.length, 1);
  assert.equal(dangleCandidates[0].line, 2);
  assert.equal(dangleCandidates[0].maskedValue, `********[len=${span}]`);
  assert.ok(!JSON.stringify(findPossibleSecrets(dangling)).includes(canary));
});

test("secret scan: repeated BEGIN PRIVATE KEY without END completes in linear time", () => {
  const input = "-----BEGIN PRIVATE KEY-----".repeat(20_000);
  const start = performance.now();
  const masked = maskSecretValues(input);
  const candidates = findPossibleSecrets(input);
  const elapsedMs = performance.now() - start;
  assert.ok(elapsedMs < 1000, `elapsed=${elapsedMs}ms`);
  assert.equal(masked, `********[len=${input.length}]`);
  assert.ok(!masked.includes("BEGIN PRIVATE KEY"));
  assert.deepEqual(candidates, [
    {
      kind: "private-key-block",
      key: null,
      line: 1,
      maskedValue: `********[len=${input.length}]`,
    },
  ]);
});

test("secret scan: lowercase/mixed-case and custom-label PEM headers mask like uppercase", () => {
  const canary = "pemLowerCanarySecret99";
  const lower = `a-----begin private key-----${canary}-----end private key-----b`;
  const maskedLower = maskSecretValues(lower);
  assert.ok(!maskedLower.includes(canary), maskedLower);
  assert.equal(maskedLower, `a********[len=${lower.length - 2}]b`);
  const lowerCandidates = findPossibleSecrets(lower).filter(
    (c) => c.kind === "private-key-block",
  );
  assert.equal(lowerCandidates.length, 1);

  const custom = `a-----BEGIN CUSTOM PRIVATE KEY-----${canary}-----END CUSTOM PRIVATE KEY-----b`;
  const maskedCustom = maskSecretValues(custom);
  assert.ok(!maskedCustom.includes(canary), maskedCustom);
  assert.equal(maskedCustom, `a********[len=${custom.length - 2}]b`);

  const mixedDangling = `before\n-----BeGiN private KEY-----\n${canary}\ntail`;
  const maskedDangling = maskSecretValues(mixedDangling);
  assert.ok(!maskedDangling.includes(canary), maskedDangling);
  assert.equal(
    maskedDangling,
    `before\n********[len=${mixedDangling.length - "before\n".length}]`,
  );

  const repeatedInput = "-----begin private key-----".repeat(20_000);
  const start = performance.now();
  const maskedRepeated = maskSecretValues(repeatedInput);
  assert.ok(performance.now() - start < 1000);
  assert.equal(maskedRepeated, `********[len=${repeatedInput.length}]`);
});

test("secret scan: match-dense assignments complete in linear time", () => {
  const unit = 'password="x';
  const input = unit.repeat(Math.ceil(512_000 / unit.length));
  const start = performance.now();
  findPossibleSecrets(input);
  const elapsedMs = performance.now() - start;
  assert.ok(elapsedMs < 1000, `elapsed=${elapsedMs}ms`);
});

test("secret scan: keyword straddling the old 64-char token cap is reported", () => {
  const key = "a".repeat(61) + "password";
  const candidates = findPossibleSecrets(`const ${key} = "straddleSecretValue";`);
  assert.ok(
    candidates.some((c) => c.kind === "secret-assignment" && c.key === key),
    `candidates=${JSON.stringify(candidates)}`,
  );
});

test("clean code yields no candidates and no secrets", () => {
  const result = analyzeJsBody({
    content: "function add(a, b) { return a + b; }\nconst total = add(1, 2);",
  });
  assert.deepEqual(result.securityCandidates, []);
  assert.deepEqual(result.secretCandidates, []);
  assert.deepEqual(result.libraries, []);
  assert.deepEqual(result.externalReferences, []);
});

test("extracts css url() and @import external references", () => {
  const content = [
    '@import url("https://fonts.googleapis.com/css2?family=Inter");',
    '.a { background: url("//cdn.example.com/a.png"); }',
    ".b { background: url(/local.png); }",
    ".c { background: url(data:image/png;base64,iVBORw0KGgo=); }",
  ].join("\n");
  const result = analyzeCssBody({ content, filename: "site.css" });
  const byKind = result.externalReferences.map((r) => `${r.kind}:${r.url}:${r.external}`);
  assert.ok(byKind.some((entry) => entry.startsWith("css-import:https://fonts.googleapis.com/")));
  assert.ok(byKind.some((entry) => entry.startsWith("css-url://cdn.example.com/a.png:true")));
  assert.ok(byKind.some((entry) => entry === "css-url:/local.png:false"));
  assert.ok(!result.externalReferences.some((r) => r.url.startsWith("data:")));
  assert.deepEqual(result.externalOrigins, [
    "//cdn.example.com",
    "https://fonts.googleapis.com",
  ]);
});
