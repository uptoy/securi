import { test } from "node:test";
import assert from "node:assert/strict";

import {
  DEFAULT_TIMEOUT_MS,
  MAX_ASSET_BYTES,
  MAX_SCRIPT_COUNT,
  MAX_STYLESHEET_COUNT,
  MAX_TOTAL_BYTES,
  fetchSameOriginAssets,
  maskSecrets,
} from "../src/web-assets.mjs";

const PAGE = "https://example.test/page/index.html";

function recordingReader(handler) {
  const calls = [];
  const reader = async (request) => {
    calls.push(request);
    return handler(request);
  };
  return { reader, calls };
}

test("same-origin JS/CSS fetched via reader, redirect forbidden, limits passed", async () => {
  const { reader, calls } = recordingReader(async (req) => ({
    status: 200,
    bodyText: req.kind === "script" ? "console.log(1);" : "body{color:red}",
  }));
  const result = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "/assets/app.js", kind: "script" },
      { url: "style.css", kind: "stylesheet" },
    ],
    reader,
  });
  assert.equal(result.pageOrigin, "https://example.test");
  assert.equal(result.fetched.length, 2);
  assert.ok(result.fetched.every((a) => a.ok && a.attempted));
  assert.equal(result.fetched[0].url, "https://example.test/assets/app.js");
  assert.equal(result.fetched[1].url, "https://example.test/page/style.css");
  assert.equal(calls.length, 2);
  for (const call of calls) {
    assert.equal(call.redirect, "error");
    assert.equal(call.maxBytes, MAX_ASSET_BYTES);
    assert.equal(call.timeoutMs, DEFAULT_TIMEOUT_MS);
    assert.equal(call.origin, "https://example.test");
  }
  assert.equal(result.external.length, 0);
});

test("external origins are not fetched, reference only", async () => {
  const { reader, calls } = recordingReader(async () => ({
    status: 200,
    bodyText: "x",
  }));
  const result = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "https://cdn.example.net/lib.js", kind: "script" },
      { url: "//cdn.example.net/proto.css", kind: "stylesheet" },
      { url: "data:text/javascript,alert(1)", kind: "script" },
      { url: "/local.js", kind: "script" },
    ],
    reader,
  });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "https://example.test/local.js");
  assert.equal(result.fetched.length, 1);
  assert.equal(result.external.length, 3);
  assert.equal(result.external[0].url, "https://cdn.example.net/lib.js");
  assert.equal(result.external[0].reason, "cross-origin");
  assert.equal(result.external[1].url, "https://cdn.example.net/proto.css");
});

test("count limits: 10 scripts and 10 stylesheets, extras skipped", async () => {
  const { reader, calls } = recordingReader(async () => ({
    status: 200,
    bodyText: "x",
  }));
  const assets = [
    ...Array.from({ length: MAX_SCRIPT_COUNT + 2 }, (_, i) => ({
      url: `/s${i}.js`,
      kind: "script",
    })),
    ...Array.from({ length: MAX_STYLESHEET_COUNT + 1 }, (_, i) => ({
      url: `/c${i}.css`,
      kind: "stylesheet",
    })),
  ];
  const result = await fetchSameOriginAssets({ pageUrl: PAGE, assets, reader });
  assert.equal(calls.filter((c) => c.kind === "script").length, MAX_SCRIPT_COUNT);
  assert.equal(
    calls.filter((c) => c.kind === "stylesheet").length,
    MAX_STYLESHEET_COUNT,
  );
  const skipped = result.fetched.filter((a) => a.skipReason === "over-count-limit");
  assert.equal(skipped.length, 3);
  assert.ok(skipped.every((a) => !a.attempted && !a.ok && a.maskedText === null));
});

test("per-asset 512KB limit discards oversized body and continues", async () => {
  const big = "a".repeat(MAX_ASSET_BYTES + 1);
  const { reader } = recordingReader(async (req) =>
    req.url.endsWith("big.js")
      ? { status: 200, bodyText: big }
      : { status: 200, bodyText: "ok" },
  );
  const result = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "/big.js", kind: "script" },
      { url: "/small.js", kind: "script" },
    ],
    reader,
  });
  assert.equal(result.fetched[0].ok, false);
  assert.equal(result.fetched[0].error, "asset-too-large");
  assert.equal(result.fetched[0].maskedText, null);
  assert.equal(result.fetched[0].sizeBytes, MAX_ASSET_BYTES + 1);
  assert.equal(result.fetched[1].ok, true);
});

test("total 2MB limit: exact fit kept, remainder skipped or discarded", async () => {
  const sizes = {
    "https://example.test/a.js": MAX_ASSET_BYTES,
    "https://example.test/b.js": MAX_ASSET_BYTES,
    "https://example.test/c.js": MAX_ASSET_BYTES,
    "https://example.test/d.js": 400 * 1024,
    "https://example.test/e.js": 300 * 1024,
    "https://example.test/f.js": 10,
  };
  const { reader, calls } = recordingReader(async (req) => ({
    status: 200,
    bodyText: "a".repeat(sizes[req.url]),
  }));
  const assets = Object.keys(sizes).map((url) => ({
    url: new URL(url).pathname,
    kind: "script",
  }));
  const result = await fetchSameOriginAssets({ pageUrl: PAGE, assets, reader });
  const byUrl = new Map(result.fetched.map((a) => [a.url, a]));
  assert.equal(byUrl.get("https://example.test/d.js").ok, true);
  // a+b+c+d = 1,936,? bytes < 2MB; e would exceed total -> discarded after fetch
  assert.equal(byUrl.get("https://example.test/e.js").ok, false);
  assert.equal(byUrl.get("https://example.test/e.js").error, "over-total-limit");
  assert.equal(byUrl.get("https://example.test/e.js").maskedText, null);
  // f is small enough to still fit after e was discarded
  assert.equal(byUrl.get("https://example.test/f.js").ok, true);
  assert.ok(result.totalBytes <= MAX_TOTAL_BYTES);
  assert.equal(calls.length, 6);
});

test("total limit reached exactly: further assets skipped without fetch", async () => {
  const { reader, calls } = recordingReader(async () => ({
    status: 200,
    bodyText: "a".repeat(MAX_ASSET_BYTES),
  }));
  const assets = Array.from({ length: 6 }, (_, i) => ({
    url: `/t${i}.js`,
    kind: "script",
  }));
  const result = await fetchSameOriginAssets({ pageUrl: PAGE, assets, reader });
  assert.equal(result.totalBytes, MAX_TOTAL_BYTES);
  assert.equal(calls.length, 4);
  const last = result.fetched[result.fetched.length - 1];
  assert.equal(last.skipReason, "over-total-limit");
  assert.equal(last.attempted, false);
});

test("masking: secrets removed from maskedText and counted, no plaintext", async () => {
  const secretBody = [
    'const apiKey = "sk-live-supersecretvalue1";',
    'const password: "hunter2secret";',
    "fetch(u,{headers:{Authorization:'Bearer abcdefghij123456'}})",
    "const jwt='eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3AAAA';",
    "const gh='ghp_1234567890abcdefghij1234567890abcd';",
    "-----BEGIN PRIVATE KEY-----\nMIIEvwIBADANBgsecretkeymaterial\n-----END PRIVATE KEY-----",
    "link https://example.test/x?access_token=toksecretvalue99&y=1",
  ].join("\n");
  const masked = maskSecrets(secretBody);
  for (const secret of [
    "sk-live-supersecretvalue1",
    "hunter2secret",
    "abcdefghij123456",
    "eyJhbGciOiJIUzI1NiJ9",
    "ghp_1234567890",
    "MIIEvwIBADANBgsecretkeymaterial",
    "toksecretvalue99",
  ]) {
    assert.ok(!masked.maskedText.includes(secret), `leaked: ${secret}`);
  }
  assert.ok(masked.maskedCount >= 7, `count=${masked.maskedCount}`);
  assert.ok(masked.maskedText.includes("[MASKED]"));

  const { reader } = recordingReader(async () => ({
    status: 200,
    bodyText: secretBody,
  }));
  const result = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [{ url: "/app.js", kind: "script" }],
    reader,
  });
  assert.equal(result.fetched[0].ok, true);
  assert.ok(!result.fetched[0].maskedText.includes("hunter2secret"));
  assert.equal(result.fetched[0].maskedCount, masked.maskedCount);
  assert.equal(result.totalMaskedCount, masked.maskedCount);
});

test("masking: backtick-quoted testing credential pair masked, ordinary templates untouched", () => {
  const body = [
    "const testingUsername = `testuser12345`;",
    "const testingPassword = `testpass12345`;",
    "const greeting = `Hello there, welcome back`;",
  ].join("\n");
  const masked = maskSecrets(body);
  assert.ok(!masked.maskedText.includes("testuser12345"));
  assert.ok(!masked.maskedText.includes("testpass12345"));
  assert.ok(masked.maskedText.includes("`[MASKED]`"));
  assert.ok(masked.maskedText.includes("Hello there, welcome back"));
  assert.equal(masked.maskedCount, 2);
});

test("masking: keyword-dense separator-free input completes in linear time", () => {
  for (const size of [100_000, 512_000]) {
    const input = "token".repeat(Math.ceil(size / 5)).slice(0, size);
    const start = performance.now();
    const masked = maskSecrets(input);
    const elapsedMs = performance.now() - start;
    assert.ok(elapsedMs < 1000, `size=${size} elapsed=${elapsedMs}ms`);
    assert.equal(masked.maskedCount, 0);
    assert.equal(masked.maskedText, input);
  }
});

test("masking: unterminated backtick value is masked to EOF and completes quickly", () => {
  const input = "const token = `" + "a".repeat(190_000);
  const start = performance.now();
  const masked = maskSecrets(input);
  const elapsedMs = performance.now() - start;
  assert.ok(elapsedMs < 1000, `elapsed=${elapsedMs}ms`);
  assert.equal(masked.maskedCount, 1);
  assert.equal(masked.maskedText, "const token = `[MASKED]`");
});

test("masking: unterminated quoted values at EOF are masked for every quote kind", () => {
  for (const quote of ['"', "'", "`"]) {
    const canary = `eofCanary${quote === '"' ? 1 : quote === "'" ? 2 : 3}Value`;
    const masked = maskSecrets(`const password = ${quote}${canary}`);
    assert.equal(masked.maskedCount, 1, `quote=${quote}`);
    assert.equal(masked.maskedText, `const password = ${quote}[MASKED]${quote}`);
    assert.ok(!masked.maskedText.includes(canary));
  }
});

test("masking: quoted passphrases containing separators are masked whole", () => {
  const masked = maskSecrets(
    'const password = "word word secret99"; const token = "a,b;c(d) secret88";',
  );
  assert.equal(masked.maskedCount, 2);
  assert.ok(!masked.maskedText.includes("secret99"));
  assert.ok(!masked.maskedText.includes("secret88"));
  assert.ok(masked.maskedText.includes('password = "[MASKED]"'));
});

test("masking: escaped quotes do not end the value, escaped backslash does not hide the end", () => {
  const escaped = maskSecrets('const password = "ab\\"cdSecret99";');
  assert.equal(escaped.maskedCount, 1);
  assert.ok(!escaped.maskedText.includes("cdSecret99"), escaped.maskedText);

  const backslash = maskSecrets('const password = "abc\\\\";TAIL');
  assert.equal(backslash.maskedCount, 1);
  assert.ok(backslash.maskedText.includes("TAIL"), backslash.maskedText);
});

test("masking: closing-quote search cap boundary 1023/1024/1025", () => {
  for (const size of [1023, 1024, 1025]) {
    const masked = maskSecrets(`const password = "${"x".repeat(size)}";TAIL`);
    assert.equal(masked.maskedCount, 1, `size=${size}`);
    assert.ok(!masked.maskedText.includes("x".repeat(size)));
    if (size <= 1024) {
      assert.ok(masked.maskedText.includes('";TAIL'), `size=${size}`);
    } else {
      assert.ok(!masked.maskedText.includes("TAIL"), `size=${size}`);
    }
  }
});

test("masking: unterminated value masks to end of line only, empty value untouched", () => {
  const masked = maskSecrets('const password = "canarySecret99\nconst keep = 1;');
  assert.equal(masked.maskedCount, 1);
  assert.ok(!masked.maskedText.includes("canarySecret99"));
  assert.ok(masked.maskedText.includes("const keep = 1;"));

  const empty = maskSecrets('const password = "";');
  assert.equal(empty.maskedCount, 0);
  assert.equal(empty.maskedText, 'const password = "";');
});

test("masking: unterminated multiline backtick value masks to EOF, no line leaks", () => {
  const input =
    "const password = `canaryLine1Value\ncanaryLine2Value\ncanaryLine3Value";
  const masked = maskSecrets(input);
  assert.equal(masked.maskedCount, 1);
  assert.equal(masked.maskedText, "const password = `[MASKED]`");
  for (const canary of ["canaryLine1Value", "canaryLine2Value", "canaryLine3Value"]) {
    assert.ok(!masked.maskedText.includes(canary), canary);
  }
});

test("masking: backtick closing beyond search cap on later line masks whole, suffix kept", () => {
  const filler = "b".repeat(2000);
  const input = "const token = `canaryHeadValue\n" + filler + "`;TAIL";
  const masked = maskSecrets(input);
  assert.equal(masked.maskedCount, 1);
  assert.equal(masked.maskedText, "const token = `[MASKED]`;TAIL");
  assert.ok(!masked.maskedText.includes("canaryHeadValue"));
  assert.ok(!masked.maskedText.includes(filler));
});

test("masking: unterminated single-quoted value still masks to end of line only", () => {
  const masked = maskSecrets("const password = 'canarySecret99\nconst keep = 1;");
  assert.equal(masked.maskedCount, 1);
  assert.ok(!masked.maskedText.includes("canarySecret99"));
  assert.ok(masked.maskedText.includes("const keep = 1;"));
});

test("masking: keyword straddling the old 64-char token cap is masked", () => {
  const key = "a".repeat(61) + "password";
  const masked = maskSecrets(`const ${key} = "straddleSecretValue";`);
  assert.ok(masked.maskedCount >= 1, `count=${masked.maskedCount}`);
  assert.ok(!masked.maskedText.includes("straddleSecretValue"));
});

test("masking: comparison and arrow separators are not assignments", () => {
  const comparison = 'if (password == "comparisonValue") {}';
  const compared = maskSecrets(comparison);
  assert.equal(compared.maskedCount, 0);
  assert.equal(compared.maskedText, comparison);

  const arrow = 'const f = password => "arrowvalue123";';
  const arrowMasked = maskSecrets(arrow);
  assert.equal(arrowMasked.maskedCount, 0);
  assert.equal(arrowMasked.maskedText, arrow);

  const assigned = maskSecrets('const password = "realSecretValue";');
  assert.equal(assigned.maskedCount, 1);
  assert.ok(!assigned.maskedText.includes("realSecretValue"));
});

test("masking: repeated BEGIN PRIVATE KEY without END completes in linear time", () => {
  const input = "-----BEGIN PRIVATE KEY-----".repeat(20_000);
  const start = performance.now();
  const masked = maskSecrets(input);
  const elapsedMs = performance.now() - start;
  assert.ok(elapsedMs < 1000, `elapsed=${elapsedMs}ms`);
  // Fail-closed: first BEGIN masks to EOF exactly once (still linear).
  assert.equal(masked.maskedCount, 1);
  assert.equal(masked.maskedText, "[MASKED]");
  assert.ok(!masked.maskedText.includes("BEGIN PRIVATE KEY"));
});

test("masking: dangling BEGIN does not poison the next private-key block", () => {
  // Entry-state primer: empty input drives exec to null, clearing any
  // lastIndex left by an earlier dangling-BEGIN call, so the sequence
  // below is deterministic regardless of preceding tests.
  maskSecrets("");
  const dangling = "-----BEGIN PRIVATE KEY----- dangling";
  const valid =
    "-----BEGIN PRIVATE KEY-----secret-----END PRIVATE KEY-----";
  for (let round = 0; round < 2; round += 1) {
    const skipped = maskSecrets(dangling);
    // Fail-closed: dangling BEGIN masks to EOF; body must not leak.
    assert.equal(skipped.maskedCount, 1);
    assert.equal(skipped.maskedText, "[MASKED]");
    assert.ok(!skipped.maskedText.includes("dangling"));
    const masked = maskSecrets(valid);
    assert.equal(masked.maskedCount, 1);
    assert.equal(masked.maskedText, "[MASKED]");
    assert.ok(!masked.maskedText.includes("secret"));
  }
});

test("masking: dangling BEGIN PRIVATE KEY masks secret body to EOF", () => {
  const canary = "danglingPemCanarySecret99";
  const input = `before\n-----BEGIN PRIVATE KEY-----\n${canary}\nconst after = 1;`;
  const masked = maskSecrets(input);
  assert.ok(!masked.maskedText.includes(canary), masked.maskedText);
  assert.ok(!masked.maskedText.includes("BEGIN PRIVATE KEY"), masked.maskedText);
  assert.equal(masked.maskedText, "before\n[MASKED]");
  assert.equal(masked.maskedCount, 1);
});

test("masking: dangling RSA BEGIN masks to EOF, terminated block before it still masks", () => {
  const input =
    "-----BEGIN PRIVATE KEY-----termCanary1-----END PRIVATE KEY-----middle" +
    `-----BEGIN RSA PRIVATE KEY-----\ndangleCanary2`;
  const masked = maskSecrets(input);
  assert.ok(!masked.maskedText.includes("termCanary1"), masked.maskedText);
  assert.ok(!masked.maskedText.includes("dangleCanary2"), masked.maskedText);
  assert.equal(masked.maskedText, "[MASKED]middle[MASKED]");
  assert.equal(masked.maskedCount, 2);
});

test("reader failure for one asset does not stop others", async () => {
  const { reader } = recordingReader(async (req) => {
    if (req.url.endsWith("bad.js")) throw new Error("boom-connection");
    return { status: 200, bodyText: "ok" };
  });
  const result = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "/bad.js", kind: "script" },
      { url: "/good.js", kind: "script" },
    ],
    reader,
  });
  assert.equal(result.fetched[0].ok, false);
  assert.equal(result.fetched[0].error, "boom-connection");
  assert.equal(result.fetched[0].maskedText, null);
  assert.equal(result.fetched[1].ok, true);
});

test("redirect, non-2xx and invalid reader results are failures, not fetched content", async () => {
  const { reader } = recordingReader(async (req) => {
    if (req.url.endsWith("redir.js")) return { status: 302, bodyText: "moved" };
    if (req.url.endsWith("missing.js")) return { status: 404, bodyText: "nope" };
    if (req.url.endsWith("broken.js")) return { status: "200", bodyText: 42 };
    return null;
  });
  const result = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "/redir.js", kind: "script" },
      { url: "/missing.js", kind: "script" },
      { url: "/broken.js", kind: "script" },
      { url: "/null.js", kind: "script" },
    ],
    reader,
  });
  assert.deepEqual(
    result.fetched.map((a) => a.error),
    ["redirect-not-followed", "http-404", "invalid-reader-result", "invalid-reader-result"],
  );
  assert.ok(result.fetched.every((a) => !a.ok && a.maskedText === null));
});

test("duplicate refs fetched once; size is utf8 byte length", async () => {
  const body = "/* あ */";
  const { reader, calls } = recordingReader(async () => ({
    status: 200,
    bodyText: body,
  }));
  const result = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "/dup.js", kind: "script" },
      { url: "https://example.test/dup.js", kind: "script" },
      { url: "/dup.js", kind: "script" },
    ],
    reader,
  });
  assert.equal(calls.length, 1);
  assert.equal(result.fetched.length, 1);
  assert.equal(result.fetched[0].sizeBytes, new TextEncoder().encode(body).length);
  assert.equal(result.fetched[0].maskedText, body);
  assert.equal(result.fetched[0].maskedCount, 0);
});

test("invalid options reject with TypeError", async () => {
  await assert.rejects(
    fetchSameOriginAssets({ pageUrl: PAGE, assets: [] }),
    TypeError,
  );
  await assert.rejects(
    fetchSameOriginAssets({
      pageUrl: "not-a-url",
      assets: [],
      reader: async () => ({ status: 200, bodyText: "" }),
    }),
    TypeError,
  );
  await assert.rejects(
    fetchSameOriginAssets({
      pageUrl: PAGE,
      assets: [{ url: "/x.js", kind: "banana" }],
      reader: async () => ({ status: 200, bodyText: "" }),
    }),
    TypeError,
  );
  assert.throws(() => maskSecrets(42), TypeError);
});

test("custom limits: count caps override defaults", async () => {
  const { reader, calls } = recordingReader(async () => ({
    status: 200,
    bodyText: "x",
  }));
  const result = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "/s1.js", kind: "script" },
      { url: "/s2.js", kind: "script" },
      { url: "/s3.js", kind: "script" },
      { url: "/c1.css", kind: "stylesheet" },
      { url: "/c2.css", kind: "stylesheet" },
    ],
    reader,
    limits: { maxScripts: 2, maxStylesheets: 1 },
  });
  assert.equal(calls.length, 3);
  assert.equal(result.fetched.length, 5);
  const skipped = result.fetched.filter((a) => a.skipReason === "over-count-limit");
  assert.equal(skipped.length, 2);
  assert.ok(skipped.every((a) => !a.attempted && a.truncated === false && a.contentType === null));
  assert.equal(result.fetched[0].truncated, false);
  assert.equal(result.fetched[0].contentType, null);
});

test("custom limits: maxAssetBytes passed to reader and enforced", async () => {
  const { reader, calls } = recordingReader(async (req) =>
    req.url.endsWith("big.js")
      ? { status: 200, bodyText: "123456" }
      : { status: 200, bodyText: "12345" },
  );
  const result = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "/big.js", kind: "script" },
      { url: "/fit.js", kind: "script" },
    ],
    reader,
    limits: { maxAssetBytes: 5 },
  });
  assert.equal(calls[0].maxBytes, 5);
  assert.equal(result.fetched[0].ok, false);
  assert.equal(result.fetched[0].error, "asset-too-large");
  assert.equal(result.fetched[0].sizeBytes, 6);
  assert.equal(result.fetched[1].ok, true);
});

test("custom limits: maxTotalBytes discards overflow and skips at exact fit", async () => {
  const overflow = recordingReader(async () => ({
    status: 200,
    bodyText: "a".repeat(10),
  }));
  const discarded = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "/a.js", kind: "script" },
      { url: "/b.js", kind: "script" },
      { url: "/c.js", kind: "script" },
    ],
    reader: overflow.reader,
    limits: { maxTotalBytes: 25 },
  });
  assert.equal(discarded.totalBytes, 20);
  assert.equal(discarded.fetched[2].ok, false);
  assert.equal(discarded.fetched[2].error, "over-total-limit");
  assert.equal(discarded.fetched[2].maskedText, null);

  const exact = recordingReader(async () => ({
    status: 200,
    bodyText: "a".repeat(10),
  }));
  const skippedAtFit = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "/a.js", kind: "script" },
      { url: "/b.js", kind: "script" },
      { url: "/c.js", kind: "script" },
    ],
    reader: exact.reader,
    limits: { maxTotalBytes: 20 },
  });
  assert.equal(skippedAtFit.totalBytes, 20);
  assert.equal(exact.calls.length, 2);
  assert.equal(skippedAtFit.fetched[2].skipReason, "over-total-limit");
  assert.equal(skippedAtFit.fetched[2].attempted, false);
});

test("custom limits: invalid values fall back to defaults", async () => {
  const { reader, calls } = recordingReader(async () => ({
    status: 200,
    bodyText: "x",
  }));
  const result = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "/s1.js", kind: "script" },
      { url: "/s2.js", kind: "script" },
      { url: "/s3.js", kind: "script" },
    ],
    reader,
    limits: {
      maxScripts: 0,
      maxStylesheets: -1,
      maxAssetBytes: 1.5,
      maxTotalBytes: Number.NaN,
    },
  });
  assert.equal(calls.length, 3);
  assert.ok(calls.every((c) => c.maxBytes === MAX_ASSET_BYTES));
  assert.ok(result.fetched.every((a) => a.ok));

  const mixed = recordingReader(async () => ({ status: 200, bodyText: "x" }));
  const mixedResult = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "/s1.js", kind: "script" },
      { url: "/s2.js", kind: "script" },
      { url: "/s3.js", kind: "script" },
    ],
    reader: mixed.reader,
    limits: { maxScripts: 2, maxAssetBytes: "5" },
  });
  assert.equal(mixed.calls.length, 2);
  assert.ok(mixed.calls.every((c) => c.maxBytes === MAX_ASSET_BYTES));
  assert.equal(mixedResult.fetched[2].skipReason, "over-count-limit");

  const nonObject = recordingReader(async () => ({ status: 200, bodyText: "x" }));
  const nonObjectResult = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [{ url: "/s1.js", kind: "script" }],
    reader: nonObject.reader,
    limits: 42,
  });
  assert.equal(nonObject.calls[0].maxBytes, MAX_ASSET_BYTES);
  assert.equal(nonObjectResult.fetched[0].ok, true);

  const unsafe = recordingReader(async () => ({ status: 200, bodyText: "x" }));
  const unsafeResult = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "/s1.js", kind: "script" },
      { url: "/s2.js", kind: "script" },
      { url: "/s3.js", kind: "script" },
    ],
    reader: unsafe.reader,
    limits: { maxScripts: 2 ** 53 },
  });
  assert.equal(unsafe.calls.length, 3);
  assert.ok(unsafeResult.fetched.every((a) => a.ok));
});

test("truncated reader result is rejected before masking and echoed", async () => {
  const body = 'const apiKey = "should-not-leak";';
  const { reader } = recordingReader(async (req) =>
    req.url.endsWith("cut.js")
      ? { status: 200, bodyText: body, truncated: true }
      : {
          status: 200,
          bodyText: "ok();",
          truncated: false,
          contentType: "text/javascript; charset=utf-8",
        },
  );
  const result = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "/cut.js", kind: "script" },
      { url: "/whole.js", kind: "script" },
    ],
    reader,
  });
  const cut = result.fetched[0];
  assert.equal(cut.ok, false);
  assert.equal(cut.error, "truncated");
  assert.equal(cut.truncated, true);
  assert.equal(cut.contentType, null);
  assert.equal(cut.status, 200);
  assert.equal(cut.sizeBytes, new TextEncoder().encode(body).length);
  assert.equal(cut.maskedText, null);
  assert.equal(result.totalBytes, new TextEncoder().encode("ok();").length);
  const whole = result.fetched[1];
  assert.equal(whole.ok, true);
  assert.equal(whole.truncated, false);
  assert.equal(whole.contentType, "text/javascript; charset=utf-8");
});

test("kind-mismatched contentType is rejected as type-mismatch and echoed", async () => {
  const { reader } = recordingReader(async (req) => {
    if (req.url.endsWith("fake.js")) {
      return {
        status: 200,
        bodyText: "<html>not js</html>",
        contentType: "text/html; charset=utf-8",
      };
    }
    if (req.url.endsWith("fake.css")) {
      return {
        status: 200,
        bodyText: "console.log(1);",
        contentType: "application/javascript",
      };
    }
    if (req.url.endsWith("real.css")) {
      return {
        status: 200,
        bodyText: "body{color:red}",
        contentType: "Text/CSS; charset=UTF-8",
      };
    }
    return { status: 200, bodyText: "ok();", contentType: "TEXT/JAVASCRIPT" };
  });
  const result = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "/fake.js", kind: "script" },
      { url: "/fake.css", kind: "stylesheet" },
      { url: "/real.css", kind: "stylesheet" },
      { url: "/real.js", kind: "script" },
    ],
    reader,
  });
  assert.deepEqual(
    result.fetched.map((a) => a.error),
    ["type-mismatch", "type-mismatch", null, null],
  );
  assert.ok(result.fetched.slice(0, 2).every((a) => !a.ok && a.maskedText === null));
  assert.equal(result.fetched[0].contentType, "text/html; charset=utf-8");
  assert.equal(result.fetched[0].truncated, false);
  assert.equal(result.fetched[0].status, 200);
  assert.equal(result.fetched[1].contentType, "application/javascript");
  assert.equal(result.fetched[2].ok, true);
  assert.equal(result.fetched[2].contentType, "Text/CSS; charset=UTF-8");
  assert.equal(result.fetched[3].ok, true);
  assert.equal(result.totalBytes, new TextEncoder().encode("body{color:red}ok();").length);
});

test("reader error code and status are preserved in catch", async () => {
  const coded = Object.assign(new Error("asset request failed with HTTP 404"), {
    code: "asset-http-error",
    status: 404,
  });
  const { reader } = recordingReader(async (req) => {
    if (req.url.endsWith("coded.js")) throw coded;
    if (req.url.endsWith("plain.js")) throw new Error("boom-plain");
    return { status: 200, bodyText: "ok();" };
  });
  const result = await fetchSameOriginAssets({
    pageUrl: PAGE,
    assets: [
      { url: "/coded.js", kind: "script" },
      { url: "/plain.js", kind: "script" },
      { url: "/good.js", kind: "script" },
    ],
    reader,
  });
  const codedResult = result.fetched[0];
  assert.equal(codedResult.ok, false);
  assert.match(codedResult.error, /asset-http-error/);
  assert.match(codedResult.error, /HTTP 404/);
  assert.equal(codedResult.status, 404);
  assert.equal(codedResult.truncated, false);
  assert.equal(codedResult.contentType, null);
  const plainResult = result.fetched[1];
  assert.equal(plainResult.error, "boom-plain");
  assert.equal(plainResult.status, null);
  assert.equal(result.fetched[2].ok, true);
});
