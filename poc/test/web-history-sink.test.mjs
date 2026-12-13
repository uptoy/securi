import { test } from "node:test";
import assert from "node:assert/strict";

import {
  createHistorySink,
  validateHistoryEntry,
  serializeHistoryEntry,
  parseHistoryLine,
  verifyHistoryLines,
  verifyHistoryText,
  redactTargetUrl,
} from "../src/web-history-sink.mjs";

const TS = "2026-01-02T03:04:05.000Z";

function startEntry(overrides = {}) {
  return {
    ts: TS,
    kind: "start",
    host: "example.com",
    mode: "full",
    ...overrides,
  };
}

function memorySink() {
  const lines = [];
  const sink = createHistorySink({
    appendLine: (line) => {
      lines.push(line);
    },
  });
  return { lines, sink };
}

test("start/end/rejected rows are written as single-line JSON", async () => {
  const { lines, sink } = memorySink();

  const started = await sink.recordStart({
    ts: TS,
    host: "Example.COM",
    mode: "full",
    targetUrl: "https://example.com/diag",
  });
  const ended = await sink.recordEnd({
    ts: TS,
    host: "example.com",
    mode: "full",
    targetUrl: "https://example.com/diag",
    outcome: "success",
    durationMs: 1234,
  });
  const rejected = await sink.recordRejected({
    ts: TS,
    host: "example.com",
    mode: "full",
    reason: "blocked by policy",
  });

  assert.equal(started.ok, true);
  assert.equal(ended.ok, true);
  assert.equal(rejected.ok, true);
  assert.equal(lines.length, 3);
  for (const line of lines) {
    assert.equal(line.includes("\n"), false);
    assert.equal(line.includes("\r"), false);
    JSON.parse(line);
  }
  assert.deepEqual(
    lines.map((line) => JSON.parse(line).kind),
    ["start", "end", "rejected"],
  );
  assert.equal(JSON.parse(lines[0]).host, "example.com");
  assert.equal(JSON.parse(lines[1]).durationMs, 1234);
  assert.equal(JSON.parse(lines[2]).reason, "blocked by policy");
});

test("append writes through the injected appendLine only", async () => {
  const seen = [];
  const sink = createHistorySink({
    appendLine: async (line) => {
      seen.push(line);
    },
  });
  const result = await sink.append(startEntry());
  assert.equal(result.ok, true);
  assert.equal(seen.length, 1);
  assert.equal(seen[0], result.line);
});

test("createHistorySink requires an appendLine function", () => {
  assert.throws(() => createHistorySink({}), /appendLine/);
  assert.throws(() => createHistorySink(null), /appendLine/);
});

test("missing required fields are rejected and nothing is written", async () => {
  for (const field of ["ts", "kind", "host", "mode"]) {
    const entry = startEntry();
    delete entry[field];
    const { lines, sink } = memorySink();
    const result = await sink.append(entry);
    assert.equal(result.ok, false, field);
    assert.equal(lines.length, 0, field);
    assert.ok(
      result.errors.some((message) => message.startsWith(field + ":")),
      field + " error names the field: " + result.errors.join("; "),
    );
  }
});

test("broken values are rejected and nothing is written", async () => {
  const brokenEntries = [
    startEntry({ ts: "not-a-date" }),
    startEntry({ ts: "2026-02-30T00:00:00.000Z" }),
    startEntry({ ts: "2026-01-02" }),
    startEntry({ ts: 1234567890 }),
    startEntry({ kind: "done" }),
    startEntry({ kind: "" }),
    startEntry({ host: "" }),
    startEntry({ host: "https://example.com/path" }),
    startEntry({ host: "user:pass@example.com" }),
    startEntry({ host: "exam ple.com" }),
    startEntry({ host: "example.com:99999" }),
    startEntry({ mode: "" }),
    startEntry({ mode: "bad mode!" }),
    startEntry({ mode: "x".repeat(33) }),
    startEntry({ targetUrl: "not a url" }),
    startEntry({ targetUrl: "ftp://example.com/file" }),
    { ...startEntry({ kind: "end" }), outcome: "ok" },
    { ...startEntry({ kind: "end" }), durationMs: -1 },
    { ...startEntry({ kind: "end" }), durationMs: 1.5 },
    { ...startEntry({ kind: "end" }), durationMs: Number.NaN },
    startEntry({ durationMs: 10 }),
    startEntry({ outcome: "success" }),
    startEntry({ password: "secret-value" }),
    startEntry({ reason: "line one\nline two" }),
    null,
    "not-an-object",
    ["array-entry"],
  ];
  const { lines, sink } = memorySink();
  for (const entry of brokenEntries) {
    const result = await sink.append(entry);
    assert.equal(result.ok, false, JSON.stringify(entry));
    assert.ok(result.errors.length >= 1, JSON.stringify(entry));
  }
  assert.equal(lines.length, 0);
});

test("rejected rows require a reason", async () => {
  const { lines, sink } = memorySink();
  const missing = await sink.append({
    ts: TS,
    kind: "rejected",
    host: "example.com",
    mode: "full",
  });
  assert.equal(missing.ok, false);
  assert.ok(missing.errors.some((m) => m.startsWith("reason:")));
  assert.equal(lines.length, 0);

  const withReason = await sink.recordRejected({
    ts: TS,
    host: "example.com",
    mode: "full",
    reason: "host not allowlisted",
  });
  assert.equal(withReason.ok, true);
  assert.equal(lines.length, 1);
});

test("credentials and query strings in targetUrl are redacted before recording", async () => {
  const { lines, sink } = memorySink();
  const result = await sink.recordStart({
    ts: TS,
    host: "example.com",
    mode: "full",
    targetUrl:
      "https://user:s3cret-pass@example.com:8443/diag/run?token=abc123&key=xyz#frag-ment",
  });
  assert.equal(result.ok, true);
  assert.equal(lines.length, 1);
  const line = lines[0];
  assert.equal(
    result.entry.targetUrl,
    "https://example.com:8443/diag/run?[redacted]",
  );
  assert.ok(line.includes("https://example.com:8443/diag/run?[redacted]"));
  for (const secret of ["s3cret-pass", "abc123", "token", "key=xyz", "frag-ment"]) {
    assert.equal(line.includes(secret), false, secret);
  }
});

test("redactTargetUrl handles plain, query-only, and invalid URLs", () => {
  assert.equal(
    redactTargetUrl("https://example.com/a/b"),
    "https://example.com/a/b",
  );
  assert.equal(
    redactTargetUrl("https://example.com/a?x=1"),
    "https://example.com/a?[redacted]",
  );
  assert.equal(
    redactTargetUrl("https://user@example.com/a#section"),
    "https://example.com/a",
  );
  assert.equal(redactTargetUrl("not-a-url"), null);
  assert.equal(redactTargetUrl("ftp://example.com/a"), null);
  assert.equal(redactTargetUrl(""), null);
});

test("secrets inside reason URLs are redacted before recording", async () => {
  const { lines, sink } = memorySink();
  const result = await sink.recordRejected({
    ts: TS,
    host: "example.com",
    mode: "full",
    reason: "refused https://admin:hunter2@example.com/x?session=zz9",
  });
  assert.equal(result.ok, true);
  assert.equal(lines[0].includes("hunter2"), false);
  assert.equal(lines[0].includes("zz9"), false);
  assert.ok(lines[0].includes("https://example.com/x?[redacted]"));
});

test("a throwing appendLine is reported as a write failure, not written rows", async () => {
  const sink = createHistorySink({
    appendLine: () => {
      throw new Error("disk full");
    },
  });
  const result = await sink.append(startEntry());
  assert.equal(result.ok, false);
  assert.ok(result.errors[0].startsWith("append-failed:"));
  assert.ok(result.errors[0].includes("disk full"));
});

test("serializeHistoryEntry returns one canonical line or errors", () => {
  const ok = serializeHistoryEntry(startEntry({ host: "EXAMPLE.com:443" }));
  assert.equal(ok.ok, true);
  assert.equal(ok.line.includes("\n"), false);
  assert.equal(JSON.parse(ok.line).host, "example.com:443");

  const bad = serializeHistoryEntry(startEntry({ host: "" }));
  assert.equal(bad.ok, false);
  assert.equal("line" in bad, false);
});

test("parseHistoryLine accepts canonical lines and rejects stored secrets", () => {
  const good = serializeHistoryEntry(startEntry({ targetUrl: "https://example.com/a?x=1" }));
  assert.equal(good.ok, true);
  const parsed = parseHistoryLine(good.line);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.entry.targetUrl, "https://example.com/a?[redacted]");

  const leaked =
    '{"ts":"' + TS + '","kind":"start","host":"example.com","mode":"full",' +
    '"targetUrl":"https://user:p4ss@example.com/a?token=zz9"}';
  const leakedParsed = parseHistoryLine(leaked);
  assert.equal(leakedParsed.ok, false);
  assert.ok(
    leakedParsed.errors.some((m) => m.startsWith("targetUrl:")),
    leakedParsed.errors.join("; "),
  );

  assert.equal(parseHistoryLine("not json").ok, false);
  assert.equal(parseHistoryLine('["array"]').ok, false);
  assert.equal(parseHistoryLine("").ok, false);
  assert.equal(parseHistoryLine(good.line + "\n" + good.line).ok, false);
  assert.equal(parseHistoryLine(42).ok, false);
});

test("verifyHistoryLines counts invalid rows without failing the whole read", async () => {
  const { lines, sink } = memorySink();
  await sink.recordStart({ ts: TS, host: "example.com", mode: "full" });
  await sink.recordEnd({
    ts: TS,
    host: "example.com",
    mode: "full",
    outcome: "failure",
    durationMs: 0,
  });
  const mixed = [
    lines[0],
    "{broken json",
    JSON.stringify({ ts: TS, kind: "start", host: "example.com" }),
    "",
    lines[1],
    42,
  ];
  const result = verifyHistoryLines(mixed);
  assert.equal(result.totalCount, 6);
  assert.equal(result.invalidCount, 4);
  assert.equal(result.entries.length, 2);
  assert.deepEqual(
    result.errors.map((entry) => entry.lineNumber),
    [2, 3, 4, 6],
  );
  assert.equal(result.entries[1].durationMs, 0);
});

test("verifyHistoryText handles trailing newline, CRLF, and blank rows", async () => {
  const { lines, sink } = memorySink();
  await sink.recordStart({ ts: TS, host: "example.com", mode: "full" });
  await sink.recordRejected({
    ts: TS,
    host: "example.com",
    mode: "full",
    reason: "nope",
  });

  const lfText = lines.join("\n") + "\n";
  const lfResult = verifyHistoryText(lfText);
  assert.equal(lfResult.totalCount, 2);
  assert.equal(lfResult.invalidCount, 0);
  assert.equal(lfResult.entries.length, 2);

  const crlfResult = verifyHistoryText(lines.join("\r\n") + "\r\n");
  assert.equal(crlfResult.invalidCount, 0);

  const blankInside = verifyHistoryText(lines[0] + "\n\n" + lines[1] + "\n");
  assert.equal(blankInside.totalCount, 3);
  assert.equal(blankInside.invalidCount, 1);
  assert.equal(blankInside.entries.length, 2);

  assert.deepEqual(verifyHistoryText(""), {
    entries: [],
    totalCount: 0,
    invalidCount: 0,
    errors: [],
  });
});

test("round trip: written lines verify cleanly in order", async () => {
  const { lines, sink } = memorySink();
  await sink.recordStart({
    ts: TS,
    host: "example.com",
    mode: "quick",
    targetUrl: "https://example.com/",
  });
  await sink.recordEnd({
    ts: TS,
    host: "example.com",
    mode: "quick",
    outcome: "success",
    durationMs: 42,
  });
  const result = verifyHistoryLines(lines);
  assert.equal(result.invalidCount, 0);
  assert.deepEqual(
    result.entries.map((entry) => entry.kind),
    ["start", "end"],
  );
});

test("validateHistoryEntry returns a sanitized canonical entry", () => {
  const result = validateHistoryEntry(
    startEntry({ host: "EXAMPLE.com", targetUrl: "https://u:p@example.com/p?q=1" }),
  );
  assert.equal(result.ok, true);
  assert.equal(result.entry.host, "example.com");
  assert.equal(result.entry.targetUrl, "https://example.com/p?[redacted]");
  assert.deepEqual(Object.keys(result.entry), [
    "ts",
    "kind",
    "host",
    "mode",
    "targetUrl",
  ]);
});
