import { test } from "node:test";
import assert from "node:assert/strict";
import { createHistorySink, validateHistoryEntry, serializeHistoryEntry, parseHistoryLine, verifyHistoryLines, verifyHistoryText, redactTargetUrl, } from "../src/web-history-sink.mjs";
const TS = "2026-01-02T03:04:05.000Z";
function requiredAt(items, index) {
    const value = items[index];
    if (value === undefined)
        assert.fail(`test helper: index ${String(index)} out of range`);
    return value;
}
function isRecord(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
function parseLineRecord(line) {
    const parsed = JSON.parse(line);
    if (!isRecord(parsed))
        assert.fail("stored line must be a JSON object");
    return parsed;
}
// 不正な型の引数を渡す異常系のため、unknown 経由で間接呼びする。
function createHistorySinkAllowingInvalidArgs(deps) {
    const fn = createHistorySink;
    if (typeof fn !== "function")
        assert.fail("createHistorySink must be a function");
    const result = Reflect.apply(fn, undefined, [deps]);
    return result;
}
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
    assert.deepEqual(lines.map((line) => parseLineRecord(line)["kind"]), ["start", "end", "rejected"]);
    assert.equal(parseLineRecord(requiredAt(lines, 0))["host"], "example.com");
    assert.equal(parseLineRecord(requiredAt(lines, 1))["durationMs"], 1234);
    assert.equal(parseLineRecord(requiredAt(lines, 2))["reason"], "blocked by policy");
});
test("append writes through the injected appendLine only", async () => {
    const seen = [];
    const sink = createHistorySink({
        appendLine: (line) => {
            seen.push(line);
        },
    });
    const result = await sink.append(startEntry());
    assert.equal(result.ok, true);
    assert.equal(seen.length, 1);
    assert.equal(requiredAt(seen, 0), result.line);
});
test("createHistorySink requires an appendLine function", () => {
    assert.throws(() => { createHistorySinkAllowingInvalidArgs({}); }, /appendLine/);
    assert.throws(() => { createHistorySinkAllowingInvalidArgs(null); }, /appendLine/);
});
test("missing required fields are rejected and nothing is written", async () => {
    for (const field of ["ts", "kind", "host", "mode"]) {
        const entry = startEntry();
        Reflect.deleteProperty(entry, field);
        const { lines, sink } = memorySink();
        const result = await sink.append(entry);
        assert.equal(result.ok, false, field);
        assert.equal(lines.length, 0, field);
        assert.ok(result.errors.some((message) => message.startsWith(field + ":")), field + " error names the field: " + result.errors.join("; "));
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
        targetUrl: "https://user:s3cret-pass@example.com:8443/diag/run?token=abc123&key=xyz#frag-ment",
    });
    assert.equal(result.ok, true);
    assert.equal(lines.length, 1);
    const line = requiredAt(lines, 0);
    assert.equal(result.entry.targetUrl, "https://example.com:8443/diag/run?[redacted]");
    assert.ok(line.includes("https://example.com:8443/diag/run?[redacted]"));
    for (const secret of ["s3cret-pass", "abc123", "token", "key=xyz", "frag-ment"]) {
        assert.equal(line.includes(secret), false, secret);
    }
});
test("redactTargetUrl handles plain, query-only, and invalid URLs", () => {
    assert.equal(redactTargetUrl("https://example.com/a/b"), "https://example.com/a/b");
    assert.equal(redactTargetUrl("https://example.com/a?x=1"), "https://example.com/a?[redacted]");
    assert.equal(redactTargetUrl("https://user@example.com/a#section"), "https://example.com/a");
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
    assert.equal(requiredAt(lines, 0).includes("hunter2"), false);
    assert.equal(requiredAt(lines, 0).includes("zz9"), false);
    assert.ok(requiredAt(lines, 0).includes("https://example.com/x?[redacted]"));
});
test("secrets in reason are masked before recording and round-trip cleanly (R11-06)", async () => {
    const { lines, sink } = memorySink();
    const basicValue = "dXNlcjpwYXNzd29y" + "ZA==";
    const bearerValue = "canaryBearer" + "Token12345";
    const plainToken = "plaincanary" + "999";
    const pemBody = "CANARY" + "PEMBODY123456";
    const reason = "x Basic " + basicValue +
        " Bearer " + bearerValue +
        " token=" + plainToken +
        " -----BEGIN PRIVATE KEY----- " + pemBody + " -----END PRIVATE KEY-----";
    const result = await sink.recordRejected({
        ts: TS,
        host: "example.com",
        mode: "full",
        reason,
    });
    assert.equal(result.ok, true, JSON.stringify(result));
    assert.equal(lines.length, 1);
    for (const secret of [basicValue, bearerValue, plainToken, pemBody]) {
        assert.equal(requiredAt(lines, 0).includes(secret), false, secret);
    }
    const roundTrip = parseHistoryLine(requiredAt(lines, 0));
    assert.equal(roundTrip.ok, true, JSON.stringify(roundTrip));
});
test("parseHistoryLine rejects a stored line whose reason carries a secret (R11-06)", () => {
    const basicValue = "dXNlcjpwYXNzd29y" + "ZA==";
    const leaked = '{"ts":"' + TS + '","kind":"rejected","host":"example.com","mode":"full",' +
        '"reason":"x Basic ' + basicValue + '"}';
    const parsed = parseHistoryLine(leaked);
    assert.equal(parsed.ok, false);
    assert.ok(parsed.errors.some((m) => m.startsWith("reason:")), parsed.errors.join("; "));
});
test("append failure messages are masked before being returned (R11-09)", async () => {
    const basicValue = "dXNlcjpwYXNzd29y" + "ZA==";
    const sink = createHistorySink({
        appendLine: () => {
            throw new Error("boom Basic " + basicValue + " token=" + "plaincanary" + "999");
        },
    });
    const result = await sink.append(startEntry());
    assert.equal(result.ok, false);
    const joined = result.errors.join(" ");
    assert.equal(joined.includes(basicValue), false, joined);
    assert.equal(joined.includes("plaincanary" + "999"), false, joined);
});
test("terminated PEM private key in reason is masked before recording", async () => {
    const canary = "pemTerminatedCanaryW458";
    const { lines, sink } = memorySink();
    const multiline = await sink.recordRejected({
        ts: TS,
        host: "example.com",
        mode: "full",
        reason: `refused -----BEGIN PRIVATE KEY-----\n${canary}\n` +
            "-----END PRIVATE KEY----- tail",
    });
    assert.equal(multiline.ok, true);
    assert.equal(lines.length, 1);
    assert.equal(requiredAt(lines, 0).includes(canary), false, requiredAt(lines, 0));
    assert.equal(requiredAt(lines, 0).includes("BEGIN PRIVATE KEY"), false, requiredAt(lines, 0));
    assert.equal(requiredAt(lines, 0).includes("END PRIVATE KEY"), false, requiredAt(lines, 0));
    assert.equal(multiline.entry.reason, "refused [REDACTED] tail");
    // Masked stored line passes strict read-back.
    assert.equal(parseHistoryLine(requiredAt(lines, 0)).ok, true);
    const singleLine = await sink.recordRejected({
        ts: TS,
        host: "example.com",
        mode: "full",
        reason: `refused -----BEGIN PRIVATE KEY-----${canary}-----END PRIVATE KEY----- tail`,
    });
    assert.equal(singleLine.ok, true);
    assert.equal(requiredAt(lines, 1).includes(canary), false, requiredAt(lines, 1));
    assert.equal(singleLine.entry.reason, "refused [REDACTED] tail");
});
test("dangling PEM private key in reason masks to end of reason (fail-closed)", async () => {
    const canary = "pemDanglingCanaryW458";
    const { lines, sink } = memorySink();
    const result = await sink.recordRejected({
        ts: TS,
        host: "example.com",
        mode: "full",
        reason: `refused -----BEGIN RSA PRIVATE KEY-----\n${canary} trailing-secret`,
    });
    assert.equal(result.ok, true);
    assert.equal(lines.length, 1);
    assert.equal(requiredAt(lines, 0).includes(canary), false, requiredAt(lines, 0));
    assert.equal(requiredAt(lines, 0).includes("trailing-secret"), false, requiredAt(lines, 0));
    assert.equal(requiredAt(lines, 0).includes("BEGIN RSA PRIVATE KEY"), false, requiredAt(lines, 0));
    assert.equal(result.entry.reason, "refused [REDACTED]");
    assert.equal(parseHistoryLine(requiredAt(lines, 0)).ok, true);
});
test("terminated and dangling PEM in one reason are both masked", async () => {
    const { lines, sink } = memorySink();
    const result = await sink.recordRejected({
        ts: TS,
        host: "example.com",
        mode: "full",
        reason: "-----BEGIN PRIVATE KEY-----termCanary1W458-----END PRIVATE KEY-----middle" +
            "-----BEGIN RSA PRIVATE KEY-----dangleCanary2W458",
    });
    assert.equal(result.ok, true);
    assert.equal(requiredAt(lines, 0).includes("termCanary1W458"), false, requiredAt(lines, 0));
    assert.equal(requiredAt(lines, 0).includes("dangleCanary2W458"), false, requiredAt(lines, 0));
    assert.equal(result.entry.reason, "[REDACTED]middle[REDACTED]");
});
test("stored PEM lines fail strict read-back and dangling does not poison next write", async () => {
    const leaked = JSON.stringify({
        ts: TS,
        kind: "rejected",
        host: "example.com",
        mode: "full",
        reason: "-----BEGIN PRIVATE KEY-----storedCanaryW458-----END PRIVATE KEY-----",
    });
    const parsed = parseHistoryLine(leaked);
    assert.equal(parsed.ok, false);
    assert.ok(parsed.errors.some((m) => m.startsWith("reason:")), parsed.errors.join("; "));
    const { lines, sink } = memorySink();
    const dangling = await sink.recordRejected({
        ts: TS,
        host: "example.com",
        mode: "full",
        reason: "-----BEGIN PRIVATE KEY----- danglingCanary3W458",
    });
    assert.equal(dangling.ok, true);
    assert.equal(requiredAt(lines, 0).includes("danglingCanary3W458"), false, requiredAt(lines, 0));
    const valid = await sink.recordRejected({
        ts: TS,
        host: "example.com",
        mode: "full",
        reason: "-----BEGIN PRIVATE KEY-----secretCanaryW458-----END PRIVATE KEY-----",
    });
    assert.equal(valid.ok, true);
    assert.equal(requiredAt(lines, 1).includes("secretCanaryW458"), false, requiredAt(lines, 1));
    assert.equal(valid.entry.reason, "[REDACTED]");
});
test("repeated BEGIN without END in reason masks once in linear time", async () => {
    const { lines, sink } = memorySink();
    const start = performance.now();
    const result = await sink.recordRejected({
        ts: TS,
        host: "example.com",
        mode: "full",
        reason: "-----BEGIN PRIVATE KEY-----".repeat(20_000),
    });
    const elapsedMs = performance.now() - start;
    assert.ok(elapsedMs < 1000, `elapsed=${String(elapsedMs)}ms`);
    assert.equal(result.ok, true);
    assert.equal(result.entry.reason, "[REDACTED]");
    assert.equal(requiredAt(lines, 0).includes("BEGIN PRIVATE KEY"), false, requiredAt(lines, 0));
});
test("lowercase/mixed-case PEM in reason is masked like uppercase", async () => {
    const canary = "pemLowerCanaryW458x";
    const { lines, sink } = memorySink();
    const terminated = await sink.recordRejected({
        ts: TS,
        host: "example.com",
        mode: "full",
        reason: `refused -----begin private key-----\n${canary}\n` +
            "-----end private key----- tail",
    });
    assert.equal(terminated.ok, true);
    assert.equal(terminated.entry.reason, "refused [REDACTED] tail");
    assert.equal(requiredAt(lines, 0).includes(canary), false, requiredAt(lines, 0));
    const dangling = await sink.recordRejected({
        ts: TS,
        host: "example.com",
        mode: "full",
        reason: `refused -----BeGiN private KEY-----${canary} trailing-secret`,
    });
    assert.equal(dangling.ok, true);
    assert.equal(dangling.entry.reason, "refused [REDACTED]");
    assert.equal(requiredAt(lines, 1).includes(canary), false, requiredAt(lines, 1));
    assert.equal(requiredAt(lines, 1).includes("trailing-secret"), false, requiredAt(lines, 1));
    const stored = `{"ts":"${TS}","kind":"rejected","host":"example.com","mode":"full",` +
        `"reason":"-----begin private key-----${canary}-----end private key-----"}`;
    assert.equal(parseHistoryLine(stored).ok, false);
    const start = performance.now();
    const repeated = await sink.recordRejected({
        ts: TS,
        host: "example.com",
        mode: "full",
        reason: "-----begin private key-----".repeat(20_000),
    });
    assert.ok(performance.now() - start < 1000);
    assert.equal(repeated.ok, true);
    assert.equal(repeated.entry.reason, "[REDACTED]");
});
test("a throwing appendLine is reported as a write failure, not written rows", async () => {
    const sink = createHistorySink({
        appendLine: () => {
            throw new Error("disk full");
        },
    });
    const result = await sink.append(startEntry());
    assert.equal(result.ok, false);
    assert.ok(requiredAt(result.errors, 0).startsWith("append-failed:"));
    assert.ok(requiredAt(result.errors, 0).includes("disk full"));
});
test("serializeHistoryEntry returns one canonical line or errors", () => {
    const ok = serializeHistoryEntry(startEntry({ host: "EXAMPLE.com:443" }));
    assert.equal(ok.ok, true);
    assert.equal(ok.line.includes("\n"), false);
    assert.equal(parseLineRecord(ok.line)["host"], "example.com:443");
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
    const leaked = '{"ts":"' + TS + '","kind":"start","host":"example.com","mode":"full",' +
        '"targetUrl":"https://user:p4ss@example.com/a?token=zz9"}';
    const leakedParsed = parseHistoryLine(leaked);
    assert.equal(leakedParsed.ok, false);
    assert.ok(leakedParsed.errors.some((m) => m.startsWith("targetUrl:")), leakedParsed.errors.join("; "));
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
    assert.deepEqual(result.errors.map((entry) => entry.lineNumber), [2, 3, 4, 6]);
    assert.equal(requiredAt(result.entries, 1).durationMs, 0);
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
    const blankInside = verifyHistoryText(requiredAt(lines, 0) + "\n\n" + requiredAt(lines, 1) + "\n");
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
    assert.deepEqual(result.entries.map((entry) => entry.kind), ["start", "end"]);
});
test("validateHistoryEntry returns a sanitized canonical entry", () => {
    const result = validateHistoryEntry(startEntry({ host: "EXAMPLE.com", targetUrl: "https://u:p@example.com/p?q=1" }));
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
