import { test } from "node:test";
import assert from "node:assert/strict";
import { deduplicateFindings, normalizeUrl, severityRank, } from "../src/web-finding-dedup.mjs";
function atOf(list, index) {
    const value = list[index];
    if (value === undefined) {
        throw new Error(`missing element at index ${String(index)}`);
    }
    return value;
}
test("CVE重複を統合し出典を集約し信頼度は最大を採用する", () => {
    const out = deduplicateFindings([
        {
            targetUrl: "https://Example.com:443/app/?b=2&a=1#frag",
            tool: "zap",
            cve: "cve-2021-44228",
            severity: "high",
            evidence: "payload confirmed",
            confidence: 0.8,
            checkId: "LOG4SHELL",
        },
        {
            targetUrl: "https://example.com/app?a=1&b=2",
            tool: "nuclei",
            cve: "CVE-2021-44228",
            severity: "high",
            confidence: 0.95,
            checkId: "log4shell",
        },
    ]);
    assert.equal(out.length, 1);
    const first = atOf(out, 0);
    assert.equal(first.cve, "CVE-2021-44228");
    assert.equal(first.normalizedUrl, "https://example.com/app?a=1&b=2");
    assert.equal(first.targetUrl, "https://example.com/app?a=1&b=2");
    assert.deepEqual(first.tools, ["nuclei", "zap"]);
    assert.deepEqual(first.evidences, ["payload confirmed"]);
    assert.equal(first.confidence, 0.95);
    assert.equal(first.severity, "high");
    assert.equal(first.conflict, false);
    assert.deepEqual(first.conflictReasons, []);
    assert.equal(first.count, 2);
});
test("CVEなしはURL・項目ID・位置要約で統合し位置が違えば分ける", () => {
    const out = deduplicateFindings([
        {
            targetUrl: "https://example.com/search/",
            checkId: "XSS-001",
            location: "  form   input ",
            tool: "zap",
            severity: "medium",
            confidence: 0.5,
        },
        {
            targetUrl: "https://example.com/search#top",
            itemId: "xss-001",
            location: "form input",
            tool: "nuclei",
            severity: "medium",
            confidence: "80%",
        },
        {
            targetUrl: "https://example.com/search",
            checkId: "XSS-001",
            location: "response header",
            tool: "zap",
            severity: "low",
        },
    ]);
    assert.equal(out.length, 2);
    const merged = out.find((f) => f.locationSummary === "form input");
    assert.ok(merged);
    assert.deepEqual(merged.tools, ["nuclei", "zap"]);
    assert.equal(merged.confidence, 0.8);
    assert.equal(merged.count, 2);
    assert.equal(merged.conflict, false);
});
test("URL正規化は末尾スラッシュ・フラグメント・既定ポート・クエリ順序を吸収する", () => {
    assert.equal(normalizeUrl("https://example.com:443/a/#section"), "https://example.com/a");
    assert.equal(normalizeUrl("http://example.com:80/a/?b=2&a=1"), "http://example.com/a?a=1&b=2");
    assert.equal(normalizeUrl("https://example.com/"), "https://example.com/");
    assert.equal(normalizeUrl("https://example.com"), "https://example.com/");
    assert.equal(normalizeUrl("https://example.com:8443/a/"), "https://example.com:8443/a");
});
test("機密クエリとuserinfoは正規化結果に含めない", () => {
    const normalized = normalizeUrl("https://user:hunter2@example.com/login?password=hunter2&api_key=supersecret&next=%2Fhome");
    assert.equal(normalized, "https://example.com/login?next=%2Fhome");
    assert.ok(!normalized.includes("hunter2"));
    assert.ok(!normalized.includes("supersecret"));
    const out = deduplicateFindings([
        {
            targetUrl: "https://user:hunter2@example.com/login?token=supersecret&password=hunter2",
            checkId: "AUTH-001",
            location: "login form",
            tool: "zap",
            severity: "high",
        },
    ]);
    const json = JSON.stringify(out);
    assert.ok(!json.includes("hunter2"));
    assert.ok(!json.includes("supersecret"));
    assert.equal(atOf(out, 0).normalizedUrl, "https://example.com/login");
});
test("深刻度は根拠付きの最大を採用し食い違いは矛盾保留とする", () => {
    const out = deduplicateFindings([
        {
            targetUrl: "https://example.com/app",
            cve: "CVE-2021-44228",
            tool: "zap",
            severity: "critical",
            confidence: 0.9,
        },
        {
            targetUrl: "https://example.com/app",
            cve: "CVE-2021-44228",
            tool: "nuclei",
            severity: "high",
            evidence: "observed response",
            confidence: 0.7,
        },
    ]);
    assert.equal(out.length, 1);
    const first = atOf(out, 0);
    assert.equal(first.severity, "high");
    assert.deepEqual(first.severities, ["critical", "high"]);
    assert.equal(first.conflict, true);
    assert.ok(first.conflictReasons.includes("severity_mismatch"));
    assert.deepEqual(first.tools, ["nuclei", "zap"]);
});
test("深刻度が一致する場合は矛盾なしで確定する", () => {
    const out = deduplicateFindings([
        {
            targetUrl: "https://example.com/app",
            cve: "CVE-2023-1234",
            tool: "zap",
            severity: "HIGH",
            evidence: "e1",
        },
        {
            targetUrl: "https://example.com/app/",
            cve: "CVE-2023-1234",
            tool: "nuclei",
            severity: "high",
        },
    ]);
    assert.equal(out.length, 1);
    const first = atOf(out, 0);
    assert.equal(first.severity, "high");
    assert.equal(first.conflict, false);
});
test("有無が食い違う場合はpresence_mismatchとして保留する", () => {
    const out = deduplicateFindings([
        {
            targetUrl: "https://example.com/app",
            checkId: "SQLI-001",
            location: "id parameter",
            tool: "zap",
            severity: "high",
            present: true,
        },
        {
            targetUrl: "https://example.com/app",
            checkId: "SQLI-001",
            location: "id parameter",
            tool: "nuclei",
            status: "not_found",
        },
    ]);
    assert.equal(out.length, 1);
    const first = atOf(out, 0);
    assert.equal(first.conflict, true);
    assert.ok(first.conflictReasons.includes("presence_mismatch"));
    assert.equal("present" in first, false);
});
test("入力順に依存しない決定的な結果を返す", () => {
    const input = [
        {
            targetUrl: "https://b.example.com/x?b=2&a=1",
            cve: "CVE-2022-0002",
            tool: "zap",
            severity: "low",
            confidence: 0.4,
        },
        {
            targetUrl: "https://a.example.com/y",
            checkId: "XSS-1",
            location: "body",
            tool: "nuclei",
            severity: "medium",
            evidence: "reflected",
            confidence: 0.6,
        },
        {
            targetUrl: "https://b.example.com/x?a=1&b=2#z",
            cve: "cve-2022-0002",
            tool: "nuclei",
            severity: "low",
            confidence: 0.9,
        },
        {
            targetUrl: "https://a.example.com/y/",
            checkId: "xss-1",
            location: " body ",
            tool: "zap",
            severity: "medium",
            confidence: 0.5,
        },
        {
            targetUrl: "https://a.example.com/z",
            cve: "CVE-2021-9999",
            sources: ["semgrep", "zap"],
            severity: 7.5,
            evidence: "pattern match",
        },
    ];
    const forward = deduplicateFindings(input);
    assert.equal(forward.length, 3);
    assert.deepEqual(deduplicateFindings([...input].reverse()), forward);
    assert.deepEqual(deduplicateFindings([atOf(input, 3), atOf(input, 1), atOf(input, 4), atOf(input, 0), atOf(input, 2)]), forward);
    // ソート順: 正規化URL順で a.example.com が先に来て決定的であること
    assert.equal(atOf(forward, 0).normalizedUrl, "https://a.example.com/y");
    assert.equal(atOf(forward, 1).normalizedUrl, "https://a.example.com/z");
    assert.equal(atOf(forward, 2).normalizedUrl, "https://b.example.com/x?a=1&b=2");
    const mergedB = forward.find((f) => f.cve === "CVE-2022-0002");
    assert.ok(mergedB);
    assert.deepEqual(mergedB.tools, ["nuclei", "zap"]);
    assert.equal(mergedB.confidence, 0.9);
});
test("異なるCVEは別件として残しURL順にソートする", () => {
    const out = deduplicateFindings([
        {
            targetUrl: "https://b.example.com/",
            cve: "CVE-2021-0002",
            tool: "zap",
            severity: "high",
        },
        {
            targetUrl: "https://a.example.com/",
            cve: "CVE-2021-0001",
            tool: "zap",
            severity: "high",
        },
    ]);
    assert.equal(out.length, 2);
    assert.equal(atOf(out, 0).cve, "CVE-2021-0001");
    assert.equal(atOf(out, 1).cve, "CVE-2021-0002");
});
test("空入力は空配列を返し入力を書き換えない", () => {
    assert.deepEqual(deduplicateFindings([]), []);
    const input = [
        {
            targetUrl: "https://example.com/a/?token=SECRET",
            checkId: "X-1",
            location: "loc",
            tool: "zap",
            severity: "low",
            confidence: 0.2,
        },
    ];
    const snapshot = structuredClone(input);
    deduplicateFindings(input);
    assert.deepEqual(input, snapshot);
});
test("信頼度は百分率数値も最大として扱う", () => {
    const out = deduplicateFindings([
        {
            targetUrl: "https://example.com/a",
            cve: "CVE-2024-1111",
            tool: "zap",
            severity: "medium",
            confidence: 90,
        },
        {
            targetUrl: "https://example.com/a",
            cve: "CVE-2024-1111",
            tool: "nuclei",
            severity: "medium",
            confidence: 0.5,
        },
    ]);
    assert.equal(out.length, 1);
    assert.equal(atOf(out, 0).confidence, 0.9);
});
test("R14-09: 同一CVEでも項目IDや位置要約が違えば統合しない", () => {
    const base = {
        targetUrl: "https://example.com/app.js",
        cve: "CVE-2021-44228",
        severity: "high",
        confidence: 0.9,
    };
    const out = deduplicateFindings([
        { ...base, tool: "zap", checkId: "CVE-CHECK-A", location: "header" },
        { ...base, tool: "nuclei", checkId: "CVE-CHECK-B", location: "header" },
        { ...base, tool: "nuclei", checkId: "cve-check-a", location: "body" },
        { ...base, tool: "zap", checkId: "cve-check-a", location: "header" },
    ]);
    assert.equal(out.length, 3);
    const merged = out.find((f) => f.count === 2);
    assert.ok(merged);
    assert.deepEqual(merged.tools, ["zap"]);
});
// D05-08: 統合用尺度は表示用尺度（web-types の severityRank、critical 4〜info 0・
// 未知一律 -1）と別物である。絶対値と none > unknown の順序をここで固定する。
test("severityRank は統合用尺度（critical 5〜none 0、unknown -1）を固定する", () => {
    assert.equal(severityRank("critical"), 5);
    assert.equal(severityRank("high"), 4);
    assert.equal(severityRank("medium"), 3);
    assert.equal(severityRank("low"), 2);
    assert.equal(severityRank("info"), 1);
    assert.equal(severityRank("none"), 0);
    assert.equal(severityRank("unknown"), -1);
    assert.ok(severityRank("none") > severityRank("unknown"), "評価して深刻度なしは情報なしより上位");
});
