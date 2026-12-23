import { test } from "node:test";
import assert from "node:assert/strict";
import { fetchSameOriginAssets } from "../src/web-assets.mjs";
import { inspectAdvisoryChecks, isContentMethod, projectRetireRepository } from "../src/web-advisories.mjs";
import { isRecord } from "../src/web-types.mjs";
import { ASSET_DANGEROUS_API_CHECK_ID, ASSET_DIRECTORY_LISTING_CHECK_ID, ASSET_FETCH_COVERAGE_CHECK_ID, ASSET_EXTERNAL_CHECK_ID, ASSET_LIBRARY_CHECK_ID, ASSET_MASKING_CHECK_ID, ASSET_SOURCE_MAP_CHECK_ID, ASSET_LIBRARY_CANDIDATE_METHOD, analyzeFetchedAssets, buildUnverifiedAssetChecks, collectAssetLibraryCandidates, buildWebAssetChecks, buildWebAssetChecksFromFetch, } from "../src/web-asset-checks.mjs";
const PAGE_ORIGIN = "https://example.test";
function fetchedAsset(overrides = {}) {
    return {
        url: `${PAGE_ORIGIN}/assets/app.js`,
        kind: "script",
        ok: true,
        attempted: true,
        status: 200,
        sizeBytes: 128,
        maskedText: "console.log(1);",
        maskedCount: 0,
        truncated: false,
        error: null,
        skipReason: null,
        contentType: null,
        ...overrides,
    };
}
function fetchResult(overrides = {}) {
    return {
        pageOrigin: PAGE_ORIGIN,
        fetched: [fetchedAsset()],
        external: [],
        totalBytes: 128,
        totalMaskedCount: 0,
        ...overrides,
    };
}
function jsAnalysis(overrides = {}) {
    return {
        libraries: [],
        externalReferences: [],
        externalOrigins: [],
        securityCandidates: [],
        secretCandidates: [],
        ...overrides,
    };
}
// Malformed-boundary builders: the fail-closed tests feed deliberately
// invalid shapes (non-array libraries, omitted fields) through `unknown`
// and narrow them with a type guard, exactly like the runtime consumers do.
function isJsAnalysisResult(value) {
    return isRecord(value);
}
function jsAnalysisFromUnknown(value) {
    if (!isJsAnalysisResult(value)) {
        throw new TypeError("jsAnalysisFromUnknown: expected an object");
    }
    return value;
}
function isAssetFetchResult(value) {
    return isRecord(value);
}
function assetFetchResultFromUnknown(value) {
    if (!isAssetFetchResult(value)) {
        throw new TypeError("assetFetchResultFromUnknown: expected an object");
    }
    return value;
}
function isCallableInputFn(value) {
    return typeof value === "function";
}
function callWithUnknownInput(fn, input) {
    if (!isCallableInputFn(fn)) {
        throw new TypeError("callWithUnknownInput: expected a function");
    }
    return fn(input);
}
function isRecordArray(value) {
    return Array.isArray(value) && value.every((item) => isRecord(item));
}
function isStringArray(value) {
    return Array.isArray(value) && value.every((item) => typeof item === "string");
}
function advisoryCounts(check) {
    const raw = check.counts;
    if (!isRecord(raw)) {
        throw new TypeError(`AdvisoryCheck ${check.id}.counts must be an object`);
    }
    const confirmed = raw["confirmed"];
    const candidate = raw["candidate"];
    const indeterminate = raw["indeterminate"];
    const excluded = raw["excluded"];
    if (typeof confirmed !== "number" ||
        typeof candidate !== "number" ||
        typeof indeterminate !== "number" ||
        typeof excluded !== "number") {
        throw new TypeError(`AdvisoryCheck ${check.id}.counts must hold numbers`);
    }
    return { confirmed, candidate, indeterminate, excluded };
}
function advisoryRows(check, key) {
    const raw = check[key];
    if (!isRecordArray(raw)) {
        throw new TypeError(`AdvisoryCheck ${check.id}.${key} must be an array`);
    }
    return raw;
}
function analysisFor(url, kind, js, css = null) {
    return { url, kind, js, css };
}
function byId(checks, id) {
    return checks.find((c) => c.id === id);
}
function mustById(checks, id) {
    const found = byId(checks, id);
    assert.ok(found, `check not found: ${id}`);
    return found;
}
function detectionsOf(check) {
    const raw = check["detections"];
    if (!isRecordArray(raw)) {
        throw new TypeError(`WebCheck ${check.id}.detections must be an array`);
    }
    return raw;
}
function firstDetection(check) {
    const first = detectionsOf(check)[0];
    if (first === undefined) {
        throw new TypeError(`WebCheck ${check.id} must have at least one detection`);
    }
    return first;
}
function stringFieldOf(check, key) {
    const raw = check[key];
    if (typeof raw !== "string") {
        throw new TypeError(`WebCheck ${check.id}.${key} must be a string`);
    }
    return raw;
}
function detectionStringField(check, key) {
    const raw = firstDetection(check)[key];
    if (typeof raw !== "string") {
        throw new TypeError(`WebCheck ${check.id} detection.${key} must be a string`);
    }
    return raw;
}
function stringArrayField(record, key) {
    const raw = record[key];
    if (!isStringArray(raw)) {
        throw new TypeError(`detection.${key} must be a string array`);
    }
    return raw;
}
function mustItemAt(items, index) {
    const item = items[index];
    if (item === undefined) {
        throw new TypeError(`expected item at index ${String(index)}`);
    }
    return item;
}
function assertAllScoreableFalse(checks) {
    assert.ok(checks.length > 0);
    for (const check of checks)
        assert.equal(check.scoreable, false, check.id);
}
test("library check keeps only libraries with an explicit version", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult(),
        analyses: [
            analysisFor(url, "script", jsAnalysis({
                libraries: [
                    {
                        name: "jquery",
                        version: "3.7.1",
                        confidence: "high",
                        evidence: [{ kind: "banner-comment", detail: "banner", line: 1 }],
                    },
                    {
                        name: "vue",
                        version: null,
                        confidence: "medium",
                        evidence: [{ kind: "global-variable", detail: "Vue", line: 2 }],
                    },
                ],
            })),
        ],
    });
    assertAllScoreableFalse(checks);
    const lib = mustById(checks, ASSET_LIBRARY_CHECK_ID);
    assert.equal(lib.category, "js");
    assert.equal(lib.status, "observed");
    assert.equal(detectionsOf(lib).length, 1);
    assert.equal(firstDetection(lib)["name"], "jquery");
    assert.equal(firstDetection(lib)["version"], "3.7.1");
    assert.match(stringFieldOf(lib, "observedValue"), /版表記なしの候補 1 件は確定版として扱いません/);
    // 版なし候補の名前を確定版として列挙しない。
    assert.ok(!detectionsOf(lib).some((d) => d["name"] === "vue"));
});
test("library check is unverified when no explicit version exists", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult(),
        analyses: [
            analysisFor(url, "script", jsAnalysis({
                libraries: [
                    { name: "lodash", version: null, confidence: "medium", evidence: [] },
                ],
            })),
        ],
    });
    const lib = mustById(checks, ASSET_LIBRARY_CHECK_ID);
    assert.equal(lib.status, "unverified");
    assert.deepEqual(lib["detections"], []);
});
test("external check inventories cross-origin assets and body references by origin only", () => {
    const jsUrl = `${PAGE_ORIGIN}/assets/app.js`;
    const cssUrl = `${PAGE_ORIGIN}/assets/site.css`;
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult({
            fetched: [fetchedAsset(), fetchedAsset({ url: cssUrl, kind: "stylesheet" })],
            external: [
                { url: "https://cdn.example.net/lib.js?token=should-not-appear", kind: "script", reason: "cross-origin" },
            ],
        }),
        analyses: [
            analysisFor(jsUrl, "script", jsAnalysis({
                externalReferences: [
                    {
                        url: "https://api.example.org/v1?api_key=should-not-appear",
                        origin: "https://api.example.org",
                        host: "api.example.org",
                        kind: "absolute-url",
                        external: true,
                        line: 3,
                    },
                    {
                        url: "/local.js",
                        origin: null,
                        host: null,
                        kind: "absolute-url",
                        external: false,
                        line: 4,
                    },
                ],
                externalOrigins: ["https://api.example.org"],
            })),
            {
                url: cssUrl,
                kind: "stylesheet",
                js: null,
                css: {
                    externalReferences: [
                        {
                            url: "https://fonts.example.com/a.css",
                            origin: "https://fonts.example.com",
                            host: "fonts.example.com",
                            kind: "css-import",
                            external: true,
                            line: 1,
                        },
                    ],
                    externalOrigins: ["https://fonts.example.com"],
                },
            },
        ],
    });
    assertAllScoreableFalse(checks);
    const ext = mustById(checks, ASSET_EXTERNAL_CHECK_ID);
    assert.equal(ext.category, "external");
    assert.equal(ext.status, "observed");
    const origins = detectionsOf(ext).map((d) => d["origin"]);
    assert.ok(origins.includes("https://cdn.example.net"));
    assert.ok(origins.includes("https://api.example.org"));
    assert.ok(origins.includes("https://fonts.example.com"));
    assert.equal(detectionsOf(ext).length, 3);
    // クエリの秘密らしき値は所見に転記しない（オリジン／ホストまで）。
    assert.ok(!JSON.stringify(ext).includes("should-not-appear"));
});
test("dangerous API check is a candidate only, never a confirmed vulnerability", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult(),
        analyses: [
            analysisFor(url, "script", jsAnalysis({
                securityCandidates: [
                    {
                        kind: "eval",
                        status: "candidate",
                        confirmedVulnerability: false,
                        line: 7,
                        column: 3,
                        snippet: "eval(x)",
                    },
                ],
            })),
        ],
    });
    assertAllScoreableFalse(checks);
    const danger = mustById(checks, ASSET_DANGEROUS_API_CHECK_ID);
    assert.equal(danger.category, "js");
    assert.equal(danger.status, "review");
    assert.notEqual(danger.status, "observed");
    assert.equal(danger["confirmedVulnerability"], false);
    assert.equal(danger["candidateOnly"], true);
    assert.equal(detectionsOf(danger).length, 1);
    assert.equal(firstDetection(danger)["confirmedVulnerability"], false);
    assert.match(stringFieldOf(danger, "evidence"), /断定できません/);
    assert.match(stringFieldOf(danger, "observedValue"), /確定脆弱性ではありません/);
    // 深刻度・CVE 等の確定情報を持たない。
    assert.equal(danger["severity"], undefined);
    assert.equal(danger["cveId"], undefined);
});
test("dangerous API check is observed with zero candidates in analyzed JS", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult(),
        analyses: [analysisFor(url, "script", jsAnalysis())],
    });
    const danger = mustById(checks, ASSET_DANGEROUS_API_CHECK_ID);
    assert.equal(danger.status, "observed");
    assert.deepEqual(danger["detections"], []);
    assert.equal(danger["confirmedVulnerability"], false);
});
test("empty 200 script fetch yields unverified asset checks, never clean observed (R2)", async () => {
    const fetched = await fetchSameOriginAssets({
        pageUrl: `${PAGE_ORIGIN}/page/index.html`,
        assets: [{ url: "/assets/app.js", kind: "script" }],
        reader: () => Promise.resolve({ status: 200, bodyText: "" }),
    });
    assert.equal(mustItemAt(fetched.fetched, 0).ok, false);
    assert.equal(mustItemAt(fetched.fetched, 0).error, "empty-body");
    assert.equal(mustItemAt(fetched.fetched, 0).maskedText, null);
    const checks = buildWebAssetChecks({
        fetchResult: fetched,
        analyses: analyzeFetchedAssets(fetched),
    });
    assert.equal(mustById(checks, ASSET_DANGEROUS_API_CHECK_ID).status, "unverified");
    assert.equal(mustById(checks, ASSET_LIBRARY_CHECK_ID).status, "unverified");
});
test("masking notice carries only masked values, never plaintext", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const plainMarker = "PLAINSECRETVALUE9999";
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult({
            fetched: [fetchedAsset({ maskedText: `const k = "[MASKED]"; // ${plainMarker} は本文に残らない想定`, maskedCount: 2 })],
            totalMaskedCount: 2,
        }),
        analyses: [
            analysisFor(url, "script", jsAnalysis({
                secretCandidates: [
                    { kind: "secret-assignment", key: "apiKey", line: 1, maskedValue: "********[len=20]" },
                ],
            })),
        ],
    });
    assertAllScoreableFalse(checks);
    const masking = mustById(checks, ASSET_MASKING_CHECK_ID);
    assert.ok(masking.id.length > 0);
    assert.equal(masking.category, "other");
    assert.equal(masking.status, "review");
    assert.equal(detectionsOf(masking).length, 1);
    assert.equal(firstDetection(masking)["maskedValue"], "********[len=20]");
    assert.match(stringFieldOf(masking, "observedValue"), /2 件マスク/);
    assert.ok(!JSON.stringify(checks).includes(plainMarker));
});
test("no masking notice when nothing was masked and no secret candidates", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult(),
        analyses: [analysisFor(url, "script", jsAnalysis())],
    });
    assert.equal(byId(checks, ASSET_MASKING_CHECK_ID), undefined);
    assert.equal(checks.length, 3);
});
test("css-only assets: js checks not-applicable, external observed", () => {
    const cssUrl = `${PAGE_ORIGIN}/assets/site.css`;
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult({ fetched: [fetchedAsset({ url: cssUrl, kind: "stylesheet" })] }),
        analyses: [
            {
                url: cssUrl,
                kind: "stylesheet",
                js: null,
                css: { externalReferences: [], externalOrigins: [] },
            },
        ],
    });
    assertAllScoreableFalse(checks);
    assert.equal(mustById(checks, ASSET_LIBRARY_CHECK_ID).status, "not-applicable");
    assert.equal(mustById(checks, ASSET_DANGEROUS_API_CHECK_ID).status, "not-applicable");
    assert.equal(mustById(checks, ASSET_EXTERNAL_CHECK_ID).status, "observed");
});
test("empty fetch result yields unverified checks and no masking notice", () => {
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult({ fetched: [], totalBytes: 0 }),
        analyses: [],
    });
    assertAllScoreableFalse(checks);
    assert.equal(mustById(checks, ASSET_LIBRARY_CHECK_ID).status, "unverified");
    assert.equal(mustById(checks, ASSET_EXTERNAL_CHECK_ID).status, "unverified");
    assert.equal(mustById(checks, ASSET_DANGEROUS_API_CHECK_ID).status, "unverified");
    assert.equal(byId(checks, ASSET_MASKING_CHECK_ID), undefined);
});
test("budget-skipped assets surface one unverified coverage row with count and reason (R6)", () => {
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult({
            fetched: [
                fetchedAsset(),
                fetchedAsset({
                    url: `${PAGE_ORIGIN}/assets/b.js`,
                    ok: false,
                    attempted: false,
                    status: null,
                    sizeBytes: 0,
                    maskedText: null,
                    error: null,
                    skipReason: "over-count-limit",
                }),
                fetchedAsset({
                    url: `${PAGE_ORIGIN}/assets/c.js`,
                    ok: false,
                    attempted: false,
                    status: null,
                    sizeBytes: 0,
                    maskedText: null,
                    error: null,
                    skipReason: "over-count-limit",
                }),
                fetchedAsset({
                    url: `${PAGE_ORIGIN}/assets/site.css`,
                    kind: "stylesheet",
                    ok: false,
                    attempted: false,
                    status: null,
                    sizeBytes: 0,
                    maskedText: null,
                    error: null,
                    skipReason: "over-total-limit",
                }),
            ],
        }),
        analyses: [analysisFor(`${PAGE_ORIGIN}/assets/app.js`, "script", jsAnalysis())],
    });
    assertAllScoreableFalse(checks);
    const coverage = mustById(checks, ASSET_FETCH_COVERAGE_CHECK_ID);
    assert.ok(coverage.id.length > 0);
    assert.equal(coverage.status, "unverified");
    assert.equal(coverage.category, "other");
    assert.deepEqual(coverage["detections"], []);
    const coverageObserved = stringFieldOf(coverage, "observedValue");
    assert.match(coverageObserved, /3 件の資産を取得・解析できませんでした/);
    assert.match(coverageObserved, /スクリプト 2 件（over-count-limit）/);
    assert.match(coverageObserved, /スタイルシート 1 件（over-total-limit）/);
    assert.match(coverageObserved, /取得 1 件、試行 1 件、外部参照 0 件/);
    // 予算省略資産のURLは所見に載せない（件数と理由だけ。A1 D9）。
    assert.ok(!JSON.stringify(coverage).includes("/assets/b.js"));
    assert.ok(!JSON.stringify(coverage).includes("/assets/c.js"));
    assert.ok(!JSON.stringify(coverage).includes("site.css"));
});
test("within-budget fetch emits no coverage row (R6)", () => {
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult(),
        analyses: [analysisFor(`${PAGE_ORIGIN}/assets/app.js`, "script", jsAnalysis())],
    });
    assert.equal(byId(checks, ASSET_FETCH_COVERAGE_CHECK_ID), undefined);
    assert.equal(checks.length, 3);
});
test("integration: count-limit skips from a real fetch surface the coverage row (R6)", async () => {
    let readerCalls = 0;
    const reader = () => {
        readerCalls += 1;
        return Promise.resolve({ status: 200, contentType: "application/javascript", bodyText: "console.log(1);" });
    };
    const fetched = await fetchSameOriginAssets({
        pageUrl: `${PAGE_ORIGIN}/page`,
        assets: [
            { url: "/assets/a.js", kind: "script" },
            { url: "/assets/b.js", kind: "script" },
            { url: "/assets/c.js", kind: "script" },
        ],
        reader,
        limits: { maxScripts: 1, maxStylesheets: 4, maxAssetBytes: 128 * 1024, maxTotalBytes: 1024 * 1024 },
    });
    assert.equal(readerCalls, 1);
    const checks = buildWebAssetChecksFromFetch(fetched);
    const coverage = mustById(checks, ASSET_FETCH_COVERAGE_CHECK_ID);
    assert.ok(coverage.id.length > 0);
    assert.equal(coverage.status, "unverified");
    assert.match(stringFieldOf(coverage, "observedValue"), /2 件の資産を取得・解析できませんでした（スクリプト 2 件（over-count-limit））/);
    // 取得できた資産の判定は従来どおり。カバレッジ行は置き換えではなく追加。
    assert.equal(mustById(checks, ASSET_DANGEROUS_API_CHECK_ID).status, "observed");
});
test("integration: total-limit discard after a fetch also surfaces the coverage row (R6)", async () => {
    const reader = () => Promise.resolve({
        status: 200,
        contentType: "application/javascript",
        bodyText: "0123456789",
    });
    const fetched = await fetchSameOriginAssets({
        pageUrl: `${PAGE_ORIGIN}/page`,
        assets: [
            { url: "/assets/a.js", kind: "script" },
            { url: "/assets/b.js", kind: "script" },
        ],
        reader,
        limits: { maxScripts: 4, maxStylesheets: 4, maxAssetBytes: 128 * 1024, maxTotalBytes: 15 },
    });
    const checks = buildWebAssetChecksFromFetch(fetched);
    const coverage = mustById(checks, ASSET_FETCH_COVERAGE_CHECK_ID);
    assert.ok(coverage.id.length > 0);
    const coverageObserved = stringFieldOf(coverage, "observedValue");
    assert.match(coverageObserved, /1 件の資産を取得・解析できませんでした（スクリプト 1 件（over-total-limit））/);
    assert.match(coverageObserved, /取得 1 件、試行 2 件/);
});
test("invalid input is rejected", () => {
    assert.throws(() => callWithUnknownInput(buildWebAssetChecks, null), TypeError);
    assert.throws(() => callWithUnknownInput(buildWebAssetChecks, { fetchResult: fetchResult() }), TypeError);
    assert.throws(() => callWithUnknownInput(analyzeFetchedAssets, null), TypeError);
});
test("analyzeFetchedAssets skips assets without masked text", () => {
    const analyses = analyzeFetchedAssets(fetchResult({
        fetched: [
            fetchedAsset({ ok: false, maskedText: null, error: "http-404" }),
            fetchedAsset({ url: `${PAGE_ORIGIN}/assets/ok.js` }),
        ],
    }));
    assert.equal(mustItemAt(analyses, 0).js, null);
    assert.equal(mustItemAt(analyses, 0).css, null);
    assert.ok(mustItemAt(analyses, 1).js !== null);
});
test("integration: real fetch + analysis feeds buildWebAssetChecksFromFetch", async () => {
    const plainSecret = "integrationplainsecret42";
    const body = [
        "/*! jQuery v3.7.1 | (c) JS Foundation | jquery.org/license */",
        `const apiKey = "${plainSecret}";`,
        "eval(window.name);",
        'const cdn = "https://cdn.example.com/lib.js";',
    ].join("\n");
    const reader = () => Promise.resolve({ status: 200, bodyText: body });
    const fetched = await fetchSameOriginAssets({
        pageUrl: `${PAGE_ORIGIN}/page`,
        assets: [
            { url: "/assets/jquery.min.js", kind: "script" },
            { url: "https://other.example.net/ext.js", kind: "script" },
        ],
        reader,
    });
    const checks = buildWebAssetChecksFromFetch(fetched);
    assertAllScoreableFalse(checks);
    const lib = mustById(checks, ASSET_LIBRARY_CHECK_ID);
    assert.equal(lib.status, "observed");
    assert.equal(detectionsOf(lib).length, 1);
    assert.equal(firstDetection(lib)["name"], "jquery");
    assert.equal(firstDetection(lib)["version"], "3.7.1");
    const danger = mustById(checks, ASSET_DANGEROUS_API_CHECK_ID);
    assert.equal(danger.status, "review");
    assert.equal(danger["confirmedVulnerability"], false);
    assert.ok(detectionsOf(danger).some((d) => d["kind"] === "eval"));
    const ext = mustById(checks, ASSET_EXTERNAL_CHECK_ID);
    const origins = detectionsOf(ext).map((d) => d["origin"]);
    assert.ok(origins.includes("https://cdn.example.com"));
    assert.ok(origins.includes("https://other.example.net"));
    const masking = mustById(checks, ASSET_MASKING_CHECK_ID);
    assert.ok(masking.id.length > 0);
    assert.equal(masking.status, "review");
    // 平文の秘密はどの所見にも現れない。
    assert.ok(!JSON.stringify(checks).includes(plainSecret));
});
test("integration: unterminated secret on eval line stays out of checks", async () => {
    const canary = "unterminatedCanaryValue42";
    const body = `eval(password = "${canary}`;
    const reader = () => Promise.resolve({ status: 200, bodyText: body });
    const fetched = await fetchSameOriginAssets({
        pageUrl: `${PAGE_ORIGIN}/page`,
        assets: [{ url: "/assets/app.js", kind: "script" }],
        reader,
    });
    const checks = buildWebAssetChecksFromFetch(fetched);
    assert.ok(!JSON.stringify(checks).includes(canary));
    const danger = mustById(checks, ASSET_DANGEROUS_API_CHECK_ID);
    assert.ok(detectionsOf(danger).some((d) => d["kind"] === "eval"));
    for (const detection of detectionsOf(danger)) {
        const snippet = detection["snippet"];
        assert.ok(typeof snippet === "string" && !snippet.includes(canary), String(snippet));
    }
    const masking = mustById(checks, ASSET_MASKING_CHECK_ID);
    assert.ok(masking.id.length > 0, "masking check must appear for fail-closed mask");
    assert.equal(masking.status, "review");
});
test("dangerous API snippet masks Basic/Bearer/URL token/PEM via composite (R11-07)", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const basicValue = "dXNlcjpwYXNzd29y" + "ZA==";
    const bearerValue = "canaryBearer" + "Token12345";
    const urlToken = "urlcanary" + "token777";
    const pemBody = "CANARY" + "PEMBODY123456";
    const snippet = `eval("https://example.com/?token=${urlToken}")` +
        ` Basic ${basicValue} Bearer ${bearerValue}` +
        ` -----BEGIN PRIVATE KEY----- ${pemBody} -----END PRIVATE KEY-----`;
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult(),
        analyses: [
            analysisFor(url, "script", jsAnalysis({
                securityCandidates: [
                    {
                        kind: "eval",
                        status: "candidate",
                        confirmedVulnerability: false,
                        line: 1,
                        column: 1,
                        snippet,
                    },
                ],
            })),
        ],
    });
    const danger = mustById(checks, ASSET_DANGEROUS_API_CHECK_ID);
    assert.equal(detectionsOf(danger).length, 1);
    const outSnippet = detectionStringField(danger, "snippet");
    for (const secret of [basicValue, bearerValue, urlToken, pemBody]) {
        assert.ok(!outSnippet.includes(secret), outSnippet);
        assert.ok(!JSON.stringify(checks).includes(secret), "checks must not carry plaintext");
    }
});
test("source map check detects JS line-comment reference as candidate only", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult({
            fetched: [fetchedAsset({ maskedText: "console.log(1);\n//# sourceMappingURL=app.js.map" })],
        }),
        analyses: [analysisFor(url, "script", jsAnalysis())],
    });
    assertAllScoreableFalse(checks);
    const sourceMap = mustById(checks, ASSET_SOURCE_MAP_CHECK_ID);
    assert.ok(sourceMap.id.length > 0);
    assert.equal(sourceMap.category, "other");
    assert.equal(sourceMap.status, "review");
    assert.equal(sourceMap["confirmedVulnerability"], false);
    assert.equal(sourceMap["candidateOnly"], true);
    assert.equal(detectionsOf(sourceMap).length, 1);
    assert.equal(firstDetection(sourceMap)["targetKind"], "external-file");
    assert.equal(firstDetection(sourceMap)["mapUrl"], `${PAGE_ORIGIN}/assets/app.js.map`);
    assert.equal(firstDetection(sourceMap)["line"], 2);
    assert.equal(firstDetection(sourceMap)["confirmedVulnerability"], false);
});
test("source map check detects CSS block-comment reference", () => {
    const cssUrl = `${PAGE_ORIGIN}/assets/site.css`;
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult({
            fetched: [fetchedAsset({ url: cssUrl, kind: "stylesheet", maskedText: "body{margin:0}\n/*# sourceMappingURL=site.css.map */" })],
        }),
        analyses: [
            { url: cssUrl, kind: "stylesheet", js: null, css: { externalReferences: [], externalOrigins: [] } },
        ],
    });
    const sourceMap = mustById(checks, ASSET_SOURCE_MAP_CHECK_ID);
    assert.ok(sourceMap.id.length > 0);
    assert.equal(detectionsOf(sourceMap).length, 1);
    assert.equal(firstDetection(sourceMap)["assetKind"], "stylesheet");
    assert.equal(firstDetection(sourceMap)["mapUrl"], `${PAGE_ORIGIN}/assets/site.css.map`);
});
test("source map check classifies inline data and remote targets without leaking payloads or queries", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const dataPayload = "DATAURISECRET9999";
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult({
            fetched: [
                fetchedAsset({
                    maskedText: [
                        `//# sourceMappingURL=data:application/json;base64,${dataPayload}`,
                        "//# sourceMappingURL=https://cdn.example.net/maps/app.js.map?token=should-not-appear",
                    ].join("\n"),
                }),
            ],
        }),
        analyses: [analysisFor(url, "script", jsAnalysis())],
    });
    const sourceMap = mustById(checks, ASSET_SOURCE_MAP_CHECK_ID);
    assert.ok(sourceMap.id.length > 0);
    const sourceMapDetections = detectionsOf(sourceMap);
    assert.equal(sourceMapDetections.length, 2);
    assert.equal(mustItemAt(sourceMapDetections, 0)["targetKind"], "inline-data");
    assert.equal(mustItemAt(sourceMapDetections, 0)["mapUrl"], null);
    assert.equal(mustItemAt(sourceMapDetections, 1)["targetKind"], "remote");
    assert.equal(mustItemAt(sourceMapDetections, 1)["mapUrl"], "https://cdn.example.net/maps/app.js.map");
    assert.ok(!JSON.stringify(checks).includes(dataPayload));
    assert.ok(!JSON.stringify(checks).includes("should-not-appear"));
});
test("source map check is absent without a sourceMappingURL= comment", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult({
            fetched: [fetchedAsset({ maskedText: 'const label = "sourceMappingURL";\nconsole.log(label);' })],
        }),
        analyses: [analysisFor(url, "script", jsAnalysis())],
    });
    assert.equal(byId(checks, ASSET_SOURCE_MAP_CHECK_ID), undefined);
    assert.equal(byId(checks, ASSET_DIRECTORY_LISTING_CHECK_ID), undefined);
});
const LISTING_HTML = [
    "<html><head><title>Index of /assets/</title></head><body>",
    "<h1>Index of /assets/</h1><pre>",
    '<a href="../">Parent Directory</a>',
    "<table><tr><th>Name</th><th>Last modified</th><th>Size</th></tr></table>",
    "</pre></body></html>",
].join("\n");
test("directory listing check detects listing HTML in a fetched body as candidate only", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const checks = buildWebAssetChecks({
        fetchResult: fetchResult({ fetched: [fetchedAsset({ maskedText: LISTING_HTML })] }),
        analyses: [analysisFor(url, "script", jsAnalysis())],
    });
    assertAllScoreableFalse(checks);
    const listing = mustById(checks, ASSET_DIRECTORY_LISTING_CHECK_ID);
    assert.ok(listing.id.length > 0);
    assert.equal(listing.category, "other");
    assert.equal(listing.status, "review");
    assert.equal(listing["confirmedVulnerability"], false);
    assert.equal(listing["candidateOnly"], true);
    assert.equal(detectionsOf(listing).length, 1);
    const listingMarkers = stringArrayField(firstDetection(listing), "markers");
    assert.ok(listingMarkers.includes("index-of"));
    assert.ok(listingMarkers.includes("parent-directory"));
    assert.equal(firstDetection(listing)["confirmedVulnerability"], false);
});
test("directory listing check requires two markers and HTML structure", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const singleMarker = buildWebAssetChecks({
        fetchResult: fetchResult({
            fetched: [fetchedAsset({ maskedText: "<html><head><title>Index of /x/</title></head><body>hi</body></html>" })],
        }),
        analyses: [analysisFor(url, "script", jsAnalysis())],
    });
    assert.equal(byId(singleMarker, ASSET_DIRECTORY_LISTING_CHECK_ID), undefined);
    const noStructure = buildWebAssetChecks({
        fetchResult: fetchResult({
            fetched: [fetchedAsset({ maskedText: 'const a = "Index of /"; const b = "Parent Directory";' })],
        }),
        analyses: [analysisFor(url, "script", jsAnalysis())],
    });
    assert.equal(byId(noStructure, ASSET_DIRECTORY_LISTING_CHECK_ID), undefined);
});
test("unverified asset checks keep every asset row in the denominator", () => {
    const checks = buildUnverifiedAssetChecks();
    assertAllScoreableFalse(checks);
    assert.deepEqual(checks.map((c) => c.id), [
        ASSET_LIBRARY_CHECK_ID,
        ASSET_EXTERNAL_CHECK_ID,
        ASSET_DANGEROUS_API_CHECK_ID,
        ASSET_SOURCE_MAP_CHECK_ID,
        ASSET_DIRECTORY_LISTING_CHECK_ID,
    ]);
    for (const check of checks) {
        assert.equal(check.status, "unverified", check.id);
        assert.deepEqual(check["detections"], []);
    }
    assert.equal(byId(checks, ASSET_MASKING_CHECK_ID), undefined);
});
test("integration: source map comments found through pipeline with no extra reader calls", async () => {
    const bodies = {
        script: "console.log(1);\n//# sourceMappingURL=app.js.map?token=should-not-appear",
        stylesheet: "body{margin:0}\n/*# sourceMappingURL=site.css.map */",
    };
    let readerCalls = 0;
    const reader = (request) => {
        readerCalls += 1;
        return Promise.resolve({ status: 200, bodyText: bodies[request.kind] });
    };
    const fetched = await fetchSameOriginAssets({
        pageUrl: `${PAGE_ORIGIN}/page`,
        assets: [
            { url: "/assets/app.js", kind: "script" },
            { url: "/assets/site.css", kind: "stylesheet" },
        ],
        reader,
    });
    const checks = buildWebAssetChecksFromFetch(fetched);
    assert.equal(readerCalls, 2);
    const sourceMap = mustById(checks, ASSET_SOURCE_MAP_CHECK_ID);
    assert.ok(sourceMap.id.length > 0);
    assert.equal(detectionsOf(sourceMap).length, 2);
    assert.ok(detectionsOf(sourceMap).every((d) => d["targetKind"] === "external-file"));
    assert.equal(byId(checks, ASSET_DIRECTORY_LISTING_CHECK_ID), undefined);
    assert.ok(!JSON.stringify(checks).includes("should-not-appear"));
});
test("integration: healthy bodies produce no source map or listing rows", async () => {
    const reader = (request) => Promise.resolve({
        status: 200,
        bodyText: request.kind === "script" ? "console.log(1);" : "body{margin:0}",
    });
    const fetched = await fetchSameOriginAssets({
        pageUrl: `${PAGE_ORIGIN}/page`,
        assets: [{ url: "/assets/app.js", kind: "script" }],
        reader,
    });
    const checks = buildWebAssetChecksFromFetch(fetched);
    assert.equal(byId(checks, ASSET_SOURCE_MAP_CHECK_ID), undefined);
    assert.equal(byId(checks, ASSET_DIRECTORY_LISTING_CHECK_ID), undefined);
});
// --- Path B: 資産解析の明示版候補を CVE 候補としてだけ照合へ渡す（P1-2） ---
const PATH_B_SOURCE = "https://github.com/RetireJS/retire.js/blob/" + "a".repeat(40) + "/repository/jsrepository-v6.json";
const pathBSnap = projectRetireRepository({
    jquery: {
        vulnerabilities: [{ atOrAbove: "1.1.4", below: "3.4.0", excludes: ["2.0.0"], identifiers: { CVE: ["CVE-2019-11358"] } }],
        extractors: { filecontent: ["/\\*!? jQuery v(§§version§§)"], filename: ["jquery-(§§version§§)(\\.min)?\\.js"] },
    },
    angularjs: {
        vulnerabilities: [{ below: "1.8.0", identifiers: { CVE: ["CVE-2020-7676"] } }],
        extractors: { filename: ["angular(?:js)?-(§§version§§)(.min)?\\.js"] },
    },
}, PATH_B_SOURCE, "b".repeat(64), "2026-12-11T00:00:00Z");
const PATH_B_KEV = { catalogVersion: "2026.12.11", sha256: "c".repeat(64), ids: ["CVE-2019-11358", "CVE-2020-7676"] };
const PATH_B_NOW = new Date("2026-12-12T00:00:00Z");
const pathBPair = (components) => inspectAdvisoryChecks(components, pathBSnap, PATH_B_KEV, { now: PATH_B_NOW });
function jqueryAnalysis(version) {
    return jsAnalysis({
        libraries: [{ name: "jquery", version, confidence: "high", evidence: [{ kind: "banner-comment", detail: "banner", line: 1 }] }],
    });
}
test("Path B candidates: only versioned non-low detections, alias-mapped and deduped", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const url2 = `${PAGE_ORIGIN}/assets/other.js`;
    const input = {
        fetchResult: fetchResult({ fetched: [fetchedAsset({ url }), fetchedAsset({ url: url2 })] }),
        analyses: [
            analysisFor(url, "script", jsAnalysis({
                libraries: [
                    { name: "jquery", version: "2.9.0", confidence: "high", evidence: [] },
                    { name: "angular", version: "1.7.0", confidence: "high", evidence: [] },
                    { name: "vue", version: null, confidence: "medium", evidence: [] },
                    { name: "my-widget", version: "1.2.3", confidence: "low", evidence: [] },
                    { name: "lodash", version: "abc", confidence: "high", evidence: [] },
                ],
            })),
            analysisFor(url2, "script", jqueryAnalysis("2.9.0")),
        ],
    };
    const candidates = collectAssetLibraryCandidates(input);
    assert.deepEqual(candidates, [
        { name: "jquery", version: "2.9.0", method: ASSET_LIBRARY_CANDIDATE_METHOD },
        { name: "angularjs", version: "1.7.0", method: ASSET_LIBRARY_CANDIDATE_METHOD },
    ]);
    assert.equal(isContentMethod(ASSET_LIBRARY_CANDIDATE_METHOD), false);
    assert.throws(() => callWithUnknownInput(collectAssetLibraryCandidates, null), TypeError);
});
test("Path B candidates: truncated, failed or unmasked assets never supply a version", () => {
    const urls = [`${PAGE_ORIGIN}/assets/a.js`, `${PAGE_ORIGIN}/assets/b.js`, `${PAGE_ORIGIN}/assets/c.js`];
    const input = {
        fetchResult: fetchResult({
            fetched: [
                fetchedAsset({ url: mustItemAt(urls, 0), truncated: true, maskedText: "/*! jQuery v2.9.0 */" }),
                fetchedAsset({ url: mustItemAt(urls, 1), ok: false, maskedText: "/*! jQuery v2.9.0 */", error: "reader-failed" }),
                fetchedAsset({ url: mustItemAt(urls, 2), ok: true, maskedText: null }),
            ],
        }),
        analyses: urls.map((url) => analysisFor(url, "script", jqueryAnalysis("2.9.0"))),
    };
    assert.deepEqual(collectAssetLibraryCandidates(input), []);
});
test("Path B candidates correlate as candidate tier only, never confirmed, and stay unscored", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const candidates = collectAssetLibraryCandidates({
        fetchResult: fetchResult(),
        analyses: [analysisFor(url, "script", jsAnalysis({
                libraries: [
                    { name: "jquery", version: "2.9.0", confidence: "high", evidence: [] },
                    { name: "angular", version: "1.7.0", confidence: "high", evidence: [] },
                ],
            }))],
    });
    const [cve, kev] = pathBPair(candidates);
    assert.equal(cve.status, "review");
    assert.equal(cve.scoreable, false);
    assert.equal(advisoryCounts(cve).confirmed, 0);
    assert.equal(advisoryCounts(cve).candidate, 2);
    assert.ok(advisoryRows(cve, "candidates").every((r) => r["basis"] === "candidate"));
    assert.ok(advisoryRows(cve, "candidates").some((r) => r["component"] === "angularjs" && r["cve"] === "CVE-2020-7676"));
    assert.equal(kev.scoreable, false);
    assert.equal(kev.status, "review");
    assert.match(kev.observedValue, /CVE 候補 2件/);
    // Contrast: the same version via a served-file content method is the confirmed tier.
    const [confirmed] = pathBPair([{ name: "jquery", version: "2.9.0", method: "filecontent" }]);
    assert.equal(advisoryCounts(confirmed).confirmed, 1);
    assert.equal(advisoryCounts(confirmed).candidate, 0);
});
test("Path B distributor and excluded versions keep existing indeterminate/excluded semantics", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const forVersion = (version) => collectAssetLibraryCandidates({
        fetchResult: fetchResult(),
        analyses: [analysisFor(url, "script", jqueryAnalysis(version))],
    });
    const [distCve, distKev] = pathBPair(forVersion("1.12.4-wp"));
    assert.equal(distCve.status, "unverified");
    assert.equal(advisoryCounts(distCve).candidate, 0);
    assert.equal(advisoryCounts(distCve).indeterminate, 1);
    assert.equal(distKev.status, "unconfirmed");
    const [excludedCve] = pathBPair(forVersion("2.0.0"));
    assert.equal(excludedCve.status, "unverified");
    assert.deepEqual(excludedCve.candidates, []);
    assert.deepEqual(advisoryRows(excludedCve, "excluded").map((r) => r["version"]), ["2.0.0"]);
});
test("integration: real fetch pipeline feeds Path B candidates; truncated pipeline feeds none", async () => {
    const body = "/*! jQuery v2.9.0 */\nconsole.log(1);";
    const fetched = await fetchSameOriginAssets({
        pageUrl: `${PAGE_ORIGIN}/page`,
        assets: [{ url: "/assets/app.js", kind: "script" }],
        reader: () => Promise.resolve({ status: 200, bodyText: body }),
    });
    const candidates = collectAssetLibraryCandidates({ fetchResult: fetched, analyses: analyzeFetchedAssets(fetched) });
    assert.deepEqual(candidates, [{ name: "jquery", version: "2.9.0", method: ASSET_LIBRARY_CANDIDATE_METHOD }]);
    const [cve] = pathBPair(candidates);
    assert.equal(advisoryCounts(cve).candidate, 1);
    assert.equal(advisoryCounts(cve).confirmed, 0);
    const truncatedFetched = await fetchSameOriginAssets({
        pageUrl: `${PAGE_ORIGIN}/page`,
        assets: [{ url: "/assets/app.js", kind: "script" }],
        reader: () => Promise.resolve({ status: 200, bodyText: body, truncated: true }),
    });
    assert.equal(mustItemAt(truncatedFetched.fetched, 0).ok, false);
    assert.deepEqual(collectAssetLibraryCandidates({ fetchResult: truncatedFetched, analyses: analyzeFetchedAssets(truncatedFetched) }), []);
});
// --- AB3 review: fail-closed gates + common-word alias removal ---
test("Path B candidates fail closed on confidence whitelist, omitted truncated, and non-array libraries (AB3)", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const withLib = (lib, fetchedOver = {}) => collectAssetLibraryCandidates({
        fetchResult: fetchResult({ fetched: [fetchedAsset({ url, ...fetchedOver })] }),
        analyses: [
            analysisFor(url, "script", jsAnalysisFromUnknown({
                libraries: [lib],
                externalReferences: [],
                externalOrigins: [],
                securityCandidates: [],
                secretCandidates: [],
            })),
        ],
    });
    const base = { name: "jquery", version: "2.9.0", evidence: [] };
    // Whitelist high/medium only: caps/unknown/missing confidence supplies nothing.
    for (const confidence of ["LOW", "candidate", "", undefined]) {
        const lib = confidence === undefined ? { ...base } : { ...base, confidence };
        assert.deepEqual(withLib(lib), [], `confidence=${String(confidence)}`);
    }
    for (const confidence of ["medium", "high"]) {
        assert.equal(withLib({ ...base, confidence }).length, 1, `confidence=${confidence}`);
    }
    // truncated must be explicitly false; omitted supplies nothing.
    const omittedRecord = {};
    Object.assign(omittedRecord, fetchedAsset({ url }));
    delete omittedRecord["truncated"];
    assert.deepEqual(collectAssetLibraryCandidates({
        fetchResult: fetchResult({ fetched: [assetFetchResultFromUnknown(omittedRecord)] }),
        analyses: [analysisFor(url, "script", jsAnalysis({ libraries: [{ ...base, confidence: "high" }] }))],
    }), []);
    // Non-array js.libraries is skipped without throwing.
    for (const libraries of [null, undefined, {}, "nope", 42]) {
        assert.deepEqual(collectAssetLibraryCandidates({
            fetchResult: fetchResult({ fetched: [fetchedAsset({ url })] }),
            analyses: [
                analysisFor(url, "script", jsAnalysisFromUnknown({
                    libraries,
                    externalReferences: [],
                    externalOrigins: [],
                    securityCandidates: [],
                    secretCandidates: [],
                })),
            ],
        }), [], `libraries=${JSON.stringify(libraries)}`);
    }
    // A null entry inside an array is skipped; valid siblings still count.
    assert.deepEqual(collectAssetLibraryCandidates({
        fetchResult: fetchResult({ fetched: [fetchedAsset({ url })] }),
        analyses: [
            analysisFor(url, "script", jsAnalysisFromUnknown({
                libraries: [null, { ...base, confidence: "high" }],
                externalReferences: [],
                externalOrigins: [],
                securityCandidates: [],
                secretCandidates: [],
            })),
        ],
    }).map((c) => c.name), ["jquery"]);
});
test("Path B candidates do not alias common-word names three/moment/prototype (AB3 precision review)", () => {
    const url = `${PAGE_ORIGIN}/assets/app.js`;
    const collectNames = (name) => collectAssetLibraryCandidates({
        fetchResult: fetchResult({ fetched: [fetchedAsset({ url })] }),
        analyses: [analysisFor(url, "script", jsAnalysis({
                libraries: [{ name, version: "0.42.0", confidence: "high", evidence: [] }],
            }))],
    }).map((c) => c.name);
    assert.ok(!collectNames("three").includes("threejs"));
    assert.ok(!collectNames("moment").includes("moment.js"));
    assert.ok(!collectNames("prototype").includes("prototypejs"));
    // Kept aliases still map.
    assert.deepEqual(collectNames("angular"), ["angularjs"]);
});
test("innocent three-0.42.0.js filename yields no threejs CVE candidate; legit jquery filename still candidates (AB3)", async () => {
    const pipeline = async (assetUrl, bodyText) => {
        const fetched = await fetchSameOriginAssets({
            pageUrl: `${PAGE_ORIGIN}/page`,
            assets: [{ url: assetUrl, kind: "script" }],
            reader: () => Promise.resolve({ status: 200, bodyText }),
        });
        return collectAssetLibraryCandidates({ fetchResult: fetched, analyses: analyzeFetchedAssets(fetched) });
    };
    const threeSnap = projectRetireRepository({
        threejs: {
            vulnerabilities: [{ below: "1.0.0", identifiers: { CVE: ["CVE-0000-0001"] } }],
            extractors: { filename: ["three-(§§version§§)(\\.min)?\\.js"] },
        },
    }, PATH_B_SOURCE, "d".repeat(64), "2026-12-11T00:00:00Z");
    const threeCands = await pipeline("/assets/three-0.42.0.js", "var chartScale = 3;");
    assert.ok(!threeCands.some((c) => c.name === "threejs"), JSON.stringify(threeCands));
    const [threeCve] = inspectAdvisoryChecks(threeCands, threeSnap, PATH_B_KEV, { now: PATH_B_NOW });
    assert.equal(advisoryCounts(threeCve).candidate, 0);
    assert.equal(advisoryCounts(threeCve).confirmed, 0);
    // TODO comment mentioning three supplies no versioned candidate.
    const todoCands = await pipeline("/assets/app.js", "// TODO: migrate off three.js someday\nvar x = 1;");
    assert.deepEqual(todoCands, []);
    // Legit versioned jQuery filename still candidates.
    const jqueryCands = await pipeline("/assets/jquery-3.7.1.min.js", "var x = 1;");
    assert.deepEqual(jqueryCands, [{ name: "jquery", version: "3.7.1", method: ASSET_LIBRARY_CANDIDATE_METHOD }]);
});
