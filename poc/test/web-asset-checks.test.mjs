import { test } from "node:test";
import assert from "node:assert/strict";

import { fetchSameOriginAssets } from "../src/web-assets.mjs";
import {
  ASSET_DANGEROUS_API_CHECK_ID,
  ASSET_EXTERNAL_CHECK_ID,
  ASSET_LIBRARY_CHECK_ID,
  ASSET_MASKING_CHECK_ID,
  analyzeFetchedAssets,
  buildWebAssetChecks,
  buildWebAssetChecksFromFetch,
} from "../src/web-asset-checks.mjs";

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
    error: null,
    skipReason: null,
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

function analysisFor(url, kind, js, css = null) {
  return { url, kind, js, css };
}

function byId(checks, id) {
  return checks.find((c) => c.id === id);
}

function assertAllScoreableFalse(checks) {
  assert.ok(checks.length > 0);
  for (const check of checks) assert.equal(check.scoreable, false, check.id);
}

test("library check keeps only libraries with an explicit version", () => {
  const url = `${PAGE_ORIGIN}/assets/app.js`;
  const checks = buildWebAssetChecks({
    fetchResult: fetchResult(),
    analyses: [
      analysisFor(
        url,
        "script",
        jsAnalysis({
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
        }),
      ),
    ],
  });
  assertAllScoreableFalse(checks);
  const lib = byId(checks, ASSET_LIBRARY_CHECK_ID);
  assert.equal(lib.category, "js");
  assert.equal(lib.status, "observed");
  assert.equal(lib.detections.length, 1);
  assert.equal(lib.detections[0].name, "jquery");
  assert.equal(lib.detections[0].version, "3.7.1");
  assert.match(lib.observedValue, /版表記なしの候補 1 件は確定版として扱いません/);
  // 版なし候補の名前を確定版として列挙しない。
  assert.ok(!lib.detections.some((d) => d.name === "vue"));
});

test("library check is unverified when no explicit version exists", () => {
  const url = `${PAGE_ORIGIN}/assets/app.js`;
  const checks = buildWebAssetChecks({
    fetchResult: fetchResult(),
    analyses: [
      analysisFor(
        url,
        "script",
        jsAnalysis({
          libraries: [
            { name: "lodash", version: null, confidence: "medium", evidence: [] },
          ],
        }),
      ),
    ],
  });
  const lib = byId(checks, ASSET_LIBRARY_CHECK_ID);
  assert.equal(lib.status, "unverified");
  assert.deepEqual(lib.detections, []);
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
      analysisFor(
        jsUrl,
        "script",
        jsAnalysis({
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
        }),
      ),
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
  const ext = byId(checks, ASSET_EXTERNAL_CHECK_ID);
  assert.equal(ext.category, "external");
  assert.equal(ext.status, "observed");
  const origins = ext.detections.map((d) => d.origin);
  assert.ok(origins.includes("https://cdn.example.net"));
  assert.ok(origins.includes("https://api.example.org"));
  assert.ok(origins.includes("https://fonts.example.com"));
  assert.equal(ext.detections.length, 3);
  // クエリの秘密らしき値は所見に転記しない（オリジン／ホストまで）。
  assert.ok(!JSON.stringify(ext).includes("should-not-appear"));
});

test("dangerous API check is a candidate only, never a confirmed vulnerability", () => {
  const url = `${PAGE_ORIGIN}/assets/app.js`;
  const checks = buildWebAssetChecks({
    fetchResult: fetchResult(),
    analyses: [
      analysisFor(
        url,
        "script",
        jsAnalysis({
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
        }),
      ),
    ],
  });
  assertAllScoreableFalse(checks);
  const danger = byId(checks, ASSET_DANGEROUS_API_CHECK_ID);
  assert.equal(danger.category, "js");
  assert.equal(danger.status, "review");
  assert.notEqual(danger.status, "observed");
  assert.equal(danger.confirmedVulnerability, false);
  assert.equal(danger.candidateOnly, true);
  assert.equal(danger.detections.length, 1);
  assert.equal(danger.detections[0].confirmedVulnerability, false);
  assert.match(danger.evidence, /断定できません/);
  assert.match(danger.observedValue, /確定脆弱性ではありません/);
  // 深刻度・CVE 等の確定情報を持たない。
  assert.equal(danger.severity, undefined);
  assert.equal(danger.cveId, undefined);
});

test("dangerous API check is observed with zero candidates in analyzed JS", () => {
  const url = `${PAGE_ORIGIN}/assets/app.js`;
  const checks = buildWebAssetChecks({
    fetchResult: fetchResult(),
    analyses: [analysisFor(url, "script", jsAnalysis())],
  });
  const danger = byId(checks, ASSET_DANGEROUS_API_CHECK_ID);
  assert.equal(danger.status, "observed");
  assert.deepEqual(danger.detections, []);
  assert.equal(danger.confirmedVulnerability, false);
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
      analysisFor(
        url,
        "script",
        jsAnalysis({
          secretCandidates: [
            { kind: "secret-assignment", key: "apiKey", line: 1, maskedValue: "********[len=20]" },
          ],
        }),
      ),
    ],
  });
  assertAllScoreableFalse(checks);
  const masking = byId(checks, ASSET_MASKING_CHECK_ID);
  assert.ok(masking);
  assert.equal(masking.category, "other");
  assert.equal(masking.status, "review");
  assert.equal(masking.detections.length, 1);
  assert.equal(masking.detections[0].maskedValue, "********[len=20]");
  assert.match(masking.observedValue, /2 件マスク/);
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
  assert.equal(byId(checks, ASSET_LIBRARY_CHECK_ID).status, "not-applicable");
  assert.equal(byId(checks, ASSET_DANGEROUS_API_CHECK_ID).status, "not-applicable");
  assert.equal(byId(checks, ASSET_EXTERNAL_CHECK_ID).status, "observed");
});

test("empty fetch result yields unverified checks and no masking notice", () => {
  const checks = buildWebAssetChecks({
    fetchResult: fetchResult({ fetched: [], totalBytes: 0 }),
    analyses: [],
  });
  assertAllScoreableFalse(checks);
  assert.equal(byId(checks, ASSET_LIBRARY_CHECK_ID).status, "unverified");
  assert.equal(byId(checks, ASSET_EXTERNAL_CHECK_ID).status, "unverified");
  assert.equal(byId(checks, ASSET_DANGEROUS_API_CHECK_ID).status, "unverified");
  assert.equal(byId(checks, ASSET_MASKING_CHECK_ID), undefined);
});

test("invalid input is rejected", () => {
  assert.throws(() => buildWebAssetChecks(null), TypeError);
  assert.throws(() => buildWebAssetChecks({ fetchResult: fetchResult() }), TypeError);
  assert.throws(() => analyzeFetchedAssets(null), TypeError);
});

test("analyzeFetchedAssets skips assets without masked text", () => {
  const analyses = analyzeFetchedAssets(
    fetchResult({
      fetched: [
        fetchedAsset({ ok: false, maskedText: null, error: "http-404" }),
        fetchedAsset({ url: `${PAGE_ORIGIN}/assets/ok.js` }),
      ],
    }),
  );
  assert.equal(analyses[0].js, null);
  assert.equal(analyses[0].css, null);
  assert.ok(analyses[1].js !== null);
});

test("integration: real fetch + analysis feeds buildWebAssetChecksFromFetch", async () => {
  const plainSecret = "integrationplainsecret42";
  const body = [
    "/*! jQuery v3.7.1 | (c) JS Foundation | jquery.org/license */",
    `const apiKey = "${plainSecret}";`,
    "eval(window.name);",
    'const cdn = "https://cdn.example.com/lib.js";',
  ].join("\n");
  const reader = async () => ({ status: 200, bodyText: body });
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

  const lib = byId(checks, ASSET_LIBRARY_CHECK_ID);
  assert.equal(lib.status, "observed");
  assert.equal(lib.detections.length, 1);
  assert.equal(lib.detections[0].name, "jquery");
  assert.equal(lib.detections[0].version, "3.7.1");

  const danger = byId(checks, ASSET_DANGEROUS_API_CHECK_ID);
  assert.equal(danger.status, "review");
  assert.equal(danger.confirmedVulnerability, false);
  assert.ok(danger.detections.some((d) => d.kind === "eval"));

  const ext = byId(checks, ASSET_EXTERNAL_CHECK_ID);
  const origins = ext.detections.map((d) => d.origin);
  assert.ok(origins.includes("https://cdn.example.com"));
  assert.ok(origins.includes("https://other.example.net"));

  const masking = byId(checks, ASSET_MASKING_CHECK_ID);
  assert.ok(masking);
  assert.equal(masking.status, "review");

  // 平文の秘密はどの所見にも現れない。
  assert.ok(!JSON.stringify(checks).includes(plainSecret));
});

test("integration: unterminated secret on eval line stays out of checks", async () => {
  const canary = "unterminatedCanaryValue42";
  const body = `eval(password = "${canary}`;
  const reader = async () => ({ status: 200, bodyText: body });
  const fetched = await fetchSameOriginAssets({
    pageUrl: `${PAGE_ORIGIN}/page`,
    assets: [{ url: "/assets/app.js", kind: "script" }],
    reader,
  });
  const checks = buildWebAssetChecksFromFetch(fetched);
  assert.ok(!JSON.stringify(checks).includes(canary));
  const danger = byId(checks, ASSET_DANGEROUS_API_CHECK_ID);
  assert.ok(danger.detections.some((d) => d.kind === "eval"));
  for (const detection of danger.detections) {
    assert.ok(!detection.snippet.includes(canary), detection.snippet);
  }
  const masking = byId(checks, ASSET_MASKING_CHECK_ID);
  assert.ok(masking, "masking check must appear for fail-closed mask");
  assert.equal(masking.status, "review");
});



