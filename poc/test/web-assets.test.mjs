import { test } from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_TIMEOUT_MS, MAX_ASSET_BYTES, MAX_SCRIPT_COUNT, MAX_STYLESHEET_COUNT, MAX_TOTAL_BYTES, fetchSameOriginAssets, maskSecrets, } from "../src/web-assets.mjs";
const PAGE = "https://example.test/page/index.html";
function isAssetReaderResult(value) {
    return typeof value === "object" && value !== null;
}
function recordingReader(handler) {
    const calls = [];
    const reader = async (request) => {
        calls.push(request);
        const result = await handler(request);
        if (isAssetReaderResult(result)) {
            return result;
        }
        // null 等の不正な戻り値は、実装側が invalid-reader-result と判定する
        // 形 (非整数 status) のまま返す。
        return { status: Number.NaN, bodyText: "" };
    };
    return { reader, calls };
}
function isFetchOptions(value) {
    return typeof value === "object" && value !== null;
}
/**
 * 実行時検証の対象である不正な options を unknown 経由で渡す境界。
 * 検証自体は fetchSameOriginAssets 側が行う。
 */
function fetchOptions(value) {
    if (!isFetchOptions(value)) {
        throw new TypeError("test helper: options must be an object");
    }
    return value;
}
function requiredValue(value, label) {
    if (value === undefined) {
        throw new Error(label);
    }
    return value;
}
function requiredAt(items, index) {
    return requiredValue(items[index], `test helper: index ${String(index)} out of range`);
}
test("same-origin JS/CSS fetched via reader, redirect forbidden, limits passed", async () => {
    const { reader, calls } = recordingReader((req) => ({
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
    assert.equal(requiredAt(result.fetched, 0).url, "https://example.test/assets/app.js");
    assert.equal(requiredAt(result.fetched, 1).url, "https://example.test/page/style.css");
    assert.equal(calls.length, 2);
    for (const call of calls) {
        assert.equal(call.redirect, "error");
        assert.equal(call.maxBytes, MAX_ASSET_BYTES);
        assert.equal(call.timeoutMs, DEFAULT_TIMEOUT_MS);
        assert.equal(call.origin, "https://example.test");
    }
    assert.equal(result.external.length, 0);
});
test("signal aborted during first fetch stops iteration with no further reader calls", async () => {
    const controller = new AbortController();
    const { reader, calls } = recordingReader(() => {
        controller.abort();
        return { status: 200, bodyText: "console.log(1);" };
    });
    const result = await fetchSameOriginAssets({
        pageUrl: PAGE,
        assets: [
            { url: "/a.js", kind: "script" },
            { url: "/b.js", kind: "script" },
            { url: "/c.css", kind: "stylesheet" },
        ],
        reader,
        signal: controller.signal,
    });
    assert.equal(calls.length, 1);
    assert.equal(result.fetched.length, 1);
    assert.ok(requiredAt(result.fetched, 0).ok);
});
test("pre-aborted signal fetches nothing", async () => {
    const controller = new AbortController();
    controller.abort();
    const { reader, calls } = recordingReader(() => ({ status: 200, bodyText: "x" }));
    const result = await fetchSameOriginAssets({
        pageUrl: PAGE,
        assets: [{ url: "/a.js", kind: "script" }],
        reader,
        signal: controller.signal,
    });
    assert.equal(calls.length, 0);
    assert.equal(result.fetched.length, 0);
});
test("external origins are not fetched, reference only", async () => {
    const { reader, calls } = recordingReader(() => ({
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
    assert.equal(requiredAt(calls, 0).url, "https://example.test/local.js");
    assert.equal(result.fetched.length, 1);
    assert.equal(result.external.length, 3);
    assert.equal(requiredAt(result.external, 0).url, "https://cdn.example.net/lib.js");
    assert.equal(requiredAt(result.external, 0).reason, "cross-origin");
    assert.equal(requiredAt(result.external, 1).url, "https://cdn.example.net/proto.css");
});
test("count limits: 10 scripts and 10 stylesheets, extras skipped", async () => {
    const { reader, calls } = recordingReader(() => ({
        status: 200,
        bodyText: "x",
    }));
    const assets = [
        ...Array.from({ length: MAX_SCRIPT_COUNT + 2 }, (_, i) => ({
            url: `/s${String(i)}.js`,
            kind: "script",
        })),
        ...Array.from({ length: MAX_STYLESHEET_COUNT + 1 }, (_, i) => ({
            url: `/c${String(i)}.css`,
            kind: "stylesheet",
        })),
    ];
    const result = await fetchSameOriginAssets({ pageUrl: PAGE, assets, reader });
    assert.equal(calls.filter((c) => c.kind === "script").length, MAX_SCRIPT_COUNT);
    assert.equal(calls.filter((c) => c.kind === "stylesheet").length, MAX_STYLESHEET_COUNT);
    const skipped = result.fetched.filter((a) => a.skipReason === "over-count-limit");
    assert.equal(skipped.length, 3);
    assert.ok(skipped.every((a) => !a.attempted && !a.ok && a.maskedText === null));
});
test("per-asset 512KB limit discards oversized body and continues", async () => {
    const big = "a".repeat(MAX_ASSET_BYTES + 1);
    const { reader } = recordingReader((req) => req.url.endsWith("big.js")
        ? { status: 200, bodyText: big }
        : { status: 200, bodyText: "ok" });
    const result = await fetchSameOriginAssets({
        pageUrl: PAGE,
        assets: [
            { url: "/big.js", kind: "script" },
            { url: "/small.js", kind: "script" },
        ],
        reader,
    });
    assert.equal(requiredAt(result.fetched, 0).ok, false);
    assert.equal(requiredAt(result.fetched, 0).error, "asset-too-large");
    assert.equal(requiredAt(result.fetched, 0).maskedText, null);
    assert.equal(requiredAt(result.fetched, 0).sizeBytes, MAX_ASSET_BYTES + 1);
    assert.equal(requiredAt(result.fetched, 1).ok, true);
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
    const { reader, calls } = recordingReader((req) => ({
        status: 200,
        bodyText: "a".repeat(sizes[req.url] ?? 0),
    }));
    const assets = Object.keys(sizes).map((url) => ({
        url: new URL(url).pathname,
        kind: "script",
    }));
    const result = await fetchSameOriginAssets({ pageUrl: PAGE, assets, reader });
    const byUrl = new Map(result.fetched.map((a) => [a.url, a]));
    assert.equal(requiredValue(byUrl.get("https://example.test/d.js"), "missing d.js").ok, true);
    // a+b+c+d = 1,936,? bytes < 2MB; e would exceed total -> discarded after fetch
    assert.equal(requiredValue(byUrl.get("https://example.test/e.js"), "missing e.js").ok, false);
    assert.equal(requiredValue(byUrl.get("https://example.test/e.js"), "missing e.js").error, "over-total-limit");
    assert.equal(requiredValue(byUrl.get("https://example.test/e.js"), "missing e.js").maskedText, null);
    // f is small enough to still fit after e was discarded
    assert.equal(requiredValue(byUrl.get("https://example.test/f.js"), "missing f.js").ok, true);
    assert.ok(result.totalBytes <= MAX_TOTAL_BYTES);
    assert.equal(calls.length, 6);
});
test("total limit reached exactly: further assets skipped without fetch", async () => {
    const { reader, calls } = recordingReader(() => ({
        status: 200,
        bodyText: "a".repeat(MAX_ASSET_BYTES),
    }));
    const assets = Array.from({ length: 6 }, (_, i) => ({
        url: `/t${String(i)}.js`,
        kind: "script",
    }));
    const result = await fetchSameOriginAssets({ pageUrl: PAGE, assets, reader });
    assert.equal(result.totalBytes, MAX_TOTAL_BYTES);
    assert.equal(calls.length, 4);
    const last = requiredAt(result.fetched, result.fetched.length - 1);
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
    assert.ok(masked.maskedCount >= 7, `count=${String(masked.maskedCount)}`);
    assert.ok(masked.maskedText.includes("[MASKED]"));
    const { reader } = recordingReader(() => ({
        status: 200,
        bodyText: secretBody,
    }));
    const result = await fetchSameOriginAssets({
        pageUrl: PAGE,
        assets: [{ url: "/app.js", kind: "script" }],
        reader,
    });
    const firstFetched = requiredAt(result.fetched, 0);
    assert.equal(firstFetched.ok, true);
    const firstMaskedText = firstFetched.maskedText;
    assert.ok(firstMaskedText !== null);
    assert.ok(!firstMaskedText.includes("hunter2secret"));
    assert.equal(firstFetched.maskedCount, masked.maskedCount);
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
test("masking: AWS key mask broadening covers canon 19c / 20c / 21c and ASIA, uppercase only (AK159)", () => {
    const canon19 = "AKIA" + "IOSODNN7EXAMPLE"; // AWS doc example, 19 chars
    const akia20 = "AKIA" + "1B2C3D4E5F6A7B8C";
    const akia21 = "AKIA" + "1B2C3D4E5F6A7B8C9";
    const asia20 = "ASIA" + "1234567890ABCDEF";
    for (const token of [canon19, akia20, akia21, asia20]) {
        const masked = maskSecrets(`prefix ${token} suffix`);
        assert.equal(masked.maskedCount, 1, token);
        assert.ok(!masked.maskedText.includes(token), masked.maskedText);
        assert.ok(masked.maskedText.includes("[MASKED]"), masked.maskedText);
    }
    // Uppercase-only: lowercase forms stay untouched bare.
    const lower = "akia" + "IOSODNN7EXAMPLE1";
    const lowerMasked = maskSecrets(`prefix ${lower} suffix`);
    assert.equal(lowerMasked.maskedCount, 0);
    assert.equal(lowerMasked.maskedText, `prefix ${lower} suffix`);
});
test("masking: SHA-1 / MD5 / UUID bare negatives stay untouched (AK159)", () => {
    const negatives = [
        "da39a3ee5e6b4b0d3255bfef95601890afd80709", // SHA-1 lower hex
        "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709", // SHA-1 upper hex
        "d41d8cd98f00b204e9800998ecf8427e", // MD5 hex
        "550e8400-e29b-41d4-a716-446655440000", // UUID
    ];
    for (const token of negatives) {
        const input = `prefix ${token} suffix`;
        const masked = maskSecrets(input);
        assert.equal(masked.maskedCount, 0, token);
        assert.equal(masked.maskedText, input, token);
    }
});
test("masking: natural-word ASIAN FP residual is mask-only over-masking (AK159)", () => {
    // ASIA+16 exact also matches this 20-char English word: over-masking in the
    // safe direction, confined to mask layers (reporting stays exact-20 AKIA).
    const word20 = "ASIANMARKETINDEXES12";
    const masked = maskSecrets(`prefix ${word20} suffix`);
    assert.equal(masked.maskedCount, 1);
    assert.ok(!masked.maskedText.includes(word20), masked.maskedText);
    // The 19-char form does not match ASIA{16}, so it stays untouched.
    const word19 = "ASIANMARKETINDEXES1";
    const masked19 = maskSecrets(`prefix ${word19} suffix`);
    assert.equal(masked19.maskedCount, 0);
    assert.equal(masked19.maskedText, `prefix ${word19} suffix`);
});
test("masking: access_key assignments masked via SECRET_KEYWORD access[_-]?key (AK159)", () => {
    const canary = "canaryGenericValue99";
    for (const input of [
        `aws_access_key_id = "${canary}";`,
        `access_key = "${canary}";`,
        `accessKey: "${canary}"`,
    ]) {
        const masked = maskSecrets(input);
        assert.ok(masked.maskedCount >= 1, input);
        assert.ok(!masked.maskedText.includes(canary), masked.maskedText);
    }
});
test("masking: triple-encoded separator/eq/userinfo masked, quadruple stays out of scope (AK263)", () => {
    const maskedCases = [
        ["https://h.test/?token%25253DTRIPLEEQ263", "TRIPLEEQ263"],
        ["https://h.test/?a=1%252526token%25253DTRIPLESEP263", "TRIPLESEP263"],
        ["https://h.test/?a=1%252526%252574oken%25253DTRIPLEALL263", "TRIPLEALL263"],
        ["prefix token%25253DBARETRIPLEEQ263 suffix", "BARETRIPLEEQ263"],
    ];
    for (const [input, canary] of maskedCases) {
        const masked = maskSecrets(input);
        assert.ok(!masked.maskedText.includes(canary), `${input} => ${masked.maskedText}`);
        assert.ok(masked.maskedCount >= 1, `${input} count=${String(masked.maskedCount)}`);
    }
    const tripleUi = maskSecrets("https://user:TRIPLEUI263%252540h.test/");
    assert.ok(!tripleUi.maskedText.includes("TRIPLEUI263"), tripleUi.maskedText);
    assert.ok(tripleUi.maskedText.includes("[MASKED]@h.test"), tripleUi.maskedText);
    // Benign triple-encoded forms stay byte-identical.
    for (const input of [
        "https://h.test/?a=1%252526doc%25253DCVE-2024-1234",
        "https://h.test/?%252564oc=keepTriple263&x=2",
        "https://h.test/path?mail=user%252540example.test",
        "prefix doc%25253DkeepBareEq263 suffix",
    ]) {
        const masked = maskSecrets(input);
        assert.equal(masked.maskedCount, 0, `${input} => ${masked.maskedText}`);
        assert.equal(masked.maskedText, input);
    }
    // Quadruple encoding remains the documented out-of-scope boundary (3-round cap).
    for (const input of [
        "https://h.test/?token%2525253DQUADEQ263",
        "https://h.test/?a=1%25252526token%2525253DQUADSEP263",
        "https://user:QUADUI263%25252540h.test/",
        "https://h.test/?%25252574oken=QUADNAME263",
    ]) {
        const masked = maskSecrets(input);
        assert.equal(masked.maskedCount, 0, `${input} => ${masked.maskedText}`);
        assert.equal(masked.maskedText, input);
    }
});
test("masking: double-encoded param names/separators masked, benign forms unchanged (AK228)", () => {
    const maskedCases = [
        ["https://h.test/?%2574oken=DBLNAME228", "DBLNAME228"],
        ["https://h.test/?%2574oken%253DDBLEQ228", "DBLEQ228"],
        ["https://h.test/?a=1%2526token%253DDBLSEP228", "DBLSEP228"],
        ["https://h.test/?a=1%2526%2574oken%253DDBLSEP2228", "DBLSEP2228"],
        ["https://h.test/?%2526token%253DDBLSEP3228", "DBLSEP3228"],
        ["prefix %74oken=BARESGL228 suffix", "BARESGL228"],
        ["prefix %2574oken=BAREDBL228 suffix", "BAREDBL228"],
        ["%2526token%253DINTERM30228", "INTERM30228"],
    ];
    for (const [input, canary] of maskedCases) {
        const masked = maskSecrets(input);
        assert.ok(!masked.maskedText.includes(canary), `${input} => ${masked.maskedText}`);
        assert.ok(masked.maskedCount >= 1, `${input} count=${String(masked.maskedCount)}`);
    }
    // Single-encoded regressions (AK177 shapes) stay masked.
    assert.equal(maskSecrets("https://h.test/?%74oken=SGLNAME228").maskedText, "https://h.test/?%74oken=[MASKED]");
    const singleSep = maskSecrets("https://h.test/?a=1%26token%3DSGLSEP228");
    assert.ok(!singleSep.maskedText.includes("SGLSEP228"), singleSep.maskedText);
    // Benign double/single-encoded non-secret params stay byte-identical.
    for (const input of [
        "https://h.test/?%2564oc=keepDoc228&x=2",
        "https://h.test/?a=1%2526doc%253DCVE-2024-1234",
        "prefix %64oc=keepBare228 suffix",
        "prefix %2564oc=keepBare2228 suffix",
    ]) {
        const masked = maskSecrets(input);
        assert.equal(masked.maskedCount, 0, `${input} => ${masked.maskedText}`);
        assert.equal(masked.maskedText, input);
    }
});
test("masking: encoded-@ userinfo password masked (%2540/%40, AK228)", () => {
    const encodedAtCases = [
        ["https://user:USERPASS2540@h.test/", "USERPASS2540"], // literal-@ regression shape
        ["https://user:USERPASS40%40h.test/", "USERPASS40"],
        ["https://user:USERPASS2540%2540h.test/", "USERPASS2540"],
    ];
    for (const [input, canary] of encodedAtCases) {
        const masked = maskSecrets(input);
        assert.ok(!masked.maskedText.includes(canary), `${input} => ${masked.maskedText}`);
        assert.ok(masked.maskedText.includes("[MASKED]@h.test"), masked.maskedText);
    }
    const benign = "https://h.test/path?mail=user%40example.test";
    const benignMasked = maskSecrets(benign);
    assert.equal(benignMasked.maskedText, benign);
});
test("masking: keyword-dense separator-free input completes in linear time", () => {
    for (const size of [100_000, 512_000]) {
        const input = "token".repeat(Math.ceil(size / 5)).slice(0, size);
        const start = performance.now();
        const masked = maskSecrets(input);
        const elapsedMs = performance.now() - start;
        assert.ok(elapsedMs < 1000, `size=${String(size)} elapsed=${String(elapsedMs)}ms`);
        assert.equal(masked.maskedCount, 0);
        assert.equal(masked.maskedText, input);
    }
});
test("masking: unterminated backtick value is masked to EOF and completes quickly", () => {
    const input = "const token = `" + "a".repeat(190_000);
    const start = performance.now();
    const masked = maskSecrets(input);
    const elapsedMs = performance.now() - start;
    assert.ok(elapsedMs < 1000, `elapsed=${String(elapsedMs)}ms`);
    assert.equal(masked.maskedCount, 1);
    assert.equal(masked.maskedText, "const token = `[MASKED]`");
});
test("masking: unterminated quoted values at EOF are masked for every quote kind", () => {
    for (const quote of ['"', "'", "`"]) {
        const canary = `eofCanary${String(quote === '"' ? 1 : quote === "'" ? 2 : 3)}Value`;
        const masked = maskSecrets(`const password = ${quote}${canary}`);
        assert.equal(masked.maskedCount, 1, `quote=${quote}`);
        assert.equal(masked.maskedText, `const password = ${quote}[MASKED]${quote}`);
        assert.ok(!masked.maskedText.includes(canary));
    }
});
test("masking: quoted passphrases containing separators are masked whole", () => {
    const masked = maskSecrets('const password = "word word secret99"; const token = "a,b;c(d) secret88";');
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
        assert.equal(masked.maskedCount, 1, `size=${String(size)}`);
        assert.ok(!masked.maskedText.includes("x".repeat(size)));
        if (size <= 1024) {
            assert.ok(masked.maskedText.includes('";TAIL'), `size=${String(size)}`);
        }
        else {
            assert.ok(!masked.maskedText.includes("TAIL"), `size=${String(size)}`);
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
    const input = "const password = `canaryLine1Value\ncanaryLine2Value\ncanaryLine3Value";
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
    assert.ok(masked.maskedCount >= 1, `count=${String(masked.maskedCount)}`);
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
    assert.ok(elapsedMs < 1000, `elapsed=${String(elapsedMs)}ms`);
    // Fail-closed: first BEGIN masks to EOF exactly once (still linear).
    assert.equal(masked.maskedCount, 1);
    assert.equal(masked.maskedText, "[MASKED]");
    assert.ok(!masked.maskedText.includes("BEGIN PRIVATE KEY"));
});
test("masking: dense bare BEGIN tokens without PRIVATE KEY complete in linear time (AK291)", () => {
    const inputs = [
        "BEGIN ".repeat(20_000),
        "BEGIN FOO ".repeat(10_000),
        "BEGIN PRIVATE ".repeat(10_000),
        "begin ".repeat(20_000),
        "BEGIN".repeat(20_000),
        "ABCDEFGHIJ".repeat(10_000),
    ];
    for (const input of inputs) {
        const start = performance.now();
        const masked = maskSecrets(input);
        const elapsedMs = performance.now() - start;
        assert.ok(elapsedMs < 1000, `elapsed=${String(elapsedMs)}ms len=${String(input.length)}`);
        assert.equal(masked.maskedText, input);
        assert.equal(masked.maskedCount, 0, input.slice(0, 40));
    }
    // Dense bare END tokens after a real BEGIN header: the END search must
    // stay linear too and still fail closed to EOF.
    const dangling = "-----BEGIN PRIVATE KEY-----" + "END ".repeat(20_000) + "dangleCanary291";
    const dStart = performance.now();
    const dMasked = maskSecrets(dangling);
    assert.ok(performance.now() - dStart < 1000);
    assert.equal(dMasked.maskedText, "[MASKED]");
    assert.equal(dMasked.maskedCount, 1);
    // A long prefix-word chain still reaches the PRIVATE KEY label.
    const longPrefix = "BEGIN " + "FOO ".repeat(5_000) + "PRIVATE KEY\nlongPrefixCanary291";
    const lMasked = maskSecrets(longPrefix);
    assert.equal(lMasked.maskedText, "[MASKED]");
    assert.equal(lMasked.maskedCount, 1);
});
test("masking: dangling BEGIN does not poison the next private-key block", () => {
    // Entry-state primer: empty input drives exec to null, clearing any
    // lastIndex left by an earlier dangling-BEGIN call, so the sequence
    // below is deterministic regardless of preceding tests.
    maskSecrets("");
    const dangling = "-----BEGIN PRIVATE KEY----- dangling";
    const valid = "-----BEGIN PRIVATE KEY-----secret-----END PRIVATE KEY-----";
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
    const input = "-----BEGIN PRIVATE KEY-----termCanary1-----END PRIVATE KEY-----middle" +
        `-----BEGIN RSA PRIVATE KEY-----\ndangleCanary2`;
    const masked = maskSecrets(input);
    assert.ok(!masked.maskedText.includes("termCanary1"), masked.maskedText);
    assert.ok(!masked.maskedText.includes("dangleCanary2"), masked.maskedText);
    assert.equal(masked.maskedText, "[MASKED]middle[MASKED]");
    assert.equal(masked.maskedCount, 2);
});
test("masking: lowercase/mixed-case PEM headers mask like uppercase (case-insensitive)", () => {
    const canary = "lowerPemCanarySecret99";
    const lower = `before-----begin private key-----${canary}-----end private key-----after`;
    const maskedLower = maskSecrets(lower);
    assert.ok(!maskedLower.maskedText.includes(canary), maskedLower.maskedText);
    assert.equal(maskedLower.maskedText, "before[MASKED]after");
    assert.equal(maskedLower.maskedCount, 1);
    const mixedDangling = `before-----BeGiN RSA PrIvAtE KeY-----${canary}tail`;
    const maskedMixed = maskSecrets(mixedDangling);
    assert.ok(!maskedMixed.maskedText.includes(canary), maskedMixed.maskedText);
    assert.equal(maskedMixed.maskedText, "before[MASKED]");
    assert.equal(maskedMixed.maskedCount, 1);
    const start = performance.now();
    const repeated = maskSecrets("-----begin private key-----".repeat(20_000));
    assert.ok(performance.now() - start < 1000);
    assert.equal(repeated.maskedText, "[MASKED]");
    assert.equal(repeated.maskedCount, 1);
});
test("masking: prefixed session cookie names mask case-insensitively, xsid/sessiondata untouched (AK263)", () => {
    const canary = "prefixedSessionCanary263";
    for (const key of ["JSESSIONID", "PHPSESSID", "jsessionid", "phpsessid", "JSessionId", "PhpSessionId", "jSeSsIoNiD"]) {
        const bare = maskSecrets(`${key}=${canary}`);
        assert.ok(!bare.maskedText.includes(canary), `${key} bare: ${bare.maskedText}`);
        assert.equal(bare.maskedCount, 1, key);
        const url = maskSecrets(`https://example.test/?${key}=${canary}`);
        assert.ok(!url.maskedText.includes(canary), `${key} url: ${url.maskedText}`);
        const cookie = maskSecrets(`Cookie: ${key}=${canary}; Path=/; HttpOnly`);
        assert.ok(!cookie.maskedText.includes(canary), `${key} cookie: ${cookie.maskedText}`);
        const json = maskSecrets(`{"${key}":"${canary}"}`);
        assert.ok(!json.maskedText.includes(canary), `${key} json: ${json.maskedText}`);
    }
    // Percent-encoded prefixed name (%4A = J) is caught by the URL checker.
    const enc = maskSecrets(`https://example.test/?%4ASESSIONID=${canary}`);
    assert.ok(!enc.maskedText.includes(canary), enc.maskedText);
    // Benign whole-segment neighbours stay byte-identical (bare and URL).
    for (const benign of [`xsid=${canary}`, `sessiondata=${canary}`]) {
        const masked = maskSecrets(benign);
        assert.equal(masked.maskedText, benign);
        assert.equal(masked.maskedCount, 0, benign);
    }
    const mixedUrl = `https://example.test/?xsid=keepXsid263&JSESSIONID=${canary}`;
    const mixed = maskSecrets(mixedUrl);
    assert.ok(mixed.maskedText.includes("xsid=keepXsid263"), mixed.maskedText);
    assert.ok(!mixed.maskedText.includes(canary), mixed.maskedText);
});
test("masking: session cookie names mask as whole segments, xsid untouched", () => {
    const canary = "sessionCanaryValue99";
    for (const key of ["session", "sessionid", "session_id", "SESSIONID", "SessionId"]) {
        const bare = maskSecrets(`${key}=${canary}`);
        assert.ok(!bare.maskedText.includes(canary), `${key}: ${bare.maskedText}`);
        assert.equal(bare.maskedCount, 1, key);
        const url = maskSecrets(`https://example.test/?${key}=${canary}`);
        assert.ok(!url.maskedText.includes(canary), `${key} url: ${url.maskedText}`);
        const cookie = maskSecrets(`Cookie: ${key}=${canary}; Path=/; HttpOnly`);
        assert.ok(!cookie.maskedText.includes(canary), `${key} cookie: ${cookie.maskedText}`);
    }
    // sid stays masked as a whole segment; names merely containing sid or
    // starting with session stay untouched.
    assert.ok(!maskSecrets(`sid=${canary}`).maskedText.includes(canary));
    for (const benign of [`xsid=${canary}`, `sessiondata=${canary}`, 'const greeting = "hello there";']) {
        const masked = maskSecrets(benign);
        assert.equal(masked.maskedText, benign);
        assert.equal(masked.maskedCount, 0, benign);
    }
    const benignUrl = `https://example.test/?xsid=${canary}&sessiondata=${canary}`;
    const maskedUrl = maskSecrets(benignUrl);
    assert.equal(maskedUrl.maskedText, benignUrl);
    assert.equal(maskedUrl.maskedCount, 0);
});
test("masking: PEM header whitespace variants fail closed, benign PEM-like text unchanged (AK263)", () => {
    const canary = "pemWhitespaceCanary263";
    const variants = [
        `before-----BEGIN PRIVATE  KEY-----\n${canary}\n-----END PRIVATE  KEY-----after`,
        `before-----BEGIN PRIVATE\tKEY-----\n${canary}\n-----END PRIVATE\tKEY-----after`,
        `before-----BEGIN\nPRIVATE KEY-----\n${canary}\n-----END\nPRIVATE KEY-----after`,
        `before-----BEGIN PRIVATE\nKEY-----\n${canary}\n-----END PRIVATE\nKEY-----after`,
    ];
    for (const input of variants) {
        const masked = maskSecrets(input);
        assert.ok(!masked.maskedText.includes(canary), masked.maskedText);
        assert.ok(!masked.maskedText.includes("BEGIN"), masked.maskedText);
        assert.equal(masked.maskedText, "before[MASKED]after", masked.maskedText);
        assert.equal(masked.maskedCount, 1, input);
    }
    const dangling = `before\n-----BEGIN\nPRIVATE KEY-----\n${canary}\ntail`;
    assert.equal(maskSecrets(dangling).maskedText, "before\n[MASKED]");
    for (const benign of [
        "-----BEGIN CERTIFICATE-----\nMIIBfakecertdata\n-----END CERTIFICATE-----",
        "-----BEGIN\nCERTIFICATE-----\nMIIBfakecertdata\n-----END CERTIFICATE-----",
        "the PRIVATE  KEY label and PRIVATE-KEY form are documented here",
        `before-----BEGIN PRIVATE KEYS-----\n${canary}\n-----END PRIVATE KEYS-----after`,
    ]) {
        const masked = maskSecrets(benign);
        assert.equal(masked.maskedText, benign);
        assert.equal(masked.maskedCount, 0, benign);
    }
});
test("masking: PEM framing variants fail closed, benign framing unchanged (AK269)", () => {
    const canary = "pemFramingCanary269";
    const variants = [
        `before-----BEGIN PRIVATEKEY-----\n${canary}\n-----END PRIVATEKEY-----after`,
        `beforeBEGIN PRIVATE KEY\n${canary}\nEND PRIVATE KEYafter`,
        `before----BEGIN PRIVATE KEY----\n${canary}\n----END PRIVATE KEY----after`,
    ];
    for (const input of variants) {
        const masked = maskSecrets(input);
        assert.ok(!masked.maskedText.includes(canary), masked.maskedText);
        assert.ok(!masked.maskedText.includes("BEGIN"), masked.maskedText);
        assert.equal(masked.maskedCount, 1, input);
    }
    assert.equal(maskSecrets(requiredAt(variants, 0)).maskedText, "before[MASKED]after");
    assert.equal(maskSecrets(requiredAt(variants, 2)).maskedText, "before[MASKED]after");
    // Dash-less END glued to the tail does not match the END header, so the
    // block fails closed to EOF: body gone, nothing after BEGIN survives.
    assert.equal(maskSecrets(requiredAt(variants, 1)).maskedText, "before[MASKED]");
    for (const dangling of [
        `before\n-----BEGIN PRIVATEKEY-----\n${canary}\ntail`,
        `before\nBEGIN PRIVATE KEY\n${canary}\ntail`,
        `before\n----BEGIN PRIVATE KEY----\n${canary}\ntail`,
    ]) {
        assert.equal(maskSecrets(dangling).maskedText, "before\n[MASKED]");
    }
    for (const benign of [
        "-----BEGIN CERTIFICATE-----\nMIIBfakecertdata\n-----END CERTIFICATE-----",
        "BEGIN CERTIFICATE\nMIIBfakecertdata\nEND CERTIFICATE",
        "the PRIVATEKEY label is documented here",
        `before-----BEGIN PRIVATE KEYS-----\n${canary}\n-----END PRIVATE KEYS-----after`,
        `beforeBEGIN PRIVATE KEYS\n${canary}\nEND PRIVATE KEYSafter`,
        `before-----BEGIN PRIVATEKEYS-----\n${canary}\n-----END PRIVATEKEYS-----after`,
    ]) {
        const masked = maskSecrets(benign);
        assert.equal(masked.maskedText, benign);
        assert.equal(masked.maskedCount, 0, benign);
    }
});
test("masking: full-width colon assignments mask, benign Japanese text unchanged (AK263)", () => {
    const canary = "fullWidthCanary263";
    assert.equal(maskSecrets(`token：${canary}`).maskedText, `token：[MASKED]`);
    for (const input of [
        `sessionid：${canary}`,
        `password：${canary}`,
        `{"token"：${canary}}`,
        `JSESSIONID：${canary}`,
    ]) {
        const masked = maskSecrets(input);
        assert.ok(!masked.maskedText.includes(canary), `${input} => ${masked.maskedText}`);
        assert.ok(masked.maskedCount >= 1, input);
    }
    for (const benign of [
        "これは日本語の証跡です。すべて確認しました。",
        "データ: 値を確認しました (max-age=31536000)",
        "総合評価：B（75 / 100）",
        "Your session token expires soon",
        "the session expires soon",
    ]) {
        const masked = maskSecrets(benign);
        assert.equal(masked.maskedText, benign);
        assert.equal(masked.maskedCount, 0, benign);
    }
});
test("masking: PEM label variants mask the body, benign PEM-like text unchanged", () => {
    const canary = "pemVariantCanarySecret99";
    const variants = [
        `before-----BEGIN PRIVATE-KEY-----\n${canary}\n-----END PRIVATE-KEY-----after`,
        `before-----BEGIN PRIVATE_KEY-----\n${canary}\n-----END PRIVATE_KEY-----after`,
        `before-----BEGIN PRIVATE KEY\n${canary}\n-----END PRIVATE KEY\nafter`,
        `before-----BEGIN PKCS8 PRIVATE KEY-----\n${canary}\n-----END PKCS8 PRIVATE KEY-----after`,
        `before-----BEGIN\tPRIVATE KEY-----\n${canary}\n-----END\tPRIVATE KEY-----after`,
    ];
    for (const input of variants) {
        const masked = maskSecrets(input);
        assert.ok(!masked.maskedText.includes(canary), masked.maskedText);
        assert.ok(!masked.maskedText.includes("BEGIN"), masked.maskedText);
    }
    assert.equal(maskSecrets(requiredAt(variants, 0)).maskedText, "before[MASKED]after");
    assert.equal(maskSecrets(requiredAt(variants, 0)).maskedCount, 1);
    const dangling = `before\n-----BEGIN PRIVATE-KEY-----\n${canary}`;
    assert.equal(maskSecrets(dangling).maskedText, "before\n[MASKED]");
    const benign = "-----BEGIN CERTIFICATE-----\nMIIBfakecertdata\n-----END CERTIFICATE-----\nthe PRIVATE-KEY label is documented";
    assert.equal(maskSecrets(benign).maskedText, benign);
    assert.equal(maskSecrets(benign).maskedCount, 0);
});
test("masking: PEM Unicode-whitespace and hyphenated-prefix variants fail closed (AL66, AL13 F12)", () => {
    const canary = "pemUnicodeCanary66";
    const variants = [
        `before-----BEGIN\u00A0PRIVATE KEY-----\n${canary}\n-----END\u00A0PRIVATE KEY-----after`,
        `before-----BEGIN PRIVATE\u00A0KEY-----\n${canary}\n-----END PRIVATE\u00A0KEY-----after`,
        `before-----BEGIN FOO\u00A0PRIVATE KEY-----\n${canary}\n-----END FOO\u00A0PRIVATE KEY-----after`,
        `before-----BEGIN\u2003PRIVATE KEY-----\n${canary}\n-----END\u2003PRIVATE KEY-----after`,
        `before-----BEGIN PRIVATE\u3000KEY-----\n${canary}\n-----END PRIVATE\u3000KEY-----after`,
        `before-----BEGIN\u000BPRIVATE KEY-----\n${canary}\n-----END\u000BPRIVATE KEY-----after`,
        `before-----BEGIN FOO-BAR PRIVATE KEY-----\n${canary}\n-----END FOO-BAR PRIVATE KEY-----after`,
        `before-----BEGIN FOO_BAR PRIVATE KEY-----\n${canary}\n-----END FOO_BAR PRIVATE KEY-----after`,
        `before-----BEGIN\u00A0FOO-BAR\u00A0PRIVATE\u00A0KEY-----\n${canary}\n-----END\u00A0FOO-BAR\u00A0PRIVATE\u00A0KEY-----after`,
        `before-----begin foo-bar private key-----\n${canary}\n-----end foo-bar private key-----after`,
    ];
    for (const input of variants) {
        const masked = maskSecrets(input);
        assert.ok(!masked.maskedText.includes(canary), masked.maskedText);
        assert.equal(masked.maskedText, "before[MASKED]after", masked.maskedText);
        assert.equal(masked.maskedCount, 1, input);
    }
    // Dangling variants keep the AK291 fail-closed cost: mask to EOF.
    assert.equal(maskSecrets(`before\n-----BEGIN\u00A0PRIVATE KEY-----\n${canary}\ntail`).maskedText, "before\n[MASKED]");
    assert.equal(maskSecrets(`before\n-----BEGIN FOO-BAR PRIVATE KEY-----\n${canary}`).maskedText, "before\n[MASKED]");
    for (const benign of [
        "-----BEGIN\u00A0CERTIFICATE-----\nMIIBfakecertdata\n-----END\u00A0CERTIFICATE-----",
        "-----BEGIN FOO-BAR CERTIFICATE-----\nMIIBfakecertdata\n-----END FOO-BAR CERTIFICATE-----\nthe PRIVATE KEY label is documented",
        `before-----BEGIN\u00A0PRIVATE KEYS-----\n${canary}\n-----END\u00A0PRIVATE KEYS-----after`,
        `before-----BEGIN FOO-BAR PRIVATE KEYS-----\n${canary}\n-----END FOO-BAR PRIVATE KEYS-----after`,
        "the PRIVATE\u00A0KEY label is documented here",
    ]) {
        const masked = maskSecrets(benign);
        assert.equal(masked.maskedText, benign);
        assert.equal(masked.maskedCount, 0, benign);
    }
    // Dense AL66 triggers stay linear (AK291): each input is 20k repeats.
    const denseCases = [
        ["-----BEGIN\u00A0PRIVATE KEY-----".repeat(20_000), "[MASKED]"],
        ["-----BEGIN FOO-BAR PRIVATE KEY-----".repeat(20_000), "[MASKED]"],
        ["BEGIN\u00A0".repeat(20_000), "BEGIN\u00A0".repeat(20_000)],
        ["BEGIN FOO-BAR ".repeat(10_000), "BEGIN FOO-BAR ".repeat(10_000)],
        ["BEGIN " + "FOO-BAR\u00A0".repeat(5_000) + "PRIVATE KEY\n" + canary, "[MASKED]"],
    ];
    for (const [input, expected] of denseCases) {
        const start = performance.now();
        const masked = maskSecrets(input);
        const elapsedMs = performance.now() - start;
        assert.ok(elapsedMs < 1000, `elapsed=${String(elapsedMs)}ms`);
        assert.equal(masked.maskedText, expected);
        assert.ok(!masked.maskedText.includes(canary));
    }
});
test("reader failure for one asset does not stop others", async () => {
    const { reader } = recordingReader((req) => {
        if (req.url.endsWith("bad.js"))
            throw new Error("boom-connection");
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
    assert.equal(requiredAt(result.fetched, 0).ok, false);
    assert.equal(requiredAt(result.fetched, 0).error, "boom-connection");
    assert.equal(requiredAt(result.fetched, 0).maskedText, null);
    assert.equal(requiredAt(result.fetched, 1).ok, true);
});
test("redirect, non-2xx and invalid reader results are failures, not fetched content", async () => {
    const { reader } = recordingReader((req) => {
        if (req.url.endsWith("redir.js"))
            return { status: 302, bodyText: "moved" };
        if (req.url.endsWith("missing.js"))
            return { status: 404, bodyText: "nope" };
        if (req.url.endsWith("broken.js"))
            return { status: "200", bodyText: 42 };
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
    assert.deepEqual(result.fetched.map((a) => a.error), ["redirect-not-followed", "http-404", "invalid-reader-result", "invalid-reader-result"]);
    assert.ok(result.fetched.every((a) => !a.ok && a.maskedText === null));
});
test("duplicate refs fetched once; size is utf8 byte length", async () => {
    const body = "/* あ */";
    const { reader, calls } = recordingReader(() => ({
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
    assert.equal(requiredAt(result.fetched, 0).sizeBytes, new TextEncoder().encode(body).length);
    assert.equal(requiredAt(result.fetched, 0).maskedText, body);
    assert.equal(requiredAt(result.fetched, 0).maskedCount, 0);
});
test("invalid options reject with TypeError", async () => {
    await assert.rejects(fetchSameOriginAssets(fetchOptions({ pageUrl: PAGE, assets: [] })), TypeError);
    await assert.rejects(fetchSameOriginAssets({
        pageUrl: "not-a-url",
        assets: [],
        reader: () => Promise.resolve({ status: 200, bodyText: "" }),
    }), TypeError);
    await assert.rejects(fetchSameOriginAssets(fetchOptions({
        pageUrl: PAGE,
        assets: [{ url: "/x.js", kind: "banana" }],
        reader: () => Promise.resolve({ status: 200, bodyText: "" }),
    })), TypeError);
    // 実行時検証の対象である不正値 (number) を Reflect 経由で渡す境界
    assert.throws(() => { Reflect.apply(maskSecrets, undefined, [42]); }, TypeError);
});
test("custom limits: count caps override defaults", async () => {
    const { reader, calls } = recordingReader(() => ({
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
    assert.ok(skipped.every((a) => !a.attempted && !a.truncated && a.contentType === null));
    assert.equal(requiredAt(result.fetched, 0).truncated, false);
    assert.equal(requiredAt(result.fetched, 0).contentType, null);
});
test("custom limits: maxAssetBytes passed to reader and enforced", async () => {
    const { reader, calls } = recordingReader((req) => req.url.endsWith("big.js")
        ? { status: 200, bodyText: "123456" }
        : { status: 200, bodyText: "12345" });
    const result = await fetchSameOriginAssets({
        pageUrl: PAGE,
        assets: [
            { url: "/big.js", kind: "script" },
            { url: "/fit.js", kind: "script" },
        ],
        reader,
        limits: { maxAssetBytes: 5 },
    });
    assert.equal(requiredAt(calls, 0).maxBytes, 5);
    assert.equal(requiredAt(result.fetched, 0).ok, false);
    assert.equal(requiredAt(result.fetched, 0).error, "asset-too-large");
    assert.equal(requiredAt(result.fetched, 0).sizeBytes, 6);
    assert.equal(requiredAt(result.fetched, 1).ok, true);
});
test("custom limits: maxTotalBytes discards overflow and skips at exact fit", async () => {
    const overflow = recordingReader(() => ({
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
    assert.equal(requiredAt(discarded.fetched, 2).ok, false);
    assert.equal(requiredAt(discarded.fetched, 2).error, "over-total-limit");
    assert.equal(requiredAt(discarded.fetched, 2).maskedText, null);
    const exact = recordingReader(() => ({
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
    assert.equal(requiredAt(skippedAtFit.fetched, 2).skipReason, "over-total-limit");
    assert.equal(requiredAt(skippedAtFit.fetched, 2).attempted, false);
});
test("custom limits: invalid values fall back to defaults", async () => {
    const { reader, calls } = recordingReader(() => ({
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
    const mixed = recordingReader(() => ({ status: 200, bodyText: "x" }));
    const mixedResult = await fetchSameOriginAssets(fetchOptions({
        pageUrl: PAGE,
        assets: [
            { url: "/s1.js", kind: "script" },
            { url: "/s2.js", kind: "script" },
            { url: "/s3.js", kind: "script" },
        ],
        reader: mixed.reader,
        limits: { maxScripts: 2, maxAssetBytes: "5" },
    }));
    assert.equal(mixed.calls.length, 2);
    assert.ok(mixed.calls.every((c) => c.maxBytes === MAX_ASSET_BYTES));
    assert.equal(requiredAt(mixedResult.fetched, 2).skipReason, "over-count-limit");
    const nonObject = recordingReader(() => ({ status: 200, bodyText: "x" }));
    const nonObjectResult = await fetchSameOriginAssets(fetchOptions({
        pageUrl: PAGE,
        assets: [{ url: "/s1.js", kind: "script" }],
        reader: nonObject.reader,
        limits: 42,
    }));
    assert.equal(requiredAt(nonObject.calls, 0).maxBytes, MAX_ASSET_BYTES);
    assert.equal(requiredAt(nonObjectResult.fetched, 0).ok, true);
    const unsafe = recordingReader(() => ({ status: 200, bodyText: "x" }));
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
    const { reader } = recordingReader((req) => req.url.endsWith("cut.js")
        ? { status: 200, bodyText: body, truncated: true }
        : {
            status: 200,
            bodyText: "ok();",
            truncated: false,
            contentType: "text/javascript; charset=utf-8",
        });
    const result = await fetchSameOriginAssets({
        pageUrl: PAGE,
        assets: [
            { url: "/cut.js", kind: "script" },
            { url: "/whole.js", kind: "script" },
        ],
        reader,
    });
    const cut = requiredAt(result.fetched, 0);
    assert.equal(cut.ok, false);
    assert.equal(cut.error, "truncated");
    assert.equal(cut.truncated, true);
    assert.equal(cut.contentType, null);
    assert.equal(cut.status, 200);
    assert.equal(cut.sizeBytes, new TextEncoder().encode(body).length);
    assert.equal(cut.maskedText, null);
    assert.equal(result.totalBytes, new TextEncoder().encode("ok();").length);
    const whole = requiredAt(result.fetched, 1);
    assert.equal(whole.ok, true);
    assert.equal(whole.truncated, false);
    assert.equal(whole.contentType, "text/javascript; charset=utf-8");
});
test("kind-mismatched contentType is rejected as type-mismatch and echoed", async () => {
    const { reader } = recordingReader((req) => {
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
    assert.deepEqual(result.fetched.map((a) => a.error), ["type-mismatch", "type-mismatch", null, null]);
    assert.ok(result.fetched.slice(0, 2).every((a) => !a.ok && a.maskedText === null));
    assert.equal(requiredAt(result.fetched, 0).contentType, "text/html; charset=utf-8");
    assert.equal(requiredAt(result.fetched, 0).truncated, false);
    assert.equal(requiredAt(result.fetched, 0).status, 200);
    assert.equal(requiredAt(result.fetched, 1).contentType, "application/javascript");
    assert.equal(requiredAt(result.fetched, 2).ok, true);
    assert.equal(requiredAt(result.fetched, 2).contentType, "Text/CSS; charset=UTF-8");
    assert.equal(requiredAt(result.fetched, 3).ok, true);
    assert.equal(result.totalBytes, new TextEncoder().encode("body{color:red}ok();").length);
});
test("empty 200 body is a failure (empty-body), never analysed content; normal bodies unaffected", async () => {
    const { reader } = recordingReader((req) => {
        if (req.url.endsWith("empty.js")) {
            return { status: 200, bodyText: "", contentType: "text/javascript" };
        }
        if (req.url.endsWith("bytes.js")) {
            return {
                status: 200,
                bodyText: new Uint8Array(0),
                contentType: "application/javascript",
            };
        }
        if (req.url.endsWith("blank.css")) {
            return { status: 200, bodyText: "  \n ", contentType: "text/css" };
        }
        if (req.url.endsWith("missing.js")) {
            return { status: 404, bodyText: "" };
        }
        return {
            status: 200,
            bodyText: "console.log(1);",
            contentType: "text/javascript; charset=utf-8",
        };
    });
    const result = await fetchSameOriginAssets({
        pageUrl: PAGE,
        assets: [
            { url: "/empty.js", kind: "script" },
            { url: "/bytes.js", kind: "script" },
            { url: "/blank.css", kind: "stylesheet" },
            { url: "/missing.js", kind: "script" },
            { url: "/ok.js", kind: "script" },
        ],
        reader,
    });
    assert.deepEqual(result.fetched.map((a) => a.error), ["empty-body", "empty-body", "empty-body", "http-404", null]);
    const empty = requiredAt(result.fetched, 0);
    const bytes = requiredAt(result.fetched, 1);
    const blank = requiredAt(result.fetched, 2);
    const missing = requiredAt(result.fetched, 3);
    const ok = requiredAt(result.fetched, 4);
    for (const failed of [empty, bytes, blank, missing]) {
        assert.equal(failed.ok, false);
        assert.equal(failed.attempted, true);
        assert.equal(failed.maskedText, null);
    }
    assert.equal(empty.status, 200);
    assert.equal(empty.sizeBytes, 0);
    assert.equal(empty.contentType, "text/javascript");
    assert.equal(bytes.sizeBytes, 0);
    assert.equal(blank.contentType, "text/css");
    assert.equal(missing.status, 404);
    assert.equal(ok.ok, true);
    assert.equal(ok.maskedText, "console.log(1);");
    assert.equal(result.totalBytes, new TextEncoder().encode("console.log(1);").length);
});
test("reader error code and status are preserved in catch", async () => {
    const coded = Object.assign(new Error("asset request failed with HTTP 404"), {
        code: "asset-http-error",
        status: 404,
    });
    const { reader } = recordingReader((req) => {
        if (req.url.endsWith("coded.js"))
            throw coded;
        if (req.url.endsWith("plain.js"))
            throw new Error("boom-plain");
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
    const codedResult = requiredAt(result.fetched, 0);
    assert.equal(codedResult.ok, false);
    const codedError = codedResult.error;
    assert.ok(codedError !== null);
    assert.match(codedError, /asset-http-error/);
    assert.match(codedError, /HTTP 404/);
    assert.equal(codedResult.status, 404);
    assert.equal(codedResult.truncated, false);
    assert.equal(codedResult.contentType, null);
    const plainResult = requiredAt(result.fetched, 1);
    assert.equal(plainResult.error, "boom-plain");
    assert.equal(plainResult.status, null);
    assert.equal(requiredAt(result.fetched, 2).ok, true);
});
