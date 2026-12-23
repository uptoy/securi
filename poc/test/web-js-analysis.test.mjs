import { test } from "node:test";
import assert from "node:assert/strict";
import { analyzeCssBody, analyzeJsBody, findPossibleSecrets, maskSecretValues, } from "../src/web-js-analysis.mjs";
test("identifies library and explicit version from filename", () => {
    const result = analyzeJsBody({
        content: "var x = 1;",
        filename: "jquery-3.6.0.min.js",
    });
    assert.equal(result.libraries.length, 1);
    const lib = result.libraries[0];
    assert.ok(lib);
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
    assert.ok(lib);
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
    assert.ok(result.externalReferences[0]);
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
    assert.ok(evalCandidate);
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
    assert.ok(keys.includes("testingUsername"), `keys=${String(keys)}`);
    assert.ok(keys.includes("testingPassword"), `keys=${String(keys)}`);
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
        assert.ok(elapsedMs < 1000, `size=${String(size)} elapsed=${String(elapsedMs)}ms`);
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
    assert.ok(elapsedMs < 1000, `elapsed=${String(elapsedMs)}ms`);
    assert.equal(candidates.length, 1);
    assert.ok(candidates[0]);
    assert.equal(candidates[0].kind, "secret-assignment");
    assert.equal(candidates[0].maskedValue, "********[len=190000]");
    assert.equal(masked, "const testingPassword = `********`");
});
test("secret scan: unterminated values at EOF are masked, candidates need 8+ chars", () => {
    for (const quote of ['"', "'", "`"]) {
        const canary = `eofCanary${String(quote === '"' ? 1 : quote === "'" ? 2 : 3)}Value`;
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
    assert.ok(candidates[0]);
    assert.equal(candidates[0].line, 1);
    assert.equal(candidates[0].maskedValue, `********[len=${String(value.length)}]`);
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
    assert.ok(candidates[0]);
    assert.equal(candidates[0].maskedValue, `********[len=${String(value.length)}]`);
});
test("secret scan: unterminated single-quoted value still masks to end of line only", () => {
    const input = "const password = 'canarySecret99\nconst keep = 1;";
    const masked = maskSecretValues(input);
    assert.ok(!masked.includes("canarySecret99"), masked);
    assert.ok(masked.includes("const keep = 1;"), masked);
    const candidates = findPossibleSecrets(input);
    assert.equal(candidates.length, 1);
    assert.ok(candidates[0]);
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
test("security candidates: snippet masks Basic, Bearer and URL token (composite, R11-07)", () => {
    const basicValue = "dXNlcjpwYXNzd29y" + "ZA==";
    const bearerValue = "canaryBearer" + "Token12345";
    const urlToken = "urlcanary" + "token777";
    const content = [
        `eval(x)/*Basic ${basicValue}*/`,
        `eval("https://e.example/?token=${urlToken}")`,
        `eval(y)/*Bearer ${bearerValue}*/`,
    ].join("\n");
    const result = analyzeJsBody({ content });
    assert.ok(result.securityCandidates.length >= 3);
    for (const candidate of result.securityCandidates) {
        assert.ok(!candidate.snippet.includes(basicValue), candidate.snippet);
        assert.ok(!candidate.snippet.includes(bearerValue), candidate.snippet);
        assert.ok(!candidate.snippet.includes(urlToken), candidate.snippet);
    }
    assert.ok(!JSON.stringify(result).includes(basicValue));
    assert.ok(!JSON.stringify(result).includes(urlToken));
});
test("security candidates: snippet hides secret when window truncates the keyword (PG-14)", () => {
    const cases = [
        ['const apiKey="canarySecret99"; eval(userInput);', "canarySecret99"],
        ['const password="canaryPass99xx"; eval(userInput);', "canaryPass99xx"],
    ];
    for (const [content, canary] of cases) {
        const result = analyzeJsBody({ content });
        assert.ok(result.securityCandidates.length >= 1, content);
        for (const candidate of result.securityCandidates) {
            assert.ok(!candidate.snippet.includes(canary), candidate.snippet);
        }
        assert.ok(!JSON.stringify(result.securityCandidates).includes(canary), content);
    }
});
test("security candidates: far-away secret leaves snippet window unchanged (PG-14)", () => {
    const canary = "farAwayCanary99";
    const content = `eval(userInput); const paddingValueForFarAway = "${"a".repeat(20)}"; const apiKey="${canary}";`;
    const result = analyzeJsBody({ content });
    assert.ok(result.securityCandidates.length >= 1);
    for (const candidate of result.securityCandidates) {
        assert.ok(!candidate.snippet.includes(canary), candidate.snippet);
        assert.equal(candidate.snippet, `${content.slice(0, 56).trim()}...`);
    }
});
test("security candidates: known-pattern secret in snippet window stays masked (PG-14)", () => {
    const token = "AKIA" + "1B2C3D4E5F6A7B8C";
    const result = analyzeJsBody({ content: `eval(userInput); const k = "${token}";` });
    assert.ok(result.securityCandidates.length >= 1);
    for (const candidate of result.securityCandidates) {
        assert.ok(!candidate.snippet.includes(token), candidate.snippet);
        assert.ok(candidate.snippet.includes("AKIA********[len=20]"), candidate.snippet);
    }
});
test("security candidates: snippet hides URL userinfo and encoded-token shapes (AK177)", () => {
    const cases = [
        ['eval(x);u="https://user:EVUSERINFO109@h.test/";', "EVUSERINFO109"],
        ['eval(x);u="?%74oken=EVENCNAME109";', "EVENCNAME109"],
        ['eval(x);u="?a=1%26token%3DEVENCSEP109";', "EVENCSEP109"],
    ];
    for (const [content, canary] of cases) {
        const result = analyzeJsBody({ content });
        assert.ok(result.securityCandidates.length >= 1, content);
        for (const candidate of result.securityCandidates) {
            assert.ok(!candidate.snippet.includes(canary), candidate.snippet);
        }
        assert.ok(!JSON.stringify(result.securityCandidates).includes(canary), content);
    }
});
test("security candidates: benign CVE/RFC/max-age URLs stay in snippet (AK177)", () => {
    const cases = [
        ['eval(x);u="?doc=CVE-2024-1234&max-age=3600";', "CVE-2024-1234"],
        ['eval(x);u="?doc=RFC9110&max-age=3600";', "RFC9110"],
        ['eval(x);u="?a=1%26doc%3DCVE-2024-1234";', "CVE-2024-1234"],
    ];
    for (const [content, keep] of cases) {
        const result = analyzeJsBody({ content });
        assert.ok(result.securityCandidates.length >= 1, content);
        for (const candidate of result.securityCandidates) {
            assert.ok(candidate.snippet.includes(keep), candidate.snippet);
        }
    }
});
test("security candidates: snippet hides triple-encoded sep/eq/userinfo and JSESSIONID (AK263)", () => {
    const cases = [
        ['eval(x);u="?token%25253DJSTRIPLEEQ263";', "JSTRIPLEEQ263"],
        ['eval(x);u="?a=1%252526token%25253DJSTRIPLESEP263";', "JSTRIPLESEP263"],
        ['eval(x);u="?a=1%252526%252574oken%25253DJSTRIPLEALL263";', "JSTRIPLEALL263"],
        ['eval(x);u="https://user:JSTRIPLEUI263%252540h.test/";', "JSTRIPLEUI263"],
        ['eval(x);u="?JSESSIONID=JSJSESSION263";', "JSJSESSION263"],
        ['eval(x);u="?PHPSESSID=JSPHPSESS263";', "JSPHPSESS263"],
    ];
    for (const [content, canary] of cases) {
        const result = analyzeJsBody({ content });
        assert.ok(result.securityCandidates.length >= 1, content);
        for (const candidate of result.securityCandidates) {
            assert.ok(!candidate.snippet.includes(canary), candidate.snippet);
        }
        assert.ok(!JSON.stringify(result.securityCandidates).includes(canary), content);
    }
    // Benign triple-encoded doc value stays visible in the snippet.
    const benign = analyzeJsBody({ content: 'eval(x);u="?a=1%252526doc%25253DkeepTripleJs263";' });
    assert.ok(benign.securityCandidates.length >= 1);
    for (const candidate of benign.securityCandidates) {
        assert.ok(candidate.snippet.includes("keepTripleJs263"), candidate.snippet);
    }
});
test("security candidates: snippet hides double-encoded and bare params (AK228)", () => {
    const cases = [
        ['eval(x);u="?%2574oken=JSDBLNAME228";', "JSDBLNAME228"],
        ['eval(x);u="?a=1%2526token%253DJSDBLSEP228";', "JSDBLSEP228"],
        ['eval(x);u="?a=1%2526%2574oken%253DJSDBLSE2228";', "JSDBLSE2228"],
        ['eval(x);u="%2574oken=JSBAREDBL228";', "JSBAREDBL228"],
        ['eval(x);u="%74oken=JSBARESGL228";', "JSBARESGL228"],
        ['eval(x);u="https://user:JSPASS2540%2540h.test/";', "JSPASS2540"],
    ];
    for (const [content, canary] of cases) {
        const result = analyzeJsBody({ content });
        assert.ok(result.securityCandidates.length >= 1, content);
        for (const candidate of result.securityCandidates) {
            assert.ok(!candidate.snippet.includes(canary), candidate.snippet);
        }
        assert.ok(!JSON.stringify(result.securityCandidates).includes(canary), content);
    }
});
test("security candidates: benign double-encoded params stay in snippet (AK228)", () => {
    const cases = [
        ['eval(x);u="?%2564oc=keepDoc228&max-age=3600";', "keepDoc228"],
        ['eval(x);u="?a=1%2526doc%253DkeepSep228";', "keepSep228"],
    ];
    for (const [content, keep] of cases) {
        const result = analyzeJsBody({ content });
        assert.ok(result.securityCandidates.length >= 1, content);
        for (const candidate of result.securityCandidates) {
            assert.ok(candidate.snippet.includes(keep), candidate.snippet);
        }
    }
});
test("secret scan: AWS mask broadening masks 19c/21c/ASIA but reporting stays exact-20 (AK159)", () => {
    const canon19 = "AKIA" + "IOSODNN7EXAMPLE"; // AWS doc example, 19 chars
    const akia20 = "AKIA" + "1B2C3D4E5F6A7B8C";
    const akia21 = "AKIA" + "1B2C3D4E5F6A7B8C9";
    const asia20 = "ASIA" + "1234567890ABCDEF";
    // Mask layer (maskSecretValues): broadened forms are masked bare.
    assert.equal(maskSecretValues(`x ${canon19} y`), "x AKIA********[len=19] y");
    assert.equal(maskSecretValues(`x ${akia20} y`), "x AKIA********[len=20] y");
    assert.equal(maskSecretValues(`x ${akia21} y`), "x AKIA********[len=21] y");
    assert.equal(maskSecretValues(`x ${asia20} y`), "x ASIA********[len=20] y");
    // Reporting layer (findPossibleSecrets): only exact-20 AKIA is reported.
    const reportedKinds = (token) => findPossibleSecrets(`x ${token} y`).map((c) => c.kind);
    assert.ok(!reportedKinds(canon19).includes("aws-access-key-id"));
    assert.ok(!reportedKinds(akia21).includes("aws-access-key-id"));
    assert.ok(!reportedKinds(asia20).includes("aws-access-key-id"));
    assert.ok(reportedKinds(akia20).includes("aws-access-key-id"));
});
test("secret scan: AWS broadening leaves SHA-1/MD5/UUID/lowercase bare negatives untouched (AK159)", () => {
    const negatives = [
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709",
        "d41d8cd98f00b204e9800998ecf8427e",
        "550e8400-e29b-41d4-a716-446655440000",
        "akia" + "IOSODNN7EXAMPLE1", // lowercase: uppercase-only charset
    ];
    for (const token of negatives) {
        const input = `x ${token} y`;
        assert.equal(maskSecretValues(input), input, token);
        assert.deepEqual(findPossibleSecrets(input), [], token);
    }
});
test("secret scan: ASIAN natural-word FP residual masks but never reports (AK159)", () => {
    // 20-char English word matches ASIA+16: masked in the safe direction,
    // but findPossibleSecrets (exact-20 AKIA only) does not report it.
    const word20 = "ASIANMARKETINDEXES12";
    assert.equal(maskSecretValues(`x ${word20} y`), "x ASIA********[len=20] y");
    assert.deepEqual(findPossibleSecrets(`x ${word20} y`), []);
    const word19 = "ASIANMARKETINDEXES1";
    assert.equal(maskSecretValues(`x ${word19} y`), `x ${word19} y`);
});
test("secret scan: PEM block masks full body, dangling BEGIN masks to EOF", () => {
    const canary = "pemBodyCanarySecret99";
    const terminated = `a-----BEGIN PRIVATE KEY-----${canary}-----END PRIVATE KEY-----b`;
    const maskedTerminated = maskSecretValues(terminated);
    assert.ok(!maskedTerminated.includes(canary), maskedTerminated);
    assert.ok(!maskedTerminated.includes("BEGIN PRIVATE KEY"), maskedTerminated);
    assert.equal(maskedTerminated, `a********[len=${String(terminated.length - 2)}]b`);
    const termCandidates = findPossibleSecrets(terminated).filter((c) => c.kind === "private-key-block");
    assert.equal(termCandidates.length, 1);
    assert.ok(termCandidates[0]);
    assert.equal(termCandidates[0].maskedValue, `********[len=${String(terminated.length - 2)}]`);
    const dangling = `before\n-----BEGIN RSA PRIVATE KEY-----\n${canary}\ntail`;
    const maskedDangling = maskSecretValues(dangling);
    assert.ok(!maskedDangling.includes(canary), maskedDangling);
    assert.ok(!maskedDangling.includes("BEGIN RSA PRIVATE KEY"), maskedDangling);
    const span = dangling.length - "before\n".length;
    assert.equal(maskedDangling, `before\n********[len=${String(span)}]`);
    const dangleCandidates = findPossibleSecrets(dangling).filter((c) => c.kind === "private-key-block");
    assert.equal(dangleCandidates.length, 1);
    assert.ok(dangleCandidates[0]);
    assert.equal(dangleCandidates[0].line, 2);
    assert.equal(dangleCandidates[0].maskedValue, `********[len=${String(span)}]`);
    assert.ok(!JSON.stringify(findPossibleSecrets(dangling)).includes(canary));
});
test("secret scan: repeated BEGIN PRIVATE KEY without END completes in linear time", () => {
    const input = "-----BEGIN PRIVATE KEY-----".repeat(20_000);
    const start = performance.now();
    const masked = maskSecretValues(input);
    const candidates = findPossibleSecrets(input);
    const elapsedMs = performance.now() - start;
    assert.ok(elapsedMs < 1000, `elapsed=${String(elapsedMs)}ms`);
    assert.equal(masked, `********[len=${String(input.length)}]`);
    assert.ok(!masked.includes("BEGIN PRIVATE KEY"));
    assert.deepEqual(candidates, [
        {
            kind: "private-key-block",
            key: null,
            line: 1,
            maskedValue: `********[len=${String(input.length)}]`,
        },
    ]);
});
test("secret scan: dense bare BEGIN tokens without PRIVATE KEY complete in linear time (AK291)", () => {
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
        const masked = maskSecretValues(input);
        const elapsedMs = performance.now() - start;
        assert.ok(elapsedMs < 1000, `elapsed=${String(elapsedMs)}ms len=${String(input.length)}`);
        assert.equal(masked, input);
    }
    const dense = "BEGIN ".repeat(20_000);
    assert.deepEqual(findPossibleSecrets(dense), []);
    const dangling = "-----BEGIN PRIVATE KEY-----" + "END ".repeat(20_000) + "dangleCanary291";
    const dStart = performance.now();
    const dMasked = maskSecretValues(dangling);
    assert.ok(performance.now() - dStart < 1000);
    assert.equal(dMasked, `********[len=${String(dangling.length)}]`);
    const longPrefix = "BEGIN " + "FOO ".repeat(5_000) + "PRIVATE KEY\nlongPrefixCanary291";
    assert.equal(maskSecretValues(longPrefix), `********[len=${String(longPrefix.length)}]`);
    const longCandidates = findPossibleSecrets(longPrefix).filter((c) => c.kind === "private-key-block");
    assert.equal(longCandidates.length, 1);
});
test("secret scan: lowercase/mixed-case and custom-label PEM headers mask like uppercase", () => {
    const canary = "pemLowerCanarySecret99";
    const lower = `a-----begin private key-----${canary}-----end private key-----b`;
    const maskedLower = maskSecretValues(lower);
    assert.ok(!maskedLower.includes(canary), maskedLower);
    assert.equal(maskedLower, `a********[len=${String(lower.length - 2)}]b`);
    const lowerCandidates = findPossibleSecrets(lower).filter((c) => c.kind === "private-key-block");
    assert.equal(lowerCandidates.length, 1);
    const custom = `a-----BEGIN CUSTOM PRIVATE KEY-----${canary}-----END CUSTOM PRIVATE KEY-----b`;
    const maskedCustom = maskSecretValues(custom);
    assert.ok(!maskedCustom.includes(canary), maskedCustom);
    assert.equal(maskedCustom, `a********[len=${String(custom.length - 2)}]b`);
    const mixedDangling = `before\n-----BeGiN private KEY-----\n${canary}\ntail`;
    const maskedDangling = maskSecretValues(mixedDangling);
    assert.ok(!maskedDangling.includes(canary), maskedDangling);
    assert.equal(maskedDangling, `before\n********[len=${String(mixedDangling.length - "before\n".length)}]`);
    const repeatedInput = "-----begin private key-----".repeat(20_000);
    const start = performance.now();
    const maskedRepeated = maskSecretValues(repeatedInput);
    assert.ok(performance.now() - start < 1000);
    assert.equal(maskedRepeated, `********[len=${String(repeatedInput.length)}]`);
});
test("maskSecretValues: prefixed session names mask case-insensitively, xsid untouched (AK263)", () => {
    const canary = "prefixedSessionCanary263";
    for (const key of ["JSESSIONID", "PHPSESSID", "jsessionid", "phpsessid", "JSessionId", "PhpSessionId", "jSeSsIoNiD"]) {
        const masked = maskSecretValues(`${key}=${canary}`);
        assert.ok(!masked.includes(canary), `${key}: ${masked}`);
        assert.ok(masked.includes("********"), `${key}: ${masked}`);
        assert.ok(!maskSecretValues(`Cookie: ${key}=${canary}; Path=/`).includes(canary), key);
        assert.ok(!maskSecretValues(`{"${key}":"${canary}"}`).includes(canary), key);
    }
    assert.equal(maskSecretValues(`xsid=${canary}`), `xsid=${canary}`);
    assert.equal(maskSecretValues(`sessiondata=${canary}`), `sessiondata=${canary}`);
    for (const key of ["JSESSIONID", "PHPSESSID"]) {
        const candidates = findPossibleSecrets(`${key}=${canary}`).filter((c) => c.kind === "secret-assignment");
        assert.equal(candidates.length, 1, key);
        assert.ok(candidates[0]);
        assert.equal(candidates[0].key, key);
        assert.ok(!JSON.stringify(candidates).includes(canary));
    }
});
test("maskSecretValues: session cookie names mask as whole segments, xsid untouched", () => {
    const canary = "sessionCanaryValue99";
    for (const key of ["session", "sessionid", "session_id", "SESSIONID", "SessionId"]) {
        const masked = maskSecretValues(`${key}=${canary}`);
        assert.ok(!masked.includes(canary), `${key}: ${masked}`);
        assert.ok(masked.includes("********"), `${key}: ${masked}`);
    }
    assert.ok(!maskSecretValues(`sid=${canary}`).includes(canary));
    assert.equal(maskSecretValues(`xsid=${canary}`), `xsid=${canary}`);
    assert.equal(maskSecretValues(`sessiondata=${canary}`), `sessiondata=${canary}`);
    assert.equal(maskSecretValues('const greeting = "hello there";'), 'const greeting = "hello there";');
    const candidates = findPossibleSecrets(`sessionid=${canary}`).filter((c) => c.kind === "secret-assignment");
    assert.equal(candidates.length, 1);
    assert.ok(candidates[0]);
    assert.equal(candidates[0].key, "sessionid");
    assert.ok(!JSON.stringify(candidates).includes(canary));
});
test("secret scan: PEM header whitespace variants fail closed in maskSecretValues (AK263)", () => {
    const canary = "pemWhitespaceCanary263";
    const variants = [
        `before-----BEGIN PRIVATE  KEY-----\n${canary}\n-----END PRIVATE  KEY-----after`,
        `before-----BEGIN PRIVATE\tKEY-----\n${canary}\n-----END PRIVATE\tKEY-----after`,
        `before-----BEGIN\nPRIVATE KEY-----\n${canary}\n-----END\nPRIVATE KEY-----after`,
        `before-----BEGIN PRIVATE\nKEY-----\n${canary}\n-----END PRIVATE\nKEY-----after`,
    ];
    for (const input of variants) {
        const masked = maskSecretValues(input);
        assert.ok(!masked.includes(canary), masked);
        assert.ok(!masked.includes("BEGIN"), masked);
        assert.ok(masked.startsWith("before********[len="), masked);
        assert.ok(masked.endsWith("after"), masked);
    }
    const dangling = `before\n-----BEGIN\nPRIVATE KEY-----\n${canary}\ntail`;
    assert.equal(maskSecretValues(dangling), `before\n********[len=${String(dangling.length - "before\n".length)}]`);
    for (const benign of [
        "-----BEGIN CERTIFICATE-----\nMIIBfakecertdata\n-----END CERTIFICATE-----",
        "-----BEGIN\nCERTIFICATE-----\nMIIBfakecertdata\n-----END CERTIFICATE-----",
        "the PRIVATE  KEY label is documented here",
        `before-----BEGIN PRIVATE KEYS-----\n${canary}\n-----END PRIVATE KEYS-----after`,
    ]) {
        assert.equal(maskSecretValues(benign), benign);
    }
});
test("secret scan: PEM framing variants fail closed in maskSecretValues (AK269)", () => {
    const canary = "pemFramingCanary269";
    const variants = [
        `before-----BEGIN PRIVATEKEY-----\n${canary}\n-----END PRIVATEKEY-----after`,
        `beforeBEGIN PRIVATE KEY\n${canary}\nEND PRIVATE KEYafter`,
        `before----BEGIN PRIVATE KEY----\n${canary}\n----END PRIVATE KEY----after`,
    ];
    for (const input of variants) {
        const masked = maskSecretValues(input);
        assert.ok(!masked.includes(canary), masked);
        assert.ok(!masked.includes("BEGIN"), masked);
        assert.ok(masked.startsWith("before********[len="), masked);
    }
    assert.ok(maskSecretValues(variants[0]).endsWith("after"), maskSecretValues(variants[0]));
    assert.ok(maskSecretValues(variants[2]).endsWith("after"), maskSecretValues(variants[2]));
    // Dash-less END glued to the tail fails closed to EOF (see AK269 assets test).
    assert.equal(maskSecretValues(variants[1]), `before********[len=${String(variants[1].length - "before".length)}]`);
    for (const dangling of [
        `before\n-----BEGIN PRIVATEKEY-----\n${canary}\ntail`,
        `before\nBEGIN PRIVATE KEY\n${canary}\ntail`,
        `before\n----BEGIN PRIVATE KEY----\n${canary}\ntail`,
    ]) {
        assert.equal(maskSecretValues(dangling), `before\n********[len=${String(dangling.length - "before\n".length)}]`);
    }
    for (const benign of [
        "-----BEGIN CERTIFICATE-----\nMIIBfakecertdata\n-----END CERTIFICATE-----",
        "BEGIN CERTIFICATE\nMIIBfakecertdata\nEND CERTIFICATE",
        "the PRIVATEKEY label is documented here",
        `before-----BEGIN PRIVATE KEYS-----\n${canary}\n-----END PRIVATE KEYS-----after`,
        `beforeBEGIN PRIVATE KEYS\n${canary}\nEND PRIVATE KEYSafter`,
        `before-----BEGIN PRIVATEKEYS-----\n${canary}\n-----END PRIVATEKEYS-----after`,
    ]) {
        assert.equal(maskSecretValues(benign), benign);
    }
});
test("maskSecretValues: full-width colon assignments mask, benign Japanese unchanged (AK263)", () => {
    const canary = "fullWidthCanary263";
    assert.equal(maskSecretValues(`token：${canary}`), "token：********");
    for (const input of [`sessionid：${canary}`, `password：${canary}`, `JSESSIONID：${canary}`]) {
        const masked = maskSecretValues(input);
        assert.ok(!masked.includes(canary), `${input} => ${masked}`);
    }
    const candidates = findPossibleSecrets(`token：${canary}`).filter((c) => c.kind === "secret-assignment");
    assert.equal(candidates.length, 1);
    assert.ok(candidates[0]);
    assert.equal(candidates[0].key, "token");
    assert.ok(!JSON.stringify(candidates).includes(canary));
    for (const benign of [
        "これは日本語の証跡です。すべて確認しました。",
        "データ: 値を確認しました (max-age=31536000)",
        "総合評価：B（75 / 100）",
        "Your session token expires soon",
    ]) {
        assert.equal(maskSecretValues(benign), benign);
    }
});
test("secret scan: PEM label variants mask the body in maskSecretValues", () => {
    const canary = "pemVariantCanarySecret99";
    const variants = [
        `before-----BEGIN PRIVATE-KEY-----\n${canary}\n-----END PRIVATE-KEY-----after`,
        `before-----BEGIN PRIVATE_KEY-----\n${canary}\n-----END PRIVATE_KEY-----after`,
        `before-----BEGIN PRIVATE KEY\n${canary}\n-----END PRIVATE KEY\nafter`,
        `before-----BEGIN PKCS8 PRIVATE KEY-----\n${canary}\n-----END PKCS8 PRIVATE KEY-----after`,
        `before-----BEGIN\tPRIVATE KEY-----\n${canary}\n-----END\tPRIVATE KEY-----after`,
    ];
    for (const input of variants) {
        const masked = maskSecretValues(input);
        assert.ok(!masked.includes(canary), masked);
        assert.ok(!masked.includes("BEGIN"), masked);
        assert.ok(masked.startsWith("before********[len="), masked);
        assert.ok(masked.endsWith("after") || masked.endsWith("\nafter"), masked);
    }
    const dangling = `before\n-----BEGIN PKCS8 PRIVATE KEY-----\n${canary}`;
    assert.equal(maskSecretValues(dangling), `before\n********[len=${String(dangling.length - "before\n".length)}]`);
    const benign = "-----BEGIN CERTIFICATE-----\nMIIBfakecertdata\n-----END CERTIFICATE-----";
    assert.equal(maskSecretValues(benign), benign);
});
test("secret scan: PEM Unicode-whitespace and hyphenated-prefix variants fail closed (AL66, AL13 F12)", () => {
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
        const masked = maskSecretValues(input);
        assert.ok(!masked.includes(canary), masked);
        assert.ok(!masked.includes("BEGIN"), masked);
        assert.ok(masked.startsWith("before********[len="), masked);
        assert.ok(masked.endsWith("after"), masked);
        const candidates = findPossibleSecrets(input).filter((c) => c.kind === "private-key-block");
        assert.equal(candidates.length, 1, input);
        assert.ok(!JSON.stringify(candidates).includes(canary));
    }
    // Dangling variants keep the AK291 fail-closed cost: mask to EOF.
    const danglingNbsp = `before\n-----BEGIN\u00A0PRIVATE KEY-----\n${canary}\ntail`;
    assert.equal(maskSecretValues(danglingNbsp), `before\n********[len=${String(danglingNbsp.length - "before\n".length)}]`);
    const danglingPrefix = `before\n-----BEGIN FOO-BAR PRIVATE KEY-----\n${canary}`;
    assert.equal(maskSecretValues(danglingPrefix), `before\n********[len=${String(danglingPrefix.length - "before\n".length)}]`);
    for (const benign of [
        "-----BEGIN\u00A0CERTIFICATE-----\nMIIBfakecertdata\n-----END\u00A0CERTIFICATE-----",
        "-----BEGIN FOO-BAR CERTIFICATE-----\nMIIBfakecertdata\n-----END FOO-BAR CERTIFICATE-----\nthe PRIVATE KEY label is documented",
        `before-----BEGIN\u00A0PRIVATE KEYS-----\n${canary}\n-----END\u00A0PRIVATE KEYS-----after`,
        `before-----BEGIN FOO-BAR PRIVATE KEYS-----\n${canary}\n-----END FOO-BAR PRIVATE KEYS-----after`,
        "the PRIVATE\u00A0KEY label is documented here",
    ]) {
        assert.equal(maskSecretValues(benign), benign);
    }
    // Dense AL66 triggers stay linear (AK291): each input is 20k repeats.
    const denseCases = [
        [
            "-----BEGIN\u00A0PRIVATE KEY-----".repeat(20_000),
            `********[len=${String("-----BEGIN\u00A0PRIVATE KEY-----".repeat(20_000).length)}]`,
        ],
        [
            "-----BEGIN FOO-BAR PRIVATE KEY-----".repeat(20_000),
            `********[len=${String("-----BEGIN FOO-BAR PRIVATE KEY-----".repeat(20_000).length)}]`,
        ],
        ["BEGIN\u00A0".repeat(20_000), "BEGIN\u00A0".repeat(20_000)],
        ["BEGIN FOO-BAR ".repeat(10_000), "BEGIN FOO-BAR ".repeat(10_000)],
        [
            "BEGIN " + "FOO-BAR\u00A0".repeat(5_000) + "PRIVATE KEY\n" + canary,
            `********[len=${String(("BEGIN " + "FOO-BAR\u00A0".repeat(5_000) + "PRIVATE KEY\n" + canary).length)}]`,
        ],
    ];
    for (const [input, expected] of denseCases) {
        const start = performance.now();
        const masked = maskSecretValues(input);
        const elapsedMs = performance.now() - start;
        assert.ok(elapsedMs < 1000, `elapsed=${String(elapsedMs)}ms`);
        assert.equal(masked, expected);
        assert.ok(!masked.includes(canary));
    }
});
test("secret scan: match-dense assignments complete in linear time", () => {
    const unit = 'password="x';
    const input = unit.repeat(Math.ceil(512_000 / unit.length));
    const start = performance.now();
    findPossibleSecrets(input);
    const elapsedMs = performance.now() - start;
    assert.ok(elapsedMs < 1000, `elapsed=${String(elapsedMs)}ms`);
});
test("secret scan: keyword straddling the old 64-char token cap is reported", () => {
    const key = "a".repeat(61) + "password";
    const candidates = findPossibleSecrets(`const ${key} = "straddleSecretValue";`);
    assert.ok(candidates.some((c) => c.kind === "secret-assignment" && c.key === key), `candidates=${JSON.stringify(candidates)}`);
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
    const byKind = result.externalReferences.map((r) => `${r.kind}:${r.url}:${String(r.external)}`);
    assert.ok(byKind.some((entry) => entry.startsWith("css-import:https://fonts.googleapis.com/")));
    assert.ok(byKind.some((entry) => entry.startsWith("css-url://cdn.example.com/a.png:true")));
    assert.ok(byKind.some((entry) => entry === "css-url:/local.png:false"));
    assert.ok(!result.externalReferences.some((r) => r.url.startsWith("data:")));
    assert.deepEqual(result.externalOrigins, [
        "//cdn.example.com",
        "https://fonts.googleapis.com",
    ]);
});
