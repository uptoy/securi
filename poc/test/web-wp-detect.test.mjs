import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { detectWordPress } from "../src/web-wp-detect.mjs";
/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined(value, label) {
    if (value === undefined)
        assert.fail(`${label} must be defined`);
    return value;
}
function findComponent(result, kind, slug) {
    return result.components.find((component) => component.kind === kind && component.slug === slug);
}
function evidenceKinds(result) {
    return result.evidence.map((item) => item.kind);
}
describe("detectWordPress", () => {
    it("detects WordPress from a generator tag with an explicit version", () => {
        const result = detectWordPress({
            html: [
                "<html><head>",
                '<meta name="generator" content="WordPress 6.5.2" />',
                '<link rel="stylesheet" href="https://example.com/wp-content/themes/my-theme/style.css?ver=1.4.0" />',
                "</head><body>",
                '<script src="https://example.com/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>',
                "</body></html>",
            ].join(""),
        });
        assert.equal(result.isWordPress, true);
        assert.equal(result.confidence, "high");
        assert.ok(evidenceKinds(result).includes("meta-generator"));
        const core = findComponent(result, "core", null);
        assert.ok(core);
        assert.equal(core.name, "WordPress");
        assert.equal(core.version, "6.5.2");
        const theme = findComponent(result, "theme", "my-theme");
        assert.ok(theme);
        assert.equal(theme.version, "1.4.0");
        assert.ok(theme.evidence.some((item) => item.kind === "theme-path"));
    });
    it("returns not-WordPress for an unrelated page", () => {
        const result = detectWordPress({
            html: [
                "<html><head><title>Plain page</title></head><body>",
                '<script src="https://example.com/_next/static/chunks/main.js"></script>',
                '<link rel="stylesheet" href="/assets/app.css" />',
                "</body></html>",
            ].join(""),
            headers: { "content-type": "text/html; charset=utf-8" },
            assetUrls: ["https://example.com/_next/static/chunks/main.js"],
        });
        assert.equal(result.isWordPress, false);
        assert.equal(result.confidence, null);
        assert.deepEqual(result.components, []);
        assert.deepEqual(result.evidence, []);
    });
    it("returns not-WordPress for empty input", () => {
        const result = detectWordPress({});
        assert.equal(result.isWordPress, false);
        assert.equal(result.confidence, null);
        assert.deepEqual(result.components, []);
        assert.deepEqual(result.evidence, []);
    });
    it("reports a null core version when no explicit version is present", () => {
        const result = detectWordPress({
            html: '<script src="/wp-includes/js/dist/hooks.min.js"></script>',
            assetUrls: [
                "https://example.com/wp-content/plugins/akismet/akismet.js",
            ],
        });
        assert.equal(result.isWordPress, true);
        const core = findComponent(result, "core", null);
        assert.ok(core);
        assert.equal(core.version, null);
        const plugin = findComponent(result, "plugin", "akismet");
        assert.ok(plugin);
        assert.equal(plugin.version, null);
        assert.equal(plugin.confidence, "medium");
    });
    it("reports a null core version for a version-less generator tag", () => {
        const result = detectWordPress({
            html: '<meta name="generator" content="WordPress" />',
        });
        assert.equal(result.isWordPress, true);
        assert.equal(result.confidence, "high");
        const core = findComponent(result, "core", null);
        assert.ok(core);
        assert.equal(core.version, null);
    });
    it("handles the reversed generator attribute order", () => {
        const result = detectWordPress({
            html: '<meta content="WordPress 6.4.3" name="generator" />',
        });
        assert.equal(result.isWordPress, true);
        const core = findComponent(result, "core", null);
        assert.ok(core);
        assert.equal(core.version, "6.4.3");
    });
    it("ignores a non-WordPress generator tag", () => {
        const result = detectWordPress({
            html: '<meta name="generator" content="Squarespace 7.1" />',
        });
        assert.equal(result.isWordPress, false);
        assert.equal(result.confidence, null);
        assert.deepEqual(result.components, []);
    });
    it("detects multiple plugins and keeps explicit query versions per slug", () => {
        const result = detectWordPress({
            assetUrls: [
                "https://example.com/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.9.5",
                "https://example.com/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.9.5",
                "https://example.com/wp-content/plugins/akismet/_inc/akismet.js",
                "https://example.com/wp-content/themes/sample-theme/style.css?ver=2.0.1",
            ],
        });
        assert.equal(result.isWordPress, true);
        const contactForm7 = findComponent(result, "plugin", "contact-form-7");
        assert.ok(contactForm7);
        assert.equal(contactForm7.version, "5.9.5");
        assert.equal(contactForm7.confidence, "high");
        const akismet = findComponent(result, "plugin", "akismet");
        assert.ok(akismet);
        assert.equal(akismet.version, null);
        assert.equal(akismet.confidence, "medium");
        const theme = findComponent(result, "theme", "sample-theme");
        assert.ok(theme);
        assert.equal(theme.version, "2.0.1");
        const kinds = result.components.map((component) => component.kind);
        assert.deepEqual(kinds, ["core", "theme", "plugin", "plugin"]);
    });
    it("detects REST API and oEmbed discovery links", () => {
        const result = detectWordPress({
            html: [
                '<link rel="https://api.w.org/" href="https://example.com/wp-json/" />',
                '<link rel="alternate" type="application/json+oembed" href="https://example.com/wp-json/oembed/1.0/embed?url=https%3A%2F%2Fexample.com%2F" />',
            ].join(""),
        });
        assert.equal(result.isWordPress, true);
        assert.equal(result.confidence, "medium");
        assert.ok(evidenceKinds(result).includes("rest-api-link"));
        assert.ok(evidenceKinds(result).includes("oembed-link"));
        const core = findComponent(result, "core", null);
        assert.ok(core);
        assert.equal(core.version, null);
    });
    it("detects the REST API from a Link response header", () => {
        const result = detectWordPress({
            headers: {
                Link: '<https://example.com/wp-json/>; rel="https://api.w.org/"',
            },
        });
        assert.equal(result.isWordPress, true);
        assert.equal(result.confidence, "medium");
        assert.ok(evidenceKinds(result).includes("rest-api-link"));
    });
    it("gives low confidence to a lone wlwmanifest clue", () => {
        const result = detectWordPress({
            html: '<link rel="wlwmanifest" type="application/wlwmanifest+xml" href="https://example.com/wlwmanifest.xml" />',
        });
        assert.equal(result.isWordPress, true);
        assert.equal(result.confidence, "low");
        assert.ok(evidenceKinds(result).includes("wlwmanifest-link"));
    });
    it("never derives a version from a fragment, file name, or opaque token", () => {
        const result = detectWordPress({
            assetUrls: [
                "https://example.com/wp-content/plugins/hashy/hashy-9.9.9.min.js#1.2.3",
                "https://example.com/wp-content/plugins/hashy/hashy.js?v=deadbeefcafe",
                "https://example.com/wp-content/plugins/hashy/hashy.js?ver=deadbeefcafe",
            ],
        });
        assert.equal(result.isWordPress, true);
        const plugin = findComponent(result, "plugin", "hashy");
        assert.ok(plugin);
        assert.equal(plugin.version, null);
    });
    it("never reports a bundled library version as the core version", () => {
        const result = detectWordPress({
            assetUrls: [
                "https://example.com/wp-includes/js/jquery/jquery.min.js?ver=3.7.1",
                "https://example.com/wp-content/plugins/sample/sample.js?ver=4.2.0",
            ],
        });
        const core = findComponent(result, "core", null);
        assert.ok(core);
        assert.equal(core.version, null);
        const plugin = findComponent(result, "plugin", "sample");
        assert.ok(plugin);
        assert.equal(plugin.version, "4.2.0");
    });
    it("accepts the version query parameter alias and relative URLs", () => {
        const result = detectWordPress({
            assetUrls: [
                "/wp-content/plugins/relative-plugin/relative.js?version=0.9.1",
            ],
        });
        const plugin = findComponent(result, "plugin", "relative-plugin");
        assert.ok(plugin);
        assert.equal(plugin.version, "0.9.1");
    });
    it("deduplicates repeated assets for the same slug", () => {
        const result = detectWordPress({
            assetUrls: [
                "https://example.com/wp-content/plugins/dup/dup.js?ver=1.0.0",
                "https://example.com/wp-content/plugins/dup/dup.js?ver=1.0.0",
                "https://example.com/wp-content/plugins/dup/dup.css?ver=1.0.0",
            ],
        });
        const plugins = result.components.filter((component) => component.kind === "plugin");
        assert.equal(plugins.length, 1);
        assert.equal(requireDefined(plugins[0], "deduped plugin").slug, "dup");
        assert.equal(requireDefined(plugins[0], "deduped plugin").confidence, "high");
    });
    it("finds a theme mentioned only in inline script text", () => {
        const result = detectWordPress({
            html: '<script>const themeUrl = "/wp-content/themes/inline-theme/assets/app.js";</script>',
        });
        assert.equal(result.isWordPress, true);
        const theme = findComponent(result, "theme", "inline-theme");
        assert.ok(theme);
        assert.equal(theme.version, null);
        assert.equal(theme.confidence, "low");
    });
});
