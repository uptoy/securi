// NOT-WIRED (quarantine, 監査 G8): web-audit.mjs / web-signals.mjs /
// ルートからは参照されていない隔離資産。本番 CMS 検出は web-signals.mjs が担う。
/**
 * WordPress publication-surface detection from caller-supplied raw data.
 *
 * Pure functions only: no network access, no database lookups, and no
 * enumeration requests. Inputs are HTML text, response headers, and asset
 * URLs that the caller already obtained. Version values are reported only
 * when explicitly present in a generator tag or in a `ver`/`version` query
 * parameter. Fragments, file-name numbers, and opaque asset hashes are
 * never used as version evidence.
 */

export type WpComponentKind = "core" | "theme" | "plugin";
export type WpConfidence = "high" | "medium" | "low";

export type WpEvidenceKind =
  | "meta-generator"
  | "wp-includes-path"
  | "wp-content-path"
  | "rest-api-link"
  | "oembed-link"
  | "header"
  | "wlwmanifest-link"
  | "edituri-link"
  | "theme-path"
  | "plugin-path";

export interface WpDetectInput {
  readonly html?: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly assetUrls?: readonly string[];
}

export interface WpEvidence {
  readonly kind: WpEvidenceKind;
  readonly detail: string;
}

export interface WpComponent {
  readonly name: string;
  readonly slug: string | null;
  readonly kind: WpComponentKind;
  readonly version: string | null;
  readonly confidence: WpConfidence;
  readonly evidence: readonly WpEvidence[];
}

export interface WpDetectResult {
  readonly isWordPress: boolean;
  readonly confidence: WpConfidence | null;
  readonly components: readonly WpComponent[];
  readonly evidence: readonly WpEvidence[];
}

interface MutableComponent {
  kind: WpComponentKind;
  slug: string;
  version: string | null;
  urls: Set<string>;
  evidence: Map<string, WpEvidence>;
}

/** Weight contributed once per evidence kind when scoring core presence. */
const CORE_WEIGHTS: Readonly<Record<WpEvidenceKind, number>> = {
  "meta-generator": 3,
  "wp-includes-path": 3,
  "wp-content-path": 3,
  "rest-api-link": 3,
  "oembed-link": 2,
  header: 2,
  "wlwmanifest-link": 1,
  "edituri-link": 1,
  "theme-path": 3,
  "plugin-path": 3,
};

const MAX_DETAIL_LENGTH = 160;
const MAX_HTML_ASSETS = 500;
const MAX_RAW_MENTIONS = 100;
const SLUG_PATTERN = /^[a-z0-9][a-z0-9_-]*$/;
const THEME_PATH_RE =
  /\/wp-content\/themes\/([A-Za-z0-9][A-Za-z0-9_-]*)/i;
const PLUGIN_PATH_RE =
  /\/wp-content\/plugins\/([A-Za-z0-9][A-Za-z0-9_-]*)/i;
const MU_PLUGIN_PATH_RE =
  /\/wp-content\/mu-plugins\/([A-Za-z0-9][A-Za-z0-9_-]*)/i;
const EXPLICIT_VERSION_RE =
  /^\d+(?:\.\d+){0,3}(?:[-+][0-9A-Za-z][0-9A-Za-z.-]*)?$/;

function truncateDetail(value: string, maxLength: number): string {
  const collapsed = value.replace(/\s+/g, " ").trim();
  if (collapsed.length <= maxLength) {
    return collapsed;
  }
  return `${collapsed.slice(0, maxLength)}...`;
}

function snippetAround(text: string, index: number, matchLength: number): string {
  const start = Math.max(0, index - 30);
  const end = Math.min(text.length, index + matchLength + 30);
  return truncateDetail(text.slice(start, end), MAX_DETAIL_LENGTH);
}

function pushEvidence(
  store: Map<string, WpEvidence>,
  kind: WpEvidenceKind,
  detail: string,
  maxPerKind: number,
): void {
  const key = `${kind}:${detail}`;
  if (store.has(key)) {
    return;
  }
  let count = 0;
  for (const item of store.values()) {
    if (item.kind === kind) {
      count += 1;
    }
  }
  if (count >= maxPerKind) {
    return;
  }
  store.set(key, { kind, detail });
}

function hasEvidenceKind(
  store: Map<string, WpEvidence>,
  kind: WpEvidenceKind,
): boolean {
  for (const item of store.values()) {
    if (item.kind === kind) {
      return true;
    }
  }
  return false;
}

function parseExplicitVersion(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 40) {
    return null;
  }
  if (!EXPLICIT_VERSION_RE.test(trimmed)) {
    return null;
  }
  return trimmed;
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/**
 * Reads an explicit version from the `ver` or `version` query parameter.
 * The fragment (after `#`) is deliberately excluded from the search range.
 */
function explicitQueryVersion(rawUrl: string): string | null {
  const queryIndex = rawUrl.indexOf("?");
  if (queryIndex < 0) {
    return null;
  }
  const fragmentIndex = rawUrl.indexOf("#", queryIndex);
  const query =
    fragmentIndex >= 0
      ? rawUrl.slice(queryIndex + 1, fragmentIndex)
      : rawUrl.slice(queryIndex + 1);
  for (const pair of query.split("&")) {
    const eqIndex = pair.indexOf("=");
    const rawKey = eqIndex >= 0 ? pair.slice(0, eqIndex) : pair;
    const key = safeDecode(rawKey).toLowerCase();
    if (key !== "ver" && key !== "version") {
      continue;
    }
    const rawValue = eqIndex >= 0 ? pair.slice(eqIndex + 1) : "";
    return parseExplicitVersion(safeDecode(rawValue));
  }
  return null;
}

function pathOnlyOf(rawUrl: string): string {
  const cutIndex = rawUrl.search(/[?#]/);
  return cutIndex >= 0 ? rawUrl.slice(0, cutIndex) : rawUrl;
}

function slugFromPath(
  path: string,
  pattern: RegExp,
): string | null {
  const match = pattern.exec(path);
  const rawSlug = match?.[1];
  if (rawSlug === undefined) {
    return null;
  }
  const slug = rawSlug.toLowerCase();
  return SLUG_PATTERN.test(slug) ? slug : null;
}

function versionFromGeneratorContent(content: string): string | null {
  const match = /^wordpress(?:\s+(\S+))?/i.exec(content.trim());
  const token = match?.[1];
  if (token === undefined) {
    return null;
  }
  return parseExplicitVersion(token);
}

interface GeneratorHit {
  readonly content: string;
}

/** Handles both attribute orders found in generator meta tags. */
function findGeneratorContent(html: string): GeneratorHit | null {
  const nameFirst =
    /<meta\b[^>]*\bname\s*=\s*(["'])generator\1[^>]*?\bcontent\s*=\s*(["'])(.*?)\2[^>]*>/is.exec(
      html,
    );
  const nameFirstContent = nameFirst?.[3];
  if (nameFirstContent !== undefined) {
    return { content: nameFirstContent };
  }
  const contentFirst =
    /<meta\b[^>]*?\bcontent\s*=\s*(["'])(.*?)\1[^>]*?\bname\s*=\s*(["'])generator\3[^>]*>/is.exec(
      html,
    );
  const contentFirstValue = contentFirst?.[2];
  if (contentFirstValue !== undefined) {
    return { content: contentFirstValue };
  }
  return null;
}

/**
 * Detects WordPress, themes, and plugins from already-obtained public data.
 *
 * The first explicit version seen for a component is retained. Theme and
 * plugin versions come only from a `ver`/`version` query parameter on an
 * asset URL belonging to that slug. Core versions come only from the
 * generator tag, so a library version on a core asset (for example a
 * bundled script) is never reported as the WordPress version.
 */
export function detectWordPress(input: WpDetectInput): WpDetectResult {
  const html = input.html ?? "";
  const assetUrls = input.assetUrls ?? [];
  const headers = input.headers ?? {};

  const coreEvidence = new Map<string, WpEvidence>();
  const componentsByKey = new Map<string, MutableComponent>();
  let coreVersion: string | null = null;

  const registerComponent = (
    kind: WpComponentKind,
    slug: string,
    detail: string,
    version: string | null,
    urlKey: string | null,
  ): MutableComponent => {
    const key = `${kind}:${slug}`;
    const existing = componentsByKey.get(key);
    const component: MutableComponent =
      existing ?? {
        kind,
        slug,
        version: null,
        urls: new Set<string>(),
        evidence: new Map<string, WpEvidence>(),
      };
    if (existing === undefined) {
      componentsByKey.set(key, component);
    }
    if (component.version === null && version !== null) {
      component.version = version;
    }
    if (urlKey !== null) {
      component.urls.add(urlKey);
    }
    pushEvidence(
      component.evidence,
      kind === "theme" ? "theme-path" : "plugin-path",
      truncateDetail(detail, MAX_DETAIL_LENGTH),
      5,
    );
    return component;
  };

  const registerAsset = (rawUrl: string): void => {
    const url = rawUrl.trim();
    if (url.length === 0) {
      return;
    }
    const path = pathOnlyOf(url);
    const themeSlug = slugFromPath(path, THEME_PATH_RE);
    if (themeSlug !== null) {
      registerComponent(
        "theme",
        themeSlug,
        url,
        explicitQueryVersion(url),
        url,
      );
    } else {
      const pluginSlug =
        slugFromPath(path, PLUGIN_PATH_RE) ??
        slugFromPath(path, MU_PLUGIN_PATH_RE);
      if (pluginSlug !== null) {
        registerComponent(
          "plugin",
          pluginSlug,
          url,
          explicitQueryVersion(url),
          url,
        );
      }
    }
    const detail = truncateDetail(url, MAX_DETAIL_LENGTH);
    if (/\/wp-includes\//i.test(path)) {
      pushEvidence(coreEvidence, "wp-includes-path", detail, 3);
    }
    if (/\/wp-content\//i.test(path)) {
      pushEvidence(coreEvidence, "wp-content-path", detail, 3);
    }
    if (/\/wp-json(?:\/|$)/i.test(path)) {
      pushEvidence(coreEvidence, "rest-api-link", detail, 2);
    }
    if (/\/wp-json\/oembed\b/i.test(path)) {
      pushEvidence(coreEvidence, "oembed-link", detail, 2);
    }
  };

  // 1. Generator meta tag: strongest explicit core signal, may carry a version.
  const generator = findGeneratorContent(html);
  if (generator !== null) {
    const content = generator.content.trim();
    if (/^wordpress\b/i.test(content)) {
      pushEvidence(
        coreEvidence,
        "meta-generator",
        truncateDetail(`meta generator "${content}"`, MAX_DETAIL_LENGTH),
        1,
      );
      coreVersion = versionFromGeneratorContent(content);
    }
  }

  // 2. Link tags: REST API discovery, oEmbed discovery, and legacy clients.
  const linkTagPattern = /<link\b[^>]*>/gi;
  let linkCount = 0;
  for (const tagMatch of html.matchAll(linkTagPattern)) {
    linkCount += 1;
    if (linkCount > MAX_HTML_ASSETS) {
      break;
    }
    const tag = tagMatch[0];
    const detail = truncateDetail(tag, MAX_DETAIL_LENGTH);
    if (/oembed/i.test(tag)) {
      pushEvidence(coreEvidence, "oembed-link", detail, 2);
    } else if (/api\.w\.org/i.test(tag) || /wp-json/i.test(tag)) {
      pushEvidence(coreEvidence, "rest-api-link", detail, 2);
    }
    if (/wlwmanifest/i.test(tag)) {
      pushEvidence(coreEvidence, "wlwmanifest-link", detail, 1);
    }
    if (/\brel\s*=\s*(["'])edituri\1/i.test(tag)) {
      pushEvidence(coreEvidence, "edituri-link", detail, 1);
    }
  }

  // 3. Assets referenced from HTML attributes, then caller-supplied assets.
  const attributePattern = /\b(?:src|href)\s*=\s*(["'])(.*?)\1/gi;
  let attributeCount = 0;
  for (const attrMatch of html.matchAll(attributePattern)) {
    attributeCount += 1;
    if (attributeCount > MAX_HTML_ASSETS) {
      break;
    }
    const attrUrl = attrMatch[2];
    if (attrUrl !== undefined) {
      registerAsset(attrUrl);
    }
  }
  for (const assetUrl of assetUrls) {
    registerAsset(assetUrl);
  }

  // 4. Raw text mentions (inline scripts and text), only when not already
  //    covered by a structured asset or link-tag signal above.
  if (!hasEvidenceKind(coreEvidence, "wp-includes-path")) {
    const includesMatch = /wp-includes\//i.exec(html);
    if (includesMatch !== null) {
      pushEvidence(
        coreEvidence,
        "wp-includes-path",
        snippetAround(html, includesMatch.index, includesMatch[0].length),
        3,
      );
    }
  }
  if (!hasEvidenceKind(coreEvidence, "wp-content-path")) {
    const contentMatch = /wp-content\//i.exec(html);
    if (contentMatch !== null) {
      pushEvidence(
        coreEvidence,
        "wp-content-path",
        snippetAround(html, contentMatch.index, contentMatch[0].length),
        3,
      );
    }
  }
  if (!hasEvidenceKind(coreEvidence, "oembed-link")) {
    const oembedMatch = /wp-json\/oembed/i.exec(html);
    if (oembedMatch !== null) {
      pushEvidence(
        coreEvidence,
        "oembed-link",
        snippetAround(html, oembedMatch.index, oembedMatch[0].length),
        2,
      );
    }
  }
  if (!hasEvidenceKind(coreEvidence, "rest-api-link")) {
    const restMatch = /\bwp-json\b/i.exec(html);
    if (restMatch !== null) {
      pushEvidence(
        coreEvidence,
        "rest-api-link",
        snippetAround(html, restMatch.index, restMatch[0].length),
        2,
      );
    }
  }
  if (!hasEvidenceKind(coreEvidence, "wlwmanifest-link")) {
    const wlwMatch = /wlwmanifest/i.exec(html);
    if (wlwMatch !== null) {
      pushEvidence(
        coreEvidence,
        "wlwmanifest-link",
        snippetAround(html, wlwMatch.index, wlwMatch[0].length),
        1,
      );
    }
  }

  const rawMentionPatterns: ReadonlyArray<{
    readonly kind: WpComponentKind;
    readonly pattern: RegExp;
  }> = [
    { kind: "theme", pattern: /\/wp-content\/themes\/([A-Za-z0-9][A-Za-z0-9_-]*)(?=$|[\/?#\s"'<>\]\)])/gi },
    { kind: "plugin", pattern: /\/wp-content\/(?:mu-)?plugins\/([A-Za-z0-9][A-Za-z0-9_-]*)(?=$|[\/?#\s"'<>\]\)])/gi },
  ];
  for (const mention of rawMentionPatterns) {
    let mentionCount = 0;
    for (const rawMatch of html.matchAll(mention.pattern)) {
      mentionCount += 1;
      if (mentionCount > MAX_RAW_MENTIONS) {
        break;
      }
      const rawSlug = rawMatch[1];
      if (rawSlug === undefined) {
        continue;
      }
      const slug = rawSlug.toLowerCase();
      if (!SLUG_PATTERN.test(slug)) {
        continue;
      }
      const existing = componentsByKey.get(`${mention.kind}:${slug}`);
      if (existing !== undefined && existing.urls.size > 0) {
        continue;
      }
      registerComponent(
        mention.kind,
        slug,
        snippetAround(html, rawMatch.index, rawMatch[0].length),
        null,
        null,
      );
    }
  }

  // 5. Headers supplied by the caller (names are matched case-insensitively).
  for (const [headerName, headerValue] of Object.entries(headers)) {
    const name = headerName.trim();
    const value = headerValue.trim();
    if (value.length === 0) {
      continue;
    }
    if (
      name.toLowerCase() === "link" &&
      (/api\.w\.org/i.test(value) || /wp-json/i.test(value))
    ) {
      pushEvidence(
        coreEvidence,
        "rest-api-link",
        truncateDetail(`Link header: ${value}`, MAX_DETAIL_LENGTH),
        2,
      );
      continue;
    }
    if (/wordpress/i.test(value) || /wordpress/i.test(name)) {
      pushEvidence(
        coreEvidence,
        "header",
        truncateDetail(`${name}: ${value}`, MAX_DETAIL_LENGTH),
        3,
      );
    }
  }

  // 6. Aggregate core confidence from distinct evidence kinds.
  let score = 0;
  const seenKinds = new Set<WpEvidenceKind>();
  let hasGenerator = false;
  for (const item of coreEvidence.values()) {
    if (item.kind === "meta-generator") {
      hasGenerator = true;
    }
    if (!seenKinds.has(item.kind)) {
      seenKinds.add(item.kind);
      score += CORE_WEIGHTS[item.kind];
    }
  }

  let confidence: WpConfidence | null = null;
  if (hasGenerator || score >= 6) {
    confidence = "high";
  } else if (score >= 3) {
    confidence = "medium";
  } else if (score >= 1) {
    confidence = "low";
  }
  if (confidence === null && componentsByKey.size > 0) {
    confidence = "low";
  }

  const isWordPress = confidence !== null;
  const coreEvidenceList: WpEvidence[] = [...coreEvidence.values()];
  const components: WpComponent[] = [];

  if (confidence !== null) {
    components.push({
      name: "WordPress",
      slug: null,
      kind: "core",
      version: coreVersion,
      confidence,
      evidence: coreEvidenceList,
    });
  }

  const kindOrder: Readonly<Record<WpComponentKind, number>> = {
    core: 0,
    theme: 1,
    plugin: 2,
  };
  const sortedComponents = [...componentsByKey.values()].sort((a, b) => {
    const byKind = kindOrder[a.kind] - kindOrder[b.kind];
    if (byKind !== 0) {
      return byKind;
    }
    return a.slug < b.slug ? -1 : a.slug > b.slug ? 1 : 0;
  });

  if (isWordPress) {
    for (const component of sortedComponents) {
      const componentConfidence: WpConfidence =
        component.urls.size >= 2
          ? "high"
          : component.urls.size === 1
            ? "medium"
            : "low";
      components.push({
        name: component.slug,
        slug: component.slug,
        kind: component.kind,
        version: component.version,
        confidence: componentConfidence,
        evidence: [...component.evidence.values()],
      });
    }
  }

  return {
    isWordPress,
    confidence,
    components,
    evidence: coreEvidenceList,
  };
}
