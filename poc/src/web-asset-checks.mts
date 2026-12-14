/**
 * web-asset-checks — 同一オリジン資産の所見生成（純粋関数）。
 *
 * 入力は取り込み済み2モジュールの出力のみ:
 * - web-assets.mts の fetchSameOriginAssets 結果（マスク済み本文のみ保持）
 * - web-js-analysis.mts の analyzeJsBody / analyzeCssBody 結果
 * ネットワーク I/O は行わない。所見自体は判定しない（候補の棚卸し）。
 * 明示版候補は collectAssetLibraryCandidates 経由で CVE 候補照合へ渡せる（確認済みにしない）。
 *
 * 所見はすべて scoreable: false。category は既存分類（web-signals.mjs の
 * 'js' / 'external' / 'other'）に合わせ、形は WebCheck（web-types.mts）に揃える。
 * - ライブラリ候補: 版が明示できたもののみ。版なし候補は確定版として扱わない。
 * - 外部参照棚卸し: 取得対象外の外部オリジン資産と、本体中の外部参照。
 * - 危険API候補: candidate であり確定脆弱性ではないことを明示する。
 * - マスク通知: 機密らしき文字列があれば平文を含めず、マスク済み情報だけを出す。
 * - ソースマップ候補: 取得済み本文中の sourceMappingURL コメントだけを候補として出す。
 *   マップ本体は取得しない（追加リクエストなし）。クエリと data: 中身は載せない。
 * - ディレクトリ一覧候補: 取得済み本文が一覧ページらしい場合だけ候補として出す。
 * - 取得不足通知: 予算上限で取得・解析できなかった資産の件数と理由だけを
 *   未確認行として出す（A1 D11 / A16 R6）。予算内なら行を出さない。
 * 本モジュールは web-audit.mjs から buildWebAssetChecksFromFetch 経由で使う。
 * 資産取得そのものが失敗した場合は buildUnverifiedAssetChecks で未確認行を出すこと。
 */

import type {
  AssetFetchResult,
  AssetKind,
  CrossOriginAssetRef,
  FetchSameOriginAssetsResult,
} from "./web-assets.mjs";
import { maskSecrets } from "./web-assets.mjs";
import {
  analyzeCssBody,
  analyzeJsBody,
  maskSecretValues,
} from "./web-js-analysis.mjs";
import type {
  CssAnalysisResult,
  ExternalReference,
  JsAnalysisResult,
} from "./web-js-analysis.mjs";
import type { WebCheck } from "./web-types.mjs";
import { classifyVersion } from "./web-advisories.mjs";

export const ASSET_LIBRARY_CHECK_ID = "js-library-versions";
export const ASSET_EXTERNAL_CHECK_ID = "asset-external-references";
export const ASSET_DANGEROUS_API_CHECK_ID = "js-dangerous-api-candidates";
export const ASSET_MASKING_CHECK_ID = "asset-secret-masking";
export const ASSET_SOURCE_MAP_CHECK_ID = "asset-source-map-candidates";
export const ASSET_DIRECTORY_LISTING_CHECK_ID = "asset-directory-listing-candidates";
export const ASSET_FETCH_COVERAGE_CHECK_ID = "asset-fetch-coverage";

/** 1所見に載せる検出詳細の上限（超過分は件数だけを示す）。 */
export const MAX_ASSET_DETECTIONS = 100;

/**
 * Path B（資産解析）の明示版候補を CVE 照合へ渡すときの検出方法。
 * web-advisories の内容基準方法（filecontent 等）には含めないため、
 * この候補だけで確認済みにはならず、常に候補区分になる。
 */
export const ASSET_LIBRARY_CANDIDATE_METHOD = "asset-body-candidate";

/** CVE 照合へ渡す Path B 候補1件。方法は常に ASSET_LIBRARY_CANDIDATE_METHOD。 */
export interface AssetLibraryCandidateComponent {
  readonly name: string;
  readonly version: string;
  readonly method: string;
}

/**
 * 解析側の正規名から Retire.js 側の部品名への対応（実カタログ名に基づく）。
 * 一致する部品名がない候補はそのまま渡し、照合側で対象外になる。
 * AB3 precision review: common-word names three/moment/prototype are
 * intentionally NOT aliased (three->threejs, moment->moment.js and
 * prototype->prototypejs removed). Innocent first-party files such as
 * three-0.42.0.js must not false-match Retire components; those names pass
 * through unmapped and match nothing downstream.
 */
const RETIRE_COMPONENT_ALIASES: ReadonlyMap<string, string> = new Map<string, string>([
  ["angular", "angularjs"],
  ["backbone", "backbone.js"],
  ["chartjs", "chart.js"],
  ["underscore", "underscore.js"],
]);

/** 資産1件分の解析結果。種別に応じて js / css のどちらか一方が入る。 */
export interface AssetAnalysis {
  readonly url: string;
  readonly kind: AssetKind;
  readonly js: JsAnalysisResult | null;
  readonly css: CssAnalysisResult | null;
}

export interface BuildWebAssetChecksInput {
  readonly fetchResult: FetchSameOriginAssetsResult;
  /** 資産URL+種別で対応付ける解析結果。未対応の資産は未解析として扱う。 */
  readonly analyses: readonly AssetAnalysis[];
}

export interface VersionedLibraryDetection {
  readonly name: string;
  /** 明示表記から得た版のみ（版なし候補は所見に載せない）。 */
  readonly version: string;
  readonly confidence: string;
  readonly assetUrl: string;
  readonly evidenceKinds: readonly string[];
}

export interface ExternalReferenceDetection {
  readonly origin: string | null;
  readonly host: string | null;
  readonly referenceKind: string;
  readonly assetKind: AssetKind;
  readonly assetUrl: string;
}

export interface DangerousApiDetection {
  readonly kind: string;
  readonly assetUrl: string;
  readonly line: number;
  readonly column: number;
  readonly snippet: string;
  /** 候補であり確定脆弱性ではない。 */
  readonly confirmedVulnerability: false;
}

export interface MaskedSecretDetection {
  readonly kind: string;
  readonly assetUrl: string;
  readonly line: number;
  /** マスク済みの値だけ。平文は持たない。 */
  readonly maskedValue: string;
}

/** sourceMappingURL コメントの参照先の種類。 */
export type SourceMapTargetKind = "external-file" | "inline-data" | "remote";

export interface SourceMapDetection {
  readonly assetUrl: string;
  readonly assetKind: AssetKind;
  readonly line: number;
  readonly targetKind: SourceMapTargetKind;
  /**
   * クエリを除いた参照先（data: の場合は null。中身は載せない）。
   * 候補であり確定脆弱性ではない。
   */
  readonly mapUrl: string | null;
  readonly confirmedVulnerability: false;
}

export interface DirectoryListingDetection {
  readonly assetUrl: string;
  readonly assetKind: AssetKind;
  readonly line: number;
  /** 検出した一覧シグネチャ名。2種類以上がそろった場合だけ候補にする。 */
  readonly markers: readonly string[];
  readonly confirmedVulnerability: false;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function analysisKey(url: string, kind: AssetKind): string {
  return `${kind}\n${url}`;
}

function filenameOf(url: string): string {
  try {
    const pathname = new URL(url).pathname;
    const base = pathname.split("/").filter((part: string): boolean => part.length > 0).pop();
    return base ?? url;
  } catch {
    return url;
  }
}

/**
 * 取得結果のマスク済み本文だけを解析し、資産対応の解析結果を返す。
 * ok でない資産・マスク済み本文のない資産は解析しない（null のまま）。
 */
export function analyzeFetchedAssets(
  fetchResult: FetchSameOriginAssetsResult,
): readonly AssetAnalysis[] {
  const raw: unknown = fetchResult;
  if (!isRecord(raw) || !Array.isArray(raw["fetched"])) {
    throw new TypeError("analyzeFetchedAssets: fetchResult.fetched must be an array");
  }
  const analyses: AssetAnalysis[] = [];
  for (const entry of fetchResult.fetched) {
    const asset: AssetFetchResult = entry;
    if (!asset.ok || asset.maskedText === null) {
      analyses.push({ url: asset.url, kind: asset.kind, js: null, css: null });
      continue;
    }
    const filename = filenameOf(asset.url);
    if (asset.kind === "script") {
      analyses.push({
        url: asset.url,
        kind: asset.kind,
        js: analyzeJsBody({ content: asset.maskedText, filename }),
        css: null,
      });
    } else {
      analyses.push({
        url: asset.url,
        kind: asset.kind,
        js: null,
        css: analyzeCssBody({ content: asset.maskedText, filename }),
      });
    }
  }
  return analyses;
}

function originOf(url: string): string | null {
  try {
    const parsed = new URL(url);
    return parsed.origin === "null" ? null : parsed.origin;
  } catch {
    return null;
  }
}

function hostOf(url: string): string | null {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

/** クエリとフラグメントを取り除いたURL（秘密らしき値の転記を防ぐ）。 */
function urlWithoutQuery(url: string): string {
  try {
    const parsed = new URL(url);
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return url.split(/[?#]/)[0] ?? url;
  }
}

function truncateNote(shown: number, total: number): string {
  return total > shown ? `（先頭 ${String(shown)} 件を表示）` : "";
}

interface PairedAsset {
  readonly fetched: AssetFetchResult;
  readonly analysis: AssetAnalysis | null;
}

function pairAssets(input: BuildWebAssetChecksInput): PairedAsset[] {
  const byKey = new Map<string, AssetAnalysis>();
  for (const analysis of input.analyses) {
    byKey.set(analysisKey(analysis.url, analysis.kind), analysis);
  }
  return input.fetchResult.fetched.map((fetched: AssetFetchResult): PairedAsset => ({
    fetched,
    analysis: byKey.get(analysisKey(fetched.url, fetched.kind)) ?? null,
  }));
}

/**
 * 資産解析の明示版候補を CVE 照合用コンポーネントとして集める（純粋関数）。
 * 方法は ASSET_LIBRARY_CANDIDATE_METHOD のみとし、確認済みにしない。
 * 切り捨て本文・失敗した取得・版なし候補・低信頼度（汎用名）の候補は渡さない。
 * Fail-closed: truncated は false の明示だけを通過させ、confidence は
 * high/medium のホワイトリストだけを通過させ、js.libraries が配列でなければ
 * その資産を丸ごと飛ばす（例外にしない）。
 * 版の妥当性は web-advisories の classifyVersion で判定する。
 */
export function collectAssetLibraryCandidates(
  input: BuildWebAssetChecksInput,
): readonly AssetLibraryCandidateComponent[] {
  const raw: unknown = input;
  if (!isRecord(raw) || !isRecord(raw["fetchResult"]) || !Array.isArray(raw["analyses"])) {
    throw new TypeError(
      "collectAssetLibraryCandidates: input must have fetchResult and analyses array",
    );
  }
  const candidates: AssetLibraryCandidateComponent[] = [];
  const seen = new Set<string>();
  for (const pair of pairAssets(input)) {
    const truncated: unknown = pair.fetched.truncated;
    if (!pair.fetched.ok || truncated !== false || pair.fetched.maskedText === null) continue;
    const js = pair.analysis?.js ?? null;
    if (js === null) continue;
    const rawLibraries: unknown = js.libraries;
    if (!Array.isArray(rawLibraries)) continue;
    for (const rawLib of rawLibraries) {
      if (!isRecord(rawLib)) continue;
      const libName: unknown = rawLib["name"];
      const libVersion: unknown = rawLib["version"];
      const libConfidence: unknown = rawLib["confidence"];
      if (typeof libName !== "string" || libVersion === null) continue;
      if (libConfidence !== "high" && libConfidence !== "medium") continue;
      const classified = classifyVersion(libVersion);
      if (classified.kind === "invalid") continue;
      const name = RETIRE_COMPONENT_ALIASES.get(libName) ?? libName;
      const key = `${name}\n${classified.version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      candidates.push({ name, version: classified.version, method: ASSET_LIBRARY_CANDIDATE_METHOD });
      if (candidates.length >= MAX_ASSET_DETECTIONS) return candidates;
    }
  }
  return candidates;
}

function libraryCheck(pairs: readonly PairedAsset[]): WebCheck {
  const detections: VersionedLibraryDetection[] = [];
  let versionlessCount = 0;
  let jsAnalyzed = false;
  let cssAnalyzed = false;
  for (const pair of pairs) {
    if (pair.analysis?.css !== null && pair.analysis?.css !== undefined) cssAnalyzed = true;
    const js = pair.analysis?.js ?? null;
    if (js === null) continue;
    jsAnalyzed = true;
    for (const lib of js.libraries) {
      if (lib.version === null) {
        versionlessCount += 1;
        continue;
      }
      detections.push({
        name: lib.name,
        version: lib.version,
        confidence: lib.confidence,
        assetUrl: urlWithoutQuery(pair.fetched.url),
        evidenceKinds: lib.evidence.map((ev): string => ev.kind),
      });
    }
  }
  const base = {
    id: ASSET_LIBRARY_CHECK_ID,
    title: "JavaScript ライブラリの明示版候補",
    category: "js",
    scoreable: false,
    source: "同一オリジン資産の本体（マスク済み）に対する静的解析の識別結果",
    criterion:
      "ファイル名・冒頭コメント等の明示表記で版が得られたライブラリ候補だけを記録します。"
      + "版表記のない候補は版を推測せず、確定版として扱いません。",
    recommendation: "依存関係一覧やロックファイルで実際のライブラリ名・バージョンを確認してください。",
    verify: "管理者が確定した製品名・版と、公開資産の識別結果を照合します。",
  };
  if (!jsAnalyzed) {
    return {
      ...base,
      status: cssAnalyzed ? "not-applicable" : "unverified",
      detections: [],
      observedValue: cssAnalyzed
        ? "解析した資産に JavaScript がないため対象外です。"
        : "解析できた JavaScript 資産がないため未確認です。",
      evidence: "資産本体の取得・解析ができていないため、ライブラリと版は未確認です。",
    };
  }
  const shown = detections.slice(0, MAX_ASSET_DETECTIONS);
  return {
    ...base,
    status: detections.length > 0 ? "observed" : "unverified",
    ...(detections.length > 0 ? { evidenceLevel: "inferred" } : {}),
    detections: shown,
    observedValue: [
      detections.length > 0
        ? `${String(detections.length)} 件の明示版候補。${shown.map((d): string => `${d.name} ${d.version}`).join("、")}${truncateNote(shown.length, detections.length)}`
        : "版が明示できたライブラリ候補はありませんでした",
      `版表記なしの候補 ${String(versionlessCount)} 件は確定版として扱いません`,
    ].join("。"),
    evidence:
      "資産本体の明示表記からの推定です。稼働中の版・依存関係・脆弱性の有無は未確認であり、"
      + "本所見自体は CVE 照合を行いません。明示版候補は CVE 候補として照合されますが確認済みにはなりません。",
  };
}

function externalCheck(
  pairs: readonly PairedAsset[],
  externalRefs: readonly CrossOriginAssetRef[],
): WebCheck {
  const detections: ExternalReferenceDetection[] = [];
  const seen = new Set<string>();
  const origins = new Set<string>();
  const push = (detection: ExternalReferenceDetection): void => {
    const key = `${detection.referenceKind}\n${detection.origin ?? ""}\n${detection.host ?? ""}\n${detection.assetUrl}`;
    if (seen.has(key)) return;
    seen.add(key);
    detections.push(detection);
    if (detection.origin !== null) origins.add(detection.origin);
  };
  for (const ref of externalRefs) {
    push({
      origin: originOf(ref.url),
      host: hostOf(ref.url),
      referenceKind: "cross-origin-asset",
      assetKind: ref.kind,
      assetUrl: urlWithoutQuery(ref.url),
    });
  }
  let anyAnalyzed = false;
  for (const pair of pairs) {
    const refs: readonly ExternalReference[] = [
      ...(pair.analysis?.js?.externalReferences ?? []),
      ...(pair.analysis?.css?.externalReferences ?? []),
    ];
    if (pair.analysis?.js !== null && pair.analysis?.js !== undefined) anyAnalyzed = true;
    if (pair.analysis?.css !== null && pair.analysis?.css !== undefined) anyAnalyzed = true;
    for (const ref of refs) {
      if (!ref.external) continue;
      push({
        origin: ref.origin,
        host: ref.host,
        referenceKind: ref.kind,
        assetKind: pair.fetched.kind,
        assetUrl: urlWithoutQuery(pair.fetched.url),
      });
    }
  }
  const base = {
    id: ASSET_EXTERNAL_CHECK_ID,
    title: "資産本体内の外部参照の棚卸し",
    category: "external",
    scoreable: false,
    source: "同一オリジン資産の本体（マスク済み）と、取得対象外だった外部オリジン資産参照",
    criterion:
      "本体中に現れる外部オリジンへの参照と、取得せず参照情報だけを返した外部オリジン資産を棚卸しします。"
      + "参照先はオリジンとホストまでとし、クエリ等の詳細は転記しません。",
    recommendation: "外部参照の提供元と用途を棚卸しし、不要な参照を削除してください。",
    verify: "棚卸し結果と、ブラウザで実際に読み込まれる資産を照合します。",
  };
  const analyzable = anyAnalyzed || externalRefs.length > 0;
  const shown = detections.slice(0, MAX_ASSET_DETECTIONS);
  return {
    ...base,
    status: analyzable ? "observed" : "unverified",
    detections: shown,
    observedValue: analyzable
      ? `外部参照 ${String(detections.length)} 件（${String(origins.size)} オリジン）。${shown.map((d): string => d.origin ?? d.host ?? "(不明)").join("、")}${truncateNote(shown.length, detections.length)}`
      : "外部参照を棚卸しできる資産本体がありませんでした。",
    evidence:
      "静的な参照に限ります。実際の読み込み、転送、動的に追加された参照は未確認です。",
  };
}

/**
 * 資産断片への合成マスク（maskSecretValues(maskSecrets(...)))。
 * maskSecretValues 単独では取りこぼす Basic 資格情報・URL クエリの
 * トークン等も含めて最も広く伏字化する（R11-07）。
 */
function maskSnippet(text: string): string {
  return maskSecretValues(maskSecrets(text).maskedText);
}

function dangerousApiCheck(pairs: readonly PairedAsset[]): WebCheck {
  const detections: DangerousApiDetection[] = [];
  let jsAnalyzed = false;
  let cssAnalyzed = false;
  for (const pair of pairs) {
    if (pair.analysis?.css !== null && pair.analysis?.css !== undefined) cssAnalyzed = true;
    const js = pair.analysis?.js ?? null;
    if (js === null) continue;
    jsAnalyzed = true;
    for (const candidate of js.securityCandidates) {
      detections.push({
        kind: candidate.kind,
        assetUrl: urlWithoutQuery(pair.fetched.url),
        line: candidate.line,
        column: candidate.column,
        snippet: maskSnippet(candidate.snippet),
        confirmedVulnerability: false,
      });
    }
  }
  const base = {
    id: ASSET_DANGEROUS_API_CHECK_ID,
    title: "危険な旧式 API の出現候補",
    category: "js",
    scoreable: false,
    source: "同一オリジン JavaScript 本体（マスク済み）に対する静的解析の候補検出",
    criterion:
      "eval 等の危険な旧式 API の出現を候補として記録します。これは候補であり、"
      + "確定脆弱性ではありません。文字列やコメント中の出現も含み得ます。",
    recommendation: "候補箇所の文脈（入力の出所と用途）を確認してください。",
    verify: "利用箇所のデータ流れを目視で確認し、影響の有無を個別に判定します。",
  };
  if (!jsAnalyzed) {
    return {
      ...base,
      status: cssAnalyzed ? "not-applicable" : "unverified",
      confirmedVulnerability: false,
      candidateOnly: true,
      detections: [],
      observedValue: cssAnalyzed
        ? "解析した資産に JavaScript がないため対象外です。"
        : "解析できた JavaScript 資産がないため未確認です。",
      evidence: "資産本体の取得・解析ができていないため、候補の有無は未確認です。",
    };
  }
  const shown = detections.slice(0, MAX_ASSET_DETECTIONS);
  return {
    ...base,
    status: detections.length > 0 ? "review" : "observed",
    confirmedVulnerability: false,
    candidateOnly: true,
    detections: shown,
    observedValue: detections.length > 0
      ? `候補 ${String(detections.length)} 件（確定脆弱性ではありません）。${shown.map((d): string => `${d.kind}@${String(d.line)}`).join("、")}${truncateNote(shown.length, detections.length)}`
      : "危険な旧式 API の候補は確認できませんでした（確定脆弱性ではありません）。",
    evidence:
      "出現候補にすぎません。入力の出所・実行文脈・到達可能性は未確認であり、"
      + "本所見だけでは脆弱性と断定できません。",
  };
}

function maskingCheck(
  pairs: readonly PairedAsset[],
  fetchResult: FetchSameOriginAssetsResult,
): WebCheck | null {
  const detections: MaskedSecretDetection[] = [];
  for (const pair of pairs) {
    const js = pair.analysis?.js ?? null;
    if (js === null) continue;
    for (const secret of js.secretCandidates) {
      detections.push({
        kind: secret.kind,
        assetUrl: urlWithoutQuery(pair.fetched.url),
        line: secret.line,
        maskedValue: secret.maskedValue,
      });
    }
  }
  const maskedCount = fetchResult.totalMaskedCount;
  const perAssetMasked = pairs.reduce(
    (sum: number, pair: PairedAsset): number => sum + pair.fetched.maskedCount,
    0,
  );
  const totalMasked = Math.max(maskedCount, perAssetMasked);
  if (totalMasked <= 0 && detections.length === 0) return null;
  const shown = detections.slice(0, MAX_ASSET_DETECTIONS);
  return {
    id: ASSET_MASKING_CHECK_ID,
    title: "機密らしき文字列のマスク実施",
    category: "other",
    status: "review",
    scoreable: false,
    source: "同一オリジン資産本体の取得時マスクと、静的解析の機密候補検出",
    criterion:
      "取得時に機密らしき文字列をマスクした件数と、解析で見つかった機密候補を記録します。"
      + "平文は所見に含めず、マスク済みの情報だけを載せます。",
    recommendation: "公開資産に機密が含まれていないか、提供元で確認してください。",
    verify: "提供元の資産管理台帳で該当箇所を確認します。",
    detections: shown,
    observedValue: [
      `機密らしき文字列を ${String(totalMasked)} 件マスクしました`,
      detections.length > 0
        ? `機密候補 ${String(detections.length)} 件（平文は含めません）${truncateNote(shown.length, detections.length)}`
        : "解析上の機密候補はありませんでした",
    ].join("。"),
    evidence:
      "マスクは保守的な文字列置換であり、実際の秘密かどうかは未確認です。"
      + "本所見に平文の秘密は含まれません。",
  };
}

// --- ソースマップ参照コメントとディレクトリ一覧候補（取得済み本文のみ。追加取得なし） ---

/** 資産1件から拾う候補の上限（超過分は件数だけを示す）。 */
const MAX_CANDIDATES_PER_ASSET = 20;

function lineNumberAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function sanitizeMapTarget(
  rawValue: string,
  assetUrl: string,
): { readonly targetKind: SourceMapTargetKind; readonly mapUrl: string | null } {
  const value = rawValue.trim();
  if (/^data:/i.test(value)) {
    return { targetKind: "inline-data", mapUrl: null };
  }
  if (/^https?:\/\//i.test(value)) {
    try {
      const parsed = new URL(value);
      return { targetKind: "remote", mapUrl: `${parsed.origin}${parsed.pathname}` };
    } catch {
      return { targetKind: "remote", mapUrl: urlWithoutQuery(value) };
    }
  }
  if (value.startsWith("//")) {
    return { targetKind: "remote", mapUrl: value.split(/[?#]/)[0] ?? value };
  }
  try {
    const resolved = new URL(value, assetUrl);
    return {
      targetKind: "external-file",
      mapUrl: `${resolved.origin}${resolved.pathname}`,
    };
  } catch {
    return { targetKind: "external-file", mapUrl: urlWithoutQuery(value) };
  }
}

function findSourceMapDetections(pair: PairedAsset): SourceMapDetection[] {
  const text = pair.fetched.maskedText;
  if (!pair.fetched.ok || text === null) return [];
  const pattern = /(?:\/\/[#@]\s*sourceMappingURL=([^\s'"]+)|\/\*[#@]\s*sourceMappingURL=([^\s'"]+?)\s*\*\/)/g;
  const detections: SourceMapDetection[] = [];
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(text)) !== null && detections.length < MAX_CANDIDATES_PER_ASSET) {
    const rawValue = match[1] ?? match[2] ?? "";
    if (rawValue.length === 0) continue;
    const { targetKind, mapUrl } = sanitizeMapTarget(rawValue, pair.fetched.url);
    detections.push({
      assetUrl: urlWithoutQuery(pair.fetched.url),
      assetKind: pair.fetched.kind,
      line: lineNumberAt(text, match.index),
      targetKind,
      mapUrl,
      confirmedVulnerability: false,
    });
  }
  return detections;
}

const LISTING_MARKERS: readonly { readonly name: string; readonly pattern: RegExp }[] = [
  { name: "index-of", pattern: /index of\s+\//i },
  { name: "parent-directory", pattern: /parent directory/i },
  { name: "directory-listing-for", pattern: /directory listing for/i },
  { name: "dir-bracket", pattern: /\[dir\]/i },
  { name: "listing-table-header", pattern: /last modified[\s\S]{0,120}?\bsize\b/i },
];

const LISTING_HTML_HEAD = /<\s*(?:!doctype\s+html|html|title|a\b[^>]*\bhref|table|h1)[\s>]/i;

function findDirectoryListingDetection(pair: PairedAsset): DirectoryListingDetection | null {
  const text = pair.fetched.maskedText;
  if (!pair.fetched.ok || text === null) return null;
  if (!LISTING_HTML_HEAD.test(text.slice(0, 8192))) return null;
  const markers: string[] = [];
  let firstIndex = -1;
  for (const marker of LISTING_MARKERS) {
    const match = marker.pattern.exec(text);
    if (match === null) continue;
    markers.push(marker.name);
    if (firstIndex === -1 || match.index < firstIndex) firstIndex = match.index;
  }
  if (markers.length < 2 || firstIndex === -1) return null;
  return {
    assetUrl: urlWithoutQuery(pair.fetched.url),
    assetKind: pair.fetched.kind,
    line: lineNumberAt(text, firstIndex),
    markers,
    confirmedVulnerability: false,
  };
}

function sourceMapCheck(pairs: readonly PairedAsset[]): WebCheck | null {
  const detections: SourceMapDetection[] = [];
  for (const pair of pairs) detections.push(...findSourceMapDetections(pair));
  if (detections.length === 0) return null;
  const shown = detections.slice(0, MAX_ASSET_DETECTIONS);
  return {
    id: ASSET_SOURCE_MAP_CHECK_ID,
    title: "ソースマップ参照コメントの候補",
    category: "other",
    status: "review",
    scoreable: false,
    confirmedVulnerability: false,
    candidateOnly: true,
    source: "同一オリジン資産本体（マスク済み）中の sourceMappingURL コメント",
    criterion:
      "取得済み資産本体中の sourceMappingURL コメントを候補として記録します。マップ本体は取得しておらず、"
      + "公開可否と内容は未確認です。OSS バンドルのマップは公開が通常であり、参照の存在だけでは情報漏えいと断定できません。",
    recommendation: "参照先マップの公開要否と、提供元ソースが含まれるか確認してください。",
    verify: "提供元のビルド設定で source map の出力先と公開範囲を確認します。",
    detections: shown,
    observedValue:
      `ソースマップ参照候補 ${String(detections.length)} 件（確定脆弱性ではありません）。`
      + `${shown.map((d): string => `${d.targetKind}@${String(d.line)}`).join("、")}${truncateNote(shown.length, detections.length)}`,
    evidence:
      "コメントの存在に限ります。マップ本体は未取得であり、含まれるソースの範囲は未確認です。"
      + "本所見だけでは脆弱性と断定できません。",
  };
}

function directoryListingCheck(pairs: readonly PairedAsset[]): WebCheck | null {
  const detections: DirectoryListingDetection[] = [];
  for (const pair of pairs) {
    const detection = findDirectoryListingDetection(pair);
    if (detection !== null) detections.push(detection);
  }
  if (detections.length === 0) return null;
  const shown = detections.slice(0, MAX_ASSET_DETECTIONS);
  return {
    id: ASSET_DIRECTORY_LISTING_CHECK_ID,
    title: "ディレクトリ一覧表示の候補",
    category: "other",
    status: "review",
    scoreable: false,
    confirmedVulnerability: false,
    candidateOnly: true,
    source: "同一オリジン資産として取得した本文（一覧ページのシグネチャが2種類以上そろう場合）",
    criterion:
      "取得済み本文に一覧ページのシグネチャが2種類以上あり、HTML 構造も確認できた場合だけ候補として記録します。"
      + "単一の語句や文字列中の出現では候補にしません。",
    recommendation: "対象 URL の提示内容が意図したものか提供元で確認してください。",
    verify: "対象 URL を開き、一覧表示かどうか目視で確認します。",
    detections: shown,
    observedValue:
      `ディレクトリ一覧らしき候補 ${String(detections.length)} 件（確定脆弱性ではありません）。`
      + `${shown.map((d): string => `${d.markers.join("+")}@${String(d.line)}`).join("、")}${truncateNote(shown.length, detections.length)}`,
    evidence:
      "取得済み本文の構造に限ります。実際の公開範囲と意図は未確認であり、"
      + "本所見だけでは脆弱性と断定できません。",
  };
}

/**
 * 予算超過で取得・解析できなかった資産の未確認行（A1 D11 / A16 R6）。
 * skipReason 付きの未試行資産に加え、合計上限で本文を捨てた試行済み資産
 * （error "over-total-limit"）も数える。件数と理由コードだけを出し、
 * 資産URLは載せない（A1 D9）。予算内であれば行自体を出さない。
 */
function budgetCoverageCheck(fetchResult: FetchSameOriginAssetsResult): WebCheck | null {
  const fetched: readonly AssetFetchResult[] = Array.isArray(fetchResult.fetched)
    ? fetchResult.fetched
    : [];
  const externalCount = Array.isArray(fetchResult.external) ? fetchResult.external.length : 0;
  let okCount = 0;
  let attemptedCount = 0;
  const buckets = new Map<string, { readonly kind: AssetKind; readonly reason: string; count: number }>();
  const addBucket = (kind: AssetKind, reason: string): void => {
    const key = `${kind}\n${reason}`;
    const existing = buckets.get(key);
    if (existing) existing.count += 1;
    else buckets.set(key, { kind, reason, count: 1 });
  };
  for (const asset of fetched) {
    if (asset.attempted) attemptedCount += 1;
    if (asset.ok) okCount += 1;
    if (
      !asset.attempted &&
      typeof asset.skipReason === "string" &&
      asset.skipReason.length > 0
    ) {
      addBucket(asset.kind, asset.skipReason);
    } else if (asset.attempted && asset.error === "over-total-limit") {
      addBucket(asset.kind, "over-total-limit");
    }
  }
  const skippedCount = [...buckets.values()].reduce((sum: number, bucket): number => sum + bucket.count, 0);
  if (skippedCount === 0) return null;
  const kindOrder = (kind: AssetKind): number => (kind === "script" ? 0 : 1);
  const reasonOrder = (reason: string): number =>
    reason === "over-count-limit" ? 0 : reason === "over-total-limit" ? 1 : 2;
  const parts = [...buckets.values()]
    .sort(
      (a, b): number =>
        kindOrder(a.kind) - kindOrder(b.kind) ||
        reasonOrder(a.reason) - reasonOrder(b.reason) ||
        a.reason.localeCompare(b.reason),
    )
    .map(
      (bucket): string =>
        `${bucket.kind === "script" ? "スクリプト" : "スタイルシート"} ${String(bucket.count)} 件（${bucket.reason}）`,
    );
  return {
    id: ASSET_FETCH_COVERAGE_CHECK_ID,
    title: "予算超過で取得・解析できなかった資産",
    category: "other",
    status: "unverified",
    scoreable: false,
    source: "同一オリジン資産の取得結果（試行・成功・予算省略の集計）",
    criterion:
      "資産取得の予算（件数・合計バイト数）を超えて取得・解析できなかった資産がある場合は、件数と理由を未確認として記録します。"
      + "未取得の資産を問題なしとして扱うことはありません。",
    recommendation: "省略された資産を含め、公開資産の一覧と予算の範囲を確認してください。",
    verify: "取得結果の集計（成功・試行・省略・外部参照の件数）と資産参照の一覧を照合します。",
    detections: [],
    observedValue:
      `予算の上限により ${String(skippedCount)} 件の資産を取得・解析できませんでした（${parts.join("、")}）。`
      + `取得 ${String(okCount)} 件、試行 ${String(attemptedCount)} 件、外部参照 ${String(externalCount)} 件。未取得の資産は未確認です。`,
    evidence:
      "省略された資産の本体は解析できていません。本所見は件数と理由コードだけを示し、資産のURLや本文は含みません。",
  };
}

/**
 * 取得結果と解析結果から WebCheck 形の所見配列を生成する（純粋関数）。
 * 全所見 scoreable: false。版の確定・脆弱性の確定はしない。
 */
export function buildWebAssetChecks(input: BuildWebAssetChecksInput): WebCheck[] {
  const raw: unknown = input;
  if (!isRecord(raw) || !isRecord(raw["fetchResult"]) || !Array.isArray(raw["analyses"])) {
    throw new TypeError(
      "buildWebAssetChecks: input must have fetchResult and analyses array",
    );
  }
  const fetchResult = input.fetchResult;
  const pairs = pairAssets(input);
  const checks: WebCheck[] = [
    libraryCheck(pairs),
    externalCheck(pairs, fetchResult.external),
    dangerousApiCheck(pairs),
  ];
  const coverage = budgetCoverageCheck(fetchResult);
  if (coverage !== null) checks.push(coverage);
  const masking = maskingCheck(pairs, fetchResult);
  if (masking !== null) checks.push(masking);
  const sourceMap = sourceMapCheck(pairs);
  if (sourceMap !== null) checks.push(sourceMap);
  const listing = directoryListingCheck(pairs);
  if (listing !== null) checks.push(listing);
  return checks;
}

/** 取得結果だけから、マスク済み本文の解析まで含めて所見を生成する。 */
export function buildWebAssetChecksFromFetch(
  fetchResult: FetchSameOriginAssetsResult,
): WebCheck[] {
  return buildWebAssetChecks({
    fetchResult,
    analyses: analyzeFetchedAssets(fetchResult),
  });
}

/**
 * 資産取得・解析そのものが失敗した場合の未確認行。
 * 行を消すと「問題なし」に見えるため、失敗時はこの配列を返すこと。
 * マスク通知行は含めない（マスクしたものがないため）。
 */
export function buildUnverifiedAssetChecks(): WebCheck[] {
  const common = {
    status: "unverified",
    scoreable: false,
    detections: [],
    observedValue: "資産本体の取得・解析ができていないため未確認です。",
    evidence: "資産の取得・解析に失敗したため未確認です。失敗を問題なしとして扱いません。",
  };
  return [
    {
      ...common,
      id: ASSET_LIBRARY_CHECK_ID,
      title: "JavaScript ライブラリの明示版候補",
      category: "js",
      source: "同一オリジン資産の本体（マスク済み）に対する静的解析の識別結果",
      criterion:
        "ファイル名・冒頭コメント等の明示表記で版が得られたライブラリ候補だけを記録します。"
        + "版表記のない候補は版を推測せず、確定版として扱いません。",
      recommendation: "依存関係一覧やロックファイルで実際のライブラリ名・バージョンを確認してください。",
      verify: "管理者が確定した製品名・版と、公開資産の識別結果を照合します。",
    },
    {
      ...common,
      id: ASSET_EXTERNAL_CHECK_ID,
      title: "資産本体内の外部参照の棚卸し",
      category: "external",
      source: "同一オリジン資産の本体（マスク済み）と、取得対象外だった外部オリジン資産参照",
      criterion:
        "本体中に現れる外部オリジンへの参照と、取得せず参照情報だけを返した外部オリジン資産を棚卸しします。"
        + "参照先はオリジンとホストまでとし、クエリ等の詳細は転記しません。",
      recommendation: "外部参照の提供元と用途を棚卸しし、不要な参照を削除してください。",
      verify: "棚卸し結果と、ブラウザで実際に読み込まれる資産を照合します。",
    },
    {
      ...common,
      id: ASSET_DANGEROUS_API_CHECK_ID,
      title: "危険な旧式 API の出現候補",
      category: "js",
      confirmedVulnerability: false,
      candidateOnly: true,
      source: "同一オリジン JavaScript 本体（マスク済み）に対する静的解析の候補検出",
      criterion:
        "eval 等の危険な旧式 API の出現を候補として記録します。これは候補であり、"
        + "確定脆弱性ではありません。文字列やコメント中の出現も含み得ます。",
      recommendation: "候補箇所の文脈（入力の出所と用途）を確認してください。",
      verify: "利用箇所のデータ流れを目視で確認し、影響の有無を個別に判定します。",
    },
    {
      ...common,
      id: ASSET_SOURCE_MAP_CHECK_ID,
      title: "ソースマップ参照コメントの候補",
      category: "other",
      confirmedVulnerability: false,
      candidateOnly: true,
      source: "同一オリジン資産本体（マスク済み）中の sourceMappingURL コメント",
      criterion:
        "取得済み資産本体中の sourceMappingURL コメントを候補として記録します。マップ本体は取得しておらず、"
        + "公開可否と内容は未確認です。OSS バンドルのマップは公開が通常であり、参照の存在だけでは情報漏えいと断定できません。",
      recommendation: "参照先マップの公開要否と、提供元ソースが含まれるか確認してください。",
      verify: "提供元のビルド設定で source map の出力先と公開範囲を確認します。",
    },
    {
      ...common,
      id: ASSET_DIRECTORY_LISTING_CHECK_ID,
      title: "ディレクトリ一覧表示の候補",
      category: "other",
      confirmedVulnerability: false,
      candidateOnly: true,
      source: "同一オリジン資産として取得した本文（一覧ページのシグネチャが2種類以上そろう場合）",
      criterion:
        "取得済み本文に一覧ページのシグネチャが2種類以上あり、HTML 構造も確認できた場合だけ候補として記録します。"
        + "単一の語句や文字列中の出現では候補にしません。",
      recommendation: "対象 URL の提示内容が意図したものか提供元で確認してください。",
      verify: "対象 URL を開き、一覧表示かどうか目視で確認します。",
    },
  ];
}




