/**
 * web-asset-checks — 同一オリジン資産の所見生成（純粋関数）。
 *
 * 入力は取り込み済み2モジュールの出力のみ:
 * - web-assets.mts の fetchSameOriginAssets 結果（マスク済み本文のみ保持）
 * - web-js-analysis.mts の analyzeJsBody / analyzeCssBody 結果
 * ネットワーク I/O は行わない。判定もしない（所見は候補の棚卸し）。
 *
 * 所見はすべて scoreable: false。category は既存分類（web-signals.mjs の
 * 'js' / 'external' / 'other'）に合わせ、形は WebCheck（web-types.mts）に揃える。
 * - ライブラリ候補: 版が明示できたもののみ。版なし候補は確定版として扱わない。
 * - 外部参照棚卸し: 取得対象外の外部オリジン資産と、本体中の外部参照。
 * - 危険API候補: candidate であり確定脆弱性ではないことを明示する。
 * - マスク通知: 機密らしき文字列があれば平文を含めず、マスク済み情報だけを出す。
 * 本モジュールは web-audit.mjs へ取り込まない（配線は親が別途行う）。
 */

import type {
  AssetFetchResult,
  AssetKind,
  CrossOriginAssetRef,
  FetchSameOriginAssetsResult,
} from "./web-assets.mjs";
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

export const ASSET_LIBRARY_CHECK_ID = "js-library-versions";
export const ASSET_EXTERNAL_CHECK_ID = "asset-external-references";
export const ASSET_DANGEROUS_API_CHECK_ID = "js-dangerous-api-candidates";
export const ASSET_MASKING_CHECK_ID = "asset-secret-masking";

/** 1所見に載せる検出詳細の上限（超過分は件数だけを示す）。 */
export const MAX_ASSET_DETECTIONS = 100;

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
  return total > shown ? `（先頭 ${shown} 件を表示）` : "";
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
        ? `${detections.length} 件の明示版候補。${shown.map((d): string => `${d.name} ${d.version}`).join("、")}${truncateNote(shown.length, detections.length)}`
        : "版が明示できたライブラリ候補はありませんでした",
      `版表記なしの候補 ${versionlessCount} 件は確定版として扱いません`,
    ].join("。"),
    evidence:
      "資産本体の明示表記からの推定です。稼働中の版・依存関係・脆弱性の有無は未確認であり、"
      + "本所見は CVE 照合を行いません。",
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
      ? `外部参照 ${detections.length} 件（${origins.size} オリジン）。${shown.map((d): string => d.origin ?? d.host ?? "(不明)").join("、")}${truncateNote(shown.length, detections.length)}`
      : "外部参照を棚卸しできる資産本体がありませんでした。",
    evidence:
      "静的な参照に限ります。実際の読み込み、転送、動的に追加された参照は未確認です。",
  };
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
        snippet: maskSecretValues(candidate.snippet),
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
      ? `候補 ${detections.length} 件（確定脆弱性ではありません）。${shown.map((d): string => `${d.kind}@${d.line}`).join("、")}${truncateNote(shown.length, detections.length)}`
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
      `機密らしき文字列を ${totalMasked} 件マスクしました`,
      detections.length > 0
        ? `機密候補 ${detections.length} 件（平文は含めません）${truncateNote(shown.length, detections.length)}`
        : "解析上の機密候補はありませんでした",
    ].join("。"),
    evidence:
      "マスクは保守的な文字列置換であり、実際の秘密かどうかは未確認です。"
      + "本所見に平文の秘密は含まれません。",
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
  const masking = maskingCheck(pairs, fetchResult);
  if (masking !== null) checks.push(masking);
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




