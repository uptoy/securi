// NOT-WIRED (quarantine, 監査 G8): 本モジュールと web-cms-detect.mts /
// web-wp-detect.mts は web-audit.mjs / web-signals.mjs / ルートからは
// 参照されていない。本番の CMS 検出は web-signals.mjs の
// inspectWordPress / detectPlatforms が担う。本モジュールは単体テストでのみ
// 使う隔離資産であり、到達可能性 (reachability) を主張しないこと。
// web-cms-detect.mts（新規検出器 detectCmsComponents）の結果を、
// web-signals.mjs（既存 fingerprints 側）の所見形へ変換するアダプタ。
// web-audit.mjs への取り込みは行わない。重複排除の最終判断は呼び出し側（親）が行う。
//
// 出力の差異（変換の前提）:
// - 新検出器: DetectedComponent { productId, name, kind, confidence,
//     version, versionCandidates, versionStatus, evidence[{code,label,source,strength,detail}] }
//     ＋ CmsDetectResult.conflicts[{productIds, reason, detail}]
// - 既存所見形: detection { kind, product, name, version, versionBasis,
//     confidence, basis[{code,label}] }（versionBasis は
//     declared | declared-and-asset | asset | conflict | unparsed | core-default | none）
// - 製品IDの不一致: apache-tomcat→tomcat、microsoft-iis→iis（既存形へ寄せる）。
// - 根拠コードの語彙が異なるため、既存 EVIDENCE（detect/fingerprints.mjs）の
//   コード・ラベルへ写像する（対応のない cookie-name は新規コードのまま残す）。
// - 新検出器は資産URLの ver を版候補にしないため、asset / declared-and-asset /
//   core-default は生成しない。版は明示宣言のときだけ version へ入れる。
// - 矛盾（conflicts）は版を確定せず、所見の text には候補版の値を列挙しない
//   （構造化フィールド versionCandidates には親の判断材料として残す）。

import type {
  CmsDetectResult,
  ComponentConflict,
  Confidence,
  ConflictReason,
  DetectedComponent,
  EvidenceItem,
  VersionStatus,
} from './web-cms-detect.mts';


/** web-signals.mjs の detection() が出す versionBasis の語彙。 */
export type WebSignalsVersionBasis =
  | 'declared'
  | 'declared-and-asset'
  | 'asset'
  | 'conflict'
  | 'unparsed'
  | 'core-default'
  | 'none';

/** 既存所見形の根拠1件（detect/fingerprints.mjs の EVIDENCE 対応）。 */
export interface WebSignalsBasis {
  code: string;
  label: string;
}

/** web-signals.mjs の detection() と同形の検出1件。 */
export interface WebSignalsDetection {
  kind: string;
  product: string;
  name: string | null;
  version: string | null;
  versionBasis: WebSignalsVersionBasis;
  confidence: Confidence;
  basis: WebSignalsBasis[];
}

/**
 * 変換後の検出1件。既存所見形の必須欄に、変換元の追跡情報を追加する。
 * 追加欄は既存形の消費者（describeProduct 等）が読まない欄であり、形を壊さない。
 */
export interface BridgedDetection extends WebSignalsDetection {
  /** 変換前の productId（ID写像があった製品では既存形の product と異なる）。 */
  sourceProductId: string;
  /** 明示宣言から得た版候補。矛盾時は確定版ではなく候補として残る。 */
  versionCandidates: readonly string[];
  /** 新検出器の versionStatus（変換前の値）。 */
  versionStatus: VersionStatus;
  /** conflicts に含まれるか、versionStatus が conflict の製品か。 */
  conflicted: boolean;
  /** 新検出器の根拠（写像前の原本のコピー）。 */
  evidence: readonly EvidenceItem[];
}

/** text へ候補版の値を列挙しない形へ整えた矛盾1件。 */
export interface BridgedConflict {
  /** 既存所見形の product ID（写像済み）。 */
  productIds: string[];
  reason: ConflictReason;
  detail: string;
}

/** 変換結果の所見（WebCheck 互換）。id は既存の cms 項目に合わせる。 */
export interface CmsBridgeWebCheck {
  id: string;
  category: string;
  title: string;
  status: string;
  evidenceLevel?: string;
  source: string;
  criterion: string;
  recommendation: string;
  verify: string;
  observedValue: string;
  evidence: string;
  detections: WebSignalsDetection[];
  conflicts: BridgedConflict[];
  /** 既存側と同製品だった変換側の検出（統合せずに残す。最終判断は親）。 */
  duplicates: BridgedDetection[];
}

export interface CmsBridgeOptions {
  /** fingerprints 側（web-signals.mjs）の既存 detections。同製品は根拠を併記する。 */
  existingDetections?: readonly WebSignalsDetection[];
  /** kind で変換対象を絞る。省略時は全 kind を変換する（サーバー等を別項目へ回す場合は指定する）。 */
  kinds?: readonly string[];
}

export interface AppendBridgedBasisResult {
  detections: WebSignalsDetection[];
  /** 同製品のため既存側へ根拠を併記した変換側の検出。統合したものとして扱わない。 */
  duplicates: BridgedDetection[];
}

const CONFIDENCE_LABEL: Record<Confidence, string> = { low: '低', medium: '中', high: '高' };

// detect/fingerprints.mjs の KIND_LABEL に対応する表示名（未知の kind はそのまま使う）。
const KIND_LABEL: Readonly<Record<string, string>> = Object.freeze({
  cms: 'CMS',
  'site-builder': 'サイト作成サービス',
  ec: 'EC プラットフォーム',
  framework: 'フレームワーク',
  ssg: '静的サイト生成ツール',
  'wordpress-theme': 'WordPress テーマ',
  'wordpress-plugin': 'WordPress プラグイン',
  server: 'Web サーバー',
  cdn: '配信経路の CDN・プロキシ',
  hosting: 'ホスティング',
  runtime: '実行環境',
  panel: 'サーバー管理ツール',
});

// 新検出器の productId のうち、既存 fingerprints 側の ID と異なるもの。
const PRODUCT_ID_MAP: Readonly<Record<string, string>> = Object.freeze({
  'apache-tomcat': 'tomcat',
  'microsoft-iis': 'iis',
});

// 既存 EVIDENCE（detect/fingerprints.mjs）のコード→ラベル。写像先コードの表示に使う。
const EVIDENCE_LABEL: Readonly<Record<string, string>> = Object.freeze({
  generator: 'generator メタタグの宣言',
  xGenerator: 'X-Generator ヘッダーの宣言',
  poweredBy: 'X-Powered-By ヘッダーの製品表記',
  serverToken: 'Server ヘッダーの製品表記',
  productHeader: '製品固有の応答ヘッダー',
  versionAttribute: 'ng-version 属性の宣言',
  metaMarker: '製品固有の meta 要素',
  marker: '製品固有の要素属性',
  path: '同一オリジンの製品固有パス',
  genericPath: '同一オリジンの汎用的な製品パス',
  host: '製品の配信元ホストからの資産参照',
  wpContent: '同一オリジンの wp-content 参照',
  wpIncludes: '同一オリジンの wp-includes 参照',
  restLink: 'REST API の link 要素（api.w.org）',
  rsdLink: 'EditURI の link 要素（xmlrpc.php?rsd）',
  pingbackLink: 'pingback の link 要素',
  restHeader: 'Link ヘッダーの REST API（api.w.org）',
  pingbackHeader: 'X-Pingback ヘッダー',
  schemaClass: 'プラグイン固有の構造化データ class',
  componentAsset: '同一オリジンのスクリプト・スタイルシート参照',
  componentImage: '同一オリジンの画像などの参照',
});

// 新検出器の根拠コード → 既存 EVIDENCE コード。asset-path と cookie-name は個別に扱う。
const BASIS_CODE_MAP: Readonly<Record<string, string>> = Object.freeze({
  generator: 'generator',
  'x-generator': 'xGenerator',
  'x-powered-by': 'poweredBy',
  'server-token': 'serverToken',
  'product-header': 'productHeader',
  'ng-version': 'versionAttribute',
  'wp-pingback': 'pingbackHeader',
  'wp-rest-link': 'restHeader',
  'drupal-settings': 'marker',
  'next-data': 'marker',
  'nuxt-root': 'marker',
  'sveltekit-marker': 'marker',
  'generic-asset-path': 'genericPath',
  'asset-path-remote': 'host',
});

const CMS_SPEC = {
  id: 'cms',
  title: 'CMS・サイト構築基盤の公開情報',
  category: 'cms',
  source: '公開ルートの HTML・応答ヘッダー・資産URL参照から得た手がかり'
    + '（web-cms-detect の検出結果を既存所見形へ変換）',
  criterion: '製品の宣言（generator メタタグ、X-Generator・X-Powered-By）、製品固有の応答ヘッダー・同一オリジンの製品固有パス、'
    + '製品固有の要素属性・link 要素、汎用的な製品パス・製品の配信元ホストを照合します。'
    + '確度は宣言を「高」、製品固有の構造を「中」、配信元ホストなどの間接的な手がかりを「低」とし、'
    + '独立した種類の根拠がそろうと1段上げます。'
    + '版は明示宣言だけを候補とし、資産URLの ver は版として扱いません。'
    + '確度が低い手がかりは候補として示し、矛盾する宣言は版未確認として残します。',
  recommendation: 'CMS・テーマ・プラグイン・フレームワークの製品と版を管理画面や構成台帳で確認してください。',
  verify: '公開ルートの手がかりと、管理者が確認した構成台帳を照合します。',
} as const;

function mappedProductId(productId: string): string {
  return PRODUCT_ID_MAP[productId] ?? productId;
}

function isRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * unknown 境界で配列プロパティの有無を判定する。型付きの CmsDetectResult への
 * 直接判定は lint 上不要条件になるため、unknown 別名で実行時の不正形を
 * fail-closed に落とす（appendBridgedBasis の配列判定と同じ作法）。
 */
function hasArrayProperty(value: unknown, key: string): boolean {
  if (!isRecord(value)) return false;
  const prop: unknown = value[key];
  return Array.isArray(prop);
}

function mapBasisCode(item: EvidenceItem, productId: string): string {
  if (item.code === 'asset-path') {
    // 同一オリジンでも hint の資産パスは汎用パスとして扱う（generic-asset-path と同義）。
    if (item.strength === 'hint') return 'genericPath';
    if (productId === 'wordpress') {
      if (item.detail.includes('/wp-content/')) return 'wpContent';
      if (item.detail.includes('/wp-includes/')) return 'wpIncludes';
    }
    return 'path';
  }
  return BASIS_CODE_MAP[item.code] ?? item.code;
}

function mapBasis(item: EvidenceItem, productId: string): WebSignalsBasis {
  const code = mapBasisCode(item, productId);
  return { code, label: EVIDENCE_LABEL[code] ?? item.label };
}

/** 製品ごとの矛盾理由（変換前の productId と写像後の product の両方で引ける）。 */
function conflictReasonByProduct(result: CmsDetectResult): Map<string, ConflictReason> {
  const byProduct = new Map<string, ConflictReason>();
  const conflicts = hasArrayProperty(result, 'conflicts') ? result.conflicts : [];
  for (const conflict of conflicts) {
    for (const productId of conflict.productIds) {
      if (!byProduct.has(productId)) byProduct.set(productId, conflict.reason);
      const mapped = mappedProductId(productId);
      if (!byProduct.has(mapped)) byProduct.set(mapped, conflict.reason);
    }
  }
  return byProduct;
}

function resolveVersion(
  component: DetectedComponent,
  conflictReason: ConflictReason | undefined,
): { version: string | null; versionBasis: WebSignalsVersionBasis } {
  const rawVersion: unknown = component.version;
  if (component.versionStatus === 'declared' && typeof rawVersion === 'string' && rawVersion !== '') {
    return { version: rawVersion, versionBasis: 'declared' };
  }
  if (component.versionStatus === 'unparsed') {
    return { version: null, versionBasis: 'unparsed' };
  }
  if (component.versionStatus === 'conflict' || conflictReason !== undefined) {
    return { version: null, versionBasis: 'conflict' };
  }
  return { version: null, versionBasis: 'none' };
}

function convertComponent(
  component: DetectedComponent,
  reasons: ReadonlyMap<string, ConflictReason>,
): BridgedDetection {
  const conflictReason = reasons.get(component.productId);
  const { version, versionBasis } = resolveVersion(component, conflictReason);
  const basis: WebSignalsBasis[] = [];
  const seenCodes = new Set<string>();
  const evidence = Array.isArray(component.evidence) ? component.evidence : [];
  for (const item of evidence) {
    const mapped = mapBasis(item, component.productId);
    if (seenCodes.has(mapped.code)) continue;
    seenCodes.add(mapped.code);
    basis.push(mapped);
  }
  const rawName: unknown = component.name;
  return {
    kind: component.kind,
    product: mappedProductId(component.productId),
    name: rawName === null || rawName === undefined ? component.productId : component.name,
    version,
    versionBasis,
    confidence: component.confidence,
    basis,
    sourceProductId: component.productId,
    versionCandidates: Array.isArray(component.versionCandidates) ? [...component.versionCandidates] : [],
    versionStatus: component.versionStatus,
    conflicted: component.versionStatus === 'conflict' || conflictReason !== undefined,
    evidence: evidence.map(item => ({ ...item })),
  };
}

/**
 * 新検出器の components を既存所見形の detections へ変換する。
 * 版は versionStatus が declared のときだけ写し、確度はそのまま写す。
 * 矛盾に含まれる製品は版を確定せず versionBasis を conflict にする。
 */
export function convertCmsComponents(result: CmsDetectResult): BridgedDetection[] {
  if (!hasArrayProperty(result, 'components')) return [];
  const reasons = conflictReasonByProduct(result);
  return result.components.map(component => convertComponent(component, reasons));
}

function sanitizeConflict(
  conflict: ComponentConflict,
  nameBySourceId: ReadonlyMap<string, string>,
): BridgedConflict {
  const names = conflict.productIds
    .map(productId => nameBySourceId.get(productId) ?? productId)
    .join('、');
  const detail = conflict.reason === 'competing-cms'
    ? `複数のCMS製品を示す手がかりがあるため、該当製品は未確認です: ${names}`
    : `${names} の宣言版が複数あるため、版は未確認です。`;
  return {
    productIds: conflict.productIds.map(mappedProductId),
    reason: conflict.reason,
    detail,
  };
}

function sanitizeConflicts(result: CmsDetectResult): BridgedConflict[] {
  if (!hasArrayProperty(result, 'conflicts')) return [];
  const nameBySourceId = new Map<string, string>();
  const components = Array.isArray(result.components) ? result.components : [];
  for (const component of components) nameBySourceId.set(component.productId, component.name);
  return result.conflicts.map(conflict => sanitizeConflict(conflict, nameBySourceId));
}

function versionText(
  detection: WebSignalsDetection,
  conflictReason: ConflictReason | undefined,
): string {
  const rawVersion: unknown = detection.version;
  if (detection.versionBasis === 'declared' && typeof rawVersion === 'string' && rawVersion !== '') {
    return detection.confidence === 'low'
      ? `宣言された版候補 ${rawVersion}`
      : `宣言された版 ${rawVersion}`;
  }
  if (detection.versionBasis === 'conflict') {
    return conflictReason === 'competing-cms'
      ? '版未確認（複数のCMS候補のため未確認）'
      : '版未確認（複数の値）';
  }
  if (detection.versionBasis === 'unparsed') return '版未確認（解釈できない表記）';
  return '版未確認';
}

function describeDetection(
  detection: WebSignalsDetection,
  reasons: ReadonlyMap<string, ConflictReason>,
): string {
  const name = detection.name ?? detection.product;
  const kindLabel = KIND_LABEL[detection.kind] ?? detection.kind;
  const conflictReason = reasons.get(detection.product);
  const basisLabels = detection.basis.map(item => item.label);
  const basisText = basisLabels.length ? basisLabels.join('、') : '根拠情報なし';
  const confidenceText = detection.confidence === 'low'
    ? `${CONFIDENCE_LABEL[detection.confidence]}（候補）`
    : CONFIDENCE_LABEL[detection.confidence];
  return `${name}（${kindLabel}・${versionText(detection, conflictReason)}・確度 ${confidenceText}`
    + `・根拠: ${basisText}）`;
}

/**
 * 既存側（fingerprints）と同じ製品が変換側にもある場合、検出を統合せず、
 * 既存側エントリの basis へ変換側の根拠を併記する。confidence・version・
 * versionBasis は既存側を優先し、変換側の検出は duplicates にそのまま残す
 * （重複排除の最終判断は親）。同製品でない変換側はそのまま追加する。
 * 入力は書き換えない。
 */
export function appendBridgedBasis(
  existing: readonly WebSignalsDetection[],
  converted: readonly BridgedDetection[],
): AppendBridgedBasisResult {
  // 配列判定は unknown 別名で行う（型付き引数への直接判定は any[] へ狭める）。
  const rawExisting: unknown = existing;
  const detections: WebSignalsDetection[] = (Array.isArray(rawExisting) ? existing : []).map(
    (detection: WebSignalsDetection): WebSignalsDetection => ({
      ...detection,
      basis: (Array.isArray(detection.basis) ? detection.basis : []).map(
        (item: WebSignalsBasis): WebSignalsBasis => ({ ...item }),
      ),
    }),
  );
  const duplicates: BridgedDetection[] = [];
  const rawConverted: unknown = converted;
  for (const item of Array.isArray(rawConverted) ? converted : []) {
    const target = detections.find(detection => detection.product === item.product)
      ?? detections.find(detection => detection.product === item.sourceProductId);
    if (!target) {
      detections.push(item);
      continue;
    }
    duplicates.push(item);
    for (const basis of item.basis) {
      if (!target.basis.some(entry => entry.code === basis.code && entry.label === basis.label)) {
        target.basis.push({ ...basis });
      }
    }
  }
  return { detections, duplicates };
}

function conflictReasonLabel(reason: ConflictReason): string {
  return reason === 'competing-cms' ? '複数のCMS候補の競合' : '宣言版の矛盾';
}

/**
 * 新検出器の結果を既存の cms 所見（WebCheck 互換）へ変換する。
 * - 検出がある場合でも、矛盾があるとき、または全件が低確度のときは
 *   status を unverified とし、確定した所見として扱わない。
 * - observedValue は製品名・版表記・確度・根拠ラベルを示し、
 *   矛盾する候補版の値は text に列挙しない。
 */
export function convertCmsResultToWebCheck(
  result: CmsDetectResult,
  options: CmsBridgeOptions = {},
): CmsBridgeWebCheck {
  const convertedAll = convertCmsComponents(result);
  const rawKinds: unknown = options.kinds;
  const converted = Array.isArray(rawKinds)
    ? convertedAll.filter(detection => (options.kinds ?? []).includes(detection.kind))
    : convertedAll;
  const { detections, duplicates } = appendBridgedBasis(options.existingDetections ?? [], converted);
  const conflicts = sanitizeConflicts(result);
  const reasons = conflictReasonByProduct(result);
  const hasLow = detections.some(detection => detection.confidence === 'low');
  const hasNonLow = detections.some(detection => detection.confidence !== 'low');
  const status = detections.length === 0 || conflicts.length > 0 || !hasNonLow
    ? 'unverified'
    : 'observed';
  let evidence: string;
  if (detections.length === 0) {
    evidence = 'CMS やフレームワークは公開 HTML や応答ヘッダーに識別情報を出さない場合があります。';
  } else {
    evidence = '公開情報の宣言・構造と整合する手がかりです。稼働中の構成と版は未確認で、'
      + '宣言の書き換えや移行後の残存の場合もあります。';
    if (conflicts.length > 0) {
      const labels = [...new Set(conflicts.map(conflict => conflictReasonLabel(conflict.reason)))];
      evidence += ` 矛盾（${labels.join('、')}）があるため、該当する製品の版と確度は未確認として残します。`;
    }
    if (hasLow) {
      evidence += ' 確度が低い製品は候補として示し、確定した製品名としては扱いません。';
    }
  }
  return {
    ...CMS_SPEC,
    status,
    ...(detections.length ? { evidenceLevel: 'inferred' } : {}),
    observedValue: detections.length
      ? detections.map(detection => describeDetection(detection, reasons)).join(' ／ ')
      : '今回の公開情報から該当の手がかりを確認できませんでした。',
    evidence,
    detections,
    conflicts,
    duplicates,
  };
}
