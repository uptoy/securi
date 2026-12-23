// web-cms-bridge.mjs（src/web-cms-bridge.mts の生成物）に対する単体テスト。
// 新検出器 web-cms-detect.mjs の結果を既存所見形（web-signals.mjs）へ変換する。
import assert from 'node:assert/strict';
import test from 'node:test';
import { appendBridgedBasis, convertCmsComponents, convertCmsResultToWebCheck } from '../src/web-cms-bridge.mjs';
import type { BridgedDetection, CmsBridgeWebCheck, WebSignalsDetection } from '../src/web-cms-bridge.mjs';
import { detectCmsComponents } from '../src/web-cms-detect.mjs';
import { inspectPublicHtml } from '../src/web-signals.mjs';

type PublicCheck = ReturnType<typeof inspectPublicHtml>[number];
type AnyDetection = NonNullable<PublicCheck['detections']>[number];
type CmsDetection = Extract<AnyDetection, { readonly product: string }>;

/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined<T>(value: T | undefined, label: string): T {
  if (value === undefined) assert.fail(`${label} must be defined`);
  return value;
}

/** 変換後の検出（追跡情報付き）かどうかを欄の有無で判定する。 */
function isBridgedDetection(value: WebSignalsDetection): value is BridgedDetection {
  return 'versionCandidates' in value && 'versionStatus' in value && 'conflicted' in value;
}

function bridgedDetections(check: CmsBridgeWebCheck): BridgedDetection[] {
  return check.detections.filter(isBridgedDetection);
}

function byProduct(detections: readonly WebSignalsDetection[], product: string): BridgedDetection {
  const found: WebSignalsDetection | undefined = detections.find(item => item.product === product);
  if (found === undefined) assert.fail(`missing detection: ${product}`);
  if (!isBridgedDetection(found)) assert.fail(`detection is not bridged: ${product}`);
  return found;
}

function isCmsDetection(value: AnyDetection): value is CmsDetection {
  return 'product' in value;
}

function mustFind(checks: readonly PublicCheck[], id: string): PublicCheck {
  return requireDefined(checks.find(check => check.id === id), `missing check: ${id}`);
}

function cmsDetections(check: PublicCheck): CmsDetection[] {
  return requireDefined(check.detections, `missing detections: ${check.id}`).filter(isCmsDetection);
}

const generatorMeta = (content: string): string => `<meta name="generator" content="${content}">`;
const basisCodes = (detection: WebSignalsDetection): string[] => detection.basis.map(item => item.code);

test('WordPress: 明示宣言の版と根拠を既存所見形へ写し、observed にする', () => {
  const result = detectCmsComponents({
    html: `<html><head>${generatorMeta('WordPress 6.5.2')}</head></html>`,
    pageUrl: 'https://example.com/',
    assetUrls: [
      'https://example.com/wp-content/themes/sample/style.css',
      'https://example.com/wp-includes/js/jquery/jquery.min.js',
    ],
  });
  const check = convertCmsResultToWebCheck(result);
  assert.equal(check.id, 'cms');
  assert.equal(check.category, 'cms');
  assert.equal(check.status, 'observed');
  assert.equal(check.evidenceLevel, 'inferred');
  assert.deepEqual(check.conflicts, []);
  assert.deepEqual(check.duplicates, []);
  const wordpress: BridgedDetection = requireDefined(bridgedDetections(check)[0], 'wordpress detection');
  assert.equal(wordpress.kind, 'cms');
  assert.equal(wordpress.product, 'wordpress');
  assert.equal(wordpress.name, 'WordPress');
  assert.equal(wordpress.version, '6.5.2');
  assert.equal(wordpress.versionBasis, 'declared');
  assert.equal(wordpress.confidence, 'high');
  assert.deepEqual(wordpress.versionCandidates, ['6.5.2']);
  assert.equal(wordpress.versionStatus, 'declared');
  assert.equal(wordpress.conflicted, false);
  assert.deepEqual(basisCodes(wordpress), ['generator', 'wpContent']);
  assert.match(check.observedValue,
    /^WordPress（CMS・宣言された版 6\.5\.2・確度 高・根拠: generator メタタグの宣言、同一オリジンの wp-content 参照）$/);
});

test('WordPress: 版なし宣言は版ありにせず、資産URLの ver も版にしない', () => {
  const result = detectCmsComponents({
    html: `<html><head>${generatorMeta('WordPress')}</head></html>`,
    pageUrl: 'https://example.com/',
    assetUrls: ['https://example.com/wp-includes/js/jquery/jquery.min.js?ver=3.7.1'],
  });
  const check = convertCmsResultToWebCheck(result);
  const wordpress: BridgedDetection = requireDefined(bridgedDetections(check)[0], 'wordpress detection');
  assert.equal(wordpress.confidence, 'high');
  assert.equal(wordpress.version, null);
  assert.equal(wordpress.versionBasis, 'none');
  assert.deepEqual(wordpress.versionCandidates, []);
  assert.match(check.observedValue, /WordPress（CMS・版未確認・確度 高/);
  assert.doesNotMatch(`${check.observedValue} ${check.evidence}`, /宣言された版 \d|3\.7\.1/);
});

test('低確度: クッキー名だけの手がかりは候補表記にし、unverified に留める', () => {
  const result = detectCmsComponents({
    headers: { 'set-cookie': ['wordpress_logged_in_abc123=topsecretvalue; Path=/; HttpOnly'] },
  });
  const check = convertCmsResultToWebCheck(result);
  const wordpress: BridgedDetection = requireDefined(bridgedDetections(check)[0], 'wordpress detection');
  assert.equal(wordpress.confidence, 'low');
  assert.equal(wordpress.version, null);
  assert.equal(wordpress.versionBasis, 'none');
  assert.deepEqual(basisCodes(wordpress), ['cookie-name']);
  assert.equal(check.status, 'unverified');
  assert.match(check.observedValue, /WordPress（CMS・版未確認・確度 低（候補）・根拠: 製品固有のクッキー名）/);
  assert.match(check.evidence, /確定した製品名としては扱いません/);
  assert.doesNotMatch(JSON.stringify(check), /topsecretvalue/);
});

test('低確度: 他オリジンの製品パス参照は host の間接的な根拠として候補に留める', () => {
  const result = detectCmsComponents({
    pageUrl: 'https://example.com/',
    assetUrls: ['https://cdn.example.net/wp-content/uploads/photo.jpg'],
  });
  const check = convertCmsResultToWebCheck(result);
  const wordpress: BridgedDetection = requireDefined(bridgedDetections(check)[0], 'wordpress detection');
  assert.equal(wordpress.confidence, 'low');
  assert.deepEqual(wordpress.basis, [{ code: 'host', label: '製品の配信元ホストからの資産参照' }]);
  assert.equal(check.status, 'unverified');
  assert.match(check.observedValue, /確度 低（候補）/);
});

test('矛盾: WordPress と Drupal の競合は版未確認として残し、候補版を text に列挙しない', () => {
  const result = detectCmsComponents({
    html: `<html><head>${generatorMeta('WordPress 6.5.2')}</head><body></body></html>`,
    headers: { 'x-drupal-cache': '1' },
    pageUrl: 'https://example.com/',
    assetUrls: [
      'https://example.com/wp-content/themes/sample/style.css',
      'https://example.com/core/misc/drupal.js',
      'https://example.com/sites/default/files/logo.png',
    ],
  });
  const check = convertCmsResultToWebCheck(result);
  assert.equal(check.status, 'unverified');
  const wordpress = byProduct(check.detections, 'wordpress');
  const drupal = byProduct(check.detections, 'drupal');
  for (const detection of [wordpress, drupal]) {
    assert.equal(detection.version, null);
    assert.equal(detection.versionBasis, 'conflict');
    assert.equal(detection.conflicted, true);
  }
  assert.deepEqual(wordpress.versionCandidates, ['6.5.2']);
  assert.equal(check.conflicts.length, 1);
  const conflict = requireDefined(check.conflicts[0], 'conflict');
  assert.equal(conflict.reason, 'competing-cms');
  assert.deepEqual(conflict.productIds, ['drupal', 'wordpress']);
  assert.match(conflict.detail, /複数のCMS製品を示す手がかりがあるため、該当製品は未確認です: Drupal、WordPress/);
  assert.match(check.observedValue, /版未確認（複数のCMS候補のため未確認）/);
  assert.doesNotMatch(`${check.observedValue} ${check.evidence} ${conflict.detail}`, /6\.5\.2/);
  assert.match(check.evidence, /未確認として残します/);
});

test('矛盾: 同一製品の宣言版の食い違いは版未確認とし、候補は構造化情報に残す', () => {
  const result = detectCmsComponents({
    html: `<html><head>${generatorMeta('WordPress 6.5.2')}${generatorMeta('WordPress 6.4.1')}</head></html>`,
  });
  const check = convertCmsResultToWebCheck(result);
  const wordpress: BridgedDetection = requireDefined(bridgedDetections(check)[0], 'wordpress detection');
  assert.equal(wordpress.version, null);
  assert.equal(wordpress.versionBasis, 'conflict');
  assert.equal(wordpress.confidence, 'medium');
  assert.deepEqual(wordpress.versionCandidates, ['6.4.1', '6.5.2']);
  assert.equal(check.status, 'unverified');
  const conflict = requireDefined(check.conflicts[0], 'conflict');
  assert.equal(conflict.reason, 'version-conflict');
  assert.deepEqual(conflict.productIds, ['wordpress']);
  assert.match(conflict.detail, /WordPress の宣言版が複数あるため、版は未確認です。/);
  assert.match(check.observedValue, /版未確認（複数の値）/);
  assert.doesNotMatch(`${check.observedValue} ${check.evidence} ${conflict.detail}`, /6\.4\.1|6\.5\.2/);
});

test('解釈できない宣言版は版未確認（解釈できない表記）にし、版ありにしない', () => {
  const result = detectCmsComponents({
    html: `<html><head>${generatorMeta('WordPress 6.x')}</head></html>`,
  });
  const check = convertCmsResultToWebCheck(result);
  const wordpress: BridgedDetection = requireDefined(bridgedDetections(check)[0], 'wordpress detection');
  assert.equal(wordpress.version, null);
  assert.equal(wordpress.versionBasis, 'unparsed');
  assert.deepEqual(wordpress.versionCandidates, []);
  assert.equal(check.status, 'observed');
  assert.match(check.observedValue, /版未確認（解釈できない表記）/);
});

test('製品IDの写像: Apache-Coyote は tomcat として版なしにし、nginx の版は宣言どおり写す', () => {
  const tomcat: BridgedDetection = requireDefined(convertCmsComponents(
    detectCmsComponents({ headers: { server: 'Apache-Coyote/1.1' } }),
  )[0], 'tomcat detection');
  assert.equal(tomcat.product, 'tomcat');
  assert.equal(tomcat.sourceProductId, 'apache-tomcat');
  assert.equal(tomcat.name, 'Apache Tomcat');
  assert.equal(tomcat.version, null);
  assert.equal(tomcat.versionBasis, 'none');
  assert.deepEqual(basisCodes(tomcat), ['serverToken']);

  const nginx: BridgedDetection = requireDefined(convertCmsComponents(
    detectCmsComponents({ headers: { server: 'nginx/1.24.0' } }),
  )[0], 'nginx detection');
  assert.equal(nginx.product, 'nginx');
  assert.equal(nginx.version, '1.24.0');
  assert.equal(nginx.versionBasis, 'declared');
});

test('手がかりなし: 空の検出結果は unverified の空の所見になる', () => {
  const check = convertCmsResultToWebCheck(detectCmsComponents({}));
  assert.equal(check.id, 'cms');
  assert.equal(check.status, 'unverified');
  assert.deepEqual(check.detections, []);
  assert.deepEqual(check.conflicts, []);
  assert.deepEqual(check.duplicates, []);
  assert.match(check.observedValue, /確認できませんでした/);
});

test('重複: 同製品が両側にある場合は根拠を併記し、変換側を duplicates に残す', () => {
  const existing: CmsDetection[] = cmsDetections(mustFind(inspectPublicHtml(generatorMeta('WordPress 6.7.2'), {
    target: 'https://site.example/',
  }), 'cms'));
  const snapshot = JSON.stringify(existing);
  const converted = convertCmsComponents(detectCmsComponents({
    headers: { 'x-generator': 'WordPress 6.7.2' },
  }));
  assert.deepEqual(basisCodes(requireDefined(converted[0], 'converted detection')), ['xGenerator']);

  const { detections, duplicates } = appendBridgedBasis(existing, converted);
  assert.equal(detections.length, 1);
  const wordpress: WebSignalsDetection = requireDefined(detections[0], 'wordpress detection');
  assert.equal(wordpress.product, 'wordpress');
  assert.equal(wordpress.version, '6.7.2');
  assert.equal(wordpress.versionBasis, 'declared');
  assert.equal(wordpress.confidence, 'high');
  assert.deepEqual(basisCodes(wordpress), ['generator', 'xGenerator']);
  assert.equal(duplicates.length, 1);
  const duplicate: BridgedDetection = requireDefined(duplicates[0], 'duplicate detection');
  assert.equal(duplicate.product, 'wordpress');
  assert.equal(duplicate.version, '6.7.2');
  assert.equal(JSON.stringify(existing), snapshot);
});

test('重複: 同製品でない変換側は統合せず追加し、所見化でも根拠を併記する', () => {
  const existing: CmsDetection[] = cmsDetections(mustFind(inspectPublicHtml(generatorMeta('WordPress 6.7.2'), {
    target: 'https://site.example/',
  }), 'cms'));
  const result = detectCmsComponents({
    headers: { 'x-generator': 'WordPress 6.7.2' },
    html: '<html><body><script id="__NEXT_DATA__" type="application/json">{}</script></body></html>',
    pageUrl: 'https://example.com/',
    assetUrls: ['https://example.com/_next/static/chunks/main.js'],
  });
  const check = convertCmsResultToWebCheck(result, { existingDetections: existing });
  assert.deepEqual(check.detections.map(item => item.product), ['wordpress', 'nextjs']);
  assert.deepEqual(basisCodes(requireDefined(check.detections[0], 'wordpress detection')), ['generator', 'xGenerator']);
  assert.equal(check.duplicates.length, 1);
  assert.equal(byProduct(check.detections, 'nextjs').version, null);
  assert.equal(byProduct(check.detections, 'nextjs').versionBasis, 'none');
  assert.match(check.observedValue, /X-Generator ヘッダーの宣言/);
  assert.match(check.observedValue, /Next\.js（フレームワーク・版未確認・確度 高・根拠: 製品固有の要素属性、同一オリジンの製品固有パス）/);
});

test('純粋関数: 変換は入力の検出結果を書き換えない', () => {
  const result = detectCmsComponents({
    html: `<html><head>${generatorMeta('WordPress 6.5.2')}</head></html>`,
    headers: { server: 'nginx/1.24.0' },
  });
  const snapshot = JSON.stringify(result);
  const check = convertCmsResultToWebCheck(result, { kinds: ['cms'] });
  assert.equal(JSON.stringify(result), snapshot);
  assert.deepEqual(check.detections.map(item => item.product), ['wordpress']);
});
