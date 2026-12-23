// web-cms-detect.mjs（src/web-cms-detect.mts の生成物）に対する単体テスト。
import assert from 'node:assert/strict';
import test from 'node:test';
import { detectCmsComponents } from '../src/web-cms-detect.mjs';
function byId(result, productId) {
    const found = result.components.find((item) => item.productId === productId);
    if (found === undefined)
        assert.fail(`component not found: ${productId}`);
    return found;
}
function codes(component) {
    return component.evidence.map((item) => item.code);
}
const generatorMeta = (content) => `<meta name="generator" content="${content}">`;
test('WordPress: 宣言と同一オリジン資産で高確度・宣言版を候補にする', () => {
    const result = detectCmsComponents({
        html: `<html><head>${generatorMeta('WordPress 6.5.2')}</head></html>`,
        pageUrl: 'https://example.com/',
        assetUrls: [
            'https://example.com/wp-content/themes/sample/style.css',
            'https://example.com/wp-includes/js/jquery/jquery.min.js',
        ],
    });
    const wordpress = byId(result, 'wordpress');
    assert.equal(wordpress.name, 'WordPress');
    assert.equal(wordpress.kind, 'cms');
    assert.equal(wordpress.confidence, 'high');
    assert.equal(wordpress.version, '6.5.2');
    assert.deepEqual(wordpress.versionCandidates, ['6.5.2']);
    assert.equal(wordpress.versionStatus, 'declared');
    assert.ok(codes(wordpress).includes('generator'));
    assert.ok(codes(wordpress).includes('asset-path'));
    assert.deepEqual(result.conflicts, []);
});
test('WordPress: 資産パスのみでは中確度で版は確定しない', () => {
    const result = detectCmsComponents({
        pageUrl: 'https://example.com/',
        assetUrls: [
            'https://example.com/wp-content/themes/sample/style.css',
            'https://example.com/wp-includes/js/jquery/jquery.min.js',
        ],
    });
    const wordpress = byId(result, 'wordpress');
    assert.equal(wordpress.confidence, 'medium');
    assert.equal(wordpress.version, null);
    assert.deepEqual(wordpress.versionCandidates, []);
    assert.equal(wordpress.versionStatus, 'none');
});
test('WordPress: 資産URLの ver は版候補にしない', () => {
    const result = detectCmsComponents({
        html: `<html><head>${generatorMeta('WordPress')}</head></html>`,
        pageUrl: 'https://example.com/',
        assetUrls: ['https://example.com/wp-includes/js/jquery/jquery.min.js?ver=3.7.1'],
    });
    const wordpress = byId(result, 'wordpress');
    assert.equal(wordpress.version, null);
    assert.deepEqual(wordpress.versionCandidates, []);
    assert.equal(wordpress.versionStatus, 'none');
});
test('Drupal: 宣言・ヘッダー・資産・クッキー名の複数証拠で高確度・宣言版を候補にする', () => {
    const result = detectCmsComponents({
        html: `<html><head>${generatorMeta('Drupal 10.2.1')}</head><body></body></html>`,
        headers: {
            'x-drupal-dynamic-cache': 'HIT',
            'set-cookie': ['SSESS3f9a1b2c4d5e6f7a8b9c=value; Path=/'],
        },
        pageUrl: 'https://example.com/',
        assetUrls: ['https://example.com/sites/default/files/logo.png'],
    });
    const drupal = byId(result, 'drupal');
    assert.equal(drupal.confidence, 'high');
    assert.equal(drupal.version, '10.2.1');
    assert.deepEqual(drupal.versionCandidates, ['10.2.1']);
    for (const code of ['generator', 'product-header', 'generic-asset-path', 'cookie-name']) {
        assert.ok(codes(drupal).includes(code), code);
    }
    assert.deepEqual(result.conflicts, []);
});
test('Drupal: X-Generator ヘッダーだけでも宣言として扱う（HTMLなし）', () => {
    const result = detectCmsComponents({ headers: { 'x-generator': 'Drupal 10.2.0' } });
    const drupal = byId(result, 'drupal');
    assert.equal(drupal.confidence, 'high');
    assert.equal(drupal.version, '10.2.0');
    assert.ok(codes(drupal).includes('x-generator'));
});
test('Joomla!: 版なし宣言は高確度だが版は確定しない', () => {
    const result = detectCmsComponents({
        html: `<html><head>${generatorMeta('Joomla! - Open Source Content Management')}</head></html>`,
    });
    const joomla = byId(result, 'joomla');
    assert.equal(joomla.confidence, 'high');
    assert.equal(joomla.version, null);
    assert.deepEqual(joomla.versionCandidates, []);
    assert.equal(joomla.versionStatus, 'none');
});
test('Joomla!: 固有パスだけでは中確度', () => {
    const result = detectCmsComponents({
        pageUrl: 'https://example.com/',
        assetUrls: [
            'https://example.com/media/jui/js/jquery.min.js',
            'https://example.com/components/com_content/router.js',
        ],
    });
    const joomla = byId(result, 'joomla');
    assert.equal(joomla.confidence, 'medium');
    assert.equal(joomla.version, null);
});
test('Movable Type: 宣言と mt-static パスで識別する', () => {
    const result = detectCmsComponents({
        html: `<html><head>${generatorMeta('Movable Type 8.0.0')}</head></html>`,
        pageUrl: 'https://example.com/',
        assetUrls: ['https://example.com/mt-static/js/common.js'],
    });
    const mt = byId(result, 'movable-type');
    assert.equal(mt.confidence, 'high');
    assert.equal(mt.version, '8.0.0');
});
test('不明: 手がかりがなければ部品も矛盾もない', () => {
    const result = detectCmsComponents({
        html: '<html><head><title>plain</title></head><body><p>hello</p></body></html>',
        headers: { 'content-type': 'text/html' },
        assetUrls: ['/assets/app.css', '/favicon.ico'],
    });
    assert.deepEqual(result, { components: [], conflicts: [] });
});
test('不明: 空入力でも空の結果を返す', () => {
    assert.deepEqual(detectCmsComponents({}), { components: [], conflicts: [] });
    assert.deepEqual(detectCmsComponents({ html: '', headers: {}, assetUrls: [] }), { components: [], conflicts: [] });
});
test('サーバー: Server ヘッダーの製品と版を宣言として扱う', () => {
    const nginx = byId(detectCmsComponents({ headers: { server: 'nginx/1.24.0' } }), 'nginx');
    assert.equal(nginx.kind, 'server');
    assert.equal(nginx.confidence, 'high');
    assert.equal(nginx.version, '1.24.0');
    assert.deepEqual(nginx.versionCandidates, ['1.24.0']);
    const apache = byId(detectCmsComponents({ headers: { server: 'Apache/2.4.58 (Unix)' } }), 'apache-httpd');
    assert.equal(apache.version, '2.4.58');
});
test('サーバー: Apache-Coyote は Tomcat の版として扱わない', () => {
    const tomcat = byId(detectCmsComponents({ headers: { server: 'Apache-Coyote/1.1' } }), 'apache-tomcat');
    assert.equal(tomcat.confidence, 'high');
    assert.equal(tomcat.version, null);
    assert.deepEqual(tomcat.versionCandidates, []);
    assert.equal(tomcat.versionStatus, 'none');
});
test('実行環境: X-Powered-By の PHP 表記から版候補を得る', () => {
    const php = byId(detectCmsComponents({ headers: { 'x-powered-by': 'PHP/8.2.12' } }), 'php');
    assert.equal(php.kind, 'runtime');
    assert.equal(php.version, '8.2.12');
});
test('Next.js: __NEXT_DATA__ と _next 資産で高確度（版は確定しない）', () => {
    const html = '<html><body><script id="__NEXT_DATA__" type="application/json">{"props":{}}</script></body></html>';
    const result = detectCmsComponents({
        html,
        pageUrl: 'https://example.com/',
        assetUrls: ['https://example.com/_next/static/chunks/main.js'],
    });
    const nextjs = byId(result, 'nextjs');
    assert.equal(nextjs.kind, 'framework');
    assert.equal(nextjs.confidence, 'high');
    assert.equal(nextjs.version, null);
    assert.ok(codes(nextjs).includes('next-data'));
    assert.ok(codes(nextjs).includes('asset-path'));
});
test('Angular: ng-version 属性を宣言として扱う', () => {
    const result = detectCmsComponents({ html: '<html><body><div ng-version="17.1.0"></div></body></html>' });
    const angular = byId(result, 'angular');
    assert.equal(angular.confidence, 'high');
    assert.equal(angular.version, '17.1.0');
    assert.equal(angular.versionStatus, 'declared');
});
test('Nuxt と SvelteKit: 資産パスと属性マーカーをそれぞれ中確度で出す', () => {
    const result = detectCmsComponents({
        html: '<html><body data-sveltekit-preload-data="hover"></body></html>',
        pageUrl: 'https://example.com/',
        assetUrls: ['https://example.com/_nuxt/entry.js'],
    });
    assert.equal(byId(result, 'nuxt').confidence, 'medium');
    assert.equal(byId(result, 'sveltekit').confidence, 'medium');
});
test('CMS とフレームワークの併存は矛盾にしない', () => {
    const html = `<html><head>${generatorMeta('WordPress 6.5.2')}</head>`
        + '<body><script id="__NEXT_DATA__" type="application/json">{}</script></body></html>';
    const result = detectCmsComponents({
        html,
        pageUrl: 'https://example.com/',
        assetUrls: ['https://example.com/_next/static/chunks/main.js'],
    });
    assert.equal(byId(result, 'wordpress').confidence, 'high');
    assert.equal(byId(result, 'wordpress').version, '6.5.2');
    assert.equal(byId(result, 'nextjs').confidence, 'high');
    assert.deepEqual(result.conflicts, []);
});
test('矛盾: WordPress と Drupal の手がかりが競合したら両方の確度と版を確定しない', () => {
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
    const wordpress = byId(result, 'wordpress');
    const drupal = byId(result, 'drupal');
    assert.equal(wordpress.confidence, 'medium');
    assert.equal(drupal.confidence, 'medium');
    assert.equal(wordpress.version, null);
    assert.equal(drupal.version, null);
    assert.deepEqual(wordpress.versionCandidates, ['6.5.2']);
    assert.equal(wordpress.versionStatus, 'conflict');
    const conflict = result.conflicts.find((item) => item.reason === 'competing-cms');
    if (conflict === undefined)
        assert.fail('expected a competing-cms conflict');
    assert.deepEqual(conflict.productIds, ['drupal', 'wordpress']);
});
test('矛盾: 同一製品で宣言版が食い違ったら版を確定せず確度を1段下げる', () => {
    const result = detectCmsComponents({
        html: `<html><head>${generatorMeta('WordPress 6.5.2')}${generatorMeta('WordPress 6.4.1')}</head></html>`,
    });
    const wordpress = byId(result, 'wordpress');
    assert.equal(wordpress.confidence, 'medium');
    assert.equal(wordpress.version, null);
    assert.deepEqual(wordpress.versionCandidates, ['6.4.1', '6.5.2']);
    assert.equal(wordpress.versionStatus, 'conflict');
    assert.ok(result.conflicts.some((item) => item.reason === 'version-conflict'
        && item.productIds.includes('wordpress')));
});
test('解釈できない宣言版は版未確認とし、確度は宣言どおり高のままにする', () => {
    const result = detectCmsComponents({
        html: `<html><head>${generatorMeta('WordPress 6.x')}</head></html>`,
    });
    const wordpress = byId(result, 'wordpress');
    assert.equal(wordpress.confidence, 'high');
    assert.equal(wordpress.version, null);
    assert.deepEqual(wordpress.versionCandidates, []);
    assert.equal(wordpress.versionStatus, 'unparsed');
    assert.deepEqual(result.conflicts, []);
});
test('クッキー名だけでは低確度にし、クッキーの値は根拠に含めない', () => {
    const wp = detectCmsComponents({
        headers: { 'set-cookie': ['wordpress_logged_in_abc123=topsecretvalue; Path=/; HttpOnly'] },
    });
    const wordpress = byId(wp, 'wordpress');
    assert.equal(wordpress.confidence, 'low');
    assert.equal(wordpress.version, null);
    assert.ok(codes(wordpress).includes('cookie-name'));
    assert.ok(!JSON.stringify(wordpress.evidence).includes('topsecretvalue'));
    const drupalResult = detectCmsComponents({
        headers: { 'set-cookie': ['SSESS3f9a1b2c4d5e6f7a8b9c=anothervalue; Path=/'] },
    });
    const drupal = byId(drupalResult, 'drupal');
    assert.equal(drupal.confidence, 'low');
    assert.ok(!JSON.stringify(drupal.evidence).includes('anothervalue'));
});
test('コメント内と script 本文内の手がかりは誤認しない', () => {
    const html = '<html><head>'
        + '<!-- <meta name="generator" content="WordPress 6.5.2"> -->'
        + `<script>var s = '${generatorMeta('Drupal 10.0.0')}'; var t = 'data-drupal-selector="drupal-settings-json"';</script>`
        + '</head><body><p>plain</p></body></html>';
    const result = detectCmsComponents({ html });
    assert.deepEqual(result, { components: [], conflicts: [] });
});
test('他オリジンの WordPress パス参照は間接的な手がかりとして低確度にする', () => {
    const result = detectCmsComponents({
        pageUrl: 'https://example.com/',
        assetUrls: ['https://cdn.example.net/wp-content/uploads/photo.jpg'],
    });
    const wordpress = byId(result, 'wordpress');
    assert.equal(wordpress.confidence, 'low');
    assert.ok(codes(wordpress).includes('asset-path-remote'));
    const firstEvidence = wordpress.evidence[0];
    if (firstEvidence === undefined)
        assert.fail('expected WordPress evidence');
    assert.equal(firstEvidence.strength, 'hint');
});
test('純粋関数: 入力を書き換えず、同じ入力には同じ結果を返す', () => {
    const input = {
        html: `<html><head>${generatorMeta('WordPress 6.5.2')}</head></html>`,
        headers: { server: 'nginx/1.24.0' },
        assetUrls: ['/wp-content/themes/sample/style.css'],
    };
    const snapshot = JSON.stringify(input);
    const first = detectCmsComponents(input);
    const second = detectCmsComponents(input);
    assert.deepEqual(first, second);
    assert.equal(JSON.stringify(input), snapshot);
});
