import { getOwnTarget } from '../src/own-host.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanHtml } from '../src/html.mjs';
const BASE = getOwnTarget();
function firstOf(list) {
    const value = list[0];
    if (value === undefined) {
        throw new Error('expected a non-empty list');
    }
    return value;
}
test('同一オリジンの script と、外部の script（SRI の有無つき）を分ける', () => {
    const html = `
    <script src="/assets/app.js"></script>
    <script src="https://www.googletagmanager.com/gtag/js?id=GT-X" integrity="sha384-abc" crossorigin="anonymous"></script>
    <script src="https://cdn.jsdelivr.net/npm/x@1.0.0/x.js"></script>
    <script>console.log('inline')</script>`;
    const r = scanHtml(html, BASE);
    assert.deepEqual(r.sameOriginScripts, ['https://example.test/assets/app.js']);
    assert.equal(r.externalScripts.length, 2);
    assert.equal(firstOf(r.externalScripts).integrity, true);
    assert.equal(listSecondOf(r.externalScripts).integrity, false);
    assert.equal(r.inlineScripts, 1);
});
function listSecondOf(list) {
    const value = list[1];
    if (value === undefined) {
        throw new Error('expected a list with at least two elements');
    }
    return value;
}
test('https のページで http の読み込みがあれば、混在コンテンツとして数える', () => {
    const html = '<img src="http://example.com/a.png"><link rel="stylesheet" href="http://example.com/a.css">';
    assert.equal(scanHtml(html, BASE).mixedContent.length, 2);
    assert.equal(scanHtml('<img src="https://example.com/a.png">', BASE).mixedContent.length, 0);
});
test('stylesheet 以外の link は無視する', () => {
    const r = scanHtml('<link rel="icon" href="/favicon.ico">', BASE);
    assert.equal(r.sameOriginScripts.length, 0);
    assert.equal(r.mixedContent.length, 0);
});
test('検出漏れの改善：modulepreload と preload as=script はスクリプトとして数え、他の preload は数えない', () => {
    const r = scanHtml([
        '<link rel="modulepreload" href="/assets/app.mjs">',
        '<link rel="preload" as="script" href="https://cdn.example/lib.js" integrity="sha384-x" crossorigin>',
        '<link rel="preload" as="font" href="/font.woff2">',
        '<link rel="alternate stylesheet" href="http://legacy.example/old.css">',
    ].join(''), BASE);
    assert.deepEqual(r.sameOriginScripts, ['https://example.test/assets/app.mjs']);
    assert.deepEqual(r.externalScripts.map((s) => [s.url, s.integrity, s.crossorigin]), [['https://cdn.example/lib.js', true, true]]);
    assert.deepEqual(r.mixedContent, ['http://legacy.example/old.css']);
});
test('検出漏れの改善：srcset・object・embed の http 参照を混在コンテンツとして数え、data: URL は割らない', () => {
    const r = scanHtml([
        '<img src="/a.png" srcset="/a-2x.png 2x, http://img.example/a-3x.png 3x">',
        '<picture><source srcset="data:image/png;base64,AAA,BBB 1x, http://img.example/b.webp 2x"></picture>',
        '<object data="http://media.example/movie.swf"></object><embed src="http://media.example/clip.mp4">',
    ].join(''), BASE);
    assert.deepEqual(r.mixedContent, [
        'http://img.example/a-3x.png', 'http://img.example/b.webp', 'http://media.example/movie.swf', 'http://media.example/clip.mp4',
    ]);
    assert.equal(r.sameOriginScripts.length, 0);
});
test('誤検出の改善：実行されない type の script は、スクリプトとしてもインラインとしても数えない', () => {
    const r = scanHtml([
        '<script type="application/ld+json">{"@context":"https://schema.org"}</script>',
        '<script type="text/template" src="/tpl.html"></script>',
        '<script type="module" src="/m.js"></script>',
        '<script type="text/javascript; charset=utf-8" src="/legacy.js"></script>',
    ].join(''), BASE);
    assert.deepEqual(r.sameOriginScripts, ['https://example.test/m.js', 'https://example.test/legacy.js']);
    assert.equal(r.inlineScripts, 0);
});
