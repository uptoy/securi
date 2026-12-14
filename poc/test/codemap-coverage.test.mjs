// 生成ドキュメント (docs/generated 配下の JSON) がファイルシステムの実在集合と
// 一致することを検証する。生成器には出力先引数が無いため、テストは生成済み JSON を
// 読み、実在ファイルの列挙と比較する (再生成は行わない)。

import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const repoRoot = fileURLToPath(new URL('../../', import.meta.url));
const pocRoot = join(repoRoot, 'poc');
const rel = (p) => relative(repoRoot, p).split('\\').join('/');

function walk(dir) {
  const out = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out;
}
function listRel(dir, ext) {
  return walk(dir).filter((p) => p.endsWith(ext)).map(rel).sort();
}
function listTopRel(dir) {
  return readdirSync(dir, { withFileTypes: true })
    .filter((e) => e.isFile() && e.name.endsWith('.mjs'))
    .map((e) => rel(join(dir, e.name)))
    .sort();
}

const moduleMap = JSON.parse(readFileSync(join(repoRoot, 'docs', 'generated', 'MODULE-MAP.json'), 'utf8'));
const inventory = JSON.parse(readFileSync(join(repoRoot, 'docs', 'generated', 'FILE-INVENTORY.json'), 'utf8'));
const srcMts = listRel(join(pocRoot, 'src'), '.mts');
const srcFiles = walk(join(pocRoot, 'src')).filter((p) => /\.(mts|mjs)$/.test(p)).map(rel).sort();
const binFiles = listRel(join(pocRoot, 'bin'), '.mjs');
const labFiles = listRel(join(pocRoot, 'tools', 'lab'), '.mjs');
const benchFiles = listTopRel(join(pocRoot, 'tools', 'bench-synth'));
const extFiles = [...binFiles, ...labFiles, ...benchFiles].sort();

test('MODULE-MAP の src 歩は実在する型付きモジュール集合と一致する', () => {
  assert.deepEqual(moduleMap.modules.slice(0, srcMts.length).map((m) => m.id), srcMts);
});

test('MODULE-MAP は bin 配下と lab 配下と bench-synth 実行体を網羅する', () => {
  assert.deepEqual(moduleMap.modules.slice(srcMts.length).map((m) => m.id), extFiles);
  assert.equal(inventory.counts.bin_mjs, binFiles.length);
  assert.equal(inventory.counts.tools_lab_mjs, labFiles.length);
  assert.equal(inventory.counts.bench_synth_mjs, benchFiles.length);
  assert.equal(inventory.counts.extension_modules, extFiles.length);
});

test('拡張領域の各項は独立実行体として shebang の有無を表す', () => {
  for (const m of moduleMap.modules.slice(srcMts.length)) {
    assert.equal(m.path_mts, null, m.id);
    assert.equal(m.path_mjs, m.id, m.id);
    assert.equal(m.pair_status, 'standalone', m.id);
    const text = readFileSync(join(repoRoot, m.id), 'utf8');
    assert.equal(m.entry_point, text.startsWith('#!'), m.id);
    assert.ok(Array.isArray(m.exports), m.id);
    assert.ok(Array.isArray(m.imports), m.id);
  }
});

test('FILE-INVENTORY は src と拡張領域の実在集合を順序どおり写す', () => {
  assert.equal(inventory.counts.src_mts, srcMts.length);
  assert.equal(inventory.counts.src_mjs, srcFiles.filter((f) => f.endsWith('.mjs')).length);
  assert.equal(inventory.counts.test_files, readdirSync(join(pocRoot, 'test')).filter((f) => f.endsWith('.test.mjs')).length);
  assert.deepEqual(inventory.files, [...srcFiles, ...extFiles]);
});
