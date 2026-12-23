// 生成ドキュメント (docs/generated 配下の JSON) がファイルシステムの実在集合と
// 一致することを検証する。生成器には出力先引数が無いため、テストは生成済み JSON を
// 読み、実在ファイルの列挙と比較する (再生成は行わない)。

import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import type { Dirent } from 'node:fs';

const repoRoot: string = fileURLToPath(new URL('../../', import.meta.url));
const pocRoot: string = join(repoRoot, 'poc');
const rel = (p: string): string => relative(repoRoot, p).split('\\').join('/');

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isUnknownArray(value: unknown): value is unknown[] {
  return Array.isArray(value);
}

function requiredRecord(value: unknown, label: string): Record<string, unknown> {
  if (!isRecord(value)) throw new Error(`${label} must be an object`);
  return value;
}

function requiredString(value: unknown, label: string): string {
  if (typeof value !== 'string') throw new Error(`${label} must be a string`);
  return value;
}

function requiredStringOrNull(value: unknown, label: string): string | null {
  if (value !== null && typeof value !== 'string') throw new Error(`${label} must be a string or null`);
  return value;
}

function requiredNumber(value: unknown, label: string): number {
  if (typeof value !== 'number') throw new Error(`${label} must be a number`);
  return value;
}

function requiredStringArray(value: unknown, label: string): string[] {
  if (!isUnknownArray(value)) throw new Error(`${label} must be an array`);
  const out: string[] = [];
  for (const item of value) {
    if (typeof item !== 'string') throw new Error(`${label} entries must be strings`);
    out.push(item);
  }
  return out;
}

interface ModuleMapEntry {
  readonly id: string;
  readonly path_mts: string | null;
  readonly path_mjs: string;
  readonly pair_status: string;
  readonly entry_point: boolean | undefined;
  readonly exports: unknown;
  readonly imports: unknown;
}

interface ModuleMap {
  readonly modules: ModuleMapEntry[];
}

interface FileInventoryCounts {
  readonly src_mts: number;
  readonly src_mjs: number;
  readonly test_files: number;
  readonly bin_mjs: number;
  readonly tools_lab_mjs: number;
  readonly bench_synth_mjs: number;
  readonly extension_modules: number;
}

interface FileInventory {
  readonly counts: FileInventoryCounts;
  readonly files: string[];
}

function parseModuleEntry(value: unknown): ModuleMapEntry {
  const record: Record<string, unknown> = requiredRecord(value, 'module entry');
  const entryPoint: unknown = record['entry_point'];
  return {
    id: requiredString(record['id'], 'module id'),
    path_mts: requiredStringOrNull(record['path_mts'], 'module path_mts'),
    path_mjs: requiredString(record['path_mjs'], 'module path_mjs'),
    pair_status: requiredString(record['pair_status'], 'module pair_status'),
    entry_point: typeof entryPoint === 'boolean' ? entryPoint : undefined,
    exports: record['exports'],
    imports: record['imports'],
  };
}

function parseModuleMap(value: unknown): ModuleMap {
  const record: Record<string, unknown> = requiredRecord(value, 'MODULE-MAP');
  const modules: unknown = record['modules'];
  if (!isUnknownArray(modules)) throw new Error('MODULE-MAP modules must be an array');
  return { modules: modules.map((entry: unknown) => parseModuleEntry(entry)) };
}

function parseFileInventory(value: unknown): FileInventory {
  const record: Record<string, unknown> = requiredRecord(value, 'FILE-INVENTORY');
  const countsRecord: Record<string, unknown> = requiredRecord(record['counts'], 'FILE-INVENTORY counts');
  return {
    counts: {
      src_mts: requiredNumber(countsRecord['src_mts'], 'counts.src_mts'),
      src_mjs: requiredNumber(countsRecord['src_mjs'], 'counts.src_mjs'),
      test_files: requiredNumber(countsRecord['test_files'], 'counts.test_files'),
      bin_mjs: requiredNumber(countsRecord['bin_mjs'], 'counts.bin_mjs'),
      tools_lab_mjs: requiredNumber(countsRecord['tools_lab_mjs'], 'counts.tools_lab_mjs'),
      bench_synth_mjs: requiredNumber(countsRecord['bench_synth_mjs'], 'counts.bench_synth_mjs'),
      extension_modules: requiredNumber(countsRecord['extension_modules'], 'counts.extension_modules'),
    },
    files: requiredStringArray(record['files'], 'FILE-INVENTORY files'),
  };
}

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const entry: Dirent = e;
    const p: string = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out;
}
function listRel(dir: string, ext: string): string[] {
  return walk(dir).filter((p) => p.endsWith(ext)).map(rel).sort();
}
function listTopRel(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true })
    .filter((e) => e.isFile() && e.name.endsWith('.mjs'))
    .map((e) => rel(join(dir, e.name)))
    .sort();
}

const moduleMapJson: unknown = JSON.parse(readFileSync(join(repoRoot, 'docs', 'generated', 'MODULE-MAP.json'), 'utf8'));
const moduleMap: ModuleMap = parseModuleMap(moduleMapJson);
const inventoryJson: unknown = JSON.parse(readFileSync(join(repoRoot, 'docs', 'generated', 'FILE-INVENTORY.json'), 'utf8'));
const inventory: FileInventory = parseFileInventory(inventoryJson);
const srcMts: string[] = listRel(join(pocRoot, 'src'), '.mts');
const srcFiles: string[] = walk(join(pocRoot, 'src')).filter((p) => /\.(mts|mjs)$/.test(p)).map(rel).sort();
const binFiles: string[] = listRel(join(pocRoot, 'bin'), '.mjs');
const labFiles: string[] = listRel(join(pocRoot, 'tools', 'lab'), '.mjs');
const benchFiles: string[] = listTopRel(join(pocRoot, 'tools', 'bench-synth'));
const extFiles: string[] = [...binFiles, ...labFiles, ...benchFiles].sort();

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
    const text: string = readFileSync(join(repoRoot, m.id), 'utf8');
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
