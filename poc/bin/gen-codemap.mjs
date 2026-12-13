#!/usr/bin/env node
// Generate docs/generated/{FILE-INVENTORY,MODULE-MAP,API-SCHEMA}.json from poc/src.
// READ-ONLY w.r.t. poc/src: writes only under docs/generated/. Exit 1 on missing src.
import { readdirSync, readFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join, relative, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const pocRoot = join(here, '..');
const repoRoot = join(pocRoot, '..');
const srcDir = join(pocRoot, 'src');
if (!existsSync(srcDir)) { console.error('gen-codemap: missing poc/src'); process.exit(1); }

function walk(dir) {
  const out = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...walk(p)); else out.push(p);
  }
  return out;
}
const rel = p => relative(repoRoot, p).split('\\').join('/');
const srcFiles = walk(srcDir).filter(p => /\.(mts|mjs)$/.test(p)).sort();
const mts = srcFiles.filter(p => p.endsWith('.mts'));
const mjs = srcFiles.filter(p => p.endsWith('.mjs'));
const mjsStems = new Set(mjs.map(p => p.replace(/\.mjs$/, '')));
const mtsStems = new Set(mts.map(p => p.replace(/\.mts$/, '')));

const testFiles = readdirSync(join(pocRoot, 'test')).filter(f => f.endsWith('.test.mjs')).sort();
const testText = new Map(testFiles.map(f => [f, readFileSync(join(pocRoot, 'test', f), 'utf8')]));

function headComment(text) {
  const lines = text.split('\n').slice(0, 15);
  const picked = [];
  for (const l of lines) {
    const m = l.replace(/^\s+/, '');
    if (m.startsWith('//')) picked.push(m.replace(/^\/\/\s?/, ''));
    else if (picked.length) break;
  }
  return picked.join(' ').trim().slice(0, 300);
}
function exportsOf(text) {
  const names = new Set();
  for (const m of text.matchAll(/export\s+(?:declare\s+)?(?:async\s+)?(?:function|const|let|class|type|interface|enum)\s+([A-Za-z_$][\w$]*)/g)) names.add(m[1]);
  for (const m of text.matchAll(/export\s*\{([^}]+)\}/g)) {
    for (const part of m[1].split(',')) {
      const name = part.trim().split(/\s+as\s+/).pop().trim();
      if (/^[A-Za-z_$][\w$]*$/.test(name)) names.add(name);
    }
  }
  return [...names].sort();
}
function importsOf(text) {
  const specs = new Set();
  for (const m of text.matchAll(/from\s+['"]([^'"]+)['"]/g)) specs.add(m[1]);
  for (const m of text.matchAll(/import\s*\(\s*['"]([^'"]+)['"]\s*\)/g)) specs.add(m[1]);
  for (const m of text.matchAll(/const\s+\w+\s*:\s*string\s*=\s*['"]([^'"]+)['"]/g)) specs.add(m[1]);
  return [...specs].sort();
}
function effectsOf(text) {
  const fx = [];
  if (/node:fs|node:fs\/promises/.test(text)) fx.push('fs');
  if (/node:child_process|spawn|execFile/.test(text)) fx.push('subprocess');
  if (/\bfetch\(/.test(text)) fx.push('fetch-candidate');
  if (/Date\.now|performance\.now/.test(text)) fx.push('clock');
  if (/randomUUID|randomBytes|Math\.random/.test(text)) fx.push('random');
  if (/process\.env|SECURI_|PORTFOLIO_/.test(text)) fx.push('env');
  return fx;
}

const modules = mts.map(p => {
  const stem = p.replace(/\.mts$/, '');
  const text = readFileSync(p, 'utf8');
  const stemBase = stem.split('/').pop();
  const tests = testFiles.filter(f => testText.get(f).includes(`/${stemBase}.mjs`) || testText.get(f).includes(`/${stemBase}.mts`));
  return {
    id: rel(p),
    path_mts: rel(p),
    path_mjs: mjsStems.has(stem) ? rel(stem + '.mjs') : null,
    pair_status: mjsStems.has(stem) ? 'paired' : 'mts-only',
    lines: text.split('\n').length,
    responsibility: headComment(text),
    exports: exportsOf(text),
    imports: importsOf(text),
    effects_candidates: effectsOf(text),
    tests_direct: tests,
  };
});
const unmigrated = [...mjsStems].filter(s => !mtsStems.has(s)).map(s => rel(s + '.mjs'));

const inventory = {
  generated_by: 'poc/bin/gen-codemap.mjs',
  generated_from: 'poc/src/**/*.mts (head comments, exports, imports are candidates; verify before relying)',
  counts: { src_mts: mts.length, src_mjs: mjs.length, paired: modules.filter(m => m.pair_status === 'paired').length, unmigrated_mjs_only: unmigrated.length, test_files: testFiles.length },
  unmigrated_mjs_only: unmigrated,
  files: srcFiles.map(rel),
};

const apiSchema = {
  generated_by: 'poc/bin/gen-codemap.mjs (curated route table; sources cited per route)',
  note: 'Full contract: docs/specifications/API.md. This file is the machine-readable route index only.',
  routes: [
    { method: ['GET', 'HEAD'], path: '/healthz', source: 'poc/bin/portfolio.mjs', auth: 'none' },
    { method: ['GET', 'HEAD'], path: '/', source: 'poc/bin/portfolio.mjs', auth: 'entry' },
    { method: ['GET', 'HEAD'], path: '/assets/audit-progress.js', source: 'poc/src/web-audit-routes.mts', auth: 'entry' },
    { method: ['POST'], path: '/diagnosis', source: 'poc/src/web-audit-routes.mts', auth: 'entry+origin+consent-rules', content_type: 'application/x-www-form-urlencoded' },
    { method: ['GET', 'HEAD'], path: '/results/:id', source: 'poc/src/web-audit-routes.mts', auth: 'entry, owner-scoped id' },
    { method: ['GET', 'HEAD'], path: '/results/:id/status', source: 'poc/src/web-audit-routes.mts', auth: 'entry, owner-scoped id, JSON only on success' },
    { method: ['GET', 'HEAD'], path: '/results/:id/report.html', source: 'poc/src/web-audit-routes.mts', auth: 'entry, owner-scoped id' },
    { method: ['GET', 'HEAD'], path: '/results/:id/report.pdf', source: 'poc/src/web-audit-routes.mts', auth: 'entry, owner-scoped id' },
    { method: ['POST'], path: '/results/:id/run', source: 'poc/src/web-audit-routes.mts', auth: 'entry, owner-scoped id, redirect 303 result' },
    { method: ['GET', 'HEAD'], path: '/report.html', source: 'poc/bin/portfolio.mjs (static report mode only)', auth: 'entry' },
    { method: ['GET', 'HEAD'], path: '/report.pdf', source: 'poc/bin/portfolio.mjs (static report mode only)', auth: 'entry' },
  ],
};

const outDir = join(repoRoot, 'docs', 'generated');
mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, 'FILE-INVENTORY.json'), JSON.stringify(inventory, null, 2) + '\n');
writeFileSync(join(outDir, 'MODULE-MAP.json'), JSON.stringify({ generated_by: inventory.generated_by, modules }, null, 2) + '\n');
writeFileSync(join(outDir, 'API-SCHEMA.json'), JSON.stringify(apiSchema, null, 2) + '\n');
console.log(`gen-codemap: mts=${mts.length} mjs=${mjs.length} paired=${inventory.counts.paired} unmigrated=${unmigrated.length} tests=${testFiles.length}`);
