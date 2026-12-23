#!/usr/bin/env node
// Generate docs/generated/{FILE-INVENTORY,MODULE-MAP,API-SCHEMA,REQUIREMENTS-TRACEABILITY}.json.
// FILE-INVENTORY/MODULE-MAP are derived from poc/src (.mts pairs) plus the hand-written
// extension areas poc/bin/**/*.mjs, poc/tools/lab/**/*.mjs (incl. lib/ helpers) and
// poc/tools/bench-synth/*.mjs (top-level runners only; payload fixtures excluded).
// Extension entries reuse the src extraction (head comment, exports, imports, effects,
// direct tests) and add entry_point (shebang present); pair_status is 'standalone'.
// The API-SCHEMA route table and the REQUIREMENTS-TRACEABILITY mappings below are curated:
// edit them here, never hand-edit the JSON. Regeneration procedure:
// docs/development/COMMANDS.md (run from repo root, on a committed tree, then review the
// git diff).
// READ-ONLY w.r.t. poc/src: writes only under docs/generated/. Exit 1 on missing src.
// Mapping paths missing in this tree warn on stderr (non-fatal; spec tree may be untracked).
import { readdirSync, readFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join, relative, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
const here = dirname(fileURLToPath(import.meta.url));
const pocRoot = join(here, '..');
const repoRoot = join(pocRoot, '..');
const srcDir = join(pocRoot, 'src');
if (!existsSync(srcDir)) {
    console.error('gen-codemap: missing poc/src');
    process.exit(1);
}
function walk(dir) {
    const out = [];
    for (const e of readdirSync(dir, { withFileTypes: true })) {
        const p = join(dir, e.name);
        if (e.isDirectory())
            out.push(...walk(p));
        else
            out.push(p);
    }
    return out;
}
const rel = (p) => relative(repoRoot, p).split('\\').join('/');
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
        if (m.startsWith('//'))
            picked.push(m.replace(/^\/\/\s?/, ''));
        else if (picked.length !== 0)
            break;
    }
    return picked.join(' ').trim().slice(0, 300);
}
function exportsOf(text) {
    const names = new Set();
    for (const m of text.matchAll(/export\s+(?:declare\s+)?(?:async\s+)?(?:function|const|let|class|type|interface|enum)\s+([A-Za-z_$][\w$]*)/g)) {
        const name = m[1];
        if (name !== undefined)
            names.add(name);
    }
    for (const m of text.matchAll(/export\s*\{([^}]+)\}/g)) {
        const body = m[1] ?? '';
        for (const part of body.split(',')) {
            const name = (part.trim().split(/\s+as\s+/).pop() ?? '').trim();
            if (/^[A-Za-z_$][\w$]*$/.test(name))
                names.add(name);
        }
    }
    return [...names].sort();
}
function importsOf(text) {
    const specs = new Set();
    for (const m of text.matchAll(/from\s+['"]([^'"]+)['"]/g)) {
        const spec = m[1];
        if (spec !== undefined)
            specs.add(spec);
    }
    for (const m of text.matchAll(/import\s*\(\s*['"]([^'"]+)['"]\s*\)/g)) {
        const spec = m[1];
        if (spec !== undefined)
            specs.add(spec);
    }
    for (const m of text.matchAll(/const\s+\w+\s*:\s*string\s*=\s*['"]([^'"]+)['"]/g)) {
        const spec = m[1];
        if (spec !== undefined)
            specs.add(spec);
    }
    return [...specs].sort();
}
function effectsOf(text) {
    const fx = [];
    if (/node:fs|node:fs\/promises/.test(text))
        fx.push('fs');
    if (/node:child_process|spawn|execFile/.test(text))
        fx.push('subprocess');
    if (/\bfetch\(/.test(text))
        fx.push('fetch-candidate');
    if (/Date\.now|performance\.now/.test(text))
        fx.push('clock');
    if (/randomUUID|randomBytes|Math\.random/.test(text))
        fx.push('random');
    if (/process\.env|SECURI_|PORTFOLIO_/.test(text))
        fx.push('env');
    return fx;
}
const modules = mts.map(p => {
    const stem = p.replace(/\.mts$/, '');
    const text = readFileSync(p, 'utf8');
    const stemBase = stem.split('/').pop() ?? '';
    const tests = testFiles.filter(f => (testText.get(f) ?? '').includes(`/${stemBase}.mjs`) || (testText.get(f) ?? '').includes(`/${stemBase}.mts`));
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
// Extension areas (D16-05): hand-written .mjs CLIs/runners with no .mts pair.
// bin and lab are walked recursively (lab lib/ helpers are first-class entries);
// bench-synth contributes top-level .mjs runners only, because its subdirectories
// are HTML/CSS/JS payload fixtures and ground-truth JSON, not modules.
// poc/tools/*.mjs top-level checkers are intentionally out of scope here.
function listMjsRecursive(dir) {
    if (!existsSync(dir)) {
        console.error(`gen-codemap: WARNING extension dir not found, treated as empty: ${rel(dir)}`);
        return [];
    }
    return walk(dir).filter(p => p.endsWith('.mjs'));
}
function listMjsTopLevel(dir) {
    if (!existsSync(dir)) {
        console.error(`gen-codemap: WARNING extension dir not found, treated as empty: ${rel(dir)}`);
        return [];
    }
    return readdirSync(dir, { withFileTypes: true }).filter(e => e.isFile() && e.name.endsWith('.mjs')).map(e => join(dir, e.name));
}
function blockHeadComment(text) {
    const body = text.replace(/^#!.*\n/, '');
    const m = body.match(/^\s*\/\*\*([\s\S]*?)\*\//);
    if (m === null)
        return '';
    const inner = m[1] ?? '';
    return inner.split('\n').map(l => l.replace(/^\s*\*\s?/, '').trim()).filter(Boolean).join(' ').trim().slice(0, 300);
}
const binFiles = listMjsRecursive(join(pocRoot, 'bin'));
const labFiles = listMjsRecursive(join(pocRoot, 'tools', 'lab'));
const benchFiles = listMjsTopLevel(join(pocRoot, 'tools', 'bench-synth'));
const extensionFiles = [...binFiles, ...labFiles, ...benchFiles]
    .map(p => ({ abs: p, id: rel(p) }))
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
const extensionModules = extensionFiles.map(({ abs: p, id }) => {
    const text = readFileSync(p, 'utf8');
    const stemBase = p.replace(/\.mjs$/, '').split('/').pop() ?? '';
    const tests = testFiles.filter(f => (testText.get(f) ?? '').includes(`/${stemBase}.mjs`) || (testText.get(f) ?? '').includes(`/${stemBase}.mts`));
    const head = headComment(text);
    return {
        id,
        path_mts: null,
        path_mjs: id,
        pair_status: 'standalone',
        lines: text.split('\n').length,
        responsibility: head !== '' ? head : blockHeadComment(text),
        exports: exportsOf(text),
        imports: importsOf(text),
        effects_candidates: effectsOf(text),
        tests_direct: tests,
        entry_point: text.startsWith('#!'),
    };
});
const allModules = [...modules, ...extensionModules];
const inventory = {
    generated_by: 'poc/bin/gen-codemap.mjs',
    generated_from: 'poc/src/**/*.mts (head comments, exports, imports are candidates; verify before relying); extension areas poc/bin/**/*.mjs, poc/tools/lab/**/*.mjs, poc/tools/bench-synth/*.mjs (standalone; entry_point=shebang)',
    counts: { src_mts: mts.length, src_mjs: mjs.length, paired: modules.filter(m => m.pair_status === 'paired').length, unmigrated_mjs_only: unmigrated.length, test_files: testFiles.length, bin_mjs: binFiles.length, tools_lab_mjs: labFiles.length, bench_synth_mjs: benchFiles.length, extension_modules: extensionModules.length },
    unmigrated_mjs_only: unmigrated,
    files: [...srcFiles.map(rel), ...extensionFiles.map(e => e.id)],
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
// Curated area-level mapping from target-spec files to code areas.
// Spec files live one level deeper than the repo-root folder name suggests:
// securi-spec-v3/securi-spec-v3/<file>.md (nested target-spec tree; target spec,
// not current implementation). Keep code_areas as canonical .mts source paths
// for migrated areas and .mjs only for hand-written bin/tools code.
const traceability = {
    generated_by: 'poc/bin/gen-codemap.mjs (curated mapping embedded in generator; verify against code before relying)',
    note: 'securi-spec-v3/securi-spec-v3/ is the nested target-spec tree in this repo layout (target spec, not current implementation; may be untracked). Mapping below is area-level, not line-level proof. To change mappings, edit traceability in poc/bin/gen-codemap.mjs and regenerate (node poc/bin/gen-codemap.mjs from repo root); never hand-edit this JSON.',
    mappings: [
        {
            spec: 'securi-spec-v3/securi-spec-v3/02-check-catalog.md',
            code_areas: ['poc/src/web-passive.mts', 'poc/src/web-signals.mts', 'poc/src/evaluate.mts'],
            status: 'partial (D01: ledger needs recount)',
        },
        {
            spec: 'securi-spec-v3/securi-spec-v3/03-permission-and-safety.md',
            code_areas: ['poc/src/web-consent.mts', 'poc/src/policy.mts', 'poc/src/web-mode-policy.mts'],
            status: 'partial; known P0 in consent default (R09-01)',
        },
        {
            spec: 'securi-spec-v3/securi-spec-v3/04-detection-and-evidence.md',
            code_areas: ['poc/src/detect/fingerprints.mts', 'poc/src/web-advisories.mts', 'poc/src/normalize/common.mts'],
            status: 'partial',
        },
        {
            spec: 'securi-spec-v3/securi-spec-v3/05-architecture-and-oss.md',
            code_areas: ['poc/src/web-audit.mts', 'poc/src/normalize.mts', 'poc/bin/stage-engine.mjs'],
            status: 'partial',
        },
        {
            spec: 'securi-spec-v3/securi-spec-v3/06-api-and-data.md',
            code_areas: ['poc/src/web-audit-routes.mts', 'poc/bin/portfolio.mjs', 'poc/src/web-types.mts'],
            status: 'implemented-differently (form POST only, D07)',
        },
        {
            spec: 'securi-spec-v3/securi-spec-v3/08-report-and-scoring.md',
            code_areas: ['poc/src/web-score.mts', 'poc/src/web-report.mts', 'poc/src/evaluate.mts'],
            status: 'v3 in code; docs still v2 in places (D09-01)',
        },
        {
            spec: 'securi-spec-v3/securi-spec-v3/09-privacy-and-operations.md',
            code_areas: ['poc/src/web-assets.mts', 'poc/src/web-js-analysis.mts', 'poc/deploy/sakura/'],
            status: 'partial; masking duplication R06-03',
        },
        {
            spec: 'securi-spec-v3/securi-spec-v3/10-testing-and-release.md',
            code_areas: ['poc/test/', 'poc/package.json', '.github/workflows/poc-checks.yml'],
            status: 'partial; AL11 red outstanding (R20-01)',
        },
    ],
};
for (const mapping of traceability.mappings) {
    for (const p of [mapping.spec, ...mapping.code_areas]) {
        if (!existsSync(join(repoRoot, p))) {
            console.error(`gen-codemap: WARNING mapping path not found in this tree: ${p}`);
        }
    }
}
const outDir = join(repoRoot, 'docs', 'generated');
mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, 'FILE-INVENTORY.json'), JSON.stringify(inventory, null, 2) + '\n');
writeFileSync(join(outDir, 'MODULE-MAP.json'), JSON.stringify({ generated_by: inventory.generated_by, modules: allModules }, null, 2) + '\n');
writeFileSync(join(outDir, 'API-SCHEMA.json'), JSON.stringify(apiSchema, null, 2) + '\n');
writeFileSync(join(outDir, 'REQUIREMENTS-TRACEABILITY.json'), JSON.stringify(traceability, null, 2) + '\n');
console.log(`gen-codemap: mts=${String(mts.length)} mjs=${String(mjs.length)} paired=${String(inventory.counts.paired)} unmigrated=${String(unmigrated.length)} tests=${String(testFiles.length)} bin=${String(binFiles.length)} lab=${String(labFiles.length)} bench=${String(benchFiles.length)} traceability=${String(traceability.mappings.length)}`);
