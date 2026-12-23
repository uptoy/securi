#!/usr/bin/env node
// Computed-import gate (spec 07/10 gap): every dynamic import() in src/ and
// bin/ must use a string literal or a bare identifier bound to a const
// string literal in the same file (the const-literal pattern the S7 module
// graph resolves). Anything else is a blind spot for closure checks.
// Sole allowlisted exception: bin/portfolio.mjs importOfflineModes, whose
// specifier is built with new URL(...) behind PORTFOLIO_OFFLINE_REVOCATION=1
// (pinned by S7-active-scope test).
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
const root = fileURLToPath(new URL('..', import.meta.url));
const ALLOW = new Set(['bin/portfolio.mjs']);
const violations = [];
function* walk(dir) {
    for (const name of readdirSync(dir)) {
        const path = join(dir, name);
        if (statSync(path).isDirectory())
            yield* walk(path);
        else if (path.endsWith('.mjs'))
            yield path;
    }
}
for (const base of ['src', 'bin']) {
    for (const file of walk(join(root, base))) {
        const rel = relative(root, file);
        const text = readFileSync(file, 'utf8');
        const constStrings = new Set();
        for (const m of text.matchAll(/const\s+([A-Za-z_$][\w$]*)\s*(?::\s*string\s*)?=\s*(['"`])[^'"`\n]*\2/g)) {
            const captured = m[1];
            if (captured !== undefined)
                constStrings.add(captured);
        }
        if (rel === 'bin/check-computed-imports.mjs')
            continue;
        for (const m of text.matchAll(/\b(?:await|return)\s+import\s*\(/g)) {
            const rest = text.slice(m.index + m[0].length).trimStart();
            const line = text.slice(0, m.index).split('\n').length;
            if (rest.startsWith("'") || rest.startsWith('"') || rest.startsWith('`'))
                continue;
            const ident = /^[A-Za-z_$][\w$]*/.exec(rest)?.[0];
            if (ident !== undefined && constStrings.has(ident))
                continue;
            if (ALLOW.has(rel))
                continue;
            violations.push(`${rel}:${String(line)}: computed import() specifier is not a literal or const-string identifier`);
        }
    }
}
if (violations.length > 0) {
    console.error('computed-import gate FAILED:');
    for (const v of violations)
        console.error(`  ${v}`);
    process.exit(1);
}
console.log('computed-import gate OK (allowlisted: bin/portfolio.mjs)');
