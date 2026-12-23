import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { projectRetireRepository } from '../src/web-advisories.mjs';
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function isRepositoryResultView(value) {
    if (!isRecord(value))
        return false;
    const components = value['components'];
    if (!Array.isArray(components))
        return false;
    return components.every((component) => isRecord(component) && Array.isArray(component['rules']));
}
const [snapshotPath, revision, output, publishedAt] = process.argv.slice(2);
if (snapshotPath === undefined || snapshotPath === '' || !/^[a-f0-9]{40}$/.test(revision ?? '') || output === undefined || output === '' || !Number.isFinite(Date.parse(publishedAt ?? ''))) {
    throw new Error('Usage: node bin/project-web-advisories.mjs <Retire jsrepository-v6.json> <verified commit> <output> <commit ISO timestamp>');
}
const content = await readFile(snapshotPath);
const source = `https://github.com/RetireJS/retire.js/blob/${revision ?? ''}/repository/jsrepository-v6.json`;
const parsed = JSON.parse(content.toString('utf8'));
const result = projectRetireRepository(parsed, source, createHash('sha256').update(content).digest('hex'), publishedAt, {
    // R14-01: GHSA のみの脆弱性も配布データに含める。false だと GHSA のみ87件が落ちる。
    includeGhsa: true,
});
await writeFile(output, JSON.stringify(result), { flag: 'wx' });
if (!isRepositoryResultView(result)) {
    throw new Error('Unexpected Retire.js projection shape.');
}
const count = result.components.reduce((total, { rules }) => total + rules.length, 0);
const ghsaOnly = result.dropped?.['ghsaOnly'] ?? '?';
console.log(`Projected ${String(count)} advisory ranges from Retire.js (GHSA included; dropped ghsaOnly=${String(ghsaOnly)}).`);
