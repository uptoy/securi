import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { projectRetireRepository } from '../src/web-advisories.mjs';

const [snapshotPath, revision, output, publishedAt] = process.argv.slice(2);
if (!snapshotPath || !/^[a-f0-9]{40}$/.test(revision ?? '') || !output || !Number.isFinite(Date.parse(publishedAt))) {
  throw new Error('Usage: node bin/project-web-advisories.mjs <Retire jsrepository-v6.json> <verified commit> <output> <commit ISO timestamp>');
}
const content = await readFile(snapshotPath);
const source = `https://github.com/RetireJS/retire.js/blob/${revision}/repository/jsrepository-v6.json`;
const result = projectRetireRepository(JSON.parse(content), source, createHash('sha256').update(content).digest('hex'), publishedAt, {
  // R14-01: GHSA のみの脆弱性も配布データに含める。false だと GHSA のみ87件が落ちる。
  includeGhsa: true,
});
await writeFile(output, JSON.stringify(result), { flag: 'wx' });
const count = result.components.reduce((total, { rules }) => total + rules.length, 0);
console.log(`Projected ${count} advisory ranges from Retire.js (GHSA included; dropped ghsaOnly=${result.dropped?.ghsaOnly ?? '?'}).`);
