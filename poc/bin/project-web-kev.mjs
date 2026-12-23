import { readFile, writeFile } from 'node:fs/promises';
import { projectKevCatalog } from '../src/web-advisories.mjs';
const [input, digest, output] = process.argv.slice(2);
if (input === undefined || input === '' || digest === undefined || digest === '' || output === undefined || output === '') {
    throw new Error('Usage: node bin/project-web-kev.mjs <CISA KEV local JSON> <verified SHA-256> <output>');
}
const data = projectKevCatalog(await readFile(input), digest);
await writeFile(output, JSON.stringify(data), { flag: 'wx' });
console.log(`Projected public identifiers for CISA KEV ${data.catalogVersion} (${String(data.ids.length)} entries).`);
