import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { renderPortfolioDemo } from '../bin/build-portfolio-demo.mjs';

const script: string = fileURLToPath(new URL('../bin/build-portfolio-demo.mjs', import.meta.url));

test('portfolio sample uses synthetic observations, trace IDs and an offline CSP', () => {
  const html: string = renderPortfolioDemo();
  assert.match(html, /すべて架空/);
  assert.match(html, /DEMO-01.*優先1/);
  assert.match(html, /DEMO-03.*未確認/);
  assert.match(html, /default-src 'none'/);
  assert.match(html, /name="robots" content="noindex,nofollow"/);
  assert.match(html, /href="\.\/report\.pdf" download/);
  assert.doesNotMatch(html, /<(?:script|iframe|img|link)\b|src\s*=|href="https?:/i);
});

test('builder creates HTML in a new directory and does not replace an existing artifact', async (t) => {
  const root: string = await mkdtemp(join(tmpdir(), 'portfolio-demo-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const output: string = join(root, 'sample');
  execFileSync(process.execPath, [script, output, '--html-only']);
  assert.deepEqual(await readdir(output), ['report.html']);
  assert.equal(await readFile(join(output, 'report.html'), 'utf8'), renderPortfolioDemo({ pdf: false }));
  assert.throws(() => execFileSync(process.execPath, [script, output, '--html-only'], { stdio: 'pipe' }), /EEXIST/);
});
