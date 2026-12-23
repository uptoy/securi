// 所有：S2。R14-01: GHSA のみの脆弱性が生成・同梱データから落ちないことを確かめる。
// 通信しない。生成CLIと同梱CLIは合成フィクスチャで実行する。
import assert from 'node:assert/strict';
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  inspectAdvisories, prepareKevCatalog, prepareRetireCatalog, projectRetireRepository,
  type AdvisoryCheck,
} from '../src/web-advisories.mjs';
import { prepareLifecycle } from '../src/web-eol.mjs';
import { isRecord } from '../src/web-types.mjs';

type AdvisoryRowShape = NonNullable<AdvisoryCheck['candidates']>[number];

const POC_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SOURCE = 'https://github.com/RetireJS/retire.js/blob/' + 'a'.repeat(40) + '/repository/jsrepository-v6.json';
const DIGEST = 'b'.repeat(64);
const PUBLISHED = '2026-12-11T13:17:20.000Z';
// CVE+GHSA の規則1件と GHSA のみの規則1件を持つ合成リポジトリ。
const FIXTURE = {
  handlebars: {
    vulnerabilities: [
      { below: '4.6.0', identifiers: { CVE: ['CVE-2099-0001'], githubID: 'GHSA-q42p-pg8m-cqh6' } },
      { below: '4.0.0', identifiers: { githubID: 'GHSA-2222-3333-4444' } },
    ],
    extractors: { filecontent: ['Handlebars.VERSION = "(§§version§§)"'] },
  },
};

function recordOf(value: unknown, label: string): Record<string, unknown> {
  if (!isRecord(value)) throw new Error(`missing object: ${label}`);
  return value;
}

function arrayOf(value: unknown, label: string): readonly unknown[] {
  if (!Array.isArray(value)) throw new Error(`missing array: ${label}`);
  return value;
}

function stringOf(value: unknown, label: string): string {
  if (typeof value !== 'string') throw new Error(`missing string: ${label}`);
  return value;
}

function runBin(args: readonly string[]): SpawnSyncReturns<string> {
  return spawnSync(process.execPath, args, { cwd: POC_ROOT, encoding: 'utf8' });
}

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'ghsa-coverage-'));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('generation CLI includes GHSA-only advisories instead of dropping them', () => {
  withTempDir(dir => {
    const input = join(dir, 'jsrepository-v6.json');
    const output = join(dir, 'retire-projection.json');
    writeFileSync(input, JSON.stringify(FIXTURE));
    const run = runBin(['bin/project-web-advisories.mjs', input, 'a'.repeat(40), output, PUBLISHED]);
    assert.equal(run.status, 0, run.stderr);
    const projection: unknown = JSON.parse(readFileSync(output, 'utf8'));
    const projectionRecord = recordOf(projection, 'projection');
    assert.deepEqual(projectionRecord['identifiers'], ['CVE', 'GHSA']);
    assert.equal(recordOf(projectionRecord['dropped'], 'dropped')['ghsaOnly'], 0);
    const components = arrayOf(projectionRecord['components'], 'components');
    const handlebars: unknown = components.find((component: unknown) => isRecord(component) && component['name'] === 'handlebars');
    const rules = arrayOf(recordOf(handlebars, 'handlebars component')['rules'], 'rules');
    assert.equal(rules.length, 2);
    assert.deepEqual(rules.map((rule: unknown) => {
      const ruleRecord = recordOf(rule, 'rule');
      return [ruleRecord['cve'], ruleRecord['ghsa']];
    }), [
      [['CVE-2099-0001'], ['GHSA-q42p-pg8m-cqh6']],
      [[], ['GHSA-2222-3333-4444']],
    ]);
  });
});

interface GhsaOnlyRule {
  readonly name: string;
  readonly below?: string;
  readonly atOrAbove?: string;
  readonly ghsa: readonly string[];
}

test('the shipped retire projection contains the GHSA-only advisories and matches them in diagnosis', () => {
  const projection: unknown = JSON.parse(readFileSync(join(POC_ROOT, 'data/retire-projection.json'), 'utf8'));
  const projectionRecord = recordOf(projection, 'projection');
  assert.deepEqual(projectionRecord['identifiers'], ['CVE', 'GHSA']);
  assert.equal(recordOf(projectionRecord['dropped'], 'dropped')['ghsaOnly'], 0);
  assert.deepEqual(prepareRetireCatalog(projection), projection);
  const ghsaOnly: GhsaOnlyRule[] = [];
  for (const component of arrayOf(projectionRecord['components'], 'components')) {
    const componentRecord = recordOf(component, 'component');
    const name = stringOf(componentRecord['name'], 'component name');
    for (const rule of arrayOf(componentRecord['rules'], 'rules')) {
      const ruleRecord = recordOf(rule, 'rule');
      const cve = arrayOf(ruleRecord['cve'], 'cve');
      const ghsa = arrayOf(ruleRecord['ghsa'], 'ghsa');
      if (ghsa.length > 0 && cve.length === 0) {
        const belowValue: unknown = ruleRecord['below'];
        const atOrAboveValue: unknown = ruleRecord['atOrAbove'];
        ghsaOnly.push({
          name,
          ...(typeof belowValue === 'string' ? { below: belowValue } : {}),
          ...(typeof atOrAboveValue === 'string' ? { atOrAbove: atOrAboveValue } : {}),
          ghsa: ghsa.filter((id: unknown): id is string => typeof id === 'string'),
        });
      }
    }
  }
  // 87件は同梱元データ（Retire.js 4325385…）の GHSA のみ規則の実数。元データを更新したら合わせて直す。
  assert.equal(ghsaOnly.length, 87);
  // 影響範囲内の版を1件作り、診断照合で GHSA のみ規則が候補になることを確かめる。
  const publishedAt = stringOf(projectionRecord['publishedAt'], 'publishedAt');
  const now = new Date(Date.parse(publishedAt) + 86_400_000);
  let matched: { readonly name: string; readonly version: string; readonly row: AdvisoryRowShape } | null = null;
  for (const { name, rule } of ghsaOnly.map(entry => ({ name: entry.name, rule: entry }))) {
    const below = /^(\d+)\.(\d+)\.(\d+)$/.exec(rule.below ?? '');
    const major: string | undefined = below?.[1];
    const minor: string | undefined = below?.[2];
    const patch: string | undefined = below?.[3];
    if (below === null || major === undefined || minor === undefined || patch === undefined || Number(patch) === 0) continue;
    const version = `${major}.${minor}.0`;
    if (rule.atOrAbove !== undefined && version < rule.atOrAbove) continue;
    const check = inspectAdvisories([{ name, version, method: 'filecontent' }], projection, { now });
    const row = (check.candidates ?? []).find(({ ghsa }) => ghsa === rule.ghsa[0]);
    if (row !== undefined) { matched = { name, version, row }; break; }
  }
  assert.ok(matched, 'a GHSA-only rule from the shipped data must match a diagnosis');
  assert.equal(matched.row.component, matched.name);
  assert.equal(matched.row.version, matched.version);
});

function stageAssets(dir: string, retire: unknown): void {
  const now = new Date();
  writeFileSync(join(dir, 'report.html'), '<html>test fixture</html>');
  writeFileSync(join(dir, 'report.pdf'), '%PDF-test-fixture');
  writeFileSync(join(dir, 'retire-projection.json'), JSON.stringify(retire));
  writeFileSync(join(dir, 'LICENSE-Retire.md'), 'test fixture');
  writeFileSync(join(dir, 'NOTICE-Retire.md'), 'test fixture');
  // 現行 stage-engine は安定配置の product-advisories.json を資産に要求する (AF8)。
  writeFileSync(join(dir, 'product-advisories.json'), readFileSync(join(POC_ROOT, 'data/product-advisories.json')));
  const catalogVersion = now.toISOString().slice(0, 10).replaceAll('-', '.');
  writeFileSync(join(dir, 'kev-projection.json'), JSON.stringify(prepareKevCatalog({
    catalogVersion, sha256: 'c'.repeat(64), ids: ['CVE-2099-0001'],
  })));
  writeFileSync(join(dir, 'LICENSE-CISA-KEV.txt'), 'test fixture');
  writeFileSync(join(dir, 'eol-projection.json'), JSON.stringify(prepareLifecycle([{
    product: 'jquery', generatedAt: now.toISOString(), digest: 'd'.repeat(64),
    releases: [{ cycle: '3.7', securityEnded: false, activeEnded: false, securityEndedOn: null }],
  }])));
  writeFileSync(join(dir, 'LICENSE-endoflife.date.txt'), 'test fixture');
}

test('stage-engine accepts a CVE+GHSA retire projection and rejects a CVE-only regression', () => {
  withTempDir(dir => {
    const now = new Date().toISOString();
    const assets = join(dir, 'assets');
    const staged = join(dir, 'engine');
    stageAssetsWithDir(assets, projectRetireRepository(FIXTURE, SOURCE, DIGEST, now));
    const ok = runBin(['bin/stage-engine.mjs', staged, assets]);
    assert.equal(ok.status, 0, ok.stderr);
    const stagedProjection: unknown = JSON.parse(readFileSync(join(staged, 'data/retire-projection.json'), 'utf8'));
    assert.deepEqual(recordOf(stagedProjection, 'staged projection')['identifiers'], ['CVE', 'GHSA']);
    assert.ok(existsSync(join(staged, 'engine-manifest.json')));

    const cveAssets = join(dir, 'assets-cve-only');
    stageAssetsWithDir(cveAssets, projectRetireRepository(FIXTURE, SOURCE, DIGEST, now, { includeGhsa: false }));
    const rejected = runBin(['bin/stage-engine.mjs', join(dir, 'engine-cve-only'), cveAssets]);
    assert.equal(rejected.status, 1);
    // stage-engine は投影名で包んで報告する（個別理由は捨てる既存の作法）。
    assert.match(rejected.stderr, /Invalid release projection: retire-projection\.json/);
  });
});

function stageAssetsWithDir(dir: string, retire: unknown): void {
  // stage-engine は資産ディレクトリの実在を要求する。作ってから平坦な必須ファイルを置く。
  mkdirSync(dir, { recursive: true });
  stageAssets(dir, retire);
}
