// 所有：N10 対応。stage-engine が Retire 投影の除外件数（GHSA のみ・識別不能）を
// 静かに捨てず、ステージング結果に表面化することを確かめる。通信も実行もしない。
// AF8 対応：安定配置の product-advisories.json がステージング出力（マニフェストと
// data/）に含まれ、欠けるとステージングが失敗すること、および投影検証
// （ドリフトゲート）の結果が製品アドバイザリーの有無で変わらないことを確かめる。
import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { validateReleaseFeeds } from '../bin/stage-engine.mjs';
import type { ReleaseFeedValidation } from '../bin/stage-engine.mjs';
import { isRecord } from '../src/web-types.mjs';

const execFileAsync = promisify(execFile);
const STAGE_ENGINE: string = fileURLToPath(new URL('../bin/stage-engine.mjs', import.meta.url));
const STABLE_PRODUCT_ADVISORIES: string = fileURLToPath(new URL('../data/product-advisories.json', import.meta.url));

const NOW: Date = new Date('2026-12-13T00:00:00Z');
const COMMIT: string = 'a'.repeat(40);

interface RetireDroppedInput {
  readonly unidentified: number;
  readonly ghsaOnly: number;
  readonly invalidRange: number;
}

interface RetireRule {
  readonly below: string;
  readonly excludes: string[];
  readonly cve: string[];
  readonly ghsa: string[];
}

interface RetireComponent {
  readonly name: string;
  readonly extractors: {
    readonly filename: string[];
    readonly uri: string[];
    readonly filecontent: string[];
    readonly filecontentreplace: string[];
    readonly hashes: Readonly<Record<string, string>>;
  };
  readonly rules: readonly RetireRule[];
}

interface RetireProjection {
  readonly format: string;
  readonly source: string;
  readonly digest: string;
  readonly publishedAt: string;
  readonly identifiers: readonly string[];
  readonly dropped: RetireDroppedInput;
  readonly components: readonly RetireComponent[];
}

type RetireProjectionWithoutDropped = Omit<RetireProjection, 'dropped'>;

function retireProjection(overrides: Partial<RetireProjection> = {}): RetireProjection {
  return {
    format: 'retire-v2',
    source: `https://github.com/RetireJS/retire.js/blob/${COMMIT}/repository/jsrepository-v6.json`,
    digest: 'b'.repeat(64),
    publishedAt: '2026-12-11T13:17:20.000Z',
    identifiers: ['CVE', 'GHSA'],
    dropped: { unidentified: 84, ghsaOnly: 87, invalidRange: 0 },
    components: [{
      name: 'jquery',
      extractors: { filename: [], uri: [], filecontent: [], filecontentreplace: [], hashes: {} },
      rules: [{ below: '2.0.0', excludes: [], cve: ['CVE-2019-11358'], ghsa: [] }],
    }],
    ...overrides,
  };
}

function feedFiles(retire: RetireProjection | RetireProjectionWithoutDropped): Map<string, string> {
  const kev: unknown = { catalogVersion: '2026.12.11', sha256: 'c'.repeat(64), ids: ['CVE-2019-11358'] };
  const eol: unknown = [{
    product: 'jquery',
    generatedAt: '2026-12-12T11:55:18.000Z',
    digest: 'd'.repeat(64),
    releases: [{ cycle: '3', securityEnded: false, activeEnded: false, securityEndedOn: null }],
  }];
  return new Map<string, string>([
    [join('data', 'retire-projection.json'), JSON.stringify(retire)],
    [join('data', 'kev-projection.json'), JSON.stringify(kev)],
    [join('data', 'eol-projection.json'), JSON.stringify(eol)],
  ]);
}

function must<T>(value: T | undefined, message: string): T {
  if (value === undefined) throw new Error(message);
  return value;
}

function parseJson(text: string): unknown {
  const value: unknown = JSON.parse(text);
  return value;
}

interface StagedManifestEntry {
  readonly name: string;
  readonly size: number;
  readonly sha256: string;
}

function isManifestEntry(value: unknown): value is StagedManifestEntry {
  return isRecord(value)
    && typeof value['name'] === 'string'
    && typeof value['size'] === 'number'
    && typeof value['sha256'] === 'string';
}

function manifestEntries(value: unknown): StagedManifestEntry[] {
  if (!Array.isArray(value)) assert.fail('engine manifest must be an array');
  const entries: StagedManifestEntry[] = value.filter(isManifestEntry);
  assert.equal(entries.length, value.length, 'engine manifest entries must carry name/size/sha256');
  return entries;
}

test('ステージング検証は、投影の除外件数（ghsaOnly / unidentified）を結果に返す', () => {
  const result: ReleaseFeedValidation = validateReleaseFeeds(feedFiles(retireProjection()), NOW);
  assert.deepEqual(result.retireDropped, { ghsaOnly: 87, unidentified: 84, invalidRange: 0 });
});

test('除外件数の記録がない投影では、件数を 0 と偽らず null（不明）として返す', () => {
  const { dropped: _dropped, ...withoutDropped } = retireProjection();
  const result: ReleaseFeedValidation = validateReleaseFeeds(feedFiles(withoutDropped), NOW);
  assert.deepEqual(result.retireDropped, { ghsaOnly: null, unidentified: null, invalidRange: null });
});

test('鮮度切れの Retire 投影は、従来どおりステージングを失敗させる', () => {
  const files: Map<string, string> = feedFiles(retireProjection());
  assert.throws(() => validateReleaseFeeds(files, new Date('2027-03-01T00:00:00Z')),
    /Retire release projection publication date is outside the freshness window/);
});

test('製品アドバイザリーの有無は投影検証（ドリフトゲート）の結果を変えない', () => {
  const withoutProduct: ReleaseFeedValidation = validateReleaseFeeds(feedFiles(retireProjection()), NOW);
  const files: Map<string, string> = feedFiles(retireProjection());
  files.set(join('data', 'product-advisories.json'),
    JSON.stringify({ format: 'product-advisories-v1', reviewedAt: '2026-12-12T16:04:17.695Z', records: [] }));
  const withProduct: ReleaseFeedValidation = validateReleaseFeeds(files, NOW);
  assert.deepEqual(Object.keys(withProduct), ['retireDropped']);
  assert.deepEqual(withProduct, withoutProduct);
});

// ステージング実行の完了 fixture。鮮度ゲート（実行日基準）に合わせ日付は実行時に作る。
interface StagingAssets {
  readonly assets: string;
  readonly destination: string;
  readonly productBytes: Buffer;
}

async function makeStagingAssets(
  t: TestContext,
  { includeProduct = true }: { readonly includeProduct?: boolean } = {},
): Promise<StagingAssets> {
  const root: string = await mkdtemp(join(tmpdir(), 'stage-engine-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const assets: string = join(root, 'assets');
  await mkdir(assets);
  const now: Date = new Date();
  const yesterday: string = new Date(now.getTime() - 86_400_000).toISOString();
  const kevVersion: string = `${String(now.getUTCFullYear())}.${String(now.getUTCMonth() + 1).padStart(2, '0')}.${String(now.getUTCDate()).padStart(2, '0')}`;
  const files = new Map<string, string | Buffer>([
    ['report.html', '<html><body>demo</body></html>\n'],
    ['report.pdf', '%PDF-1.4 staging test placeholder\n'],
    ['retire-projection.json', JSON.stringify(retireProjection({ publishedAt: yesterday }))],
    ['kev-projection.json', JSON.stringify({ catalogVersion: kevVersion, sha256: 'c'.repeat(64), ids: ['CVE-2019-11358'] })],
    ['eol-projection.json', JSON.stringify([{
      product: 'jquery', generatedAt: yesterday, digest: 'd'.repeat(64),
      releases: [{ cycle: '3', securityEnded: false, activeEnded: false, securityEndedOn: null }],
    }])],
    ['LICENSE-Retire.md', 'test license\n'],
    ['NOTICE-Retire.md', 'test notice\n'],
    ['LICENSE-CISA-KEV.txt', 'test license\n'],
    ['LICENSE-endoflife.date.txt', 'test license\n'],
  ]);
  const productBytes: Buffer = await readFile(STABLE_PRODUCT_ADVISORIES);
  if (includeProduct) files.set('product-advisories.json', productBytes);
  for (const [name, content] of files) await writeFile(join(assets, name), content);
  return { assets, destination: join(root, 'engine'), productBytes };
}

test('安定配置の製品アドバイザリーがステージング出力のマニフェストと data/ に含まれる', async (t) => {
  const { assets, destination, productBytes } = await makeStagingAssets(t);
  const { stdout } = await execFileAsync(process.execPath, [STAGE_ENGINE, destination, assets]);
  const summary: unknown = parseJson(stdout);
  if (!isRecord(summary)) assert.fail('staging summary must be an object');
  const manifest: StagedManifestEntry[] = manifestEntries(parseJson(await readFile(join(destination, 'engine-manifest.json'), 'utf8')));
  assert.equal(summary['files'], manifest.length);
  const stagedName: string = join('data', 'product-advisories.json');
  const entry: StagedManifestEntry = must(manifest.find(({ name }) => name === stagedName), `マニフェストに ${stagedName} が無い`);
  assert.equal(entry.size, productBytes.length);
  assert.equal(entry.sha256, createHash('sha256').update(productBytes).digest('hex'));
  assert.deepEqual(await readFile(join(destination, stagedName)), productBytes);
});

test('製品アドバイザリーが欠けるとステージングは失敗する', async (t) => {
  const { assets, destination } = await makeStagingAssets(t, { includeProduct: false });
  await assert.rejects(execFileAsync(process.execPath, [STAGE_ENGINE, destination, assets]));
});
