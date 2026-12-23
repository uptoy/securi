#!/usr/bin/env node
// DIAGNOSTIC-CATALOG.md の ID 一覧とコード側の ID 集合の差分を検出する（読み取り専用）。
// 静的走査のみを行い、対象モジュールを読み込まないため副作用は無い。
// 抽出方法はカタログの「抽出方法と件数」の節に追随する:
//   CLI は evaluate.mjs の evaluateSite が作る item({ id }) と referenceItems の件数、
//   Web は createWebAudit が組み立てる checks[] の生産者ファイルの字面、
//   分野は web-score.mjs の GROUPS。
// 終了コード: 0 = 既知の差異だけ（説明は KNOWN_WEB_CODE_ONLY）、
//             1 = 説明されていない差異あり、2 = 抽出に失敗（ファイルや節が無い）。
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root: string = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const catalogPath: string = join(root, 'docs/specifications/DIAGNOSTIC-CATALOG.md');

// カタログに無いがコード側に実在する ID のうち、現行ツリーで確認済みの既知の差異。
// カタログの表はこれらを含まないため、スクリプトが黙って合格にしないよう明示する。
// カタログの表へ行が追加されたら、この一覧から外すこと（追加されれば一覧の未使用分として報告する）。
const KNOWN_WEB_CODE_ONLY: ReadonlyMap<string, string> = new Map<string, string>([
  ['dns-a', 'poc/src/web-dns.mjs の inspectPublicDns が返す行 (A_RECORD) と poc/src/web-audit.mjs の expandUnavailableModeChecks の DNS 置換行。カタログ第 G 節は dns-mx・dns-caa・dns-dnssec だけを数える。'],
  ['dns-aaaa', 'poc/src/web-dns.mjs の inspectPublicDns が返す行 (AAAA_RECORD) と expandUnavailableModeChecks の DNS 置換行。カタログ第 G 節は数えない。'],
  ['dns-cname', 'poc/src/web-dns.mjs の inspectPublicDns が返す行 (CNAME_RECORD) と expandUnavailableModeChecks の DNS 置換行。カタログ第 G 節は数えない。'],
  ['dns-ns', 'poc/src/web-dns.mjs の inspectPublicDns が返す行 (NS_RECORD) と expandUnavailableModeChecks の DNS 置換行。カタログ第 G 節は数えない。'],
  ['frame', 'poc/src/web-audit.mjs の expandUnavailableModeChecks が head-response の置換として作る行。Web の frame はカタログ第 C 節に無く、第 A 節の CLI frame とは別エンジンの項目である。'],
  ['asset-fetch-coverage', 'poc/src/web-asset-checks.mts の ASSET_FETCH_COVERAGE_CHECK_ID が作る資産取得カバレッジの集計行。カタログ表に未収録（2026-12-14 追加確認）。'],
  ['debug-error-disclosure', 'poc/src/web-signals.mts が返す静的解析の候補行（category: server、scoreable: false、candidateOnly）。カタログ表に未収録（2026-12-14 追加確認）。'],
  ['inline-script-secrets', 'poc/src/web-signals.mts が返す静的解析の候補行（category: js、scoreable: false）。カタログ表に未収録（2026-12-14 追加確認）。'],
  ['tls-revocation-leaf-ocsp-staple', 'poc/src/web-tls-checks.mts が返す OCSP ステープル検証行（category: tls、scoreable: false）。カタログ表に未収録（2026-12-14 追加確認）。'],
]);

const WEB_PRODUCER_FILES: readonly string[] = [
  'poc/src/web-passive.mjs',
  'poc/src/web-signals.mjs',
  'poc/src/web-tls-checks.mjs',
  'poc/src/web-detailed-response.mjs',
  'poc/src/web-mail.mjs',
  'poc/src/web-dns.mjs',
  'poc/src/web-dynamic.mjs',
  'poc/src/web-crawl.mjs',
  'poc/src/web-advisories.mjs',
  'poc/src/web-product-advisories.mjs',
  'poc/src/web-eol.mjs',
  'poc/src/web-reputation.mjs',
  'poc/src/web-asset-checks.mjs',
  'poc/src/web-audit.mjs',
  'poc/src/web-check-adapter.mjs',
];

class ExtractionError extends Error {}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function errorDetail(error: unknown): string {
  if (isRecord(error)) {
    const code: unknown = error['code'];
    if (typeof code === 'string') return code;
    const message: unknown = error['message'];
    if (typeof message === 'string') return message;
  }
  return 'unknown';
}

function readText(relativePath: string): string {
  try {
    return readFileSync(join(root, relativePath), 'utf8');
  } catch (error) {
    throw new ExtractionError(`read failed: ${relativePath} (${errorDetail(error)})`);
  }
}

function sectionText(text: string, startMarker: string, endMarker: string | null): string {
  const start: number = text.indexOf(startMarker);
  if (start < 0) throw new ExtractionError(`catalog section not found: ${startMarker}`);
  const end: number = endMarker === null ? text.length : text.indexOf(endMarker, start + startMarker.length);
  if (endMarker !== null && end < 0) throw new ExtractionError(`catalog section not found: ${endMarker} after ${startMarker}`);
  return text.slice(start, endMarker === null ? text.length : end);
}

function tableIds(text: string): string[] {
  const ids: string[] = [];
  for (const line of text.split('\n')) {
    const match: RegExpMatchArray | null = line.match(/^\|\s*`([^`]+)`\s*\|/);
    if (match !== null) {
      const id: string | undefined = match[1];
      if (id !== undefined) ids.push(id);
    }
  }
  return ids;
}

function tableRowCount(text: string): number {
  let count = 0;
  for (const line of text.split('\n')) {
    if (!line.startsWith('|')) continue;
    if (line.includes('---')) continue;
    count += 1;
  }
  // 見出し行を除く。
  return Math.max(0, count - 1);
}

function blockBetween(text: string, startMarker: string, endMarker: string, label: string): string {
  const start: number = text.indexOf(startMarker);
  if (start < 0) throw new ExtractionError(`code block not found: ${label} (${startMarker})`);
  const end: number = text.indexOf(endMarker, start + startMarker.length);
  if (end < 0) throw new ExtractionError(`code block end not found: ${label} (${endMarker})`);
  return text.slice(start, end);
}

function addMatches(set: Set<string>, text: string, regex: RegExp): void {
  for (const match of text.matchAll(regex)) {
    const id: string | undefined = match[1];
    if (id !== undefined) set.add(id);
  }
}

function mustGet(texts: ReadonlyMap<string, string>, file: string): string {
  const text: string | undefined = texts.get(file);
  if (text === undefined) throw new ExtractionError(`producer text missing: ${file}`);
  return text;
}

function extractCli(): { ids: Set<string> } {
  const text: string = readText('poc/src/evaluate.mjs');
  const site: string = blockBetween(text, 'export function evaluateSite', 'function referenceItems', 'evaluateSite');
  const ids = new Set<string>();
  for (const at of site.matchAll(/item\(\{/g)) {
    const atIndex: number = at.index;
    const near: string = site.slice(atIndex, atIndex + 240);
    const match: RegExpMatchArray | null = near.match(/\bid:\s*'([^']+)'/);
    const id: string | undefined = match?.[1];
    if (id === undefined) throw new ExtractionError('evaluateSite: item({ ... }) without an id literal');
    ids.add(id);
  }
  if (ids.size === 0) throw new ExtractionError('evaluateSite: no item ids extracted');
  return { ids };
}

function extractReferenceLabelCount(): number {
  const text: string = readText('poc/src/evaluate.mjs');
  const start: number = text.indexOf('function referenceItems');
  if (start < 0) throw new ExtractionError('referenceItems not found');
  const refs: string = text.slice(start);
  const count: number = [...refs.matchAll(/\{\s*label:/g)].length;
  if (count === 0) throw new ExtractionError('referenceItems: no labels extracted');
  return count;
}

function extractGroups(): Set<string> {
  const text: string = readText('poc/src/web-score.mjs');
  const block: string = blockBetween(text, 'const GROUPS', '\n];', 'GROUPS');
  const ids = new Set<string>();
  addMatches(ids, block, /\{\s*id:\s*'([^']+)'/g);
  if (ids.size === 0) throw new ExtractionError('GROUPS: no ids extracted');
  return ids;
}

function extractWeb(): Set<string> {
  const ids = new Set<string>();
  const texts = new Map<string, string>();
  for (const file of WEB_PRODUCER_FILES) {
    const text: string = readText(file);
    texts.set(file, text);
    // チェックオブジェクト字面の id。動的 ID は下の個別規則で補う。
    addMatches(ids, text, /\bid:\s*'([^']+)'/g);
    addMatches(ids, text, /\bid:\s*"([^"]+)"/g);
    // 資産チェックの定数 (ASSET_*_CHECK_ID = "...")。
    addMatches(ids, text, /CHECK_ID\s*=\s*"([^"]+)"/g);
  }

  // TLS 詳細の先頭6件は TLS_DETAIL_IDS の一覧から作られる (web-tls-checks.mjs)。
  const tlsText: string = mustGet(texts, 'poc/src/web-tls-checks.mjs');
  const tlsBlock: string = blockBetween(tlsText, 'TLS_DETAIL_IDS', '])', 'TLS_DETAIL_IDS');
  addMatches(ids, tlsBlock, /'([^']+)'/g);
  // 失効リストの2件は crlCheck(id, ...) の引数として渡される。
  addMatches(ids, tlsText, /crlCheck\('([^']+)'/g);

  // 詳細応答ヘッダーは POLICIES の各行の先頭要素が ID (web-detailed-response.mjs)。
  // 行頭の [ だけを対象にし、行中の値の一覧 (token の許容値など) を拾わない。
  const policies: string = blockBetween(mustGet(texts, 'poc/src/web-detailed-response.mjs'), 'const POLICIES', '\n];', 'POLICIES');
  for (const line of policies.split('\n')) {
    const match: RegExpMatchArray | null = line.match(/^\s*\[\s*'([^']+)'/);
    if (match !== null) {
      const id: string | undefined = match[1];
      if (id !== undefined) ids.add(id);
    }
  }

  // DKIM は dkimRow が 'dkim-' + 連番 の形で作る動的 ID (web-mail.mjs)。カタログは dkim-<n> と数える。
  const mailText: string = mustGet(texts, 'poc/src/web-mail.mjs');
  if (/'dkim-'\s*\+/.test(mailText) || /`dkim-\$\{/.test(mailText)) {
    ids.add('dkim');
    ids.add('dkim-<n>');
  }

  // Web-Check の行は web-check-<handler> の形で、ハンドラは WEB_CHECK_HANDLER_TITLES の鍵。
  const adapterText: string = mustGet(texts, 'poc/src/web-check-adapter.mjs');
  const titles: string = blockBetween(adapterText, 'WEB_CHECK_HANDLER_TITLES', '});', 'WEB_CHECK_HANDLER_TITLES');
  let handlerCount = 0;
  for (const line of titles.split('\n')) {
    const match: RegExpMatchArray | null = line.match(/^\s*(?:'([^']+)'|([A-Za-z0-9_-]+))\s*:/);
    if (match !== null) {
      const handler: string | undefined = match[1] ?? match[2];
      if (handler !== undefined) {
        ids.add(`web-check-${handler}`);
        handlerCount += 1;
      }
    }
  }
  if (handlerCount === 0) throw new ExtractionError('WEB_CHECK_HANDLER_TITLES: no handlers extracted');

  // 利用できない場合の置換行は expandUnavailableModeChecks の組の先頭要素 (web-audit.mjs)。
  const auditText: string = mustGet(texts, 'poc/src/web-audit.mjs');
  const expand: string = blockBetween(auditText, 'function expandUnavailableModeChecks', 'const replacements', 'expandUnavailableModeChecks');
  addMatches(ids, expand, /\['([a-z0-9][a-z0-9-]*)'/g);
  if (/`dkim-\$\{/.test(expand)) ids.add('dkim-<n>');

  if (ids.size === 0) throw new ExtractionError('web producers: no ids extracted');
  return ids;
}

function diffSets(codeIds: Set<string>, catalogIds: Set<string>): { codeOnly: string[]; catalogOnly: string[] } {
  return {
    codeOnly: [...codeIds].filter((id: string): boolean => !catalogIds.has(id)).sort(),
    catalogOnly: [...catalogIds].filter((id: string): boolean => !codeIds.has(id)).sort(),
  };
}

function main(): number {
  const args: string[] = process.argv.slice(2);
  if (args.length === 1 && (args[0] === '--help' || args[0] === '-h')) {
    console.log('Usage: node poc/tools/check-diagnostic-catalog.mjs');
    console.log('Read-only. Compares DIAGNOSTIC-CATALOG.md ID sets with poc/src code ID sets.');
    console.log('Exit: 0 = no unexplained diff, 1 = unexplained diff, 2 = extraction failure.');
    return 0;
  }
  if (args.length > 0) {
    console.error(`unknown arguments: ${args.join(' ')}`);
    return 2;
  }

  let catalog: string;
  try {
    catalog = readFileSync(catalogPath, 'utf8');
  } catch (error) {
    console.error(`catalog read failed: ${catalogPath} (${errorDetail(error)})`);
    return 2;
  }

  let cliCatalog: Set<string>;
  let webCatalogRows: string[];
  let referenceCatalogCount: number;
  let groupsCatalog: Set<string>;
  let cliCode: Set<string>;
  let webCode: Set<string>;
  let groupsCode: Set<string>;
  let referenceCodeCount: number;
  try {
    cliCatalog = new Set(tableIds(sectionText(catalog, '## A.', '## B.')));
    referenceCatalogCount = tableRowCount(sectionText(catalog, '## B.', '## C.'));
    webCatalogRows = tableIds(sectionText(catalog, '## C.', '## N.'));
    groupsCatalog = new Set(tableIds(sectionText(catalog, '## N.', '## O.')));
    if (cliCatalog.size === 0 || webCatalogRows.length === 0 || groupsCatalog.size === 0) {
      throw new ExtractionError('catalog: empty ID set in a section');
    }
    cliCode = extractCli().ids;
    referenceCodeCount = extractReferenceLabelCount();
    webCode = extractWeb();
    groupsCode = extractGroups();
  } catch (error) {
    if (error instanceof ExtractionError) {
      console.error(`extraction failed: ${error.message}`);
      return 2;
    }
    throw error;
  }

  const webCatalog: Set<string> = new Set(webCatalogRows);
  const unexplained: string[] = [];

  const report = (label: string, codeIds: Set<string>, catalogIds: Set<string>, known: ReadonlyMap<string, string>): number => {
    const { codeOnly, catalogOnly } = diffSets(codeIds, catalogIds);
    const knownPresent: string[] = codeOnly.filter((id: string): boolean => known.has(id));
    const unknownCodeOnly: string[] = codeOnly.filter((id: string): boolean => !known.has(id));
    console.log(`${label}: code ${String(codeIds.size)} ids, catalog ${String(catalogIds.size)} ids`);
    for (const id of knownPresent) {
      const why: string | undefined = known.get(id);
      if (why !== undefined) {
        console.log(`  known code-only: ${id} -- ${why}`);
      }
    }
    for (const id of known.keys()) {
      if (!knownPresent.includes(id)) console.log(`  known allowance unused: ${id}`);
    }
    for (const id of unknownCodeOnly) {
      console.log(`  CODE ONLY (unexplained): ${id}`);
      unexplained.push(`${label} code-only ${id}`);
    }
    for (const id of catalogOnly) {
      console.log(`  CATALOG ONLY (unexplained): ${id}`);
      unexplained.push(`${label} catalog-only ${id}`);
    }
    return knownPresent.length;
  };

  console.log(`catalog: ${catalogPath}`);
  report('CLI evaluation', cliCode, cliCatalog, new Map());
  const knownCount: number = report('Web checks', webCode, webCatalog, KNOWN_WEB_CODE_ONLY);
  console.log(`Web catalog rows: ${String(webCatalogRows.length)} rows, ${String(webCatalog.size)} distinct ids`);
  report('Web score groups', groupsCode, groupsCatalog, new Map());

  if (referenceCodeCount !== referenceCatalogCount) {
    console.log(`CLI reference items: code ${String(referenceCodeCount)}, catalog ${String(referenceCatalogCount)}`);
    console.log('  COUNT MISMATCH (unexplained)');
    unexplained.push('CLI reference item count');
  } else {
    console.log(`CLI reference items: code ${String(referenceCodeCount)}, catalog ${String(referenceCatalogCount)} (match)`);
  }

  if (unexplained.length > 0) {
    console.log(`FAIL: ${String(unexplained.length)} unexplained diff(s)`);
    return 1;
  }
  console.log(`OK: no unexplained diff (known code-only ${String(knownCount)})`);
  return 0;
}

process.exitCode = main();
