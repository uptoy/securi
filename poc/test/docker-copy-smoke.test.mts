// Dockerfile.basic（base / feeds / full）の COPY ドリフト検出スモーク。
// 過去に COPY 一覧とステージング配置の不整合（ファイル漏れ等）が複数回発生したため、
// 全 COPY 元がリポジトリ実在パスへ解決できることを docker build なしで数秒で確認する。
// full は外部データ前提で実ビルドは入力依存のため、ここでは機構（抽出と解決）だけを見る。
// README のステージング配置表との突合は範囲外（別担当が是正中）。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { basename, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const POC_ROOT = fileURLToPath(new URL('../', import.meta.url));
const DOCKERFILE_LABEL = 'poc/deploy/cloud-run/Dockerfile.basic';
const DOCKERFILE_PATH = join(POC_ROOT, 'deploy/cloud-run/Dockerfile.basic');

interface StagingInput {
  readonly dest: string;
  readonly generator?: string;
  readonly stage?: string;
}

interface LogicalLine {
  line: number;
  text: string;
}

interface CopyEntry {
  readonly line: number;
  readonly stage: string | null;
  readonly sources: readonly string[];
  readonly dest: string;
  readonly fromStage: string | null;
}

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

function isStringArray(value: readonly unknown[]): value is readonly string[] {
  return value.every((item) => typeof item === 'string');
}

function required<T>(value: T | undefined, message: string): T {
  if (value === undefined) throw new Error(message);
  return value;
}

// イメージ内配置先 -> poc ルートからの解決先ディレクトリ
const DEST_ROOTS: readonly (readonly [string, string])[] = [
  ['/app/bin/', 'bin'],
  ['/app/src/', 'src'],
  ['/app/data/', 'data'],
  ['/app/demo/', 'demo'],
];
// basename で実在を探す範囲（poc ルートからの相対）
const SEARCH_ROOTS: readonly string[] = ['bin', 'src', 'data', 'demo', 'deploy/cloud-run'];

// リポジトリに実体が無くてよい「ステージング直下の入力」は、生成物と外部検証済み
// データだけに限る。許可外の名前は実在しない限り失敗する（タイポ検出）。
const STAGING_INPUTS = new Map<string, StagingInput>([
  ['report.html', { dest: '/app/demo/', generator: 'bin/build-portfolio-demo.mjs' }],
  ['report.pdf', { dest: '/app/demo/', generator: 'bin/build-portfolio-demo.mjs' }],
  ['carpathian-ipv4.json', { dest: '/app/data/', stage: 'full' }],
]);

function logicalLines(text: string): LogicalLine[] {
  const lines: LogicalLine[] = [];
  let current: LogicalLine | null = null;
  const rawLines = text.split('\n');
  for (let index = 0; index < rawLines.length; index += 1) {
    const line = required(rawLines[index], 'split line must exist').replace(/\r$/, '');
    if (current === null) current = { line: index + 1, text: line };
    else current.text += line;
    if (/\\\s*$/.test(line)) {
      current.text = current.text.replace(/\\\s*$/, ' ');
    } else {
      lines.push(current);
      current = null;
    }
  }
  if (current !== null) lines.push(current);
  return lines;
}

function tokenize(text: string): string[] {
  return [...text.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)].map((m) => m[1] ?? m[2] ?? m[3] ?? '');
}

// COPY 行を { line, stage, sources, dest, fromStage } へ落とす。行継続は開始行番号を保持する。
function parseDockerfile(text: string): { copies: CopyEntry[]; malformed: string[] } {
  const copies: CopyEntry[] = [];
  const malformed: string[] = [];
  let stage: string | null = null;
  for (const { line, text: raw } of logicalLines(text)) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const from = /^FROM\s+(?:--\S+\s+)*\S+(?:\s+AS\s+(\S+))?/i.exec(trimmed);
    if (from) {
      stage = (from[1] ?? '').toLowerCase() || null;
      continue;
    }
    if (!/^COPY\s+/i.test(trimmed)) continue;
    let rest = trimmed.replace(/^COPY\s+/i, '');
    let fromStage: string | null = null;
    let flag: RegExpExecArray | null;
    while ((flag = /^\s*(--[\w-]+(?:=[^\s\]]*)?)\s+/.exec(rest)) !== null) {
      const flagText: string | undefined = flag[1];
      if (flagText === undefined) break;
      const value = /^--from=(.+)$/i.exec(flagText);
      const fromValue: string | undefined = value?.[1];
      if (fromValue !== undefined) fromStage = fromValue;
      rest = rest.slice(required(flag[0], 'COPY flag must exist').length);
    }
    let sources: readonly string[];
    let dest: string | undefined;
    if (rest.trimStart().startsWith('[')) {
      try {
        const parsedUnknown: unknown = JSON.parse(rest.trimStart());
        if (!isUnknownArray(parsedUnknown) || !isStringArray(parsedUnknown)) {
          malformed.push(`${DOCKERFILE_LABEL}:${String(line)} COPY の JSON 形式を解析できません`);
          continue;
        }
        sources = parsedUnknown.slice(0, -1);
        dest = parsedUnknown.at(-1);
      } catch {
        malformed.push(`${DOCKERFILE_LABEL}:${String(line)} COPY の JSON 形式を解析できません`);
        continue;
      }
    } else {
      const tokens = tokenize(rest);
      sources = tokens.slice(0, -1);
      dest = tokens.at(-1);
    }
    if (sources.length === 0 || dest === undefined || dest === '') {
      malformed.push(`${DOCKERFILE_LABEL}:${String(line)} COPY の引数が不足しています: ${trimmed}`);
      continue;
    }
    copies.push({ line, stage, sources, dest, fromStage });
  }
  return { copies, malformed };
}

function buildBasenameIndex(): Map<string, string[]> {
  const index = new Map<string, string[]>();
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === 'out') continue;
      const path = join(dir, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.isFile()) {
        const name = basename(path);
        const rel = relative(POC_ROOT, path).split(sep).join('/');
        if (!index.has(name)) index.set(name, []);
        required(index.get(name), 'basename index entry must exist').push(rel);
      }
    }
  };
  for (const root of SEARCH_ROOTS) {
    const dir = join(POC_ROOT, root);
    if (existsSync(dir)) walk(dir);
  }
  return index;
}

function isFile(rel: string): boolean {
  const path = join(POC_ROOT, rel);
  return existsSync(path) && statSync(path).isFile();
}

function resolveSource(source: string, dest: string, index: ReadonlyMap<string, readonly string[]>): string | null {
  const candidates: string[] = [];
  const matched = DEST_ROOTS.find(([prefix]) => dest === prefix || dest.startsWith(prefix));
  if (matched) candidates.push(join(matched[1], source));
  candidates.push(source);
  for (const root of SEARCH_ROOTS) candidates.push(join(root, source));
  for (const candidate of [...new Set(candidates)]) {
    if (isFile(candidate)) return candidate.split(sep).join('/');
  }
  const byBasename: readonly string[] | undefined = index.get(basename(source));
  const first: string | undefined = byBasename?.[0];
  return first ?? null;
}

const parsed = parseDockerfile(readFileSync(DOCKERFILE_PATH, 'utf8'));
const basenameIndex = buildBasenameIndex();
// --from の元はビルドコンテキストに無いため解決対象外にする
const contextCopies = parsed.copies.filter((copy) => copy.fromStage === null);

test('Dockerfile.basic の全 COPY 元がリポジトリ実在パスへ解決できる（base/feeds/full）', () => {
  assert.deepEqual(parsed.malformed, [], parsed.malformed.join('\n'));
  assert.ok(contextCopies.length > 0, `${DOCKERFILE_LABEL}: COPY 行が抽出できません`);
  // パーサが空振りして無条件合格になるのを防ぐ: 3 ステージから COPY が抽出できることを先に縛る
  const byStage = new Map<string | null, string[]>();
  for (const copy of contextCopies) {
    if (!byStage.has(copy.stage)) byStage.set(copy.stage, []);
    required(byStage.get(copy.stage), 'stage copy list must exist').push(...copy.sources);
  }
  for (const stage of ['base', 'feeds', 'full']) {
    assert.ok((byStage.get(stage)?.length ?? 0) > 0,
      `${DOCKERFILE_LABEL}: ステージ ${stage} の COPY が抽出できません`);
  }

  const failures: string[] = [];
  for (const copy of contextCopies) {
    for (const source of copy.sources) {
      if (resolveSource(source, copy.dest, basenameIndex) !== null) continue;
      const staging = STAGING_INPUTS.get(basename(source));
      if (staging !== undefined && copy.dest.startsWith(staging.dest)
        && (staging.stage === undefined || staging.stage === copy.stage)) continue;
      failures.push(`${DOCKERFILE_LABEL}:${String(copy.line)} (stage=${copy.stage ?? '?'}) `
        + `COPY 元 '${source}' がリポジトリ実在パスへ解決できません (dest=${copy.dest})`);
    }
  }
  assert.ok(failures.length === 0, failures.join('\n'));

  // 代表ファイルが各ステージに残っていることも縛る（解決は通っても中身がすり替われば知らせる）
  assert.ok(required(byStage.get('base'), 'base stage must exist').includes('portfolio.mjs'), 'base に portfolio.mjs がありません');
  assert.ok(required(byStage.get('feeds'), 'feeds stage must exist').includes('kev-projection.json'), 'feeds に kev-projection.json がありません');
  assert.ok(required(byStage.get('full'), 'full stage must exist').includes('carpathian-ipv4.json'), 'full に carpathian-ipv4.json がありません');
});

test('生成物・外部データの許可リストは現行 COPY と一致し、生成器が実在する', () => {
  const used = new Map<string, CopyEntry>();
  for (const copy of contextCopies) {
    for (const source of copy.sources) {
      const name = basename(source);
      if (STAGING_INPUTS.has(name) && !used.has(name)) used.set(name, copy);
    }
  }
  for (const [name, staging] of STAGING_INPUTS) {
    // 許可リストの陳腐化（COPY から外れたのに許可だけ残る）を失敗として表面化する
    assert.ok(used.has(name), `${name}: Dockerfile.basic の COPY に無い許可リスト項目です`);
    if (staging.generator !== undefined) {
      assert.ok(isFile(staging.generator), `${name}: 生成器 ${staging.generator} が実在しません`);
    }
    if (staging.stage !== undefined) {
      assert.equal(required(used.get(name), `${name}: used copy must exist`).stage, staging.stage,
        `${name}: 外部データはステージ ${staging.stage} の COPY だけに許可します`);
    }
  }
});
