#!/usr/bin/env node
/**
 * trivy-runner.mjs — Trivy 依存関係スキャンの条件付きランナー（ラボ用）
 *
 * 目的:
 *   ローカル検証ディレクトリ内の lockfile / マニフェストだけを対象に、
 *   Trivy の `fs` スキャン（依存関係の脆弱性）を条件付きで実行する。
 *   任意パス・任意ホスト（URL / イメージ名 / レジストリ）へのスキャンは
 *   ゲートで拒否する。イメージスキャンとサーバーモードは提供しない。
 *
 * 安全条件（このランナーが明示的に守るもの）:
 *   - 対象ゲート: 許可ルート配下の allowlist ファイルのみ。`..` トラバーサル、
 *     URL、`-` 始まり（フラグ注入）、シンボリックリンク経由のルート外は拒否。
 *   - 引数ゲート: 実行引数はこのモジュールが組み立てる。`--server` /
 *     `--download-db-only` / `--image` 等の外向きオプションは生成しない。
 *     DB は `--skip-db-update` で取得せず、鮮度は報告のみ（自動ダウンロード禁止）。
 *   - 直列実行: モジュール内のキューで同時に 1 スキャンだけを実行する。
 *   - タイムアウト: 既定 120 秒、上限 300 秒。超過時はプロセスを終了し status を返す。
 *   - 未導入: Trivy バイナリが無い環境では status='not-installed' で正常終了
 *     扱いとし、代替スキャン（自前パーサ等）は一切しない。
 *
 * 出力の形:
 *   成功時は Trivy の JSON（SchemaVersion / Results 等の生形式）を
 *   `trivyJson` として返却し、そのまま `poc/src/normalize/trivy.mjs` の
 *   正規化器へ渡せる。`outputPath` を指定した場合は同じ内容を JSON ファイル
 *   として保存し、パスも返却する（正規化器がファイル前提でも渡せる）。
 *
 * 純粋部（対象判定・引数構築・鮮度判定）は fs / 子プロセスに触れず、
 * テストから直接検証できる。実行部は `execFileImpl` を注入可能にし、
 * テストではフェイク実行で検証する（実 Trivy のダウンロード・スキャンは行わない）。
 */

import { execFile } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { lstat, mkdir, realpath, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { isAbortError } from '../../src/web-abort.mjs';

/** このファイルは poc/tools/lab/ にあるため、2 つ上が poc/（既定の許可ルート）。 */
const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_ALLOWED_ROOT = path.resolve(MODULE_DIR, '../..');

export const DEFAULT_TIMEOUT_MS: number = 120_000;
export const MIN_TIMEOUT_MS: number = 1_000;
export const MAX_TIMEOUT_MS: number = 300_000;
export const DEFAULT_MAX_DB_AGE_MS: number = 7 * 24 * 60 * 60 * 1000;
const PROBE_TIMEOUT_MS: number = 5_000;
const MAX_STDERR_SNIPPET: number = 2_000;

export const LOCKFILE_BASENAMES = Object.freeze([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'pnpm-lock.yml',
  'bun.lockb',
  'composer.lock',
  'Pipfile.lock',
  'poetry.lock',
  'uv.lock',
  'go.sum',
  'Cargo.lock',
  'Gemfile.lock',
  'flake.lock',
  'packages.lock.json',
]);

export const MANIFEST_BASENAMES = Object.freeze([
  'package.json',
  'composer.json',
  'Pipfile',
  'pyproject.toml',
  'go.mod',
  'Cargo.toml',
  'Gemfile',
]);

/** requirements*.txt と *.gemspec はパターンで許可する（マニフェスト扱い）。 */
const MANIFEST_PATTERNS = Object.freeze([
  /^requirements(?:[-._][A-Za-z0-9]+)?\.txt$/,
  /^[^/]+\.gemspec$/,
]);

export const ALLOWED_BASENAMES = Object.freeze([
  ...LOCKFILE_BASENAMES,
  ...MANIFEST_BASENAMES,
]);

export const SEVERITIES = Object.freeze(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']);

/** ゲートで拒否された場合のエラー。`code` で理由を区別する。 */
export class TrivyGateError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'TrivyGateError';
    this.code = code;
  }
}

/** Trivy の標準出力が JSON として解釈できなかった場合のエラー。 */
export class TrivyOutputError extends Error {
  readonly code: string;

  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'TrivyOutputError';
    this.code = 'TRIVY_OUTPUT_NOT_JSON';
  }
}

function isInside(rootAbs: string, targetAbs: string): boolean {
  const rel = path.relative(rootAbs, targetAbs);
  return rel === '' || (!rel.startsWith(`..${path.sep}`) && rel !== '..' && !path.isAbsolute(rel));
}

/** 例外オブジェクトの `code` が指定値か（境界データの絞り込み）。 */
function hasErrorCode(err: unknown, code: string): boolean {
  if ((typeof err !== 'object' || err === null) && typeof err !== 'function') return false;
  if (!('code' in err)) return false;
  return err.code === code;
}

/** 例外のメッセージを取り出す（`String(err?.message ?? err)` 相当）。 */
function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if ((typeof err === 'object' && err !== null) || typeof err === 'function') {
    if ('message' in err) {
      const message: unknown = err.message;
      if (typeof message === 'string') return message;
    }
  }
  return String(err);
}

/** 例外の数値 `code` があれば返す（タイムアウト等の判定用）。 */
function errorNumericCode(err: unknown): number | null {
  if ((typeof err !== 'object' || err === null) && typeof err !== 'function') return null;
  if (!('code' in err)) return null;
  const code: unknown = err.code;
  return typeof code === 'number' && Number.isInteger(code) ? code : null;
}

/** 配列でないオブジェクト（JSON オブジェクト等）かを判定する。 */
function isStringKeyRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * URL / レジストリ参照 / スキーム付き文字列かを純粋に判定する。
 * `https://…`、`docker.io/library/alpine` のようなイメージ名はファイル名に
 * ならないため、basename の allowlist と二重にここで弾く（先行 `//` も含む）。
 */
export function isRemoteTarget(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(value)) return true;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value)) return true;
  if (value.startsWith('//')) return true;
  // イメージ参照のタグ / digest（例: alpine:latest、repo/app@sha256:…）
  const tail = value.slice(value.lastIndexOf('/') + 1);
  if (tail.includes(':') || tail.includes('@')) return true;
  return false;
}

/** `docker.io/library/alpine` のようなレジストリ参照らしさを判定する。 */
function looksLikeRegistryRef(value: string): boolean {
  const segments = value.split('/');
  if (segments.length < 2) return false;
  const first: string | undefined = segments[0];
  if (first === undefined) return false;
  return /^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$/.test(first);
}

type TargetKind = 'lockfile' | 'manifest';

function allowedKind(basename: string): TargetKind | null {
  if (LOCKFILE_BASENAMES.includes(basename)) return 'lockfile';
  if (MANIFEST_BASENAMES.includes(basename)) return 'manifest';
  if (MANIFEST_PATTERNS.some((re) => re.test(basename))) return 'manifest';
  return null;
}

interface ClassifyTargetAllowed {
  allowed: true;
  ok: true;
  code: 'OK';
  reason: string;
  basename: string;
  kind: TargetKind;
  relativePath: string;
  absolutePath: string;
}

interface ClassifyTargetRejected {
  allowed: false;
  ok: false;
  code: string;
  reason: string;
  basename: null;
  kind: null;
  relativePath: null;
  absolutePath: null;
}

type ClassifyTargetResult = ClassifyTargetAllowed | ClassifyTargetRejected;

/**
 * 【純粋部】対象パスのゲート判定。fs には触れない（実在・symlink は
 * resolveLocalTarget が別途、実パスで判定する）。
 * 相対パスは許可ルート基準で解決する（cwd 依存にしない）。
 */
export function classifyTargetPath(
  targetPath: unknown,
  { allowedRoot = DEFAULT_ALLOWED_ROOT }: { allowedRoot?: string } = {},
): ClassifyTargetResult {
  const reject = (code: string, reason: string): ClassifyTargetRejected => ({
    allowed: false, ok: false, code, reason,
    basename: null, kind: null, relativePath: null, absolutePath: null,
  });
  if (typeof targetPath !== 'string' || targetPath.trim() === '') {
    return reject('EMPTY_TARGET', '対象パスが空です');
  }
  if (targetPath.includes('\0') || targetPath.includes('\\')) {
    return reject('INVALID_TARGET', '対象パスに使えない文字が含まれます');
  }
  if (isRemoteTarget(targetPath)) {
    return reject('REMOTE_TARGET', 'URL・ホスト・イメージ名は対象にできません（ローカルファイルのみ）');
  }
  if (targetPath.startsWith('-')) {
    return reject('FLAG_LIKE_TARGET', 'フラグに見える対象は拒否します');
  }
  if (targetPath.split('/').includes('..')) {
    return reject('PATH_TRAVERSAL', '`..` を含む対象は拒否します');
  }
  const rootAbs = path.resolve(allowedRoot);
  const abs = path.resolve(rootAbs, targetPath);
  if (!isInside(rootAbs, abs) || abs === rootAbs) {
    return reject('OUTSIDE_ALLOWED_ROOT', `許可ルート配下ではありません: ${rootAbs}`);
  }
  const basename = path.basename(abs);
  const kind = allowedKind(basename);
  if (kind === null) {
    if (looksLikeRegistryRef(targetPath)) {
      return reject('REMOTE_TARGET', 'レジストリ・イメージ名は対象にできません（ローカルファイルのみ）');
    }
    return reject('NOT_ALLOWED_FILE_TYPE', `依存関係ファイルではありません: ${basename}`);
  }
  return {
    allowed: true, ok: true, code: 'OK', reason: '許可ルート配下の依存関係ファイルです',
    basename, kind,
    relativePath: path.relative(rootAbs, abs).split(path.sep).join('/'),
    absolutePath: abs,
  };
}

/** classifyTargetPath が拒否したら TrivyGateError を投げる。 */
export function assertTargetAllowed(
  targetPath: unknown,
  options: { allowedRoot?: string } = {},
): ClassifyTargetAllowed {
  const result = classifyTargetPath(targetPath, options);
  if (!result.allowed) throw new TrivyGateError(result.code, result.reason);
  return result;
}

/** タイムアウトの範囲検証（純粋部）。 */
export function validateTimeoutMs(timeoutMs: number): number {
  if (!Number.isInteger(timeoutMs) || timeoutMs < MIN_TIMEOUT_MS || timeoutMs > MAX_TIMEOUT_MS) {
    throw new TrivyGateError(
      'INVALID_TIMEOUT',
      `timeoutMs は ${String(MIN_TIMEOUT_MS)}〜${String(MAX_TIMEOUT_MS)} の整数で指定してください: ${String(timeoutMs)}`,
    );
  }
  return timeoutMs;
}

function assertBinaryName(binary: unknown): string {
  if (typeof binary !== 'string') {
    throw new TrivyGateError('INVALID_BINARY', `実行バイナリは trivy のみ許可します: ${String(binary)}`);
  }
  const base = path.basename(binary);
  if (base !== 'trivy' && base !== 'trivy.exe') {
    throw new TrivyGateError('INVALID_BINARY', `実行バイナリは trivy のみ許可します: ${binary}`);
  }
  return binary;
}

/**
 * 【純粋部】キャッシュディレクトリの単一解決。
 * `TRIVY_CACHE_DIR` が絶対パスならそれを使い、無ければ全 OS で `~/.cache/trivy`。
 * populated DB の置き場所（`~/.cache/trivy/db`）に合わせ、OS 分岐はしない。
 * 相対オーバーライドは cwd 依存になるため無視して既定に落とす（modes.mjs と同一の厳格さ）。
 */
export function resolveTrivyCacheDir(
  { env = process.env, homedir = os.homedir() }: { env?: NodeJS.ProcessEnv | null; homedir?: string } = {},
): string {
  const override: string | undefined = env === null ? undefined : env['TRIVY_CACHE_DIR'];
  if (typeof override === 'string' && override.trim() !== '') {
    const trimmed = override.trim();
    if (path.isAbsolute(trimmed)) return path.resolve(trimmed);
  }
  return path.join(homedir, '.cache', 'trivy');
}

/**
 * 【純粋部】キャッシュディレクトリの既定位置。resolveTrivyCacheDir への委譲。
 * 旧 API 互換のため残す（`platform` を渡しても単一化のため無視する）。
 */
export function defaultCacheDir(
  { homedir = os.homedir(), env = process.env }: { homedir?: string; env?: NodeJS.ProcessEnv | null } = {},
): string {
  return resolveTrivyCacheDir({ env, homedir });
}

/**
 * 存在しないパスでも実パス化する。nearest な既存祖先を realpath し、
 * 残りの要素を付け直す（未作成のキャッシュ先でも symlink 脱出を判定するため）。
 */
function realpathWithFallback(absPath: string): string {
  let current = path.resolve(absPath);
  const suffix: string[] = [];
  for (;;) {
    try {
      const real = realpathSync(current);
      return suffix.length === 0 ? real : path.join(real, ...suffix);
    } catch (err) {
      if (!hasErrorCode(err, 'ENOENT')) throw err;
      const parent = path.dirname(current);
      if (parent === current) return path.resolve(absPath);
      suffix.unshift(path.basename(current));
      current = parent;
    }
  }
}

/**
 * キャッシュ先のゲート。書込み先を任意パスに広げないため、
 * 許可ルート配下か `~/.cache` 配下、運用者の設定した
 * `TRIVY_CACHE_DIR` の解決先のみ許可する。
 * 包含判定は実パス（realpath）で行い、symlink 経由のルート外脱出を拒否する。
 * 戻り値は従来どおり字句の絶対パス（判定だけが実パス基準）。
 */
export function assertCacheDirAllowed(
  cacheDir: unknown,
  {
    allowedRoot = DEFAULT_ALLOWED_ROOT,
    homedir = os.homedir(),
    env = process.env,
  }: { allowedRoot?: string; homedir?: string; env?: NodeJS.ProcessEnv | null } = {},
): string {
  if (typeof cacheDir !== 'string' || cacheDir.includes('\0') || cacheDir.includes('\\') || isRemoteTarget(cacheDir)) {
    throw new TrivyGateError('INVALID_CACHE_DIR', `cacheDir が不正です: ${String(cacheDir)}`);
  }
  if (!path.isAbsolute(cacheDir)) {
    throw new TrivyGateError('INVALID_CACHE_DIR', `cacheDir は絶対パスで指定してください: ${cacheDir}`);
  }
  const abs = path.resolve(cacheDir);
  const absReal = realpathWithFallback(abs);
  const homeCache = path.join(homedir, '.cache');
  const envCache = resolveTrivyCacheDir({ env, homedir });
  if (
    isInside(realpathWithFallback(path.resolve(allowedRoot)), absReal)
    || isInside(realpathWithFallback(homeCache), absReal)
    || isInside(realpathWithFallback(envCache), absReal)
  ) {
    return abs;
  }
  throw new TrivyGateError('CACHE_DIR_OUTSIDE_ALLOWED', 'cacheDir は許可ルート配下か既定キャッシュ配下のみ許可します');
}

function normalizeSeverity(severity: unknown): string | null {
  if (severity === null || severity === undefined || severity === '') return null;
  const list: unknown[] = Array.isArray(severity) ? severity : [severity];
  const normalized: string[] = list.map((s) => String(s).toUpperCase());
  for (const s of normalized) {
    if (!SEVERITIES.includes(s)) {
      throw new TrivyGateError('INVALID_SEVERITY', `severity が不正です: ${s}（許可: ${SEVERITIES.join(',')}）`);
    }
  }
  if (normalized.length === 0) return null;
  return [...new Set(normalized)].join(',');
}

interface BuildTrivyArgsOptions {
  targetPath?: unknown;
  allowedRoot?: string;
  cacheDir?: string;
  timeoutMs?: number;
  severity?: unknown;
  ignoreUnfixed?: boolean;
}

/**
 * 【純粋部】Trivy 実行引数の構築。
 * 依存関係（vuln）のみ・JSON・DB 更新スキップ・ポリシー更新スキップを固定し、
 * サーバー接続や DB ダウンロードの余地を引数に作らない。
 * 対象は内部で再判定するため、呼び出し側がゲートを迂回していてもここで止まる。
 */
export function buildTrivyArgs({
  targetPath,
  allowedRoot = DEFAULT_ALLOWED_ROOT,
  cacheDir = defaultCacheDir(),
  timeoutMs = DEFAULT_TIMEOUT_MS,
  severity = null,
  ignoreUnfixed = false,
}: BuildTrivyArgsOptions = {}): string[] {
  const classified = assertTargetAllowed(targetPath, { allowedRoot });
  validateTimeoutMs(timeoutMs);
  const cacheAbs = assertCacheDirAllowed(cacheDir, { allowedRoot });
  const timeoutSec = Math.max(1, Math.ceil(timeoutMs / 1000));
  const args = [
    'fs',
    '--scanners', 'vuln',
    '--format', 'json',
    '--no-progress',
    '--skip-db-update',
    '--skip-policy-update',
    '--cache-dir', cacheAbs,
    '--timeout', `${String(timeoutSec)}s`,
  ];
  const sev = normalizeSeverity(severity);
  if (sev !== null) args.push('--severity', sev);
  if (ignoreUnfixed) args.push('--ignore-unfixed');
  args.push(classified.absolutePath);
  return args;
}

/**
 * 【純粋部】Trivy の標準出力を正規化器（poc/src/normalize/trivy.mjs）が
 * 期待する生 JSON へ解釈する。変換は行わず、検証のみ。
 * 前方に警告行が混ざる場合に備え、先頭の `{` から切り直して再試行する。
 */
export function parseTrivyJsonOutput(stdout: unknown): Record<string, unknown> {
  if (typeof stdout !== 'string' || stdout.trim() === '') {
    throw new TrivyOutputError('Trivy の標準出力が空です');
  }
  const attempts = [stdout.trim()];
  const brace = stdout.indexOf('{');
  if (brace > 0) attempts.push(stdout.slice(brace).trim());
  let lastError: unknown = null;
  for (const text of attempts) {
    try {
      const parsed: unknown = JSON.parse(text);
      if (!isStringKeyRecord(parsed)) {
        throw new TrivyOutputError('Trivy の JSON はオブジェクトである必要があります');
      }
      if ('Results' in parsed && !Array.isArray(parsed['Results'])) {
        throw new TrivyOutputError('Trivy の JSON の Results は配列である必要があります');
      }
      return parsed;
    } catch (err) {
      if (err instanceof TrivyOutputError) throw err;
      lastError = err;
    }
  }
  throw new TrivyOutputError('Trivy の標準出力を JSON として解釈できませんでした', { cause: lastError });
}

/**
 * 【純粋部】キャッシュ DB 候補パス。Trivy の配置（cache/db/trivy.db）を主とし、
 * 旧配置（cache/trivy.db）と metadata.json を報告用の候補に含める。
 * 存在確認は行わず、ダウンロードもしない。
 */
export function findDbFileCandidates(cacheDir: string): string[] {
  const abs = path.resolve(cacheDir);
  return [
    path.join(abs, 'db', 'trivy.db'),
    path.join(abs, 'trivy.db'),
    path.join(abs, 'db', 'metadata.json'),
  ];
}

interface DbCandidateEntry {
  path: string;
  mtimeMs: number;
  sizeBytes?: number;
}

/** 【純粋部】候補から最新（mtime 最大）のものを選ぶ。無ければ null。 */
export function pickDbCandidate(
  entries: readonly (DbCandidateEntry | null | undefined)[] | null | undefined,
): DbCandidateEntry | null {
  const existing = (entries ?? []).filter(
    (e): e is DbCandidateEntry => e !== null && e !== undefined && Number.isFinite(e.mtimeMs),
  );
  if (existing.length === 0) return null;
  return existing.reduce((best, e) => (e.mtimeMs > best.mtimeMs ? e : best));
}

type DbFreshnessStatus = 'missing' | 'fresh' | 'stale';

interface DbFreshness {
  status: DbFreshnessStatus;
  ageMs: number | null;
  maxAgeMs: number;
  clockSkew: boolean;
}

interface ClassifyDbFreshnessOptions {
  mtimeMs?: number | null;
  nowMs?: number;
  maxAgeMs?: number;
}

/**
 * 【純粋部】DB 鮮度判定。境界（age == maxAgeMs）は fresh とする。
 * mtime が未来（時計ずれ）の場合は age が負になり、fresh + clockSkew と報告する。
 */
export function classifyDbFreshness(
  { mtimeMs = null, nowMs = Date.now(), maxAgeMs = DEFAULT_MAX_DB_AGE_MS }: ClassifyDbFreshnessOptions = {},
): DbFreshness {
  if (!Number.isFinite(maxAgeMs) || maxAgeMs <= 0) {
    throw new TrivyGateError('INVALID_MAX_DB_AGE', `maxAgeMs が不正です: ${String(maxAgeMs)}`);
  }
  if (mtimeMs === null) {
    return { status: 'missing', ageMs: null, maxAgeMs, clockSkew: false };
  }
  const ageMs = nowMs - mtimeMs;
  return {
    status: ageMs <= maxAgeMs ? 'fresh' : 'stale',
    ageMs,
    maxAgeMs,
    clockSkew: ageMs < 0,
  };
}

interface ResolvedTarget extends ClassifyTargetAllowed {
  lexicalPath: string;
  realPath: string;
}

/**
 * 【実行部】対象の実在と実パスを検証する。symlink 経由で許可ルート外を
 * 指す対象は、ファイル名が allowlist でも拒否する。
 */
export async function resolveLocalTarget(
  targetPath: unknown,
  { allowedRoot = DEFAULT_ALLOWED_ROOT }: { allowedRoot?: string } = {},
): Promise<ResolvedTarget> {
  const classified = assertTargetAllowed(targetPath, { allowedRoot });
  let rootReal;
  let targetReal;
  let info;
  try {
    rootReal = await realpath(path.resolve(allowedRoot));
    info = await stat(classified.absolutePath);
    targetReal = await realpath(classified.absolutePath);
  } catch (err) {
    if (hasErrorCode(err, 'ENOENT')) {
      throw new TrivyGateError('TARGET_NOT_FOUND', `対象が存在しません: ${classified.absolutePath}`);
    }
    throw err;
  }
  if (!info.isFile()) {
    throw new TrivyGateError('TARGET_NOT_FILE', `対象はファイルではありません: ${classified.absolutePath}`);
  }
  if (!isInside(rootReal, targetReal)) {
    throw new TrivyGateError('OUTSIDE_ALLOWED_ROOT', '対象の実パスが許可ルート外です（symlink の可能性）');
  }
  const realKind = allowedKind(path.basename(targetReal));
  if (realKind === null) {
    throw new TrivyGateError('NOT_ALLOWED_FILE_TYPE', `対象の実ファイルが依存関係ファイルではありません: ${path.basename(targetReal)}`);
  }
  // absolutePath は実パス。lexicalPath は許可ルート基準の字句パスで、
  // 引数構築（純粋部）の再判定を symlinked なルートでも通すために保持する。
  return { ...classified, lexicalPath: classified.absolutePath, absolutePath: targetReal, realPath: targetReal, kind: realKind };
}

/**
 * 【純粋部】出力先のゲート。許可ルート配下の `.json` のみ許可し、
 * 相対パスは許可ルート基準で解決する（任意パスへの書込みを防ぐ）。
 */
export function resolveOutputPath(
  outputPath: unknown,
  { allowedRoot = DEFAULT_ALLOWED_ROOT }: { allowedRoot?: string } = {},
): string {
  if (typeof outputPath !== 'string' || outputPath.trim() === '' || outputPath.includes('\0') || outputPath.includes('\\')) {
    throw new TrivyGateError('INVALID_OUTPUT_PATH', `出力パスが不正です: ${String(outputPath)}`);
  }
  if (isRemoteTarget(outputPath) || outputPath.startsWith('-')) {
    throw new TrivyGateError('INVALID_OUTPUT_PATH', '出力パスに URL やフラグは使えません');
  }
  if (outputPath.split('/').includes('..')) {
    throw new TrivyGateError('PATH_TRAVERSAL', '出力パスに `..` は使えません');
  }
  const rootAbs = path.resolve(allowedRoot);
  const abs = path.resolve(rootAbs, outputPath);
  if (!isInside(rootAbs, abs) || abs === rootAbs) {
    throw new TrivyGateError('OUTPUT_OUTSIDE_ALLOWED_ROOT', '出力先は許可ルート配下のみ許可します');
  }
  if (!abs.endsWith('.json')) {
    throw new TrivyGateError('INVALID_OUTPUT_PATH', '出力先は .json ファイルで指定してください');
  }
  return abs;
}

interface StatLikeResult {
  mtimeMs: number;
  size: number;
}

type StatImpl = (targetPath: string) => Promise<StatLikeResult>;

interface DbFreshnessReport extends DbFreshness {
  cacheDir: string;
  dbPath: string | null;
  exists: boolean;
  mtimeMs: number | null;
  mtimeISO: string | null;
  sizeBytes: number | null;
  checkedAtISO: string;
  note: string;
}

interface CheckDbFreshnessOptions {
  maxAgeMs?: number;
  nowMs?: number;
  statImpl?: StatImpl;
}

/**
 * 【実行部】キャッシュ DB の所在と最終更新を報告するだけ。
 * DB が無い・古い場合もダウンロードは一切せず、報告に留める。
 * 実行を止めたい場合は呼び出し側で requireFreshDb を使う。
 */
export async function checkDbFreshness(
  cacheDir: string,
  { maxAgeMs = DEFAULT_MAX_DB_AGE_MS, nowMs = Date.now(), statImpl = stat }: CheckDbFreshnessOptions = {},
): Promise<DbFreshnessReport> {
  const abs = path.resolve(cacheDir);
  const report: DbFreshnessReport = {
    cacheDir: abs,
    dbPath: null,
    exists: false,
    mtimeMs: null,
    mtimeISO: null,
    sizeBytes: null,
    status: 'missing',
    ageMs: null,
    maxAgeMs,
    clockSkew: false,
    checkedAtISO: new Date(nowMs).toISOString(),
    note: '報告のみ。DB のダウンロードは自動実行しません（必要時は運用者が手動で取得する）。',
  };
  const entries: DbCandidateEntry[] = [];
  for (const candidate of findDbFileCandidates(abs)) {
    try {
      const info = await statImpl(candidate);
      entries.push({ path: candidate, mtimeMs: info.mtimeMs, sizeBytes: info.size });
    } catch (err) {
      if (!hasErrorCode(err, 'ENOENT')) throw err;
    }
  }
  const picked = pickDbCandidate(entries);
  if (picked === null) return report;
  const freshness = classifyDbFreshness({ mtimeMs: picked.mtimeMs, nowMs, maxAgeMs });
  return {
    ...report,
    dbPath: picked.path,
    exists: true,
    mtimeMs: picked.mtimeMs,
    mtimeISO: new Date(picked.mtimeMs).toISOString(),
    sizeBytes: picked.sizeBytes ?? null,
    ...freshness,
  };
}

/** 直列実行キュー。同時に走るスキャンは常に 1 件だけにする。 */
let serialChain: Promise<void> = Promise.resolve();
export async function runSerially<T>(fn: () => Promise<T> | T): Promise<T> {
  let release: () => void = () => undefined;
  const gateOpened = new Promise<void>((resolve) => {
    release = () => {
      resolve(undefined);
    };
  });
  const acquired = serialChain.then(() => release);
  serialChain = serialChain.then(() => gateOpened);
  await acquired;
  try {
    return await fn();
  } finally {
    release();
  }
}

function assertSignalLike(signal: unknown): void {
  if (signal === null || signal === undefined) return;
  if (typeof signal !== 'object'
    || !('aborted' in signal) || typeof signal.aborted !== 'boolean'
    || !('addEventListener' in signal) || typeof signal.addEventListener !== 'function'
    || !('removeEventListener' in signal) || typeof signal.removeEventListener !== 'function') {
    throw new TrivyGateError('INVALID_SIGNAL', 'signal は AbortSignal を指定してください');
  }
}

function isAbortedSignal(signal: AbortSignal | null | undefined): boolean {
  return signal?.aborted === true;
}

function isAbortedRun(signal: AbortSignal | null | undefined, err: unknown): boolean {
  return signal?.aborted === true || isAbortError(err);
}

interface ExecFileOptions {
  timeoutMs?: number;
  signal?: AbortSignal | null;
}

interface ExecFileResult {
  stdout: string;
  stderr: string;
  exitCode?: number;
}

type ExecFileImpl = (
  file: string,
  args: readonly string[],
  options: ExecFileOptions,
) => Promise<ExecFileResult | undefined>;

/** 既定の実行実装。shell を使わず、引数配列で直接実行する。 */
export function defaultExecFileImpl(
  file: string,
  args: readonly string[],
  { timeoutMs = DEFAULT_TIMEOUT_MS, signal = null }: ExecFileOptions = {},
): Promise<ExecFileResult> {
  return new Promise<ExecFileResult>((resolve, reject) => {
    execFile(file, args, {
      shell: false,
      timeout: timeoutMs,
      maxBuffer: 32 * 1024 * 1024,
      encoding: 'utf8',
      windowsHide: true,
      ...(signal != null ? { signal } : {}),
    }, (error, stdout, stderr) => {
      if (error !== null) {
        error.stdout = stdout;
        error.stderr = stderr;
        reject(error instanceof Error ? error : new Error(error.message, { cause: error }));
        return;
      }
      resolve({ stdout, stderr, exitCode: 0 });
    });
  });
}

function isNotInstalledError(err: unknown): boolean {
  return hasErrorCode(err, 'ENOENT');
}

function isTimeoutError(err: unknown): boolean {
  if ((typeof err !== 'object' || err === null) && typeof err !== 'function') return false;
  if ('code' in err && (err.code === 'ETIMEDOUT' || err.code === 'ERR_CHILD_PROCESS_TIMEOUT')) return true;
  if ('killed' in err && err.killed === true) return true;
  if ('signal' in err && (err.signal === 'SIGTERM' || err.signal === 'SIGKILL')) return true;
  if ('message' in err && typeof err.message === 'string') {
    return /timed?\s*out|timeout/i.test(err.message);
  }
  return false;
}

function stderrSnippet(err: unknown): string {
  let raw: string | undefined;
  if ((typeof err === 'object' && err !== null) || typeof err === 'function') {
    const stderrValue: unknown = 'stderr' in err ? err.stderr : undefined;
    const candidate: unknown = stderrValue !== null && stderrValue !== undefined
      ? stderrValue
      : ('message' in err ? err.message : undefined);
    raw = typeof candidate === 'string' ? candidate : undefined;
  } else {
    raw = undefined;
  }
  const text = (raw ?? '').trim();
  return text.length > MAX_STDERR_SNIPPET ? `${text.slice(0, MAX_STDERR_SNIPPET)}…` : text;
}

async function saveTrivyJsonFile(parsed: Record<string, unknown>, outputAbs: string, allowedRoot: string): Promise<void> {
  const dir = path.dirname(outputAbs);
  await mkdir(dir, { recursive: true });
  const rootReal = await realpath(path.resolve(allowedRoot));
  const dirReal = await realpath(dir);
  if (!isInside(rootReal, dirReal)) {
    throw new TrivyGateError('OUTPUT_OUTSIDE_ALLOWED_ROOT', '出力先ディレクトリの実パスが許可ルート外です');
  }
  try {
    const existing = await lstat(outputAbs);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new TrivyGateError('INVALID_OUTPUT_PATH', '出力先は通常ファイルでなければなりません');
    }
  } catch (err) {
    if (err instanceof TrivyGateError) throw err;
    if (!hasErrorCode(err, 'ENOENT')) throw err;
  }
  await writeFile(outputAbs, `${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
}

type ScanStatus = 'scanned' | 'not-installed' | 'db-not-fresh' | 'timeout' | 'error' | 'aborted';

interface RunTrivyScanResult {
  ok: boolean;
  status: ScanStatus;
  target: unknown;
  targetPath: string;
  relativePath: string;
  kind: TargetKind;
  allowedRoot: string;
  cacheDir: string;
  outputPath: string | null;
  args: string[] | null;
  binary: string;
  dbFreshness: DbFreshnessReport;
  requireFreshDb: boolean;
  trivyJson: Record<string, unknown> | null;
  stderr: string | null;
  exitCode: number | null;
  durationMs: number | null;
  message: string | null;
}

interface RunTrivyScanOptions {
  targetPath?: unknown;
  allowedRoot?: string;
  cacheDir?: string;
  outputPath?: string | null;
  timeoutMs?: number;
  severity?: unknown;
  ignoreUnfixed?: boolean;
  maxDbAgeMs?: number;
  requireFreshDb?: boolean;
  binary?: string;
  execFileImpl?: ExecFileImpl | undefined;
  nowMs?: number;
  signal?: AbortSignal | null;
}

/**
 * 【実行部】条件付きスキャン。ゲート違反は TrivyGateError を投げ、
 * それ以外（未導入・タイムアウト・実行/解釈エラー）は status 付きで返却する。
 *
 * 戻り値の主なフィールド:
 *   status: 'scanned' | 'not-installed' | 'db-not-fresh' | 'timeout' | 'error'
 *   ok: boolean（scanned のみ true。not-installed は「正常終了だが未実施」として
 *       CLI では終了コード 0。ok=false は「スキャンは行われなかった」を意味する）
 *   trivyJson: 正規化器へ渡す生 JSON（scanned のみ）
 *   outputPath: 保存した場合の絶対パス（保存しない場合は null）
 *   dbFreshness / args / durationMs / stderr
 */
export async function runTrivyScan({
  targetPath,
  allowedRoot = DEFAULT_ALLOWED_ROOT,
  cacheDir = defaultCacheDir(),
  outputPath = null,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  severity = null,
  ignoreUnfixed = false,
  maxDbAgeMs = DEFAULT_MAX_DB_AGE_MS,
  requireFreshDb = false,
  binary = 'trivy',
  execFileImpl = defaultExecFileImpl,
  nowMs = Date.now(),
  signal = null,
}: RunTrivyScanOptions = {}): Promise<RunTrivyScanResult> {
  assertSignalLike(signal);
  assertBinaryName(binary);
  validateTimeoutMs(timeoutMs);
  const cacheAbs = assertCacheDirAllowed(cacheDir, { allowedRoot });
  const outputAbs: string | null = outputPath === null
    ? null
    : resolveOutputPath(outputPath, { allowedRoot });
  const resolved = await resolveLocalTarget(targetPath, { allowedRoot });
  const dbFreshness = await checkDbFreshness(cacheAbs, { maxAgeMs: maxDbAgeMs, nowMs });

  const base: RunTrivyScanResult = {
    ok: false,
    status: 'error',
    target: targetPath,
    targetPath: resolved.absolutePath,
    relativePath: resolved.relativePath,
    kind: resolved.kind,
    allowedRoot: path.resolve(allowedRoot),
    cacheDir: cacheAbs,
    outputPath: outputAbs,
    args: null,
    binary,
    dbFreshness,
    requireFreshDb,
    trivyJson: null,
    stderr: null,
    exitCode: null,
    durationMs: null,
    message: null,
  };

  if (isAbortedSignal(signal)) {
    return {
      ...base,
      status: 'aborted',
      durationMs: 0,
      message: 'aborted（スキャンは実行されませんでした）。',
    };
  }

  if (requireFreshDb && dbFreshness.status !== 'fresh') {
    return {
      ...base,
      status: 'db-not-fresh',
      message: `DB が新鮮ではありません（status=${dbFreshness.status}）。ダウンロードは自動実行しないため、運用者が手動で取得してください。`,
    };
  }

  const startedAt = Date.now();
  const result = await runSerially(async (): Promise<RunTrivyScanResult> => {
    if (isAbortedSignal(signal)) {
      return { ...base, status: 'aborted', message: 'aborted（スキャンは実行されませんでした）。' };
    }
    try {
      await execFileImpl(binary, ['--version'], { timeoutMs: PROBE_TIMEOUT_MS, ...(signal != null ? { signal } : {}) });
    } catch (err) {
      if (isAbortedRun(signal, err)) {
        return { ...base, status: 'aborted', message: 'aborted（スキャンは実行されませんでした）。', stderr: stderrSnippet(err) };
      }
      if (isNotInstalledError(err)) {
        return {
          ...base, status: 'not-installed',
          message: 'Trivy 未導入のためスキャンは実行しませんでした（代替スキャンはしません）。',
        };
      }
      if (isTimeoutError(err)) {
        return { ...base, status: 'timeout', message: 'Trivy の導入確認がタイムアウトしました。', stderr: stderrSnippet(err) };
      }
      return { ...base, status: 'error', message: 'Trivy の導入確認に失敗しました。', stderr: stderrSnippet(err) };
    }

    const args = buildTrivyArgs({
      targetPath: resolved.lexicalPath,
      allowedRoot,
      cacheDir: cacheAbs,
      timeoutMs,
      severity,
      ignoreUnfixed,
    });
    if (isAbortedSignal(signal)) {
      return { ...base, args, status: 'aborted', message: 'aborted（スキャンは実行されませんでした）。' };
    }
    let scanOut: ExecFileResult | undefined;
    try {
      scanOut = await execFileImpl(binary, args, { timeoutMs, ...(signal != null ? { signal } : {}) });
    } catch (err) {
      if (isAbortedRun(signal, err)) {
        return { ...base, args, status: 'aborted', message: 'aborted（スキャンは実行されませんでした）。', stderr: stderrSnippet(err) };
      }
      if (isNotInstalledError(err)) {
        return {
          ...base, args, status: 'not-installed',
          message: 'Trivy 未導入のためスキャンは実行しませんでした（代替スキャンはしません）。',
        };
      }
      if (isTimeoutError(err)) {
        return { ...base, args, status: 'timeout', message: `スキャンがタイムアウトしました（${String(timeoutMs)}ms）。`, stderr: stderrSnippet(err) };
      }
      return { ...base, args, status: 'error', message: 'Trivy スキャンが失敗しました。', stderr: stderrSnippet(err), exitCode: errorNumericCode(err) };
    }

    let parsed;
    try {
      parsed = parseTrivyJsonOutput(scanOut?.stdout ?? '');
    } catch (err) {
      return { ...base, args, status: 'error', message: errorMessage(err), stderr: stderrSnippet(err) };
    }

    if (outputAbs !== null) {
      try {
        await saveTrivyJsonFile(parsed, outputAbs, allowedRoot);
      } catch (err) {
        if (err instanceof TrivyGateError) throw err;
        return { ...base, args, status: 'error', message: `出力の保存に失敗しました: ${errorMessage(err)}`, trivyJson: parsed };
      }
    }

    return {
      ...base,
      args,
      status: 'scanned',
      ok: true,
      trivyJson: parsed,
      stderr: scanOut !== undefined && scanOut.stderr !== '' ? scanOut.stderr.slice(0, MAX_STDERR_SNIPPET) : null,
      exitCode: 0,
      message: 'スキャン完了。trivyJson をそのまま normalize/trivy.mjs の正規化器へ渡せます。',
    };
  });
  return { ...result, durationMs: Date.now() - startedAt };
}

type CliValueKey = 'targetPath' | 'allowedRoot' | 'cacheDir' | 'outputPath' | 'timeoutMs' | 'maxDbAgeHours' | 'severity';
type CliBooleanKey = 'ignoreUnfixed' | 'requireFreshDb' | 'checkDbOnly';

interface CliOptions {
  targetPath: string | null;
  allowedRoot: string;
  cacheDir: string | null;
  outputPath: string | null;
  timeoutMs: number;
  maxDbAgeMs: number;
  severity: string | null;
  ignoreUnfixed: boolean;
  requireFreshDb: boolean;
  checkDbOnly: boolean;
}

const VALUE_FLAGS = new Map<string, CliValueKey>([
  ['--target', 'targetPath'],
  ['--root', 'allowedRoot'],
  ['--cache-dir', 'cacheDir'],
  ['--output', 'outputPath'],
  ['--timeout-ms', 'timeoutMs'],
  ['--max-db-age-hours', 'maxDbAgeHours'],
  ['--severity', 'severity'],
]);
const BOOLEAN_FLAGS = new Map<string, CliBooleanKey>([
  ['--ignore-unfixed', 'ignoreUnfixed'],
  ['--require-fresh-db', 'requireFreshDb'],
  ['--check-db', 'checkDbOnly'],
]);

/**
 * 【純粋部】CLI 引数の解釈。未知のフラグ・位置引数（image 等の動詞や URL）は
 * すべてゲートエラーとして拒否する。`--server` 等の外向きフラグも未知として拒否される。
 */
export function parseCliArgs(argv: readonly string[] = []): CliOptions {
  const opts: CliOptions = {
    targetPath: null,
    allowedRoot: DEFAULT_ALLOWED_ROOT,
    cacheDir: null,
    outputPath: null,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    maxDbAgeMs: DEFAULT_MAX_DB_AGE_MS,
    severity: null,
    ignoreUnfixed: false,
    requireFreshDb: false,
    checkDbOnly: false,
  };
  const tokens: string[] = [...argv];
  for (let i = 0; i < tokens.length; i += 1) {
    const rawToken: string | undefined = tokens[i];
    if (rawToken === undefined) break;
    let token = rawToken;
    let inlineValue: string | null = null;
    if (token.startsWith('--') && token.includes('=')) {
      const eq = token.indexOf('=');
      inlineValue = token.slice(eq + 1);
      token = token.slice(0, eq);
    }
    const booleanKey = BOOLEAN_FLAGS.get(token);
    if (booleanKey !== undefined) {
      if (inlineValue !== null) {
        throw new TrivyGateError('USAGE', `フラグ ${token} に値は指定できません`);
      }
      opts[booleanKey] = true;
      continue;
    }
    const valueKey = VALUE_FLAGS.get(token);
    if (valueKey !== undefined) {
      let value: string | undefined;
      if (inlineValue !== null) {
        value = inlineValue;
      } else {
        i += 1;
        value = tokens[i];
      }
      if (value === undefined || value === '') {
        throw new TrivyGateError('USAGE', `フラグ ${token} の値がありません`);
      }
      if (isRemoteTarget(value)) {
        throw new TrivyGateError('REMOTE_TARGET', 'URL・ホストは指定できません（ローカルパス・ローカル検証のみ）');
      }
      if (valueKey === 'timeoutMs') {
        const n = Number(value);
        opts.timeoutMs = validateTimeoutMs(n);
      } else if (valueKey === 'maxDbAgeHours') {
        const hours = Number(value);
        if (!Number.isFinite(hours) || hours <= 0 || hours > 24 * 365) {
          throw new TrivyGateError('INVALID_MAX_DB_AGE', `--max-db-age-hours が不正です: ${value}`);
        }
        opts.maxDbAgeMs = Math.round(hours * 60 * 60 * 1000);
      } else if (valueKey === 'severity') {
        opts.severity = normalizeSeverity(value.split(',').map((s) => s.trim()).filter(Boolean));
      } else {
        opts[valueKey] = value;
      }
      continue;
    }
    if (isRemoteTarget(token)) {
      throw new TrivyGateError('REMOTE_TARGET', 'URL・ホスト・イメージ名は指定できません（ローカルファイルのみ）');
    }
    throw new TrivyGateError(
      'USAGE',
      token.startsWith('-')
        ? `未知のフラグは拒否します: ${token}`
        : `位置引数は拒否します（--target でローカルファイルを指定してください）: ${token}`,
    );
  }
  if (!opts.checkDbOnly && opts.targetPath === null) {
    throw new TrivyGateError('USAGE', '--target <lockfile へのローカルパス> が必須です（DB 報告のみなら --check-db）');
  }
  return opts;
}

type CliSummary = Omit<RunTrivyScanResult, 'trivyJson'> & {
  trivyJsonPresent: boolean;
  resultCount: number | null;
};

function summarizeForCli(result: RunTrivyScanResult): CliSummary {
  const { trivyJson, ...rest } = result;
  const results: unknown = trivyJson === null ? undefined : trivyJson['Results'];
  const resultList: readonly unknown[] | undefined = Array.isArray(results) ? results : undefined;
  return {
    ...rest,
    trivyJsonPresent: trivyJson !== null,
    // 一覧表示では全文を重ねない。ライブラリ経由では trivyJson をそのまま返却する。
    resultCount: resultList === undefined ? null : resultList.length,
  };
}

interface MainDeps {
  writeStdout?: (text: string) => void;
  writeStderr?: (text: string) => void;
  execFileImpl?: ExecFileImpl | undefined;
  signal?: AbortSignal | null;
}

/**
 * CLI の入口（テスト可能）。終了コード:
 *   0 = スキャン完了 / Trivy 未導入 / DB 報告のみ
 *   2 = ゲート拒否（対象・引数・出力先・キャッシュ先）
 *   3 = タイムアウト / 実行エラー / 解釈エラー
 *   4 = DB が新鮮でなく requireFreshDb で停止
 * 標準出力には概要 JSON を 1 件だけ出す（stderr はエラー時のみ）。
 */
export async function main(argv: readonly string[] = process.argv.slice(2), deps: MainDeps = {}): Promise<number> {
  const writeStdout: (text: string) => void = deps.writeStdout ?? ((s: string): void => { process.stdout.write(s); });
  const writeStderr: (text: string) => void = deps.writeStderr ?? ((s: string): void => { process.stderr.write(s); });
  let opts: CliOptions;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    if (err instanceof TrivyGateError) {
      writeStderr(`${JSON.stringify({ status: 'rejected', code: err.code, message: err.message })}\n`);
      return 2;
    }
    throw err;
  }
  try {
    if (opts.checkDbOnly) {
      const cacheDir = opts.cacheDir ?? defaultCacheDir();
      const cacheAbs = assertCacheDirAllowed(cacheDir, { allowedRoot: opts.allowedRoot });
      const dbFreshness = await checkDbFreshness(cacheAbs, { maxAgeMs: opts.maxDbAgeMs });
      writeStdout(`${JSON.stringify({ status: 'db-report', ok: true, dbFreshness }, null, 2)}\n`);
      return 0;
    }
    const result = await runTrivyScan({
      targetPath: opts.targetPath,
      allowedRoot: opts.allowedRoot,
      cacheDir: opts.cacheDir ?? defaultCacheDir(),
      outputPath: opts.outputPath,
      timeoutMs: opts.timeoutMs,
      severity: opts.severity,
      ignoreUnfixed: opts.ignoreUnfixed,
      maxDbAgeMs: opts.maxDbAgeMs,
      requireFreshDb: opts.requireFreshDb,
      execFileImpl: deps.execFileImpl,
      signal: deps.signal ?? null,
    });
    writeStdout(`${JSON.stringify(summarizeForCli(result), null, 2)}\n`);
    if (result.status === 'scanned' || result.status === 'not-installed') return 0;
    if (result.status === 'db-not-fresh') return 4;
    return 3;
  } catch (err) {
    if (err instanceof TrivyGateError) {
      writeStderr(`${JSON.stringify({ status: 'rejected', code: err.code, message: err.message })}\n`);
      return 2;
    }
    writeStderr(`${JSON.stringify({ status: 'error', code: 'INTERNAL_ERROR', message: errorMessage(err) })}\n`);
    return 3;
  }
}

const invokedAsScript = ((): boolean => {
  try {
    const scriptPath: string | undefined = process.argv[1];
    return typeof scriptPath === 'string' && scriptPath !== '' && import.meta.url === pathToFileURL(scriptPath).href;
  } catch {
    return false;
  }
})();

if (invokedAsScript) {
  process.exitCode = await main();
}





