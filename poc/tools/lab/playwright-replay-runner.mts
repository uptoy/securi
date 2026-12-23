#!/usr/bin/env node
/**
 * playwright-replay-runner.mjs — 隔離オフライン再生（保存済みHTML）の実行ゲートと結果収集の枠組み
 *
 * 前提:
 * - 対象はローカル検証用HTMLファイルのみ。外部URLへのアクセスは行わない。
 * - フォーム送信・認証操作は行わない（設計として固定）。
 * - 実ブラウザでの収集は再生器（別工程）が担い、本モジュールはその出力JSONの
 *   検証・整形のみを行う。Playwright 未導入環境ではブラウザを起動せず、
 *   「未導入」として正常終了（status: 'not-installed'）する。
 */

import { existsSync, readFileSync, statSync } from 'node:fs';
import { extname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/** 受け付けるローカルHTML拡張子。 */
export const SUPPORTED_EXTENSIONS: readonly string[] = Object.freeze(['.html', '.htm']);

/**
 * 再生ポリシー。外部ネットワーク・フォーム送信・認証をすべて禁止に固定する。
 * 呼び出し側が緩和しようとしても runReplay / parseArgs が拒否する。
 */
export interface ReplayPolicy {
  offlineOnly: boolean;
  allowExternalNetwork: boolean;
  allowFormSubmission: boolean;
  allowAuthentication: boolean;
  targetKind: string;
}

export const REPLAY_POLICY: ReplayPolicy = Object.freeze({
  offlineOnly: true,
  allowExternalNetwork: false,
  allowFormSubmission: false,
  allowAuthentication: false,
  targetKind: 'local-html-file-only',
});

/** ゲート違反エラー。`code` で理由を区別する。 */
export class GateError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'GateError';
    this.code = code;
  }
}

/**
 * 収集項目の型定義（再生器の出力JSONの契約）。
 * 入力側では任意のフィールドも、正規化後の型ではすべて必須になる。
 */

/** 実行時リクエスト（正規化済み） */
export interface RuntimeRequest {
  url: string;
  method: string;
  resourceType: string | null;
  status: number | null;
}

/** 動的読込アセットの種別 */
export type DynamicAssetKind = 'script' | 'style' | 'image' | 'font' | 'fetch' | 'other';

/** 動的読込アセット（正規化済み） */
export interface DynamicAsset {
  url: string;
  kind: DynamicAssetKind;
  initiator: string | null;
}

/** Cookie属性（正規化済み） */
export interface CookieAttribute {
  name: string;
  value: string;
  domain: string | null;
  path: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite: string | null;
}

/** CSP警告の重要度 */
export type CspSeverity = 'info' | 'warning' | 'error';

/** CSP警告（正規化済み） */
export interface CspWarning {
  directive: string;
  blockedUri: string | null;
  message: string;
  severity: CspSeverity;
}

/** 整形済みレポート */
export interface NormalizedReport {
  schemaVersion: number;
  target: string | null;
  policy: ReplayPolicy;
  counts: {
    requests: number;
    dynamicAssets: number;
    cookies: number;
    cspWarnings: number;
  };
  requests: RuntimeRequest[];
  dynamicAssets: DynamicAsset[];
  cookies: CookieAttribute[];
  cspWarnings: CspWarning[];
}

/**
 * 文字列が外部URL（http/https等のスキーム付き、またはプロトコル相対URL）か判定する。
 * `file:` スキームと Windows ドライブレターはローカルパスとして扱う。
 */
export function isExternalUrl(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  const text = value.trim();
  if (text.startsWith('//')) return true;
  if (/^[A-Za-z]:[\\/]/.test(text)) return false; // Windows: C:\...
  const schemeMatch = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(text);
  if (schemeMatch !== null) {
    const scheme = schemeMatch[1];
    if (scheme !== undefined) {
      return scheme.toLowerCase() !== 'file';
    }
  }
  return false;
}

/** assertLocalHtmlTarget のオプション */
export interface AssertLocalHtmlTargetOptions {
  mustExist?: boolean;
}

/** 正規化済みパス情報 */
export interface LocalHtmlTarget {
  path: string;
  absolutePath: string;
}

/**
 * 対象HTMLのゲート検証。ローカルの .html / .htm ファイルのみ許可し、
 * 外部URL・非HTML・不存在・ディレクトリを拒否する。
 *
 * @throws {GateError}
 */
export function assertLocalHtmlTarget(
  input: unknown,
  options: AssertLocalHtmlTargetOptions = {},
): LocalHtmlTarget {
  const mustExist = options.mustExist ?? true;
  if (typeof input !== 'string' || input.trim() === '') {
    throw new GateError('TARGET_REQUIRED', '対象HTMLファイルを指定してください。');
  }
  const text = input.trim();

  let localPath = text;
  if (isExternalUrl(text)) {
    throw new GateError(
      'EXTERNAL_URL_FORBIDDEN',
      `外部URLへのアクセスは禁止です（ローカルHTMLファイルのみ）: ${text}`,
    );
  }
  if (/^file:/i.test(text)) {
    try {
      localPath = fileURLToPath(new URL(text));
    } catch {
      throw new GateError('TARGET_INVALID', `file: URLとして解釈できません: ${text}`);
    }
  }

  const extension = extname(localPath).toLowerCase();
  if (!SUPPORTED_EXTENSIONS.includes(extension)) {
    throw new GateError(
      'NOT_HTML_FILE',
      `対象は .html / .htm ファイルのみです: ${text}`,
    );
  }

  const absolutePath = resolve(localPath);
  if (mustExist) {
    if (!existsSync(absolutePath)) {
      throw new GateError('TARGET_NOT_FOUND', `対象HTMLファイルが存在しません: ${absolutePath}`);
    }
    if (!statSync(absolutePath).isFile()) {
      throw new GateError('TARGET_NOT_FILE', `対象はファイルではありません: ${absolutePath}`);
    }
  }
  return { path: localPath, absolutePath };
}

/** parseArgs の結果 */
export interface ParsedArgs {
  target: string | null;
  replayJsonPath: string | null;
  checkOnly: boolean;
  help: boolean;
}

/**
 * CLI引数を検証して実行条件に変換する。
 * 外部URL・--url・ネットワーク／フォーム／認証の緩和フラグはすべて拒否する。
 *
 * @throws {GateError}
 */
export function parseArgs(argv: readonly string[]): ParsedArgs {
  const args: readonly string[] = Array.isArray(argv) ? argv : [];
  let target: string | null = null;
  let replayJsonPath: string | null = null;
  let checkOnly = false;
  let help = false;

  const forbiddenFlags: ReadonlySet<string> = new Set([
    '--url', '--allow-network', '--online', '--submit-forms', '--auth', '--login',
  ]);

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === undefined) continue;
    if (arg === '--help' || arg === '-h') {
      help = true;
    } else if (arg === '--check') {
      checkOnly = true;
    } else if (arg === '--offline') {
      // 既定でオフラインのため受理するだけ（緩和にはならない）。
    } else if (arg === '--file' || arg === '--replay-json') {
      const value = args[i + 1];
      if (value === undefined || value.startsWith('-')) {
        throw new GateError('ARG_VALUE_REQUIRED', `${arg} の値が必要です。`);
      }
      i += 1;
      if (arg === '--file') {
        if (target !== null && target !== value) {
          throw new GateError('ARG_CONFLICT', '対象が複数指定されています。');
        }
        target = value;
      } else {
        replayJsonPath = value;
      }
    } else if (arg.startsWith('--file=')) {
      const value = arg.slice('--file='.length);
      if (value === '') throw new GateError('ARG_VALUE_REQUIRED', '--file の値が必要です。');
      if (target !== null && target !== value) {
        throw new GateError('ARG_CONFLICT', '対象が複数指定されています。');
      }
      target = value;
    } else if (arg.startsWith('--replay-json=')) {
      const value = arg.slice('--replay-json='.length);
      if (value === '') throw new GateError('ARG_VALUE_REQUIRED', '--replay-json の値が必要です。');
      replayJsonPath = value;
    } else if (forbiddenFlags.has(arg) || [...forbiddenFlags].some((f) => arg.startsWith(`${f}=`))) {
      throw new GateError(
        'ARG_FORBIDDEN',
        `このフラグは使用できません（外部アクセス・送信・認証は禁止）: ${arg}`,
      );
    } else if (arg.startsWith('-')) {
      throw new GateError('ARG_UNSUPPORTED', `未知の引数です: ${arg}`);
    } else if (isExternalUrl(arg)) {
      throw new GateError(
        'EXTERNAL_URL_FORBIDDEN',
        `外部URLへのアクセスは禁止です（ローカルHTMLファイルのみ）: ${arg}`,
      );
    } else if (target !== null) {
      throw new GateError('ARG_CONFLICT', '対象は1ファイルだけ指定できます。');
    } else {
      target = arg;
    }
  }

  return { target, replayJsonPath, checkOnly, help };
}

/* ------------------------------------------------------------------ */
/* 再生器出力JSONの検証・整形（本モジュールが担うのはここまで）        */
/* ------------------------------------------------------------------ */

function failField(field: string, message: string): never {
  throw new GateError('REPLAY_DATA_INVALID', `${field}: ${message}`);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function requireObject(value: unknown, field: string): Record<string, unknown> {
  if (!isRecord(value)) failField(field, 'オブジェクトが必要です。');
  return value;
}

function requireArray(value: unknown, field: string): unknown[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) failField(field, '配列が必要です。');
  return value;
}

function requireNonEmptyString(value: unknown, field: string): string {
  if (typeof value !== 'string' || value.trim() === '') {
    failField(field, '空でない文字列が必要です。');
  }
  return value.trim();
}

function optionalString(value: unknown, field: string): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') failField(field, '文字列が必要です。');
  return value;
}

function optionalBoolean(value: unknown, field: string, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  if (typeof value !== 'boolean') failField(field, '真偽値が必要です。');
  return value;
}

function normalizeRequests(raw: unknown): RuntimeRequest[] {
  return requireArray(raw, 'requests').map((entry, index): RuntimeRequest => {
    const field = `requests[${String(index)}]`;
    const item = requireObject(entry, field);
    const method = optionalString(item['method'], `${field}.method`);
    let status: number | null = null;
    const rawStatus: unknown = item['status'];
    if (rawStatus !== undefined && rawStatus !== null) {
      if (typeof rawStatus !== 'number' || !Number.isFinite(rawStatus)) {
        failField(`${field}.status`, '数値が必要です。');
      }
      status = rawStatus;
    }
    return {
      url: requireNonEmptyString(item['url'], `${field}.url`),
      method: method === null ? 'GET' : method.toUpperCase(),
      resourceType: optionalString(item['resourceType'], `${field}.resourceType`),
      status,
    };
  });
}

const DYNAMIC_KIND_VALUES: readonly DynamicAssetKind[] = [
  'script', 'style', 'image', 'font', 'fetch', 'other',
];
const DYNAMIC_KINDS: ReadonlySet<string> = new Set<string>(DYNAMIC_KIND_VALUES);

function isDynamicAssetKind(value: string): value is DynamicAssetKind {
  return DYNAMIC_KINDS.has(value);
}

function normalizeDynamicAssets(raw: unknown): DynamicAsset[] {
  return requireArray(raw, 'dynamicAssets').map((entry, index): DynamicAsset => {
    const field = `dynamicAssets[${String(index)}]`;
    const item = requireObject(entry, field);
    const kind = optionalString(item['kind'], `${field}.kind`) ?? 'other';
    if (!isDynamicAssetKind(kind)) failField(`${field}.kind`, `未対応の種別です: ${kind}`);
    return {
      url: requireNonEmptyString(item['url'], `${field}.url`),
      kind,
      initiator: optionalString(item['initiator'], `${field}.initiator`),
    };
  });
}

function normalizeCookies(raw: unknown): CookieAttribute[] {
  return requireArray(raw, 'cookies').map((entry, index): CookieAttribute => {
    const field = `cookies[${String(index)}]`;
    const item = requireObject(entry, field);
    const value = optionalString(item['value'], `${field}.value`) ?? '';
    const path = optionalString(item['path'], `${field}.path`) ?? '/';
    return {
      name: requireNonEmptyString(item['name'], `${field}.name`),
      value,
      domain: optionalString(item['domain'], `${field}.domain`),
      path,
      httpOnly: optionalBoolean(item['httpOnly'], `${field}.httpOnly`, false),
      secure: optionalBoolean(item['secure'], `${field}.secure`, false),
      sameSite: optionalString(item['sameSite'], `${field}.sameSite`),
    };
  });
}

const CSP_SEVERITY_VALUES: readonly CspSeverity[] = ['info', 'warning', 'error'];
const CSP_SEVERITIES: ReadonlySet<string> = new Set<string>(CSP_SEVERITY_VALUES);

function isCspSeverity(value: string): value is CspSeverity {
  return CSP_SEVERITIES.has(value);
}

function normalizeCspWarnings(raw: unknown): CspWarning[] {
  return requireArray(raw, 'cspWarnings').map((entry, index): CspWarning => {
    const field = `cspWarnings[${String(index)}]`;
    const item = requireObject(entry, field);
    const severity = optionalString(item['severity'], `${field}.severity`) ?? 'warning';
    if (!isCspSeverity(severity)) {
      failField(`${field}.severity`, `未対応の重要度です: ${severity}`);
    }
    return {
      directive: requireNonEmptyString(item['directive'], `${field}.directive`),
      blockedUri: optionalString(item['blockedUri'], `${field}.blockedUri`),
      message: requireNonEmptyString(item['message'], `${field}.message`),
      severity,
    };
  });
}

/**
 * 再生器の出力JSONを検証して NormalizedReport に整形する。
 * 未知フィールドは捨て、既定値で正規化し、件数を付ける。
 *
 * @throws {GateError} code 'REPLAY_DATA_INVALID'
 */
export function validateReplayResult(
  raw: unknown,
  options: { target?: string | null } = {},
): NormalizedReport {
  const record = requireObject(raw, 'replayResult');
  const requests = normalizeRequests(record['requests']);
  const dynamicAssets = normalizeDynamicAssets(record['dynamicAssets']);
  const cookies = normalizeCookies(record['cookies']);
  const cspWarnings = normalizeCspWarnings(record['cspWarnings']);
  return {
    schemaVersion: 1,
    target: options.target ?? null,
    policy: { ...REPLAY_POLICY },
    counts: {
      requests: requests.length,
      dynamicAssets: dynamicAssets.length,
      cookies: cookies.length,
      cspWarnings: cspWarnings.length,
    },
    requests,
    dynamicAssets,
    cookies,
    cspWarnings,
  };
}

/* ------------------------------------------------------------------ */
/* Playwright 導入検出と実行の枠組み                                   */
/* ------------------------------------------------------------------ */

/** 動的 import の注入点（テストでフェイクに差し替えできる） */
export type PlaywrightLoader = (specifier: string) => Promise<unknown>;

/** Playwright 導入検出の結果 */
export interface PlaywrightDetection {
  installed: boolean;
  specifier: string | null;
  hasChromium: boolean;
  error: string | null;
}

/**
 * Playwright の導入有無を検出する。静的 import は行わず、検出時の動的 import のみ。
 * loader を注入すればテストでフェイクに差し替えできる（実ブラウザは起動しない）。
 */
export async function detectPlaywright(
  loader?: PlaywrightLoader,
): Promise<PlaywrightDetection> {
  const load: PlaywrightLoader = loader ?? (async (specifier: string): Promise<unknown> => {
    const mod: unknown = await import(specifier);
    return mod;
  });
  let lastError: unknown = null;
  for (const specifier of ['playwright', '@playwright/test']) {
    try {
      const mod: unknown = await load(specifier);
      const hasChromium = typeof mod === 'object' && mod !== null && 'chromium' in mod;
      return { installed: true, specifier, hasChromium, error: null };
    } catch (error) {
      lastError = error;
    }
  }
  return {
    installed: false,
    specifier: null,
    hasChromium: false,
    error: lastError instanceof Error ? lastError.message : String(lastError),
  };
}

/** launcher に渡す実行文脈 */
export interface ReplayLaunchContext {
  target: string;
  absolutePath: string;
  policy: ReplayPolicy;
}

/** 注入された起動器（テストのフェイク等）が返す再生器出力 */
export type ReplayLauncher = (context: ReplayLaunchContext) => Promise<unknown>;

/** runReplay のオプション */
export interface RunReplayOptions {
  target?: string | null;
  file?: string;
  replayData?: unknown;
  replayFile?: string | undefined;
  launcher?: ReplayLauncher | undefined;
  playwrightLoader?: PlaywrightLoader | undefined;
  mustExist?: boolean;
  allowNetwork?: boolean;
  allowForms?: boolean;
  allowAuth?: boolean;
}

/** runReplay の結果 */
export interface ReplayRunResult {
  status: string;
  installed: boolean | null;
  collectedVia: string | null;
  target: string;
  specifier: string | null;
  message: string | null;
  report: NormalizedReport | null;
}

/**
 * ゲートを通したうえで、収集データを検証・整形して返す実行の枠組み。
 *
 * データの入り方（優先順）:
 * 1. options.replayData   — 再生器出力オブジェクトを直接渡す
 * 2. options.replayFile   — 再生器出力JSONファイルを読む
 * 3. options.launcher     — 注入された起動器（テストのフェイク等）が返す出力
 * ブラウザの実起動は本モジュールでは行わない。3以外でデータが得られない場合、
 * Playwright 未導入なら 'not-installed'、導入済みなら 'not-configured' を
 * 正常終了として返す（例外にしない）。
 *
 * @throws {GateError} ゲート違反・データ不正
 */
export async function runReplay(options: RunReplayOptions = {}): Promise<ReplayRunResult> {
  if (options.allowNetwork === true || options.allowForms === true || options.allowAuth === true) {
    throw new GateError(
      'POLICY_FORBIDDEN',
      'ポリシー固定: 外部ネットワーク・フォーム送信・認証は許可できません。',
    );
  }
  const gated = assertLocalHtmlTarget(options.target ?? options.file, {
    mustExist: options.mustExist ?? true,
  });
  const target = gated.absolutePath;

  if (options.replayData !== undefined) {
    return {
      status: 'ok', installed: null, collectedVia: 'replay-json',
      target, specifier: null, message: null,
      report: validateReplayResult(options.replayData, { target }),
    };
  }

  const replayFile = options.replayFile;
  if (replayFile !== undefined) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileSync(replayFile, 'utf8'));
    } catch (error) {
      throw new GateError(
        'REPLAY_DATA_INVALID',
        `再生器出力JSONを読めません: ${replayFile} (${error instanceof Error ? error.message : String(error)})`,
      );
    }
    return {
      status: 'ok', installed: null, collectedVia: 'replay-file',
      target, specifier: null, message: null,
      report: validateReplayResult(parsed, { target }),
    };
  }

  const detection = await detectPlaywright(options.playwrightLoader);
  if (!detection.installed) {
    return {
      status: 'not-installed', installed: false, collectedVia: null,
      target, specifier: null,
      message: 'Playwright 未導入のため、ブラウザ再生は実行しませんでした。再生器の出力JSONを --replay-json で渡すか、Playwright を導入してください。',
      report: null,
    };
  }

  const launcher = options.launcher;
  if (typeof launcher === 'function') {
    const data: unknown = await launcher({
      target, absolutePath: target, policy: { ...REPLAY_POLICY },
    });
    return {
      status: 'ok', installed: true, collectedVia: 'launcher',
      target, specifier: detection.specifier, message: null,
      report: validateReplayResult(data, { target }),
    };
  }

  return {
    status: 'not-configured', installed: true, collectedVia: null,
    target, specifier: detection.specifier,
    message: 'Playwright は導入済みですが再生データがありません。--replay-json か launcher を指定してください。',
    report: null,
  };
}

/* ------------------------------------------------------------------ */
/* CLI                                                                 */
/* ------------------------------------------------------------------ */

const USAGE: string = [
  '使い方: node playwright-replay-runner.mjs <local.html> [--replay-json <result.json>] [--check]',
  '',
  '隔離オフライン再生の枠組みのみ実装します。実ブラウザは起動しません。',
  '- 対象はローカルHTMLファイルのみ。外部URLは拒否します。',
  '- フォーム送信・認証操作は行いません（ポリシー固定）。',
  '- Playwright 未導入の場合は「未導入」として正常終了します。',
  '',
  '  --file <local.html>             対象HTML（位置引数の代替）',
  '  --replay-json <result.json>     再生器の出力JSONを取り込む',
  '  --check                         ゲート検証と導入有無の確認だけ行う',
  '  --offline                       既定動作の明示（常にオフライン）',
  '  --help                          この説明を表示',
].join('\n');

/** main の出力先 */
export interface MainIo {
  stdout?: ((chunk: string) => void) | undefined;
  stderr?: ((chunk: string) => void) | undefined;
}

/**
 * CLI入口。ゲート違反は exit 2、未導入・未設定は exit 0（正常終了）。
 */
export async function main(argv: readonly string[], io: MainIo = {}): Promise<number> {
  const stdout: (chunk: string) => void = io.stdout ?? ((s: string) => process.stdout.write(s));
  const stderr: (chunk: string) => void = io.stderr ?? ((s: string) => process.stderr.write(s));
  try {
    const args = parseArgs(argv);
    if (args.help) {
      stdout(`${USAGE}\n`);
      return 0;
    }
    if (args.checkOnly) {
      const gated: LocalHtmlTarget | null = args.target === null
        ? null
        : assertLocalHtmlTarget(args.target);
      const detection = await detectPlaywright();
      stdout(`${JSON.stringify({
        status: detection.installed ? 'present' : 'not-installed',
        installed: detection.installed,
        specifier: detection.specifier,
        target: gated?.absolutePath ?? null,
        policy: { ...REPLAY_POLICY },
      }, null, 2)}\n`);
      return 0;
    }
    const result = await runReplay({
      target: args.target,
      replayFile: args.replayJsonPath ?? undefined,
    });
    stdout(`${JSON.stringify(result, null, 2)}\n`);
    return 0;
  } catch (error) {
    if (error instanceof GateError) {
      stderr(`error: [${error.code}] ${error.message}\n`);
      return 2;
    }
    stderr(`error: ${error instanceof Error ? error.message : String(error)}\n`);
    return 1;
  }
}

const isEntryPoint: boolean = ((): boolean => {
  try {
    const entryArg = process.argv[1];
    return entryArg !== undefined
      && resolve(entryArg) === fileURLToPath(import.meta.url);
  } catch {
    return false;
  }
})();

if (isEntryPoint) {
  process.exitCode = await main(process.argv.slice(2));
}
