#!/usr/bin/env node
// OWASP ZAP JSON 取込ランナー（管理機で実行したレポートの取込検証に限定）
//
// 設計上の制約:
// - ZAP 本体は 2GB VPS への常駐が不適なため、既定では ZAP を起動しない。
//   起動は明示フラグ (--launch-zap / allowLaunch:true) かつ許可リスト通過時のみ。
// - 取込時は JSON の形と対象ホストの許可リスト適合を検証し、不正入力は拒否する。
//   許可リストが空の場合は fail-closed（全拒否）。
// - 純粋部（検証・引数構築・引数解析）は副作用なしで exported し、
//   ファイル I/O と実行は注入可能な関数経由にするためフェイクでテストできる。
// - 現在このワークツリーには poc/src/normalize/zap.mjs が存在しないため、
//   取込結果は標準的な ZAP JSON 形をそのまま保持して返却・保存する。
//   normalize を渡せるよう normalizeFn の注入点だけ用意する（README-zap.md 参照）。

import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { isAbortError } from '../../src/web-abort.mjs';
import { isLoopbackHost } from './lib/loopback-host.mjs';

export interface ZapRunnerErrorOptions {
  readonly exitCode?: number | undefined;
  readonly cause?: unknown;
}

export type ExistsFn = (path: string) => boolean;
export type NormalizeFn = (report: unknown) => unknown;

export interface ExecFileRunOptions {
  readonly shell?: boolean | undefined;
  readonly signal?: AbortSignal | undefined;
}

export type ExecFileFn = (
  command: string,
  args: readonly string[],
  options: ExecFileRunOptions,
) => Promise<unknown>;

export type ReadFileFn = (path: string) => Promise<string>;
export type WriteFileFn = (path: string, data: string) => Promise<unknown>;

export class ZapRunnerError extends Error {
  readonly code: string;
  readonly exitCode: number;

  constructor(code: string, message: string, options: ZapRunnerErrorOptions = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = 'ZapRunnerError';
    this.code = code;
    this.exitCode = options.exitCode ?? 2;
  }
}

// normalize モジュールの想定配置（現時点で不在。import しない）。
export const NORMALIZE_MODULE_PATH = '../../src/normalize/zap.mjs';
export const DEFAULT_ZAP_SCRIPT = 'zap-baseline.py';
export const DEFAULT_ZAP_SH_PATH = '/Applications/ZAP.app/Contents/Java/zap.sh';
export const WRAPPER_SCRIPT_PATH = fileURLToPath(new URL('./zap-baseline-wrapper.py', import.meta.url));

const defaultExistsFn: ExistsFn = (path: string): boolean => existsSync(path);

const execFileAsync = promisify(execFile);
const HOSTNAME_RE =
  /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
const VALID_RISKCODES: ReadonlySet<string> = new Set(['0', '1', '2', '3']);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isUnknownArray(value: unknown): value is unknown[] {
  return Array.isArray(value);
}

function isExistsFn(value: unknown): value is ExistsFn {
  return typeof value === 'function';
}

function isNormalizeFn(value: unknown): value is NormalizeFn {
  return typeof value === 'function';
}

function errorCode(value: unknown): unknown {
  if ((typeof value === 'object' && value !== null) || typeof value === 'function') {
    if ('code' in value) return value.code;
  }
  return undefined;
}

function primitiveText(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  return undefined;
}

function messageOf(value: unknown): string | undefined {
  if (value instanceof Error) return value.message;
  if ((typeof value === 'object' && value !== null) || typeof value === 'function') {
    if ('message' in value) {
      return primitiveText(value.message);
    }
  }
  return undefined;
}

function normalizeHostname(value: unknown): string {
  return String(value).trim().toLowerCase().replace(/\.$/, '');
}

function validateHostname(value: unknown, label: string): string {
  const host = normalizeHostname(value);
  if (!HOSTNAME_RE.test(host)) {
    throw new ZapRunnerError('invalid_allowlist', `${label}: 不正なホスト名です: ${String(value)}`);
  }
  return host;
}

/**
 * 許可リストを正規化する。文字列（カンマ区切り）または配列を受け付ける。
 * 各要素はホスト名のみ（スキーム・ポート・パス禁止）。`*.example.com` の
 * ワイルドカードサブドメインを許すが、単独 `*` や `*.com` のような
 * 広すぎる指定は拒否する。返り値は小文字化・末尾ドット除去・重複除去済み。
 */
export function parseAllowlist(input: unknown): string[] {
  if (input === undefined || input === null) return [];
  const rawItems: unknown[] = isUnknownArray(input) ? input : [input];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of rawItems) {
    if (typeof raw !== 'string') {
      throw new ZapRunnerError('invalid_allowlist', '許可リスト要素は文字列でなければなりません');
    }
    for (const piece of raw.split(',')) {
      const entry = piece.trim().toLowerCase().replace(/\.$/, '');
      if (entry === '') continue;
      if (/[\s/:@\\_*]/.test(entry.replace(/^\*\./, ''))) {
        throw new ZapRunnerError('invalid_allowlist', `許可リスト要素が不正です: ${piece}`);
      }
      let normalized;
      if (entry.startsWith('*.')) {
        const suffix = validateHostname(entry.slice(2), '許可リスト');
        if (!suffix.includes('.')) {
          throw new ZapRunnerError('invalid_allowlist', `ワイルドカードが広すぎます: ${piece}`);
        }
        normalized = `*.${suffix}`;
      } else {
        if (entry === '*') {
          throw new ZapRunnerError('invalid_allowlist', '許可リストに単独 * は指定できません');
        }
        normalized = validateHostname(entry, '許可リスト');
      }
      if (!seen.has(normalized)) {
        seen.add(normalized);
        out.push(normalized);
      }
    }
  }
  return out;
}

/**
 * ホストが許可リストに含まれるかを判定する（純粋）。
 * 完全一致に加え `*.example.com` はサブドメイン（任意の深さ）に一致するが、
 * apex の example.com 自体には一致しない。allowlist は未正規化でもよい。
 */
export function isHostAllowed(hostname: unknown, allowlist: unknown): boolean {
  if (typeof hostname !== 'string') return false;
  const host = normalizeHostname(hostname);
  if (!HOSTNAME_RE.test(host)) return false;
  for (const entry of parseAllowlist(allowlist)) {
    if (entry.startsWith('*.')) {
      const suffix = entry.slice(2);
      if (host !== suffix && host.endsWith(`.${suffix}`)) return true;
    } else if (host === entry) {
      return true;
    }
  }
  return false;
}

export function assertHostAllowed(hostname: unknown, allowlist: unknown): void {
  const entries = parseAllowlist(allowlist);
  if (entries.length === 0) {
    throw new ZapRunnerError(
      'allowlist_empty',
      '許可リストが空です（fail-closed: 全対象を拒否します）。--allow-host で対象ホストを指定してください',
    );
  }
  if (!isHostAllowed(hostname, entries)) {
    throw new ZapRunnerError('host_not_allowed', `対象ホストが許可リスト外です: ${String(hostname)}`);
  }
}

/** http/https の URL のみを受け付け、URL オブジェクトを返す（純粋）。 */
export function parseTargetUrl(value: unknown, label: string = '対象 URL'): URL {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new ZapRunnerError('invalid_url', `${label}が不正です（空、または文字列ではありません）`);
  }
  let url: URL;
  try {
    url = new URL(value.trim());
  } catch (cause) {
    throw new ZapRunnerError('invalid_url', `${label}を解釈できません: ${value}`, { cause });
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new ZapRunnerError('invalid_url_protocol', `${label}は http/https のみ許可します: ${value}`);
  }
  if (url.hostname === '') {
    throw new ZapRunnerError('invalid_url', `${label}にホスト名がありません: ${value}`);
  }
  return url;
}

function extractSiteHost(site: Record<string, unknown>, index: number): string {
  const label = `site[${String(index)}]`;
  let nameHost: string | null = null;
  let hostField: string | null = null;
  if (site['@name'] !== undefined) {
    nameHost = parseTargetUrl(site['@name'], `${label}.@name`).hostname.toLowerCase();
  }
  if (site['@host'] !== undefined) {
    if (typeof site['@host'] !== 'string' || site['@host'].trim() === '') {
      throw new ZapRunnerError('invalid_site_host', `${label}.@host が不正です`);
    }
    try {
      hostField = validateHostname(site['@host'], `${label}.@host`);
    } catch (cause) {
      throw new ZapRunnerError('invalid_site_host', messageOf(cause) ?? String(cause), { cause });
    }
  }
  if (nameHost !== null && hostField !== null && nameHost !== hostField) {
    throw new ZapRunnerError(
      'site_host_mismatch',
      `${label} の @name のホスト (${nameHost}) と @host (${hostField}) が一致しません`,
    );
  }
  const host = nameHost ?? hostField;
  if (host === null) {
    throw new ZapRunnerError('missing_site_host', `${label} に @name / @host がありません`);
  }
  return host;
}

function validateAlert(alert: unknown, allowlist: readonly string[], label: string): void {
  if (!isPlainObject(alert)) {
    throw new ZapRunnerError('invalid_alert', `${label} がオブジェクトではありません`);
  }
  if (
    alert['alert'] !== undefined &&
    (typeof alert['alert'] !== 'string' || alert['alert'].trim() === '')
  ) {
    throw new ZapRunnerError('invalid_alert', `${label}.alert が不正です`);
  }
  if (
    alert['pluginId'] !== undefined &&
    !(
      (typeof alert['pluginId'] === 'string' && alert['pluginId'].trim() !== '') ||
      (typeof alert['pluginId'] === 'number' && Number.isFinite(alert['pluginId']))
    )
  ) {
    throw new ZapRunnerError('invalid_alert', `${label}.pluginId が不正です`);
  }
  if (alert['alert'] === undefined && alert['pluginId'] === undefined) {
    throw new ZapRunnerError('missing_alert_identity', `${label} に alert / pluginId がありません`);
  }
  const riskcodeText: string | undefined = primitiveText(alert['riskcode']);
  if (alert['riskcode'] !== undefined && !VALID_RISKCODES.has(riskcodeText ?? '')) {
    throw new ZapRunnerError('invalid_alert_riskcode', `${label}.riskcode が不正です: ${riskcodeText ?? ''}`);
  }
  if (alert['uri'] !== undefined) {
    const uriHost = parseTargetUrl(alert['uri'], `${label}.uri`).hostname;
    assertHostAllowed(uriHost, allowlist);
  }
  if (alert['instances'] !== undefined) {
    const instancesValue: unknown = alert['instances'];
    if (!isUnknownArray(instancesValue)) {
      throw new ZapRunnerError('invalid_alert_instances', `${label}.instances が配列ではありません`);
    }
    const instances: unknown[] = instancesValue;
    instances.forEach((instance: unknown, i: number) => {
      if (!isPlainObject(instance)) {
        throw new ZapRunnerError('invalid_alert_instances', `${label}.instances[${String(i)}] がオブジェクトではありません`);
      }
      if (instance['uri'] !== undefined) {
        const uriHost = parseTargetUrl(instance['uri'], `${label}.instances[${String(i)}].uri`).hostname;
        assertHostAllowed(uriHost, allowlist);
      }
    });
  }
}

export interface ZapSiteSummary {
  readonly name: string | null;
  readonly host: string;
  readonly alertCount: number;
}

export interface ZapReportSummary {
  readonly hosts: string[];
  readonly siteCount: number;
  readonly alertCount: number;
  readonly sites: ZapSiteSummary[];
}

export interface ValidateZapReportOptions {
  readonly allowlist?: unknown;
}

/**
 * 標準的な ZAP JSON レポート（site[].alerts[]）を検証する（純粋）。
 * 期待形: トップレベルに配列 site、各要素が @name（URL）または @host と
 * 配列 alerts を持ち、各 alert が alert 名/pluginId と任意で uri/instances を持つ。
 * 全 site・全 alert の対象ホストが許可リスト内であることを検証する。
 * 返り値は集計サマリのみで、入力レポート自体は変更しない。
 */
export function validateZapReport(
  report: unknown,
  { allowlist }: ValidateZapReportOptions = {},
): ZapReportSummary {
  const entries = parseAllowlist(allowlist ?? []);
  if (!isPlainObject(report)) {
    throw new ZapRunnerError('invalid_report', 'ZAP レポートがオブジェクトではありません');
  }
  if (report['site'] === undefined) {
    throw new ZapRunnerError('missing_site', 'ZAP レポートに site キーがありません');
  }
  const siteListValue: unknown = report['site'];
  if (!isUnknownArray(siteListValue)) {
    throw new ZapRunnerError('invalid_site', 'ZAP レポートの site が配列ではありません');
  }
  if (siteListValue.length === 0) {
    throw new ZapRunnerError('empty_site', 'ZAP レポートの site が空です');
  }
  const sites: ZapSiteSummary[] = [];
  const hosts: string[] = [];
  let alertCount = 0;
  siteListValue.forEach((site: unknown, index: number) => {
    const label = `site[${String(index)}]`;
    if (!isPlainObject(site)) {
      throw new ZapRunnerError('invalid_site', `${label} がオブジェクトではありません`);
    }
    if (site['alerts'] === undefined) {
      throw new ZapRunnerError('missing_alerts', `${label}.alerts がありません`);
    }
    const alertsValue: unknown = site['alerts'];
    if (!isUnknownArray(alertsValue)) {
      throw new ZapRunnerError('invalid_alerts', `${label}.alerts が配列ではありません`);
    }
    const host = extractSiteHost(site, index);
    assertHostAllowed(host, entries);
    alertsValue.forEach((alert: unknown, i: number) => {
      validateAlert(alert, entries, `${label}.alerts[${String(i)}]`);
    });
    alertCount += alertsValue.length;
    if (!hosts.includes(host)) hosts.push(host);
    sites.push({
      name: primitiveText(site['@name']) ?? null,
      host,
      alertCount: alertsValue.length,
    });
  });
  return { hosts, siteCount: siteListValue.length, alertCount, sites };
}

export interface IngestZapJsonTextOptions {
  readonly allowlist?: unknown;
  readonly normalizeFn?: unknown;
}

export interface ZapIngestResult {
  readonly report: unknown;
  readonly summary: ZapReportSummary;
  readonly normalized: unknown;
}

/**
 * JSON テキストを検証して取込結果を返す（純粋。I/O をしない）。
 * report は標準形を保持したまま返す。normalizeFn を渡した場合はその結果を
 * normalized に含め、渡さなければ normalized は null になる。
 */
export function ingestZapJsonText(
  text: unknown,
  { allowlist, normalizeFn }: IngestZapJsonTextOptions = {},
): ZapIngestResult {
  if (typeof text !== 'string') {
    throw new ZapRunnerError('invalid_json_input', '取込入力は JSON 文字列でなければなりません');
  }
  let report: unknown;
  try {
    report = JSON.parse(text);
  } catch (cause) {
    throw new ZapRunnerError('invalid_json', 'JSON の解釈に失敗しました', { cause });
  }
  const summary = validateZapReport(report, { allowlist });
  let normalized: unknown = null;
  const normalizeCandidate: unknown = normalizeFn;
  if (normalizeCandidate !== undefined) {
    if (!isNormalizeFn(normalizeCandidate)) {
      throw new ZapRunnerError('invalid_normalize_fn', 'normalizeFn は関数でなければなりません');
    }
    try {
      normalized = normalizeCandidate(report);
    } catch (cause) {
      throw new ZapRunnerError('normalize_failed', 'normalize 処理に失敗しました', { cause });
    }
  }
  return { report, summary, normalized };
}

export interface ResolveZapScriptOptions {
  readonly zapScript?: unknown;
  readonly explicitPath?: unknown;
  readonly zapShPath?: unknown;
  readonly wrapperPath?: unknown;
  readonly existsFn?: unknown;
}

/**
 * 起動する ZAP スクリプトを解決する（同期的。実行はしない）。
 * 解決順序: 明示指定 (zapScript / explicitPath) > zap.sh のあるディレクトリに
 * ある本物の zap-baseline.py > 同梱ラッパー zap-baseline-wrapper.py。
 * どれも見つからない場合は fail-closed で zap_script_not_found を投げ、
 * 何も起動しない。existsFn を注入すればフェイクで検証できる。
 */
export function resolveZapScript({
  zapScript,
  explicitPath,
  zapShPath = DEFAULT_ZAP_SH_PATH,
  wrapperPath = WRAPPER_SCRIPT_PATH,
  existsFn,
}: ResolveZapScriptOptions = {}): string {
  const explicit: unknown = explicitPath ?? zapScript;
  if (explicit !== undefined) {
    if (typeof explicit !== 'string' || explicit.trim() === '') {
      throw new ZapRunnerError('invalid_zap_script', 'ZAP スクリプト名が不正です');
    }
    return explicit.trim();
  }
  const existsCandidate: unknown = existsFn ?? defaultExistsFn;
  if (!isExistsFn(existsCandidate)) {
    throw new ZapRunnerError('invalid_exists_fn', 'existsFn は関数でなければなりません');
  }
  const exists: ExistsFn = existsCandidate;
  if (typeof zapShPath !== 'string' || zapShPath.trim() === '') {
    throw new ZapRunnerError('invalid_zap_sh_path', 'zap.sh のパスが不正です');
  }
  const realScript = join(dirname(zapShPath.trim()), 'zap-baseline.py');
  if (exists(realScript)) return realScript;
  if (typeof wrapperPath === 'string' && wrapperPath.trim() !== '' && exists(wrapperPath)) {
    return wrapperPath;
  }
  throw new ZapRunnerError(
    'zap_script_not_found',
    `ZAP スクリプトが見つかりません（zap.sh 隣接の zap-baseline.py もラッパーもありません）: ${realScript}`,
    { exitCode: 1 },
  );
}

export interface BuildZapBaselineArgsOptions {
  readonly targetUrl?: unknown;
  readonly outputPath?: unknown;
  readonly allowlist?: unknown;
  readonly allowLaunch?: boolean | undefined;
  readonly zapScript?: unknown;
  readonly zapShPath?: unknown;
  readonly wrapperPath?: unknown;
  readonly existsFn?: unknown;
  readonly zapHomeDir?: unknown;
}

export interface BuiltZapBaselineArgs {
  readonly command: string;
  readonly args: string[];
}

/**
 * zap-baseline.py 用の引数を構築する（純粋。実行はしない）。
 * 起動ゲート: allowLaunch が true（CLI では --launch-zap）で、
 * かつ対象ホストが許可リスト内である場合にのみ構築する。既定は拒否。
 * zapScript 未指定の場合は resolveZapScript の解決順序に従う。
 * zapHomeDir を渡した場合は ZAP ホーム指定の `-dir <path>` を引数の先頭に付ける
 * （並行起動が既定ホームのロックで衝突しないようにする）。
 */
export function buildZapBaselineArgs({
  targetUrl,
  outputPath,
  allowlist,
  allowLaunch = false,
  zapScript,
  zapShPath,
  wrapperPath,
  existsFn,
  zapHomeDir,
}: BuildZapBaselineArgsOptions = {}): BuiltZapBaselineArgs {
  const allowLaunchValue: unknown = allowLaunch;
  if (allowLaunchValue !== true) {
    throw new ZapRunnerError(
      'launch_disabled',
      'ZAP の起動は既定で無効です。起動する場合は --launch-zap を明示してください',
    );
  }
  if (zapScript !== undefined && (typeof zapScript !== 'string' || zapScript.trim() === '')) {
    throw new ZapRunnerError('invalid_zap_script', 'ZAP スクリプト名が不正です');
  }
  if (typeof outputPath !== 'string' || outputPath.trim() === '' || outputPath.trim().startsWith('-')) {
    throw new ZapRunnerError('invalid_output_path', '出力パスが不正です（空、または - 始まり）');
  }
  if (zapHomeDir !== undefined
    && (typeof zapHomeDir !== 'string' || zapHomeDir.trim() === '' || zapHomeDir.trim().startsWith('-'))) {
    throw new ZapRunnerError('invalid_zap_home_dir', 'ZAP ホームのパスが不正です（空、または - 始まり）');
  }
  const target: unknown = typeof targetUrl === 'string' ? targetUrl.trim() : targetUrl;
  const url = parseTargetUrl(target);
  assertHostAllowed(url.hostname, allowlist);
  // Launch gate (§3.3): loopback targets only, no embedded credentials.
  // Ingest validation above stays host-generic; this applies to launch only.
  if (url.username !== '' || url.password !== '') {
    throw new ZapRunnerError('invalid_url', `対象 URL に資格情報を含めることはできません: ${String(targetUrl)}`);
  }
  if (!isLoopbackHost(url.hostname)) {
    throw new ZapRunnerError(
      'non_loopback_host',
      `ZAP 起動の対象は loopback（127.0.0.1/localhost/::1）だけです: ${String(targetUrl)}`,
    );
  }
  const command = typeof zapScript === 'string'
    ? zapScript.trim()
    : resolveZapScript({ zapShPath, wrapperPath, existsFn });
  const homeArgs: string[] = zapHomeDir === undefined
    ? []
    : (typeof zapHomeDir === 'string' ? ['-dir', zapHomeDir.trim()] : []);
  const targetText: string = typeof target === 'string' ? target : String(target);
  return { command, args: [...homeArgs, '-t', targetText, '-J', outputPath.trim()] };
}

function assertSignalLike(signal: unknown): void {
  if (signal == null) return;
  if (typeof signal !== 'object') {
    throw new ZapRunnerError('invalid_signal', 'signal は AbortSignal を指定してください');
  }
  if (!('aborted' in signal) || typeof signal.aborted !== 'boolean') {
    throw new ZapRunnerError('invalid_signal', 'signal は AbortSignal を指定してください');
  }
  if (!('addEventListener' in signal) || typeof signal.addEventListener !== 'function') {
    throw new ZapRunnerError('invalid_signal', 'signal は AbortSignal を指定してください');
  }
  if (!('removeEventListener' in signal) || typeof signal.removeEventListener !== 'function') {
    throw new ZapRunnerError('invalid_signal', 'signal は AbortSignal を指定してください');
  }
}

function isSignalAborted(signal: AbortSignal | null | undefined): boolean {
  return signal?.aborted === true;
}

function abortedError(signal: AbortSignal | null | undefined): ZapRunnerError {
  return new ZapRunnerError('aborted', 'ZAP の実行が中断されました（aborted）', {
    exitCode: 1,
    cause: signal?.reason,
  });
}

function isAbortedRun(signal: AbortSignal | null | undefined, err: unknown): boolean {
  return (signal?.aborted ?? false) || isAbortError(err) || errorCode(err) === 'aborted';
}

const defaultExecFileFn: ExecFileFn = async (
  command: string,
  args: readonly string[],
  opts: ExecFileRunOptions,
): Promise<unknown> => execFileAsync(command, [...args], { ...opts, shell: false });

export interface LaunchZapBaselineOptions {
  readonly targetUrl?: unknown;
  readonly outputPath?: unknown;
  readonly allowlist?: unknown;
  readonly allowLaunch?: boolean | undefined;
  readonly zapScript?: unknown;
  readonly zapShPath?: unknown;
  readonly wrapperPath?: unknown;
  readonly existsFn?: unknown;
  readonly zapHomeDir?: unknown;
  readonly execFileFn?: ExecFileFn | undefined;
  readonly signal?: AbortSignal | null | undefined;
}

export interface LaunchedZapBaseline {
  readonly command: string;
  readonly args: string[];
  readonly launched: true;
  readonly zapHomeDir: string | null;
}

/**
 * ゲート付きで ZAP を起動する。execFileFn を注入すればフェイクで検証できる
 * （既定は node:child_process の execFile で、shell は使わない）。
 * `-dir` を付けないと ZAP は既定ホームを使い、並行起動がホームのロックで衝突する。
 * そのため起動ごとに os.tmpdir() 配下へ一時ホームを作り、終了後に消す。
 * zapHomeDir を明示した場合はそのパスを使い、呼び出し側の所有物として残す。
 */
export async function launchZapBaseline({
  targetUrl,
  outputPath,
  allowlist,
  allowLaunch = false,
  zapScript,
  zapShPath,
  wrapperPath,
  existsFn,
  zapHomeDir,
  execFileFn,
  signal = null,
}: LaunchZapBaselineOptions = {}): Promise<LaunchedZapBaseline> {
  assertSignalLike(signal);
  if (isSignalAborted(signal)) throw abortedError(signal);
  // ゲートを先に検証する。通過する前に一時ディレクトリは作らない。
  buildZapBaselineArgs({
    targetUrl, outputPath, allowlist, allowLaunch, zapScript, zapShPath, wrapperPath, existsFn,
  });
  if (isSignalAborted(signal)) throw abortedError(signal);
  const ownsHomeDir = zapHomeDir === undefined;
  let homeDir: unknown = ownsHomeDir ? null : (typeof zapHomeDir === 'string' ? zapHomeDir.trim() : zapHomeDir);
  if (ownsHomeDir) {
    try {
      homeDir = await mkdtemp(join(tmpdir(), 'securi-zap-home-'));
    } catch (cause) {
      throw new ZapRunnerError(
        'zap_home_create_failed',
        `ZAP ホーム用の一時ディレクトリを作れません: ${messageOf(cause) ?? String(cause)}`,
        { exitCode: 1, cause },
      );
    }
  }
  try {
    if (isSignalAborted(signal)) throw abortedError(signal);
    const { command, args } = buildZapBaselineArgs({
      targetUrl,
      outputPath,
      allowlist,
      allowLaunch,
      zapScript,
      zapShPath,
      wrapperPath,
      existsFn,
      zapHomeDir: homeDir,
    });
    const run: ExecFileFn = execFileFn ?? defaultExecFileFn;
    try {
      await run(command, args, { shell: false, ...(signal != null ? { signal } : {}) });
    } catch (cause) {
      if (isAbortedRun(signal, cause)) throw abortedError(signal);
      if (errorCode(cause) === 'ENOENT') {
        throw new ZapRunnerError('zap_not_found', `ZAP スクリプトが見つかりません: ${command}`, {
          exitCode: 1,
          cause,
        });
      }
      throw new ZapRunnerError('zap_launch_failed', `ZAP の起動に失敗しました: ${messageOf(cause) ?? String(cause)}`, {
        exitCode: 1,
        cause,
      });
    }
    const launchedHomeDir: string | null = typeof homeDir === 'string' ? homeDir : null;
    return { command, args, launched: true, zapHomeDir: launchedHomeDir };
  } finally {
    if (ownsHomeDir) {
      try {
        if (typeof homeDir === 'string') await rm(homeDir, { recursive: true, force: true });
      } catch {
        // 片付けの失敗で起動の結果やエラーを上書きしない（一時ディレクトリは OS が掃除する）。
      }
    }
  }
}

export interface CheckZapAvailabilityOptions {
  readonly zapScript?: unknown;
  readonly zapShPath?: unknown;
  readonly wrapperPath?: unknown;
  readonly existsFn?: unknown;
  readonly execFileFn?: ExecFileFn | undefined;
  readonly signal?: AbortSignal | null | undefined;
}

export interface ZapAvailability {
  readonly available: boolean;
  readonly command: string | null;
  readonly reason?: string | undefined;
}

/**
 * ZAP スクリプトの有無を確認する（起動スキャンはしない）。
 * 未導入（ENOENT 等）の場合は例外にせず { available: false } を返す。
 * execFileFn を注入すればフェイクで検証できる。
 */
export async function checkZapAvailability({
  zapScript,
  zapShPath,
  wrapperPath,
  existsFn,
  execFileFn,
  signal = null,
}: CheckZapAvailabilityOptions = {}): Promise<ZapAvailability> {
  assertSignalLike(signal);
  if (isSignalAborted(signal)) {
    const abortedCommand: string | null = typeof zapScript === 'string' ? zapScript : null;
    return { available: false, command: abortedCommand, reason: 'aborted' };
  }
  let command: string;
  try {
    command = resolveZapScript({ zapScript, zapShPath, wrapperPath, existsFn });
  } catch (cause) {
    if (errorCode(cause) === 'zap_script_not_found') {
      return { available: false, command: null, reason: 'not_found' };
    }
    throw cause;
  }
  const run: ExecFileFn = execFileFn ?? defaultExecFileFn;
  try {
    await run(command, ['-h'], { shell: false, ...(signal != null ? { signal } : {}) });
    return { available: true, command };
  } catch (cause) {
    if (isAbortedRun(signal, cause)) return { available: false, command, reason: 'aborted' };
    const code: unknown = errorCode(cause);
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      return { available: false, command, reason: 'not_found' };
    }
    if (code === 'EACCES') {
      return { available: false, command, reason: 'not_executable' };
    }
    // プロセス自体は起動した（-h の終了コード違いなど）とみなす。
    return { available: true, command, reason: 'help_exit_nonzero' };
  }
}

export const USAGE = [
  'Usage:',
  '  node zap-runner.mjs --input <zap-report.json> --allow-host <host> [--output <path>]',
  '  node zap-runner.mjs --launch-zap --target <url> --allow-host <host> --output <zap-report.json>',
  '',
  'Options:',
  '  --input <path>       取込元の ZAP JSON レポート（取込モードで必須）',
  '  --output <path>      取込先パス（取込モードでは検証済み JSON の保存先。起動モードでは生成先で必須）',
  '  --allow-host <host>  許可ホスト（[,区切り可]、繰り返し可、*.example.com 可。未指定なら全拒否）',
  '  --launch-zap         ZAP 起動を明示許可する（既定は無効。許可リスト通過時のみ起動する）',
  '  --target <url>       起動モードの対象 URL（http/https、loopback かつ許可ホスト内のみ）',
  '  --zap-script <path>  起動する ZAP スクリプト（既定: zap.sh 隣接の zap-baseline.py、なければ同梱ラッパー）',
  '  --help, -h           この使い方を表示する',
].join('\n');

type ZapValueOptionKey = 'input' | 'output' | 'target' | 'zapScript' | 'allowHost';

const VALUE_OPTIONS: ReadonlyMap<string, ZapValueOptionKey> = new Map<string, ZapValueOptionKey>([
  ['--input', 'input'],
  ['--output', 'output'],
  ['--target', 'target'],
  ['--zap-script', 'zapScript'],
  ['--allow-host', 'allowHost'],
]);

export interface ParsedZapArgs {
  input: string | undefined;
  output: string | undefined;
  target: string | undefined;
  zapScript: string | undefined;
  allowHosts: string[];
  launchZap: boolean;
  help: boolean;
}

/** CLI 引数を解析する（純粋。I/O をしない）。検証に失敗したら ZapRunnerError を投げる。 */
export function parseArgs(argv: unknown): ParsedZapArgs {
  if (!isUnknownArray(argv)) {
    throw new ZapRunnerError('usage', 'argv は配列でなければなりません');
  }
  const argvList: unknown[] = argv;
  const opts: ParsedZapArgs = {
    input: undefined,
    output: undefined,
    target: undefined,
    zapScript: undefined,
    allowHosts: [],
    launchZap: false,
    help: false,
  };
  for (let i = 0; i < argvList.length; i += 1) {
    const tokenValue: unknown = argvList[i];
    if (typeof tokenValue !== 'string') {
      throw new ZapRunnerError('usage_unexpected_argument', `位置引数は受け付けません: ${String(tokenValue)}`);
    }
    const token: string = tokenValue;
    if (token === '--help' || token === '-h') {
      opts.help = true;
      continue;
    }
    if (token === '--launch-zap') {
      opts.launchZap = true;
      continue;
    }
    const eq = token.indexOf('=');
    const name = eq > 0 ? token.slice(0, eq) : token;
    const inlineValue = eq > 0 ? token.slice(eq + 1) : undefined;
    const key: ZapValueOptionKey | undefined = VALUE_OPTIONS.get(name);
    if (key === undefined) {
      if (token.startsWith('-')) {
        throw new ZapRunnerError('usage_unknown_option', `不明なオプションです: ${token}`);
      }
      throw new ZapRunnerError('usage_unexpected_argument', `位置引数は受け付けません: ${token}`);
    }
    let value: string | undefined = inlineValue;
    if (value === undefined) {
      const nextValue: unknown = argvList[i + 1];
      if (nextValue === undefined || typeof nextValue !== 'string' || nextValue.startsWith('--')) {
        throw new ZapRunnerError('usage_missing_value', `${name} の値がありません`);
      }
      value = nextValue;
      i += 1;
    }
    if (value === '') {
      throw new ZapRunnerError('usage_missing_value', `${name} の値がありません`);
    }
    if (key === 'allowHost') {
      opts.allowHosts = parseAllowlist([...opts.allowHosts, value]);
    } else {
      opts[key] = value;
    }
  }
  if (!opts.help) {
    if (opts.launchZap) {
      if (opts.target === undefined) {
        throw new ZapRunnerError('usage', '--launch-zap には --target が必須です');
      }
      if (opts.output === undefined) {
        throw new ZapRunnerError('usage', '--launch-zap には --output（レポート生成先）が必須です');
      }
    } else if (opts.input === undefined) {
      throw new ZapRunnerError('usage', '--input が必須です（--help で使い方を表示）');
    }
  }
  return opts;
}

const defaultReadFileFn: ReadFileFn = (path: string): Promise<string> => readFile(path, 'utf8');
const defaultWriteFileFn: WriteFileFn = (path: string, data: string): Promise<void> => writeFile(path, data, 'utf8');

export interface IngestZapReportFileOptions {
  readonly inputPath?: unknown;
  readonly outputPath?: unknown;
  readonly allowlist?: unknown;
  readonly normalizeFn?: unknown;
  readonly readFileFn?: ReadFileFn | undefined;
  readonly writeFileFn?: WriteFileFn | undefined;
  readonly signal?: AbortSignal | null | undefined;
}

export interface IngestedZapReportFile extends ZapIngestResult {
  readonly writtenPath: string | null;
}

/**
 * ファイルから ZAP レポートを取り込む。readFileFn / writeFileFn を注入すれば
 * フェイクで検証できる。--output 相当の outputPath を渡した場合のみ保存する。
 */
export async function ingestZapReportFile({
  inputPath,
  outputPath,
  allowlist,
  normalizeFn,
  readFileFn,
  writeFileFn,
  signal = null,
}: IngestZapReportFileOptions = {}): Promise<IngestedZapReportFile> {
  assertSignalLike(signal);
  if (isSignalAborted(signal)) throw abortedError(signal);
  if (typeof inputPath !== 'string' || inputPath.trim() === '') {
    throw new ZapRunnerError('usage', '取込元パス (--input) が必須です');
  }
  const read: ReadFileFn = readFileFn ?? defaultReadFileFn;
  let text: string;
  try {
    text = await read(inputPath);
  } catch (cause) {
    if (errorCode(cause) === 'ENOENT') {
      throw new ZapRunnerError('input_not_found', `取込元ファイルが見つかりません: ${inputPath}`, {
        exitCode: 1,
        cause,
      });
    }
    throw new ZapRunnerError('io_error', `取込元ファイルを読めません: ${messageOf(cause) ?? String(cause)}`, {
      exitCode: 1,
      cause,
    });
  }
  if (isSignalAborted(signal)) throw abortedError(signal);
  const result = ingestZapJsonText(text, { allowlist, normalizeFn });
  let writtenPath: string | null = null;
  if (outputPath !== undefined) {
    const write: WriteFileFn = writeFileFn ?? defaultWriteFileFn;
    const writePath: string = primitiveText(outputPath) ?? '';
    try {
      await write(writePath, `${JSON.stringify(result.report, null, 2)}\n`);
    } catch (cause) {
      throw new ZapRunnerError('output_write_failed', `出力先へ保存できません: ${messageOf(cause) ?? String(cause)}`, {
        exitCode: 1,
        cause,
      });
    }
    writtenPath = writePath;
  }
  return { ...result, writtenPath };
}

export interface ZapMainDeps {
  readonly readFileFn?: ReadFileFn | undefined;
  readonly writeFileFn?: WriteFileFn | undefined;
  readonly execFileFn?: ExecFileFn | undefined;
  readonly stdoutFn?: ((text: string) => void) | undefined;
  readonly stderrFn?: ((text: string) => void) | undefined;
  readonly normalizeFn?: unknown;
  readonly existsFn?: unknown;
  readonly zapShPath?: unknown;
  readonly wrapperPath?: unknown;
  readonly signal?: AbortSignal | null | undefined;
}

/**
 * CLI 本体。終了コードを返す（直接 process.exit しない）。
 * 0=成功 / 2=検証・ゲート・使い方違反 / 1=I/O・未導入などの実行エラー。
 * deps に readFileFn / writeFileFn / execFileFn / stdoutFn / stderrFn / normalizeFn /
 * existsFn / zapShPath / wrapperPath を注入すれば、実ファイル・実バイナリなしで検証できる。
 */
export async function main(argv: unknown = process.argv.slice(2), deps: ZapMainDeps = {}): Promise<number> {
  const stdout: (text: string) => void = deps.stdoutFn ?? ((text: string): boolean => process.stdout.write(text));
  const stderr: (text: string) => void = deps.stderrFn ?? ((text: string): boolean => process.stderr.write(text));
  try {
    const opts = parseArgs(argv);
    if (opts.help) {
      stdout(`${USAGE}\n`);
      return 0;
    }
    if (opts.launchZap) {
      const launched = await launchZapBaseline({
        targetUrl: opts.target,
        outputPath: opts.output,
        allowlist: opts.allowHosts,
        allowLaunch: true,
        zapScript: opts.zapScript,
        zapShPath: deps.zapShPath,
        wrapperPath: deps.wrapperPath,
        existsFn: deps.existsFn,
        execFileFn: deps.execFileFn,
        signal: deps.signal ?? null,
      });
      const ingested = await ingestZapReportFile({
        inputPath: opts.output,
        allowlist: opts.allowHosts,
        normalizeFn: deps.normalizeFn,
        readFileFn: deps.readFileFn,
        writeFileFn: deps.writeFileFn,
        signal: deps.signal ?? null,
      });
      stdout(
        `${JSON.stringify({
          ok: true,
          mode: 'launch',
          command: launched.command,
          hosts: ingested.summary.hosts,
          siteCount: ingested.summary.siteCount,
          alertCount: ingested.summary.alertCount,
        })}\n`,
      );
      return 0;
    }
    const ingested = await ingestZapReportFile({
      inputPath: opts.input,
      outputPath: opts.output,
      allowlist: opts.allowHosts,
      normalizeFn: deps.normalizeFn,
      readFileFn: deps.readFileFn,
      writeFileFn: deps.writeFileFn,
      signal: deps.signal ?? null,
    });
    stdout(
      `${JSON.stringify({
        ok: true,
        mode: 'ingest',
        hosts: ingested.summary.hosts,
        siteCount: ingested.summary.siteCount,
        alertCount: ingested.summary.alertCount,
        writtenPath: ingested.writtenPath,
      })}\n`,
    );
    return 0;
  } catch (cause) {
    if (cause instanceof ZapRunnerError) {
      stderr(`error: ${cause.code}: ${cause.message}\n`);
      return cause.exitCode;
    }
    stderr(`error: ${messageOf(cause) ?? String(cause)}\n`);
    return 1;
  }
}

const entryPointPath: string | undefined = process.argv[1];
const isMain =
  entryPointPath !== undefined &&
  import.meta.url === pathToFileURL(entryPointPath).href;
if (isMain) {
  process.exitCode = await main(process.argv.slice(2));
}
