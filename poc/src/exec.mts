// ツールの起動、処理時間の計測、実行中の通信先（egress）の採取。
// 引数は配列で渡す（シェルを通さない）。子は独自のプロセスグループで起動し、止めるときは
// グループ全体（孫や、親より先に終了して孤児になった子を含む）に信号を送る。
// 通信先は、ツールのプロセス群を lsof で周期的に採った標本であり、網羅の証明ではない（TCP のみ、短い接続は取り逃がす）。
// 権限の降下は、uid/gid の指定（引数、または環境変数 SECURI_TOOL_UID/SECURI_TOOL_GID）が
// ある場合だけ行う（既定は親と同一で現行どおり）。降下できない環境では降下せずに実行し、
// 理由を ToolRun.privilegeDropWarning に残す。降下が適用された実行では親の HOME 等を継承しない。
// network namespace・seccomp・egress の遮断はこの層ではできない（ホスト／コンテナ側の統制）。
//
// node:* は文字列指定子で動的読込し、unknown から最小構造型へ絞る（@types/node 不在のため）。
// top-level await とするのは、runTool が実行子の中で同期的にファイルを開き子を起動するため
// （遅延読込では中断の取りこぼしと未登録 pgid の窓ができる）。installExitHook は従来どおり遅らせる。

// --- node:* 構造型（@types/node 不在のため、最小形だけを持ち、実行時に型述語で絞る） ---

interface WriteStreamLike {
  on(event: 'error', listener: (error: Error) => void): void;
  destroy(): void;
  end(): void;
  readonly writableEnded: boolean;
}

interface TransformLike {
  pipe(destination: WriteStreamLike): WriteStreamLike;
  destroy(): void;
  end(): void;
  readonly writableEnded: boolean;
}

type TransformDoneFn = (error: Error | null, data?: Uint8Array) => void;
type TransformFn = (chunk: Uint8Array, encoding: string, done: TransformDoneFn) => void;
interface TransformOptionsLike {
  transform: TransformFn;
}
type TransformCtor = new (options: TransformOptionsLike) => TransformLike;

interface ReadableLike {
  pipe(destination: TransformLike): TransformLike;
  destroy(): void;
}

interface ChildProcessLike {
  readonly pid: number | undefined;
  readonly stdout: ReadableLike | null;
  readonly stderr: ReadableLike | null;
  on(event: 'exit' | 'close', listener: (code: number | null, signal: string | null) => void): void;
  on(event: 'error', listener: (error: Error) => void): void;
}

interface SpawnOptionsLike {
  readonly cwd?: string | undefined;
  readonly env: Record<string, string>;
  readonly stdio: readonly string[];
  readonly detached: boolean;
  readonly uid?: number | undefined;
  readonly gid?: number | undefined;
}
type SpawnFn = (command: string, args: readonly string[], options: SpawnOptionsLike) => ChildProcessLike;

interface ExecFileOptionsLike {
  readonly timeout: number;
  readonly killSignal: string;
}
interface ExecFileResultLike {
  readonly stdout: string;
  readonly stderr: string;
}
type ExecFileAsyncFn = (file: string, args: readonly string[], options: ExecFileOptionsLike) => Promise<ExecFileResultLike>;
type PromisifyFn = (fn: unknown) => ExecFileAsyncFn;

type CreateWriteStreamFn = (path: string) => WriteStreamLike;
type FinishedFn = (stream: WriteStreamLike) => Promise<void>;

interface ProcessLike {
  readonly env: Record<string, string | undefined>;
  kill(pid: number, signal: string): void;
  on(event: string, listener: () => void): void;
  once(event: string, listener: () => void): void;
  exit(code: number): never;
  // POSIX の身元取得。無い環境（Windows 等）では降下を指定できないため、任意欄にする。
  readonly getuid?: (() => number) | undefined;
  readonly getgid?: (() => number) | undefined;
  readonly geteuid?: (() => number) | undefined;
  readonly getegid?: (() => number) | undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// process は globalThis 経由で受ける（modes.mts の作法）。同期 API からも使えるよう、読込はしない。
function isProcessLike(value: unknown): value is ProcessLike {
  if (!isRecord(value)) return false;
  const env: unknown = value['env'];
  if (!isRecord(env)) return false;
  if (!Object.values(env).every((entry: unknown) => entry === undefined || typeof entry === 'string')) return false;
  return typeof value['kill'] === 'function'
    && typeof value['on'] === 'function'
    && typeof value['once'] === 'function'
    && typeof value['exit'] === 'function';
}

function currentProcess(): ProcessLike {
  const proc: unknown = globalThis.process;
  if (!isProcessLike(proc)) {
    throw new TypeError('process を取得できませんでした');
  }
  return proc;
}

// --- node:* の読込（文字列指定子で動的読込し、unknown から最小型へ絞る） ---

// 取得した値が最小構造型の関数であるかを判定する型述語（modes.mts の isX509CertificateCtor と同形）。
function isSpawnFn(value: unknown): value is SpawnFn {
  return typeof value === 'function';
}

function isPromisifyFn(value: unknown): value is PromisifyFn {
  return typeof value === 'function';
}

function isCreateWriteStreamFn(value: unknown): value is CreateWriteStreamFn {
  return typeof value === 'function';
}

function isTransformCtor(value: unknown): value is TransformCtor {
  return typeof value === 'function';
}

function isFinishedFn(value: unknown): value is FinishedFn {
  return typeof value === 'function';
}

const childProcessSpecifier: string = 'node:child_process';
const childProcessModule: unknown = await import(childProcessSpecifier);
const spawnValue: unknown = isRecord(childProcessModule) ? childProcessModule['spawn'] : undefined;
if (!isSpawnFn(spawnValue)) {
  throw new TypeError('node:child_process の spawn を取得できませんでした');
}
const spawn: SpawnFn = spawnValue;
const execFileRawValue: unknown = isRecord(childProcessModule) ? childProcessModule['execFile'] : undefined;
if (typeof execFileRawValue !== 'function') {
  throw new TypeError('node:child_process の execFile を取得できませんでした');
}
const execFileRaw: unknown = execFileRawValue;

const utilSpecifier: string = 'node:util';
const utilModule: unknown = await import(utilSpecifier);
const promisifyValue: unknown = isRecord(utilModule) ? utilModule['promisify'] : undefined;
if (!isPromisifyFn(promisifyValue)) {
  throw new TypeError('node:util の promisify を取得できませんでした');
}
const promisifyFn: PromisifyFn = promisifyValue;
// 本物の promisify を使う（拒否されたエラーが code / signal / stdout / stderr を持つため。AK251 §2.2）。
const execFileAsync: ExecFileAsyncFn = promisifyFn(execFileRaw);

const fsSpecifier: string = 'node:fs';
const fsModule: unknown = await import(fsSpecifier);
const createWriteStreamValue: unknown = isRecord(fsModule) ? fsModule['createWriteStream'] : undefined;
if (!isCreateWriteStreamFn(createWriteStreamValue)) {
  throw new TypeError('node:fs の createWriteStream を取得できませんでした');
}
const createWriteStream: CreateWriteStreamFn = createWriteStreamValue;

const streamSpecifier: string = 'node:stream';
const streamModule: unknown = await import(streamSpecifier);
const transformValue: unknown = isRecord(streamModule) ? streamModule['Transform'] : undefined;
if (!isTransformCtor(transformValue)) {
  throw new TypeError('node:stream の Transform を取得できませんでした');
}
const Transform: TransformCtor = transformValue;

const streamPromisesSpecifier: string = 'node:stream/promises';
const streamPromisesModule: unknown = await import(streamPromisesSpecifier);
const finishedValue: unknown = isRecord(streamPromisesModule) ? streamPromisesModule['finished'] : undefined;
if (!isFinishedFn(finishedValue)) {
  throw new TypeError('node:stream/promises の finished を取得できませんでした');
}
const finished: FinishedFn = finishedValue;

// SIGTERM を送ってから SIGKILL を送るまでの猶予（既定）。SIGKILL の後にそれでも閉じない場合の上限。
const GRACE_MS = 5000;
const HARD_MS = 2000;
const CAPTURE_TIMEOUT_MS = 2000;
const MAX_TOOL_OUTPUT_BYTES = 8 * 1024 * 1024;
const CHILD_ENV_KEYS = ['PATH', 'HOME', 'TMPDIR', 'TMP', 'TEMP', 'USER', 'LOGNAME', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TZ', 'SSL_CERT_FILE', 'SSL_CERT_DIR'];
// 子の権限が実際に降下した実行では、親の身元・作業場を継承しない（呼び出し側が env で
// 明示した値は常に優先される）。降下しない実行では互換のため従来どおり継承する。
const DROP_ENV_STRIP_KEYS = ['HOME', 'USER', 'LOGNAME', 'TMPDIR', 'TMP', 'TEMP'];
const TOOL_UID_ENV = 'SECURI_TOOL_UID';
const TOOL_GID_ENV = 'SECURI_TOOL_GID';

// 起動中のプロセスグループ（先頭の PID）。親の Node プロセスが終了するとき、まとめて止める。
const liveGroups = new Set<number>();
let exitHookInstalled = false;

// --- 公開型と内部状態型（AK251 §2.1。ToolRun の欄の順序は現行の戻り値と一致させる） ---

export interface ProcessRow {
  pid: number;
  ppid: number;
  pgid: number;
}

export interface EgressSample {
  remote: string;
  samples: number;
  loopback: boolean;
}

export interface SamplingSummary {
  attempts: number;
  failed: number;
  lastError: string | null;
}

export interface RunToolOptions {
  label: string;
  command: string;
  args: readonly string[];
  cwd?: string;
  env?: Readonly<Record<string, string>>;
  timeoutMs: number;
  stdoutFile: string;
  stderrFile: string;
  sampleEveryMs?: number;
  graceMs?: number;
  lsof?: string;
  maxOutputBytes?: number;
  signal?: AbortSignal | null | undefined;
  // 子の起動 uid/gid の指定。未指定なら env（SECURI_TOOL_UID/SECURI_TOOL_GID）、
  // それも無ければ親と同一（現行どおり）。降下できない環境では降下せず警告を残す。
  uid?: number | undefined;
  gid?: number | undefined;
}

export interface ToolRun {
  label: string;
  command: string;
  args: readonly string[];
  startedAt: string;
  exitCode: number | null;
  signal: string | null;
  timedOut: boolean;
  forced: boolean;
  aborted: boolean;
  durationMs: number;
  egress: EgressSample[];
  sampling: SamplingSummary;
  killError: string | null;
  streamError: string | null;
  outputTruncated: boolean;
  // uid/gid の降下を指定したが降下できなかった理由（指定が無い・降下できた場合は null）。
  // 呼び出し側（modes）が構築する ToolRun を壊さないため任意欄とし、runTool は常に出力する。
  privilegeDropWarning?: string | null;
}

interface RunState {
  rootAlive: boolean;
  exit: { code: number | null; signal: string | null };
  timedOut: boolean;
  forced: boolean;
  aborted: boolean;
  killError: string | null;
  streamError: string | null;
  outputTruncated: boolean;
  stopping: boolean;
  wrapping: boolean;
}

// 絶対パス候補から順に実行し、ENOENT のときだけ次の候補を試す（PATH裸名への依存を避ける。T-016統合分）。
async function execFileFirstAvailable(commands: readonly string[], args: readonly string[], options: ExecFileOptionsLike): Promise<ExecFileResultLike> {
  let lastError: unknown;
  for (const command of commands) {
    try {
      return await execFileAsync(command, args, options);
    } catch (error: unknown) {
      lastError = error;
      const rec: Record<string, unknown> = errorRecord(error);
      const message: unknown = rec['message'];
      if (rec['code'] === 'ENOENT' || (typeof message === 'string' && message.includes('ENOENT'))) continue;
      throw error;
    }
  }
  throw lastError;
}

// ps の 1 回の読み取り。PID・親 PID・プロセスグループ ID の表を返す。
async function processTable(): Promise<ProcessRow[]> {
  const { stdout } = await execFileFirstAvailable(['/bin/ps', '/usr/bin/ps', 'ps'], ['-axo', 'pid=,ppid=,pgid='], {
    timeout: CAPTURE_TIMEOUT_MS,
    killSignal: 'SIGKILL',
  });
  const rows: ProcessRow[] = [];
  for (const line of stdout.split('\n')) {
    const [pid, ppid, pgid] = line.trim().split(/\s+/).map(Number);
    if (pid !== undefined && ppid !== undefined && pgid !== undefined && Number.isFinite(pid) && Number.isFinite(ppid) && Number.isFinite(pgid)) rows.push({ pid, ppid, pgid });
  }
  return rows;
}

// 親 PID → 子の PID 一覧。
function childrenOf(rows: readonly ProcessRow[]): Map<number, number[]> {
  const children = new Map<number, number[]>();
  for (const row of rows) children.set(row.ppid, [...(children.get(row.ppid) ?? []), row.pid]);
  return children;
}

// 1 回の実行に属する PID を選ぶ。プロセスグループ pgid のメンバーと、根（pgid）が生きている間はその子孫。
// 根が終了している場合は子孫をたどらない（終了した PID は再利用されうるため）。
export function selectRunPids(rows: readonly ProcessRow[], { pgid, rootAlive }: { pgid: number | undefined; rootAlive: boolean }): number[] {
  // 起動に失敗して pid が無い（非整数）ときは、何も選ばない（R2-3）。
  if (pgid === undefined || !Number.isInteger(pgid)) return [];
  const pids = new Set(rows.filter((row) => row.pgid === pgid).map((row) => row.pid));
  if (rootAlive) {
    const children = childrenOf(rows);
    const queue: number[] = [pgid];
    pids.add(pgid);
    for (let i = 0; i < queue.length; i += 1) {
      const current = queue[i];
      if (current === undefined) continue;
      for (const child of children.get(current) ?? []) {
        pids.add(child);
        queue.push(child);
      }
    }
  }
  return [...pids];
}

// rootPid とその子孫の PID を列挙する（rootPid を含む）。
export async function descendantPids(rootPid: number): Promise<number[]> {
  const children = childrenOf(await processTable());
  const found: number[] = [rootPid];
  for (let i = 0; i < found.length; i += 1) {
    const current = found[i];
    if (current === undefined) continue;
    for (const child of children.get(current) ?? []) found.push(child);
  }
  return found;
}

// プロセスグループ全体に信号を送る。既に全員終了していれば false を返す（何もしない）。
function signalGroup(pgid: number, signal: string): boolean {
  try {
    currentProcess().kill(-pgid, signal);
    return true;
  } catch {
    return false;
  }
}

// 起動中の全グループを SIGKILL で止める。中断の処理（diagnose.mjs）は、ロックを解放する前に呼ぶ（R1-2）。
export function killAllGroups(): void {
  for (const pgid of liveGroups) signalGroup(pgid, 'SIGKILL');
}

function installExitHook(): void {
  if (exitHookInstalled) return;
  exitHookInstalled = true;
  const proc = currentProcess();
  // exit の中では非同期の処理ができないため、同期的に止める。
  // diagnose.mjs の SIGINT・SIGTERM の処理も process.exit を呼ぶので、ここに届く。
  proc.on('exit', killAllGroups);
  // 子は独自のグループで起動するため、端末の Ctrl-C は子に届かない。
  // SIGINT・SIGTERM の処理を持たない呼び出し元でも子が残らないよう、ここで止めてから終了する（A7：残存リスク）。
  for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]] as const) {
    proc.once(signal, () => {
      killAllGroups();
      proc.exit(code);
    });
  }
}

// lsof の出力から、確立済み接続の遠端（remote）を取り出す。ヘッダの有無にかかわらず、接続行だけを読む。
// ESTABLISHED 以外（SYN_SENT・CLOSE_WAIT など）と、遠端の無い行（待ち受け）は含めない。
export function parseEstablished(text: string): string[] {
  const remotes: string[] = [];
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (line === '' || line.startsWith('COMMAND')) continue;
    const m = /->(\S+)\s+\(ESTABLISHED\)$/.exec(line);
    const remote = m?.[1];
    if (remote !== undefined) remotes.push(remote);
  }
  return remotes;
}

// 遠端が loopback か（lsof -n の数値表記）。127.0.0.0/8、[::1]、IPv4 射影の 127.0.0.1、localhost を内側とみなす。
export function isLoopback(remote: string): boolean {
  return /^(127\.\d{1,3}\.\d{1,3}\.\d{1,3}(:|$)|\[::1\](:|$)|\[::ffff:127\.\d{1,3}\.\d{1,3}\.\d{1,3}\](:|$)|localhost(:|$))/.test(remote);
}

// 拒否されたエラーをレコードとして読む（code / signal / stdout / stderr / message は実行時に絞る。AK251 §2.2）。
function errorRecord(error: unknown): Record<string, unknown> {
  return isRecord(error) ? error : {};
}

function errorMessage(error: unknown): string {
  if (isRecord(error) && typeof error['message'] === 'string') return error['message'];
  return String(error);
}

// 中断信号の受け口（aborted・addEventListener・removeEventListener）を持つかを構造で検査する。
// instanceof ではない（web-abort.mts の assertSignalLike と同形）。JS 呼び出し側の素のオブジェクトも受けるため、
// 型述語は検証の入口にだけ使い、以降は元の signal 変数で呼ぶ（実行時は同じメソッド呼出しになる）。
function isSignalLike(value: unknown): value is AbortSignal {
  if (value == null || typeof value !== 'object') return false;
  return typeof Reflect.get(value, 'aborted') === 'boolean'
    && typeof Reflect.get(value, 'addEventListener') === 'function'
    && typeof Reflect.get(value, 'removeEventListener') === 'function';
}

// 指定した PID 群の確立済み接続を lsof で採る。該当なし（終了コード 1・標準エラーなし）は空配列。
// 採取の失敗（lsof が無い、引数の誤り、権限など）は例外にし、「通信なし」と混同させない。
export async function sampleEstablished(pids: readonly number[], { lsof = 'lsof' }: { lsof?: string } = {}): Promise<string[]> {
  if (pids.length === 0) return [];
  try {
    const { stdout } = await execFileFirstAvailable(lsof === 'lsof' ? ['/usr/sbin/lsof', '/usr/bin/lsof', '/bin/lsof', 'lsof'] : [lsof], ['-nP', '-a', '-i', 'TCP', '-sTCP:ESTABLISHED', '-p', pids.join(',')], {
      timeout: CAPTURE_TIMEOUT_MS,
      killSignal: 'SIGKILL',
    });
    return parseEstablished(stdout);
  } catch (error: unknown) {
    const rec: Record<string, unknown> = errorRecord(error);
    const stderrValue: unknown = rec['stderr'];
    const stderrText: string = (typeof stderrValue === 'string' ? stderrValue : '').trim();
    if (rec['code'] === 1 && stderrText === '') {
      const stdout: unknown = rec['stdout'];
      return parseEstablished(typeof stdout === 'string' ? stdout : '');
    }
    const detail: string = stderrText.split('\n')[0] ?? '';
    // 採取がタイムアウト等で信号により終了した場合は code が null になるため、信号名を出して原因が分かるようにする。
    const code: unknown = rec['code'];
    const label: string = typeof code === 'string' || typeof code === 'number'
      ? String(code)
      : typeof rec['signal'] === 'string' ? rec['signal'] : 'error';
    throw new Error(`lsof の採取に失敗しました（${label}）${detail ? `: ${detail}` : ''}`);
  }
}

// 身元取得関数から妥当な id を読む。無い／不正な環境では undefined（降下不可として扱う）。
function currentId(getter: (() => number) | undefined): number | undefined {
  if (typeof getter !== 'function') return undefined;
  try {
    const value: number = getter();
    return Number.isSafeInteger(value) && value >= 0 ? value : undefined;
  } catch {
    return undefined;
  }
}

// 引数で明示された uid/gid の形を検査する（不正値は起動前に落とす）。
function validateToolIdOption(value: number | undefined, name: string, label: string): void {
  if (value !== undefined && (!Number.isSafeInteger(value) || value < 0)) {
    throw new TypeError(`${name} は0以上の整数で指定してください（${label}）`);
  }
}

// 環境変数の身元指定を読む。不正値は警告にし、降下しない（実行自体は止めない）。
function parseToolIdEnv(raw: string | undefined, envName: string, warnings: string[]): number | undefined {
  if (raw === undefined) return undefined;
  const trimmed: string = raw.trim();
  const value: number = /^\d+$/.test(trimmed) ? Number(trimmed) : Number.NaN;
  if (!Number.isSafeInteger(value)) {
    warnings.push(`${envName} の値が不正なため、子の権限を降下しません`);
    return undefined;
  }
  return value;
}

interface PrivilegeResolution {
  readonly uid: number | undefined;
  readonly gid: number | undefined;
  readonly applyUid: boolean;
  readonly applyGid: boolean;
  readonly stripInheritedEnv: boolean;
  readonly warning: string | null;
}

// 降下の適用可否を定める。実効 id と同じ指定は no-op（警告なし）。別の id への降下は
// 親が root のときだけ適用し、それ以外は警告を残して親の身元のまま起動する。
function resolvePrivilegeDrop(
  proc: ProcessLike,
  target: { readonly uid: number | undefined; readonly gid: number | undefined },
): PrivilegeResolution {
  const warnings: string[] = [];
  const uid: number | undefined = target.uid !== undefined ? target.uid : parseToolIdEnv(proc.env[TOOL_UID_ENV], TOOL_UID_ENV, warnings);
  const gid: number | undefined = target.gid !== undefined ? target.gid : parseToolIdEnv(proc.env[TOOL_GID_ENV], TOOL_GID_ENV, warnings);
  const euid: number | undefined = currentId(proc.geteuid);
  const decide = (value: number | undefined, effective: number | undefined, name: string): boolean => {
    if (value === undefined) return false;
    if (effective === undefined) {
      warnings.push(`この環境では ${name} を取得できないため、指定された ${name} に降下しません`);
      return false;
    }
    if (value === effective) return false;
    if (euid === 0) return true;
    warnings.push(`非 root のため、子の ${name} を降下できません（指定は無効化されます）`);
    return false;
  };
  const applyUid: boolean = decide(uid, euid, 'uid');
  const applyGid: boolean = decide(gid, currentId(proc.getegid), 'gid');
  return {
    uid,
    gid,
    applyUid,
    applyGid,
    stripInheritedEnv: applyUid || applyGid,
    warning: warnings.length === 0 ? null : warnings.join('; '),
  };
}

// コマンドを実行し、処理時間・終了コード・通信先（標本）を返す。
// timeoutMs を超えたら、プロセスグループ全体に SIGTERM を送り、graceMs のあと SIGKILL を送る。
// それでも出力が閉じなければ、出力を閉じて forced: true で返す。出力ファイルの書き込みが終わってから返す。
// signal を渡すと、投入時に既に中断されていれば子を起動せず aborted: true で返し、
// 実行中に中断されたらタイムアウトと同じ停止手順で子を止める（timedOut は落とさず aborted のみで区別する）。
export async function runTool({
  label,
  command,
  args,
  cwd,
  env = {},
  timeoutMs,
  stdoutFile,
  stderrFile,
  sampleEveryMs = 1000,
  graceMs = GRACE_MS,
  lsof = 'lsof',
  maxOutputBytes = MAX_TOOL_OUTPUT_BYTES,
  signal,
  uid,
  gid,
}: RunToolOptions): Promise<ToolRun> {
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new TypeError(`timeoutMs は正の数で指定してください（${label}）`);
  }
  // 猶予と採取間隔も、起動の前に検査する（0 は猶予なしや高頻度の採取になるため。R2-2）。
  if (!Number.isFinite(graceMs) || graceMs <= 0 || !Number.isFinite(sampleEveryMs) || sampleEveryMs <= 0) {
    throw new TypeError(`graceMs と sampleEveryMs は正の数で指定してください（${label}）`);
  }
  if (!Number.isSafeInteger(maxOutputBytes) || maxOutputBytes < 1) {
    throw new TypeError(`maxOutputBytes は正の整数で指定してください（${label}）`);
  }
  validateToolIdOption(uid, 'uid', label);
  validateToolIdOption(gid, 'gid', label);
  // 構造検査は isSignalLike に寄せる（現行のインライン検査と同形。型の上では AbortSignal でも、実行時は素の受け口も通す）。
  if (signal != null && !isSignalLike(signal)) {
    throw new TypeError(`signal は AbortSignal を指定してください（${label}）`);
  }
  // 投入時点で既に中断されていれば、子も出力ファイルも作らずに中断として返す。
  // abort イベントは再発火しないため、リスナーだけではこの場合を拾えない（a13 C2）。
  if (signal?.aborted === true) {
    return {
      label,
      command,
      args,
      startedAt: new Date().toISOString(),
      exitCode: null,
      signal: null,
      timedOut: false,
      forced: false,
      aborted: true,
      durationMs: 0,
      egress: [],
      sampling: { attempts: 0, failed: 0, lastError: null },
      killError: null,
      streamError: null,
      outputTruncated: false,
      // 子を起動していないため降下も試みていない（警告は立てない）。
      privilegeDropWarning: null,
    };
  }
  const proc: ProcessLike = currentProcess();
  const privilege: PrivilegeResolution = resolvePrivilegeDrop(proc, { uid, gid });
  const inherited: Record<string, string> = {};
  for (const key of CHILD_ENV_KEYS) {
    const value: string | undefined = proc.env[key];
    if (value !== undefined) inherited[key] = value;
  }
  // 降下が適用された実行では、親の HOME・身元名・作業場を子に渡さない（必要なら呼び出し側が env で明示する）。
  if (privilege.stripInheritedEnv) {
    for (const key of DROP_ENV_STRIP_KEYS) Reflect.deleteProperty(inherited, key);
  }
  return new Promise<ToolRun>((resolve, reject) => {
    const startedAt: string = new Date().toISOString();
    const started: number = performance.now();
    // 出力ファイルを先に開く。開けずに例外になったとき、子を起動してしまわないため（R2-1）。
    const outStream: WriteStreamLike = createWriteStream(stdoutFile);
    const errStream: WriteStreamLike = createWriteStream(stderrFile);
    let child: ChildProcessLike;
    try {
      child = spawn(command, args, {
        cwd,
        env: { ...inherited, ...env },
        // 適用できると判定した降下だけを渡す（未指定／不可の場合は親の身元のまま＝現行どおり）。
        ...(privilege.applyUid && privilege.uid !== undefined ? { uid: privilege.uid } : {}),
        ...(privilege.applyGid && privilege.gid !== undefined ? { gid: privilege.gid } : {}),
        stdio: ['ignore', 'pipe', 'pipe'],
        // 子を新しいプロセスグループの先頭にする。孫や孤児を、グループ単位で止めるため。
        detached: true,
      });
    } catch (error: unknown) {
      // spawn の同期例外では、開いただけの出力ストリームを残さない（子は起動していない）。
      outStream.on('error', () => undefined);
      errStream.on('error', () => undefined);
      outStream.destroy();
      errStream.destroy();
      throw error;
    }
    const pgid: number | undefined = child.pid;
    if (pgid !== undefined && Number.isInteger(pgid)) {
      liveGroups.add(pgid);
      installExitHook();
    }

    const state: RunState = {
      rootAlive: true,
      exit: { code: null, signal: null },
      timedOut: false,
      forced: false,
      aborted: false,
      killError: null,
      streamError: null,
      outputTruncated: false,
      stopping: false,
      wrapping: false,
    };
    // 出力ファイルを開けない等の失敗で、プロセス全体が落ちないようにする。失敗は結果に残す。
    const onStreamError = (error: Error): void => {
      state.streamError = error.message;
      beginStop();
    };
    let remainingBytes: number = maxOutputBytes;
    const capOutput = (): TransformLike => new Transform({
      transform(chunk, _encoding, done) {
        const kept: number = Math.min(chunk.length, remainingBytes);
        remainingBytes -= kept;
        if (kept < chunk.length) {
          state.outputTruncated = true;
          beginStop();
        }
        done(null, chunk.subarray(0, kept));
      },
    });
    const outCap: TransformLike = capOutput();
    const errCap: TransformLike = capOutput();
    // stdout / stderr が取れないまま例外になったときの後始末。起動済みの子と開いたストリームを残さない。
    // 停止は通常の作法どおり、グループへ SIGTERM を送り、猶予のあと SIGKILL を送る。
    const cleanupFailedStart = (): void => {
      if (child.stdout !== null) child.stdout.destroy();
      if (child.stderr !== null) child.stderr.destroy();
      outCap.destroy();
      errCap.destroy();
      outStream.destroy();
      errStream.destroy();
      // 拒否した実行の子の 'error' はここで握る（リスナーが無いとプロセス全体へ伝播する）。
      child.on('error', () => undefined);
      if (pgid !== undefined && Number.isInteger(pgid)) {
        const livePgid: number = pgid;
        signalGroup(livePgid, 'SIGTERM');
        const killTimer: ReturnType<typeof setTimeout> = setTimeout(() => {
          signalGroup(livePgid, 'SIGKILL');
          liveGroups.delete(livePgid);
        }, graceMs);
        child.on('close', () => {
          clearTimeout(killTimer);
          liveGroups.delete(livePgid);
        });
      }
    };
    const stdoutCandidate: ReadableLike | null = child.stdout;
    if (stdoutCandidate === null) {
      cleanupFailedStart();
      throw new TypeError('子プロセスの stdout を取得できませんでした');
    }
    const childStdout: ReadableLike = stdoutCandidate;
    childStdout.pipe(outCap).pipe(outStream);
    const stderrCandidate: ReadableLike | null = child.stderr;
    if (stderrCandidate === null) {
      cleanupFailedStart();
      throw new TypeError('子プロセスの stderr を取得できませんでした');
    }
    const childStderr: ReadableLike = stderrCandidate;
    childStderr.pipe(errCap).pipe(errStream);
    // ストリームの失敗通知は配管が済んでから付ける（同じ同期実行内なので取りこぼさない）。
    // 起動失敗の後始末でストリームを destroy するときに、未初期化の停止手順へ触れないため。
    outStream.on('error', onStreamError);
    errStream.on('error', onStreamError);

    const seen = new Map<string, number>();
    const sampling: SamplingSummary = { attempts: 0, failed: 0, lastError: null };
    let pendingSample: Promise<void> | null = null;
    const timers: {
      sampler: ReturnType<typeof setInterval> | undefined;
      timeout: ReturnType<typeof setTimeout> | undefined;
      grace: ReturnType<typeof setTimeout> | undefined;
      hard: ReturnType<typeof setTimeout> | undefined;
    } = { sampler: undefined, timeout: undefined, grace: undefined, hard: undefined };
    const clearTimers = (): void => {
      clearInterval(timers.sampler);
      clearTimeout(timers.timeout);
      clearTimeout(timers.grace);
      clearTimeout(timers.hard);
    };

    // 採取は一度に一回だけ。採取の失敗は数えて残す（「通信なし」と区別するため）。
    const sampleOnce = async (): Promise<void> => {
      sampling.attempts += 1;
      try {
        const pids: number[] = selectRunPids(await processTable(), { pgid, rootAlive: state.rootAlive });
        if (pids.length === 0) {
          // 採取を始める前に実行が終わった場合は観測として数えない。
          sampling.attempts -= 1;
          return;
        }
        for (const remote of await sampleEstablished(pids, { lsof })) {
          seen.set(remote, (seen.get(remote) ?? 0) + 1);
        }
      } catch (error: unknown) {
        sampling.failed += 1;
        sampling.lastError = errorMessage(error);
      }
    };

    // 1 件の kill が失敗しても、残りへの送信を続ける。グループへの送信は、ps が使えなくても行う。
    const signalRun = async (signal: string): Promise<void> => {
      if (pgid !== undefined) signalGroup(pgid, signal);
      try {
        const rows: ProcessRow[] = await processTable();
        for (const pid of selectRunPids(rows, { pgid, rootAlive: state.rootAlive })) {
          try {
            proc.kill(pid, signal);
          } catch (error: unknown) {
            // 既に終了している（ESRCH）は正常。それ以外（EPERM など）は記録し、残りへの送信は続ける（R2-4）。
            const rec: Record<string, unknown> = errorRecord(error);
            if (rec['code'] !== 'ESRCH') {
              const code: unknown = rec['code'];
              const codeText: string = typeof code === 'string' || typeof code === 'number' ? String(code) : 'error';
              state.killError = `${codeText}（pid ${String(pid)}）`;
            }
          }
        }
      } catch (error: unknown) {
        state.killError = errorMessage(error);
      }
    };

    const wrapUp = (error?: Error): void => {
      if (state.wrapping) return;
      state.wrapping = true;
      clearTimers();
      // 同じ信号を次の実行でも使うため、完了・失敗によらずリスナーを必ず解除する（a13 C2）。
      if (signal) signal.removeEventListener('abort', onAbort);
      if (pgid !== undefined) liveGroups.delete(pgid);
      if (error) {
        outCap.destroy();
        errCap.destroy();
        outStream.destroy();
        errStream.destroy();
        reject(error);
        return;
      }
      if (state.forced) {
        if (!outCap.writableEnded) outCap.end();
        if (!errCap.writableEnded) errCap.end();
      }
      const durationMs: number = Math.round(performance.now() - started);
      Promise.allSettled([finished(outStream), finished(errStream), pendingSample]).then((results) => {
        // finished の拒否は握り潰さず streamError に立てる。allSettled 自体は拒否されないため、
        // 拒否ハンドラでは伝播できず、ログ未完了のまま正常解決してしまう。
        for (const result of results.slice(0, 2)) {
          if (result.status === 'rejected' && state.streamError === null) {
            state.streamError = errorMessage(result.reason);
          }
        }
        resolve({
          label,
          command,
          args,
          startedAt,
          exitCode: state.exit.code,
          signal: state.exit.signal,
          timedOut: state.timedOut,
          forced: state.forced,
          aborted: state.aborted,
          durationMs,
          egress: [...seen.entries()].map(([remote, samples]) => ({ remote, samples, loopback: isLoopback(remote) })),
          sampling: { ...sampling },
          killError: state.killError,
          streamError: state.streamError,
          outputTruncated: state.outputTruncated,
          privilegeDropWarning: privilege.warning,
        });
      }).catch((error: unknown) => {
        reject(error instanceof Error ? error : new Error(errorMessage(error)));
      });
    };

    timers.sampler = setInterval(() => {
      if (pendingSample) return;
      pendingSample = sampleOnce().finally(() => {
        pendingSample = null;
      });
    }, sampleEveryMs);
    // 外部中断はタイムアウトと区別して aborted のみを立て、停止手順は共通の beginStop に委ねる。
    function onAbort(): void {
      state.aborted = true;
      beginStop();
    }
    function beginStop(): void {
      if (state.stopping || state.wrapping) return;
      state.stopping = true;
      clearTimeout(timers.timeout);
      signalRun('SIGTERM').catch((error: unknown) => {
        state.killError = errorMessage(error);
      });
      timers.grace = setTimeout(() => {
        signalRun('SIGKILL').catch((error: unknown) => {
          state.killError = errorMessage(error);
        });
        timers.hard = setTimeout(() => {
          // SIGKILL のあとも閉じない（グループの外へ出た子が出力を握っている等）。出力を閉じて返す。
          state.forced = true;
          childStdout.destroy();
          childStderr.destroy();
          wrapUp();
        }, HARD_MS);
      }, graceMs);
    }
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    timers.timeout = setTimeout(() => {
      state.timedOut = true;
      beginStop();
    }, timeoutMs);

    child.on('exit', (code, signal) => {
      state.rootAlive = false;
      state.exit = { code, signal };
    });
    child.on('error', (error) => {
      wrapUp(error);
    });
    child.on('close', (code, signal) => {
      state.exit = { code: code ?? state.exit.code, signal: signal ?? state.exit.signal };
      wrapUp();
    });
  });
}

