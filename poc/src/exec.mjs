// ツールの起動、処理時間の計測、実行中の通信先（egress）の採取。
// 引数は配列で渡す（シェルを通さない）。子は独自のプロセスグループで起動し、止めるときは
// グループ全体（孫や、親より先に終了して孤児になった子を含む）に信号を送る。
// 通信先は、ツールのプロセス群を lsof で周期的に採った標本であり、網羅の証明ではない（TCP のみ、短い接続は取り逃がす）。
import { spawn, execFile } from 'node:child_process';
import { createWriteStream } from 'node:fs';
import { Transform } from 'node:stream';
import { finished } from 'node:stream/promises';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

// SIGTERM を送ってから SIGKILL を送るまでの猶予（既定）。SIGKILL の後にそれでも閉じない場合の上限。
const GRACE_MS = 5000;
const HARD_MS = 2000;
const CAPTURE_TIMEOUT_MS = 2000;
const MAX_TOOL_OUTPUT_BYTES = 8 * 1024 * 1024;
const CHILD_ENV_KEYS = ['PATH', 'HOME', 'TMPDIR', 'TMP', 'TEMP', 'USER', 'LOGNAME', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TZ', 'SSL_CERT_FILE', 'SSL_CERT_DIR'];

// 起動中のプロセスグループ（先頭の PID）。親の Node プロセスが終了するとき、まとめて止める。
const liveGroups = new Set();
let exitHookInstalled = false;

// ps の 1 回の読み取り。PID・親 PID・プロセスグループ ID の表を返す。
async function processTable() {
  const { stdout } = await execFileAsync('ps', ['-axo', 'pid=,ppid=,pgid='], {
    timeout: CAPTURE_TIMEOUT_MS,
    killSignal: 'SIGKILL',
  });
  const rows = [];
  for (const line of stdout.split('\n')) {
    const [pid, ppid, pgid] = line.trim().split(/\s+/).map(Number);
    if (Number.isFinite(pid) && Number.isFinite(ppid) && Number.isFinite(pgid)) rows.push({ pid, ppid, pgid });
  }
  return rows;
}

// 親 PID → 子の PID 一覧。
function childrenOf(rows) {
  const children = new Map();
  for (const row of rows) children.set(row.ppid, [...(children.get(row.ppid) ?? []), row.pid]);
  return children;
}

// 1 回の実行に属する PID を選ぶ。プロセスグループ pgid のメンバーと、根（pgid）が生きている間はその子孫。
// 根が終了している場合は子孫をたどらない（終了した PID は再利用されうるため）。
export function selectRunPids(rows, { pgid, rootAlive }) {
  // 起動に失敗して pid が無い（非整数）ときは、何も選ばない（R2-3）。
  if (!Number.isInteger(pgid)) return [];
  const pids = new Set(rows.filter((row) => row.pgid === pgid).map((row) => row.pid));
  if (rootAlive) {
    const children = childrenOf(rows);
    const queue = [pgid];
    pids.add(pgid);
    for (let i = 0; i < queue.length; i += 1) {
      for (const child of children.get(queue[i]) ?? []) {
        pids.add(child);
        queue.push(child);
      }
    }
  }
  return [...pids];
}

// rootPid とその子孫の PID を列挙する（rootPid を含む）。
export async function descendantPids(rootPid) {
  const children = childrenOf(await processTable());
  const found = [rootPid];
  for (let i = 0; i < found.length; i += 1) {
    for (const child of children.get(found[i]) ?? []) found.push(child);
  }
  return found;
}

// プロセスグループ全体に信号を送る。既に全員終了していれば false を返す（何もしない）。
function signalGroup(pgid, signal) {
  try {
    process.kill(-pgid, signal);
    return true;
  } catch {
    return false;
  }
}

// 起動中の全グループを SIGKILL で止める。中断の処理（diagnose.mjs）は、ロックを解放する前に呼ぶ（R1-2）。
export function killAllGroups() {
  for (const pgid of liveGroups) signalGroup(pgid, 'SIGKILL');
}

function installExitHook() {
  if (exitHookInstalled) return;
  exitHookInstalled = true;
  // exit の中では非同期の処理ができないため、同期的に止める。
  // diagnose.mjs の SIGINT・SIGTERM の処理も process.exit を呼ぶので、ここに届く。
  process.on('exit', killAllGroups);
  // 子は独自のグループで起動するため、端末の Ctrl-C は子に届かない。
  // SIGINT・SIGTERM の処理を持たない呼び出し元でも子が残らないよう、ここで止めてから終了する（A7：残存リスク）。
  for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]]) {
    process.once(signal, () => {
      killAllGroups();
      process.exit(code);
    });
  }
}

// lsof の出力から、確立済み接続の遠端（remote）を取り出す。ヘッダの有無にかかわらず、接続行だけを読む。
// ESTABLISHED 以外（SYN_SENT・CLOSE_WAIT など）と、遠端の無い行（待ち受け）は含めない。
export function parseEstablished(text) {
  const remotes = [];
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (line === '' || line.startsWith('COMMAND')) continue;
    const m = /->(\S+)\s+\(ESTABLISHED\)$/.exec(line);
    if (m) remotes.push(m[1]);
  }
  return remotes;
}

// 遠端が loopback か（lsof -n の数値表記）。127.0.0.0/8、[::1]、IPv4 射影の 127.0.0.1、localhost を内側とみなす。
export function isLoopback(remote) {
  return /^(127\.\d{1,3}\.\d{1,3}\.\d{1,3}(:|$)|\[::1\](:|$)|\[::ffff:127\.\d{1,3}\.\d{1,3}\.\d{1,3}\](:|$)|localhost(:|$))/.test(remote);
}

// 指定した PID 群の確立済み接続を lsof で採る。該当なし（終了コード 1・標準エラーなし）は空配列。
// 採取の失敗（lsof が無い、引数の誤り、権限など）は例外にし、「通信なし」と混同させない。
export async function sampleEstablished(pids, { lsof = 'lsof' } = {}) {
  if (pids.length === 0) return [];
  try {
    const { stdout } = await execFileAsync(lsof, ['-nP', '-a', '-i', 'TCP', '-sTCP:ESTABLISHED', '-p', pids.join(',')], {
      timeout: CAPTURE_TIMEOUT_MS,
      killSignal: 'SIGKILL',
    });
    return parseEstablished(stdout);
  } catch (error) {
    const stderr = String(error.stderr ?? '').trim();
    if (error.code === 1 && stderr === '') return parseEstablished(error.stdout ?? '');
    const detail = stderr.split('\n')[0];
    // 採取がタイムアウト等で信号により終了した場合は code が null になるため、信号名を出して原因が分かるようにする。
    throw new Error(`lsof の採取に失敗しました（${error.code ?? error.signal ?? 'error'}）${detail ? `: ${detail}` : ''}`);
  }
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
}) {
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
  if (signal != null && (typeof signal !== 'object' || typeof signal.aborted !== 'boolean' || typeof signal.addEventListener !== 'function' || typeof signal.removeEventListener !== 'function')) {
    throw new TypeError(`signal は AbortSignal を指定してください（${label}）`);
  }
  // 投入時点で既に中断されていれば、子も出力ファイルも作らずに中断として返す。
  // abort イベントは再発火しないため、リスナーだけではこの場合を拾えない（a13 C2）。
  if (signal?.aborted) {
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
    };
  }
  const inherited = Object.fromEntries(CHILD_ENV_KEYS.filter(key => process.env[key] !== undefined)
    .map(key => [key, process.env[key]]));
  return new Promise((resolve, reject) => {
    const startedAt = new Date().toISOString();
    const started = performance.now();
    // 出力ファイルを先に開く。開けずに例外になったとき、子を起動してしまわないため（R2-1）。
    const outStream = createWriteStream(stdoutFile);
    const errStream = createWriteStream(stderrFile);
    const child = spawn(command, args, {
      cwd,
      env: { ...inherited, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
      // 子を新しいプロセスグループの先頭にする。孫や孤児を、グループ単位で止めるため。
      detached: true,
    });
    const pgid = child.pid;
    if (Number.isInteger(pgid)) {
      liveGroups.add(pgid);
      installExitHook();
    }

    const state = {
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
    const onStreamError = (error) => {
      state.streamError = error.message;
      beginStop();
    };
    outStream.on('error', onStreamError);
    errStream.on('error', onStreamError);
    let remainingBytes = maxOutputBytes;
    const capOutput = () => new Transform({
      transform(chunk, _encoding, done) {
        const kept = Math.min(chunk.length, remainingBytes);
        remainingBytes -= kept;
        if (kept < chunk.length) {
          state.outputTruncated = true;
          beginStop();
        }
        done(null, chunk.subarray(0, kept));
      },
    });
    const outCap = capOutput();
    const errCap = capOutput();
    child.stdout.pipe(outCap).pipe(outStream);
    child.stderr.pipe(errCap).pipe(errStream);

    const seen = new Map();
    const sampling = { attempts: 0, failed: 0, lastError: null };
    let pendingSample = null;
    const timers = { sampler: null, timeout: null, grace: null, hard: null };
    const clearTimers = () => {
      clearInterval(timers.sampler);
      clearTimeout(timers.timeout);
      clearTimeout(timers.grace);
      clearTimeout(timers.hard);
    };

    // 採取は一度に一回だけ。採取の失敗は数えて残す（「通信なし」と区別するため）。
    const sampleOnce = async () => {
      sampling.attempts += 1;
      try {
        const pids = selectRunPids(await processTable(), { pgid, rootAlive: state.rootAlive });
        if (pids.length === 0) {
          // 採取を始める前に実行が終わった場合は観測として数えない。
          sampling.attempts -= 1;
          return;
        }
        for (const remote of await sampleEstablished(pids, { lsof })) {
          seen.set(remote, (seen.get(remote) ?? 0) + 1);
        }
      } catch (error) {
        sampling.failed += 1;
        sampling.lastError = error.message;
      }
    };

    // 1 件の kill が失敗しても、残りへの送信を続ける。グループへの送信は、ps が使えなくても行う。
    const signalRun = async (signal) => {
      signalGroup(pgid, signal);
      try {
        const rows = await processTable();
        for (const pid of selectRunPids(rows, { pgid, rootAlive: state.rootAlive })) {
          try {
            process.kill(pid, signal);
          } catch (error) {
            // 既に終了している（ESRCH）は正常。それ以外（EPERM など）は記録し、残りへの送信は続ける（R2-4）。
            if (error.code !== 'ESRCH') state.killError = `${error.code ?? 'error'}（pid ${pid}）`;
          }
        }
      } catch (error) {
        state.killError = error.message;
      }
    };

    const wrapUp = (error) => {
      if (state.wrapping) return;
      state.wrapping = true;
      clearTimers();
      // 同じ信号を次の実行でも使うため、完了・失敗によらずリスナーを必ず解除する（a13 C2）。
      if (signal) signal.removeEventListener('abort', onAbort);
      liveGroups.delete(pgid);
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
      const durationMs = Math.round(performance.now() - started);
      Promise.allSettled([finished(outStream), finished(errStream), pendingSample]).then(() => {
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
        });
      });
    };

    timers.sampler = setInterval(() => {
      if (pendingSample) return;
      pendingSample = sampleOnce().finally(() => {
        pendingSample = null;
      });
    }, sampleEveryMs);
    // 外部中断はタイムアウトと区別して aborted のみを立て、停止手順は共通の beginStop に委ねる。
    function onAbort() {
      state.aborted = true;
      beginStop();
    }
    function beginStop() {
      if (state.stopping || state.wrapping) return;
      state.stopping = true;
      clearTimeout(timers.timeout);
      void signalRun('SIGTERM');
      timers.grace = setTimeout(() => {
        void signalRun('SIGKILL');
        timers.hard = setTimeout(() => {
          // SIGKILL のあとも閉じない（グループの外へ出た子が出力を握っている等）。出力を閉じて返す。
          state.forced = true;
          child.stdout.destroy();
          child.stderr.destroy();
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
    child.on('error', (error) => wrapUp(error));
    child.on('close', (code, signal) => {
      state.exit = { code: code ?? state.exit.code, signal: signal ?? state.exit.signal };
      wrapUp();
    });
  });
}
