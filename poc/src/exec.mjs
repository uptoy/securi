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
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
// process は globalThis 経由で受ける（modes.mts の作法）。同期 API からも使えるよう、読込はしない。
function isProcessLike(value) {
    if (!isRecord(value))
        return false;
    const env = value['env'];
    if (!isRecord(env))
        return false;
    if (!Object.values(env).every((entry) => entry === undefined || typeof entry === 'string'))
        return false;
    return typeof value['kill'] === 'function'
        && typeof value['on'] === 'function'
        && typeof value['once'] === 'function'
        && typeof value['exit'] === 'function';
}
function currentProcess() {
    const proc = globalThis.process;
    if (!isProcessLike(proc)) {
        throw new TypeError('process を取得できませんでした');
    }
    return proc;
}
// --- node:* の読込（文字列指定子で動的読込し、unknown から最小型へ絞る） ---
// 取得した値が最小構造型の関数であるかを判定する型述語（modes.mts の isX509CertificateCtor と同形）。
function isSpawnFn(value) {
    return typeof value === 'function';
}
function isPromisifyFn(value) {
    return typeof value === 'function';
}
function isCreateWriteStreamFn(value) {
    return typeof value === 'function';
}
function isTransformCtor(value) {
    return typeof value === 'function';
}
function isFinishedFn(value) {
    return typeof value === 'function';
}
const childProcessSpecifier = 'node:child_process';
const childProcessModule = await import(childProcessSpecifier);
const spawnValue = isRecord(childProcessModule) ? childProcessModule['spawn'] : undefined;
if (!isSpawnFn(spawnValue)) {
    throw new TypeError('node:child_process の spawn を取得できませんでした');
}
const spawn = spawnValue;
const execFileRawValue = isRecord(childProcessModule) ? childProcessModule['execFile'] : undefined;
if (typeof execFileRawValue !== 'function') {
    throw new TypeError('node:child_process の execFile を取得できませんでした');
}
const execFileRaw = execFileRawValue;
const utilSpecifier = 'node:util';
const utilModule = await import(utilSpecifier);
const promisifyValue = isRecord(utilModule) ? utilModule['promisify'] : undefined;
if (!isPromisifyFn(promisifyValue)) {
    throw new TypeError('node:util の promisify を取得できませんでした');
}
const promisifyFn = promisifyValue;
// 本物の promisify を使う（拒否されたエラーが code / signal / stdout / stderr を持つため。AK251 §2.2）。
const execFileAsync = promisifyFn(execFileRaw);
const fsSpecifier = 'node:fs';
const fsModule = await import(fsSpecifier);
const createWriteStreamValue = isRecord(fsModule) ? fsModule['createWriteStream'] : undefined;
if (!isCreateWriteStreamFn(createWriteStreamValue)) {
    throw new TypeError('node:fs の createWriteStream を取得できませんでした');
}
const createWriteStream = createWriteStreamValue;
const streamSpecifier = 'node:stream';
const streamModule = await import(streamSpecifier);
const transformValue = isRecord(streamModule) ? streamModule['Transform'] : undefined;
if (!isTransformCtor(transformValue)) {
    throw new TypeError('node:stream の Transform を取得できませんでした');
}
const Transform = transformValue;
const streamPromisesSpecifier = 'node:stream/promises';
const streamPromisesModule = await import(streamPromisesSpecifier);
const finishedValue = isRecord(streamPromisesModule) ? streamPromisesModule['finished'] : undefined;
if (!isFinishedFn(finishedValue)) {
    throw new TypeError('node:stream/promises の finished を取得できませんでした');
}
const finished = finishedValue;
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
const liveGroups = new Set();
let exitHookInstalled = false;
// 絶対パス候補から順に実行し、ENOENT のときだけ次の候補を試す（PATH裸名への依存を避ける。T-016統合分）。
async function execFileFirstAvailable(commands, args, options) {
    let lastError;
    for (const command of commands) {
        try {
            return await execFileAsync(command, args, options);
        }
        catch (error) {
            lastError = error;
            const rec = errorRecord(error);
            const message = rec['message'];
            if (rec['code'] === 'ENOENT' || (typeof message === 'string' && message.includes('ENOENT')))
                continue;
            throw error;
        }
    }
    throw lastError;
}
// ps の 1 回の読み取り。PID・親 PID・プロセスグループ ID の表を返す。
async function processTable() {
    const { stdout } = await execFileFirstAvailable(['/bin/ps', '/usr/bin/ps', 'ps'], ['-axo', 'pid=,ppid=,pgid='], {
        timeout: CAPTURE_TIMEOUT_MS,
        killSignal: 'SIGKILL',
    });
    const rows = [];
    for (const line of stdout.split('\n')) {
        const [pid, ppid, pgid] = line.trim().split(/\s+/).map(Number);
        if (pid !== undefined && ppid !== undefined && pgid !== undefined && Number.isFinite(pid) && Number.isFinite(ppid) && Number.isFinite(pgid))
            rows.push({ pid, ppid, pgid });
    }
    return rows;
}
// 親 PID → 子の PID 一覧。
function childrenOf(rows) {
    const children = new Map();
    for (const row of rows)
        children.set(row.ppid, [...(children.get(row.ppid) ?? []), row.pid]);
    return children;
}
// 1 回の実行に属する PID を選ぶ。プロセスグループ pgid のメンバーと、根（pgid）が生きている間はその子孫。
// 根が終了している場合は子孫をたどらない（終了した PID は再利用されうるため）。
export function selectRunPids(rows, { pgid, rootAlive }) {
    // 起動に失敗して pid が無い（非整数）ときは、何も選ばない（R2-3）。
    if (pgid === undefined || !Number.isInteger(pgid))
        return [];
    const pids = new Set(rows.filter((row) => row.pgid === pgid).map((row) => row.pid));
    if (rootAlive) {
        const children = childrenOf(rows);
        const queue = [pgid];
        pids.add(pgid);
        for (let i = 0; i < queue.length; i += 1) {
            const current = queue[i];
            if (current === undefined)
                continue;
            for (const child of children.get(current) ?? []) {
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
        const current = found[i];
        if (current === undefined)
            continue;
        for (const child of children.get(current) ?? [])
            found.push(child);
    }
    return found;
}
// プロセスグループ全体に信号を送る。既に全員終了していれば false を返す（何もしない）。
function signalGroup(pgid, signal) {
    try {
        currentProcess().kill(-pgid, signal);
        return true;
    }
    catch {
        return false;
    }
}
// 起動中の全グループを SIGKILL で止める。中断の処理（diagnose.mjs）は、ロックを解放する前に呼ぶ（R1-2）。
export function killAllGroups() {
    for (const pgid of liveGroups)
        signalGroup(pgid, 'SIGKILL');
}
function installExitHook() {
    if (exitHookInstalled)
        return;
    exitHookInstalled = true;
    const proc = currentProcess();
    // exit の中では非同期の処理ができないため、同期的に止める。
    // diagnose.mjs の SIGINT・SIGTERM の処理も process.exit を呼ぶので、ここに届く。
    proc.on('exit', killAllGroups);
    // 子は独自のグループで起動するため、端末の Ctrl-C は子に届かない。
    // SIGINT・SIGTERM の処理を持たない呼び出し元でも子が残らないよう、ここで止めてから終了する（A7：残存リスク）。
    for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]]) {
        proc.once(signal, () => {
            killAllGroups();
            proc.exit(code);
        });
    }
}
// lsof の出力から、確立済み接続の遠端（remote）を取り出す。ヘッダの有無にかかわらず、接続行だけを読む。
// ESTABLISHED 以外（SYN_SENT・CLOSE_WAIT など）と、遠端の無い行（待ち受け）は含めない。
export function parseEstablished(text) {
    const remotes = [];
    for (const raw of text.split('\n')) {
        const line = raw.trim();
        if (line === '' || line.startsWith('COMMAND'))
            continue;
        const m = /->(\S+)\s+\(ESTABLISHED\)$/.exec(line);
        const remote = m?.[1];
        if (remote !== undefined)
            remotes.push(remote);
    }
    return remotes;
}
// 遠端が loopback か（lsof -n の数値表記）。127.0.0.0/8、[::1]、IPv4 射影の 127.0.0.1、localhost を内側とみなす。
export function isLoopback(remote) {
    return /^(127\.\d{1,3}\.\d{1,3}\.\d{1,3}(:|$)|\[::1\](:|$)|\[::ffff:127\.\d{1,3}\.\d{1,3}\.\d{1,3}\](:|$)|localhost(:|$))/.test(remote);
}
// 拒否されたエラーをレコードとして読む（code / signal / stdout / stderr / message は実行時に絞る。AK251 §2.2）。
function errorRecord(error) {
    return isRecord(error) ? error : {};
}
function errorMessage(error) {
    if (isRecord(error) && typeof error['message'] === 'string')
        return error['message'];
    return String(error);
}
// 中断信号の受け口（aborted・addEventListener・removeEventListener）を持つかを構造で検査する。
// instanceof ではない（web-abort.mts の assertSignalLike と同形）。JS 呼び出し側の素のオブジェクトも受けるため、
// 型述語は検証の入口にだけ使い、以降は元の signal 変数で呼ぶ（実行時は同じメソッド呼出しになる）。
function isSignalLike(value) {
    if (value == null || typeof value !== 'object')
        return false;
    return typeof Reflect.get(value, 'aborted') === 'boolean'
        && typeof Reflect.get(value, 'addEventListener') === 'function'
        && typeof Reflect.get(value, 'removeEventListener') === 'function';
}
// 指定した PID 群の確立済み接続を lsof で採る。該当なし（終了コード 1・標準エラーなし）は空配列。
// 採取の失敗（lsof が無い、引数の誤り、権限など）は例外にし、「通信なし」と混同させない。
export async function sampleEstablished(pids, { lsof = 'lsof' } = {}) {
    if (pids.length === 0)
        return [];
    try {
        const { stdout } = await execFileFirstAvailable(lsof === 'lsof' ? ['/usr/sbin/lsof', '/usr/bin/lsof', '/bin/lsof', 'lsof'] : [lsof], ['-nP', '-a', '-i', 'TCP', '-sTCP:ESTABLISHED', '-p', pids.join(',')], {
            timeout: CAPTURE_TIMEOUT_MS,
            killSignal: 'SIGKILL',
        });
        return parseEstablished(stdout);
    }
    catch (error) {
        const rec = errorRecord(error);
        const stderrValue = rec['stderr'];
        const stderrText = (typeof stderrValue === 'string' ? stderrValue : '').trim();
        if (rec['code'] === 1 && stderrText === '') {
            const stdout = rec['stdout'];
            return parseEstablished(typeof stdout === 'string' ? stdout : '');
        }
        const detail = stderrText.split('\n')[0] ?? '';
        // 採取がタイムアウト等で信号により終了した場合は code が null になるため、信号名を出して原因が分かるようにする。
        const code = rec['code'];
        const label = typeof code === 'string' || typeof code === 'number'
            ? String(code)
            : typeof rec['signal'] === 'string' ? rec['signal'] : 'error';
        throw new Error(`lsof の採取に失敗しました（${label}）${detail ? `: ${detail}` : ''}`);
    }
}
// 身元取得関数から妥当な id を読む。無い／不正な環境では undefined（降下不可として扱う）。
function currentId(getter) {
    if (typeof getter !== 'function')
        return undefined;
    try {
        const value = getter();
        return Number.isSafeInteger(value) && value >= 0 ? value : undefined;
    }
    catch {
        return undefined;
    }
}
// 引数で明示された uid/gid の形を検査する（不正値は起動前に落とす）。
function validateToolIdOption(value, name, label) {
    if (value !== undefined && (!Number.isSafeInteger(value) || value < 0)) {
        throw new TypeError(`${name} は0以上の整数で指定してください（${label}）`);
    }
}
// 環境変数の身元指定を読む。不正値は警告にし、降下しない（実行自体は止めない）。
function parseToolIdEnv(raw, envName, warnings) {
    if (raw === undefined)
        return undefined;
    const trimmed = raw.trim();
    const value = /^\d+$/.test(trimmed) ? Number(trimmed) : Number.NaN;
    if (!Number.isSafeInteger(value)) {
        warnings.push(`${envName} の値が不正なため、子の権限を降下しません`);
        return undefined;
    }
    return value;
}
// 降下の適用可否を定める。実効 id と同じ指定は no-op（警告なし）。別の id への降下は
// 親が root のときだけ適用し、それ以外は警告を残して親の身元のまま起動する。
function resolvePrivilegeDrop(proc, target) {
    const warnings = [];
    const uid = target.uid !== undefined ? target.uid : parseToolIdEnv(proc.env[TOOL_UID_ENV], TOOL_UID_ENV, warnings);
    const gid = target.gid !== undefined ? target.gid : parseToolIdEnv(proc.env[TOOL_GID_ENV], TOOL_GID_ENV, warnings);
    const euid = currentId(proc.geteuid);
    const decide = (value, effective, name) => {
        if (value === undefined)
            return false;
        if (effective === undefined) {
            warnings.push(`この環境では ${name} を取得できないため、指定された ${name} に降下しません`);
            return false;
        }
        if (value === effective)
            return false;
        if (euid === 0)
            return true;
        warnings.push(`非 root のため、子の ${name} を降下できません（指定は無効化されます）`);
        return false;
    };
    const applyUid = decide(uid, euid, 'uid');
    const applyGid = decide(gid, currentId(proc.getegid), 'gid');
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
export async function runTool({ label, command, args, cwd, env = {}, timeoutMs, stdoutFile, stderrFile, sampleEveryMs = 1000, graceMs = GRACE_MS, lsof = 'lsof', maxOutputBytes = MAX_TOOL_OUTPUT_BYTES, signal, uid, gid, }) {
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
    const proc = currentProcess();
    const privilege = resolvePrivilegeDrop(proc, { uid, gid });
    const inherited = {};
    for (const key of CHILD_ENV_KEYS) {
        const value = proc.env[key];
        if (value !== undefined)
            inherited[key] = value;
    }
    // 降下が適用された実行では、親の HOME・身元名・作業場を子に渡さない（必要なら呼び出し側が env で明示する）。
    if (privilege.stripInheritedEnv) {
        for (const key of DROP_ENV_STRIP_KEYS)
            Reflect.deleteProperty(inherited, key);
    }
    return new Promise((resolve, reject) => {
        const startedAt = new Date().toISOString();
        const started = performance.now();
        // 出力ファイルを先に開く。開けずに例外になったとき、子を起動してしまわないため（R2-1）。
        const outStream = createWriteStream(stdoutFile);
        const errStream = createWriteStream(stderrFile);
        let child;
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
        }
        catch (error) {
            // spawn の同期例外では、開いただけの出力ストリームを残さない（子は起動していない）。
            outStream.on('error', () => undefined);
            errStream.on('error', () => undefined);
            outStream.destroy();
            errStream.destroy();
            throw error;
        }
        const pgid = child.pid;
        if (pgid !== undefined && Number.isInteger(pgid)) {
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
        // stdout / stderr が取れないまま例外になったときの後始末。起動済みの子と開いたストリームを残さない。
        // 停止は通常の作法どおり、グループへ SIGTERM を送り、猶予のあと SIGKILL を送る。
        const cleanupFailedStart = () => {
            if (child.stdout !== null)
                child.stdout.destroy();
            if (child.stderr !== null)
                child.stderr.destroy();
            outCap.destroy();
            errCap.destroy();
            outStream.destroy();
            errStream.destroy();
            // 拒否した実行の子の 'error' はここで握る（リスナーが無いとプロセス全体へ伝播する）。
            child.on('error', () => undefined);
            if (pgid !== undefined && Number.isInteger(pgid)) {
                const livePgid = pgid;
                signalGroup(livePgid, 'SIGTERM');
                const killTimer = setTimeout(() => {
                    signalGroup(livePgid, 'SIGKILL');
                    liveGroups.delete(livePgid);
                }, graceMs);
                child.on('close', () => {
                    clearTimeout(killTimer);
                    liveGroups.delete(livePgid);
                });
            }
        };
        const stdoutCandidate = child.stdout;
        if (stdoutCandidate === null) {
            cleanupFailedStart();
            throw new TypeError('子プロセスの stdout を取得できませんでした');
        }
        const childStdout = stdoutCandidate;
        childStdout.pipe(outCap).pipe(outStream);
        const stderrCandidate = child.stderr;
        if (stderrCandidate === null) {
            cleanupFailedStart();
            throw new TypeError('子プロセスの stderr を取得できませんでした');
        }
        const childStderr = stderrCandidate;
        childStderr.pipe(errCap).pipe(errStream);
        // ストリームの失敗通知は配管が済んでから付ける（同じ同期実行内なので取りこぼさない）。
        // 起動失敗の後始末でストリームを destroy するときに、未初期化の停止手順へ触れないため。
        outStream.on('error', onStreamError);
        errStream.on('error', onStreamError);
        const seen = new Map();
        const sampling = { attempts: 0, failed: 0, lastError: null };
        let pendingSample = null;
        const timers = { sampler: undefined, timeout: undefined, grace: undefined, hard: undefined };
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
            }
            catch (error) {
                sampling.failed += 1;
                sampling.lastError = errorMessage(error);
            }
        };
        // 1 件の kill が失敗しても、残りへの送信を続ける。グループへの送信は、ps が使えなくても行う。
        const signalRun = async (signal) => {
            if (pgid !== undefined)
                signalGroup(pgid, signal);
            try {
                const rows = await processTable();
                for (const pid of selectRunPids(rows, { pgid, rootAlive: state.rootAlive })) {
                    try {
                        proc.kill(pid, signal);
                    }
                    catch (error) {
                        // 既に終了している（ESRCH）は正常。それ以外（EPERM など）は記録し、残りへの送信は続ける（R2-4）。
                        const rec = errorRecord(error);
                        if (rec['code'] !== 'ESRCH') {
                            const code = rec['code'];
                            const codeText = typeof code === 'string' || typeof code === 'number' ? String(code) : 'error';
                            state.killError = `${codeText}（pid ${String(pid)}）`;
                        }
                    }
                }
            }
            catch (error) {
                state.killError = errorMessage(error);
            }
        };
        const wrapUp = (error) => {
            if (state.wrapping)
                return;
            state.wrapping = true;
            clearTimers();
            // 同じ信号を次の実行でも使うため、完了・失敗によらずリスナーを必ず解除する（a13 C2）。
            if (signal)
                signal.removeEventListener('abort', onAbort);
            if (pgid !== undefined)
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
                if (!outCap.writableEnded)
                    outCap.end();
                if (!errCap.writableEnded)
                    errCap.end();
            }
            const durationMs = Math.round(performance.now() - started);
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
            }).catch((error) => {
                reject(error instanceof Error ? error : new Error(errorMessage(error)));
            });
        };
        timers.sampler = setInterval(() => {
            if (pendingSample)
                return;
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
            if (state.stopping || state.wrapping)
                return;
            state.stopping = true;
            clearTimeout(timers.timeout);
            signalRun('SIGTERM').catch((error) => {
                state.killError = errorMessage(error);
            });
            timers.grace = setTimeout(() => {
                signalRun('SIGKILL').catch((error) => {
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
        if (signal)
            signal.addEventListener('abort', onAbort, { once: true });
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
