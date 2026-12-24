import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { getEventListeners, once } from 'node:events';
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { descendantPids, isLoopback, parseEstablished, runTool, sampleEstablished, } from '../src/exec.mjs';
// テストの一時ファイルは out/_a7/test-tmp/ の下に作り、終了時に消す（system の /tmp は使わない）。
const TMP_ROOT = fileURLToPath(new URL('../out/_a7/test-tmp/', import.meta.url));
async function makeTmp(prefix) {
    await mkdir(TMP_ROOT, { recursive: true });
    return mkdtemp(join(TMP_ROOT, prefix));
}
function outFiles(dir) {
    return { stdoutFile: join(dir, 'stdout.txt'), stderrFile: join(dir, 'stderr.txt') };
}
function hasErrorCode(value) {
    return typeof value === 'object' && value !== null && 'code' in value;
}
function isAlive(pid) {
    try {
        process.kill(pid, 0);
        return true;
    }
    catch (error) {
        return hasErrorCode(error) && error.code === 'EPERM';
    }
}
async function waitUntilDead(pid, ms = 4000) {
    const until = Date.now() + ms;
    while (Date.now() < until) {
        if (!isAlive(pid))
            return true;
        await new Promise((resolve) => { setTimeout(() => { resolve(); }, 50); });
    }
    return !isAlive(pid);
}
async function readPidFile(file, ms = 3000) {
    const until = Date.now() + ms;
    while (Date.now() < until) {
        const text = (await readFile(file, 'utf8').catch(() => '')).trim();
        if (text !== '')
            return Number(text);
        await new Promise((resolve) => { setTimeout(() => { resolve(); }, 25); });
    }
    throw new Error(`pid ファイルが書かれませんでした: ${file}`);
}
function killQuietly(pid) {
    if (pid === undefined)
        return;
    try {
        process.kill(pid, 'SIGKILL');
    }
    catch {
        // 既に終了している。
    }
}
function isToolRunPromise(value) {
    return value instanceof Promise;
}
/**
 * 型に合わない options で runTool を呼ぶための境界（timeoutMs 欠落・
 * 不正な signal の実行時検証を固定するテスト専用）。不正な引数は
 * unknown のまま渡し、戻り値が Promise であることだけを確認する。
 */
function runToolWithInvalidOptions(options) {
    const result = Reflect.apply(runTool, undefined, [options]);
    if (!isToolRunPromise(result)) {
        assert.fail('runTool must return a Promise');
    }
    return result;
}
// ---- 解析（lsof の出力）----
test('lsof の出力から遠端（remote）を取り出す', () => {
    const text = [
        'COMMAND PID USER FD TYPE DEVICE SIZE NODE NAME',
        'node 1 user 20u IPv4 0x1 0t0 TCP 127.0.0.1:53234->127.0.0.1:3000 (ESTABLISHED)',
        'curl 2 user 21u IPv4 0x2 0t0 TCP 10.0.0.2:55->203.0.113.5:443 (ESTABLISHED)',
    ].join('\n');
    assert.deepEqual(parseEstablished(text), ['127.0.0.1:3000', '203.0.113.5:443']);
});
test('遠端が無い行や空の出力は空配列', () => {
    assert.deepEqual(parseEstablished(''), []);
    assert.deepEqual(parseEstablished('COMMAND PID\nnode 1 user LISTEN'), []);
});
test('ヘッダの無い出力でも、先頭の接続行を落とさない', () => {
    assert.deepEqual(parseEstablished('node 1 user 20u IPv4 0x1 0t0 TCP 127.0.0.1:1->127.0.0.1:3000 (ESTABLISHED)'), ['127.0.0.1:3000']);
});
test('CRLF の改行と IPv6 の遠端を扱う', () => {
    const text = 'COMMAND PID\r\nnode 1 u 20u IPv6 0x1 0t0 TCP [::1]:5->[::1]:3000 (ESTABLISHED)\r\n';
    assert.deepEqual(parseEstablished(text), ['[::1]:3000']);
});
test('ESTABLISHED 以外の状態（SYN_SENT・CLOSE_WAIT）と待ち受けの行は含めない', () => {
    const text = [
        'COMMAND PID',
        'curl 2 u 21u IPv4 0x2 0t0 TCP 10.0.0.2:55->203.0.113.5:443 (SYN_SENT)',
        'curl 2 u 22u IPv4 0x3 0t0 TCP 10.0.0.2:56->203.0.113.6:443 (CLOSE_WAIT)',
        'node 1 u 23u IPv4 0x4 0t0 TCP *:3000 (LISTEN)',
        'curl 2 u 24u IPv4 0x5 0t0 TCP 10.0.0.2:57->203.0.113.7:443 (ESTABLISHED)',
    ].join('\n');
    assert.deepEqual(parseEstablished(text), ['203.0.113.7:443']);
});
test('loopback の判定：127.0.0.0/8、::1、localhost だけを内側とみなす', () => {
    assert.equal(isLoopback('127.0.0.1:3000'), true);
    assert.equal(isLoopback('[::1]:3000'), true);
    assert.equal(isLoopback('localhost:3000'), true);
    assert.equal(isLoopback('203.0.113.5:443'), false);
    assert.equal(isLoopback('10.0.0.1:443'), false);
});
test('loopback の判定：似た数字の別アドレスは外とみなし、IPv4 射影の 127.0.0.1 は内とみなす', () => {
    assert.equal(isLoopback('127.1.2.3:80'), true);
    assert.equal(isLoopback('[::ffff:127.0.0.1]:3000'), true);
    assert.equal(isLoopback('1270.0.0.1:443'), false);
    assert.equal(isLoopback('[::12]:443'), false);
});
// ---- 採取（lsof）----
test('sampleEstablished: 該当なし（終了コード 1・標準エラーなし）は空配列、採取の失敗は例外にする', { timeout: 10000 }, async (t) => {
    const dir = await makeTmp('lsof-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    const noMatch = join(dir, 'lsof-no-match');
    const broken = join(dir, 'lsof-broken');
    await writeFile(noMatch, '#!/bin/sh\nexit 1\n');
    await writeFile(broken, '#!/bin/sh\necho "lsof: illegal option" >&2\nexit 1\n');
    await chmod(noMatch, 0o755);
    await chmod(broken, 0o755);
    assert.deepEqual(await sampleEstablished([process.pid], { lsof: noMatch }), []);
    await assert.rejects(sampleEstablished([process.pid], { lsof: broken }), /lsof/);
    await assert.rejects(sampleEstablished([process.pid], { lsof: join(dir, 'missing-lsof') }), /lsof/);
});
test('descendantPids: 自分自身と、起動した子の PID を含む', { timeout: 10000 }, async (t) => {
    const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' });
    t.after(() => { killQuietly(child.pid); });
    if (child.pid === undefined) {
        assert.fail('spawned child must have a pid');
    }
    const childPid = child.pid;
    const pids = await descendantPids(process.pid);
    assert.ok(pids.includes(process.pid));
    assert.ok(pids.includes(childPid));
});
// ---- 実行（runTool）----
test('runTool: 終了コードと、出力ファイルの内容（全量）を記録する', { timeout: 10000 }, async (t) => {
    const dir = await makeTmp('exit-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    const big = 'a'.repeat(100_000);
    const run = await runTool({
        label: 'exit3',
        command: 'sh',
        args: ['-c', `printf '%s' '${big}'; exit 3`],
        timeoutMs: 5000,
        ...outFiles(dir),
        sampleEveryMs: 200,
    });
    assert.equal(run.exitCode, 3);
    assert.equal(run.timedOut, false);
    assert.equal((await readFile(join(dir, 'stdout.txt'), 'utf8')).length, 100_000);
});
test('runTool: timeoutMs が無い、または正の数でなければ、起動前に拒否する', { timeout: 10000 }, async (t) => {
    const dir = await makeTmp('validate-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    await assert.rejects(runToolWithInvalidOptions({ label: 'no-timeout', command: 'sh', args: ['-c', 'exit 0'], ...outFiles(dir) }), /timeoutMs/);
    await assert.rejects(runTool({ label: 'zero-timeout', command: 'sh', args: ['-c', 'exit 0'], timeoutMs: 0, ...outFiles(dir) }), /timeoutMs/);
});
test('runTool: 存在しないコマンドは reject し、結果を偽って返さない', { timeout: 10000 }, async (t) => {
    const dir = await makeTmp('missing-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    await assert.rejects(runTool({ label: 'missing', command: join(dir, 'no-such-command'), args: [], timeoutMs: 2000, ...outFiles(dir) }), /ENOENT/);
});
test('runTool: timeoutMs を超えたら子（sleep）を止め、timedOut を true にして早く返す', { timeout: 15000 }, async (t) => {
    const dir = await makeTmp('timeout-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    const started = Date.now();
    const run = await runTool({
        label: 'sleep',
        command: 'sleep',
        args: ['30'],
        timeoutMs: 400,
        ...outFiles(dir),
        sampleEveryMs: 200,
    });
    assert.equal(run.timedOut, true);
    assert.notEqual(run.exitCode, 0);
    assert.ok(Date.now() - started < 8000, `経過 ${String(Date.now() - started)} ms`);
});
test('runTool: タイムアウト時に、起動中の子の子（孫）も止める', { timeout: 15000 }, async (t) => {
    const dir = await makeTmp('tree-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    const pidFile = join(dir, 'pid.txt');
    const run = await runTool({
        label: 'tree',
        command: 'sh',
        args: ['-c', 'sleep 30 & echo $! > "$0"; wait', pidFile],
        // 並列実行時の負荷で子シェルの起動が遅れても PID ファイルを書けるよう、猶予は広めにする。
        timeoutMs: 2000,
        ...outFiles(dir),
        sampleEveryMs: 200,
    });
    const grandchild = await readPidFile(pidFile);
    t.after(() => { killQuietly(grandchild); });
    assert.equal(run.timedOut, true);
    assert.equal(await waitUntilDead(grandchild), true, '孫の sleep が残っている');
});
test('runTool: 親が先に終了し、孫が出力を握ったままでも、タイムアウトで解決して孫を止める', { timeout: 15000 }, async (t) => {
    const dir = await makeTmp('orphan-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    const pidFile = join(dir, 'pid.txt');
    const started = Date.now();
    await runTool({
        label: 'orphan',
        command: 'sh',
        args: ['-c', 'sleep 30 & echo $! > "$0"', pidFile],
        timeoutMs: 800,
        ...outFiles(dir),
        sampleEveryMs: 200,
    });
    const grandchild = await readPidFile(pidFile);
    t.after(() => { killQuietly(grandchild); });
    assert.ok(Date.now() - started < 8000, `解決まで ${String(Date.now() - started)} ms`);
    assert.equal(await waitUntilDead(grandchild), true, '孫の sleep が残っている');
});
test('runTool: 親の Node プロセスが終了したら、起動中の子プロセス群も止める', { timeout: 20000 }, async (t) => {
    const dir = await makeTmp('exithook-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    const pidFile = join(dir, 'pid.txt');
    const execUrl = new URL('../src/exec.mjs', import.meta.url).href;
    const script = join(dir, 'parent.mjs');
    await writeFile(script, [
        `import { runTool } from ${JSON.stringify(execUrl)};`,
        `import { readFileSync } from 'node:fs';`,
        `runTool({ label: 'exit-hook', command: 'sh', args: ['-c', 'sleep 60 & echo $! > "$0"; wait', ${JSON.stringify(pidFile)}],`,
        `  timeoutMs: 60000, stdoutFile: ${JSON.stringify(join(dir, 'o.txt'))}, stderrFile: ${JSON.stringify(join(dir, 'e.txt'))}, sampleEveryMs: 200 });`,
        // 固定の待ち時間では、並列実行時の負荷で親の起動や子の起動が遅れたときに PID ファイルが書かれる前に終了してしまう。
        // 内容が書かれるまで待ってから終了し、exit フックの対象（孫）が確実に存在する状態にする。
        `const deadline = Date.now() + 15000;`,
        'while (Date.now() < deadline) {',
        `  try { if (readFileSync(${JSON.stringify(pidFile)}, 'utf8').trim() !== '') break; } catch {}`,
        '  await new Promise((resolve) => setTimeout(resolve, 25));',
        '}',
        'setTimeout(() => process.exit(0), 100);',
        '',
    ].join('\n'));
    const parent = spawn(process.execPath, [script], { stdio: 'ignore' });
    await once(parent, 'exit');
    const grandchild = await readPidFile(pidFile);
    t.after(() => { killQuietly(grandchild); });
    assert.equal(await waitUntilDead(grandchild), true, '親の終了後も子が残っている');
});
test('runTool: egress の採取に失敗した回数を記録し、空の通信先を「観測なし」と区別できるようにする', { timeout: 15000 }, async (t) => {
    const dir = await makeTmp('sampling-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    const run = await runTool({
        label: 'sampling',
        command: 'sleep',
        args: ['1.3'],
        timeoutMs: 10000,
        ...outFiles(dir),
        sampleEveryMs: 200,
        lsof: join(dir, 'missing-lsof'),
    });
    assert.ok(run.sampling.attempts >= 2, `attempts=${String(run.sampling.attempts)}`);
    assert.equal(run.sampling.failed, run.sampling.attempts);
    const lastError = run.sampling.lastError;
    if (lastError === null) {
        assert.fail('sampling lastError must be present');
    }
    assert.match(lastError, /lsof/);
    assert.deepEqual(run.egress, []);
});
test('runTool: 子の終了時に採取中だった失敗も結果に残す', { timeout: 10000 }, async (t) => {
    const dir = await makeTmp('sampling-in-flight-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    const lsof = join(dir, 'lsof');
    // sleep は採取の上限（2 秒）に対して十分短くする。並列負荷で起き上がりが遅れても上限に当たらないようにする。
    await writeFile(lsof, '#!/bin/sh\n: > "${0%/*}/sample-started"\nsleep 0.25\necho "capture failed" >&2\nexit 2\n');
    await chmod(lsof, 0o700);
    const run = await runTool({
        label: 'sampling-in-flight',
        command: '/bin/sh',
        args: ['-c', 'while [ ! -f ./sample-started ]; do sleep 0.02; done'],
        cwd: dir,
        timeoutMs: 4000,
        ...outFiles(dir),
        sampleEveryMs: 50,
        lsof,
    });
    assert.equal(run.exitCode, 0);
    assert.deepEqual(run.sampling, {
        attempts: 1,
        failed: 1,
        lastError: 'lsof の採取に失敗しました（2）: capture failed',
    });
    assert.deepEqual(run.egress, []);
});
test('runTool: SIGTERM を無視する子は、猶予のあと SIGKILL で止まる（forced は false のまま）', { timeout: 15000 }, async (t) => {
    const dir = await makeTmp('kill9-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    const pidFile = join(dir, 'pid.txt');
    const started = Date.now();
    const run = await runTool({
        label: 'ignores-term',
        command: 'sh',
        args: ['-c', 'trap "" TERM; sleep 30 & echo $! > "$0"; wait', pidFile],
        // 子シェルが trap と PID ファイルの書き込みを終える前に SIGTERM／SIGKILL が届かないよう、猶予は広めにする。
        timeoutMs: 2000,
        graceMs: 1000,
        ...outFiles(dir),
        sampleEveryMs: 200,
    });
    const grandchild = await readPidFile(pidFile);
    t.after(() => { killQuietly(grandchild); });
    assert.equal(run.timedOut, true);
    assert.equal(run.forced, false);
    assert.equal(run.signal, 'SIGKILL');
    assert.ok(Date.now() - started < 8000, `経過 ${String(Date.now() - started)} ms`);
    assert.equal(await waitUntilDead(grandchild), true);
});
test('runTool: プロセスグループの外へ出た子（別のセッション）が出力を握っても、上限で打ち切り forced を true にして返す', { timeout: 15000 }, async (t) => {
    const dir = await makeTmp('forced-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    const pidFile = join(dir, 'pid.txt');
    // 親は直ちに終了し、子は setsid で別のセッションへ抜ける。グループへの信号も、親子の木の探索も届かない。
    const script = 'exit if fork; setsid(); open(my $f, ">", $ARGV[0]) or die; print $f $$; close $f; sleep 30;';
    const started = Date.now();
    const run = await runTool({
        label: 'escapee',
        command: 'perl',
        args: ['-MPOSIX', '-e', script, pidFile],
        timeoutMs: 300,
        graceMs: 300,
        ...outFiles(dir),
        sampleEveryMs: 200,
    });
    const escapee = await readPidFile(pidFile);
    t.after(() => { killQuietly(escapee); });
    assert.equal(run.timedOut, true);
    assert.equal(run.forced, true);
    assert.ok(Date.now() - started < 8000, `経過 ${String(Date.now() - started)} ms`);
    assert.equal(isAlive(escapee), true, '前提：別セッションの子は生きているはず');
});
test('runTool caps combined log files and does not pass unrelated environment variables', { timeout: 10000 }, async (t) => {
    const dir = await makeTmp('bounded-output-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    const key = 'SECURI_FIXTURE_PRIVATE_ENV';
    const previous = process.env[key];
    process.env[key] = 'fixture-value';
    try {
        const run = await runTool({
            label: 'bounded-output',
            command: process.execPath,
            args: ['-e', "if (process.env.SECURI_FIXTURE_PRIVATE_ENV) process.exit(42); process.stdout.write('x'.repeat(128)); process.stderr.write('y'.repeat(128))"],
            timeoutMs: 5000,
            maxOutputBytes: 64,
            ...outFiles(dir),
        });
        assert.notEqual(run.exitCode, 42);
        assert.equal(run.outputTruncated, true);
        const [stdout, stderr] = await Promise.all([readFile(join(dir, 'stdout.txt')), readFile(join(dir, 'stderr.txt'))]);
        assert.equal(stdout.length + stderr.length, 64);
    }
    finally {
        if (previous === undefined) {
            Reflect.deleteProperty(process.env, key);
        }
        else {
            process.env[key] = previous;
        }
    }
});
// ---- 中断（signal）----
test('runTool: 投入時に既に中断された信号では子を起動せず aborted を返す', { timeout: 10000 }, async (t) => {
    const dir = await makeTmp('pre-aborted-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    const marker = join(dir, 'spawned.txt');
    const controller = new AbortController();
    controller.abort();
    const run = await runTool({
        label: 'pre-aborted',
        command: 'sh',
        args: ['-c', 'touch "$0"; sleep 30', marker],
        timeoutMs: 5000,
        ...outFiles(dir),
        sampleEveryMs: 200,
        signal: controller.signal,
    });
    assert.equal(run.aborted, true);
    assert.equal(run.timedOut, false);
    assert.equal(run.forced, false);
    assert.equal(run.exitCode, null);
    assert.equal(run.signal, null);
    assert.deepEqual(run.egress, []);
    assert.deepEqual(run.sampling, { attempts: 0, failed: 0, lastError: null });
    // 子が起動していなければ印も付かない（起動していないことの直接の証拠）。
    await assert.rejects(readFile(marker), /ENOENT/);
});
test('runTool: 実行中に信号で中断すると子と孫を止め、timedOut ではなく aborted を返す', { timeout: 15000 }, async (t) => {
    const dir = await makeTmp('abort-during-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    const pidFile = join(dir, 'pid.txt');
    const controller = new AbortController();
    const abortTimer = setTimeout(() => { controller.abort(); }, 1500);
    t.after(() => { clearTimeout(abortTimer); });
    const started = Date.now();
    const run = await runTool({
        label: 'abort-during',
        command: 'sh',
        args: ['-c', 'sleep 30 & echo $! > "$0"; wait', pidFile],
        // 中断が効かない場合の後戻り（timedOut で返って assert が落ちるよう、上限はテスト制限より短くする）。
        timeoutMs: 8000,
        graceMs: 1000,
        ...outFiles(dir),
        sampleEveryMs: 200,
        signal: controller.signal,
    });
    const grandchild = await readPidFile(pidFile);
    t.after(() => { killQuietly(grandchild); });
    assert.equal(run.aborted, true);
    assert.equal(run.timedOut, false);
    assert.notEqual(run.exitCode, 0);
    assert.ok(Date.now() - started < 8000, `経過 ${String(Date.now() - started)} ms`);
    assert.equal(await waitUntilDead(grandchild), true, '孫の sleep が残っている');
});
test('runTool: 完了時に abort リスナーを解除し、同じ信号を繰り返し使っても残らない', { timeout: 15000 }, async (t) => {
    const dir = await makeTmp('abort-cleanup-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    const controller = new AbortController();
    const listeners = () => getEventListeners(controller.signal, 'abort').length;
    assert.equal(listeners(), 0);
    // 実行中はリスナーが1件付いていることを確認してから、自然終了後に外れることを見る。
    const pending = runTool({
        label: 'cleanup',
        command: 'sleep',
        args: ['0.8'],
        timeoutMs: 5000,
        ...outFiles(dir),
        sampleEveryMs: 200,
        signal: controller.signal,
    });
    let attached = false;
    for (let i = 0; i < 200 && !attached; i += 1) {
        attached = listeners() === 1;
        if (!attached)
            await new Promise((resolve) => { setTimeout(() => { resolve(); }, 10); });
    }
    assert.equal(attached, true, '実行中に abort リスナーが付いていない');
    const run = await pending;
    assert.equal(run.aborted, false);
    assert.equal(run.timedOut, false);
    assert.equal(listeners(), 0);
    // 同じ信号で繰り返しても、解除漏れが累積しない（警告が出るほどの残留がないこと）。
    for (let i = 0; i < 4; i += 1) {
        const repeated = await runTool({
            label: `cleanup-${String(i)}`,
            command: 'sleep',
            args: ['0.2'],
            timeoutMs: 5000,
            ...outFiles(dir),
            sampleEveryMs: 200,
            signal: controller.signal,
        });
        assert.equal(repeated.aborted, false);
        assert.equal(listeners(), 0);
    }
});
test('runTool: 不正な signal は起動前に拒否する', { timeout: 10000 }, async (t) => {
    const dir = await makeTmp('bad-signal-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    await assert.rejects(runToolWithInvalidOptions({
        label: 'bad-signal',
        command: 'sh',
        args: ['-c', 'exit 0'],
        timeoutMs: 2000,
        ...outFiles(dir),
        signal: {},
    }), /signal/);
});
// ---- 権限の降下（uid/gid）と HOME 継承の最小化 ----
const IDENTITY_SCRIPT = "process.stdout.write(JSON.stringify({ uid: typeof process.getuid === 'function' ? process.getuid() : null, home: process.env.HOME ?? null }))";
function currentEuidForTest() {
    return typeof process.geteuid === 'function' ? process.geteuid() : undefined;
}
function isStringRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function identityRecord(value) {
    if (!isStringRecord(value)) {
        assert.fail('子が出力した identity が JSON オブジェクトではない');
    }
    return value;
}
test('runTool: uid/gid が0以上の整数でなければ起動前に拒否する', { timeout: 10000 }, async (t) => {
    const dir = await makeTmp('bad-id-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    await assert.rejects(runTool({ label: 'bad-uid', command: 'sh', args: ['-c', 'exit 0'], timeoutMs: 2000, ...outFiles(dir), uid: -1 }), /uid/);
    await assert.rejects(runTool({ label: 'bad-gid', command: 'sh', args: ['-c', 'exit 0'], timeoutMs: 2000, ...outFiles(dir), gid: 1.5 }), /gid/);
});
test('runTool: 別の uid への降下は root のときだけ適用し、できなければ警告を残して現行どおり実行する', { timeout: 10000 }, async (t) => {
    const dir = await makeTmp('drop-uid-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    // root が別 uid へ降下した子も作業ディレクトリに入れるようにする。
    await chmod(dir, 0o755);
    const target = 65534;
    const run = await runTool({
        label: 'drop-uid',
        command: process.execPath,
        args: ['-e', IDENTITY_SCRIPT],
        timeoutMs: 5000,
        cwd: dir,
        ...outFiles(dir),
        uid: target,
    });
    assert.equal(run.exitCode, 0);
    const identity = identityRecord(JSON.parse(await readFile(join(dir, 'stdout.txt'), 'utf8')));
    const euid = currentEuidForTest();
    if (euid === 0) {
        // 降下が適用された実行では、親の HOME も継承されない。
        assert.equal(identity['uid'], target);
        assert.equal(run.privilegeDropWarning ?? null, null);
        assert.equal(identity['home'], null);
    }
    else if (euid !== undefined) {
        // 降下できない環境では親の身元のまま実行し、理由を警告に残す（互換維持）。
        assert.equal(identity['uid'], euid);
        assert.match(run.privilegeDropWarning ?? '', /降下できません/);
        assert.equal(identity['home'], process.env['HOME'] ?? null);
    }
    else {
        assert.match(run.privilegeDropWarning ?? '', /取得できない/);
    }
});
test('runTool: 降下を指定しても、呼び出し側が env で明示した HOME は子に渡る', { timeout: 10000 }, async (t) => {
    const dir = await makeTmp('drop-home-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    await chmod(dir, 0o755);
    const fakeHome = join(dir, 'fake-home');
    const run = await runTool({
        label: 'drop-home',
        command: process.execPath,
        args: ['-e', IDENTITY_SCRIPT],
        timeoutMs: 5000,
        cwd: dir,
        ...outFiles(dir),
        uid: 65534,
        env: { HOME: fakeHome },
    });
    assert.equal(run.exitCode, 0);
    const identity = identityRecord(JSON.parse(await readFile(join(dir, 'stdout.txt'), 'utf8')));
    assert.equal(identity['home'], fakeHome);
});
test('runTool: SECURI_TOOL_UID が不正なら警告して降下せず実行し、実効 uid と同じ指定は警告なしで実行する', { timeout: 10000 }, async (t) => {
    const dir = await makeTmp('drop-env-');
    t.after(() => rm(dir, { recursive: true, force: true }));
    const previous = process.env['SECURI_TOOL_UID'];
    try {
        process.env['SECURI_TOOL_UID'] = 'not-a-number';
        const invalid = await runTool({
            label: 'drop-env-invalid',
            command: process.execPath,
            args: ['-e', IDENTITY_SCRIPT],
            timeoutMs: 5000,
            ...outFiles(dir),
        });
        assert.equal(invalid.exitCode, 0);
        assert.match(invalid.privilegeDropWarning ?? '', /SECURI_TOOL_UID/);
        const euid = currentEuidForTest();
        if (euid !== undefined) {
            process.env['SECURI_TOOL_UID'] = String(euid);
            const same = await runTool({
                label: 'drop-env-same',
                command: process.execPath,
                args: ['-e', IDENTITY_SCRIPT],
                timeoutMs: 5000,
                ...outFiles(dir),
            });
            assert.equal(same.exitCode, 0);
            assert.equal(same.privilegeDropWarning ?? null, null);
            const identity = identityRecord(JSON.parse(await readFile(join(dir, 'stdout.txt'), 'utf8')));
            assert.equal(identity['uid'], euid);
        }
    }
    finally {
        if (previous === undefined) {
            Reflect.deleteProperty(process.env, 'SECURI_TOOL_UID');
        }
        else {
            process.env['SECURI_TOOL_UID'] = previous;
        }
    }
});
