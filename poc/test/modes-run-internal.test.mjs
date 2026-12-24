// runInternal の回帰テスト（Trivy e2e で見つかった欠陥）。
// runInternal は tool-outputs/ だけを作っていたが、exec.mjs の runTool は起動前に
// tool-logs/ の stdout/stderr ファイルを開く。そのため tool-logs/ を作っていない
// runDir で直接 runInternal を呼ぶと、ログ保存の失敗で子が SIGTERM され、0 件になる。
// diagnose.mjs は両方を先に作るため、本番経路では表面化しなかった。
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { test } from 'node:test';
import { runInternal } from '../src/modes.mjs';
test('runInternal: tool-logs/ が無い runDir でも、ログ保存の失敗なく Trivy の結果が返る', { timeout: 15000 }, async (t) => {
    const root = await mkdtemp(join(tmpdir(), 'run-internal-'));
    t.after(() => rm(root, { recursive: true, force: true }));
    // 対象は一時ディレクトリの package-lock.json。実 Trivy は使わず、PATH の先頭に置いたフェイクが応答する。
    const repoPath = join(root, 'repo');
    await mkdir(repoPath, { recursive: true });
    await writeFile(join(repoPath, 'package-lock.json'), '{"lockfileVersion":3}\n', 'utf8');
    const fakeReport = {
        SchemaVersion: 2,
        ArtifactName: '.',
        ArtifactType: 'filesystem',
        Results: [
            {
                Target: 'package-lock.json',
                Class: 'lang-pkgs',
                Type: 'npm',
                Vulnerabilities: [
                    {
                        VulnerabilityID: 'CVE-2024-0001',
                        PkgName: 'demo-pkg',
                        InstalledVersion: '1.0.0',
                        FixedVersion: '1.0.1',
                        Severity: 'HIGH',
                        Title: 'fake vulnerability for runInternal test',
                    },
                ],
            },
        ],
    };
    const reportFile = join(root, 'fake-trivy.json');
    await writeFile(reportFile, JSON.stringify(fakeReport), 'utf8');
    const binDir = join(root, 'bin');
    await mkdir(binDir, { recursive: true });
    const fakeTrivy = join(binDir, 'trivy');
    // すぐ終わらせず少し待つ。先行するログファイルの open 失敗で SIGTERM される欠陥を再現しやすくするため。
    await writeFile(fakeTrivy, [
        '#!/bin/sh',
        // T-016 の起動前版照合: --version にはピン版を返す（本線のスキャンは従来どおり）。
        'case "$1" in --version) printf "Version: 0.77.0\\n"; exit 0 ;; esac',
        'out=""',
        'while [ "$#" -gt 0 ]; do',
        '  case "$1" in',
        '    --output) out="$2"; shift 2 ;;',
        '    *) shift ;;',
        '  esac',
        'done',
        'sleep 0.5',
        "printf 'fake trivy stdout\\n'",
        "printf 'fake trivy stderr\\n' >&2",
        `cp "${reportFile}" "$out"`,
        '',
    ].join('\n'), 'utf8');
    await chmod(fakeTrivy, 0o755);
    // diagnose.mjs の事前作成をしない、作りたての runDir で直接呼ぶ（欠陥の前提条件）。
    const runDir = await mkdtemp(join(tmpdir(), 'run-internal-run-'));
    t.after(() => rm(runDir, { recursive: true, force: true }));
    assert.equal(existsSync(join(runDir, 'tool-logs')), false, '前提: tool-logs/ はまだ無い');
    assert.equal(existsSync(join(runDir, 'tool-outputs')), false, '前提: tool-outputs/ はまだ無い');
    const originalPath = process.env['PATH'];
    process.env['PATH'] = `${binDir}${delimiter}${originalPath ?? ''}`;
    let result;
    try {
        result = await runInternal({ repoPath, runDir });
    }
    finally {
        if (originalPath === undefined)
            delete process.env['PATH'];
        else
            process.env['PATH'] = originalPath;
    }
    // ログ保存の失敗が無いこと（streamError と、その失敗を理由にした failure の両方）。
    assert.equal(result.run.streamError, null);
    assert.equal(result.run.outputTruncated, false);
    assert.equal(result.run.exitCode, 0);
    assert.equal(result.run.signal, null);
    assert.equal(result.run.failed, false);
    const failureText = result.run.failure ?? '';
    assert.equal(result.run.failure, null);
    assert.doesNotMatch(failureText, /ツールログの保存が不完全/);
    // 0 件に潰れず、フェイクの報告が指摘として返ること。
    assert.equal(result.findings.length, 1);
    const firstFinding = result.findings[0];
    if (firstFinding === undefined)
        assert.fail('findings must contain the fake Trivy finding');
    assert.match(firstFinding.title, /demo-pkg 1\.0\.0: CVE-2024-0001/);
    // 両方のディレクトリと、stdout/stderr のログファイルが作られていること。
    assert.equal(existsSync(join(runDir, 'tool-outputs/trivy.json')), true);
    assert.match(await readFile(join(runDir, 'tool-logs/trivy.stdout'), 'utf8'), /fake trivy stdout/);
    assert.match(await readFile(join(runDir, 'tool-logs/trivy.stderr'), 'utf8'), /fake trivy stderr/);
});
