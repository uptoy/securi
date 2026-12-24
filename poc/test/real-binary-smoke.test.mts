// real-binary-smoke.test.mts — T-033: 実バイナリのスモーク検証。
//
// 背景 (security-critical-review G節 / T-033): 既存の lab-* テストは
// execFile 差替 + 偽バイナリ名のみで、nuclei/trivy/testssl.sh の実バイナリを
// 一度も実行しない。引数・終了コード・出力形式のドリフト (版アップ時の破壊) が
// CI で検出できない。本ファイルは実在バイナリで --version と最小入力 (--help、
// ネットワーク接続なし) を実行し、終了コードと出力形式を検証する。
//
// 不在時の扱い (無根拠 skip 禁止):
//   - SECURI_REAL_BINARY_SMOKE=1 のとき: バイナリ不在は理由付きで必ず fail
//     (assert.fail)。「不在を理由付きで fail 相当の情報として扱う」必須ゲート。
//   - 通常時 (env 未設定): バイナリが存在すれば軽量な --version/--help は実行する。
//     不在のときだけ、パスと理由を明記した理由付き skip に留める (通常の
//     npm test を壊さない)。skip する場合はこの旨をテスト名にも書く。
//   - 版ピンの完全一致 (modes.mts toolVersions: nuclei 3.11.1 / trivy 0.77.0 /
//     testssl 3.3dev) は必須ゲート時だけ主張する。通常時は出力「形式」
//     (semver 様式等) のみを検証し、版ドリフトでは通常実行を落とさない。
//
// 対象パスは固定する (T-016 の PATH 依存の実証ではない):
//   nuclei / trivy は /opt/homebrew/bin、testssl.sh は vendored
//   tools/testssl.sh/testssl.sh を /bin/bash 経由で実行する (modes.mts の
//   実行形に合わせる)。外部ネットワーク・スキャン対象への接続は行わない。
import assert from 'node:assert/strict';
import { execFile, type ExecFileException } from 'node:child_process';
import { accessSync, constants } from 'node:fs';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';

const SMOKE_REQUIRED = process.env['SECURI_REAL_BINARY_SMOKE'] === '1';

interface BinarySpec {
  readonly id: string;
  readonly label: string;
  readonly path: string;
  /** 必須ゲート時に主張するピン版 (modes.mts toolVersions と同一値)。 */
  readonly pinnedVersion: string;
  /** --version 出力の形式 (ANSI 除去後)。 */
  readonly versionPattern: RegExp;
  /** 最小入力 --help の出力形式 (ANSI 除去後)。 */
  readonly helpPattern: RegExp;
  /** testssl.sh は bash 経由で実行する。 */
  readonly viaBash: boolean;
}

const TESTSSL_PATH = fileURLToPath(new URL('../../tools/testssl.sh/testssl.sh', import.meta.url));
const BASH_PATH = process.env['SECURI_BASH_PATH'] ?? '/bin/bash';

const SPECS: readonly BinarySpec[] = Object.freeze([
  {
    id: 'nuclei',
    label: 'nuclei',
    path: '/opt/homebrew/bin/nuclei',
    pinnedVersion: '3.11.1',
    versionPattern: /Nuclei Engine Version:\s*v\d+\.\d+\.\d+/,
    helpPattern: /Nuclei is a fast/,
    viaBash: false,
  },
  {
    id: 'trivy',
    label: 'trivy',
    path: '/opt/homebrew/bin/trivy',
    pinnedVersion: '0.77.0',
    versionPattern: /Version:\s*\d+\.\d+\.\d+/,
    helpPattern: /Scanner for vulnerabilities/,
    viaBash: false,
  },
  {
    id: 'testssl',
    label: 'testssl.sh (vendored)',
    path: TESTSSL_PATH,
    pinnedVersion: '3.3dev',
    versionPattern: /testssl\.sh\s+version\s+\S*3\.3dev/,
    helpPattern: /testssl\.sh \[options\]/,
    viaBash: true,
  },
]);

function isExecutable(path: string): boolean {
  try {
    accessSync(path, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

interface RunResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

function stripAnsi(text: string): string {
  return text.replace(/\u001b\[[0-9;]*m/g, '');
}

/** 非ゼロ終了でも stdout/stderr を取り、終了コードを数値で返す。 */
function runCapture(file: string, args: readonly string[]): Promise<RunResult> {
  return new Promise<RunResult>((resolveRun) => {
    execFile(file, [...args], { timeout: 30_000, maxBuffer: 1024 * 1024, encoding: 'utf8' },
      (error: ExecFileException | null, stdout: string, stderr: string) => {
        const rawCode: unknown = error?.code;
        const code = error === null ? 0 : typeof rawCode === 'number' ? rawCode : -1;
        resolveRun({ code, stdout, stderr });
      });
  });
}

function combined(result: RunResult): string {
  return stripAnsi(result.stdout + result.stderr);
}

/**
 * バイナリの実行可能パスを返す。不在時は、必須ゲートなら fail、通常時は
 * 理由付き skip として null を返す (呼び出し側は即 return する)。
 */
function requireBinary(t: TestContext, spec: BinarySpec): string | null {
  const executor = spec.viaBash ? BASH_PATH : spec.path;
  const targetMissing = spec.viaBash ? !isExecutable(spec.path) : !isExecutable(spec.path);
  const executorMissing = !isExecutable(executor);
  if (!targetMissing && !executorMissing) return executor;
  const reason = spec.viaBash
    ? `実バイナリ不在: ${spec.label} script=${spec.path} bash=${BASH_PATH} (T-033)`
    : `実バイナリ不在: ${spec.label} path=${spec.path} (T-033)`;
  if (SMOKE_REQUIRED) {
    assert.fail(`${reason}; SECURI_REAL_BINARY_SMOKE=1 のため必須実行ゲートとして fail します`);
  }
  t.skip(`${reason}; SECURI_REAL_BINARY_SMOKE=1 未設定のため通常実行では必須実行せず理由付き skip します`);
  return null;
}

for (const spec of SPECS) {
  test(
    `real-binary-smoke[${spec.id}]: 実バイナリ --version と最小入力 --help を検証する`
      + ` (SECURI_REAL_BINARY_SMOKE=1時のみ不在を必須fail・通常時は理由付きskip)`,
    async (t: TestContext) => {
      const executor = requireBinary(t, spec);
      if (executor === null) return;
      const invoke = (args: readonly string[]): Promise<RunResult> =>
        spec.viaBash ? runCapture(executor, [spec.path, ...args]) : runCapture(executor, args);

      const version = await invoke(['--version']);
      assert.equal(version.code, 0,
        `${spec.label} --version 終了コードが 0 でありません: code=${String(version.code)}`
        + ` output=${JSON.stringify(combined(version).slice(0, 400))}`);
      const versionText = combined(version);
      assert.match(versionText, spec.versionPattern,
        `${spec.label} --version 出力形式が想定と異なります: ${JSON.stringify(versionText.slice(0, 400))}`);
      if (SMOKE_REQUIRED) {
        assert.ok(versionText.includes(spec.pinnedVersion),
          `${spec.label} の版がピン (${spec.pinnedVersion}) と一致しません: ${JSON.stringify(versionText.slice(0, 400))}`);
      }

      const help = await invoke(['--help']);
      assert.equal(help.code, 0,
        `${spec.label} --help (最小入力) 終了コードが 0 でありません: code=${String(help.code)}`
        + ` output=${JSON.stringify(combined(help).slice(0, 400))}`);
      assert.match(combined(help), spec.helpPattern,
        `${spec.label} --help 出力形式が想定と異なります: ${JSON.stringify(combined(help).slice(0, 400))}`);
    },
  );
}
