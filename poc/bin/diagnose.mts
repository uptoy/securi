#!/usr/bin/env node
// 診断ツールの入口。モードを選んで、結果を out/<実行名>/ に出す。
//   node bin/diagnose.mjs --mode simple   --target ${SECURI_OWN_HOST}
//   node bin/diagnose.mjs --mode tls      --target ${SECURI_OWN_HOST}
//   node bin/diagnose.mjs --mode detail   --target http://127.0.0.1:3000/ [--tools nuclei,wapiti,zap,nikto]
//   node bin/diagnose.mjs --mode internal --repo /path/to/repo
// 方針は README.md を参照。1 回の実行で対象は 1 つ。
// 型付け移行: 実行時動作は従来の diagnose.mjs と同一に保つ。型のみの import は
// import type とし、portfolio.mjs は静的 import（buildConsentStore /
// isConsentGateEnabled を再利用。従来の diagnose.mjs と同一配線）。
import { mkdir, writeFile, realpath, stat, lstat } from 'node:fs/promises';
import { claimTargetLock } from '../src/target-lock.mjs';
import { join, resolve, relative, isAbsolute, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { randomBytes } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { classifyTarget, assertModeAllowed, redactUrl, BANNED_PHRASES } from '../src/policy.mjs';
import type { ClassifiedTarget } from '../src/policy.mjs';
import { runSimple, runTls, runDetailLab, runInternal, resolveCliConsentRecord, createCliConsentRecordGetter, POC_ROOT, SECURI_ROOT } from '../src/modes.mjs';
import type { CliConsentStoreLike, EvaluateItemFinding } from '../src/modes.mjs';
import type { ConsentRecordSource } from '../src/web-consent-watch.mjs';
import { renderSimpleReport, renderFindingsReport, renderProspectText } from '../src/render.mjs';
import { runTool, killAllGroups } from '../src/exec.mjs';
import type { EgressSample, ToolRun } from '../src/exec.mjs';
import { CONFIDENCE, summarize } from '../src/normalize.mjs';
import { maskSecrets } from '../src/web-assets.mjs';
import { maskSecretValues } from '../src/web-js-analysis.mjs';
import { isRecord } from '../src/web-types.mjs';
import type { Confidence, Finding } from '../src/web-types.mjs';
import { buildConsentStore as buildPortfolioConsentStore, isConsentGateEnabled as isPortfolioConsentGateEnabled } from './portfolio.mjs';

const execFileAsync = promisify(execFile);
const CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
// 使った版（2026-12-12 に確認。README.md §4 と一致させる）。
// 検証環境の Juice Shop の版（導入した版）。別のプロセスとの取り違えを防ぐため、応答の版と照合する（R1-7）。
const JUICE_SHOP_VERSION = '20.5.0';
// 使える引数（モードごと）。知らない引数や、モードに合わない引数は拒否する（R1-23）。
const ALLOWED_ARGS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  simple: ['mode', 'target', 'dkim-selector', 'out'],
  tls: ['mode', 'target', 'out'],
  detail: ['mode', 'target', 'tools', 'out'],
  internal: ['mode', 'repo', 'out'],
});
const TOOL_VERSIONS: Readonly<Record<string, string>> = Object.freeze({
  nuclei: '3.11.1',
  wapiti: '3.2.3',
  zap: '2.17.1',
  nikto: '2.6.1',
  retire: '6.1.2',
  testssl: 'testssl.sh 3.3dev',
  trivy: '0.77.0',
});

// portfolio.mjs の同意ストア構築を再利用する（従来の diagnose.mjs の静的 import と同一）。
interface BuiltConsentStore {
  readonly consentStore: CliConsentStoreLike;
  readonly consentIntervalMs?: number;
}

type BuildConsentStoreFn = (env: NodeJS.ProcessEnv) => Promise<BuiltConsentStore>;
type IsConsentGateEnabledFn = (env: NodeJS.ProcessEnv) => boolean;

const buildConsentStore: BuildConsentStoreFn = async (env: NodeJS.ProcessEnv): Promise<BuiltConsentStore> => {
  const built = await buildPortfolioConsentStore(env);
  return {
    consentStore: built.consentStore,
    ...(built.consentIntervalMs !== undefined ? { consentIntervalMs: built.consentIntervalMs } : {}),
  };
};
const isConsentGateEnabled: IsConsentGateEnabledFn = (env: NodeJS.ProcessEnv): boolean => isPortfolioConsentGateEnabled(env);

// エラーメッセージや失敗理由は秘密を含み得るため、記録・出力前に合成マスクで伏字化する（R11-09）。
function maskText(value: string | null | undefined): string {
  return maskSecretValues(maskSecrets(value ?? '').maskedText);
}
function maskErrorMessage(error: unknown): string {
  if (error instanceof Error) return maskText(error.message);
  if (typeof error === 'string' || typeof error === 'number' || typeof error === 'boolean' || typeof error === 'bigint') {
    return maskText(String(error));
  }
  return maskText('unknown error');
}

// 報告書に禁止語を残さない（生成時の検査）。
function assertNoBannedPhrases(html: string): void {
  const found = BANNED_PHRASES.filter((p) => html.includes(p));
  if (found.length > 0) {
    throw new Error(`報告書に禁止語があります: ${found.join(', ')}`);
  }
}

interface DiagnoseArgs {
  readonly mode: string;
  readonly target: string | undefined;
  readonly repo: string | undefined;
  readonly out: string | undefined;
  readonly tools: string | undefined;
  readonly 'dkim-selector': string | undefined;
}

function parseArgs(argv: readonly string[]): DiagnoseArgs {
  const args: Record<string, string> = {};
  for (let i = 0; i < argv.length; i += 1) {
    const key: string | undefined = argv[i];
    if (key === undefined || !key.startsWith('--')) throw new Error(`不明な引数: ${key ?? ''}`);
    const value: string | undefined = argv[i + 1];
    if (value === undefined || value.startsWith('--')) throw new Error(`値が必要です: ${key}`);
    const name: string = key.slice(2);
    if (name in args) throw new Error(`同じ引数を重ねて指定しています: ${key}`);
    args[name] = value;
    i += 1;
  }
  const mode: string | undefined = args['mode'];
  const allowed: readonly string[] | undefined = mode === undefined ? undefined : ALLOWED_ARGS[mode];
  if (mode === undefined || allowed === undefined) throw new Error('--mode は simple、tls、detail、internal のいずれか');
  const unknown = Object.keys(args).filter((k) => !allowed.includes(k));
  if (unknown.length > 0) throw new Error(`このモードでは使えない引数: --${unknown.join(', --')}`);
  return {
    mode,
    target: args['target'],
    repo: args['repo'],
    out: args['out'],
    tools: args['tools'],
    'dkim-selector': args['dkim-selector'],
  };
}

function stamp(date: Date = new Date()): string {
  const p = (n: number): string => String(n).padStart(2, '0');
  return `${String(date.getFullYear())}${p(date.getMonth() + 1)}${p(date.getDate())}-${p(date.getHours())}${p(date.getMinutes())}${p(date.getSeconds())}`;
}

function slug(text: string): string {
  return text.replace(/^https?:\/\//, '').replace(/[^a-zA-Z0-9.-]+/g, '_').slice(0, 40);
}

function stdoutOfExecError(error: unknown): string {
  if (typeof error !== 'object' || error === null || !('stdout' in error)) return '';
  const stdout: unknown = error.stdout;
  return typeof stdout === 'string' ? stdout : '';
}

// 検証環境の確認（A7：D-04）。待ち受けが 127.0.0.1 と [::1] だけか（NAME 列の完全一致）、
// そして Juice Shop の版の応答が返るかを見る。どちらかを満たさなければ、実行を拒否する。
async function assertLabEnvironment(target: ClassifiedTarget): Promise<void> {
  const port: string = String(target.port);
  let out: string;
  try {
    ({ stdout: out } = await execFileAsync('lsof', ['-nP', `-iTCP:${port}`, '-sTCP:LISTEN']));
  } catch (error) {
    out = stdoutOfExecError(error);
  }
  const rows = out.split('\n').slice(1).filter((l) => l.trim() !== '');
  if (rows.length === 0) throw new Error(`検証環境（ポート ${port}）が待ち受けしていません。Juice Shop を起動してください。`);
  const allowed = new Set([`127.0.0.1:${port}`, `[::1]:${port}`]);
  const exposed = rows.filter((l) => !allowed.has(l.trim().split(/\s+/).at(-2) ?? ''));
  if (exposed.length > 0) {
    throw new Error(`検証環境（ポート ${port}）が loopback 以外で待ち受けています。実行を拒否します。`);
  }
  // 同じポートで別のプロセスが応答していないか。Juice Shop の版の応答（GET 1 件）で確かめる。
  const protocol: string = target.protocol ?? '';
  const versionUrl: URL = new URL('/rest/admin/application-version', `${protocol}//${target.host}:${port}/`);
  const response: Response | null = await fetch(versionUrl, { signal: AbortSignal.timeout(5000), redirect: 'error' }).catch((): null => null);
  const body: unknown = response !== null && response.ok ? await response.json().catch((): null => null) : null;
  const version: unknown = isRecord(body) ? body['version'] : undefined;
  if (version !== JUICE_SHOP_VERSION) {
    throw new Error(`検証環境（ポート ${port}）が Juice Shop の版の応答を返しません。別のプロセスの可能性があるため、実行を拒否します。`);
  }
}

// 内部診断の対象は、リポジトリのルート（.git がある）だけ。securi/ 配下は拒否する。
// シンボリックリンクは解決してから判定する（A7：D-07）。
async function assertRepoPath(repo: string): Promise<string> {
  const abs: string = await realpath(resolve(repo));
  const securiReal: string = await realpath(SECURI_ROOT);
  const rel: string = relative(securiReal, abs);
  const inside: boolean = rel === '' || (!isAbsolute(rel) && rel !== '..' && !rel.startsWith(`..${sep}`));
  if (inside) {
    throw new Error('内部診断の対象に securi/ 配下は指定できません（OSS とツールの複製を避ける）。');
  }
  await stat(join(abs, '.git')).catch(() => {
    throw new Error('リポジトリのルートを指定してください（.git が見つかりません）。');
  });
  return abs;
}

// PDF 生成の成否判定に使う最小形。起動失敗時の代替記録もこの形で受ける。
interface PdfOutcome {
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly durationMs: number;
  readonly egress: readonly EgressSample[];
  readonly failure?: string;
  readonly outputTruncated?: boolean;
  readonly streamError?: string | null;
}

async function toPdf(htmlFile: string, pdfFile: string, runDir: string): Promise<ToolRun> {
  const run: ToolRun = await runTool({
    label: 'chrome-pdf',
    command: CHROME,
    args: [
      '--headless=new', '--disable-gpu', '--no-first-run', '--disable-background-networking',
      '--disable-sync', '--disable-component-update', '--no-pdf-header-footer',
      // PDF の生成で、ブラウザが外部へ接続しないようにする（A6 の確認：この設定で外部接続 0 件）。
      '--proxy-server=http://127.0.0.1:9',
      `--print-to-pdf=${pdfFile}`, pathToFileURL(htmlFile).href,
    ],
    cwd: POC_ROOT,
    timeoutMs: 180000,
    stdoutFile: join(runDir, 'tool-logs/chrome-pdf.stdout'),
    stderrFile: join(runDir, 'tool-logs/chrome-pdf.stderr'),
  });
  return run;
}

function errorCode(error: unknown): unknown {
  return typeof error === 'object' && error !== null && 'code' in error ? error.code : undefined;
}

async function resolveOutputRoot(out: string | undefined): Promise<string> {
  const base: string = await realpath(join(POC_ROOT, 'out'));
  const requested: string = out === undefined || out === '' ? base : resolve(out);
  const rel: string = relative(base, requested);
  if (isAbsolute(rel) || rel === '..' || rel.startsWith(`..${sep}`)) {
    throw new Error('--out は poc/out 配下に指定してください。');
  }
  let current: string = base;
  for (const component of rel.split(sep).filter(Boolean)) {
    current = join(current, component);
    await mkdir(current, { mode: 0o700 }).catch((error: unknown): void => {
      if (errorCode(error) !== 'EEXIST') throw error;
    });
    if (!(await lstat(current)).isDirectory()) throw new Error('--out にシンボリックリンクは使えません。');
  }
  return current;
}

function isFinding(value: Finding | EvaluateItemFinding): value is Finding {
  return 'source' in value && 'cve' in value && 'cvss' in value && 'kev' in value && 'dedupe_key' in value && 'sources' in value;
}

function toConfidence(value: string): Confidence {
  if (value === CONFIDENCE.confirmed || value === CONFIDENCE.estimated || value === CONFIDENCE.unverified) return value;
  return CONFIDENCE.estimated;
}

// 報告書・要約は Finding の形を要求する。評価項目の指摘は必須欄を持たないため、
// 報告書が読む値（深刻度・題名・対象・証拠・確度）はそのままに、欠けた欄を補う。
function completeFinding(value: Finding | EvaluateItemFinding): Finding {
  if (isFinding(value)) return value;
  return {
    id: value.id,
    tool: value.tool,
    source: value.tool,
    mode: value.mode,
    category: value.category,
    title: value.title,
    severity: value.severity,
    target: value.target,
    evidence: value.evidence,
    confidence: toConfidence(value.confidence),
    cve: [],
    cvss: null,
    kev: false,
    remediation: value.remediation,
    dedupe_key: value.id,
    sources: [value.tool],
  };
}

interface TimingEntry {
  label: string;
  version: string;
  durationMs: number;
  exitCode: number | null;
  timedOut?: boolean;
  egress?: readonly EgressSample[];
}

interface EgressEntry {
  readonly label: string;
  readonly egress: readonly EgressSample[];
}

interface FailedRun {
  readonly label: string;
  readonly failure: string;
}

interface ConsentStorePart {
  readonly consentStore?: CliConsentStoreLike;
}

interface ConsentRecordPart {
  readonly consentRecord?: ConsentRecordSource | null;
}

interface ConsentIntervalPart {
  readonly consentIntervalMs?: number;
}

async function main(): Promise<void> {
  const args: DiagnoseArgs = parseArgs(process.argv.slice(2));
  const mode: string = args.mode;
  const runAt: Date = new Date();
  const outRoot: string = await resolveOutputRoot(args.out);
  const timings: TimingEntry[] = [];
  const egress: EgressEntry[] = [];

  let repoAbs: string | null = null;
  if (mode === 'simple' || mode === 'tls' || mode === 'detail') {
    if (args.target === undefined || args.target === '') throw new Error('--target が必要です');
    const target: ClassifiedTarget = classifyTarget(args.target);
    assertModeAllowed(mode, target);
    if (mode === 'detail') {
      // 検証環境は Juice Shop の既定の待ち受けだけ（R3-1、R3-2）。数値の loopback アドレスに固定する。
      if (target.protocol !== 'http:' || target.host !== '127.0.0.1' || target.port !== '3000') {
        throw new Error('検証環境は http://127.0.0.1:3000/ だけです（Juice Shop の既定の待ち受け）');
      }
      // Juice Shop の確認は同意ゲートの後で行う（下の同意確認を参照）。
    }
  } else if (mode === 'internal') {
    if (args.repo === undefined || args.repo === '') throw new Error('--repo が必要です');
    repoAbs = await assertRepoPath(args.repo);
  } else {
    throw new Error('--mode は simple、tls、detail、internal のいずれか');
  }
  // 非 internal モードでは上の分岐で '--target が必要です' を既に投げている。
  // ここで空文字へ寄せるのは型検査のためで、実行時は到達不能（従来どおり）。
  const targetArg: string = args.target ?? '';

  // 同意ゲート（R09-02、Web 経路と同一ストア）: PORTFOLIO_CONSENT_FILE が
  // 設定され PORTFOLIO_CONSENT=0 でない限り、台帳を読み対象ホストの同意を
  // 確認する。台帳設定が無ければ従来どおりで、設定が壊れていれば実行前に
  // 声を上げる。判定は modes 側でも行う（直接呼び出しの迂回防止）ため、
  // ここでは出力先を作る前に拒否できるよう先行確認する。
  let consentStorePart: ConsentStorePart = {};
  let consentRecordPart: ConsentRecordPart = {};
  let consentIntervalMsPart: ConsentIntervalPart = {};
  if ((mode === 'simple' || mode === 'tls' || mode === 'detail') && isConsentGateEnabled(process.env)) {
    const built: BuiltConsentStore = await buildConsentStore(process.env);
    const consentHost: string = classifyTarget(targetArg).host;
    await resolveCliConsentRecord({ consentStore: built.consentStore, mode, host: consentHost });
    // 実行中の同意監視（bin/diagnose-shared.mjs と同型）: ストアを再読込する
    // getter を渡し、途中の失効・期限切れ・ストアの失敗で fail-closed に止める。
    // ゲート無効時は未設定のまま（従来どおり監視なし）。
    const consentRecordGetter: ConsentRecordSource | undefined = createCliConsentRecordGetter({ consentStore: built.consentStore, mode, host: consentHost });
    if (consentRecordGetter === undefined) throw new Error('同意記録の取得方法を作成できませんでした');
    consentStorePart = { consentStore: built.consentStore };
    consentRecordPart = { consentRecord: consentRecordGetter };
    if (built.consentIntervalMs !== undefined) {
      consentIntervalMsPart = { consentIntervalMs: built.consentIntervalMs };
    }
  }
  if (mode === 'detail') await assertLabEnvironment(classifyTarget(targetArg));

  // 実行 ID は一意にする（同じ秒の実行で、出力が混ざらないように。R1-16）。
  const displayTarget: string | undefined = args.target === undefined || args.target === '' ? undefined : redactUrl(args.target);
  const reportTarget: string = displayTarget ?? '';
  const runId: string = `${mode}-${slug(displayTarget ?? args.repo ?? 'repo')}-${stamp(runAt)}-${randomBytes(2).toString('hex')}`;
  const runDir: string = join(outRoot, runId);
  await mkdir(runDir, { mode: 0o700 });
  await mkdir(join(runDir, 'tool-logs'), { mode: 0o700 });
  await mkdir(join(runDir, 'tool-outputs'), { mode: 0o700 });
  const started: number = performance.now();

  let findings: readonly (Finding | EvaluateItemFinding)[];
  let failedRuns: FailedRun[] = [];
  let report: string;
  if (mode === 'simple') {
    const result = await runSimple({ target: targetArg, runDir, ...consentStorePart, ...consentRecordPart, ...consentIntervalMsPart, ...(args['dkim-selector'] === undefined ? {} : { dkimSelector: args['dkim-selector'] }) });
    findings = result.findings;
    timings.push({ label: 'retire', version: '6.1.2', durationMs: result.retireSummary.durationMs, exitCode: result.retireSummary.exitCode, timedOut: result.retireSummary.timedOut });
    // Retire.js の失敗（終了コード、または DB の取得の失敗）は、工程の失敗として残す（R1-14）。
    if ((result.retireSummary.error ?? '') !== '' || (result.retireSummary.exitCode ?? 0) !== 0) {
      failedRuns.push({ label: 'retire', failure: maskText(result.retireSummary.error ?? `終了コード ${String(result.retireSummary.exitCode)}`) });
    }
    timings.push({ label: 'simple（全体、ネットワーク含む）', version: 'site-check-poc 0.1', durationMs: result.durationMs, exitCode: 0 });
    egress.push({ label: 'retire', egress: result.retireSummary.egress });
    await writeFile(join(runDir, 'items.json'), JSON.stringify({
      overall: result.evaluation.overall,
      areas: result.evaluation.areas,
      items: result.evaluation.items,
      references: result.evaluation.references,
      retireEvidence: result.retireEvidence,
    }, null, 2));
    await writeFile(join(runDir, 'request-log.json'), JSON.stringify(result.log, null, 2));
    await writeFile(join(runDir, 'prospect.txt'), renderProspectText({ target: reportTarget, date: runAt.toISOString().slice(0, 10), evaluation: result.evaluation }));
    report = renderSimpleReport({
      target: reportTarget, runId, evaluation: result.evaluation, findings: findings.map(completeFinding),
      hoReference: result.hoReference, log: result.log, timings, egress,
    });
  } else if (mode === 'tls') {
    const result = await runTls({ target: targetArg, runDir, ...consentStorePart, ...consentRecordPart, ...consentIntervalMsPart });
    findings = result.findings;
    timings.push({ label: 'testssl', version: result.version, durationMs: result.run.durationMs, exitCode: result.run.exitCode, timedOut: result.run.timedOut });
    if (result.run.failed) failedRuns.push({ label: 'testssl', failure: maskText(result.run.failure) });
    egress.push({ label: 'testssl', egress: result.run.egress });
    await writeFile(join(runDir, 'tls-checks.json'), JSON.stringify({
      target: displayTarget,
      scannedAt: result.scannedAt,
      version: result.version,
      checks: result.checks,
    }, null, 2));
    report = renderFindingsReport({
      title: 'TLS の詳細診断（内部用・PoC）', target: reportTarget, runId, findings: findings.map(completeFinding),
      tlsChecks: result.checks,
      runs: timings.map((t) => ({ ...t, egress: result.run.egress })),
      notes: [`testssl の出力件数：${String(result.entries)}`],
    });
  } else if (mode === 'detail') {
    const tools: string[] = (args.tools ?? 'nuclei,wapiti,zap').split(',').map((t) => t.trim()).filter(Boolean);
    if (tools.length === 0) throw new Error('--tools に工程がありません');
    if (new Set(tools).size !== tools.length) throw new Error('--tools に同じ工程が重複しています');
    const result = await runDetailLab({ target: targetArg, runDir, tools, ...consentStorePart, ...consentRecordPart, ...consentIntervalMsPart });
    findings = result.findings;
    for (const r of result.runs) {
      timings.push({ label: r.label, version: TOOL_VERSIONS[r.label] ?? '', durationMs: r.durationMs, exitCode: r.exitCode, timedOut: r.timedOut, egress: r.egress });
      egress.push({ label: r.label, egress: r.egress });
    }
    // 失敗した工程（終了コードの誤り、時間超過、報告書の欠落）は、0 件の成功として残さない（A7：D-01）。
    failedRuns = result.runs.filter((r) => r.failed === true).map((r) => ({ ...r, failure: maskText(r.failure) }));
    report = renderFindingsReport({
      title: '検証環境の詳細診断（内部用・PoC）', target: reportTarget, runId, findings: findings.map(completeFinding),
      runs: result.runs.map((r) => ({ label: r.label, version: TOOL_VERSIONS[r.label] ?? '', durationMs: r.durationMs, exitCode: r.exitCode, timedOut: r.timedOut, egress: r.egress, sampling: r.sampling })),
      notes: [
        `統合前の件数：${String(result.rawCount)}、統合後：${String(result.findings.length)}`,
        ...failedRuns.map((r) => `実行の失敗：${r.label}（${r.failure}）。この工程の結果は不完全。`),
        '検証環境（Juice Shop）の結果。本番の評価ではない。',
      ],
    });
  } else {
    if (repoAbs === null) throw new Error('--repo が必要です');
    const result = await runInternal({ repoPath: repoAbs, runDir });
    findings = result.findings;
    timings.push({ label: 'trivy', version: '0.77.0', durationMs: result.run.durationMs, exitCode: result.run.exitCode, timedOut: result.run.timedOut });
    if (result.run.failed) failedRuns.push({ label: 'trivy', failure: maskText(result.run.failure) });
    egress.push({ label: 'trivy', egress: result.run.egress });
    report = renderFindingsReport({
      title: '依存関係の脆弱性診断（内部用・PoC）', target: repoAbs, runId, findings: findings.map(completeFinding),
      runs: timings.map((t) => ({ ...t, egress: result.run.egress })),
      notes: ['対象は依存関係（脆弱性のみ）。secret 検査は無効（秘密情報を扱わない方針）。'],
    });
  }

  assertNoBannedPhrases(report);
  const htmlFile: string = join(runDir, 'report.html');
  await writeFile(htmlFile, report);
  await writeFile(join(runDir, 'findings.json'), JSON.stringify({ runId, mode, summary: summarize(findings.map(completeFinding)), findings }, null, 2));
  // PDF（Chrome）の通信も記録する（A7：D-03）。egress と時間は、PDF の後にまとめて書く。
  let pdf: PdfOutcome;
  try {
    pdf = await toPdf(htmlFile, join(runDir, 'report.pdf'), runDir);
  } catch (error) {
    // PDF の起動の失敗で、先行工程の記録を捨てない（R1-17）。
    pdf = { exitCode: null, timedOut: false, durationMs: 0, egress: [], failure: maskErrorMessage(error) };
  }
  // 生成物の確認：ファイルがあり、空でないこと（R1-18）。
  const pdfSize: number = await stat(join(runDir, 'report.pdf')).then((s) => s.size).catch(() => 0);
  egress.push({ label: 'chrome-pdf', egress: pdf.egress });
  timings.push({ label: 'chrome-pdf', version: '', durationMs: pdf.durationMs, exitCode: pdf.exitCode, timedOut: pdf.timedOut });
  timings.push({ label: 'run（合計）', version: '', durationMs: Math.round(performance.now() - started), exitCode: failedRuns.length > 0 ? 1 : 0 });
  await writeFile(join(runDir, 'egress.json'), JSON.stringify(egress, null, 2));
  await writeFile(join(runDir, 'timings.json'), JSON.stringify(timings.map((t) => {
    const rest = { ...t };
    delete rest.egress;
    return rest;
  }), null, 2));
  const pdfFailed: boolean = pdf.exitCode !== 0 || pdf.timedOut || pdfSize === 0
    || (pdf.failure ?? '') !== '' || pdf.outputTruncated === true || (pdf.streamError ?? '') !== '';
  console.log(JSON.stringify({
    runDir, mode, findings: findings.length, pdfExit: pdf.exitCode, pdfMs: pdf.durationMs,
    failedRuns: failedRuns.map((r) => ({ label: r.label, failure: r.failure })),
  }, null, 2));
  // 失敗があれば終了コードを 1 にする。PDF の失敗も run の成否に入れる（A7：L-11）。
  if (pdfFailed || failedRuns.length > 0) process.exitCode = 1;
}

// 対象（検証環境・自社サイト）と重い処理（Trivy など）は、同時に一つだけ動かす。
async function withTargetLock(fn: () => Promise<void>): Promise<void> {
  const release = await claimTargetLock(join(POC_ROOT, 'out'));
  // 中断のときは、子を止めてから解放する（先に解放すると、子がまだ動いているのに別の実行が始まる。R1-2）。
  process.once('SIGINT', () => {
    killAllGroups();
    release();
    process.exit(130);
  });
  process.once('SIGTERM', () => {
    killAllGroups();
    release();
    process.exit(143);
  });
  try {
    await fn();
  } finally {
    release();
  }
}

withTargetLock(() => main()).catch((error: unknown) => {
  console.error(`中止：${maskErrorMessage(error)}`);
  process.exitCode = 1;
});
