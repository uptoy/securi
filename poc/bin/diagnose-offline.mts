#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderAuditHtml, renderAuditPdf } from '../src/web-report.mjs';
import { buildAuditReportModel, WEB_STATUS_LABELS } from '../src/web-score.mjs';
import { loadTlsArchive, parseJson, readBounded } from './tls-archive.mjs';
import { getOwnHost } from '../src/own-host.mjs';
import { verifyArchivedRevocation } from './verify-archived-revocation.mjs';
import type { BoundRevocationResult } from './verify-archived-revocation.mjs';
import { renderAuditPage } from '../src/web-ui.mjs';
import { isRecord } from '../src/web-types.mjs';

const TARGET = `https://${getOwnHost()}/`;
const REPLAY_IMAGE = 'securi-browser-replay:local';
const DOCKER_ENV = { PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin', HOME: process.env['HOME'] };
const INPUT_BYTES = 2 * 1024 * 1024;
const REPLAY_BYTES = 64 * 1024;
const EVIDENCE_LABEL = '保存済み TLS 詳細測定';
const REQUIRED_OPTIONS = ['--report', '--approved-fixture', '--tls-run', '--tls-sha256', '--out'];
const REVOCATION_OPTIONS = ['--revocation-kind', '--leaf', '--issuer', '--roots', '--revocation-response'];
const ALLOWED_OPTIONS = new Set([...REQUIRED_OPTIONS, ...REVOCATION_OPTIONS]);
const USAGE_MESSAGE = 'Usage: node bin/diagnose-offline.mjs --report SAVED.json --approved-fixture FIXTURE.json --tls-run RUN_DIR --tls-sha256 APPROVED_DIGEST --out NEW_DIR [--revocation-kind ocsp|crl --leaf PEM --issuer PEM --roots PEM --revocation-response DER]';
const STATUS_LABELS: Readonly<Record<string, string>> = WEB_STATUS_LABELS;

/** 隔離再生の結果（worker の JSON に imageId を足した形）。 */
interface ReplayResult {
  readonly imageId: string;
  readonly [key: string]: unknown;
}

/** 保存済み診断の検査行。既知の欄以外は未知のまま保持する。 */
interface OfflineReportCheck {
  readonly id?: unknown;
  readonly status?: unknown;
  readonly evidence?: unknown;
  readonly observedValue?: unknown;
  readonly [key: string]: unknown;
}

/** 保存済み診断レポート（オフライン再生・失効欄を取り除いた基準レポート）。 */
interface SavedReport {
  readonly target: string;
  readonly observedAt: string;
  readonly checks: readonly OfflineReportCheck[];
  readonly [key: string]: unknown;
}

/** アーカイブ済み TLS 測定の検査行（attachArchivedReferences が読む欄だけ）。 */
interface ArchiveCheckLike {
  readonly id: unknown;
  readonly status?: unknown;
  readonly observedValue?: unknown;
  readonly evidence?: unknown;
}

/** アーカイブ済み TLS 測定（このモジュールが読む欄だけの構造）。 */
interface TlsArchiveLike {
  readonly observedAt: string;
  readonly checks: readonly ArchiveCheckLike[];
}

/** attachArchivedReferences の出力（証跡文字列を付け替えた基準レポート）。 */
interface AttachedReport {
  readonly target: string;
  readonly observedAt: string;
  readonly checks: readonly OfflineReportCheck[];
  readonly [key: string]: unknown;
}

/** レンダリングへ渡す最終レポート。 */
interface OfflineOutputReport extends AttachedReport {
  readonly offlineReplay: ReplayResult;
  readonly offlineRevocation?: BoundRevocationResult;
}

function readBaseline(path: string): SavedReport {
  const archive: unknown = parseJson(readBounded(path), 'Saved diagnosis');
  const report: unknown = isRecord(archive) ? (archive['report'] ?? archive) : archive;
  if (!isRecord(report)) {
    throw new Error('A saved diagnosis of the approved HTTPS root is required.');
  }
  const target: unknown = report['target'];
  const observedAt: unknown = report['observedAt'];
  const checksValue: unknown = report['checks'];
  const checksUnknown: readonly unknown[] = Array.isArray(checksValue) ? checksValue : [];
  if (target !== TARGET || typeof observedAt !== 'string'
      || !Number.isFinite(Date.parse(observedAt)) || Date.parse(observedAt) > Date.now()
      || !Array.isArray(checksValue) || checksUnknown.length === 0 || checksUnknown.length > 250) {
    throw new Error('A saved diagnosis of the approved HTTPS root is required.');
  }
  const checks: OfflineReportCheck[] = checksUnknown.map((entry: unknown) => (isRecord(entry) ? entry : {}));
  // The fixture result is generated only by the isolated worker in this process.
  const baseline: Record<string, unknown> = { ...report };
  delete baseline['offlineReplay'];
  delete baseline['offlineRevocation'];
  return { ...baseline, target, observedAt, checks };
}

function runReplay(fixturePath: string): ReplayResult {
  const fixture = readBounded(fixturePath);
  const inspect = (args: string[]) => spawnSync('docker', args, {
    env: DOCKER_ENV, timeout: 4_000, maxBuffer: REPLAY_BYTES, stdio: ['ignore', 'pipe', 'ignore'],
  });
  const context = inspect(['context', 'inspect', '--format', '{{.Endpoints.docker.Host}}']);
  const socketText: string = context.stdout.toString('utf8').trim();
  if (context.status !== 0 || !/^unix:\/\/\/[\w./@ -]+\.sock$/.test(socketText)) {
    throw new Error('Offline browser replay requires a local Docker Unix socket.');
  }
  const metadata = inspect(['image', 'inspect', '--format', '{{json .}}', REPLAY_IMAGE]);
  if (metadata.status !== 0) throw new Error('Build the local offline browser replay image before rendering.');
  const image: unknown = parseJson(metadata.stdout, 'Local browser replay image');
  if (!isRecord(image)) throw new Error('Local browser replay image configuration is unexpected.');
  const imageId: unknown = image['Id'];
  const config: unknown = image['Config'];
  if (typeof imageId !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(imageId) || image['Os'] !== 'linux' || image['Architecture'] !== 'amd64'
    || !isRecord(config) || config['User'] !== '1001:1001' || JSON.stringify(config['Entrypoint']) !== '["node","/replay/worker.mjs"]') {
    throw new Error('Local browser replay image configuration is unexpected.');
  }
  const container = 'securi-offline-' + randomUUID();
  const run = spawnSync('docker', [
    'run', '--name', container, '--pull=never', '--platform', 'linux/amd64', '--rm', '-i', '--init',
    '--network', 'none', '--user', '1001:1001', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
    '--read-only', '--tmpfs', '/tmp:rw,nosuid,nodev,size=96m', '--pids-limit', '128',
    '--memory', '512m', '--memory-swap', '512m', '--cpus', '1', '-e', 'HOME=/tmp',
    imageId,
  ], { env: DOCKER_ENV, input: fixture, timeout: 28_000, maxBuffer: REPLAY_BYTES, stdio: ['pipe', 'pipe', 'pipe'] });
  if (run.error !== undefined) {
    spawnSync('docker', ['rm', '-f', container], { env: DOCKER_ENV, timeout: 4_000, stdio: 'ignore' });
    throw new Error('Isolated browser replay failed to start or exceeded its deadline.');
  }
  if (run.status !== 0) throw new Error('Isolated browser replay did not produce a verified result.');
  const replay: unknown = parseJson(run.stdout, 'Browser replay result');
  return { ...(isRecord(replay) ? replay : {}), imageId };
}

function webStatusLabel(status: unknown): string | undefined {
  const key: unknown = status === 'unverified' ? 'unconfirmed' : status;
  if (typeof key !== 'string') return undefined;
  return STATUS_LABELS[key];
}

function attachArchivedReferences(report: SavedReport, archive: TlsArchiveLike): AttachedReport {
  const references = new Map<unknown, ArchiveCheckLike>(archive.checks.map((check): [unknown, ArchiveCheckLike] => [check.id, check]));
  return {
    ...report,
    checks: report.checks.map((check) => {
      const prior: ArchiveCheckLike | undefined = references.get(check.id);
      if (prior === undefined) return check;
      const status: string | undefined = webStatusLabel(prior.status);
      return {
        ...check,
        evidence: [check.evidence,
          `${EVIDENCE_LABEL}（${archive.observedAt}）の判定は ${String(status)}。今回の判定・採点・カバー率は元の診断時点の値です。`,
          prior.observedValue, prior.evidence].filter(Boolean).join(' '),
      };
    }),
  };
}

function verifyParity(html: string, web: string, pdf: Uint8Array, report: OfflineOutputReport, archive: TlsArchiveLike): void {
  const model = buildAuditReportModel(report);
  const offlineReplay = model.offlineReplay;
  if (offlineReplay === null) throw new Error('Invalid isolated browser replay result.');
  const summary = model.summary;
  if (summary === null) throw new Error('Invalid isolated browser replay result.');
  const text = spawnSync('pdftotext', ['-layout', '-', '-'], {
    input: pdf, timeout: 5_000, maxBuffer: INPUT_BYTES, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'],
  });
  if (text.status !== 0) throw new Error('PDF text verification requires pdftotext.');
  const comparable = (value: string): string => value.replace(/\s+/g, '');
  const offlineRevocation = model.offlineRevocation;
  let revocationMarkers: string[] = [];
  if (offlineRevocation !== null) {
    const detail: [string, string] | undefined = offlineRevocation.details[1];
    if (detail === undefined) throw new Error('Invalid bound certificate evidence.');
    revocationMarkers = [offlineRevocation.title, detail[1]];
  }
  const required: string[] = [summary.headline, model.coverageLine, offlineReplay.title,
    EVIDENCE_LABEL, archive.observedAt, ...revocationMarkers].map(comparable);
  if (report.offlineRevocation !== undefined && offlineRevocation === null) throw new Error('Invalid bound certificate evidence.');
  for (const rendered of [html, web, text.stdout]) {
    const contents: string = comparable(rendered);
    if (required.some((marker) => !contents.includes(marker))) throw new Error('Web, HTML and PDF evidence or assessment differs.');
  }
}

function requiredArg(args: ReadonlyMap<string, string>, key: string): string {
  const value: string | undefined = args.get(key);
  if (value === undefined) throw new Error(USAGE_MESSAGE);
  return value;
}

function parseArgs(input: readonly string[]): Map<string, string> {
  const args = new Map<string, string>();
  for (let i = 0; i < input.length; i += 2) {
    const key: string | undefined = input[i];
    const value: string | undefined = input[i + 1];
    if (key === undefined || !ALLOWED_OPTIONS.has(key) || value === undefined || value === '' || value.startsWith('--') || args.has(key)) {
      throw new Error('Unknown, duplicate, or incomplete offline diagnostic option.');
    }
    args.set(key, value);
  }
  const optional: number = REVOCATION_OPTIONS.filter((key) => args.has(key)).length;
  if (REQUIRED_OPTIONS.some((key) => !args.has(key)) || (optional !== 0 && optional !== REVOCATION_OPTIONS.length)) {
    throw new Error(USAGE_MESSAGE);
  }
  return args;
}

async function main(input: readonly string[]): Promise<void> {
  const args = parseArgs(input);
  const report = readBaseline(requiredArg(args, '--report'));
  const runDir: string = resolve(requiredArg(args, '--tls-run'));
  const sha256: string = requiredArg(args, '--tls-sha256');
  const archive = loadTlsArchive(runDir, sha256);
  const revocation: BoundRevocationResult | undefined = args.has('--revocation-kind') ? await verifyArchivedRevocation({
    kind: requiredArg(args, '--revocation-kind'), runDir, sourceSha256: sha256,
    leafPath: requiredArg(args, '--leaf'), issuerPath: requiredArg(args, '--issuer'), rootsPath: requiredArg(args, '--roots'),
    responsePath: requiredArg(args, '--revocation-response'),
  }) : undefined;
  if (revocation !== undefined && (revocation.archiveSha256 !== sha256 || revocation.archiveObservedAt !== archive.observedAt)) {
    throw new Error('Certificate evidence did not bind to the selected TLS archive.');
  }
  const directory: string = resolve(requiredArg(args, '--out'));
  const output: OfflineOutputReport = { ...attachArchivedReferences(report, archive), offlineReplay: runReplay(requiredArg(args, '--approved-fixture')),
    ...(revocation !== undefined ? { offlineRevocation: revocation } : {}) };
  const html: string = renderAuditHtml(output);
  const web: string = renderAuditPage({ job: { id: 'offline-preview', state: 'completed', target: output.target, report: output } })
    .replace('href="/results/offline-preview/report.html"', 'href="./report.html"')
    .replace('href="/results/offline-preview/report.pdf"', 'href="./report.pdf"');
  const pdf = renderAuditPdf(output);
  verifyParity(html, web, pdf, output, archive);
  await mkdir(directory, { mode: 0o700 });
  const options = { mode: 0o600, flag: 'wx' };
  await Promise.all([
    writeFile(join(directory, 'report.html'), html, options),
    writeFile(join(directory, 'web-preview.html'), web, options),
    writeFile(join(directory, 'report.pdf'), pdf, options),
    writeFile(join(directory, 'provenance.json'), JSON.stringify({
      source: 'saved-own-site-diagnosis-and-isolated-browser-fixture',
      target: output.target, reportObservedAt: report.observedAt, tlsObservedAt: archive.observedAt,
      tlsSourceSha256: requiredArg(args, '--tls-sha256'), replayMode: output.offlineReplay['mode'],
      replayImageId: output.offlineReplay.imageId,
      ...(revocation !== undefined ? { certificateEvidence: revocation } : {}),
      verified: ['Web preview', 'HTML', 'PDF'],
    }, null, 2) + '\n', options),
  ]);
  console.log(JSON.stringify({ output: directory, target: output.target, verified: ['Web preview', 'HTML', 'PDF'] }));
}

function isMainModule(): boolean {
  const entryArg: string | undefined = process.argv[1];
  if (entryArg === undefined || entryArg === '') return false;
  let entryPath: string;
  try {
    entryPath = realpathSync(entryArg);
  } catch {
    entryPath = resolve(entryArg);
  }
  const modulePath = fileURLToPath(import.meta.url);
  let realModulePath = modulePath;
  try {
    realModulePath = realpathSync(modulePath);
  } catch {
    // Fall back to the unresolved module path when it cannot be read.
  }
  return entryPath === realModulePath;
}

if (isMainModule()) {
  main(process.argv.slice(2)).catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
