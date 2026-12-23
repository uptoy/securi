#!/usr/bin/env node
import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import { spawnSync } from 'node:child_process';
import { closeSync, openSync, readSync, realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { setTimeout as wait } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

// secretscan:allow public Cloud Run service URLs (historical services, not credentials)
const ORIGINS = new Map<string, string>([
  ['canonical', 'https://portfolio-264012735928.asia-northeast1.run.app'], // secretscan:allow
  ['sakura', 'https://securi.aigent-works.com'],
  ['candidate', 'https://r2-verify---portfolio-sa2557sbaa-an.a.run.app'], // secretscan:allow
  ['shared-candidate', 'https://shared-verify---portfolio-sa2557sbaa-an.a.run.app'], // secretscan:allow
  ['shared-temporary', 'https://shared-temp---portfolio-sa2557sbaa-an.a.run.app'], // secretscan:allow
]);
const TARGET = getOwnTarget();
const JOB_PATH = /^\/results\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HTML_BYTES = 1_048_576;
const PDF_BYTES = 2_097_152;
const DEADLINE_MS = 45_000;

function readCredentialFd(fd: number): string[] {
  const buffer = Buffer.alloc(512);
  try {
    let count = 0;
    let lines = 0;
    while (count < buffer.length && readSync(fd, buffer, count, 1, null) === 1) {
      if (buffer[count] === 10) lines += 1;
      count += 1;
      if (lines === 2) break;
    }
    return buffer.toString('utf8', 0, count).split(/\r?\n/);
  } finally {
    buffer.fill(0);
  }
}

export function readCredentialTty(): string[] {
  let tty: number | undefined;
  try {
    tty = openSync('/dev/tty', 'r+');
    const input = spawnSync('/bin/bash', ['-c', [
      'IFS= read -r -s -p "Invite username: " username || exit 1',
      'printf "\\n" >&2',
      'IFS= read -r -s -p "Invite password: " password || exit 1',
      'printf "\\n" >&2',
      'printf "%s\\n%s\\n" "$username" "$password"',
    ].join('\n')], { stdio: [tty, 'pipe', tty], maxBuffer: 1024 });
    if (input.status !== 0) throw new Error('Credential input failed.');
    try {
      return input.stdout.toString('utf8').split('\n');
    } finally {
      input.stdout.fill(0);
    }
  } finally {
    if (tty !== undefined) closeSync(tty);
  }
}

function hasControlCharacters(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

function basicAuthorization(username: string | undefined, password: string | undefined): string {
  const usernameText = username ?? '';
  const passwordText = password ?? '';
  if (!/^[a-zA-Z0-9_.@-]{1,128}$/.test(usernameText)
      || passwordText.length < 1 || passwordText.length > 256 || hasControlCharacters(passwordText)) {
    throw new Error('Invalid invite credential input.');
  }
  const header = 'Basic ' + Buffer.from(usernameText + ':' + passwordText).toString('base64');
  if (header.length > 600) throw new Error('Invalid invite credential input.');
  return header;
}

async function readBody(response: Response, limit: number, label: string): Promise<Buffer> {
  if (response.body === null || Number(response.headers.get('content-length')) > limit) {
    await response.body?.cancel();
    throw new Error(`${label}: missing or oversized body.`);
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return Buffer.concat(chunks, total);
      total += value.byteLength;
      if (total > limit) throw new Error(`${label}: oversized body.`);
      chunks.push(value);
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export function formatText(html: string): string {
  return html.replace(/<\s*(style|script)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, '')
    .replace(/<[^>]*>/g, ' ').replace(/&nbsp;|&#160;/g, ' ');
}

export interface OfflineReplaySummary {
  assets: number;
  runtimeScripts: number;
  cookies: number;
}

export interface MetricsResult {
  grade: string;
  total: number;
  determined: number;
  unconfirmed: number;
  notApplicable: number;
  percent: number;
  applicable?: number;
  mode?: string;
  dnssec?: string;
  modernTlsVerified?: boolean;
  registeredDkimSelectorsPresent?: boolean;
  carpathianReportPresent?: boolean;
  carpathianGeneratedAt?: string;
  ocspResponderAdvertised?: boolean;
  offlineReplay?: OfflineReplaySummary;
  boundTlsReference?: boolean;
}

export function metrics(text: string, mode: string | undefined): MetricsResult {
  // PDF text extraction may insert whitespace inside labels, URLs and decimal values.
  // Strip invisible formatting characters first (zero-width spaces, bidi
  // controls, word joiners, variation selectors, ...): inside a label or a
  // fraction they would otherwise cut the token and hide a pre-v3 numeric
  // headline behind a second, valid-looking one (AL73, ex-AL64).
  const cleaned = text.replace(
    /(?:\u00AD|\u034F|\u061C|\u180E|[\u200B-\u200F]|[\u202A-\u202E]|[\u2060-\u2064]|[\u206A-\u206F]|\uFE00|\uFE01|\uFE02|\uFE03|\uFE04|\uFE05|\uFE06|\uFE07|\uFE08|\uFE09|\uFE0A|\uFE0B|\uFE0C|\uFE0D|\uFE0E|\uFE0F|\uFEFF|[\uFFF9-\uFFFB])/g, '');
  const compact = cleaned.replace(/\s/g, '');
  // Collapse whitespace runs to one space for the headline: PDF-inserted
  // whitespace is tolerated, but a collapsed space still marks the boundary
  // after the grade (removing it entirely would merge the grade with the
  // following word, as in the compacted text).
  const spaced = cleaned.replace(/\s+/g, ' ');
  // v3 headline is letter-only (`総合評価：A`); a trailing `（NN/100）` is the
  // pre-v3 numeric format and must not match (stale deployment pin). Anchor
  // to the first headline-shaped occurrence so a later headline cannot rescue
  // a numeric/withheld first one. A bare section title (`総合評価` without a
  // colon, as in the HTML overview heading) declares no grade, so the colon
  // is required. The grade is optional in the match so a first headline with
  // a missing, lowercase or withheld grade still anchors here and fails
  // below instead of being skipped.
  const headline = spaced.match(/総\s*合\s*評\s*価\s*[:：]\s*([SABCD])?/);
  const headlineGrade = headline?.[1];
  const gradeEnd = headline !== null ? (headline.index ?? 0) + headline[0].length : -1;
  // Require a boundary right after the single grade character: end of text,
  // whitespace or a separator. A following letter/digit/mark continues the
  // grade token (`AB`, `A点`, `A1`, a combining mark) and is not a boundary.
  const afterGrade = headlineGrade !== undefined ? spaced[gradeEnd] : undefined;
  const boundary = headlineGrade !== undefined
    ? afterGrade === undefined || !/[\p{L}\p{N}\p{M}]/u.test(afterGrade)
    : false;
  // Headline interval: from the grade to the earlier of the coverage block
  // (`診断結果`, the next block) and 200 characters, extended to the closing
  // parenthesis when a parenthetical follows the grade immediately. The
  // pre-v3 numeric suffix lives in that parenthetical, so filler inside it
  // (Japanese text, a long numerator) must not push the fraction past the
  // old 12-character window (AL73, ex-AL64). Checked on the compacted
  // interval text so PDF-inserted whitespace cannot stretch the fraction
  // past the window either.
  let intervalEnd = Math.min(spaced.length, gradeEnd + 200);
  const coverageIdx = headlineGrade !== undefined ? spaced.indexOf('診断結果', gradeEnd) : -1;
  if (coverageIdx !== -1) intervalEnd = Math.min(intervalEnd, coverageIdx);
  if (headlineGrade !== undefined) {
    const parenIdx = gradeEnd + (spaced.slice(gradeEnd).match(/^\s*/)?.[0]?.length ?? 0);
    const closeCh = spaced[parenIdx] === '（' ? '）' : spaced[parenIdx] === '(' ? ')' : undefined;
    if (closeCh !== undefined) {
      const closeIdx = spaced.indexOf(closeCh, parenIdx + 1);
      if (closeIdx !== -1) intervalEnd = Math.max(intervalEnd, closeIdx + 1);
    }
  }
  const interval = headlineGrade !== undefined ? spaced.slice(gradeEnd, intervalEnd) : '';
  const intervalCompact = interval.replace(/\s/g, '')
    .replace(/[０-９]/g, (ch) => String(ch.charCodeAt(0) - 0xff10));
  const numericNearGrade = /\d+[/／]\d+/.test(intervalCompact);
  // A second headline-shaped occurrence inside the same interval also
  // rejects: a distant second headline must not rescue (or contradict) the
  // first. The colon is required, so a bare mention such as the real
  // report's `総合評価の内訳` summary declares no grade and is not counted.
  const secondHeadline = /総\s*合\s*評\s*価\s*[:：]/.test(interval);
  // Grade continuation across a separator (`A 点`, `A-点`, `A（点）`, `A 1`):
  // the direct forms (`A点`, `A1`) already fail the boundary check, so the
  // first letter/digit content in the interval must not be `点` or a digit
  // either. Legitimate reports follow the grade with the status label/note
  // (letter-first), as in the real HTML/PDF headline blocks.
  const continuationRest = intervalCompact.replace(/^[^\p{L}\p{N}]+/u, '');
  const continuation = continuationRest.startsWith('点') || /^[0-9]/.test(continuationRest);
  const grade = headlineGrade !== undefined && boundary && !numericNearGrade && !secondHeadline && !continuation
    ? headlineGrade : undefined;
  // Coverage line as emitted (`... %（判定済み 17 ÷ 対象 19 項目）`); `compact`
  // has already removed the whitespace around `÷`, so the fraction is
  // matched without it. Groups 7/8 are the fraction numerator/denominator.
  const coverage = compact.match(/診断結果(\d+)項目[／/]判定済み(\d+)項目[／/]未確認(\d+)項目[／/]対象外(\d+)項目(?:[／/]未実施(\d+)項目)?[／/]診断カバー率(\d{1,3}\.\d)%(?:（判定済み(\d+)÷対象(\d+)項目）)?/);
  if (grade === undefined || coverage === null || !compact.includes(TARGET)) throw new Error('Report target, assessment or coverage is missing.');
  const total = Number(coverage[1]);
  const determined = Number(coverage[2]);
  const unconfirmed = Number(coverage[3]);
  const notApplicable = Number(coverage[4]);
  const notRun = coverage[5] === undefined ? 0 : Number(coverage[5]);
  const percent = Number(coverage[6]);
  const ratioDetermined = coverage[7] === undefined ? undefined : Number(coverage[7]);
  const applicable = coverage[8] === undefined ? undefined : Number(coverage[8]);
  const denominator = applicable ?? (total - notApplicable + notRun);
  if (total === 0 || total !== determined + unconfirmed + notApplicable
      || (applicable !== undefined && applicable !== determined + unconfirmed + notRun)
      || (ratioDetermined !== undefined && ratioDetermined !== determined)
      || Number((100 * determined / denominator).toFixed(1)) !== percent) throw new Error('Report metrics are inconsistent.');
  const assessment = { grade, total, determined, unconfirmed, notApplicable, percent,
    ...(applicable === undefined ? {} : { applicable }) };
  if (mode !== undefined && mode !== '') {
    const modeLabel = mode === 'simple' ? '簡易診断' : '詳細診断';
    if (applicable === undefined || !compact.includes('診断モード' + modeLabel)
        || compact.includes('詳細モードの追加診断') !== (mode === 'detailed')) {
      throw new Error('Report did not render the requested diagnosis mode.');
    }
    if (mode === 'simple') return { ...assessment, mode };
  }
  const replayTitle = 'オフラインのブラウザー再生（参考）';
  const replayBlock = compact.includes(replayTitle) ? compact.split(replayTitle).at(-1)?.slice(0, 1500) ?? '' : '';
  const replayAssets = replayBlock.match(/文書1件、資産(\d+)件/u)?.[1];
  const replayRuntimeScripts = replayBlock.match(/実行時のスクリプト起点(\d+)件/u)?.[1];
  const replayCookies = replayBlock.match(/ブラウザーのCookie(\d+)件/u)?.[1];
  if (replayBlock !== '' && [replayAssets, replayRuntimeScripts, replayCookies].some(value => value === undefined)) {
    throw new Error('Offline replay summary is incomplete.');
  }
  const carpathianGeneratedAt = compact.match(/Carpathian,LLC.{0,200}?生成(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z)/u)?.[1];
  const dnssec = ['署名を検証済み', '署名の保護なし', '署名の検証に失敗', '検証結果を取得できず', '未確認（照会していません）']
    .filter(label => compact.includes('観測値' + label));
  if (dnssec.length > 1) throw new Error('Report DNSSEC result is ambiguous.');
  const dnssecLabel: string | undefined = dnssec[0];
  return { ...assessment, ...(mode !== undefined && mode !== '' ? { mode } : {}),
    ...(dnssecLabel !== undefined ? { dnssec: dnssecLabel } : {}),
    ...(compact.includes('TLS1.2・TLS1.3で接続成立') && { modernTlsVerified: true }),
    ...(compact.includes(`brevo1._domainkey.${getOwnHost()}`) && compact.includes(`brevo2._domainkey.${getOwnHost()}`)
      && { registeredDkimSelectorsPresent: true }),
    ...(compact.includes('接続IPの照合（Carpathianの観測リスト）') && { carpathianReportPresent: true }),
    ...(carpathianGeneratedAt !== undefined && { carpathianGeneratedAt }),
    ...(compact.includes('リーフ証明書にOCSP照会先の記載なし') && { ocspResponderAdvertised: false }),
    ...(compact.includes('リーフ証明書にOCSP照会先の記載あり') && { ocspResponderAdvertised: true }),
    ...(replayBlock !== '' && { offlineReplay: { assets: Number(replayAssets),
      runtimeScripts: Number(replayRuntimeScripts), cookies: Number(replayCookies) } }),
    ...(compact.includes('今回の接続と同じサーバー証明書に対応付けた保存済みTLS証跡（参考）')
      && { boundTlsReference: true }),
  };
}

function pdfText(bytes: Buffer): string {
  if (bytes.subarray(0, 5).toString() !== '%PDF-') throw new Error('Missing PDF signature.');
  const result = spawnSync('pdftotext', ['-layout', '-', '-'], {
    input: bytes, timeout: 5_000, maxBuffer: HTML_BYTES, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'],
  });
  if (result.status !== 0) throw new Error('PDF text extraction failed. Check pdftotext installation.');
  return result.stdout;
}

export interface VerifyCloudRunOptions {
  destination: string;
  username: string | undefined;
  password: string | undefined;
  mode?: string | undefined;
  fetchImpl?: typeof fetch | undefined;
}

export interface VerifyCloudRunSummary extends MetricsResult {
  destination: string;
  target: string;
}

type RequestOptionsBase = {
  method?: string | undefined;
  body?: URLSearchParams | null | undefined;
  expected?: number | undefined;
  type?: string | undefined;
};
type RequestOptionsWithLimit = RequestOptionsBase & { limit: number };
type RequestOptionsWithoutLimit = RequestOptionsBase & { limit?: undefined };
type RequestOptions = RequestOptionsBase & { limit?: number | undefined };

export async function verifyCloudRun({ destination, username, password, mode, fetchImpl = fetch }: VerifyCloudRunOptions): Promise<VerifyCloudRunSummary> {
  const origin = ORIGINS.get(destination);
  if (origin === undefined) throw new Error('Unknown verification destination.');
  const requestOrigin: string = origin;
  if (mode !== undefined && !['simple', 'detailed'].includes(mode)) throw new Error('Unknown registered diagnosis mode.');
  const authorization = basicAuthorization(username, password);
  const overall = AbortSignal.timeout(DEADLINE_MS);
  async function request(path: string, options: RequestOptionsWithLimit): Promise<Buffer>;
  async function request(path: string, options: RequestOptionsWithoutLimit): Promise<string | null>;
  async function request(path: string, options: RequestOptions): Promise<Buffer | string | null> {
    const { method = 'GET', body = null, expected = 200, type, limit } = options;
    const headers: Record<string, string> = { authorization };
    if (method === 'POST') headers['origin'] = requestOrigin;
    if (body !== null) headers['content-type'] = 'application/x-www-form-urlencoded';
    const signal = AbortSignal.any([overall, AbortSignal.timeout(method === 'POST' ? 25_000 : 8_000)]);
    let response: Response;
    try {
      response = await fetchImpl(requestOrigin + path, { method, body, headers, redirect: 'manual', signal });
    } catch {
      throw new Error(`${method} ${path}: request failed or timed out.`);
    }
    if (response.status !== expected) {
      await response.body?.cancel();
      const basicRejected = response.status === 401 && /^Basic realm="Portfolio"(?:,|$)/i
        .test(response.headers.get('www-authenticate') ?? '');
      const phase = response.status === 401 ? (basicRejected ? ' Portfolio Basic authentication rejected.' : ' No Portfolio Basic challenge received.') : '';
      throw new Error(`${method} ${path}: HTTP ${String(response.status)}, expected ${String(expected)}.${phase}`);
    }
    if (type !== undefined && type !== '' && response.headers.get('content-type')?.split(';')[0]?.trim() !== type) {
      await response.body?.cancel();
      throw new Error(`${method} ${path}: unexpected response type.`);
    }
    if (limit !== undefined && limit !== 0 && !Number.isNaN(limit)) return readBody(response, limit, path);
    await response.body?.cancel();
    return response.headers.get('location');
  }

  const landing = await request('/', { type: 'text/html', limit: HTML_BYTES });
  if (!/<form\b[^>]*\baction="\/diagnosis"/i.test(landing.toString('utf8'))) {
    throw new Error('Diagnostic entry form not found.');
  }
  const form = new URLSearchParams({ url: TARGET });
  if (mode !== undefined && mode !== '') form.set('mode', mode);
  const job = await request('/diagnosis', { method: 'POST', expected: 303, body: form });
  if (typeof job !== 'string' || !JOB_PATH.test(job)) throw new Error('Unexpected diagnostic result path.');
  const redirect = await request(job + '/run', { method: 'POST', expected: 303 });
  if (redirect !== job) throw new Error('Unexpected execution result path.');
  for (;;) {
    const body = await request(job + '/status', { type: 'application/json', limit: 4096 });
    let state: unknown;
    try {
      const parsed: unknown = JSON.parse(body.toString('utf8'));
      state = parsed !== null && typeof parsed === 'object' && 'state' in parsed ? parsed.state : undefined;
    } catch {
      throw new Error('Diagnostic status returned invalid JSON.');
    }
    if (state === 'completed') break;
    if (state !== 'running' && state !== 'queued') throw new Error('Diagnostic job did not complete.');
    await wait(300, undefined, { signal: overall });
  }

  const result = await request(job, { type: 'text/html', limit: HTML_BYTES });
  const html = await request(job + '/report.html', { type: 'text/html', limit: HTML_BYTES });
  const pdf = await request(job + '/report.pdf', { type: 'application/pdf', limit: PDF_BYTES });
  const expectedMetrics = metrics(formatText(result.toString('utf8')), mode);
  const verified = [metrics(formatText(html.toString('utf8')), mode), metrics(pdfText(pdf), mode)];
  if (verified.some((entry) => JSON.stringify(entry) !== JSON.stringify(expectedMetrics))) {
    throw new Error('Web, HTML and PDF metrics differ.');
  }
  return { destination, target: TARGET, ...expectedMetrics };
}

async function main(args: string[]): Promise<void> {
  const [destination, ...options] = args;
  const fd = options.find(option => /^--credential-fd=([3-9]|[1-9]\d{1,2})$/.test(option));
  const mode = options.find(option => /^--mode=(simple|detailed)$/.test(option));
  if (destination === undefined || !ORIGINS.has(destination) || options.length !== Number(Boolean(fd)) + Number(Boolean(mode))) {
    throw new Error('Usage: node bin/verify-cloud-run.mjs <destination> [--credential-fd=N] [--mode=simple|detailed]');
  }
  if (spawnSync('pdftotext', ['-v'], { stdio: 'ignore', timeout: 2_000 }).status !== 0) {
    throw new Error('pdftotext is required for PDF verification.');
  }
  const [username, password] = fd !== undefined ? readCredentialFd(Number(fd.split('=')[1])) : readCredentialTty();
  const summary = await verifyCloudRun({ destination, username, password, mode: mode?.split('=')[1] });
  console.log(JSON.stringify(summary, null, 2));
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (entry === undefined || entry === '') return false;
  let entryPath: string;
  try {
    entryPath = realpathSync(entry);
  } catch {
    entryPath = resolve(entry);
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
