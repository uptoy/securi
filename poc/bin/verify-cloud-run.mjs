#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { closeSync, openSync, readSync, realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { setTimeout as wait } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const ORIGINS = new Map([
  ['canonical', 'https://portfolio-264012735928.asia-northeast1.run.app'],
  ['sakura', 'https://securi.aigent-works.com'],
  ['candidate', 'https://r2-verify---portfolio-sa2557sbaa-an.a.run.app'],
  ['shared-candidate', 'https://shared-verify---portfolio-sa2557sbaa-an.a.run.app'],
  ['shared-temporary', 'https://shared-temp---portfolio-sa2557sbaa-an.a.run.app'],
]);
const TARGET = 'https://aigent-ace.com/';
const JOB_PATH = /^\/results\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HTML_BYTES = 1_048_576;
const PDF_BYTES = 2_097_152;
const DEADLINE_MS = 45_000;

function readCredentialFd(fd) {
  const buffer = Buffer.alloc(512);
  try {
    let count = 0;
    let lines = 0;
    while (count < buffer.length && readSync(fd, buffer, count, 1) === 1) {
      if (buffer[count] === 10) lines += 1;
      count += 1;
      if (lines === 2) break;
    }
    return buffer.toString('utf8', 0, count).split(/\r?\n/);
  } finally {
    buffer.fill(0);
  }
}

export function readCredentialTty() {
  let tty;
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

function basicAuthorization(username, password) {
  if (!/^[a-zA-Z0-9_.@-]{1,128}$/.test(username ?? '')
      || !/^[^\x00-\x1f\x7f]{1,256}$/.test(password ?? '')) {
    throw new Error('Invalid invite credential input.');
  }
  const header = 'Basic ' + Buffer.from(username + ':' + password).toString('base64');
  if (header.length > 600) throw new Error('Invalid invite credential input.');
  return header;
}

async function readBody(response, limit, label) {
  if (!response.body || Number(response.headers.get('content-length')) > limit) {
    await response.body?.cancel();
    throw new Error(`${label}: missing or oversized body.`);
  }
  const reader = response.body.getReader();
  const chunks = [];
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

function formatText(html) {
  return html.replace(/<\s*(style|script)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, '')
    .replace(/<[^>]*>/g, ' ').replace(/&nbsp;|&#160;/g, ' ');
}

function metrics(text, mode) {
  // PDF text extraction may insert whitespace inside labels, URLs and decimal values.
  const compact = text.replace(/\s/g, '');
  const grade = compact.match(/総合評価[:：]([SABCD])[（(](\d{1,3})\/100[）)]/);
  const coverage = compact.match(/診断結果(\d+)項目[／/]判定済み(\d+)項目[／/]未確認(\d+)項目[／/]対象外(\d+)項目[／/]診断カバー率(\d{1,3}\.\d)%(?:（判定済み÷診断対象(\d+)項目）)?/);
  if (!grade || !coverage || !compact.includes(TARGET)) throw new Error('Report target, assessment or coverage is missing.');
  const [total, determined, unconfirmed, notApplicable, percent] = coverage.slice(1, 6).map(Number);
  const applicable = coverage[6] === undefined ? undefined : Number(coverage[6]);
  const denominator = applicable ?? total;
  const score = Number(grade[2]);
  if (score > 100 || !total || total !== determined + unconfirmed + notApplicable
      || (applicable !== undefined && applicable !== determined + unconfirmed)
      || Number((100 * determined / denominator).toFixed(1)) !== percent) throw new Error('Report metrics are inconsistent.');
  const assessment = { grade: grade[1], score, total, determined, unconfirmed, notApplicable, percent,
    ...(applicable === undefined ? {} : { applicable }) };
  if (mode) {
    const modeLabel = mode === 'simple' ? '簡易診断' : '詳細診断';
    if (applicable === undefined || !compact.includes('診断モード' + modeLabel)
        || compact.includes('詳細モードの追加診断') !== (mode === 'detailed')) {
      throw new Error('Report did not render the requested diagnosis mode.');
    }
    if (mode === 'simple') return { ...assessment, mode };
  }
  const replayTitle = 'オフラインのブラウザー再生（参考）';
  const replayBlock = compact.includes(replayTitle) ? compact.split(replayTitle).at(-1).slice(0, 1500) : '';
  const replayAssets = replayBlock.match(/文書1件、資産(\d+)件/u)?.[1];
  const replayRuntimeScripts = replayBlock.match(/実行時のスクリプト起点(\d+)件/u)?.[1];
  const replayCookies = replayBlock.match(/ブラウザーのCookie(\d+)件/u)?.[1];
  if (replayBlock && [replayAssets, replayRuntimeScripts, replayCookies].some(value => value === undefined)) {
    throw new Error('Offline replay summary is incomplete.');
  }
  const carpathianGeneratedAt = compact.match(/Carpathian,LLC.{0,200}?生成(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z)/u)?.[1];
  const dnssec = ['署名を検証済み', '署名の保護なし', '署名の検証に失敗', '検証結果を取得できず', '未確認（照会していません）']
    .filter(label => compact.includes('観測値' + label));
  if (dnssec.length > 1) throw new Error('Report DNSSEC result is ambiguous.');
  return { ...assessment, ...(mode ? { mode } : {}),
    ...(dnssec.length && { dnssec: dnssec[0] }),
    ...(compact.includes('TLS1.2・TLS1.3で接続成立') && { modernTlsVerified: true }),
    ...(compact.includes('brevo1._domainkey.aigent-ace.com') && compact.includes('brevo2._domainkey.aigent-ace.com')
      && { registeredDkimSelectorsPresent: true }),
    ...(compact.includes('接続IPの照合（Carpathianの観測リスト）') && { carpathianReportPresent: true }),
    ...(carpathianGeneratedAt && { carpathianGeneratedAt }),
    ...(compact.includes('リーフ証明書にOCSP照会先の記載なし') && { ocspResponderAdvertised: false }),
    ...(compact.includes('リーフ証明書にOCSP照会先の記載あり') && { ocspResponderAdvertised: true }),
    ...(replayBlock && { offlineReplay: { assets: Number(replayAssets),
      runtimeScripts: Number(replayRuntimeScripts), cookies: Number(replayCookies) } }),
    ...(compact.includes('今回の接続と同じサーバー証明書に対応付けた保存済みTLS証跡（参考）')
      && { boundTlsReference: true }),
  };
}

function pdfText(bytes) {
  if (bytes.subarray(0, 5).toString() !== '%PDF-') throw new Error('Missing PDF signature.');
  const result = spawnSync('pdftotext', ['-layout', '-', '-'], {
    input: bytes, timeout: 5_000, maxBuffer: HTML_BYTES, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'],
  });
  if (result.status !== 0) throw new Error('PDF text extraction failed. Check pdftotext installation.');
  return result.stdout;
}

export async function verifyCloudRun({ destination, username, password, mode, fetchImpl = fetch }) {
  const origin = ORIGINS.get(destination);
  if (!origin) throw new Error('Unknown verification destination.');
  if (mode !== undefined && !['simple', 'detailed'].includes(mode)) throw new Error('Unknown registered diagnosis mode.');
  const authorization = basicAuthorization(username, password);
  const overall = AbortSignal.timeout(DEADLINE_MS);
  const request = async (path, { method = 'GET', body, expected = 200, type, limit }) => {
    const headers = { authorization };
    if (method === 'POST') headers.origin = origin;
    if (body) headers['content-type'] = 'application/x-www-form-urlencoded';
    const signal = AbortSignal.any([overall, AbortSignal.timeout(method === 'POST' ? 25_000 : 8_000)]);
    let response;
    try {
      response = await fetchImpl(origin + path, { method, body, headers, redirect: 'manual', signal });
    } catch {
      throw new Error(`${method} ${path}: request failed or timed out.`);
    }
    if (response.status !== expected) {
      await response.body?.cancel();
      const basicRejected = response.status === 401 && /^Basic realm="Portfolio"(?:,|$)/i
        .test(response.headers.get('www-authenticate') ?? '');
      const phase = response.status === 401 ? (basicRejected ? ' Portfolio Basic authentication rejected.' : ' No Portfolio Basic challenge received.') : '';
      throw new Error(`${method} ${path}: HTTP ${response.status}, expected ${expected}.${phase}`);
    }
    if (type && response.headers.get('content-type')?.split(';')[0].trim() !== type) {
      await response.body?.cancel();
      throw new Error(`${method} ${path}: unexpected response type.`);
    }
    if (limit) return readBody(response, limit, path);
    await response.body?.cancel();
    return response.headers.get('location');
  };

  const landing = await request('/', { type: 'text/html', limit: HTML_BYTES });
  if (!/<form\b[^>]*\baction="\/diagnosis"/i.test(landing.toString('utf8'))) {
    throw new Error('Diagnostic entry form not found.');
  }
  const form = new URLSearchParams({ url: TARGET });
  if (mode) form.set('mode', mode);
  const job = await request('/diagnosis', { method: 'POST', expected: 303, body: form });
  if (typeof job !== 'string' || !JOB_PATH.test(job)) throw new Error('Unexpected diagnostic result path.');
  const redirect = await request(job + '/run', { method: 'POST', expected: 303 });
  if (redirect !== job) throw new Error('Unexpected execution result path.');
  for (;;) {
    const body = await request(job + '/status', { type: 'application/json', limit: 4096 });
    let state;
    try {
      state = JSON.parse(body.toString('utf8'))?.state;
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

async function main(args) {
  const [destination, ...options] = args;
  const fd = options.find(option => /^--credential-fd=([3-9]|[1-9]\d{1,2})$/.test(option));
  const mode = options.find(option => /^--mode=(simple|detailed)$/.test(option));
  if (!ORIGINS.has(destination) || options.length !== Number(Boolean(fd)) + Number(Boolean(mode))) {
    throw new Error('Usage: node bin/verify-cloud-run.mjs <destination> [--credential-fd=N] [--mode=simple|detailed]');
  }
  if (spawnSync('pdftotext', ['-v'], { stdio: 'ignore', timeout: 2_000 }).status !== 0) {
    throw new Error('pdftotext is required for PDF verification.');
  }
  const [username, password] = fd ? readCredentialFd(Number(fd.split('=')[1])) : readCredentialTty();
  const summary = await verifyCloudRun({ destination, username, password, mode: mode?.split('=')[1] });
  console.log(JSON.stringify(summary, null, 2));
}

function isMainModule() {
  if (!process.argv[1]) return false;
  let entryPath;
  try {
    entryPath = realpathSync(process.argv[1]);
  } catch {
    entryPath = resolve(process.argv[1]);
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
  main(process.argv.slice(2)).catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
