import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { renderAuditPage } from './web-ui.mjs';
import { renderAuditHtml, renderAuditPdf } from './web-report.mjs';
import { createWebAudit, WEB_DIAGNOSTIC_PHASES as phases } from './web-audit.mjs';
import { parsePublicAuditTarget, validatePassiveTarget } from './web-passive.mjs';

const idRoute = /^\/results\/([0-9a-f-]{36})(?:\/(report\.html|report\.pdf|run|status))?$/;
const dashboardCsp = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'";
const auditIntervalMs = 10_000;
const maxJobs = 20;
const retentionMs = 30 * 60 * 1000;
const REGISTERED_MODES = new Set(['simple', 'detailed']);
const FORM_MODES = new Set([...REGISTERED_MODES, 'public', 'verified', 'challenge']);

const progressScript = `'use strict';
const panel = document.querySelector('[data-audit-progress]');
if (panel) {
  const progress = panel.querySelector('progress');
  const label = panel.querySelector('[role=status]');
  const steps = Array.from(panel.querySelectorAll('[data-audit-step]'));
  const started = performance.now();
  const maxPollingMs = 30 * 60_000;
  let timer;
  let stopped = false;
  const stop = () => {
    stopped = true;
    clearTimeout(timer);
  };
  const refresh = async () => {
    if (stopped) return;
    if (performance.now() - started >= maxPollingMs) {
      label.textContent = '進捗の取得を終了しました。結果を確認するにはページを再読み込みしてください。';
      stop();
      return;
    }
    try {
      const response = await fetch(location.pathname + '/status', { signal: AbortSignal.timeout(4000) });
      if (response.status === 401 || response.status === 404) {
        label.textContent = '診断情報を取得できませんでした。トップページから再試行してください。';
        stop();
        return;
      }
      if (response.ok) {
        const status = await response.json();
        if (status.state === 'completed' || status.state === 'failed') {
          stop();
          location.reload();
          return;
        }
        if (status.message && label.textContent !== status.message) label.textContent = status.message;
        progress.value = steps.filter(step => Number(step.dataset.auditStep) < status.step).length;
        for (const step of steps) {
          if (Number(step.dataset.auditStep) === status.step) step.setAttribute('aria-current', 'step');
          else step.removeAttribute('aria-current');
        }
      }
    } catch {}
    if (!stopped) timer = setTimeout(refresh, performance.now() - started < 30_000 ? 1_000 : 5_000);
  };
  timer = setTimeout(refresh, 500);
  if (panel.dataset.auditProgress === 'queued') {
    fetch(location.pathname + '/run', { method: 'POST', redirect: 'manual' }).then(response => {
      if (response.type === 'opaqueredirect') {
        stop();
        location.reload();
      } else {
        label.textContent = '診断を開始できませんでした。ページを再読み込みしてください。';
      }
    }).catch(() => {
      label.textContent = '開始時の応答を受信できませんでした。診断の状態を確認しています。';
    });
  }
}
`;

function redirect(response, id) {
  response.writeHead(303, { Location: '/results/' + id });
  response.end();
}

function html(response, status, body, headOnly = false) {
  response.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': dashboardCsp, 'Referrer-Policy': 'same-origin' });
  response.end(headOnly ? undefined : body);
}

async function readTarget(request) {
  if (request.headersDistinct['content-type']?.length !== 1
      || request.headers['content-type']?.split(';')[0].trim() !== 'application/x-www-form-urlencoded') {
    throw new Error('Invalid form.');
  }
  const chunks = [];
  let length = 0;
  for await (const chunk of request) {
    length += chunk.length;
    if (length > 2048) {
      // Returning out of the iterator destroys the request. Never continue reading an oversized body.
      throw new Error('Oversized form.');
    }
    chunks.push(chunk);
  }
  const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
  const values = form.getAll('url');
  if (values.length !== 1) throw new Error('Invalid form.');
  const modes = form.getAll('mode');
  if (modes.length > 1) throw new Error('Invalid form.');
  return { url: values[0], mode: modes[0] };
}

export function createAuditRoutes({ allowPublicChecks = false, allowPublicLookup = false, proofSecret, reportAudience = 'internal', verificationOrigin, inspectOwnScripts = false, validateDnssec, inspectModernTls = false, inspectCrawl = false, replayOwnPage, tlsReference, offlineRevocation,
  inspectWebCheck = false, webCheck, webCheckFetchJson, webCheckBaseUrl, webCheckTimeoutMs, webCheckDeadlineMs,
  beginDiagnosticLease, makeProofResolver = () => new Resolver(), allowedHosts, origin, audit, dkimByHost, advisories, productAdvisories, kevCatalog, lifecycle, localPsbl, feodo, carpathian, refreshCarpathian }) {
  if (reportAudience !== 'internal' && reportAudience !== 'external') throw new Error('Unknown report audience.');
  if (beginDiagnosticLease !== undefined && typeof beginDiagnosticLease !== 'function') {
    throw new Error('A diagnostic lease callback must be a function.');
  }
  const parsedOrigin = new URL(origin);
  if (parsedOrigin.origin !== origin || (parsedOrigin.protocol !== 'https:'
    && !(parsedOrigin.protocol === 'http:' && parsedOrigin.hostname === '127.0.0.1'))) {
    throw new Error('An exact audit origin is required.');
  }
  const verification = verificationOrigin === undefined ? null : new URL(verificationOrigin);
  if (verification && (verification.protocol !== 'https:' || verification.origin !== verificationOrigin
    || !verification.hostname.endsWith('.run.app') || !verification.hostname.includes('---'))) {
    throw new Error('An exact tagged Cloud Run verification origin is required.');
  }
  const acceptsFormOrigin = (request) => {
    if (request.headersDistinct.origin?.length !== 1) return false;
    const supplied = request.headers.origin;
    return supplied === origin || Boolean(verification && supplied === verification.origin
      && request.headers.host === verification.host);
  };
  if (!Array.isArray(allowedHosts) || !allowedHosts.length || allowedHosts.length > 20
    || allowedHosts.some(host => validatePassiveTarget('https://' + host + '/', [host]) !== 'https://' + host + '/')) {
    throw new Error('An exact diagnosis allowlist is required.');
  }
  // An injected audit bypasses every forwarded flag below, Web-Check included.
  const runAudit = audit ?? createWebAudit({ allowedHosts, dkimByHost, advisories, productAdvisories, kevCatalog, lifecycle, localPsbl, feodo, carpathian, refreshCarpathian, inspectOwnScripts, validateDnssec, inspectModernTls, inspectCrawl, replayOwnPage, tlsReference, offlineRevocation, inspectWebCheck, webCheck, webCheckFetchJson, webCheckBaseUrl, webCheckTimeoutMs, webCheckDeadlineMs });
  const jobs = new Map();
  const proofKey = allowPublicChecks ? (proofSecret ?? randomBytes(32)) : null;

  function proofFor(host, owner) {
    return {
      name: '_securi-verify.' + host,
      value: 'securi=' + createHmac('sha256', proofKey).update(JSON.stringify([host, owner])).digest('hex'),
    };
  }

  async function hasProof({ name, value }) {
    const resolver = makeProofResolver();
    let timer;
    try {
      const deadline = new Promise(resolve => {
        timer = setTimeout(() => {
          resolve([]);
          try { resolver.cancel(); } catch { /* The deadline still applies. */ }
        }, 2500);
      });
      const records = await Promise.race([resolver.resolveTxt(name + '.'), deadline]);
      return records.some(record => record.join('') === value);
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
    }
  }
  let running = false;
  let nextStart = 0;

  const auditPage = (props) => renderAuditPage({ allowPublicChecks, allowPublicLookup, allowedHosts, audience: reportAudience, ...props });
  const dashboard = (response, error, status = 400) => html(response, status, auditPage({ error }));

  return async (request, response, owner) => {
    const path = request.url;
    const match = idRoute.exec(path);
    const readMethod = request.method === 'GET' || request.method === 'HEAD';
    if (readMethod && path === '/') {
      html(response, 200, auditPage(), request.method === 'HEAD');
      return true;
    }
    if (readMethod && path === '/assets/audit-progress.js') {
      response.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8' });
      response.end(request.method === 'HEAD' ? undefined : progressScript);
      return true;
    }
    if (match) {
      const [, id, artifact] = match;
      const record = jobs.get(id);
      if (!record || record.owner !== owner || (record.state !== 'running' && record.expires < Date.now())) {
        html(response, 404, auditPage({ error: '診断結果が見つかりません。' }), request.method === 'HEAD');
        return true;
      }
      if (request.method === 'POST' && artifact === 'run') {
        if (!acceptsFormOrigin(request)) {
          dashboard(response, 'この画面の診断フォームから実行してください。', 403);
          return true;
        }
        if (record.state !== 'queued') {
          redirect(response, id);
          return true;
        }
        if (running || Date.now() < nextStart) {
          record.state = 'failed';
          record.error = '別の診断を処理しています。少し時間をおいて最初からお試しください。';
          redirect(response, id);
          return true;
        }
        running = true;
        nextStart = Date.now() + auditIntervalMs;
        record.state = 'running';
        let lease;
        let failureMessage = '診断の実行枠を確保できませんでした。少し時間をおいて再試行してください。';
        try {
          if (beginDiagnosticLease) {
            lease = await beginDiagnosticLease();
            if (typeof lease?.id !== 'string' || !lease.id.length || typeof lease.release !== 'function') {
              throw new Error('Diagnostic lease unavailable.');
            }
          }
          failureMessage = 'HTTPS 応答を確認できませんでした。時間をおいて再試行してください。';
          const host = new URL(record.target).hostname;
          if (record.mode === 'verified' && !await hasProof(proofFor(host, owner))) {
            record.state = 'failed';
            record.error = 'DNS TXT の確認コードが見つかりません。DNS 設定と反映状況を確認してください。';
            if (!response.destroyed) redirect(response, id);
            return true;
          }
          const report = await runAudit(record.target, {
            allowedHosts,
            targetHosts: ['public', 'public-simple', 'public-detailed', 'verified'].includes(record.mode) ? [host] : allowedHosts,
            publicOnly: ['public', 'public-simple', 'public-detailed'].includes(record.mode),
            ...(record.mode === 'public-detailed' ? { auditMode: 'detailed' }
              : record.mode === 'public-simple' ? { auditMode: 'simple' }
              : REGISTERED_MODES.has(record.mode) ? { auditMode: record.mode } : {}),
            ...(lease ? { leaseId: lease.id } : {}),
            onProgress(phase) {
              if (Object.hasOwn(phases, phase)) record.phase = phase;
            },
          });
          record.phase = 'reporting';
          record.pdf = renderAuditPdf(report, { audience: reportAudience });
          record.report = report;
          record.state = 'completed';
        } catch {
          record.state = 'failed';
          record.error = failureMessage;
        } finally {
          if (typeof lease?.release === 'function') {
            try { await lease.release(); } catch { /* The prepared report remains readable. */ }
          }
          record.expires = Date.now() + retentionMs;
          running = false;
        }
        if (!response.destroyed) redirect(response, id);
        return true;
      }
      if (!readMethod || artifact === 'run') return false;
      if (artifact === 'status') {
        const step = Object.keys(phases).indexOf(record.phase) + 1;
        response.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        response.end(request.method === 'HEAD' ? undefined : JSON.stringify({
          state: record.state, step, message: phases[record.phase],
        }));
      } else if (!artifact) {
        html(response, 200, auditPage({ job: record }), request.method === 'HEAD');
      } else if (!record.report) {
        dashboard(response, 'レポートはまだ生成されていません。', 404);
      } else if (artifact === 'report.pdf') {
        response.writeHead(200, { 'Content-Type': 'application/pdf', 'Content-Disposition': 'attachment; filename="diagnosis.pdf"' });
        response.end(request.method === 'HEAD' ? undefined : record.pdf);
      } else {
        html(response, 200, renderAuditHtml(record.report, { audience: reportAudience }), request.method === 'HEAD');
      }
      return true;
    }
    if (path !== '/diagnosis' || request.method !== 'POST') return false;
    if (!acceptsFormOrigin(request)) {
      dashboard(response, 'この画面の診断フォームから実行してください。', 403);
      return true;
    }
    let target;
    let mode;
    try {
      const form = await readTarget(request);
      if (response.destroyed) return true;
      if (form.mode !== undefined && !FORM_MODES.has(form.mode)) throw new Error('Invalid diagnosis mode.');
      if (allowPublicChecks || allowPublicLookup) {
        if (!allowPublicChecks && ['challenge', 'verified'].includes(form.mode)) throw new Error('Domain verification unavailable.');
        const value = form.url.trim();
        const input = new URL(allowPublicLookup && !value.includes('://') ? 'https://' + value : value);
        if (!['https:', 'http:'].includes(input.protocol) || input.username || input.password || input.port) {
          throw new Error('Invalid URL.');
        }
        target = parsePublicAuditTarget('https://' + input.hostname + '/');
        const host = new URL(target).hostname;
        if (form.mode === 'challenge') {
          html(response, 200, auditPage({ challenge: { target, ...proofFor(host, owner) } }));
          return true;
        }
        if (form.mode === 'verified') mode = 'verified';
        else if (form.mode === 'detailed' && allowPublicLookup && target !== 'https://aigent-ace.com/') mode = 'public-detailed';
        else if (form.mode === 'public' || !allowedHosts.includes(host)) {
          mode = allowPublicLookup && form.mode === 'simple' ? 'public-simple' : 'public';
        }
      } else {
        target = validatePassiveTarget(form.url, allowedHosts);
      }
      if (form.mode === 'detailed' && mode !== 'public-detailed'
          && (target !== 'https://aigent-ace.com/' || !allowedHosts.includes('aigent-ace.com'))) {
        dashboard(response, '詳細診断は登録済みの aigent-ace.com に限ります。');
        return true;
      }
      if (mode === undefined && REGISTERED_MODES.has(form.mode)) mode = form.mode;
    } catch {
      if (!response.destroyed) dashboard(response, allowPublicLookup ? '公開サイトのドメイン名またはURLを入力してください。'
        : allowPublicChecks ? '公開サイトの HTTP または HTTPS URL を入力してください。'
        : '一覧にある登録済みドメインの HTTPS URL を入力してください。');
      return true;
    }
    if (response.destroyed) return true;
    const now = Date.now();
    if (running || now < nextStart) {
      response.setHeader('Retry-After', '10');
      dashboard(response, '診断を受け付けられるまで少し待ってから、もう一度お試しください。', 429);
      return true;
    }
    for (const [id, record] of jobs) {
      if (record.expires < now) jobs.delete(id);
    }
    if (jobs.size >= maxJobs) {
      const nextExpiry = Math.min(...[...jobs.values()].map(record => record.expires));
      response.setHeader('Retry-After', String(Math.max(1, Math.ceil((nextExpiry - now) / 1000))));
      dashboard(response, '保存枠が埋まっています。既存の診断結果の保存期限を過ぎてからお試しください。', 429);
      return true;
    }
    const id = randomUUID();
    jobs.set(id, { id, owner, target, mode, state: 'queued', expires: now + retentionMs });
    redirect(response, id);
    return true;
  };
}
