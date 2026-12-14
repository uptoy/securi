import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import { mkdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { loadPortfolioAuditSettings } from './portfolio.mjs';
import { createWebAudit, WEB_DIAGNOSTIC_PHASES } from '../src/web-audit.mjs';
import { renderAuditHtml, renderAuditPdf } from '../src/web-report.mjs';
import { ConsentWatchError } from '../src/web-consent-watch.mjs';

async function main() {
  const [directory, ...extra] = process.argv.slice(2);
  if (!directory || extra.length) throw new Error('Usage: node bin/diagnose-shared.mjs <new-output-directory>');
  const settings = await loadPortfolioAuditSettings(process.env);
  if (!settings?.allowedHosts.includes(getOwnHost())) throw new Error('Register the approved own host before running a diagnosis.');
  const audience = settings.reportAudience ?? 'internal';
  const audit = createWebAudit(settings);
  // With a consent ledger configured the operator must have provisioned a
  // valid own-host record; the per-call getter fails closed without one.
  // PORTFOLIO_CONSENT unset keeps today's behavior (no getter, no watch).
  const consentRecord = settings.consentStore ? async () => {
    // loadByHost returns host-valid records newest-first; the web watch
    // requires 'passive-check' (G2), so pick the first record allowing it
    // instead of letting a newer header-only record shadow an older
    // passive one. No such record fails closed in the watch.
    const records = await settings.consentStore.loadByHost(getOwnHost(), Date.now());
    return records.find(record => Array.isArray(record?.allowedDiagnosisKinds)
      && record.allowedDiagnosisKinds.includes('passive-check')) ?? null;
  } : undefined;
  const report = await audit(getOwnTarget(), {
    ...(consentRecord ? { consentRecord } : {}),
    onProgress(phase) { if (WEB_DIAGNOSTIC_PHASES[phase]) console.error(WEB_DIAGNOSTIC_PHASES[phase]); },
  });
  const html = renderAuditHtml(report, { audience });
  const pdf = renderAuditPdf(report, { audience });
  const destination = resolve(directory);
  await mkdir(destination, { mode: 0o700 });
  await writeFile(join(destination, 'report.html'), html, { flag: 'wx', mode: 0o600 });
  await writeFile(join(destination, 'report.pdf'), pdf, { flag: 'wx', mode: 0o600 });
  console.log(JSON.stringify({ output: destination, httpStatus: report.httpStatus, durationMs: report.durationMs }));
  if (!Number.isInteger(report.httpStatus)) process.exitCode = 1;
}

main().catch((error) => {
  console.error(error instanceof ConsentWatchError
    ? '同意を確認できませんでした。有効な同意レコードが台帳にあるか確認してください。'
    : 'Shared diagnosis failed. Check the registered host, input datasets and new output directory.');
  process.exitCode = 1;
});
