import { mkdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { loadPortfolioAuditSettings } from './portfolio.mjs';
import { createWebAudit, WEB_DIAGNOSTIC_PHASES } from '../src/web-audit.mjs';
import { renderAuditHtml, renderAuditPdf } from '../src/web-report.mjs';

const TARGET = 'https://aigent-ace.com/';

async function main() {
  const [directory, ...extra] = process.argv.slice(2);
  if (!directory || extra.length) throw new Error('Usage: node bin/diagnose-shared.mjs <new-output-directory>');
  const settings = await loadPortfolioAuditSettings(process.env);
  if (!settings?.allowedHosts.includes('aigent-ace.com')) throw new Error('Register the approved own host before running a diagnosis.');
  const audience = settings.reportAudience ?? 'internal';
  const audit = createWebAudit(settings);
  const report = await audit(TARGET, {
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

main().catch(() => {
  console.error('Shared diagnosis failed. Check the registered host, input datasets and new output directory.');
  process.exitCode = 1;
});
