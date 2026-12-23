import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import { mkdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { loadPortfolioAuditSettings } from './portfolio.mjs';
import { createWebAudit, WEB_DIAGNOSTIC_PHASES } from '../src/web-audit.mjs';
import { renderAuditHtml, renderAuditPdf } from '../src/web-report.mjs';
import { ConsentWatchError } from '../src/web-consent-watch.mjs';
import type { ConsentRecordSource } from '../src/web-consent-watch.mjs';
import { isRecord } from '../src/web-types.mjs';
import type { OfflineRevocationEntry, OfflineRevocationLoader, ReplayOwnPageFn } from '../src/web-audit.mjs';
import type { OfflineRevocationResult } from '../src/modes.mjs';

const PHASE_LABELS: Readonly<Record<string, string>> = WEB_DIAGNOSTIC_PHASES;

async function main(): Promise<void> {
  const [directory, ...extra] = process.argv.slice(2);
  if (directory === undefined || directory === '' || extra.length !== 0) throw new Error('Usage: node bin/diagnose-shared.mjs <new-output-directory>');
  const settings = await loadPortfolioAuditSettings(process.env);
  if (settings === undefined || settings.allowedHosts?.includes(getOwnHost()) !== true) throw new Error('Register the approved own host before running a diagnosis.');
  const audience: string = settings.reportAudience ?? 'internal';
  // createWebAudit validates the DKIM map at startup; fail here with the
  // same message so the typed pass-through below stays assertion-free.
  if (settings.dkimByHost !== undefined && !isRecord(settings.dkimByHost)) throw new Error('Invalid DKIM selector configuration.');
  // requestOfflineReplay requires a string leaseId and returns unknown;
  // adapt it to ReplayOwnPageFn without assertions: an undefined lease
  // passes through untouched (the broker then sends no lease header),
  // and the evidence is accepted only under the same schemaVersion /
  // mode / status triple-check createWebAudit applies, plus the
  // numeric asset count ReplayObservation requires.
  const replayFn = settings.replayOwnPage;
  const replayOwnPage: ReplayOwnPageFn | undefined = replayFn === undefined ? undefined : async (input, leaseId, options) => {
    const result: unknown = await Reflect.apply(replayFn, undefined, [input, leaseId, options]);
    if (result === null || result === undefined) return result;
    if (!isRecord(result)) return null;
    if (result['schemaVersion'] !== 1 || result['mode'] !== 'offline-fixture-replay' || result['status'] !== 'observed') return null;
    const requests: unknown = result['requests'];
    if (!isRecord(requests)) return null;
    const asset: unknown = requests['asset'];
    if (typeof asset !== 'number') return null;
    return { ...result, requests: { ...requests, asset } };
  };
  // The portfolio offline-revocation loader returns full CRL results
  // (nextUpdate may be null); createWebAudit consumes slim entries.
  // Map field-by-field, dropping nulls exactly where the entry type
  // has no slot for them.
  const revocationLoader = settings.offlineRevocation;
  const offlineRevocation: OfflineRevocationLoader | undefined = revocationLoader === undefined ? undefined : async (input) => {
    const toEntry = (entry: OfflineRevocationResult): OfflineRevocationEntry => ({
      ...(typeof entry.status === 'string' ? { status: entry.status } : {}),
      ...(entry.leafSha256 !== undefined ? { leafSha256: entry.leafSha256 } : {}),
      ...(entry.crlSha256 !== undefined ? { crlSha256: entry.crlSha256 } : {}),
      ...(entry.verifiedAt !== undefined ? { verifiedAt: entry.verifiedAt } : {}),
      ...('nextUpdate' in entry && typeof entry.nextUpdate === 'string' ? { nextUpdate: entry.nextUpdate } : {}),
    });
    const result = await revocationLoader(input);
    const isResultArray = (value: OfflineRevocationResult | readonly OfflineRevocationResult[]): value is readonly OfflineRevocationResult[] => Array.isArray(value);
    return isResultArray(result) ? result.map((entry: OfflineRevocationResult) => toEntry(entry)) : toEntry(result);
  };
  const audit = createWebAudit({
    allowedHosts: settings.allowedHosts ?? [],
    ...(settings.dkimByHost !== undefined ? { dkimByHost: settings.dkimByHost } : {}),
    ...(settings.advisories !== undefined ? { advisories: settings.advisories } : {}),
    ...(settings.productAdvisories !== undefined ? { productAdvisories: settings.productAdvisories } : {}),
    ...(settings.kevCatalog !== undefined ? { kevCatalog: settings.kevCatalog } : {}),
    ...(settings.lifecycle !== undefined ? { lifecycle: settings.lifecycle } : {}),
    ...(settings.localPsbl !== undefined ? { localPsbl: settings.localPsbl } : {}),
    ...(settings.feodo !== undefined ? { feodo: settings.feodo } : {}),
    ...(settings.carpathian !== undefined ? { carpathian: settings.carpathian } : {}),
    ...(settings.refreshCarpathian !== undefined ? { refreshCarpathian: settings.refreshCarpathian } : {}),
    ...(settings.inspectOwnScripts !== undefined ? { inspectOwnScripts: settings.inspectOwnScripts } : {}),
    ...(settings.validateDnssec !== undefined ? { validateDnssec: settings.validateDnssec } : {}),
    ...(settings.inspectModernTls !== undefined ? { inspectModernTls: settings.inspectModernTls } : {}),
    ...(replayOwnPage !== undefined ? { replayOwnPage } : {}),
    ...(settings.tlsReference !== undefined ? { tlsReference: settings.tlsReference } : {}),
    ...(offlineRevocation !== undefined ? { offlineRevocation } : {}),
    ...(settings.inspectCrawl !== undefined ? { inspectCrawl: settings.inspectCrawl } : {}),
    ...(settings.crawlMaxPages !== undefined ? { crawlMaxPages: settings.crawlMaxPages } : {}),
    ...(settings.inspectWebCheck !== undefined ? { inspectWebCheck: settings.inspectWebCheck } : {}),
    ...(settings.webCheckFetchJson !== undefined ? { webCheckFetchJson: settings.webCheckFetchJson } : {}),
    ...(settings.webCheckBaseUrl !== undefined ? { webCheckBaseUrl: settings.webCheckBaseUrl } : {}),
  });
  // With a consent ledger configured the operator must have provisioned a
  // valid own-host record; the per-call getter fails closed without one.
  // PORTFOLIO_CONSENT unset keeps today's behavior (no getter, no watch).
  const consentStore = settings.consentStore;
  const consentRecord: ConsentRecordSource | undefined = consentStore === undefined ? undefined : async () => {
    // loadByHost returns host-valid records newest-first; the web watch
    // requires 'passive-check' (G2), so pick the first record allowing it
    // instead of letting a newer header-only record shadow an older
    // passive one. No such record fails closed in the watch.
    const records = await consentStore.loadByHost(getOwnHost(), Date.now());
    return records.find((record) => record.allowedDiagnosisKinds.includes('passive-check')) ?? null;
  };
  const report = await audit(getOwnTarget(), {
    ...(consentRecord !== undefined ? { consentRecord } : {}),
    onProgress(phase: string): void {
      const label: string | undefined = PHASE_LABELS[phase];
      if (label !== undefined) console.error(label);
    },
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

main().catch((error: unknown) => {
  console.error(error instanceof ConsentWatchError
    ? '同意を確認できませんでした。有効な同意レコードが台帳にあるか確認してください。'
    : 'Shared diagnosis failed. Check the registered host, input datasets and new output directory.');
  process.exitCode = 1;
});
