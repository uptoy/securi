import { getOwnHost } from '../../src/own-host.mjs';
// Run this module on stdin inside the deployed diagnostic container.
import { createPinnedScriptReader, runPassiveAudit } from '/app/src/web-passive.mjs';
import { inspectPublicHtml } from '/app/src/web-signals.mjs';
import { createWebAudit } from '/app/src/web-audit.mjs';
import { loadPortfolioAuditSettings } from '/app/bin/portfolio.mjs';

const host = getOwnHost();
const target = `https://${host}/`;
let html;
let address;
const settings = await loadPortfolioAuditSettings(process.env);
if (!settings?.allowedHosts.includes(host)) throw new Error('The target is not registered.');
const audit = createWebAudit({
  ...settings,
  allowedHosts: [host], dkimByHost: { [host]: settings.dkimByHost?.[host] ?? [] },
  inspectOwnScripts: false,
  transport: (url, options) => runPassiveAudit(url, {
    ...options,
    onHtml(value, metadata) { html = value; return options.onHtml?.(value, metadata); },
    onAddress(value) { address = value; options.onAddress?.(value); },
  }),
});
const observation = await audit(target);
if (observation.httpStatus !== 200 || typeof html !== 'string' || !address) {
  throw new Error('The approved public page could not be captured.');
}
let references = [];
inspectPublicHtml(html, { target, onScriptReferences: list => { references = list; } });
const readScript = createPinnedScriptReader(host, address);
const assets = [];
for (const ref of [...new Set(references)].filter(ref => ref.startsWith(target)).slice(0, 4)) {
  try {
    const { status, body, truncated } = await readScript(ref);
    if (status !== 200 || truncated || !Buffer.isBuffer(body) || !body.length) continue;
    const { pathname, search } = new URL(ref);
    assets.push({
      path: pathname + search, contentType: 'application/javascript',
      body: new TextDecoder('utf-8', { fatal: true }).decode(body),
    });
  } catch {
    // A blocked, timed out, or unreadable asset stays absent from the snapshot.
  }
}
console.log(JSON.stringify({ fixture: { origin: `https://${host}`, html, assets }, report: observation }));
