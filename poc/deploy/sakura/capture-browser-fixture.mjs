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
function isRecordValue(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function toRevocationEntry(value) {
    if (!isRecordValue(value))
        return undefined;
    const status = value['status'];
    const leafSha256 = value['leafSha256'];
    const crlSha256 = value['crlSha256'];
    const verifiedAt = value['verifiedAt'];
    const nextUpdate = value['nextUpdate'];
    return {
        ...(typeof status === 'string' ? { status } : {}),
        ...(typeof leafSha256 === 'string' ? { leafSha256 } : {}),
        ...(typeof crlSha256 === 'string' ? { crlSha256 } : {}),
        ...(typeof verifiedAt === 'string' ? { verifiedAt } : {}),
        ...(typeof nextUpdate === 'string' ? { nextUpdate } : {}),
    };
}
function toRevocationEntries(value) {
    if (Array.isArray(value)) {
        const entries = [];
        for (const item of value) {
            const entry = toRevocationEntry(item);
            if (entry !== undefined)
                entries.push(entry);
        }
        return entries;
    }
    return toRevocationEntry(value);
}
function toReplayObservation(value) {
    if (!isRecordValue(value))
        return undefined;
    const requests = value['requests'];
    if (!isRecordValue(requests))
        return undefined;
    const asset = requests['asset'];
    if (typeof asset !== 'number')
        return undefined;
    return { ...value, requests: { ...requests, asset } };
}
const settings = await loadPortfolioAuditSettings(process.env);
if (settings?.allowedHosts?.includes(host) !== true)
    throw new Error('The target is not registered.');
const dkimEntry = isRecordValue(settings.dkimByHost) ? settings.dkimByHost[host] : undefined;
const audit = createWebAudit({
    ...(settings.advisories !== undefined ? { advisories: settings.advisories } : {}),
    ...(settings.productAdvisories !== undefined ? { productAdvisories: settings.productAdvisories } : {}),
    ...(settings.kevCatalog !== undefined ? { kevCatalog: settings.kevCatalog } : {}),
    ...(settings.lifecycle !== undefined ? { lifecycle: settings.lifecycle } : {}),
    ...(settings.localPsbl !== undefined ? { localPsbl: settings.localPsbl } : {}),
    ...(settings.feodo !== undefined ? { feodo: settings.feodo } : {}),
    ...(settings.carpathian !== undefined ? { carpathian: settings.carpathian } : {}),
    ...(settings.refreshCarpathian !== undefined ? { refreshCarpathian: settings.refreshCarpathian } : {}),
    ...(settings.validateDnssec !== undefined ? { validateDnssec: settings.validateDnssec } : {}),
    ...(settings.inspectModernTls !== undefined ? { inspectModernTls: settings.inspectModernTls } : {}),
    ...(settings.replayOwnPage !== undefined ? {
        replayOwnPage: async (replayInput, leaseId, callOptions) => {
            if (leaseId === undefined)
                return undefined;
            const raw = await settings.replayOwnPage?.(replayInput, leaseId, {
                ...(callOptions.signal !== undefined ? { signal: callOptions.signal } : {}),
            });
            return toReplayObservation(raw);
        },
    } : {}),
    ...(settings.tlsReference !== undefined ? { tlsReference: settings.tlsReference } : {}),
    ...(settings.offlineRevocation !== undefined ? {
        offlineRevocation: async (input) => {
            const raw = await settings.offlineRevocation?.(input);
            return toRevocationEntries(raw);
        },
    } : {}),
    ...(settings.inspectCrawl !== undefined ? { inspectCrawl: settings.inspectCrawl } : {}),
    ...(settings.crawlMaxPages !== undefined ? { crawlMaxPages: settings.crawlMaxPages } : {}),
    ...(settings.inspectWebCheck !== undefined ? { inspectWebCheck: settings.inspectWebCheck } : {}),
    ...(settings.webCheckFetchJson !== undefined ? { webCheckFetchJson: settings.webCheckFetchJson } : {}),
    ...(settings.webCheckBaseUrl !== undefined ? { webCheckBaseUrl: settings.webCheckBaseUrl } : {}),
    ...(settings.webCheckTimeoutMs !== undefined ? { webCheckTimeoutMs: settings.webCheckTimeoutMs } : {}),
    ...(settings.webCheckDeadlineMs !== undefined ? { webCheckDeadlineMs: settings.webCheckDeadlineMs } : {}),
    ...(settings.consentIntervalMs !== undefined ? { consentIntervalMs: settings.consentIntervalMs } : {}),
    allowedHosts: [host], dkimByHost: { [host]: dkimEntry ?? [] },
    inspectOwnScripts: false,
    transport: (url, options) => runPassiveAudit(url, {
        ...options,
        onHtml(value, metadata) { html = value; return options?.onHtml?.(value, metadata); },
        onAddress(value) { address = value; options?.onAddress?.(value); },
    }),
});
const observation = await audit(target);
if (observation.httpStatus !== 200 || typeof html !== 'string' || address === undefined) {
    throw new Error('The approved public page could not be captured.');
}
let references = [];
inspectPublicHtml(html, { target, onScriptReferences: list => { references = list; } });
const readScript = createPinnedScriptReader(host, address);
const assets = [];
for (const ref of [...new Set(references)].filter(ref => ref.startsWith(target)).slice(0, 4)) {
    try {
        const { status, body, truncated } = await readScript(ref);
        if (status !== 200 || truncated === true || !Buffer.isBuffer(body) || !body.length)
            continue;
        const { pathname, search } = new URL(ref);
        assets.push({
            path: pathname + search, contentType: 'application/javascript',
            body: new TextDecoder('utf-8', { fatal: true }).decode(body),
        });
    }
    catch {
        // A blocked, timed out, or unreadable asset stays absent from the snapshot.
    }
}
console.log(JSON.stringify({ fixture: { origin: `https://${host}`, html, assets }, report: observation }));
