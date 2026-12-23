import { getOwnHost } from '../src/own-host.mjs';
import { createHash, X509Certificate } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { runPassiveAudit } from '../src/web-passive.mjs';
import type { CertificateEvidence } from '../src/web-passive.mjs';

const HOST = getOwnHost();
const [output, ...extra] = process.argv.slice(2);
if (output === undefined || output === '' || extra.length !== 0) throw new Error('Usage: capture-revocation-peer.mjs <new-output-directory>');

const hash = (value: Buffer): string => createHash('sha256').update(value).digest('hex');
let evidence: (CertificateEvidence & { readonly observedAt: string }) | undefined;
await runPassiveAudit(`https://${HOST}/`, {
  allowedHosts: [HOST],
  observeHttpRedirect: false,
  onCertificateEvidence({ leaf, issuer, staple }: CertificateEvidence) {
    evidence = { leaf, issuer, staple, observedAt: new Date().toISOString() };
  },
});
if (evidence === undefined) throw new Error('The verified HTTPS peer did not provide certificate evidence.');
const leaf = new X509Certificate(evidence.leaf);
const issuer = new X509Certificate(evidence.issuer);
if (leaf.ca || !issuer.ca || !Boolean(leaf.checkHost(HOST, { subject: 'never', partialWildcards: false }))
    || !leaf.checkIssued(issuer) || !leaf.verify(issuer.publicKey)) throw new Error('The observed leaf or issuer is not valid.');

const receipt = Buffer.from(JSON.stringify({
  schema: 1, method: 'verified-https-peer', host: HOST, observedAt: evidence.observedAt,
  leafSha256: hash(leaf.raw), issuerSha256: hash(issuer.raw),
}, null, 2) + '\n');
await mkdir(output, { mode: 0o700 });
const options = { flag: 'wx', mode: 0o400 };
await Promise.all([
  writeFile(join(output, 'capture.json'), receipt, options),
  writeFile(join(output, 'leaf.pem'), leaf.toString(), options),
  writeFile(join(output, 'issuer.pem'), issuer.toString(), options),
  ...(evidence.staple !== undefined ? [writeFile(join(output, 'response.der'), evidence.staple, options)] : []),
]);
console.log(JSON.stringify({ captureSha256: hash(receipt), stapledResponseSaved: Boolean(evidence.staple) }));
