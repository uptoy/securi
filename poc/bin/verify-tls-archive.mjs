#!/usr/bin/env node
// Validate a saved TLS record without executing any probe.
import { resolve } from 'node:path';
import { loadTlsArchive, TLS_ARCHIVE_HOST } from './tls-archive.mjs';

const OPTIONS = new Set(['--tls-run', '--tls-sha256', '--at', '--leaf']);
const REQUIRED = ['--tls-run', '--tls-sha256', '--at'];
const UTC_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const USAGE = 'Usage: node bin/verify-tls-archive.mjs --tls-run RUN_DIR --tls-sha256 APPROVED_SHA256 --at UTC_TIMESTAMP [--leaf LEAF_CERT]';

function parseArgs(input) {
  const args = new Map();
  for (let index = 0; index < input.length; index += 2) {
    const [option, value] = input.slice(index, index + 2);
    if (!OPTIONS.has(option) || args.has(option) || !value || value.startsWith('--')) throw new Error(USAGE);
    args.set(option, value);
  }
  if (REQUIRED.some((key) => !args.has(key))) throw new Error(USAGE);
  const stamp = args.get('--at');
  const assessedAt = new Date(stamp);
  const canonical = stamp.length === 20 ? stamp.replace(/Z$/, '.000Z') : stamp;
  if (!UTC_TIMESTAMP.test(stamp) || !Number.isFinite(assessedAt.getTime()) || assessedAt.toISOString() !== canonical) {
    throw new Error('Use an explicit, valid UTC timestamp for --at.');
  }
  return {
    runDir: resolve(args.get('--tls-run')),
    sourceSha256: args.get('--tls-sha256'),
    assessedAt,
    leafPath: args.get('--leaf'),
  };
}

try {
  const { runDir, sourceSha256, assessedAt, leafPath } = parseArgs(process.argv.slice(2));
  const archive = loadTlsArchive(runDir, sourceSha256, assessedAt, { leafPath });
  console.log(JSON.stringify({
    schema: 'offline-tls-archive-v1',
    target: `https://${TLS_ARCHIVE_HOST}/`,
    scope: 'Historical evidence at the supplied assessment time; no live network or revocation lookup.',
    ...archive,
  }, null, 2));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
