#!/usr/bin/env node
// Validate a saved TLS record without executing any probe.
import { resolve } from 'node:path';
import { loadTlsArchive } from './tls-archive.mjs';
import { getOwnHost } from '../src/own-host.mjs';
import { maskSecrets } from '../src/web-assets.mjs';
import { maskSecretValues } from '../src/web-js-analysis.mjs';

const OPTIONS = new Set(['--tls-run', '--tls-sha256', '--at', '--leaf']);
const REQUIRED = ['--tls-run', '--tls-sha256', '--at'];
const UTC_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const USAGE = 'Usage: node bin/verify-tls-archive.mjs --tls-run RUN_DIR --tls-sha256 APPROVED_SHA256 --at UTC_TIMESTAMP [--leaf LEAF_CERT]';

interface ParsedArgs {
  readonly runDir: string;
  readonly sourceSha256: string;
  readonly assessedAt: Date;
  readonly leafPath: string | undefined;
}

function parseArgs(input: readonly string[]): ParsedArgs {
  const args = new Map<string, string>();
  for (let index = 0; index < input.length; index += 2) {
    const option: string | undefined = input[index];
    const value: string | undefined = input[index + 1];
    if (option === undefined || !OPTIONS.has(option) || args.has(option) || value === undefined || value.length === 0 || value.startsWith('--')) throw new Error(USAGE);
    args.set(option, value);
  }
  if (REQUIRED.some((key: string): boolean => !args.has(key))) throw new Error(USAGE);
  const stamp: string | undefined = args.get('--at');
  if (stamp === undefined) throw new Error(USAGE);
  const assessedAt = new Date(stamp);
  const canonical = stamp.length === 20 ? stamp.replace(/Z$/, '.000Z') : stamp;
  if (!UTC_TIMESTAMP.test(stamp) || !Number.isFinite(assessedAt.getTime()) || assessedAt.toISOString() !== canonical) {
    throw new Error('Use an explicit, valid UTC timestamp for --at.');
  }
  const runDirValue: string | undefined = args.get('--tls-run');
  const sha256Value: string | undefined = args.get('--tls-sha256');
  if (runDirValue === undefined || sha256Value === undefined) throw new Error(USAGE);
  return {
    runDir: resolve(runDirValue),
    sourceSha256: sha256Value,
    assessedAt,
    leafPath: args.get('--leaf'),
  };
}

try {
  const { runDir, sourceSha256, assessedAt, leafPath } = parseArgs(process.argv.slice(2));
  const archive = loadTlsArchive(runDir, sourceSha256, assessedAt, { leafPath });
  console.log(JSON.stringify({
    schema: 'offline-tls-archive-v1',
    target: `https://${getOwnHost()}/`,
    scope: 'Historical evidence at the supplied assessment time; no live network or revocation lookup.',
    ...archive,
  }, null, 2));
} catch (error) {
  // エラーメッセージに秘密を含み得るため、出力前に合成マスクで伏字化する（R11-09）。
  const raw: string = error instanceof Error ? error.message : String(error);
  console.error(maskSecretValues(maskSecrets(raw).maskedText));
  process.exitCode = 1;
}
