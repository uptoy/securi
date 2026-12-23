// 管理端末用の単発 DNSSEC 検証。Web サーバーからは読み込まない。
import { execFile } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { getOwnHosts } from '../src/policy.mjs';
import { claimTargetLock } from '../src/target-lock.mjs';

const exec = promisify(execFile);
const UNBOUND_HOST = '/opt/homebrew/sbin/unbound-host';
const ANCHOR = fileURLToPath(new URL('../data/iana-dnssec-root.keys', import.meta.url));
const OUT_DIR = fileURLToPath(new URL('../out/', import.meta.url));
const REQUEST_DEADLINE_MS = 4500;

const ANSWER_LINE = /^(?:\S+ has (?:no address|address \d{1,3}(?:\.\d{1,3}){3})|Host \S+ not found: 3\(NXDOMAIN\)\.) \((secure|insecure|BOGUS \(security failure\))\)$/;

/** unbound-host の検証結果。取得できない場合は error（判定不能を安全としない）。 */
export type DnssecState = 'secure' | 'unsigned' | 'bogus' | 'error';

const STATES: ReadonlyMap<string, DnssecState> = new Map<string, DnssecState>([
  ['secure', 'secure'], ['insecure', 'unsigned'], ['BOGUS (security failure)', 'bogus'],
]);

export function classifyUnboundResult({ stdout = '', stderr = '' }: { readonly stdout?: string | undefined; readonly stderr?: string | undefined }): DnssecState {
  if (stderr.trim() !== '') return 'error';
  const states = new Set(stdout.split(/\r?\n/).flatMap((line) => ANSWER_LINE.exec(line)?.[1] ?? []));
  if (states.size !== 1) return 'error';
  const only: string | undefined = states.values().next().value;
  return only === undefined ? 'error' : (STATES.get(only) ?? 'error');
}

export async function validateLocalDnssec(name: string, { signal }: { readonly signal?: AbortSignal | undefined } = {}): Promise<DnssecState> {
  if (!getOwnHosts().some((host) => name === `${host}.`) || signal?.aborted === true) return 'error';
  try {
    const result = await exec(UNBOUND_HOST, ['-r', '-v', '-f', ANCHOR, '-t', 'A', name], {
      encoding: 'utf8',
      env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' },
      killSignal: 'SIGKILL',
      maxBuffer: 32 * 1024,
      ...(signal === undefined ? {} : { signal }),
      timeout: REQUEST_DEADLINE_MS,
    });
    return classifyUnboundResult(result);
  } catch {
    return 'error';
  }
}

function isMainModule(): boolean {
  const entryArg: string | undefined = process.argv[1];
  if (entryArg === undefined || entryArg === '') return false;
  let entryPath: string;
  try {
    entryPath = realpathSync(entryArg);
  } catch {
    entryPath = resolve(entryArg);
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
  const [host, ...extra] = process.argv.slice(2);
  if (host === undefined || extra.length !== 0 || !getOwnHosts().includes(host)) {
    console.error('使い方  node bin/dnssec-local.mjs <登録済み自社ホスト>');
    process.exitCode = 2;
  } else {
    const release = await claimTargetLock(OUT_DIR, { waitMs: 0 });
    try {
      const dnssecState = await validateLocalDnssec(`${host}.`);
      console.log(JSON.stringify({ host, type: 'A', validator: 'unbound-host', dnssecState, observedAt: new Date().toISOString() }));
      if (dnssecState === 'error') process.exitCode = 1;
    } finally {
      release();
    }
  }
}
