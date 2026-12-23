// Own-host configuration. The own (approved) host is read from the environment
// so that no domain of a real site is committed to git. Set it in the host-local
// env file (see deploy/sakura/egress.env.example). Tests set it to example.test.
//
// Resolution is lazy: importing this module never throws. The first actual
// own-host determination (getOwnHost and friends) reads the environment and
// throws the fail-closed error when SECURI_OWN_HOST is unset or blank, so
// suites that merely import audit/policy code do not need the variable set.
import { isRecord } from './web-types.mjs';

let cachedOwnHost: string | undefined;

// Read SECURI_OWN_HOST from globalThis.process.env behind unknown-boundary
// guards (same pattern as modes.mts processEnv): any missing or misshapen
// env yields undefined, which getOwnHost turns into the fail-closed error.
function readOwnHostEnv(): string | undefined {
  const proc: unknown = globalThis.process;
  if (!isRecord(proc)) return undefined;
  const env: unknown = proc['env'];
  if (!isRecord(env)) return undefined;
  const raw: unknown = env['SECURI_OWN_HOST'];
  return typeof raw === 'string' ? raw : undefined;
}

const OWN_HOST_LABEL: RegExp = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

// SECURI_OWN_HOST にはホスト名だけを受け付ける。IP リテラル（IPv4・IPv6 の
// 括弧付き／コロン付き表記を含む）や構文として不正な値は、遅延解決の契約どおり
// 最初の解決時に fail-closed で止める（import 時には投げない）。
function isValidOwnHost(host: string): boolean {
  if (host.length === 0 || host.length > 253) return false;
  if (host.includes(':') || host.includes('[') || host.includes(']')) return false;
  const labels: string[] = host.split('.');
  if (labels.length < 2) return false;
  if (!labels.every((label: string): boolean => OWN_HOST_LABEL.test(label))) return false;
  const lastLabel: string = labels[labels.length - 1] ?? '';
  // 末尾ラベルに英字が無い数値表記（IPv4 リテラル等）はホスト名として扱わない。
  return /[a-z]/.test(lastLabel);
}

export function getOwnHost(): string {
  if (cachedOwnHost === undefined) {
    const raw: string | undefined = readOwnHostEnv();
    if (raw === undefined || raw.trim() === '') {
      throw new Error('SECURI_OWN_HOST is not set. Set it in the host-local environment (for example /etc/securi/egress.env).');
    }
    const normalized: string = raw.trim().toLowerCase();
    if (!isValidOwnHost(normalized)) {
      throw new Error('SECURI_OWN_HOST is invalid. Set a valid hostname in the host-local environment (for example /etc/securi/egress.env).');
    }
    cachedOwnHost = normalized;
  }
  return cachedOwnHost;
}

export function getOwnWwwHost(): string {
  return `www.${getOwnHost()}`;
}

export function getOwnOrigin(): string {
  return `https://${getOwnHost()}`;
}

export function getOwnTarget(): string {
  return `${getOwnOrigin()}/`;
}
