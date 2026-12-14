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

export function getOwnHost(): string {
  if (cachedOwnHost === undefined) {
    const raw: string | undefined = readOwnHostEnv();
    if (raw === undefined || raw.trim() === '') {
      throw new Error('SECURI_OWN_HOST is not set. Set it in the host-local environment (for example /etc/securi/egress.env).');
    }
    cachedOwnHost = raw.trim().toLowerCase();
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
