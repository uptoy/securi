// Own-host configuration. The own (approved) host is read from the environment
// so that no domain of a real site is committed to git. Set it in the host-local
// env file (see deploy/sakura/egress.env.example). Tests set it to example.test.
//
// Resolution is lazy: importing this module never throws. The first actual
// own-host determination (getOwnHost and friends) reads the environment and
// throws the fail-closed error when SECURI_OWN_HOST is unset or blank, so
// suites that merely import audit/policy code do not need the variable set.
let cachedOwnHost: string | undefined;

export function getOwnHost(): string {
  if (cachedOwnHost === undefined) {
    // No @types/node in this project; read process via globalThis (same
    // pattern as web-reputation-feodo.mts) instead of a bare node global.
    const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
    const raw: string | undefined = proc?.env?.['SECURI_OWN_HOST'];
    if (!raw || !raw.trim()) {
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
