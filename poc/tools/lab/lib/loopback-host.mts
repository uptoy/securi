// Shared loopback-only predicate for the lab runners
// (securi-oss-audit-v2/LAB-PASSIVE-EXPANSION.md §3.3).
//
// Lab launch entry points must refuse every non-loopback target even when
// the operator allowlist names it, so an --allow-host typo cannot aim a
// scanner at a public host. Ingest-only validation (ZAP reports) does not
// use this predicate. Matching is fail-closed: only the exact hosts below
// pass, after lower-casing, bracket stripping, and one trailing-dot strip.
// Wildcards, credential-bearing strings, host:port forms, and lookalikes
// (sub.localhost, localhost.evil.example) never match.

export const LOOPBACK_HOSTS = Object.freeze(['127.0.0.1', 'localhost', '::1']);

const LOOPBACK_SET: ReadonlySet<string> = new Set(LOOPBACK_HOSTS);

/** Normalize a hostname for loopback comparison. Non-strings become ''. */
export function normalizeLoopbackHost(host: unknown): string {
  if (typeof host !== 'string') return '';
  let h: string = host.trim().toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  if (h.endsWith('.')) h = h.slice(0, -1);
  return h;
}

/**
 * True only for 127.0.0.1 / localhost / ::1 (after normalization).
 * Input must be a parsed hostname, not a URL or host:port authority.
 */
export function isLoopbackHost(host: unknown): boolean {
  return LOOPBACK_SET.has(normalizeLoopbackHost(host));
}
