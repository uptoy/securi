// Registered-host modes share the passive assessment. Simple reports show the core observations.
import type { AuditMode, WebCheck } from './web-types.mts';

const SIMPLE_IDS = new Set([
  'tls-certificate', 'tls-negotiated', 'https-redirect',
  'hsts', 'csp', 'nosniff', 'referrer', 'frame', 'head-response',
  'spf', 'dmarc', 'dkim', 'mail-dns-unavailable', 'mixed-content',
  'cookie-flags', 'dns-mx', 'dns-caa', 'dns-a', 'dns-aaaa', 'dns-cname', 'dns-ns', 'dns-dnssec', 'public-dns-unavailable',
  'cms', 'wp-themes', 'wp-plugins', 'js-inventory', 'server-software', 'external-scripts',
  'cve-correlation', 'product-cve-correlation', 'kev-correlation', 'eol', 'blacklist-carpathian',
]);

const SCORING_CATEGORIES = new Set(['tls', 'https', 'headers', 'mail', 'mixed']);

export function selectModeChecks<T extends WebCheck | null | undefined>(
  checks: T[],
  mode: AuditMode | string,
): T[] {
  if (mode !== 'simple') return checks;
  // Keep all configured DKIM selectors and any scoreable item in a scoring category.
  return checks.filter((check) => SIMPLE_IDS.has(check?.id ?? '')
    || /^dkim-[1-3]$/.test(check?.id ?? '')
    || (check != null && SCORING_CATEGORIES.has(check.category ?? '') && check.scoreable !== false));
}
