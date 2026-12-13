const SIMPLE_IDS = new Set([
    'tls-certificate', 'tls-negotiated', 'https-redirect',
    'hsts', 'csp', 'nosniff', 'referrer', 'head-response',
    'spf', 'dmarc', 'dkim', 'mail-dns-unavailable', 'mixed-content',
    'cookie-flags', 'dns-mx', 'dns-caa', 'dns-dnssec', 'public-dns-unavailable',
    'cms', 'wp-themes', 'wp-plugins', 'js-inventory', 'server-software', 'external-scripts',
    'cve-correlation', 'kev-correlation', 'eol', 'blacklist-carpathian',
]);
const SCORING_CATEGORIES = new Set(['tls', 'https', 'headers', 'mail', 'mixed']);
export function selectModeChecks(checks, mode) {
    if (mode !== 'simple')
        return checks;
    // Keep all configured DKIM selectors and any scoreable item in a scoring category.
    return checks.filter((check) => SIMPLE_IDS.has(check?.id ?? '')
        || /^dkim-[1-3]$/.test(check?.id ?? '')
        || (check != null && SCORING_CATEGORIES.has(check.category ?? '') && check.scoreable !== false));
}
