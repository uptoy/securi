// 設計拡張モジュール (営業スコア・企業補完・訪問解析) の単体テスト。
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  computeLeadScore,
  suggestProposalCategories,
  validateLeadScoreInput,
} from '../src/web-sales-scoring.mjs';
import {
  companyDedupeKey,
  extractOrganizationFromJsonLd,
  fetchCompanyEnrichment,
  normalizeCompanyDomain,
  normalizeCompanyRecord,
  registrableDomainOf,
} from '../src/web-company-enrichment.mjs';
import type { CompanySourceInput } from '../src/web-company-enrichment.mjs';
import {
  buildUsageEvent,
  parseUserAgentFamily,
  parseUtmParams,
  sanitizeReferrerHost,
} from '../src/web-visitor.mjs';
import { hashAuditOwner } from '../src/web-db.mjs';

test('lead scoring: total only when every component is known', () => {
  const full = computeLeadScore({
    improvementNeed: 20, eol: 15, refreshNeed: 10, scaleFit: 15, specialtyFit: 15, explicitInterest: 20,
  });
  assert.equal(full.total, 95);
  assert.equal(full.completeness, 1);
  const partial = computeLeadScore({ improvementNeed: 20, explicitInterest: null });
  assert.equal(partial.total, null, 'unknown components are never scored by assumption');
  assert.equal(partial.completeness, 0.2);
  assert.equal(partial.knownCount, 1);
  assert.throws(() => { validateLeadScoreInput({ eol: 16 }); }, RangeError);
  assert.throws(() => computeLeadScore({ scaleFit: -1 }), RangeError);
});

test('proposal suggestions come only from observed signals', () => {
  assert.deepEqual(suggestProposalCategories({}), []);
  assert.deepEqual(
    suggestProposalCategories({ siteKind: 'ec', cmsProduct: 'woocommerce', hasEolTechnology: true, hasSecurityIssue: true }),
    ['ec-improvement', 'cms-refresh', 'system-refresh', 'security-improvement'],
  );
});

test('company domain normalization and registrable domain', () => {
  assert.equal(normalizeCompanyDomain('HTTPS://www.Shop.Example.co.jp/path?q=1'), 'shop.example.co.jp');
  assert.equal(registrableDomainOf('shop.example.co.jp'), 'example.co.jp');
  assert.equal(registrableDomainOf('www.example.com'), 'example.com');
  assert.throws(() => normalizeCompanyDomain('not a host'), TypeError);
  assert.throws(() => normalizeCompanyDomain('localhost'), TypeError);
});

test('company record normalization: unknown stays unknown, inconsistencies need review', () => {
  const record = normalizeCompanyRecord({ domain: 'https://www.acme.example/about', name: 'Acme' });
  assert.equal(record.domain, 'acme.example');
  assert.equal(record.needsReview, false);
  assert.equal(record.corporateNumber, undefined);
  const inconsistent = normalizeCompanyRecord({ domain: 'acme.example', corporateNumber: '1234567890123' });
  assert.equal(inconsistent.needsReview, true, 'corporate number without a name needs review');
  const lowConfidence = normalizeCompanyRecord({ domain: 'acme.example', name: 'Acme', confidence: 'low' });
  assert.equal(lowConfidence.needsReview, true);
  assert.equal(companyDedupeKey({ corporateNumber: '1-2345', domain: 'acme.example' }), 'corp:12345');
  assert.equal(companyDedupeKey({ domain: 'acme.example' }), 'domain:acme.example');
});

test('JSON-LD organization extraction uses provided HTML only', () => {
  const html = '<script type="application/ld+json">{"@type":"Organization","name":"Acme KK","url":"https://www.acme.example/","address":{"addressRegion":"Tokyo","addressLocality":"Chiyoda"},"email":"info@acme.example"}</script>';
  const extracted: CompanySourceInput | null = extractOrganizationFromJsonLd(html);
  if (extracted === null) assert.fail('extracted organization must not be null');
  assert.equal(extracted.domain, 'acme.example');
  assert.equal(extracted.name, 'Acme KK');
  assert.equal(extracted.location, 'Tokyo Chiyoda');
  assert.equal(extracted.publicWindow, 'info@acme.example');
  assert.equal(extractOrganizationFromJsonLd('<p>no json-ld</p>'), null);
  assert.equal(extractOrganizationFromJsonLd('<script type="application/ld+json">{broken</script>'), null);
});

test('external enrichment fetch is disabled by default contract', async () => {
  const result = await fetchCompanyEnrichment('acme.example', { enabled: false });
  assert.equal(result.status, 'disabled');
});

test('visitor parsing: UA family, referrer host, UTM allowlist', () => {
  assert.deepEqual(
    parseUserAgentFamily('Mozilla/5.0 Chrome/120 Safari/537.36'),
    { browserFamily: 'chrome', deviceKind: 'desktop' },
  );
  assert.equal(parseUserAgentFamily('Mozilla/5.0 (iPhone) Mobile').deviceKind, 'mobile');
  assert.equal(parseUserAgentFamily('Googlebot/2.1').browserFamily, 'bot');
  assert.deepEqual(parseUserAgentFamily(undefined), { browserFamily: 'unknown', deviceKind: 'unknown' });
  assert.equal(sanitizeReferrerHost('https://user:pass@News.Example.com/a?x=secret'), 'news.example.com');
  assert.equal(sanitizeReferrerHost('not a url'), '');
  assert.deepEqual(
    parseUtmParams('https://example.com/?utm_source=google&utm_medium=cpc&utm_campaign=spring&utm_term=secret'),
    { source: 'google', medium: 'cpc', campaign: 'spring' },
  );
  assert.deepEqual(parseUtmParams('https://example.com/?utm_source=bad%20value'), {});
});

test('usage event building hashes the owner and never stores raw IP', () => {
  const event = buildUsageEvent({
    ts: 1_700_000_000_000,
    owner: 'raw-owner-string',
    event: 'diagnosis-started',
    mode: 'simple',
    userAgent: 'Mozilla/5.0 Firefox/121',
    referrer: 'https://search.example/results?q=x',
  });
  assert.equal(event.sessionHash, hashAuditOwner('raw-owner-string'));
  assert.notEqual(event.sessionHash, 'raw-owner-string');
  assert.equal(event.browserFamily, 'firefox');
  assert.equal(event.referrerHost, 'search.example');
  assert.equal(event.mode, 'simple');
});
