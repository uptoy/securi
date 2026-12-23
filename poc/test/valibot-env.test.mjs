// Valibot startup env boundary for bin/portfolio.mjs: the schema is
// additive fail-fast at startPortfolio only — existing parsers still own
// every value, and failures name variable paths, never values.
// Run: SECURI_OWN_HOST=example.test node --test test/valibot-env.test.mjs
process.env['SECURI_OWN_HOST'] ??= 'example.test';
process.env['SECURI_CONSENT_INTEGRITY_KEY'] ??= 'securi-test-only-consent-integrity-key-not-for-production';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import * as v from 'valibot';
import { loadPortfolioAuditSettings, portfolioEnvSchema, startPortfolio, validatePortfolioEnv } from '../bin/portfolio.mjs';
function requiredSettings(settings) {
    assert.ok(settings);
    return settings;
}
function messageOf(value) {
    if (value instanceof Error)
        return value.message;
    if (typeof value === 'object' && value !== null && 'message' in value && typeof value.message === 'string')
        return value.message;
    return '';
}
const basicHash = createHash('sha256').update('alice:' + 'a'.repeat(43)).digest('hex');
// Production-shaped fixture from deploy/cloud-run/Dockerfile.basic (+feeds/full
// stages) and the README local-check env, with synthetic secret material.
const productionEnv = {
    PORT: '8080',
    PORTFOLIO_RUNTIME: 'cloud-run',
    PORTFOLIO_REPORT_DIR: '/app/demo',
    PORTFOLIO_AUTH: 'basic',
    PORTFOLIO_BASIC_CREDENTIALS: `alice:${basicHash}`,
    PORTFOLIO_AUDIT_ADVISORIES: '/app/data/retire-projection.json',
    PORTFOLIO_AUDIT_KEV: '/app/data/kev-projection.json',
    PORTFOLIO_AUDIT_EOL: '/app/data/eol-projection.json',
    PORTFOLIO_AUDIT_CARPATHIAN: '/app/data/carpathian-ipv4.json',
    PORTFOLIO_AUDIT_CARPATHIAN_SHA256: 'b'.repeat(64),
    PORTFOLIO_AUDIT_HOSTS: 'example.test',
    PORTFOLIO_AUDIT_ORIGIN: 'https://example.test',
    PORTFOLIO_AUDIT_AUDIENCE: 'external',
    PORTFOLIO_WEB_CHECK: '0',
    PORTFOLIO_WEB_CHECK_BASE_URL: '',
    SECURI_OWN_HOST: 'example.test',
};
function thrown(fn) {
    try {
        fn();
    }
    catch (error) {
        return error;
    }
    assert.fail('expected the call to throw');
}
test('production-shaped env passes validation', () => {
    assert.equal(v.safeParse(portfolioEnvSchema, productionEnv).success, true);
    assert.doesNotThrow(() => { validatePortfolioEnv(productionEnv); });
    assert.doesNotThrow(() => { validatePortfolioEnv({}); });
    assert.doesNotThrow(() => { validatePortfolioEnv({ PORTFOLIO_PORT: '8787' }); });
});
test('enum violations fail with the variable path named and the value absent', async () => {
    const authMessage = messageOf(thrown(() => { validatePortfolioEnv({ PORTFOLIO_AUTH: 'bad-marker-value' }); }));
    assert.equal(authMessage, 'Invalid portfolio environment: PORTFOLIO_AUTH.');
    const runtimeMessage = messageOf(thrown(() => { validatePortfolioEnv({ PORTFOLIO_RUNTIME: 'bad-marker-value' }); }));
    assert.equal(runtimeMessage, 'Invalid portfolio environment: PORTFOLIO_RUNTIME.');
    assert.ok(!runtimeMessage.includes('bad-marker-value'));
    const audienceMessage = messageOf(thrown(() => { validatePortfolioEnv({ PORTFOLIO_AUDIT_AUDIENCE: 'loud-marker' }); }));
    assert.equal(audienceMessage, 'Invalid portfolio environment: PORTFOLIO_AUDIT_AUDIENCE.');
    assert.ok(!audienceMessage.includes('loud-marker'));
    await assert.rejects(startPortfolio({ PORTFOLIO_AUTH: 'bad-marker-value' }), (error) => {
        const message = messageOf(error);
        assert.match(message, /PORTFOLIO_AUTH/);
        assert.ok(!message.includes('bad-marker-value'));
        return true;
    });
    await assert.rejects(startPortfolio({ PORTFOLIO_RUNTIME: 'bad-marker-value' }), (error) => {
        const message = messageOf(error);
        assert.match(message, /PORTFOLIO_RUNTIME/);
        assert.ok(!message.includes('bad-marker-value'));
        return true;
    });
});
test('range violations fail closed; lone port issues keep the exact legacy messages', async () => {
    await assert.rejects(startPortfolio({ PORTFOLIO_RUNTIME: 'cloud-run', PORT: 'not-a-port-marker' }), (error) => messageOf(error) === 'PORT must be a valid TCP port.');
    await assert.rejects(startPortfolio({ PORTFOLIO_PORT: '70000' }), (error) => messageOf(error) === 'PORTFOLIO_PORT must be a valid TCP port.');
    const intervalMessage = messageOf(thrown(() => {
        validatePortfolioEnv({
            PORTFOLIO_CONSENT: '1', PORTFOLIO_CONSENT_FILE: '/tmp/consent-fixture.json',
            PORTFOLIO_CONSENT_INTERVAL_MS: '99999',
        });
    }));
    assert.match(intervalMessage, /PORTFOLIO_CONSENT_INTERVAL_MS/);
    assert.ok(!intervalMessage.includes('99999'));
    const ttlMessage = messageOf(thrown(() => {
        validatePortfolioEnv({
            PORTFOLIO_CONSENT: '1', PORTFOLIO_CONSENT_FILE: '/tmp/consent-fixture.json',
            PORTFOLIO_CONSENT_TTL_HOURS: '8761',
        });
    }));
    assert.match(ttlMessage, /PORTFOLIO_CONSENT_TTL_HOURS/);
    assert.ok(!ttlMessage.includes('8761'));
});
test('credential-bearing values never appear in validation errors', async () => {
    const message = messageOf(thrown(() => {
        validatePortfolioEnv({
            ...productionEnv,
            PORTFOLIO_AUTH: 'bad-marker-value',
            PORTFOLIO_BASIC_CREDENTIALS: 'alice:basic-secret-marker',
            PORTFOLIO_AUDIT_PROOF_SECRET: 'proof-secret-marker',
            SECURI_CONSENT_INTEGRITY_KEY: 'integrity-secret-marker',
        });
    }));
    assert.equal(message, 'Invalid portfolio environment: PORTFOLIO_AUTH.');
    for (const marker of ['bad-marker-value', 'basic-secret-marker', 'proof-secret-marker', 'integrity-secret-marker']) {
        assert.ok(!message.includes(marker), marker);
    }
    // The pre-existing conditional proof-secret length check is unchanged.
    await assert.rejects(startPortfolio({
        PORTFOLIO_RUNTIME: 'cloud-run', PORT: '8080',
        PORTFOLIO_AUDIT_PUBLIC_CHECKS: '1', PORTFOLIO_AUDIT_PROOF_SECRET: 'short-secret-marker',
    }), (proofError) => {
        const proofMessage = messageOf(proofError);
        assert.match(proofMessage, /PORTFOLIO_AUDIT_PROOF_SECRET/);
        assert.ok(!proofMessage.includes('short-secret-marker'));
        return true;
    });
});
test('unread variables keep today semantics: relevance follows the existing parsers', () => {
    // PORT is unread locally and PORTFOLIO_PORT is unread on Cloud Run;
    // garbage there starts fine today and still does. The raw schema alone
    // would reject it, which is why validatePortfolioEnv pre-filters.
    assert.equal(v.safeParse(portfolioEnvSchema, { PORT: 'not-a-port-marker' }).success, false);
    assert.doesNotThrow(() => { validatePortfolioEnv({ PORT: 'not-a-port-marker' }); });
    assert.doesNotThrow(() => { validatePortfolioEnv({ PORTFOLIO_RUNTIME: 'cloud-run', PORT: '8080', PORTFOLIO_PORT: 'garbage-marker' }); });
    assert.doesNotThrow(() => {
        validatePortfolioEnv({
            PORTFOLIO_CONSENT: '0', PORTFOLIO_CONSENT_INTERVAL_MS: 'garbage-marker',
        });
    });
    const gateMessage = messageOf(thrown(() => {
        validatePortfolioEnv({
            PORTFOLIO_CONSENT: '1', PORTFOLIO_CONSENT_FILE: '/tmp/consent-fixture.json',
            PORTFOLIO_CONSENT_INTERVAL_MS: 'garbage-marker',
        });
    }));
    assert.match(gateMessage, /PORTFOLIO_CONSENT_INTERVAL_MS/);
    assert.ok(!gateMessage.includes('garbage-marker'));
});
test('numeric schema rules accept exactly what the existing Number() parsers accept', () => {
    const integerInRange = (value, min, max) => value === undefined
        || (Number.isInteger(Number(value)) && Number(value) >= min && Number(value) <= max);
    const matrices = [
        ['PORT', 1, 65535, [undefined, '1', '65535', '0', '65536', '8080', '8080.0', ' 8080 ', '1e3', '0x10', 'abc', '', '3.5', '-1']],
        ['PORTFOLIO_CONSENT_INTERVAL_MS', 10, 60000, [undefined, '10', '60000', '9', '60001', '100.0', ' 100 ', '1e2', '0x64', 'abc', '', '3.5']],
        ['PORTFOLIO_CONSENT_TTL_HOURS', 1, 8760, [undefined, '1', '8760', '0', '8761', '24.0', 'abc', '']],
    ];
    for (const [name, min, max, cases] of matrices) {
        for (const value of cases) {
            assert.equal(v.safeParse(portfolioEnvSchema, { [name]: value }).success, integerInRange(value, min, max), `${name}=${String(value)}`);
        }
    }
});
test('existing parsers produce identical settings for permissive string variables', async () => {
    const hostsEnv = {
        PORTFOLIO_AUDIT_HOSTS: 'site.example, other.example ',
        PORTFOLIO_AUDIT_ORIGIN: 'https://portfolio.example',
    };
    const settings = requiredSettings(await loadPortfolioAuditSettings(hostsEnv));
    assert.deepEqual(settings.allowedHosts, ['site.example', 'other.example']);
    assert.equal('roleByOwner' in settings, false);
    // '1'-gates stay exact: any other spelling still means off, as today.
    const gates = requiredSettings(await loadPortfolioAuditSettings({
        ...hostsEnv, PORTFOLIO_WEB_CHECK: 'true', PORTFOLIO_AUDIT_OWN_SCRIPTS: 'yes',
        PORTFOLIO_AUDIT_DNSSEC: 'platform',
    }));
    assert.equal(gates.inspectWebCheck, false);
    assert.equal(gates.inspectOwnScripts, false);
    assert.equal(gates.validateDnssec, undefined);
    const on = requiredSettings(await loadPortfolioAuditSettings({
        ...hostsEnv, PORTFOLIO_AUDIT_OWN_SCRIPTS: '1', PORTFOLIO_AUDIT_DNSSEC: 'unbound',
        PORTFOLIO_AUDIT_ROLES: 'boss=admin',
    }));
    assert.equal(on.inspectOwnScripts, true);
    assert.equal(typeof on.validateDnssec, 'function');
    assert.deepEqual(on.roleByOwner, { boss: 'admin' });
});
test('schema-valid consent tuning flows through the existing parsers unchanged', async (t) => {
    const directory = await mkdtemp(join(tmpdir(), 'valibot-env-consent-'));
    t.after(() => rm(directory, { recursive: true, force: true }));
    const env = {
        PORTFOLIO_AUDIT_HOSTS: 'example.test',
        PORTFOLIO_AUDIT_ORIGIN: 'https://portfolio.example',
        PORTFOLIO_CONSENT: '1',
        PORTFOLIO_CONSENT_FILE: join(directory, 'consent.json'),
        PORTFOLIO_CONSENT_INTERVAL_MS: '5000',
        PORTFOLIO_CONSENT_TTL_HOURS: '48',
    };
    assert.doesNotThrow(() => { validatePortfolioEnv(env); });
    const settings = requiredSettings(await loadPortfolioAuditSettings(env));
    assert.equal(settings.consentIntervalMs, 5000);
    assert.equal(settings.consentTtlMs, 48 * 3600_000);
});
test('blank SECURI_OWN_HOST still fails closed at resolution, as today', () => {
    // The schema stays type-only for this variable: requiring it at
    // startup would break report-only deployments (Dockerfile.basic sets
    // no SECURI_OWN_HOST). The lazy fail-closed resolver is unchanged.
    assert.doesNotThrow(() => { validatePortfolioEnv({ SECURI_OWN_HOST: '   ' }); });
    const src = fileURLToPath(new URL('../src/', import.meta.url));
    const code = `
    const ownHost = await import(${JSON.stringify(`${src}own-host.mjs`)});
    try { ownHost.getOwnHost(); console.log('NO_THROW'); }
    catch (error) { console.log('THREW:', error.message); }
  `;
    const result = spawnSync(process.execPath, ['--input-type=module', '-e', code], {
        encoding: 'utf8', env: { ...process.env, SECURI_OWN_HOST: '   ' }, timeout: 30000,
    });
    assert.equal(result.status, 0, result.stderr);
    assert.ok(result.stdout.includes('THREW: SECURI_OWN_HOST is not set.'), result.stdout);
    assert.ok(!result.stdout.includes('NO_THROW'), result.stdout);
});
