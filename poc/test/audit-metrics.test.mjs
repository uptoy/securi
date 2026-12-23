// 運用計測（S17 Phase 1）：開始・完了・PDF取得が方式別カウンタに数えられ、
// スナップショットで読み取れることを固定する。外部送信はしない。
import { getOwnHost } from '../src/own-host.mjs';
import { auditMetricsSnapshot } from '../src/web-audit-routes.mjs';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createPortfolioServer } from '../bin/portfolio.mjs';
import { createConsentStore } from '../src/web-consent-store.mjs';
process.env['SECURI_CONSENT_INTEGRITY_KEY'] ??= 'securi-test-only-consent-integrity-key-not-for-production';
const ORIGIN = 'https://portfolio.example';
const ownHost = getOwnHost();
/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined(value, label) {
    if (value === undefined)
        assert.fail(`${label} must be defined`);
    return value;
}
/** http() のクッキーjar（モジュール内で1つだけ保持する）。 */
const cookieJar = { jar: undefined };
function http(port, { path = '/', method = 'GET', headers = {}, body } = {}) {
    const jar = cookieJar.jar;
    const merged = { 'x-forwarded-for': '198.51.100.31', ...headers };
    if (jar !== undefined && merged['cookie'] === undefined)
        merged['cookie'] = jar;
    return new Promise((resolve, reject) => {
        const req = request({ host: '127.0.0.1', port, path, method, agent: false, headers: merged }, (res) => {
            const setCookie = res.headers['set-cookie']?.[0];
            if (setCookie !== undefined) {
                const firstToken = setCookie.split(';')[0];
                if (firstToken !== undefined)
                    cookieJar.jar = firstToken;
            }
            const chunks = [];
            res.on('data', (chunk) => chunks.push(chunk));
            res.on('error', reject);
            res.on('end', () => { resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }); });
        });
        req.on('error', reject);
        req.end(body);
    });
}
test('diagnosis lifecycle increments started/completed/pdf counters by mode', async (t) => {
    const directory = await mkdtemp(join(tmpdir(), 'audit-metrics-'));
    t.after(() => rm(directory, { recursive: true, force: true }));
    await writeFile(join(directory, 'report.html'), '<!doctype html><title>fixture</title>');
    await writeFile(join(directory, 'report.pdf'), '%PDF-1.7\n%%EOF\n');
    const server = await createPortfolioServer({
        directory,
        auth: 'none',
        auditSettings: {
            allowedHosts: [ownHost],
            origin: ORIGIN,
            allowPublicLookup: true,
            publicAccess: true,
            consentStore: createConsentStore({
                ledger: { read() { return Promise.resolve(null); }, write() { return Promise.resolve(); } },
                denialLog: { appendLine() { return Promise.resolve(); } },
            }),
            audit: (target) => Promise.resolve({
                target,
                observedAt: '2026-12-14T00:00:00Z',
                httpStatus: 200,
                checks: [{ id: 'hsts', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' }],
            }),
        },
    });
    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
    });
    t.after(() => new Promise((resolve, reject) => {
        server.close((error) => {
            if (error !== undefined) {
                reject(error);
            }
            else {
                resolve();
            }
        });
    }));
    const address = server.address();
    if (address === null || typeof address === 'string')
        throw new Error('Portfolio test server did not bind a TCP port.');
    const port = address.port;
    const before = auditMetricsSnapshot();
    const submitted = await http(port, {
        path: '/diagnosis',
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', origin: ORIGIN },
        body: new URLSearchParams({ url: `https://${ownHost}/`, consent: '1', mode: 'honkaku' }).toString(),
    });
    assert.ok(submitted.status === 303 || submitted.status === 302, `diagnosis accepted (got ${String(submitted.status)})`);
    const id = requireDefined(requireDefined(submitted.headers.location, 'location header').split('/').pop(), 'job id in location header');
    let pdf;
    for (let attempt = 0; attempt < 400; attempt += 1) {
        pdf = await http(port, { path: `/results/${id}/report.pdf` });
        if (pdf.status === 200)
            break;
        await new Promise((resolve) => setTimeout(resolve, 25));
    }
    assert.equal(requireDefined(pdf, 'pdf response').status, 200);
    const after = auditMetricsSnapshot();
    const delta = (event, mode) => (after[event][mode] ?? 0) - (before[event][mode] ?? 0);
    assert.equal(delta('started', 'public-honkaku'), 1);
    assert.equal(delta('completed', 'public-honkaku'), 1);
    assert.equal(delta('pdf', 'public-honkaku'), 1);
    assert.equal(delta('failed', 'public-honkaku'), 0);
});
