// Lazy own-host resolution: importing own-host (and modules that import it
// transitively, e.g. web-audit/policy) must never throw. The fail-closed
// error fires only at the first actual own-host determination.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const EXPECTED_ERROR = 'SECURI_OWN_HOST is not set. Set it in the host-local environment (for example /etc/securi/egress.env).';
const SRC = fileURLToPath(new URL('../src/', import.meta.url));

function runWithEnv(code: string, env: Record<string, string | undefined>): SpawnSyncReturns<string> {
  const childEnv: NodeJS.ProcessEnv = { ...process.env, ...env };
  if (env['SECURI_OWN_HOST'] === undefined) delete childEnv['SECURI_OWN_HOST'];
  return spawnSync(process.execPath, ['--input-type=module', '-e', code], {
    encoding: 'utf8', env: childEnv, timeout: 30000,
  });
}

test('import without SECURI_OWN_HOST succeeds; resolver throws the fail-closed error', () => {
  const code = `
    const ownHost = await import(${JSON.stringify(`${SRC}own-host.mjs`)});
    const audit = await import(${JSON.stringify(`${SRC}web-audit.mjs`)});
    const policy = await import(${JSON.stringify(`${SRC}policy.mjs`)});
    console.log('IMPORT_OK', typeof ownHost.getOwnHost, typeof audit.createWebAudit, typeof policy.classifyTarget);
    try { ownHost.getOwnHost(); console.log('NO_THROW'); }
    catch (error) { console.log('THREW:', error.message); }
    try { policy.classifyTarget('https://example.com/'); console.log('CLASSIFY_NO_THROW'); }
    catch (error) { console.log('CLASSIFY_THREW:', error.message); }
  `;
  const result = runWithEnv(code, { SECURI_OWN_HOST: undefined });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /IMPORT_OK function function function/);
  assert.ok(result.stdout.includes(`THREW: ${EXPECTED_ERROR}`), result.stdout);
  assert.ok(result.stdout.includes(`CLASSIFY_THREW: ${EXPECTED_ERROR}`), result.stdout);
  assert.doesNotMatch(result.stdout, /NO_THROW|CLASSIFY_NO_THROW/);
});

test('blank SECURI_OWN_HOST still fails closed at resolution time', () => {
  const code = `
    const ownHost = await import(${JSON.stringify(`${SRC}own-host.mjs`)});
    console.log('IMPORT_OK');
    try { ownHost.getOwnTarget(); console.log('NO_THROW'); }
    catch (error) { console.log('THREW:', error.message); }
  `;
  const result = runWithEnv(code, { SECURI_OWN_HOST: '   ' });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /^IMPORT_OK$/m);
  assert.ok(result.stdout.includes(`THREW: ${EXPECTED_ERROR}`), result.stdout);
});

test('with SECURI_OWN_HOST set, resolvers trim and lowercase like the old constants', () => {
  const code = `
    const { getOwnHost, getOwnWwwHost, getOwnOrigin, getOwnTarget } = await import(${JSON.stringify(`${SRC}own-host.mjs`)});
    console.log([getOwnHost(), getOwnWwwHost(), getOwnOrigin(), getOwnTarget()].join('|'));
  `;
  const result = runWithEnv(code, { SECURI_OWN_HOST: '  ExAmPle.Test ' });
  assert.equal(result.status, 0, result.stderr);
  assert.ok(result.stdout.includes('example.test|www.example.test|https://example.test|https://example.test/'), result.stdout);
});
