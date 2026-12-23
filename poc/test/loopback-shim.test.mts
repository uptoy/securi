import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

test('the lab preload confines TCP forms and refuses opaque handles without opening a listener', () => {
  const preload: string = fileURLToPath(new URL('../../tools/lab/loopback-only.mjs', import.meta.url));
  const output: string = execFileSync(process.execPath, ['--input-type=module', '-e', `
    import net from 'node:net';
    const calls = [];
    net.Server.prototype.listen = function (...args) { calls.push(args); return this; };
    await import(process.argv[1]);
    const s = new net.Server();
    s.listen(12345, 20);
    s.listen({ port: 12345 });
    s.listen(12345, '::1');
    for (const args of [[12345, '0.0.0.0'], [{ port: 12345, host: '::' }], [{ fd: 2 }]]) {
      try { s.listen(...args); throw new Error('listener was accepted'); }
      catch (error) { if (error.message === 'listener was accepted') throw error; }
    }
    console.log(JSON.stringify(calls));
  `, preload], { encoding: 'utf8' });
  const parsed: unknown = JSON.parse(output);
  assert.deepEqual(parsed, [
    [12345, '127.0.0.1', 20], [{ port: 12345, host: '127.0.0.1' }], [12345, '::1'],
  ]);
});
