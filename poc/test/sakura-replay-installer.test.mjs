// AK23 F2/F7b: the replay installer must install the securi-public
// drop-in fragment and pre-create diagnostic.lock (ubuntu-owned) before
// starting the broker or running the preview check. The guarded-startup
// flow (no replay) must stay free of the replay dependency.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
const read = (name) => readFileSync(new URL(`../deploy/sakura/${name}`, import.meta.url), 'utf8');
const installer = read('install-public-replay.sh');
const guarded = read('install-guarded-startup.sh');
const publicUnit = read('securi-public.service');
test('replay installer installs the public drop-in fragment idempotently', () => {
    assert.match(installer, /install -m 0644 "\$base\/securi-public-replay\.conf" \/etc\/systemd\/system\/securi-public\.service\.d\/securi-public-replay\.conf/);
    assert.match(installer, /install -d -m 0755 \/etc\/systemd\/system\/securi-public\.service\.d/);
    const installAt = installer.indexOf('securi-public.service.d/securi-public-replay.conf');
    assert.ok(installer.indexOf('systemctl daemon-reload', installAt) > installAt);
});
test('no-replay flows stay free of the replay dependency', () => {
    assert.equal(guarded.includes('securi-public-replay'), false);
    assert.equal(publicUnit.includes('securi-replay'), false);
});
test('diagnostic.lock preflight precedes broker start and preview check', () => {
    assert.match(installer, /install -d -m 0700 -o ubuntu -g ubuntu "\$state"/);
    assert.match(installer, /\[ ! -e "\$state\/diagnostic\.lock" \]/);
    assert.match(installer, /install -m 0600 -o ubuntu -g ubuntu \/dev\/null "\$state\/diagnostic\.lock"/);
    // Anchor on the code block (state-dir install), not the comment above
    // it: the comment mentions diagnostic.lock first and would mask order.
    const codeAt = installer.indexOf('install -d -m 0700 -o ubuntu -g ubuntu "$state"');
    assert.ok(codeAt > -1);
    const lockCreateAt = installer.indexOf('install -m 0600 -o ubuntu -g ubuntu /dev/null "$state/diagnostic.lock"', codeAt);
    const brokerEnableAt = installer.indexOf('enable --now securi-replay.service');
    assert.ok(lockCreateAt > -1 && lockCreateAt < brokerEnableAt);
    // Anchor on the execution line after lock creation: the --dry-run
    // required-files list mentions the filename earlier in the source.
    const candidateExecAt = installer.indexOf('python3 "$base/check-replay-candidate.py"', lockCreateAt);
    assert.ok(candidateExecAt > -1 && lockCreateAt < candidateExecAt);
});
test('install_replay_dropin is called exactly twice, definition excluded', () => {
    assert.ok(installer.includes('install_replay_dropin() {'));
    const calls = installer.split('\n').filter((line) => line.trim() === 'install_replay_dropin');
    assert.equal(calls.length, 2);
    assert.equal(installer.split('install_replay_dropin').length - 1, 3);
});
test('each drop-in call precedes its branch daemon-reload and restart/enable', () => {
    const callModes = installer.indexOf('\n  install_replay_dropin\n');
    const callFresh = installer.indexOf('\ninstall_replay_dropin\n');
    assert.ok(callModes > -1 && callFresh > callModes);
    const reloadModes = installer.indexOf('systemctl daemon-reload', callModes);
    const restartModes = installer.indexOf('systemctl restart securi-replay.service', reloadModes);
    const reloadFresh = installer.indexOf('systemctl daemon-reload', callFresh);
    const enableFresh = installer.indexOf('systemctl enable --now securi-replay.service', reloadFresh);
    const startPublic = installer.lastIndexOf('systemctl start securi-public.service');
    assert.ok(callModes < reloadModes && reloadModes < restartModes, '--modes: call < daemon-reload < restart');
    assert.ok(callFresh < reloadFresh && reloadFresh < enableFresh, 'fresh: call < daemon-reload < enable');
    assert.ok(callModes < startPublic && callFresh < startPublic, 'both calls precede final securi-public start');
    assert.ok(restartModes < enableFresh);
});
