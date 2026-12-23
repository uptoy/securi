import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inspectLifecycle, prepareLifecycle, projectLifecycle } from '../src/web-eol.mjs';
import type { LifecycleRelease, LifecycleSnapshot } from '../src/web-eol.mjs';

/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined<T>(value: T | undefined, label: string): T {
  if (value === undefined) assert.fail(`${label} must be defined`);
  return value;
}

const snapshot: LifecycleSnapshot = projectLifecycle({
  generated_at: '2026-12-01T00:00:00Z',
  result: { name: 'vue', releases: [
    { name: '2', isEol: false, isEoas: true },
    { name: '2.7', isEol: true, isEoas: true, eolFrom: '2023-12-31' },
    { name: '3.5', isEol: false, isEoas: true, links: ['discard-this'] },
  ] },
}, 'a'.repeat(64));

test('EOL data selects the most specific stable release series and distinguishes support types', () => {
  const result = inspectLifecycle([{ name: 'vue', version: '2.7.16' }, { name: 'vue', version: '3.5.47' }], [snapshot], new Date('2026-12-12'));
  assert.equal(result.status, 'review');
  assert.match(result.observedValue, /セキュリティサポート終了（2023-12-31）/);
  assert.match(result.observedValue, /通常サポート終了・セキュリティサポート継続/);
  assert.doesNotMatch(JSON.stringify(snapshot), /discard-this/);
});

test('missing, stale, unmatched and prerelease versions stay unverified', () => {
  assert.equal(inspectLifecycle([{ name: 'vue', version: '2.7.16' }], [snapshot], new Date('2027-02-12')).status, 'unverified');
  assert.equal(inspectLifecycle([{ name: 'vue', version: '2.7.16-rc.1' }, { name: 'vue', version: '9.0.0' }], [snapshot], new Date('2026-12-12')).status, 'unverified');
  assert.equal(inspectLifecycle([], [snapshot], new Date('2026-12-12')).status, 'unverified');
});

test('EOL rows state whether the version came from the served file or a file name', () => {
  const result = inspectLifecycle([{ name: 'vue', version: '2.7.16', method: 'filecontent' }, { name: 'vue', version: '3.5.47' }],
    [snapshot], new Date('2026-12-12'));
  assert.deepEqual(result.matches, [
    { name: 'vue', version: '2.7.16', state: 'セキュリティサポート終了（2023-12-31）', versionEvidence: 'file-content' },
    { name: 'vue', version: '3.5.47', state: '通常サポート終了・セキュリティサポート継続', versionEvidence: 'reference' },
  ]);
  assert.match(result.observedValue, /vue 2\.7\.16：セキュリティサポート終了（2023-12-31）（実ファイルの版）/);
  assert.match(result.observedValue, /（ファイル名・URL からの推定版）/);
});

test('distributor builds are not judged against upstream EOL, while build-variant suffixes are normalized', () => {
  const date = new Date('2026-12-12');
  const distributor = inspectLifecycle([{ name: 'vue', version: '2.7.16-patched', method: 'filecontent' }], [snapshot], date);
  assert.equal(distributor.status, 'unverified');
  assert.deepEqual(distributor.indeterminate, [{ name: 'vue', version: '2.7.16-patched' }]);
  assert.match(distributor.observedValue, /vue 2\.7\.16-patched：配布元独自の版表記のため判定不能（未確認）/);
  assert.equal(inspectLifecycle([{ name: 'vue', version: '3.5.47' }, { name: 'vue', version: '2.7.16-patched' }], [snapshot], date).status, 'unverified');
  const ended = inspectLifecycle([{ name: 'vue', version: '2.7.16.min' }, { name: 'vue', version: '2.7.16-patched' }], [snapshot], date);
  assert.equal(ended.status, 'review');
  assert.equal(requireDefined(ended.matches[0], 'first EOL match').version, '2.7.16');
});

test('lifecycle snapshots reject malformed dates and duplicate release cycles', () => {
  assert.throws(() => projectLifecycle({ result: { name: 'vue', releases: [] } }, 'a'.repeat(64)), /generation date/);
  const firstRelease: LifecycleRelease = requireDefined(snapshot.releases[0], 'first release');
  assert.throws(() => prepareLifecycle([{ ...snapshot, releases: [firstRelease, firstRelease] }]), /release projection/);
  assert.ok(Object.isFrozen(requireDefined(prepareLifecycle([snapshot])[0], 'prepared snapshot').releases));
});

test('missing release series remains explicit alongside another known series', () => {
  const result = inspectLifecycle([{ name: 'vue', version: '3.5.47' }, { name: 'vue', version: '9.0.0' }],
    [snapshot], new Date('2026-12-12'));
  assert.equal(result.status, 'unverified');
  assert.equal(result.matches.length, 1);
  assert.match(result.observedValue, /vue 9\.0\.0：該当するリリース系列の情報なし（未確認）/);
  const firstRelease: LifecycleRelease = requireDefined(snapshot.releases[0], 'first release');
  assert.throws(() => prepareLifecycle([{ ...snapshot, releases: [{ ...firstRelease, securityEndedOn: '2026-02-31' }] }]),
    /release projection/);
});

test('a published support deadline is shown and an overdue contradictory snapshot remains unverified', () => {
  const thirdRelease: LifecycleRelease = requireDefined(snapshot.releases[2], 'third release');
  const dated: LifecycleSnapshot = { ...snapshot, releases: [{ ...thirdRelease, securityEndedOn: '2026-12-11' }] };
  const components = [{ name: 'vue', version: '3.5.47' }];
  const before = inspectLifecycle(components, [dated], new Date('2026-12-10'));
  assert.match(before.observedValue, /公表期限 2026-12-11/);
  const after = inspectLifecycle(components, [dated], new Date('2026-12-12'));
  assert.equal(after.status, 'unverified');
  assert.match(after.observedValue, /収録された終了状態が一致しません/);
  assert.ok(after.source.includes(dated.generatedAt));
  const datedFirst: LifecycleRelease = requireDefined(dated.releases[0], 'dated first release');
  const premature: LifecycleSnapshot = { ...snapshot, releases: [{ ...datedFirst, securityEnded: true }] };
  const beforeDeadline = inspectLifecycle(components, [premature], new Date('2026-12-10'));
  assert.equal(beforeDeadline.status, 'unverified');
  assert.match(beforeDeadline.observedValue, /公表期限 2026-12-11 と収録された終了状態が一致しません/);
});
