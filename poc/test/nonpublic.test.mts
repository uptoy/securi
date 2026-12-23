import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';

import {
  NONPUBLIC_CIDRS,
  NONPUBLIC_PREFIXES,
  NONPUBLIC_SUBNETS,
  isPublicIPv4,
} from '../src/nonpublic.mjs';

// JS側の正本（src/nonpublic.mjs）とシェル側複製の帯域一致を検証する。
// guest-egress.sh は iptables の REJECT 一覧、unbound 設定は
// do-not-query-address。片方だけを変更すると SSRF・リバインディング
// 防御に穴が空くため、ここで突合する。

const sorted = (values: readonly string[]): string[] => [...values].sort();
const PREFIX_PATTERN = /\b\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}\b/g;

const dottedToInt = (value: string): number =>
  value.split('.').reduce((acc: number, octet: string): number => acc * 256 + Number(octet), 0);
const intToDotted = (value: number): string =>
  [(value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join('.');

test('canonical prefixes match guest-egress.sh exactly', async () => {
  const text = await readFile(new URL('../deploy/m1/guest-egress.sh', import.meta.url), 'utf8');
  const shellPrefixes = sorted(text.match(PREFIX_PATTERN) ?? []);
  assert.deepEqual(shellPrefixes, sorted(NONPUBLIC_PREFIXES));
});

test('canonical prefixes are included in unbound do-not-query-address', async () => {
  const text = await readFile(
    new URL('../deploy/cloud-run/unbound-recursive.conf', import.meta.url),
    'utf8',
  );
  const confPrefixes = new Set<string>();
  for (const match of text.matchAll(/do-not-query-address:\s*(\S+)/g)) {
    const prefix: string | undefined = match[1];
    if (prefix !== undefined) confPrefixes.add(prefix);
  }
  for (const prefix of NONPUBLIC_PREFIXES) {
    assert.ok(confPrefixes.has(prefix), `${prefix} is missing from unbound-recursive.conf`);
  }
});

test('prefixes and numeric subnets derive from the canonical CIDRs', (): void => {
  assert.deepEqual(
    NONPUBLIC_PREFIXES,
    NONPUBLIC_CIDRS.map(([address, prefix]): string => `${address}/${String(prefix)}`),
  );
  assert.deepEqual(
    NONPUBLIC_SUBNETS,
    NONPUBLIC_CIDRS.map(([address, prefix]): [number, number] => [dottedToInt(address), prefix]),
  );
});

test('every canonical range is non-public at both ends and public addresses pass', (): void => {
  for (const [base, prefix] of NONPUBLIC_SUBNETS) {
    const label = `${intToDotted(base)}/${String(prefix)}`;
    assert.equal(isPublicIPv4(intToDotted(base)), false, `${label} base must be non-public`);
    const last = base + 2 ** (32 - prefix) - 1;
    assert.equal(isPublicIPv4(intToDotted(last)), false, `${label} last address must be non-public`);
  }
  assert.equal(isPublicIPv4('8.8.8.8'), true);
  assert.equal(isPublicIPv4('93.184.216.34'), true);
  // 厳格な数値解析（先行ゼロ・不正表記を公開扱いにしない）を正本でも保つ。
  assert.equal(isPublicIPv4('01.2.3.4'), false);
  assert.equal(isPublicIPv4('not-an-ip'), false);
});

// 255 を超えるオクテットは繰り上がりで公開帯域として解釈せず拒否する。
// 2〜4 番目のオクテットでも数値が公開アドレスに化けないことを固定する。
test('octets above 255 are rejected in every position (256 and 999 spellings)', (): void => {
  for (const value of ['256.8.8.8', '999.8.8.8', '8.256.8.8', '8.999.8.8', '8.8.256.8', '8.8.999.8', '8.8.8.256', '8.8.8.999', '1.2.3.256']) {
    assert.equal(isPublicIPv4(value), false, value);
  }
  // 255 は境界として公開アドレス側に残る。
  assert.equal(isPublicIPv4('8.8.8.255'), true);
});
