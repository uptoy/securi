// ZAP と Nikto の変換（A2）。fixture は小さくする。実際の ZAP 出力は検証時に別途確認する。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeZap } from '../src/normalize/zap.mjs';
import type { ZapMeta } from '../src/normalize/zap.mjs';
import { normalizeNikto, niktoErrors } from '../src/normalize/nikto.mjs';
import type { Finding as NiktoFinding, NiktoMeta } from '../src/normalize/nikto.mjs';
import { dedupe } from '../src/normalize.mjs';
import type { Finding } from '../src/normalize.mjs';

const ZAP_META: ZapMeta = { mode: 'detail', version: '2.17.1', target: 'http://127.0.0.1:3000/' };
const NIKTO_META: NiktoMeta = { mode: 'detail', version: '2.6.1', target: 'http://127.0.0.1:3000/' };
const SEARCH_URI: string = 'http://127.0.0.1:3000/rest/products/search?q=x';

function must<T>(value: T | undefined, message: string): T {
  if (value === undefined) throw new Error(message);
  return value;
}

interface ZapInstance {
  readonly uri: string;
  readonly method: string;
  readonly param: string;
  readonly evidence: string;
}

interface ZapAlert {
  readonly name: string;
  readonly riskcode: string;
  readonly confidence: string;
  readonly count: string;
  readonly cweid: string;
  readonly solution: string;
  readonly instances: readonly ZapInstance[];
}

function zapReport(alerts: readonly ZapAlert[]): unknown {
  return { '@programName': 'ZAP', '@version': '2.17.1', site: [{ '@name': 'http://127.0.0.1:3000', alerts }] };
}

function zapAlert(overrides: Partial<ZapAlert> = {}): ZapAlert {
  return {
    name: 'Cross Site Scripting (Reflected)',
    riskcode: '3',
    confidence: '2',
    count: '1',
    cweid: '79',
    solution: '',
    instances: [{ uri: SEARCH_URI, method: 'GET', param: 'q', evidence: '<script>' }],
    ...overrides,
  };
}

// Nikto の Finding は cve が readonly string[]、共通 Finding は string[]。
// dedupe へ渡す境界で cve だけ複製して共通形へ寄せる（欄の内容は不変）。
function dedupeNikto(findings: readonly NiktoFinding[]): Finding[] {
  return dedupe(findings.map((finding) => ({ ...finding, cve: [...finding.cve] })));
}

test('ZAP の riskcode を深刻度に写す（0 情報、1 低、2 中、3 高）', () => {
  const out: Finding[] = normalizeZap(
    zapReport([
      zapAlert({ name: 'A', riskcode: '0' }),
      zapAlert({ name: 'B', riskcode: '1' }),
      zapAlert({ name: 'C', riskcode: '2' }),
      zapAlert({ name: 'D', riskcode: '3' }),
    ]),
    ZAP_META,
  );
  assert.deepEqual(out.map((f) => f.severity), ['info', 'low', 'medium', 'high']);
});

test('ZAP の信頼度 0（誤検知）は指摘にせず、信頼度 4 は文言で証拠に添える', () => {
  const out: Finding[] = normalizeZap(
    zapReport([
      zapAlert({ name: 'Cross Site Scripting (Reflected)', confidence: '0' }),
      zapAlert({ name: 'Cross Site Scripting (Persistent)', confidence: '4' }),
    ]),
    ZAP_META,
  );
  assert.equal(out.length, 1);
  assert.match(must(out[0], 'zap finding').evidence, /ZAP の信頼度 4（利用者が確認）/);
});

test('ZAP の件数は count を使い、証拠に件数を書く', () => {
  const out: Finding[] = normalizeZap(zapReport([zapAlert({ count: '3' })]), ZAP_META);
  assert.match(must(out[0], 'zap finding').evidence, /件数 3/);
});

test('ZAP の指摘名から分類を決める（CSRF・CSP・SQLi・Cookie を分ける）', () => {
  const names: readonly string[] = [
    'Absence of Anti-CSRF Tokens',
    'Content Security Policy (CSP) Header Not Set',
    'SQL Injection - SQLite (Time Based)',
    'Cookie No HttpOnly Flag',
  ];
  const out: Finding[] = normalizeZap(zapReport(names.map((name) => zapAlert({ name, riskcode: '2' }))), ZAP_META);
  assert.deepEqual(out.map((f) => f.category), ['csrf', 'header:csp', 'sqli', 'cookie']);
});

test('ZAP の対処（solution）は HTML を外し、実体参照を戻す', () => {
  const out: Finding[] = normalizeZap(zapReport([zapAlert({ solution: '<p>Encode &amp; escape <b>output</b>.</p>' })]), ZAP_META);
  assert.equal(must(out[0], 'zap finding').remediation, 'Encode & escape output.');
});

test('Nikto の FAIL は指摘にせず、エラーとして別に返す', () => {
  const reports = [
    {
      host: '127.0.0.1',
      port: 3000,
      vulnerabilities: [
        { id: 'FAIL', method: 'GET', msg: 'Unable to connect to 127.0.0.1:3000.', url: '/' },
        { id: '000287', method: 'GET', msg: 'Retrieved access-control-allow-origin header: *.', url: '/' },
      ],
    },
  ];
  assert.equal(normalizeNikto(reports, NIKTO_META).length, 1);
  assert.deepEqual(niktoErrors(reports), [
    { host: '127.0.0.1', port: 3000, msg: 'Unable to connect to 127.0.0.1:3000.' },
  ]);
});

test('同じ検査 ID でも文面が違う Nikto の指摘は、統合せず別々に残す', () => {
  const reports = [
    {
      host: '127.0.0.1',
      port: 3000,
      vulnerabilities: [
        { id: '013587', method: 'GET', msg: 'Suggested security header missing: strict-transport-security.', url: '/' },
        { id: '013587', method: 'GET', msg: 'Suggested security header missing: referrer-policy.', url: '/' },
        { id: '013587', method: 'GET', msg: 'Suggested security header missing: content-security-policy.', url: '/' },
      ],
    },
  ];
  const out: Finding[] = dedupeNikto(normalizeNikto(reports, NIKTO_META));
  assert.equal(out.length, 3);
  // 出力は鍵の順に安定させている（A5 の変更）。順序ではなく、三つの分類が揃うことを確かめる。
  assert.deepEqual(out.map((f) => f.category).sort(), ['header:csp', 'header:hsts', 'header:referrer']);
});

test('同じ検査 ID・同じパス・同じ文面の Nikto 指摘は一つにまとめる（メソッドの違いは問わない）', () => {
  const v = { id: '000287', method: 'GET', msg: 'Retrieved access-control-allow-origin header: *.', url: '/' };
  const reports = [{ host: '127.0.0.1', port: 3000, vulnerabilities: [v, { ...v, method: 'POST' }] }];
  assert.equal(dedupeNikto(normalizeNikto(reports, NIKTO_META)).length, 1);
});

test('ZAP の計画テンプレートは正規表現と off を引用符で書き、置換値をヘッダで説明する', () => {
  const here: string = dirname(fileURLToPath(import.meta.url));
  const text: string = readFileSync(join(here, '../zap/plan-lab.template.yaml'), 'utf8');
  assert.match(text, /- '__TARGET_RE__'/);
  assert.match(text, /defaultThreshold: "off"/);
  // 二重引用符の中のバックスラッシュは YAML のエスケープとして解釈され、前回の解析失敗の原因になった
  assert.doesNotMatch(text, /^[^#\n]*"[^"\n]*\\[^"\n]*"/m);
  for (const key of ['__TARGET__', '__TARGET_RE__', '__SEED_1__', '__SEED_2__', '__REPORT_DIR__']) {
    assert.match(text, new RegExp(`^#.*${key}`, 'm'), `${key} がヘッダに無い`);
  }
});
