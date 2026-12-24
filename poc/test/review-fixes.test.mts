import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
// 2026-12-12 のコードレビュー（R1〜R7）で確定した修正を確かめる。各テストは、修正前には失敗する入力を使う。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  evaluateDmarc, evaluateSpf, evaluateDkim, evaluateHsts, evaluateCookies, evaluateCsp, evaluateCert,
  evaluateHttpsRedirect, UNCONFIRMED,
  type GradeLabel, type GradeResult,
} from '../src/evaluate.mjs';
import { scanHtml, type ExternalScript } from '../src/html.mjs';
import { lintProspectText } from '../src/policy.mjs';
import { normalizeZap } from '../src/normalize/zap.mjs';
import { salesInputFromSimpleRun } from '../src/sales.mjs';
import { renderFindingsReport } from '../src/render.mjs';
import { runDetailLab } from '../src/modes.mjs';

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isGradeLabel(value: unknown): value is GradeLabel {
  return value === 'S' || value === 'A' || value === 'B' || value === 'C' || value === 'D'
    || value === UNCONFIRMED || value === '対象外' || value === '判定不能' || value === '参考';
}

function callFunction(fn: unknown, args: readonly unknown[]): unknown {
  if (typeof fn !== 'function') assert.fail('call target must be a function');
  const result: unknown = Reflect.apply(fn, undefined, [...args]);
  return result;
}

// evaluateCookies へ輸送形式つきで渡す旧呼び出し形（第2引数は実行時無視される）を再現する。
function cookiesResult(setCookies: unknown, isHttps: boolean): GradeResult {
  const fn: unknown = evaluateCookies;
  const raw: unknown = callFunction(fn, [setCookies, { isHttps }]);
  if (!isRecord(raw)) assert.fail('grade result must be an object');
  const grade: unknown = raw['grade'];
  const status: unknown = raw['status'];
  if (!isGradeLabel(grade)) assert.fail('grade result grade must be a grade label');
  if (typeof status !== 'string') assert.fail('grade result status must be a string');
  return { grade, status };
}

function firstOf<T>(list: readonly T[]): T {
  const value: T | undefined = list[0];
  if (value === undefined) assert.fail('expected a non-empty list');
  return value;
}

function mustFindScript(list: readonly ExternalScript[], predicate: (script: ExternalScript) => boolean): ExternalScript {
  const found = list.find(predicate);
  if (found === undefined) assert.fail('expected a matching external script');
  return found;
}

function salesInputFromUnknownRun(input: unknown): unknown {
  const fn: unknown = salesInputFromSimpleRun;
  return callFunction(fn, [input]);
}

test('R5-12/13：バージョンの前方一致を認めない（v=DMARC10、v=spf10）', () => {
  assert.equal(evaluateDmarc(['v=DMARC10; p=reject']).grade, 'C', 'DMARC1 ではないので、レコードなし');
  assert.equal(evaluateSpf(['v=spf10 -all'], { dmarcPolicy: null }).grade, 'C', 'SPF1 ではないので、レコードなし');
});

test('R5-15：DKIM の空の鍵（p====）を鍵ありと数えない', () => {
  assert.equal(evaluateDkim({ selector: 's1', records: ['v=DKIM1; p===='] }).grade, 'C');
  // T-012統一: 切れた鍵（非正規base64）は web-mail と同じく解釈不能として D（旧Sは廃止）
  assert.equal(evaluateDkim({ selector: 's1', records: ['v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4'] }).grade, 'D');
});

test('R5-19：HSTS の max-age は数字だけを認め、区切りで読む', () => {
  assert.equal(evaluateHsts('max-age=31536000x; includeSubDomains').grade, 'D');
  assert.equal(evaluateHsts('max-age=31536000; includeSubDomains').grade, 'S');
});

test('R5-19：Cookie の属性名は区切りで読む（Secure-extra を Secure と数えない）', () => {
  const r = cookiesResult(['sid=1; Secure-extra; HttpOnly-extra; SameSite=Lax'], true);
  assert.equal(r.grade, 'C', 'Secure が無いので C');
  assert.match(r.status, /Secure なし/);
});

test('R5-20：frame-ancestors * だけでは埋め込みを制限していない', () => {
  assert.equal(evaluateCsp("default-src 'self'; frame-ancestors *").hasFrameAncestors, false);
  assert.equal(evaluateCsp("default-src 'self'; frame-ancestors 'self'").hasFrameAncestors, true);
});

test('R5-16/R3-18：無効な日付は D、接続そのものの失敗は未確認', () => {
  assert.equal(evaluateCert({ validTo: new Date('invalid'), authorized: true, error: null }, new Date()).grade, 'D');
  assert.equal(evaluateCert({ validTo: null, authorized: false, error: 'timeout' }, new Date()).grade, UNCONFIRMED);
  assert.equal(evaluateCert({ validTo: null, authorized: false, error: 'CERT_HAS_EXPIRED' }, new Date()).grade, 'D', '証明書の不備は D のまま');
});

test('R3-15：HTTPS への転送でも、別のホストへの転送は C（同じサイトの HTTPS とは数えない）', () => {
  assert.equal(evaluateHttpsRedirect({ status: 301, location: getOwnTarget() }, getOwnHost()).grade, 'S');
  assert.equal(evaluateHttpsRedirect({ status: 301, location: 'https://evil.example/' }, getOwnHost()).grade, 'C');
});

test('R7-37：data-src を src と読まない。引用符の中の > でタグを切らない。コメントは除く', () => {
  const html = [
    '<!-- <script src="https://hidden.example/x.js"></script> -->',
    '<script data-src="/placeholder.js" src="http://cdn.example/real.js"></script>',
    '<script data-note="x > y" src="https://cdn.example/a.js" integrity="sha384-abc" crossorigin></script>',
  ].join('\n');
  const r = scanHtml(html, getOwnTarget());
  const hosts = r.externalScripts.map((s) => s.url);
  assert.ok(!hosts.some((u) => u.includes('hidden.example')), 'コメントの中の script は数えない');
  assert.ok(hosts.includes('https://cdn.example/a.js'), '引用符内の > があってもタグを読む');
  assert.equal(r.mixedContent.includes('http://cdn.example/real.js'), true, 'data-src ではなく src を読む');
  assert.equal(mustFindScript(r.externalScripts, (s) => s.url.endsWith('a.js')).integrity, true);
});

test('R7-38：integrity="" や属性名だけは SRI ありと数えない', () => {
  const r = scanHtml('<script integrity="" src="https://cdn.example/b.js"></script>', getOwnTarget());
  assert.equal(firstOf(r.externalScripts).integrity, false);
});

test('R7-39：<base href> があれば、相対 URL はそれを基準に解決する', () => {
  const r = scanHtml('<base href="https://other.example/"><script src="app.js"></script>', getOwnTarget());
  assert.equal(r.externalScripts.length, 1);
  assert.equal(firstOf(r.externalScripts).url, 'https://other.example/app.js');
});

test('R7-39：HTML の実体参照（&amp;）を URL の解決前に戻す', () => {
  const r = scanHtml('<script src="/app.js?a=1&amp;b=2"></script>', getOwnTarget());
  assert.deepEqual(r.sameOriginScripts, ['https://example.test/app.js?a=1&b=2']);
});

test('R3-19/20/21：B2B は等級にしない。大小を区別せず CVSS と KEV を検出する。書式制御文字を除く', () => {
  assert.deepEqual(lintProspectText('B2B の支援を行います。'), []);
  assert.ok(lintProspectText('CvSs 7.5 の指摘').includes('点数または CVSS の数値'));
  assert.ok(lintProspectText('kev に掲載').includes('KEV への言及'));
  assert.ok(lintProspectText('c­vss 7.5').includes('点数または CVSS の数値'));
});

test('R7-8：ZAP のアラートの箇所ごとに指摘を作る（最初の 1 箇所だけにしない）', () => {
  const report = {
    site: [{
      '@name': 'http://127.0.0.1:3000',
      alerts: [{
        name: 'X', confidence: '2', riskcode: '2', count: 2, cweid: '79', solution: 's',
        instances: [
          { uri: 'http://127.0.0.1:3000/a', param: 'q', evidence: 'e1' },
          { uri: 'http://127.0.0.1:3000/b', param: 'r', evidence: 'e2' },
        ],
      }],
    }],
  };
  const out = normalizeZap(report, { mode: 'detail', version: 'zap 2.17.1', target: 'http://127.0.0.1:3000/' });
  assert.equal(out.length, 2);
  assert.deepEqual(out.map((f) => f.target).sort(), ['http://127.0.0.1:3000/a', 'http://127.0.0.1:3000/b']);
});

test('R7-27：見本は自社のドメインだけ扱う（別のドメインで自社の結果を出さない）', () => {
  assert.throws(
    () => { salesInputFromUnknownRun({
      items: { items: [] }, findings: { findings: [] },
      requestLog: [{ kind: 'http', method: 'GET', url: 'https://example.org/' }],
      target: 'https://example.org/', date: '2026-12-12',
    }); },
    /自社のドメイン/,
  );
});

test('R5-3：採取に失敗した工程は、観測なしの表示が不完全だと注記する', () => {
  const sampling = { attempts: 3, failed: 2, lastError: 'lsof 失敗' };
  const html = renderFindingsReport({
    title: 't', target: 'x', runId: 'r', findings: [],
    runs: [{ label: 'zap', egress: [], sampling }],
  });
  assert.match(html, /通信の採取に 2 回失敗/);
});

test('R1-12/L-02：未知のツールで拒否したとき、出力のディレクトリを作らない', async () => {
  const runDir = await mkdtemp(join(tmpdir(), 'review-unknown-'));
  try {
    await assert.rejects(
      runDetailLab({ target: 'http://127.0.0.1:3000/', runDir, tools: ['nuclei', 'bogus'] }),
      /未知のツールです: bogus/,
    );
    assert.equal(existsSync(join(runDir, 'tool-outputs')), false, '拒否の前に工程を始めない');
  } finally {
    await rm(runDir, { recursive: true, force: true });
  }
});
