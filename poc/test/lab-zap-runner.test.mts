// ZAP JSON 取込ランナーのテスト。
// 実ファイル・実 ZAP バイナリは使わず、注入フェイク（readFileFn / writeFileFn /
// execFileFn）で検証する。実行: (poc/ から) node --test test/lab-zap-runner.test.mjs
import assert from 'node:assert/strict';
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, test } from 'node:test';

import {
  assertHostAllowed,
  buildZapBaselineArgs,
  checkZapAvailability,
  DEFAULT_ZAP_SH_PATH,
  ingestZapJsonText,
  ingestZapReportFile,
  isHostAllowed,
  launchZapBaseline,
  main,
  parseAllowlist,
  parseArgs,
  resolveZapScript,
  validateZapReport,
  WRAPPER_SCRIPT_PATH,
} from '../tools/lab/zap-runner.mjs';

const ALLOW: readonly string[] = ['example.com'];
// Launch fixtures: ZAP 起動は loopback 対象のみ（§3.3）。取込試験は ALLOW のまま。
const LAUNCH_ALLOW: readonly string[] = ['127.0.0.1'];
const LAUNCH_TARGET = 'http://127.0.0.1:18080/';

interface ExecRunOptionsFixture {
  readonly shell?: boolean | undefined;
  readonly signal?: AbortSignal | undefined;
}

interface ZapAlertFixture {
  pluginId?: string | undefined;
  alert?: string | undefined;
  riskcode?: string | undefined;
  confidencecode?: string | undefined;
  uri?: string | undefined;
  param?: string | undefined;
  instances?: Array<{ uri: string; evidence: string }> | undefined;
}

interface ZapSiteFixture {
  '@name'?: string | undefined;
  '@host'?: string | undefined;
  '@port': string;
  '@ssl': string;
  alerts?: ZapAlertFixture[] | undefined;
}

interface ZapReportFixture {
  '@version': string;
  '@generated': string;
  site: ZapSiteFixture[];
}

interface ZapSiteSummaryFixture {
  name: string | null;
  host: string;
  alertCount: number;
}

interface ZapReportSummaryFixture {
  hosts: string[];
  siteCount: number;
  alertCount: number;
  sites: ZapSiteSummaryFixture[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function recordOf(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) {
    throw new Error('expected a record value');
  }
  return value;
}

function arrayOf(value: unknown): unknown[] {
  if (!Array.isArray(value)) {
    throw new Error('expected an array value');
  }
  return value;
}

function firstOf<T>(list: readonly T[]): T {
  const value: T | undefined = list[0];
  if (value === undefined) {
    throw new Error('expected a non-empty list');
  }
  return value;
}

function stringAt(list: readonly string[], index: number): string {
  const value: string | undefined = list[index];
  if (value === undefined) {
    throw new Error(`missing string element at index ${String(index)}`);
  }
  return value;
}

function errorCodeOf(err: unknown): unknown {
  if (isRecord(err)) {
    return err['code'];
  }
  return undefined;
}

function firstSite(report: ZapReportFixture): ZapSiteFixture {
  return firstOf(report.site);
}

function firstAlert(report: ZapReportFixture): ZapAlertFixture {
  const alerts: ZapAlertFixture[] | undefined = firstSite(report).alerts;
  if (alerts === undefined) {
    throw new Error('fixture alerts missing');
  }
  return firstOf(alerts);
}

function setField(target: object, key: string, value: unknown): void {
  recordOf(target)[key] = value;
}

function jsonRecord(text: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(text);
  return recordOf(parsed);
}

function alertCountOf(report: unknown): number {
  const root: Record<string, unknown> = recordOf(report);
  const sites: unknown[] = arrayOf(root['site']);
  const firstSiteRecord: Record<string, unknown> = recordOf(firstOf(sites));
  const alerts: unknown[] = arrayOf(firstSiteRecord['alerts']);
  return alerts.length;
}

function validReport(): ZapReportFixture {
  return {
    '@version': '2.16.0',
    '@generated': '2026-01-01T00:00:00Z',
    site: [
      {
        '@name': 'https://example.com/',
        '@host': 'example.com',
        '@port': '443',
        '@ssl': 'true',
        alerts: [
          {
            pluginId: '40012',
            alert: 'Cross Site Scripting (Reflected)',
            riskcode: '3',
            confidencecode: '2',
            uri: 'https://example.com/search?q=test',
            param: 'q',
          },
        ],
      },
    ],
  };
}

function throwsCode(fn: () => unknown, code: string): void {
  assert.throws(fn, (err: unknown): boolean => err instanceof Error && errorCodeOf(err) === code);
}

async function rejectsCode(promise: Promise<unknown>, code: string): Promise<void> {
  await assert.rejects(promise, (err: unknown): boolean => err instanceof Error && errorCodeOf(err) === code);
}

function enoentError(): Error & { code: string } {
  return Object.assign(new Error('spawn zap-baseline.py ENOENT'), { code: 'ENOENT' });
}

describe('parseAllowlist / isHostAllowed', () => {
  test('カンマ区切り・繰り返し・大文字・重複を正規化する', () => {
    assert.deepEqual(parseAllowlist('EXAMPLE.com, staging.example.com'), [
      'example.com',
      'staging.example.com',
    ]);
    assert.deepEqual(parseAllowlist(['example.com', 'example.com,other.example.com.']), [
      'example.com',
      'other.example.com',
    ]);
    assert.deepEqual(parseAllowlist(undefined), []);
    assert.deepEqual(parseAllowlist(''), []);
  });

  test('広すぎる・不正な許可リスト要素を拒否する', () => {
    throwsCode(() => parseAllowlist('*'), 'invalid_allowlist');
    throwsCode(() => parseAllowlist('*.com'), 'invalid_allowlist');
    throwsCode(() => parseAllowlist('https://example.com'), 'invalid_allowlist');
    throwsCode(() => parseAllowlist('example.com:8443'), 'invalid_allowlist');
    throwsCode(() => parseAllowlist('exa mple.com'), 'invalid_allowlist');
  });

  test('完全一致とワイルドカードサブドメインを判定する', () => {
    assert.equal(isHostAllowed('example.com', ALLOW), true);
    assert.equal(isHostAllowed('EXAMPLE.com.', ALLOW), true);
    assert.equal(isHostAllowed('sub.example.com', ['*.example.com']), true);
    assert.equal(isHostAllowed('a.b.example.com', ['*.example.com']), true);
    assert.equal(isHostAllowed('example.com', ['*.example.com']), false);
    assert.equal(isHostAllowed('badexample.com', ['*.example.com']), false);
    assert.equal(isHostAllowed('example.com.evil.example.net', ALLOW), false);
    assert.equal(isHostAllowed('example.com', []), false);
  });

  test('空の許可リストは fail-closed で拒否する', () => {
    throwsCode(() => {
      assertHostAllowed('example.com', []);
    }, 'allowlist_empty');
    throwsCode(() => {
      assertHostAllowed('example.com', undefined);
    }, 'allowlist_empty');
  });
});

describe('validateZapReport（許可/拒否・検証失敗）', () => {
  test('標準形のレポートを検証しサマリを返す', () => {
    const summary = validateZapReport(validReport(), { allowlist: ALLOW });
    assert.deepEqual(summary.hosts, ['example.com']);
    assert.equal(summary.siteCount, 1);
    assert.equal(summary.alertCount, 1);
    assert.deepEqual(summary.sites, [
      { name: 'https://example.com/', host: 'example.com', alertCount: 1 },
    ]);
  });

  test('alerts が空の site も有効として通す', () => {
    const report = validReport();
    firstSite(report).alerts = [];
    const summary = validateZapReport(report, { allowlist: ALLOW });
    assert.equal(summary.alertCount, 0);
  });

  test('@host のみ（@name なし）でも検証できる', () => {
    const report = validReport();
    delete firstSite(report)['@name'];
    const summary: ZapReportSummaryFixture = validateZapReport(report, { allowlist: ALLOW });
    assert.equal(firstOf(summary.sites).host, 'example.com');
    assert.equal(firstOf(summary.sites).name, null);
  });

  test('許可リスト外の site ホストを拒否する', () => {
    const report = validReport();
    firstSite(report)['@name'] = 'https://evil.example.net/';
    firstSite(report)['@host'] = 'evil.example.net';
    throwsCode(() => validateZapReport(report, { allowlist: ALLOW }), 'host_not_allowed');
  });

  test('許可リスト未指定では全拒否する', () => {
    throwsCode(() => validateZapReport(validReport(), {}), 'allowlist_empty');
    throwsCode(() => validateZapReport(validReport(), { allowlist: [] }), 'allowlist_empty');
  });

  test('alert の uri が許可リスト外ホストなら拒否する', () => {
    const report = validReport();
    firstAlert(report).uri = 'https://evil.example.net/steal';
    throwsCode(() => validateZapReport(report, { allowlist: ALLOW }), 'host_not_allowed');
  });

  test('instances[].uri が許可リスト外ホストなら拒否する', () => {
    const report = validReport();
    firstAlert(report).instances = [{ uri: 'https://evil.example.net/x', evidence: 'e' }];
    throwsCode(() => validateZapReport(report, { allowlist: ALLOW }), 'host_not_allowed');
  });

  test('JSON の形が不正なレポートを拒否する', () => {
    throwsCode(() => validateZapReport(null, { allowlist: ALLOW }), 'invalid_report');
    throwsCode(() => validateZapReport([], { allowlist: ALLOW }), 'invalid_report');
    throwsCode(() => validateZapReport({}, { allowlist: ALLOW }), 'missing_site');
    throwsCode(() => validateZapReport({ site: {} }, { allowlist: ALLOW }), 'invalid_site');
    throwsCode(() => validateZapReport({ site: [] }, { allowlist: ALLOW }), 'empty_site');
  });

  test('site / alerts の必須キーが欠けたレポートを拒否する', () => {
    const noAlerts = validReport();
    delete firstSite(noAlerts).alerts;
    throwsCode(() => validateZapReport(noAlerts, { allowlist: ALLOW }), 'missing_alerts');

    const badAlerts = validReport();
    setField(firstSite(badAlerts), 'alerts', 'none');
    throwsCode(() => validateZapReport(badAlerts, { allowlist: ALLOW }), 'invalid_alerts');

    const noHost = validReport();
    delete firstSite(noHost)['@name'];
    delete firstSite(noHost)['@host'];
    throwsCode(() => validateZapReport(noHost, { allowlist: ALLOW }), 'missing_site_host');
  });

  test('@name と @host の不一致・非 http(s) URL を拒否する', () => {
    const mismatch = validReport();
    firstSite(mismatch)['@host'] = 'other.example.com';
    throwsCode(() => validateZapReport(mismatch, { allowlist: ALLOW }), 'site_host_mismatch');

    const ftp = validReport();
    firstSite(ftp)['@name'] = 'ftp://example.com/';
    throwsCode(() => validateZapReport(ftp, { allowlist: ALLOW }), 'invalid_url_protocol');

    const notUrl = validReport();
    firstSite(notUrl)['@name'] = 'not a url';
    throwsCode(() => validateZapReport(notUrl, { allowlist: ALLOW }), 'invalid_url');
  });

  test('alert の必須情報が欠けた・不正なケースを拒否する', () => {
    const noIdentity = validReport();
    firstSite(noIdentity).alerts = [{ riskcode: '1' }];
    throwsCode(
      () => validateZapReport(noIdentity, { allowlist: ALLOW }),
      'missing_alert_identity',
    );

    const badRisk = validReport();
    firstAlert(badRisk).riskcode = '9';
    throwsCode(() => validateZapReport(badRisk, { allowlist: ALLOW }), 'invalid_alert_riskcode');

    const badName = validReport();
    firstAlert(badName).alert = '';
    throwsCode(() => validateZapReport(badName, { allowlist: ALLOW }), 'invalid_alert');
  });
});

describe('ingestZapJsonText', () => {
  test('有効な JSON 文字列を取り込み、元の形を保持して返す', () => {
    const original = validReport();
    const result = ingestZapJsonText(JSON.stringify(original), { allowlist: ALLOW });
    assert.deepEqual(result.report, original);
    assert.equal(result.normalized, null);
    assert.equal(result.summary.alertCount, 1);
  });

  test('不正な JSON・非文字列入力を拒否する', () => {
    throwsCode(() => ingestZapJsonText('{broken', { allowlist: ALLOW }), 'invalid_json');
    throwsCode(() => ingestZapJsonText(42, { allowlist: ALLOW }), 'invalid_json_input');
  });

  test('normalizeFn を渡すと元のレポートをそのまま渡し結果を返す', () => {
    const seen: unknown[] = [];
    const result = ingestZapJsonText(JSON.stringify(validReport()), {
      allowlist: ALLOW,
      normalizeFn: (report: unknown): unknown => {
        seen.push(report);
        return { alerts: alertCountOf(report) };
      },
    });
    assert.deepEqual(result.normalized, { alerts: 1 });
    assert.deepEqual(firstOf(seen), validReport());
    assert.deepEqual(result.report, validReport());
  });

  test('normalizeFn の例外は normalize_failed として伝播する', () => {
    throwsCode(
      () =>
        ingestZapJsonText(JSON.stringify(validReport()), {
          allowlist: ALLOW,
          normalizeFn: () => {
            throw new Error('boom');
          },
        }),
      'normalize_failed',
    );
  });
});

describe('buildZapBaselineArgs / launchZapBaseline / checkZapAvailability', () => {
  test('明示フラグなしでは起動引数を構築しない（既定無効）', () => {
    throwsCode(
      () =>
        buildZapBaselineArgs({
          targetUrl: 'https://example.com/',
          outputPath: 'report.json',
          allowlist: ALLOW,
        }),
      'launch_disabled',
    );
  });

  test('フラグ＋許可リスト通過時のみ引数を構築する', () => {
    const built = buildZapBaselineArgs({
      targetUrl: LAUNCH_TARGET,
      outputPath: 'report.json',
      allowlist: LAUNCH_ALLOW,
      allowLaunch: true,
      zapScript: 'zap-baseline.py',
    });
    assert.equal(built.command, 'zap-baseline.py');
    assert.deepEqual(built.args, ['-t', LAUNCH_TARGET, '-J', 'report.json']);
  });

  test('zapHomeDir を渡したときだけ -dir を引数の先頭に付ける', () => {
    const built = buildZapBaselineArgs({
      targetUrl: LAUNCH_TARGET,
      outputPath: 'report.json',
      allowlist: LAUNCH_ALLOW,
      allowLaunch: true,
      zapScript: 'zap-baseline.py',
      zapHomeDir: '/tmp/zap-home-fixture',
    });
    assert.deepEqual(built.args, ['-dir', '/tmp/zap-home-fixture', '-t', LAUNCH_TARGET, '-J', 'report.json']);
    throwsCode(
      () => buildZapBaselineArgs({
        targetUrl: 'https://example.com/',
        outputPath: 'report.json',
        allowlist: ALLOW,
        allowLaunch: true,
        zapScript: 'zap-baseline.py',
        zapHomeDir: '',
      }),
      'invalid_zap_home_dir',
    );
    throwsCode(
      () => buildZapBaselineArgs({
        targetUrl: 'https://example.com/',
        outputPath: 'report.json',
        allowlist: ALLOW,
        allowLaunch: true,
        zapScript: 'zap-baseline.py',
        zapHomeDir: '-dash',
      }),
      'invalid_zap_home_dir',
    );
  });

  test('許可リスト外の対象・非 http(s) 対象では構築を拒否する', () => {
    throwsCode(
      () =>
        buildZapBaselineArgs({
          targetUrl: 'https://evil.example.net/',
          outputPath: 'report.json',
          allowlist: ALLOW,
          allowLaunch: true,
        }),
      'host_not_allowed',
    );
    throwsCode(
      () =>
        buildZapBaselineArgs({
          targetUrl: 'ftp://example.com/',
          outputPath: 'report.json',
          allowlist: ALLOW,
          allowLaunch: true,
        }),
      'invalid_url_protocol',
    );
  });

  test('許可リスト内・ワイルドカードでも非 loopback 対象の起動引数は構築しない', () => {
    throwsCode(
      () =>
        buildZapBaselineArgs({
          targetUrl: 'https://example.com/',
          outputPath: 'report.json',
          allowlist: ALLOW,
          allowLaunch: true,
          zapScript: 'zap-baseline.py',
        }),
      'non_loopback_host',
    );
    throwsCode(
      () =>
        buildZapBaselineArgs({
          targetUrl: 'https://sub.example.com/',
          outputPath: 'report.json',
          allowlist: ['*.example.com'],
          allowLaunch: true,
          zapScript: 'zap-baseline.py',
        }),
      'non_loopback_host',
    );
  });

  test('資格情報付き対象の起動引数は構築せず、起動もしない', async () => {
    throwsCode(
      () =>
        buildZapBaselineArgs({
          targetUrl: 'http://user:pass@127.0.0.1:18080/',
          outputPath: 'report.json',
          allowlist: LAUNCH_ALLOW,
          allowLaunch: true,
          zapScript: 'zap-baseline.py',
        }),
      'invalid_url',
    );
    let called = 0;
    await rejectsCode(
      launchZapBaseline({
        targetUrl: 'https://example.com/',
        outputPath: 'report.json',
        allowlist: ALLOW,
        allowLaunch: true,
        zapScript: 'zap-baseline.py',
        execFileFn: () => {
          called += 1;
          return Promise.resolve({ stdout: '', stderr: '' });
        },
      }),
      'non_loopback_host',
    );
    assert.equal(called, 0);
  });

  test('フェイク execFileFn で起動を検証する（実バイナリは実行しない）', async () => {
    const calls: Array<[string, readonly string[]]> = [];
    const result = await launchZapBaseline({
      targetUrl: LAUNCH_TARGET,
      outputPath: 'report.json',
      allowlist: LAUNCH_ALLOW,
      allowLaunch: true,
      zapScript: 'zap-baseline.py',
      execFileFn: (command: string, args: readonly string[]): Promise<unknown> => {
        calls.push([command, args]);
        return Promise.resolve({ stdout: '', stderr: '' });
      },
    });
    assert.equal(result.launched, true);
    assert.equal(calls.length, 1);
    assert.equal(firstOf(calls)[0], 'zap-baseline.py');
    const args: readonly string[] = firstOf(calls)[1];
    assert.equal(stringAt(args, 0), '-dir');
    const dirArg: string = stringAt(args, 1);
    assert.ok(dirArg.startsWith(join(tmpdir(), 'securi-zap-home-')), dirArg);
    assert.deepEqual(args.slice(2), ['-t', LAUNCH_TARGET, '-J', 'report.json']);
    assert.equal(result.zapHomeDir, dirArg);
    assert.equal(existsSync(dirArg), false);
  });

  test('起動・可用性確認は shell:false で実行する（フェイクで検証）', async () => {
    const launchOpts: ExecRunOptionsFixture[] = [];
    await launchZapBaseline({
      targetUrl: LAUNCH_TARGET,
      outputPath: 'report.json',
      allowlist: LAUNCH_ALLOW,
      allowLaunch: true,
      zapScript: 'zap-baseline.py',
      execFileFn: (_command: string, _args: readonly string[], opts: ExecRunOptionsFixture): Promise<unknown> => {
        launchOpts.push(opts);
        return Promise.resolve({ stdout: '', stderr: '' });
      },
    });
    assert.equal(launchOpts.length, 1);
    assert.equal(firstOf(launchOpts).shell, false);

    const availOpts: ExecRunOptionsFixture[] = [];
    const avail = await checkZapAvailability({
      zapScript: 'zap-baseline.py',
      execFileFn: (_command: string, _args: readonly string[], opts: ExecRunOptionsFixture): Promise<unknown> => {
        availOpts.push(opts);
        return Promise.resolve({ stdout: 'usage', stderr: '' });
      },
    });
    assert.equal(avail.available, true);
    assert.equal(availOpts.length, 1);
    assert.equal(firstOf(availOpts).shell, false);
  });

  test('起動ごとに -dir の一時 ZAP ホームを作り、実行中は存在し終了後に消す', async () => {
    const homes: string[] = [];
    const existedDuringRun: boolean[] = [];
    const execFileFn = (_command: string, args: readonly string[]): Promise<unknown> => {
      const home: string = stringAt(args, args.indexOf('-dir') + 1);
      homes.push(home);
      existedDuringRun.push(existsSync(home));
      return Promise.resolve({ stdout: '', stderr: '' });
    };
    for (let i = 0; i < 2; i += 1) {
      await launchZapBaseline({
        targetUrl: LAUNCH_TARGET,
        outputPath: 'report.json',
        allowlist: LAUNCH_ALLOW,
        allowLaunch: true,
        zapScript: 'zap-baseline.py',
        execFileFn,
      });
    }
    assert.equal(homes.length, 2);
    assert.notEqual(homes[0], homes[1]);
    assert.deepEqual(existedDuringRun, [true, true]);
    for (const home of homes) {
      assert.ok(home.startsWith(join(tmpdir(), 'securi-zap-home-')), home);
      assert.equal(existsSync(home), false);
    }
  });

  test('起動に失敗しても一時 ZAP ホームを消す', async () => {
    let home = '';
    await rejectsCode(
      launchZapBaseline({
        targetUrl: LAUNCH_TARGET,
        outputPath: 'report.json',
        allowlist: LAUNCH_ALLOW,
        allowLaunch: true,
        zapScript: 'zap-baseline.py',
        execFileFn: (_command: string, args: readonly string[]): Promise<unknown> => {
          home = stringAt(args, args.indexOf('-dir') + 1);
          return Promise.reject(enoentError());
        },
      }),
      'zap_not_found',
    );
    assert.equal(existsSync(home), false);
  });

  test('zapHomeDir を明示した場合はそのまま使い、終了後も残す', async () => {
    const home = mkdtempSync(join(tmpdir(), 'zap-home-explicit-'));
    try {
      const calls: Array<[string, readonly string[]]> = [];
      const result = await launchZapBaseline({
        targetUrl: LAUNCH_TARGET,
        outputPath: 'report.json',
        allowlist: LAUNCH_ALLOW,
        allowLaunch: true,
        zapScript: 'zap-baseline.py',
        zapHomeDir: home,
        execFileFn: (command: string, args: readonly string[]): Promise<unknown> => {
          calls.push([command, args]);
          return Promise.resolve({ stdout: '', stderr: '' });
        },
      });
      assert.deepEqual(calls, [['zap-baseline.py', ['-dir', home, '-t', LAUNCH_TARGET, '-J', 'report.json']]]);
      assert.equal(result.zapHomeDir, home);
      assert.equal(existsSync(home), true);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  test('フラグなしではフェイクも呼ばず拒否する', async () => {
    let called = 0;
    await rejectsCode(
      launchZapBaseline({
        targetUrl: 'https://example.com/',
        outputPath: 'report.json',
        allowlist: ALLOW,
        execFileFn: () => {
          called += 1;
          return Promise.resolve({ stdout: '', stderr: '' });
        },
      }),
      'launch_disabled',
    );
    assert.equal(called, 0);
  });

  test('ZAP 未導入（ENOENT）の起動は zap_not_found として返す', async () => {
    await rejectsCode(
      launchZapBaseline({
        targetUrl: LAUNCH_TARGET,
        outputPath: 'report.json',
        allowlist: LAUNCH_ALLOW,
        allowLaunch: true,
        execFileFn: () => Promise.reject(enoentError()),
      }),
      'zap_not_found',
    );
  });

  test('未導入でも checkZapAvailability は例外にせず unavailable を返す', async () => {
    const missing = await checkZapAvailability({
      zapScript: 'zap-baseline.py',
      execFileFn: () => Promise.reject(enoentError()),
    });
    assert.deepEqual(missing, {
      available: false,
      command: 'zap-baseline.py',
      reason: 'not_found',
    });

    const present = await checkZapAvailability({
      zapScript: 'zap-baseline.py',
      execFileFn: () => Promise.resolve({ stdout: 'usage', stderr: '' }),
    });
    assert.deepEqual(present, { available: true, command: 'zap-baseline.py' });
  });
});

describe('parseArgs', () => {
  test('--allow-host の繰り返し・カンマ区切り・= 記法を解析する', () => {
    const opts = parseArgs([
      '--input',
      'report.json',
      '--allow-host',
      'example.com',
      '--allow-host=staging.example.com,api.example.com',
      '--output',
      'out.json',
    ]);
    assert.equal(opts.input, 'report.json');
    assert.equal(opts.output, 'out.json');
    assert.equal(opts.launchZap, false);
    assert.deepEqual(opts.allowHosts, ['example.com', 'staging.example.com', 'api.example.com']);
  });

  test('不明なオプション・位置引数・値欠けを拒否する', () => {
    throwsCode(() => parseArgs(['--input', 'r.json', '--bogus']), 'usage_unknown_option');
    throwsCode(() => parseArgs(['--input', 'r.json', 'positional']), 'usage_unexpected_argument');
    throwsCode(() => parseArgs(['--input']), 'usage_missing_value');
    throwsCode(() => parseArgs(['--input', '--allow-host', 'example.com']), 'usage_missing_value');
  });

  test('モードに必要な必須オプションの欠けを拒否する', () => {
    throwsCode(() => parseArgs([]), 'usage');
    throwsCode(() => parseArgs(['--launch-zap', '--output', 'r.json']), 'usage');
    throwsCode(() => parseArgs(['--launch-zap', '--target', 'https://example.com/']), 'usage');
  });
});

describe('ingestZapReportFile / main（フェイク I/O）', () => {
  test('フェイク read/write で取り込みと保存を行う', async () => {
    const writes: Array<[string, string]> = [];
    const result = await ingestZapReportFile({
      inputPath: 'report.json',
      outputPath: 'ingested.json',
      allowlist: ALLOW,
      readFileFn: (path: string): Promise<string> => {
        assert.equal(path, 'report.json');
        return Promise.resolve(JSON.stringify(validReport()));
      },
      writeFileFn: (path: string, data: string): Promise<void> => {
        writes.push([path, data]);
        return Promise.resolve();
      },
    });
    assert.equal(result.writtenPath, 'ingested.json');
    assert.equal(writes.length, 1);
    assert.deepEqual(jsonRecord(firstOf(writes)[1]), validReport());
  });

  test('outputPath 未指定では保存しない', async () => {
    let writeCalled = 0;
    const result = await ingestZapReportFile({
      inputPath: 'report.json',
      allowlist: ALLOW,
      readFileFn: () => Promise.resolve(JSON.stringify(validReport())),
      writeFileFn: () => {
        writeCalled += 1;
        return Promise.resolve();
      },
    });
    assert.equal(result.writtenPath, null);
    assert.equal(writeCalled, 0);
  });

  test('取込元が無い場合は input_not_found を返す', async () => {
    await rejectsCode(
      ingestZapReportFile({
        inputPath: 'missing.json',
        allowlist: ALLOW,
        readFileFn: () => Promise.reject(enoentError()),
      }),
      'input_not_found',
    );
  });

  test('CLI 取込モード: 成功時は終了コード 0 と JSON サマリを出す', async () => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await main(
      ['--input', 'report.json', '--allow-host', 'example.com'],
      {
        readFileFn: (): Promise<string> => Promise.resolve(JSON.stringify(validReport())),
        stdoutFn: (s: string): void => {
          out.push(s);
        },
        stderrFn: (s: string): void => {
          err.push(s);
        },
      },
    );
    assert.equal(code, 0);
    assert.deepEqual(err, []);
    const summary: Record<string, unknown> = jsonRecord(out.join(''));
    assert.equal(summary['ok'], true);
    assert.equal(summary['mode'], 'ingest');
    assert.equal(summary['alertCount'], 1);
    assert.equal(summary['writtenPath'], null);
  });

  test('CLI 取込モード: 検証失敗時は終了コード 2 とエラーコードを出す', async () => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await main(
      ['--input', 'report.json', '--allow-host', 'example.com'],
      {
        readFileFn: (): Promise<string> => {
          const report = validReport();
          firstSite(report)['@name'] = 'https://evil.example.net/';
          firstSite(report)['@host'] = 'evil.example.net';
          return Promise.resolve(JSON.stringify(report));
        },
        stdoutFn: (s: string): void => {
          out.push(s);
        },
        stderrFn: (s: string): void => {
          err.push(s);
        },
      },
    );
    assert.equal(code, 2);
    assert.deepEqual(out, []);
    assert.match(err.join(''), /host_not_allowed/);
  });

  test('CLI 起動モード: フラグ＋許可時のみフェイク実行し、その後取り込む', async () => {
    const execCalls: Array<[string, readonly string[]]> = [];
    const out: string[] = [];
    const loopbackReport = validReport();
    firstSite(loopbackReport)['@name'] = LAUNCH_TARGET;
    firstSite(loopbackReport)['@host'] = '127.0.0.1';
    firstAlert(loopbackReport).uri = 'http://127.0.0.1:18080/search?q=test';
    const code = await main(
      [
        '--launch-zap',
        '--target',
        LAUNCH_TARGET,
        '--allow-host',
        '127.0.0.1',
        '--output',
        'report.json',
      ],
      {
        execFileFn: (command: string, args: readonly string[]): Promise<unknown> => {
          execCalls.push([command, args]);
          return Promise.resolve({ stdout: '', stderr: '' });
        },
        readFileFn: (): Promise<string> => Promise.resolve(JSON.stringify(loopbackReport)),
        stdoutFn: (s: string): void => {
          out.push(s);
        },
        stderrFn: () => {},
      },
    );
    assert.equal(code, 0);
    assert.equal(execCalls.length, 1);
    const summary: Record<string, unknown> = jsonRecord(out.join(''));
    assert.equal(summary['mode'], 'launch');
    assert.equal(summary['alertCount'], 1);
  });

  test('CLI 起動モード: 許可リスト外対象では実行せず終了コード 2 を返す', async () => {
    let execCalled = 0;
    const err: string[] = [];
    const code = await main(
      [
        '--launch-zap',
        '--target',
        'https://evil.example.net/',
        '--allow-host',
        'example.com',
        '--output',
        'report.json',
      ],
      {
        execFileFn: () => {
          execCalled += 1;
          return Promise.resolve({ stdout: '', stderr: '' });
        },
        readFileFn: (): Promise<string> => Promise.resolve(JSON.stringify(validReport())),
        stdoutFn: (): void => {},
        stderrFn: (s: string): void => {
          err.push(s);
        },
      },
    );
    assert.equal(code, 2);
    assert.equal(execCalled, 0);
    assert.match(err.join(''), /host_not_allowed/);
  });

  test('CLI --help は読み取りも実行もせず終了コード 0 を返す', async () => {
    let readCalled = 0;
    const out: string[] = [];
    const code = await main(['--help'], {
      readFileFn: (): Promise<string> => {
        readCalled += 1;
        return Promise.resolve('');
      },
      stdoutFn: (s: string): void => {
        out.push(s);
      },
      stderrFn: (): void => {},
    });
    assert.equal(code, 0);
    assert.equal(readCalled, 0);
    assert.match(out.join(''), /--allow-host/);
  });
});

describe('resolveZapScript（解決順序・fail-closed）', () => {
  const zapShPath = '/fake/zap/zap.sh';
  const realScript = '/fake/zap/zap-baseline.py';
  const wrapperPath = '/fake/wrapper/zap-baseline-wrapper.py';

  test('zap.sh 隣接の本物 zap-baseline.py を最優先する', () => {
    const exists = (p: string): boolean => p === realScript || p === wrapperPath;
    assert.equal(resolveZapScript({ zapShPath, wrapperPath, existsFn: exists }), realScript);
  });

  test('本物が無ければ同梱ラッパーへフォールバックする', () => {
    const exists = (p: string): boolean => p === wrapperPath;
    assert.equal(resolveZapScript({ zapShPath, wrapperPath, existsFn: exists }), wrapperPath);
  });

  test('どちらも無ければ fail-closed で zap_script_not_found を投げる', () => {
    throwsCode(
      () => resolveZapScript({ zapShPath, wrapperPath, existsFn: () => false }),
      'zap_script_not_found',
    );
  });

  test('明示指定は存在確認より優先される', () => {
    assert.equal(
      resolveZapScript({ zapScript: 'my-zap.py', zapShPath, wrapperPath, existsFn: () => false }),
      'my-zap.py',
    );
  });

  test('既定値は zap.sh の既定パスと同梱ラッパー（実在する）', () => {
    assert.equal(DEFAULT_ZAP_SH_PATH, '/Applications/ZAP.app/Contents/Java/zap.sh');
    assert.match(WRAPPER_SCRIPT_PATH, /zap-baseline-wrapper\.py$/);
    assert.equal(existsSync(WRAPPER_SCRIPT_PATH), true);
  });

  test('buildZapBaselineArgs は解決順序に従い、解決失敗時は構築しない', () => {
    const built = buildZapBaselineArgs({
      targetUrl: LAUNCH_TARGET,
      outputPath: 'report.json',
      allowlist: LAUNCH_ALLOW,
      allowLaunch: true,
      zapShPath,
      wrapperPath,
      existsFn: (p: string): boolean => p === wrapperPath,
    });
    assert.equal(built.command, wrapperPath);
    throwsCode(
      () =>
        buildZapBaselineArgs({
          targetUrl: LAUNCH_TARGET,
          outputPath: 'report.json',
          allowlist: LAUNCH_ALLOW,
          allowLaunch: true,
          zapShPath,
          wrapperPath,
          existsFn: () => false,
        }),
      'zap_script_not_found',
    );
  });

  test('解決失敗時は execFileFn を呼ばず fail-closed で拒否する', async () => {
    let called = 0;
    await rejectsCode(
      launchZapBaseline({
        targetUrl: LAUNCH_TARGET,
        outputPath: 'report.json',
        allowlist: LAUNCH_ALLOW,
        allowLaunch: true,
        zapShPath,
        wrapperPath,
        existsFn: () => false,
        execFileFn: () => {
          called += 1;
          return Promise.resolve({ stdout: '', stderr: '' });
        },
      }),
      'zap_script_not_found',
    );
    assert.equal(called, 0);
  });

  test('checkZapAvailability は解決失敗時に unavailable を返す（例外にしない）', async () => {
    const result = await checkZapAvailability({
      zapShPath,
      wrapperPath,
      existsFn: () => false,
      execFileFn: () => Promise.resolve({ stdout: '', stderr: '' }),
    });
    assert.deepEqual(result, { available: false, command: null, reason: 'not_found' });
  });
});

describe('zap-baseline-wrapper.py（loopback のみ・実スキャンはしない）', () => {
  function runWrapper(args: readonly string[], env: NodeJS.ProcessEnv): SpawnSyncReturns<string> {
    return spawnSync('python3', [WRAPPER_SCRIPT_PATH, ...args], {
      encoding: 'utf8',
      timeout: 10000,
      env,
    });
  }

  test('非 loopback 対象を終了コード 2 で拒否する', () => {
    for (const target of [
      'https://example.com/',
      'http://10.0.0.5/',
      'http://192.168.1.10/',
      'http://localhost.evil.com/',
      'https://example.com@127.0.0.1.evil.com/',
    ]) {
      const res = runWrapper(['-t', target, '-J', '/tmp/zap-wrapper-out.json'], process.env);
      assert.equal(res.status, 2, `${target}: ${res.stderr}`);
      assert.match(res.stderr, /refusing non-loopback target/);
    }
  });

  test('loopback 対象は -t/-J を -quickurl/-quickout へ写像し JAVA_HOME を渡す', () => {
    const dir = mkdtempSync(join(tmpdir(), 'securi-zap-wrapper-'));
    const fakeZapSh = join(dir, 'zap.sh');
    writeFileSync(
      fakeZapSh,
      '#!/bin/sh\nprintf "ARGS:%s\\n" "$*"\nprintf "JAVA_HOME=%s\\n" "$JAVA_HOME"\n',
      'utf8',
    );
    chmodSync(fakeZapSh, 0o755);
    const out = join(dir, 'report.json');
    const res = runWrapper(
      ['-t', 'http://127.0.0.1:18080/', '-J', out],
      { ...process.env, ZAP_SH: fakeZapSh, JAVA_HOME: '/fake/jdk' },
    );
    assert.equal(res.status, 0, res.stderr);
    assert.match(res.stdout, /-cmd -quickurl http:\/\/127\.0\.0\.1:18080\/ -quickout /);
    assert.match(res.stdout, new RegExp(out.replace(/\//g, '\\/')));
    assert.match(res.stdout, /JAVA_HOME=\/fake\/jdk/);
  });

  function makeCapturingZapSh(dir: string): { fakeZapSh: string; capturePath: string } {
    const fakeZapSh = join(dir, 'zap.sh');
    const capturePath = join(dir, 'argv.txt');
    writeFileSync(
      fakeZapSh,
      `#!/bin/sh\nprintf '%s\\n' "$@" > '${capturePath}'\n`,
      'utf8',
    );
    chmodSync(fakeZapSh, 0o755);
    return { fakeZapSh, capturePath };
  }

  function readCapturedArgv(capturePath: string): string[] {
    return readFileSync(capturePath, 'utf8').split('\n').filter((line) => line !== '');
  }

  test('-dir を受け取り zap.sh の -cmd の前へ転送する', () => {
    const dir = mkdtempSync(join(tmpdir(), 'securi-zap-wrapper-'));
    try {
      const { fakeZapSh, capturePath } = makeCapturingZapSh(dir);
      const zapHome = join(dir, 'zap-home');
      const out = join(dir, 'report.json');
      const res = runWrapper(
        ['-dir', zapHome, '-t', 'http://127.0.0.1:18080/', '-J', out],
        { ...process.env, ZAP_SH: fakeZapSh, JAVA_HOME: '/fake/jdk' },
      );
      assert.equal(res.status, 0, res.stderr);
      assert.deepEqual(readCapturedArgv(capturePath), [
        '-dir',
        zapHome,
        '-cmd',
        '-quickurl',
        'http://127.0.0.1:18080/',
        '-quickout',
        out,
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('-dir の位置によらず -cmd の前へ転送する', () => {
    const dir = mkdtempSync(join(tmpdir(), 'securi-zap-wrapper-'));
    try {
      const { fakeZapSh, capturePath } = makeCapturingZapSh(dir);
      const zapHome = join(dir, 'zap-home');
      const out = join(dir, 'report.json');
      const res = runWrapper(
        ['-t', 'http://localhost:18080/', '-J', out, '-dir', zapHome],
        { ...process.env, ZAP_SH: fakeZapSh, JAVA_HOME: '/fake/jdk' },
      );
      assert.equal(res.status, 0, res.stderr);
      assert.deepEqual(readCapturedArgv(capturePath).slice(0, 2), ['-dir', zapHome]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('-dir が無ければ zap.sh へ渡さず従来どおり起動する', () => {
    const dir = mkdtempSync(join(tmpdir(), 'securi-zap-wrapper-'));
    try {
      const { fakeZapSh, capturePath } = makeCapturingZapSh(dir);
      const out = join(dir, 'report.json');
      const res = runWrapper(
        ['-t', 'http://127.0.0.1:18080/', '-J', out],
        { ...process.env, ZAP_SH: fakeZapSh, JAVA_HOME: '/fake/jdk' },
      );
      assert.equal(res.status, 0, res.stderr);
      const argv = readCapturedArgv(capturePath);
      assert.deepEqual(argv, [
        '-cmd',
        '-quickurl',
        'http://127.0.0.1:18080/',
        '-quickout',
        out,
      ]);
      assert.equal(argv.includes('-dir'), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('-dir があっても非 loopback 対象は拒否し zap.sh を呼ばない', () => {
    const dir = mkdtempSync(join(tmpdir(), 'securi-zap-wrapper-'));
    try {
      const { fakeZapSh, capturePath } = makeCapturingZapSh(dir);
      const res = runWrapper(
        ['-dir', join(dir, 'zap-home'), '-t', 'https://example.com/', '-J', join(dir, 'r.json')],
        { ...process.env, ZAP_SH: fakeZapSh, JAVA_HOME: '/fake/jdk' },
      );
      assert.equal(res.status, 2, res.stderr);
      assert.match(res.stderr, /refusing non-loopback target/);
      assert.equal(existsSync(capturePath), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('JAVA_HOME 未指定時は既定の openjdk@17 を使う', () => {
    const dir = mkdtempSync(join(tmpdir(), 'securi-zap-wrapper-'));
    const fakeZapSh = join(dir, 'zap.sh');
    writeFileSync(fakeZapSh, '#!/bin/sh\nprintf "JAVA_HOME=%s\\n" "$JAVA_HOME"\n', 'utf8');
    chmodSync(fakeZapSh, 0o755);
    const env: NodeJS.ProcessEnv = { ...process.env, ZAP_SH: fakeZapSh };
    delete env['JAVA_HOME'];
    const res = runWrapper(['-t', 'http://localhost:18080/', '-J', join(dir, 'r.json')], env);
    assert.equal(res.status, 0, res.stderr);
    assert.match(
      res.stdout,
      /JAVA_HOME=\/opt\/homebrew\/opt\/openjdk@17\/libexec\/openjdk\.jdk\/Contents\/Home/,
    );
  });
});
