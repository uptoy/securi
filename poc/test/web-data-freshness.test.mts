import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  evaluateFreshness,
  evaluateMergedFreshness,
  mergeFreshnessAssessments,
  weakestStatus,
} from '../src/web-data-freshness.mjs';
import type {
  FreshnessOptions,
  SnapshotTimeInput,
  VulnerabilitySnapshotMeta,
} from '../src/web-data-freshness.mjs';

const NOW_ISO: string = '2026-01-15T12:00:00.000Z';
const NOW: number = Date.parse(NOW_ISO);
const HOUR_MS: number = 3_600_000;
const DAY_MS: number = 86_400_000;

interface MetaOverrides {
  readonly source?: string | undefined;
  readonly version?: string | null | undefined;
  readonly fetchedAt?: SnapshotTimeInput | null | undefined;
  readonly expiresAt?: SnapshotTimeInput | null | undefined;
  readonly fetchFailed?: boolean | undefined;
  readonly fetchError?: string | null | undefined;
}

function meta(overrides: MetaOverrides = {}): VulnerabilitySnapshotMeta {
  const result: VulnerabilitySnapshotMeta = {
    source: 'source' in overrides ? (overrides.source ?? '') : 'cisa-kev',
    version: 'version' in overrides ? (overrides.version ?? null) : '2026-01-15',
    fetchedAt: 'fetchedAt' in overrides ? (overrides.fetchedAt ?? null) : '2026-01-15T00:00:00.000Z',
    expiresAt: 'expiresAt' in overrides ? (overrides.expiresAt ?? null) : '2026-01-22T00:00:00.000Z',
  };
  if ('fetchFailed' in overrides && overrides.fetchFailed !== undefined) {
    result.fetchFailed = overrides.fetchFailed;
  }
  if ('fetchError' in overrides && overrides.fetchError !== undefined) {
    result.fetchError = overrides.fetchError;
  }
  return result;
}

describe('evaluateFreshness: fresh / expired の基本', () => {
  it('期限内は fresh で、根拠文字列と正規化済み時刻を返す', () => {
    const result = evaluateFreshness(meta(), NOW_ISO);
    assert.equal(result.status, 'fresh');
    assert.equal(result.isSafeToRelyOn, true);
    assert.match(result.reason, /fresh/);
    assert.match(result.reason, /cisa-kev/);
    assert.equal(result.fetchedAt, '2026-01-15T00:00:00.000Z');
    assert.equal(result.expiresAt, '2026-01-22T00:00:00.000Z');
    assert.equal(result.ageMs, 12 * HOUR_MS);
    assert.ok(result.remainingMs !== null && result.remainingMs > 0);
  });

  it('境界: now が有効期限ちょうどのときは expired', () => {
    const result = evaluateFreshness(
      meta({ expiresAt: NOW_ISO }),
      NOW_ISO,
    );
    assert.equal(result.status, 'expired');
    assert.equal(result.isSafeToRelyOn, false);
    assert.equal(result.remainingMs, 0);
    assert.match(result.reason, /expired/);
  });

  it('境界: 有効期限の 1ms 前はまだ fresh', () => {
    const result = evaluateFreshness(
      meta({ expiresAt: NOW_ISO }),
      NOW - 1,
    );
    assert.equal(result.status, 'fresh');
    assert.equal(result.remainingMs, 1);
  });

  it('期限を過ぎたら expired で、残り時間は負値になる', () => {
    const result = evaluateFreshness(
      meta({ expiresAt: '2026-01-15T11:00:00.000Z' }),
      NOW_ISO,
    );
    assert.equal(result.status, 'expired');
    assert.equal(result.remainingMs, -HOUR_MS);
  });

  it('境界: fetchedAt が現在時刻ちょうどのときは age 0 で fresh', () => {
    const result = evaluateFreshness(
      meta({ fetchedAt: NOW_ISO }),
      NOW_ISO,
    );
    assert.equal(result.status, 'fresh');
    assert.equal(result.ageMs, 0);
  });

  it('epoch ms 数値と Date 入力も受け付ける', () => {
    const byNumber = evaluateFreshness(
      meta({ fetchedAt: NOW - HOUR_MS, expiresAt: NOW + DAY_MS }),
      NOW,
    );
    assert.equal(byNumber.status, 'fresh');
    const byDate = evaluateFreshness(
      meta({
        fetchedAt: new Date(NOW - HOUR_MS),
        expiresAt: new Date(NOW + DAY_MS),
      }),
      new Date(NOW),
    );
    assert.equal(byDate.status, 'fresh');
    assert.equal(byDate.fetchedAt, new Date(NOW - HOUR_MS).toISOString());
  });
});

describe('evaluateFreshness: stale / expiredAfterMs の閾値', () => {
  it('stale 閾値を超えたが期限内なら stale（安全側に倒さない）', () => {
    const result = evaluateFreshness(meta(), NOW_ISO, {
      staleAfterMs: 6 * HOUR_MS,
    });
    assert.equal(result.status, 'stale');
    assert.equal(result.isSafeToRelyOn, false);
    assert.match(result.reason, /stale/);
  });

  it('境界: age が stale 閾値ちょうどなら fresh、1ms 超で stale', () => {
    const atThreshold = evaluateFreshness(meta(), NOW_ISO, {
      staleAfterMs: 12 * HOUR_MS,
    });
    assert.equal(atThreshold.status, 'fresh');
    const overThreshold = evaluateFreshness(meta(), NOW_ISO, {
      staleAfterMs: 12 * HOUR_MS - 1,
    });
    assert.equal(overThreshold.status, 'stale');
  });

  it('expiresAt が無くても expiredAfterMs で期限を判定できる', () => {
    const within = evaluateFreshness(
      meta({ expiresAt: null }),
      NOW_ISO,
      { expiredAfterMs: DAY_MS },
    );
    assert.equal(within.status, 'fresh');
    const atBoundary = evaluateFreshness(
      meta({ expiresAt: null }),
      NOW_ISO,
      { expiredAfterMs: 12 * HOUR_MS },
    );
    assert.equal(atBoundary.status, 'expired');
    assert.equal(atBoundary.remainingMs, 0);
  });

  it('expiresAt と expiredAfterMs の両方があるとき、早い方で期限切れになる', () => {
    const result = evaluateFreshness(meta(), NOW_ISO, {
      expiredAfterMs: 6 * HOUR_MS,
    });
    assert.equal(result.status, 'expired');
  });
});

describe('evaluateFreshness: 欠落・失敗・矛盾は unknown', () => {
  const unknownCases: readonly (readonly [string, VulnerabilitySnapshotMeta | null | undefined, SnapshotTimeInput, FreshnessOptions])[] = [
    ['メタ情報が null', null, NOW_ISO, {}],
    ['メタ情報が undefined', undefined, NOW_ISO, {}],
    ['出典が空文字', meta({ source: '  ' }), NOW_ISO, {}],
    ['版情報が欠落', meta({ version: undefined }), NOW_ISO, {}],
    ['版情報が空文字', meta({ version: '' }), NOW_ISO, {}],
    ['取得日時が欠落', meta({ fetchedAt: undefined }), NOW_ISO, {}],
    ['取得日時が不正な文字列', meta({ fetchedAt: 'not-a-date' }), NOW_ISO, {}],
    ['取得日時が NaN', meta({ fetchedAt: Number.NaN }), NOW_ISO, {}],
    [
      '有効期限が欠落し代替閾値も無い',
      meta({ expiresAt: null }),
      NOW_ISO,
      {},
    ],
    [
      '有効期限が不正な文字列',
      meta({ expiresAt: 'unknown' }),
      NOW_ISO,
      {},
    ],
    [
      '取得失敗フラグが立っている',
      meta({ fetchFailed: true }),
      NOW_ISO,
      {},
    ],
    [
      '取得失敗理由がある',
      meta({ fetchError: 'network timeout' }),
      NOW_ISO,
      {},
    ],
    [
      '取得日時が未来',
      meta({ fetchedAt: NOW_ISO }),
      NOW - 1,
      {},
    ],
    [
      '有効期限が取得日時以前（矛盾）',
      meta({ expiresAt: '2026-01-14T00:00:00.000Z' }),
      NOW_ISO,
      {},
    ],
    ['現在時刻が不正', meta(), 'not-a-date', {}],
    [
      'オプションが不正（負値）',
      meta(),
      NOW_ISO,
      { staleAfterMs: -1 },
    ],
    [
      'オプションが不正（stale > expired）',
      meta(),
      NOW_ISO,
      { staleAfterMs: 2 * DAY_MS, expiredAfterMs: DAY_MS },
    ],
  ];

  for (const [name, input, now, options] of unknownCases) {
    it(name, () => {
      const result = evaluateFreshness(input, now, options);
      assert.equal(result.status, 'unknown', `${name}: ${result.reason}`);
      assert.equal(result.isSafeToRelyOn, false);
      assert.ok(result.reason.length > 0);
    });
  }

  it('未来の取得日時でも clockSkewToleranceMs の範囲内なら判定できる', () => {
    const result = evaluateFreshness(
      meta({ fetchedAt: NOW + 30_000 }),
      NOW_ISO,
      { clockSkewToleranceMs: 60_000 },
    );
    assert.equal(result.status, 'fresh');
  });

  it('欠落ケースでも出典・時刻が取れる場合は結果に残す', () => {
    const result = evaluateFreshness(meta({ version: undefined }), NOW_ISO);
    assert.equal(result.source, 'cisa-kev');
    assert.equal(result.version, null);
    assert.equal(result.fetchedAt, '2026-01-15T00:00:00.000Z');
  });
});

describe('併合: 最弱鮮度が全体を決める', () => {
  const expiredMeta: VulnerabilitySnapshotMeta = meta({
    source: 'nvd-cve',
    expiresAt: '2026-01-15T06:00:00.000Z',
  });
  const unknownMeta: VulnerabilitySnapshotMeta = meta({ source: 'endoflife-date', version: '' });

  it('どれか 1 つでも expired なら全体が expired', () => {
    const merged = evaluateMergedFreshness(
      [meta(), expiredMeta, meta({ source: 'retire-js' })],
      NOW_ISO,
    );
    assert.equal(merged.status, 'expired');
    assert.equal(merged.isSafeToRelyOn, false);
    assert.match(merged.reason, /expired/);
    assert.equal(merged.assessments.length, 3);
    assert.equal(merged.reasons.length, 3);
  });

  it('expired と unknown が両方あれば expired が勝つ', () => {
    const merged = evaluateMergedFreshness(
      [unknownMeta, expiredMeta],
      NOW_ISO,
    );
    assert.equal(merged.status, 'expired');
  });

  it('unknown と fresh なら unknown に倒れる', () => {
    const merged = evaluateMergedFreshness([meta(), unknownMeta], NOW_ISO);
    assert.equal(merged.status, 'unknown');
    assert.equal(merged.isSafeToRelyOn, false);
  });

  it('stale と fresh なら stale（fresh には戻らない）', () => {
    const merged = evaluateMergedFreshness(
      [
        meta({ source: 'newer-source', fetchedAt: '2026-01-15T10:00:00.000Z' }),
        meta({ source: 'older-source' }),
      ],
      NOW_ISO,
      { staleAfterMs: 6 * HOUR_MS },
    );
    const first = merged.assessments[0];
    const second = merged.assessments[1];
    assert.ok(first !== undefined, 'assessment 0');
    assert.ok(second !== undefined, 'assessment 1');
    assert.equal(first.status, 'fresh');
    assert.equal(second.status, 'stale');
    assert.equal(merged.status, 'stale');
  });

  it('全て fresh のときだけ全体が fresh', () => {
    const merged = evaluateMergedFreshness(
      [meta(), meta({ source: 'nvd-cve', version: '2.0.0' })],
      NOW_ISO,
    );
    assert.equal(merged.status, 'fresh');
    assert.equal(merged.isSafeToRelyOn, true);
  });

  it('ソースが空なら unknown', () => {
    const merged = evaluateMergedFreshness([], NOW_ISO);
    assert.equal(merged.status, 'unknown');
    assert.equal(merged.isSafeToRelyOn, false);
    assert.deepEqual(merged.assessments, []);
  });

  it('判定済みアセスメントを直接併合できる', () => {
    const fresh = evaluateFreshness(meta(), NOW_ISO);
    const stale = evaluateFreshness(meta(), NOW_ISO, {
      staleAfterMs: HOUR_MS,
    });
    const merged = mergeFreshnessAssessments([fresh, stale]);
    assert.equal(merged.status, 'stale');
    const staleReason: string | undefined = merged.reasons[1];
    assert.ok(staleReason !== undefined, 'merged reason 1');
    assert.match(staleReason, /stale/);
  });

  it('weakestStatus は expired > unknown > stale > fresh の順で最弱を返す', () => {
    assert.equal(weakestStatus([]), 'unknown');
    assert.equal(weakestStatus(['fresh', 'fresh']), 'fresh');
    assert.equal(weakestStatus(['fresh', 'stale']), 'stale');
    assert.equal(weakestStatus(['stale', 'unknown']), 'unknown');
    assert.equal(weakestStatus(['unknown', 'expired']), 'expired');
    assert.equal(weakestStatus(['expired', 'fresh']), 'expired');
  });
});
