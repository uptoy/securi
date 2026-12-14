// 脆弱性データ（CVE / KEV / EOL / Retire 等のローカルスナップショット）の鮮度判定。
// 純粋モジュール: 現在時刻は引数で受け、内部で Date.now() を呼ばない。
// 取得失敗・メタ情報欠落・期限不明はすべて unknown とし、安全側へ倒さない。
// 境界の約束: ちょうど有効期限 (now >= expiresAt) は expired。ちょうど stale 閾値
// (age == staleAfterMs) は fresh のまま。ちょうど expiredAfterMs は expired。

export type FreshnessStatus = 'fresh' | 'stale' | 'expired' | 'unknown';

export type SnapshotTimeInput = Date | string | number;

/** スナップショット面の情報。runtime では欠落があり得るため全て任意として受ける。 */
export interface VulnerabilitySnapshotMeta {
  /** 出典。例: 'cisa-kev' | 'nvd-cve' | 'endoflife-date'。空文字は欠落として扱う。 */
  source: string;
  /** 出典側の版・カタログ版。欠落時は unknown に倒す。 */
  version?: string | null;
  /** 取得日時。ISO 文字列 / epoch ms / Date のいずれか。 */
  fetchedAt?: SnapshotTimeInput | null;
  /** 有効期限。ISO 文字列 / epoch ms / Date のいずれか。 */
  expiresAt?: SnapshotTimeInput | null;
  /** 取得失敗を示すフラグ。true のとき時刻が揃っていても unknown。 */
  fetchFailed?: boolean;
  /** 取得失敗の理由文字列。非空のとき unknown。 */
  fetchError?: string | null;
}

export interface FreshnessOptions {
  /** 取得からの経過がこの値を超えたら stale（期限内でも）。未指定時は stale 判定なし。 */
  staleAfterMs?: number;
  /** 取得からこの値以上経過したら expired。有効期限が無いスナップショット用の代替期限。 */
  expiredAfterMs?: number;
  /** 未来の取得日時を許容する誤差（ms）。既定 0。 */
  clockSkewToleranceMs?: number;
}

export interface FreshnessAssessment {
  status: FreshnessStatus;
  /** 判定の根拠文字列（鮮度不足を「安全」と誤判定しないため、理由を必ず付ける）。 */
  reason: string;
  source: string | null;
  version: string | null;
  /** 正規化済み ISO 文字列。不正・欠落時は null。 */
  fetchedAt: string | null;
  expiresAt: string | null;
  /** now - fetchedAt（ms）。算出不能時は null。 */
  ageMs: number | null;
  /** 期限までの残り（ms）。期限切れ時は負値。算出不能時は null。 */
  remainingMs: number | null;
  /** status が fresh のときだけ true。stale / expired / unknown は全て false。 */
  isSafeToRelyOn: boolean;
}

export interface MergedFreshnessAssessment {
  status: FreshnessStatus;
  reason: string;
  /** ソースごとの根拠（出典 [status]: reason）。 */
  reasons: string[];
  assessments: FreshnessAssessment[];
  isSafeToRelyOn: boolean;
}

/** 併合時の重み。expired > unknown > stale > fresh（最弱が全体を決める）。 */
export const FRESHNESS_RANK: Readonly<Record<FreshnessStatus, number>> = {
  fresh: 0,
  stale: 1,
  unknown: 2,
  expired: 3,
};

/** Date / epoch ms / ISO 文字列を epoch ms に変換する。不正値は null。 */
export function parseSnapshotTime(value: unknown): number | null {
  if (value instanceof Date) {
    const time = value.getTime();
    return Number.isFinite(time) ? time : null;
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : null;
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed === '') {
      return null;
    }
    const time = Date.parse(trimmed);
    return Number.isFinite(time) ? time : null;
  }
  return null;
}

function trimmedOrNull(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim();
  return trimmed === '' ? null : trimmed;
}

function isoString(epochMs: number): string {
  return new Date(epochMs).toISOString();
}

function isoOrNull(epochMs: number | null): string | null {
  return epochMs === null ? null : isoString(epochMs);
}

/**
 * テンプレート埋め込み用に数値を文字列化する。
 * null / undefined は従来の埋め込み結果 ("null" / "undefined") をそのまま返す。
 */
function numberText(value: number | null | undefined): string {
  if (value === null) {
    return 'null';
  }
  if (value === undefined) {
    return 'undefined';
  }
  return String(value);
}

function isValidDuration(value: number | undefined): boolean {
  return value === undefined || (Number.isFinite(value) && value >= 0);
}

interface ResolvedOptions {
  staleAfterMs?: number | undefined;
  expiredAfterMs?: number | undefined;
  clockSkewToleranceMs: number;
}

function resolveOptions(options: FreshnessOptions): ResolvedOptions | null {
  const { staleAfterMs, expiredAfterMs, clockSkewToleranceMs } = options;
  if (
    !isValidDuration(staleAfterMs) ||
    !isValidDuration(expiredAfterMs) ||
    !isValidDuration(clockSkewToleranceMs)
  ) {
    return null;
  }
  if (
    staleAfterMs !== undefined &&
    expiredAfterMs !== undefined &&
    staleAfterMs > expiredAfterMs
  ) {
    return null;
  }
  return {
    staleAfterMs,
    expiredAfterMs,
    clockSkewToleranceMs: clockSkewToleranceMs ?? 0,
  };
}

function deadlineMsOf(
  fetchedMs: number | null,
  expiresMs: number | null,
  resolved: ResolvedOptions,
): number | null {
  if (expiresMs !== null) {
    return expiresMs;
  }
  if (fetchedMs !== null && resolved.expiredAfterMs !== undefined) {
    return fetchedMs + resolved.expiredAfterMs;
  }
  return null;
}

function buildAssessment(
  status: FreshnessStatus,
  reason: string,
  parts: {
    source: string | null;
    version: string | null;
    fetchedMs: number | null;
    expiresMs: number | null;
    ageMs: number | null;
    remainingMs: number | null;
  },
): FreshnessAssessment {
  return {
    status,
    reason,
    source: parts.source,
    version: parts.version,
    fetchedAt: isoOrNull(parts.fetchedMs),
    expiresAt: isoOrNull(parts.expiresMs),
    ageMs: parts.ageMs,
    remainingMs: parts.remainingMs,
    isSafeToRelyOn: status === 'fresh',
  };
}

/**
 * 1 スナップショットの鮮度を判定する。
 * 判定不能な場合は全て unknown（安全側へ倒さない）。
 */
export function evaluateFreshness(
  meta: VulnerabilitySnapshotMeta | null | undefined,
  now: SnapshotTimeInput,
  options: FreshnessOptions = {},
): FreshnessAssessment {
  const resolved = resolveOptions(options);
  const nowMs = parseSnapshotTime(now);
  const source = meta ? trimmedOrNull(meta.source) : null;
  const version = meta ? trimmedOrNull(meta.version) : null;
  const fetchedMs = meta ? parseSnapshotTime(meta.fetchedAt) : null;
  const expiresMs = meta ? parseSnapshotTime(meta.expiresAt) : null;
  const ageMs =
    nowMs !== null && fetchedMs !== null ? nowMs - fetchedMs : null;
  const deadlineMs =
    resolved === null
      ? expiresMs
      : deadlineMsOf(fetchedMs, expiresMs, resolved);
  const remainingMs =
    nowMs !== null && deadlineMs !== null ? deadlineMs - nowMs : null;
  const parts = {
    source,
    version,
    fetchedMs,
    expiresMs,
    ageMs,
    remainingMs,
  };
  const unknown = (reason: string): FreshnessAssessment =>
    buildAssessment('unknown', reason, parts);

  if (resolved === null) {
    return unknown(
      '鮮度判定オプションが不正なため fresh と断定できない (unknown)',
    );
  }
  if (nowMs === null) {
    return unknown(
      '現在時刻が不正なため鮮度を判定できない (unknown)',
    );
  }
  if (meta === null || meta === undefined) {
    return unknown(
      'スナップショット情報が無いため fresh と断定できない (unknown)',
    );
  }
  const fetchError = trimmedOrNull(meta.fetchError);
  if (meta.fetchFailed === true || fetchError !== null) {
    const detail = fetchError ?? 'fetchFailed=true';
    return unknown(
      `データ取得に失敗している (${detail}) ため fresh と断定できない (unknown)`,
    );
  }
  if (source === null) {
    return unknown(
      '出典 (source) が欠落しているため鮮度を保証できない (unknown)',
    );
  }
  if (version === null) {
    return unknown(
      `出典 ${source} の版情報が欠落しているため鮮度を保証できない (unknown)`,
    );
  }
  if (fetchedMs === null) {
    return unknown(
      `出典 ${source} の取得日時が欠落または不正なため鮮度を判定できない (unknown)`,
    );
  }
  if (fetchedMs > nowMs + resolved.clockSkewToleranceMs) {
    return unknown(
      `出典 ${source} の取得日時 ${isoString(fetchedMs)} が現在時刻 ${isoString(nowMs)} より未来のため判定できない (unknown)`,
    );
  }
  const expiresInputPresent =
    meta.expiresAt !== undefined && meta.expiresAt !== null;
  if (expiresInputPresent && expiresMs === null) {
    return unknown(
      `出典 ${source} の有効期限が不正なため鮮度を判定できない (unknown)`,
    );
  }
  if (expiresMs !== null && expiresMs <= fetchedMs) {
    return unknown(
      `出典 ${source} の有効期限 ${isoString(expiresMs)} が取得日時 ${isoString(fetchedMs)} 以前のためメタ情報として矛盾している (unknown)`,
    );
  }

  const expiredByExpires = expiresMs !== null && nowMs >= expiresMs;
  const expiredByAge =
    resolved.expiredAfterMs !== undefined &&
    ageMs !== null &&
    ageMs >= resolved.expiredAfterMs;
  if (expiredByExpires || expiredByAge) {
    const basis = expiredByExpires
      ? `有効期限 ${isoString(expiresMs)} (現在 ${isoString(nowMs)}, 残り ${String(expiresMs - nowMs)}ms)`
      : `取得から ${numberText(ageMs)}ms 経過し期限 ${numberText(resolved.expiredAfterMs)}ms 以上 (現在 ${isoString(nowMs)})`;
    return buildAssessment(
      'expired',
      `出典 ${source} は期限切れのため expired: ${basis}`,
      parts,
    );
  }

  if (
    expiresMs === null &&
    resolved.expiredAfterMs === undefined &&
    resolved.staleAfterMs === undefined
  ) {
    return unknown(
      `出典 ${source} の有効期限が不明なため fresh と断定できない (unknown)`,
    );
  }

  if (
    resolved.staleAfterMs !== undefined &&
    ageMs !== null &&
    ageMs > resolved.staleAfterMs
  ) {
    return buildAssessment(
      'stale',
      `出典 ${source} は取得から ${String(ageMs)}ms 経過し stale 閾値 ${String(resolved.staleAfterMs)}ms を超えたため stale (期限内: 残り ${numberText(remainingMs)}ms)`,
      parts,
    );
  }

  return buildAssessment(
    'fresh',
    `出典 ${source} は取得日時 ${isoString(fetchedMs)} から ${numberText(ageMs)}ms 経過したが期限内 (残り ${numberText(remainingMs)}ms) のため fresh`,
    parts,
  );
}

/** 複数の鮮度から最弱（expired > unknown > stale > fresh）を返す。空なら unknown。 */
export function weakestStatus(
  statuses: readonly FreshnessStatus[],
): FreshnessStatus {
  let worst: FreshnessStatus = 'unknown';
  let seen = false;
  for (const status of statuses) {
    if (!seen || FRESHNESS_RANK[status] > FRESHNESS_RANK[worst]) {
      worst = status;
      seen = true;
    }
  }
  return seen ? worst : 'unknown';
}

/**
 * 判定済みアセスメント群を最弱鮮度で併合する。
 * どれか 1 つでも expired なら全体を expired とする（unknown / stale / fresh は上書きできない）。
 */
export function mergeFreshnessAssessments(
  assessments: readonly FreshnessAssessment[],
): MergedFreshnessAssessment {
  const list = [...assessments];
  const status = weakestStatus(list.map((entry) => entry.status));
  const reasons = list.map(
    (entry) =>
      `${entry.source ?? '(出典不明)'} [${entry.status}]: ${entry.reason}`,
  );
  let reason: string;
  if (list.length === 0) {
    reason = '判定対象のソースが無いため鮮度を保証できない (unknown)';
  } else if (status === 'fresh') {
    reason = `全 ${String(list.length)} ソースが fresh のため全体も fresh`;
  } else {
    const worstEntry = list.find((entry) => entry.status === status);
    reason = `最弱鮮度 ${status} に基づき全体を ${status} とする: ${
      worstEntry
        ? `${worstEntry.source ?? '(出典不明)'} [${status}]: ${worstEntry.reason}`
        : ''
    }`;
  }
  return {
    status,
    reason,
    reasons,
    assessments: list,
    isSafeToRelyOn: status === 'fresh',
  };
}

/** 複数スナップショットを現在時刻で一括判定し、最弱鮮度で併合する。 */
export function evaluateMergedFreshness(
  metas: readonly (VulnerabilitySnapshotMeta | null | undefined)[],
  now: SnapshotTimeInput,
  options: FreshnessOptions = {},
): MergedFreshnessAssessment {
  return mergeFreshnessAssessments(
    metas.map((meta) => evaluateFreshness(meta, now, options)),
  );
}

/**
 * 診断経路の「発行・取得日時から上限期間内か」判定を一本化する薄いラッパー。
 * 従来の各所再実装（age >= 0 かつ age <= 上限、KEV は未来1日の誤差許容）と
 * 同じ包含境界を保つため、evaluateFreshness の期限は上限+1ms に置く
 * （evaluateFreshness 自体は age == expiredAfterMs で expired とする約束）。
 * 許容誤差を超える未来日時・不正日時は unknown となり false（未確認側）に倒れる。
 */
export function isFreshSnapshot(
  source: string,
  version: string,
  fetchedAt: SnapshotTimeInput,
  now: SnapshotTimeInput,
  maxAgeMs: number,
  clockSkewToleranceMs = 0,
): boolean {
  return evaluateFreshness(
    { source, version, fetchedAt },
    now,
    { expiredAfterMs: maxAgeMs + 1, clockSkewToleranceMs },
  ).isSafeToRelyOn;
}
