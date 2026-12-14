/**
 * 診断実行中の同意再検証 (web-consent-watch)
 *
 * lab 側 `poc/tools/lab/consent-watch.mjs` (I37) のパターンを診断経路向けに
 * 移植した純粋コア。実行中は `intervalMs` ごとに同意を再検証し、最初の
 * 失敗で監視対象信号 (`signal`) と呼び出し側 `controller` を中断、
 * `onConsentLost` をちょうど 1 回発火する。途中終了は fail-closed:
 * チェックが throw / reject、結果が判別不能、時計が読めない場合は
 * すべて "check-error" として同意喪失扱いにする。
 *
 * 判定は `web-consent.mjs` の `checkConsentForDiagnosis` が既定。
 * `diagnosisKind` 未指定でも種別なしで通さず、拒否理由
 * "diagnosis-kind-not-allowed" で fail-closed にする (AL11-F2)。
 * 信号合成と工程境界の確認は `web-abort.mjs` の `combineSignals` /
 * `throwIfAborted` を使う。
 * 副作用はすべて注入 (時計・タイマー・レコード取得・チェック関数) で、
 * 本モジュール自体は I/O を行わない。
 *
 * 主な前提 (lab 版と同一の保守的な選択):
 * - 既定の再検証間隔は 5 秒、許容範囲は 10 ms〜60 秒 (R09-04: 取消しの
 *   盲目期間を間隔以下に閉じ込める)。次回検証は前回完了の `intervalMs`
 *   後に予約するため検証は重ならない。工程境界では `assertValidAsync`
 *   の即時再検証を推奨し、外部から失効を知った呼び出し側は
 *   `invalidate()` で即時再検証できる。
 * - `record` は値でも getter でもよい。getter は毎回再読込されるため
 *   実行中の失効・期限切れが検出できる。非同期 getter (台帳ストア等)
 *   も受け付ける。開始時に検証した判定をキャッシュしてはいけない。
 * - 最初に起きた終了事象が勝つ: 外部信号で停止した後に失敗チェックが
 *   完了しても `onConsentLost` は発火しない。
 * - `stop()` は正常終了: 以後の検証はなく、`signal` は中断せず、
 *   `onConsentLost` も発火しない。停止後の再開 (`start`) はできない。
 *
 * 配線は呼び出し側の責務 (§ 末尾の配線メモ参照)。本モジュールは
 * `web-audit.mjs` を編集しない。
 */

import {
  checkConsent,
  checkConsentForDiagnosis,
  DIAGNOSIS_KINDS,
  type ConsentCheckReason,
  type ConsentRecord,
  type DiagnosisKind,
} from "./web-consent.mjs";

import { combineSignals, throwIfAborted } from "./web-abort.mjs";

/* ------------------------------------------------------------------ */
/* 定数・エラー・型                                                    */
/* ------------------------------------------------------------------ */

/** 再検証間隔の下限 (ms)。 */
export const MIN_RECHECK_INTERVAL_MS = 10;
/** 再検証間隔の上限 (ms)。取消しの検出遅延はこの値以下に閉じる (R09-04)。 */
export const MAX_RECHECK_INTERVAL_MS = 60_000;
/** 再検証間隔の既定値 (ms)。 */
export const DEFAULT_RECHECK_INTERVAL_MS = 5_000;

/**
 * 監視結果の理由。`web-consent` の判定理由に、監視固有の理由
 * (check-error / denied / watch-stopped / external-abort / stale /
 * not-checked) を加えたもの。カスタムチェックが返す文字列はそのまま
 * 通るため、実行時の値はこの union に限らない。
 */
export type ConsentWatchReason =
  | ConsentCheckReason
  | "valid"
  | "check-error"
  | "denied"
  | "watch-stopped"
  | "external-abort"
  | "stale"
  | "not-checked"
  | (string & {});

/** 監視状態: idle -> running -> stopped (終端)。 */
export type ConsentWatchState = "idle" | "running" | "stopped";

/** 1 回のチェック結果 (凍結される)。`cause` は失敗時に入る。 */
export interface ConsentWatchResult {
  readonly ok: boolean;
  readonly reason: ConsentWatchReason;
  readonly attempt: number;
  readonly checkedAtMs: number | null;
  readonly cause?: unknown;
}

/** 監視が終了したときに `finished` が解決する値 (凍結される)。 */
export interface ConsentWatchFinished {
  readonly state: ConsentWatchState;
  readonly reason: ConsentWatchReason;
  readonly result: ConsentWatchResult | null;
}

export type ConsentWatchErrorCode =
  | "CONSENT_LOST"
  | "CONSENT_CHECK_FAILED"
  | "CONSENT_NOT_CHECKED"
  | "CONSENT_STALE"
  | "WATCH_STOPPED"
  | "INVALID_STATE"
  | "INVALID_INTERVAL";

/**
 * 同意監視の失敗。`code` は CONSENT_LOST (判定が拒否) /
 * CONSENT_CHECK_FAILED (throw・判別不能な結果・時計不良) /
 * CONSENT_NOT_CHECKED / CONSENT_STALE / WATCH_STOPPED /
 * INVALID_STATE / INVALID_INTERVAL。`reason` は根本の同意理由
 * (例: "revoked", "expired", "check-error")。
 */
export class ConsentWatchError extends Error {
  readonly code: ConsentWatchErrorCode;
  readonly reason: ConsentWatchReason | null;

  constructor(
    message: string,
    opts: {
      readonly code?: ConsentWatchErrorCode;
      readonly reason?: ConsentWatchReason | null;
      readonly cause?: unknown;
    } = {},
  ) {
    super(message, opts.cause !== undefined ? { cause: opts.cause } : undefined);
    this.name = "ConsentWatchError";
    this.code = opts.code ?? "CONSENT_LOST";
    this.reason = opts.reason ?? null;
  }
}

function lossCodeForReason(reason: ConsentWatchReason): ConsentWatchErrorCode {
  return reason === "check-error" ? "CONSENT_CHECK_FAILED" : "CONSENT_LOST";
}

/* ------------------------------------------------------------------ */
/* チェック関数の型と結果正規化                                        */
/* ------------------------------------------------------------------ */

/** 1 回のチェックへ渡す文脈。 */
export interface ConsentWatchCheckContext {
  readonly nowMs: number;
  readonly attempt: number;
  readonly host: string;
}

/** チェック関数の戻り値として判別できる形。 */
export type ConsentWatchCheckRaw =
  | boolean
  | { readonly ok: boolean; readonly reason?: string };

/** 注入用チェック関数。throw / reject / 判別不能な戻り値は fail-closed。 */
export type ConsentWatchCheckFn = (
  ctx: ConsentWatchCheckContext,
) => ConsentWatchCheckRaw | Promise<ConsentWatchCheckRaw>;

function isOkObject(raw: unknown): raw is { readonly ok: boolean; readonly reason?: unknown } {
  return raw !== null
    && typeof raw === "object"
    && !Array.isArray(raw)
    && "ok" in raw
    && typeof raw.ok === "boolean";
}

/**
 * 注入チェックの戻り値を正規化する (純粋関数)。`true` と
 * `{ ok: true, ... }` は通過、`false` と `{ ok: false, reason }` は拒否
 * (reason 既定は "denied")、それ以外は "check-error" とする。
 * 凍結した `{ ok, reason }` を返す。
 */
export function normalizeConsentCheckResult(raw: unknown): {
  readonly ok: boolean;
  readonly reason: ConsentWatchReason;
} {
  if (raw === true) return Object.freeze({ ok: true, reason: "valid" as const });
  if (raw === false) return Object.freeze({ ok: false, reason: "denied" as const });
  if (isOkObject(raw)) {
    const reasonValue: unknown = raw.reason;
    const reason: ConsentWatchReason = typeof reasonValue === "string" && reasonValue !== ""
      ? reasonValue
      : raw.ok
        ? "valid"
        : "denied";
    return Object.freeze({ ok: raw.ok, reason });
  }
  return Object.freeze({ ok: false, reason: "check-error" as const });
}

function isRecognisableRaw(raw: unknown): boolean {
  return raw === true || raw === false || isOkObject(raw);
}

/* ------------------------------------------------------------------ */
/* レコード取得元と web-consent チェック                               */
/* ------------------------------------------------------------------ */

/**
 * 同意レコードの取得元。値そのもの、同期 getter、非同期 getter
 * (例: `() => store.getById(id)`) のいずれか。getter は毎回の再検証で
 * 再読込される。`null` / `undefined` を返すと "invalid-record" で
 * 同意喪失になる (fail-closed)。
 */
export type ConsentRecordSource =
  | ConsentRecord
  | (() => ConsentRecord | null | undefined | Promise<ConsentRecord | null | undefined>);

function assertValidHost(host: unknown): string {
  if (typeof host !== "string" || host === "") {
    throw new TypeError("host must be a non-empty string");
  }
  return host;
}

function isDiagnosisKind(value: unknown): value is DiagnosisKind {
  if (typeof value !== "string") return false;
  const kinds: readonly string[] = DIAGNOSIS_KINDS;
  return kinds.includes(value);
}

function assertValidDiagnosisKind(kind: unknown): DiagnosisKind | undefined {
  if (kind === undefined) return undefined;
  if (!isDiagnosisKind(kind)) {
    throw new TypeError(`diagnosisKind must be one of: ${DIAGNOSIS_KINDS.join(", ")}`);
  }
  return kind;
}

/**
 * `web-consent.mjs` の判定を注入チェックとして組み立てる。
 * 常に `checkConsentForDiagnosis` を使う。`diagnosisKind` 未指定
 * (`undefined`) もそのまま渡し、同意自体が有効な場合は
 * "diagnosis-kind-not-allowed" で拒否する。種別なしで通す経路は
 * 作らない (AL11-F2)。同意自体の拒否理由 (revoked / expired 等) は
 * 種別チェックより優先される。getter が throw した場合は監視側で
 * "check-error" になる。
 */
export function createRecordConsentCheck(opts: {
  readonly record: ConsentRecordSource;
  readonly host: string;
  readonly diagnosisKind?: DiagnosisKind | undefined;
} | null | undefined): ConsentWatchCheckFn {
  if (opts === null || opts === undefined) {
    throw new TypeError("host must be a non-empty string");
  }
  const { record, host, diagnosisKind } = opts;
  assertValidHost(host);
  const kind = assertValidDiagnosisKind(diagnosisKind);
  return async ({ nowMs }: ConsentWatchCheckContext) => {
    const current = typeof record === "function" ? await record() : record;
    if (current == null) return { ok: false, reason: "invalid-record" };
    if (kind === undefined) {
      const base = checkConsent(current, host, nowMs);
      return base.ok ? { ok: false, reason: "diagnosis-kind-not-allowed" } : base;
    }
    return checkConsentForDiagnosis(current, host, kind, nowMs);
  };
}

/* ------------------------------------------------------------------ */
/* 監視本体                                                            */
/* ------------------------------------------------------------------ */

/** `createConsentWatch` の注入依存。`record` か `checkConsentFn` の一方は必須。 */
export interface CreateConsentWatchOptions {
  /** 同意レコードまたは getter (毎回再読込)。既定チェックの取得元。 */
  readonly record?: ConsentRecordSource;
  /** 診断対象ホスト。チェック文脈へそのまま渡される。 */
  readonly host: string;
  /**
   * 診断種別 (`checkConsentForDiagnosis` へ渡す)。既定チェックでは
   * 未指定でも種別なしで通さず "diagnosis-kind-not-allowed" で拒否
   * する (AL11-F2)。`checkConsentFn` 使用時は使われない。
   */
  readonly diagnosisKind?: DiagnosisKind;
  /** カスタムチェックを注入する場合はこちらを優先する。 */
  readonly checkConsentFn?: ConsentWatchCheckFn;
  /** 再検証間隔 (ms)。既定 `DEFAULT_RECHECK_INTERVAL_MS`。 */
  readonly intervalMs?: number | undefined;
  /** 時計。epoch ms または Date を返す。既定 `Date.now`。 */
  readonly nowFn?: (() => number | Date) | undefined;
  /** タイマー注入。戻り値は `clearTimeoutFn` へそのまま渡る。 */
  readonly setTimeoutFn?: ((handler: () => unknown, ms: number) => unknown) | undefined;
  readonly clearTimeoutFn?: ((handle: unknown) => void) | undefined;
  /** 同意喪失時に中断する呼び出し側コントローラ (対象信号)。 */
  readonly controller?: AbortController | null;
  /** 外部信号。中断すると同意喪失扱いにはせず監視だけを止める。 */
  readonly signal?: AbortSignal | null;
  /** 同意喪失時にちょうど 1 回呼ばれる。例外は握りつぶす (中断は済み)。 */
  readonly onConsentLost?: ((result: ConsentWatchResult) => void) | null;
}

export interface ConsentWatch {
  /** 同意喪失で中断する監視対象信号。理由は `ConsentWatchError`。 */
  readonly signal: AbortSignal;
  readonly state: ConsentWatchState;
  readonly lastResult: ConsentWatchResult | null;
  /** 監視終了で一度だけ解決する (reject しない)。 */
  readonly finished: Promise<ConsentWatchFinished>;
  readonly intervalMs: number;
  start(): Promise<ConsentWatchResult | null>;
  stop(): void;
  checkNow(): Promise<ConsentWatchResult>;
  /**
   * 外部から失効・変更を知ったときの即時反映 (R09-04)。直近の成功結果への
   * 信頼を即座に取り消し (`assertValid` は `CONSENT_STALE` を投げる)、
   * 実行中なら間隔を待たずに再検証を開始する。再検証が失敗すれば通常の
   * 同意喪失として信号が中断する。停止済みでも安全に呼べる (無効化だけ
   * 記録され、以後の門は失敗する)。
   */
  invalidate(): void;
  assertValid(): ConsentWatchResult;
  /**
   * 工程境界用の門。直前に即時再検証 (`checkNow`) を行うため、間隔の
   * 盲目期間があっても取消しをその場で検出する (R09-04)。検証後
   * `assertValid` と同じ結果・例外を返す。
   */
  assertValidAsync(): Promise<ConsentWatchResult>;
  isValid(): boolean;
  /**
   * 監視対象信号と追加信号を合成した信号を返す (`web-abort`
   * `combineSignals`)。工程へ渡す信号はこれで組み立てること。
   * 信号でない要素を渡すと `TypeError`。
   */
  combinedSignal(...signals: readonly (AbortSignal | null | undefined)[]): AbortSignal;
}

function assertSignalLike(value: unknown, label: string): asserts value is AbortSignal {
  if (value === null || typeof value !== "object") {
    throw new TypeError(`${label} must be an AbortSignal-like object`);
  }
  if (!("aborted" in value) || typeof value.aborted !== "boolean") {
    throw new TypeError(`${label} must be an AbortSignal-like object`);
  }
  if (!("addEventListener" in value) || typeof value.addEventListener !== "function") {
    throw new TypeError(`${label} must be an AbortSignal-like object`);
  }
  if (!("removeEventListener" in value) || typeof value.removeEventListener !== "function") {
    throw new TypeError(`${label} must be an AbortSignal-like object`);
  }
}

function assertBoundedInterval(value: number): void {
  if (!Number.isInteger(value) || value < MIN_RECHECK_INTERVAL_MS || value > MAX_RECHECK_INTERVAL_MS) {
    throw new ConsentWatchError(
      `intervalMs must be an integer in ${String(MIN_RECHECK_INTERVAL_MS)}..${String(MAX_RECHECK_INTERVAL_MS)}: ${String(value)}`,
      { code: "INVALID_INTERVAL", reason: "check-error" },
    );
  }
}

function isNodeTimeoutHandle(value: unknown): value is ReturnType<typeof setTimeout> {
  return value !== null
    && typeof value === "object"
    && "refresh" in value
    && typeof value.refresh === "function";
}

function resolveEffectiveCheck(
  checkConsentFn: ConsentWatchCheckFn | undefined,
  record: ConsentRecordSource | undefined,
  host: string,
  diagnosisKind: DiagnosisKind | undefined,
): ConsentWatchCheckFn {
  if (checkConsentFn !== undefined) return checkConsentFn;
  if (record !== undefined) {
    return createRecordConsentCheck({ record, host, diagnosisKind });
  }
  throw new TypeError("either record or checkConsentFn must be provided");
}

/**
 * 同意監視を作成する。既定では `record` / `host` / `diagnosisKind`
 * から `web-consent` 判定を組み立てる。`diagnosisKind` 未指定の
 * 既定チェックは種別なしで通さず拒否する (AL11-F2)。
 * `checkConsentFn` を渡すとそちらを優先する (テストや非同期ストア用の
 * カスタム判定)。不正な依存は構築時に `TypeError` /
 * `INVALID_INTERVAL` で拒否する。
 */
export function createConsentWatch(
  options: CreateConsentWatchOptions | null | undefined,
): ConsentWatch {
  if (options === null || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError("createConsentWatch options must be an object");
  }
  const {
    record,
    host,
    diagnosisKind,
    checkConsentFn,
    intervalMs = DEFAULT_RECHECK_INTERVAL_MS,
    nowFn = Date.now,
    setTimeoutFn = (handler: () => unknown, ms: number) => setTimeout(handler, ms),
    clearTimeoutFn = (handle: unknown) => {
      if (typeof handle === "number" || typeof handle === "string") {
        clearTimeout(handle);
      } else if (isNodeTimeoutHandle(handle)) {
        clearTimeout(handle);
      }
    },
    controller = null,
    signal: externalSignal = null,
    onConsentLost = null,
  } = options;
  assertValidHost(host);
  const kind = assertValidDiagnosisKind(diagnosisKind);
  if (checkConsentFn !== undefined && typeof checkConsentFn !== "function") {
    throw new TypeError("checkConsentFn must be a function when provided");
  }
  if (checkConsentFn === undefined && record === undefined) {
    throw new TypeError("either record or checkConsentFn must be provided");
  }
  assertBoundedInterval(intervalMs);
  if (typeof nowFn !== "function") throw new TypeError("nowFn must be a function");
  if (typeof setTimeoutFn !== "function") throw new TypeError("setTimeoutFn must be a function");
  if (typeof clearTimeoutFn !== "function") throw new TypeError("clearTimeoutFn must be a function");
  if (controller !== null && (typeof controller !== "object" || typeof controller.abort !== "function")) {
    throw new TypeError("controller must be an AbortController-like object with abort()");
  }
  if (externalSignal !== null) assertSignalLike(externalSignal, "signal");
  if (onConsentLost !== null && typeof onConsentLost !== "function") {
    throw new TypeError("onConsentLost must be a function when provided");
  }
  const effectiveCheck: ConsentWatchCheckFn = resolveEffectiveCheck(
    checkConsentFn,
    record,
    host,
    kind,
  );

  const internal = new AbortController();
  let state: ConsentWatchState = "idle";
  let attempt = 0;
  let lastResult: ConsentWatchResult | null = null;
  // 外部無効化 (`invalidate`) の世代。検証開始後に無効化された結果は
  // 信頼を取り消したままにする (R09-04)。
  let invalidated = false;
  let invalidationSeq = 0;
  let timerHandle: unknown = null;
  let inFlight: Promise<ConsentWatchResult> | null = null;
  let resolveFinished!: (value: ConsentWatchFinished) => void;
  const finished = new Promise<ConsentWatchFinished>((resolve) => {
    resolveFinished = resolve;
  });

  function isRunning(): boolean {
    return state === "running";
  }

  function wasInvalidated(): boolean {
    return invalidated;
  }

  function readNowMs(): number | null {
    let value: unknown;
    try {
      value = nowFn();
    } catch {
      return null;
    }
    if (value instanceof Date) {
      const ms = value.getTime();
      return Number.isFinite(ms) ? ms : null;
    }
    return typeof value === "number" && Number.isFinite(value) ? value : null;
  }

  function clearTimer(): void {
    if (timerHandle !== null) {
      clearTimeoutFn(timerHandle);
      timerHandle = null;
    }
  }

  function detachExternal(): void {
    if (externalSignal !== null) {
      externalSignal.removeEventListener("abort", onExternalAbort);
    }
  }

  function finish(reason: ConsentWatchReason, result: ConsentWatchResult | null): void {
    resolveFinished(Object.freeze({ state, reason, result }));
  }

  // 同意喪失 (拒否または check-error): 先に中断し、後で通知する。
  function handleLoss(result: ConsentWatchResult): void {
    if (state === "stopped") return;
    state = "stopped";
    clearTimer();
    detachExternal();
    const err = new ConsentWatchError(
      `consent lost (reason=${result.reason}, attempt=${String(result.attempt)})`,
      { code: lossCodeForReason(result.reason), reason: result.reason, cause: result.cause },
    );
    if (!internal.signal.aborted) internal.abort(err);
    if (controller !== null) {
      try {
        controller.abort(err);
      } catch {
        // 中断可能なコントローラの abort が throw することはない。
      }
    }
    finish(result.reason, result);
    if (onConsentLost !== null) {
      try {
        onConsentLost(result);
      } catch {
        // 中断は配信済み。安全性はコールバックに依存しない。
      }
    }
  }

  function onExternalAbort(): void {
    if (state === "stopped") return;
    state = "stopped";
    clearTimer();
    detachExternal();
    finish("external-abort", lastResult);
  }

  // 1 回のチェック。throw しない: 失敗はすべて喪失結果になる。
  async function performCheck(): Promise<ConsentWatchResult> {
    attempt += 1;
    const currentAttempt = attempt;
    const seqAtStart = invalidationSeq;
    const nowMs = readNowMs();
    let result: ConsentWatchResult;
    if (nowMs === null) {
      result = Object.freeze({
        ok: false,
        reason: "check-error" as const,
        attempt: currentAttempt,
        checkedAtMs: null,
        cause: new ConsentWatchError("clock returned a non-finite reading", {
          code: "CONSENT_CHECK_FAILED",
          reason: "check-error",
        }),
      });
    } else {
      try {
        const raw: unknown = await effectiveCheck({ nowMs, attempt: currentAttempt, host });
        const normalized = normalizeConsentCheckResult(raw);
        result = Object.freeze({
          ok: normalized.ok,
          reason: normalized.reason,
          attempt: currentAttempt,
          checkedAtMs: nowMs,
          ...(isRecognisableRaw(raw)
            ? {}
            : {
                cause: new TypeError(
                  `checkConsentFn returned an unrecognisable result: ${String(raw)}`,
                ),
              }),
        });
      } catch (err) {
        result = Object.freeze({
          ok: false,
          reason: "check-error" as const,
          attempt: currentAttempt,
          checkedAtMs: nowMs,
          cause: err,
        });
      }
    }
    lastResult = result;
    // 検証中に無効化されていない結果だけが信頼を取り戻す (R09-04)。
    if (seqAtStart === invalidationSeq) invalidated = false;
    if (!result.ok) handleLoss(result);
    return result;
  }

  function runCheck(): Promise<ConsentWatchResult> {
    if (inFlight !== null) return inFlight;
    inFlight = (async () => {
      try {
        return await performCheck();
      } finally {
        inFlight = null;
      }
    })();
    return inFlight;
  }

  function scheduleNext(): void {
    if (state !== "running") return;
    clearTimer();
    timerHandle = setTimeoutFn(() => runScheduled(), intervalMs);
  }

  // Promise を返すので注入フェイクタイマーが完了を await できる。
  // 実 setTimeout は戻り値を無視する。
  async function runScheduled(): Promise<ConsentWatchResult | null> {
    timerHandle = null;
    if (state !== "running") return lastResult;
    const result = await runCheck();
    if (isRunning()) scheduleNext();
    return result;
  }

  async function start(): Promise<ConsentWatchResult | null> {
    if (state === "running") {
      return lastResult !== null ? lastResult : runCheck();
    }
    if (state === "stopped") {
      throw new ConsentWatchError("consent watch has stopped and cannot be restarted", {
        code: "INVALID_STATE",
        reason: "watch-stopped",
      });
    }
    if (externalSignal !== null && externalSignal.aborted) {
      state = "stopped";
      finish("external-abort", null);
      return null;
    }
    state = "running";
    if (externalSignal !== null) {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
    const result = await runCheck();
    if (isRunning()) scheduleNext();
    return result;
  }

  function stop(): void {
    if (state === "stopped") return;
    state = "stopped";
    clearTimer();
    detachExternal();
    finish("watch-stopped", lastResult);
  }

  // 外部失効の即時反映 (R09-04): 信頼を即座に取り消し、実行中なら
  // 間隔を待たずに再検証を始める。検証は重ならないため、途中検証が
  // あればその完了後に世代が残っていればもう一度検証する。
  async function rerunAfterInvalidation(): Promise<void> {
    await runCheck();
    if (isRunning() && wasInvalidated()) await runCheck();
    if (isRunning()) scheduleNext();
  }

  function invalidate(): void {
    invalidated = true;
    invalidationSeq += 1;
    if (state !== "running") return;
    clearTimer();
    rerunAfterInvalidation().catch(() => {
      // runCheck does not reject by design; an injected timer throwing must
      // still fail closed, so stop the watch (the gate throws WATCH_STOPPED).
      try {
        stop();
      } catch {
        // Stopping must never mask the original failure.
      }
    });
  }

  async function checkNow(): Promise<ConsentWatchResult> {
    if (state === "stopped") {
      return Object.freeze({
        ok: false,
        reason: "watch-stopped" as const,
        attempt,
        checkedAtMs: readNowMs(),
      });
    }
    if (state === "idle") {
      const started = await start();
      return started ?? Object.freeze({
        ok: false,
        reason: "external-abort" as const,
        attempt,
        checkedAtMs: readNowMs(),
      });
    }
    const result = await runCheck();
    if (isRunning()) scheduleNext();
    return result;
  }

  /**
   * 工程境界の門: 直近の成功結果を返すか `ConsentWatchError` を投げる。
   * 監視対象信号が中断済みなら喪失エラーをそのまま投げ (`throwIfAborted`)、
   * 停止済みなら WATCH_STOPPED、未検証なら CONSENT_NOT_CHECKED、
   * 直近が失敗なら CONSENT_LOST / CONSENT_CHECK_FAILED、外部無効化
   * (`invalidate`) 後・成功検証から `intervalMs` 超過・時計の後戻り・
   * 時計不良なら CONSENT_STALE。
   */
  function assertValid(): ConsentWatchResult {
    if (internal.signal.aborted) {
      throwIfAborted(internal.signal);
    }
    if (state === "stopped") {
      throw new ConsentWatchError("consent watch is stopped", {
        code: "WATCH_STOPPED",
        reason: lastResult?.reason ?? "watch-stopped",
        cause: lastResult?.cause,
      });
    }
    if (lastResult === null) {
      throw new ConsentWatchError("consent has not been checked yet", {
        code: "CONSENT_NOT_CHECKED",
        reason: "not-checked",
      });
    }
    if (!lastResult.ok) {
      throw new ConsentWatchError(
        `consent is not valid (reason=${lastResult.reason})`,
        { code: lossCodeForReason(lastResult.reason), reason: lastResult.reason, cause: lastResult.cause },
      );
    }
    if (invalidated) {
      throw new ConsentWatchError("last consent check was invalidated externally", {
        code: "CONSENT_STALE",
        reason: "stale",
      });
    }
    const nowMs = readNowMs();
    const ageMs = nowMs === null || lastResult.checkedAtMs === null
      ? null
      : nowMs - lastResult.checkedAtMs;
    if (ageMs === null || ageMs < 0 || ageMs > intervalMs) {
      throw new ConsentWatchError("last consent check is stale", {
        code: "CONSENT_STALE",
        reason: "stale",
      });
    }
    throwIfAborted(internal.signal);
    return lastResult;
  }

  // 工程境界用の新鮮な門 (R09-04): 間隔の盲目期間を挟まず、その場で
  // 再検証してから判定するため、境界以降の工程は取消し後の同意で
  // 開始しない。停止済みでは `assertValid` が従来どおり投げる。
  async function assertValidAsync(): Promise<ConsentWatchResult> {
    if (internal.signal.aborted) throwIfAborted(internal.signal);
    await checkNow();
    return assertValid();
  }

  function isValid(): boolean {
    try {
      assertValid();
      return true;
    } catch {
      return false;
    }
  }

  function combinedSignal(
    ...signals: readonly (AbortSignal | null | undefined)[]
  ): AbortSignal {
    return combineSignals([internal.signal, ...signals]);
  }

  const watcher: ConsentWatch = {
    start,
    stop,
    checkNow,
    invalidate,
    assertValid,
    assertValidAsync,
    isValid,
    combinedSignal,
    finished,
    intervalMs,
    get signal() {
      return internal.signal;
    },
    get state() {
      return state;
    },
    get lastResult() {
      return lastResult;
    },
  };
  return Object.freeze(watcher);
}
