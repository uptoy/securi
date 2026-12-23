// Consent watch for lab runs (I37: 同意の実行中再検証).
//
// Conservative core: while a lab run is in progress, consent is re-verified
// every `intervalMs`. The first failed recheck aborts the watch signal (and
// a caller-supplied AbortController) and fires `onConsentLost` exactly once.
// Fail-closed throughout: a check that throws, rejects, or returns an
// unrecognisable result is treated as consent lost ("check-error"), never
// as consent still valid. `assertValid()` lets the caller gate each unit of
// work (e.g. each tool) on the last successful check being fresh.
//
// All side effects are injected: clock (`nowFn`), timers
// (`setTimeoutFn`/`clearTimeoutFn`), the consent check itself
// (`checkConsent`), and abort targets (`controller` / the watcher's own
// `signal`, plus an optional external `signal` that stops the watch).
// This module performs no I/O and spawns no processes.
//
// Assumptions (the I37 requirement text is a single line in
// REMAINING-2026-12-13.md, so these are deliberate conservative choices):
// - Recheck interval defaults to 30 s, bounded to 10 ms..600 s. The next
//   recheck is scheduled `intervalMs` after the previous check completes
//   (not a fixed-rate grid), so checks never overlap.
// - The clock is expected to be roughly monotonic. A backwards jump makes
//   the last check stale (fail-closed); a non-finite clock reading is a
//   check error and loses consent.
// - First terminal event wins: if the external signal aborts the watch,
//   a concurrent failed check does not also fire `onConsentLost`.
// - `stop()` is normal completion: it schedules nothing further, does not
//   abort `signal`, and does not fire `onConsentLost`. After `stop()` the
//   watch cannot be restarted (`start()` throws INVALID_STATE).
//
// WIRING POINTS (deliberately not wired here; owners noted):
// 1. run-lab.mjs (I36/W3-07 abort plumbing): create the watch before the
//    serial tool loop, e.g.
//      const watch = createConsentWatch({
//        checkConsent: createRecordConsentCheck({ record: () => store.get(id), host }),
//        signal: overallSignal,
//      });
//      await watch.start();
//    then combine `watch.signal` with the overall-timeout signal (see
//    poc/src/web-abort.mjs combineSignals) into each runner ctx, call
//    `watch.assertValid()` before each tool, and `watch.stop()` in finally.
// 2. Individual runners: accept the combined signal from ctx and forward
//    it to their exec calls (I36). Until that lands, the watch aborts only
//    its own signal and a caller-supplied `controller`.
// 3. web-audit.mjs (diagnosis entry point): supply `record` as a getter
//    that re-reads the current consent store row on every recheck, so a
//    revocation recorded mid-run is seen. Do not pass a verdict cached at
//    run start.

import {
  checkConsent,
  checkConsentForDiagnosis,
  type ConsentRecord,
  type DiagnosisKind,
} from "../../src/web-consent.mjs";
import { validateBoundedInt } from "./lib/validate-bounded-int.mjs";

/** 再検証間隔の下限 (ms)。 */
export const MIN_RECHECK_INTERVAL_MS = 10;
/** 再検証間隔の上限 (ms)。 */
export const MAX_RECHECK_INTERVAL_MS = 600_000;
/** 再検証間隔の既定値 (ms)。 */
export const DEFAULT_RECHECK_INTERVAL_MS = 30_000;

/**
 * 監視結果の理由。同意判定理由 (revoked / expired 等) に監視固有の理由
 * (valid / denied / check-error / watch-stopped / external-abort /
 * stale / not-checked) を加えたもの。カスタムチェックが返す文字列は
 * そのまま通るため、実行時の値はこの union に限らない。
 */
export type ConsentWatchReason =
  | "valid"
  | "denied"
  | "check-error"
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
  | "INVALID_STATE";

/**
 * Error type for consent-watch failures. `code` is one of CONSENT_LOST
 * (check denied consent), CONSENT_CHECK_FAILED (check threw / returned
 * garbage / clock unreadable), CONSENT_NOT_CHECKED, CONSENT_STALE,
 * WATCH_STOPPED, or INVALID_STATE. `reason` carries the underlying
 * consent reason (e.g. "revoked", "expired", "check-error") when known.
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

/** 1 回のチェックへ渡す文脈。`host` は未指定なら undefined のまま渡る。 */
export interface ConsentWatchCheckContext {
  readonly nowMs: number;
  readonly attempt: number;
  readonly host: string | undefined;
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
 * Normalise one injected-check return value (pure). `true` and
 * `{ ok: true, ... }` pass; `false` and `{ ok: false, reason }` deny
 * (reason defaults to "denied"); anything else is a check error.
 * Returns a frozen `{ ok, reason }`.
 */
export function normalizeConsentCheckResult(raw: unknown): {
  readonly ok: boolean;
  readonly reason: ConsentWatchReason;
} {
  if (raw === true) return Object.freeze({ ok: true, reason: "valid" });
  if (raw === false) return Object.freeze({ ok: false, reason: "denied" });
  if (isOkObject(raw)) {
    const reasonValue: unknown = raw.reason;
    const reason: ConsentWatchReason = typeof reasonValue === "string" && reasonValue !== ""
      ? reasonValue
      : raw.ok
        ? "valid"
        : "denied";
    return Object.freeze({ ok: raw.ok, reason });
  }
  return Object.freeze({ ok: false, reason: "check-error" });
}

function isRecognisableRaw(raw: unknown): boolean {
  return raw === true || raw === false || isOkObject(raw);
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

function isNodeTimeoutHandle(value: unknown): value is ReturnType<typeof setTimeout> {
  return value !== null
    && typeof value === "object"
    && "refresh" in value
    && typeof value.refresh === "function";
}

/** `createConsentWatch` の注入依存。`checkConsent` は実行時必須。 */
export interface CreateConsentWatchOptions {
  /** 同意チェック。throw / reject / 判別不能な戻り値は fail-closed。 */
  readonly checkConsent?: ConsentWatchCheckFn | undefined;
  /** 再検証間隔 (ms)。既定 `DEFAULT_RECHECK_INTERVAL_MS`。 */
  readonly intervalMs?: number | undefined;
  /** 時計。epoch ms または Date を返す。既定 `Date.now`。 */
  readonly nowFn?: (() => number | Date) | undefined;
  /** タイマー注入。戻り値は `clearTimeoutFn` へそのまま渡る。 */
  readonly setTimeoutFn?: ((handler: () => unknown, ms: number) => unknown) | undefined;
  readonly clearTimeoutFn?: ((handle: unknown) => void) | undefined;
  /** 同意喪失時に中断する呼び出し側コントローラ。 */
  readonly controller?: AbortController | null | undefined;
  /** 外部信号。中断すると同意喪失扱いにはせず監視だけを止める。 */
  readonly signal?: AbortSignal | null | undefined;
  /** 同意喪失時にちょうど 1 回呼ばれる。例外は握りつぶす (中断は済み)。 */
  readonly onConsentLost?: ((result: ConsentWatchResult) => void) | null | undefined;
  /** 各チェックへそのまま渡る不透明な値 (文字列のみ受理)。 */
  readonly host?: string | undefined;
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
  checkNow(): Promise<ConsentWatchResult | null>;
  assertValid(): ConsentWatchResult;
  isValid(): boolean;
}

/**
 * Create a consent watch. Options:
 * - checkConsent (required): `({ nowMs, attempt, host }) => result | Promise<result>`.
 *   Result is normalised by normalizeConsentCheckResult; throws/rejects and
 *   garbage results fail closed as "check-error".
 * - intervalMs: recheck interval (default DEFAULT_RECHECK_INTERVAL_MS),
 *   integer in MIN..MAX_RECHECK_INTERVAL_MS.
 * - nowFn: clock returning epoch ms (or a Date). Default Date.now.
 * - setTimeoutFn / clearTimeoutFn: timer injection. Defaults to globals.
 * - controller: caller AbortController aborted (with a ConsentWatchError)
 *   when consent is lost.
 * - signal: external AbortSignal; its abort stops the watch without
 *   treating it as consent loss (no onConsentLost, own signal unaborted).
 * - onConsentLost: called exactly once with the losing result, after the
 *   abort signals have fired. Errors it throws are swallowed (the abort
 *   has already been delivered, so safety does not depend on it).
 * - host: opaque value forwarded to each check call.
 *
 * Returned watcher: { start, stop, checkNow, assertValid, isValid,
 * finished, signal, state, lastResult, intervalMs }. `finished` is a
 * promise that resolves once (never rejects) with
 * `{ state, reason, result }` when the watch stops for any reason.
 * Results are frozen `{ ok, reason, attempt, checkedAtMs, cause? }`.
 */
export function createConsentWatch(
  options: CreateConsentWatchOptions | null = {},
): ConsentWatch {
  if (options === null || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError("createConsentWatch options must be an object");
  }
  const {
    checkConsent,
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
    host,
  } = options;
  if (typeof checkConsent !== "function") {
    throw new TypeError("checkConsent must be a function");
  }
  const effectiveCheck: ConsentWatchCheckFn = checkConsent;
  validateBoundedInt(intervalMs, {
    label: "intervalMs",
    min: MIN_RECHECK_INTERVAL_MS,
    max: MAX_RECHECK_INTERVAL_MS,
    code: "INVALID_INTERVAL",
  });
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
  if (host !== undefined && typeof host !== "string") {
    throw new TypeError("host must be a string when provided");
  }

  const internal = new AbortController();
  let state: ConsentWatchState = "idle"; // idle -> running -> stopped (terminal)
  let attempt = 0;
  let lastResult: ConsentWatchResult | null = null;
  let timerHandle: unknown = null;
  let inFlight: Promise<ConsentWatchResult> | null = null;
  let resolveFinished: ((value: ConsentWatchFinished) => void) | null = null;
  const finished = new Promise<ConsentWatchFinished>((resolve) => {
    resolveFinished = resolve;
  });

  function isRunning(): boolean {
    return state === "running";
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
    if (resolveFinished !== null) {
      resolveFinished(Object.freeze({ state, reason, result }));
    }
  }

  // Consent lost (denied or check-error): abort first, notify after.
  function handleLoss(result: ConsentWatchResult): void {
    if (state === "stopped") return; // first terminal event already won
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
        // abort() on a live controller does not throw
      }
    }
    finish(result.reason, result);
    if (onConsentLost !== null) {
      try {
        onConsentLost(result);
      } catch {
        // abort already delivered; see header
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

  // One check. Never throws: every failure becomes a losing result.
  async function performCheck(): Promise<ConsentWatchResult> {
    attempt += 1;
    const currentAttempt = attempt;
    const nowMs = readNowMs();
    let result: ConsentWatchResult;
    if (nowMs === null) {
      result = Object.freeze({
        ok: false,
        reason: "check-error",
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
        const recognisable = isRecognisableRaw(raw);
        result = Object.freeze({
          ok: normalized.ok,
          reason: normalized.reason,
          attempt: currentAttempt,
          checkedAtMs: nowMs,
          ...(recognisable
            ? {}
            : {
                cause: new TypeError(
                  `checkConsent returned an unrecognisable result: ${String(raw)}`,
                ),
              }),
        });
      } catch (err) {
        result = Object.freeze({
          ok: false,
          reason: "check-error",
          attempt: currentAttempt,
          checkedAtMs: nowMs,
          cause: err,
        });
      }
    }
    lastResult = result;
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

  // Returns its promise so injected fake timers can await completion;
  // real setTimeout simply ignores the return value.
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

  async function checkNow(): Promise<ConsentWatchResult | null> {
    if (state === "stopped") {
      return Object.freeze({
        ok: false,
        reason: "watch-stopped",
        attempt,
        checkedAtMs: readNowMs(),
      });
    }
    if (state === "idle") return start();
    const result = await runCheck();
    if (isRunning()) scheduleNext();
    return result;
  }

  /**
   * Gate for tool boundaries: return the last (frozen) successful result,
   * or throw ConsentWatchError. Throws WATCH_STOPPED once stopped,
   * CONSENT_NOT_CHECKED before any check, CONSENT_LOST /
   * CONSENT_CHECK_FAILED when the last check failed, and CONSENT_STALE
   * when the last successful check is older than intervalMs (or the
   * clock moved backwards / became unreadable).
   */
  function assertValid(): ConsentWatchResult {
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
    return lastResult;
  }

  function isValid(): boolean {
    try {
      assertValid();
      return true;
    } catch {
      return false;
    }
  }

  const watcher: ConsentWatch = {
    start,
    stop,
    checkNow,
    assertValid,
    isValid,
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

/**
 * 同意レコードの取得元。値そのものか同期 getter。getter は毎回の再検証で
 * 再読込されるため実行中の失効が検出できる。
 */
export type ConsentRecordSource = ConsentRecord | (() => ConsentRecord);

function assertNonEmptyHost(value: unknown): void {
  if (typeof value !== "string" || value === "") {
    throw new TypeError("host must be a non-empty string");
  }
}

function assertDiagnosisKindOption(value: unknown): void {
  if (value !== undefined && typeof value !== "string") {
    throw new TypeError("diagnosisKind must be a string when provided");
  }
}

/**
 * Build an injected checkConsent backed by poc/src/web-consent.mjs.
 * `record` may be a consent record or a getter returning the current
 * record; a getter is re-invoked on every recheck so a mid-run revocation
 * is observed (the point of I37). With `diagnosisKind`, uses
 * checkConsentForDiagnosis instead of checkConsent. Any throw from the
 * getter propagates to the watcher, which fails closed as check-error.
 */
export function createRecordConsentCheck(
  opts: {
    readonly record: ConsentRecordSource;
    readonly host: string;
    readonly diagnosisKind?: DiagnosisKind | undefined;
  } | null | undefined,
): ConsentWatchCheckFn {
  if (opts === null || opts === undefined) {
    throw new TypeError("host must be a non-empty string");
  }
  const { record, host, diagnosisKind } = opts;
  assertNonEmptyHost(host);
  assertDiagnosisKindOption(diagnosisKind);
  return ({ nowMs }: ConsentWatchCheckContext) => {
    const current = typeof record === "function" ? record() : record;
    return diagnosisKind === undefined
      ? checkConsent(current, host, nowMs)
      : checkConsentForDiagnosis(current, host, diagnosisKind, nowMs);
  };
}

