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
import { checkConsent, checkConsentForDiagnosis, } from "../../src/web-consent.mjs";
import { validateBoundedInt } from "./lib/validate-bounded-int.mjs";
/** 再検証間隔の下限 (ms)。 */
export const MIN_RECHECK_INTERVAL_MS = 10;
/** 再検証間隔の上限 (ms)。 */
export const MAX_RECHECK_INTERVAL_MS = 600_000;
/** 再検証間隔の既定値 (ms)。 */
export const DEFAULT_RECHECK_INTERVAL_MS = 30_000;
/**
 * Error type for consent-watch failures. `code` is one of CONSENT_LOST
 * (check denied consent), CONSENT_CHECK_FAILED (check threw / returned
 * garbage / clock unreadable), CONSENT_NOT_CHECKED, CONSENT_STALE,
 * WATCH_STOPPED, or INVALID_STATE. `reason` carries the underlying
 * consent reason (e.g. "revoked", "expired", "check-error") when known.
 */
export class ConsentWatchError extends Error {
    code;
    reason;
    constructor(message, opts = {}) {
        super(message, opts.cause !== undefined ? { cause: opts.cause } : undefined);
        this.name = "ConsentWatchError";
        this.code = opts.code ?? "CONSENT_LOST";
        this.reason = opts.reason ?? null;
    }
}
function lossCodeForReason(reason) {
    return reason === "check-error" ? "CONSENT_CHECK_FAILED" : "CONSENT_LOST";
}
function isOkObject(raw) {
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
export function normalizeConsentCheckResult(raw) {
    if (raw === true)
        return Object.freeze({ ok: true, reason: "valid" });
    if (raw === false)
        return Object.freeze({ ok: false, reason: "denied" });
    if (isOkObject(raw)) {
        const reasonValue = raw.reason;
        const reason = typeof reasonValue === "string" && reasonValue !== ""
            ? reasonValue
            : raw.ok
                ? "valid"
                : "denied";
        return Object.freeze({ ok: raw.ok, reason });
    }
    return Object.freeze({ ok: false, reason: "check-error" });
}
function isRecognisableRaw(raw) {
    return raw === true || raw === false || isOkObject(raw);
}
function assertSignalLike(value, label) {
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
function isNodeTimeoutHandle(value) {
    return value !== null
        && typeof value === "object"
        && "refresh" in value
        && typeof value.refresh === "function";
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
export function createConsentWatch(options = {}) {
    if (options === null || typeof options !== "object" || Array.isArray(options)) {
        throw new TypeError("createConsentWatch options must be an object");
    }
    const { checkConsent, intervalMs = DEFAULT_RECHECK_INTERVAL_MS, nowFn = Date.now, setTimeoutFn = (handler, ms) => setTimeout(handler, ms), clearTimeoutFn = (handle) => {
        if (typeof handle === "number" || typeof handle === "string") {
            clearTimeout(handle);
        }
        else if (isNodeTimeoutHandle(handle)) {
            clearTimeout(handle);
        }
    }, controller = null, signal: externalSignal = null, onConsentLost = null, host, } = options;
    if (typeof checkConsent !== "function") {
        throw new TypeError("checkConsent must be a function");
    }
    const effectiveCheck = checkConsent;
    validateBoundedInt(intervalMs, {
        label: "intervalMs",
        min: MIN_RECHECK_INTERVAL_MS,
        max: MAX_RECHECK_INTERVAL_MS,
        code: "INVALID_INTERVAL",
    });
    if (typeof nowFn !== "function")
        throw new TypeError("nowFn must be a function");
    if (typeof setTimeoutFn !== "function")
        throw new TypeError("setTimeoutFn must be a function");
    if (typeof clearTimeoutFn !== "function")
        throw new TypeError("clearTimeoutFn must be a function");
    if (controller !== null && (typeof controller !== "object" || typeof controller.abort !== "function")) {
        throw new TypeError("controller must be an AbortController-like object with abort()");
    }
    if (externalSignal !== null)
        assertSignalLike(externalSignal, "signal");
    if (onConsentLost !== null && typeof onConsentLost !== "function") {
        throw new TypeError("onConsentLost must be a function when provided");
    }
    if (host !== undefined && typeof host !== "string") {
        throw new TypeError("host must be a string when provided");
    }
    const internal = new AbortController();
    let state = "idle"; // idle -> running -> stopped (terminal)
    let attempt = 0;
    let lastResult = null;
    let timerHandle = null;
    let inFlight = null;
    let resolveFinished = null;
    const finished = new Promise((resolve) => {
        resolveFinished = resolve;
    });
    function isRunning() {
        return state === "running";
    }
    function readNowMs() {
        let value;
        try {
            value = nowFn();
        }
        catch {
            return null;
        }
        if (value instanceof Date) {
            const ms = value.getTime();
            return Number.isFinite(ms) ? ms : null;
        }
        return typeof value === "number" && Number.isFinite(value) ? value : null;
    }
    function clearTimer() {
        if (timerHandle !== null) {
            clearTimeoutFn(timerHandle);
            timerHandle = null;
        }
    }
    function detachExternal() {
        if (externalSignal !== null) {
            externalSignal.removeEventListener("abort", onExternalAbort);
        }
    }
    function finish(reason, result) {
        if (resolveFinished !== null) {
            resolveFinished(Object.freeze({ state, reason, result }));
        }
    }
    // Consent lost (denied or check-error): abort first, notify after.
    function handleLoss(result) {
        if (state === "stopped")
            return; // first terminal event already won
        state = "stopped";
        clearTimer();
        detachExternal();
        const err = new ConsentWatchError(`consent lost (reason=${result.reason}, attempt=${String(result.attempt)})`, { code: lossCodeForReason(result.reason), reason: result.reason, cause: result.cause });
        if (!internal.signal.aborted)
            internal.abort(err);
        if (controller !== null) {
            try {
                controller.abort(err);
            }
            catch {
                // abort() on a live controller does not throw
            }
        }
        finish(result.reason, result);
        if (onConsentLost !== null) {
            try {
                onConsentLost(result);
            }
            catch {
                // abort already delivered; see header
            }
        }
    }
    function onExternalAbort() {
        if (state === "stopped")
            return;
        state = "stopped";
        clearTimer();
        detachExternal();
        finish("external-abort", lastResult);
    }
    // One check. Never throws: every failure becomes a losing result.
    async function performCheck() {
        attempt += 1;
        const currentAttempt = attempt;
        const nowMs = readNowMs();
        let result;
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
        }
        else {
            try {
                const raw = await effectiveCheck({ nowMs, attempt: currentAttempt, host });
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
                            cause: new TypeError(`checkConsent returned an unrecognisable result: ${String(raw)}`),
                        }),
                });
            }
            catch (err) {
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
        if (!result.ok)
            handleLoss(result);
        return result;
    }
    function runCheck() {
        if (inFlight !== null)
            return inFlight;
        inFlight = (async () => {
            try {
                return await performCheck();
            }
            finally {
                inFlight = null;
            }
        })();
        return inFlight;
    }
    function scheduleNext() {
        if (state !== "running")
            return;
        clearTimer();
        timerHandle = setTimeoutFn(() => runScheduled(), intervalMs);
    }
    // Returns its promise so injected fake timers can await completion;
    // real setTimeout simply ignores the return value.
    async function runScheduled() {
        timerHandle = null;
        if (state !== "running")
            return lastResult;
        const result = await runCheck();
        if (isRunning())
            scheduleNext();
        return result;
    }
    async function start() {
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
        if (isRunning())
            scheduleNext();
        return result;
    }
    function stop() {
        if (state === "stopped")
            return;
        state = "stopped";
        clearTimer();
        detachExternal();
        finish("watch-stopped", lastResult);
    }
    async function checkNow() {
        if (state === "stopped") {
            return Object.freeze({
                ok: false,
                reason: "watch-stopped",
                attempt,
                checkedAtMs: readNowMs(),
            });
        }
        if (state === "idle")
            return start();
        const result = await runCheck();
        if (isRunning())
            scheduleNext();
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
    function assertValid() {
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
            throw new ConsentWatchError(`consent is not valid (reason=${lastResult.reason})`, { code: lossCodeForReason(lastResult.reason), reason: lastResult.reason, cause: lastResult.cause });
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
    function isValid() {
        try {
            assertValid();
            return true;
        }
        catch {
            return false;
        }
    }
    const watcher = {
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
function assertNonEmptyHost(value) {
    if (typeof value !== "string" || value === "") {
        throw new TypeError("host must be a non-empty string");
    }
}
function assertDiagnosisKindOption(value) {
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
export function createRecordConsentCheck(opts) {
    if (opts === null || opts === undefined) {
        throw new TypeError("host must be a non-empty string");
    }
    const { record, host, diagnosisKind } = opts;
    assertNonEmptyHost(host);
    assertDiagnosisKindOption(diagnosisKind);
    return ({ nowMs }) => {
        const current = typeof record === "function" ? record() : record;
        return diagnosisKind === undefined
            ? checkConsent(current, host, nowMs)
            : checkConsentForDiagnosis(current, host, diagnosisKind, nowMs);
    };
}
