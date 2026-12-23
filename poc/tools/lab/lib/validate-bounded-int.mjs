// Shared bounded-integer validation for the lab runners.
// Based on trivy-runner.mjs validateTimeoutMs: only integers inside an
// explicit [min, max] range pass; NaN, Infinity, fractions, and
// out-of-range values are rejected before any process is spawned.
export class BoundedIntError extends RangeError {
    code;
    reason;
    label;
    value;
    min;
    max;
    constructor(message, options = {}) {
        super(message);
        const { code = 'INVALID_VALUE', reason, label, value, min, max } = options;
        this.name = 'BoundedIntError';
        this.code = code;
        this.reason = reason ?? code;
        this.label = label;
        this.value = value;
        this.min = min;
        this.max = max;
    }
}
/**
 * Return `value` when it is an integer in [min, max]; otherwise throw a
 * BoundedIntError (a RangeError) carrying .code/.reason/.label/.value.
 * `min` and `max` must themselves be integers with min <= max.
 */
export function validateBoundedInt(value, options = {}) {
    const { label = 'value', min, max, code = 'INVALID_VALUE', reason } = options;
    if (typeof min !== 'number'
        || typeof max !== 'number'
        || !Number.isInteger(min)
        || !Number.isInteger(max)
        || min > max) {
        throw new TypeError(`validateBoundedInt requires integer min <= max, got min=${String(min)} max=${String(max)}`);
    }
    if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
        throw new BoundedIntError(`${label} must be an integer in ${String(min)}..${String(max)}: ${String(value)}`, { code, reason, label, value, min, max });
    }
    return value;
}
