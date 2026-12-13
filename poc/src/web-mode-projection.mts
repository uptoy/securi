// Non-destructive display projection for audit checks (INTEGRATION-GAPS gap #2).
// The internal list keeps every check; a mode only chooses the displayed
// subset. Items outside the subset are counted by category instead of being
// silently dropped, so coverage totals stay auditable. The displayed subset
// is exactly selectModeChecks(findings, mode); this module adds the withheld
// accounting around it and never mutates the input array. `displayed` is
// always a fresh array (the filter result in simple mode, a shallow copy in
// every other mode), never the input array itself, so display code cannot
// corrupt the internal list through it. Only 'simple' withholds items;
// every other mode (detailed, verified, ...) shows all.
import type { AuditMode, WebCheck } from './web-types.mts';
import { selectModeChecks } from './web-mode-policy.mjs';

export interface ModeProjection<T> {
  readonly displayed: T[];
  readonly withheldCounts: Readonly<Record<string, number>>;
  readonly total: number;
}

const UNCATEGORIZED = 'unknown';

function categoryOf(item: WebCheck | null | undefined): string {
  const category = item?.category;
  return typeof category === 'string' && category !== '' ? category : UNCATEGORIZED;
}

/**
 * Project internal findings/checks for display in the given mode.
 * `displayed` is the display subset, `total` is the full internal count, and
 * `withheldCounts` breaks down the non-displayed items by category.
 * Invariant: displayed.length + sum(withheldCounts values) === total.
 */
export function projectForMode<T extends WebCheck | null | undefined>(
  findings: T[],
  mode: AuditMode | string,
): ModeProjection<T> {
  const total = findings.length;
  if (mode !== 'simple') {
    return Object.freeze({ displayed: [...findings], withheldCounts: Object.freeze({}), total });
  }
  const displayed = selectModeChecks(findings, mode);
  const shown = new Set<T>(displayed);
  // Accumulate in a Map: a plain record mis-counts prototype-named
  // categories ('__proto__' assignment sets the prototype instead of an own
  // property; 'constructor'/'toString'/'hasOwnProperty' read inherited
  // functions). Object.fromEntries then materializes every key, including
  // '__proto__', as an own data property on a normal object.
  const withheld = new Map<string, number>();
  for (const item of findings) {
    if (shown.has(item)) continue;
    const category = categoryOf(item);
    withheld.set(category, (withheld.get(category) ?? 0) + 1);
  }
  const withheldCounts = Object.fromEntries(withheld) as Record<string, number>;
  return Object.freeze({ displayed, withheldCounts: Object.freeze(withheldCounts), total });
}
