import { selectModeChecks } from './web-mode-policy.mjs';
const UNCATEGORIZED = 'unknown';
function categoryOf(item) {
    const category = item?.category;
    return typeof category === 'string' && category !== '' ? category : UNCATEGORIZED;
}
/**
 * Project internal findings/checks for display in the given mode.
 * `displayed` is the display subset, `total` is the full internal count, and
 * `withheldCounts` breaks down the non-displayed items by category, and
 * `withheldItems` lists them (id/category/title) in input order.
 * Invariant: displayed.length + sum(withheldCounts values) === total,
 * and withheldItems.length === sum(withheldCounts values).
 */
export function projectForMode(findings, mode) {
    const total = findings.length;
    if (mode !== 'simple') {
        return Object.freeze({ displayed: [...findings], withheldCounts: Object.freeze({}), withheldItems: Object.freeze([]), total });
    }
    const displayed = selectModeChecks(findings, mode);
    const shown = new Set(displayed);
    // Accumulate in a Map: a plain record mis-counts prototype-named
    // categories ('__proto__' assignment sets the prototype instead of an own
    // property; 'constructor'/'toString'/'hasOwnProperty' read inherited
    // functions). Object.fromEntries then materializes every key, including
    // '__proto__', as an own data property on a normal object.
    const withheld = new Map();
    const withheldItems = [];
    for (const item of findings) {
        if (shown.has(item))
            continue;
        const category = categoryOf(item);
        withheld.set(category, (withheld.get(category) ?? 0) + 1);
        const id = typeof item?.id === 'string' ? item.id : '';
        const title = typeof item?.['title'] === 'string' && item['title'] !== '' ? item['title'] : id;
        withheldItems.push(Object.freeze({ id, category, title }));
    }
    const withheldCounts = Object.fromEntries(withheld);
    return Object.freeze({ displayed, withheldCounts: Object.freeze(withheldCounts), withheldItems: Object.freeze(withheldItems), total });
}
