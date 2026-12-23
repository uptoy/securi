/**
 * juice-adapter: Juice Shop ground truth <-> poc findings adapter for the
 * benchmark scorer (poc/src/web-bench-metrics.mjs, computeBenchmarkMetrics).
 *
 * This file is a bench tool. It is NOT part of the diagnostic engine and it
 * never feeds benchmark numbers back into a diagnostic report
 * (PARITY-PROTOCOL sections 4-7, a4-benchmark-metrics-design section 6).
 * No network access. No server. Reading poc/src is import-only.
 *
 * Ground truth input: juice-ground-truth.json (this directory), frozen
 * contract shape from PARITY-PROTOCOL section 4.1. Each item also carries the
 * scorer projection (target / expectedCategory / expectedSeverityLevel /
 * verification) so this adapter is a thin, auditable projection:
 *
 *   toScorerGroundTruth(gt, opts)
 *     - default: planted items with excludeFromPrimary=false only (primary
 *       series). Excluded items are counted and reported, never silently
 *       dropped and never scored (a4 section 3.5).
 *     - { includeNegatives: true }: also admit negative controls, for use
 *       only after live verification flips them out of excluded state.
 *     - throws on malformed items instead of guessing fields.
 *
 * Prediction extraction (PARITY-PROTOCOL section 5; candidates are never
 * upgraded, prose is never re-parsed):
 *
 *   findingsToPredictions(findings)
 *     Input: normalized poc findings (poc/src/normalize/common.mjs makeFinding
 *     shape: { category, target, severity(word), confidence(JP label or EN) }).
 *     - confidence 確認済み/confirmed -> "confirmed"; 推定/candidate/estimated
 *       -> "candidate"; 未確認/unverified -> dropped (unconfirmed is not a
 *       prediction; it stays visible only through ground-truth FN breakdown).
 *     - severity info -> dropped on the finding surface (inventory only;
 *       scored solely on the detection surface, which this adapter does not
 *       emit). Unknown severity words are dropped, never coerced.
 *     - target normalized with the same scopeOf rule as normalize/common.mjs
 *       (origin dropped, path plus #/ SPA route kept, query dropped).
 *
 *   checksToPredictions(checks)
 *     Input: web-check rows ({ id, status, evidenceLevel? , target? }).
 *     - status missing/review with evidenceLevel not "unknown" -> prediction;
 *       evidenceLevel "inferred" downgrades to candidate (a4 section 3.2).
 *     - status observed / not-applicable / unconfirmed (incl. unknown status
 *       strings per normalizeWebStatus) -> no prediction.
 *     - category via frozen CHECK_TO_CATEGORY table below (check id space and
 *       finding category space are different vocabularies; the table is the
 *       only bridge and changing it requires a ground-truth version bump).
 *
 * Usage:
 *   node juice-adapter.mjs --validate     parse GT, check counts/uniqueness
 *   node juice-adapter.mjs --self-test    validate + DEMO scoring round-trip
 *                                         (synthetic predictions; NOT a
 *                                         measurement of any real target)
 * Exit codes: 0 ok, 1 validation/score failure, 2 usage/io error.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { computeBenchmarkMetrics } from '../../src/web-bench-metrics.mjs';
const HERE = dirname(fileURLToPath(import.meta.url));
const GT_PATH = join(HERE, 'juice-ground-truth.json');
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function isSeverityLevel(value) {
    return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 5;
}
function isGroundTruthItem(value) {
    if (!isRecord(value))
        return false;
    return typeof value['itemId'] === 'string'
        && (typeof value['challengeKey'] === 'string' || value['challengeKey'] === null)
        && typeof value['planted'] === 'boolean'
        && typeof value['excludeFromPrimary'] === 'boolean'
        && (typeof value['target'] === 'string' || value['target'] === null)
        && (typeof value['expectedCategory'] === 'string' || value['expectedCategory'] === null)
        && (typeof value['expectedSeverity'] === 'string' || value['expectedSeverity'] === null)
        && (value['expectedSeverityLevel'] === null || isSeverityLevel(value['expectedSeverityLevel']))
        && typeof value['verification'] === 'string'
        && typeof value['vulnType'] === 'string'
        && typeof value['passiveDetectability'] === 'string'
        && (typeof value['excludeReason'] === 'string' || value['excludeReason'] === null);
}
function groundTruthItemsOrEmpty(doc) {
    if (!isRecord(doc))
        return [];
    const items = doc['items'];
    return Array.isArray(items) ? items : [];
}
function groundTruthItemsOrThrow(doc) {
    if (!isRecord(doc)) {
        throw new TypeError('ground truth document is not an object');
    }
    const itemsValue = doc['items'];
    if (!Array.isArray(itemsValue)) {
        throw new TypeError('ground truth items is not an array');
    }
    const items = [];
    for (const item of itemsValue) {
        if (!isGroundTruthItem(item)) {
            throw new TypeError('ground truth item is malformed');
        }
        items.push(item);
    }
    return items;
}
/** severity word -> scorer level (SEVERITIES index + 1, web-bench-metrics.mts). */
const SEVERITY_LEVEL_LITERAL = {
    info: 1, low: 2, medium: 3, high: 4, critical: 5,
};
export const SEVERITY_LEVEL = Object.freeze(SEVERITY_LEVEL_LITERAL);
/** Frozen-table version: bump on every CHECK_TO_CATEGORY change (see below). */
export const CHECK_TO_CATEGORY_VERSION = 2;
/**
 * Web-check id -> normalized finding category (frozen; see GT header).
 * W3-121 made the wildcard `declared-cors` check a review/inferred
 * candidate (was observed-only), so it previously dropped unmapped here.
 * W3-140 adds 'declared-cors' -> 'header:cors': ground-truth item
 * JS-CORS-001 expects category header:cors. The mapping does not upgrade
 * confidence: evidenceLevel inferred still scores as candidate tier only,
 * never as a confirmed TP-main.
 *
 * Table v2 (PRODPATH-GAP §6 B4): 'mixed-content', 'mixed-content-extra'
 * and 'sri-coverage' now map to same-named categories instead of
 * dropping as droppedUnmapped, so these production reviews surface as
 * scored predictions. No juice-v1-draft ground-truth item expects
 * these categories yet, so on Juice targets they score as unmatched
 * predictions until a ground-truth version adds items (or explicitly
 * excludes them) — visible FP, never silently dropped. Definitions
 * differ per surface: this adapter predicts on production status
 * review alone (sri-coverage review covers missing AND invalid /
 * unmatchable / no-cors tallies), while run-loopback.mjs freezes
 * SRI_MISSING to metrics.missing>0. 'frame-options' stays unmapped on
 * purpose: the production row is observed-only (scoreable:false, no
 * missing/review verdict), so mapping it now would let a future
 * status change score as header:frame before production asserts the
 * framing predicate (PRODPATH-GAP §3.2/§6 P5 product decision).
 */
export const CHECK_TO_CATEGORY = Object.freeze({
    csp: 'header:csp',
    hsts: 'header:hsts',
    nosniff: 'header:nosniff',
    referrer: 'header:referrer',
    'declared-cors': 'header:cors',
    'cookie-flags': 'cookie',
    'server-software': 'info-leak',
    'js-inventory': 'js-lib',
    'cve-correlation': 'outdated-component',
    'mixed-content': 'mixed-content',
    'mixed-content-extra': 'mixed-content-extra',
    'sri-coverage': 'sri-coverage',
});
/**
 * Default scorer severity by category for web-check predictions, which
 * carry no scorer severity of their own. Caller-supplied
 * severityByCategory overrides these entries. Values mirror the frozen
 * rescore map (header:csp/hsts/nosniff/referrer/cookie/js-lib/
 * outdated-component: 3, info-leak: 2) plus, per W3-140, header:cors: 3
 * matching ground-truth JS-CORS-001 expectedSeverity medium (level 3).
 * Note the production declared-cors row itself carries severity info
 * (wildcard without credentials) as a candidate-only finding; this
 * adapter deliberately does not read that word, same as every check row.
 * Table-v2 categories (mixed-content, mixed-content-extra,
 * sri-coverage) default to 3 by the same bench convention; no
 * juice-v1-draft item carries a severity for them yet.
 */
const DEFAULT_SEVERITY_BY_CATEGORY_LITERAL = {
    'header:csp': 3,
    'header:hsts': 3,
    'header:nosniff': 3,
    'header:referrer': 3,
    'header:cors': 3,
    cookie: 3,
    'info-leak': 2,
    'js-lib': 3,
    'outdated-component': 3,
    'mixed-content': 3,
    'mixed-content-extra': 3,
    'sri-coverage': 3,
};
export const DEFAULT_SEVERITY_BY_CATEGORY = Object.freeze(DEFAULT_SEVERITY_BY_CATEGORY_LITERAL);
/** poc confidence label/key -> scorer tier; null means "not a prediction". */
const CONFIDENCE_TIER_LITERAL = {
    '確認済み': 'confirmed', confirmed: 'confirmed',
    '推定': 'candidate', candidate: 'candidate', estimated: 'candidate',
    '未確認': null, unverified: null,
};
const CONFIDENCE_TIER = Object.freeze(CONFIDENCE_TIER_LITERAL);
function displayValue(value) {
    if (typeof value === 'string')
        return value;
    if (typeof value === 'number' || typeof value === 'bigint' || typeof value === 'boolean' || typeof value === 'symbol')
        return String(value);
    if (value === null)
        return 'null';
    if (value === undefined)
        return 'undefined';
    return '[object Object]';
}
function textValue(value) {
    return value === null || value === undefined ? '' : displayValue(value);
}
function isTruthyJson(value) {
    if (typeof value === 'boolean')
        return value;
    if (typeof value === 'string')
        return value !== '';
    if (typeof value === 'number')
        return value !== 0 && !Number.isNaN(value);
    return value !== null && value !== undefined;
}
/** Same target normalization as scopeOf in poc/src/normalize/common.mjs. */
export function scopeOf(target) {
    const rawTarget = (typeof target === 'string' && target !== '')
        || (typeof target === 'number' && target !== 0 && !Number.isNaN(target))
        || (typeof target === 'bigint' && target !== 0n)
        || target === true
        ? String(target)
        : '/';
    let url;
    try {
        url = new URL(rawTarget, 'http://localhost/');
    }
    catch {
        return typeof target === 'string' ? target : '/';
    }
    const route = url.hash.startsWith('#/') ? (url.hash.slice(1).split('?')[0] ?? '') : '';
    return `${url.pathname}${route !== '' ? `#${route}` : ''}`;
}
export function validateGroundTruth(doc) {
    const problems = [];
    if (!isRecord(doc))
        return ['ground truth is not an object'];
    if (doc['schemaVersion'] !== 1)
        problems.push(`schemaVersion=${String(doc['schemaVersion'])}, expected 1`);
    const itemsValue = doc['items'];
    const items = Array.isArray(itemsValue) ? itemsValue : [];
    if (!Array.isArray(itemsValue))
        problems.push('items is not an array');
    const ids = new Set();
    const challengeKeys = new Set();
    for (const item of items) {
        const itemRecord = isRecord(item) ? item : {};
        const itemId = itemRecord['itemId'];
        if (ids.has(itemId))
            problems.push(`duplicate itemId ${String(itemId)}`);
        ids.add(itemId);
        const challengeKey = itemRecord['challengeKey'];
        if (challengeKey !== null && challengeKey !== undefined) {
            if (challengeKeys.has(challengeKey))
                problems.push(`duplicate challengeKey ${displayValue(challengeKey)}`);
            challengeKeys.add(challengeKey);
        }
        const planted = itemRecord['planted'];
        const excludeFromPrimary = itemRecord['excludeFromPrimary'];
        if (isTruthyJson(planted) && !isTruthyJson(excludeFromPrimary)) {
            if (!isTruthyJson(itemRecord['target']))
                problems.push(`${String(itemId)}: primary positive without target`);
            if (!Object.hasOwn(SEVERITY_LEVEL, String(itemRecord['expectedSeverity']))) {
                problems.push(`${String(itemId)}: primary positive without known expectedSeverity`);
            }
            if (itemRecord['expectedCategory'] === null)
                problems.push(`${String(itemId)}: primary positive with null expectedCategory`);
        }
        if (!isTruthyJson(planted) && itemRecord['expectedCategory'] !== null) {
            problems.push(`${String(itemId)}: negative item with non-null expectedCategory`);
        }
        if (isTruthyJson(excludeFromPrimary) && !isTruthyJson(itemRecord['excludeReason'])) {
            problems.push(`${String(itemId)}: excludeFromPrimary without excludeReason`);
        }
    }
    if (challengeKeys.size !== 118)
        problems.push(`challenge items=${String(challengeKeys.size)}, expected 118`);
    return problems;
}
export function summarizeGroundTruth(doc) {
    const byDetectability = {};
    let primaryPositives = 0;
    let excluded = 0;
    const items = groundTruthItemsOrEmpty(doc);
    for (const item of items) {
        const record = isRecord(item) ? item : {};
        const key = String(record['passiveDetectability']);
        byDetectability[key] = (byDetectability[key] ?? 0) + 1;
        if (isTruthyJson(record['planted']) && !isTruthyJson(record['excludeFromPrimary']))
            primaryPositives += 1;
        if (isTruthyJson(record['excludeFromPrimary']))
            excluded += 1;
    }
    return { totalItems: items.length, byDetectability, primaryPositives, excluded };
}
/**
 * Project frozen ground truth to scorer input. Excluded items leave the
 * primary denominator and are reported in `excludedItems` (never deleted).
 */
export function toScorerGroundTruth(doc, { includeNegatives = false } = {}) {
    const primary = [];
    const excludedItems = [];
    const items = groundTruthItemsOrThrow(doc);
    for (const item of items) {
        const admit = !item.excludeFromPrimary
            || (includeNegatives && !item.planted);
        if (admit) {
            const target = item.target;
            if (target === null) {
                throw new TypeError(`ground truth item ${item.itemId} has no target`);
            }
            primary.push({
                itemId: item.itemId,
                target,
                expectedCategory: item.expectedCategory,
                expectedSeverity: item.expectedSeverityLevel,
                ...(item.verification === 'unconfirmed' ? { verification: 'unconfirmed' } : {}),
            });
        }
        else {
            excludedItems.push({
                itemId: item.itemId, challengeKey: item.challengeKey ?? null,
                vulnType: item.vulnType, passiveDetectability: item.passiveDetectability,
                excludeReason: item.excludeReason,
            });
        }
    }
    return { groundTruth: primary, excludedItems };
}
/** Normalized poc findings -> scorer predictions (finding surface). */
export function findingsToPredictions(findings) {
    const predictions = [];
    const stats = { droppedUnconfirmed: 0, droppedInfo: 0, droppedUnknownSeverity: 0 };
    (findings ?? []).forEach((finding, index) => {
        const record = isRecord(finding) ? finding : undefined;
        const tier = CONFIDENCE_TIER[textValue(record?.['confidence']).trim()];
        if (tier === undefined || tier === null) {
            stats.droppedUnconfirmed += 1;
            return;
        }
        const level = SEVERITY_LEVEL[textValue(record?.['severity']).trim().toLowerCase()];
        if (level === undefined) {
            stats.droppedUnknownSeverity += 1;
            return;
        }
        if (level === SEVERITY_LEVEL['info']) {
            stats.droppedInfo += 1;
            return;
        }
        const rawId = record?.['id'];
        const categoryValue = record?.['category'];
        predictions.push({
            itemId: typeof rawId === 'string' ? rawId : `pred-finding-${String(index)}`,
            target: scopeOf(record?.['target']),
            category: categoryValue === null || categoryValue === undefined ? 'web-other' : displayValue(categoryValue),
            confidence: tier,
            severity: level,
        });
    });
    return { predictions, stats };
}
/** Web-check rows -> scorer predictions (web-check surface). */
export function checksToPredictions(checks) {
    const pending = [];
    const stats = { droppedUnconfirmed: 0, droppedNegative: 0, droppedUnmapped: 0 };
    (checks ?? []).forEach((check, index) => {
        const record = isRecord(check) ? check : undefined;
        const status = textValue(record?.['status']).trim();
        if (status !== 'missing' && status !== 'review') {
            if (status === 'observed' || status === 'not-applicable')
                stats.droppedNegative += 1;
            else
                stats.droppedUnconfirmed += 1;
            return;
        }
        const evidence = textValue(record?.['evidenceLevel']).trim().toLowerCase();
        if (evidence === 'unknown') {
            stats.droppedUnconfirmed += 1;
            return;
        }
        const category = CHECK_TO_CATEGORY[textValue(record?.['id']).trim()];
        if (category === undefined) {
            stats.droppedUnmapped += 1;
            return;
        }
        const rawId = record?.['id'];
        pending.push({
            itemId: typeof rawId === 'string' ? rawId : `pred-check-${String(index)}`,
            target: scopeOf(record?.['target'] ?? '/'),
            category,
            confidence: evidence === 'inferred' ? 'candidate' : 'confirmed',
            // Web-check rows carry no scorer severity; the GT severity for header
            // checks is medium(3) in juice-v1-draft. scoreRun() fills it from
            // severityByCategory, defaulting to DEFAULT_SEVERITY_BY_CATEGORY.
            severity: record?.['severityLevel'] ?? null,
        });
    });
    return {
        predictions: pending.filter((p) => isSeverityLevel(p.severity)),
        pendingSeverity: pending.filter((p) => !isSeverityLevel(p.severity)),
        stats,
    };
}
/**
 * Score one run: project GT, convert predictions, call the scorer.
 * `severityByCategory` supplies scorer levels for web-check predictions
 * (checks have no severity of their own); findings already carry severity.
 * Entries missing from the caller map fall back to
 * DEFAULT_SEVERITY_BY_CATEGORY (which carries header:cors: 3 per W3-140).
 */
export function scoreRun(doc, { findings = [], checks = [], severityByCategory = {} } = {}) {
    const { groundTruth, excludedItems } = toScorerGroundTruth(doc);
    const fromFindings = findingsToPredictions(findings);
    const fromChecks = checksToPredictions(checks);
    const effectiveSeverityByCategory = { ...DEFAULT_SEVERITY_BY_CATEGORY, ...severityByCategory };
    const checkPredictions = [];
    for (const p of [...fromChecks.predictions, ...fromChecks.pendingSeverity]) {
        const severity = effectiveSeverityByCategory[p.category] ?? p.severity;
        if (!isSeverityLevel(severity))
            continue;
        checkPredictions.push({
            itemId: p.itemId,
            target: p.target,
            category: p.category,
            confidence: p.confidence,
            severity,
        });
    }
    const predictions = [...fromFindings.predictions, ...checkPredictions];
    const metrics = computeBenchmarkMetrics(groundTruth, predictions);
    return { metrics, excludedCount: excludedItems.length, conversion: { findings: fromFindings.stats, checks: fromChecks.stats } };
}
export function loadGroundTruth(path = GT_PATH) {
    return JSON.parse(readFileSync(path, 'utf8'));
}
function main(argv) {
    const mode = argv[2];
    if (mode !== '--validate' && mode !== '--self-test') {
        console.error('usage: node juice-adapter.mjs --validate | --self-test');
        return 2;
    }
    let doc;
    try {
        doc = loadGroundTruth();
    }
    catch (error) {
        const message = isRecord(error) ? error['message'] : undefined;
        console.error(`cannot read ground truth: ${String(message)}`);
        return 2;
    }
    const problems = validateGroundTruth(doc);
    const summary = summarizeGroundTruth(doc);
    const groundTruthVersion = isRecord(doc) ? doc['groundTruthVersion'] : undefined;
    console.log(JSON.stringify({ groundTruthVersion, ...summary }, null, 2));
    if (problems.length > 0) {
        console.error(`validation problems (${String(problems.length)}):`);
        for (const p of problems.slice(0, 20))
            console.error(`  - ${p}`);
        return 1;
    }
    console.log('validation: OK (118 unique challenge keys, shape checks pass)');
    if (mode === '--validate')
        return 0;
    // DEMO ONLY: synthetic predictions exercising confirmed/candidate paths.
    // These numbers prove adapter+scorer wiring. They measure nothing.
    const demoFindings = [
        { id: 'demo-cors', category: 'header:cors', target: 'http://127.0.0.1:3000/', severity: 'medium', confidence: '確認済み' },
        { id: 'demo-creds', category: 'info-leak', target: 'http://127.0.0.1:3000/', severity: 'high', confidence: '推定' },
        { id: 'demo-info', category: 'info-leak', target: '/', severity: 'info', confidence: '確認済み' },
        { id: 'demo-unverified', category: 'header:cors', target: '/', severity: 'medium', confidence: '未確認' },
    ];
    const demoChecks = [
        { id: 'csp', status: 'missing', evidenceLevel: 'direct', target: '/' },
        { id: 'nosniff', status: 'observed', target: '/' },
    ];
    const { metrics, excludedCount, conversion } = scoreRun(doc, {
        findings: demoFindings, checks: demoChecks,
        severityByCategory: { 'header:csp': 3 },
    });
    console.log('--- DEMO scoring round-trip (synthetic predictions, not a measurement) ---');
    console.log(JSON.stringify({ metrics, excludedCount, conversion }, null, 2));
    const ok = metrics.counts.tpMain === 2 && metrics.counts.candidateExactMatches === 1
        && metrics.counts.positiveTotal === summary.primaryPositives;
    console.log(ok ? 'self-test: OK' : 'self-test: FAILED');
    return ok ? 0 : 1;
}
if (import.meta.url === `file://${process.argv[1] ?? ''}`) {
    process.exitCode = main(process.argv);
}
