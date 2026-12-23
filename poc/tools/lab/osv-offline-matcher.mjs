// OSV offline matcher for verification (lab) environments only.
//
// This module is a pure, offline matcher. It performs no network access,
// no filesystem access, and has no imports. Callers in a verification
// environment supply already-parsed structures:
//   - dependencies:   [{ name, version, ecosystem }]
//   - vulnerabilities:[{ id, aliases, affected: [...] }]  (OSV-shaped records)
// It must not be bundled or used in production: OSV online query APIs would
// transmit dependency information externally, so they are intentionally
// not used here. Only pre-placed local OSV exports are matched.
//
// Range support is deliberately narrow. Only simple inequalities
// (<, <=, >=) and the OSV events that translate to them
// (introduced / fixed / last_affected) are decidable. Anything more
// complex returns "undetermined" and is never treated as safe.
const SIMPLE_OPERATORS = new Set(["<", "<=", ">="]);
const ECOSYSTEM_ALIASES = new Map([
    ["pip", "pypi"],
    ["golang", "go"],
]);
function isNonEmptyString(value) {
    return typeof value === "string" && value.trim() !== "";
}
function isSimpleOperator(value) {
    return typeof value === "string" && SIMPLE_OPERATORS.has(value);
}
function isRecord(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
function isNonNullObject(value) {
    return typeof value === "object" && value !== null;
}
function isUnknownArray(value) {
    return Array.isArray(value);
}
function toSign(value) {
    if (value > 0)
        return 1;
    if (value < 0)
        return -1;
    return 0;
}
/**
 * Parse a dotted-numeric version with an optional leading "v" and an
 * optional "-prerelease" suffix. Build metadata ("+...") is ignored.
 * Returns null for anything else (callers treat that as undetermined).
 */
export function parseVersion(version) {
    if (typeof version !== "string")
        return null;
    const trimmed = version.trim();
    if (trimmed === "")
        return null;
    const withoutBuild = trimmed.split("+")[0] ?? "";
    const stripped = /^v(?=\d)/.test(withoutBuild)
        ? withoutBuild.slice(1)
        : withoutBuild;
    const [corePart, prereleasePart] = stripped.split("-", 2);
    if (corePart === undefined || corePart === "")
        return null;
    const core = corePart.split(".");
    for (const segment of core) {
        if (!/^\d+$/.test(segment))
            return null;
    }
    let prerelease = null;
    if (prereleasePart !== undefined) {
        if (prereleasePart === "")
            return null;
        prerelease = prereleasePart.split(".");
        for (const segment of prerelease) {
            if (!/^[0-9A-Za-z-]+$/.test(segment))
                return null;
        }
    }
    return {
        core: core.map((segment) => Number.parseInt(segment, 10)),
        prerelease,
        raw: trimmed,
    };
}
/**
 * Compare two dotted-numeric versions.
 * Returns -1, 0, 1, or null when either version is unparseable.
 */
export function compareVersions(left, right) {
    const a = parseVersion(left);
    const b = parseVersion(right);
    if (a === null || b === null)
        return null;
    const length = Math.max(a.core.length, b.core.length);
    for (let index = 0; index < length; index += 1) {
        const av = a.core[index] ?? 0;
        const bv = b.core[index] ?? 0;
        if (av !== bv)
            return toSign(av - bv);
    }
    if (a.prerelease === null && b.prerelease === null)
        return 0;
    if (a.prerelease === null)
        return 1;
    if (b.prerelease === null)
        return -1;
    const preLength = Math.max(a.prerelease.length, b.prerelease.length);
    for (let index = 0; index < preLength; index += 1) {
        const av = a.prerelease[index];
        const bv = b.prerelease[index];
        if (av === undefined)
            return -1;
        if (bv === undefined)
            return 1;
        if (av === bv)
            continue;
        const aNumeric = /^\d+$/.test(av);
        const bNumeric = /^\d+$/.test(bv);
        if (aNumeric && bNumeric)
            return toSign(Number(av) - Number(bv));
        if (aNumeric)
            return -1;
        if (bNumeric)
            return 1;
        return av < bv ? -1 : 1;
    }
    return 0;
}
export function normalizeEcosystem(ecosystem) {
    if (!isNonEmptyString(ecosystem))
        return null;
    const lowered = ecosystem.trim().toLowerCase();
    return ECOSYSTEM_ALIASES.get(lowered) ?? lowered;
}
export function normalizePackageName(name, ecosystem) {
    if (!isNonEmptyString(name))
        return null;
    const lowered = name.trim().toLowerCase();
    if (normalizeEcosystem(ecosystem) === "pypi") {
        return lowered.replace(/[-_.]+/g, "-");
    }
    return lowered;
}
function undetermined(rangeBasis, reason) {
    return { status: "undetermined", rangeBasis, reason };
}
function constraintsResult(version, constraints, rangeBasis) {
    const versionText = typeof version === "string" ? version : String(version);
    for (const constraint of constraints) {
        const comparison = compareVersions(version, constraint.version);
        if (comparison === null) {
            return undetermined(rangeBasis, `cannot compare version ${JSON.stringify(version)} with ${constraint.operator}${constraint.version}`);
        }
        const satisfied = (constraint.operator === "<" && comparison < 0) ||
            (constraint.operator === "<=" && comparison <= 0) ||
            (constraint.operator === ">=" && comparison >= 0);
        if (!satisfied) {
            return {
                status: "not_affected",
                rangeBasis,
                reason: `version ${versionText} does not satisfy ${rangeBasis}`,
            };
        }
    }
    return {
        status: "affected",
        rangeBasis,
        reason: `version ${versionText} satisfies ${rangeBasis}`,
    };
}
/**
 * Parse a range expression made only of simple inequalities, for example
 * "<4.17.21", ">=1.0.0 <2.0.0", or ">=1.0.0, <=2.0.0".
 * Any other operator or construct (>, =, ^, ~, ||, wildcards, ...)
 * makes the whole expression unsupported ({ ok: false }).
 */
export function parseSimpleRange(expression) {
    if (typeof expression !== "string" || expression.trim() === "") {
        return { ok: false, reason: "range expression is empty or not a string", constraints: [] };
    }
    const pattern = /(<=|>=|<)\s*(v?\d+(?:\.\d+)*(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)/g;
    const constraints = [];
    let match = pattern.exec(expression);
    while (match !== null) {
        const operator = match[1];
        const constraintVersion = match[2];
        if (isSimpleOperator(operator) && constraintVersion !== undefined) {
            constraints.push({ operator, version: constraintVersion });
        }
        match = pattern.exec(expression);
    }
    const remainder = expression
        .replace(/(<=|>=|<)\s*(v?\d+(?:\.\d+)*(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)/g, "")
        .replace(/[\s,&]/g, "");
    if (constraints.length === 0 || remainder !== "") {
        return {
            ok: false,
            reason: `unsupported range expression: ${expression.trim()}`,
            constraints: [],
        };
    }
    return { ok: true, reason: null, constraints };
}
export function evaluateSimpleRange(version, expression) {
    const rangeBasis = isNonEmptyString(expression) ? expression.trim() : "(unsupported range)";
    if (parseVersion(version) === null) {
        return undetermined(rangeBasis, `unparseable dependency version: ${JSON.stringify(version)}`);
    }
    const parsed = parseSimpleRange(expression);
    if (!parsed.ok) {
        return undetermined(rangeBasis, parsed.reason);
    }
    return constraintsResult(version, parsed.constraints, rangeBasis);
}
/**
 * Evaluate OSV range events. Supported translations only:
 *   introduced (not "0") -> >= introduced
 *   introduced "0"       -> no lower bound
 *   fixed                -> < fixed
 *   last_affected        -> <= last_affected
 * "limit" and unknown event keys are undetermined.
 */
export function evaluateOsvEvents(version, events) {
    if (!isUnknownArray(events) || events.length === 0) {
        return undetermined("(empty events)", "range events are empty or not an array");
    }
    if (parseVersion(version) === null) {
        return undetermined("(unparseable version)", `unparseable dependency version: ${JSON.stringify(version)}`);
    }
    const constraints = [];
    const parts = [];
    for (const event of events) {
        if (!isRecord(event)) {
            return undetermined("(invalid event)", "range event is not an object");
        }
        const entries = Object.entries(event);
        if (entries.length !== 1) {
            return undetermined("(invalid event)", "range event must have exactly one key");
        }
        const firstEntry = entries[0];
        if (firstEntry === undefined) {
            return undetermined("(invalid event)", "range event must have exactly one key");
        }
        const [key, value] = firstEntry;
        if (key === "introduced") {
            if (value === "0") {
                parts.push("introduced>=0");
                continue;
            }
            if (typeof value !== "string" || parseVersion(value) === null) {
                return undetermined("(invalid event)", `invalid introduced version: ${JSON.stringify(value)}`);
            }
            constraints.push({ operator: ">=", version: value });
            parts.push(`introduced>=${value}`);
        }
        else if (key === "fixed") {
            if (typeof value !== "string" || parseVersion(value) === null) {
                return undetermined("(invalid event)", `invalid fixed version: ${JSON.stringify(value)}`);
            }
            constraints.push({ operator: "<", version: value });
            parts.push(`fixed<${value}`);
        }
        else if (key === "last_affected") {
            if (typeof value !== "string" || parseVersion(value) === null) {
                return undetermined("(invalid event)", `invalid last_affected version: ${JSON.stringify(value)}`);
            }
            constraints.push({ operator: "<=", version: value });
            parts.push(`last_affected<=${value}`);
        }
        else if (key === "limit") {
            return undetermined(parts.length > 0 ? `events: ${parts.join(", ")}, limit` : "(limit event)", "OSV limit events are not supported");
        }
        else {
            return undetermined("(unknown event)", `unsupported OSV event key: ${key}`);
        }
    }
    const rangeBasis = `events: ${parts.join(", ")}`;
    return constraintsResult(version, constraints, rangeBasis);
}
/**
 * Evaluate one range value, which may be:
 *   - a simple inequality string ("<2.0.0")
 *   - an OSV range object ({ type, events })
 *   - { expression: "<2.0.0" } or { range: "<2.0.0" }
 *   - { constraints: [{ operator, version }] } with only <, <=, >=
 * Anything else, including GIT ranges, is undetermined.
 */
export function evaluateRangeValue(version, rangeValue) {
    if (typeof rangeValue === "string") {
        return evaluateSimpleRange(version, rangeValue);
    }
    if (!isRecord(rangeValue)) {
        return undetermined("(unsupported range)", "range value is not a string or object");
    }
    const typeValue = rangeValue["type"];
    const type = isNonEmptyString(typeValue) ? typeValue.trim().toUpperCase() : null;
    if (type !== null && type !== "ECOSYSTEM" && type !== "SEMVER") {
        return undetermined(`range type: ${type}`, `unsupported OSV range type: ${type}`);
    }
    const eventsValue = rangeValue["events"];
    if (isUnknownArray(eventsValue)) {
        return evaluateOsvEvents(version, eventsValue);
    }
    const expressionValue = rangeValue["expression"];
    if (isNonEmptyString(expressionValue)) {
        return evaluateSimpleRange(version, expressionValue);
    }
    const rangeStringValue = rangeValue["range"];
    if (typeof rangeStringValue === "string") {
        return evaluateSimpleRange(version, rangeStringValue);
    }
    const constraintsValue = rangeValue["constraints"];
    if (isUnknownArray(constraintsValue)) {
        const constraints = [];
        for (const constraint of constraintsValue) {
            const constraintRecord = isRecord(constraint) ? constraint : null;
            const operatorValue = constraintRecord?.["operator"];
            const constraintVersionValue = constraintRecord?.["version"];
            if (constraintRecord === null ||
                !isSimpleOperator(operatorValue) ||
                typeof constraintVersionValue !== "string" ||
                parseVersion(constraintVersionValue) === null) {
                return undetermined("(unsupported constraint)", `unsupported constraint: ${JSON.stringify(constraint)}`);
            }
            constraints.push({ operator: operatorValue, version: constraintVersionValue });
        }
        if (constraints.length === 0) {
            return undetermined("(empty constraints)", "range constraints are empty");
        }
        const rangeBasis = constraints.map((c) => `${c.operator}${c.version}`).join(" ");
        return constraintsResult(version, constraints, rangeBasis);
    }
    return undetermined("(unsupported range)", "range object has no supported events, expression, or constraints");
}
function evaluateVersionsList(version, versions) {
    const rangeBasis = `versions: ${versions.join(", ")}`;
    if (parseVersion(version) === null) {
        return undetermined(rangeBasis, `unparseable dependency version: ${JSON.stringify(version)}`);
    }
    const versionText = typeof version === "string" ? version : String(version);
    const hit = versions.some((candidate) => compareVersions(version, candidate) === 0);
    return hit
        ? {
            status: "affected",
            rangeBasis,
            reason: `version ${versionText} is listed in affected versions`,
        }
        : {
            status: "not_affected",
            rangeBasis,
            reason: `version ${versionText} is not listed in affected versions`,
        };
}
/**
 * Evaluate one OSV "affected" entry against one dependency.
 * Package name/ecosystem matching is the caller's concern in
 * matchDependencies; this function judges only versions/ranges.
 * Multiple ranges (and an explicit versions list) are a union:
 * any "affected" wins, otherwise any "undetermined" wins,
 * otherwise the dependency is not affected by this entry.
 */
export function evaluateAffectedEntry(dependency, affectedEntry) {
    const version = isNonNullObject(dependency) ? dependency["version"] : undefined;
    const results = [];
    if (!isNonNullObject(affectedEntry)) {
        return undetermined("(invalid affected entry)", "affected entry is not an object");
    }
    const versionsValue = affectedEntry["versions"];
    if (isUnknownArray(versionsValue) && versionsValue.length > 0) {
        results.push(evaluateVersionsList(version, versionsValue));
    }
    const rangeValues = [];
    const rangeValue = affectedEntry["range"];
    if (typeof rangeValue === "string" || isNonNullObject(rangeValue)) {
        rangeValues.push(rangeValue);
    }
    const expressionValue = affectedEntry["expression"];
    if (isNonEmptyString(expressionValue)) {
        rangeValues.push(expressionValue);
    }
    const rangesValue = affectedEntry["ranges"];
    if (isUnknownArray(rangesValue)) {
        rangeValues.push(...rangesValue);
    }
    for (const item of rangeValues) {
        results.push(evaluateRangeValue(version, item));
    }
    if (results.length === 0) {
        return undetermined("(no range)", "affected entry has neither versions nor ranges");
    }
    const affected = results.find((result) => result.status === "affected");
    if (affected !== undefined)
        return affected;
    const pending = results.find((result) => result.status === "undetermined");
    if (pending !== undefined)
        return pending;
    const fallback = results[0];
    if (fallback !== undefined)
        return fallback;
    return undetermined("(no range)", "affected entry has neither versions nor ranges");
}
function vulnerabilityIdOf(record) {
    const rec = isNonNullObject(record) ? record : null;
    const idValue = rec?.["id"];
    if (isNonEmptyString(idValue))
        return idValue.trim();
    const aliasesValue = rec?.["aliases"];
    const aliases = isUnknownArray(aliasesValue) ? aliasesValue : [];
    const firstAlias = aliases.find((alias) => isNonEmptyString(alias));
    return firstAlias !== undefined ? firstAlias.trim() : "(missing-id)";
}
function aliasesOf(record) {
    const rec = isNonNullObject(record) ? record : null;
    const aliasesValue = rec?.["aliases"];
    if (!isUnknownArray(aliasesValue))
        return [];
    return aliasesValue
        .filter((alias) => isNonEmptyString(alias))
        .map((alias) => alias.trim());
}
function packageOf(affectedEntry) {
    const entry = isNonNullObject(affectedEntry) ? affectedEntry : null;
    const pkgValue = entry?.["package"];
    if (isNonNullObject(pkgValue)) {
        return {
            name: pkgValue["name"],
            ecosystem: pkgValue["ecosystem"] ?? null,
        };
    }
    return {
        name: entry?.["name"],
        ecosystem: entry?.["ecosystem"] ?? null,
    };
}
/**
 * Match dependencies against OSV-shaped vulnerability records, offline.
 *
 * dependencies:    [{ name, version, ecosystem }]
 * vulnerabilities: [{ id, aliases, affected: [{ package: { name, ecosystem },
 *                    ranges, versions }] }]
 *   Simplified affected entries ({ name, ecosystem, range }) are also
 *   accepted so lab fixtures stay short.
 *
 * Returns {
 *   candidates:  affected + undetermined entries, in input order,
 *   matches:     candidates with status "affected",
 *   undetermined:candidates with status "undetermined",
 *   summary:     { dependencies, vulnerabilities, affected, undetermined },
 * }
 * Each candidate carries vulnerabilityId, aliases, dependency, package,
 * status, rangeBasis (the range evidence), and reason.
 *
 * Name matching is case-insensitive (PyPI names are normalized per
 * PEP 503). If both ecosystems are known and differ, the entry does not
 * match. If either ecosystem is unknown but names match, the candidate
 * is undetermined rather than silently dropped. Undetermined never
 * means safe. Inputs are not mutated.
 */
export function matchDependencies(dependencies, vulnerabilities) {
    if (!isUnknownArray(dependencies)) {
        throw new TypeError("dependencies must be an array");
    }
    if (!isUnknownArray(vulnerabilities)) {
        throw new TypeError("vulnerabilities must be an array");
    }
    const candidates = [];
    for (const dependency of dependencies) {
        if (!isNonNullObject(dependency))
            continue;
        const dependencyName = normalizePackageName(dependency["name"], dependency["ecosystem"]);
        if (dependencyName === null)
            continue;
        const dependencyEcosystem = normalizeEcosystem(dependency["ecosystem"]);
        for (const record of vulnerabilities) {
            if (!isNonNullObject(record))
                continue;
            const affectedValue = record["affected"];
            const affectedList = isUnknownArray(affectedValue) ? affectedValue : [];
            for (const affectedEntry of affectedList) {
                const pkg = packageOf(affectedEntry);
                const packageName = normalizePackageName(pkg.name, pkg.ecosystem);
                if (packageName === null || packageName !== dependencyName)
                    continue;
                const base = {
                    vulnerabilityId: vulnerabilityIdOf(record),
                    aliases: aliasesOf(record),
                    dependency: {
                        name: dependency["name"],
                        version: dependency["version"] ?? null,
                        ecosystem: dependency["ecosystem"] ?? null,
                    },
                    package: { name: pkg.name, ecosystem: pkg.ecosystem },
                };
                const packageEcosystem = normalizeEcosystem(pkg.ecosystem);
                if (dependencyEcosystem !== null && packageEcosystem !== null) {
                    if (packageEcosystem !== dependencyEcosystem)
                        continue;
                }
                else {
                    candidates.push({
                        ...base,
                        status: "undetermined",
                        rangeBasis: "(ecosystem not confirmed)",
                        reason: "package names match but ecosystem is unknown on one side, so the match cannot be confirmed",
                    });
                    continue;
                }
                const verdict = evaluateAffectedEntry(dependency, affectedEntry);
                if (verdict.status === "not_affected")
                    continue;
                candidates.push({
                    ...base,
                    status: verdict.status,
                    rangeBasis: verdict.rangeBasis,
                    reason: verdict.reason,
                });
            }
        }
    }
    const matches = candidates.filter((candidate) => candidate.status === "affected");
    const pending = candidates.filter((candidate) => candidate.status === "undetermined");
    return {
        candidates,
        matches,
        undetermined: pending,
        summary: {
            dependencies: dependencies.length,
            vulnerabilities: vulnerabilities.length,
            affected: matches.length,
            undetermined: pending.length,
        },
    };
}
