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

/** Simple inequality operators supported by this matcher. */
export type SimpleOperator = "<" | "<=" | ">=";

/** One simple inequality constraint, for example "<4.17.21". */
export interface VersionConstraint {
  readonly operator: SimpleOperator;
  readonly version: string;
}

/** A parsed dotted-numeric version (see parseVersion). */
export interface ParsedVersion {
  readonly core: readonly number[];
  readonly prerelease: readonly string[] | null;
  readonly raw: string;
}

/** Outcome status of a range/version evaluation. */
export type VerdictStatus = "affected" | "not_affected" | "undetermined";

/** Evaluation verdict: the status plus the range evidence and reason. */
export interface RangeVerdict {
  readonly status: VerdictStatus;
  readonly rangeBasis: string;
  readonly reason: string;
}

/** Result of parseSimpleRange: constraints when ok, a reason when not. */
export type ParseSimpleRangeResult =
  | {
      readonly ok: true;
      readonly reason: null;
      readonly constraints: VersionConstraint[];
    }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly constraints: VersionConstraint[];
    };

/** Snapshot of a dependency as recorded on a match candidate. */
export interface DependencySnapshot {
  readonly name: unknown;
  readonly version: unknown;
  readonly ecosystem: unknown;
}

/** Snapshot of an affected entry's package as recorded on a candidate. */
export interface PackageSnapshot {
  readonly name: unknown;
  readonly ecosystem: unknown;
}

/** One affected or undetermined dependency/vulnerability pairing. */
export interface MatchCandidate {
  readonly vulnerabilityId: string;
  readonly aliases: readonly string[];
  readonly dependency: DependencySnapshot;
  readonly package: PackageSnapshot;
  readonly status: VerdictStatus;
  readonly rangeBasis: string;
  readonly reason: string;
}

/** Totals returned by matchDependencies. */
export interface MatchSummary {
  readonly dependencies: number;
  readonly vulnerabilities: number;
  readonly affected: number;
  readonly undetermined: number;
}

/** Result of matchDependencies. */
export interface MatchResult {
  readonly candidates: MatchCandidate[];
  readonly matches: MatchCandidate[];
  readonly undetermined: MatchCandidate[];
  readonly summary: MatchSummary;
}

const SIMPLE_OPERATORS: ReadonlySet<string> = new Set(["<", "<=", ">="]);

const ECOSYSTEM_ALIASES: ReadonlyMap<string, string> = new Map([
  ["pip", "pypi"],
  ["golang", "go"],
]);

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

function isSimpleOperator(value: unknown): value is SimpleOperator {
  return typeof value === "string" && SIMPLE_OPERATORS.has(value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonNullObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

function toSign(value: number): -1 | 0 | 1 {
  if (value > 0) return 1;
  if (value < 0) return -1;
  return 0;
}

/**
 * Parse a dotted-numeric version with an optional leading "v" and an
 * optional "-prerelease" suffix. Build metadata ("+...") is ignored.
 * Returns null for anything else (callers treat that as undetermined).
 */
export function parseVersion(version: unknown): ParsedVersion | null {
  if (typeof version !== "string") return null;
  const trimmed = version.trim();
  if (trimmed === "") return null;

  const withoutBuild: string = trimmed.split("+")[0] ?? "";
  const stripped = /^v(?=\d)/.test(withoutBuild)
    ? withoutBuild.slice(1)
    : withoutBuild;
  const [corePart, prereleasePart] = stripped.split("-", 2);
  if (corePart === undefined || corePart === "") return null;

  const core = corePart.split(".");
  for (const segment of core) {
    if (!/^\d+$/.test(segment)) return null;
  }

  let prerelease: string[] | null = null;
  if (prereleasePart !== undefined) {
    if (prereleasePart === "") return null;
    prerelease = prereleasePart.split(".");
    for (const segment of prerelease) {
      if (!/^[0-9A-Za-z-]+$/.test(segment)) return null;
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
export function compareVersions(left: unknown, right: unknown): -1 | 0 | 1 | null {
  const a = parseVersion(left);
  const b = parseVersion(right);
  if (a === null || b === null) return null;

  const length = Math.max(a.core.length, b.core.length);
  for (let index = 0; index < length; index += 1) {
    const av = a.core[index] ?? 0;
    const bv = b.core[index] ?? 0;
    if (av !== bv) return toSign(av - bv);
  }

  if (a.prerelease === null && b.prerelease === null) return 0;
  if (a.prerelease === null) return 1;
  if (b.prerelease === null) return -1;

  const preLength = Math.max(a.prerelease.length, b.prerelease.length);
  for (let index = 0; index < preLength; index += 1) {
    const av = a.prerelease[index];
    const bv = b.prerelease[index];
    if (av === undefined) return -1;
    if (bv === undefined) return 1;
    if (av === bv) continue;
    const aNumeric = /^\d+$/.test(av);
    const bNumeric = /^\d+$/.test(bv);
    if (aNumeric && bNumeric) return toSign(Number(av) - Number(bv));
    if (aNumeric) return -1;
    if (bNumeric) return 1;
    return av < bv ? -1 : 1;
  }
  return 0;
}

export function normalizeEcosystem(ecosystem: unknown): string | null {
  if (!isNonEmptyString(ecosystem)) return null;
  const lowered = ecosystem.trim().toLowerCase();
  return ECOSYSTEM_ALIASES.get(lowered) ?? lowered;
}

export function normalizePackageName(name: unknown, ecosystem: unknown): string | null {
  if (!isNonEmptyString(name)) return null;
  const lowered = name.trim().toLowerCase();
  if (normalizeEcosystem(ecosystem) === "pypi") {
    return lowered.replace(/[-_.]+/g, "-");
  }
  return lowered;
}

function undetermined(rangeBasis: string, reason: string): RangeVerdict {
  return { status: "undetermined", rangeBasis, reason };
}

function constraintsResult(
  version: unknown,
  constraints: readonly VersionConstraint[],
  rangeBasis: string,
): RangeVerdict {
  const versionText: string = typeof version === "string" ? version : String(version);
  for (const constraint of constraints) {
    const comparison = compareVersions(version, constraint.version);
    if (comparison === null) {
      return undetermined(
        rangeBasis,
        `cannot compare version ${JSON.stringify(version)} with ${constraint.operator}${constraint.version}`,
      );
    }
    const satisfied =
      (constraint.operator === "<" && comparison < 0) ||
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
export function parseSimpleRange(expression: unknown): ParseSimpleRangeResult {
  if (typeof expression !== "string" || expression.trim() === "") {
    return { ok: false, reason: "range expression is empty or not a string", constraints: [] };
  }
  const pattern = /(<=|>=|<)\s*(v?\d+(?:\.\d+)*(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)/g;
  const constraints: VersionConstraint[] = [];
  let match: RegExpExecArray | null = pattern.exec(expression);
  while (match !== null) {
    const operator: string | undefined = match[1];
    const constraintVersion: string | undefined = match[2];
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

export function evaluateSimpleRange(version: unknown, expression: unknown): RangeVerdict {
  const rangeBasis = isNonEmptyString(expression) ? expression.trim() : "(unsupported range)";
  if (parseVersion(version) === null) {
    return undetermined(
      rangeBasis,
      `unparseable dependency version: ${JSON.stringify(version)}`,
    );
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
export function evaluateOsvEvents(version: unknown, events: unknown): RangeVerdict {
  if (!isUnknownArray(events) || events.length === 0) {
    return undetermined("(empty events)", "range events are empty or not an array");
  }
  if (parseVersion(version) === null) {
    return undetermined(
      "(unparseable version)",
      `unparseable dependency version: ${JSON.stringify(version)}`,
    );
  }

  const constraints: VersionConstraint[] = [];
  const parts: string[] = [];
  for (const event of events) {
    if (!isRecord(event)) {
      return undetermined("(invalid event)", "range event is not an object");
    }
    const entries: [string, unknown][] = Object.entries(event);
    if (entries.length !== 1) {
      return undetermined(
        "(invalid event)",
        "range event must have exactly one key",
      );
    }
    const firstEntry: [string, unknown] | undefined = entries[0];
    if (firstEntry === undefined) {
      return undetermined(
        "(invalid event)",
        "range event must have exactly one key",
      );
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
    } else if (key === "fixed") {
      if (typeof value !== "string" || parseVersion(value) === null) {
        return undetermined("(invalid event)", `invalid fixed version: ${JSON.stringify(value)}`);
      }
      constraints.push({ operator: "<", version: value });
      parts.push(`fixed<${value}`);
    } else if (key === "last_affected") {
      if (typeof value !== "string" || parseVersion(value) === null) {
        return undetermined("(invalid event)", `invalid last_affected version: ${JSON.stringify(value)}`);
      }
      constraints.push({ operator: "<=", version: value });
      parts.push(`last_affected<=${value}`);
    } else if (key === "limit") {
      return undetermined(
        parts.length > 0 ? `events: ${parts.join(", ")}, limit` : "(limit event)",
        "OSV limit events are not supported",
      );
    } else {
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
export function evaluateRangeValue(version: unknown, rangeValue: unknown): RangeVerdict {
  if (typeof rangeValue === "string") {
    return evaluateSimpleRange(version, rangeValue);
  }
  if (!isRecord(rangeValue)) {
    return undetermined("(unsupported range)", "range value is not a string or object");
  }

  const typeValue: unknown = rangeValue["type"];
  const type = isNonEmptyString(typeValue) ? typeValue.trim().toUpperCase() : null;
  if (type !== null && type !== "ECOSYSTEM" && type !== "SEMVER") {
    return undetermined(`range type: ${type}`, `unsupported OSV range type: ${type}`);
  }

  const eventsValue: unknown = rangeValue["events"];
  if (isUnknownArray(eventsValue)) {
    return evaluateOsvEvents(version, eventsValue);
  }
  const expressionValue: unknown = rangeValue["expression"];
  if (isNonEmptyString(expressionValue)) {
    return evaluateSimpleRange(version, expressionValue);
  }
  const rangeStringValue: unknown = rangeValue["range"];
  if (typeof rangeStringValue === "string") {
    return evaluateSimpleRange(version, rangeStringValue);
  }
  const constraintsValue: unknown = rangeValue["constraints"];
  if (isUnknownArray(constraintsValue)) {
    const constraints: VersionConstraint[] = [];
    for (const constraint of constraintsValue) {
      const constraintRecord: Record<string, unknown> | null = isRecord(constraint) ? constraint : null;
      const operatorValue: unknown = constraintRecord?.["operator"];
      const constraintVersionValue: unknown = constraintRecord?.["version"];
      if (
        constraintRecord === null ||
        !isSimpleOperator(operatorValue) ||
        typeof constraintVersionValue !== "string" ||
        parseVersion(constraintVersionValue) === null
      ) {
        return undetermined(
          "(unsupported constraint)",
          `unsupported constraint: ${JSON.stringify(constraint)}`,
        );
      }
      constraints.push({ operator: operatorValue, version: constraintVersionValue });
    }
    if (constraints.length === 0) {
      return undetermined("(empty constraints)", "range constraints are empty");
    }
    const rangeBasis = constraints.map((c) => `${c.operator}${c.version}`).join(" ");
    return constraintsResult(version, constraints, rangeBasis);
  }
  return undetermined(
    "(unsupported range)",
    "range object has no supported events, expression, or constraints",
  );
}

function evaluateVersionsList(version: unknown, versions: readonly unknown[]): RangeVerdict {
  const rangeBasis = `versions: ${versions.join(", ")}`;
  if (parseVersion(version) === null) {
    return undetermined(
      rangeBasis,
      `unparseable dependency version: ${JSON.stringify(version)}`,
    );
  }
  const versionText: string = typeof version === "string" ? version : String(version);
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
export function evaluateAffectedEntry(dependency: unknown, affectedEntry: unknown): RangeVerdict {
  const version: unknown = isNonNullObject(dependency) ? dependency["version"] : undefined;
  const results: RangeVerdict[] = [];

  if (!isNonNullObject(affectedEntry)) {
    return undetermined("(invalid affected entry)", "affected entry is not an object");
  }

  const versionsValue: unknown = affectedEntry["versions"];
  if (isUnknownArray(versionsValue) && versionsValue.length > 0) {
    results.push(evaluateVersionsList(version, versionsValue));
  }

  const rangeValues: unknown[] = [];
  const rangeValue: unknown = affectedEntry["range"];
  if (typeof rangeValue === "string" || isNonNullObject(rangeValue)) {
    rangeValues.push(rangeValue);
  }
  const expressionValue: unknown = affectedEntry["expression"];
  if (isNonEmptyString(expressionValue)) {
    rangeValues.push(expressionValue);
  }
  const rangesValue: unknown = affectedEntry["ranges"];
  if (isUnknownArray(rangesValue)) {
    rangeValues.push(...rangesValue);
  }

  for (const item of rangeValues) {
    results.push(evaluateRangeValue(version, item));
  }

  if (results.length === 0) {
    return undetermined(
      "(no range)",
      "affected entry has neither versions nor ranges",
    );
  }
  const affected = results.find((result) => result.status === "affected");
  if (affected !== undefined) return affected;
  const pending = results.find((result) => result.status === "undetermined");
  if (pending !== undefined) return pending;
  const fallback: RangeVerdict | undefined = results[0];
  if (fallback !== undefined) return fallback;
  return undetermined(
    "(no range)",
    "affected entry has neither versions nor ranges",
  );
}

function vulnerabilityIdOf(record: unknown): string {
  const rec: Record<string, unknown> | null = isNonNullObject(record) ? record : null;
  const idValue: unknown = rec?.["id"];
  if (isNonEmptyString(idValue)) return idValue.trim();
  const aliasesValue: unknown = rec?.["aliases"];
  const aliases: readonly unknown[] = isUnknownArray(aliasesValue) ? aliasesValue : [];
  const firstAlias: string | undefined = aliases.find((alias) => isNonEmptyString(alias));
  return firstAlias !== undefined ? firstAlias.trim() : "(missing-id)";
}

function aliasesOf(record: unknown): string[] {
  const rec: Record<string, unknown> | null = isNonNullObject(record) ? record : null;
  const aliasesValue: unknown = rec?.["aliases"];
  if (!isUnknownArray(aliasesValue)) return [];
  return aliasesValue
    .filter((alias) => isNonEmptyString(alias))
    .map((alias) => alias.trim());
}

function packageOf(affectedEntry: unknown): PackageSnapshot {
  const entry: Record<string, unknown> | null = isNonNullObject(affectedEntry) ? affectedEntry : null;
  const pkgValue: unknown = entry?.["package"];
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
export function matchDependencies(dependencies: unknown, vulnerabilities: unknown): MatchResult {
  if (!isUnknownArray(dependencies)) {
    throw new TypeError("dependencies must be an array");
  }
  if (!isUnknownArray(vulnerabilities)) {
    throw new TypeError("vulnerabilities must be an array");
  }

  const candidates: MatchCandidate[] = [];

  for (const dependency of dependencies) {
    if (!isNonNullObject(dependency)) continue;
    const dependencyName = normalizePackageName(
      dependency["name"],
      dependency["ecosystem"],
    );
    if (dependencyName === null) continue;
    const dependencyEcosystem = normalizeEcosystem(dependency["ecosystem"]);

    for (const record of vulnerabilities) {
      if (!isNonNullObject(record)) continue;
      const affectedValue: unknown = record["affected"];
      const affectedList: readonly unknown[] = isUnknownArray(affectedValue) ? affectedValue : [];

      for (const affectedEntry of affectedList) {
        const pkg = packageOf(affectedEntry);
        const packageName = normalizePackageName(pkg.name, pkg.ecosystem);
        if (packageName === null || packageName !== dependencyName) continue;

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
          if (packageEcosystem !== dependencyEcosystem) continue;
        } else {
          candidates.push({
            ...base,
            status: "undetermined",
            rangeBasis: "(ecosystem not confirmed)",
            reason:
              "package names match but ecosystem is unknown on one side, so the match cannot be confirmed",
          });
          continue;
        }

        const verdict = evaluateAffectedEntry(dependency, affectedEntry);
        if (verdict.status === "not_affected") continue;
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
