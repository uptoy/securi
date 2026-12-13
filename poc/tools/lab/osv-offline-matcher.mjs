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

function toSign(value) {
  if (value > 0) return 1;
  if (value < 0) return -1;
  return 0;
}

/**
 * Parse a dotted-numeric version with an optional leading "v" and an
 * optional "-prerelease" suffix. Build metadata ("+...") is ignored.
 * Returns null for anything else (callers treat that as undetermined).
 */
export function parseVersion(version) {
  if (typeof version !== "string") return null;
  const trimmed = version.trim();
  if (trimmed === "") return null;

  const withoutBuild = trimmed.split("+")[0];
  const stripped = /^v(?=\d)/.test(withoutBuild)
    ? withoutBuild.slice(1)
    : withoutBuild;
  const [corePart, prereleasePart] = stripped.split("-", 2);
  if (corePart === "") return null;

  const core = corePart.split(".");
  for (const segment of core) {
    if (!/^\d+$/.test(segment)) return null;
  }

  let prerelease = null;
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
export function compareVersions(left, right) {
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

export function normalizeEcosystem(ecosystem) {
  if (!isNonEmptyString(ecosystem)) return null;
  const lowered = ecosystem.trim().toLowerCase();
  return ECOSYSTEM_ALIASES.get(lowered) ?? lowered;
}

export function normalizePackageName(name, ecosystem) {
  if (!isNonEmptyString(name)) return null;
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
        reason: `version ${version} does not satisfy ${rangeBasis}`,
      };
    }
  }
  return {
    status: "affected",
    rangeBasis,
    reason: `version ${version} satisfies ${rangeBasis}`,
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
    constraints.push({ operator: match[1], version: match[2] });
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
export function evaluateOsvEvents(version, events) {
  if (!Array.isArray(events) || events.length === 0) {
    return undetermined("(empty events)", "range events are empty or not an array");
  }
  if (parseVersion(version) === null) {
    return undetermined(
      "(unparseable version)",
      `unparseable dependency version: ${JSON.stringify(version)}`,
    );
  }

  const constraints = [];
  const parts = [];
  for (const event of events) {
    if (event === null || typeof event !== "object" || Array.isArray(event)) {
      return undetermined("(invalid event)", "range event is not an object");
    }
    const entries = Object.entries(event);
    if (entries.length !== 1) {
      return undetermined(
        "(invalid event)",
        "range event must have exactly one key",
      );
    }
    const [key, value] = entries[0];
    if (key === "introduced") {
      if (value === "0") {
        parts.push("introduced>=0");
        continue;
      }
      if (parseVersion(value) === null) {
        return undetermined("(invalid event)", `invalid introduced version: ${JSON.stringify(value)}`);
      }
      constraints.push({ operator: ">=", version: value });
      parts.push(`introduced>=${value}`);
    } else if (key === "fixed") {
      if (parseVersion(value) === null) {
        return undetermined("(invalid event)", `invalid fixed version: ${JSON.stringify(value)}`);
      }
      constraints.push({ operator: "<", version: value });
      parts.push(`fixed<${value}`);
    } else if (key === "last_affected") {
      if (parseVersion(value) === null) {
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
export function evaluateRangeValue(version, rangeValue) {
  if (typeof rangeValue === "string") {
    return evaluateSimpleRange(version, rangeValue);
  }
  if (rangeValue === null || typeof rangeValue !== "object" || Array.isArray(rangeValue)) {
    return undetermined("(unsupported range)", "range value is not a string or object");
  }

  const type = isNonEmptyString(rangeValue.type) ? rangeValue.type.trim().toUpperCase() : null;
  if (type !== null && type !== "ECOSYSTEM" && type !== "SEMVER") {
    return undetermined(`range type: ${type}`, `unsupported OSV range type: ${type}`);
  }

  if (Array.isArray(rangeValue.events)) {
    return evaluateOsvEvents(version, rangeValue.events);
  }
  if (isNonEmptyString(rangeValue.expression)) {
    return evaluateSimpleRange(version, rangeValue.expression);
  }
  if (typeof rangeValue.range === "string") {
    return evaluateSimpleRange(version, rangeValue.range);
  }
  if (Array.isArray(rangeValue.constraints)) {
    const constraints = [];
    for (const constraint of rangeValue.constraints) {
      if (
        constraint === null ||
        typeof constraint !== "object" ||
        !SIMPLE_OPERATORS.has(constraint.operator) ||
        parseVersion(constraint.version) === null
      ) {
        return undetermined(
          "(unsupported constraint)",
          `unsupported constraint: ${JSON.stringify(constraint)}`,
        );
      }
      constraints.push({ operator: constraint.operator, version: constraint.version });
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

function evaluateVersionsList(version, versions) {
  if (parseVersion(version) === null) {
    return undetermined(
      `versions: ${versions.join(", ")}`,
      `unparseable dependency version: ${JSON.stringify(version)}`,
    );
  }
  const rangeBasis = `versions: ${versions.join(", ")}`;
  const hit = versions.some((candidate) => compareVersions(version, candidate) === 0);
  return hit
    ? {
        status: "affected",
        rangeBasis,
        reason: `version ${version} is listed in affected versions`,
      }
    : {
        status: "not_affected",
        rangeBasis,
        reason: `version ${version} is not listed in affected versions`,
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
  const version = dependency?.version;
  const results = [];

  if (affectedEntry === null || typeof affectedEntry !== "object") {
    return undetermined("(invalid affected entry)", "affected entry is not an object");
  }

  if (Array.isArray(affectedEntry.versions) && affectedEntry.versions.length > 0) {
    results.push(evaluateVersionsList(version, affectedEntry.versions));
  }

  const rangeValues = [];
  if (typeof affectedEntry.range === "string" || (affectedEntry.range !== null && typeof affectedEntry.range === "object")) {
    rangeValues.push(affectedEntry.range);
  }
  if (isNonEmptyString(affectedEntry.expression)) {
    rangeValues.push(affectedEntry.expression);
  }
  if (Array.isArray(affectedEntry.ranges)) {
    rangeValues.push(...affectedEntry.ranges);
  }

  for (const rangeValue of rangeValues) {
    results.push(evaluateRangeValue(version, rangeValue));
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
  return results[0];
}

function vulnerabilityIdOf(record) {
  if (isNonEmptyString(record?.id)) return record.id.trim();
  const aliases = Array.isArray(record?.aliases) ? record.aliases : [];
  const firstAlias = aliases.find((alias) => isNonEmptyString(alias));
  return firstAlias !== undefined ? firstAlias.trim() : "(missing-id)";
}

function aliasesOf(record) {
  if (!Array.isArray(record?.aliases)) return [];
  return record.aliases.filter((alias) => isNonEmptyString(alias)).map((alias) => alias.trim());
}

function packageOf(affectedEntry) {
  if (affectedEntry?.package !== null && typeof affectedEntry?.package === "object") {
    return {
      name: affectedEntry.package.name,
      ecosystem: affectedEntry.package.ecosystem ?? null,
    };
  }
  return {
    name: affectedEntry?.name,
    ecosystem: affectedEntry?.ecosystem ?? null,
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
  if (!Array.isArray(dependencies)) {
    throw new TypeError("dependencies must be an array");
  }
  if (!Array.isArray(vulnerabilities)) {
    throw new TypeError("vulnerabilities must be an array");
  }

  const candidates = [];

  for (const dependency of dependencies) {
    if (dependency === null || typeof dependency !== "object") continue;
    const dependencyName = normalizePackageName(
      dependency.name,
      dependency.ecosystem,
    );
    if (dependencyName === null) continue;
    const dependencyEcosystem = normalizeEcosystem(dependency.ecosystem);

    for (const record of vulnerabilities) {
      if (record === null || typeof record !== "object") continue;
      const affectedList = Array.isArray(record.affected) ? record.affected : [];

      for (const affectedEntry of affectedList) {
        const pkg = packageOf(affectedEntry);
        const packageName = normalizePackageName(pkg.name, pkg.ecosystem);
        if (packageName === null || packageName !== dependencyName) continue;

        const base = {
          vulnerabilityId: vulnerabilityIdOf(record),
          aliases: aliasesOf(record),
          dependency: {
            name: dependency.name,
            version: dependency.version ?? null,
            ecosystem: dependency.ecosystem ?? null,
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
