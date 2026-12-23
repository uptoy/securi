// Offline tests for the lab OSV matcher. No network, no fixtures on disk:
// every record below is an in-memory structure.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { compareVersions, evaluateOsvEvents, evaluateSimpleRange, matchDependencies, parseSimpleRange, parseVersion, } from "../tools/lab/osv-offline-matcher.mjs";
function firstOf(list) {
    const value = list[0];
    if (value === undefined) {
        throw new Error("expected a non-empty list");
    }
    return value;
}
function isRecord(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
}
function isUnknownArray(value) {
    return Array.isArray(value);
}
describe("compareVersions", () => {
    test("orders dotted-numeric versions", () => {
        assert.equal(compareVersions("1.2.3", "1.2.4"), -1);
        assert.equal(compareVersions("1.2.4", "1.2.3"), 1);
        assert.equal(compareVersions("1.2.3", "1.2.3"), 0);
        assert.equal(compareVersions("2.0.0", "10.0.0"), -1);
    });
    test("treats missing segments as zero and strips a leading v", () => {
        assert.equal(compareVersions("1.2", "1.2.0"), 0);
        assert.equal(compareVersions("v1.2.3", "1.2.3"), 0);
    });
    test("returns null for unparseable versions", () => {
        assert.equal(compareVersions("not-a-version", "1.0.0"), null);
        assert.equal(compareVersions("1.0.0", ""), null);
        assert.equal(compareVersions("1.x.0", "1.0.0"), null);
        assert.equal(parseVersion("1.0.0-alpha.1")?.prerelease?.length, 2);
        assert.equal(compareVersions("1.0.0-alpha", "1.0.0"), -1);
    });
});
describe("parseSimpleRange / evaluateSimpleRange", () => {
    test("parses only simple inequalities", () => {
        assert.deepEqual(parseSimpleRange(">=1.0.0 <2.0.0").constraints, [
            { operator: ">=", version: "1.0.0" },
            { operator: "<", version: "2.0.0" },
        ]);
        assert.equal(parseSimpleRange("<4.17.21").ok, true);
        assert.equal(parseSimpleRange("<=1.0.0").ok, true);
    });
    test("rejects complex expressions as a whole", () => {
        for (const expr of [">1.0.0", "=1.0.0", "^1.0.0", "~1.0.0", ">=1.0.0||<0.5.0", "1.2.x", "", "latest"]) {
            assert.equal(parseSimpleRange(expr).ok, false, expr);
        }
    });
    test("judges affected and not-affected inside a simple range", () => {
        assert.equal(evaluateSimpleRange("1.5.0", ">=1.0.0 <2.0.0").status, "affected");
        assert.equal(evaluateSimpleRange("2.0.0", ">=1.0.0 <2.0.0").status, "not_affected");
        assert.equal(evaluateSimpleRange("0.9.9", "<1.0.0").status, "affected");
        assert.equal(evaluateSimpleRange("1.0.0", "<=1.0.0").status, "affected");
        assert.equal(evaluateSimpleRange("1.0.1", "<=1.0.0").status, "not_affected");
    });
    test("complex ranges and bad versions are undetermined, never safe", () => {
        assert.equal(evaluateSimpleRange("1.5.0", "^1.0.0").status, "undetermined");
        assert.equal(evaluateSimpleRange("garbage", "<2.0.0").status, "undetermined");
    });
});
describe("evaluateOsvEvents", () => {
    test("translates introduced/fixed to >= and <", () => {
        const events = [{ introduced: "1.0.0" }, { fixed: "2.0.0" }];
        assert.equal(evaluateOsvEvents("1.5.0", events).status, "affected");
        assert.equal(evaluateOsvEvents("2.0.0", events).status, "not_affected");
        assert.equal(evaluateOsvEvents("0.9.0", events).status, "not_affected");
    });
    test("introduced 0 means no lower bound; last_affected is inclusive", () => {
        assert.equal(evaluateOsvEvents("0.0.1", [{ introduced: "0" }]).status, "affected");
        assert.equal(evaluateOsvEvents("1.0.0", [{ last_affected: "1.0.0" }]).status, "affected");
        assert.equal(evaluateOsvEvents("1.0.1", [{ last_affected: "1.0.0" }]).status, "not_affected");
    });
    test("limit and unknown events are undetermined", () => {
        assert.equal(evaluateOsvEvents("1.0.0", [{ introduced: "0" }, { limit: "2.0.0" }]).status, "undetermined");
        assert.equal(evaluateOsvEvents("1.0.0", [{ whatever: "1.0.0" }]).status, "undetermined");
        assert.equal(evaluateOsvEvents("1.0.0", []).status, "undetermined");
    });
});
const LODASH_VULN = {
    id: "GHSA-xxxx-yyyy",
    aliases: ["CVE-2021-23337"],
    affected: [
        {
            package: { name: "lodash", ecosystem: "npm" },
            ranges: [
                {
                    type: "SEMVER",
                    events: [{ introduced: "0" }, { fixed: "4.17.21" }],
                },
            ],
        },
    ],
};
describe("matchDependencies", () => {
    test("match: vulnerable version produces an affected candidate with basis", () => {
        const result = matchDependencies([{ name: "lodash", version: "4.17.20", ecosystem: "npm" }], [LODASH_VULN]);
        assert.equal(result.matches.length, 1);
        assert.equal(result.undetermined.length, 0);
        assert.equal(firstOf(result.candidates).status, "affected");
        assert.equal(firstOf(result.candidates).vulnerabilityId, "GHSA-xxxx-yyyy");
        assert.deepEqual(firstOf(result.candidates).aliases, ["CVE-2021-23337"]);
        assert.equal(firstOf(result.candidates).dependency.version, "4.17.20");
        assert.match(firstOf(result.candidates).rangeBasis, /fixed<4\.17\.21/);
        assert.deepEqual(result.summary, {
            dependencies: 1,
            vulnerabilities: 1,
            affected: 1,
            undetermined: 0,
        });
    });
    test("not affected: fixed version and different package produce no candidate", () => {
        const fixed = matchDependencies([{ name: "lodash", version: "4.17.21", ecosystem: "npm" }], [LODASH_VULN]);
        assert.equal(fixed.candidates.length, 0);
        const other = matchDependencies([{ name: "react", version: "18.0.0", ecosystem: "npm" }], [LODASH_VULN]);
        assert.equal(other.candidates.length, 0);
    });
    test("ecosystem must match when both sides are known (case-insensitive)", () => {
        const wrongEco = matchDependencies([{ name: "lodash", version: "4.17.20", ecosystem: "PyPI" }], [LODASH_VULN]);
        assert.equal(wrongEco.candidates.length, 0);
        const upperEco = matchDependencies([{ name: "Lodash", version: "4.17.20", ecosystem: "NPM" }], [LODASH_VULN]);
        assert.equal(upperEco.matches.length, 1);
    });
    test("simple string ranges in simplified lab entries are matched", () => {
        const vuln = {
            id: "LAB-1",
            aliases: [],
            affected: [
                { package: { name: "demo", ecosystem: "npm" }, range: ">=1.0.0 <2.0.0" },
            ],
        };
        const hit = matchDependencies([{ name: "demo", version: "1.5.0", ecosystem: "npm" }], [vuln]);
        assert.equal(hit.matches.length, 1);
        assert.equal(firstOf(hit.matches).rangeBasis, ">=1.0.0 <2.0.0");
        const miss = matchDependencies([{ name: "demo", version: "2.0.0", ecosystem: "npm" }], [vuln]);
        assert.equal(miss.candidates.length, 0);
    });
    test("undetermined: complex range is reported as undetermined, not safe", () => {
        const vuln = {
            id: "LAB-2",
            aliases: ["CVE-0000-0001"],
            affected: [{ name: "demo", ecosystem: "npm", range: "^1.0.0" }],
        };
        const result = matchDependencies([{ name: "demo", version: "1.5.0", ecosystem: "npm" }], [vuln]);
        assert.equal(result.matches.length, 0);
        assert.equal(result.undetermined.length, 1);
        assert.equal(firstOf(result.undetermined).status, "undetermined");
        assert.equal(firstOf(result.undetermined).vulnerabilityId, "LAB-2");
        assert.match(firstOf(result.undetermined).reason, /unsupported/);
    });
    test("undetermined: GIT range, bad version, and missing ecosystem", () => {
        const gitVuln = {
            id: "LAB-3",
            affected: [
                {
                    package: { name: "demo", ecosystem: "npm" },
                    ranges: [{ type: "GIT", events: [{ introduced: "0" }] }],
                },
            ],
        };
        const git = matchDependencies([{ name: "demo", version: "1.0.0", ecosystem: "npm" }], [gitVuln]);
        assert.equal(git.undetermined.length, 1);
        const badVersion = matchDependencies([{ name: "lodash", version: "not.semver", ecosystem: "npm" }], [LODASH_VULN]);
        assert.equal(badVersion.undetermined.length, 1);
        assert.equal(badVersion.matches.length, 0);
        const noEco = matchDependencies([{ name: "lodash", version: "4.17.20" }], [LODASH_VULN]);
        assert.equal(noEco.undetermined.length, 1);
        assert.match(firstOf(noEco.undetermined).reason, /ecosystem/);
    });
    test("explicit versions list matches by exact version only", () => {
        const vuln = {
            id: "LAB-4",
            affected: [
                {
                    package: { name: "demo", ecosystem: "PyPI" },
                    versions: ["1.0.0", "1.0.1"],
                },
            ],
        };
        const hit = matchDependencies([{ name: "Demo", version: "v1.0.1", ecosystem: "pip" }], [vuln]);
        assert.equal(hit.matches.length, 1);
        const miss = matchDependencies([{ name: "demo", version: "1.0.2", ecosystem: "PyPI" }], [vuln]);
        assert.equal(miss.candidates.length, 0);
    });
    test("missing id falls back to the first alias; empty inputs match nothing", () => {
        const vuln = {
            aliases: ["CVE-9999-0001"],
            affected: [{ name: "demo", ecosystem: "npm", range: "<2.0.0" }],
        };
        const result = matchDependencies([{ name: "demo", version: "1.0.0", ecosystem: "npm" }], [vuln]);
        assert.equal(firstOf(result.matches).vulnerabilityId, "CVE-9999-0001");
        const empty = matchDependencies([], []);
        assert.deepEqual(empty.candidates, []);
        assert.deepEqual(empty.summary, {
            dependencies: 0,
            vulnerabilities: 0,
            affected: 0,
            undetermined: 0,
        });
    });
    test("rejects non-array inputs and does not mutate its inputs", () => {
        assert.throws(() => matchDependencies(null, []), TypeError);
        assert.throws(() => matchDependencies([], {}), TypeError);
        const deps = [{ name: "lodash", version: "4.17.20", ecosystem: "npm" }];
        const vulns = JSON.parse(JSON.stringify([LODASH_VULN]));
        const before = JSON.stringify({ deps, vulns });
        const freeze = (value) => {
            if (isUnknownArray(value)) {
                for (const child of value)
                    freeze(child);
            }
            else if (isRecord(value)) {
                for (const child of Object.values(value))
                    freeze(child);
            }
            if (typeof value === "object" && value !== null) {
                Object.freeze(value);
            }
            return value;
        };
        freeze(deps);
        freeze(vulns);
        const result = matchDependencies(deps, vulns);
        assert.equal(result.matches.length, 1);
        assert.equal(JSON.stringify({ deps, vulns }), before);
    });
});
