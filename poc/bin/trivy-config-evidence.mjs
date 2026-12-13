import { basename } from 'node:path';

export const TRIVY_IMAGE = 'aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36';
export const TRIVY_INPUT = '/input/Dockerfile';

export function trivyEvidence(chunks, inputSha256) {
  try {
    const data = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const rows = data?.Results;
    if (data?.SchemaVersion !== 2 || data.ArtifactName !== TRIVY_INPUT || data.ArtifactType !== 'filesystem'
        || !Array.isArray(rows) || rows.length !== 1) return null;
    const row = rows[0];
    if (row?.Target !== basename(TRIVY_INPUT) || row.Class !== 'config' || row.Type !== 'dockerfile') return null;
    const { Successes: passed, Failures: failed, Exceptions: excepted = 0 } = row.MisconfSummary ?? {};
    if (![passed, failed, excepted].every((count) => Number.isSafeInteger(count) && count >= 0 && count <= 10_000)
        || passed + failed + excepted === 0) return null;
    const findings = row.Misconfigurations === undefined ? [] : row.Misconfigurations;
    // With non-failures omitted by the pinned Trivy command, the returned records must account for all failures.
    if (!Array.isArray(findings) || findings.length !== failed || findings.some((finding) =>
      finding?.Status !== 'FAIL' || typeof finding.ID !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(finding.ID))) return null;
    return {
      kind: 'dockerfile-misconfiguration', findings: failed, checks: { passed, failed, excepted },
      inputSha256, image: TRIVY_IMAGE,
    };
  } catch {
    return null;
  }
}
