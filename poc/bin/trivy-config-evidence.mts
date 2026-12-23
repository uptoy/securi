import { basename } from 'node:path';
import { isRecord } from '../src/web-types.mjs';

export const TRIVY_IMAGE = 'aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36';
export const TRIVY_INPUT = '/input/Dockerfile';

/** Trivy の Dockerfile 設定検査の要約（検証済みの証跡）。 */
export interface TrivyEvidence {
  readonly kind: 'dockerfile-misconfiguration';
  readonly findings: number;
  readonly checks: {
    readonly passed: number;
    readonly failed: number;
    readonly excepted: number;
  };
  readonly inputSha256: string;
  readonly image: string;
}

/** 安全な件数（0 以上 10,000 以下）だけを数値として受ける型述語。 */
function isCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= 10_000;
}

export function trivyEvidence(chunks: readonly Uint8Array[], inputSha256: string): TrivyEvidence | null {
  try {
    const data: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const dataRecord = isRecord(data) ? data : null;
    const rows: unknown = dataRecord?.['Results'];
    if (dataRecord?.['SchemaVersion'] !== 2 || dataRecord['ArtifactName'] !== TRIVY_INPUT || dataRecord['ArtifactType'] !== 'filesystem'
        || !Array.isArray(rows) || rows.length !== 1) return null;
    const rowValue: unknown = rows[0];
    const rowRecord = isRecord(rowValue) ? rowValue : null;
    if (rowRecord?.['Target'] !== basename(TRIVY_INPUT) || rowRecord['Class'] !== 'config' || rowRecord['Type'] !== 'dockerfile') return null;
    const summaryValue: unknown = rowRecord['MisconfSummary'];
    const summary: Record<string, unknown> = isRecord(summaryValue) ? summaryValue : {};
    const passed: unknown = summary['Successes'];
    const failed: unknown = summary['Failures'];
    const exceptedValue: unknown = summary['Exceptions'];
    const excepted: unknown = exceptedValue === undefined ? 0 : exceptedValue;
    if (!isCount(passed) || !isCount(failed) || !isCount(excepted) || passed + failed + excepted === 0) return null;
    const findingsValue: unknown = rowRecord['Misconfigurations'];
    const findings: unknown = findingsValue === undefined ? [] : findingsValue;
    // With non-failures omitted by the pinned Trivy command, the returned records must account for all failures.
    if (!Array.isArray(findings) || findings.length !== failed || findings.some((finding: unknown): boolean => {
      const findingRecord = isRecord(finding) ? finding : null;
      const id: unknown = findingRecord?.['ID'];
      return findingRecord?.['Status'] !== 'FAIL' || typeof id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id);
    })) return null;
    return {
      kind: 'dockerfile-misconfiguration', findings: failed, checks: { passed, failed, excepted },
      inputSha256, image: TRIVY_IMAGE,
    };
  } catch {
    return null;
  }
}
