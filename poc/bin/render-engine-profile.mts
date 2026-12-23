import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import { lstat, mkdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { escapeHtml, renderExecutionEvidencePdf } from '../src/web-report.mjs';
import { isRecord } from '../src/web-types.mjs';

interface Section {
  readonly heading: string;
  readonly lines: readonly string[];
}

type SectionRenderer = (receipt: unknown) => Section[];

const LABELS: Map<string, string> = new Map([
  ['release-feeds', 'KEV・EOL データ検証'],
  ['tls-archive', 'testssl.sh 保存証跡の検証'],
  ['retire', 'Retire.js ローカルファイル解析'],
  ['offline-report', '隔離 Playwright 再生と帳票'],
  ['ocsp-offline', 'OpenSSL OCSP 証跡検証'],
  ['crl-offline', 'OpenSSL CRL 証跡検証'],
  ['trivy-config', 'Trivy Dockerfile 設定検査'],
]);
const VPS_LABELS: Map<string, string | undefined> = new Map([
  ['tls-loopback', 'testssl.sh 固定ループバックの TLS 合成試験'],
  ['playwright-fixture', 'Playwright 隔離ブラウザー再生の合成試験'],
  ['trivy-config', LABELS.get('trivy-config')],
  ['trivy-sbom', 'Trivy 承認済みイメージの SBOM 生成'],
  ['trivy-advisories', 'Trivy 承認済み SBOM の脆弱性照合'],
  ['retire', 'Retire.js 保存済み JavaScript の照合'],
  ['ocsp-offline', LABELS.get('ocsp-offline')],
  ['crl-offline', LABELS.get('crl-offline')],
]);
const CERTIFICATES: Map<string, string> = new Map([
  ['verified-good', '提出された OCSP 証跡は正常'],
  ['verified-revoked', '提出された証跡に失効記録あり'],
  ['verified-not-listed', '提出された CRL に掲載なし'],
]);
const LOCAL_TITLE: string = 'ローカル診断ツールの実行証跡';
const VPS_TITLE: string = 'VPS オフライン診断ツールの実行証跡';
const APPROVED_TLS_TITLE: string = 'VPS 承認済みホストの TLS プロトコル構成（管理者向け）';
const APPROVED_TLS_TARGET: string = getOwnTarget();
// Host-local setting (not in git). Unset => empty => no observation matches (fails closed).
const APPROVED_TLS_IP: string = process.env['SECURI_TLS_TARGET_IP'] ?? '';
const TLS_PROTOCOL_LABELS: Map<string, string> = new Map([
  ['SSLv2', 'SSL 2.0'], ['SSLv3', 'SSL 3.0'], ['TLS1', 'TLS 1.0'],
  ['TLS1_1', 'TLS 1.1'], ['TLS1_2', 'TLS 1.2'], ['TLS1_3', 'TLS 1.3'],
]);
const TLS_OBSERVATION_LABELS: Map<string, string> = new Map([
  ['offered', '提供あり'], ['not-offered', '提供なし'], ['unverified', '未確認'],
]);
const CLOUD_TITLE: string = 'Cloud Run 内部構成検査の実行証跡';
const CLOUD_CRYPTO_TITLE: string = 'Cloud Run 証明書失効検証器の合成試験';
const CLOUD_TLS_TITLE: string = 'Cloud Run testssl.sh の TLS 構成合成試験';
const CLOUD_SBOM_TITLE: string = 'Cloud Run Trivy のイメージ構成一覧（管理者向け）';
const CLOUD_RETIRE_TITLE: string = 'Cloud Run Retire.js の保存済み JavaScript 照合（管理者向け）';
const CLOUD_SBOM_ADVISORIES_TITLE: string = 'Cloud Run Trivy の SBOM 脆弱性照合（管理者向け）';
const SBOM_TRIVY_IMAGE: string = 'aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36';
const RETIRE_APPROVED_ARCHIVE: string = `simple-${getOwnHost()}_-20261212-184808`;
const TRIVY_SEVERITIES: readonly string[] = ['UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const SBOM_SUMMARY_FIELDS: readonly string[] = ['components', 'imageArchiveSha256', 'sbomSha256', 'specVersion'];
const TRIVY_ADVISORY_FIELDS: readonly string[] = [
  'inputSha256', 'dbImage', 'dbSha256', 'dbUpdatedAt', 'dbNextUpdate', 'findings', 'uniquePublicCves', 'bySeverity',
];

interface CryptoCase {
  readonly tool: string;
  readonly input: string;
  readonly exit: number;
  readonly status: string;
  readonly label: string;
}

const CRYPTO_CASES: readonly CryptoCase[] = [
  { tool: 'ocsp', input: 'good.ocsp.der', exit: 0, status: 'verified-good', label: 'OCSP 正常応答' },
  { tool: 'ocsp', input: 'revoked.ocsp.der', exit: 1, status: 'verified-revoked', label: 'OCSP 失効応答' },
  { tool: 'ocsp', input: 'bad.der', exit: 2, status: 'unverified', label: 'OCSP 不正 DER' },
  { tool: 'crl', input: 'good.crl.der', exit: 0, status: 'verified-not-listed', label: 'CRL 非掲載' },
  { tool: 'crl', input: 'revoked.crl.der', exit: 1, status: 'verified-revoked', label: 'CRL 失効掲載' },
  { tool: 'crl', input: 'bad.der', exit: 2, status: 'unverified', label: 'CRL 不正 DER' },
];
const mib = (value: number): string => (value / 1_048_576).toFixed(1);
const duration = (value: number): string => (value / 1000).toFixed(3);
const isBounded = (value: unknown, upper: number): value is number =>
  typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= upper;

function vpsImage(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 256
    && /^(?:[a-z0-9][a-z0-9./:_-]*@)?sha256:[a-f0-9]{64}$/.test(value);
}

function vpsResourceLines(row: unknown): string[] {
  const rowRecord: Record<string, unknown> = isRecord(row) ? row : {};
  const resources: unknown = rowRecord['resources'];
  const container: unknown = rowRecord['containerResources'];
  const optionalMetrics = (recordValue: unknown, limits: readonly (readonly [string, number])[]): boolean => {
    if (recordValue === null || recordValue === undefined) return true;
    if (!isRecord(recordValue)) return false;
    return limits.every(([key, upper]: readonly [string, number]): boolean => {
      const entry: unknown = recordValue[key];
      return entry === null || entry === undefined || isBounded(entry, upper);
    });
  };
  const maxBytes: number = 16 * 1024 ** 3;
  const rowImage: unknown = rowRecord['image'];
  if (!optionalMetrics(resources, [['peakRssBytes', maxBytes], ['userCpuMs', 1_200_000], ['systemCpuMs', 1_200_000]])
      || !optionalMetrics(container, [['peakMemoryBytes', maxBytes], ['memoryLimitBytes', maxBytes],
        ['cpuUsageMicroseconds', 1_200_000_000], ['wallMs', 120_000]])
      || (rowImage !== undefined && !vpsImage(rowImage))) {
    throw new Error('Invalid VPS image or resource measurements.');
  }
  const lines: string[] = [];
  if (typeof rowImage === 'string' && rowImage !== '') lines.push(`実行イメージ: ${rowImage}`);
  const resourcesRecord: Record<string, unknown> | undefined = isRecord(resources) ? resources : undefined;
  const containerRecord: Record<string, unknown> | undefined = isRecord(container) ? container : undefined;
  const userCpuMs: unknown = resourcesRecord?.['userCpuMs'];
  const systemCpuMs: unknown = resourcesRecord?.['systemCpuMs'];
  if (isBounded(userCpuMs, 1_200_000) && isBounded(systemCpuMs, 1_200_000)) {
    lines.push(`ホスト側 CPU 時間: ${duration(userCpuMs + systemCpuMs)} 秒`);
  }
  const wallMs: unknown = containerRecord?.['wallMs'];
  if (isBounded(wallMs, 120_000)) lines.push(`コンテナ内の経過時間: ${duration(wallMs)} 秒`);
  const cpuUsageMicroseconds: unknown = containerRecord?.['cpuUsageMicroseconds'];
  if (isBounded(cpuUsageMicroseconds, 1_200_000_000)) {
    lines.push(`コンテナの CPU 使用時間: ${duration(cpuUsageMicroseconds / 1000)} 秒`);
  }
  const memoryLimitBytes: unknown = containerRecord?.['memoryLimitBytes'];
  if (isBounded(memoryLimitBytes, maxBytes)) lines.push(`コンテナのメモリ上限: ${mib(memoryLimitBytes)} MiB`);
  return lines;
}

function vpsFixtureLines(row: unknown): string[] {
  const rowRecord: Record<string, unknown> = isRecord(row) ? row : {};
  const engine: unknown = rowRecord['engine'];
  const evidence: unknown = rowRecord['toolEvidence'];
  if (engine === 'trivy-sbom' || engine === 'trivy-advisories') return vpsTrivyLines(rowRecord, evidence);
  if (evidence === undefined) return [];
  const evidenceRecord: Record<string, unknown> | undefined = isRecord(evidence) ? evidence : undefined;
  if (engine === 'tls-loopback') {
    const tls12: unknown = evidenceRecord?.['tls12'];
    const tls13: unknown = evidenceRecord?.['tls13'];
    if (!exactKeys(evidence, ['kind', 'tls12', 'tls13']) || evidenceRecord?.['kind'] !== 'tls-loopback'
        || typeof tls12 !== 'boolean' || typeof tls13 !== 'boolean') {
      throw new Error('Invalid VPS loopback TLS evidence.');
    }
    return [`合成サーバーの応答: TLS 1.2 ${tls12 ? '提供あり' : '未確認'} ／ TLS 1.3 ${tls13 ? '提供あり' : '未確認'}`];
  }
  if (engine === 'playwright-fixture') {
    const scripts: unknown = evidenceRecord?.['scripts'];
    const cookies: unknown = evidenceRecord?.['cookies'];
    if (!exactKeys(evidence, ['kind', 'scripts', 'cookies']) || evidenceRecord?.['kind'] !== 'playwright-fixture'
        || !Number.isSafeInteger(scripts) || !isBounded(scripts, 100)
        || !Number.isSafeInteger(cookies) || !isBounded(cookies, 100)) {
      throw new Error('Invalid VPS browser replay evidence.');
    }
    return [`合成素材の再生: スクリプト ${String(scripts)} 件 ／ Cookie ${String(cookies)} 件`];
  }
  const count = (value: unknown): value is number => Number.isSafeInteger(value) && isBounded(value, 10_000);
  const evidenceFindings: unknown = evidenceRecord?.['findings'];
  if (engine === 'trivy-config' && (evidenceRecord?.['kind'] !== 'dockerfile-misconfiguration' || !count(evidenceFindings))) {
    throw new Error('Invalid VPS Dockerfile evidence.');
  }
  const evidenceInputs: unknown = evidenceRecord?.['inputs'];
  const evidenceUniqueCveIds: unknown = evidenceRecord?.['uniqueCveIds'];
  if (engine === 'retire' && (evidenceRecord?.['kind'] !== 'retire-js-offline' || !count(evidenceInputs)
      || evidenceInputs < 1 || evidenceInputs > 16 || !count(evidenceUniqueCveIds))) {
    throw new Error('Invalid VPS Retire.js evidence.');
  }
  return [];
}

function vpsTrivyLines(row: unknown, evidence: unknown): string[] {
  const rowRecord: Record<string, unknown> = isRecord(row) ? row : {};
  const outcome: unknown = rowRecord['outcome'];
  const engine: unknown = rowRecord['engine'];
  const evidenceRecord: Record<string, unknown> | undefined = isRecord(evidence) ? evidence : undefined;
  if (outcome === 'failed' && evidence === undefined) return [];
  if (engine === 'trivy-sbom') {
    if (outcome !== 'completed' || !exactKeys(evidence, ['kind', ...SBOM_SUMMARY_FIELDS])
        || evidenceRecord?.['kind'] !== 'approved-image-sbom') throw new Error('Invalid VPS Trivy SBOM evidence.');
    const sbomEvidence: SbomEvidence = assertSbomEvidence(evidence);
    return [...sbomSummaryLines(sbomEvidence), '承認済みイメージアーカイブの構成一覧です。'];
  }
  if (outcome !== 'completed' || !exactKeys(evidence, ['kind', ...TRIVY_ADVISORY_FIELDS])
      || evidenceRecord?.['kind'] !== 'approved-sbom-advisory-correlation') {
    throw new Error('Invalid VPS Trivy advisory evidence.');
  }
  const advisoryEvidence: AdvisoryEvidence = assertAdvisoryEvidence(evidence);
  return [
    ...advisoryCountLines(advisoryEvidence), `入力 SBOM SHA-256: ${advisoryEvidence.inputSha256}`,
    ...advisoryDatabaseLines(advisoryEvidence),
    '照合結果は承認済み SBOM と使用したデータベースに限ります。個別の所見は出力しません。',
  ];
}

function vpsCertificateLines(row: unknown): string[] {
  const rowRecord: Record<string, unknown> = isRecord(row) ? row : {};
  const certificateStatus: unknown = rowRecord['certificateStatus'];
  if (certificateStatus === undefined) return [];
  const engine: unknown = rowRecord['engine'];
  const successful: string | null = engine === 'ocsp-offline' ? 'verified-good'
    : engine === 'crl-offline' ? 'verified-not-listed' : null;
  if (successful === null || typeof certificateStatus !== 'string'
      || ![successful, 'verified-revoked', 'unverified'].includes(certificateStatus)) {
    throw new Error('Invalid VPS certificate status.');
  }
  return certificateStatus === 'unverified' ? ['提出された証跡で失効状態は未確認'] : [];
}

function executionSections(profile: unknown): Section[] {
  const profileRecord: Record<string, unknown> | undefined = isRecord(profile) ? profile : undefined;
  const mode: unknown = profileRecord?.['mode'];
  const vps: boolean = mode === 'serial-vps-offline';
  const results: unknown = profileRecord?.['results'];
  if ((!vps && mode !== 'serial-local-offline') || !Array.isArray(results)
      || results.length === 0 || results.length > 24) throw new Error('Invalid local execution profile.');
  const resultRows: readonly unknown[] = results;
  const profileImage: unknown = profileRecord?.['image'];
  const measuredAt: unknown = profileRecord?.['measuredAt'];
  if (vps && ((profileImage !== undefined && !vpsImage(profileImage))
      || (measuredAt !== undefined && !Number.isFinite(receiptTimestamp(measuredAt))))) {
    throw new Error('Invalid VPS execution profile provenance.');
  }
  const sections: Section[] = [{
    heading: '適用範囲',
    lines: vps ? [
      'VPS 上で合成素材または承認済みの保存データを使い、固定されたオフライン処理を直列に実行した記録です。',
      '実サイトの脆弱性・失効状態、Cloud Run の性能・費用、公開診断の採点は対象外です。',
      ...(typeof measuredAt === 'string' && measuredAt !== '' ? [`計測日時: ${measuredAt}`] : []),
      ...(typeof profileImage === 'string' && profileImage !== '' ? [`実行イメージ: ${profileImage}`] : []),
    ] : ['固定されたローカル処理の実行結果です。実サイトの脆弱性、失効状態、クラウドでの性能は評価しません。'],
  }];
  for (const [index, row] of resultRows.entries()) {
    const rowRecord: Record<string, unknown> = isRecord(row) ? row : {};
    const rowEngine: unknown = rowRecord['engine'];
    const labels: ReadonlyMap<string, string | undefined> = vps ? VPS_LABELS : LABELS;
    const name: string | undefined = typeof rowEngine === 'string' ? labels.get(rowEngine) : undefined;
    const outcome: unknown = rowRecord['outcome'];
    const wallMs: unknown = rowRecord['wallMs'];
    if (name === undefined || name === '' || (outcome !== 'completed' && outcome !== 'failed')
        || !isBounded(wallMs, 120_000)) {
      throw new Error('Invalid local tool result.');
    }
    const lines: string[] = [`実行: ${outcome === 'completed' ? '完了' : '失敗'} ／ ホスト経過時間: ${duration(wallMs)} 秒`];
    const resources: unknown = rowRecord['resources'];
    const resourcesRecord: Record<string, unknown> | undefined = isRecord(resources) ? resources : undefined;
    const peakRssBytes: unknown = resourcesRecord?.['peakRssBytes'];
    if (isBounded(peakRssBytes, 16 * 1024 ** 3)) {
      lines.push(`ホストプロセス最大 RSS: ${mib(peakRssBytes)} MiB（コンテナ全体とは別）`);
    }
    const containerResources: unknown = rowRecord['containerResources'];
    const containerRecord: Record<string, unknown> | undefined = isRecord(containerResources)
      ? containerResources : undefined;
    const toolEvidence: unknown = rowRecord['toolEvidence'];
    const evidenceRecord: Record<string, unknown> | undefined = isRecord(toolEvidence) ? toolEvidence : undefined;
    const evidenceMemory: unknown = evidenceRecord?.['memory'];
    const evidenceMemoryRecord: Record<string, unknown> | undefined = isRecord(evidenceMemory)
      ? evidenceMemory : undefined;
    const peak: unknown = containerRecord?.['peakMemoryBytes'] ?? evidenceMemoryRecord?.['peakBytes'];
    if (isBounded(peak, 16 * 1024 ** 3)) lines.push(`コンテナ最大メモリ: ${mib(peak)} MiB`);
    if (vps) lines.push(...vpsResourceLines(row), ...vpsFixtureLines(row), ...vpsCertificateLines(row));
    const certificateStatus: unknown = rowRecord['certificateStatus'];
    const certificateLabel: string | undefined = typeof certificateStatus === 'string'
      ? CERTIFICATES.get(certificateStatus) : undefined;
    if (certificateLabel !== undefined) lines.push(certificateLabel);
    const evidenceKind: unknown = evidenceRecord?.['kind'];
    const evidenceFindings: unknown = evidenceRecord?.['findings'];
    if (evidenceKind === 'dockerfile-misconfiguration' && isBounded(evidenceFindings, 10000)) {
      lines.push(`Dockerfile の設定指摘: ${String(evidenceFindings)} 件`);
    }
    if (evidenceKind === 'retire-js-offline') {
      const evidenceInputs: unknown = evidenceRecord?.['inputs'];
      const evidenceUniqueCveIds: unknown = evidenceRecord?.['uniqueCveIds'];
      if (isBounded(evidenceInputs, 16)) lines.push(`検査入力: ${String(evidenceInputs)} 件`);
      if (isBounded(evidenceUniqueCveIds, 10000)) {
        lines.push(`入力から得た CVE 候補 ID: ${String(evidenceUniqueCveIds)} 件`);
      }
    }
    sections.push({ heading: `${String(index + 1)}. ${name}`, lines });
  }
  const cloudRunEstimate: unknown = profileRecord?.['cloudRunEstimate'];
  const estimateRecord: Record<string, unknown> | undefined = isRecord(cloudRunEstimate)
    ? cloudRunEstimate : undefined;
  const totalJpy: unknown = estimateRecord?.['totalJpy'];
  if (!vps && isBounded(totalJpy, 1e12)) {
    sections.push({ heading: '費用試算', lines: [
      `入力条件に基づく Cloud Run 試算: ${totalJpy.toFixed(2)} 円`,
      'ローカル実測時間から実請求額は確定できません。無料枠・転送・保管・再試行は別です。',
    ] });
  }
  return sections;
}

function cloudTrivySections(receipt: unknown): Section[] {
  if (!isRecord(receipt)) throw new Error('Invalid Cloud Run Trivy receipt.');
  const fixture: unknown = receipt['fixture'];
  const imageDigest: unknown = receipt['imageDigest'];
  const anonymousHttp: unknown = receipt['anonymousHttp'];
  const wrongMethodHttp: unknown = receipt['wrongMethodHttp'];
  const fixtureHttp: unknown = receipt['fixtureHttp'];
  const fixtureRecord: Record<string, unknown> | undefined = isRecord(fixture) ? fixture : undefined;
  const evidence: unknown = fixtureRecord?.['evidence'];
  const evidenceRecord: Record<string, unknown> | undefined = isRecord(evidence) ? evidence : undefined;
  const counts: unknown = evidenceRecord?.['checks'];
  const countsRecord: Record<string, unknown> | undefined = isRecord(counts) ? counts : undefined;
  const scope: unknown = fixtureRecord?.['scope'];
  const fixtureExit: unknown = fixtureRecord?.['exit'];
  const revision: unknown = fixtureRecord?.['revision'];
  const elapsedMs: unknown = fixtureRecord?.['elapsedMs'];
  const evidenceKind: unknown = evidenceRecord?.['kind'];
  const inputSha256: unknown = evidenceRecord?.['inputSha256'];
  const evidenceImage: unknown = evidenceRecord?.['image'];
  const findings: unknown = evidenceRecord?.['findings'];
  const passed: unknown = countsRecord?.['passed'];
  const failed: unknown = countsRecord?.['failed'];
  const excepted: unknown = countsRecord?.['excepted'];
  const hash: RegExp = /^[a-f0-9]{64}$/;
  if (scope !== 'approved-dockerfile-config' || fixtureExit !== 0
      || typeof revision !== 'string' || !/^portfolio-trivy-config-[a-z0-9-]+$/.test(revision)
      || anonymousHttp !== 403 || wrongMethodHttp !== 404 || fixtureHttp !== 200
      || typeof imageDigest !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(imageDigest) || !isBounded(elapsedMs, 40_000)
      || evidenceKind !== 'dockerfile-misconfiguration'
      || typeof inputSha256 !== 'string' || !hash.test(inputSha256)
      || typeof evidenceImage !== 'string' || !/^aquasec\/trivy@sha256:[a-f0-9]{64}$/.test(evidenceImage)
      || !Number.isSafeInteger(passed) || !isBounded(passed, 10_000)
      || !Number.isSafeInteger(failed) || !isBounded(failed, 10_000)
      || !Number.isSafeInteger(excepted) || !isBounded(excepted, 10_000)
      || passed + failed + excepted === 0 || findings !== failed) {
    throw new Error('Invalid Cloud Run Trivy receipt.');
  }
  return [
    { heading: '適用範囲', lines: ['承認済み Dockerfile の構成検査です。サイト診断の採点には含めません。'] },
    { heading: 'Trivy の実行結果', lines: [
      `Cloud Run リビジョン: ${revision}`, `検査時間: ${duration(elapsedMs)} 秒`,
      `通過 ${String(passed)} 件 ／ 指摘 ${String(failed)} 件 ／ 例外 ${String(excepted)} 件`,
      `入力 SHA-256: ${inputSha256}`, `実行イメージ: ${imageDigest}`, `Trivy: ${evidenceImage}`,
    ] },
  ];
}

function exactKeys(value: unknown, required: readonly string[]): boolean {
  return isRecord(value)
    && Object.keys(value).length === required.length
    && required.every((key: string): boolean => Object.hasOwn(value, key));
}

function validSha256(value: unknown): value is string {
  return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
}

function cloudCryptoSections(receipt: unknown): Section[] {
  if (!isRecord(receipt)) throw new Error('Invalid Cloud Run crypto fixture receipt.');
  const fixture: unknown = receipt['fixture'];
  const imageDigest: unknown = receipt['imageDigest'];
  const anonymousHttp: unknown = receipt['anonymousHttp'];
  const fixtureHttp: unknown = receipt['fixtureHttp'];
  const fixtureRecord: Record<string, unknown> | undefined = isRecord(fixture) ? fixture : undefined;
  const fixtureScope: unknown = fixtureRecord?.['scope'];
  const fixtureRevision: unknown = fixtureRecord?.['revision'];
  const fixtureCases: unknown = fixtureRecord?.['cases'];
  if (!exactKeys(receipt, ['fixture', 'imageDigest', 'anonymousHttp', 'fixtureHttp'])
      || !exactKeys(fixture, ['revision', 'scope', 'cases']) || fixtureScope !== 'synthetic-fixture'
      || typeof fixtureRevision !== 'string' || fixtureRevision.length > 63
      || !/^portfolio-crypto-fixture-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(fixtureRevision)
      || anonymousHttp !== 403 || fixtureHttp !== 200
      || typeof imageDigest !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(imageDigest)
      || !Array.isArray(fixtureCases) || fixtureCases.length !== CRYPTO_CASES.length) {
    throw new Error('Invalid Cloud Run crypto fixture receipt.');
  }
  const caseRows: readonly unknown[] = fixtureCases;
  const cases: Section[] = CRYPTO_CASES.map(({ tool, input, exit, status, label }: CryptoCase): Section => {
    const matches: unknown[] = caseRows.filter((row: unknown): boolean => {
      const rowRecord: Record<string, unknown> = isRecord(row) ? row : {};
      return rowRecord['tool'] === tool && rowRecord['input'] === input;
    });
    const [row] = matches;
    const rowRecord: Record<string, unknown> = isRecord(row) ? row : {};
    const rowPassed: unknown = rowRecord['passed'];
    const rowExit: unknown = rowRecord['exit'];
    const rowStatus: unknown = rowRecord['status'];
    const rowElapsedMs: unknown = rowRecord['elapsedMs'];
    if (matches.length !== 1 || !exactKeys(row, ['tool', 'input', 'passed', 'exit', 'status', 'elapsedMs'])
        || rowPassed !== true || rowExit !== exit || rowStatus !== status
        || !Number.isSafeInteger(rowElapsedMs) || !isBounded(rowElapsedMs, 40_000)) {
      throw new Error('Invalid or incomplete Cloud Run crypto fixture cases.');
    }
    return { heading: label, lines: [`判定: ${status} ／ 終了コード ${String(exit)} ／ 実行時間 ${duration(rowElapsedMs)} 秒`] };
  });
  return [
    { heading: '適用範囲', lines: [
      '合成証明書と合成失効証跡を使用した、検証器の動作試験です。実サイトの証明書の失効状態や安全性は未評価です。',
      '合成の不正 DER を未確認とした結果も、期待どおりの試験成功に含まれます。',
    ] },
    { heading: 'Cloud Run の実行証跡', lines: [
      `リビジョン: ${fixtureRevision}`, `実行イメージ: ${imageDigest}`,
      `匿名リクエスト HTTP ${String(anonymousHttp)} ／ 合成試験 HTTP ${String(fixtureHttp)}`,
      `期待結果と一致 ${String(cases.length)} / ${String(CRYPTO_CASES.length)} 件`,
    ] },
    ...cases,
  ];
}

function cloudTlsSections(receipt: unknown): Section[] {
  if (!isRecord(receipt)) throw new Error('Invalid Cloud Run loopback TLS fixture receipt.');
  const fixture: unknown = receipt['fixture'];
  const imageDigest: unknown = receipt['imageDigest'];
  const sourceCommit: unknown = receipt['sourceCommit'];
  const anonymousHttp: unknown = receipt['anonymousHttp'];
  const fixtureHttp: unknown = receipt['fixtureHttp'];
  const fixtureRecord: Record<string, unknown> | undefined = isRecord(fixture) ? fixture : undefined;
  const fixtureScope: unknown = fixtureRecord?.['scope'];
  const fixtureRevision: unknown = fixtureRecord?.['revision'];
  const fixtureElapsedMs: unknown = fixtureRecord?.['elapsedMs'];
  const protocolsValue: unknown = fixtureRecord?.['protocols'];
  const scanCompleted: unknown = fixtureRecord?.['scanCompleted'];
  const passedFlag: unknown = fixtureRecord?.['passed'];
  const protocolsRecord: Record<string, unknown> | undefined = isRecord(protocolsValue)
    ? protocolsValue : undefined;
  const tls12: unknown = protocolsRecord?.['TLS1_2'];
  const tls13: unknown = protocolsRecord?.['TLS1_3'];
  if (!exactKeys(receipt, ['fixture', 'imageDigest', 'sourceCommit', 'anonymousHttp', 'fixtureHttp'])
      || !exactKeys(fixture, ['revision', 'scope', 'elapsedMs', 'protocols', 'scanCompleted', 'passed'])
      || fixtureScope !== 'fixed-loopback-tls-protocol-fixture'
      || typeof fixtureRevision !== 'string' || fixtureRevision.length > 63
      || !/^portfolio-tls-protocol-fixture-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(fixtureRevision)
      || typeof imageDigest !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(imageDigest)
      || typeof sourceCommit !== 'string' || !/^[a-f0-9]{40}$/.test(sourceCommit)
      || anonymousHttp !== 403 || fixtureHttp !== 200
      || !Number.isSafeInteger(fixtureElapsedMs) || !isBounded(fixtureElapsedMs, 30_000)
      || scanCompleted !== true || passedFlag !== true
      || !exactKeys(protocolsValue, ['TLS1_2', 'TLS1_3'])
      || tls12 !== true || tls13 !== true) {
    throw new Error('Invalid Cloud Run loopback TLS fixture receipt.');
  }
  return [
    { heading: '適用範囲', lines: [
      'コンテナ内の固定ループバックに置いた合成 TLS サーバーを対象とする構成試験です。',
      '外部サイトの TLS 構成、暗号スイート、証明書の状態は未評価です。サイト診断の採点には含めません。',
    ] },
    { heading: 'Cloud Run の実行証跡', lines: [
      `リビジョン: ${fixtureRevision}`, `実行イメージ: ${imageDigest}`, `testssl.sh コミット: ${sourceCommit}`,
      `匿名リクエスト HTTP ${String(anonymousHttp)} ／ 合成試験 HTTP ${String(fixtureHttp)}`,
      `プロトコル検査完了 ／ 実行時間 ${duration(fixtureElapsedMs)} 秒`,
    ] },
    { heading: '合成サーバーの応答', lines: ['TLS 1.2: 提供あり', 'TLS 1.3: 提供あり'] },
  ];
}

interface SbomEvidence {
  readonly imageArchiveSha256: string;
  readonly sbomSha256: string;
  readonly specVersion: string;
  readonly components: number;
}

function assertSbomEvidence(value: unknown): SbomEvidence {
  const record: Record<string, unknown> = isRecord(value) ? value : {};
  const imageArchiveSha256: unknown = record['imageArchiveSha256'];
  const sbomSha256: unknown = record['sbomSha256'];
  const specVersion: unknown = record['specVersion'];
  const components: unknown = record['components'];
  if (!validSha256(imageArchiveSha256) || !validSha256(sbomSha256) || specVersion !== '1.7'
      || !Number.isSafeInteger(components) || !isBounded(components, 100_000) || components < 1) {
    throw new Error('Invalid Trivy SBOM provenance or inventory count.');
  }
  return { imageArchiveSha256, sbomSha256, specVersion, components };
}

function sbomSummaryLines({ imageArchiveSha256, sbomSha256, specVersion, components }: SbomEvidence): string[] {
  return [
    `形式: CycloneDX ${specVersion}`, `コンポーネント ${String(components)} 件`,
    `入力イメージアーカイブ SHA-256: ${imageArchiveSha256}`, `生成した SBOM SHA-256: ${sbomSha256}`,
  ];
}

function cloudSbomSections(receipt: unknown): Section[] {
  if (!isRecord(receipt)) throw new Error('Invalid Cloud Run Trivy SBOM receipt.');
  const fixture: unknown = receipt['fixture'];
  const imageDigest: unknown = receipt['imageDigest'];
  const anonymousHttp: unknown = receipt['anonymousHttp'];
  const fixtureHttp: unknown = receipt['fixtureHttp'];
  const fixtureRecord: Record<string, unknown> | undefined = isRecord(fixture) ? fixture : undefined;
  const fixtureScope: unknown = fixtureRecord?.['scope'];
  const fixtureRevision: unknown = fixtureRecord?.['revision'];
  const fixtureFormat: unknown = fixtureRecord?.['format'];
  const fixtureElapsedMs: unknown = fixtureRecord?.['elapsedMs'];
  const fixtureToolImage: unknown = fixtureRecord?.['toolImage'];
  if (!exactKeys(receipt, ['fixture', 'imageDigest', 'anonymousHttp', 'fixtureHttp'])
      || !exactKeys(fixture, ['scope', 'revision', 'format', 'elapsedMs', 'toolImage', ...SBOM_SUMMARY_FIELDS])
      || fixtureScope !== 'approved-image-sbom' || anonymousHttp !== 403 || fixtureHttp !== 200
      || typeof fixtureRevision !== 'string' || fixtureRevision.length > 63
      || !/^portfolio-trivy-sbom-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(fixtureRevision)
      || typeof imageDigest !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(imageDigest)
      || fixtureFormat !== 'CycloneDX' || fixtureToolImage !== SBOM_TRIVY_IMAGE
      || !Number.isSafeInteger(fixtureElapsedMs) || !isBounded(fixtureElapsedMs, 120_000)) {
    throw new Error('Invalid Cloud Run Trivy SBOM receipt.');
  }
  const sbomEvidence: SbomEvidence = assertSbomEvidence(fixture);
  return [
    { heading: '適用範囲', lines: [
      '承認済みコンテナイメージのアーカイブから、ソフトウェア構成一覧を生成しました。',
      '脆弱性照合、実際に稼働中のイメージとの同一性、サイト診断の採点は対象外です。',
    ] },
    { heading: 'SBOM の生成結果', lines: [
      ...sbomSummaryLines(sbomEvidence), `生成時間: ${duration(fixtureElapsedMs)} 秒`,
    ] },
    { heading: 'Cloud Run の実行証跡', lines: [
      `リビジョン: ${fixtureRevision}`, `実行イメージ: ${imageDigest}`, `Trivy: ${fixtureToolImage}`,
      `匿名リクエスト HTTP ${String(anonymousHttp)} ／ SBOM 生成 HTTP ${String(fixtureHttp)}`,
    ] },
  ];
}

function cloudRetireSections(receipt: unknown): Section[] {
  if (!isRecord(receipt)) throw new Error('Invalid Cloud Run Retire.js archive receipt.');
  const fixture: unknown = receipt['fixture'];
  const imageDigest: unknown = receipt['imageDigest'];
  const anonymousHttp: unknown = receipt['anonymousHttp'];
  const fixtureHttp: unknown = receipt['fixtureHttp'];
  const fixtureRecord: Record<string, unknown> | undefined = isRecord(fixture) ? fixture : undefined;
  const fixtureScope: unknown = fixtureRecord?.['scope'];
  const fixtureRevision: unknown = fixtureRecord?.['revision'];
  const fixtureArchive: unknown = fixtureRecord?.['archive'];
  const fixtureVersion: unknown = fixtureRecord?.['version'];
  const fixtureNodeNetworkDenied: unknown = fixtureRecord?.['nodeNetworkDenied'];
  const fixtureElapsedMs: unknown = fixtureRecord?.['elapsedMs'];
  if (!exactKeys(receipt, ['fixture', 'imageDigest', 'anonymousHttp', 'fixtureHttp'])
      || !exactKeys(fixture, ['scope', 'revision', 'archive', 'version', 'repository', 'nodeNetworkDenied',
        'inputs', 'detectedInputs', 'cves', 'elapsedMs'])
      || fixtureScope !== 'approved-javascript-archive' || fixtureArchive !== RETIRE_APPROVED_ARCHIVE
      || fixtureVersion !== '6.1.2' || fixtureNodeNetworkDenied !== true
      || anonymousHttp !== 403 || fixtureHttp !== 200
      || typeof fixtureRevision !== 'string' || fixtureRevision.length > 63
      || !/^portfolio-retire-archive-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(fixtureRevision)
      || typeof imageDigest !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(imageDigest)
      || !Number.isSafeInteger(fixtureElapsedMs) || !isBounded(fixtureElapsedMs, 40_000)) {
    throw new Error('Invalid Cloud Run Retire.js archive receipt.');
  }
  const fixtureValidated: Record<string, unknown> = isRecord(fixture) ? fixture : {};
  const repository: unknown = fixtureValidated['repository'];
  const inputsValue: unknown = fixtureValidated['inputs'];
  const detectedInputsValue: unknown = fixtureValidated['detectedInputs'];
  const cvesValue: unknown = fixtureValidated['cves'];
  const inputRows: readonly unknown[] = Array.isArray(inputsValue) ? inputsValue : [];
  const detectedRows: readonly unknown[] = Array.isArray(detectedInputsValue) ? detectedInputsValue : [];
  const cveIds: readonly unknown[] = Array.isArray(cvesValue) ? cvesValue : [];
  const repositoryRecord: Record<string, unknown> = isRecord(repository) ? repository : {};
  const repoSource: unknown = repositoryRecord['source'];
  const repoCommit: unknown = repositoryRecord['commit'];
  const repoSha256: unknown = repositoryRecord['sha256'];
  const repoLicense: unknown = repositoryRecord['license'];
  const repoLicenseSha256: unknown = repositoryRecord['licenseSha256'];
  const repoNoticeSha256: unknown = repositoryRecord['noticeSha256'];
  const hash = (value: unknown): value is string =>
    typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
  if (!exactKeys(repository, ['source', 'commit', 'sha256', 'license', 'licenseSha256', 'noticeSha256'])
      || typeof repoCommit !== 'string' || !/^[a-f0-9]{40}$/.test(repoCommit)
      || repoSource !== `https://github.com/RetireJS/retire.js/blob/${repoCommit}/repository/jsrepository-v5.json`
      || repoLicense !== 'Apache-2.0' || !hash(repoSha256) || !hash(repoLicenseSha256) || !hash(repoNoticeSha256)
      || !Array.isArray(inputsValue) || inputsValue.length < 1 || inputsValue.length > 16
      || !inputRows.every((row: unknown, index: number): boolean => {
        const rowRecord: Record<string, unknown> = isRecord(row) ? row : {};
        const rowInput: unknown = rowRecord['input'];
        const rowBytes: unknown = rowRecord['bytes'];
        const rowSha256: unknown = rowRecord['sha256'];
        return exactKeys(row, ['input', 'bytes', 'sha256']) && rowInput === index + 1
          && Number.isSafeInteger(rowBytes) && typeof rowBytes === 'number' && rowBytes > 0
          && isBounded(rowBytes, 2 * 1024 ** 2) && hash(rowSha256);
      })
      || !Array.isArray(detectedInputsValue) || detectedRows.length > inputRows.length
      || new Set(detectedRows).size !== detectedRows.length
      || !detectedRows.every((index: unknown): boolean =>
        Number.isInteger(index) && typeof index === 'number' && index >= 1 && index <= inputRows.length)
      || !Array.isArray(cvesValue) || cveIds.length > 10_000 || new Set(cveIds).size !== cveIds.length
      || !cveIds.every((id: unknown): boolean => typeof id === 'string' && /^CVE-\d{4}-\d{4,10}$/.test(id))
      || (cveIds.length > 0 && detectedRows.length === 0)) {
    throw new Error('Invalid Retire.js sources or archived JavaScript results.');
  }
  return [
    { heading: '適用範囲', lines: [
      '承認済みの自社サイト由来の保存済み静的 JavaScript を、記載の照合データで確認しました。',
      '候補が 0 件でも、この入力と照合データで一致が無かった範囲に限ります。現在の配信内容、サイト全体の安全性、採点は対象外です。',
    ] },
    { heading: '照合結果', lines: [
      `保存アーカイブ: ${fixtureArchive}`,
      `解析入力 ${String(inputRows.length)} 件 ／ ライブラリーの手がかりを検出した入力 ${String(detectedRows.length)} 件`,
      `照合データに一致した CVE 候補 ID ${String(cveIds.length)} 件`,
      ...(cveIds.length > 0 ? [`${cveIds.length > 20 ? '先頭 20 件: ' : ''}${cveIds.slice(0, 20).join('、')}`] : []),
      `Retire.js ${fixtureVersion} ／ 解析時間 ${duration(fixtureElapsedMs)} 秒`,
    ] },
    { heading: '実行・出典の証跡', lines: [
      `Cloud Run リビジョン: ${fixtureRevision}`, `実行イメージ: ${imageDigest}`,
      `匿名リクエスト HTTP ${String(anonymousHttp)} ／ 照合 HTTP ${String(fixtureHttp)}`,
      'Retire.js の Node プロセスはネットワークアクセスを拒否する設定で実行しました。',
      `照合データ: ${repoSource}`, `照合データ SHA-256: ${repoSha256}`,
      `ライセンス: ${repoLicense}`, `LICENSE SHA-256: ${repoLicenseSha256}`, `NOTICE SHA-256: ${repoNoticeSha256}`,
    ] },
  ];
}

function receiptTimestamp(value: unknown): number {
  if (typeof value !== 'string'
      || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(value)) return NaN;
  const calendar: string = value.slice(0, 19);
  const localWall: Date = new Date(calendar + 'Z');
  if (!Number.isFinite(localWall.getTime()) || localWall.toISOString().slice(0, 19) !== calendar) return NaN;
  return Date.parse(value);
}

interface AdvisoryEvidence {
  readonly inputSha256: string;
  readonly dbImage: string;
  readonly dbSha256: string;
  readonly dbUpdatedAt: string;
  readonly dbNextUpdate: string;
  readonly findings: number;
  readonly uniquePublicCves: number;
  readonly bySeverity: Readonly<Record<string, number>>;
}

function assertAdvisoryEvidence(value: unknown): AdvisoryEvidence {
  const record: Record<string, unknown> = isRecord(value) ? value : {};
  const inputSha256: unknown = record['inputSha256'];
  const dbImage: unknown = record['dbImage'];
  const dbSha256: unknown = record['dbSha256'];
  const dbUpdatedAt: unknown = record['dbUpdatedAt'];
  const dbNextUpdate: unknown = record['dbNextUpdate'];
  const findings: unknown = record['findings'];
  const uniquePublicCves: unknown = record['uniquePublicCves'];
  const bySeverity: unknown = record['bySeverity'];
  const count = (entry: unknown): entry is number =>
    Number.isSafeInteger(entry) && isBounded(entry, 1_000_000);
  const dbStart: number = receiptTimestamp(dbUpdatedAt);
  const dbEnd: number = receiptTimestamp(dbNextUpdate);
  const bySeverityRecord: Record<string, unknown> = isRecord(bySeverity) ? bySeverity : {};
  const severityValues: unknown[] = Object.values(bySeverityRecord);
  if (!validSha256(inputSha256) || !validSha256(dbSha256)
      || typeof dbImage !== 'string' || !/^ghcr\.io\/aquasecurity\/trivy-db@sha256:[a-f0-9]{64}$/.test(dbImage)
      || typeof dbUpdatedAt !== 'string' || typeof dbNextUpdate !== 'string'
      || !Number.isFinite(dbStart) || !Number.isFinite(dbEnd) || dbStart >= dbEnd
      || !exactKeys(bySeverity, TRIVY_SEVERITIES)
      || !count(findings) || !count(uniquePublicCves)
      || !severityValues.every((entry: unknown): boolean => count(entry))
      || uniquePublicCves > findings) {
    throw new Error('Inconsistent Trivy SBOM advisory counts or database timestamps.');
  }
  const bySeverityCounts: Record<string, number> = {};
  let severityTotal: number = 0;
  for (const label of TRIVY_SEVERITIES) {
    const entry: unknown = bySeverityRecord[label];
    if (!count(entry)) {
      throw new Error('Inconsistent Trivy SBOM advisory counts or database timestamps.');
    }
    bySeverityCounts[label] = entry;
    severityTotal += entry;
  }
  if (severityTotal !== findings) {
    throw new Error('Inconsistent Trivy SBOM advisory counts or database timestamps.');
  }
  return {
    inputSha256, dbImage, dbSha256, dbUpdatedAt, dbNextUpdate, findings, uniquePublicCves,
    bySeverity: bySeverityCounts,
  };
}

function advisoryCountLines({ findings, uniquePublicCves, bySeverity }: AdvisoryEvidence): string[] {
  return [
    `所見 ${String(findings)} 件 ／ 重複を除いた公開 CVE ${String(uniquePublicCves)} 件`,
    TRIVY_SEVERITIES.map((label: string): string => `${label} ${String(bySeverity[label] ?? 0)} 件`).join(' ／ '),
  ];
}

function advisoryDatabaseLines({ dbImage, dbSha256, dbUpdatedAt, dbNextUpdate }: AdvisoryEvidence): string[] {
  return [
    `データベース: ${dbImage}`, `データベースファイル SHA-256: ${dbSha256}`,
    `記録されたデータベース更新日時: ${dbUpdatedAt}`, `記録された次回更新日時: ${dbNextUpdate}`,
  ];
}

function cloudSbomAdvisoriesSections(receipt: unknown): Section[] {
  if (!isRecord(receipt)) throw new Error('Invalid Cloud Run Trivy SBOM advisory receipt.');
  const fixture: unknown = receipt['fixture'];
  const imageDigest: unknown = receipt['imageDigest'];
  const anonymousHttp: unknown = receipt['anonymousHttp'];
  const fixtureHttp: unknown = receipt['fixtureHttp'];
  const fixtureRecord: Record<string, unknown> | undefined = isRecord(fixture) ? fixture : undefined;
  const fixtureScope: unknown = fixtureRecord?.['scope'];
  const fixtureRevision: unknown = fixtureRecord?.['revision'];
  const fixtureElapsedMs: unknown = fixtureRecord?.['elapsedMs'];
  const fixtureToolImage: unknown = fixtureRecord?.['toolImage'];
  if (!exactKeys(receipt, ['fixture', 'imageDigest', 'anonymousHttp', 'fixtureHttp'])
      || !exactKeys(fixture, ['scope', 'revision', 'elapsedMs', 'toolImage', ...TRIVY_ADVISORY_FIELDS])
      || fixtureScope !== 'approved-sbom-advisory-correlation' || anonymousHttp !== 403 || fixtureHttp !== 200
      || typeof fixtureRevision !== 'string' || fixtureRevision.length > 63
      || !/^portfolio-trivy-advisories-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(fixtureRevision)
      || typeof imageDigest !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(imageDigest)
      || fixtureToolImage !== SBOM_TRIVY_IMAGE || !Number.isSafeInteger(fixtureElapsedMs)
      || !isBounded(fixtureElapsedMs, 120_000)) {
    throw new Error('Invalid Cloud Run Trivy SBOM advisory receipt.');
  }
  const advisoryEvidence: AdvisoryEvidence = assertAdvisoryEvidence(fixture);
  return [
    { heading: '適用範囲', lines: [
      '承認済み SBOM の構成部品を、記録された Trivy 脆弱性データベースと照合した管理者向けの集計です。',
      '所見数には同じ CVE が複数の部品に該当した件数を含みます。稼働環境への影響、実サイトの安全性、サイト診断の採点は対象外です。',
    ] },
    { heading: '照合結果', lines: [
      ...advisoryCountLines(advisoryEvidence),
      `照合時間: ${duration(fixtureElapsedMs)} 秒`, `入力 SBOM SHA-256: ${advisoryEvidence.inputSha256}`,
    ] },
    { heading: 'データと実行の証跡', lines: [
      `Cloud Run リビジョン: ${fixtureRevision}`, `実行イメージ: ${imageDigest}`, `Trivy: ${fixtureToolImage}`,
      `匿名リクエスト HTTP ${String(anonymousHttp)} ／ 照合 HTTP ${String(fixtureHttp)}`,
      ...advisoryDatabaseLines(advisoryEvidence),
    ] },
  ];
}

function approvedTlsSections(receipt: unknown): Section[] {
  if (!isRecord(receipt)) throw new Error('Invalid approved-host TLS protocol observation.');
  const observation: unknown = receipt['observation'];
  const container: unknown = receipt['container'];
  const observationRecord: Record<string, unknown> = isRecord(observation) ? observation : {};
  const containerRecord: Record<string, unknown> = isRecord(container) ? container : {};
  const observationScope: unknown = observationRecord['scope'];
  const observationTarget: unknown = observationRecord['target'];
  const observationIp: unknown = observationRecord['ip'];
  const protocols: unknown = observationRecord['protocols'];
  const protocolsRecord: Record<string, unknown> = isRecord(protocols) ? protocols : {};
  const observationElapsedMs: unknown = observationRecord['elapsedMs'];
  const observationPeakBytes: unknown = observationRecord['peakBytes'];
  const observationToolExit: unknown = observationRecord['toolExit'];
  const containerId: unknown = containerRecord['container'];
  const containerImage: unknown = containerRecord['image'];
  const containerNetwork: unknown = containerRecord['network'];
  const containerExit: unknown = containerRecord['exit'];
  const containerOom: unknown = containerRecord['oom'];
  if (!exactKeys(receipt, ['observation', 'container'])
      || !exactKeys(observation, ['scope', 'target', 'ip', 'protocols', 'elapsedMs', 'peakBytes', 'toolExit'])
      || observationScope !== 'approved-host-protocol-configuration'
      || observationTarget !== APPROVED_TLS_TARGET || observationIp !== APPROVED_TLS_IP
      || !exactKeys(protocols, [...TLS_PROTOCOL_LABELS.keys()])
      || !Object.values(protocolsRecord).every((status: unknown): boolean =>
        typeof status === 'string' && TLS_OBSERVATION_LABELS.has(status))
      || !Number.isSafeInteger(observationElapsedMs) || !isBounded(observationElapsedMs, 50_000)
      || observationElapsedMs < 1
      || !Number.isSafeInteger(observationPeakBytes) || !isBounded(observationPeakBytes, 16 * 1024 ** 3)
      || observationPeakBytes < 1
      || (observationToolExit !== 0 && observationToolExit !== 1)
      || !exactKeys(container, ['container', 'image', 'network', 'exit', 'oom'])
      || !validSha256(containerId) || typeof containerImage !== 'string'
      || !/^sha256:[a-f0-9]{64}$/.test(containerImage)
      || containerNetwork !== 'securi-public' || containerExit !== 0 || containerOom !== false) {
    throw new Error('Invalid approved-host TLS protocol observation.');
  }
  return [
    { heading: '適用範囲', lines: [
      `承認済み対象: ${observationTarget}`, `観測した接続先 IPv4: ${observationIp}`,
      '記録した接続先の TLS プロトコル提供状況を表示します。攻撃による検証、暗号スイートの網羅、証明書の状態、サイトの採点は対象外です。',
    ] },
    { heading: 'プロトコルの提供状況', lines: [...TLS_PROTOCOL_LABELS].map(([key, label]): string => {
      const protocolStatus: unknown = protocolsRecord[key];
      const statusLabel: string = typeof protocolStatus === 'string'
        ? (TLS_OBSERVATION_LABELS.get(protocolStatus) ?? '') : '';
      return `${label}: ${statusLabel}`;
    }) },
    { heading: '保存済みの実行証跡', lines: [
      `ツール終了コード: ${String(observationToolExit)} ／ コンテナ終了コード: ${String(containerExit)}`,
      `実行時間: ${duration(observationElapsedMs)} 秒 ／ メモリ最大: ${mib(observationPeakBytes)} MiB`,
      `使用したコンテナネットワーク: ${containerNetwork}`,
      `コンテナ ID: ${containerId}`, `実行イメージ: ${containerImage}`,
    ] },
  ];
}

const CLOUD_REPORTS: ReadonlyMap<string, readonly [string, SectionRenderer]> = new Map([
  ['approved-dockerfile-config', [CLOUD_TITLE, cloudTrivySections]],
  ['synthetic-fixture', [CLOUD_CRYPTO_TITLE, cloudCryptoSections]],
  ['fixed-loopback-tls-protocol-fixture', [CLOUD_TLS_TITLE, cloudTlsSections]],
  ['approved-image-sbom', [CLOUD_SBOM_TITLE, cloudSbomSections]],
  ['approved-javascript-archive', [CLOUD_RETIRE_TITLE, cloudRetireSections]],
  ['approved-sbom-advisory-correlation', [CLOUD_SBOM_ADVISORIES_TITLE, cloudSbomAdvisoriesSections]],
]);

async function main(): Promise<void> {
  const [file, directory, ...extra]: string[] = process.argv.slice(2);
  if (file === undefined || file === '' || directory === undefined || directory === '' || extra.length > 0) {
    throw new Error('Usage: render-engine-profile.mjs <profile.json> <new-output-directory>');
  }
  const stat = await lstat(file);
  if (!stat.isFile() || stat.size < 1 || stat.size > 256 * 1024) throw new Error('Expected a small regular profile file.');
  const profile: unknown = JSON.parse(await readFile(file, 'utf8'));
  const profileRecord: Record<string, unknown> | undefined = isRecord(profile) ? profile : undefined;
  const observation: unknown = profileRecord?.['observation'];
  const observationRecord: Record<string, unknown> | undefined = isRecord(observation) ? observation : undefined;
  const fixtureValue: unknown = profileRecord?.['fixture'];
  const fixtureRecord: Record<string, unknown> | undefined = isRecord(fixtureValue) ? fixtureValue : undefined;
  const fixtureScope: unknown = fixtureRecord?.['scope'];
  const cloudEntry: readonly [string, SectionRenderer] | undefined =
    typeof fixtureScope === 'string' ? CLOUD_REPORTS.get(fixtureScope) : undefined;
  const [TITLE, renderSections]: readonly [string, SectionRenderer] =
    observationRecord?.['scope'] === 'approved-host-protocol-configuration'
      ? [APPROVED_TLS_TITLE, approvedTlsSections]
      : cloudEntry ?? [profileRecord?.['mode'] === 'serial-vps-offline' ? VPS_TITLE : LOCAL_TITLE, executionSections];
  const sections: Section[] = renderSections(profile);
  const html: string = `<!doctype html><html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>${TITLE}</title><style>body{max-width:52rem;margin:2rem auto;padding:0 1rem;font:16px/1.6 system-ui;color:#142b2a}section{border-top:1px solid #d7e0dc;padding:1rem 0}h2{font-size:1.1rem;margin:0 0 .4rem}p{margin:.3rem 0}</style></head><body><main><h1>${TITLE}</h1>${sections.map(({ heading, lines }: Section): string =>
    `<section><h2>${escapeHtml(heading)}</h2>${lines.map((line: string): string => `<p>${escapeHtml(line)}</p>`).join('')}</section>`).join('')}</main></body></html>`;
  const pdf = renderExecutionEvidencePdf(TITLE, sections);
  const output: string = resolve(directory);
  await mkdir(output, { mode: 0o700 });
  await writeFile(join(output, 'execution.html'), html, { flag: 'wx', mode: 0o600 });
  await writeFile(join(output, 'execution.pdf'), pdf, { flag: 'wx', mode: 0o600 });
}

main().catch((error: unknown): void => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
