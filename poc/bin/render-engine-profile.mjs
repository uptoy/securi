import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import { lstat, mkdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { escapeHtml, renderExecutionEvidencePdf } from '../src/web-report.mjs';

const LABELS = new Map([
  ['release-feeds', 'KEV・EOL データ検証'],
  ['tls-archive', 'testssl.sh 保存証跡の検証'],
  ['retire', 'Retire.js ローカルファイル解析'],
  ['offline-report', '隔離 Playwright 再生と帳票'],
  ['ocsp-offline', 'OpenSSL OCSP 証跡検証'],
  ['crl-offline', 'OpenSSL CRL 証跡検証'],
  ['trivy-config', 'Trivy Dockerfile 設定検査'],
]);
const VPS_LABELS = new Map([
  ['tls-loopback', 'testssl.sh 固定ループバックの TLS 合成試験'],
  ['playwright-fixture', 'Playwright 隔離ブラウザー再生の合成試験'],
  ['trivy-config', LABELS.get('trivy-config')],
  ['trivy-sbom', 'Trivy 承認済みイメージの SBOM 生成'],
  ['trivy-advisories', 'Trivy 承認済み SBOM の脆弱性照合'],
  ['retire', 'Retire.js 保存済み JavaScript の照合'],
  ['ocsp-offline', LABELS.get('ocsp-offline')],
  ['crl-offline', LABELS.get('crl-offline')],
]);
const CERTIFICATES = new Map([
  ['verified-good', '提出された OCSP 証跡は正常'],
  ['verified-revoked', '提出された証跡に失効記録あり'],
  ['verified-not-listed', '提出された CRL に掲載なし'],
]);
const LOCAL_TITLE = 'ローカル診断ツールの実行証跡';
const VPS_TITLE = 'VPS オフライン診断ツールの実行証跡';
const APPROVED_TLS_TITLE = 'VPS 承認済みホストの TLS プロトコル構成（管理者向け）';
const APPROVED_TLS_TARGET = getOwnTarget();
// Host-local setting (not in git). Unset => empty => no observation matches (fails closed).
const APPROVED_TLS_IP = process.env.SECURI_TLS_TARGET_IP ?? '';
const TLS_PROTOCOL_LABELS = new Map([
  ['SSLv2', 'SSL 2.0'], ['SSLv3', 'SSL 3.0'], ['TLS1', 'TLS 1.0'],
  ['TLS1_1', 'TLS 1.1'], ['TLS1_2', 'TLS 1.2'], ['TLS1_3', 'TLS 1.3'],
]);
const TLS_OBSERVATION_LABELS = new Map([
  ['offered', '提供あり'], ['not-offered', '提供なし'], ['unverified', '未確認'],
]);
const CLOUD_TITLE = 'Cloud Run 内部構成検査の実行証跡';
const CLOUD_CRYPTO_TITLE = 'Cloud Run 証明書失効検証器の合成試験';
const CLOUD_TLS_TITLE = 'Cloud Run testssl.sh の TLS 構成合成試験';
const CLOUD_SBOM_TITLE = 'Cloud Run Trivy のイメージ構成一覧（管理者向け）';
const CLOUD_RETIRE_TITLE = 'Cloud Run Retire.js の保存済み JavaScript 照合（管理者向け）';
const CLOUD_SBOM_ADVISORIES_TITLE = 'Cloud Run Trivy の SBOM 脆弱性照合（管理者向け）';
const SBOM_TRIVY_IMAGE = 'aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36';
const RETIRE_APPROVED_ARCHIVE = `simple-${getOwnHost()}_-20261212-184808`;
const TRIVY_SEVERITIES = ['UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const SBOM_SUMMARY_FIELDS = ['components', 'imageArchiveSha256', 'sbomSha256', 'specVersion'];
const TRIVY_ADVISORY_FIELDS = [
  'inputSha256', 'dbImage', 'dbSha256', 'dbUpdatedAt', 'dbNextUpdate', 'findings', 'uniquePublicCves', 'bySeverity',
];
const CRYPTO_CASES = [
  { tool: 'ocsp', input: 'good.ocsp.der', exit: 0, status: 'verified-good', label: 'OCSP 正常応答' },
  { tool: 'ocsp', input: 'revoked.ocsp.der', exit: 1, status: 'verified-revoked', label: 'OCSP 失効応答' },
  { tool: 'ocsp', input: 'bad.der', exit: 2, status: 'unverified', label: 'OCSP 不正 DER' },
  { tool: 'crl', input: 'good.crl.der', exit: 0, status: 'verified-not-listed', label: 'CRL 非掲載' },
  { tool: 'crl', input: 'revoked.crl.der', exit: 1, status: 'verified-revoked', label: 'CRL 失効掲載' },
  { tool: 'crl', input: 'bad.der', exit: 2, status: 'unverified', label: 'CRL 不正 DER' },
];
const mib = (value) => (value / 1_048_576).toFixed(1);
const duration = (value) => (value / 1000).toFixed(3);
const isBounded = (value, upper) => typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= upper;

function vpsImage(value) {
  return typeof value === 'string' && value.length <= 256
    && /^(?:[a-z0-9][a-z0-9./:_-]*@)?sha256:[a-f0-9]{64}$/.test(value);
}

function vpsResourceLines(row) {
  const { resources, containerResources: container } = row;
  const optionalMetrics = (record, limits) => record == null || (typeof record === 'object' && !Array.isArray(record)
    && limits.every(([key, upper]) => record[key] == null || isBounded(record[key], upper)));
  const maxBytes = 16 * 1024 ** 3;
  if (!optionalMetrics(resources, [['peakRssBytes', maxBytes], ['userCpuMs', 1_200_000], ['systemCpuMs', 1_200_000]])
      || !optionalMetrics(container, [['peakMemoryBytes', maxBytes], ['memoryLimitBytes', maxBytes],
        ['cpuUsageMicroseconds', 1_200_000_000], ['wallMs', 120_000]])
      || (row.image !== undefined && !vpsImage(row.image))) {
    throw new Error('Invalid VPS image or resource measurements.');
  }
  const lines = [];
  if (row.image) lines.push(`実行イメージ: ${row.image}`);
  if (resources?.userCpuMs != null && resources.systemCpuMs != null) {
    lines.push(`ホスト側 CPU 時間: ${duration(resources.userCpuMs + resources.systemCpuMs)} 秒`);
  }
  if (container?.wallMs != null) lines.push(`コンテナ内の経過時間: ${duration(container.wallMs)} 秒`);
  if (container?.cpuUsageMicroseconds != null) lines.push(`コンテナの CPU 使用時間: ${duration(container.cpuUsageMicroseconds / 1000)} 秒`);
  if (container?.memoryLimitBytes != null) lines.push(`コンテナのメモリ上限: ${mib(container.memoryLimitBytes)} MiB`);
  return lines;
}

function vpsFixtureLines(row) {
  const evidence = row.toolEvidence;
  if (row.engine === 'trivy-sbom' || row.engine === 'trivy-advisories') return vpsTrivyLines(row, evidence);
  if (evidence === undefined) return [];
  if (row.engine === 'tls-loopback') {
    if (!exactKeys(evidence, ['kind', 'tls12', 'tls13']) || evidence.kind !== 'tls-loopback'
        || typeof evidence.tls12 !== 'boolean' || typeof evidence.tls13 !== 'boolean') {
      throw new Error('Invalid VPS loopback TLS evidence.');
    }
    return [`合成サーバーの応答: TLS 1.2 ${evidence.tls12 ? '提供あり' : '未確認'} ／ TLS 1.3 ${evidence.tls13 ? '提供あり' : '未確認'}`];
  }
  if (row.engine === 'playwright-fixture') {
    if (!exactKeys(evidence, ['kind', 'scripts', 'cookies']) || evidence.kind !== 'playwright-fixture'
        || ![evidence.scripts, evidence.cookies].every(value => Number.isSafeInteger(value) && isBounded(value, 100))) {
      throw new Error('Invalid VPS browser replay evidence.');
    }
    return [`合成素材の再生: スクリプト ${evidence.scripts} 件 ／ Cookie ${evidence.cookies} 件`];
  }
  const count = value => Number.isSafeInteger(value) && isBounded(value, 10_000);
  if (row.engine === 'trivy-config' && (evidence?.kind !== 'dockerfile-misconfiguration' || !count(evidence.findings))) {
    throw new Error('Invalid VPS Dockerfile evidence.');
  }
  if (row.engine === 'retire' && (evidence?.kind !== 'retire-js-offline' || !count(evidence.inputs)
      || evidence.inputs < 1 || evidence.inputs > 16 || !count(evidence.uniqueCveIds))) {
    throw new Error('Invalid VPS Retire.js evidence.');
  }
  return [];
}

function vpsTrivyLines(row, evidence) {
  if (row.outcome === 'failed' && evidence === undefined) return [];
  if (row.engine === 'trivy-sbom') {
    if (row.outcome !== 'completed' || !exactKeys(evidence, ['kind', ...SBOM_SUMMARY_FIELDS])
        || evidence.kind !== 'approved-image-sbom') throw new Error('Invalid VPS Trivy SBOM evidence.');
    assertSbomEvidence(evidence);
    return [...sbomSummaryLines(evidence), '承認済みイメージアーカイブの構成一覧です。'];
  }
  if (row.outcome !== 'completed' || !exactKeys(evidence, ['kind', ...TRIVY_ADVISORY_FIELDS])
      || evidence.kind !== 'approved-sbom-advisory-correlation') throw new Error('Invalid VPS Trivy advisory evidence.');
  assertAdvisoryEvidence(evidence);
  return [
    ...advisoryCountLines(evidence), `入力 SBOM SHA-256: ${evidence.inputSha256}`,
    ...advisoryDatabaseLines(evidence),
    '照合結果は承認済み SBOM と使用したデータベースに限ります。個別の所見は出力しません。',
  ];
}

function vpsCertificateLines(row) {
  if (row.certificateStatus === undefined) return [];
  const successful = row.engine === 'ocsp-offline' ? 'verified-good'
    : row.engine === 'crl-offline' ? 'verified-not-listed' : null;
  if (!successful || ![successful, 'verified-revoked', 'unverified'].includes(row.certificateStatus)) {
    throw new Error('Invalid VPS certificate status.');
  }
  return row.certificateStatus === 'unverified' ? ['提出された証跡で失効状態は未確認'] : [];
}

function executionSections(profile) {
  const vps = profile?.mode === 'serial-vps-offline';
  if ((!vps && profile?.mode !== 'serial-local-offline') || !Array.isArray(profile.results)
      || !profile.results.length || profile.results.length > 24) throw new Error('Invalid local execution profile.');
  if (vps && ((profile.image !== undefined && !vpsImage(profile.image))
      || (profile.measuredAt !== undefined && !Number.isFinite(receiptTimestamp(profile.measuredAt))))) {
    throw new Error('Invalid VPS execution profile provenance.');
  }
  const sections = [{
    heading: '適用範囲',
    lines: vps ? [
      'VPS 上で合成素材または承認済みの保存データを使い、固定されたオフライン処理を直列に実行した記録です。',
      '実サイトの脆弱性・失効状態、Cloud Run の性能・費用、公開診断の採点は対象外です。',
      ...(profile.measuredAt ? [`計測日時: ${profile.measuredAt}`] : []),
      ...(profile.image ? [`実行イメージ: ${profile.image}`] : []),
    ] : ['固定されたローカル処理の実行結果です。実サイトの脆弱性、失効状態、クラウドでの性能は評価しません。'],
  }];
  for (const [index, row] of profile.results.entries()) {
    const name = (vps ? VPS_LABELS : LABELS).get(row?.engine);
    if (!name || !['completed', 'failed'].includes(row.outcome) || !isBounded(row.wallMs, 120_000)) {
      throw new Error('Invalid local tool result.');
    }
    const lines = [`実行: ${row.outcome === 'completed' ? '完了' : '失敗'} ／ ホスト経過時間: ${duration(row.wallMs)} 秒`];
    if (isBounded(row.resources?.peakRssBytes, 16 * 1024 ** 3)) {
      lines.push(`ホストプロセス最大 RSS: ${mib(row.resources.peakRssBytes)} MiB（コンテナ全体とは別）`);
    }
    const peak = row.containerResources?.peakMemoryBytes ?? row.toolEvidence?.memory?.peakBytes;
    if (isBounded(peak, 16 * 1024 ** 3)) lines.push(`コンテナ最大メモリ: ${mib(peak)} MiB`);
    if (vps) lines.push(...vpsResourceLines(row), ...vpsFixtureLines(row), ...vpsCertificateLines(row));
    if (CERTIFICATES.has(row.certificateStatus)) lines.push(CERTIFICATES.get(row.certificateStatus));
    if (row.toolEvidence?.kind === 'dockerfile-misconfiguration' && isBounded(row.toolEvidence.findings, 10000)) {
      lines.push(`Dockerfile の設定指摘: ${row.toolEvidence.findings} 件`);
    }
    if (row.toolEvidence?.kind === 'retire-js-offline') {
      if (isBounded(row.toolEvidence.inputs, 16)) lines.push(`検査入力: ${row.toolEvidence.inputs} 件`);
      if (isBounded(row.toolEvidence.uniqueCveIds, 10000)) lines.push(`入力から得た CVE 候補 ID: ${row.toolEvidence.uniqueCveIds} 件`);
    }
    sections.push({ heading: `${index + 1}. ${name}`, lines });
  }
  if (!vps && isBounded(profile.cloudRunEstimate?.totalJpy, 1e12)) {
    sections.push({ heading: '費用試算', lines: [
      `入力条件に基づく Cloud Run 試算: ${profile.cloudRunEstimate.totalJpy.toFixed(2)} 円`,
      'ローカル実測時間から実請求額は確定できません。無料枠・転送・保管・再試行は別です。',
    ] });
  }
  return sections;
}

function cloudTrivySections(receipt) {
  const { fixture, imageDigest, anonymousHttp, wrongMethodHttp, fixtureHttp } = receipt;
  const evidence = fixture?.evidence;
  const counts = evidence?.checks;
  const hash = /^[a-f0-9]{64}$/;
  if (fixture?.scope !== 'approved-dockerfile-config' || fixture.exit !== 0
      || !/^portfolio-trivy-config-[a-z0-9-]+$/.test(fixture.revision ?? '')
      || anonymousHttp !== 403 || wrongMethodHttp !== 404 || fixtureHttp !== 200
      || !/^sha256:[a-f0-9]{64}$/.test(imageDigest ?? '') || !isBounded(fixture.elapsedMs, 40_000)
      || evidence?.kind !== 'dockerfile-misconfiguration' || !hash.test(evidence.inputSha256 ?? '')
      || !/^aquasec\/trivy@sha256:[a-f0-9]{64}$/.test(evidence.image ?? '')
      || ![counts?.passed, counts?.failed, counts?.excepted].every(n => Number.isSafeInteger(n) && isBounded(n, 10_000))
      || counts.passed + counts.failed + counts.excepted === 0 || evidence.findings !== counts.failed) {
    throw new Error('Invalid Cloud Run Trivy receipt.');
  }
  return [
    { heading: '適用範囲', lines: ['承認済み Dockerfile の構成検査です。サイト診断の採点には含めません。'] },
    { heading: 'Trivy の実行結果', lines: [
      `Cloud Run リビジョン: ${fixture.revision}`, `検査時間: ${duration(fixture.elapsedMs)} 秒`,
      `通過 ${counts.passed} 件 ／ 指摘 ${counts.failed} 件 ／ 例外 ${counts.excepted} 件`,
      `入力 SHA-256: ${evidence.inputSha256}`, `実行イメージ: ${imageDigest}`, `Trivy: ${evidence.image}`,
    ] },
  ];
}

function exactKeys(value, required) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === required.length && required.every(key => Object.hasOwn(value, key));
}

function validSha256(value) {
  return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
}

function cloudCryptoSections(receipt) {
  const { fixture, imageDigest, anonymousHttp, fixtureHttp } = receipt;
  if (!exactKeys(receipt, ['fixture', 'imageDigest', 'anonymousHttp', 'fixtureHttp'])
      || !exactKeys(fixture, ['revision', 'scope', 'cases']) || fixture.scope !== 'synthetic-fixture'
      || typeof fixture.revision !== 'string' || fixture.revision.length > 63
      || !/^portfolio-crypto-fixture-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(fixture.revision)
      || anonymousHttp !== 403 || fixtureHttp !== 200
      || typeof imageDigest !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(imageDigest)
      || !Array.isArray(fixture.cases) || fixture.cases.length !== CRYPTO_CASES.length) {
    throw new Error('Invalid Cloud Run crypto fixture receipt.');
  }
  const cases = CRYPTO_CASES.map(({ tool, input, exit, status, label }) => {
    const matches = fixture.cases.filter(row => row?.tool === tool && row?.input === input);
    const [row] = matches;
    if (matches.length !== 1 || !exactKeys(row, ['tool', 'input', 'passed', 'exit', 'status', 'elapsedMs'])
        || row.passed !== true || row.exit !== exit || row.status !== status
        || !Number.isSafeInteger(row.elapsedMs) || !isBounded(row.elapsedMs, 40_000)) {
      throw new Error('Invalid or incomplete Cloud Run crypto fixture cases.');
    }
    return { heading: label, lines: [`判定: ${status} ／ 終了コード ${exit} ／ 実行時間 ${duration(row.elapsedMs)} 秒`] };
  });
  return [
    { heading: '適用範囲', lines: [
      '合成証明書と合成失効証跡を使用した、検証器の動作試験です。実サイトの証明書の失効状態や安全性は未評価です。',
      '合成の不正 DER を未確認とした結果も、期待どおりの試験成功に含まれます。',
    ] },
    { heading: 'Cloud Run の実行証跡', lines: [
      `リビジョン: ${fixture.revision}`, `実行イメージ: ${imageDigest}`,
      `匿名リクエスト HTTP ${anonymousHttp} ／ 合成試験 HTTP ${fixtureHttp}`,
      `期待結果と一致 ${cases.length} / ${CRYPTO_CASES.length} 件`,
    ] },
    ...cases,
  ];
}

function cloudTlsSections(receipt) {
  const { fixture, imageDigest, sourceCommit, anonymousHttp, fixtureHttp } = receipt;
  if (!exactKeys(receipt, ['fixture', 'imageDigest', 'sourceCommit', 'anonymousHttp', 'fixtureHttp'])
      || !exactKeys(fixture, ['revision', 'scope', 'elapsedMs', 'protocols', 'scanCompleted', 'passed'])
      || fixture.scope !== 'fixed-loopback-tls-protocol-fixture'
      || typeof fixture.revision !== 'string' || fixture.revision.length > 63
      || !/^portfolio-tls-protocol-fixture-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(fixture.revision)
      || typeof imageDigest !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(imageDigest)
      || typeof sourceCommit !== 'string' || !/^[a-f0-9]{40}$/.test(sourceCommit)
      || anonymousHttp !== 403 || fixtureHttp !== 200
      || !Number.isSafeInteger(fixture.elapsedMs) || !isBounded(fixture.elapsedMs, 30_000)
      || fixture.scanCompleted !== true || fixture.passed !== true
      || !exactKeys(fixture.protocols, ['TLS1_2', 'TLS1_3'])
      || fixture.protocols.TLS1_2 !== true || fixture.protocols.TLS1_3 !== true) {
    throw new Error('Invalid Cloud Run loopback TLS fixture receipt.');
  }
  return [
    { heading: '適用範囲', lines: [
      'コンテナ内の固定ループバックに置いた合成 TLS サーバーを対象とする構成試験です。',
      '外部サイトの TLS 構成、暗号スイート、証明書の状態は未評価です。サイト診断の採点には含めません。',
    ] },
    { heading: 'Cloud Run の実行証跡', lines: [
      `リビジョン: ${fixture.revision}`, `実行イメージ: ${imageDigest}`, `testssl.sh コミット: ${sourceCommit}`,
      `匿名リクエスト HTTP ${anonymousHttp} ／ 合成試験 HTTP ${fixtureHttp}`,
      `プロトコル検査完了 ／ 実行時間 ${duration(fixture.elapsedMs)} 秒`,
    ] },
    { heading: '合成サーバーの応答', lines: ['TLS 1.2: 提供あり', 'TLS 1.3: 提供あり'] },
  ];
}

function assertSbomEvidence({ imageArchiveSha256, sbomSha256, specVersion, components }) {
  if (![imageArchiveSha256, sbomSha256].every(validSha256) || specVersion !== '1.7'
      || !Number.isSafeInteger(components) || components < 1 || components > 100_000) {
    throw new Error('Invalid Trivy SBOM provenance or inventory count.');
  }
}

function sbomSummaryLines({ imageArchiveSha256, sbomSha256, specVersion, components }) {
  return [
    `形式: CycloneDX ${specVersion}`, `コンポーネント ${components} 件`,
    `入力イメージアーカイブ SHA-256: ${imageArchiveSha256}`, `生成した SBOM SHA-256: ${sbomSha256}`,
  ];
}

function cloudSbomSections(receipt) {
  const { fixture, imageDigest, anonymousHttp, fixtureHttp } = receipt;
  if (!exactKeys(receipt, ['fixture', 'imageDigest', 'anonymousHttp', 'fixtureHttp'])
      || !exactKeys(fixture, ['scope', 'revision', 'format', 'elapsedMs', 'toolImage', ...SBOM_SUMMARY_FIELDS])
      || fixture.scope !== 'approved-image-sbom' || anonymousHttp !== 403 || fixtureHttp !== 200
      || typeof fixture.revision !== 'string' || fixture.revision.length > 63
      || !/^portfolio-trivy-sbom-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(fixture.revision)
      || typeof imageDigest !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(imageDigest)
      || fixture.format !== 'CycloneDX' || fixture.toolImage !== SBOM_TRIVY_IMAGE
      || !Number.isSafeInteger(fixture.elapsedMs) || !isBounded(fixture.elapsedMs, 120_000)) {
    throw new Error('Invalid Cloud Run Trivy SBOM receipt.');
  }
  assertSbomEvidence(fixture);
  return [
    { heading: '適用範囲', lines: [
      '承認済みコンテナイメージのアーカイブから、ソフトウェア構成一覧を生成しました。',
      '脆弱性照合、実際に稼働中のイメージとの同一性、サイト診断の採点は対象外です。',
    ] },
    { heading: 'SBOM の生成結果', lines: [
      ...sbomSummaryLines(fixture), `生成時間: ${duration(fixture.elapsedMs)} 秒`,
    ] },
    { heading: 'Cloud Run の実行証跡', lines: [
      `リビジョン: ${fixture.revision}`, `実行イメージ: ${imageDigest}`, `Trivy: ${fixture.toolImage}`,
      `匿名リクエスト HTTP ${anonymousHttp} ／ SBOM 生成 HTTP ${fixtureHttp}`,
    ] },
  ];
}

function cloudRetireSections(receipt) {
  const { fixture, imageDigest, anonymousHttp, fixtureHttp } = receipt;
  const hash = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
  if (!exactKeys(receipt, ['fixture', 'imageDigest', 'anonymousHttp', 'fixtureHttp'])
      || !exactKeys(fixture, ['scope', 'revision', 'archive', 'version', 'repository', 'nodeNetworkDenied',
        'inputs', 'detectedInputs', 'cves', 'elapsedMs'])
      || fixture.scope !== 'approved-javascript-archive' || fixture.archive !== RETIRE_APPROVED_ARCHIVE
      || fixture.version !== '6.1.2' || fixture.nodeNetworkDenied !== true
      || anonymousHttp !== 403 || fixtureHttp !== 200
      || typeof fixture.revision !== 'string' || fixture.revision.length > 63
      || !/^portfolio-retire-archive-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(fixture.revision)
      || typeof imageDigest !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(imageDigest)
      || !Number.isSafeInteger(fixture.elapsedMs) || !isBounded(fixture.elapsedMs, 40_000)) {
    throw new Error('Invalid Cloud Run Retire.js archive receipt.');
  }
  const { repository, inputs, detectedInputs, cves } = fixture;
  if (!exactKeys(repository, ['source', 'commit', 'sha256', 'license', 'licenseSha256', 'noticeSha256'])
      || typeof repository.commit !== 'string' || !/^[a-f0-9]{40}$/.test(repository.commit)
      || repository.source !== `https://github.com/RetireJS/retire.js/blob/${repository.commit}/repository/jsrepository-v5.json`
      || repository.license !== 'Apache-2.0' || ![repository.sha256, repository.licenseSha256, repository.noticeSha256].every(hash)
      || !Array.isArray(inputs) || inputs.length < 1 || inputs.length > 16
      || !inputs.every((row, index) => exactKeys(row, ['input', 'bytes', 'sha256']) && row.input === index + 1
        && Number.isSafeInteger(row.bytes) && row.bytes > 0 && isBounded(row.bytes, 2 * 1024 ** 2) && hash(row.sha256))
      || !Array.isArray(detectedInputs) || detectedInputs.length > inputs.length
      || new Set(detectedInputs).size !== detectedInputs.length
      || !detectedInputs.every(index => Number.isInteger(index) && index >= 1 && index <= inputs.length)
      || !Array.isArray(cves) || cves.length > 10_000 || new Set(cves).size !== cves.length
      || !cves.every(id => typeof id === 'string' && /^CVE-\d{4}-\d{4,10}$/.test(id))
      || (cves.length > 0 && detectedInputs.length === 0)) {
    throw new Error('Invalid Retire.js sources or archived JavaScript results.');
  }
  return [
    { heading: '適用範囲', lines: [
      '承認済みの自社サイト由来の保存済み静的 JavaScript を、記載の照合データで確認しました。',
      '候補が 0 件でも、この入力と照合データで一致が無かった範囲に限ります。現在の配信内容、サイト全体の安全性、採点は対象外です。',
    ] },
    { heading: '照合結果', lines: [
      `保存アーカイブ: ${fixture.archive}`,
      `解析入力 ${inputs.length} 件 ／ ライブラリーの手がかりを検出した入力 ${detectedInputs.length} 件`,
      `照合データに一致した CVE 候補 ID ${cves.length} 件`,
      ...(cves.length ? [`${cves.length > 20 ? '先頭 20 件: ' : ''}${cves.slice(0, 20).join('、')}`] : []),
      `Retire.js ${fixture.version} ／ 解析時間 ${duration(fixture.elapsedMs)} 秒`,
    ] },
    { heading: '実行・出典の証跡', lines: [
      `Cloud Run リビジョン: ${fixture.revision}`, `実行イメージ: ${imageDigest}`,
      `匿名リクエスト HTTP ${anonymousHttp} ／ 照合 HTTP ${fixtureHttp}`,
      'Retire.js の Node プロセスはネットワークアクセスを拒否する設定で実行しました。',
      `照合データ: ${repository.source}`, `照合データ SHA-256: ${repository.sha256}`,
      `ライセンス: ${repository.license}`, `LICENSE SHA-256: ${repository.licenseSha256}`, `NOTICE SHA-256: ${repository.noticeSha256}`,
    ] },
  ];
}

function receiptTimestamp(value) {
  if (typeof value !== 'string'
      || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(value)) return NaN;
  const calendar = value.slice(0, 19);
  const localWall = new Date(calendar + 'Z');
  if (!Number.isFinite(localWall.getTime()) || localWall.toISOString().slice(0, 19) !== calendar) return NaN;
  return Date.parse(value);
}

function assertAdvisoryEvidence({ inputSha256, dbImage, dbSha256, dbUpdatedAt, dbNextUpdate, findings, uniquePublicCves, bySeverity }) {
  const count = value => Number.isSafeInteger(value) && isBounded(value, 1_000_000);
  const dbStart = receiptTimestamp(dbUpdatedAt);
  const dbEnd = receiptTimestamp(dbNextUpdate);
  if (![inputSha256, dbSha256].every(validSha256)
      || typeof dbImage !== 'string' || !/^ghcr\.io\/aquasecurity\/trivy-db@sha256:[a-f0-9]{64}$/.test(dbImage)
      || !Number.isFinite(dbStart) || !Number.isFinite(dbEnd) || dbStart >= dbEnd
      || !exactKeys(bySeverity, TRIVY_SEVERITIES)
      || ![findings, uniquePublicCves, ...Object.values(bySeverity)].every(count) || uniquePublicCves > findings
      || TRIVY_SEVERITIES.reduce((sum, label) => sum + bySeverity[label], 0) !== findings) {
    throw new Error('Inconsistent Trivy SBOM advisory counts or database timestamps.');
  }
}

function advisoryCountLines({ findings, uniquePublicCves, bySeverity }) {
  return [
    `所見 ${findings} 件 ／ 重複を除いた公開 CVE ${uniquePublicCves} 件`,
    TRIVY_SEVERITIES.map(label => `${label} ${bySeverity[label]} 件`).join(' ／ '),
  ];
}

function advisoryDatabaseLines({ dbImage, dbSha256, dbUpdatedAt, dbNextUpdate }) {
  return [
    `データベース: ${dbImage}`, `データベースファイル SHA-256: ${dbSha256}`,
    `記録されたデータベース更新日時: ${dbUpdatedAt}`, `記録された次回更新日時: ${dbNextUpdate}`,
  ];
}

function cloudSbomAdvisoriesSections(receipt) {
  const { fixture, imageDigest, anonymousHttp, fixtureHttp } = receipt;
  if (!exactKeys(receipt, ['fixture', 'imageDigest', 'anonymousHttp', 'fixtureHttp'])
      || !exactKeys(fixture, ['scope', 'revision', 'elapsedMs', 'toolImage', ...TRIVY_ADVISORY_FIELDS])
      || fixture.scope !== 'approved-sbom-advisory-correlation' || anonymousHttp !== 403 || fixtureHttp !== 200
      || typeof fixture.revision !== 'string' || fixture.revision.length > 63
      || !/^portfolio-trivy-advisories-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(fixture.revision)
      || typeof imageDigest !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(imageDigest)
      || fixture.toolImage !== SBOM_TRIVY_IMAGE || !Number.isSafeInteger(fixture.elapsedMs) || !isBounded(fixture.elapsedMs, 120_000)) {
    throw new Error('Invalid Cloud Run Trivy SBOM advisory receipt.');
  }
  assertAdvisoryEvidence(fixture);
  return [
    { heading: '適用範囲', lines: [
      '承認済み SBOM の構成部品を、記録された Trivy 脆弱性データベースと照合した管理者向けの集計です。',
      '所見数には同じ CVE が複数の部品に該当した件数を含みます。稼働環境への影響、実サイトの安全性、サイト診断の採点は対象外です。',
    ] },
    { heading: '照合結果', lines: [
      ...advisoryCountLines(fixture),
      `照合時間: ${duration(fixture.elapsedMs)} 秒`, `入力 SBOM SHA-256: ${fixture.inputSha256}`,
    ] },
    { heading: 'データと実行の証跡', lines: [
      `Cloud Run リビジョン: ${fixture.revision}`, `実行イメージ: ${imageDigest}`, `Trivy: ${fixture.toolImage}`,
      `匿名リクエスト HTTP ${anonymousHttp} ／ 照合 HTTP ${fixtureHttp}`,
      ...advisoryDatabaseLines(fixture),
    ] },
  ];
}

function approvedTlsSections(receipt) {
  const { observation, container } = receipt;
  if (!exactKeys(receipt, ['observation', 'container'])
      || !exactKeys(observation, ['scope', 'target', 'ip', 'protocols', 'elapsedMs', 'peakBytes', 'toolExit'])
      || observation.scope !== 'approved-host-protocol-configuration'
      || observation.target !== APPROVED_TLS_TARGET || observation.ip !== APPROVED_TLS_IP
      || !exactKeys(observation.protocols, [...TLS_PROTOCOL_LABELS.keys()])
      || !Object.values(observation.protocols).every(status => TLS_OBSERVATION_LABELS.has(status))
      || !Number.isSafeInteger(observation.elapsedMs) || observation.elapsedMs < 1 || !isBounded(observation.elapsedMs, 50_000)
      || !Number.isSafeInteger(observation.peakBytes) || observation.peakBytes < 1 || !isBounded(observation.peakBytes, 16 * 1024 ** 3)
      || ![0, 1].includes(observation.toolExit)
      || !exactKeys(container, ['container', 'image', 'network', 'exit', 'oom'])
      || !validSha256(container.container) || typeof container.image !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(container.image)
      || container.network !== 'securi-public' || container.exit !== 0 || container.oom !== false) {
    throw new Error('Invalid approved-host TLS protocol observation.');
  }
  return [
    { heading: '適用範囲', lines: [
      `承認済み対象: ${observation.target}`, `観測した接続先 IPv4: ${observation.ip}`,
      '記録した接続先の TLS プロトコル提供状況を表示します。攻撃による検証、暗号スイートの網羅、証明書の状態、サイトの採点は対象外です。',
    ] },
    { heading: 'プロトコルの提供状況', lines: [...TLS_PROTOCOL_LABELS].map(([key, label]) =>
      `${label}: ${TLS_OBSERVATION_LABELS.get(observation.protocols[key])}`) },
    { heading: '保存済みの実行証跡', lines: [
      `ツール終了コード: ${observation.toolExit} ／ コンテナ終了コード: ${container.exit}`,
      `実行時間: ${duration(observation.elapsedMs)} 秒 ／ メモリ最大: ${mib(observation.peakBytes)} MiB`,
      `使用したコンテナネットワーク: ${container.network}`,
      `コンテナ ID: ${container.container}`, `実行イメージ: ${container.image}`,
    ] },
  ];
}

const CLOUD_REPORTS = new Map([
  ['approved-dockerfile-config', [CLOUD_TITLE, cloudTrivySections]],
  ['synthetic-fixture', [CLOUD_CRYPTO_TITLE, cloudCryptoSections]],
  ['fixed-loopback-tls-protocol-fixture', [CLOUD_TLS_TITLE, cloudTlsSections]],
  ['approved-image-sbom', [CLOUD_SBOM_TITLE, cloudSbomSections]],
  ['approved-javascript-archive', [CLOUD_RETIRE_TITLE, cloudRetireSections]],
  ['approved-sbom-advisory-correlation', [CLOUD_SBOM_ADVISORIES_TITLE, cloudSbomAdvisoriesSections]],
]);

async function main() {
  const [file, directory, ...extra] = process.argv.slice(2);
  if (!file || !directory || extra.length) throw new Error('Usage: render-engine-profile.mjs <profile.json> <new-output-directory>');
  const stat = await lstat(file);
  if (!stat.isFile() || stat.size < 1 || stat.size > 256 * 1024) throw new Error('Expected a small regular profile file.');
  const profile = JSON.parse(await readFile(file, 'utf8'));
  const [TITLE, renderSections] = profile?.observation?.scope === 'approved-host-protocol-configuration'
    ? [APPROVED_TLS_TITLE, approvedTlsSections]
    : CLOUD_REPORTS.get(profile?.fixture?.scope)
      ?? [profile?.mode === 'serial-vps-offline' ? VPS_TITLE : LOCAL_TITLE, executionSections];
  const sections = renderSections(profile);
  const html = `<!doctype html><html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>${TITLE}</title><style>body{max-width:52rem;margin:2rem auto;padding:0 1rem;font:16px/1.6 system-ui;color:#142b2a}section{border-top:1px solid #d7e0dc;padding:1rem 0}h2{font-size:1.1rem;margin:0 0 .4rem}p{margin:.3rem 0}</style></head><body><main><h1>${TITLE}</h1>${sections.map(({ heading, lines }) =>
    `<section><h2>${escapeHtml(heading)}</h2>${lines.map(line => `<p>${escapeHtml(line)}</p>`).join('')}</section>`).join('')}</main></body></html>`;
  const pdf = renderExecutionEvidencePdf(TITLE, sections);
  const output = resolve(directory);
  await mkdir(output, { mode: 0o700 });
  await writeFile(join(output, 'execution.html'), html, { flag: 'wx', mode: 0o600 });
  await writeFile(join(output, 'execution.pdf'), pdf, { flag: 'wx', mode: 0o600 });
}

main().catch(error => { console.error(error.message); process.exitCode = 1; });
