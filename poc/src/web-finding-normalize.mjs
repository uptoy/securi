// 既存の正規化層（normalize/common.mjs の makeFinding 形）を入力として、
// Goal3 共通所見形式へ変換する純粋関数モジュール。
//
// 入力形の出典: このワークツリーには poc/src/normalize/common.mjs が無いため、
// 親ワークスペースの securi/poc/src/normalize/common.mjs（makeFinding の出力形）と
// securi/poc/out/phase2/a3-normalize-gap-audit.md の記述に倣った。その旨をここに明記する。
// makeFinding の出力形は id / tool / source / mode / category / title / severity / target /
// evidence / confidence / cve / cvss / kev / remediation / dedupe_key / sources。
// CWE・参照URL・修正済み版・診断日時など makeFinding が持たない材料は、入力に
// 同名ないし別名の欄が存在する場合に写す（下記 LegacyFindingInput の任意欄）。
//
// 変換規則（要点）:
// - 材料を捨てない。入力に存在する CWE 番号・参照URL・CVSS 生値・非URL の対象などは
//   対応欄ないし保持欄（rawTarget / severityRaw / cvssRaw / unparsedIdentifiers /
//   referenceNotes）へ写す。欠落は推測で埋めず null / 空文字とし、pendingReasons に
//   「未確認」として明示する。
// - 深刻度は根拠（severityBasis）なしに確定させない。根拠は入力の severityBasis を
//   最優先し、無ければ「ツール表記と観測根拠（evidence）」から決定的に組み立てる。
//   evidence も空なら深刻度は確定せず null（保留）にする。
// - 深刻度の表記ゆれは下記 SEVERITY_ALIASES で正規化する（common.mjs の別名表を基礎に
//   crit / severe を追加）。数値 0〜10 は CVSS 帯域で切り替える。不明な表記は info へ
//   寄せず保留（severity: null）とし、元の表記を severityRaw に残す。
// - 入力が makeFinding 形で severityRaw を持つ場合はそちらを最優先する。severity が
//   info へ潰れていても原文が未知・欠落・矛盾なら保留にし、確度も未確認へ寄せる。
// - 出力は決定的。配列は入力順に依らずコードユニット順でソートし、結果は凍結する。
//
// 出力形 CommonFinding は web-types.mts の WebFinding と同じ欄名・同じ値域を
// 持つが、保留を表すために severity / severityBasis / targetUrl / diagnosedAt の
// null を許す。保留を含む所見は parseWebFinding へ通さず、判断保留として扱うこと。
import { FINDING_CLASSIFICATIONS, WEB_FINDING_CVE_PATTERN, WEB_FINDING_ISO_DATETIME_PATTERN, WEB_FINDING_SEVERITIES, severityRank, } from './web-types.mjs';
export { FINDING_CLASSIFICATIONS, WEB_FINDING_SEVERITIES };
/**
 * 深刻度の表記ゆれへの正規化規則（小文字化して引く）。
 * 基礎は common.mjs の SEVERITY_ALIASES（informational / information → Info、
 * moderate → Medium、important → High）。crit / severe は dedup 側で使われる別名として追加した。
 * ここに無い表記（例: WARN、UNKNOWN、空文字）は不明として扱い、info へ寄せない。
 */
const SEVERITY_BY_TOKEN = Object.freeze({
    critical: 'Critical',
    crit: 'Critical',
    severe: 'Critical',
    high: 'High',
    important: 'High',
    medium: 'Medium',
    moderate: 'Medium',
    low: 'Low',
    info: 'Info',
    informational: 'Info',
    information: 'Info',
});
/** common.mjs の CONFIDENCE（日本語ラベル）と英語キーの対応。 */
const CONFIDENCE_BY_TOKEN = Object.freeze({
    confirmed: 'confirmed',
    estimated: 'estimated',
    unverified: 'unverified',
    '確認済み': 'confirmed',
    '推定': 'estimated',
    '未確認': 'unverified',
});
/** コードユニット順の比較（localeCompare は使わず、実行環境に依らない決定的な順序にする）。 */
function compareString(a, b) {
    return a < b ? -1 : a > b ? 1 : 0;
}
function sortedUnique(values) {
    return [...new Set(values)].sort(compareString);
}
function nonEmptyString(value) {
    return value === undefined ? '' : value.trim();
}
function nullableNonEmpty(value) {
    const trimmed = nonEmptyString(value);
    return trimmed === '' ? null : trimmed;
}
/** Array.isArray の any[] への狭めを避け、要素型を保ったまま配列判定する。 */
function isStringOrNumberArray(value) {
    return Array.isArray(value);
}
/** 文字列が FindingClassification の値域に含まれるかを、型アサーションなしで判定する。 */
function isFindingClassification(value) {
    return FINDING_CLASSIFICATIONS.some((candidate) => candidate === value);
}
/** http / https の絶対URLとして読めたときだけ href を返し、読めなければ null。 */
function httpUrlOrNull(value) {
    if (value.trim() === '')
        return null;
    try {
        const url = new URL(value);
        return url.protocol === 'http:' || url.protocol === 'https:' ? url.href : null;
    }
    catch {
        return null;
    }
}
/** 数値の深刻度（CVSS 帯域 0〜10）を深刻度名へ切り替える。範囲外は null（不明として保留）。 */
function severityFromNumber(value) {
    if (!Number.isFinite(value) || value < 0 || value > 10)
        return null;
    if (value >= 9)
        return 'Critical';
    if (value >= 7)
        return 'High';
    if (value >= 4)
        return 'Medium';
    if (value > 0)
        return 'Low';
    return 'Info';
}
/** 数値文字列（'9.8' など）を CVSS 帯域で読む。makeFinding が原文として保持した数値の回復用。 */
function severityFromNumericText(value) {
    if (!/^\d+(?:\.\d+)?$/.test(value))
        return null;
    return severityFromNumber(Number(value));
}
/**
 * 深刻度を正規化する。確定には根拠（severityBasis）が必須。根拠の優先順:
 * 1) 入力の severityBasis（そのまま採用する）
 * 2) evidence がある場合は「ツール表記と観測根拠」から決定的に組み立てる
 * 3) どちらも無い場合は保留（severity: null）にする
 * 表記が不明な場合も、根拠があっても確定させない（表記を severityRaw に残して保留）。
 * 入力の severityRaw（makeFinding が保持した原文）があれば最優先し、severity が
 * info へ潰れていても原文が未知・欠落・矛盾なら保留にする。
 */
function resolveSeverity(input, evidence, cvssScore) {
    const raw = input.severity;
    const severityRaw = raw === undefined ? null : typeof raw === 'number' ? String(raw) : raw.trim() === '' ? raw : raw.trim();
    const withinBasis = (normalized, severityRawOut, sourceText) => {
        const explicitBasis = nullableNonEmpty(input.severityBasis);
        if (explicitBasis !== null) {
            return { severity: normalized, severityRaw: severityRawOut, severityBasis: explicitBasis, holdReason: null, forcesUnverified: false };
        }
        if (evidence === '') {
            return {
                severity: null,
                severityRaw: severityRawOut,
                severityBasis: null,
                holdReason: 'severity保留:根拠未確認',
                forcesUnverified: false,
            };
        }
        const toolPart = nonEmptyString(input.tool);
        const basisParts = [
            `検出ツール${toolPart === '' ? '' : ` ${toolPart}`}の深刻度表記「${sourceText}」を「${normalized}」へ正規化`,
            `観測根拠（evidence）: ${evidence}`,
        ];
        if (cvssScore !== null)
            basisParts.push(`CVSSスコア: ${String(cvssScore)}`);
        return { severity: normalized, severityRaw: severityRawOut, severityBasis: basisParts.join('。'), holdReason: null, forcesUnverified: false };
    };
    const explicitRawPresent = typeof input.severityRaw === 'string' || typeof input.rawSeverity === 'string';
    if (explicitRawPresent) {
        const explicitRaw = nullableNonEmpty(input.severityRaw) ?? nullableNonEmpty(input.rawSeverity);
        if (explicitRaw === null) {
            return { severity: null, severityRaw: '', severityBasis: null, holdReason: 'severity保留:欠落（未確認）', forcesUnverified: true };
        }
        const normalizedFromNumeric = severityFromNumericText(explicitRaw);
        const normalizedExplicit = SEVERITY_BY_TOKEN[explicitRaw.toLowerCase()] ?? normalizedFromNumeric;
        if (normalizedExplicit === null) {
            return {
                severity: null,
                severityRaw: explicitRaw,
                severityBasis: null,
                holdReason: 'severity保留:未知表記（未確認）',
                forcesUnverified: true,
            };
        }
        if (raw !== undefined && !(typeof raw === 'string' && raw.trim() === '')) {
            const normalizedFromSeverity = typeof raw === 'number'
                ? severityFromNumber(raw)
                : (SEVERITY_BY_TOKEN[raw.trim().toLowerCase()] ?? null);
            // 数値原文のとき severity 側の info は潰れた値（makeFinding 経由）なので矛盾とみなさない。
            const collapsedInfoFromNumeric = normalizedFromNumeric !== null && normalizedFromSeverity === 'Info'
                && SEVERITY_BY_TOKEN[explicitRaw.toLowerCase()] === undefined;
            if (normalizedFromSeverity !== normalizedExplicit && !collapsedInfoFromNumeric) {
                return {
                    severity: null,
                    severityRaw: explicitRaw,
                    severityBasis: null,
                    holdReason: 'severity保留:正規化値と原文の矛盾（未確認）',
                    forcesUnverified: true,
                };
            }
        }
        return withinBasis(normalizedExplicit, explicitRaw, explicitRaw);
    }
    if (raw === undefined || (typeof raw === 'string' && raw.trim() === '')) {
        return { severity: null, severityRaw, severityBasis: null, holdReason: 'severity保留:欠落（未確認）', forcesUnverified: true };
    }
    const normalized = typeof raw === 'number'
        ? severityFromNumber(raw)
        : (SEVERITY_BY_TOKEN[raw.trim().toLowerCase()] ?? null);
    if (normalized === null) {
        return {
            severity: null,
            severityRaw,
            severityBasis: null,
            holdReason: 'severity保留:未知表記（未確認）',
            forcesUnverified: true,
        };
    }
    return withinBasis(normalized, severityRaw, String(raw).trim());
}
/** CWE の生値を数値順ソート済みの 'CWE-NNN' 一覧へ寄せる。読めない値は原文で残す。 */
function resolveCwes(input) {
    const numbers = new Set();
    const unparsed = new Set();
    const push = (value) => {
        if (typeof value === 'number') {
            if (Number.isInteger(value) && value >= 1)
                numbers.add(value);
            else
                unparsed.add(String(value));
            return;
        }
        for (const part of value.split(',')) {
            const token = part.trim();
            if (token === '')
                continue;
            const match = /^(?:CWE-)?(\d+)$/i.exec(token);
            if (match !== null) {
                const n = Number(match[1]);
                if (Number.isInteger(n) && n >= 1)
                    numbers.add(n);
                else
                    unparsed.add(token);
            }
            else {
                unparsed.add(token);
            }
        }
    };
    const collect = (value) => {
        if (value === undefined)
            return;
        if (isStringOrNumberArray(value)) {
            for (const item of value)
                push(item);
        }
        else if (typeof value === 'string' || typeof value === 'number') {
            push(value);
        }
    };
    collect(input.cwe);
    collect(input.cweId);
    collect(input.cweid);
    const cweIds = [...numbers].sort((a, b) => a - b).map((n) => `CWE-${String(n)}`);
    return { cweIds, unparsed: sortedUnique([...unparsed]) };
}
/** CVE の生値を大文字化・検証・ソートする。形式の合わない値は原文で残す。 */
function resolveCves(input) {
    const valid = new Set();
    const unparsed = new Set();
    const push = (value) => {
        const token = value.trim();
        if (token === '')
            return;
        const upper = token.toUpperCase();
        if (WEB_FINDING_CVE_PATTERN.test(upper))
            valid.add(upper);
        else
            unparsed.add(token);
    };
    if (typeof input.cve === 'string')
        push(input.cve);
    else if (input.cve !== undefined)
        for (const item of input.cve)
            push(item);
    if (input.cveId !== undefined)
        push(input.cveId);
    return { cveIds: sortedUnique([...valid]), unparsed: sortedUnique([...unparsed]) };
}
/** 数値として読め、0.0〜10.0 の範囲ならスコアとして返す。 */
function cvssScoreOf(value) {
    if (value === undefined)
        return null;
    const n = typeof value === 'number' ? value : Number(value.trim());
    return Number.isFinite(n) && n >= 0 && n <= 10 ? n : null;
}
/**
 * CVSS 生値を、スコア（数値だけ）と生値の保持欄へ分ける。
 * スコア候補は cvss 本体、オブジェクト形の score / baseScore / value の順に探す。
 * ベクトル文字列など数値でない生値は cvssRaw に原文を残し、スコアは null にする（未評価）。
 */
function resolveCvss(input) {
    const separateVector = nullableNonEmpty(input.cvssVector);
    const separateVersion = nullableNonEmpty(input.cvssVersion);
    const separateSource = nullableNonEmpty(input.cvssSource);
    const raw = input.cvss;
    if (raw === undefined || raw === null) {
        return {
            cvssScore: null,
            cvssRaw: null,
            cvssVector: separateVector,
            cvssVersion: separateVersion,
            cvssSource: separateSource,
            unparsed: false,
        };
    }
    if (typeof raw === 'number' || typeof raw === 'string') {
        const score = cvssScoreOf(raw);
        const rawText = typeof raw === 'number' ? String(raw) : raw.trim();
        return {
            cvssScore: score,
            cvssRaw: rawText === '' ? null : rawText,
            cvssVector: separateVector,
            cvssVersion: separateVersion,
            cvssSource: separateSource,
            unparsed: score === null && rawText !== '',
        };
    }
    const score = cvssScoreOf(raw.score) ?? cvssScoreOf(raw.baseScore) ?? cvssScoreOf(raw.value);
    const parts = [];
    const vector = nullableNonEmpty(raw.vector);
    const version = nullableNonEmpty(raw.version);
    const source = nullableNonEmpty(raw.source);
    if (vector !== null)
        parts.push(vector);
    if (version !== null)
        parts.push(`version=${version}`);
    if (source !== null)
        parts.push(`source=${source}`);
    const scoreCandidate = raw.score ?? raw.baseScore ?? raw.value;
    if (scoreCandidate !== undefined && String(scoreCandidate).trim() !== '') {
        parts.push(String(scoreCandidate));
    }
    return {
        cvssScore: score,
        cvssRaw: parts.length === 0 ? null : parts.join(' '),
        cvssVector: separateVector ?? vector,
        cvssVersion: separateVersion ?? version,
        cvssSource: separateSource ?? source,
        unparsed: score === null && parts.length > 0,
    };
}
/** 参照情報を http(s) URL とそれ以外（注記として保持）に分ける。 */
function resolveReferences(input) {
    const urls = new Set();
    const notes = new Set();
    const push = (value) => {
        const token = nonEmptyString(value);
        if (token === '')
            return;
        const href = httpUrlOrNull(token);
        if (href !== null)
            urls.add(href);
        else
            notes.add(token);
    };
    const pushAll = (values) => {
        if (values === undefined)
            return;
        for (const value of values)
            push(value);
    };
    pushAll(input.references);
    pushAll(input.referenceUrls);
    push(input.referenceUrl);
    push(input.officialSource);
    push(input.primaryUrl);
    pushAll(input.info);
    return {
        references: sortedUnique([...urls]),
        referenceNotes: sortedUnique([...notes]),
    };
}
/** 修正済みバージョンを1つの文字列へ寄せる（複数あればソートしてカンマ区切りで残す）。 */
function resolveFixedVersion(input) {
    const values = new Set();
    const push = (value) => {
        const token = nonEmptyString(value);
        if (token !== '')
            values.add(token);
    };
    push(input.fixedVersion);
    if (input.fixedVersions !== undefined)
        for (const item of input.fixedVersions)
            push(item);
    push(input.below);
    if (values.size === 0)
        return null;
    return sortedUnique([...values]).join(', ');
}
/** 診断日時は ISO 8601 として読める場合だけ採用し、原文は保持欄に残す。 */
function resolveDiagnosedAt(input) {
    const raw = nullableNonEmpty(input.diagnosedAt) ?? nullableNonEmpty(input.scannedAt);
    if (raw === null)
        return { diagnosedAt: null, diagnosedAtRaw: null, missing: true };
    if (WEB_FINDING_ISO_DATETIME_PATTERN.test(raw) && !Number.isNaN(Date.parse(raw))) {
        return { diagnosedAt: raw, diagnosedAtRaw: raw, missing: false };
    }
    return { diagnosedAt: null, diagnosedAtRaw: raw, missing: true };
}
/**
 * makeFinding 形の1件を共通所見形式へ変換する純粋関数。
 * 入力を書き換えない。欠落と保留は pendingReasons に『未確認』として明示し、
 * 推測で値を埋めない。結果とその配列は凍結する。
 */
export function convertFinding(input) {
    const reasons = new Set();
    const hold = (reason) => {
        reasons.add(reason);
    };
    const itemId = nullableNonEmpty(input.itemId) ??
        nullableNonEmpty(input.diagnosisItemId) ??
        nullableNonEmpty(input.checkId) ??
        nullableNonEmpty(input.category) ??
        '';
    if (itemId === '')
        hold('itemId未確認');
    const rawTarget = nonEmptyString(input.target ?? input.targetUrl ?? input.url);
    const targetUrl = rawTarget === '' ? null : httpUrlOrNull(rawTarget);
    if (targetUrl === null)
        hold('targetUrl未確認');
    const detectedBy = nonEmptyString(input.tool);
    if (detectedBy === '')
        hold('detectedBy未確認');
    const vulnerabilityName = nonEmptyString(input.title);
    if (vulnerabilityName === '')
        hold('vulnerabilityName未確認');
    const evidence = (input.evidence ?? '').trim();
    if (evidence === '')
        hold('evidence未確認');
    const cve = resolveCves(input);
    if (cve.unparsed.length > 0)
        hold('cve解析不能（未確認）');
    const cwe = resolveCwes(input);
    if (cwe.unparsed.length > 0)
        hold('cwe解析不能（未確認）');
    const cvss = resolveCvss(input);
    if (cvss.unparsed)
        hold('cvss解析不能（未確認）');
    const severity = resolveSeverity(input, evidence, cvss.cvssScore);
    if (severity.holdReason !== null)
        hold(severity.holdReason);
    const confidenceToken = nonEmptyString(input.confidence);
    const evidenceConfidence = CONFIDENCE_BY_TOKEN[confidenceToken] ?? CONFIDENCE_BY_TOKEN[confidenceToken.toLowerCase()];
    let resolvedConfidence = evidenceConfidence ?? 'unverified';
    if (evidenceConfidence === undefined)
        hold('confidence未確認');
    if (severity.forcesUnverified && resolvedConfidence !== 'unverified') {
        resolvedConfidence = 'unverified';
        hold('confidence未確認（severity保留）');
    }
    const impactConditions = nonEmptyString(input.impactConditions);
    if (impactConditions === '')
        hold('impactConditions未確認');
    const businessImpact = nonEmptyString(input.businessImpact);
    if (businessImpact === '')
        hold('businessImpact未確認');
    const recommendedAction = nonEmptyString(input.remediation);
    if (recommendedAction === '')
        hold('recommendedAction未確認');
    const references = resolveReferences(input);
    if (references.referenceNotes.length > 0)
        hold('referencesにURLでない値（未確認）');
    const diagnosedAt = resolveDiagnosedAt(input);
    if (diagnosedAt.missing)
        hold('diagnosedAt未確認');
    const classificationToken = nonEmptyString(input.classification);
    const classification = isFindingClassification(classificationToken)
        ? classificationToken
        : '未確認';
    if (classification === '未確認' && classificationToken !== '未確認') {
        hold('classification未確認');
    }
    const sourceValues = new Set();
    if (input.sources !== undefined) {
        for (const value of input.sources) {
            const token = nonEmptyString(value);
            if (token !== '')
                sourceValues.add(token);
        }
    }
    if (detectedBy !== '')
        sourceValues.add(detectedBy);
    const pendingReasons = sortedUnique([...reasons]);
    const finding = {
        itemId,
        targetUrl,
        rawTarget,
        detectedBy,
        vulnerabilityName,
        cveId: cve.cveIds[0] ?? null,
        cveIds: cve.cveIds,
        cweId: cwe.cweIds[0] ?? null,
        cweIds: cwe.cweIds,
        cvssScore: cvss.cvssScore,
        cvssRaw: cvss.cvssRaw,
        cvssVector: cvss.cvssVector,
        cvssVersion: cvss.cvssVersion,
        cvssSource: cvss.cvssSource,
        severity: severity.severity,
        severityRaw: severity.severityRaw,
        severityBasis: severity.severityBasis,
        evidence,
        evidenceConfidence: resolvedConfidence,
        impactConditions,
        businessImpact,
        recommendedAction,
        fixedVersion: resolveFixedVersion(input),
        officialSource: references.references[0] ?? null,
        references: references.references,
        referenceNotes: references.referenceNotes,
        diagnosedAt: diagnosedAt.diagnosedAt,
        diagnosedAtRaw: diagnosedAt.diagnosedAtRaw,
        classification,
        unparsedIdentifiers: sortedUnique([...cve.unparsed, ...cwe.unparsed]),
        pendingReasons,
        pending: pendingReasons.length > 0,
        legacyId: nullableNonEmpty(input.id),
        category: nonEmptyString(input.category),
        dedupeKey: nullableNonEmpty(input.dedupe_key),
        kev: input.kev === true,
        mode: nonEmptyString(input.mode),
        source: nonEmptyString(input.source),
        sources: sortedUnique([...sourceValues]),
    };
    for (const list of [
        finding.cveIds,
        finding.cweIds,
        finding.references,
        finding.referenceNotes,
        finding.unparsedIdentifiers,
        finding.pendingReasons,
        finding.sources,
    ]) {
        Object.freeze(list);
    }
    return Object.freeze(finding);
}
/**
 * 出力の並び順を決める比較関数。深刻度が高い順（保留は最後尾）、次に対象URL・
 * 診断項目ID・CVE・名称・検出ツールなどのコードユニット順。全項目を比べるため、
 * 内容が同一でない限り同順位にはならず、入力順に依らない決定的な結果になる。
 */
export function compareCommonFindings(a, b) {
    return (severityRank(b.severity) - severityRank(a.severity) ||
        compareString(a.targetUrl ?? '', b.targetUrl ?? '') ||
        compareString(a.itemId, b.itemId) ||
        compareString(a.cveId ?? '', b.cveId ?? '') ||
        compareString(a.vulnerabilityName, b.vulnerabilityName) ||
        compareString(a.detectedBy, b.detectedBy) ||
        compareString(a.rawTarget, b.rawTarget) ||
        compareString(a.evidence, b.evidence) ||
        compareString(a.cweId ?? '', b.cweId ?? '') ||
        compareString(String(a.cvssScore ?? ''), String(b.cvssScore ?? '')) ||
        compareString(a.severityRaw ?? '', b.severityRaw ?? '') ||
        compareString(a.classification, b.classification) ||
        compareString(a.diagnosedAt ?? '', b.diagnosedAt ?? '') ||
        compareString(a.legacyId ?? '', b.legacyId ?? '') ||
        compareString(a.dedupeKey ?? '', b.dedupeKey ?? ''));
}
/**
 * 複数件を変換して決定的な順序で返す純粋関数。
 * 入力配列と入力要素は書き換えず、入力の順序が結果に影響しない。
 */
export function convertFindings(inputs) {
    const converted = inputs.map((input) => convertFinding(input));
    converted.sort(compareCommonFindings);
    return converted;
}
