// Securi共通の診断データ型。表示・判定モジュール間で共有し、重複定義しない。
// 外部データ（OSS出力・API応答）は unknown で受け取り、このモジュールの検証で絞る。
export function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
/* ------------------------------------------------------------------ */
/* 診断スキーマ P0（18-TYPESCRIPT-SCHEMA.md。追加のみで既存型は不変）    */
/* ------------------------------------------------------------------ */
/** 診断スキーマ版。交換形式を変えるときに上げる（現行: 初版）。 */
export const DIAGNOSTIC_SCHEMA_VERSION = 1;
/** ScanJob の状態一覧。 */
export const SCAN_JOB_STATES = [
    'queued',
    'running',
    'completed',
    'partial',
    'failed',
    'cancelled',
];
/* ------------------------------------------------------------------ */
/* 実行時検証（unknown → 型 | null）                                    */
/*                                                                    */
/* 不正な入力は例外を投げず null を返す。生成物は既知の欄だけを含む    */
/* 新しい凍結オブジェクトとし、余分なキーは捨てる。文字列の必須欄は    */
/* 空白を除いた空欄でないことを要求し、両端の空白は取り除く。         */
/* ------------------------------------------------------------------ */
/** 空欄でない文字列なら両端を除いて返し、それ以外は null。 */
function nonEmptyString(value) {
    return typeof value === 'string' && value.trim() !== '' ? value.trim() : null;
}
/** 文字列そのまま（空文字可）。それ以外は null。自由文欄用。 */
function plainString(value) {
    return typeof value === 'string' ? value : null;
}
/**
 * null 可文字列欄の検証。欠落 / null は null（値なしとして有効）、
 * 空欄でない文字列は値を返す。不正な型・空欄は undefined で表す（＝検証失敗）。
 */
function nullableStringField(value) {
    if (value === undefined || value === null)
        return null;
    return typeof value === 'string' && value.trim() !== '' ? value.trim() : undefined;
}
/** null 必須欄の検証。欠落 / null のときだけ有効（true）。 */
function isNullField(value) {
    return value === undefined || value === null;
}
/** 空欄でない文字列の配列を複製して凍結する。不正要素があれば null。 */
function stringArray(value) {
    if (!Array.isArray(value))
        return null;
    const out = [];
    for (const item of value) {
        const text = nonEmptyString(item);
        if (text === null)
            return null;
        out.push(text);
    }
    return Object.freeze(out);
}
/** 非負の整数だけを受け付ける。 */
function countField(value) {
    return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : null;
}
const AUDIT_MODE_VALUES = [
    'simple',
    'detailed',
    'public',
    'public-simple',
    'public-detailed',
    'verified',
];
function isAuditMode(value) {
    return typeof value === 'string' && AUDIT_MODE_VALUES.some((mode) => mode === value);
}
function isScanJobState(value) {
    return typeof value === 'string' && SCAN_JOB_STATES.some((state) => state === value);
}
/** Asset の実行時検証。不正な入力は null。 */
export function parseAsset(value) {
    if (!isRecord(value))
        return null;
    const id = nonEmptyString(value['id']);
    const scopeId = nonEmptyString(value['scopeId']);
    const origin = nonEmptyString(value['origin']);
    const observedAt = nonEmptyString(value['observedAt']);
    if (id === null || scopeId === null || origin === null || observedAt === null)
        return null;
    return Object.freeze({ id, scopeId, origin, observedAt });
}
/** Component の実行時検証。version の欠落は null として扱う。不正な入力は null。 */
export function parseComponent(value) {
    if (!isRecord(value))
        return null;
    const assetId = nonEmptyString(value['assetId']);
    const product = nonEmptyString(value['product']);
    const version = nullableStringField(value['version']);
    const evidenceIds = stringArray(value['evidenceIds']);
    if (assetId === null || product === null || version === undefined || evidenceIds === null) {
        return null;
    }
    return Object.freeze({ assetId, product, version, evidenceIds });
}
/** Scope の実行時検証。不正な入力は null。 */
export function parseScope(value) {
    if (!isRecord(value))
        return null;
    const id = nonEmptyString(value['id']);
    const allowedOrigins = stringArray(value['allowedOrigins']);
    const modeValue = value['mode'];
    const hostsValue = value['allowedHosts'];
    if (id === null || allowedOrigins === null || !isAuditMode(modeValue))
        return null;
    if (!Array.isArray(hostsValue))
        return null;
    const allowedHosts = [];
    for (const entry of hostsValue) {
        if (!isRecord(entry))
            return null;
        const host = nonEmptyString(entry['host']);
        const includeSubdomains = entry['includeSubdomains'];
        if (host === null || typeof includeSubdomains !== 'boolean')
            return null;
        allowedHosts.push(Object.freeze({ host, includeSubdomains }));
    }
    return Object.freeze({
        id,
        allowedHosts: Object.freeze(allowedHosts),
        allowedOrigins,
        mode: modeValue,
    });
}
/** Evidence の実行時検証。不正な入力は null。 */
export function parseEvidence(value) {
    if (!isRecord(value))
        return null;
    const id = nonEmptyString(value['id']);
    const source = nonEmptyString(value['source']);
    const toolVersion = nonEmptyString(value['toolVersion']);
    const observedAt = nonEmptyString(value['observedAt']);
    const digest = nonEmptyString(value['digest']);
    const redactedSummary = plainString(value['redactedSummary']);
    if (id === null ||
        source === null ||
        toolVersion === null ||
        observedAt === null ||
        digest === null ||
        redactedSummary === null) {
        return null;
    }
    return Object.freeze({ id, source, toolVersion, observedAt, digest, redactedSummary });
}
export const CONFIDENCE_KEY_BY_LABEL = Object.freeze({
    confirmed: 'confirmed',
    estimated: 'estimated',
    unverified: 'unverified',
    '確認済み': 'confirmed',
    '推定': 'estimated',
    '未確認': 'unverified',
});
/** DiagnosticFinding の実行時検証。不正な入力は null。 */
export function parseDiagnosticFinding(value) {
    if (!isRecord(value))
        return null;
    const id = nonEmptyString(value['id']);
    const assetId = nonEmptyString(value['assetId']);
    const classification = nonEmptyString(value['classification']);
    const confidenceRaw = value['confidence'];
    const confidenceTrimmed = typeof confidenceRaw === 'string' ? confidenceRaw.trim() : null;
    const confidence = confidenceTrimmed !== null && Object.hasOwn(CONFIDENCE_KEY_BY_LABEL, confidenceTrimmed)
        ? CONFIDENCE_KEY_BY_LABEL[confidenceTrimmed]
        : undefined;
    const evidenceIds = stringArray(value['evidenceIds']);
    const references = stringArray(value['references']);
    const remediation = plainString(value['remediation']);
    if (id === null ||
        assetId === null ||
        classification === null ||
        confidence === undefined ||
        evidenceIds === null ||
        references === null ||
        remediation === null) {
        return null;
    }
    return Object.freeze({
        id,
        assetId,
        classification,
        confidence,
        evidenceIds,
        references,
        remediation,
    });
}
/** Coverage の実行時検証。不正な入力は null。 */
export function parseCoverage(value) {
    if (!isRecord(value))
        return null;
    const eligible = countField(value['eligible']);
    const attempted = countField(value['attempted']);
    const evaluated = countField(value['evaluated']);
    const unknownCount = countField(value['unknown']);
    const excluded = countField(value['excluded']);
    const reasons = stringArray(value['reasons']);
    if (eligible === null ||
        attempted === null ||
        evaluated === null ||
        unknownCount === null ||
        excluded === null ||
        reasons === null) {
        return null;
    }
    return Object.freeze({
        eligible,
        attempted,
        evaluated,
        unknown: unknownCount,
        excluded,
        reasons,
    });
}
/**
 * ScanJob の実行時検証。不正な入力は null。
 * 状態ごとに必須 / null 必須の欄が決まる（Queued は時刻なし、Failed は errorCode 必須など）。
 * null 必須欄の欠落は null として扱う。
 */
export function parseScanJob(value) {
    if (!isRecord(value))
        return null;
    const id = nonEmptyString(value['id']);
    const scopeId = nonEmptyString(value['scopeId']);
    const stateValue = value['state'];
    if (id === null || scopeId === null || !isScanJobState(stateValue))
        return null;
    const startedAtValue = value['startedAt'];
    const endedAtValue = value['endedAt'];
    const errorCodeValue = value['errorCode'];
    switch (stateValue) {
        case 'queued': {
            if (!isNullField(startedAtValue) || !isNullField(endedAtValue) || !isNullField(errorCodeValue)) {
                return null;
            }
            return Object.freeze({ id, scopeId, state: 'queued', startedAt: null, endedAt: null, errorCode: null });
        }
        case 'running': {
            const startedAt = nonEmptyString(startedAtValue);
            if (startedAt === null || !isNullField(endedAtValue) || !isNullField(errorCodeValue))
                return null;
            return Object.freeze({ id, scopeId, state: 'running', startedAt, endedAt: null, errorCode: null });
        }
        case 'completed': {
            const startedAt = nonEmptyString(startedAtValue);
            const endedAt = nonEmptyString(endedAtValue);
            if (startedAt === null || endedAt === null || !isNullField(errorCodeValue))
                return null;
            return Object.freeze({ id, scopeId, state: 'completed', startedAt, endedAt, errorCode: null });
        }
        case 'partial': {
            const startedAt = nonEmptyString(startedAtValue);
            const endedAt = nonEmptyString(endedAtValue);
            const errorCode = nullableStringField(errorCodeValue);
            if (startedAt === null || endedAt === null || errorCode === undefined)
                return null;
            return Object.freeze({ id, scopeId, state: 'partial', startedAt, endedAt, errorCode });
        }
        case 'failed': {
            const startedAt = nullableStringField(startedAtValue);
            const endedAt = nullableStringField(endedAtValue);
            const errorCode = nonEmptyString(errorCodeValue);
            if (startedAt === undefined || endedAt === undefined || errorCode === null)
                return null;
            return Object.freeze({ id, scopeId, state: 'failed', startedAt, endedAt, errorCode });
        }
        case 'cancelled': {
            const startedAt = nullableStringField(startedAtValue);
            const endedAt = nullableStringField(endedAtValue);
            if (startedAt === undefined || endedAt === undefined || !isNullField(errorCodeValue))
                return null;
            return Object.freeze({ id, scopeId, state: 'cancelled', startedAt, endedAt, errorCode: null });
        }
        default:
            return null;
    }
}
/** Asset かどうかの型ガード（検証に通れば true）。 */
export function isAsset(value) {
    return parseAsset(value) !== null;
}
/** Component かどうかの型ガード（検証に通れば true）。 */
export function isComponent(value) {
    return parseComponent(value) !== null;
}
/** Scope かどうかの型ガード（検証に通れば true）。 */
export function isScope(value) {
    return parseScope(value) !== null;
}
/** Evidence かどうかの型ガード（検証に通れば true）。 */
export function isEvidence(value) {
    return parseEvidence(value) !== null;
}
/** DiagnosticFinding かどうかの型ガード（検証に通れば true）。 */
export function isDiagnosticFinding(value) {
    return parseDiagnosticFinding(value) !== null;
}
/** Coverage かどうかの型ガード（検証に通れば true）。 */
export function isCoverage(value) {
    return parseCoverage(value) !== null;
}
/** ScanJob かどうかの型ガード（検証に通れば true）。 */
export function isScanJob(value) {
    return parseScanJob(value) !== null;
}
/* ------------------------------------------------------------------ */
/* Goal3 共通所見（WebFinding。追加のみ。既存型・検証方針は不変）        */
/*                                                                    */
/* Finding（makeFinding の出力）・DiagnosticFinding（スキーマ版）とは  */
/* 別物とし、置換しない。parseWebFinding だけは例外を投げる厳格検証で  */
/* ある（上記の parse* 群が null を返す方針とは意図的に異なる）。     */
/* 保留を許す変換出力 CommonFinding（web-finding-normalize.mts）は     */
/* parseWebFinding へ通さないこと。                                    */
/* ------------------------------------------------------------------ */
/**
 * 判定分類（8区分）。
 *
 * WebCheckStatus（'observed' | 'missing' | 'review' | 'unconfirmed' | 'not-applicable'）との対応（目安。
 * 分類は所見の性質で決め、status から自動変換しない）:
 *   observed       → 確認された脆弱性／設定不備／推奨設定確認（観測できただけでは脆弱性と断定しない）
 *   missing        → 設定不備（必須設定の欠如）／推奨設定確認（推奨設定の欠如）
 *   review         → 追加確認必要／脆弱性候補
 *   unconfirmed    → 未確認
 *   not-applicable → 対象外
 *   （対応する status なし）サポート終了。脆弱性候補は版照合による推定として observed 以外の経路でも生じうる。
 */
export const FINDING_CLASSIFICATIONS = [
    '確認された脆弱性',
    '脆弱性候補',
    '設定不備',
    'サポート終了',
    '追加確認必要',
    '推奨設定確認',
    '未確認',
    '対象外',
];
/**
 * 深刻度（Critical / High / Medium / Low / Info）。
 *
 * 根拠必須: severityBasis に根拠を必ず書くこと。根拠が無い深刻度は確定しない。
 * ツールの既定値や深刻度名の転記だけでは根拠にならない（何を観測し、何と照合したかを示す）。
 * 既存 normalize/common.mjs は小文字表記＋別名寄せ＋未知値は info への寄せを行うが、この形式では採用しない（不正値は拒否する）。
 */
export const WEB_FINDING_SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Info'];
/** CVE番号の形式（共通所見の検証と変換層で共用する単一の定義）。 */
export const WEB_FINDING_CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/i;
const WF_CWE_PATTERN = /^CWE-\d+$/i;
/** ISO 8601 日時文字列の形式（共通所見の検証と変換層で共用する単一の定義）。 */
export const WEB_FINDING_ISO_DATETIME_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?([zZ]|[+-]\d{2}:?\d{2})?$/;
const WF_SEVERITY_BY_LOWER = Object.freeze({
    critical: 'Critical',
    high: 'High',
    medium: 'Medium',
    low: 'Low',
    info: 'Info',
});
/**
 * 深刻度表示の正規形（表示専用）。
 *
 * 表記ゆれ（大小文字・別名・日本語）は小文字キーへ寄せ、表示側の順序とラベルを統一する。
 * 語彙は normalize/common.mts の SEVERITIES（小文字）と同じとし、順序は
 * Critical > High > Medium > Low > Info（rank が大きいほど重い）。未知値は -1 で最後尾に寄せる。
 * parseWebFinding の厳格検証（未知の深刻度を拒否）とは別物であり、表示だけがこの寄せを使う。
 */
export const SEVERITY_LABELS = Object.freeze({
    critical: '重大',
    high: '高',
    medium: '中',
    low: '低',
    info: '情報',
});
const SEVERITY_KEY_ALIASES = Object.freeze({
    critical: 'critical',
    high: 'high',
    medium: 'medium',
    low: 'low',
    info: 'info',
    informational: 'info',
    information: 'info',
    moderate: 'medium',
    important: 'high',
    '重大': 'critical',
    '高': 'high',
    '中': 'medium',
    '低': 'low',
    '情報': 'info',
});
const SEVERITY_RANK = Object.freeze({
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
    info: 0,
});
/** 深刻度表記を表示キーへ寄せる。寄せられない値は null。 */
export function canonicalSeverityKey(value) {
    if (typeof value !== 'string')
        return null;
    const key = value.trim().toLowerCase();
    return Object.hasOwn(SEVERITY_KEY_ALIASES, key) ? SEVERITY_KEY_ALIASES[key] ?? null : null;
}
/** 深刻度の表示ラベル。既知の深刻度は日本語ラベル、未知の文字列は原文のまま（隠さずに見せる）、値が無ければ「不明」。 */
export function severityLabel(value) {
    const key = canonicalSeverityKey(value);
    if (key !== null)
        return SEVERITY_LABELS[key];
    return typeof value === 'string' && value.trim() !== '' ? value.trim() : '不明';
}
/**
 * 深刻度の順位（表示用尺度。critical が最大で 4、未知は -1）。
 *
 * 契約: 入力は未知値（表記のゆれ・別名・日本語を含む）を受け付け、5キー
 * （critical/high/medium/low/info）へ寄せて順位を返す。寄せられない値
 * （none・unknown・非文字列を含む）はすべて -1。none を独立した値として
 * 持たない点が web-finding-dedup.mts の統合用尺度（none 0 > unknown -1）との
 * 違いであり、絶対値を混用しないこと。絶対値は web-finding-labels テストで固定する。
 */
export function severityRank(value) {
    const key = canonicalSeverityKey(value);
    return key === null ? -1 : SEVERITY_RANK[key];
}
/** 深刻度の降順比較（重い順）。 */
export function compareSeverityDesc(a, b) {
    return severityRank(b) - severityRank(a);
}
/** 表示キーから共通所見の深刻度表記（Critical など大文字始まり）へ寄せる。未知は null。 */
export function toWebFindingSeverity(value) {
    const key = canonicalSeverityKey(value);
    return key === null ? null : WF_SEVERITY_BY_LOWER[key] ?? null;
}
/**
 * 診断項目ID → 日本語ラベル（項目ラベル辞書）。
 *
 * 生成側の項目タイトルを出典とする。タイトルが欠落して項目IDのまま表示される場面
 * （CLI・HTMLレポート）で、この辞書のラベルに置くために使う。辞書に無いIDは項目IDのまま残す。
 * DKIM はセレクタ付きID（dkim-N）も同じラベルに寄せる（checkLabel 参照）。
 */
export const CHECK_LABELS = Object.freeze({
    'blacklist': 'ブラックリスト照合（PSBL）',
    'blacklist-carpathian': '接続IPの照合（Carpathian の観測リスト）',
    'blacklist-feodo': '接続先IPの掲載照合（Feodo Tracker）',
    'cms': 'CMS・サイト構築基盤の公開情報',
    'cookie-flags': '公開ルートの Cookie 属性',
    'csp': 'コンテンツ読み込みの制限（CSP）',
    'cve-correlation': '既知の CVE 照合',
    'debug-error-disclosure': 'エラーページ・デバッグ情報の公開',
    'delivery-infrastructure': 'CDN・プロキシ・ホスティングの手がかり',
    'dkim': 'DKIM（公開鍵）',
    'dmarc': 'DMARC（なりすまし対策）',
    'dns-a': 'A（IPv4 アドレス）',
    'dns-aaaa': 'AAAA（IPv6 アドレス）',
    'dns-caa': 'CAA（証明書発行の認可）',
    'dns-cname': 'CNAME（別名）',
    'dns-dnssec': 'DNSSEC（DNS 応答の署名）',
    'dns-mx': 'MX（メール配送先）',
    'dns-ns': 'NS（権威サーバー）',
    'document-charset': '文字コードの宣言',
    'dynamic-cookies': 'スクリプトが設定する Cookie の属性',
    'dynamic-loads': 'スクリプトが実行時に決める読み込み先',
    'eol': 'JavaScript のサポート終了',
    'external-domains': '外部ドメインからの読み込み（静的な参照）',
    'external-scripts': '外部スクリプトの静的参照',
    'frame': 'フレーム埋め込みの制限',
    'head-response': '公開ルートの応答ヘッダー',
    'hsts': 'HTTPS の強制（HSTS）',
    'html-lang': 'html 要素の lang 属性',
    'https-redirect': '公開ルートの HTTP → HTTPS 転送',
    'img-alt': '画像の代替テキスト（alt）',
    'img-size': '画像の表示サイズ指定（width・height）',
    'inline-event-handlers': 'インラインイベントハンドラ属性',
    'inline-script-secrets': 'インラインスクリプト中の機密候補',
    'inline-scripts': 'インラインスクリプト',
    'js-inventory': '公開 JavaScript のライブラリ名とバージョンの手がかり',
    'kev-correlation': 'CISA KEV 収載状況',
    'limited-scope': '公開設定の簡易チェック',
    'mail-dns-unavailable': 'メール認証の公開DNS',
    'meta-description': 'meta description の宣言',
    'meta-viewport': 'viewport メタタグの宣言',
    'mixed-content': '暗号化されていないコンテンツの参照',
    'mixed-content-extra': 'フォーム・埋め込み・先読み・CSS の HTTP 参照と種類別の内訳',
    'nosniff': 'コンテンツ種別の推測を抑止',
    'offline-isolated-browser': '隔離ブラウザーでのページ実行',
    'password-autocomplete': 'パスワード入力欄の autocomplete',
    'permissions-policy': 'カメラ等の機能利用制限（Permissions-Policy）',
    'product-cve-correlation': 'CMS・プラグイン・Web サーバーの CVE 照合',
    'public-dns-unavailable': '公開DNS情報',
    'referrer': '参照元情報の送信制限',
    'robots-txt': 'robots.txt の公開',
    'server-software': 'Web サーバー・配信経路の公開情報',
    'sitemap-xml': 'sitemap.xml の公開',
    'spf': 'SPF（送信元の認証）',
    'sri-coverage': '外部スクリプト・スタイルシートの改ざん検知（SRI）',
    'subpage-headers': '下層ページのセキュリティヘッダー',
    'target-blank-noopener': 'target="_blank" リンクの rel',
    'tls-cert-signature-algorithm': 'サーバー証明書の署名アルゴリズム',
    'tls-certificate': 'TLS 証明書の検証・発行元・有効期限',
    'tls-negotiated': '接続で選択された TLS バージョンと暗号スイート',
    'tls-negotiated-cipher-policy': 'TLS 1.2・1.3で選ばれた暗号方式の確認',
    'tls-revocation-leaf-ocsp-staple': 'サーバー証明書のOCSPステープル検証',
    'web-framework': 'Web フレームワークの手がかり',
    'wp-plugins': 'WordPress プラグインの手がかり',
    'wp-themes': 'WordPress テーマの手がかり',
});
/**
 * 診断項目ID → 日常の言葉の見出し（表示専用）。
 *
 * CHECK_LABELS の語（業者・資料への引き継ぎ語）は変えず、利用者向け表示で
 * 先に読む plain な見出しを別に持つ。見出しにも略号を併記するので、
 * 制作会社への依頼文でもそのまま使える。略号の無い項目は載せない。
 */
export const CHECK_HEADLINES = Object.freeze({
    'blacklist': '接続先IPが不正リストに載っていないか（PSBL）',
    'blacklist-carpathian': '接続先IPが不正リストに載っていないか（Carpathian）',
    'blacklist-feodo': '接続先IPが不正リストに載っていないか（Feodo Tracker）',
    'cve-correlation': '公表された弱点との照合（CVE）',
    'dkim': 'メールなりすまし対策（DKIM）',
    'dmarc': 'なりすましメール対策（DMARC）',
    'dns-caa': '証明書を発行できる業者の制限（CAA）',
    'dns-dnssec': 'DNS応答の改ざん防止（DNSSEC）',
    'hsts': '暗号化通信の強制（HSTS）',
    'kev-correlation': '実際に悪用された弱点リストへの掲載（KEV）',
    'product-cve-correlation': '製品に公表された弱点があるか（CVE）',
    'spf': '送信元メールサーバーの確認（SPF）',
    'sri-coverage': '外部ファイルの改ざん検知（SRI）',
    'tls-cert-signature-algorithm': '証明書の署名の方式',
    'tls-certificate': '証明書の内容と有効期限（TLS）',
    'tls-negotiated': '接続で選ばれた暗号化の方式（TLS）',
    'tls-negotiated-cipher-policy': '強い暗号化が選ばれているか（TLS）',
    'tls-revocation-leaf-ocsp-staple': '証明書の失効確認（OCSP）',
});
/** 項目IDの日常の言葉の見出し。辞書に無ければ undefined。DKIM のセレクタ付きIDも寄せる。 */
export function checkHeadline(id) {
    if (typeof id === 'string' && id !== '') {
        if (Object.hasOwn(CHECK_HEADLINES, id))
            return CHECK_HEADLINES[id];
        if (/^dkim-\d{1,2}$/.test(id))
            return CHECK_HEADLINES['dkim'];
    }
    return undefined;
}
/** 利用者向け表示ラベル。見出しがあれば見出しを、無ければ通常ラベルを返す（表示専用）。 */
export function checkDisplayLabel(id, fallback) {
    return checkHeadline(id) ?? checkLabel(id, fallback);
}
/** 項目IDの表示ラベル。辞書にあればそのラベル、無ければ fallback（省略時は項目IDそのもの）。 */
export function checkLabel(id, fallback) {
    if (typeof id === 'string' && id !== '') {
        if (Object.hasOwn(CHECK_LABELS, id))
            return CHECK_LABELS[id] ?? id;
        if (/^dkim-\d{1,2}$/.test(id))
            return CHECK_LABELS['dkim'] ?? id;
    }
    if (typeof fallback === 'string' && fallback !== '')
        return fallback;
    return typeof id === 'string' ? id : '';
}
function wfFail(field, detail) {
    throw new TypeError(`WebFinding.${field}: ${detail}`);
}
function wfAsRecord(value) {
    if (!isRecord(value)) {
        return wfFail('(root)', 'オブジェクトが必要です');
    }
    return value;
}
function wfRequiredNonEmptyString(record, field) {
    const value = record[field];
    if (typeof value !== 'string' || value.trim() === '') {
        return wfFail(field, '空でない文字列が必要です');
    }
    return value.trim();
}
function wfRequiredString(record, field) {
    const value = record[field];
    if (typeof value !== 'string') {
        return wfFail(field, '文字列が必要です');
    }
    return value;
}
function wfNullableString(record, field) {
    const value = record[field];
    if (value === undefined || value === null)
        return null;
    if (typeof value !== 'string' || value.trim() === '') {
        return wfFail(field, '文字列か null が必要です');
    }
    return value.trim();
}
function wfHttpUrlString(value, field) {
    let url;
    try {
        url = new URL(value);
    }
    catch {
        return wfFail(field, 'URLとして解釈できません');
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
        return wfFail(field, 'http / https のURLが必要です');
    }
    return value;
}
/** 判定分類かどうか（型ガード）。 */
function isFindingClassification(value) {
    return (typeof value === 'string' &&
        FINDING_CLASSIFICATIONS.some((classification) => classification === value));
}
/**
 * unknown 入力から共通所見へ変換する実行時検証（ガード）。
 * 不正入力は TypeError で拒否する。未知の深刻度を info へ寄せる等の暗黙のフォールバックはしない。
 * 生成物には既知の欄だけを含め、余分なキーは捨てる。結果は凍結する。
 * 他の parse* と違い null を返さない（意図的な非対称性。呼び出し側は例外を前提にする）。
 */
export function parseWebFinding(input) {
    const record = wfAsRecord(input);
    const itemId = wfRequiredNonEmptyString(record, 'itemId');
    const targetUrl = wfHttpUrlString(wfRequiredNonEmptyString(record, 'targetUrl'), 'targetUrl');
    const detectedBy = wfRequiredNonEmptyString(record, 'detectedBy');
    const vulnerabilityName = wfRequiredNonEmptyString(record, 'vulnerabilityName');
    const cveRaw = wfNullableString(record, 'cveId');
    if (cveRaw !== null && !WEB_FINDING_CVE_PATTERN.test(cveRaw))
        wfFail('cveId', 'CVE番号の形式（CVE-YYYY-NNNN以上）ではありません');
    const cveId = cveRaw === null ? null : cveRaw.toUpperCase();
    let cweId = null;
    const cweValue = record['cweId'];
    if (cweValue !== undefined && cweValue !== null) {
        if (typeof cweValue === 'number') {
            if (!Number.isInteger(cweValue) || cweValue < 1)
                wfFail('cweId', 'CWE番号は正の整数が必要です');
            cweId = `CWE-${String(cweValue)}`;
        }
        else if (typeof cweValue === 'string' && WF_CWE_PATTERN.test(cweValue.trim())) {
            cweId = cweValue.trim().toUpperCase();
        }
        else {
            wfFail('cweId', 'CWE番号の形式（CWE-NNN）か正の整数が必要です');
        }
    }
    let cvssScore = null;
    const cvssValue = record['cvssScore'];
    if (cvssValue !== undefined && cvssValue !== null) {
        if (typeof cvssValue !== 'number' || !Number.isFinite(cvssValue) || cvssValue < 0 || cvssValue > 10) {
            wfFail('cvssScore', '0.0〜10.0 の数値か null が必要です');
        }
        cvssScore = cvssValue;
    }
    const severityValue = record['severity'];
    const severityKey = typeof severityValue === 'string' ? severityValue.trim().toLowerCase() : null;
    const severity = severityKey !== null && Object.hasOwn(WF_SEVERITY_BY_LOWER, severityKey) ? WF_SEVERITY_BY_LOWER[severityKey] : undefined;
    if (severity === undefined)
        wfFail('severity', 'Critical / High / Medium / Low / Info のいずれかが必要です');
    const severityBasis = wfRequiredNonEmptyString(record, 'severityBasis');
    const evidence = wfRequiredString(record, 'evidence');
    const confidenceValue = record['evidenceConfidence'];
    const confidenceTrimmed = typeof confidenceValue === 'string' ? confidenceValue.trim() : null;
    const evidenceConfidence = confidenceTrimmed !== null && Object.hasOwn(CONFIDENCE_KEY_BY_LABEL, confidenceTrimmed)
        ? CONFIDENCE_KEY_BY_LABEL[confidenceTrimmed]
        : undefined;
    if (evidenceConfidence === undefined)
        wfFail('evidenceConfidence', 'confirmed / estimated / unverified のいずれかが必要です');
    const impactConditions = wfRequiredString(record, 'impactConditions');
    const businessImpact = wfRequiredString(record, 'businessImpact');
    const recommendedAction = wfRequiredString(record, 'recommendedAction');
    const fixedVersion = wfNullableString(record, 'fixedVersion');
    const sourceRaw = wfNullableString(record, 'officialSource');
    const officialSource = sourceRaw === null ? null : wfHttpUrlString(sourceRaw, 'officialSource');
    const diagnosedAt = wfRequiredNonEmptyString(record, 'diagnosedAt');
    if (!WEB_FINDING_ISO_DATETIME_PATTERN.test(diagnosedAt) || Number.isNaN(Date.parse(diagnosedAt))) {
        wfFail('diagnosedAt', 'ISO 8601 の日時文字列が必要です');
    }
    const classificationValue = record['classification'];
    if (!isFindingClassification(classificationValue)) {
        wfFail('classification', `判定分類（${FINDING_CLASSIFICATIONS.join(' / ')}）のいずれかが必要です`);
    }
    let improvementPriority;
    const priorityValue = record['improvementPriority'];
    if (priorityValue !== undefined) {
        if (priorityValue === null || priorityValue === 'P1' || priorityValue === 'P2' || priorityValue === 'P3') {
            improvementPriority = priorityValue;
        }
        else {
            wfFail('improvementPriority', 'P1 / P2 / P3 か null が必要です（深刻度とは別軸）');
        }
    }
    const base = {
        itemId,
        targetUrl,
        detectedBy,
        vulnerabilityName,
        cveId,
        cweId,
        cvssScore,
        severity,
        severityBasis,
        evidence,
        evidenceConfidence,
        impactConditions,
        businessImpact,
        recommendedAction,
        fixedVersion,
        officialSource,
        diagnosedAt,
        classification: classificationValue,
    };
    return Object.freeze(improvementPriority === undefined ? base : { ...base, improvementPriority });
}
