// TLS 詳細項目の表示モデル。Web 簡易診断はこのモジュールだけを使う。
// 実行時動作は従来の web-tls-checks.mjs と同一に保つ。未移行の evaluate.mjs
// （evaluateCert）は文字列指定子の動的読込で最小型に絞る（同期 API のため
// top-level await で初期化時に読む。web-tls.mts と同じ作法）。移行済みの
// web-ocsp-staple.mjs / tls-reference.mjs は実行時 import のまま使う。
import { assessOcspStaple } from './web-ocsp-staple.mjs';
import type { OcspStapleInput } from './web-ocsp-staple.mjs';
import { currentCrlEvidence } from './tls-reference.mjs';
import type { TlsCrlEvidence } from './tls-reference.mjs';
import { isRecord } from './web-types.mjs';

/** evaluateCert（evaluate.mjs）の最小形。grade（優先度の鍵）と status（表示文）だけに使う。 */
interface EvaluateCertResultLike {
  readonly grade: string;
  readonly status: string;
}
type EvaluateCertFn = (
  cert: { readonly authorized: boolean; readonly validTo: Date },
  now: Date,
) => EvaluateCertResultLike;

const evaluateSpecifier: string = './evaluate.mjs';
const evaluateModule: unknown = await import(evaluateSpecifier);
const evaluateCertValue: unknown = isRecord(evaluateModule) ? evaluateModule['evaluateCert'] : undefined;
if (typeof evaluateCertValue !== 'function') {
  throw new TypeError('./evaluate.mjs の evaluateCert を取得できませんでした');
}
const evaluateCert: EvaluateCertFn = (cert, now) => {
  const result: unknown = Reflect.apply(evaluateCertValue, undefined, [cert, now]);
  if (!isRecord(result)) {
    throw new TypeError('./evaluate.mjs の evaluateCert の戻り値を取得できませんでした');
  }
  const grade: unknown = result['grade'];
  const status: unknown = result['status'];
  if (typeof grade !== 'string' || typeof status !== 'string') {
    throw new TypeError('./evaluate.mjs の evaluateCert の戻り値を取得できませんでした');
  }
  return { grade, status };
};

/** TLS 詳細項目の識別子。 */
export type TlsDetailId =
  | 'tls-protocols' | 'tls-cipher-suites' | 'tls-cert-chain'
  | 'tls-cert-expiry' | 'tls-cert-hostname' | 'tls-revocation';

/** 失効確認の結果語彙（REVOCATION_RESULTS の鍵）。 */
export type RevocationResult =
  | 'revoked' | 'no-revocation-info' | 'check-failed' | 'not-checked' | 'not-revoked';

export const TLS_DETAIL_IDS: readonly TlsDetailId[] = Object.freeze([
  'tls-protocols', 'tls-cipher-suites', 'tls-cert-chain', 'tls-cert-expiry', 'tls-cert-hostname', 'tls-revocation',
]);

export const REVOCATION_RESULTS: Readonly<Record<RevocationResult, string>> = Object.freeze({
  revoked: '失効あり',
  'no-revocation-info': '失効情報の配布先なし',
  'check-failed': '照会に失敗（未確認）',
  'not-checked': '未照会（未確認）',
  'not-revoked': '失効なし（確認済み）',
});

const VERIFY = '設定を変更した後に TLS の詳細確認を再実行し、同じ項目を確認してください。';
const RETRY = '時間をおいて TLS の詳細確認を再実行し、未確認の項目の結果を確認してください。';

/** 詳細項目の静的文面（項目ごとに固定）。 */
interface TlsCheckText {
  readonly title: string;
  readonly field: string;
  readonly sourceUrl: string;
  readonly criterion: string;
  readonly recommendation: string;
}

const CHECK_TEXT: Readonly<Record<TlsDetailId, TlsCheckText>> = Object.freeze({
  'tls-protocols': {
    title: 'SSL・TLS のバージョン（提供の有無）',
    field: 'testssl: SSLv2、SSLv3、TLS1、TLS1_1、TLS1_2、TLS1_3',
    sourceUrl: 'https://www.rfc-editor.org/rfc/rfc8996.html',
    criterion: 'SSL 2.0・SSL 3.0（RFC 6176・RFC 7568）と TLS 1.0・TLS 1.1（RFC 8996）を提供せず、TLS 1.2 または TLS 1.3 を提供していることを確認します。TLS 1.3 を提供していない場合と、提供の有無が確定しない場合は要確認とします。',
    recommendation: 'Web サーバーまたは CDN の設定で SSL 2.0・SSL 3.0・TLS 1.0・TLS 1.1 を無効にし、TLS 1.2 と TLS 1.3 を有効にします。古い端末への影響を確認してから変更してください。',
  },
  'tls-cipher-suites': {
    title: '暗号スイート（非推奨の暗号方式）',
    field: 'testssl: cipherlist_*、cipher-<バージョン>_*、FS',
    sourceUrl: 'https://www.rfc-editor.org/rfc/rfc10015.html',
    criterion: 'testssl.sh の暗号の区分（NULL・匿名・EXPORT・LOW・3DES/IDEA・CBC）と RFC 9325（BCP 195）に基づき、弱い暗号、CBC 暗号、静的な鍵交換（前方秘匿性なし）の提供を確認します。',
    recommendation: 'TLS 1.2 では ECDHE と AEAD（AES-GCM・ChaCha20-Poly1305）を使い、RSA 鍵交換と有限体 DH 鍵交換を無効にします（RFC 10015）。古い端末への影響を確認してから変更してください。',
  },
  'tls-cert-chain': {
    title: '証明書チェーン（信頼性）',
    field: 'testssl: cert_chain_of_trust、cert_caIssuers、intermediate_cert_chain',
    sourceUrl: 'https://www.rfc-editor.org/rfc/rfc5280.html#section-6',
    criterion: 'testssl.sh の JSON 出力（--jsonfile）の cert_chain_of_trust で検証成功（passed）を示し、CRITICAL の失敗がない場合に、testssl.sh が同梱する信頼ストアのすべてでサーバー証明書から信頼済みルートまでの検証に成功したと判定します。',
    recommendation: 'サーバーまたは CDN に、サーバー証明書と中間証明書（ルートを除く）を正しい順序で設定します。',
  },
  'tls-cert-expiry': {
    title: '証明書の有効期間（サーバー証明書・中間証明書）',
    field: 'testssl: cert_notBefore、cert_notAfter、intermediate_cert_notAfter',
    sourceUrl: 'https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.5', // secretscan:allow RFC section ref, not an IP
    criterion: '有効期間の開始前・期限切れ、または期限まで 60 日未満の証明書を要確認とします（簡易診断の証明書の判定と同じ基準）。',
    recommendation: '自動更新の設定と更新の予定を確認し、期限が近い証明書を更新します。',
  },
  'tls-cert-hostname': {
    title: '証明書のホスト名の一致',
    field: 'testssl: cert_trust、cert_subjectAltName',
    sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9525.html',
    criterion: '診断対象のホスト名が証明書の SAN（subjectAltName）と一致するかを確認します。CN だけで一致する場合は要確認とします（RFC 9525）。',
    recommendation: '診断対象のホスト名を SAN に含む証明書を発行し、サーバーに設定します。',
  },
  'tls-revocation': {
    title: '証明書の失効確認（OCSP・CRL）',
    field: 'testssl: cert_crlDistributionPoints、cert_ocspURL、OCSP_stapling、cert_crlRevoked、cert_ocspRevoked、cert_mustStapleExtension、保存CRL（オフライン）: manifest のリーフ・発行者・ルート・CRL',
    sourceUrl: 'https://www.rfc-editor.org/rfc/rfc6960.html',
    criterion: 'OCSP stapling の応答、CA への照会（CRL・OCSP）、または署名・適用範囲・有効期間をオフラインで検証した保存 CRL で、サーバー証明書が失効していないことを確認できた場合だけ確認済みとします。照会していない場合と、照会や検証に失敗した場合は未確認です。中間証明書の失効は確認していません。',
    recommendation: 'CA への照会（CRL の取得）は第三者への通信を伴うため、承認を得てから実施します。OCSP に対応した証明書では、サーバーで OCSP stapling を有効にすると、外部へ照会せずに確認できます。保存 CRL（オフライン）を使う場合は、実行前に manifest で対象証明書と CRL を固定してください。',
  },
});
const RECOMMENDATIONS: Readonly<Record<'revoked' | 'no-revocation-info', string>> = Object.freeze({
  revoked: '証明書を再発行して差し替え、失効の理由を CA に確認します。',
  'no-revocation-info': 'CRL 配布点または OCSP の URL を含む証明書を CA から取得します。',
});

/** toTlsCheck が読む判定項目の最小形。 */
export interface TlsCheckItemInput {
  readonly status: string;
  readonly priority?: string;
  readonly observed: string;
  readonly evidence: readonly string[];
  readonly result?: RevocationResult;
  readonly revocationDowngraded?: boolean;
}

/** 診断1項目分の表示モデル（凍結オブジェクト）。詳細項目以外（失効の詳細行など）も同じ形で返す。 */
export interface TlsCheck {
  readonly id: string;
  readonly category: 'tls';
  readonly title: string;
  readonly scoreable: false;
  readonly status: string;
  readonly priority?: string;
  readonly field: string;
  readonly source: string;
  readonly sourceUrl: string;
  readonly observedValue: string;
  readonly evidence: string;
  readonly criterion: string;
  readonly recommendation: string;
  readonly verify: string;
  readonly result?: RevocationResult;
  readonly resultLabel?: string;
  readonly observedAt?: string;
}

/** TLS_DETAIL_IDS の項目1件。 */
export interface TlsDetailCheck extends TlsCheck {
  readonly id: TlsDetailId;
}

export function toTlsCheck(id: TlsDetailId, item: TlsCheckItemInput, source: string): TlsDetailCheck {
  const text: TlsCheckText = CHECK_TEXT[id];
  const resultRecommendation: string | undefined = item.result === 'revoked' || item.result === 'no-revocation-info'
    ? RECOMMENDATIONS[item.result] : undefined;
  const recommendation: string = resultRecommendation
    ?? (item.status === 'unverified' && id !== 'tls-revocation' ? RETRY : text.recommendation);
  return Object.freeze({
    id,
    category: 'tls' as const,
    title: text.title,
    // 詳細の判定は総合等級に入れない（未確認の失効確認で TLS 分野が未完了になり、総合等級が保留になるのを避ける）。
    scoreable: false as const,
    status: item.status,
    ...(item.status === 'review' && { priority: item.priority ?? 'P3' }),
    field: text.field,
    source,
    sourceUrl: text.sourceUrl,
    observedValue: item.observed,
    evidence: item.evidence.join(' '),
    criterion: text.criterion,
    recommendation,
    verify: item.status === 'unverified' ? RETRY : VERIFY,
    // 未確認に格下げされた失効なしは「確認済み」と表示しない（F1）。
    // 鮮度・完全性の条件未達で見出しを書き換えた要確認の失効なしも同様（W3-348 R1）。条件を満たす must-staple の要確認は除く。
    ...(item.result && {
      result: item.result,
      resultLabel: item.result === 'not-revoked' && (item.status === 'unverified' || item.revocationDowngraded === true)
        ? '失効なし（未確認）' : REVOCATION_RESULTS[item.result],
    }),
  });
}

export function unverifiedTlsChecks(
  reason: string,
  { source = 'Web 簡易診断' }: { readonly source?: string } = {},
): TlsDetailCheck[] {
  return TLS_DETAIL_IDS.map((id) => toTlsCheck(id, {
    status: 'unverified', observed: '判定できません', evidence: [reason],
    ...(id === 'tls-revocation' && { result: 'not-checked' as const }),
  }, source));
}

const PASSIVE_SOURCE = '対象ホストへの HTTPS 接続で検証したサーバー証明書';
const PASSIVE_VERIFY = '同じ対象ホストを再診断して、HTTPS 接続で提示された情報を確認してください。';
const PASSIVE_REASON = '通常の HTTPS 接続で得られた情報だけを使うため、この項目に必要な観測を取得できませんでした。';
const EXPIRY_PRIORITIES: Readonly<Record<string, string>> = Object.freeze({ D: 'P1', C: 'P2', B: 'P3' });
const SHA256 = /^[a-f0-9]{64}$/;
const DNS_SAN_NAME = /^(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;
const IPV4_LITERAL = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const MAX_DNS_SANS = 50;

// 証明書の DNS SAN 名前だけを証跡に残す（IP・メール等の SAN 種別や制御文字を含む値は落とす）。
function sanitizeDnsSans(values: unknown): string[] {
  if (!Array.isArray(values)) return [];
  const list: readonly unknown[] = values;
  return [...new Set(list.filter((name): name is string => typeof name === 'string' && name.length <= 253
    && DNS_SAN_NAME.test(name) && !IPV4_LITERAL.test(name)))];
}
const MODERN_CIPHER_NAMES: ReadonlyMap<string, RegExp> = new Map([
  ['TLSv1.2', /^TLS_ECDHE_(?:RSA|ECDSA)_WITH_(?:AES_(?:128_GCM_SHA256|256_GCM_SHA384)|CHACHA20_POLY1305_SHA256)$/],
  ['TLSv1.3', /^TLS_(?:AES_(?:128_GCM_SHA256|256_GCM_SHA384)|CHACHA20_POLY1305_SHA256)$/],
]);

/** TLS 接続の観測1件（ハンドシェイクの結果）。実行時に型を絞って使う。 */
export interface NegotiatedConnectionLike {
  readonly authorized?: unknown;
  readonly version?: unknown;
  readonly cipherSuite?: unknown;
  readonly observedAt?: unknown;
}

interface NegotiatedCipherPair {
  readonly version: string;
  readonly cipherSuite: string;
  readonly observedAt?: unknown;
}

type NegotiatedPairConnection = NegotiatedConnectionLike & {
  readonly version: string;
  readonly cipherSuite: string;
};

function negotiatedCipherPairs(
  first: NegotiatedConnectionLike | null | undefined,
  second: NegotiatedConnectionLike | null | undefined,
): NegotiatedCipherPair[] {
  if (first?.authorized !== true || ![first.version, second?.version].includes('TLSv1.2')
      || ![first.version, second?.version].includes('TLSv1.3')) return [];
  return [first, second].filter((entry): entry is NegotiatedPairConnection =>
    entry != null && typeof entry.cipherSuite === 'string' && /^[A-Z0-9][A-Z0-9_-]{0,95}$/.test(entry.cipherSuite));
}

/** 観測した中間証明書1件（passiveTlsChecks の revocation 行が読む最小形）。 */
export interface PassiveIntermediateOcspLike {
  readonly fingerprint?: unknown;
  readonly responderAdvertised?: unknown;
}

/** passiveTlsChecks の入力。値は実行時に型を絞って使う（不正な形は未確認側に倒れる）。 */
export interface PassiveTlsObservationInput {
  readonly host?: unknown;
  readonly authorized?: unknown;
  readonly validFrom?: unknown;
  readonly validTo?: unknown;
  readonly observedAt?: unknown;
  readonly dnsSanVerified?: unknown;
  readonly matchedDnsSan?: unknown;
  readonly dnsSans?: unknown;
  readonly issuerExpiries?: readonly unknown[];
  readonly ocspStapleReceived?: unknown;
  readonly ocspResponderAdvertised?: unknown;
  readonly ocspStapleSha256?: unknown;
  readonly intermediateOcsp?: readonly PassiveIntermediateOcspLike[];
  readonly leafSha256?: unknown;
  readonly version?: unknown;
  readonly cipherSuite?: unknown;
}

// 証明書を検証した HTTPS 接続で取得済みの情報だけを使い、追加通信は行わない。
export function passiveTlsChecks(
  {
    host, authorized, validFrom, validTo, observedAt, dnsSanVerified, matchedDnsSan, dnsSans = [], issuerExpiries = [], ocspStapleReceived,
    ocspResponderAdvertised, ocspStapleSha256, intermediateOcsp = [], leafSha256, version, cipherSuite,
  }: PassiveTlsObservationInput = {},
  second: NegotiatedConnectionLike | null = null,
): TlsCheck[] {
  const observedDate: Date | null = observedAt instanceof Date && Number.isFinite(observedAt.getTime()) ? observedAt : null;
  const checks = unverifiedTlsChecks(PASSIVE_REASON, { source: '通常の HTTPS 接続の観測' }).map((check): TlsDetailCheck => Object.freeze({
    ...check,
    field: '通常の HTTPS 接続で観測できる情報',
    recommendation: CHECK_TEXT[check.id].recommendation,
    verify: PASSIVE_VERIFY,
    ...(observedDate && { observedAt: observedDate.toISOString() }),
  }));
  if (authorized !== true || typeof host !== 'string' || !host) return checks;

  const validToDate: Date | null = validTo instanceof Date && Number.isFinite(validTo.getTime()) ? validTo : null;
  const timesKnown: boolean = validToDate !== null && observedDate !== null;
  const expiry: EvaluateCertResultLike | null = timesKnown && validToDate !== null && observedDate !== null
    ? evaluateCert({ authorized: true, validTo: validToDate }, observedDate) : null;
  const issuerDates: Date[] = issuerExpiries.filter((date): date is Date => date instanceof Date && Number.isFinite(date.getTime()));
  const earliestIssuer: Date | undefined = issuerDates.slice().sort((a, b) => a.getTime() - b.getTime())[0];
  const issuerExpiry: EvaluateCertResultLike | null = timesKnown && earliestIssuer !== undefined && validToDate !== null && observedDate !== null
    ? evaluateCert({ authorized: true, validTo: earliestIssuer }, observedDate) : null;
  const negotiated: unknown[] = [version, second?.version].sort();
  const modern: boolean = negotiated[0] === 'TLSv1.2' && negotiated[1] === 'TLSv1.3';
  const suites: string[] = negotiatedCipherPairs({ authorized, version, cipherSuite }, second)
    .map(({ version: pairVersion, cipherSuite: pairCipher }) => `${pairVersion}: ${pairCipher}`);
  return checks.map((check) => {
    if (check.id === 'tls-protocols' && modern) {
      const secondObservedAt: unknown = second?.observedAt;
      const secondDate: string | null = secondObservedAt instanceof Date && Number.isFinite(secondObservedAt.getTime())
        ? secondObservedAt.toISOString() : null;
      return Object.freeze({
        ...check,
        title: 'TLS 1.2・1.3 の接続可否',
        source: '証明書を検証した同一 IPv4 の2つの TLS 接続',
        field: 'TLS 1.2 と TLS 1.3 のハンドシェイク',
        status: 'observed',
        ...(secondDate !== null ? { observedAt: secondDate } : {}),
        observedValue: 'TLS 1.2・TLS 1.3 で接続成立',
        evidence: '既存の HTTPS 接続と、証明書を検証したもう一方の TLS 接続で確認しました。古いプロトコル、別の IP の提供状況は未確認です。',
        criterion: '同じ検証済みアドレスで、それぞれの TLS バージョンの接続とホスト名検証に成功した場合に確認済みとします。',
        recommendation: '配信経路や TLS 設定を変更した場合は、対応する接続を再確認してください。',
        verify: PASSIVE_VERIFY,
      });
    }
    if (check.id === 'tls-cipher-suites' && suites.length) {
      return Object.freeze({
        ...check,
        source: '証明書を検証した同一 IPv4 の TLS 接続',
        observedValue: suites.join(' ／ '),
        evidence: '各接続で選択された暗号スイートです。サーバーが提供する全スイートと非推奨暗号の有無は未確認です。',
      });
    }
    if (check.id === 'tls-cert-chain') {
      return Object.freeze({
        ...check,
        title: '観測接続の証明書チェーン（実行環境の信頼ストア）',
        source: PASSIVE_SOURCE,
        field: '証明書検証を有効にした HTTPS 接続',
        status: 'observed',
        observedValue: '実行環境の TLS 検証に成功',
        evidence: 'この HTTPS 接続で検証した経路です。他の信頼ストアや別の接続先での経路は未確認です。',
        criterion: '証明書検証を無効化せずに HTTPS 接続が成立した場合、この実行環境で信頼されたと判定します。',
        verify: PASSIVE_VERIFY,
      });
    }
    if (check.id === 'tls-cert-expiry') {
      const priority: string | undefined = [expiry, issuerExpiry]
        .map((item) => item && EXPIRY_PRIORITIES[item.grade])
        .filter((value): value is string => Boolean(value))
        .sort()[0];
      const validFromDate: Date | null = validFrom instanceof Date && Number.isFinite(validFrom.getTime()) ? validFrom : null;
      const leafPeriod: string = expiry && validToDate !== null
        ? (validFromDate !== null ? `有効期間 ${validFromDate.toISOString()} 〜 ${validToDate.toISOString()}（${expiry.status}）` : `${validToDate.toISOString()}（${expiry.status}）`)
        : (validFromDate !== null ? `有効期限を判定できませんでした（開始 ${validFromDate.toISOString()}）。` : '有効期限を判定できませんでした。');
      return Object.freeze({
        ...check,
        title: 'サーバー証明書と観測できた中間証明書の有効期限',
        field: 'HTTPS 接続で提示されたサーバー証明書の有効期間（開始・期限）',
        source: PASSIVE_SOURCE,
        status: expiry ? (priority !== undefined ? 'review' : 'observed') : 'unverified',
        ...(priority !== undefined ? { priority } : {}),
        observedValue: expiry ? [leafPeriod, issuerExpiry && earliestIssuer !== undefined
          ? `観測した中間証明書 ${String(issuerDates.length)} 件の最短期限 ${earliestIssuer.toISOString()}（${issuerExpiry.status}）`
          : '中間証明書の個別期限は未確認'].join(' ／ ') : leafPeriod,
        evidence: '同じ HTTPS 接続で取得できた証明書だけを対象にしました。',
        criterion: '観測時点で有効期限まで60日未満の場合は要確認とします。',
        recommendation: CHECK_TEXT[check.id].recommendation,
        verify: PASSIVE_VERIFY,
      });
    }
    if (check.id === 'tls-cert-hostname') {
      const sans: string[] = sanitizeDnsSans(dnsSans);
      const sanList: string = sans.length
        ? ` ／ DNS SAN: ${sans.slice(0, MAX_DNS_SANS).join('、')}${sans.length > MAX_DNS_SANS ? ` ほか ${String(sans.length - MAX_DNS_SANS)} 件` : ''}`
        : '';
      const matchedDnsSanText: string = typeof matchedDnsSan === 'string' && matchedDnsSan !== '' ? matchedDnsSan : '';
      return Object.freeze({
        ...check,
        field: 'HTTPS 接続のホスト名検証と証明書の DNS SAN',
        source: PASSIVE_SOURCE,
        status: dnsSanVerified === true ? 'observed' : 'unverified',
        observedValue: (dnsSanVerified === true
          ? `${host}（DNS SAN ${matchedDnsSanText !== '' ? `「${matchedDnsSanText}」` : ''}と一致）`
          : `${host}（HTTPS 接続のホスト名検証に成功）`) + sanList,
        evidence: (dnsSanVerified === true ? '接続で提示された証明書の DNS SAN が診断対象のホスト名と一致しました。'
          : 'HTTPS 接続のホスト名検証に成功しました。DNS SAN による一致は未確認です。')
          + (sans.length ? ` 提示された証明書の DNS SAN ${String(sans.length)} 件を一覧にしました。` : ''),
        recommendation: CHECK_TEXT[check.id].recommendation,
        verify: PASSIVE_VERIFY,
      });
    }
    if (check.id === 'tls-revocation') {
      const observations: string[] = ['リーフ証明書：OCSPによる失効状態は未確認'];
      const evidence: string[] = [];
      const leafShaText: string | null = typeof leafSha256 === 'string' && SHA256.test(leafSha256) ? leafSha256 : null;
      if (leafShaText !== null) evidence.push(`リーフ証明書 SHA-256 ${leafShaText}。`);
      if (typeof ocspStapleReceived === 'boolean') {
        observations.push(ocspStapleReceived ? 'OCSP stapling：応答を受信（検証未実施）' : 'OCSP stapling：この接続で応答なし');
      }
      if (typeof ocspResponderAdvertised === 'boolean') {
        observations.push(ocspResponderAdvertised ? 'リーフ証明書に OCSP 照会先の記載あり' : 'リーフ証明書に OCSP 照会先の記載なし');
      }
      const stapleShaText: string | null = typeof ocspStapleSha256 === 'string' && SHA256.test(ocspStapleSha256) ? ocspStapleSha256 : null;
      if (ocspStapleReceived === true && stapleShaText !== null) {
        evidence.push(`受信した OCSP 応答 SHA-256 ${stapleShaText}。`);
      }
      const intermediates = intermediateOcsp.filter((entry): entry is PassiveIntermediateOcspLike & { readonly fingerprint: string } =>
        typeof entry.fingerprint === 'string' && SHA256.test(entry.fingerprint));
      if (intermediates.length) {
        observations.push(`観測した中間証明書 ${String(intermediates.length)} 件：OCSPによる失効状態は未確認`);
        const advertised: number = intermediates.filter(({ responderAdvertised }) => responderAdvertised === true).length;
        evidence.push(`中間証明書の OCSP 照会先の記載 ${String(advertised)}/${String(intermediates.length)} 件。`);
        intermediates.forEach(({ fingerprint }, index) => evidence.push(`中間証明書 #${String(index + 1)} SHA-256 ${fingerprint}。`));
      } else {
        observations.push('中間証明書：OCSPによる個別の失効状態は未確認');
      }
      evidence.push(ocspStapleReceived === true
        ? '受信した応答の署名・対象証明書との対応・有効期限は未検証です。'
        : 'この診断中は外部へ OCSP を照会せず、CRL も取得していません。');
      return Object.freeze({
        ...check,
        title: 'OCSPの応答と照会先',
        source: '対象ホストとの HTTPS ハンドシェイク',
        field: 'OCSP stapling 応答の受信有無とリーフ・中間証明書の照会先情報',
        observedValue: observations.join(' ／ '),
        evidence: evidence.join(' '),
        criterion: 'OCSP応答の署名と対象証明書への適用を検証できた場合だけ、失効状態を判定します。応答の受信や照会先の記載だけでは未確認です。',
        verify: PASSIVE_VERIFY,
      });
    }
    return check;
  });
}

export function passiveCertificateSignatureCheck(
  observation: { readonly authorized?: unknown; readonly signatureAlgorithm?: unknown } | null | undefined,
): TlsCheck {
  const signatureAlgorithm: unknown = observation?.signatureAlgorithm;
  const algorithm: string | null = observation?.authorized === true && typeof signatureAlgorithm === 'string'
    && /^(?:RSA-(?:MD5|SHA1|SHA256|SHA384|SHA512|PSS)|ECDSA-SHA(?:1|256|384|512)|Ed(?:25519|448))$/u
      .test(signatureAlgorithm) ? signatureAlgorithm : null;
  const weak: boolean = algorithm === 'RSA-MD5' || algorithm?.endsWith('-SHA1') === true;
  return Object.freeze({
    id: 'tls-cert-signature-algorithm',
    category: 'tls' as const,
    title: 'サーバー証明書の署名アルゴリズム',
    scoreable: false as const,
    status: weak ? 'review' : algorithm !== null ? 'observed' : 'unverified',
    source: PASSIVE_SOURCE,
    sourceUrl: 'https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.1.2', // secretscan:allow RFC section ref, not an IP
    field: 'サーバー証明書の signatureAlgorithm',
    observedValue: algorithm ?? '署名アルゴリズムを識別できませんでした。',
    evidence: '検証済みのHTTPS接続から得たサーバー証明書の署名方式を表示します。中間証明書の署名方式はこの項目に含みません。',
    criterion: '識別できた署名方式を表示し、MD5とSHA-1は要確認とします。',
    recommendation: 'MD5やSHA-1を使う証明書があれば、信頼できる認証局で再発行してください。',
    verify: PASSIVE_VERIFY,
  });
}

function crlCheck(
  id: string,
  title: string,
  crl: TlsCrlEvidence | null,
  fingerprint: string | undefined,
  unmatched: number = 0,
): TlsCheck {
  const revoked: boolean = crl?.status === 'verified-revoked';
  const fingerprintText: string = fingerprint ?? '';
  return Object.freeze({
    id,
    category: 'tls' as const,
    title,
    scoreable: false as const,
    status: crl ? (revoked ? 'review' : 'observed') : 'unverified',
    ...(revoked && { priority: 'P1' as const }),
    ...(crl && { observedAt: crl.verifiedAt }),
    source: '配布元の署名を検証済みの保存CRL',
    sourceUrl: 'https://www.rfc-editor.org/rfc/rfc5280.html#section-6.3',
    field: '証明書のSHA-256とCRLへの掲載有無',
    observedValue: crl
      ? (revoked ? '有効期間内の署名済みCRLに掲載あり' : '有効期間内の署名済みCRLに掲載なし')
      : '一致する有効なCRL証跡がないため未確認',
    evidence: [
      crl ? `証明書 SHA-256 ${fingerprintText}。CRL SHA-256 ${crl.sha256}。署名検証 ${crl.verifiedAt}、CRL 有効期限 ${crl.expiresAt}。`
        : '接続で得た証明書の指紋と、署名・適用範囲・有効期限を検証済みの保存CRLが一致した場合だけ判定を表示します。',
      ...(unmatched ? [`同じ接続で観測した別の中間証明書 ${String(unmatched)} 件の失効状態は未確認です。`] : []),
    ].join(' '),
    criterion: '接続で提示された証明書と証跡のSHA-256が一致し、CRLのnextUpdateより前の場合に掲載有無を示します。発行から7日以内で検証し、その結果を確認から7日以内だけ使う条件はSecuriの独自基準です。',
    recommendation: revoked ? RECOMMENDATIONS.revoked : CHECK_TEXT['tls-revocation'].recommendation,
    verify: '照合した証明書の指紋、署名検証日時、CRLの有効期限を証跡と照合してください。',
  });
}

/** detailedTlsRevocationChecks の観測入力（ハンドシェイクの結果）。実行時に型を絞って使う。 */
export interface DetailedRevocationObservationLike {
  readonly authorized?: unknown;
  readonly host?: unknown;
  readonly leafSha256?: unknown;
  readonly intermediateOcsp?: readonly { readonly fingerprint?: unknown }[];
}

/** detailedTlsRevocationChecks の参照証跡入力。形は tls-reference.mjs の TlsReference と同じ最小形。 */
export interface DetailedRevocationReferenceLike {
  readonly host?: unknown;
  readonly leafSha256?: unknown;
  readonly crl?: unknown;
  readonly intermediateCrl?: { readonly certificateSha256?: unknown } | null;
}

export function detailedTlsRevocationChecks(
  observation: DetailedRevocationObservationLike | null | undefined,
  reference: DetailedRevocationReferenceLike | null | undefined,
  now: number = Date.now(),
): TlsCheck[] {
  const sameHost: boolean = observation != null && reference != null
    && observation.authorized === true && typeof reference.host === 'string'
    && observation.host === reference.host;
  const leaf: unknown = observation?.leafSha256;
  const leafShaText: string | undefined = typeof leaf === 'string' ? leaf : undefined;
  const intermediate: unknown = reference?.intermediateCrl?.certificateSha256;
  const intermediateShaText: string | undefined = typeof intermediate === 'string' ? intermediate : undefined;
  const intermediates = new Set<string>((observation?.authorized === true ? observation.intermediateOcsp ?? [] : [])
    .map(({ fingerprint }) => fingerprint)
    .filter((fingerprint): fingerprint is string => typeof fingerprint === 'string' && SHA256.test(fingerprint)));
  const leafEvidence: TlsCrlEvidence | null = sameHost && leafShaText !== undefined && SHA256.test(leafShaText) && leaf === reference?.leafSha256
    ? currentCrlEvidence(reference?.crl, now) : null;
  const intermediateEvidence: TlsCrlEvidence | null = sameHost && intermediateShaText !== undefined && intermediates.has(intermediateShaText)
    ? currentCrlEvidence(reference?.intermediateCrl, now) : null;
  return [
    crlCheck('tls-revocation-leaf-crl', 'サーバー証明書の失効リスト照合', leafEvidence, leafShaText),
    crlCheck('tls-revocation-intermediate-crl', '保存CRLが対象とする中間証明書の照合', intermediateEvidence, intermediateShaText,
      intermediateEvidence ? intermediates.size - 1 : 0),
  ];
}

/** detailedOcspStapleCheck の共通部（判定で変わらない欄）。 */
interface OcspStapleCheckBase {
  readonly id: string;
  readonly category: 'tls';
  readonly title: string;
  readonly scoreable: false;
  readonly source: string;
  readonly sourceUrl: string;
  readonly field: string;
  readonly criterion: string;
  readonly verify: string;
}

// ハンドシェイクで受信した OCSP ステープル（evidence: {leaf, issuer, staple} の
// DER バイト列）の検証結果を1行で示す。保存 CRL の行と同じく scoreable: false。
// good は署名・委任権限・CertID・鮮度をすべて満たしたときだけ observed とし、
// 受信しただけ・判読できない・期限切れはいずれも unverified に倒れる（決して
// 失効なしと表示しない）。must-staple 拡張がありステープルが届かなかった接続
// だけを要確認とする。
export function detailedOcspStapleCheck(
  observation: { readonly authorized?: unknown; readonly ocspStapleSha256?: unknown } | null | undefined,
  evidence: OcspStapleInput | null | undefined,
  now: number = Date.now(),
): TlsCheck {
  const base: OcspStapleCheckBase = {
    id: 'tls-revocation-leaf-ocsp-staple',
    category: 'tls',
    title: 'サーバー証明書のOCSPステープル検証',
    scoreable: false,
    source: '対象ホストとのHTTPSハンドシェイクで受信したOCSPステープル',
    sourceUrl: 'https://www.rfc-editor.org/rfc/rfc6960.html',
    field: 'OCSPステープルの署名・対象証明書との対応・有効期間',
    criterion: 'ステープルの署名（発行者、またはOCSPSigning拡張を持つ委任応答者）、CertID（シリアル・発行者名ハッシュ・発行者鍵ハッシュ）の一致、producedAtとthisUpdate・nextUpdateの期間（thisUpdate ≤ producedAt ≤ 確認時刻 < nextUpdate）を確認できた場合だけ確認済みとします。確認時刻からthisUpdateまで7日以内という条件はSecuriの独自基準です。応答を受信しただけでは判定しません。外部へのOCSP照会は行いません。',
    verify: '受信したOCSP応答のSHA-256、producedAt、thisUpdate、nextUpdateと、表示された判定内容を照合してください。',
  };
  const assessment = observation?.authorized === true && evidence
    ? assessOcspStaple(evidence, new Date(now)) : null;
  const stapleShaValue: unknown = observation?.ocspStapleSha256;
  const stapleSha: string = typeof stapleShaValue === 'string' && SHA256.test(stapleShaValue)
    ? `受信したOCSP応答 SHA-256 ${stapleShaValue}。` : '';
  const period = (item: { readonly producedAt?: string | null; readonly thisUpdate?: string | null; readonly nextUpdate?: string | null }): string =>
    `producedAt ${item.producedAt ?? ''} / thisUpdate ${item.thisUpdate ?? ''} / nextUpdate ${item.nextUpdate ?? ''}`;
  const verification = assessment?.verification ?? null;
  if (verification?.status === 'good') {
    return Object.freeze({
      ...base,
      status: 'observed',
      ...(verification.producedAt !== null ? { observedAt: verification.producedAt } : {}),
      observedValue: `失効なし（確認済み） / ${period(verification)}`,
      evidence: [verification.evidence.join(' '), stapleSha,
        ...(assessment?.mustStaple === true ? ['リーフ証明書のmust-staple拡張を、この応答が満たしました。'] : [])]
        .filter(Boolean).join(' '),
      recommendation: CHECK_TEXT['tls-revocation'].recommendation,
    });
  }
  if (verification?.status === 'revoked') {
    return Object.freeze({
      ...base,
      status: 'review',
      priority: 'P1',
      ...(verification.producedAt !== null ? { observedAt: verification.producedAt } : {}),
      observedValue: `失効あり（確認済み） / ${period(verification)}`,
      evidence: [verification.evidence.join(' '), stapleSha].filter(Boolean).join(' '),
      recommendation: RECOMMENDATIONS.revoked,
    });
  }
  if (assessment?.stapleReceived === true) {
    return Object.freeze({
      ...base,
      status: 'unverified',
      observedValue: 'OCSPステープルを受信しましたが、検証を完了できませんでした。',
      evidence: [
        assessment.parseError !== null ? '受信したOCSP応答を判読できませんでした。' : '',
        ...(verification ? [verification.evidence.join(' ')] : []),
        stapleSha,
        ...(assessment.mustStaple === true ? ['リーフ証明書にmust-staple拡張があります。'] : []),
      ].filter(Boolean).join(' '),
      recommendation: CHECK_TEXT['tls-revocation'].recommendation,
    });
  }
  if (assessment?.mustStaple === true) {
    return Object.freeze({
      ...base,
      status: 'review',
      priority: 'P2',
      observedValue: 'must-staple拡張あり・この接続でステープルなし',
      evidence: 'リーフ証明書にmust-staple拡張（RFC 7633）がありますが、この接続でOCSPステープルを受信しませんでした。失効状態は未確認です。',
      recommendation: 'must-staple拡張がある証明書ではOCSPステープルが必須です。WebサーバーまたはCDNでOCSP staplingを有効にしてください。',
    });
  }
  return Object.freeze({
    ...base,
    status: 'unverified',
    observedValue: assessment
      ? 'この接続でOCSPステープルを受信しませんでした。'
      : 'OCSPステープルの証跡がありません。',
    evidence: assessment
      ? 'この診断中は外部へOCSPを照会せず、失効状態は確認していません。応答を受信しただけでは判定しません。'
      : '検証済みの接続で取得した証跡がないため、失効状態は未確認です。',
    recommendation: CHECK_TEXT['tls-revocation'].recommendation,
  });
}

export function detailedNegotiatedCipherCheck(
  first: NegotiatedConnectionLike | null | undefined,
  second: NegotiatedConnectionLike | null | undefined,
): TlsCheck {
  const pairs: NegotiatedCipherPair[] = negotiatedCipherPairs(first, second);
  const outside: boolean = pairs.some(({ version, cipherSuite }) => MODERN_CIPHER_NAMES.get(version)?.test(cipherSuite) !== true);
  const status: string = outside ? 'review' : (pairs.length === 2 ? 'observed' : 'unverified');
  return Object.freeze({
    id: 'tls-negotiated-cipher-policy',
    category: 'tls' as const,
    title: 'TLS 1.2・1.3で選ばれた暗号方式の確認',
    scoreable: false as const,
    status,
    ...(outside && { priority: 'P3' as const }),
    source: '証明書を検証した同一 IPv4 の TLS 接続',
    sourceUrl: 'https://www.rfc-editor.org/rfc/rfc10015.html',
    field: '2バージョンのTLS接続で選ばれた暗号方式',
    observedValue: pairs.length
      ? pairs.map(({ version, cipherSuite }) => `${version}: ${cipherSuite}`).join(' ／ ')
      : 'TLS 1.2・1.3の接続で選ばれた暗号方式を確認できませんでした。',
    evidence: outside
      ? '接続で選ばれた暗号方式のうち、この検査の比較基準から外れる方式がありました。サーバーの設定全体は未確認です。'
      : '同じ接続先で実際に選ばれた暗号方式だけを比較しました。サーバーが提供する全方式と非推奨方式の有無は未確認です。',
    criterion: 'Securiの比較基準は、TLS 1.2のECDHEとAES-GCMまたはChaCha20、およびTLS 1.3のAES-GCMまたはChaCha20です。RFC 9325 §4.2、RFC 10015 §§2–4、RFC 9846 §9.1を参考にしています。',
    recommendation: '比較基準から外れる方式を観測した場合はサーバーやCDNのTLS構成を確認し、互換性を確かめてから使用方式を見直します。',
    verify: PASSIVE_VERIFY,
  });
}





