// MX / CAA / A / AAAA / CNAME / NS の公開 DNS 照会（応答の有無と件数だけを観測し、配送先・認証局名・IP・別名や権威サーバーのホスト名は表示しない）。
// 実行時動作は従来の web-dns.mjs と同一に保つ。
// @types/node が無いため、node:dns/promises の Resolver は文字列指定子の動的読込で
// 最小型に絞る（inspectPublicDns が同期的に Resolver を作るため top-level await で初期化時に読む。
// web-dnssec-unbound.mts と同じ作法）。本モジュールは MX / CAA / A / AAAA / CNAME / NS の照会のみで、接続も IP 固定もしない。
import { isRecord } from './web-types.mjs';
import type { WebCheck } from './web-types.mjs';
import type { DnssecClassification } from './web-dnssec-unbound.mjs';

/**
 * 欄を直接読める値（オブジェクト・配列・関数）かを判定する型述語。
 * Error や関数に付けられた code 欄も読むため、配列と関数を除く isRecord とは別にする。
 */
function isObjectLike(value: unknown): value is Record<string, unknown> {
  return (typeof value === 'object' && value !== null) || typeof value === 'function';
}

/** レコード1件の欄を unknown で読む。レコードでない値の欄は undefined（空欄や優先度 0 ではない）。 */
function recordField(record: unknown, key: string): unknown {
  return isObjectLike(record) ? record[key] : undefined;
}

/** 照会に使う Resolver の最小形。注入される検証用フェイクもこの形で受ける。 */
interface DnsResolverLike {
  resolveMx(name: string): Promise<unknown>;
  resolveCaa(name: string): Promise<unknown>;
  resolve4(name: string): Promise<unknown>;
  resolve6(name: string): Promise<unknown>;
  resolveCname(name: string): Promise<unknown>;
  resolveNs(name: string): Promise<unknown>;
  cancel?: () => void;
}

type ResolverCtor = new () => DnsResolverLike;

/** node:dns/promises の Resolver コンストラクタ（関数であるもの）を判定する型述語。 */
function isResolverCtor(value: unknown): value is ResolverCtor {
  return typeof value === 'function';
}

const dnsSpecifier: string = 'node:dns/promises';
const dnsModule: unknown = await import(dnsSpecifier);
const resolverValue: unknown = isRecord(dnsModule) ? dnsModule['Resolver'] : undefined;
if (!isResolverCtor(resolverValue)) {
  throw new TypeError('node:dns/promises の Resolver を取得できませんでした');
}
const Resolver: ResolverCtor = resolverValue;

const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
// Node が「その名前・型のレコードは無い」と返すコードだけをレコードなしとする。
// ETIMEOUT・ESERVFAIL・EREFUSED・ECONNREFUSED・ECANCELLED・EBADRESP・コードなし等は取得失敗（未確認）。
const NO_RECORD_CODES = new Set(['ENODATA', 'ENOTFOUND']);
const NODE_DNS_DOC = 'https://nodejs.org/api/dns.html';
const CAA_DOC = 'https://www.rfc-editor.org/rfc/rfc8659.html#section-3';
const CAA_WILDCARD_DOC = 'https://www.rfc-editor.org/rfc/rfc8659.html#section-4.3';
const NULL_MX_DOC = 'https://www.rfc-editor.org/rfc/rfc7505.html#section-3';
const SMTP_MX_DOC = 'https://www.rfc-editor.org/rfc/rfc5321.html#section-5.1';
const CAA_KNOWN_TAGS = new Set(['issue', 'issuewild', 'iodef', 'issuemail', 'contactemail', 'contactphone']);
const CAA_CRITICAL = 128;

/** classifyDnsError の戻り値。no-record は「レコードなし」が確定した側、failed は取得失敗側。 */
export type DnsErrorKind = 'no-record' | 'failed';

export function classifyDnsError(error: unknown): DnsErrorKind {
  const code: unknown = recordField(error, 'code');
  return typeof code === 'string' && NO_RECORD_CODES.has(code) ? 'no-record' : 'failed';
}

function validHost(host: unknown): boolean {
  if (typeof host !== 'string' || host.length > 253) return false;
  const labels = host.split('.');
  const lastLabel = labels.at(-1);
  return labels.length > 1 && lastLabel !== undefined && /[a-z]/.test(lastLabel) && labels.every((label) => HOST_LABEL.test(label));
}

// 登録ホストから親へたどる候補。単一ラベル（TLD）は照会しない。
export function ancestorNames(host: string): string[] {
  const labels = host.split('.');
  return labels.slice(0, -1).map((_, index) => labels.slice(index).join('.'));
}

interface FailedOutcome {
  readonly failed: true;
  readonly records?: undefined;
}

interface RecordsOutcome {
  readonly records: readonly unknown[];
  readonly failed?: undefined;
}

type LookupOutcome = FailedOutcome | RecordsOutcome;

const FAILED: FailedOutcome = Object.freeze({ failed: true });

/** 判定結果の欄（row が spec の共通欄に並べる）。 */
type DnsResultFields = {
  readonly status: string;
  readonly observedValue: string;
  readonly evidence: string;
  readonly recommendation?: string;
  readonly priority?: string;
  readonly dnssecState?: DnssecClassification;
  readonly observedAt?: string;
  readonly [key: string]: unknown;
};

/** row が作る検査結果1件。 */
export type DnsCheck = WebCheck & DnsResultFields;

interface DnsRowSpec {
  readonly id: string;
  readonly type: string;
  readonly title: string;
  readonly source: string | readonly string[];
  readonly criterion: string;
  readonly verify: string;
}

function row(spec: DnsRowSpec, name: string, result: DnsResultFields): DnsCheck {
  return {
    id: spec.id, title: spec.title, category: 'dns', field: `${name} ${spec.type}`, scoreable: false,
    source: spec.source, criterion: spec.criterion, verify: spec.verify, ...result,
  };
}

const MX = {
  id: 'dns-mx', type: 'MX', title: 'MX（メール配送先）', source: ['実行環境に設定された DNS リゾルバー', NULL_MX_DOC, SMTP_MX_DOC],
  criterion: '対象ホスト名の MX を照会し、件数と Null MX（RFC 7505、受信しない宣言）を確認します。配送先のホスト名は表示しません。',
  verify: 'メールを受信するドメインの DNS 設定と、利用中のメールサービスの指定を照らし合わせてください。',
};

function mxResult(outcome: LookupOutcome): DnsResultFields {
  if (outcome.failed) return {
    status: 'unverified', observedValue: 'DNS 応答を確認できず',
    evidence: '照会がタイムアウトまたは失敗しました。MX の有無は判定していません。',
  };
  const records = outcome.records;
  const nullTargets = records.filter((record) => recordField(record, 'exchange') === '' || recordField(record, 'exchange') === '.');
  if (!records.length) return {
    status: 'observed', observedValue: 'MX 0 件',
    evidence: 'MX レコードはありません。SMTP では宛先名の A・AAAA への代替配送があり得るため、受信の有無は未確認です。受信しない場合は Null MX で明示できます。',
  };
  if (nullTargets.length && (records.length !== 1 || recordField(records[0], 'priority') !== 0)) return {
    status: 'review', observedValue: `MX ${String(records.length)} 件（Null MX の形式が不一致）`,
    evidence: '配送先が空の MX が、優先度 0 の単独レコードではありません。RFC 7505 の Null MX として解釈できません。',
    recommendation: 'メールを受信しない場合は優先度 0 の Null MX だけを残し、受信する場合は空の配送先を削除してください。',
  };
  if (nullTargets.length) return {
    status: 'observed', observedValue: 'Null MX（メールを受信しない宣言）',
    evidence: '優先度 0、配送先が空の単独 MX です（RFC 7505）。',
  };
  return {
    status: 'observed', observedValue: `MX ${String(records.length)} 件`,
    evidence: '対象ホスト名への DNS 照会に対し、応答に含まれた MX の件数です。配送先の稼働と受信設定は未確認です。',
  };
}

const CAA = {
  id: 'dns-caa', type: 'CAA', title: 'CAA（証明書発行の認可）', source: ['実行環境に設定された DNS リゾルバー', CAA_DOC, CAA_WILDCARD_DOC],
  criterion: '対象ホスト名から親ドメインへ順に CAA を照会し、最初に得た空でないレコード集合の件数とタグを確認します。通常名の issue とワイルドカード専用の issuewild を区別します。TLD は照会せず、連絡先と認証局名は表示しません。',
  verify: '利用する認証局と、適用元のドメインの CAA を照らし合わせてください。',
};

function caaTag(record: unknown): string {
  // 文字列の own keys は添字、数値・真偽値・記号・BigInt の own keys は常に空で、従来の Object.keys(record ?? {}) と同じ。
  const keys: readonly string[] = isObjectLike(record) || typeof record === 'string' ? Object.keys(record) : [];
  return keys.find((key) => key !== 'critical')?.toLowerCase() ?? '';
}

function caaSummary(records: readonly unknown[]): string {
  const counts = new Map<string, number>();
  for (const record of records) {
    const tag = CAA_KNOWN_TAGS.has(caaTag(record)) ? caaTag(record) : 'その他';
    counts.set(tag, (counts.get(tag) ?? 0) + 1);
  }
  return [...counts].map(([tag, count]) => `${tag} ${String(count)}`).join('・');
}

/** CAA の親たどり（climbCaa）の戻り値。失敗・発見・なしの3形。 */
type CaaLookup =
  | { readonly failed: true; readonly name: string; readonly records?: undefined; readonly searched?: undefined; readonly inherited?: undefined }
  | { readonly records: readonly unknown[]; readonly name: string; readonly inherited: boolean; readonly failed?: undefined; readonly searched?: undefined }
  | { readonly searched: string[]; readonly failed?: undefined; readonly records?: undefined; readonly name?: undefined; readonly inherited?: undefined };

function caaResult(lookup: CaaLookup): DnsResultFields {
  if (lookup.failed) return {
    status: 'unverified', observedValue: 'DNS 応答を確認できず',
    evidence: `${lookup.name} の照会がタイムアウトまたは失敗しました。適用される CAA を確定できないため、有無は判定していません。`,
  };
  if (!lookup.records) return {
    status: 'missing', priority: 'P3', observedValue: 'CAA なし',
    evidence: `${lookup.searched.join(' → ')} に CAA がありません。照会した範囲では制限を確認できませんでした。TLD は照会していません。`,
    recommendation: '利用する認証局を確認し、その認証局だけに発行を認める CAA（issue）の設定を検討してください。',
  };
  const { records, name, inherited } = lookup;
  const origin = inherited ? `、適用元 ${name}` : '';
  const observedValue = `CAA ${String(records.length)} 件（${caaSummary(records)}${origin}）`;
  const unknownCritical = records.some((record) => (Number(recordField(record, 'critical')) & CAA_CRITICAL) !== 0 && !CAA_KNOWN_TAGS.has(caaTag(record)));
  if (unknownCritical) return {
    status: 'review', observedValue,
    evidence: '重要フラグ付きの未知のタグがあります。RFC 8659 では、認証局は理解できない重要タグがあると発行しません。',
    recommendation: '重要フラグ付きのタグが意図したものかを確認してください。',
  };
  const tags = records.map(caaTag);
  if (!tags.includes('issue') && tags.includes('issuewild')) return {
    status: 'review', observedValue,
    evidence: 'issuewild はワイルドカード証明書専用です。このレコード集合に通常名の発行を制限する issue はありません。',
    recommendation: '通常名の証明書にも発行制限が必要であれば、利用する認証局の issue を追加してください。',
  };
  if (!tags.includes('issue')) return {
    status: 'review', observedValue,
    evidence: 'issue・issuewild がないため、この CAA は発行できる認証局を限定していません。',
    recommendation: '利用する認証局を限定する issue タグの追加を検討してください。',
  };
  return {
    status: 'observed', observedValue,
    evidence: inherited ? '対象ホスト名には CAA がなく、最初に見つけた親ドメインの CAA です。発行設定や利用する認証局との一致は未確認です。'
      : '対象ホスト名の公開 CAA です。発行設定や利用する認証局との一致は未確認です。',
  };
}

const A_RECORD = {
  id: 'dns-a', type: 'A', title: 'A（IPv4 アドレス）', source: ['実行環境に設定された DNS リゾルバー', NODE_DNS_DOC],
  criterion: '対象ホスト名の A を照会し、件数を確認します。IP アドレスは表示しません。',
  verify: 'DNS 管理者の設定と照らし合わせて、想定したアドレスが公開されているか確認してください。',
};
const AAAA_RECORD = {
  id: 'dns-aaaa', type: 'AAAA', title: 'AAAA（IPv6 アドレス）', source: ['実行環境に設定された DNS リゾルバー', NODE_DNS_DOC],
  criterion: '対象ホスト名の AAAA を照会し、件数を確認します。IP アドレスは表示しません。',
  verify: 'DNS 管理者の設定と照らし合わせて、想定したアドレスが公開されているか確認してください。',
};
const CNAME_RECORD = {
  id: 'dns-cname', type: 'CNAME', title: 'CNAME（別名）', source: ['実行環境に設定された DNS リゾルバー', NODE_DNS_DOC],
  criterion: '対象ホスト名の CNAME を照会し、件数を確認します。別名のホスト名は表示しません。',
  verify: 'DNS 管理者の設定と照らし合わせて、想定した別名になっているか確認してください。',
};
const NS_RECORD = {
  id: 'dns-ns', type: 'NS', title: 'NS（権威サーバー）', source: ['実行環境に設定された DNS リゾルバー', NODE_DNS_DOC],
  criterion: '対象ホスト名の NS を照会し、件数を確認します。権威サーバーのホスト名は表示しません。',
  verify: 'DNS 管理者の設定と照らし合わせて、想定した権威サーバーが指定されているか確認してください。',
};

function recordResult(spec: DnsRowSpec, outcome: LookupOutcome, observedAt: string): DnsResultFields {
  if (outcome.failed) return {
    status: 'unverified', observedValue: 'DNS 応答を確認できず',
    evidence: `${spec.type} の照会がタイムアウトまたは失敗しました。有無は判定していません。`,
    observedAt,
  };
  const records = outcome.records;
  if (!records.length) return {
    status: 'observed', observedValue: `${spec.type} 0 件`,
    evidence: `対象ホスト名に ${spec.type} レコードはありません。応答の有無だけを観測し、設定の正しさは未確認です。`,
    observedAt,
  };
  return {
    status: 'observed', observedValue: `${spec.type} ${String(records.length)} 件`,
    evidence: `対象ホスト名への DNS 照会に対し、応答に含まれた ${spec.type} の件数です。値の表示はせず、到達性や設定の正しさは未確認です。`,
    observedAt,
  };
}

const DNSSEC = {
  id: 'dns-dnssec', type: 'DS・DNSKEY（照会なし）', title: 'DNSSEC（DNS 応答の署名）', source: NODE_DNS_DOC,
  criterion: '本ツールの照会機能（Node.js の DNS Resolver）は DS・DNSKEY・RRSIG を取得できず、リゾルバーの検証結果（AD ビット）も参照できません。DNSSEC は確認範囲外として未確認と表示します。',
  verify: '管理端末で dig +dnssec DS <ゾーン名> と delv <ホスト名> を実行し、親ゾーンの DS と検証結果を確認してください。',
};

const DNSSEC_VALIDATED = {
  ...DNSSEC,
  type: 'A（DNSSEC 検証）',
  source: ['ローカル DNSSEC 検証器', 'https://www.rfc-editor.org/rfc/rfc4035.html'],
  criterion: '対象ホストの A 照会について、信頼の起点から署名と委任を検証した結果を表示します。',
};

const DNSSEC_RESULTS: Readonly<Record<DnssecClassification, DnsResultFields>> = Object.freeze({
  secure: {
    status: 'observed', observedValue: '署名を検証済み',
    evidence: '対象の A 照会に対する DNS 応答を検証器が認証しました。判定は今回の照会に限ります。',
  },
  'secure-denial': {
    status: 'observed', observedValue: 'A レコードがない応答を検証済み',
    evidence: '検証器は、A レコードが存在しない事実を DNSSEC で認証しました。IPv6 や他のレコード型は確認していません。',
  },
  unsigned: {
    status: 'review', observedValue: '署名の保護なし',
    evidence: '検証器は、この A 照会に署名による保護が適用されていないと判定しました。',
    recommendation: 'DNS 管理者に対象名の署名と親ゾーンの委任を確認してください。',
  },
  'unsigned-denial': {
    status: 'review', observedValue: 'A レコードがない応答に署名の保護なし',
    evidence: 'A レコードがないと検証器が応答しました。この応答には DNSSEC の保護が適用されていません。',
  },
  bogus: {
    status: 'review', observedValue: '署名の検証に失敗',
    evidence: '検証器がこの A 照会を DNSSEC の検証エラーと判定しました。',
    recommendation: 'DNS 管理者に署名の有効期間、DNSKEY と親ゾーンの DS の整合性を確認してください。',
  },
  error: {
    status: 'unverified', observedValue: '検証結果を取得できず',
    evidence: '検証器から確定した結果を期限内に得られませんでした。',
  },
});

/** 外部検証器の戻り値が DNSSEC_RESULTS の既知の分類か判定する型述語。 */
function isDnssecClassification(value: unknown): value is DnssecClassification {
  return typeof value === 'string' && Object.hasOwn(DNSSEC_RESULTS, value);
}

function dnssecResult(): DnsResultFields {
  return {
    status: 'unverified', observedValue: '未確認（照会していません）',
    evidence: 'DNSSEC の署名・委任・検証結果は照会していません。設定なしとは判定しません。',
  };
}

/** 外部から注入される DNSSEC 検証器。戻り値は検証後に分類へ寄せるため unknown で受ける。 */
export type ValidateDnssecFn = (name: string, options: { readonly signal: AbortSignal }) => unknown;

/** 外部 signal が中断済みか。signal が無いときは中断していない。 */
function isSignalAborted(signal: AbortSignal | null | undefined): boolean {
  return signal?.aborted === true;
}

function assertDnsSignal(signal: AbortSignal | null | undefined): void {
  if (signal == null) return;
  if (typeof signal !== 'object' || typeof signal.aborted !== 'boolean'
    || typeof signal.addEventListener !== 'function'
    || typeof signal.removeEventListener !== 'function') {
    throw new TypeError('signal must be an AbortSignal');
  }
}

async function inspectDnssec(name: string, validateDnssec: ValidateDnssecFn | undefined, timeoutMs: number, signal?: AbortSignal | null): Promise<DnsCheck> {
  if (typeof validateDnssec !== 'function') return row(DNSSEC, name, dnssecResult());
  // 中断後に検証を始めない (R09-05)。未確認の行で返し、完了したとは言わない。
  if (isSignalAborted(signal)) return row(DNSSEC, name, dnssecResult());

  const controller = new AbortController();
  const onExternalAbort = (): void => { controller.abort(signal?.reason); };
  signal?.addEventListener('abort', onExternalAbort, { once: true });
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<string>((resolve) => {
    timer = setTimeout(() => {
      resolve('error');
      controller.abort();
    }, timeoutMs);
  });
  const aborted = new Promise<string>((resolve) => {
    signal?.addEventListener('abort', () => { resolve('error'); }, { once: true });
  });
  try {
    const result: unknown = await Promise.race([
      Promise.resolve().then(() => validateDnssec(name, { signal: controller.signal })).catch(() => 'error'),
      deadline,
      aborted,
    ]);
    if (isSignalAborted(signal)) return row(DNSSEC, name, dnssecResult());
    const outcome: DnssecClassification = isDnssecClassification(result) ? result : 'error';
    return row(DNSSEC_VALIDATED, name, { ...DNSSEC_RESULTS[outcome], dnssecState: outcome });
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onExternalAbort);
  }
}

type DnsMethod = 'resolveMx' | 'resolveCaa' | 'resolve4' | 'resolve6' | 'resolveCname' | 'resolveNs';
type LookupFn = (method: DnsMethod, queryName: string) => Promise<LookupOutcome>;

async function climbCaa(lookup: LookupFn, host: string): Promise<CaaLookup> {
  const searched: string[] = [];
  for (const candidate of ancestorNames(host)) {
    const name = `${candidate}.`;
    const outcome = await lookup('resolveCaa', name);
    if (outcome.failed) return { failed: true, name };
    searched.push(name);
    if (outcome.records.length) return { records: outcome.records, name, inherited: candidate !== host };
  }
  return { searched };
}

/** inspectPublicDns のオプション。makeResolver は検証用フェイクの注入点。 */
export interface InspectPublicDnsOptions {
  readonly makeResolver?: () => DnsResolverLike;
  readonly timeoutMs?: number;
  readonly validateDnssec?: ValidateDnssecFn | undefined;
  /**
   * 外部中断 (R09-05)。中断後は新規照会を開始せず、resolver を cancel し、
   * CAA の遡上と DNSSEC 検証を止める。中断しても例外は投げず、失敗行
   * (未確認) を返すため、競合で先に捨てる呼び出し側でも背景照会が残らない。
   */
  readonly signal?: AbortSignal | null | undefined;
}

export async function inspectPublicDns(host: string, { makeResolver = () => new Resolver(), timeoutMs = 2500, validateDnssec, signal }: InspectPublicDnsOptions = {}): Promise<DnsCheck[]> {
  // createWebAudit checks the target against the registered hosts before calling this function.
  if (!validHost(host)) throw new Error('入力ホストが不正です。');
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 5000) throw new Error('DNS の期限が不正です。');
  assertDnsSignal(signal);
  const name = `${host}.`;
  const dnssec = inspectDnssec(name, validateDnssec, timeoutMs, signal);
  let resolver: DnsResolverLike;
  try {
    resolver = makeResolver();
  } catch {
    const observedAt = new Date().toISOString();
    return [
      row(MX, name, mxResult(FAILED)), row(CAA, name, caaResult({ failed: true, name })),
      row(A_RECORD, name, recordResult(A_RECORD, FAILED, observedAt)),
      row(AAAA_RECORD, name, recordResult(AAAA_RECORD, FAILED, observedAt)),
      row(CNAME_RECORD, name, recordResult(CNAME_RECORD, FAILED, observedAt)),
      row(NS_RECORD, name, recordResult(NS_RECORD, FAILED, observedAt)),
      await dnssec,
    ];
  }

  const aborted = (): boolean => signal?.aborted === true;
  const cancelResolver = (): void => {
    try { resolver.cancel?.(); } catch { /* 中断・期限切れは未確認として扱う */ }
  };
  const onExternalAbort = (): void => { cancelResolver(); };
  signal?.addEventListener('abort', onExternalAbort, { once: true });
  if (aborted()) onExternalAbort();

  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<LookupOutcome>((resolve) => {
    timer = setTimeout(() => {
      resolve(FAILED);
      cancelResolver();
    }, timeoutMs);
  });
  const abortOutcome = new Promise<LookupOutcome>((resolve) => {
    signal?.addEventListener('abort', () => { resolve(FAILED); }, { once: true });
  });
  const lookup: LookupFn = (method, queryName) => {
    // 中断後に新規照会を開始しない (R09-05/R16-02)。CAA 遡上もここで止まる。
    if (aborted()) return Promise.resolve(FAILED);
    return Promise.race([
      Promise.resolve().then(() => resolver[method](queryName)).then(
        (records: unknown) => (Array.isArray(records) ? { records } : FAILED),
        (error: unknown) => (classifyDnsError(error) === 'no-record' ? { records: [] } : FAILED),
      ),
      deadline,
      abortOutcome,
    ]);
  };

  try {
    const [mx, caa, a, aaaa, cname, ns] = await Promise.all([
      lookup('resolveMx', name), climbCaa(lookup, host),
      lookup('resolve4', name), lookup('resolve6', name), lookup('resolveCname', name), lookup('resolveNs', name),
    ]);
    const observedAt = new Date().toISOString();
    return [
      row(MX, name, mxResult(mx)), row(CAA, name, caaResult(caa)),
      row(A_RECORD, name, recordResult(A_RECORD, a, observedAt)),
      row(AAAA_RECORD, name, recordResult(AAAA_RECORD, aaaa, observedAt)),
      row(CNAME_RECORD, name, recordResult(CNAME_RECORD, cname, observedAt)),
      row(NS_RECORD, name, recordResult(NS_RECORD, ns, observedAt)),
      await dnssec,
    ];
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onExternalAbort);
  }
}
