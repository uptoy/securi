// メール認証 DNS（SPF・DMARC・DKIM）の照会と判定。
// 実行時動作は従来の web-mail.mjs と同一に保つ。
// @types/node が無いため、node:crypto（createPublicKey）/ node:dns/promises
// （Resolver）/ node:net（isIP）/ node:buffer（Buffer.from）は文字列指定子の
// 動的読込で最小型に絞る（inspectDkimKey / inspectMailDns が同期APIのため
// top-level await で初期化時に読む。web-dns.mts / web-reputation-feodo.mts と
// 同じ作法）。未移行の evaluate.mjs（evaluateSpf / UNCONFIRMED）も同じ作法で
// 動的読込し、同期API の reportSpf から使う。移行済みの web-dns.mjs は
// 実行時 import のまま使う（classifyDnsError）。
import { classifyDnsError } from './web-dns.mjs';
import { isRecord } from './web-types.mjs';
import type { WebCheck } from './web-types.mjs';

/** createPublicKey の戻り値の最小形（RSA 判定と鍵長だけを見る）。 */
interface PublicKeyLike {
  readonly asymmetricKeyType?: unknown;
  readonly asymmetricKeyDetails?: { readonly modulusLength?: unknown };
}
type CreatePublicKeyFn = (options: {
  readonly key: Uint8Array; readonly format: string; readonly type: string;
}) => PublicKeyLike;
type IsIpFn = (address: string) => number;

/** バイト列（実行時は node:buffer の Buffer。toString('base64') が働く）。 */
type BufferBytes = Uint8Array & { toString(encoding: string): string };
type BufferFromFn = (data: string, encoding: string) => BufferBytes;

/** Resolver の最小形。注入される検証用フェイクもこの形で受ける。 */
interface MailResolverLike {
  resolveTxt(name: string): Promise<unknown>;
  cancel?: () => void;
}
type ResolverCtor = new () => MailResolverLike;

/** evaluateSpf（evaluate.mjs）の戻り値の最小形。 */
interface SpfEvaluationLike {
  readonly grade: string;
  readonly status: string;
}
type EvaluateSpfFn = (records: readonly string[] | null, options: {
  readonly dmarcPolicy?: string;
  readonly dmarcUnconfirmed?: boolean;
}) => SpfEvaluationLike;

const cryptoSpecifier: string = 'node:crypto';
const cryptoModule: unknown = await import(cryptoSpecifier);
const createPublicKeyValue: unknown = isRecord(cryptoModule) ? cryptoModule['createPublicKey'] : undefined;
if (typeof createPublicKeyValue !== 'function') {
  throw new TypeError('node:crypto の createPublicKey を取得できませんでした');
}
const createPublicKey: CreatePublicKeyFn = createPublicKeyValue as CreatePublicKeyFn;

const dnsSpecifier: string = 'node:dns/promises';
const dnsModule: unknown = await import(dnsSpecifier);
const resolverValue: unknown = isRecord(dnsModule) ? dnsModule['Resolver'] : undefined;
if (typeof resolverValue !== 'function') {
  throw new TypeError('node:dns/promises の Resolver を取得できませんでした');
}
const Resolver: ResolverCtor = resolverValue as ResolverCtor;

const netSpecifier: string = 'node:net';
const netModule: unknown = await import(netSpecifier);
const isIpValue: unknown = isRecord(netModule) ? netModule['isIP'] : undefined;
if (typeof isIpValue !== 'function') {
  throw new TypeError('node:net の isIP を取得できませんでした');
}
const isIP: IsIpFn = isIpValue as IsIpFn;

const bufferSpecifier: string = 'node:buffer';
const bufferModule: unknown = await import(bufferSpecifier);
const bufferValue: unknown = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (typeof bufferValue !== 'function') {
  throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
const bufferFromValue: unknown = (bufferValue as unknown as { from: unknown })['from'];
if (typeof bufferFromValue !== 'function') {
  throw new TypeError('node:buffer の Buffer.from を取得できませんでした');
}
const bufferFrom: BufferFromFn = bufferFromValue as BufferFromFn;

const evaluateSpecifier: string = './evaluate.mjs';
const evaluateModule: unknown = await import(evaluateSpecifier);
const evaluateSpfValue: unknown = isRecord(evaluateModule) ? evaluateModule['evaluateSpf'] : undefined;
if (typeof evaluateSpfValue !== 'function') {
  throw new TypeError('./evaluate.mjs の evaluateSpf を取得できませんでした');
}
const evaluateSpf: EvaluateSpfFn = evaluateSpfValue as EvaluateSpfFn;
const unconfirmedValue: unknown = isRecord(evaluateModule) ? evaluateModule['UNCONFIRMED'] : undefined;
if (typeof unconfirmedValue !== 'string') {
  throw new TypeError('./evaluate.mjs の UNCONFIRMED を取得できませんでした');
}
const UNCONFIRMED: string = unconfirmedValue;

/** 判定結果の欄（report* が作り、row が検査結果1件へ並べる）。 */
type MailResultFields = {
  readonly status: string;
  readonly observedValue: string;
  readonly evidence: string;
  readonly recommendation?: string;
  readonly priority?: string;
  readonly kind?: string;
  readonly scoreable?: boolean;
  readonly policy?: number;
  readonly [key: string]: unknown;
};

/** inspectMailDns が返す検査結果1件。 */
export type MailCheck = WebCheck & MailResultFields;

const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
// RFC 7208 §4.5：版の節は先頭の "v=spf1" で、空白か末尾で終わる（大文字小文字は区別しない）。
const SPF = /^v=spf1(?: |$)/i;
// RFC 9989 §4.7：v タグは先頭。値 DMARC1 は大文字小文字を区別する（v=DMARC10 や v=dmarc1 は別物）。
const DMARC = /^\s*[Vv]\s*=\s*DMARC1\s*(?:;|$)/;
const POLICIES: readonly string[] = ['none', 'quarantine', 'reject'];
const SPF_MECHANISMS: ReadonlySet<string> = new Set(['all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists']);
const SPF_LOOKUPS: ReadonlySet<string> = new Set(['include', 'a', 'mx', 'ptr', 'exists']);
const SPF_LOOKUP_LIMIT = 10;
const DMARC_MAX_QUERIES = 8;
const RFC = (rfcNumber: number): string => `https://www.rfc-editor.org/rfc/rfc${rfcNumber}.html`;

function validName(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 253 && value.split('.').every(label => HOST_LABEL.test(label));
}

export function validateDkimSelectors(selectors: unknown): string[] {
  const list: readonly unknown[] = Array.isArray(selectors) ? selectors : [];
  if (!Array.isArray(selectors) || list.length > 3
    || list.some((selector: unknown) => !validName(selector) || selector.length > 127)) {
    throw new Error('DKIM セレクタには小文字の DNS ラベルを最大3件指定できます。');
  }
  return [...new Set(list as readonly string[])];
}

const DNS_FAILED = Object.freeze({
  status: 'unverified', observedValue: 'DNS 応答を確認できず',
  evidence: 'TXT の照会がタイムアウトまたは失敗しました。レコードの有無は判定していません。',
});

// ---- DMARC（RFC 9989） ----

/** DMARC の上位探索の結果。failed のときは domain までで中断する。 */
type DmarcWalk =
  | {
      readonly state: 'failed'; readonly domain: string;
      readonly searched: readonly string[]; readonly duplicates?: undefined; readonly record?: undefined;
    }
  | {
      readonly state: 'found'; readonly domain: string; readonly record: string;
      readonly searched: readonly string[]; readonly duplicates: readonly string[];
    }
  | {
      readonly state: 'none'; readonly domain?: undefined; readonly record?: undefined;
      readonly searched: readonly string[]; readonly duplicates: readonly string[];
    };

/** reportDmarc の戻り値。policy は found のときだけ数値で付く。 */
type DmarcReport = MailResultFields & { readonly field: string };

interface DmarcInterpretation {
  readonly syntaxError: boolean;
  readonly applied: string;
  readonly testMode: string;
  readonly pct: number;
  readonly np: string | undefined;
  readonly psd: string | undefined;
  readonly reports: boolean;
  readonly tag: string;
  readonly defaulted: boolean;
  readonly policy: number;
}

// §4.10 の上位探索。8 ラベル以上は 7 ラベルまで縮めてから 1 ラベルずつ外す。TLD（単一ラベル）は照会しない。
export function dmarcSearchNames(host: string): string[] {
  const labels = host.split('.');
  const names = [host];
  let rest = labels.length >= DMARC_MAX_QUERIES ? labels.slice(-(DMARC_MAX_QUERIES - 1)) : labels.slice(1);
  while (rest.length >= 2 && names.length < DMARC_MAX_QUERIES) {
    names.push(rest.join('.'));
    rest = rest.slice(1);
  }
  return names;
}

async function walkDmarc(
  query: (name: string) => Promise<readonly string[] | null>,
  host: string,
): Promise<DmarcWalk> {
  const searched: string[] = [];
  const duplicates: string[] = [];
  const parents = new Map<string, string>();
  for (const domain of dmarcSearchNames(host)) {
    const rows = await query('_dmarc.' + domain);
    if (rows === null) return { state: 'failed', domain, searched };
    searched.push(domain);
    const matches = rows.filter(record => DMARC.test(record));
    // 同じ名前に複数の記録があれば受信側はすべて破棄し、上位の探索を続ける（§4.10 手順 2）。
    if (matches.length > 1) duplicates.push(domain);
    if (matches.length !== 1) continue;
    const record = matches[0] as string;
    if (domain === host) return { state: 'found', domain, record, searched, duplicates };
    const { psd, syntaxError } = interpretDmarc(record, true);
    if (!syntaxError && psd === 'n') return { state: 'found', domain, record, searched, duplicates };
    if (!syntaxError && psd === 'y') {
      // 組織ドメインは PSD の直下。そこに記録があれば、その記録を PSD より優先する。
      const organization = host.split('.').slice(-(domain.split('.').length + 1)).join('.');
      const parentRecord = parents.get(organization);
      if (parentRecord !== undefined) return { state: 'found', domain: organization, record: parentRecord, searched, duplicates };
      return { state: 'found', domain, record, searched, duplicates };
    }
    parents.set(domain, record);
  }
  const shortest = [...parents].at(-1);
  if (shortest) return { state: 'found', domain: shortest[0] as string, record: shortest[1] as string, searched, duplicates };
  return { state: 'none', searched, duplicates };
}

function dmarcTags(record: string): { tags: Map<string, string>; malformed: boolean } {
  const tags = new Map<string, string>();
  let malformed = false;
  for (const part of record.split(';').map(tag => tag.trim()).filter(Boolean)) {
    const match = /^([A-Za-z]+)\s*=\s*(.*)$/s.exec(part);
    if (!match) {
      malformed = true;
      continue;
    }
    const name = (match[1] as string).toLowerCase();
    if (tags.has(name)) malformed = true;
    tags.set(name, (match[2] as string).trim());
  }
  return { tags, malformed };
}

function interpretDmarc(record: string, inherited: boolean): DmarcInterpretation {
  const { tags, malformed } = dmarcTags(record);
  const lower = (name: string): string | undefined => tags.get(name)?.toLowerCase();
  const [p, sp, np, psd] = [lower('p'), lower('sp'), lower('np'), lower('psd')];
  const testMode = lower('t') ?? 'n';
  const pctText = tags.get('pct');
  const pct = pctText === undefined ? 100 : /^\d{1,3}$/.test(pctText) ? Number(pctText) : Number.NaN;
  const syntaxError = malformed || (p !== undefined && !POLICIES.includes(p))
    || (sp !== undefined && !POLICIES.includes(sp)) || (np !== undefined && !POLICIES.includes(np))
    || (psd !== undefined && !['y', 'n', 'u'].includes(psd))
    || ['adkim', 'aspf'].some(name => !['r', 's'].includes(lower(name) ?? 'r'))
    || !['y', 'n'].includes(testMode) || !(pct >= 0 && pct <= 100);
  const usesSp = inherited && sp !== undefined && POLICIES.includes(sp);
  const applied: string = usesSp ? sp as string : p !== undefined && POLICIES.includes(p) ? p : 'none';
  const partial = testMode === 'y' || pct < 100;
  const index = POLICIES.indexOf(applied);
  return {
    syntaxError, applied, testMode, pct, np, psd, reports: tags.has('rua'),
    tag: usesSp ? 'sp' : 'p', defaulted: !usesSp && p === undefined,
    policy: partial ? Math.max(0, index - 1) : index,
  };
}

function reportDmarc(walk: DmarcWalk, host: string): DmarcReport {
  const field = '_dmarc.' + (walk.domain ?? host);
  if (walk.state === 'failed') return { field, ...DNS_FAILED, evidence: `${field} の照会がタイムアウトまたは失敗しました。上位の探索を中断し、ポリシーの有無は判定していません。` };
  const searched = walk.searched.map(name => '_dmarc.' + name).join(' → ');
  const duplicated = walk.duplicates.length
    ? `${walk.duplicates.map(name => '_dmarc.' + name).join('、')} に複数の DMARC1 TXT があり、受信側はすべて破棄します（RFC 9989 §4.10）。` : '';
  if (walk.state === 'none') return duplicated ? {
    field, status: 'review', priority: 'P2', observedValue: 'DMARC1 TXT が複数（単一のポリシーなし）', evidence: duplicated + `照会：${searched}。`,
    recommendation: '同じ名前の DMARC レコードを1件にまとめてください。',
  } : {
    field, status: 'missing', observedValue: 'DMARC1 TXT なし',
    evidence: `${searched} に DMARC1 TXT がありません（TLD の方針は照会していません）。`,
  };

  const inherited = walk.domain !== host;
  const dmarc = interpretDmarc(walk.record, inherited);
  const value = `${dmarc.tag}=${dmarc.applied}${dmarc.defaulted ? '（省略時の扱い）' : ''}`
    + `${inherited && dmarc.tag === 'p' ? '（sp なし）' : ''} / t=${dmarc.testMode}${dmarc.pct < 100 ? ` / pct=${dmarc.pct}` : ''}`;
  const observedValue = inherited ? `${walk.domain} から継承：${value}` : value;
  const scope = inherited
    ? `${host} と親ドメインを照会し、${walk.domain} の記録を適用しました（照会：${searched}。存在するサブドメインには sp、なければ p）。TLD の記録は照会していません。`
    : '指定名の公開レコードに記載されたポリシーです。';
  const reports = dmarc.reports ? '集計報告（rua）の指定あり。' : '集計報告（rua）の指定なし。';
  const evidence = `${duplicated}${scope}${reports}報告先の内容と実際の受信側の扱いは未確認です。`;
  if (dmarc.syntaxError) return {
    field, status: 'review', observedValue: 'DMARC1 TXT あり（構文を要確認）',
    evidence: `${duplicated}タグの区切り・重複、または p、sp、np、psd、adkim、aspf、t、pct の値を単一の既知の設定として解釈できません。`,
  };
  if (inherited && dmarc.psd === 'y') return {
    field, status: 'review', observedValue,
    evidence: `${walk.domain} は公開接尾辞（psd=y）の記録です。組織ドメインとしての DMARC は見つかりませんでした。`,
    recommendation: '組織ドメインに DMARC レコードを公開してください。',
  };
  if (inherited && dmarc.np && dmarc.np !== dmarc.applied) return {
    field, status: 'unverified',
    observedValue: `${walk.domain} に存在するサブドメイン向け ${value}、存在しないサブドメイン向け np=${dmarc.np}`,
    evidence: `${duplicated}親の公開レコードに異なるポリシーが指定されています。このメール認証の照会では DNS 名の存在を確定していないため、適用方針は未確認です（RFC 9989 §4.7）。`,
  };
  const enforced = dmarc.applied !== 'none' && dmarc.testMode === 'n' && dmarc.pct === 100 && !duplicated;
  const notes = [dmarc.testMode === 'y' ? '試験モード（t=y）は受信側に reject を quarantine、quarantine を none として扱うよう求めます。' : '',
    dmarc.pct < 100 ? 'pct は RFC 9989 で廃止されました。旧仕様の受信側では一部だけに適用される可能性があるため、互換性上の要確認とします。' : ''].join('');
  return { field, status: enforced ? 'observed' : 'review', observedValue, evidence: notes + evidence, policy: dmarc.policy };
}

// ---- SPF（RFC 7208） ----

interface SpfAnalysis {
  all: string[];
  redirect: number;
  exp: number;
  lookups: number;
  unknown: number;
  ptr: boolean;
  afterAll: boolean;
}

/** reportSpf が DMARC 側から読む最小形。 */
interface SpfDmarcView {
  readonly policy?: number;
  readonly status?: string;
}

function validSpfNetwork(name: string, rest: string): boolean {
  const match = /^:([^/]+)(?:\/(0|[1-9][0-9]{0,2}))?$/.exec(rest);
  const version = Number(name.at(-1));
  return match !== null && !(match[1] as string).includes('%') && isIP(match[1] as string) === version
    && (match[2] === undefined || Number(match[2]) <= (version === 4 ? 32 : 128));
}

function validSpfDomainSpec(spec: string): boolean {
  const macro = /%\{[slodipvh][0-9]*r?[.\-+,/_=]*\}/gi;
  const expanded = spec.replace(macro, 'spf-macro');
  const labels = expanded.replace(/\.$/, '').split('.');
  // A domain-spec may end with a macro instead of a static top label.
  const dynamicEnd = /%\{[slodipvh][0-9]*r?[.\-+,/_=]*\}$/i.test(spec);
  return (dynamicEnd || (labels.length > 1 && /[a-z]/i.test(labels.at(-1) as string)))
    && labels.every(label => /^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/i.test(label));
}

function validSpfMechanismArgument(name: string, rest: string): boolean {
  if (name === 'ip4' || name === 'ip6') return validSpfNetwork(name, rest);
  if (name === 'all') return rest === '';
  if (name === 'ptr' && rest === '') return true;
  if (name === 'include' || name === 'exists' || name === 'ptr') {
    return rest.startsWith(':') && validSpfDomainSpec(rest.slice(1));
  }
  const match = /^(?::((?:%\{[^{}]+\}|[^/%])+))?(?:\/(0|[1-9]\d?))?(?:\/\/(0|[1-9]\d{0,2}))?$/.exec(rest);
  if (!match) return false;
  const [, domain, ipv4, ipv6] = match;
  return (domain === undefined || validSpfDomainSpec(domain as string))
    && (ipv4 === undefined || Number(ipv4) <= 32) && (ipv6 === undefined || Number(ipv6) <= 128);
}

function analyzeSpf(record: string): SpfAnalysis {
  const result: SpfAnalysis = { all: [], redirect: 0, exp: 0, lookups: 0, unknown: 0, ptr: false, afterAll: false };
  for (const term of record.split(/ +/).slice(1).filter(Boolean)) {
    const modifier = /^([A-Za-z][A-Za-z0-9_.-]*)=/.exec(term);
    if (modifier) {
      const name = (modifier[1] as string).toLowerCase();
      if (!/^[!-~]*$/.test(term) || (['redirect', 'exp'].includes(name) && modifier[0] === term)) result.unknown += 1;
      if (name === 'redirect') {
        result.redirect += 1;
      } else if (name === 'exp') {
        result.exp += 1;
      }
      continue;
    }
    const mechanism = /^([+\-~?]?)([A-Za-z][A-Za-z0-9]*)(.*)$/.exec(term);
    const qualifier = mechanism?.[1] ?? '';
    const kind = mechanism?.[2] ?? '';
    const rest = mechanism?.[3] ?? '';
    const name = kind.toLowerCase();
    if (!SPF_MECHANISMS.has(name) || !validSpfMechanismArgument(name, rest) || !/^[!-~]+$/.test(term)) {
      result.unknown += 1;
      continue;
    }
    if (result.all.length) result.afterAll = true;
    if (name === 'all') result.all.push(qualifier || '+');
    if (!result.all.length && SPF_LOOKUPS.has(name)) result.lookups += 1;
    if (name === 'ptr') result.ptr = true;
  }
  if (!result.all.length && result.redirect) result.lookups += 1;
  return result;
}

function reportSpf(records: readonly string[] | null, dmarc: SpfDmarcView): MailResultFields {
  if (records === null) return DNS_FAILED;
  const matches = records.filter(record => SPF.test(record));
  if (!matches.length) return {
    status: 'missing', observedValue: '完全一致の名前に SPF1 TXT なし',
    evidence: '入力ホストの公開 TXT に SPF レコードが見つかりませんでした。SPF は親ドメインから継承されません。',
  };
  if (matches.length > 1) return {
    status: 'review', priority: 'P2', observedValue: `${matches.length}件の SPF1 TXT`,
    evidence: '同じ名前に複数の SPF レコードがあり、受信側の評価は permerror になります（RFC 7208 §4.5）。',
  };
  const spf = analyzeSpf(matches[0] as string);
  const lookups = `このレコードで DNS 照会が発生し得る項目 ${spf.lookups} 件（受信側の評価上限 ${SPF_LOOKUP_LIMIT}。include・redirect 先の照会数は未確認）。`;
  if (spf.unknown || spf.redirect > 1 || spf.exp > 1) return {
    status: 'review', priority: 'P2', observedValue: 'SPF1 TXT あり（構文・照会数を要確認）',
    evidence: `機構または修飾子の構文不正、あるいは redirect・exp の重複があり、受信側の評価は permerror になります（RFC 7208 §4.6）。${lookups}`,
  };
  if (spf.lookups > SPF_LOOKUP_LIMIT) return {
    status: 'review', priority: 'P2', observedValue: 'SPF1 TXT あり（構文・照会数を要確認）',
    evidence: `送信元によっては照会上限を超え、permerror になる可能性があります（RFC 7208 §4.6.4）。${lookups}`,
  };
  const observedValue = spf.all.length === 1 ? `${spf.all[0]}all` : spf.all.length ? 'all が複数'
    : spf.redirect ? 'redirect のみ（all 指定なし）' : 'all 指定なし';
  if (spf.all.length > 1) return {
    status: 'review', observedValue, evidence: '全送信元に対する既定の扱いが複数あり、最初の指定以外は評価されません。',
  };
  if (!spf.all.length && spf.redirect) return {
    status: 'unverified', observedValue,
    evidence: `既定の扱いは redirect 先の SPF で決まります。redirect 先は照会していないため、判定していません。${lookups}`,
  };
  if (!spf.all.length) return {
    status: 'review', observedValue,
    evidence: `all も redirect もないため、どの項目にも一致しない送信元の評価は neutral になります（RFC 7208 §4.7）。${lookups}`,
  };
  const notes = [spf.ptr ? 'ptr は使用しないよう求められています（RFC 7208 §5.5）。' : '',
    spf.afterAll ? 'all より後の項目は評価されません。' : '', spf.redirect ? 'all があるため redirect は無視されます（RFC 7208 §6.1）。' : ''].join('');
  const evidence = `公開 SPF レコードの all 修飾子を確認しました。${notes}${lookups}送信元の網羅性と配信結果は未確認です。`;
  if (spf.all[0] === '+') return {
    status: 'review', priority: 'P2', observedValue, evidence: 'すべての送信元を許可する指定です。' + evidence,
  };
  const evaluation = evaluateSpf(matches, {
    dmarcPolicy: dmarc.policy === undefined ? undefined : POLICIES[dmarc.policy],
    dmarcUnconfirmed: dmarc.status === 'unverified',
  });
  return {
    status: evaluation.grade === UNCONFIRMED ? 'unverified' : ['S', 'A'].includes(evaluation.grade) ? 'observed' : 'review',
    observedValue, evidence,
  };
}

// ---- DKIM（RFC 6376、RFC 8301、RFC 8463） ----

/** DKIM 鍵の検査結果。label があるときは有効な鍵種別、reason があるときはその理由。 */
interface DkimKeyInfo {
  readonly label?: string;
  readonly reason?: string;
  readonly bits?: number;
}

/** DKIM 1セレクタ分の判定（kind は採点対象の選出にだけ使う）。 */
interface DkimOutcome {
  readonly kind: string;
  readonly status: string;
  readonly observedValue: string;
  readonly evidence: string;
  readonly recommendation?: string;
  readonly priority?: string;
}

function dkimTags(text: string): { tags: Map<string, string>; first: string | null; invalid: boolean } {
  const tags = new Map<string, string>();
  let first: string | null = null;
  let invalid = false;
  for (const part of text.split(';').map(tag => tag.trim()).filter(Boolean)) {
    // タグ名は大文字小文字を区別する（RFC 6376 §3.2）。
    const match = /^([A-Za-z][A-Za-z0-9_]*)\s*=\s*([\s\S]*)$/.exec(part);
    if (!match) {
      invalid = true;
      continue;
    }
    first ??= match[1] as string;
    if (tags.has(match[1] as string)) invalid = true;
    tags.set(match[1] as string, (match[2] as string).trim());
  }
  return { tags, first, invalid };
}

function inspectDkimKey(type: string, data: string): DkimKeyInfo {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(data)) return { reason: '公開鍵（p）を base64 として解釈できません。' };
  const der = bufferFrom(data, 'base64');
  const canonical = der.toString('base64');
  const expected = data.endsWith('=') ? canonical : canonical.replace(/=+$/, '');
  if (data !== expected) return { reason: '公開鍵（p）の base64 の長さまたは末尾が不正です。' };
  if (type === 'ed25519') return der.length === 32 ? { label: 'Ed25519 の公開鍵' }
    : { reason: 'Ed25519 の公開鍵長（32 バイト）と一致しません。' };
  if (type !== 'rsa') return { reason: 'k タグの鍵種別に対応していません。' };
  for (const format of ['spki', 'pkcs1']) {
    try {
      const key = createPublicKey({ key: der, format: 'der', type: format });
      if (key.asymmetricKeyType !== 'rsa') return { reason: 'k=rsa と公開鍵の種別が一致しません。' };
      const modulusLength: unknown = key.asymmetricKeyDetails?.modulusLength;
      const bits: number | undefined = typeof modulusLength === 'number' ? modulusLength : undefined;
      return { label: `RSA ${bits} ビットの公開鍵`, bits };
    } catch {
      // 次の形式を試す。
    }
  }
  return { reason: '公開鍵（p）を RSA 鍵として解析できません。' };
}

// 鍵レコードでなければ null（v= が先頭の DKIM1 でない記録は破棄する。RFC 6376 §3.6.1）。
function interpretDkimRecord(text: string): DkimOutcome | null {
  const { tags, first, invalid } = dkimTags(text);
  if (tags.has('v') ? first !== 'v' || tags.get('v') !== 'DKIM1' : !tags.has('p')) return null;
  const review = (observedValue: string, evidence: string, priority?: string): DkimOutcome => ({
    kind: 'review', status: 'review', observedValue, evidence, ...(priority ? { priority } : {}),
  });
  if (invalid || !tags.has('p')) return review('鍵レコードの構文を要確認', 'タグの区切り・重複が不正か、必須の p タグがありません。');
  const data = (tags.get('p') as string).replace(/\s+/g, '');
  if (!data) return review('公開鍵が失効（p が空）', '空の p タグは鍵の失効を表します（RFC 6376 §3.6.1）。このセレクタの署名は検証できません。');
  const key = inspectDkimKey((tags.get('k') ?? 'rsa').trim().toLowerCase(), data);
  if (!key.label) return review('公開鍵を解釈できず', key.reason as string);
  const list = (name: string): string[] | undefined => tags.get(name)?.split(':').map(value => value.trim().toLowerCase());
  const hTags = list('h');
  const sTags = list('s');
  const tTags = list('t');
  const problems = [
    hTags && !hTags.includes('sha256') ? 'h タグが sha256 を含みません（RFC 8301 で sha1 は使用不可）。' : '',
    sTags && !sTags.some(value => value === '*' || value === 'email') ? 's タグがメール用途を含みません。' : '',
    tTags?.includes('y') ? '試験モード（t=y）です。' : '',
    key.bits !== undefined && key.bits < 1024 ? '1024 ビット未満の RSA 鍵は受信側で検証されません（RFC 8301 §3.2）。'
      : key.bits !== undefined && key.bits < 2048 ? '2048 ビット以上の RSA 鍵が推奨されています（RFC 8301 §3.2）。' : '',
  ].join('');
  if (problems) return review(key.label, problems, key.bits !== undefined && key.bits < 1024 ? 'P2' : undefined);
  return {
    kind: 'valid', status: 'observed', observedValue: key.label,
    evidence: '指定したセレクタで公開鍵を確認しました。使用中のセレクタかどうかと実際の署名の検証は対象外です。',
  };
}

function reportDkim(records: readonly string[] | null): DkimOutcome {
  if (records === null) return { kind: 'failed', ...DNS_FAILED };
  const keys = records.map(interpretDkimRecord).filter((record): record is DkimOutcome => record !== null);
  if (!keys.length) return {
    kind: 'absent', status: 'review', observedValue: records.length ? 'DKIM の鍵レコードではない TXT のみ' : '指定セレクタに TXT なし',
    evidence: 'このセレクタでは公開鍵を確認できません。セレクタの誤り・変更（ローテーション）と DKIM の未設定は DNS だけでは区別できないため、設定なしとは判定しません。',
    recommendation: '送信メールの DKIM-Signature の s= と d= を確認し、登録したセレクタと DNS の公開鍵を一致させてください。',
  };
  if (keys.length > 1) return {
    kind: 'review', status: 'review', observedValue: `鍵レコードが ${keys.length} 件`,
    evidence: '同じセレクタに複数の鍵レコードがあり、受信側がどれを使うかは定まりません（RFC 6376 §3.6.2.2）。',
  };
  return keys[0] as DkimOutcome;
}

// 採点に入れる DKIM は最大1行。検証できた鍵があればそれを、なければ取得失敗、なければ最初の行を使う。
function dkimScoreIndex(outcomes: readonly DkimOutcome[]): number {
  const valid = outcomes.findIndex(outcome => outcome.kind === 'valid');
  if (valid >= 0) return valid;
  const failed = outcomes.findIndex(outcome => outcome.kind === 'failed');
  return failed >= 0 ? failed : 0;
}

export interface MailDnsOptions {
  readonly selectors?: unknown;
  readonly makeResolver?: () => MailResolverLike;
  readonly timeoutMs?: number;
  /**
   * 外部中断 (R09-05)。中断後は新規照会を開始せず (DMARC 遡上を含む)、
   * resolver を cancel する。中断しても例外は投げず未確認の結果を返す。
   */
  readonly signal?: AbortSignal | null;
}

export async function inspectMailDns(host: string, {
  selectors = [],
  makeResolver = () => new Resolver(),
  timeoutMs = 2500,
  signal,
}: MailDnsOptions = {}): Promise<MailCheck[]> {
  if (!validName(host) || !host.includes('.') || !/[a-z]/.test(host.split('.').at(-1) as string)) throw new Error('入力ホストが不正です。');
  const configured = validateDkimSelectors(selectors);
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 5000) throw new Error('DNS の期限が不正です。');
  if (signal != null && (typeof signal !== 'object' || typeof signal.aborted !== 'boolean'
    || typeof signal.addEventListener !== 'function'
    || typeof signal.removeEventListener !== 'function')) {
    throw new TypeError('signal must be an AbortSignal');
  }
  const dkimQueries = configured.map(selector => `${selector}._domainkey.${host}`);
  if (['_dmarc.' + host, ...dkimQueries].some(query => query.length > 253)) throw new Error('メール認証の DNS 名が長すぎます。');

  const resolver = makeResolver();
  const aborted = (): boolean => signal?.aborted === true;
  const cancelResolver = (): void => {
    try { resolver.cancel?.(); } catch { /* 中断・期限切れは未確認として扱う */ }
  };
  const onExternalAbort = (): void => { cancelResolver(); };
  signal?.addEventListener('abort', onExternalAbort, { once: true });
  if (aborted()) onExternalAbort();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expiry: Promise<null> = new Promise((resolve) => {
    timer = setTimeout(() => {
      resolve(null);
      cancelResolver();
    }, timeoutMs);
  });
  const abortOutcome: Promise<null> = new Promise((resolve) => {
    signal?.addEventListener('abort', () => resolve(null), { once: true });
  });
  const query = (name: string): Promise<readonly string[] | null> => {
    // 中断後に新規照会を開始しない (R09-05/R16-02)。DMARC 遡上もここで止まる。
    if (aborted()) return Promise.resolve(null);
    return Promise.race([
      expiry,
      abortOutcome,
      Promise.resolve().then(() => resolver.resolveTxt(name + '.'))
        .then((rows: unknown) => (rows as readonly unknown[]).map((parts: unknown) => (Array.isArray(parts) ? (parts as readonly unknown[]) : [parts]).join('')))
        .catch((error: unknown): readonly string[] | null => classifyDnsError(error) === 'no-record' ? [] : null),
    ]);
  };
  let spfRecords: readonly string[] | null;
  let walk: DmarcWalk;
  let dkimRecords: readonly (readonly string[] | null)[];
  try {
    [spfRecords, walk, dkimRecords] = await Promise.all([query(host), walkDmarc(query, host), Promise.all(dkimQueries.map(query))]);
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onExternalAbort);
  }

  const { policy, field: dmarcField, ...dmarc } = reportDmarc(walk, host);
  const checks: MailCheck[] = [
    {
      id: 'spf', title: 'SPF（送信元の認証）', category: 'mail', field: host, source: [RFC(7208) + '#section-4.6.4', RFC(7208) + '#section-5.1'],
      criterion: '入力ホストの単一の SPF1 レコードについて、all の修飾子、redirect、未知の機構、照会数を確認します。~all は確認できた DMARC 設定も考慮します。include・redirect 先は照会しません。',
      recommendation: '正当な送信サービスを洗い出してから、SPF を1レコードにまとめ、既定の修飾子を見直してください。',
      verify: 'DNS 変更後に再診断し、テストメールの Authentication-Results も確認してください。',
      ...reportSpf(spfRecords, { ...dmarc, policy }),
    },
    {
      id: 'dmarc', title: 'DMARC（なりすまし対策）', category: 'mail', field: dmarcField, source: [RFC(9989) + '#section-4.7', RFC(9989) + '#section-4.10'],
      criterion: '対象や親ドメインの記録を照会します（RFC 9989 §4.10、TLDを除く最大8照会）。公開記録の方針と試験モードを確認します（§4.7）。t=y は受信側へ方針を緩めるよう求め、t=n（省略時も同じ）はその指定がありません。実際の受信処理は点数に含めません。',
      recommendation: 'メール管理者が正当な送信元の整合性と集計報告を確認してから、対象ドメインに適したポリシーを判断してください。',
      verify: '設定変更後に再診断し、テストメールと集計報告に意図した結果が反映されるか確認してください。',
      ...dmarc,
    },
  ];
  const dkimRow = (selector: string | null, index: number, result: MailResultFields): MailCheck => ({
    id: selector ? 'dkim-' + (index + 1) : 'dkim', title: selector ? `DKIM（公開鍵）— ${selector}` : 'DKIM（公開鍵）',
    category: 'mail', field: selector ? dkimQueries[index] : undefined, source: [RFC(6376) + '#section-3.6.1', RFC(8301) + '#section-3.2', RFC(8463) + '#section-4'],
    criterion: '管理者が登録したセレクタの TXT だけを照会し、単一の鍵レコードの公開鍵、鍵長、試験モード、ハッシュ・用途の指定を確認します。セレクタの推測はしません。',
    recommendation: '送信メールの DKIM-Signature の s= と d= を確認し、送信ドメインの管理者がセレクタを登録してください。',
    verify: '対象セレクタで再診断してください。実際の署名は、受信側の既存メールで DKIM-Signature の s=・d= と信頼できる Authentication-Results の dkim=pass を照合してください。',
    dkim: {
      signingDomain: host,
      selector,
      selectorSource: selector ? 'operator-configured' : 'unconfigured',
      messageSignatureVerified: false,
    },
    ...result,
  });
  if (!configured.length) return [...checks, dkimRow(null, 0, {
    status: 'unverified', scoreable: false, observedValue: 'セレクタ未登録',
    evidence: '管理者の指定がないため、DKIM の DNS 照会は行っていません。セレクタを推測した照会もしないため、DKIM の有無は判定していません（設定なしとは扱いません）。',
  })];
  const outcomes = dkimRecords.map(reportDkim);
  const scored = dkimScoreIndex(outcomes);
  return [...checks, ...outcomes.map(({ kind, ...result }, index) => dkimRow(configured[index] as string, index, index === scored ? result : {
    ...result, scoreable: false,
    evidence: result.evidence + (outcomes[scored]?.kind === 'valid' ? '他のセレクタで公開鍵を確認したため、この行は採点に含めません。'
      : '複数のセレクタのうち1行だけを採点に含めます。'),
  }))];
}
