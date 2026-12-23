// 読み取り系の通信（HTTP・TLS・DNS・同一オリジンの JS）。対象は policy で制限し、通信ログを残す。
// 1 回の実行で、トップページ 1 回（転送は同じホストの中だけ、上限つき）、同一オリジンの JS は上限つき。
// 実行時動作は従来の probe.mjs と同一に保つ（型付けのみの移行。SSRF・DNS 固定・タイムアウトの意味論は変えない）。
// @types/node が無いため、node:* は文字列指定子の動的読込で unknown から最小構造型へ絞る
// （公開関数の既定値や接続処理が同期的に使うため top-level await で初期化時に読む。web-dns.mts と同じ作法）。
import { classifyTarget, redactUrl } from './policy.mjs';
import { NONPUBLIC_CIDRS } from './nonpublic.mjs';
import type { ClassifiedTarget } from './policy.mjs';
import { combineSignals, throwIfAborted } from './web-abort.mjs';
import { isRecord } from './web-types.mjs';

// --- node:* 構造型（@types/node 不在のため、実行時に使う最小形だけを持つ） ---

/** Buffer の実値（Uint8Array のままで受ける）。符号化名付き toString だけ追加で見る。 */
interface BufferLike {
  readonly length: number;
  subarray(start?: number, end?: number): BufferLike;
  toString(encoding?: string): string;
}

interface BufferCtorLike {
  isBuffer(value: unknown): value is BufferLike;
  from(data: string | Uint8Array): BufferLike;
  concat(list: readonly BufferLike[], totalLength?: number): BufferLike;
  alloc(size: number): BufferLike;
}

interface BlockListLike {
  addSubnet(address: string, mask: number, family: string): void;
  check(address: string, family: string): boolean;
}
type BlockListCtor = new () => BlockListLike;
type IsIpFn = (input: string) => number;
type IsIPv4Fn = (input: string) => boolean;

/** 解決に使う Resolver の最小形。注入される検証用フェイクもこの形で受ける。 */
export interface DnsResolverLike {
  resolve4(name: string): Promise<unknown>;
  resolveTxt(name: string): Promise<unknown>;
  resolveMx(name: string): Promise<unknown>;
  resolveCaa(name: string): Promise<unknown>;
  cancel(): void;
}
type ResolverCtor = new () => DnsResolverLike;
type DnsLookupKind = 'resolveTxt' | 'resolveMx' | 'resolveCaa';

type CheckServerIdentityFn = (hostname: string, certificate: unknown) => Error | undefined;
type CheckServerIdentityOption = (address: string, certificate: unknown) => Error | undefined;

interface HttpRequestOptionsLike {
  readonly hostname: string;
  readonly port: number;
  readonly path: string;
  readonly method: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly family?: number;
  readonly rejectUnauthorized?: boolean;
  readonly servername?: string;
  readonly checkServerIdentity?: CheckServerIdentityOption;
  readonly agent: boolean;
  readonly maxHeaderSize: number;
  readonly signal: AbortSignal;
}

interface HttpResponseLike extends AsyncIterable<BufferLike | string | Uint8Array> {
  readonly statusCode: number;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  destroy(): void;
}

interface HttpRequestLike {
  on(event: 'error', listener: (error: Error) => void): void;
  end(): void;
}

type HttpRequestFn = (
  options: HttpRequestOptionsLike,
  callback: (response: HttpResponseLike) => void,
) => HttpRequestLike;

interface TlsConnectOptionsLike {
  readonly host: string;
  readonly port: number;
  readonly servername?: string | undefined;
  readonly rejectUnauthorized: boolean;
  readonly checkServerIdentity?: CheckServerIdentityOption;
  readonly timeout: number;
}

interface PeerCertificateLike {
  readonly valid_to?: string;
}

interface TlsSocketLike {
  on(event: 'error', listener: (error: Error) => void): void;
  on(event: 'timeout' | 'close', listener: () => void): void;
  getPeerCertificate(): PeerCertificateLike;
  readonly authorized?: boolean;
  readonly authorizationError?: string | null;
  end(): void;
  destroy(error?: unknown): void;
}

type TlsConnectFn = (options: TlsConnectOptionsLike, callback: () => void) => TlsSocketLike;

interface FsPromisesLike {
  mkdir(path: string, options: { readonly recursive: boolean }): Promise<unknown>;
  writeFile(path: string, data: BufferLike): Promise<void>;
}
type JoinFn = (...parts: string[]) => string;

// --- node:* の読込（文字列指定子で動的読込し、unknown から最小型へ絞る） ---

/** node:tls の connect（関数であるもの）を判定する型述語。 */
function isTlsConnectFn(value: unknown): value is TlsConnectFn {
  return typeof value === 'function';
}

const tlsSpecifier: string = 'node:tls';
const tlsModule: unknown = await import(tlsSpecifier);
const tlsConnectValue: unknown = isRecord(tlsModule) ? tlsModule['connect'] : undefined;
if (!isTlsConnectFn(tlsConnectValue)) {
  throw new TypeError('node:tls の connect を取得できませんでした');
}
const tlsConnectDefault: TlsConnectFn = tlsConnectValue;

/** node:tls の checkServerIdentity（関数であるもの）を判定する型述語。 */
function isCheckServerIdentityFn(value: unknown): value is CheckServerIdentityFn {
  return typeof value === 'function';
}

const checkServerIdentityValue: unknown = isRecord(tlsModule) ? tlsModule['checkServerIdentity'] : undefined;
if (!isCheckServerIdentityFn(checkServerIdentityValue)) {
  throw new TypeError('node:tls の checkServerIdentity を取得できませんでした');
}
const checkServerIdentity: CheckServerIdentityFn = checkServerIdentityValue;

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

/** node:http / node:https の request（関数であるもの）を判定する型述語。 */
function isHttpRequestFn(value: unknown): value is HttpRequestFn {
  return typeof value === 'function';
}

const httpSpecifier: string = 'node:http';
const httpModule: unknown = await import(httpSpecifier);
const httpRequestValue: unknown = isRecord(httpModule) ? httpModule['request'] : undefined;
if (!isHttpRequestFn(httpRequestValue)) {
  throw new TypeError('node:http の request を取得できませんでした');
}
const httpRequestDefault: HttpRequestFn = httpRequestValue;

const httpsSpecifier: string = 'node:https';
const httpsModule: unknown = await import(httpsSpecifier);
const httpsRequestValue: unknown = isRecord(httpsModule) ? httpsModule['request'] : undefined;
if (!isHttpRequestFn(httpsRequestValue)) {
  throw new TypeError('node:https の request を取得できませんでした');
}
const httpsRequestDefault: HttpRequestFn = httpsRequestValue;

/** node:net の BlockList コンストラクタ（関数であるもの）を判定する型述語。 */
function isBlockListCtor(value: unknown): value is BlockListCtor {
  return typeof value === 'function';
}

const netSpecifier: string = 'node:net';
const netModule: unknown = await import(netSpecifier);
const blockListValue: unknown = isRecord(netModule) ? netModule['BlockList'] : undefined;
if (!isBlockListCtor(blockListValue)) {
  throw new TypeError('node:net の BlockList を取得できませんでした');
}
const BlockList: BlockListCtor = blockListValue;

/** node:net の isIP（関数であるもの）を判定する型述語。 */
function isIsIpFn(value: unknown): value is IsIpFn {
  return typeof value === 'function';
}

const isIpValue: unknown = isRecord(netModule) ? netModule['isIP'] : undefined;
if (!isIsIpFn(isIpValue)) {
  throw new TypeError('node:net の isIP を取得できませんでした');
}
const isIP: IsIpFn = isIpValue;

/** node:net の isIPv4（関数であるもの）を判定する型述語。 */
function isIsIPv4Fn(value: unknown): value is IsIPv4Fn {
  return typeof value === 'function';
}

const isIPv4Value: unknown = isRecord(netModule) ? netModule['isIPv4'] : undefined;
if (!isIsIPv4Fn(isIPv4Value)) {
  throw new TypeError('node:net の isIPv4 を取得できませんでした');
}
const isIPv4: IsIPv4Fn = isIPv4Value;

/** node:fs/promises の mkdir（関数であるもの）を判定する型述語。 */
function isMkdirFn(value: unknown): value is FsPromisesLike['mkdir'] {
  return typeof value === 'function';
}

const fsPromisesSpecifier: string = 'node:fs/promises';
const fsPromisesModule: unknown = await import(fsPromisesSpecifier);
const mkdirValue: unknown = isRecord(fsPromisesModule) ? fsPromisesModule['mkdir'] : undefined;
if (!isMkdirFn(mkdirValue)) {
  throw new TypeError('node:fs/promises の mkdir を取得できませんでした');
}
const mkdir: FsPromisesLike['mkdir'] = mkdirValue;

/** node:fs/promises の writeFile（関数であるもの）を判定する型述語。 */
function isWriteFileFn(value: unknown): value is FsPromisesLike['writeFile'] {
  return typeof value === 'function';
}

const writeFileValue: unknown = isRecord(fsPromisesModule) ? fsPromisesModule['writeFile'] : undefined;
if (!isWriteFileFn(writeFileValue)) {
  throw new TypeError('node:fs/promises の writeFile を取得できませんでした');
}
const writeFile: FsPromisesLike['writeFile'] = writeFileValue;

/** node:path の join（関数であるもの）を判定する型述語。 */
function isJoinFn(value: unknown): value is JoinFn {
  return typeof value === 'function';
}

const pathSpecifier: string = 'node:path';
const pathModule: unknown = await import(pathSpecifier);
const joinValue: unknown = isRecord(pathModule) ? pathModule['join'] : undefined;
if (!isJoinFn(joinValue)) {
  throw new TypeError('node:path の join を取得できませんでした');
}
const join: JoinFn = joinValue;

/** Buffer コンストラクタ（isBuffer / from / concat / alloc を関数として持つもの）を判定する型述語。 */
function isBufferCtorLike(value: unknown): value is BufferCtorLike {
  return typeof value === 'function'
    && typeof Reflect.get(value, 'isBuffer') === 'function'
    && typeof Reflect.get(value, 'from') === 'function'
    && typeof Reflect.get(value, 'concat') === 'function'
    && typeof Reflect.get(value, 'alloc') === 'function';
}

const bufferSpecifier: string = 'node:buffer';
const bufferModule: unknown = await import(bufferSpecifier);
const bufferValue: unknown = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (typeof bufferValue !== 'function') {
  throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
if (!isBufferCtorLike(bufferValue)) {
  throw new TypeError('node:buffer の Buffer.isBuffer / Buffer.from / Buffer.concat / Buffer.alloc を取得できませんでした');
}
const Buffer: BufferCtorLike = bufferValue;

// 会社名や案件名は送らない（ドメインは対象の URL に既に含まれる）。
export const USER_AGENT: string = 'site-check-poc/0.1 (self-check)';
// DKIM のセレクタは DNS のラベル（英数字・ハイフン・アンダースコア、63 文字まで）。
const DKIM_SELECTOR: RegExp = /^[A-Za-z0-9_-]{1,63}$/;

// 方針に合わない URL は、要求の前に止める。例外の文言には認証情報を出さない。
function guard(url: string, allowKinds: readonly string[]): ClassifiedTarget {
  const target: ClassifiedTarget = classifyTarget(url);
  if (!allowKinds.includes(target.kind)) {
    throw new Error(`拒否: ${redactUrl(url)}（${target.reason}）`);
  }
  return target;
}

// ホスト名を URL へ補間する前に文字種だけを確認する（スラッシュ・アットマーク・
// コロン・括弧等の注入を、分類（guard）の前に止める）。分類自体は guard が正本。
function assertHostChars(host: string): void {
  if (typeof host !== 'string' || !HOST_CHARS.test(host)) {
    throw new Error('拒否: ホスト名が不正です');
  }
}

function assertTimeoutInRange(timeoutMs: number, maxMs: number, message: string): void {
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > maxMs) {
    throw new Error(message);
  }
}

function assertDnsTimeoutMs(timeoutMs: number): void {
  assertTimeoutInRange(timeoutMs, MAX_DNS_TIMEOUT_MS, 'DNS の期限が不正です。');
}

function assertRequestTimeoutMs(timeoutMs: number): void {
  assertTimeoutInRange(timeoutMs, MAX_REQUEST_TIMEOUT_MS, 'timeoutMs が不正です');
}

// 非公開・特殊用途帯域の正本は nonpublic.mjs（NONPUBLIC_CIDRS）。
// 自社ホストの A 記録に 1 つでも含まれれば、接続先として使わない（DNS リバインディング対策）。
const NONPUBLIC: BlockListLike = new BlockList();
for (const [address, mask] of NONPUBLIC_CIDRS) {
  NONPUBLIC.addSubnet(address, mask, 'ipv4');
}
const LOOPBACK: BlockListLike = new BlockList();
LOOPBACK.addSubnet('127.0.0.0', 8, 'ipv4');
const DNS_PIN_TIMEOUT_MS: number = 2500;
// 期限の範囲は web-dns.mts（DNS）・web-assets.mts／web-asset-reader.mts（要求）と同型にそろえる。
const MAX_DNS_TIMEOUT_MS: number = 5_000;
const MAX_REQUEST_TIMEOUT_MS: number = 120_000;
const OWN_DEFAULT_PORT_MESSAGE: string = '拒否: 自社は既定のポート（http:80、https:443）だけを扱います';
const HOST_CHARS: RegExp = /^[a-z0-9.-]+$/i;

/** 欄を読む記録として扱える値（null でないオブジェクト・関数。配列も含む）か。 */
function isObjectLikeRecord(value: unknown): value is Record<string, unknown> {
  return (typeof value === 'object' && value !== null) || typeof value === 'function';
}

/** unknown の配列であるかを判定する型述語。 */
function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

/**
 * 記録の欄を文字列にする。文字列はそのまま、数値・論理値・bigint は String() で変換し、
 * null / undefined は従来の String() と同じ文言に寄せる。それ以外（欄の型違い）は undefined の文言に寄せる。
 */
function unknownScalarText(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  if (value === null) return 'null';
  return 'undefined';
}

// 受けた例外から文字列の code だけを取る（Node の通信エラーは文字列の code を持つ）。
function errorCode(error: unknown): string | undefined {
  if (!isObjectLikeRecord(error)) return undefined;
  const code: unknown = error['code'];
  return typeof code === 'string' ? code : undefined;
}

// 通信ログの status 用に code をそのまま返す（DOMException の数値 code 20 等も従来どおり素通しする）。
function errorStatusCode(error: unknown): string | number | undefined {
  if (!isObjectLikeRecord(error)) return undefined;
  const code: unknown = error['code'];
  return typeof code === 'string' || typeof code === 'number' ? code : undefined;
}

function errorName(error: unknown): string | undefined {
  if (!isObjectLikeRecord(error)) return undefined;
  const name: unknown = error['name'];
  return typeof name === 'string' ? name : undefined;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

// Promise の reject 理由は Error にする。Error はそのまま、非 Error は文言と code を写して包む。
function rejectionError(error: unknown): Error {
  if (error instanceof Error) return error;
  const wrapped: Error = new Error(errorMessage(error));
  const code: string | number | undefined = errorStatusCode(error);
  if (code !== undefined) Object.assign(wrapped, { code });
  return wrapped;
}

// 中断理由を reject 用の Error にする（理由自体が Error ならそのまま。理由なしの中断は
// 従来の AbortError（code 20）と同じ形にする）。呼び出し側への再throwは throwIfAborted が理由そのものを使う。
function abortRejection(signal: AbortSignal): Error {
  const reason: unknown = signal.reason;
  if (reason instanceof Error) return reason;
  if (reason === null || reason === undefined) {
    const fallback: Error = Object.assign(new Error('This operation was aborted'), { code: 20 });
    fallback.name = 'AbortError';
    return fallback;
  }
  return rejectionError(reason);
}

// 通信ログの 1 件。秘密は含めない（対象の URL と結果の概要だけ）。
export interface LogEntry {
  readonly at: string;
  readonly kind: string;
  readonly method: string;
  readonly target: string;
  readonly status: string | number;
  readonly bytes: number;
  readonly durationMs: number;
}

export function logEntry(
  kind: string,
  method: string,
  target: string,
  status: string | number,
  bytes: number,
  started: number,
): Readonly<LogEntry> {
  return Object.freeze({
    at: new Date().toISOString(),
    kind,
    method,
    target: kind === 'http' ? redactUrl(target) : target,
    status,
    bytes,
    durationMs: Math.round(performance.now() - started),
  });
}

// 名前を 1 回だけ解決し、接続先アドレスを固定する（解決と接続の間の TOCTOU をなくす）。
// 自社ホストは全アドレスが公開 IPv4 の場合だけ、検証環境は全アドレスが loopback の場合だけ許可する。
// IP リテラルは解決せず固定するが、分類と同じ条件（own は公開 IPv4、lab は loopback）で検証する。IPv6 リテラルは許可しない。
interface ResolvePinnedOptions {
  readonly log: LogEntry[];
  readonly resolver?: DnsResolverLike | undefined;
  readonly dnsTimeoutMs?: number | undefined;
  readonly signal?: AbortSignal | undefined;
}

async function resolvePinnedAddress(
  hostname: string,
  kind: string,
  { log, resolver, dnsTimeoutMs = DNS_PIN_TIMEOUT_MS, signal }: ResolvePinnedOptions,
): Promise<string> {
  throwIfAborted(signal);
  assertDnsTimeoutMs(dnsTimeoutMs);
  const own: boolean = kind === 'own';
  const rejectMessage: string = own
    ? `拒否: ${hostname} の接続先アドレスが公開 IPv4 の条件を満たしません`
    : `拒否: ${hostname} の接続先アドレスが loopback の条件を満たしません`;
  if (isIP(hostname) !== 0 || hostname.startsWith('[')) {
    // IP リテラルも素通ししない。IPv6 リテラル（括弧付き含む）は IPv4 として検証できないため拒否する。
    if (!isIPv4(hostname) || (own ? NONPUBLIC.check(hostname, 'ipv4') : !LOOPBACK.check(hostname, 'ipv4'))) {
      throw new Error(rejectMessage);
    }
    return hostname;
  }
  const active: DnsResolverLike = resolver ?? new Resolver();
  const started: number = performance.now();
  let timer: ReturnType<typeof setTimeout> | undefined;
  // 期限と外部中断のどちらが先に来ても cancel は 1 回だけにする（期限側の cancel と二重にしない）。
  let cancelled = false;
  const cancelOnce = (): void => {
    if (cancelled) return;
    cancelled = true;
    try { active.cancel(); } catch { /* The deadline still applies. */ }
  };
  const deadline: Promise<never> = new Promise((_resolve, reject) => {
    timer = setTimeout(() => {
      const error: Error & { code: string } = Object.assign(new Error('DNS deadline reached.'), { code: 'ETIMEOUT' });
      reject(error);
      cancelOnce();
    }, dnsTimeoutMs);
  });
  // 外部信号（同意喪失など）が来たら、期限を待たずにその理由で止める（解決も止める）。
  let onAbort: (() => void) | undefined;
  const aborted: Promise<never> | null = signal
    ? new Promise((_resolve, reject) => {
        onAbort = (): void => {
          reject(abortRejection(signal));
          cancelOnce();
        };
        signal.addEventListener('abort', onAbort, { once: true });
      })
    : null;
  let addresses: unknown;
  try {
    addresses = await Promise.race(aborted ? [active.resolve4(hostname), deadline, aborted] : [active.resolve4(hostname), deadline]);
  } catch (error) {
    log.push(logEntry('dns', 'resolve4', hostname, errorStatusCode(error) ?? 'error', 0, started));
    throwIfAborted(signal);
    throw new Error(`名前解決に失敗しました（${hostname}）`);
  } finally {
    clearTimeout(timer);
    if (signal && onAbort) signal.removeEventListener('abort', onAbort);
  }
  const addressList: readonly unknown[] = Array.isArray(addresses) ? addresses : [];
  // 解決に同期して中断された場合、アドレスが返っても成功とは記録しない（中断として投げる）。
  if (signal !== undefined && signal.aborted) {
    log.push(logEntry('dns', 'resolve4', hostname, 'aborted', addressList.length, started));
    throw signal.reason ?? new DOMException('This operation was aborted', 'AbortError');
  }
  const rejected: boolean = addressList.length === 0
    || addressList.some((address: unknown): boolean => typeof address !== 'string' || !isIPv4(address)
      || (own ? NONPUBLIC.check(address, 'ipv4') : !LOOPBACK.check(address, 'ipv4')));
  if (rejected) {
    log.push(logEntry('dns', 'resolve4', hostname, 'rejected', addressList.length, started));
    throw new Error(rejectMessage);
  }
  const firstAddress: unknown = addressList[0];
  if (typeof firstAddress !== 'string') {
    throw new Error(rejectMessage);
  }
  log.push(logEntry('dns', 'resolve4', hostname, 'ok', addressList.length, started));
  return firstAddress;
}

// 本文を maxBytes までだけ読む。上限を超えたかを truncated で返し、残りは読まずに閉じる。
interface LimitedBody {
  readonly body: BufferLike;
  readonly truncated: boolean;
}

async function readLimited(response: HttpResponseLike, maxBytes: number): Promise<LimitedBody> {
  const chunks: BufferLike[] = [];
  let total = 0;
  let truncated = false;
  for await (const chunk of response) {
    const value: BufferLike = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    if (total >= maxBytes) {
      truncated = true;
      break;
    }
    const kept: number = Math.min(value.length, maxBytes - total);
    chunks.push(value.subarray(0, kept));
    total += kept;
    if (kept < value.length) {
      truncated = true;
      break;
    }
  }
  if (truncated) response.destroy();
  return { body: Buffer.concat(chunks, total), truncated };
}

// 外部信号（同意喪失など）と局所タイムアウトを合成した信号を返す。signal が無ければ従来どおり。
function requestSignal(signal: AbortSignal | undefined, timeoutMs: number): AbortSignal {
  const timeout: AbortSignal = AbortSignal.timeout(timeoutMs);
  return signal ? combineSignals([signal, timeout]) : timeout;
}

// 固定したアドレスへだけ接続する読み取り要求（web-passive.mjs の作法）。
// hostname には固定 IPv4 を入れ、名前は Host ヘッダーと TLS の servername・証明書検証にだけ残す。
// 名前解決はここでは行わない（呼び出し側が resolvePinnedAddress で固定済み）。
interface PinnedRequestOptions {
  readonly kind: string;
  readonly timeoutMs: number;
  readonly headers?: Readonly<Record<string, string>>;
  readonly httpRequest: HttpRequestFn;
  readonly httpsRequest: HttpRequestFn;
  readonly signal?: AbortSignal | undefined;
}

function pinnedRequestOnce(
  url: string | URL,
  pinnedAddress: string,
  { kind, timeoutMs, headers = {}, httpRequest, httpsRequest, signal }: PinnedRequestOptions,
): Promise<HttpResponseLike> {
  throwIfAborted(signal);
  const target: URL = url instanceof URL ? url : new URL(url);
  const hostname: string = target.hostname;
  const secure: boolean = target.protocol === 'https:';
  const effectivePort: number = target.port ? Number(target.port) : secure ? 443 : 80;
  // 多層防御: guard を通過した要求でも、自社は既定ポートだけへ接続する。
  if (kind === 'own' && effectivePort !== (secure ? 443 : 80)) {
    throw new Error(OWN_DEFAULT_PORT_MESSAGE);
  }
  const ipLiteral: boolean = isIP(hostname) !== 0;
  return new Promise<HttpResponseLike>((resolve, reject) => {
    let req: HttpRequestLike;
    try {
      req = (secure ? httpsRequest : httpRequest)({
        hostname: pinnedAddress,
        port: effectivePort,
        path: target.pathname + target.search,
        method: 'GET',
        headers: { host: target.host, connection: 'close', ...headers },
        ...(isIPv4(pinnedAddress) ? { family: 4 } : {}),
        ...(secure ? {
          rejectUnauthorized: true,
          // IP リテラルには SNI を付けない。名前の対象は元のホスト名で証明書を確かめる。
          ...(ipLiteral ? {} : {
            servername: hostname,
            checkServerIdentity: (_address: string, certificate: unknown): Error | undefined => checkServerIdentity(hostname, certificate),
          }),
        } : {}),
        agent: false,
        maxHeaderSize: 16_384,
        signal: requestSignal(signal, timeoutMs),
      }, resolve);
    } catch (error) {
      reject(rejectionError(error));
      return;
    }
    req.on('error', reject);
    req.end();
  });
}

// トップページを取得する。転送は、最初と同じホスト（ポートを含む）の中だけ、上限まで追う。
// 別のホストへの転送は、要求せずに拒否する。
export interface FetchPageOptions {
  readonly log: LogEntry[];
  readonly allowKinds?: readonly string[];
  readonly timeoutMs?: number;
  readonly maxRedirects?: number;
  readonly maxBytes?: number;
  readonly resolver?: DnsResolverLike;
  readonly dnsTimeoutMs?: number;
  readonly httpRequest?: HttpRequestFn;
  readonly httpsRequest?: HttpRequestFn;
  readonly signal?: AbortSignal;
}

export interface FetchPageResult {
  readonly finalUrl: string;
  readonly status: number;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly setCookies: string | string[];
  readonly body: string;
  readonly truncated: boolean;
}

export async function fetchPage(
  url: string,
  { log, allowKinds = ['own'], timeoutMs = 15000, maxRedirects = 2, maxBytes = 2_000_000, resolver, dnsTimeoutMs, httpRequest = httpRequestDefault, httpsRequest = httpsRequestDefault, signal }: FetchPageOptions,
): Promise<FetchPageResult> {
  throwIfAborted(signal);
  assertRequestTimeoutMs(timeoutMs);
  const startHost: string = new URL(url).host;
  const startTarget: ClassifiedTarget = guard(url, allowKinds);
  // 同じホストへの転送だけを追うため、解決と検証は対象ごとに 1 回で済む。
  const pinnedAddress: string = await resolvePinnedAddress(startTarget.host, startTarget.kind, { log, resolver, dnsTimeoutMs, signal });
  let current: string = url;
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    throwIfAborted(signal);
    const hopTarget: ClassifiedTarget = guard(current, allowKinds);
    const currentHost: string = new URL(current).host;
    if (currentHost !== startHost) {
      throw new Error(`別のホストへの転送は拒否します（${startHost} → ${currentHost}）`);
    }
    const started: number = performance.now();
    const response: HttpResponseLike = await pinnedRequestOnce(current, pinnedAddress, {
      kind: hopTarget.kind,
      timeoutMs,
      headers: { 'user-agent': USER_AGENT, accept: 'text/html;q=0.9,*/*;q=0.5' },
      httpRequest,
      httpsRequest,
      signal,
    });
    const location: string | string[] | undefined = response.headers['location'];
    if (response.statusCode >= 300 && response.statusCode < 400 && typeof location === 'string') {
      log.push(logEntry('http', 'GET', current, response.statusCode, 0, started));
      response.destroy();
      current = new URL(location, current).href;
      continue;
    }
    const { body, truncated }: LimitedBody = await readLimited(response, maxBytes);
    log.push(logEntry('http', 'GET', current, response.statusCode, body.length, started));
    const setCookies: string | string[] = response.headers['set-cookie'] ?? [];
    return {
      finalUrl: current,
      status: response.statusCode,
      headers: { ...response.headers },
      setCookies,
      body: body.toString('utf8'),
      truncated,
    };
  }
  throw new Error('リダイレクトの回数が上限を超えました');
}

// http:// の応答だけを見る（転送先へは追わない）。
export interface ProbeHttpRedirectOptions {
  readonly log: LogEntry[];
  readonly allowKinds?: readonly string[];
  readonly timeoutMs?: number;
  readonly resolver?: DnsResolverLike;
  readonly dnsTimeoutMs?: number;
  readonly httpRequest?: HttpRequestFn;
  readonly httpsRequest?: HttpRequestFn;
  readonly signal?: AbortSignal;
}

export interface ProbeHttpRedirectResult {
  readonly status: number;
  readonly location: string | null;
}

export async function probeHttpRedirect(
  url: string,
  { log, allowKinds = ['own'], timeoutMs = 10000, resolver, dnsTimeoutMs, httpRequest = httpRequestDefault, httpsRequest = httpsRequestDefault, signal }: ProbeHttpRedirectOptions,
): Promise<ProbeHttpRedirectResult> {
  throwIfAborted(signal);
  assertRequestTimeoutMs(timeoutMs);
  const target: ClassifiedTarget = guard(url, allowKinds);
  const pinnedAddress: string = await resolvePinnedAddress(target.host, target.kind, { log, resolver, dnsTimeoutMs, signal });
  const started: number = performance.now();
  const response: HttpResponseLike = await pinnedRequestOnce(url, pinnedAddress, {
    kind: target.kind,
    timeoutMs,
    headers: { 'user-agent': USER_AGENT },
    httpRequest,
    httpsRequest,
    signal,
  });
  const location: string | string[] | undefined = response.headers['location'];
  response.destroy();
  log.push(logEntry('http', 'GET', url, response.statusCode, 0, started));
  return { status: response.statusCode, location: typeof location === 'string' ? new URL(location, url).href : null };
}

// 証明書を確かめる。証明書の検証は外さない。検証に失敗した証明書（期限切れ・信頼されない）は、
// 期限日ではなく失敗の理由（error、例：CERT_HAS_EXPIRED）を返す。アプリのデータは送らず、証明書を読んだら閉じる。
// IP アドレスの対象には SNI（servername）を付けない（Node が拒否するため）。
export interface ProbeCertOptions {
  readonly log: LogEntry[];
  readonly timeoutMs?: number;
  readonly port?: number;
  readonly allowKinds?: readonly string[];
  readonly resolver?: DnsResolverLike;
  readonly dnsTimeoutMs?: number;
  readonly tlsConnect?: TlsConnectFn;
  readonly signal?: AbortSignal;
}

export interface ProbeCertResult {
  readonly validTo: Date | null;
  readonly authorized: boolean;
  // ソケットエラーの code は従来どおり素通しするため string | number を含む。
  readonly error: string | number | null;
}

export async function probeCert(
  host: string,
  { log, timeoutMs = 10000, port = 443, allowKinds = ['own'], resolver, dnsTimeoutMs, tlsConnect = tlsConnectDefault, signal }: ProbeCertOptions,
): Promise<ProbeCertResult> {
  throwIfAborted(signal);
  assertHostChars(host);
  assertRequestTimeoutMs(timeoutMs);
  const target: ClassifiedTarget = guard(`https://${host}/`, allowKinds);
  if (target.kind === 'own' && port !== 443) {
    throw new Error(OWN_DEFAULT_PORT_MESSAGE);
  }
  const pinnedAddress: string = await resolvePinnedAddress(target.host, target.kind, { log, resolver, dnsTimeoutMs, signal });
  // 解決の直後・接続の前に再確認する（解決中に中断され、解決側がアドレスを返しても接続しない）。
  throwIfAborted(signal);
  return new Promise<ProbeCertResult>((resolve) => {
    const started: number = performance.now();
    const label: string = `${host}:${String(port)}`;
    let done = false;
    let onAbort: (() => void) | undefined;
    const finish = (value: ProbeCertResult, status: string | number): void => {
      if (done) return;
      done = true;
      if (signal && onAbort) signal.removeEventListener('abort', onAbort);
      log.push(logEntry('tls', 'CONNECT', label, status, 0, started));
      resolve(value);
    };
    const socket: TlsSocketLike = tlsConnect(
      {
        // 解決したアドレスへだけ接続し、元のホスト名で SNI と証明書名の一致を確かめる。
        host: pinnedAddress,
        port,
        servername: isIP(target.host) ? undefined : target.host,
        // 証明書の検証を、呼び出しごとに明示して有効にする（プロセス全体の設定に依らない。R3-17）。
        rejectUnauthorized: true,
        ...(isIP(target.host) ? {} : {
          checkServerIdentity: (_address: string, certificate: unknown): Error | undefined => checkServerIdentity(target.host, certificate),
        }),
        timeout: timeoutMs,
      },
      () => {
        const cert: PeerCertificateLike = socket.getPeerCertificate();
        const authorized: boolean = socket.authorized === true;
        socket.end();
        finish(
          {
            validTo: typeof cert.valid_to === 'string' && cert.valid_to !== '' ? new Date(cert.valid_to) : null,
            authorized,
            error: authorized ? null : socket.authorizationError ?? 'unauthorized',
          },
          'ok',
        );
      },
    );
    // 中断理由の表示ラベル。理由が無い中断（abort(null) など）は AbortError とする。
    const abortLabel = (): string => {
      const reason: unknown = signal?.reason;
      if (typeof reason === 'string') return reason === '' ? 'AbortError' : reason;
      if (reason === null || reason === undefined) return 'AbortError';
      const record: Record<string, unknown> = isObjectLikeRecord(reason) ? reason : {};
      if (record['name'] === 'AbortError') return 'AbortError';
      const code: unknown = record['code'];
      if (typeof code === 'string') return code;
      const name: unknown = record['name'];
      if (typeof name === 'string') return name;
      const message: unknown = record['message'];
      return typeof message === 'string' ? message : 'AbortError';
    };
    // 外部信号ではソケットの error だけに頼らず直接 finish する（理由が無い中断や無言の破棄では
    // close しか来ず、error の待ちだけでは滞留するため。失敗として finish し、工程境界の確認へ委ねる）。
    const finishAborted = (): void => {
      finish({ validTo: null, authorized: false, error: abortLabel() }, abortLabel());
      socket.destroy(signal?.reason ?? undefined);
    };
    socket.on('error', (error: Error) => {
      const code: string | number | undefined = errorStatusCode(error);
      finish({ validTo: null, authorized: false, error: code ?? errorMessage(error) }, code ?? 'error');
    });
    socket.on('timeout', () => {
      socket.destroy();
      finish({ validTo: null, authorized: false, error: 'timeout' }, 'timeout');
    });
    // error も timeout も無く close だけ来た場合も finish する（無言の破棄で滞留させない）。
    socket.on('close', () => {
      const closeLabel: string = signal !== undefined && signal.aborted ? abortLabel() : 'closed';
      finish({ validTo: null, authorized: false, error: closeLabel }, closeLabel);
    });
    if (signal !== undefined && signal.aborted) {
      // tlsConnect のあいだに中断済みになった場合、登録したリスナーは二度と発火しないため直接 finish する。
      finishAborted();
    } else if (signal) {
      onAbort = (): void => { finishAborted(); };
      signal.addEventListener('abort', onAbort, { once: true });
    }
  });
}

// 記録がないこと（ENODATA・ENOTFOUND）は []。確認できなかったこと（タイムアウトや SERVFAIL など）は null。
// null は「未確認」として扱い、「記録なし」と混同しない（A7：D-08）。
const NO_RECORD_CODES: ReadonlySet<string> = new Set(['ENODATA', 'ENOTFOUND']);

async function lookup(
  kind: DnsLookupKind,
  name: string,
  log: LogEntry[],
  resolver: DnsResolverLike,
  timeoutMs: number,
  signal: AbortSignal | undefined,
): Promise<readonly unknown[] | null> {
  throwIfAborted(signal);
  const started: number = performance.now();
  let timer: ReturnType<typeof setTimeout> | undefined;
  // 期限と外部中断のどちらが先に来ても cancel は 1 回だけにする（期限側の cancel と二重にしない）。
  let cancelled = false;
  const cancelOnce = (): void => {
    if (cancelled) return;
    cancelled = true;
    try { resolver.cancel(); } catch { /* The deadline still applies. */ }
  };
  const timeout: Promise<never> = new Promise((_resolve, reject) => {
    timer = setTimeout(() => {
      const error: Error & { code: string } = Object.assign(new Error('DNS deadline reached.'), { code: 'ETIMEOUT' });
      reject(error);
      cancelOnce();
    }, timeoutMs);
  });
  // 外部信号が来たら、期限を待たずにその理由で止める（「未確認」として続けない。解決も止める）。
  let onAbort: (() => void) | undefined;
  const aborted: Promise<never> | null = signal
    ? new Promise((_resolve, reject) => {
        onAbort = (): void => {
          reject(abortRejection(signal));
          cancelOnce();
        };
        signal.addEventListener('abort', onAbort, { once: true });
      })
    : null;
  try {
    const rows: unknown = await Promise.race(aborted ? [resolver[kind](name), timeout, aborted] : [resolver[kind](name), timeout]);
    // 応答が無い（undefined・null）場合と配列でない応答は、記録なしではなく未確認として扱う（従来どおり）。
    if (!isUnknownArray(rows)) {
      log.push(logEntry('dns', kind, name, 'error', 0, started));
      throwIfAborted(signal);
      return null;
    }
    log.push(logEntry('dns', kind, name, 'ok', rows.length, started));
    return rows;
  } catch (error) {
    const code: string | undefined = errorCode(error);
    log.push(logEntry('dns', kind, name, errorStatusCode(error) ?? 'error', 0, started));
    throwIfAborted(signal);
    return code !== undefined && NO_RECORD_CODES.has(code) ? [] : null;
  } finally {
    clearTimeout(timer);
    if (signal && onAbort) signal.removeEventListener('abort', onAbort);
  }
}

// 公開 DNS の記録を取る。対象はドメイン（検証範囲の自社だけ）。DKIM は、人が指定したセレクタだけを調べる（推測しない）。
export interface ProbeDnsOptions {
  readonly log: LogEntry[];
  readonly dkimSelector?: string | undefined;
  readonly allowKinds?: readonly string[];
  readonly timeoutMs?: number;
  readonly resolver?: DnsResolverLike;
  readonly signal?: AbortSignal;
}

export interface ProbeDnsResult {
  readonly spf: string[] | null;
  readonly dmarc: string[] | null;
  readonly mx: string[] | null;
  readonly caa: string[] | null;
  readonly dkim: string[] | null;
}

export async function probeDns(
  domain: string,
  { log, dkimSelector, allowKinds = ['own'], timeoutMs = 2500, resolver = new Resolver(), signal }: ProbeDnsOptions,
): Promise<ProbeDnsResult> {
  throwIfAborted(signal);
  assertHostChars(domain);
  assertDnsTimeoutMs(timeoutMs);
  guard(`https://${domain}/`, allowKinds);
  if (typeof dkimSelector === 'string' && dkimSelector !== '' && !DKIM_SELECTOR.test(dkimSelector)) {
    throw new Error('DKIM のセレクタは英数字・ハイフン・アンダースコアの 63 文字以内で指定します');
  }
  // 各項目は、記録の配列、または null（確認できず）を返す。
  const txt = async (name: string): Promise<string[] | null> => {
    const rows: readonly unknown[] | null = await lookup('resolveTxt', name, log, resolver, timeoutMs, signal);
    return rows === null ? null : rows.map((chunks: unknown): string => {
      if (!Array.isArray(chunks)) {
        throw new TypeError('TXT 記録の形式が不正です');
      }
      return chunks.filter((part: unknown): part is string => typeof part === 'string').join('');
    });
  };
  const apex: string[] | null = await txt(domain);
  const dmarc: string[] | null = await txt(`_dmarc.${domain}`);
  const mxRows: readonly unknown[] | null = await lookup('resolveMx', domain, log, resolver, timeoutMs, signal);
  const mx: string[] | null = mxRows === null ? null : mxRows.map((row: unknown): string => {
    const priority: unknown = isObjectLikeRecord(row) ? row['priority'] : undefined;
    const exchange: unknown = isObjectLikeRecord(row) ? row['exchange'] : undefined;
    return `${unknownScalarText(priority)} ${unknownScalarText(exchange)}`;
  });
  const caaRows: readonly unknown[] | null = await lookup('resolveCaa', domain, log, resolver, timeoutMs, signal);
  const caa: string[] | null = caaRows === null
    ? null
    : caaRows.map((row: unknown): string => {
        const entries: readonly (readonly [string, unknown])[] = isObjectLikeRecord(row)
          ? Object.entries(row)
          : typeof row === 'string'
            ? Object.entries(row)
            : [];
        return entries
          .filter(([key]) => key !== 'critical')
          .map(([key, value]) => `${key}=${unknownScalarText(value)}`)
          .join(' ');
      });
  const dkim: string[] | null = typeof dkimSelector === 'string' && dkimSelector !== '' ? await txt(`${dkimSelector}._domainkey.${domain}`) : [];
  return { spf: apex, dmarc, mx, caa, dkim };
}

interface FetchScriptOnceOptions {
  readonly kind: string;
  readonly maxBytes: number;
  readonly timeoutMs: number;
  readonly httpRequest: HttpRequestFn;
  readonly httpsRequest: HttpRequestFn;
  readonly signal?: AbortSignal | undefined;
}

interface FetchedScript {
  readonly status: number;
  readonly body: BufferLike;
}

async function fetchScriptOnce(
  url: string,
  pinnedAddress: string,
  { kind, maxBytes, timeoutMs, httpRequest, httpsRequest, signal }: FetchScriptOnceOptions,
): Promise<FetchedScript> {
  const response: HttpResponseLike = await pinnedRequestOnce(url, pinnedAddress, {
    kind,
    timeoutMs,
    headers: { 'user-agent': USER_AGENT },
    httpRequest,
    httpsRequest,
    signal,
  });
  if (response.statusCode >= 300 && response.statusCode < 400) {
    response.destroy();
    return { status: response.statusCode, body: Buffer.alloc(0) };
  }
  const { body }: LimitedBody = await readLimited(response, maxBytes);
  return { status: response.statusCode, body };
}

// 同一オリジンの JS だけを取得する。転送は追わない（外へ出ない）。
// 個々の失敗（転送、404、通信の失敗）は通信ログに残して次の URL へ進む。
// 方針違反（検証範囲の外の URL）は、要求の前に例外で止める。
// signal を渡すと取得中の外部中断で止まり、assertConsent を渡すと各取得の直前に再検証する
// （どちらも、投げられた側の理由で残りの URL を取得せずに止める）。どちらも省略時は従来どおり。
export interface FetchScriptsOptions {
  readonly outDir: string;
  readonly log: LogEntry[];
  readonly allowKinds?: readonly string[];
  readonly maxFiles?: number;
  readonly maxBytes?: number;
  readonly timeoutMs?: number;
  readonly resolver?: DnsResolverLike;
  readonly dnsTimeoutMs?: number;
  readonly httpRequest?: HttpRequestFn;
  readonly httpsRequest?: HttpRequestFn;
  readonly signal?: AbortSignal;
  readonly assertConsent?: () => void;
}

export interface SavedScript {
  readonly url: string;
  readonly file: string;
  readonly bytes: number;
}

export async function fetchScripts(
  urls: readonly string[],
  { outDir, log, allowKinds = ['own'], maxFiles = 20, maxBytes = 1_000_000, timeoutMs = 15000, resolver, dnsTimeoutMs, httpRequest = httpRequestDefault, httpsRequest = httpsRequestDefault, signal, assertConsent }: FetchScriptsOptions,
): Promise<SavedScript[]> {
  if (assertConsent !== undefined && typeof assertConsent !== 'function') {
    throw new TypeError('assertConsent は関数を指定してください');
  }
  assertRequestTimeoutMs(timeoutMs);
  await mkdir(outDir, { recursive: true });
  const saved: SavedScript[] = [];
  // ホストごとに 1 回だけ解決・検証し、固定アドレスを使い回す。検証に落ちた対象は要求せずに止める。
  const pinnedByHost: Map<string, string> = new Map();
  for (const [index, url] of urls.slice(0, maxFiles).entries()) {
    // 取得と取得の間でも再検証する。ここで投げれば残りは取得しない（工程境界だけでは遅い）。
    assertConsent?.();
    throwIfAborted(signal);
    const target: ClassifiedTarget = guard(url, allowKinds);
    let pinnedAddress: string | undefined = pinnedByHost.get(target.host);
    if (pinnedAddress === undefined) {
      pinnedAddress = await resolvePinnedAddress(target.host, target.kind, { log, resolver, dnsTimeoutMs, signal });
      pinnedByHost.set(target.host, pinnedAddress);
    }
    const started: number = performance.now();
    let fetched: FetchedScript;
    try {
      fetched = await fetchScriptOnce(url, pinnedAddress, { kind: target.kind, maxBytes, timeoutMs, httpRequest, httpsRequest, signal });
    } catch (error) {
      // 外部信号による中断は個別の通信失敗として扱わず、残りを止める。局所タイムアウトは従来どおり次へ進む。
      if (signal !== undefined && signal.aborted) throwIfAborted(signal);
      log.push(logEntry('http', 'GET', url, errorName(error) ?? 'error', 0, started));
      continue;
    }
    log.push(logEntry('http', 'GET', url, fetched.status, fetched.body.length, started));
    if (fetched.status !== 200) continue;
    const file: string = join(outDir, `${String(index + 1).padStart(2, '0')}.js`);
    await writeFile(file, fetched.body);
    saved.push({ url: redactUrl(url), file, bytes: fetched.body.length });
  }
  return saved;
}
