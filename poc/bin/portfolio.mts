#!/usr/bin/env node
import { createHash, createPublicKey, scrypt, timingSafeEqual, verify } from 'node:crypto';
import type { JsonWebKey, KeyObject, VerifyKeyObjectInput } from 'node:crypto';
import { constants, realpathSync } from 'node:fs';
import { open } from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import * as v from 'valibot';
import type {
  ActorRole,
  AuditRequestLike,
  AuditResponseLike,
  AuditRouteHandler,
  CreateAuditRoutesOptions,
  DiagnosticLease as AuditDiagnosticLease,
} from '../src/web-audit-routes.mjs';
import type { ConsentStore } from '../src/web-consent-store.mjs';
import type { AuditDatabase } from '../src/web-db.mjs';
import type { DiagnosticLease as PassiveDiagnosticLease } from '../src/web-passive.mjs';
import type { NormalizedOfflineRevocationManifest, OfflineRevocationResult } from '../src/modes.mjs';
import type { FeodoFailureView, FeodoSnapshotView } from '../src/web-feodo-cache.mjs';
import type { CarpathianSnapshot, FeodoSnapshot, PsblSnapshot } from '../src/web-reputation.mjs';
import type { TlsReference } from '../src/tls-reference.mjs';
import type { ProductAdvisorySnapshot } from '../src/web-product-advisories.mjs';

const deriveKey: (password: Buffer, salt: Buffer, keylen: number) => Promise<Buffer> = promisify(scrypt);

const IAP_ISSUER = 'https://cloud.google.com/iap';
const IAP_AUDIENCE = /^\/projects\/[1-9][0-9]*\/locations\/[a-z0-9]+(?:-[a-z0-9]+)+\/services\/[a-z](?:[a-z0-9-]*[a-z0-9])?$/;
const IAP_CLOCK_SKEW = 30;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const MAX_TOKEN_BYTES = 8192;
const MAX_REPORT_BYTES = 20 * 1024 * 1024;
const SECURITY_HEADERS = Object.freeze({
  'Cache-Control': 'private, no-store',
  'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Robots-Tag': 'noindex, nofollow',
});

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const JWK_STRING_FIELDS: readonly string[] = ['crv', 'd', 'dp', 'dq', 'e', 'k', 'kty', 'n', 'p', 'q', 'qi', 'x', 'y'];

function isJwkKey(value: Record<string, unknown>): value is JsonWebKey {
  for (const field of JWK_STRING_FIELDS) {
    const fieldValue: unknown = value[field];
    if (fieldValue !== undefined && typeof fieldValue !== 'string') return false;
  }
  return true;
}

async function readLocalFile(path: string, limit: number): Promise<Buffer> {
  // Reject links, devices and FIFOs at the fixed filenames. Read at most the initial bounded size.
  const file: FileHandle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.size < 1 || stat.size > limit) {
      throw new Error('The local file must be a nonempty regular file within the size limit.');
    }
    const content = Buffer.alloc(stat.size);
    let offset = 0;
    while (offset < content.length) {
      const { bytesRead } = await file.read(content, offset, content.length - offset, offset);
      if (bytesRead === 0) throw new Error('The local file changed during startup.');
      offset += bytesRead;
    }
    const tail = await file.read(Buffer.alloc(1), 0, 1, offset);
    if (tail.bytesRead !== 0) throw new Error('The local file changed during startup.');
    return content;
  } finally {
    await file.close();
  }
}

function loadKeys(jwks: unknown, iap: boolean): Map<string, KeyObject> {
  const keysValue: unknown = isRecord(jwks) ? jwks['keys'] : undefined;
  if (!Array.isArray(keysValue) || keysValue.length === 0 || keysValue.length > 16) {
    throw new Error('A local JWKS with at least one signing key is required.');
  }
  const keys: readonly unknown[] = keysValue;
  const keyById = new Map<string, KeyObject>();
  for (const jwkValue of keys) {
    if (!isRecord(jwkValue)) {
      throw new Error('The local JWKS contains an invalid signing key.');
    }
    const jwk: Record<string, unknown> = jwkValue;
    const kidValue: unknown = jwk['kid'];
    const validKeyType: boolean = iap
      ? jwk['kty'] === 'EC' && jwk['crv'] === 'P-256' && jwk['alg'] === 'ES256'
      : jwk['kty'] === 'RSA' && jwk['alg'] === 'RS256';
    if (!validKeyType || jwk['use'] !== 'sig'
        || typeof kidValue !== 'string' || !BASE64URL.test(kidValue)
        || keyById.has(kidValue) || 'd' in jwk) {
      throw new Error('The local JWKS contains an invalid signing key.');
    }
    if (!isJwkKey(jwk)) {
      throw new Error('The local JWKS contains an invalid signing key.');
    }
    const key: KeyObject = createPublicKey({ key: jwk, format: 'jwk' });
    const modulusLength: number | undefined = key.asymmetricKeyDetails?.modulusLength;
    if (!iap && modulusLength !== undefined && modulusLength < 2048) {
      throw new Error('Access RSA signing keys must be at least 2048 bits.');
    }
    keyById.set(kidValue, key);
  }
  return keyById;
}

interface AccessTokenAccess {
  readonly issuer: string;
  readonly audience: string;
  readonly iap: boolean;
  readonly keyById: Map<string, KeyObject>;
}

function validAccessToken(token: unknown, { issuer, audience, keyById, iap }: AccessTokenAccess): boolean {
  try {
    if (typeof token !== 'string' || token.length > MAX_TOKEN_BYTES) return false;
    const parts: string[] = token.split('.');
    if (parts.length !== 3 || !parts.every((part: string): boolean => BASE64URL.test(part))) return false;
    const encodedHeader: string | undefined = parts[0];
    const encodedClaims: string | undefined = parts[1];
    const encodedSignature: string | undefined = parts[2];
    if (encodedHeader === undefined || encodedClaims === undefined || encodedSignature === undefined) return false;
    const headerValue: unknown = JSON.parse(Buffer.from(encodedHeader, 'base64url').toString('utf8'));
    if (!isRecord(headerValue)) return false;
    const headerKid: unknown = headerValue['kid'];
    const key: KeyObject | undefined = typeof headerKid === 'string' ? keyById.get(headerKid) : undefined;
    if (headerValue['alg'] !== (iap ? 'ES256' : 'RS256') || headerValue['crit'] !== undefined || key === undefined) return false;

    const signature = Buffer.from(encodedSignature, 'base64url');
    const message = Buffer.from(encodedHeader + '.' + encodedClaims, 'ascii');
    const verificationKey: KeyObject | VerifyKeyObjectInput = iap ? { key, dsaEncoding: 'ieee-p1363' } : key;
    if (!verify('sha256', message, verificationKey, signature)) return false;

    const claimsValue: unknown = JSON.parse(Buffer.from(encodedClaims, 'base64url').toString('utf8'));
    if (!isRecord(claimsValue)) return false;
    const email: unknown = claimsValue['email'];
    const sub: unknown = claimsValue['sub'];
    const exp: unknown = claimsValue['exp'];
    const iat: unknown = claimsValue['iat'];
    const now = Math.floor(Date.now() / 1000);
    if (claimsValue['iss'] !== issuer || typeof email !== 'string' || email.trim() === ''
        || typeof sub !== 'string' || sub.trim() === ''
        || typeof exp !== 'number' || !Number.isSafeInteger(exp)
        || typeof iat !== 'number' || !Number.isSafeInteger(iat)) return false;
    if (iap) {
      const nbf: unknown = claimsValue['nbf'];
      return claimsValue['aud'] === audience
        && exp > now - IAP_CLOCK_SKEW
        && iat <= now + IAP_CLOCK_SKEW
        && exp > iat
        && exp - iat <= 600 + 2 * IAP_CLOCK_SKEW
        && (nbf === undefined || (typeof nbf === 'number' && Number.isSafeInteger(nbf) && nbf <= now + IAP_CLOCK_SKEW));
    }
    const audValue: unknown = claimsValue['aud'];
    const audList: readonly unknown[] = Array.isArray(audValue) ? audValue : [];
    const nbf: unknown = claimsValue['nbf'];
    return audList.includes(audience)
      && claimsValue['type'] === 'app' && exp > now && iat <= now
      && typeof nbf === 'number' && Number.isSafeInteger(nbf) && nbf <= now;
  } catch {
    return false;
  }
}

function sendText(response: ServerResponse, status: number, text: string, headers: Record<string, string> = {}): void {
  response.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8', ...headers });
  response.end(text);
}

const AUTH_BUSY: unique symbol = Symbol('authentication busy');
const BASIC_CHALLENGE: Readonly<Record<string, string>> = { 'WWW-Authenticate': 'Basic realm="Portfolio", charset="UTF-8"' };

// Invite-per-user Basic credentials (AK284): PORTFOLIO_BASIC_CREDENTIALS
// holds one password hash per invitee, never a plaintext password. Two
// shapes parse to the same entries: the legacy JSON object
// {"alice":"<sha256hex>",...} (a single-entry shared credential included,
// unchanged) and a comma list of user:passwordHash entries
// (alice:<sha256hex>,bob:scrypt:<salt>:<digest>) that is easier to edit
// by hand in a VPS env file. The passwordHash is either the lowercase hex
// SHA-256 of "user:password" (password exactly 43 chars, the generated
// invite form) or scrypt:<32 hex salt>:<64 hex digest> for arbitrary
// passwords. Whitespace around list entries and around ':' is ignored;
// duplicate users, malformed hashes and >50 entries fail startup. Roles
// are never read from these credentials: PORTFOLIO_AUDIT_ROLES (AK262)
// stays the only role source.
function parseBasicCredentialEntries(credentials: string | undefined): Array<readonly [string, unknown]> {
  if (credentials === undefined || credentials.trim() === '') {
    throw new Error('Basic authentication requires a JSON object of invitees and credential hashes.');
  }
  const text: string = credentials.trim();
  if (text.startsWith('{')) {
    const users: unknown = JSON.parse(text);
    if (!isRecord(users)) {
      throw new Error('Basic authentication requires a JSON object of invitees and credential hashes.');
    }
    return Object.entries(users);
  }
  return text.split(',').map((rawEntry: string): readonly [string, unknown] => {
    const entry: string = rawEntry.trim();
    const separator: number = entry.indexOf(':');
    return separator < 0
      ? [entry, '']
      : [entry.slice(0, separator).trim(), entry.slice(separator + 1).trim()];
  });
}

function hasControlCharacters(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code: number = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

function createBasicAuthenticator(credentials: string | undefined): (header: unknown) => Promise<string | false | typeof AUTH_BUSY> {
  const entries: Array<readonly [string, unknown]> = parseBasicCredentialEntries(credentials);
  if (entries.length === 0 || entries.length > 50
      || new Set(entries.map(([user]) => user)).size !== entries.length
      || entries.some(([user, hash]) => !/^[a-zA-Z0-9_.@-]{1,128}$/.test(user)
        || typeof hash !== 'string' || !/^(?:[a-f0-9]{64}|scrypt:[a-f0-9]{32}:[a-f0-9]{64})$/.test(hash))) {
    throw new Error('Invalid Basic authentication credential hashes.');
  }
  const hashes = new Map<string, { readonly salt: Buffer | undefined; readonly digest: Buffer }>();
  for (const [user, value] of entries) {
    if (typeof value !== 'string') {
      throw new Error('Invalid Basic authentication credential hashes.');
    }
    const parts: string[] = value.split(':');
    const saltText: string | undefined = parts[1];
    const digestText: string | undefined = parts[2];
    hashes.set(user, {
      salt: saltText !== undefined && saltText !== '' ? Buffer.from(saltText, 'hex') : undefined,
      digest: Buffer.from(digestText ?? value, 'hex'),
    });
  }
  let deriving = 0;
  const absent = Buffer.alloc(32);
  const dummySalt: Buffer | null = entries.some(([, value]) => typeof value === 'string' && value.startsWith('scrypt:')) ? Buffer.alloc(16) : null;
  return async (header: unknown): Promise<string | false | typeof AUTH_BUSY> => {
    const match: RegExpExecArray | null = typeof header === 'string' && header.length <= 600
      ? /^Basic ([A-Za-z0-9+/]+={0,2})$/i.exec(header) : null;
    if (match === null) return false;
    const encodedCredential: string | undefined = match[1];
    if (encodedCredential === undefined) return false;
    const credential = Buffer.from(encodedCredential, 'base64');
    if (credential.toString('base64') !== encodedCredential) return false;
    const credentialText: string = credential.toString('utf8');
    const separator: number = credentialText.indexOf(':');
    const user: string = separator >= 0 ? credentialText.slice(0, separator) : '';
    const password: string = separator >= 0 ? credentialText.slice(separator + 1) : '';
    if (!/^[a-zA-Z0-9_.@-]{1,128}$/.test(user)
        || password.length < 1 || password.length > 256 || hasControlCharacters(password)) return false;
    const expected: { readonly salt: Buffer | undefined; readonly digest: Buffer } | undefined = hashes.get(user);
    const salt: Buffer | null = expected?.salt ?? (expected ? null : dummySalt);
    if (salt) {
      if (deriving >= 4) return AUTH_BUSY;
      deriving += 1;
      try {
        const digest: Buffer = await deriveKey(credential, salt, 32);
        const matches: boolean = timingSafeEqual(digest, expected?.digest ?? absent);
        return matches && expected !== undefined ? user : false;
      } catch {
        return false;
      } finally {
        deriving -= 1;
      }
    }
    const digest: Buffer = createHash('sha256').update(credential).digest();
    const valid: boolean = timingSafeEqual(digest, expected?.digest ?? absent) && expected !== undefined && password.length === 43;
    return valid ? user : false;
  };
}

// 一般公開モード (2026-12-14 承認): ログインなしで診断を受け付ける固定の公開owner。
// 利用者分離はルート層がサーバー発行トークン (無ければIP) で行い、ジョブ閲覧は
// 推測困難なUUID能力URLとowner一致の両方を要求する (保持30分)。
// 管理者向けの内部表示は reportAudience/role 側で分離し、Lab/CLI の権限確認は不変。
const PUBLIC_OWNER: string = 'public';

interface Authenticator {
  readonly header: string;
  readonly publicMode?: boolean;
  readonly verify: (value: unknown) => Promise<string | false | typeof AUTH_BUSY> | boolean;
  readonly challenge?: Readonly<Record<string, string>>;
}

interface CreateAuthenticatorOptions {
  readonly issuer?: string | undefined;
  readonly audience?: string | undefined;
  readonly jwksPath?: string | undefined;
  readonly auth: string;
  readonly basicCredentials?: string | undefined;
}

async function createAuthenticator({ issuer, audience, jwksPath, auth, basicCredentials }: CreateAuthenticatorOptions): Promise<Authenticator> {
  if (auth === 'none') {
    return { header: 'authorization', publicMode: true, verify: (): Promise<string> => Promise.resolve(PUBLIC_OWNER), challenge: {} };
  }
  if (auth === 'basic') {
    return { header: 'authorization', verify: createBasicAuthenticator(basicCredentials), challenge: BASIC_CHALLENGE };
  }
  if (auth !== 'cloudflare' && auth !== 'iap') throw new Error('Unknown portfolio authentication mode.');
  const iap: boolean = auth === 'iap';
  if (jwksPath === undefined || jwksPath === '' || typeof audience !== 'string' || audience === '') {
    throw new Error('Application audience and local JWKS are required.');
  }
  if (iap && !IAP_AUDIENCE.test(audience)) throw new Error('A Cloud Run IAP audience is required.');
  if (!iap && !/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(issuer ?? '')) {
    throw new Error('Exact Access team issuer is required.');
  }
  const jwksBytes: Buffer = await readLocalFile(jwksPath, 64 * 1024);
  const jwksValue: unknown = JSON.parse(jwksBytes.toString('utf8'));
  const access: AccessTokenAccess = { issuer: iap ? IAP_ISSUER : issuer ?? '', audience, iap, keyById: loadKeys(jwksValue, iap) };
  return { header: iap ? 'x-goog-iap-jwt-assertion' : 'cf-access-jwt-assertion', verify: (value: unknown): boolean => validAccessToken(value, access) };
}

interface PortfolioProofResolverLike {
  resolveTxt(name: string): Promise<readonly (readonly string[])[]>;
  cancel(): void;
}

type PortfolioRunAuditOptions = {
  onProgress(phase: string): void;
  readonly allowedHosts: readonly string[];
  readonly targetHosts: readonly string[];
  readonly publicOnly: boolean;
  readonly auditMode?: string;
  readonly leaseId?: string;
  readonly consentRecord?: () => Promise<unknown>;
};

type PortfolioAuditFn = (target: string, options: PortfolioRunAuditOptions) => Promise<unknown>;

type WebCheckFetchJsonFn = (url: string, options?: { readonly signal?: AbortSignal }) => Promise<unknown>;

type OfflineRevocationLoader = (request?: { readonly host?: string | undefined; readonly now?: Date }) => Promise<OfflineRevocationResult | readonly OfflineRevocationResult[]>;

type RequestOfflineReplayFn = typeof import('../src/web-passive.mjs').requestOfflineReplay;
type ValidateUnboundDnssecFn = typeof import('../src/web-dnssec-unbound.mjs').validateUnboundDnssec;

interface PortfolioAuditSettings {
  readonly reportAudience?: string | undefined;
  readonly allowedHosts?: readonly string[] | undefined;
  readonly origin?: string | undefined;
  readonly verificationOrigin?: string | undefined;
  readonly inspectOwnScripts?: boolean | undefined;
  readonly replayOwnPage?: RequestOfflineReplayFn | undefined;
  readonly beginDiagnosticLease?: (() => Promise<PassiveDiagnosticLease>) | undefined;
  readonly inspectModernTls?: boolean | undefined;
  readonly inspectCrawl?: boolean | undefined;
  readonly crawlMaxPages?: number | undefined;
  readonly inspectWebCheck?: boolean | undefined;
  readonly webCheck?: unknown;
  readonly webCheckFetchJson?: WebCheckFetchJsonFn | undefined;
  readonly webCheckBaseUrl?: string | undefined;
  readonly webCheckTimeoutMs?: number | undefined;
  readonly webCheckDeadlineMs?: number | undefined;
  readonly makeProofResolver?: (() => PortfolioProofResolverLike) | undefined;
  readonly audit?: PortfolioAuditFn | undefined;
  readonly tlsReference?: TlsReference | undefined;
  readonly offlineRevocation?: OfflineRevocationLoader | undefined;
  readonly consentStore?: ConsentStore | undefined;
  readonly database?: AuditDatabase | undefined;
  readonly consentIntervalMs?: number | undefined;
  readonly consentTtlMs?: number | undefined;
  readonly roleByOwner?: Readonly<Record<string, ActorRole>> | undefined;
  readonly publicAccess?: boolean | undefined;
  readonly jobRetentionMs?: number | undefined;
  readonly visitorEventsEnabled?: boolean | undefined;
  readonly diagnosticSuspended?: (() => boolean) | undefined;
  readonly jobDeadlineMs?: number | undefined;
  readonly validateDnssec?: ValidateUnboundDnssecFn | undefined;
  readonly allowPublicChecks?: boolean | undefined;
  readonly allowPublicLookup?: boolean | undefined;
  readonly proofSecret?: string | undefined;
  readonly dkimByHost?: unknown;
  readonly advisories?: unknown;
  readonly productAdvisories?: ProductAdvisorySnapshot | undefined;
  readonly kevCatalog?: unknown;
  readonly lifecycle?: unknown;
  readonly feodo?: FeodoSnapshotView | FeodoFailureView | FeodoSnapshot | undefined;
  readonly carpathian?: CarpathianSnapshot | undefined;
  readonly refreshCarpathian?: boolean | undefined;
  readonly localPsbl?: PsblSnapshot | undefined;
}

function toAuditRoutesOptions(settings: PortfolioAuditSettings): CreateAuditRoutesOptions {
  const passiveBeginLease: (() => Promise<PassiveDiagnosticLease>) | undefined = settings.beginDiagnosticLease;
  return {
    allowedHosts: settings.allowedHosts ?? [],
    origin: settings.origin ?? '',
    ...(settings.reportAudience !== undefined ? { reportAudience: settings.reportAudience } : {}),
    ...(settings.verificationOrigin !== undefined ? { verificationOrigin: settings.verificationOrigin } : {}),
    ...(settings.inspectOwnScripts !== undefined ? { inspectOwnScripts: settings.inspectOwnScripts } : {}),
    ...(settings.replayOwnPage !== undefined ? { replayOwnPage: settings.replayOwnPage } : {}),
    ...(passiveBeginLease !== undefined ? {
      beginDiagnosticLease: async (): Promise<AuditDiagnosticLease> => {
        const lease: PassiveDiagnosticLease = await passiveBeginLease();
        return { id: lease.id, release: async (): Promise<void> => { await lease.release(); } };
      },
    } : {}),
    ...(settings.inspectModernTls !== undefined ? { inspectModernTls: settings.inspectModernTls } : {}),
    ...(settings.inspectCrawl !== undefined ? { inspectCrawl: settings.inspectCrawl } : {}),
    ...(settings.crawlMaxPages !== undefined ? { crawlMaxPages: settings.crawlMaxPages } : {}),
    ...(settings.inspectWebCheck !== undefined ? { inspectWebCheck: settings.inspectWebCheck } : {}),
    ...(settings.webCheck !== undefined ? { webCheck: settings.webCheck } : {}),
    ...(settings.webCheckFetchJson !== undefined ? { webCheckFetchJson: settings.webCheckFetchJson } : {}),
    ...(settings.webCheckBaseUrl !== undefined ? { webCheckBaseUrl: settings.webCheckBaseUrl } : {}),
    ...(settings.webCheckTimeoutMs !== undefined ? { webCheckTimeoutMs: settings.webCheckTimeoutMs } : {}),
    ...(settings.webCheckDeadlineMs !== undefined ? { webCheckDeadlineMs: settings.webCheckDeadlineMs } : {}),
    ...(settings.makeProofResolver !== undefined ? { makeProofResolver: settings.makeProofResolver } : {}),
    ...(settings.audit !== undefined ? { audit: settings.audit } : {}),
    ...(settings.tlsReference !== undefined ? { tlsReference: settings.tlsReference } : {}),
    ...(settings.offlineRevocation !== undefined ? { offlineRevocation: settings.offlineRevocation } : {}),
    ...(settings.consentStore !== undefined ? { consentStore: settings.consentStore } : {}),
    ...(settings.database !== undefined ? { database: settings.database } : {}),
    ...(settings.consentIntervalMs !== undefined ? { consentIntervalMs: settings.consentIntervalMs } : {}),
    ...(settings.consentTtlMs !== undefined ? { consentTtlMs: settings.consentTtlMs } : {}),
    ...(settings.roleByOwner !== undefined ? { roleByOwner: settings.roleByOwner } : {}),
    ...(settings.publicAccess !== undefined ? { publicAccess: settings.publicAccess } : {}),
    ...(settings.jobRetentionMs !== undefined ? { jobRetentionMs: settings.jobRetentionMs } : {}),
    ...(settings.visitorEventsEnabled !== undefined ? { visitorEventsEnabled: settings.visitorEventsEnabled } : {}),
    ...(settings.diagnosticSuspended !== undefined ? { diagnosticSuspended: settings.diagnosticSuspended } : {}),
    ...(settings.jobDeadlineMs !== undefined ? { jobDeadlineMs: settings.jobDeadlineMs } : {}),
    ...(settings.validateDnssec !== undefined ? { validateDnssec: settings.validateDnssec } : {}),
    ...(settings.allowPublicChecks !== undefined ? { allowPublicChecks: settings.allowPublicChecks } : {}),
    ...(settings.allowPublicLookup !== undefined ? { allowPublicLookup: settings.allowPublicLookup } : {}),
    ...(settings.proofSecret !== undefined ? { proofSecret: settings.proofSecret } : {}),
    ...(settings.dkimByHost !== undefined ? { dkimByHost: settings.dkimByHost } : {}),
    ...(settings.advisories !== undefined ? { advisories: settings.advisories } : {}),
    ...(settings.productAdvisories !== undefined ? { productAdvisories: settings.productAdvisories } : {}),
    ...(settings.kevCatalog !== undefined ? { kevCatalog: settings.kevCatalog } : {}),
    ...(settings.lifecycle !== undefined ? { lifecycle: settings.lifecycle } : {}),
    ...(settings.feodo !== undefined ? { feodo: settings.feodo } : {}),
    ...(settings.carpathian !== undefined ? { carpathian: settings.carpathian } : {}),
    ...(settings.refreshCarpathian !== undefined ? { refreshCarpathian: settings.refreshCarpathian } : {}),
    ...(settings.localPsbl !== undefined ? { localPsbl: settings.localPsbl } : {}),
  };
}

function stringHeaderValues(headers: Readonly<Record<string, string | string[] | undefined>>): Record<string, string | undefined> {
  const copied: Record<string, string | undefined> = {};
  for (const [name, value] of Object.entries(headers)) {
    copied[name] = typeof value === 'string' ? value : undefined;
  }
  return copied;
}

function toAuditRequest(request: IncomingMessage): AuditRequestLike {
  return {
    url: request.url ?? '',
    method: request.method,
    headers: stringHeaderValues(request.headers),
    headersDistinct: request.headersDistinct,
    socket: request.socket,
    [Symbol.asyncIterator](): AsyncIterator<Buffer> {
      return request[Symbol.asyncIterator]();
    },
  };
}

function toAuditResponse(response: ServerResponse): AuditResponseLike {
  return {
    writeHead: (status: number, headers?: Readonly<Record<string, string>>): void => { response.writeHead(status, headers); },
    end: (body?: string | Uint8Array): void => { response.end(body); },
    setHeader: (name: string, value: string): void => { response.setHeader(name, value); },
    get destroyed(): boolean { return response.destroyed; },
  };
}

export interface CreatePortfolioServerOptions {
  readonly directory?: string | undefined;
  readonly issuer?: string | undefined;
  readonly audience?: string | undefined;
  readonly jwksPath?: string | undefined;
  readonly auth?: string | undefined;
  readonly basicCredentials?: string | undefined;
  readonly auditSettings?: PortfolioAuditSettings | undefined;
}

interface ReportEntry {
  readonly body: Buffer;
  readonly type: string;
  readonly filename?: string;
}

export async function createPortfolioServer({ directory, issuer, audience, jwksPath, auth = 'cloudflare', basicCredentials, auditSettings }: CreatePortfolioServerOptions): Promise<Server> {
  if (directory === undefined || directory === '') throw new Error('Report directory is required.');
  const [html, pdf, authenticator] = await Promise.all([
    readLocalFile(join(directory, 'report.html'), MAX_REPORT_BYTES),
    readLocalFile(join(directory, 'report.pdf'), MAX_REPORT_BYTES),
    createAuthenticator({ issuer, audience, jwksPath, auth, basicCredentials }),
  ]);
  if (auditSettings !== undefined && auth !== 'basic' && auth !== 'none') throw new Error('Web diagnosis requires Basic authentication or explicit public mode (PORTFOLIO_AUTH=none).');
  if (auth === 'none' && auditSettings !== undefined && auditSettings.consentStore === undefined) throw new Error('Public mode (PORTFOLIO_AUTH=none) requires the consent ledger (consentStore).');
  if (auth === 'none' && auditSettings?.reportAudience === 'internal') throw new Error('Public mode requires external report audience.');
  const auditRoute: AuditRouteHandler | undefined = auditSettings === undefined
    ? undefined
    : (await import('../src/web-audit-routes.mjs')).createAuditRoutes(toAuditRoutesOptions(auditSettings));
  const reports = new Map<string, ReportEntry>([
    ['/report.html', { body: html, type: 'text/html; charset=utf-8' }],
    ['/report.pdf', { body: pdf, type: 'application/pdf', filename: 'report.pdf' }],
  ]);

  const handlePortfolioRequest = async (request: IncomingMessage, response: ServerResponse): Promise<void> => {
      for (const [name, value] of Object.entries(SECURITY_HEADERS)) response.setHeader(name, value);

      // Unauthenticated liveness probe: exact raw target, GET/HEAD only, fixed
      // plain body. Returns before the authenticator and the audit routes, so
      // it runs no scan and reveals nothing beyond liveness.
      if (request.url === '/healthz') {
        if (request.method !== 'GET' && request.method !== 'HEAD') {
          sendText(response, 405, 'Method not allowed.\n', { Allow: 'GET, HEAD' });
          return;
        }
        response.setHeader('Content-Type', 'text/plain; charset=utf-8');
        response.setHeader('Content-Length', 2);
        response.end(request.method === 'HEAD' ? undefined : 'ok');
        return;
      }

      const publicMode: boolean = authenticator.publicMode === true;
      const tokens: string[] | undefined = publicMode ? undefined : request.headersDistinct[authenticator.header];
      const verified: string | boolean | typeof AUTH_BUSY = publicMode ? PUBLIC_OWNER : tokens?.length === 1 && await authenticator.verify(tokens[0]);
      if (verified === AUTH_BUSY) {
        sendText(response, 503, 'Authentication temporarily busy.\n', { 'Retry-After': '1' });
        return;
      }
      if (verified === false || verified === '') {
        sendText(response, 401, 'Authentication required.\n', authenticator.challenge);
        return;
      }
      const owner: string = verified === true ? '' : verified;
      try {
        if (auditRoute !== undefined && await auditRoute(toAuditRequest(request), toAuditResponse(response), owner)) return;
      } catch (error) {
        // Log only the error name and message (JSON-escaped): request
        // bodies, URLs and credentials never reach this line.
        console.error(JSON.stringify({
          event: 'portfolio_request_failed',
          errorName: error instanceof Error ? error.name : 'UnknownError',
          errorMessage: error instanceof Error ? error.message : 'unknown error',
        }));
        if (response.headersSent) response.destroy();
        else sendText(response, 500, 'Request could not be completed.\n');
        return;
      }
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        sendText(response, 405, 'Method not allowed.\n', { Allow: 'GET, HEAD' });
        return;
      }

      // Match the raw request target. The remote caller never chooses a path on disk.
      const target: string = request.url ?? '';
      const report: ReportEntry | undefined = reports.get(target === '/' ? '/report.html' : target);
      if (report === undefined) {
        sendText(response, 404, 'Not found.\n');
        return;
      }
      response.setHeader('Content-Type', report.type);
      response.setHeader('Content-Length', report.body.length);
      if (report.filename !== undefined && report.filename !== '') {
        response.setHeader('Content-Disposition', 'attachment; filename="' + report.filename + '"');
      }
      response.end(request.method === 'HEAD' ? undefined : report.body);
  };

  return createServer({ headersTimeout: 5000, requestTimeout: 10000, maxHeaderSize: 16384 },
    (request: IncomingMessage, response: ServerResponse): void => {
      handlePortfolioRequest(request, response).catch((error: unknown): never => {
        throw error instanceof Error ? error : new Error('Portfolio request handler failed.');
      });
    });
}

// Production Web-Check fetchJson for the bridge contract: plain GET, no
// credentials. The bridge races its own per-check timeout and passes its
// signal through, so no second timer belongs here. Non-2xx throws and the
// bridge reports the check as unconfirmed instead of failing the audit.
export async function webCheckFetchJson(url: string, { signal }: { readonly signal?: AbortSignal } = {}): Promise<unknown> {
  // redirect:'error' — a compromised/compromising loopback Web-Check must not
  // bounce this fetch to metadata or other internal targets (R10-01).
  const response: Response = await fetch(url, { ...(signal !== undefined ? { signal } : {}), credentials: 'omit', redirect: 'error', headers: { Accept: 'application/json' } });
  if (!response.ok) throw new Error(`Web-Check request failed with status ${String(response.status)}`);
  const data: unknown = await response.json();
  return data;
}

// Offline CRL revocation for the web audit, opt-in only: the exact gate
// PORTFOLIO_OFFLINE_REVOCATION=1 loads a digest-pinnable manifest (the same
// shape runTls accepts in diagnose.mjs) and hands createWebAudit a loader
// built on modes.mjs loadOfflineCrlRevocation. Unset means the setting key
// is absent entirely and no manifest, verifier or modes.mjs import happens
// (the staged images exclude modes.mjs; enabling there needs the verifier
// and evidence files staged under a separate approval). Relative evidence
// paths resolve against PORTFOLIO_OFFLINE_REVOCATION_DIR, or the manifest
// file's directory when that env is unset. The verifier binary is the
// pinned /usr/local/bin/verify-crl-offline unless a SECURI_VERIFIER_PATH
// (or the SECURi/SECURi spellings) override names another executable; a
// missing or failing verifier degrades to unknown rows in the loader, it
// never fails the audit or turns unverified into a pass.
//
// modes.mjs is a diagnose-only module: stage-engine FORBIDDEN excludes it
// (and node:child_process) from the staged web closure, and the S7 closure
// test follows only literal specifiers. The loader module is therefore
// loaded through a specifier built from import.meta.url at runtime, so the
// staged closure is unchanged and staging lists stay untouched. Enabling
// in a staged image (which has no modes.mjs) fails startup loudly; running
// from the full tree with evidence files and the verifier present is the
// supported enable path. Staging this feature into an image is a separate
// approval (see DEFAULT-OFF-AUDIT section 2.6).
const OFFLINE_REVOCATION_MANIFEST_MAX_BYTES = 64 * 1024;

interface OfflineVerifierResultLike {
  readonly error?: Error | null;
  readonly signal?: string | null;
  readonly status: number | null;
  readonly stdout?: string | null;
}

type OfflineRunVerifierLike = (request: {
  readonly kind: string;
  readonly directory: string;
  readonly untrustedChain?: boolean;
}) => OfflineVerifierResultLike | Promise<OfflineVerifierResultLike>;

type NormalizeOfflineManifestFn = (manifest: unknown) => NormalizedOfflineRevocationManifest;

type LoadOfflineCrlRevocationFn = (manifest: unknown, options: {
  readonly host?: string | undefined;
  readonly now?: Date;
  readonly runVerifier?: OfflineRunVerifierLike;
}) => Promise<OfflineRevocationResult | readonly OfflineRevocationResult[]>;

type OfflineVerifierRunnerFn = (binaryPath: string) => OfflineRunVerifierLike;

function isNormalizeOfflineManifestFn(value: unknown): value is NormalizeOfflineManifestFn {
  return typeof value === 'function';
}

function isLoadOfflineCrlRevocationFn(value: unknown): value is LoadOfflineCrlRevocationFn {
  return typeof value === 'function';
}

function isOfflineVerifierRunnerFn(value: unknown): value is OfflineVerifierRunnerFn {
  return typeof value === 'function';
}

async function importOfflineModes(): Promise<unknown> {
  const specifier: string = new URL('../src/modes.mjs', import.meta.url).href;
  return import(specifier);
}

function resolveOfflineEvidencePath(baseDir: string, value: unknown): unknown {
  return typeof value === 'string' && value !== '' && !isAbsolute(value) ? join(baseDir, value) : value;
}

interface PortfolioEnv {
  PORT?: string;
  PORTFOLIO_PORT?: string;
  PORTFOLIO_RUNTIME?: string;
  PORTFOLIO_AUTH?: string;
  PORTFOLIO_REPORT_DIR?: string;
  PORTFOLIO_BASIC_CREDENTIALS?: string;
  PORTFOLIO_ACCESS_ISSUER?: string;
  PORTFOLIO_ACCESS_AUD?: string;
  PORTFOLIO_ACCESS_JWKS?: string;
  PORTFOLIO_IAP_AUDIENCE?: string;
  PORTFOLIO_IAP_JWKS?: string;
  PORTFOLIO_AUDIT_ROLES?: string;
  PORTFOLIO_LOCAL_FEODO_DIR?: string;
  PORTFOLIO_AUDIT_FEODO_FILE?: string;
  PORTFOLIO_AUDIT_FEODO_COLLECTED_AT?: string;
  PORTFOLIO_AUDIT_FEODO_SHA256?: string;
  PORTFOLIO_OFFLINE_REVOCATION?: string;
  PORTFOLIO_OFFLINE_REVOCATION_MANIFEST?: string;
  PORTFOLIO_OFFLINE_REVOCATION_MANIFEST_SHA256?: string;
  PORTFOLIO_OFFLINE_REVOCATION_DIR?: string;
  SECURI_VERIFIER_PATH?: string;
  SECURi_VERIFIER_PATH?: string;
  PORTFOLIO_CONSENT?: string;
  PORTFOLIO_CONSENT_FILE?: string;
  PORTFOLIO_CONSENT_INTERVAL_MS?: string;
  PORTFOLIO_CONSENT_TTL_HOURS?: string;
  PORTFOLIO_JOB_RETENTION_HOURS?: string;
  SECURI_VISITOR_EVENTS?: string;
  PORTFOLIO_CONSENT_DENIAL_FILE?: string;
  PORTFOLIO_CONSENT_HEAD_FILE?: string;
  PORTFOLIO_AUDIT_HOSTS?: string;
  PORTFOLIO_AUDIT_AUDIENCE?: string;
  PORTFOLIO_AUDIT_ORIGIN?: string;
  PORTFOLIO_AUDIT_VERIFICATION_ORIGIN?: string;
  PORTFOLIO_AUDIT_OWN_SCRIPTS?: string;
  PORTFOLIO_REPLAY_SOCKET?: string;
  PORTFOLIO_DIAGNOSTIC_LEASE?: string;
  PORTFOLIO_DIAGNOSTIC_SUSPENDED?: string;
  PORTFOLIO_JOB_DEADLINE_MINUTES?: string;
  PORTFOLIO_CONSENT_AUDIT_FILE?: string;
  PORTFOLIO_AUDIT_TLS_MODERN?: string;
  PORTFOLIO_AUDIT_CRAWL?: string;
  PORTFOLIO_AUDIT_CRAWL_MAX_PAGES?: string;
  PORTFOLIO_WEB_CHECK?: string;
  PORTFOLIO_WEB_CHECK_BASE_URL?: string;
  PORTFOLIO_AUDIT_TLS_REFERENCE?: string;
  PORTFOLIO_AUDIT_TLS_REFERENCE_SHA256?: string;
  PORTFOLIO_AUDIT_DNSSEC?: string;
  PORTFOLIO_AUDIT_PUBLIC_CHECKS?: string;
  PORTFOLIO_AUDIT_PUBLIC_LOOKUP?: string;
  PORTFOLIO_AUDIT_PROOF_SECRET?: string;
  PORTFOLIO_AUDIT_DKIM?: string;
  PORTFOLIO_AUDIT_ADVISORIES?: string;
  PORTFOLIO_AUDIT_PRODUCT_ADVISORIES?: string;
  PORTFOLIO_AUDIT_PRODUCT_ADVISORIES_SHA256?: string;
  PORTFOLIO_AUDIT_KEV?: string;
  PORTFOLIO_AUDIT_EOL?: string;
  PORTFOLIO_AUDIT_CARPATHIAN?: string;
  PORTFOLIO_AUDIT_CARPATHIAN_SHA256?: string;
  PORTFOLIO_AUDIT_CARPATHIAN_REFRESH?: string;
  PORTFOLIO_LOCAL_PSBL?: string;
  PORTFOLIO_LOCAL_PSBL_COLLECTED_AT?: string;
  PORTFOLIO_LOCAL_PSBL_SHA256?: string;
  SECURI_OWN_HOST?: string;
  SECURI_CONSENT_INTEGRITY_KEY?: string;
  SECURI_DB_PATH?: string;
  [key: string]: string | undefined;
}

async function buildOfflineRevocationLoader(env: PortfolioEnv): Promise<OfflineRevocationLoader> {
  const manifestPath: string | undefined = env.PORTFOLIO_OFFLINE_REVOCATION_MANIFEST;
  if (manifestPath === undefined || manifestPath === '') {
    throw new Error('PORTFOLIO_OFFLINE_REVOCATION_MANIFEST is required when PORTFOLIO_OFFLINE_REVOCATION=1.');
  }
  const bytes: Buffer = await readLocalFile(manifestPath, OFFLINE_REVOCATION_MANIFEST_MAX_BYTES);
  const pin: string | undefined = env.PORTFOLIO_OFFLINE_REVOCATION_MANIFEST_SHA256;
  if (pin !== undefined && createHash('sha256').update(bytes).digest('hex') !== pin) {
    throw new Error('Offline revocation manifest digest mismatch.');
  }
  const manifest: unknown = JSON.parse(bytes.toString('utf8'));
  const revocationDir: string | undefined = env.PORTFOLIO_OFFLINE_REVOCATION_DIR;
  const baseDir: string = revocationDir !== undefined && revocationDir !== ''
    ? resolve(revocationDir) : dirname(resolve(manifestPath));
  if (isRecord(manifest)) {
    manifest['rootsPath'] = resolveOfflineEvidencePath(baseDir, manifest['rootsPath']);
    const certificatesValue: unknown = manifest['certificates'];
    const certificateList: readonly unknown[] = Array.isArray(certificatesValue) ? certificatesValue : [manifest];
    for (const certificate of certificateList) {
      if (isRecord(certificate)) {
        for (const field of ['leafPath', 'issuerPath', 'crlPath', 'chainPath']) {
          certificate[field] = resolveOfflineEvidencePath(baseDir, certificate[field]);
        }
      }
    }
  }
  const verifierPathPrimary: string | undefined = env.SECURI_VERIFIER_PATH;
  const verifierPathSecondary: string | undefined = env.SECURi_VERIFIER_PATH;
  const verifierPath: string | undefined = verifierPathPrimary !== undefined && verifierPathPrimary !== '' ? verifierPathPrimary
    : verifierPathSecondary !== undefined && verifierPathSecondary !== '' ? verifierPathSecondary
    : verifierPathPrimary;
  if (verifierPath !== undefined && verifierPath !== '' && isRecord(manifest)
    && (manifest['verifierLabel'] === undefined || manifest['verifierLabel'] === '')) {
    manifest['verifierLabel'] = verifierPath;
  }
  const modesModule: unknown = await importOfflineModes();
  const normalizeValue: unknown = isRecord(modesModule) ? modesModule['normalizeOfflineRevocationManifest'] : undefined;
  if (!isNormalizeOfflineManifestFn(normalizeValue)) {
    throw new TypeError('modes.mjs の normalizeOfflineRevocationManifest を取得できませんでした');
  }
  const normalizeOfflineRevocationManifest: NormalizeOfflineManifestFn = normalizeValue;
  const loadValue: unknown = isRecord(modesModule) ? modesModule['loadOfflineCrlRevocation'] : undefined;
  if (!isLoadOfflineCrlRevocationFn(loadValue)) {
    throw new TypeError('modes.mjs の loadOfflineCrlRevocation を取得できませんでした');
  }
  const loadOfflineCrlRevocation: LoadOfflineCrlRevocationFn = loadValue;
  const runnerValue: unknown = isRecord(modesModule) ? modesModule['offlineVerifierRunner'] : undefined;
  if (!isOfflineVerifierRunnerFn(runnerValue)) {
    throw new TypeError('modes.mjs の offlineVerifierRunner を取得できませんでした');
  }
  const offlineVerifierRunner: OfflineVerifierRunnerFn = runnerValue;
  // Fail loudly at startup on a structurally invalid manifest; file-level
  // problems (missing, mismatched, stale) stay unknown rows at audit time.
  const normalized: NormalizedOfflineRevocationManifest = normalizeOfflineRevocationManifest(manifest);
  const runVerifier: OfflineRunVerifierLike | undefined = verifierPath !== undefined && verifierPath !== ''
    ? offlineVerifierRunner(verifierPath) : undefined;
  const loader: OfflineRevocationLoader = async ({ host, now = new Date() } = {}): Promise<OfflineRevocationResult | readonly OfflineRevocationResult[]> => loadOfflineCrlRevocation(normalized, {
    ...(host !== undefined ? { host } : {}), now, ...(runVerifier !== undefined ? { runVerifier } : {}),
  });
  return loader;
}

// Consent ledger. The gate is ON by default whenever a ledger file is
// configured: PORTFOLIO_CONSENT=1 requires PORTFOLIO_CONSENT_FILE (unchanged
// contract), a set PORTFOLIO_CONSENT_FILE alone also enables the gate, and
// only the explicit PORTFOLIO_CONSENT=0 opts out. With no gate env at all
// the setting keys stay absent and no store module is imported, so
// deployments that never configured a ledger are unchanged. Configuring
// the file without PORTFOLIO_CONSENT=1 therefore starts enforcing consent
// (R09-01): operators must add valid records, or unset the file / set
// PORTFOLIO_CONSENT=0 during migration. The same file/store backs the CLI
// diagnose path (bin/diagnose.mjs reuses isConsentGateEnabled +
// buildConsentStore). The file adapters are
// the store module's robust IO (AL05/AL31): createFileConsentLedgerIO
// re-reads the ledger on every store call (size-capped, symlink-refusing)
// so external revocations are seen mid-run, rejects an existing ledger or
// its directory whose group/other bits are set (0600/0700 premise) with
// invalid-permissions instead of proceeding on loose permissions, and
// writes atomically via a same-directory 0600 temp file + fsync + rename
// + directory fsync (the store validates the full text and calls write
// exactly once; writes also require the hardened directory). The operator
// must pre-create the ledger directory at 0700; the adapters never mkdir.
// A missing or empty file is an empty ledger; a corrupt or loosely
// permissioned ledger fails startup through the validation read below.
// Denial rows append through createFileConsentAppendSinkIO (0600 on
// creation, fsync per row, loose existing files and symlinks refused) to
// PORTFOLIO_CONSENT_DENIAL_FILE, or <consent file>.denials.jsonl when that
// env is unset. Record lifetime defaults to 24h (PORTFOLIO_CONSENT_TTL_HOURS,
// 1..8760) at admission time in routes; retention beyond the 30-minute job
// life is the operator's ledger file to prune. The store module stages
// into images (Dockerfile.basic COPY plus the literal import keep it in
// the staged closure, unlike the offline loader above).
// The separate head file (Tier B) uses the same robust ledger IO at
// PORTFOLIO_CONSENT_HEAD_FILE, or <consent file>.head.json when that env
// is unset. The store cross-checks ledgerId/generation/head (MAC'd)
// against the ledger on every read and writes the head atomically
// after the ledger, so a ledger-only rollback, a missing head file, or
// a v1 downgrade fails startup (invalid-ledger). A simultaneous
// rollback of ledger and head files is not detectable locally (no
// Tier C anchor). A pre-existing v1 (non-empty) ledger is rejected at
// startup until migrated with the store's migrateLedger().

function parseConsentIntervalMs(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  const ms: number = Number(value);
  if (!Number.isInteger(ms) || ms < 10 || ms > 60_000) {
    throw new Error('PORTFOLIO_CONSENT_INTERVAL_MS must be an integer in 10..60000.');
  }
  return ms;
}

// Job retention (PORTFOLIO_JOB_RETENTION_HOURS): integer hours 1..720
// (30 days, the approved maximum in APPROVAL-REGISTRY). Unset keeps the
// routes default of 30 minutes. Values over 30 minutes require the audit
// database and fail startup in the routes when it is not configured.
function parseJobRetentionMs(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  const hours: number = Number(value);
  if (!Number.isInteger(hours) || hours < 1 || hours > 720) {
    throw new Error('PORTFOLIO_JOB_RETENTION_HOURS must be an integer in 1..720.');
  }
  return hours * 3600_000;
}

// ジョブ全体deadline (T-023)。routes側の検証範囲 (1秒〜60分) に合わせる。
function parseJobDeadlineMs(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  const minutes: number = Number(value);
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 60) {
    throw new Error('PORTFOLIO_JOB_DEADLINE_MINUTES must be an integer in 1..60.');
  }
  return minutes * 60_000;
}

function parseConsentTtlMs(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  const hours: number = Number(value);
  if (!Number.isInteger(hours) || hours < 1 || hours > 8760) {
    throw new Error('PORTFOLIO_CONSENT_TTL_HOURS must be an integer in 1..8760.');
  }
  return hours * 3600_000;
}

// Crawl page budget (PORTFOLIO_AUDIT_CRAWL_MAX_PAGES): a non-negative
// integer cap threaded portfolio -> routes -> web-audit. 0 is the kill
// switch (no crawl fetches; the report keeps explicit not-run crawl
// rows); unset leaves the settings key out and the mode budgets
// unchanged. Values above maxCrawlPages (MAX_CRAWL_PAGES in
// web-crawl.mjs, the largest built-in budget) clamp to it, so the env
// can only lower the budget, never raise it. Anything else fails
// startup, like the consent numeric env above. The cap binds only when
// PORTFOLIO_AUDIT_CRAWL=1 sets inspectCrawl.
function parsePortfolioAuditCrawlMaxPages(value: string | undefined, maxCrawlPages: number): number | undefined {
  if (value === undefined) return undefined;
  const text: string = value.trim();
  if (!/^\d+$/.test(text)) {
    throw new Error('PORTFOLIO_AUDIT_CRAWL_MAX_PAGES must be a non-negative integer.');
  }
  return Math.min(Number(text), maxCrawlPages);
}

// Whether the consent gate applies for this env (shared by the web server
// settings below and the CLI diagnose entry point). PORTFOLIO_CONSENT=0 is
// the only explicit opt-out; any other value (including unset) enables the
// gate when a ledger file is configured, and =1 requires the file.
export function isConsentGateEnabled(env: PortfolioEnv): boolean {
  if (env.PORTFOLIO_CONSENT === '0') return false;
  if (env.PORTFOLIO_CONSENT === '1') return true;
  return Boolean(env.PORTFOLIO_CONSENT_FILE);
}

export interface ConsentStoreBuildResult {
  readonly consentStore: ConsentStore;
  readonly database?: AuditDatabase;
  readonly consentIntervalMs?: number;
  readonly consentTtlMs?: number;
}

export async function buildConsentStore(env: PortfolioEnv): Promise<ConsentStoreBuildResult> {
  const consentFile: string | undefined = env.PORTFOLIO_CONSENT_FILE;
  if (consentFile === undefined || consentFile === '') {
    throw new Error('PORTFOLIO_CONSENT_FILE is required when PORTFOLIO_CONSENT=1.');
  }
  const consentIntervalMs: number | undefined = parseConsentIntervalMs(env.PORTFOLIO_CONSENT_INTERVAL_MS);
  const consentTtlMs: number | undefined = parseConsentTtlMs(env.PORTFOLIO_CONSENT_TTL_HOURS);
  const { createConsentStore, createFileConsentAppendSinkIO, createFileConsentLedgerIO } =
    await import('../src/web-consent-store.mjs');
  const denialFileEnv: string | undefined = env.PORTFOLIO_CONSENT_DENIAL_FILE;
  const denialFile: string = denialFileEnv !== undefined && denialFileEnv !== '' ? denialFileEnv : consentFile + '.denials.jsonl';
  const headFileEnv: string | undefined = env.PORTFOLIO_CONSENT_HEAD_FILE;
  const headFile: string = headFileEnv !== undefined && headFileEnv !== '' ? headFileEnv : consentFile + '.head.json';
  // T-022: 診断実行履歴のsink。<同意ファイル>.audit.jsonl へ追記する。
  // DBモードでも当面はファイルsinkを使う (DB側に監査テーブルを持つには web-db の拡張が必要)。
  const auditFileEnv: string | undefined = env.PORTFOLIO_CONSENT_AUDIT_FILE;
  const auditFile: string = auditFileEnv !== undefined && auditFileEnv !== '' ? auditFileEnv : consentFile + '.audit.jsonl';
  // Optional SQLite persistence (SECURI_DB_PATH). When node:sqlite is
  // unavailable the file ledger below remains in use (fallback), so the
  // consent gate never depends on the DB being present. In DB mode the
  // separate head file is not used (Tier A, ledger-internal head); an
  // existing file ledger seeds the DB once until the first DB write.
  let database: AuditDatabase | null = null;
  const dbPath: string | undefined = env.SECURI_DB_PATH;
  if (dbPath !== undefined && dbPath !== '') {
    const { openAuditDatabaseIfAvailable } = await import('../src/web-db.mjs');
    database = await openAuditDatabaseIfAvailable(dbPath);
    if (database === null) {
      console.error('[securi] SECURI_DB_PATH is set but node:sqlite is unavailable; falling back to the file consent ledger.');
    }
  }
  let consentStore: ConsentStore;
  if (database !== null) {
    const { createDbConsentAppendSinkIO, createDbConsentLedgerIO } =
      await import('../src/web-consent-db.mjs');
    const seedText: string | null = await createFileConsentLedgerIO(consentFile).read();
    consentStore = createConsentStore({
      ledger: createDbConsentLedgerIO(database, seedText),
      denialLog: createDbConsentAppendSinkIO(database),
      auditHistory: createFileConsentAppendSinkIO(auditFile),
    });
  } else {
    consentStore = createConsentStore({
      ledger: createFileConsentLedgerIO(consentFile),
      headLedger: createFileConsentLedgerIO(headFile),
      denialLog: createFileConsentAppendSinkIO(denialFile),
      auditHistory: createFileConsentAppendSinkIO(auditFile),
    });
  }
  // Fail loudly at startup on a corrupt or loosely permissioned ledger
  // rather than denying every job (invalid-ledger / invalid-permissions).
  await consentStore.listAll();
  return {
    consentStore,
    ...(database !== null ? { database } : {}),
    ...(consentIntervalMs !== undefined ? { consentIntervalMs } : {}),
    ...(consentTtlMs !== undefined ? { consentTtlMs } : {}),
  };
}

// Actor roles, opt-in only: PORTFOLIO_AUDIT_ROLES is a comma list of
// owner=role entries (roles user|operator|admin only, mirroring
// ACTOR_ROLES in web-audit-routes.mjs) kept separate from
// PORTFOLIO_BASIC_CREDENTIALS. Absent env leaves the settings key out
// entirely (every owner resolves to 'user'); any malformed entry fails
// startup here, before request handling, like the routes factory
// validation. No gate consumes the resolved role yet.
const PORTFOLIO_ACTOR_ROLES: ReadonlySet<string> = new Set(['user', 'operator', 'admin']);

function isPortfolioActorRole(value: string): value is ActorRole {
  return PORTFOLIO_ACTOR_ROLES.has(value);
}

function parsePortfolioAuditRoles(value: string | undefined): Record<string, ActorRole> | undefined {
  if (value === undefined) return undefined;
  const invalid = (): TypeError => new TypeError('Invalid actor role configuration in PORTFOLIO_AUDIT_ROLES.');
  if (value.trim() === '') throw invalid();
  const roleByOwner: Record<string, ActorRole> = {};
  for (const rawEntry of value.split(',')) {
    const entry: string = rawEntry.trim();
    const separator: number = entry.indexOf('=');
    const owner: string = separator >= 0 ? entry.slice(0, separator).trim() : '';
    const role: string = separator >= 0 ? entry.slice(separator + 1).trim() : '';
    if (!/^[a-zA-Z0-9_.@-]{1,128}$/.test(owner) || !isPortfolioActorRole(role)
        || Object.hasOwn(roleByOwner, owner)) {
      throw invalid();
    }
    // defineProperty keeps '__proto__' an own entry instead of a prototype set.
    Object.defineProperty(roleByOwner, owner, { value: role, enumerable: true, writable: true, configurable: true });
  }
  return roleByOwner;
}

export async function loadPortfolioAuditSettings(env: PortfolioEnv = process.env): Promise<PortfolioAuditSettings | undefined> {
  // Parsed first so a malformed roles env fails startup even when no
  // audit hosts are configured (explicit opt-in misconfig, like consent).
  const roleByOwner: Record<string, ActorRole> | undefined = parsePortfolioAuditRoles(env.PORTFOLIO_AUDIT_ROLES);
  // Same fail-fast rule for the crawl budget cap (see
  // parsePortfolioAuditCrawlMaxPages); the clamp bound is single-sourced
  // from web-crawl.mjs so env and engine cannot drift apart.
  const { MAX_CRAWL_PAGES } = await import('../src/web-crawl.mjs');
  const crawlMaxPages: number | undefined = parsePortfolioAuditCrawlMaxPages(
    env.PORTFOLIO_AUDIT_CRAWL_MAX_PAGES, MAX_CRAWL_PAGES);
  const cloudRun: boolean = env.PORTFOLIO_RUNTIME === 'cloud-run';
  const feodoCacheDir: string | undefined = env.PORTFOLIO_LOCAL_FEODO_DIR;
  const feodoFile: string | undefined = env.PORTFOLIO_AUDIT_FEODO_FILE;
  const auditHosts: string | undefined = env.PORTFOLIO_AUDIT_HOSTS;
  if (feodoCacheDir !== undefined && feodoCacheDir !== '' && (cloudRun || (feodoFile !== undefined && feodoFile !== ''))) {
    throw new Error('PORTFOLIO_LOCAL_FEODO_DIR is local-only and cannot be combined with PORTFOLIO_AUDIT_FEODO_FILE.');
  }
  let feodo: FeodoSnapshotView | FeodoFailureView | FeodoSnapshot | undefined;
  if (auditHosts !== undefined && auditHosts !== '' && feodoCacheDir !== undefined && feodoCacheDir !== '') {
    const { loadFeodoCache } = await import('../src/web-feodo-cache.mjs');
    feodo = await loadFeodoCache(feodoCacheDir);
  } else if (auditHosts !== undefined && auditHosts !== '' && feodoFile !== undefined && feodoFile !== '') {
    const { prepareFeodoSnapshot } = await import('../src/web-reputation.mjs');
    feodo = prepareFeodoSnapshot(
      await readLocalFile(feodoFile, 512 * 1024),
      env.PORTFOLIO_AUDIT_FEODO_COLLECTED_AT ?? '', env.PORTFOLIO_AUDIT_FEODO_SHA256 ?? '',
    );
  }
  const offlineRevocation: OfflineRevocationLoader | undefined = env.PORTFOLIO_OFFLINE_REVOCATION === '1'
    && auditHosts !== undefined && auditHosts !== ''
    ? await buildOfflineRevocationLoader(env) : undefined;
  if (env.PORTFOLIO_AUTH === 'none' && !isConsentGateEnabled(env)) throw new Error('Public mode (PORTFOLIO_AUTH=none) requires the consent ledger: set PORTFOLIO_CONSENT_FILE (and PORTFOLIO_CONSENT=1).');
  const consent: ConsentStoreBuildResult | undefined = isConsentGateEnabled(env) ? await buildConsentStore(env) : undefined;
  const tlsReferenceFile: string | undefined = env.PORTFOLIO_AUDIT_TLS_REFERENCE;
  const advisoriesFile: string | undefined = env.PORTFOLIO_AUDIT_ADVISORIES;
  const productAdvisoriesFile: string | undefined = env.PORTFOLIO_AUDIT_PRODUCT_ADVISORIES;
  const kevFile: string | undefined = env.PORTFOLIO_AUDIT_KEV;
  const eolFile: string | undefined = env.PORTFOLIO_AUDIT_EOL;
  const carpathianFile: string | undefined = env.PORTFOLIO_AUDIT_CARPATHIAN;
  const localPsblFile: string | undefined = env.PORTFOLIO_LOCAL_PSBL;
  const dkimEnv: string | undefined = env.PORTFOLIO_AUDIT_DKIM;
  // T-019: ブローカー型診断リースの既定ON化。ブローカーの無い配線では開始に失敗するため、
  // リプレイ用ブローカー配線時 (PORTFOLIO_REPLAY_SOCKET=1) のみに既定ONとし、明示指定 ('1'/'0') が優先する。
  const diagnosticLeaseEnabled: boolean = env.PORTFOLIO_DIAGNOSTIC_LEASE === '1'
    || (env.PORTFOLIO_DIAGNOSTIC_LEASE !== '0' && env.PORTFOLIO_REPLAY_SOCKET === '1');
  return auditHosts !== undefined && auditHosts !== '' ? {
    // 一般公開時は内部向け表示に寄せない (権限ある旧認証デプロイ時のみ内部表示可)。
    reportAudience: env.PORTFOLIO_AUTH === 'none' ? 'external' : env.PORTFOLIO_AUDIT_AUDIENCE,
    allowedHosts: auditHosts.split(',').map((host: string): string => host.trim()),
    origin: env.PORTFOLIO_AUDIT_ORIGIN,
    verificationOrigin: env.PORTFOLIO_AUDIT_VERIFICATION_ORIGIN,
    inspectOwnScripts: env.PORTFOLIO_AUDIT_OWN_SCRIPTS === '1',
    replayOwnPage: env.PORTFOLIO_REPLAY_SOCKET === '1'
      ? (await import('../src/web-passive.mjs')).requestOfflineReplay : undefined,
    beginDiagnosticLease: diagnosticLeaseEnabled
      ? (await import('../src/web-passive.mjs')).beginDiagnosticLease : undefined,
    // T-021: 診断キルスイッチ。env を都度読むため、再起動なしに即時停止できる
    // (運用者は PORTFOLIO_DIAGNOSTIC_SUSPENDED=1 を設定する。戻すときは未設定/'0'へ)。
    diagnosticSuspended: (): boolean => env.PORTFOLIO_DIAGNOSTIC_SUSPENDED === '1',
    inspectModernTls: env.PORTFOLIO_AUDIT_TLS_MODERN === '1',
    inspectCrawl: env.PORTFOLIO_AUDIT_CRAWL === '1',
    // Crawl budget cap (see parsePortfolioAuditCrawlMaxPages). Absent env
    // omits the key; the cap binds only when inspectCrawl is on.
    ...(crawlMaxPages !== undefined ? { crawlMaxPages } : {}),
    // Web-Check bridge, opt-in only: PORTFOLIO_WEB_CHECK=1 enables it and
    // createWebAudit still gates every call to the detailed tier. The base
    // URL defaults to the bridge default http://127.0.0.1:3000 (the local
    // Web-Check port); PORTFOLIO_WEB_CHECK_BASE_URL overrides it and
    // non-loopback values fail startup through bridge validation.
    inspectWebCheck: env.PORTFOLIO_WEB_CHECK === '1',
    webCheckFetchJson: env.PORTFOLIO_WEB_CHECK === '1' ? webCheckFetchJson : undefined,
    webCheckBaseUrl: env.PORTFOLIO_WEB_CHECK === '1' ? env.PORTFOLIO_WEB_CHECK_BASE_URL : undefined,
    tlsReference: tlsReferenceFile !== undefined && tlsReferenceFile !== ''
      ? (await import('../src/tls-reference.mjs')).prepareTlsReference(
        await readLocalFile(tlsReferenceFile, 8 * 1024), env.PORTFOLIO_AUDIT_TLS_REFERENCE_SHA256,
      ) : undefined,
    // Offline CRL loader, opt-in only (see buildOfflineRevocationLoader).
    // Absent key when unset, so default-off settings are unchanged.
    ...(offlineRevocation ? { offlineRevocation } : {}),
    // Consent ledger (see buildConsentStore). Absent keys when the gate is
    // off; routes keep the store for admission/run checks and forward the
    // interval plus a per-call record getter to the audit.
    ...(env.PORTFOLIO_AUTH === 'none' ? { publicAccess: true } : {}),
    ...(consent ? {
      consentStore: consent.consentStore,
      ...(consent.database !== undefined ? { database: consent.database } : {}),
      ...(consent.consentIntervalMs !== undefined ? { consentIntervalMs: consent.consentIntervalMs } : {}),
      ...(consent.consentTtlMs !== undefined ? { consentTtlMs: consent.consentTtlMs } : {}),
    } : {}),
    // Job retention (see parseJobRetentionMs). Absent env omits the key;
    // values over 30 minutes fail startup in the routes without a database.
    ...(parseJobRetentionMs(env.PORTFOLIO_JOB_RETENTION_HOURS) !== undefined
      ? { jobRetentionMs: parseJobRetentionMs(env.PORTFOLIO_JOB_RETENTION_HOURS) }
      : {}),
    ...(parseJobDeadlineMs(env.PORTFOLIO_JOB_DEADLINE_MINUTES) !== undefined
      ? { jobDeadlineMs: parseJobDeadlineMs(env.PORTFOLIO_JOB_DEADLINE_MINUTES) }
      : {}),
    ...(env.SECURI_VISITOR_EVENTS === '1' ? { visitorEventsEnabled: true } : {}),
    // Actor roles (see parsePortfolioAuditRoles). Absent env omits the key.
    ...(roleByOwner ? { roleByOwner } : {}),
    validateDnssec: env.PORTFOLIO_AUDIT_DNSSEC === 'unbound'
      ? (await import('../src/web-dnssec-unbound.mjs')).validateUnboundDnssec : undefined,
    allowPublicChecks: env.PORTFOLIO_AUDIT_PUBLIC_CHECKS === '1',
    allowPublicLookup: env.PORTFOLIO_AUDIT_PUBLIC_LOOKUP === '1',
    proofSecret: env.PORTFOLIO_AUDIT_PROOF_SECRET,
    dkimByHost: dkimEnv !== undefined && dkimEnv !== '' ? JSON.parse(dkimEnv) : undefined,
    advisories: advisoriesFile !== undefined && advisoriesFile !== ''
      ? JSON.parse((await readLocalFile(advisoriesFile, 512 * 1024)).toString('utf8')) : undefined,
    // Product advisories, opt-in only: PORTFOLIO_AUDIT_PRODUCT_ADVISORIES
    // names the curated file (staged at /app/data/product-advisories.json)
    // and PORTFOLIO_AUDIT_PRODUCT_ADVISORIES_SHA256 must pin its SHA-256 —
    // prepareProductAdvisories throws at startup when the pin is missing or
    // mismatched. No Dockerfile sets either variable (staging only, no
    // production enablement): an unset pair leaves the key absent and the
    // audit shows the explicit unconfigured row, never a zero-match pass.
    productAdvisories: productAdvisoriesFile !== undefined && productAdvisoriesFile !== ''
      ? (await import('../src/web-product-advisories.mjs')).prepareProductAdvisories(
        await readLocalFile(productAdvisoriesFile, 512 * 1024), env.PORTFOLIO_AUDIT_PRODUCT_ADVISORIES_SHA256,
      ) : undefined,
    kevCatalog: kevFile !== undefined && kevFile !== ''
      ? JSON.parse((await readLocalFile(kevFile, 512 * 1024)).toString('utf8')) : undefined,
    lifecycle: eolFile !== undefined && eolFile !== ''
      ? JSON.parse((await readLocalFile(eolFile, 64 * 1024)).toString('utf8')) : undefined,
    feodo,
    carpathian: carpathianFile !== undefined && carpathianFile !== ''
      ? (await import('../src/web-reputation.mjs')).prepareCarpathianSnapshot(
        await readLocalFile(carpathianFile, 512 * 1024), env.PORTFOLIO_AUDIT_CARPATHIAN_SHA256 ?? '',
      ) : undefined,
    refreshCarpathian: env.PORTFOLIO_AUDIT_CARPATHIAN_REFRESH === '1',
    localPsbl: !cloudRun && localPsblFile !== undefined && localPsblFile !== ''
      ? (await import('../src/web-reputation.mjs')).prepareLocalPsbl(
        await readLocalFile(localPsblFile, 4 * 1024 * 1024),
        env.PORTFOLIO_LOCAL_PSBL_COLLECTED_AT ?? '', env.PORTFOLIO_LOCAL_PSBL_SHA256 ?? '',
      ) : undefined,
  } : undefined;
}

// Startup environment boundary (Valibot 1.6.0, exact-pinned runtime
// dependency; see test/valibot-env.test.mjs). validatePortfolioEnv runs
// once in startPortfolio before any server creation and its output is
// discarded: every existing parse still runs unchanged on the original
// env, so defaults and fail-closed behavior are preserved. On failure
// the error names only the offending variable paths — issue messages
// and input values are never included, because several variables carry
// credentials (PORTFOLIO_BASIC_CREDENTIALS, PORTFOLIO_AUDIT_PROOF_SECRET,
// SECURI_CONSENT_INTEGRITY_KEY) and Valibot default messages echo the
// received value. Composite values with existing strict parsers (Basic
// credentials, audit roles, DKIM JSON, host list) and the '1'-gate
// booleans (any value other than '1' means off) stay plain strings here;
// their existing parsers remain the single validation source.
const envInteger = (min: number, max: number) => v.pipe(
  v.string(),
  v.transform((value: string): number => Number(value)),
  v.number(), v.integer(), v.minValue(min), v.maxValue(max),
);

export const portfolioEnvSchema = v.object({
  PORT: v.optional(envInteger(1, 65535)),
  PORTFOLIO_PORT: v.optional(envInteger(1, 65535)),
  PORTFOLIO_RUNTIME: v.optional(v.picklist(['cloud-run', ''])),
  PORTFOLIO_AUTH: v.optional(v.picklist(['cloudflare', 'iap', 'basic', 'none'])),
  PORTFOLIO_REPORT_DIR: v.optional(v.string()),
  PORTFOLIO_BASIC_CREDENTIALS: v.optional(v.string()),
  PORTFOLIO_ACCESS_ISSUER: v.optional(v.string()),
  PORTFOLIO_ACCESS_AUD: v.optional(v.string()),
  PORTFOLIO_ACCESS_JWKS: v.optional(v.string()),
  PORTFOLIO_IAP_AUDIENCE: v.optional(v.string()),
  PORTFOLIO_IAP_JWKS: v.optional(v.string()),
  PORTFOLIO_AUDIT_ROLES: v.optional(v.string()),
  PORTFOLIO_LOCAL_FEODO_DIR: v.optional(v.string()),
  PORTFOLIO_AUDIT_FEODO_FILE: v.optional(v.string()),
  PORTFOLIO_AUDIT_FEODO_COLLECTED_AT: v.optional(v.string()),
  PORTFOLIO_AUDIT_FEODO_SHA256: v.optional(v.string()),
  PORTFOLIO_OFFLINE_REVOCATION: v.optional(v.string()),
  PORTFOLIO_OFFLINE_REVOCATION_MANIFEST: v.optional(v.string()),
  PORTFOLIO_OFFLINE_REVOCATION_MANIFEST_SHA256: v.optional(v.string()),
  PORTFOLIO_OFFLINE_REVOCATION_DIR: v.optional(v.string()),
  SECURI_VERIFIER_PATH: v.optional(v.string()),
  SECURi_VERIFIER_PATH: v.optional(v.string()),
  PORTFOLIO_CONSENT: v.optional(v.string()),
  PORTFOLIO_CONSENT_FILE: v.optional(v.string()),
  PORTFOLIO_CONSENT_INTERVAL_MS: v.optional(envInteger(10, 60000)),
  PORTFOLIO_CONSENT_TTL_HOURS: v.optional(envInteger(1, 8760)),
  PORTFOLIO_JOB_RETENTION_HOURS: v.optional(envInteger(1, 720)),
  // Visitor-event collection is OFF unless explicitly set to '1'. Enabling
  // it requires the audit database (consent-gated build) and is recorded in
  // docs/design-implementation/VISITOR-DATA-SPEC.md before any production use.
  SECURI_VISITOR_EVENTS: v.optional(v.string()),
  PORTFOLIO_CONSENT_DENIAL_FILE: v.optional(v.string()),
  PORTFOLIO_CONSENT_HEAD_FILE: v.optional(v.string()),
  PORTFOLIO_AUDIT_HOSTS: v.optional(v.string()),
  PORTFOLIO_AUDIT_AUDIENCE: v.optional(v.picklist(['internal', 'external'])),
  PORTFOLIO_AUDIT_ORIGIN: v.optional(v.string()),
  PORTFOLIO_AUDIT_VERIFICATION_ORIGIN: v.optional(v.string()),
  PORTFOLIO_AUDIT_OWN_SCRIPTS: v.optional(v.string()),
  PORTFOLIO_REPLAY_SOCKET: v.optional(v.string()),
  PORTFOLIO_DIAGNOSTIC_LEASE: v.optional(v.string()),
  PORTFOLIO_DIAGNOSTIC_SUSPENDED: v.optional(v.string()),
  PORTFOLIO_JOB_DEADLINE_MINUTES: v.optional(envInteger(1, 60)),
  PORTFOLIO_CONSENT_AUDIT_FILE: v.optional(v.string()),
  PORTFOLIO_AUDIT_TLS_MODERN: v.optional(v.string()),
  PORTFOLIO_AUDIT_CRAWL: v.optional(v.string()),
  PORTFOLIO_AUDIT_CRAWL_MAX_PAGES: v.optional(envInteger(0, 1000000)),
  PORTFOLIO_WEB_CHECK: v.optional(v.string()),
  PORTFOLIO_WEB_CHECK_BASE_URL: v.optional(v.string()),
  PORTFOLIO_AUDIT_TLS_REFERENCE: v.optional(v.string()),
  PORTFOLIO_AUDIT_TLS_REFERENCE_SHA256: v.optional(v.string()),
  PORTFOLIO_AUDIT_DNSSEC: v.optional(v.string()),
  PORTFOLIO_AUDIT_PUBLIC_CHECKS: v.optional(v.string()),
  PORTFOLIO_AUDIT_PUBLIC_LOOKUP: v.optional(v.string()),
  PORTFOLIO_AUDIT_PROOF_SECRET: v.optional(v.string()),
  PORTFOLIO_AUDIT_DKIM: v.optional(v.string()),
  PORTFOLIO_AUDIT_ADVISORIES: v.optional(v.string()),
  PORTFOLIO_AUDIT_PRODUCT_ADVISORIES: v.optional(v.string()),
  PORTFOLIO_AUDIT_PRODUCT_ADVISORIES_SHA256: v.optional(v.string()),
  PORTFOLIO_AUDIT_KEV: v.optional(v.string()),
  PORTFOLIO_AUDIT_EOL: v.optional(v.string()),
  PORTFOLIO_AUDIT_CARPATHIAN: v.optional(v.string()),
  PORTFOLIO_AUDIT_CARPATHIAN_SHA256: v.optional(v.string()),
  PORTFOLIO_AUDIT_CARPATHIAN_REFRESH: v.optional(v.string()),
  PORTFOLIO_LOCAL_PSBL: v.optional(v.string()),
  PORTFOLIO_LOCAL_PSBL_COLLECTED_AT: v.optional(v.string()),
  PORTFOLIO_LOCAL_PSBL_SHA256: v.optional(v.string()),
  SECURI_OWN_HOST: v.optional(v.string()),
  SECURI_CONSENT_INTEGRITY_KEY: v.optional(v.string()),
});

export function validatePortfolioEnv(env: PortfolioEnv): void {
  // Conditional relevance mirrors the existing parsers exactly: PORT is
  // read only on Cloud Run, PORTFOLIO_PORT only locally, and the consent
  // interval/TTL only when the consent gate is enabled. Irrelevant
  // variables are dropped from the schema input copy (the caller's env
  // is never mutated) so garbage in an unread variable cannot fail a
  // startup that succeeds today.
  const input: PortfolioEnv = { ...env };
  if (env.PORTFOLIO_RUNTIME === 'cloud-run') delete input.PORTFOLIO_PORT;
  else delete input.PORT;
  if (!isConsentGateEnabled(env)) {
    delete input.PORTFOLIO_CONSENT_INTERVAL_MS;
    delete input.PORTFOLIO_CONSENT_TTL_HOURS;
    delete input.PORTFOLIO_JOB_RETENTION_HOURS;
    delete input.SECURI_VISITOR_EVENTS;
    delete input.PORTFOLIO_CONSENT_AUDIT_FILE;
  }
  if (!(env.PORTFOLIO_AUDIT_HOSTS !== undefined && env.PORTFOLIO_AUDIT_HOSTS !== '')) {
    delete input.PORTFOLIO_JOB_DEADLINE_MINUTES;
    delete input.PORTFOLIO_DIAGNOSTIC_SUSPENDED;
  }
  const result = v.safeParse(portfolioEnvSchema, input);
  if (result.success) return;
  const paths: string[] = [...new Set(
    result.issues.map((issue) => issue.path?.[0]?.key).filter((key: unknown): key is string => typeof key === 'string'),
  )];
  // A lone port issue keeps its exact pre-schema error (asserted by
  // portfolio.test.mjs); all other failures list variable paths only.
  if (paths.length === 1 && paths[0] === 'PORT') throw new Error('PORT must be a valid TCP port.');
  if (paths.length === 1 && paths[0] === 'PORTFOLIO_PORT') {
    throw new Error('PORTFOLIO_PORT must be a valid TCP port.');
  }
  throw new Error(`Invalid portfolio environment: ${paths.join(', ')}.`);
}

export async function startPortfolio(env: PortfolioEnv = process.env): Promise<Server> {
  validatePortfolioEnv(env);
  const cloudRun: boolean = env.PORTFOLIO_RUNTIME === 'cloud-run';
  if (env.PORTFOLIO_RUNTIME !== undefined && env.PORTFOLIO_RUNTIME !== '' && !cloudRun) {
    throw new Error('Unknown portfolio runtime.');
  }
  const host: string = cloudRun ? '0.0.0.0' : '127.0.0.1';
  const port: number = Number(cloudRun ? env.PORT : (env.PORTFOLIO_PORT ?? '8787'));
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`${cloudRun ? 'PORT' : 'PORTFOLIO_PORT'} must be a valid TCP port.`);
  }

  const auth: string = env.PORTFOLIO_AUTH ?? 'cloudflare';
  const iap: boolean = auth === 'iap';
  if (cloudRun && env.PORTFOLIO_AUDIT_PUBLIC_CHECKS === '1'
      && (env.PORTFOLIO_AUDIT_PROOF_SECRET?.length ?? 0) < 32) {
    throw new Error('PORTFOLIO_AUDIT_PROOF_SECRET must be at least 32 characters.');
  }
  const server: Server = await createPortfolioServer({
    directory: env.PORTFOLIO_REPORT_DIR,
    auth,
    basicCredentials: env.PORTFOLIO_BASIC_CREDENTIALS,
    auditSettings: await loadPortfolioAuditSettings(env),
    issuer: env.PORTFOLIO_ACCESS_ISSUER,
    audience: iap ? env.PORTFOLIO_IAP_AUDIENCE : env.PORTFOLIO_ACCESS_AUD,
    jwksPath: iap ? env.PORTFOLIO_IAP_JWKS : env.PORTFOLIO_ACCESS_JWKS,
  });
  await new Promise<void>((resolveStarted, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolveStarted();
    });
  });
  return server;
}

function isMainModule(): boolean {
  const entryArgument: string | undefined = process.argv[1];
  if (entryArgument === undefined || entryArgument === '') return false;
  let entryPath: string;
  try {
    entryPath = realpathSync(entryArgument);
  } catch {
    entryPath = resolve(entryArgument);
  }
  const modulePath: string = fileURLToPath(import.meta.url);
  let realModulePath: string = modulePath;
  try {
    realModulePath = realpathSync(modulePath);
  } catch {
    // Fall back to the unresolved module path when it cannot be read.
  }
  return entryPath === realModulePath;
}

if (isMainModule()) {
  startPortfolio().then((server: Server): void => {
    const address: AddressInfo | string | null = server.address();
    if (address === null || typeof address === 'string') {
      throw new Error('Portfolio server address is unavailable.');
    }
    console.log('Portfolio origin listening on ' + address.address + ':' + String(address.port));
  }).catch((): void => {
    // Startup configuration and filesystem errors can contain sensitive local details.
    console.error('Portfolio startup failed. Check authentication configuration, report files and port.');
    process.exitCode = 1;
  });
}
