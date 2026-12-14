// Web-Check ブリッジの Finding を監査の検査行（WebCheck）へ寄せる変換。
// 変換規則はここだけに置く（SECURITY スキーマ側の改名が来ても直すのはこのファイル）。
// - confidence が未確認なら status は unconfirmed、明らかな不在を含む成功観測は observed
// - id は web-check-<handler> に名前空間化し、原生の検査行と衝突させない
// - 全行 scoreable: false（原生の採点を汚さない参考行）
// 実行時 import は .mjs、型だけは .mts 側から取る（web-check-bridge.mts と同じ約束）。

import { CONFIDENCE, SEVERITIES } from './normalize/common.mjs';
import { isAllowedWebCheckHandler } from './web-check-bridge.mjs';
import type { WebCheckHandler } from './web-check-bridge.mjs';
import { isRecord } from './web-types.mjs';
import type { Confidence, Finding, FindingSeverity, WebCheck } from './web-types.mjs';

/** 監査の採点分野（web-score の GROUPS）への寄せ。ブリッジ側 category は採点分野ではない。 */
export const WEB_CHECK_HANDLER_CATEGORIES: Readonly<Record<WebCheckHandler, string>> = Object.freeze({
  dns: 'dns',
  'caa-records': 'dns',
  'mail-config': 'mail',
  hsts: 'headers',
  headers: 'headers',
  'http-security': 'headers',
  redirects: 'https',
  'mixed-content': 'mixed',
  ssl: 'tls',
  'robots-txt': 'other',
  'security-txt': 'other',
  sitemap: 'other',
  'breaches-local-filter': 'other',
});

/** 表示名。原生の検査行と見分けられるよう Web-Check を冠する。 */
export const WEB_CHECK_HANDLER_TITLES: Readonly<Record<WebCheckHandler, string>> = Object.freeze({
  dns: 'Web-Check: DNS レコード',
  'caa-records': 'Web-Check: CAA レコード',
  'mail-config': 'Web-Check: メール設定（SPF・DMARC）',
  hsts: 'Web-Check: HSTS',
  headers: 'Web-Check: 応答ヘッダー',
  'http-security': 'Web-Check: HTTP セキュリティヘッダー',
  redirects: 'Web-Check: リダイレクト',
  'mixed-content': 'Web-Check: 混在コンテンツ',
  ssl: 'Web-Check: TLS 証明書',
  'robots-txt': 'Web-Check: robots.txt',
  'security-txt': 'Web-Check: security.txt',
  sitemap: 'Web-Check: サイトマップ',
  'breaches-local-filter': 'Web-Check: 漏えい歴（ドメイン絞り込み）',
});

const UNCONFIRMED_REMEDIATION =
  'Re-run the local Web-Check check or verify manually; do not treat as pass.';
const CONFIDENCE_LABELS: ReadonlySet<string> = new Set(Object.values(CONFIDENCE));
const SEVERITY_LABELS: ReadonlySet<string> = new Set(SEVERITIES);

function isConfidenceLabel(value: string): value is Confidence {
  return CONFIDENCE_LABELS.has(value);
}

function isFindingSeverityLabel(value: string): value is FindingSeverity {
  return SEVERITY_LABELS.has(value);
}

function isFindingArray(value: unknown): value is readonly Finding[] {
  return Array.isArray(value);
}

export interface WebCheckAdapterOptions {
  /** 要求したハンドラ一覧。復元したハンドラがここに無ければ変換しない（位置ずれを検出する）。 */
  readonly handlers?: readonly string[];
  /** 実行時モードの刻印。省略時は Finding.mode をそのまま使う。 */
  readonly mode?: string | undefined;
}

/** 変換後の検査行。確度と深刻度は webCheck* 欄に残し、status へは寄せない。 */
export interface WebCheckAdapterRow extends WebCheck {
  readonly id: string;
  readonly category: string;
  readonly status: 'observed' | 'unconfirmed';
  readonly title: string;
  readonly evidence: string;
  readonly recommendation: string;
  readonly scoreable: false;
  readonly source: string;
  readonly mode: string;
  readonly webCheckHandler: WebCheckHandler;
  readonly webCheckConfidence: Confidence;
  readonly webCheckSeverity: FindingSeverity;
  readonly webCheckTitle: string;
}

function stringField(record: Record<string, unknown>, key: string): string {
  const value = record[key];
  if (typeof value !== 'string') {
    throw new TypeError(`Malformed Web-Check finding: ${key} must be a string`);
  }
  return value;
}

function resolveModeOption(options: WebCheckAdapterOptions): string | undefined {
  if (options.mode === undefined) return undefined;
  if (typeof options.mode !== 'string') {
    throw new TypeError('Web-Check adapter mode must be a string');
  }
  return options.mode;
}

function resolveRequestedHandlers(options: WebCheckAdapterOptions): ReadonlySet<string> | null {
  if (options.handlers === undefined) return null;
  if (!Array.isArray(options.handlers)) {
    throw new TypeError('Web-Check adapter handlers must be an array');
  }
  for (const handler of options.handlers) {
    if (!isAllowedWebCheckHandler(handler)) {
      throw new TypeError(`Web-Check handler not allowed: ${String(handler)}`);
    }
  }
  return new Set(options.handlers);
}

/**
 * Finding の dedupe_key（web-check:<handler>:observed|unverified）からハンドラを戻す。
 * 形が違う・許可外ハンドラを含む行は TypeError（数え間違いを黙って流さない）。
 */
export function webCheckHandlerFromFinding(finding: Finding): WebCheckHandler {
  if (!isRecord(finding)) {
    throw new TypeError('Malformed Web-Check finding: expected an object');
  }
  const key = stringField(finding, 'dedupe_key');
  const parts = key.split(':');
  const handler = parts[1];
  if (
    parts.length !== 3
    || parts[0] !== 'web-check'
    || handler === undefined
    || !isAllowedWebCheckHandler(handler)
    || (parts[2] !== 'observed' && parts[2] !== 'unverified')
  ) {
    throw new TypeError(`Cannot recover Web-Check handler from dedupe_key: ${key}`);
  }
  return handler;
}

/** Finding 1 件を検査行 1 件へ寄せる。入力（凍結オブジェクト）は変えない。 */
export function adaptWebCheckFinding(
  finding: Finding,
  options: WebCheckAdapterOptions = {},
): WebCheckAdapterRow {
  if (!isRecord(finding)) {
    throw new TypeError('Malformed Web-Check finding: expected an object');
  }
  const handler = webCheckHandlerFromFinding(finding);
  const requested = resolveRequestedHandlers(options);
  if (requested !== null && !requested.has(handler)) {
    throw new TypeError(`Web-Check handler mismatch: ${handler} is not in the requested handlers`);
  }
  const confidence = stringField(finding, 'confidence');
  if (!isConfidenceLabel(confidence)) {
    throw new TypeError(`Malformed Web-Check finding: unknown confidence ${confidence}`);
  }
  const severity = stringField(finding, 'severity');
  if (!isFindingSeverityLabel(severity)) {
    throw new TypeError(`Malformed Web-Check finding: unknown severity ${severity}`);
  }
  const row: WebCheckAdapterRow = {
    id: `web-check-${handler}`,
    category: WEB_CHECK_HANDLER_CATEGORIES[handler],
    status: confidence === CONFIDENCE.unverified ? 'unconfirmed' : 'observed',
    title: WEB_CHECK_HANDLER_TITLES[handler],
    evidence: stringField(finding, 'evidence'),
    recommendation: stringField(finding, 'remediation'),
    scoreable: false,
    source: stringField(finding, 'source'),
    mode: resolveModeOption(options) ?? stringField(finding, 'mode'),
    webCheckHandler: handler,
    webCheckConfidence: confidence,
    webCheckSeverity: severity,
    webCheckTitle: stringField(finding, 'title'),
  };
  return Object.freeze(row);
}

/** Finding 一覧を検査行一覧へ寄せる。同じハンドラの重複は TypeError。 */
export function adaptWebCheckFindings(
  findings: readonly Finding[],
  options: WebCheckAdapterOptions = {},
): WebCheckAdapterRow[] {
  if (!isFindingArray(findings)) {
    throw new TypeError('Web-Check findings must be an array');
  }
  // 要求ハンドラの検証は最初にまとめて行う（1 件も変換せずに落とす）。
  resolveRequestedHandlers(options);
  resolveModeOption(options);
  const rows: WebCheckAdapterRow[] = [];
  const seen = new Set<WebCheckHandler>();
  for (const finding of findings) {
    const row = adaptWebCheckFinding(finding, options);
    if (seen.has(row.webCheckHandler)) {
      throw new TypeError(`Duplicate Web-Check handler in findings: ${row.webCheckHandler}`);
    }
    seen.add(row.webCheckHandler);
    rows.push(row);
  }
  return rows;
}

/**
 * 段階自体が失敗したときの合成行。ハンドラごとに未確認行を作り、分母を縮めない。
 * reason は evidence に `not confirmed: <reason>` の形で残す。
 */
export function unconfirmedWebCheckChecks(
  handlers: readonly string[],
  reason: string,
  options: { readonly mode?: string | undefined; readonly source?: string } = {},
): WebCheckAdapterRow[] {
  if (!Array.isArray(handlers)) {
    throw new TypeError('Web-Check handlers must be an array');
  }
  const resolved: WebCheckHandler[] = [];
  for (const handler of handlers) {
    if (!isAllowedWebCheckHandler(handler)) {
      throw new TypeError(`Web-Check handler not allowed: ${String(handler)}`);
    }
    if (!resolved.includes(handler)) resolved.push(handler);
  }
  if (options.mode !== undefined && typeof options.mode !== 'string') {
    throw new TypeError('Web-Check adapter mode must be a string');
  }
  if (options.source !== undefined && typeof options.source !== 'string') {
    throw new TypeError('Web-Check adapter source must be a string');
  }
  const text = typeof reason === 'string' && reason !== '' ? reason : 'Web-Check stage failed';
  return resolved.map((handler): WebCheckAdapterRow => Object.freeze({
    id: `web-check-${handler}`,
    category: WEB_CHECK_HANDLER_CATEGORIES[handler],
    status: 'unconfirmed',
    title: WEB_CHECK_HANDLER_TITLES[handler],
    evidence: `not confirmed: ${text}`,
    recommendation: UNCONFIRMED_REMEDIATION,
    scoreable: false,
    source: options.source ?? 'web-check 2.4.7 local (unavailable)',
    mode: options.mode ?? '',
    webCheckHandler: handler,
    webCheckConfidence: CONFIDENCE.unverified,
    webCheckSeverity: 'info',
    webCheckTitle: `Web-Check ${handler} check not confirmed`,
  }));
}
