import { getOwnHost, getOwnWwwHost } from './own-host.mjs';
// 実行範囲をコードで強制する。方針は README.md の §2 を参照。
// 自社（読み取りのみ）と検証環境（loopback、能動的診断可）だけを扱い、第三者は拒否する。
// 1 回の実行で対象は 1 つ。リストや一括の入力は受け付けない。
import type { AuditMode } from './web-types.mts';

// Lazy: resolves (and fails closed) only when a caller actually classifies
// a target, never at import time.
export function getOwnHosts(): readonly string[] {
  return Object.freeze([getOwnHost(), getOwnWwwHost()]);
}
export const LOOPBACK_HOSTS: readonly string[] = Object.freeze(['127.0.0.1', 'localhost']);
// 能動的診断（detail）の対象は、検証環境の 1 つの待ち受けだけ（Juice Shop の既定。README §2）。
// classifyTarget は loopback を広く lab と分類する（probe の単体試験が一時ポートを使うため）。
// そのため能動的診断の可否は、assertModeAllowed で scheme・ホスト・ポートの完全一致に絞る。
const LAB_TARGET: { readonly protocol: string; readonly host: string; readonly port: string } =
  Object.freeze({ protocol: 'http:', host: '127.0.0.1', port: '3000' });
export const LAB_ORIGIN = `${LAB_TARGET.protocol}//${LAB_TARGET.host}:${LAB_TARGET.port}`;

// 見込み先向けの文章と、内部用の報告書で使ってはいけない語（REPORT_DESIGN.md §6）。
export const BANNED_PHRASES: readonly string[] = Object.freeze([
  '脆弱性がある',
  '危険',
  '攻撃されやすい',
  '法令に適合',
  '安全を保証',
  // 不安をあおる言い回し（A6 の指摘。見込み先向けの文章で使わない）。
  '放置すると',
]);

/** classifyTarget の分類結果の種別。 */
export type TargetKind = 'own' | 'lab' | 'refused';

/** 自社ドメイン（読み取りのみ）。protocol は 'http:' または 'https:'、port は既定ポート。 */
export interface OwnTarget {
  readonly kind: 'own';
  readonly host: string;
  readonly protocol: string;
  readonly port: string;
  readonly reason: string;
}

/** 検証環境（loopback）。ポートは分類では限定しない（assertModeAllowed で絞る）。 */
export interface LabTarget {
  readonly kind: 'lab';
  readonly host: string;
  readonly protocol: string;
  readonly port: string;
  readonly reason: string;
}

/**
 * 拒否された対象。URL として解釈できない／http・https 以外／認証情報付きの
 * 早期拒否では、base（host・protocol・port）を組み立てる前に返すため
 * protocol と port は持たない（実行時形状をそのまま型に表す）。
 */
export interface RefusedTarget {
  readonly kind: 'refused';
  readonly host: string;
  readonly protocol?: string;
  readonly port?: string;
  readonly reason: string;
}

/** classifyTarget の判別共用体。kind で own／lab／refused を判別する。 */
export type ClassifiedTarget = OwnTarget | LabTarget | RefusedTarget;

/**
 * CLI 診断のモード（policy.mjs／modes.mjs／bin/diagnose.mjs の従来表記）。
 * web-types.mts の AuditMode とは別体系のため、下の写像で対応を明示する。
 */
export type PolicyMode = 'simple' | 'tls' | 'detail';

/**
 * AuditMode（web-types.mts）から PolicyMode への対応表（型レベル）。
 * - simple は両体系で共通: 'simple' → 'simple'（own のみ）。
 * - AuditMode の 'detailed' は PolicyMode の 'detail' に対応する
 *   （呼び出し側で 'detailed' → 'detail' と変換してから渡すこと。
 *   assertModeAllowed の実行時 switch は従来表記のままなので、
 *   'detailed' を直接渡すと従来どおり「未知のモードです」で拒否される）。
 * - 'public'／'public-simple'／'public-detailed'／'verified' には
 *   PolicyMode の対応物がない（never）。本モジュールは CLI の own／lab
 *   範囲強制であり、web-audit の合意対象の認可は別途行われる。
 * - 逆に PolicyMode の 'tls' には AuditMode の対応物がない（CLI 専用表記）。
 */
export interface AuditModeToPolicyModeMap {
  readonly simple: 'simple';
  readonly detailed: 'detail';
  readonly public: never;
  readonly 'public-simple': never;
  readonly 'public-detailed': never;
  readonly verified: never;
}

/** AuditMode 値ごとの PolicyMode（対応物が無ければ never）。 */
export type PolicyModeForAuditMode<M extends AuditMode> = AuditModeToPolicyModeMap[M];

// 等級の記号（単独の英字 S・A・B・C・D）と、点数・CVSS・KEV の言及。
// 英数字に挟まれた文字（B2B の B など）は等級とみなさない（R3-19）。
const GRADE_TOKEN = /(?<![A-Za-z0-9])[SABCD](?![A-Za-z0-9])/;
// 大小文字を区別しない（CvSs・kev など。R3-20）。
const NUMERIC_SCORE = /cvss|\d+(?:\.\d+)?\s*点/i;
const KEV_MENTION = /\bkev\b|known\s+exploited/i;
// 書式制御文字（ソフトハイフン、方向制御など。照合の回避に使われうる。R3-21）。
const FORMAT_CONTROL = /[­‎‏‪-‮⁦-⁩]/g;
// 検査の回避（空白やゼロ幅文字の挿入）を防ぐため、語の照合は、これらを取り除いた文字列でも行う。
const INVISIBLE = /[\s​-‍⁠﻿]/g;

// 表示・例外に出す URL から、認証情報を取り除く。解釈できない入力は内容を出さない。
export function redactUrl(input: string): string {
  try {
    const url = new URL(input);
    url.username = '';
    url.password = '';
    url.search = '';
    url.hash = '';
    return url.href;
  } catch {
    return '（URL として解釈できない入力）';
  }
}

// 対象の URL を分類する。kind は own（自社）、lab（検証環境）、refused（拒否）のいずれか。
export function classifyTarget(input: string): ClassifiedTarget {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return { kind: 'refused', host: '', reason: 'URL として解釈できません' };
  }
  const host = url.hostname.toLowerCase();
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { kind: 'refused', host, reason: 'http と https 以外は扱いません' };
  }
  // 認証情報を含む URL は、ホストが正しくても扱わない（値は結果に残さない）。
  if (url.username !== '' || url.password !== '') {
    return { kind: 'refused', host, reason: '認証情報を含む URL は扱いません' };
  }
  const base: { readonly host: string; readonly protocol: string; readonly port: string } =
    { host, protocol: url.protocol, port: url.port || (url.protocol === 'https:' ? '443' : '80') };
  if (getOwnHosts().includes(host)) {
    // WHATWG の URL は既定のポートを空にする。空でなければ、別の待ち受け先なので拒否する。
    if (url.port !== '') {
      return { ...base, kind: 'refused', reason: '自社は既定のポート（http:80、https:443）だけを扱います' };
    }
    return { ...base, kind: 'own', reason: '自社（読み取りのみ）' };
  }
  if (LOOPBACK_HOSTS.includes(host)) {
    // 安全の境界はホストが 127.0.0.1（または localhost）に限ること。ポートは限定しない。
    return { ...base, kind: 'lab', reason: '検証環境（loopback）' };
  }
  return {
    ...base,
    kind: 'refused',
    reason: '許可されていないドメインです（同意記録と人の承認が必要）',
  };
}

// モードごとに、対象の種別が許可されるかを確かめる。許可されなければ例外を投げる。
// mode は PolicyMode（simple／tls／detail）が正式な表記。AuditMode との対応は
// AuditModeToPolicyModeMap を参照。実行時の拒否（未知のモードを含む）は従来どおり。
export function assertModeAllowed(
  mode: PolicyMode | AuditMode | (string & {}),
  target: ClassifiedTarget,
): void {
  if (target.kind === 'refused') {
    throw new Error(`対象を拒否しました: ${target.reason}`);
  }
  switch (mode) {
    case 'simple':
    case 'tls':
      if (target.kind !== 'own') {
        throw new Error(`モード ${mode} は自社ドメインだけ許可します`);
      }
      return;
    case 'detail':
      if (target.kind !== 'lab') {
        throw new Error(
          '能動的な診断は検証環境（loopback）だけで実行します。自社の本番への能動的診断は別途承認が必要です。',
        );
      }
      if (target.protocol !== LAB_TARGET.protocol || target.host !== LAB_TARGET.host || target.port !== LAB_TARGET.port) {
        throw new Error(`能動的な診断の対象は検証環境 ${LAB_ORIGIN}/ だけです（localhost の名前や別のポートは扱いません）。`);
      }
      return;
    case 'detailed':
    case 'public':
    case 'public-simple':
    case 'public-detailed':
    case 'verified':
      throw new Error(`未知のモードです: ${mode}`);
    default:
      throw new Error(`未知のモードです: ${mode}`);
  }
}

// 見込み向けの文章を検査し、問題の一覧を返す（空配列なら問題なし）。
// 全角・半角の違いと、空白・ゼロ幅文字の挿入による回避を防ぐため、正規化した文字列と、
// 空白類を取り除いた文字列の両方で検査する。
export function lintProspectText(text: string): string[] {
  const normalized = text.normalize('NFKC');
  const squeezed = normalized.replace(INVISIBLE, '').replace(FORMAT_CONTROL, '');
  const issues = new Set<string>();
  for (const candidate of [normalized, squeezed]) {
    for (const phrase of BANNED_PHRASES) {
      if (candidate.includes(phrase)) issues.add(`禁止語: ${phrase}`);
    }
    if (NUMERIC_SCORE.test(candidate)) issues.add('点数または CVSS の数値');
    if (GRADE_TOKEN.test(candidate)) issues.add('等級の記号（S〜D）');
    if (KEV_MENTION.test(candidate)) issues.add('KEV への言及');
  }
  return [...issues];
}
