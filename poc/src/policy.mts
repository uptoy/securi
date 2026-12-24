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

// 報告書の免責文の正本（T-045: render / web-score へ複製せず、この定数を共有する）。
export const REPORT_DISCLAIMER: string = '今回確認した範囲の設定評価であり、安全性を保証するものではありません。';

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
// 技術用語の単独英字（DNS の A レコード等）を誤検知しないよう、
// 等級の文脈（前後の「等級・評価・ランク・判定」等）がある場合に限る（T-044是正）。
const GRADE_TOKEN = /(?:総合評価|総合|評価|等級|ランク|判定)[^\n。]{0,20}?(?<![A-Za-z0-9])[SABCD](?![A-Za-z0-9])(?=\s*[)）]?\s*(?:と|です|でした|まで|ランク|判定|等級|級|でし|。|、))|(?<![A-Za-z0-9])[SABCD](?![A-Za-z0-9])(?=\s*[)）]?\s*(?:です|でした|まで|ランク|判定|等級|級|でし|。|、))|(?<=[はが：:぀-ヿ一-鿿])\s*[SABCD](?![A-Za-z0-9])\s*$/;
// 大小文字を区別しない（CvSs・kev など。R3-20）。
const NUMERIC_SCORE = /cvss|\d+(?:\.\d+)?\s*点/i;
const KEV_MENTION = /\bkev\b|known\s+exploited/i;
// 書式制御文字（ソフトハイフン、方向制御など。照合の回避に使われうる。R3-21）。
const FORMAT_CONTROL = /[­‎‏‪-‮⁦-⁩]/g;
// 検査の回避（空白やゼロ幅文字の挿入）を防ぐため、語の照合は、これらを取り除いた文字列でも行う。
const INVISIBLE = /[\s​-‍⁠﻿]/g;

// 語幹パターン（T-043）。完全一致の言い換え（「完全に安全です」「脆弱です」等）を捕らえる。
// 技術的な用語そのもの（「危険な旧式 API の候補」等）を誤検知しないよう、断定の形に絞る。
const DESCRIPTIVE_STEMS: readonly (readonly [RegExp, string])[] = Object.freeze([
  [/脆弱性がある|脆弱です|脆弱な|脆弱化/, '禁止語（語幹）: 脆弱'],
  [/危険です|危険な(?:状態|設定|サイト|ページ|環境|状況)|危ない/, '禁止語（語幹）: 危険'],
  [/攻撃されやすい/, '禁止語: 攻撃されやすい'],
  [/放置す(れば|ると)/, '禁止語（語幹）: 放置すると'],
  [/法令に(?:適合|準拠)|法令を遵守/, '禁止語（語幹）: 法令への適合'],
  [/リスクが高/, '禁止語（語幹）: リスクが高'],
] as const);
// 断定・保証の言い換え形（T-043）。安全と保証の近接、完全・絶対の安全、問題なしの断定。
const ABSOLUTE_SAFETY = /完全(?:に)?安全|絶対(?:に)?安全/;
const SAFETY_GUARANTEE = /安全.{0,12}保証|保証.{0,12}安全/;
const PROBLEM_FREE = /問題ありません|問題がありません|問題なしです|問題はないです|問題ないです/;
// 点数の言い換え形（「スコアは85です」「評価は85/100です」）。数値そのものは点数文脈が要る。
const SCORE_PHRASE = /(?:スコア|評価|得点|点数|総合点|評点)\s*(?:は|が|：|:|=)?\s*\d+(?:\.\d+)?|\d+(?:\.\d+)?\s*\/\s*100/;
// 否定の文（「〜ではありません」「断定できません」等）は、断定の禁止語を誤検知しない。
// 文境界で判定するため、別文の断定は否定文に紛れても検出される。
const NEGATED_SENTENCE = /ではありません|ではありませ|断定でき|断言でき|判定できませ|判定していませ|判定しません|確認できませ|確認していませ|保証しませ|保証するものでは|とは限りません|言えませ|特定できませ|未確認/;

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

// 検査用に正規化した文字列の組を返す（NFKC 済み／空白・ゼロ幅・書式制御を除いた形）。
// 営業向け追加語の検査（sales.mts）もこの正規化で見るため、ゼロ幅文字の挿入では回避できない（T-043）。
export function prospectTextCandidates(text: string): readonly string[] {
  const normalized = text.normalize('NFKC');
  const squeezed = normalized.replace(INVISIBLE, '').replace(FORMAT_CONTROL, '');
  return Object.freeze([normalized, squeezed]);
}

// 見込み向けの文章を検査し、問題の一覧を返す（空配列なら問題なし）。
// 全角・半角の違いと、空白・ゼロ幅文字の挿入による回避を防ぐため、正規化した文字列と、
// 空白類を取り除いた文字列の両方で検査する。
// 完全一致だけでなく言い換え形（語幹・安全と保証の近接・点数の言い換え）を捕らえ、
// 否定文（「〜ではありません」「断定できません」）は文境界で許容する（T-043）。
// 正本の免責文（REPORT_DISCLAIMER）は明示的に除外する。
// `descriptive: false` のときは断定語幹（脆弱・危険・放置等）の検査を省く。技術用語を
// 含む項目名（件名）の検査に使い、断定・点数の検査はその場合も行う。
export function lintProspectText(text: string, options?: { readonly descriptive?: boolean }): string[] {
  const squeezedDisclaimer = REPORT_DISCLAIMER.normalize('NFKC').replace(INVISIBLE, '').replace(FORMAT_CONTROL, '');
  const issues = new Set<string>();
  for (const rawCandidate of prospectTextCandidates(text)) {
    // 正本免責文（そのままの形と圧縮した形の両方）を除いてから見る。
    const candidate = rawCandidate.split(REPORT_DISCLAIMER).join('').split(squeezedDisclaimer).join('');
    if (NUMERIC_SCORE.test(candidate) || SCORE_PHRASE.test(candidate)) issues.add('点数または CVSS の数値');
    if (GRADE_TOKEN.test(candidate)) issues.add('等級の記号（S〜D）');
    if (KEV_MENTION.test(candidate)) issues.add('KEV への言及');
    if (PROBLEM_FREE.test(candidate)) issues.add('断定表現（問題なし）');
    for (const sentence of candidate.split(/(?<=[。！？!?])|\n/)) {
      if (sentence === '') continue;
      // 否定は節（、区切り）ごとに判定する。別節の断定が節末の否定に紛れて消えないようにする
      // （「脆弱な設定であり、安全性を保証するものではありません」は脆弱側を検出する）。
      for (const clause of sentence.split(/[、，]/)) {
        if (clause === '') continue;
        const negated = NEGATED_SENTENCE.test(clause);
        if (!negated && SAFETY_GUARANTEE.test(clause)) issues.add('断定表現（安全性の保証）');
        if (!negated && ABSOLUTE_SAFETY.test(clause)) issues.add('断定表現（完全・絶対に安全）');
        if (options?.descriptive === false || negated) continue;
        for (const [pattern, label] of DESCRIPTIVE_STEMS) {
          if (pattern.test(clause)) issues.add(label);
        }
      }
      // 従来の完全一致語のうち語幹に含まれない形（安全を保証／法令に適合／脆弱性がある 等）は
      // 語幹側でも捕らえるため、ここでは重複させない。
    }
  }
  return [...issues];
}
