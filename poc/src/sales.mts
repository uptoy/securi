// 営業向けの報告書（見込み先に説明する HTML）。通信はしない。
// 入力は、取得済みの値と文面の材料だけ。内部の等級・点数・CVSS・KEV を含む入力は受け付けず、出力にも含めない。
// 生成時に HTML 全体を検査し、禁止語・点数・CVSS・等級の記号が含まれていれば例外にする。
import { esc } from './render.mjs';
import { BANNED_PHRASES, getOwnHosts, lintProspectText, prospectTextCandidates, REPORT_DISCLAIMER } from './policy.mjs';

export interface SalesSource {
  label: string;
  url: string;
}

export interface SalesLabCategory {
  title: string;
  improvement: string;
  sourceKeys: readonly string[];
}

export interface SalesFinding {
  id: string;
  title: string;
  basis: string;
  fact: string;
  inference: string;
  unknown: string;
  improvement: string;
  impact: string;
  priority: string;
  sourceKeys: string[];
  [key: string]: unknown;
}

export interface SalesFact {
  group: string;
  label: string;
  value: string;
  scope?: string;
  unknown?: string;
  [key: string]: unknown;
}

export interface SalesItem {
  id: string;
  grade: string;
  status: string;
  scope: string;
  notChecked?: string;
}

export interface SalesRequestLogEntry {
  kind: string;
  method: string;
  target: string;
  status?: number;
  [key: string]: unknown;
}

export interface SalesLabRow {
  title: string;
  count: number;
  inference: string;
  improvement: string;
  sourceKeys: string[];
}

export interface SalesLab {
  title: string;
  note: string;
  summary: string;
  rows: SalesLabRow[];
}

export interface SalesReportInput {
  target: string;
  date: string;
  findings: SalesFinding[];
  facts?: SalesFact[];
  unknowns?: string[];
  sources?: string[];
  lab?: SalesLab | null;
}

export interface SalesInputResult {
  target: string;
  date: string;
  findings: SalesFinding[];
  facts: SalesFact[];
  unknowns: string[];
  sources: string[];
}

export interface SalesSimpleRunInput {
  items: {
    items: SalesItem[];
    references?: { label: string; value: string }[];
  } | undefined;
  findings: { findings?: unknown[] } | undefined;
  requestLog: SalesRequestLogEntry[];
  target: string;
  date: string;
}

export interface SalesLabFindingInput {
  category: string;
  tool?: string;
  sources?: readonly string[];
  [key: string]: unknown;
}

// 一次資料の確認日（URL の応答を確かめた日。本文の内容は各資料で確かめる）。
export const SALES_SOURCE_CHECKED = '2026-12-12';

// 一次資料（公式の仕様・公式ドキュメントの静的な URL）。指摘と区分は、このキーで参照する。
// 移転による転送は確かめ済みで、転送後の最終 URL（末尾の / を含む）を載せている。
export const SALES_SOURCES: Readonly<Record<string, SalesSource>> = Object.freeze({
  rfc5280: { label: 'RFC 5280（証明書の仕様）', url: 'https://www.rfc-editor.org/info/rfc5280/' },
  rfc6376: { label: 'RFC 6376（DKIM）', url: 'https://www.rfc-editor.org/info/rfc6376/' },
  rfc6797: { label: 'RFC 6797（HSTS）', url: 'https://www.rfc-editor.org/info/rfc6797/' },
  rfc7208: { label: 'RFC 7208（SPF）', url: 'https://www.rfc-editor.org/info/rfc7208/' },
  rfc7489: { label: 'RFC 7489（DMARC）', url: 'https://www.rfc-editor.org/info/rfc7489/' },
  rfc8659: { label: 'RFC 8659（CAA）', url: 'https://www.rfc-editor.org/info/rfc8659/' },
  rfc9110: { label: 'RFC 9110（HTTP セマンティクス。転送の意味）', url: 'https://www.rfc-editor.org/info/rfc9110/' },
  mdnCsp: { label: 'MDN：Content-Security-Policy', url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy' },
  mdnPermissionsPolicy: { label: 'MDN：Permissions-Policy', url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy' },
  mdnReferrerPolicy: { label: 'MDN：Referrer-Policy', url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy' },
  mdnSetCookie: { label: 'MDN：Set-Cookie', url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie' },
  mdnMixedContent: { label: 'MDN：混在コンテンツ', url: 'https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Mixed_content' },
  mdnHeaders: { label: 'MDN：HTTP ヘッダの一覧', url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers' },
  cwe79: { label: 'CWE-79（クロスサイトスクリプティング）', url: 'https://cwe.mitre.org/data/definitions/79.html' },
  cwe89: { label: 'CWE-89（SQL インジェクション）', url: 'https://cwe.mitre.org/data/definitions/89.html' },
  cwe200: { label: 'CWE-200（機微な情報の露出）', url: 'https://cwe.mitre.org/data/definitions/200.html' },
  owaspWstg: { label: 'OWASP Web Security Testing Guide', url: 'https://owasp.org/projects/web-security-testing-guide' },
  retireJs: { label: 'Retire.js（公式リポジトリ）', url: 'https://github.com/RetireJS/retire.js' },
});

// 簡易診断の項目 id ごとの一次資料（その項目の根拠として参照する資料）。Cookie など、指摘にしない項目も含める。
export const SALES_ID_SOURCES: Readonly<Record<string, readonly string[]>> = Object.freeze({
  spf: Object.freeze(['rfc7208']),
  dmarc: Object.freeze(['rfc7489']),
  dkim: Object.freeze(['rfc6376']),
  https: Object.freeze(['rfc9110']),
  cert: Object.freeze(['rfc5280']),
  mixed: Object.freeze(['mdnMixedContent']),
  hsts: Object.freeze(['rfc6797']),
  csp: Object.freeze(['mdnCsp']),
  frame: Object.freeze(['mdnHeaders']),
  nosniff: Object.freeze(['mdnHeaders']),
  referrer: Object.freeze(['mdnReferrerPolicy']),
  js: Object.freeze(['retireJs']),
  cookie: Object.freeze(['mdnSetCookie']),
  'permissions-policy': Object.freeze(['mdnPermissionsPolicy']),
  caa: Object.freeze(['rfc8659']),
});

// 改善の優先度は、words で示す（数字や S〜D の記号は使わない）。決め方は SALES_TEXT.priorityRule。
export const SALES_PRIORITY: Readonly<Record<'first' | 'planned' | 'optional', string>> = Object.freeze({ first: '先に検討', planned: '計画的に', optional: '任意' });
const PRIORITY_VALUES: readonly string[] = Object.freeze(Object.values(SALES_PRIORITY));

// 営業向けの文面に使わない語。政策の禁止語（BANNED_PHRASES）に加えて、不安を煽る語と、内部の評価を示す語。
export const SALES_EXTRA_BANNED: readonly string[] = Object.freeze([
  '放置すると', '攻撃されやすい', '狙われ', '乗っ取', '悪用', '被害', '深刻', '重大', '致命', '緊急', '今すぐ', '至急',
  '必ず防', '完全に防', '確実に防', '効果を保証', '脆弱', '危険', '総合', '等級', '点数', 'スコア', 'KEV', 'CVSS',
]);

// 営業レポートは見本専用である旨のラベル（T-047）。生成物へ必ず載せ、生成時にも警告する。
// 実所見からの一般化はしない（想定外の状態は従来どおり例外にする）。
export const SALES_SAMPLE_LABEL: string = 'この報告書は見本専用の文面です。実顧客のサイトの診断結果には使えません。実顧客向けには、実診断の結果から別途作成します。';

// 文面の定数。lintSalesText で検査されるため、禁止語や等級の記号を含めない。
export const SALES_TEXT = Object.freeze({
  lead: 'この報告書は、公開されている情報を読み取って確認した結果です。確認できた項目と、見直しを検討する項目を分けて示します。数値による評価や段階の表示は付けていません。',
  legend: Object.freeze([
    '事実（確認できた値）：確認できた値そのもの。確認済み。',
    '推測（スキャナの警告・照合）：規則や照合による警告。手動の検証で確かめる必要がある。',
    '未確認（確認しなかったこと）：確認しなかったこと。',
  ]),
  priorityRule: '優先の目安は、受信側の判断や通信の守りに直接関わるものを「先に検討」、設定の見直しで済むものを「計画的に」、整理にとどまるものを「任意」としました。順番は、社内の状況（送信サービスの一覧、証明書の更新の手順など）によって入れ替わります。',
  scopeMethod: '読み取りのみ（能動的な検査はしていない）',
  scopeNote: '読み取りのみ。攻撃に当たる入力の送信や、管理画面・非公開ファイルの探索はしていない。',
  nextSteps: Object.freeze([
    '見直しを検討する項目について、社内で確認が必要な事項（送信サービスの一覧、証明書の更新の方法、利用中の認証局など）を整理します。',
    '変更は一つずつ行い、変更ごとに表示や受信の結果を確かめます。一度に複数を変えると、原因の切り分けが難しくなります。',
    '変更後に、同じ範囲で再度確認します。未確認の項目（DKIM のセレクタなど）は、確認に必要な情報をいただいたうえで、確認の範囲に加えます。',
  ]),
  labTitle: '参考：検証環境での能動的診断の例（見込み先の結果ではない）',
  labNote: '検証環境は、意図的に問題を含めた学習用の Web アプリケーション（OWASP Juice Shop）です。ここに載せた件数は、見込み先の実際のサイトの結果ではなく、報告の書き方の見本です。能動的な検査は、この検証環境だけで行いました。見込み先の実際のサイトで同じ検査を行うには、別途の承認と手順の確認が必要です。',
  labInference: '推定（スキャナの警告。手動の検証は行っていない）',
  unknownDkim: 'メール署名（DKIM）：確認に使うセレクタ（鍵の名前）を指定していないため、公開鍵は確認していない。送信サービスが使うセレクタが分かれば、確認の範囲に加えられる（仕様は RFC 6376）。',
  unknownJs: 'JavaScript ライブラリの版：版を取得できず、既知の問題の照合データとは比べていない（照合には Retire.js を使う）。',
  unknownDnssec: 'DNSSEC（ドメイン名の署名）：この確認では確認していない。',
  unknownBlacklist: '外部のブラックリストへの登録：外部への照会をしていないため、確認していない。',
  unknownMail: '実際のメールの送信結果と、受信側での認証の判定：確認していない。',
  unknownLogin: 'ログイン後の画面、入力フォームの動作、攻撃への耐性：読み取りのみの確認のため、確認していない。',
  unknownTls: '暗号スイートなど TLS の詳細は、今回は詳細診断を実施していない。',
});

// 検証環境（詳細診断）の区分ごとの文面。区分が無いものは例外にする（件名の英語をそのまま出さない）。
export const SALES_LAB_CATEGORIES: Readonly<Record<string, SalesLabCategory>> = Object.freeze({
  'info-leak': Object.freeze({
    title: '技術情報の露出（使っているソフトウェアの種類などが外から見える）',
    improvement: '不要な情報を応答に出さない設定を確かめます。',
    sourceKeys: Object.freeze(['cwe200']),
  }),
  xss: Object.freeze({
    title: '入力内容の表示時の扱い（クロスサイトスクリプティング）',
    improvement: '表示時の自動エスケープを確かめ、読み込み元の指定（CSP）と組み合わせます。',
    sourceKeys: Object.freeze(['cwe79']),
  }),
  sqli: Object.freeze({
    title: 'データベースへの問い合わせの組み立て（SQL インジェクション）',
    improvement: '問い合わせを、値を分けて渡す形（プレースホルダ）に統一します。',
    sourceKeys: Object.freeze(['cwe89']),
  }),
  'header:hsts': Object.freeze({
    title: '通信の固定（HSTS）の設定',
    improvement: '期間と適用範囲を確かめて設定します。',
    sourceKeys: Object.freeze(['rfc6797']),
  }),
  'header:csp': Object.freeze({
    title: '読み込み許可（CSP）の設定',
    improvement: '許可する読み込み元を、使っている提供元だけに絞ります。',
    sourceKeys: Object.freeze(['mdnCsp']),
  }),
  'header:referrer': Object.freeze({
    title: 'リファラーの送信範囲の設定',
    improvement: '送信範囲を、必要な水準に絞ります。',
    sourceKeys: Object.freeze(['mdnReferrerPolicy']),
  }),
  'header:other': Object.freeze({
    title: 'その他のセキュリティ関連ヘッダの設定',
    improvement: '必要なヘッダを、ページの種類ごとに確かめて付けます。',
    sourceKeys: Object.freeze(['mdnHeaders']),
  }),
  'web-other': Object.freeze({
    title: 'Web サーバーの一般的な設定（件数が多い区分）',
    improvement: '検出の一覧を一つずつ確かめ、公開する必要のないものを止めます。',
    sourceKeys: Object.freeze(['owaspWstg']),
  }),
});

// 入力に、内部の評価を示す項目（等級・点数・CVSS・KEV など）が含まれていれば例外にする。
const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(['grade', 'score', 'cvss', 'kev', 'severity', 'cve', 'overall', 'areas', 'items', 'rank', 'counts']);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function assertNoInternalFields(value: unknown, path: string = 'input'): void {
  if (Array.isArray(value)) {
    value.forEach((v: unknown, i: number) => { assertNoInternalFields(v, `${path}[${String(i)}]`); });
    return;
  }
  if (isRecord(value)) {
    for (const [key, v] of Object.entries(value)) {
      if (FORBIDDEN_KEYS.has(key.toLowerCase())) {
        throw new Error(`内部項目を含む入力は受け付けません: ${path}.${key}`);
      }
      assertNoInternalFields(v, `${path}.${key}`);
    }
  }
}

// 営業向けの文面を検査する。政策の禁止語、点数・CVSS、等級の記号に加えて、見本の禁止語を見る。
// 追加語も NFKC 正規化＋空白・ゼロ幅を除いた文字列で見るため、ゼロ幅文字の挿入では
// 回避できない（T-043。lintProspectText と同じ正規化を共有する）。
export function lintSalesText(text: string): string[] {
  const issues: string[] = lintProspectText(text);
  for (const candidate of prospectTextCandidates(text)) {
    for (const phrase of [...BANNED_PHRASES, ...SALES_EXTRA_BANNED]) {
      if (candidate.includes(phrase.normalize('NFKC'))) issues.push(`禁止語: ${phrase}`);
    }
  }
  return [...new Set(issues)];
}

const READ_METHODS: Readonly<Record<string, readonly string[]>> = Object.freeze({ http: ['GET'], tls: ['CONNECT'], dns: ['resolveTxt', 'resolveMx', 'resolveCaa'] });

function hostOf(entry: SalesRequestLogEntry): string {
  if (entry.kind === 'http') return new URL(entry.target).hostname;
  if (entry.kind === 'tls') return entry.target.split(':')[0] ?? '';
  return entry.target;
}

function isOwnHost(host: string): boolean {
  return getOwnHosts().some((own: string) => host === own || host.endsWith(`.${own}`));
}

// 記録が読み取りだけで、自社のホストに限られていることを確かめる（証拠の一つ）。
export function assertReadOnlyLog(requestLog: readonly SalesRequestLogEntry[]): void {
  const raw: unknown = requestLog;
  if (!Array.isArray(raw)) throw new Error('request-log.json の形式が不正です');
  for (const entry of requestLog) {
    const allowed: readonly string[] | undefined = READ_METHODS[entry.kind];
    if (!allowed || !allowed.includes(entry.method)) {
      throw new Error(`読み取り以外の操作です: ${entry.kind} ${entry.method}`);
    }
    const host: string = hostOf(entry);
    if (!isOwnHost(host)) throw new Error(`対象外のホストへの記録です: ${host}`);
  }
}

function assertTarget(target: string): void {
  let url: URL;
  try {
    url = new URL(target);
  } catch {
    throw new Error('対象の URL を解釈できません');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new Error('対象は http か https の URL です');
  // 見本は自社のドメインだけ。別のドメイン名で自社の結果を出さない（R7-27）。
  if (!isOwnHost(url.hostname.toLowerCase())) throw new Error('見本は自社のドメインだけ扱います');
}

function assertDate(date: string): void {
  if (typeof date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new Error('確認日は YYYY-MM-DD の形式です');
}

function assertSourceKey(key: string, owner: string): void {
  if (!Object.hasOwn(SALES_SOURCES, key)) throw new Error(`未知の一次資料キーです（${owner}）: ${key}`);
}

function assertText(value: unknown, label: string): void {
  if (typeof value !== 'string' || value.trim() === '') throw new Error(`${label} が空です`);
}

function assertFinding(f: SalesFinding): void {
  const owner: string = f.id;
  for (const key of ['id', 'title', 'basis', 'fact', 'inference', 'unknown', 'improvement', 'impact']) {
    assertText(f[key], `指摘 ${owner} の ${key}`);
  }
  if (!PRIORITY_VALUES.includes(f.priority)) throw new Error(`指摘 ${owner} の優先の目安が不正です`);
  if (!Array.isArray(f.sourceKeys) || f.sourceKeys.length === 0) throw new Error(`指摘 ${owner} に一次資料がありません`);
  f.sourceKeys.forEach((key: string) => { assertSourceKey(key, owner); });
}

function assertFact(f: SalesFact): void {
  if (f.group === 'scope') {
    assertText(f.label, '診断の範囲の項目名');
    assertText(f.value, `診断の範囲（${f.label}）`);
  } else if (f.group === 'result') {
    for (const key of ['label', 'value', 'scope', 'unknown']) assertText(f[key], `確認できた項目（${f.label}）の ${key}`);
  } else {
    throw new Error('facts の group は scope か result です');
  }
}

const SPF_MECHANISM = /^[+\-~?]?(a|mx|include|ip4|ip6|ptr|exists|redirect)(?=[:=\s（(]|$)/;

function spfFinding(item: SalesItem): SalesFinding {
  const qualifier: string | undefined = /(?:^|\s)([+\-~?]?)all(?=[\s（(]|$)/.exec(item.status)?.[1];
  if (qualifier !== '~') throw new Error('SPF の末尾の指定が見本の想定と違う');
  const mechanisms: number = item.status.split(/\s+/).filter((t: string) => SPF_MECHANISM.test(t)).length;
  const senders: string = mechanisms > 0
    ? `送信元を指定する仕組み（a、mx、include など）が ${String(mechanisms)} 件ある（ホスト名は省略）。`
    : '送信元を指定する仕組み（a、mx、include など）は見つからなかった。';
  return {
    id: 'spf',
    title: 'メール送信元の認証（SPF）の指定',
    basis: 'DNS の公開 TXT レコード（SPF）の末尾の指定と、送信元を指定する仕組みの数を確かめ、判定に使った。',
    fact: `SPF の末尾は ~all（softfail）。${senders}`,
    inference: '~all は、認証に失敗したメールの扱いを受信側の判断に任せる指定です（RFC 7208）。拒否の指定（-all）と比べると、なりすましメールの判断は受信側の実装に左右されます（推定。実際の受信結果は確認していません）。',
    unknown: '実際の送信の認証結果（受信側での判定）と、SPF の参照数の上限（10 回）を超えていないか。',
    improvement: '利用している送信サービス（社内のメール、委託先の配信、フォームの通知など）をすべて洗い出し、SPF の記録に過不足がないかを確かめます。そのうえで、必要な場合に末尾を -all（拒否）へ変えます。洗い出しが不十分なまま変えると、正当なメールが認証に失敗するおそれがあるため、順番を守ります。',
    impact: '送信元が明確になるほど、受信側が偽装されたメールを判断しやすくなります。効果の大きさは受信側の対応に依存するため、この報告書では効果を約束しません。',
    priority: SALES_PRIORITY.planned,
    sourceKeys: ['rfc7208'],
  };
}

function dmarcFinding(item: SalesItem): SalesFinding {
  if (item.status !== 'p=none') throw new Error('DMARC の状態が見本の想定と違う');
  return {
    id: 'dmarc',
    title: 'なりすましメール対策（DMARC）の指定',
    basis: 'DNS の公開 TXT レコード（_dmarc）の p の値を確かめ、判定に使った。',
    fact: 'p=none（監視のみ）。DNS の公開 TXT レコード（_dmarc）の値です。',
    inference: 'p=none は、認証に失敗したメールを受信側で隔離や拒否しない指定です（RFC 7489）。なりすましメールへの受信側の対応は、この指定だけでは行われません（推定。受信結果は確認していません）。',
    unknown: '集計レポートの送信先（rua）の設定、正当な送信元がすべて SPF か DKIM で認証されているか、実際の受信結果。',
    improvement: 'まず集計レポート（rua）を受け取る設定にし、正当な送信元がすべて認証されていることを確かめます。そのうえで quarantine（隔離）へ移し、問題がなければ reject（拒否）へ段階的に移します。最初から reject にすると、正当なメールが届かなくなるおそれがあるため、段階的な移行を勧めます。',
    impact: '取引先や社員になりすました送信に対して、受信側が判断する材料が増えます。効果は受信側の対応に依存し、この報告書では効果を約束しません。',
    priority: SALES_PRIORITY.first,
    sourceKeys: ['rfc7489', 'rfc7208'],
  };
}

function cspFinding(item: SalesItem): SalesFinding {
  const unsafe: string | undefined = /unsafe 指定: ([^。]+)/.exec(item.status)?.[1];
  if (unsafe === undefined || unsafe === '' || /script-src/.test(unsafe)) throw new Error('CSP の状態が見本の想定と違う');
  const wildcards: number = Number(/ワイルドカード: (\d+) 件/.exec(item.status)?.[1] ?? 0);
  const wildcardText: string = wildcards > 0 ? `広い読み込み元の指定（ワイルドカードや scheme だけの指定）が ${String(wildcards)} 件ある。` : '';
  return {
    id: 'csp',
    title: 'ブラウザの読み込み許可（CSP）の指定',
    basis: "レスポンスヘッダ（Content-Security-Policy）の指定を読み、スタイルの 'unsafe-inline' と、広い読み込み元の指定の数を判定に使った。",
    fact: `スタイルの指定に 'unsafe-inline' がある（${unsafe}）。${wildcardText}script-src（無ければ default-src）には、'unsafe-inline' や広い読み込み元の指定は見つからなかった。`,
    inference: "スタイル側の 'unsafe-inline' と、広い読み込み元の指定を検出しました（推定。規則の判定による）。",
    unknown: '広い読み込み元の指定が、どのディレクティブにあるか（件数だけ確認）。ブラウザで表示した後に起きる実際の違反。',
    improvement: "インラインのスタイルを外部のスタイルシートへ移すか、nonce や hash で許可する形へ段階的に移し、style-src から 'unsafe-inline' を外すことを検討します。広い読み込み元の指定は、実際に使っている提供元だけに絞ります。変更のたびに、表示の崩れがないかを確かめます。",
    impact: 'CSP は、ブラウザ側で読み込みを制限する追加の防御です。スタイル側の許可が広いと、この防御の範囲が狭まります。スクリプト側の指定は今回の範囲では広くないため、影響は限定的と考えられます。',
    priority: SALES_PRIORITY.planned,
    sourceKeys: ['mdnCsp'],
  };
}

// Permissions-Policy の値に同じ指定が二度現れていれば指摘にする。値は、取得時の連結で二回分になっている。
function permissionsPolicyFinding(value: string | undefined): SalesFinding | null {
  if (value === undefined || value.startsWith('なし')) return null;
  const names: string[] = value.split(',').map((part: string) => part.trim().split('=')[0] ?? '');
  const duplicated: string[] = [...new Set(names.filter((n: string, i: number) => names.indexOf(n) !== i))];
  if (duplicated.length === 0) return null;
  if (!duplicated.every((n: string) => names.filter((m: string) => m === n).length === 2)) {
    throw new Error('Permissions-Policy の重複が見本の想定（2 回）と違う');
  }
  return {
    id: 'permissions-policy',
    title: 'ブラウザ機能の指定（Permissions-Policy）の重複',
    basis: 'レスポンスヘッダ（Permissions-Policy）の値に、同じ指定が二度現れていないかを確かめ、判定に使った。',
    fact: `記録された値に、同じ指定（${duplicated.join('、')}）の組が 2 回含まれていた。`,
    inference: '送信元が二つあるか、取得時に値がつながったことが考えられます（推定）。この記録だけでは、どちらかは特定できません。',
    unknown: 'ヘッダが実際に何行送られているか（送信の回数）、どの仕組み（サーバーの設定、テーマ、プラグイン）が出しているか、ブラウザごとの解釈への影響。',
    improvement: 'どの仕組みが出しているかを確かめ、出力元を一か所に統一します。',
    impact: '同じ指定が重なっても、直接の不具合になるとは限りません。設定の管理を分かりやすくするための確認です。',
    priority: SALES_PRIORITY.optional,
    sourceKeys: ['mdnPermissionsPolicy'],
  };
}

function caaFinding(value: string | undefined): SalesFinding {
  if (value !== 'なし（参考）') throw new Error('CAA の記録が見本の想定と違う（記録あり）');
  return {
    id: 'caa',
    title: '証明書を発行できる認証局の指定（CAA）',
    basis: '公開 DNS の CAA レコードの問い合わせ結果を確かめ、判定に使った。',
    fact: '公開 DNS に CAA レコードは見つからなかった（問い合わせの応答は空）。',
    inference: 'CAA レコードが無い場合、仕様の上では、どの認証局でも証明書を発行できる状態になります（RFC 8659）。これは設定の状態であり、実際に不要な発行があったかどうかは確認していません。',
    unknown: '利用中の認証局と、証明書の更新の方法。',
    improvement: '利用中の認証局を確かめ、その認証局だけを許可する CAA レコードを設定します。更新の手順を確かめてから設定します。',
    impact: '許可していない認証局による証明書の発行を、仕組みの上で止められるようになります。設定を誤ると証明書の更新が止まることがあるため、事前の確認が前提です。',
    priority: SALES_PRIORITY.optional,
    sourceKeys: ['rfc8659'],
  };
}

function unknownOf(item: SalesItem): string {
  const notChecked: string | undefined = item.notChecked;
  return notChecked !== undefined && notChecked !== ''
    ? `${notChecked}は確認していない。`
    : `${item.scope}の範囲に限る。他のページは確認していない。`;
}

// 簡易診断の出力（items.json、findings.json、request-log.json）から、報告書の入力を作る。
// 文面は、見本の状態（SPF ~all、DMARC p=none、CSP A など）に対応する分だけ。他の状態は例外にする。
export function salesInputFromSimpleRun({ items, findings, requestLog, target, date }: SalesSimpleRunInput): SalesInputResult {
  assertTarget(target);
  assertDate(date);
  assertReadOnlyLog(requestLog);
  // 証跡の無い見本は作らない（対象の記録が空のままでは、読み取りの範囲を示せない。R7-27）。
  if (requestLog.length === 0) throw new Error('request-log.json に記録がありません。見本の証跡が無いため作りません');
  if (!Array.isArray(items?.items)) throw new Error('items.json の項目の一覧がありません');
  if ((findings?.findings ?? []).length > 0) {
    throw new Error('簡易診断の指摘があります。見本の文面は、指摘 0 件の結果にだけ対応しています');
  }
  const known: ReadonlySet<string> = new Set(['spf', 'dmarc', 'dkim', 'https', 'cert', 'mixed', 'hsts', 'csp', 'frame', 'nosniff', 'referrer', 'js', 'cookie']);
  const unexpected: string[] = items.items.map((it: SalesItem) => it.id).filter((id: string) => !known.has(id));
  if (unexpected.length > 0) throw new Error(`未対応の項目です: ${unexpected.join(', ')}`);
  // Cookie は Set-Cookie が無いとき「対象外」で、文面は不要。対象外以外の Cookie の状態は、文面が無いので止める。
  const cookie: SalesItem | undefined = items.items.find((it: SalesItem) => it.id === 'cookie');
  if (cookie && cookie.grade !== '対象外') throw new Error('Cookie の項目は見本の文面に未対応です');

  const byId: Map<string, SalesItem> = new Map(items.items.map((it: SalesItem): [string, SalesItem] => [it.id, it]));
  const refs: Map<string, string> = new Map((items.references ?? []).map((r: { label: string; value: string }): [string, string] => [r.label, r.value]));
  const need = (id: string): SalesItem => {
    const item: SalesItem | undefined = byId.get(id);
    if (!item) throw new Error(`項目がありません: ${id}`);
    return item;
  };
  const gradeOf = (item: SalesItem, allowed: readonly string[]): SalesItem => {
    if (!allowed.includes(item.grade)) throw new Error(`未対応の状態です（${item.id}）。見本の文面を作成してから対応します`);
    return item;
  };

  const outFindings: SalesFinding[] = [
    spfFinding(gradeOf(need('spf'), ['B'])),
    dmarcFinding(gradeOf(need('dmarc'), ['B'])),
    cspFinding(gradeOf(need('csp'), ['A'])),
  ];
  const pp: SalesFinding | null = permissionsPolicyFinding(refs.get('Permissions-Policy'));
  if (pp) outFindings.push(pp);
  if (refs.get('CAA') === undefined) throw new Error('CAA の項目がありません');
  outFindings.push(caaFinding(refs.get('CAA')));

  const resultSpecs: readonly [string, string, readonly string[], (it: SalesItem) => string][] = [
    ['https', 'HTTP から HTTPS への転送', ['S', 'A'], (it) => `${it.status}（http の応答 1 件）`],
    ['cert', '証明書の有効期限', ['S'], (it) => `${it.status}（${date} 時点）`],
    ['mixed', '混在コンテンツ（http の読み込み）', ['S'], (it) => {
      if (it.status !== 'http の読み込みなし') throw new Error('混在コンテンツの状態が見本の想定と違う');
      return 'トップページの HTML に、http で読み込むものは見つからなかった';
    }],
    ['hsts', 'HSTS（https への固定）', ['S', 'A'], (it) => it.status],
    ['frame', '他サイトの枠への埋め込み', ['S', 'A'], (it) => it.status],
    ['nosniff', 'nosniff（内容の型の推測の抑止）', ['S'], (it) => `X-Content-Type-Options: ${it.status}`],
    ['referrer', 'Referrer-Policy（リファラーの送信範囲）', ['S', 'A'], (it) => it.status],
  ];
  const facts: SalesFact[] = resultSpecs.map(([id, label, grades, valueOf]) => {
    const item: SalesItem = gradeOf(need(id), grades);
    const unknown: string = id === 'cert' ? SALES_TEXT.unknownTls : unknownOf(item);
    return { group: 'result', label, value: valueOf(item), scope: item.scope, unknown };
  });
  if (!byId.has('cookie')) {
    facts.push({
      group: 'result',
      label: 'Cookie',
      value: 'トップページの応答に Set-Cookie は無かった',
      scope: 'トップページの応答',
      unknown: 'ログイン後や入力の後に発行される Cookie は確認していない。',
    });
  }

  const isJs = (entry: SalesRequestLogEntry): boolean => /\.js(\?|$)/.test(entry.target);
  const httpEntries: SalesRequestLogEntry[] = requestLog.filter((e: SalesRequestLogEntry) => e.kind === 'http');
  const pageEntries: SalesRequestLogEntry[] = httpEntries.filter((e: SalesRequestLogEntry) => !isJs(e));
  const countStatus = (entries: SalesRequestLogEntry[], status: number): number => entries.filter((e: SalesRequestLogEntry) => e.status === status).length;
  const scopeFacts: SalesFact[] = [
    { group: 'scope', label: '確認方法', value: SALES_TEXT.scopeNote },
    {
      group: 'scope',
      label: 'HTTP の応答',
      value: `トップページ ${String(countStatus(pageEntries, 200))} 件、http から https への転送の確認 ${String(countStatus(pageEntries, 301))} 件、同一オリジンの JavaScript ${String(httpEntries.filter(isJs).length)} 件（ライブラリの版の照合に使用）`,
    },
    {
      group: 'scope',
      label: 'DNS の公開レコード',
      value: `TXT（ドメイン本体と _dmarc）、MX、CAA の問い合わせ ${String(requestLog.filter((e: SalesRequestLogEntry) => e.kind === 'dns').length)} 件`,
    },
    { group: 'scope', label: 'TLS の証明書', value: `接続 ${String(requestLog.filter((e: SalesRequestLogEntry) => e.kind === 'tls').length)} 件（有効期限と検証結果）` },
    { group: 'scope', label: '確認日', value: date },
  ];

  gradeOf(need('dkim'), ['未確認']);
  // JavaScript ライブラリの検査は、同一オリジンの JS が無い場合は対象外（確認の対象がない）。
  const js: SalesItem = need('js');
  if (js.grade !== '未確認' && js.grade !== '対象外') throw new Error('JavaScript ライブラリの状態が見本の想定と違う');
  for (const label of ['DNSSEC', 'ブラックリスト']) {
    if (!(refs.get(label) ?? '').startsWith('未確認')) throw new Error(`${label} の状態が見本の想定と違う`);
  }

  const unknowns: string[] = [SALES_TEXT.unknownDkim];
  if (js.grade === '未確認') unknowns.push(SALES_TEXT.unknownJs);
  unknowns.push(SALES_TEXT.unknownDnssec, SALES_TEXT.unknownBlacklist, SALES_TEXT.unknownMail, SALES_TEXT.unknownLogin);

  return {
    target,
    date,
    findings: outFindings,
    facts: [...scopeFacts, ...facts],
    unknowns,
    sources: ['rfc6376', 'retireJs'],
  };
}

// 検証環境の詳細診断の指摘を、区分ごとの件数に直す。件名の英語や深刻度は出さない。
export function salesLabFromDetail({ findings }: { findings: SalesLabFindingInput[] }): SalesLab {
  if (!Array.isArray(findings) || findings.length === 0) throw new Error('検証環境の指摘がありません');
  const fromNikto: SalesLabFindingInput[] = findings.filter((finding: SalesLabFindingInput) => finding.tool === 'nikto'
    || (Array.isArray(finding.sources) && finding.sources.includes('nikto')));
  if (fromNikto.length) {
    throw new Error(`Nikto 由来の指摘 ${String(fromNikto.length)} 件は営業資料に使えません。`);
  }
  const counts: Map<string, number> = new Map();
  for (const f of findings) {
    if (!Object.hasOwn(SALES_LAB_CATEGORIES, f.category)) throw new Error(`未対応の区分です: ${f.category}`);
    counts.set(f.category, (counts.get(f.category) ?? 0) + 1);
  }
  const rows: SalesLabRow[] = Object.keys(SALES_LAB_CATEGORIES)
    .filter((category: string) => counts.has(category))
    .map((category: string): SalesLabRow => {
      const labCategory = SALES_LAB_CATEGORIES[category];
      if (labCategory === undefined) throw new Error(`未対応の区分です: ${category}`);
      return {
        title: labCategory.title,
        count: counts.get(category) ?? 0,
        inference: SALES_TEXT.labInference,
        improvement: labCategory.improvement,
        sourceKeys: [...labCategory.sourceKeys],
      };
    });
  return {
    title: SALES_TEXT.labTitle,
    note: SALES_TEXT.labNote,
    summary: `検出 ${String(findings.length)} 件（統合後）。区分ごとの件数は次のとおりです。`,
    rows,
  };
}

function linkList(keys: readonly string[]): string {
  return keys
    .map((key: string) => {
      const source = SALES_SOURCES[key];
      if (source === undefined) throw new Error(`未知の一次資料キーです: ${key}`);
      return `<a href="${esc(source.url)}">${esc(source.label)}</a>`;
    })
    .join('<br>');
}

function findingSection(f: SalesFinding, index: number): string {
  return `<section class="finding">
<h3>3-${String(index + 1)}　${esc(f.title)}<span class="prio">優先の目安：${esc(f.priority)}</span></h3>
<table>
<tr><th>検出の根拠</th><td>${esc(f.basis)}</td></tr>
<tr><th>事実（確認できた値）</th><td>${esc(f.fact)}</td></tr>
<tr><th>推測（スキャナの警告・照合）</th><td>${esc(f.inference)}</td></tr>
<tr><th>未確認（確認しなかったこと）</th><td>${esc(f.unknown)}</td></tr>
<tr><th>改善の方法</th><td>${esc(f.improvement)}</td></tr>
<tr><th>事業への影響（一般的な説明）</th><td>${esc(f.impact)}</td></tr>
<tr><th>一次資料</th><td>${linkList(f.sourceKeys)}</td></tr>
</table>
</section>`;
}

function labSection(lab: SalesLab): string {
  const rows: string = lab.rows
    .map((r: SalesLabRow) => `<tr><td>${esc(r.title)}</td><td>${esc(r.count)}</td><td>${esc(r.inference)}</td><td>${esc(r.improvement)}</td><td>${linkList(r.sourceKeys)}</td></tr>`)
    .join('');
  return `<section class="lab">
<h2>6. ${esc(lab.title)}</h2>
<p class="note">${esc(lab.note)}</p>
<p>${esc(lab.summary)}</p>
<table><tr><th style="width:27%">区分</th><th style="width:9%">件数</th><th style="width:24%">推測（スキャナの警告）</th><th style="width:24%">改善の方法</th><th style="width:16%">一次資料</th></tr>${rows}</table>
</section>`;
}

function bibliographySection(keys: ReadonlySet<string>, number: number): string {
  const rows: string = [...keys]
    .sort()
    .map((key: string) => {
      const source = SALES_SOURCES[key];
      if (source === undefined) throw new Error(`未知の一次資料キーです: ${key}`);
      return `<tr><td>${esc(source.label)}</td><td><a href="${esc(source.url)}">${esc(source.url)}</a></td></tr>`;
    })
    .join('');
  return `<section class="biblio">
<h2>${String(number)}. 一次資料</h2>
<table><tr><th>資料</th><th>URL</th></tr>${rows}</table>
<p class="note">確認日：${SALES_SOURCE_CHECKED}（URL の応答を確かめた日。本文の内容は各資料で確かめてください）</p>
</section>`;
}

const SALES_CSS = `
  @page { size: 210mm 297mm; margin: 14mm 13mm; }
  body { font-family: "Hiragino Sans", "Hiragino Kaku Gothic ProN", "Yu Gothic", Meiryo, sans-serif; color: #1d232b; font-size: 12px; line-height: 1.65; margin: 0; }
  main { max-width: 780px; margin: 24px auto; padding: 0 18px; }
  h1 { font-size: 20px; margin: 4px 0 10px; }
  h2 { font-size: 15px; margin: 22px 0 8px; border-bottom: 1px solid #d7dde4; padding-bottom: 3px; break-after: avoid; }
  h3 { font-size: 13px; margin: 0 0 6px; break-after: avoid; }
  p { margin: 6px 0; }
  ul, ol { margin: 6px 0 6px 18px; padding: 0; }
  li { margin: 3px 0; }
  table { border-collapse: collapse; width: 100%; table-layout: fixed; margin: 6px 0 10px; font-size: 11.5px; }
  th, td { border: 1px solid #d7dde4; padding: 5px 7px; vertical-align: top; text-align: left; overflow-wrap: anywhere; }
  th { background: #f3f5f8; font-weight: bold; }
  .meta th { width: 26%; }
  .kicker { font-size: 11px; color: #55606d; margin: 0; }
  .lead { margin: 10px 0; }
  .legend { border: 1px solid #c9d3de; background: #f7f9fb; padding: 6px 10px; margin: 10px 0; font-size: 11.5px; }
  .legend ul { margin-left: 16px; }
  .biblio { break-inside: avoid; }
  .finding { break-inside: avoid; margin: 14px 0 18px; }
  .finding th { width: 24%; }
  .prio { font-size: 11px; font-weight: bold; color: #1f4e79; margin-left: 8px; }
  .note { font-size: 11px; color: #55606d; }
  a { color: #1f4e79; overflow-wrap: anywhere; }
  .lab { border-top: 2px dashed #9aa5b1; margin-top: 18px; padding-top: 4px; }
  .disclaimer { border: 1px solid #b07a00; background: #fff7e0; padding: 8px 10px; margin: 14px 0 0; }
  .sample-note { border: 1px solid #b07a00; background: #fff7e0; padding: 8px 10px; margin: 10px 0; font-weight: bold; }
  @media print { main { max-width: none; margin: 0; padding: 0; } }
`;

// 営業向けの報告書（HTML）。入力に内部項目があれば、出力の前に例外にする。
// 見本専用の生成物であるため、生成のたびに警告を出す（T-047。本文にもラベルを載せる）。
export function renderSalesReport({ target, date, findings, facts = [], unknowns = [], sources = [], lab = null }: SalesReportInput): string {
  console.warn('[securi] 営業レポートは見本専用の文面です。実顧客の診断結果には使えません。');
  assertNoInternalFields({ target, date, findings, facts, unknowns, sources, lab });
  assertTarget(target);
  assertDate(date);
  if (!Array.isArray(findings)) throw new Error('指摘は配列で渡してください');
  findings.forEach(assertFinding);
  facts.forEach(assertFact);
  unknowns.forEach((u: string) => { assertText(u, '確認できなかったこと'); });
  sources.forEach((key: string) => { assertSourceKey(key, '一次資料の指定'); });
  const keys: ReadonlySet<string> = new Set([
    ...sources,
    ...findings.flatMap((f: SalesFinding) => f.sourceKeys),
    ...(lab?.rows ?? []).flatMap((r: SalesLabRow) => r.sourceKeys),
  ]);

  const scopeFacts: SalesFact[] = facts.filter((f: SalesFact) => f.group === 'scope');
  const resultFacts: SalesFact[] = facts.filter((f: SalesFact) => f.group === 'result');
  const scopeTable: string = `<table class="meta">${scopeFacts.map((f: SalesFact) => `<tr><th>${esc(f.label)}</th><td>${esc(f.value)}</td></tr>`).join('')}</table>`;
  const resultTable: string = `<table><tr><th>項目</th><th>確認できた値</th><th>確認の範囲</th><th>確認できなかったこと</th></tr>${resultFacts
    .map((f: SalesFact) => `<tr><td>${esc(f.label)}</td><td>${esc(f.value)}</td><td>${esc(f.scope)}</td><td>${esc(f.unknown)}</td></tr>`)
    .join('')}</table>`;

  const cover: string = `<header>
<p class="kicker">サイト設定の確認結果（見本）</p>
<h1>公開情報の読み取りによる設定の確認</h1>
<table class="meta"><tr><th>対象</th><td>${esc(target)}</td></tr><tr><th>確認日</th><td>${esc(date)}</td></tr><tr><th>確認の方法</th><td>${esc(SALES_TEXT.scopeMethod)}</td></tr></table>
<p class="lead">${esc(SALES_TEXT.lead)}</p>
<p class="sample-note">${esc(SALES_SAMPLE_LABEL)}</p>
<div class="legend"><ul>${SALES_TEXT.legend.map((l: string) => `<li>${esc(l)}</li>`).join('')}</ul><p>${esc(SALES_TEXT.priorityRule)}</p></div>
</header>`;

  const parts: string[] = [
    cover,
    `<section><h2>1. 診断の範囲と方法</h2>${scopeTable}</section>`,
    `<section><h2>2. 確認できた項目</h2><p class="note">見直しの指摘がなかった項目の、確認できた値です。</p>${resultTable}</section>`,
    `<section><h2>3. 見直しを検討する項目</h2>${findings.length
      ? findings.map(findingSection).join('')
      : '<p>見直しを検討する項目はありませんでした。</p>'}</section>`,
    `<section><h2>4. 確認できなかったこと</h2><ul>${unknowns.map((u: string) => `<li>${esc(u)}</li>`).join('')}</ul></section>`,
    `<section><h2>5. 次の一手（再診断の案内）</h2><ol>${SALES_TEXT.nextSteps.map((s: string) => `<li>${esc(s)}</li>`).join('')}</ol></section>`,
  ];
  if (lab) parts.push(labSection(lab));
  parts.push(bibliographySection(keys, lab ? 7 : 6));
  parts.push(`<p class="disclaimer">${esc(REPORT_DISCLAIMER)}　読み取りのみの確認です。</p>`);

  const html: string = `<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>サイト設定の確認結果（見本）</title>
<style>${SALES_CSS}</style>
</head>
<body>
<main>
${parts.join('\n')}
</main>
</body>
</html>
`;

  const issues: string[] = lintSalesText(html);
  if (issues.length > 0) throw new Error(`営業向けの報告書に問題があります: ${issues.join(', ')}`);
  return html;
}
