// 簡易診断（simple）の評価。規則は REPORT_DESIGN.md §3〜§4 に従う（暫定規則を含む）。
// この関数は通信をしない。入力（取得済みの値）から、等級と分野・総合の等級を決める。
// 等級は規則で決め、説明文だけを AI が書く（REPORT_DESIGN.md §6）。
//
// 暫定規則（REPORT_DESIGN.md に明記がないもの。README.md §7 と DESIGN.md で人が見直す）：
// - SPF：+all・?all・all の指定なしは C。複数の SPF レコードは D（構文エラー扱い）。
// - DMARC：p の値が無い、または不正なら D。複数のレコードは D。
// - CSP：script-src（無ければ default-src）のワイルドカードは B。S の条件外。
// - Cookie：HttpOnly がないものは B。
// - HSTS：max-age が解釈できなければ D。

export const GRADE_RANK = Object.freeze({ S: 5, A: 4, B: 3, C: 2, D: 1 });
export const UNCONFIRMED = '未確認';
export const NOT_APPLICABLE = '対象外';
export const WITHHELD = '判定不能';
const REFERENCE = '参考';
// 総合等級を付けるために、未確認が無いことを求める分野（Web 簡易診断の必須分野と同じ考え方）。
const REQUIRED_AREAS = Object.freeze(['通信の暗号化', '安全なブラウザ設定']);

// 簡易診断（CLI）の評価規則。等級は規則で決め、数値の点数は使わない（REPORT_DESIGN.md §5）。
export const EVALUATION_METHOD = Object.freeze({
  version: '簡易診断の評価規則 v2（2026-12-12）',
  rules: Object.freeze([
    '項目等級は REPORT_DESIGN.md §3 の規則（暫定規則を含む）で決めます。',
    '分野等級は項目等級の最も低いもの、総合等級は分野等級の最も低いものに合わせます。',
    '未確認の項目は最低等級として扱わず、等級の計算から除きます。未確認がある分野と総合は A を上限とします。',
    `${REQUIRED_AREAS.join('・')}の項目に未確認があれば、総合等級は判定不能とします。`,
    '対象外の項目は等級の計算と上限に入れません。参考項目は総合に含めません。',
    '取得できなかった応答（ヘッダー、HTML、Set-Cookie）は、設定なしや安全とは判定せず未確認とします。',
  ]),
});

const ONE_YEAR = 31536000;
const SIX_MONTHS = 15768000;
const DAY_MS = 86400000;
const STRICT_REFERRER = Object.freeze(['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin']);

function item(fields) {
  return Object.freeze({
    id: fields.id,
    area: fields.area,
    label: fields.label,
    grade: fields.grade,
    status: fields.status ?? '',
    basis: fields.basis ?? '',
    scope: fields.scope ?? '',
    notChecked: fields.notChecked ?? '',
    source: fields.source ?? '',
    // 対象外の項目はレーダーに出さない（未確認と区別するため）。
    radar: fields.radar ?? (fields.grade !== NOT_APPLICABLE),
  });
}

// ---- 安全なブラウザ設定 ----

export function evaluateHsts(value) {
  if (!value) return { grade: 'C', status: 'Strict-Transport-Security なし' };
  // ディレクティブを区切りで読む（max-age=31536000x のような部分一致を認めない。R5-19）。
  const match = /(?:^|;)\s*max-age\s*=\s*(\d+)\s*(?=;|$)/i.exec(value);
  if (!match) return { grade: 'D', status: `解釈できない値: ${value}` };
  const maxAge = Number(match[1]);
  const includeSubDomains = /(?:^|;)\s*includesubdomains\s*(?=;|$)/i.test(value);
  if (maxAge >= ONE_YEAR && includeSubDomains) return { grade: 'S', status: `max-age=${maxAge}、includeSubDomains あり` };
  if (maxAge >= SIX_MONTHS) return { grade: 'A', status: `max-age=${maxAge}` };
  return { grade: 'B', status: `max-age=${maxAge}（短い）` };
}

// CSP を解析する。ディレクティブ名 → ソースの配列。
export function parseCsp(value) {
  const directives = {};
  for (const part of String(value ?? '').split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const [name, ...sources] = tokens;
    directives[name.toLowerCase()] = sources;
  }
  return directives;
}

function isWildcard(source) {
  if (source === '*') return true;
  if (/^https?:$/i.test(source)) return true;
  return /^(https?:\/\/)?\*\./.test(source);
}

export function evaluateCsp(value) {
  if (!value) return { grade: 'C', status: 'Content-Security-Policy なし', unsafeScript: [], wildcards: [] };
  const directives = parseCsp(value);
  const scriptSources = directives['script-src'] ?? directives['default-src'] ?? [];
  const allSources = Object.entries(directives).flatMap(([name, sources]) =>
    sources.map((source) => ({ name, source })),
  );
  const unsafe = allSources.filter(({ source }) => /^'unsafe-(inline|eval)'$/i.test(source));
  const wildcards = allSources.filter(({ source }) => isWildcard(source));
  const unsafeScript = scriptSources.filter((s) => /^'unsafe-(inline|eval)'$/i.test(s));
  const wildcardScript = scriptSources.filter(isWildcard);
  const notes = [
    unsafe.length ? `unsafe 指定: ${unsafe.map(({ name, source }) => `${name} ${source}`).join(', ')}` : '',
    wildcards.length ? `ワイルドカード: ${wildcards.length} 件` : '',
  ].filter(Boolean);
  let grade;
  if (unsafeScript.length > 0 || wildcardScript.length > 0) grade = 'B';
  else if (unsafe.length === 0 && wildcards.length === 0) grade = 'S';
  else grade = 'A';
  return {
    grade,
    status: notes.length ? notes.join('。') : '指定の過剰な許可なし',
    unsafeScript,
    wildcards: wildcards.map(({ source }) => source),
    // frame-ancestors * だけでは埋め込みを制限していない（R5-20）。
    hasFrameAncestors: 'frame-ancestors' in directives && directives['frame-ancestors'].some((s) => s !== '*'),
  };
}

export function evaluateFrame({ xfo, csp }) {
  if (csp?.hasFrameAncestors) return { grade: 'S', status: 'CSP の frame-ancestors あり' };
  if (!xfo) return { grade: 'C', status: 'X-Frame-Options なし。frame-ancestors なし' };
  const v = xfo.trim().toUpperCase();
  if (v === 'DENY' || v === 'SAMEORIGIN') return { grade: 'A', status: `X-Frame-Options: ${v}` };
  return { grade: 'B', status: `X-Frame-Options: ${xfo}（規則外。暫定で B）` };
}

export function evaluateNosniff(value) {
  if (!value) return { grade: 'C', status: 'X-Content-Type-Options なし' };
  if (value.trim().toLowerCase() === 'nosniff') return { grade: 'S', status: 'nosniff' };
  return { grade: 'C', status: `X-Content-Type-Options: ${value}（規則外。暫定で C）` };
}

export function evaluateReferrer(value) {
  if (!value) return { grade: 'C', status: 'Referrer-Policy なし' };
  const last = value.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean).pop() ?? '';
  if (STRICT_REFERRER.includes(last)) return { grade: 'S', status: `Referrer-Policy: ${last}` };
  return { grade: 'A', status: `Referrer-Policy: ${last}（strict-origin-when-cross-origin より緩い）` };
}

// ---- Cookie ----

export function evaluateCookies(setCookies, { isHttps }) {
  // 値が無い（取得していない）ことは「Set-Cookie なし」と区別する。空の配列だけを対象外にする。
  if (setCookies == null) return { grade: UNCONFIRMED, status: 'Set-Cookie を確認できず（応答を取得していない）' };
  if (setCookies.length === 0) return { grade: NOT_APPLICABLE, status: 'Set-Cookie なし' };
  const problems = [];
  let grade = 'S';
  for (const cookie of setCookies) {
    const name = cookie.split('=')[0].trim();
    // 属性名は区切りで読む（Secure-extra を Secure と数えない。R5-19）。
    const secure = /;\s*secure\s*(?=;|$)/i.test(cookie);
    const httpOnly = /;\s*httponly\s*(?=;|$)/i.test(cookie);
    const sameSite = /;\s*samesite=/i.test(cookie);
    if (isHttps && !secure) {
      problems.push(`${name}: Secure なし`);
      grade = 'C';
    } else if (!sameSite || !httpOnly) {
      problems.push(`${name}: ${!sameSite ? 'SameSite' : 'HttpOnly'} なし`);
      if (grade !== 'C') grade = 'B';
    }
  }
  return { grade, status: problems.length ? problems.join('。') : 'Secure・HttpOnly・SameSite あり' };
}

// ---- メール認証 ----

// records が null は「DNS の一時的な失敗で確認できなかった」（未確認）。[] は「レコードなし」（C）。
export function evaluateDmarc(records) {
  if (records === null) return { grade: UNCONFIRMED, status: '確認できず（DNS の一時的な失敗）', policy: null };
  // バージョンは完全一致で読む（v=DMARC10 を DMARC1 と取り違えない。R5-12）。
  const matches = (records ?? []).filter((r) => /^\s*v=DMARC1\s*(;|$)/i.test(r));
  if (matches.length === 0) return { grade: 'C', status: 'DMARC レコードなし', policy: null };
  if (matches.length > 1) return { grade: 'D', status: 'DMARC レコードが複数あり', policy: null };
  const tags = Object.fromEntries(
    matches[0].split(';').map((t) => t.trim()).filter(Boolean).map((t) => {
      const i = t.indexOf('=');
      return i < 0 ? [t.toLowerCase(), ''] : [t.slice(0, i).trim().toLowerCase(), t.slice(i + 1).trim().toLowerCase()];
    }),
  );
  const p = tags.p ?? '';
  if (!['none', 'quarantine', 'reject'].includes(p)) {
    return { grade: 'D', status: `p の値が不正または無し: "${p}"`, policy: p || null };
  }
  const grade = { reject: 'S', quarantine: 'A', none: 'B' }[p];
  return { grade, status: `p=${p}`, policy: p };
}

export function evaluateSpf(records, { dmarcPolicy, dmarcUnconfirmed = false }) {
  if (records === null) return { grade: UNCONFIRMED, status: '確認できず（DNS の一時的な失敗）' };
  // バージョンは完全一致で読む（v=spf10 を SPF と取り違えない。R5-13）。
  const matches = (records ?? []).filter((r) => /^\s*v=spf1(\s|$)/i.test(r));
  if (matches.length === 0) return { grade: 'C', status: 'SPF レコードなし' };
  if (matches.length > 1) return { grade: 'D', status: 'SPF レコードが複数あり（構文エラー扱い）' };
  const all = /(?:^|\s)([+\-~?]?)all(?=\s|$)/i.exec(matches[0]);
  const qualifier = all ? all[1] || '+' : '';
  const text = matches[0].trim();
  if (qualifier === '-') return { grade: 'S', status: `${text}` };
  if (qualifier === '~') {
    // DMARC を確認できなかった場合、~all の等級（A か B）は決められない。
    if (dmarcUnconfirmed) return { grade: UNCONFIRMED, status: `${text}（DMARC を確認できず、判定できない）` };
    const enforced = dmarcPolicy === 'quarantine' || dmarcPolicy === 'reject';
    return { grade: enforced ? 'A' : 'B', status: `${text}（DMARC: ${dmarcPolicy ?? 'なし'}）` };
  }
  return { grade: 'C', status: `${text}（許可の範囲を絞っていない。暫定で C）` };
}

export function evaluateDkim({ selector, records }) {
  if (!selector) return { grade: UNCONFIRMED, status: 'セレクタ未指定' };
  if (records === null) return { grade: UNCONFIRMED, status: `セレクタ ${selector}：確認できず（DNS の一時的な失敗）` };
  // 公開鍵の値は base64 の文字で始まる必要がある（p==== のような空の値を鍵ありと数えない。R5-15）。
  const keyed = (records ?? []).find((r) => /(?:^|;)\s*p=[A-Za-z0-9+/]+={0,2}\s*(?:;|$)/.test(r));
  if (keyed) return { grade: 'S', status: `セレクタ ${selector} の公開鍵あり` };
  return { grade: 'C', status: `セレクタ ${selector} の公開鍵なし` };
}

// ---- 通信の暗号化 ----

// 転送先の URL が、評価している同じホストか。相対 URL や解釈できない値は、同じホストとは認めない。
function sameHostOf(location, host) {
  try {
    return new URL(location).hostname.toLowerCase() === String(host).toLowerCase();
  } catch {
    return false;
  }
}

export function evaluateHttpsRedirect(redirect, host) {
  if (!redirect) return { grade: UNCONFIRMED, status: '確認できず' };
  const { status, location } = redirect;
  const toHttps = /^https:\/\//i.test(location ?? '');
  // 別のホストへの転送は、同じサイトの HTTPS への転送とは数えない（R3-15）。
  if (toHttps && host && !sameHostOf(location, host)) return { grade: 'C', status: `別のホストへ転送（応答 ${status}）` };
  if (toHttps && (status === 301 || status === 308)) return { grade: 'S', status: `${status} で HTTPS へ転送` };
  if (toHttps && (status === 302 || status === 307)) return { grade: 'A', status: `${status} で HTTPS へ転送` };
  return { grade: 'C', status: `HTTPS への転送なし（応答 ${status}）` };
}

// 接続そのものが失敗した（証明書を取得できなかった）場合は、証明書の不備（D）ではなく未確認にする（R3-18）。
const CONNECTION_FAILURES = ['timeout', 'ECONNREFUSED', 'ETIMEDOUT', 'ENOTFOUND', 'EHOSTUNREACH', 'ECONNRESET', 'EAI_AGAIN'];

export function evaluateCert(cert, now) {
  if (cert && !cert.validTo && CONNECTION_FAILURES.includes(cert.error)) {
    return { grade: UNCONFIRMED, status: `接続できず（${cert.error}）。証明書は確認できず` };
  }
  // 日付を解釈できない場合も、検証の失敗として扱う（R5-16）。
  if (!cert || cert.error || cert.authorized === false || !(cert.validTo instanceof Date) || Number.isNaN(cert.validTo.getTime())) {
    return { grade: 'D', status: `検証に失敗: ${cert?.error ?? '不明'}` };
  }
  const daysLeft = Math.floor((cert.validTo.getTime() - now.getTime()) / DAY_MS);
  if (daysLeft < 0) return { grade: 'D', status: '期限切れ' };
  if (daysLeft >= 60) return { grade: 'S', status: `残り ${daysLeft} 日` };
  if (daysLeft >= 30) return { grade: 'B', status: `残り ${daysLeft} 日` };
  return { grade: 'C', status: `残り ${daysLeft} 日` };
}

export function evaluateMixed(mixedUrls) {
  // HTML を走査していない（値が無い）場合は、混在コンテンツなし（S）と判定しない。
  if (!Array.isArray(mixedUrls)) return { grade: UNCONFIRMED, status: 'HTML を確認できず、http の読み込みの有無を判定していない' };
  if (mixedUrls.length === 0) return { grade: 'S', status: 'http の読み込みなし' };
  return { grade: 'C', status: `http の読み込み ${mixedUrls.length} 件` };
}

// ---- ソフトウェア（JavaScript ライブラリ）----
// 状態の分け方（REPORT_DESIGN.md §3「検出したソフトウェア」の表に従い、理由を status に書く）：
// - 対象外：トップページが読む同一オリジンの JS が 0 件。検査の対象がなく、radar にも出さない。
// - 未確認：検査を完了できない（Retire.js の結果がない、エラー）、または版を取得できない。
//   Retire.js の照合は版付きの署名で行うため、「検出なし」は「ライブラリがない」の証明ではない。
//   未確認にすると総合は A が上限になり、判定を甘くしない。
// - A：版を取得し、既知データと一致しない（照合範囲内）。
// - C：版を取得し、既知データと一致する（該当の可能性。修正の有無は未確認）。
// 版が無い検出は、版不明として数える（評価しない）。

const UNVERSIONED = '版不明';

function hasVersion(result) {
  return typeof result.version === 'string' && result.version.trim() !== '';
}

// 絶対パスは末尾のファイル名だけにする（報告書に端末の場所を出さない）。
export function scrubPaths(text) {
  return String(text ?? '')
    .replace(/(?:<[a-z]+>)?(?:\/[^\s'"`]*)+/g, (path) => `…/${path.split('/').pop()}`)
    .replace(/\s+/g, ' ')
    .trim();
}

function shortText(text, limit = 160) {
  const s = scrubPaths(text);
  return s.length > limit ? `${s.slice(0, limit)}…` : s;
}

// scan：{ sameOriginCount（HTML が読む同一オリジンの JS の数）, fetchedCount（取得できた数）, error（実行の失敗の文面） }。
// 値が無い（undefined）ものは、その確認をしなかったものとして扱う。
export function evaluateJsLibraries(retire, scan = {}) {
  if (scan.sameOriginCount === 0) {
    return { grade: NOT_APPLICABLE, status: '対象外。トップページが読む同一オリジンの JS がなく、検査の対象がない', basis: '', radar: false };
  }
  if (scan.sameOriginCount > 0 && scan.fetchedCount === 0) {
    return { grade: UNCONFIRMED, status: `同一オリジンの JS ${scan.sameOriginCount} 件を取得できず、検査していない` };
  }
  if (!retire) {
    const reason = scan.error ? `Retire.js を実行できなかった（${shortText(scan.error)}）` : 'Retire.js の結果を取得していない';
    return { grade: UNCONFIRMED, status: `${reason}。版を確認できず評価していない` };
  }
  const results = (retire.data ?? []).flatMap((f) => f.results ?? []);
  const errors = (retire.errors ?? []).map((e) => shortText(e));
  const missing = scan.sameOriginCount > 0 && scan.fetchedCount !== undefined ? Math.max(0, scan.sameOriginCount - scan.fetchedCount) : 0;
  const basis = results.map((r) => `${r.component} ${hasVersion(r) ? r.version : UNVERSIONED}（${r.detection ?? '署名'}）`).join('、');
  const versioned = results.filter(hasVersion);
  const vulnerable = versioned.filter((r) => (r.vulnerabilities ?? []).length > 0);
  const names = (list) => list.map((r) => `${r.component} ${r.version}`).join(', ');
  if (vulnerable.length > 0) {
    const gaps = [errors.length > 0 ? `Retire.js のエラー ${errors.length} 件` : '', missing > 0 ? `未取得の JS ${missing} 件` : ''].filter(Boolean);
    const partial = gaps.length > 0 ? `。照合は一部のみ（${gaps.join('、')}）` : '';
    return { grade: 'C', status: `Retire.js の既知データと版が一致（該当の可能性）: ${names(vulnerable)}。修正の有無は未確認。KEV の照合は未実施${partial}`, basis };
  }
  if (errors.length > 0 || missing > 0) {
    const parts = [];
    if (errors.length > 0) {
      const more = errors.length > 1 ? ` ほか ${errors.length - 1} 件` : '';
      parts.push(`Retire.js がエラーを返したため照合を完了できていない（${errors[0]}${more}）`);
    }
    if (missing > 0) parts.push(`同一オリジンの JS のうち ${missing} 件を取得できず、照合を完了できていない`);
    return { grade: UNCONFIRMED, status: parts.join('。'), basis };
  }
  if (versioned.length > 0) {
    const unversioned = results.length - versioned.length;
    const note = unversioned > 0 ? `。版を取得できなかった ${unversioned} 件は評価していない` : '';
    return { grade: 'A', status: `版を取得した ${versioned.length} 件（${names(versioned)}）は既知データと一致しない（照合範囲内）${note}`, basis };
  }
  if (results.length > 0) {
    return { grade: UNCONFIRMED, status: `ライブラリの署名を ${results.length} 件検出したが、版を取得できず評価していない`, basis };
  }
  return { grade: UNCONFIRMED, status: '版付きの既知の署名に一致するライブラリは検出されず、評価していない（署名に合わないライブラリの有無は判定できない）', basis: '' };
}

// ---- 集約（REPORT_DESIGN.md §4）----

// 分野の等級は、項目等級の最も低いものに合わせる。未確認が一つでもあれば A が上限。
export function aggregate(items) {
  const areas = {};
  for (const it of items) {
    if (it.grade === REFERENCE) continue;
    (areas[it.area] ??= []).push(it);
  }
  const areaResults = Object.entries(areas).map(([name, members]) => {
    // 全項目が対象外の分野は「対象外」（等級は付けない）。
    const applicable = members.filter((m) => m.grade !== NOT_APPLICABLE);
    if (applicable.length === 0) {
      return { name, grade: NOT_APPLICABLE, unconfirmed: false, counts: countGrades(members) };
    }
    const graded = applicable.filter((m) => m.grade in GRADE_RANK);
    const unconfirmed = applicable.some((m) => m.grade === UNCONFIRMED);
    const lowest = graded.reduce(
      (min, m) => (min === null || GRADE_RANK[m.grade] < GRADE_RANK[min] ? m.grade : min),
      null,
    );
    return { name, grade: capGrade(lowest, unconfirmed), unconfirmed, counts: countGrades(applicable) };
  });
  const anyUnconfirmed = areaResults.some((a) => a.unconfirmed);
  // 総合は、等級の付いた分野の中で最も低いもの。未確認の分野は下限の計算から外し、上限 A で示す。
  const overallLowest = areaResults
    .filter((a) => a.grade in GRADE_RANK)
    .reduce((min, a) => (min === null || GRADE_RANK[a.grade] < GRADE_RANK[min] ? a.grade : min), null);
  const capped = capGrade(overallLowest, anyUnconfirmed);
  // 必須の分野に未確認があれば、確認できた分野だけで総合等級を付けない（判定不能）。
  const withheldAreas = areaResults.filter((a) => REQUIRED_AREAS.includes(a.name) && a.unconfirmed);
  const unconfirmedAreas = areaResults.filter((a) => a.unconfirmed).map((a) => a.name);
  let overallStatus = 'final';
  let overallReasons = [];
  if (withheldAreas.length || capped === UNCONFIRMED) {
    overallStatus = 'withheld';
    overallReasons = withheldAreas.length
      ? withheldAreas.map((a) => `${a.name}に未確認の項目があるため、総合等級は判定不能です。`)
      : ['等級を付けられる項目がないため、総合等級は判定不能です。'];
  } else if (anyUnconfirmed) {
    overallStatus = 'capped';
    overallReasons = [`未確認の項目がある分野（${unconfirmedAreas.join('、')}）のため、総合等級の上限を A とします。`];
  }
  const countOf = (predicate) => items.filter(predicate).length;
  return {
    areas: areaResults,
    overall: overallStatus === 'withheld' ? (withheldAreas.length ? WITHHELD : UNCONFIRMED) : capped,
    overallStatus,
    overallReasons,
    unconfirmedCount: countOf((i) => i.grade === UNCONFIRMED),
    coverage: {
      graded: countOf((i) => i.grade in GRADE_RANK),
      unconfirmed: countOf((i) => i.grade === UNCONFIRMED),
      notApplicable: countOf((i) => i.grade === NOT_APPLICABLE),
      reference: countOf((i) => i.grade === REFERENCE),
      total: items.length,
    },
    method: EVALUATION_METHOD.version,
  };
}

function capGrade(grade, unconfirmed) {
  if (grade === null) return UNCONFIRMED;
  if (unconfirmed && GRADE_RANK[grade] > GRADE_RANK.A) return 'A';
  return grade;
}

function countGrades(members) {
  const counts = { S: 0, A: 0, B: 0, C: 0, D: 0, [UNCONFIRMED]: 0 };
  for (const m of members) {
    if (m.grade in counts) counts[m.grade] += 1;
  }
  return counts;
}

// ---- 全体の評価 ----

// 入力（取得済みの値）から、項目・分野・総合の結果を作る。
export function evaluateSite(input) {
  // 応答ヘッダーそのものが無い（取得していない）場合は、各ヘッダーを「なし」ではなく未確認にする。
  const headersKnown = input.headers !== null && typeof input.headers === 'object';
  const headers = headersKnown ? input.headers : {};
  const fromHeaders = (result) => (headersKnown ? result : { grade: UNCONFIRMED, status: '応答ヘッダーを取得できず、判定していない' });
  const csp = evaluateCsp(headers['content-security-policy']);
  const dmarc = evaluateDmarc(input.dns?.dmarc);
  const spf = evaluateSpf(input.dns?.spf, { dmarcPolicy: dmarc.policy, dmarcUnconfirmed: dmarc.grade === UNCONFIRMED });
  // 未指定（undefined）は記録なしとして扱い、null（確認できず）はそのまま渡す（?? [] で潰さない）。
  const dkim = evaluateDkim({ selector: input.dkimSelector, records: input.dns?.dkim });
  const scripts = input.html?.externalScripts ?? [];
  const items = [
    item({ id: 'spf', area: 'メール認証', label: 'SPF', ...spf, scope: 'DNS の公開 TXT レコード', notChecked: '実際の送信の認証結果、DNS ルックアップ数の上限', source: 'DNS の公開レコード' }),
    item({ id: 'dmarc', area: 'メール認証', label: 'DMARC', ...dmarc, scope: 'DNS の公開 TXT レコード（_dmarc）', notChecked: 'rua の送信先、実際の受信結果', source: 'DNS の公開レコード' }),
    item({ id: 'dkim', area: 'メール認証', label: 'DKIM', ...dkim, scope: '指定したセレクタの公開鍵', notChecked: 'セレクタ未指定の場合は、探さない（推測しない）', source: 'DNS の公開レコード' }),
    item({ id: 'https', area: '通信の暗号化', label: 'HTTPS転送', ...evaluateHttpsRedirect(input.httpRedirect, input.host), scope: 'http の応答 1 件', notChecked: '転送先の内容', source: 'HTTP 応答' }),
    item({ id: 'cert', area: '通信の暗号化', label: '証明書', ...evaluateCert(input.cert, input.now), scope: 'TLS 接続の証明書 1 件', notChecked: '暗号スイート（testssl で確認）', source: 'TLS 接続' }),
    item({ id: 'mixed', area: '通信の暗号化', label: '混在コンテンツ', ...evaluateMixed(input.html?.mixedContent), scope: 'トップページの HTML', notChecked: 'JS が動的に読む先', source: 'HTML' }),
    item({ id: 'hsts', area: '安全なブラウザ設定', label: 'HSTS', ...fromHeaders(evaluateHsts(headers['strict-transport-security'])), scope: 'トップページの応答ヘッダ', notChecked: 'プリロード登録の状態', source: 'HTTP 応答' }),
    item({ id: 'csp', area: '安全なブラウザ設定', label: 'CSP', ...fromHeaders(csp), scope: 'トップページの応答ヘッダ', notChecked: '読み込み後の実際の違反', source: 'HTTP 応答' }),
    item({ id: 'frame', area: '安全なブラウザ設定', label: '埋め込み制限', ...fromHeaders(evaluateFrame({ xfo: headers['x-frame-options'], csp })), scope: 'トップページの応答ヘッダ', notChecked: '', source: 'HTTP 応答' }),
    item({ id: 'nosniff', area: '安全なブラウザ設定', label: 'nosniff', ...fromHeaders(evaluateNosniff(headers['x-content-type-options'])), scope: 'トップページの応答ヘッダ', notChecked: '', source: 'HTTP 応答' }),
    item({ id: 'referrer', area: '安全なブラウザ設定', label: 'Referrer-Policy', ...fromHeaders(evaluateReferrer(headers['referrer-policy'])), scope: 'トップページの応答ヘッダ', notChecked: '', source: 'HTTP 応答' }),
    item({
      id: 'js',
      area: 'ソフトウェア',
      label: 'JSライブラリ',
      ...evaluateJsLibraries(input.retire, {
        sameOriginCount: input.html?.sameOriginScripts?.length,
        fetchedCount: input.jsFetched,
        error: input.retireError,
      }),
      scope: 'トップページが読む同一オリジンの JS',
      notChecked: '第三者の JS、KEV・EOL の照合',
      source: 'Retire.js（DB 照合）',
    }),
  ];
  // Cookie の分野は、Set-Cookie が無いときも「対象外」として表に出す（REPORT_DESIGN.md §4）。
  const cookies = evaluateCookies(input.setCookies, { isHttps: input.isHttps });
  items.push(item({ id: 'cookie', area: 'Cookie', label: 'Cookie', ...cookies, scope: 'トップページの Set-Cookie', notChecked: '', source: 'HTTP 応答' }));
  const result = aggregate(items);
  return { items, ...result, references: referenceItems(input, scripts, headers, headersKnown) };
}

// 等級の付かない参考項目（総合に含めない）。
function referenceItems(input, scripts, headers, headersKnown = true) {
  const header = (name, absent, present = (value) => value) => {
    if (!headersKnown) return '未確認（応答ヘッダーを取得できず）';
    return headers[name] ? present(headers[name]) : absent;
  };
  // 分子も外部スクリプトに限る（分母と同じ対象。R5-21）。
  const withIntegrity = scripts.filter((s) => s.external && s.integrity).length;
  const caa = input.dns?.caa;   // null は確認できず。undefined と [] は「なし」。
  const caaText = caa === null ? '確認できず（DNS の一時的な失敗）' : caa?.length ? caa.join('、') : 'なし（参考）';
  return Object.freeze([
    { label: '外部スクリプトの読み込み元', value: `${new Set(scripts.filter((s) => s.external).map((s) => s.host)).size} ホスト` },
    { label: 'SRI（外部スクリプト）', value: `${withIntegrity} / ${scripts.filter((s) => s.external).length} 件に integrity あり（参考。動的スクリプトには付けられないことが多い）` },
    { label: 'CAA', value: caaText },
    { label: 'Permissions-Policy', value: header('permissions-policy', 'なし（参考）') },
    { label: 'X-XSS-Protection（廃止）', value: header('x-xss-protection', 'なし', (value) => `${value}（廃止されたヘッダ。等級なし）`) },
    { label: 'Server', value: header('server', 'なし') },
    { label: 'DNSSEC', value: '未確認（この PoC では確認しない）' },
    { label: 'ブラックリスト', value: '未確認（外部照会は行わない）' },
  ]);
}
