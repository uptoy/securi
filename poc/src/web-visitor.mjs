// 訪問イベントの収集補助 (設計資料04・05)。
//
// 収集は呼び出し側の機能フラグ (既定無効) が握る。本モジュールは
// User-Agentの粗い分類、参照元のホスト化、UTMの許可リスト化だけを行い、
// 生IP・GPS・指紋情報には触れない。
import { hashAuditOwner } from './web-db.mjs';
export function parseUserAgentFamily(userAgent) {
    if (userAgent === undefined || userAgent.trim() === '') {
        return { browserFamily: 'unknown', deviceKind: 'unknown' };
    }
    const ua = userAgent.toLowerCase();
    const isBot = /bot|crawler|spider|preview|monitor|pingdom|uptime/u.test(ua);
    let browserFamily = 'other';
    if (isBot)
        browserFamily = 'bot';
    else if (ua.includes('edg/') || ua.includes('edge/'))
        browserFamily = 'edge';
    else if (ua.includes('firefox/'))
        browserFamily = 'firefox';
    else if (ua.includes('chrome/') || ua.includes('chromium/'))
        browserFamily = 'chrome';
    else if (ua.includes('safari/'))
        browserFamily = 'safari';
    let deviceKind = 'desktop';
    if (isBot)
        deviceKind = 'bot';
    else if (/mobile|android|iphone|ipad|ipod/u.test(ua))
        deviceKind = 'mobile';
    return { browserFamily, deviceKind };
}
/** 参照元URLからホスト名だけを取り出す (パス・クエリ・認証情報は落とす)。 */
export function sanitizeReferrerHost(referrer) {
    if (referrer === undefined || referrer.trim() === '')
        return '';
    try {
        return new URL(referrer).hostname.toLowerCase().slice(0, 253);
    }
    catch {
        return '';
    }
}
const UTM_VALUE = /^[A-Za-z0-9_-]{1,64}$/u;
/** UTMは許可キーと安全な文字だけを通す (秘密を含み得る値は落とす)。 */
export function parseUtmParams(urlString) {
    if (urlString === undefined || urlString.trim() === '')
        return {};
    let url;
    try {
        url = new URL(urlString);
    }
    catch {
        return {};
    }
    const pick = (key) => {
        const value = url.searchParams.get(key);
        return value !== null && UTM_VALUE.test(value) ? value : undefined;
    };
    const source = pick('utm_source');
    const medium = pick('utm_medium');
    const campaign = pick('utm_campaign');
    let params = {};
    if (source !== undefined)
        params = { ...params, source };
    if (medium !== undefined)
        params = { ...params, medium };
    if (campaign !== undefined)
        params = { ...params, campaign };
    return params;
}
/** 収集フラグが有効なときだけ呼ぶこと。セッションは所有者ハッシュで表す。 */
export function buildUsageEvent(input) {
    const family = parseUserAgentFamily(input.userAgent);
    const referrerHost = sanitizeReferrerHost(input.referrer);
    const base = {
        ts: input.ts,
        sessionHash: hashAuditOwner(input.owner),
        event: input.event,
        browserFamily: family.browserFamily,
        deviceKind: family.deviceKind,
    };
    const withMode = input.mode !== undefined && input.mode !== ''
        ? { ...base, mode: input.mode }
        : base;
    return referrerHost !== '' ? { ...withMode, referrerHost } : withMode;
}
