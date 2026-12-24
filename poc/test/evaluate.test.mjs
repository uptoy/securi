import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateHsts, evaluateCsp, evaluateFrame, evaluateNosniff, evaluateReferrer, evaluateCookies, evaluateDmarc, evaluateSpf, evaluateDkim, evaluateHttpsRedirect, evaluateCert, evaluateMixed, evaluateJsLibraries, aggregate, evaluateSite, UNCONFIRMED, NOT_APPLICABLE, WITHHELD, EVALUATION_METHOD, } from '../src/evaluate.mjs';
import { EventEmitter } from 'node:events';
import { cspScriptWeaknesses, runPassiveAudit } from '../src/web-passive.mjs';
import { isRecord } from '../src/web-types.mjs';
const NOW = new Date('2026-12-12T00:00:00Z');
const daysFromNow = (n) => new Date(NOW.getTime() + n * 86400000);
// テスト用の実 RSA 公開鍵（SPKI DER の base64）。ビット数ごとの等級確認に使う（T-012）。
const RSA2048 = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwkbYfXnwMtcuH5G2WHzleWuMgukwRyVkuKS4e85KyzxYzyrIY+/zsHpKGQoB2tWhNoBKNK6++bXBTjaGYYL004BaxlvUr5ovg211804cPheAHsf++4/PqLIhpl+8tu0i/3VxbNf4HogqjtTkOW+anh76sZk16RqHI/9BZWS8cz0mu0lcYg9CLlP6cv3/H/c1Gxeh9D5EFEOqV31dnG1XM9CrCPsNiEEmsmyGrXTzrxdldR3KqekCfBiDqz1kApve4G831UZl/3sug3fnomQprPxIUMhaaFaKxUCa+X6RNI+TyPW77IRY4YTk4Lna7R6RaHqwLUiEvgFHXErpwT49LQIDAQAB';
const RSA1024 = 'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCzeGHtjYdVrG50hLaoyDwUPFJ45q8JJVW2jLnNyhLMypWrP4GijBKO9bEX4q6Ufw2CRlTlSdUZ6AcSbVPpOh5Z7V5JaKeITPvY3+ZxJJPSSfHtFLj/1zn/k5+P5/m3BViZHmyU6Baf9zc+f3kjPETNXoZXafSsS1pCqHithPUlJwIDAQAB';
const RSA512 = 'MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMs+U5wW3fEYxIePZfdCISQzEhHuRC1Nw6io7azaN3UeFAUwSLu2tJNb80yrr16nffhwXHQw2FFO/dW3Ki+UrncCAwEAAQ==';
// ---- 型境界の検証用ヘルパー（不正型の引数は unknown 経由で呼ぶ） ----
function isGradeLabel(value) {
    return value === 'S' || value === 'A' || value === 'B' || value === 'C' || value === 'D'
        || value === UNCONFIRMED || value === NOT_APPLICABLE || value === WITHHELD || value === '参考';
}
function gradeResultFrom(value) {
    if (!isRecord(value))
        assert.fail('grade result must be an object');
    const grade = value['grade'];
    const status = value['status'];
    if (!isGradeLabel(grade))
        assert.fail('grade result grade must be a grade label');
    if (typeof status !== 'string')
        assert.fail('grade result status must be a string');
    return { grade, status };
}
function callFunction(fn, args) {
    if (typeof fn !== 'function')
        assert.fail('call target must be a function');
    const result = Reflect.apply(fn, undefined, [...args]);
    return result;
}
// evaluateCookies へ輸送形式つきで渡す旧呼び出し形（第2引数は実行時無視される）を再現する。
function cookiesResult(setCookies, isHttps) {
    const fn = evaluateCookies;
    const raw = callFunction(fn, [setCookies, { isHttps }]);
    return gradeResultFrom(raw);
}
function isUnknownArray(value) {
    return Array.isArray(value);
}
function isGradeCounts(value) {
    if (!isRecord(value))
        return false;
    return typeof value['S'] === 'number' && typeof value['A'] === 'number'
        && typeof value['B'] === 'number' && typeof value['C'] === 'number'
        && typeof value['D'] === 'number' && typeof value[UNCONFIRMED] === 'number';
}
function isCoverage(value) {
    if (!isRecord(value))
        return false;
    return typeof value['graded'] === 'number' && typeof value['unconfirmed'] === 'number'
        && typeof value['notApplicable'] === 'number' && typeof value['reference'] === 'number'
        && typeof value['total'] === 'number';
}
function isAreaResult(value) {
    if (!isRecord(value))
        return false;
    return typeof value['name'] === 'string' && isGradeLabel(value['grade'])
        && typeof value['unconfirmed'] === 'boolean' && isGradeCounts(value['counts']);
}
function isAggregateResult(value) {
    if (!isRecord(value))
        return false;
    const areas = value['areas'];
    const reasons = value['overallReasons'];
    return isUnknownArray(areas) && areas.every((area) => isAreaResult(area))
        && isGradeLabel(value['overall']) && typeof value['overallStatus'] === 'string'
        && isUnknownArray(reasons) && reasons.every((reason) => typeof reason === 'string')
        && typeof value['unconfirmedCount'] === 'number' && isCoverage(value['coverage'])
        && typeof value['method'] === 'string';
}
// aggregate へ項目の一部だけ（未知の等級表記を含む）を渡す旧呼び出し形を再現する。
function aggregateLoose(items) {
    const raw = callFunction(aggregate, [items]);
    if (!isAggregateResult(raw))
        assert.fail('aggregate result must be valid');
    return raw;
}
function reasonAt(reasons, index) {
    const reason = reasons[index];
    if (reason === undefined)
        assert.fail('overall reason must exist');
    return reason;
}
/** headers / html を取得していない入力にする（欄を落として未取得のまま渡す）。 */
function withoutHeadersAndHtml(input) {
    const copy = { ...input };
    delete copy.headers;
    delete copy.html;
    return copy;
}
test('HSTS：1 年以上かつ includeSubDomains は S、6 か月以上は A、短い値は B、無しは C', () => {
    assert.equal(evaluateHsts('max-age=31536000; includeSubDomains; preload').grade, 'S');
    assert.equal(evaluateHsts('max-age=15768000').grade, 'A');
    assert.equal(evaluateHsts('max-age=3600').grade, 'B');
    assert.equal(evaluateHsts(undefined).grade, 'C');
    assert.equal(evaluateHsts('max-age=abc').grade, 'D');
});
test('HSTS：重複ディレクティブと解釈できないディレクティブは D（重複を無視すれば S になる値でも）', () => {
    assert.equal(evaluateHsts('max-age=31536000; max-age=31536000; includeSubDomains').grade, 'D');
    assert.equal(evaluateHsts('max-age=31536000; includeSubDomains; includeSubDomains').grade, 'D');
    assert.equal(evaluateHsts('max-age=31536000; includeSubDomains; preload extra').grade, 'D');
    assert.equal(evaluateHsts('max-age=31536000; includeSubDomains; =oops').grade, 'D');
});
test('CSP：過剰な許可がなければ S、style-src だけの unsafe-inline は A、script の unsafe は B、無しは C', () => {
    assert.equal(evaluateCsp("default-src 'self'; script-src 'self'").grade, 'S');
    assert.equal(evaluateCsp("default-src 'self'; script-src 'self' 'nonce-abc'; style-src 'self' 'unsafe-inline'").grade, 'A');
    assert.equal(evaluateCsp("script-src 'self' 'unsafe-inline'").grade, 'B');
    // https://*.example.com は web-passive のワイルドカード語彙では弱さに数えない（* の直後の . が境界）。
    assert.equal(evaluateCsp("script-src 'self' https://*.example.com").grade, 'S');
    assert.equal(evaluateCsp("default-src 'self'; connect-src https://*.example.com; script-src 'self'").grade, 'S');
    assert.equal(evaluateCsp(undefined).grade, 'C');
});
// web-passive cspScriptWeaknesses との一致行列（AK77）：弱さの有無が evaluateCsp の B と一致する。
test('CSP：script 系の弱さは web-passive cspScriptWeaknesses と一致する（フォールバック・nonce・語彙・境界）', () => {
    const cases = [
        // script-src-elem / script-src-attr のフォールバック解決
        ["script-src 'self'; script-src-elem 'unsafe-inline'", 'B'],
        ["script-src 'self'; script-src-attr 'unsafe-inline'", 'B'],
        ["script-src 'unsafe-inline'; script-src-elem 'self'", 'B'],
        ["script-src-elem 'unsafe-eval'", 'B'],
        ['script-src-attr *', 'B'],
        ["default-src 'unsafe-inline'", 'B'],
        ["script-src-elem 'self'; script-src-attr 'self'; script-src 'self'; default-src *", 'A'],
        // 有効な nonce・ハッシュによる 'unsafe-inline' 抑制
        ["script-src 'unsafe-inline' 'nonce-abc123'", 'S'],
        ["script-src 'unsafe-inline' 'sha256-AbC123+/=='", 'S'],
        ["script-src 'unsafe-inline' 'nonce-'", 'B'],
        ["script-src 'unsafe-inline'; script-src-elem 'unsafe-inline' 'nonce-abc123'", 'B'],
        ["script-src 'unsafe-inline' 'nonce-abc'; script-src-elem 'self'", 'S'],
        ["script-src 'unsafe-eval' 'nonce-abc'", 'B'],
        // data: / blob: もワイルドカード系の弱さ
        ['script-src data:', 'B'],
        ['script-src blob:', 'B'],
        ['script-src-elem data:', 'B'],
        // ワイルドカード境界：https://*.example.com は弱さでない
        ['script-src https://*.example.com', 'S'],
        ['script-src *.example.com', 'S'],
        ['script-src https://*', 'B'],
        ['script-src https://*:8080', 'B'],
        ['script-src http://*', 'B'],
        // 対照：http: は弱さ、https: 単体は語彙に入らない。style のみは弱さでない（従来どおり A）。
        ['script-src http:', 'B'],
        ['script-src https:', 'S'],
        ["SCRIPT-SRC 'UNSAFE-INLINE'", 'B'],
        ["style-src 'unsafe-inline'", 'A'],
        ["script-src 'self'; script-src 'unsafe-inline' *", 'S'],
    ];
    for (const [value, grade] of cases) {
        const weakness = cspScriptWeaknesses(value);
        const passiveWeak = weakness.unsafeInline || weakness.unsafeEval || weakness.wildcard;
        const result = evaluateCsp(value);
        assert.equal(result.grade, grade, value);
        assert.equal(result.grade === 'B', passiveWeak, value);
    }
    assert.deepEqual(evaluateCsp("script-src 'unsafe-inline' 'nonce-abc123'").unsafeScript, []);
});
test('埋め込み制限：frame-ancestors は S、X-Frame-Options は DENY か SAMEORIGIN なら A、無しは C', () => {
    assert.equal(evaluateFrame({ xfo: undefined, csp: { hasFrameAncestors: true } }).grade, 'S');
    assert.equal(evaluateFrame({ xfo: 'SAMEORIGIN', csp: { hasFrameAncestors: false } }).grade, 'A');
    assert.equal(evaluateFrame({ xfo: undefined, csp: { hasFrameAncestors: false } }).grade, 'C');
});
// web-passive frameCheck と同じ意味：重複は先頭、* を含めば review 相当（保護なし）、含まなければ observed 相当（保護あり）。
test('埋め込み制限：重複した frame-ancestors は先頭が有効で、* を含めば制限なし', () => {
    const dupStarFirst = evaluateCsp("frame-ancestors *; frame-ancestors 'none'");
    assert.equal(dupStarFirst.hasFrameAncestors, false);
    assert.equal(evaluateFrame({ xfo: undefined, csp: dupStarFirst }).grade, 'C');
    const dupNoneFirst = evaluateCsp("frame-ancestors 'none'; frame-ancestors *");
    assert.equal(dupNoneFirst.hasFrameAncestors, true);
    assert.equal(evaluateFrame({ xfo: undefined, csp: dupNoneFirst }).grade, 'S');
    const starSelf = evaluateCsp("frame-ancestors * 'self'");
    assert.equal(starSelf.hasFrameAncestors, false);
    assert.equal(evaluateFrame({ xfo: undefined, csp: starSelf }).grade, 'C');
    // AK317: https: のようなスキーム指定は許可として数える（AK316 R1）。
    // 具体ホストの指定は従来どおり制限として数える。
    assert.equal(evaluateCsp('frame-ancestors https:').hasFrameAncestors, false);
    assert.equal(evaluateCsp('frame-ancestors https:').frameAncestorsAllows, true);
    assert.equal(evaluateCsp('frame-ancestors https://example.com').hasFrameAncestors, true);
});
// Node は重複した CSP ヘッダーをカンマで結合する。カンマ区切りでも先頭が有効（web-passive と同じ）。
test('埋め込み制限：カンマで結合した frame-ancestors は先頭が有効で、CSP が無ければ false', () => {
    const commaNoneFirst = evaluateCsp("frame-ancestors 'none', frame-ancestors *");
    assert.equal(commaNoneFirst.hasFrameAncestors, true);
    assert.equal(evaluateFrame({ xfo: undefined, csp: commaNoneFirst }).grade, 'S');
    const commaStarFirst = evaluateCsp("frame-ancestors *, frame-ancestors 'none'");
    assert.equal(commaStarFirst.hasFrameAncestors, false);
    assert.equal(evaluateFrame({ xfo: undefined, csp: commaStarFirst }).grade, 'C');
    assert.equal(evaluateCsp("default-src 'self', frame-ancestors 'none'").hasFrameAncestors, true);
    assert.equal(evaluateCsp("frame-ancestors 'none', default-src 'self'").hasFrameAncestors, true);
    assert.equal(evaluateCsp(undefined).hasFrameAncestors, false);
});
test('埋め込み制限：規則外の X-Frame-Options 値を状態文に埋め込まない', () => {
    const marker = 'ALLOW-FROM https://example.com/private-marker';
    const result = evaluateFrame({ xfo: marker, csp: evaluateCsp("default-src 'self'") });
    assert.equal(result.grade, 'B');
    assert.ok(!JSON.stringify(result).includes('private-marker'), '生の XFO 値を出力しない');
    assert.ok(!result.status.includes(marker));
});
test('nosniff と Referrer-Policy の規則', () => {
    assert.equal(evaluateNosniff('nosniff').grade, 'S');
    assert.equal(evaluateNosniff(undefined).grade, 'C');
    assert.equal(evaluateReferrer('strict-origin-when-cross-origin').grade, 'S');
    assert.equal(evaluateReferrer('origin').grade, 'A');
    assert.equal(evaluateReferrer(undefined).grade, 'C');
});
test('CSP：制限ディレクティブが無ければ S にしない（foo-src・report-uri のみ・空白は C）', () => {
    assert.equal(evaluateCsp("foo-src 'self'").grade, 'C');
    assert.equal(evaluateCsp('report-uri https://example.com/r').grade, 'C');
    assert.equal(evaluateCsp('   ').grade, 'C');
    assert.equal(evaluateCsp('').grade, 'C');
    // R12-01: 名前だけの制限ディレクティブ（ソースなし）は資源を制限しないため C。
    assert.equal(evaluateCsp('default-src').grade, 'C');
    assert.equal(evaluateCsp('default-src').status, '制限ディレクティブにソース指定なし');
    assert.equal(evaluateCsp('script-src; default-src').grade, 'C');
    // 対照: ソース付きの制限ディレクティブがあれば従来どおり S。
    assert.equal(evaluateCsp("default-src 'self'; script-src").grade, 'S');
    assert.equal(evaluateCsp("default-src 'self'").grade, 'S');
});
// AL41 (AL13 F3): upgrade-insecure-requests・sandbox は単独では資源を制限しないため、
// それのみでは S にせず C（要確認相当）にする。資源制限ディレクティブと併記すれば従来どおり。
test('CSP：upgrade-insecure-requests・sandbox のみでは S にしない（AL41）', () => {
    assert.equal(evaluateCsp('upgrade-insecure-requests').grade, 'C');
    assert.equal(evaluateCsp('upgrade-insecure-requests').status, '資源を制限するディレクティブなし');
    assert.equal(evaluateCsp('sandbox').grade, 'C');
    assert.equal(evaluateCsp('sandbox allow-scripts allow-same-origin').grade, 'C');
    assert.equal(evaluateCsp('upgrade-insecure-requests; sandbox').grade, 'C');
    // 対照: 資源制限ディレクティブがあれば、upgrade / sandbox の併記でも従来どおり。
    assert.equal(evaluateCsp("upgrade-insecure-requests; default-src 'self'").grade, 'S');
    assert.equal(evaluateCsp("sandbox; default-src 'self'").grade, 'S');
    assert.equal(evaluateCsp("upgrade-insecure-requests; sandbox; script-src 'self'").grade, 'S');
    assert.equal(evaluateCsp("frame-ancestors 'none'").grade, 'S');
    assert.equal(evaluateCsp("object-src 'none'").grade, 'S');
});
// AK317 (AK316 R3): CSP の区切りは ASCII 空白だけ。NBSP 等の Unicode 空白を
// 区切りにした指定はブラウザーでは有効なディレクティブにならないため S にしない。
test('CSP：Unicode 空白を区切りにした指定は S にしない（ASCII 空白だけが区切り）', () => {
    for (const separator of ['\u00A0', '\x0B', '\u2028', '\u3000', '\uFEFF']) {
        assert.equal(evaluateCsp(`default-src${separator}'self'`).grade, 'C', JSON.stringify(separator));
    }
    // 対照: FF（\x0C）は CSP の ASCII 空白として有効。
    assert.equal(evaluateCsp("default-src\x0C'self'").grade, 'S');
});
test('ヘッダー配列値：CSP・nosniff・frame は結合して読み、投げない', () => {
    assert.equal(evaluateCsp(["default-src 'self'", "script-src 'self'"]).grade, 'S');
    assert.equal(evaluateCsp(["script-src 'unsafe-inline'"]).grade, 'B');
    assert.equal(evaluateNosniff(['nosniff']).grade, 'S');
    assert.equal(evaluateNosniff(['nosniff', 'nosniff']).grade, 'C');
    assert.equal(evaluateFrame({ xfo: ['DENY'], csp: evaluateCsp("default-src 'self'") }).grade, 'A');
    assert.equal(evaluateFrame({ xfo: ['DENY', 'DENY'], csp: evaluateCsp("default-src 'self'") }).grade, 'B');
    assert.equal(evaluateReferrer(['strict-origin-when-cross-origin']).grade, 'S');
    // 文字列でも配列でもない値は欠落として C にし、例外にしない。
    assert.equal(evaluateCsp(123).grade, 'C');
    assert.equal(evaluateNosniff(123).grade, 'C');
    assert.equal(evaluateFrame({ xfo: 123, csp: evaluateCsp("default-src 'self'") }).grade, 'C');
    // AK317 (AK316 R2a): String() が投げる配列要素も例外にせず欠落として読む。
    assert.equal(evaluateCsp([Object.create(null)]).grade, 'C');
    assert.equal(evaluateCsp([{ toString() { throw new Error('boom'); } }]).grade, 'C');
    assert.equal(evaluateNosniff([Object.create(null)]).grade, 'C');
    assert.equal(evaluateFrame({ xfo: [Object.create(null)], csp: evaluateCsp("default-src 'self'") }).grade, 'C');
});
test('埋め込み制限：frame-ancestors * は X-Frame-Options を上書きする', () => {
    assert.equal(evaluateFrame({ xfo: 'DENY', csp: evaluateCsp('frame-ancestors *') }).grade, 'C');
    assert.equal(evaluateFrame({ xfo: 'SAMEORIGIN', csp: evaluateCsp("frame-ancestors * 'self'") }).grade, 'C');
    assert.equal(evaluateFrame({ xfo: 'DENY', csp: evaluateCsp("frame-ancestors 'none'") }).grade, 'S');
    assert.equal(evaluateFrame({ xfo: 'DENY', csp: evaluateCsp("frame-ancestors 'self'") }).grade, 'S');
    assert.equal(evaluateFrame({ xfo: 'DENY', csp: evaluateCsp("default-src 'self'") }).grade, 'A');
    assert.equal(evaluateFrame({ xfo: 'ALLOWALL', csp: evaluateCsp("frame-ancestors 'none'") }).grade, 'S');
    // AK317 (AK316 R1): スキーム指定・ホストワイルドカードも * と同じく XFO を上書きする。
    for (const fa of ['https:', 'http:', 'https://*', 'http://*', 'HTTPS:', "https: 'self'", 'https://*:443']) {
        assert.equal(evaluateFrame({ xfo: 'DENY', csp: evaluateCsp(`frame-ancestors ${fa}`) }).grade, 'C', fa);
    }
    // 制限的な指定は DENY が無くても S のまま（具体ホスト・サブドメイン指定を含む）。
    for (const fa of ["'none'", "'self'", 'https://example.com', '*.example.com', 'https://*.example.com']) {
        assert.equal(evaluateFrame({ xfo: undefined, csp: evaluateCsp(`frame-ancestors ${fa}`) }).grade, 'S', fa);
    }
    // 空の frame-ancestors は従来どおり XFO 側で判定する（救済は維持）。
    assert.equal(evaluateFrame({ xfo: 'DENY', csp: evaluateCsp('frame-ancestors') }).grade, 'A');
    // 従来の直接呼び出し互換: hasFrameAncestors だけのオブジェクトは XFO で判定する。
    assert.equal(evaluateFrame({ xfo: 'DENY', csp: { hasFrameAncestors: false } }).grade, 'A');
});
test('Cookie：対象外、三つ揃えば S、SameSite なしは B、https で Secure なしは C', () => {
    assert.equal(cookiesResult([], true).grade, '対象外');
    assert.equal(cookiesResult(['a=1; Secure; HttpOnly; SameSite=Lax'], true).grade, 'S');
    assert.equal(cookiesResult(['a=1; Secure; HttpOnly'], true).grade, 'B');
    assert.equal(cookiesResult(['a=1; HttpOnly; SameSite=Lax'], true).grade, 'C');
});
test('DMARC：reject は S、quarantine は A、none は B、無しは C、不正な p と複数は D', () => {
    assert.equal(evaluateDmarc(['v=DMARC1; p=reject']).grade, 'S');
    assert.equal(evaluateDmarc(['v=DMARC1; p=quarantine']).grade, 'A');
    assert.equal(evaluateDmarc(['v=DMARC1; p=none; rua=mailto:x@example.com']).grade, 'B');
    assert.equal(evaluateDmarc([]).grade, 'C');
    assert.equal(evaluateDmarc(['v=DMARC1; p=weird']).grade, 'D');
    assert.equal(evaluateDmarc(['v=DMARC1; p=none', 'v=DMARC1; p=reject']).grade, 'D');
});
test('SPF：-all は S、~all は DMARC の値で A か B、+all は C、無しは C、複数は D', () => {
    assert.equal(evaluateSpf(['v=spf1 include:spf.example.com -all'], { dmarcPolicy: 'none' }).grade, 'S');
    assert.equal(evaluateSpf(['v=spf1 ~all'], { dmarcPolicy: 'none' }).grade, 'B');
    assert.equal(evaluateSpf(['v=spf1 ~all'], { dmarcPolicy: 'reject' }).grade, 'A');
    assert.equal(evaluateSpf(['v=spf1 +all'], { dmarcPolicy: 'reject' }).grade, 'C');
    assert.equal(evaluateSpf([], { dmarcPolicy: null }).grade, 'C');
    assert.equal(evaluateSpf(['v=spf1 -all', 'v=spf1 ~all'], { dmarcPolicy: null }).grade, 'D');
});
test('DKIM：セレクタ未指定は未確認（推測で探さない）、鍵ありは S、鍵なしは C', () => {
    assert.equal(evaluateDkim({ selector: undefined, records: [] }).grade, UNCONFIRMED);
    assert.equal(evaluateDkim({ selector: 'sel1', records: [`v=DKIM1; k=rsa; p=${RSA2048}`] }).grade, 'S');
    assert.equal(evaluateDkim({ selector: 'sel1', records: [] }).grade, 'C');
});
// T-012：RSA 鍵長を web-mail と同じ基準で見る。2048 ビット以上は S、1024 ビットは B、
// 1024 未満は D、途中で切れた鍵は鍵長を確認できないため S にしない（B）。
test('DKIM：RSA のビット数で等級が変わる（2048 は S、1024 は B、512 は D、切れた鍵は B）', () => {
    assert.equal(evaluateDkim({ selector: 'sel1', records: [`v=DKIM1; k=rsa; p=${RSA2048}`] }).grade, 'S');
    assert.equal(evaluateDkim({ selector: 'sel1', records: [`v=DKIM1; k=rsa; p=${RSA1024}`] }).grade, 'B');
    assert.equal(evaluateDkim({ selector: 'sel1', records: [`v=DKIM1; k=rsa; p=${RSA512}`] }).grade, 'D');
    assert.equal(evaluateDkim({ selector: 'sel1', records: ['v=DKIM1; k=rsa; p=MIIBIjANBg'] }).grade, 'B');
});
// web-mail interpretDmarc と同じ：t=y・pct<100 は実効方針を1段階下げ、重複タグ・不正な t と pct は構文エラー。
test('DMARC：試験モードと pct は実効方針を一段階下げ、重複タグと不正な t・pct は D', () => {
    assert.equal(evaluateDmarc(['v=DMARC1; p=reject; t=y']).grade, 'A');
    assert.equal(evaluateDmarc(['v=DMARC1; p=reject; t=y']).policy, 'quarantine');
    assert.equal(evaluateDmarc(['v=DMARC1; p=quarantine; t=y']).grade, 'B');
    assert.equal(evaluateDmarc(['v=DMARC1; p=quarantine; t=y']).policy, 'none');
    assert.equal(evaluateDmarc(['v=DMARC1; p=none; t=y']).grade, 'B');
    assert.equal(evaluateDmarc(['v=DMARC1; p=reject; pct=50']).grade, 'A');
    assert.equal(evaluateDmarc(['v=DMARC1; p=reject; pct=100']).grade, 'S');
    assert.equal(evaluateDmarc(['v=DMARC1; p=reject; p=none']).grade, 'D');
    assert.equal(evaluateDmarc(['v=DMARC1; p=none; p=reject']).grade, 'D');
    assert.equal(evaluateDmarc(['v=DMARC1; p=reject; pct=abc']).grade, 'D');
    assert.equal(evaluateDmarc(['v=DMARC1; p=reject; t=x']).grade, 'D');
});
// web-mail analyzeSpf・reportSpf と同じ：未知の機構は構文エラー、redirect のみは未確認として判定しない。
test('SPF：未知の機構は D、redirect のみは未確認', () => {
    assert.equal(evaluateSpf(['v=spf1 inclde:a.example -all'], { dmarcPolicy: 'reject' }).grade, 'D');
    assert.equal(evaluateSpf(['v=spf1 bogus -all'], { dmarcPolicy: 'reject' }).grade, 'D');
    assert.equal(evaluateSpf(['v=spf1 redirect=_spf.example'], { dmarcPolicy: 'reject' }).grade, UNCONFIRMED);
    assert.equal(evaluateSpf(['v=spf1 include:a.example redirect=_spf.example -all'], { dmarcPolicy: 'reject' }).grade, 'S');
});
// web-mail inspectDkimKey と同じ最小限の確認：base64 の形は通っても鍵として解釈できない値は D。
test('DKIM：形は鍵らしくても解釈できない鍵は D', () => {
    assert.equal(evaluateDkim({ selector: 'sel1', records: ['v=DKIM1; k=rsa; p=AAAA'] }).grade, 'D');
    assert.equal(evaluateDkim({ selector: 'sel1', records: ['v=DKIM1; k=rsa; p=QUJDRA=='] }).grade, 'D');
    assert.equal(evaluateDkim({ selector: 'sel1', records: ['v=DKIM1; k=ed25519; p=' + Buffer.alloc(32, 1).toString('base64')] }).grade, 'S');
    assert.equal(evaluateDkim({ selector: 'sel1', records: ['v=DKIM1; k=ed25519; p=AAAA'] }).grade, 'D');
});
// AK238 fix-now（web-mail との乖離解消）：DMARC の sp・np・psd・adkim・aspf の値が不正なら D。
test('DMARC：sp・np・psd・adkim・aspf の不正な値は D、正しい値は等級を変えない', () => {
    assert.equal(evaluateDmarc(['v=DMARC1; p=reject; sp=bogus']).grade, 'D');
    assert.equal(evaluateDmarc(['v=DMARC1; p=reject; np=bogus']).grade, 'D');
    assert.equal(evaluateDmarc(['v=DMARC1; p=reject; psd=bad']).grade, 'D');
    assert.equal(evaluateDmarc(['v=DMARC1; p=reject; adkim=x']).grade, 'D');
    assert.equal(evaluateDmarc(['v=DMARC1; p=reject; aspf=broken']).grade, 'D');
    assert.equal(evaluateDmarc(['v=DMARC1; p=reject; sp=quarantine; np=none; psd=n; adkim=s; aspf=r']).grade, 'S');
    assert.equal(evaluateDmarc(['v=DMARC1; p=reject; psd=u']).grade, 'S');
});
// AK238 fix-now：v の値は DMARC1 完全一致（大文字小文字を区別）、= の周りの空白は許す。
test('DMARC：v=dmarc1 は対象外で C、= の周りに空白を挟んだ v は読む', () => {
    assert.equal(evaluateDmarc(['v=dmarc1; p=reject']).grade, 'C');
    assert.equal(evaluateDmarc(['v =DMARC1; p=reject']).grade, 'S');
    assert.equal(evaluateDmarc(['v= DMARC1; p=reject']).grade, 'S');
    assert.equal(evaluateDmarc(['V=DMARC1; p=reject']).grade, 'S');
});
// AK238 fix-now：p の欠落は省略時の none として扱い B とする（空の p は不正で D のまま）。
test('DMARC：p が無ければ省略時の none として B', () => {
    assert.equal(evaluateDmarc(['v=DMARC1; t=n']).grade, 'B');
    assert.equal(evaluateDmarc(['v=DMARC1; t=n']).policy, 'none');
    assert.equal(evaluateDmarc(['v=DMARC1']).grade, 'B');
    assert.equal(evaluateDmarc(['v=DMARC1; t=y']).grade, 'B');
    assert.equal(evaluateDmarc(['v=DMARC1; p=']).grade, 'D');
});
// AK238 fix-now：先頭の空白がある SPF は対象外とし、タブ区切りの項は区切りとして認めない。
test('SPF：先頭の空白はレコードなし、タブ区切りは -all として読まない', () => {
    assert.equal(evaluateSpf([' v=spf1 -all'], { dmarcPolicy: 'reject' }).grade, 'C');
    // タブは区切りでないため項は 1 つになり、引数が不正な機構として D（web-mail の review と同じ扱い）。
    assert.equal(evaluateSpf(['v=spf1 include:a.example\t-all'], { dmarcPolicy: 'reject' }).grade, 'D');
    assert.equal(evaluateSpf(['v=spf1\t-all'], { dmarcPolicy: 'reject' }).grade, 'C');
    assert.equal(evaluateSpf(['v=spf1 include:a.example -all'], { dmarcPolicy: 'reject' }).grade, 'S');
});
// AK238 fix-now：DKIM の t・h・s タグの値を見る（web-mail interpretDkimRecord と同じ）。
test('DKIM：t=y・h に sha256 が無い・s がメール用途でないものは D', () => {
    const key = 'p=MIIBIjANBg';
    assert.equal(evaluateDkim({ selector: 'sel1', records: [`v=DKIM1; t=y; ${key}`] }).grade, 'D');
    assert.equal(evaluateDkim({ selector: 'sel1', records: [`v=DKIM1; h=sha1; ${key}`] }).grade, 'D');
    assert.equal(evaluateDkim({ selector: 'sel1', records: [`v=DKIM1; s=other; ${key}`] }).grade, 'D');
    // 鍵長の確認できない鍵のため、問題なしでも S ではなく B（T-012）。
    assert.equal(evaluateDkim({ selector: 'sel1', records: [`v=DKIM1; t=n; h=sha256; s=email; ${key}`] }).grade, 'B');
    assert.equal(evaluateDkim({ selector: 'sel1', records: [`v=DKIM1; h=sha1:sha256; s=*; ${key}`] }).grade, 'B');
});
// AK238 fix-now：重複 p・複数レコード・v が先頭でないものは D、空の p（失効）は D。
test('DKIM：重複 p、複数レコード、v 先頭でない、失効した鍵は D', () => {
    const key = 'p=MIIBIjANBg';
    assert.equal(evaluateDkim({ selector: 'sel1', records: [`v=DKIM1; ${key}; ${key}`] }).grade, 'D');
    assert.equal(evaluateDkim({ selector: 'sel1', records: [`v=DKIM1; ${key}`, `v=DKIM1; ${key}`] }).grade, 'D');
    assert.equal(evaluateDkim({ selector: 'sel1', records: [`${key}; v=DKIM1`] }).grade, 'D');
    assert.equal(evaluateDkim({ selector: 'sel1', records: ['v=DKIM1; p='] }).grade, 'D');
    assert.equal(evaluateDkim({ selector: 'sel1', records: [`k=rsa; ${key}`] }).grade, 'B');
});
// AK238 fix-now：パディングなし Ed25519 も正規形を要求する（web-mail inspectDkimKey と同じ）。
test('DKIM：パディングなし Ed25519 の末尾ビットが非正規なものは D、正規なものは S', () => {
    const canonical = Buffer.alloc(32).toString('base64').replace(/=+$/, '');
    const badBits = canonical.slice(0, -1) + 'B';
    assert.equal(evaluateDkim({ selector: 'sel1', records: [`v=DKIM1; k=ed25519; p=${badBits}`] }).grade, 'D');
    assert.equal(evaluateDkim({ selector: 'sel1', records: [`v=DKIM1; k=ed25519; p=${canonical}`] }).grade, 'S');
});
test('HTTPS 転送：301・308 は S、302・307 は A、転送なしは C、確認できなければ未確認', () => {
    assert.equal(evaluateHttpsRedirect({ status: 301, location: getOwnTarget() }).grade, 'S');
    assert.equal(evaluateHttpsRedirect({ status: 307, location: getOwnTarget() }).grade, 'A');
    assert.equal(evaluateHttpsRedirect({ status: 200, location: undefined }).grade, 'C');
    assert.equal(evaluateHttpsRedirect(null).grade, UNCONFIRMED);
});
// web-passive との一致行列（AK107）：passive の状態と CLI 等級の対応を確認する。
// 対応は項目ごと：HSTS と転送は observed <=> S/A、Referrer と Cookie は observed <=> S。
/** 検証用フェイクが返す送信リクエスト（end だけ足した EventEmitter）。 */
class FakeRequest extends EventEmitter {
    end = () => { };
}
function mockPassiveRequest(httpStatus, headers) {
    return (_options, callback) => {
        const req = new FakeRequest();
        req.end = () => {
            callback({
                statusCode: httpStatus,
                headers,
                destroy() { },
                async *[Symbol.asyncIterator]() {
                    await Promise.resolve();
                    const empty = [];
                    yield* empty;
                },
            });
        };
        return req;
    };
}
const PASSIVE_TARGET = 'https://owner.example/';
const passiveResolver = () => ({
    resolve4() { return Promise.resolve(['8.8.8.8']); },
    cancel() { },
});
async function passiveHeadersReport(headers) {
    return runPassiveAudit(PASSIVE_TARGET, {
        allowedHosts: ['owner.example'],
        observeHttpRedirect: false,
        makeResolver: passiveResolver,
        httpsRequest: mockPassiveRequest(200, headers),
    });
}
async function passiveRedirectStatus(location) {
    const report = await runPassiveAudit(PASSIVE_TARGET, {
        allowedHosts: ['owner.example'],
        makeResolver: passiveResolver,
        httpsRequest: mockPassiveRequest(200, {}),
        httpRequest: mockPassiveRequest(301, { location }),
    });
    return report.checks.find((check) => check.id === 'https-redirect')?.status;
}
test('AK107：HSTS の重複や値付き includeSubDomains は D、引用符付き max-age は認める', async () => {
    const hstsCases = [
        ['max-age=31536000; Max-Age=0', 'review', 'D'],
        ['max-age="31536000"', 'observed', 'A'],
        ['max-age="31536000"; includeSubDomains', 'observed', 'S'],
        ['max-age=31536000; includeSubDomains=yes', 'review', 'D'],
    ];
    for (const [value, passiveStatus, grade] of hstsCases) {
        const report = await passiveHeadersReport({ 'strict-transport-security': value });
        assert.equal(report.checks.find((check) => check.id === 'hsts')?.status, passiveStatus, value);
        assert.equal(evaluateHsts(value).grade, grade, value);
    }
});
test('AK107：Referrer-Policy は最後の既知ポリシーで決まる。unsafe-url は B、未知だけなら C', async () => {
    const referrerCases = [
        ['unsafe-url', 'review', 'B'],
        ['unrecognized-value', 'review', 'C'],
        ['strict-origin, garbage', 'observed', 'S'],
        ['strict-origin, unsafe-url', 'review', 'B'],
    ];
    for (const [value, passiveStatus, grade] of referrerCases) {
        const report = await passiveHeadersReport({ 'referrer-policy': value });
        assert.equal(report.checks.find((check) => check.id === 'referrer')?.status, passiveStatus, value);
        assert.equal(evaluateReferrer(value).grade, grade, value);
    }
    assert.ok(!evaluateReferrer('unrecognized-value').status.includes('unrecognized-value'));
});
test('AK107：Cookie は SameSite の有効値で決まり、HttpOnly の有無は等級に影響しない', async () => {
    const cookieCases = [
        ['a=1; Secure; HttpOnly; SameSite=Bogus', 'review', 'B'],
        ['a=1; Secure; SameSite=Lax', 'observed', 'S'],
        ['a=1; Secure; HttpOnly; SameSite=Lax; SameSite=unrecognized-value', 'review', 'B'],
        ['a=1; Secure; SameSite=Strict; Max-Age=987654321', 'observed', 'S'],
    ];
    for (const [cookie, passiveStatus, grade] of cookieCases) {
        const report = await passiveHeadersReport({ 'set-cookie': [cookie] });
        assert.equal(report.checks.find((check) => check.id === 'cookie-flags')?.status, passiveStatus, cookie);
        assert.equal(cookiesResult([cookie], true).grade, grade, cookie);
    }
    assert.equal(cookiesResult(['a=1; Secure; SameSite=Bogus'], true).grade, 'B');
});
// AK214（AK205 F4）：Cookie 名のトークンが不正なら web-passive parseCookieFlags では判読不能（null）になり、
// 単独では unverified、正常な Cookie と混在しても unverified になる。evaluate では AK107 の対応付けどおり
// unverified <=> 未確認とし、判読できる Cookie の review 相当（B/C）の問題があればそちらを優先する。
test('AK214：Cookie 名のトークンが不正なら passive の unverified に対応して未確認（正常と混在しても未確認）', async () => {
    const badShapes = [
        'bad name=1; Secure; SameSite=Lax',
        '=empty; Secure; SameSite=Lax',
        'a b=1; Secure; SameSite=Lax',
        `a${String.fromCharCode(9)}b=1; Secure; SameSite=Lax`,
        `a${String.fromCharCode(1)}b=1; Secure; SameSite=Lax`,
        'a(b)=1; Secure; SameSite=Lax',
    ];
    for (const cookie of badShapes) {
        const report = await passiveHeadersReport({ 'set-cookie': [cookie] });
        assert.equal(report.checks.find((check) => check.id === 'cookie-flags')?.status, 'unverified', cookie);
        const result = cookiesResult([cookie], true);
        assert.equal(result.grade, UNCONFIRMED, cookie);
        assert.ok(!result.status.includes(cookie), cookie);
        const rawName = cookie.split('=')[0]?.trim();
        if (rawName !== undefined && rawName !== '')
            assert.ok(!result.status.includes(rawName), cookie);
    }
    assert.ok(!cookiesResult(['=empty; Secure; SameSite=Lax'], true).status.includes('empty'));
    // 正常な Cookie と混在しても未確認（passive も unverified）。
    for (const cookies of [
        ['a=1; Secure; SameSite=Lax', 'bad name=1; Secure; SameSite=Lax'],
        ['bad name=1; Secure; SameSite=Lax', 'a=1; Secure; SameSite=Lax'],
    ]) {
        const report = await passiveHeadersReport({ 'set-cookie': cookies });
        assert.equal(report.checks.find((check) => check.id === 'cookie-flags')?.status, 'unverified', cookies.join(' / '));
        assert.equal(cookiesResult(cookies, true).grade, UNCONFIRMED, cookies.join(' / '));
    }
    // 判読できる Cookie に要確認の問題があれば、そちらを優先する（passive の review が unverified より優先）。
    const reviewMixed = ['a=1; HttpOnly; SameSite=Lax', 'bad name=1; Secure; SameSite=Lax'];
    const reviewReport = await passiveHeadersReport({ 'set-cookie': reviewMixed });
    assert.equal(reviewReport.checks.find((check) => check.id === 'cookie-flags')?.status, 'review');
    assert.equal(cookiesResult(reviewMixed, true).grade, 'C');
    // 正常な __Host- / __Secure- の制御は従来どおり（S が observed、B/C が review に対応）。
    const prefixedCookieCases = [
        ['__Host-a=1; Secure; SameSite=Lax; Path=/', 'observed', 'S'],
        ['__Secure-a=1; Secure; SameSite=Lax', 'observed', 'S'],
        ['__Host-a=1; Secure; SameSite=Lax; Path=/app', 'review', 'B'],
        ['__Secure-a=1; SameSite=Lax', 'review', 'C'],
    ];
    for (const [cookie, passiveStatus, grade] of prefixedCookieCases) {
        const report = await passiveHeadersReport({ 'set-cookie': [cookie] });
        assert.equal(report.checks.find((check) => check.id === 'cookie-flags')?.status, passiveStatus, cookie);
        assert.equal(cookiesResult([cookie], true).grade, grade, cookie);
    }
});
// AK253（AK234 F1）：https→http の downgrade で isHttps=false になっても、Secure が無い Cookie を
// S（Secure あり）にしてはならない。web-passive parseCookieFlags の review に対応させ、
// Secure なしは C、その他の review は B、observed のときだけ S にする（輸送形式によらず同じ等級）。
test('AK253：http でも Secure なしは S にならず passive の review に対応する（Secure なしは C、その他は B）', async () => {
    const httpCookieCases = [
        ['a=1; SameSite=Lax', 'review', 'C'],
        ['a=1; SameSite=Strict', 'review', 'C'],
        ['a=1; SameSite=None', 'review', 'C'],
        ['a=1; HttpOnly', 'review', 'C'],
        ['a=1; Secure; SameSite=Lax', 'observed', 'S'],
        ['a=1; Secure; SameSite=None', 'observed', 'S'],
        ['a=1; Secure', 'review', 'B'],
        ['a=1; Secure; SameSite=Bogus', 'review', 'B'],
        ['__Host-a=1; SameSite=Lax; Path=/', 'review', 'C'],
        ['__Host-a=1; Secure; SameSite=Lax; Path=/', 'observed', 'S'],
        ['__Host-a=1; Secure; SameSite=Lax; Path=/app', 'review', 'B'],
        ['__Host-a=1; Secure; SameSite=Lax; Path=/; Domain=example.com', 'review', 'B'],
        ['__Secure-a=1; SameSite=Lax', 'review', 'C'],
        ['__Secure-a=1; SameSite=None', 'review', 'C'],
        ['__Secure-a=1; Secure; SameSite=Lax', 'observed', 'S'],
    ];
    for (const [cookie, passiveStatus, grade] of httpCookieCases) {
        const report = await passiveHeadersReport({ 'set-cookie': [cookie] });
        assert.equal(report.checks.find((check) => check.id === 'cookie-flags')?.status, passiveStatus, cookie);
        const httpResult = cookiesResult([cookie], false);
        assert.equal(httpResult.grade, grade, cookie);
        assert.equal(httpResult.grade === 'S', passiveStatus === 'observed', cookie);
        assert.equal(httpResult.grade, cookiesResult([cookie], true).grade, cookie);
        if (!cookie.includes('; Secure'))
            assert.ok(!httpResult.status.includes('Secure・SameSite あり'), cookie);
    }
    // 判読できる Cookie に Secure なしの問題があれば、判読不能が混在しても passive の review どおり C。
    const reviewMixed = ['a=1; SameSite=Lax', 'bad name=1; Secure; SameSite=Lax'];
    const reviewReport = await passiveHeadersReport({ 'set-cookie': reviewMixed });
    assert.equal(reviewReport.checks.find((check) => check.id === 'cookie-flags')?.status, 'review');
    assert.equal(cookiesResult(reviewMixed, false).grade, 'C');
    // 判読不能だけ／問題のない Cookie との混在は passive の unverified どおり未確認（http でも同じ）。
    for (const cookies of [
        ['bad name=1; Secure; SameSite=Lax'],
        ['a=1; Secure; SameSite=Lax', 'bad name=1; Secure; SameSite=Lax'],
    ]) {
        const report = await passiveHeadersReport({ 'set-cookie': cookies });
        assert.equal(report.checks.find((check) => check.id === 'cookie-flags')?.status, 'unverified', cookies.join(' / '));
        assert.equal(cookiesResult(cookies, false).grade, UNCONFIRMED, cookies.join(' / '));
    }
});
// AK253（AK234 F2）：配列でない入力は呼び出し側からは到達しない想定だが、例外にせず未確認にする。
test('AK253：Cookie が配列でなければ例外にせず未確認', () => {
    for (const input of ['a=1; Secure; SameSite=Lax', {}, 42, true]) {
        const label = typeof input === 'string' ? input : JSON.stringify(input);
        assert.equal(cookiesResult(input, false).grade, UNCONFIRMED, label);
        assert.equal(cookiesResult(input, true).grade, UNCONFIRMED, label);
    }
});
test('AK107：HTTPS 転送はポートまで含むオリジン一致が条件。ポート違いは C', async () => {
    const redirectCases = [
        ['https://owner.example:8443/x', 'review', 'C'],
        ['https://owner.example/x', 'observed', 'S'],
        ['https://user:password@owner.example/', 'review', 'C'],
    ];
    for (const [location, passiveStatus, grade] of redirectCases) {
        assert.equal(await passiveRedirectStatus(location), passiveStatus, location);
        assert.equal(evaluateHttpsRedirect({ status: 301, location }, 'owner.example').grade, grade, location);
    }
});
test('証明書：残り 60 日以上は S、30〜59 日は B、30 日未満は C、期限切れ・検証失敗は D', () => {
    assert.equal(evaluateCert({ validTo: daysFromNow(100), authorized: true }, NOW).grade, 'S');
    assert.equal(evaluateCert({ validTo: daysFromNow(60), authorized: true }, NOW).grade, 'S');
    assert.equal(evaluateCert({ validTo: daysFromNow(59), authorized: true }, NOW).grade, 'B');
    assert.equal(evaluateCert({ validTo: daysFromNow(45), authorized: true }, NOW).grade, 'B');
    assert.equal(evaluateCert({ validTo: daysFromNow(30), authorized: true }, NOW).grade, 'B');
    assert.equal(evaluateCert({ validTo: daysFromNow(29), authorized: true }, NOW).grade, 'C');
    assert.equal(evaluateCert({ validTo: daysFromNow(10), authorized: true }, NOW).grade, 'C');
    assert.equal(evaluateCert({ validTo: daysFromNow(-1), authorized: true }, NOW).grade, 'D');
    assert.equal(evaluateCert({ error: 'CERT_HAS_EXPIRED', authorized: false }, NOW).grade, 'D');
});
// T-012：確定的な検証失敗は D、列挙外の一時的なエラーは D でなく未確認。開始前も D。
test('証明書：自己署名などの検証失敗は D、列挙外エラーは未確認、開始前は D', () => {
    assert.equal(evaluateCert({ error: 'DEPTH_ZERO_SELF_SIGNED_CERT', authorized: false }, NOW).grade, 'D');
    assert.equal(evaluateCert({ error: 'self-signed certificate', authorized: false }, NOW).grade, 'D');
    assert.equal(evaluateCert({ error: 'ERR_TLS_HANDSHAKE_TIMEOUT', authorized: false }, NOW).grade, UNCONFIRMED);
    assert.equal(evaluateCert({ error: 'some transient failure', authorized: false }, NOW).grade, UNCONFIRMED);
    assert.equal(evaluateCert({ validFrom: daysFromNow(1), validTo: daysFromNow(100), authorized: true }, NOW).grade, 'D');
    assert.equal(evaluateCert({ validFrom: daysFromNow(-30), validTo: daysFromNow(100), authorized: true }, NOW).grade, 'S');
});
// T-012：SPF の引数・照会数・重複・all の複数を web-mail と同じ条件で見る。
test('SPF：不正な引数・照会数 10 超・redirect 重複は D、all の複数は B 上限', () => {
    assert.equal(evaluateSpf(['v=spf1 include:x -all'], { dmarcPolicy: 'reject' }).grade, 'D');
    assert.equal(evaluateSpf(['v=spf1 ip4:not-an-ip -all'], { dmarcPolicy: 'reject' }).grade, 'D');
    assert.equal(evaluateSpf(['v=spf1 ip4:192.0.2.1/24 -all'], { dmarcPolicy: 'reject' }).grade, 'S');
    assert.equal(evaluateSpf(['v=spf1 ip6:2001:db8::1 -all'], { dmarcPolicy: 'reject' }).grade, 'S');
    const manyLookups = `v=spf1 ${Array.from({ length: 11 }, (_v, i) => `include:spf${String(i)}.example.com`).join(' ')} -all`;
    assert.equal(evaluateSpf([manyLookups], { dmarcPolicy: 'reject' }).grade, 'D');
    const tenLookups = `v=spf1 ${Array.from({ length: 10 }, (_v, i) => `include:spf${String(i)}.example.com`).join(' ')} -all`;
    assert.equal(evaluateSpf([tenLookups], { dmarcPolicy: 'reject' }).grade, 'S');
    assert.equal(evaluateSpf(['v=spf1 redirect=a.example redirect=b.example'], { dmarcPolicy: 'reject' }).grade, 'D');
    assert.equal(evaluateSpf(['v=spf1 -all -all'], { dmarcPolicy: 'reject' }).grade, 'B');
});
// T-012：Retire.js データの鮮度ゲート。公開日時が 45 日を超えたら照合せず未確認、
// 日時が無ければ等級を変えず「鮮度未確認」の注記を付ける。
test('JSライブラリ：Retire.js データの鮮度ゲートと鮮度未確認の注記', () => {
    const versioned = { data: [{ results: [{ component: 'jquery', version: '3.7.1', vulnerabilities: [] }] }] };
    const vulnerable = { data: [{ results: [{ component: 'jquery', version: '1.0.0', vulnerabilities: [{ severity: 'medium' }] }] }] };
    const freshAt = new Date(NOW.getTime() - 10 * 86400000).toISOString();
    const staleAt = new Date(NOW.getTime() - 46 * 86400000).toISOString();
    const fresh = evaluateJsLibraries(versioned, { dataPublishedAt: freshAt, now: NOW });
    assert.equal(fresh.grade, 'A');
    assert.ok(!fresh.status.includes('鮮度未確認'));
    const stale = evaluateJsLibraries(vulnerable, { dataPublishedAt: staleAt, now: NOW });
    assert.equal(stale.grade, UNCONFIRMED);
    assert.match(stale.status, /鮮度の条件/);
    const undated = evaluateJsLibraries(versioned, { dataPublishedAt: undefined, now: NOW });
    assert.equal(undated.grade, 'A');
    assert.match(undated.status, /鮮度は未確認/);
    const undatedVulnerable = evaluateJsLibraries(vulnerable, { now: NOW });
    assert.equal(undatedVulnerable.grade, 'C');
    assert.match(undatedVulnerable.status, /鮮度は未確認/);
});
test('radar の既定値：対象外は false、未確認と通常の等級は true（明示指定が無い項目）', () => {
    const result = evaluateSite({
        now: NOW,
        isHttps: true,
        headers: { 'strict-transport-security': 'max-age=31536000; includeSubDomains' },
        setCookies: [],
        httpRedirect: { status: 301, location: getOwnTarget() },
        cert: { validTo: daysFromNow(200), authorized: true },
        dns: { spf: ['v=spf1 -all'], dmarc: ['v=DMARC1; p=reject'], dkim: [], caa: [] },
        retire: null,
    });
    const byId = new Map(result.items.map((i) => [i.id, i]));
    assert.equal(byId.get('cookie')?.grade, NOT_APPLICABLE);
    assert.equal(byId.get('cookie')?.radar, false);
    assert.equal(byId.get('mixed')?.grade, UNCONFIRMED);
    assert.equal(byId.get('mixed')?.radar, true);
    assert.equal(byId.get('hsts')?.radar, true);
});
test('混在コンテンツ：無しは S、1 件以上は C', () => {
    assert.equal(evaluateMixed([]).grade, 'S');
    assert.equal(evaluateMixed(['http://example.com/a.js']).grade, 'C');
});
test('JS ライブラリ：検査結果なしは未確認、脆弱性の一致は C、版はあって一致しなければ A', () => {
    assert.equal(evaluateJsLibraries(null).grade, UNCONFIRMED);
    const vulnerable = { data: [{ file: 'a.js', results: [{ component: 'jquery', version: '1.6.1', vulnerabilities: [{ severity: 'medium' }] }] }] };
    assert.equal(evaluateJsLibraries(vulnerable).grade, 'C');
    const clean = { data: [{ file: 'a.js', results: [{ component: 'jquery', version: '3.7.1', vulnerabilities: [] }] }] };
    assert.equal(evaluateJsLibraries(clean).grade, 'A');
});
test('集約：分野は最も低い等級、未確認が一つでもあれば A が上限', () => {
    const items = [
        { area: 'X', grade: 'S' },
        { area: 'X', grade: 'B' },
        { area: 'Y', grade: 'S' },
        { area: 'Y', grade: UNCONFIRMED },
        { area: 'Z', grade: '対象外' },
    ];
    const result = aggregateLoose(items);
    const x = result.areas.find((a) => a.name === 'X');
    const y = result.areas.find((a) => a.name === 'Y');
    assert.equal(x?.grade, 'B');
    assert.equal(y?.grade, 'A');
    assert.equal(result.overall, 'B');
    assert.equal(result.unconfirmedCount, 1);
});
test('集約：未知の等級表記は未確認として扱う（R12-06）', () => {
    const only = aggregateLoose([{ area: 'X', grade: 'Q' }]);
    assert.equal(only.overall, UNCONFIRMED);
    assert.equal(only.unconfirmedCount, 1);
    assert.equal(only.coverage.unconfirmed, 1);
    assert.equal(only.coverage.total, 1);
    const mixed = aggregateLoose([{ area: 'X', grade: 'S' }, { area: 'X', grade: 'Q' }, { area: 'Y', grade: 'S' }]);
    const x = mixed.areas.find((a) => a.name === 'X');
    assert.equal(x?.grade, 'A');
    assert.equal(x.unconfirmed, true);
    assert.equal(mixed.overall, 'A');
    assert.equal(mixed.overallStatus, 'capped');
});
test('観測値（example.test の 2026-12-12 の値）を入れると、総合は B になる', () => {
    const retireClean = { data: [{ file: 'a.js', results: [{ component: 'jquery', version: '3.7.1', vulnerabilities: [] }] }] };
    const result = evaluateSite({
        now: NOW,
        isHttps: true,
        headers: {
            'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
            'content-security-policy': "default-src 'self'; script-src 'self' 'nonce-x'; style-src 'self' 'unsafe-inline'; connect-src 'self' https://*.clarity.ms",
            'x-frame-options': 'SAMEORIGIN',
            'x-content-type-options': 'nosniff',
            'referrer-policy': 'strict-origin-when-cross-origin',
            server: 'nginx',
        },
        setCookies: [],
        httpRedirect: { status: 301, location: getOwnTarget() },
        cert: { validTo: daysFromNow(200), authorized: true },
        html: { externalScripts: [], mixedContent: [] },
        dns: { spf: ['v=spf1 ~all'], dmarc: ['v=DMARC1; p=none'], dkim: [], caa: [] },
        dkimSelector: undefined,
        retire: retireClean,
    });
    const byId = new Map(result.items.map((i) => [i.id, i.grade]));
    assert.equal(byId.get('hsts'), 'S');
    assert.equal(byId.get('csp'), 'A');
    assert.equal(byId.get('frame'), 'A');
    assert.equal(byId.get('spf'), 'B');
    assert.equal(byId.get('dmarc'), 'B');
    assert.equal(byId.get('dkim'), UNCONFIRMED);
    assert.equal(result.overall, 'B');
    assert.ok(result.references.some((r) => r.label === 'DNSSEC'));
});
// ---- 未確認を安全・設定なしと扱わない（完成指示 §6）----
const BASE_SITE = {
    now: NOW,
    host: getOwnHost(),
    isHttps: true,
    headers: {
        'strict-transport-security': 'max-age=31536000; includeSubDomains',
        'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
    },
    setCookies: [],
    httpRedirect: { status: 301, location: getOwnTarget() },
    cert: { validTo: daysFromNow(200), authorized: true },
    html: { externalScripts: [], mixedContent: [], sameOriginScripts: [] },
    dns: { spf: ['v=spf1 -all'], dmarc: ['v=DMARC1; p=reject'], dkim: [`v=DKIM1; k=rsa; p=${RSA2048}`], caa: [] },
    dkimSelector: 'sel1',
    retire: null,
};
test('混在コンテンツ：HTML を走査していなければ S ではなく未確認', () => {
    assert.equal(evaluateMixed(undefined).grade, UNCONFIRMED);
    assert.equal(evaluateMixed(null).grade, UNCONFIRMED);
    assert.equal(evaluateMixed(Object.freeze([])).grade, 'S');
});
test('Cookie：値が無い（取得していない）ことは Set-Cookie なし（対象外）と区別して未確認', () => {
    assert.equal(cookiesResult(undefined, true).grade, UNCONFIRMED);
    assert.equal(cookiesResult(null, true).grade, UNCONFIRMED);
    assert.equal(cookiesResult([], true).grade, NOT_APPLICABLE);
});
test('evaluateSite：すべて確認できれば総合 S（確定）。内訳は等級付き・未確認・対象外・参考を数える', () => {
    const result = evaluateSite(BASE_SITE);
    assert.equal(result.overall, 'S');
    assert.equal(result.overallStatus, 'final');
    assert.deepEqual(result.overallReasons, []);
    assert.deepEqual(result.coverage, { graded: 11, unconfirmed: 0, notApplicable: 2, reference: 0, total: 13 });
    assert.equal(result.method, EVALUATION_METHOD.version);
});
test('evaluateSite：応答ヘッダーを取得していない場合、ヘッダーは「なし（C）」ではなく未確認で、総合は判定不能', () => {
    const result = evaluateSite(withoutHeadersAndHtml(BASE_SITE));
    const byId = new Map(result.items.map((i) => [i.id, i.grade]));
    for (const id of ['hsts', 'csp', 'frame', 'nosniff', 'referrer', 'mixed'])
        assert.equal(byId.get(id), UNCONFIRMED, id);
    assert.ok(!result.items.some((i) => i.grade === 'C'), '取得していない値を設定なし（C）にしない');
    assert.equal(result.overall, WITHHELD);
    assert.equal(result.overallStatus, 'withheld');
    assert.match(result.overallReasons.join(), /安全なブラウザ設定に未確認の項目があるため、総合等級は判定不能/);
    assert.equal(result.references.find((r) => r.label === 'Server')?.value, '未確認（応答ヘッダーを取得できず）');
});
test('evaluateSite：証明書の接続失敗は D でも S でもなく未確認で、総合は判定不能', () => {
    const result = evaluateSite({ ...BASE_SITE, cert: { validTo: null, authorized: false, error: 'ETIMEDOUT' } });
    assert.equal(result.items.find((i) => i.id === 'cert')?.grade, UNCONFIRMED);
    assert.equal(result.overall, WITHHELD);
    assert.match(reasonAt(result.overallReasons, 0), /通信の暗号化/);
});
test('evaluateSite：必須分野以外の未確認は総合を A までに制限し、理由と件数を残す（0 点・D にしない）', () => {
    const result = evaluateSite({ ...BASE_SITE, dkimSelector: undefined });
    assert.equal(result.items.find((i) => i.id === 'dkim')?.grade, UNCONFIRMED);
    assert.equal(result.overall, 'A');
    assert.equal(result.overallStatus, 'capped');
    assert.match(reasonAt(result.overallReasons, 0), /メール認証/);
    assert.equal(result.coverage.unconfirmed, 1);
    assert.equal(result.areas.find((a) => a.name === 'メール認証')?.grade, 'A');
});
test('集約：等級を付けられる項目が無ければ未確認のまま判定不能の状態にする', () => {
    const result = aggregateLoose([{ area: 'X', grade: UNCONFIRMED }, { area: 'Y', grade: NOT_APPLICABLE }]);
    assert.equal(result.overall, UNCONFIRMED);
    assert.equal(result.overallStatus, 'withheld');
    assert.deepEqual(result.coverage, { graded: 0, unconfirmed: 1, notApplicable: 1, reference: 0, total: 2 });
});
test('評価規則は版と規則の本文を持つ', () => {
    assert.match(EVALUATION_METHOD.version, /v2/);
    assert.ok(EVALUATION_METHOD.rules.some((rule) => /判定不能/.test(rule)));
    assert.ok(EVALUATION_METHOD.rules.some((rule) => /最低等級として扱わず/.test(rule)));
});
