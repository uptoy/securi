// Nikto の JSON（ホストごとの配列）を指摘へ変換する。
// FAIL は接続などで検査できなかった記録なので指摘にせず、niktoErrors で別に返す（黙って捨てない）。
// 同じ検査 ID でも文面が違えば別の指摘にする。Nikto は一つの検査 ID で複数の項目を出す（013587 はヘッダ欠落の複数項目）。
// 所有：A2（ZAP・Nikto）。
//
// 型付けメモ:
// - reports は未信頼の Nikto JSON として unknown で受け、実行時に絞ってから使う（境界の検証）。
//   欠けた欄や想定外の型は、従来の ?? による既定値と同じ扱いに寄せる。
// - testssl.mts と同じく局所構造型と値の再束縛でシグネチャを固定する（common.mts /
//   web-types.mts の型に揃えてある）。common.mts の型を直接使う形へは呼び出し側の統一方針で差し替えること。
import { CONFIDENCE as CONFIDENCE_JS, classifyText as classifyTextJs, joinTarget as joinTargetJs, makeFinding as makeFindingJs, pathOf as pathOfJs, short as shortJs } from './common.mjs';
const CONFIDENCE = CONFIDENCE_JS;
const classifyText = classifyTextJs;
const joinTarget = joinTargetJs;
const makeFinding = makeFindingJs;
const pathOf = pathOfJs;
const short = shortJs;
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
// レコードでなければ空のレコードとして扱う（従来の *.vulnerabilities 等の未定義参照と同じ結果にする）。
function asRecord(value) {
    return isRecord(value) ? value : {};
}
// 文字列・数値・真理値・bigint だけを文字列にする。オブジェクトや配列は undefined にし、"[object Object]" を作らない。
function scalarText(value) {
    if (typeof value === 'string')
        return value;
    if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint')
        return String(value);
    return undefined;
}
// ?? の意味を保ちながら文字列化する。null / undefined や文字列化できない値は undefined を返す。
function stringField(record, key) {
    return scalarText(record[key]);
}
// 配列の要素をレコードとして取り出す。配列でなければ空の一覧にする。
function recordList(value) {
    return Array.isArray(value) ? value.map((item) => asRecord(item)) : [];
}
// port は文字列・数値のまま保つ（従来の ?? '' と同じ）。それ以外は空文字にする。
function portField(value) {
    return typeof value === 'string' || typeof value === 'number' ? value : '';
}
export function niktoErrors(reports) {
    const out = [];
    for (const host of recordList(reports)) {
        for (const v of recordList(host['vulnerabilities'])) {
            if (stringField(v, 'id') === 'FAIL') {
                out.push({
                    host: stringField(host, 'host') ?? '',
                    port: portField(host['port']),
                    msg: stringField(v, 'msg') ?? '',
                });
            }
        }
    }
    return out;
}
// 文面の比較に使う鍵（英数字だけ、小文字、長さを制限）。
function messageKey(msg) {
    return (scalarText(msg) ?? '').toLowerCase().replace(/[^a-z0-9]+/g, '').slice(0, 120);
}
export function normalizeNikto(reports, meta) {
    const out = [];
    for (const host of recordList(reports)) {
        for (const v of recordList(host['vulnerabilities'])) {
            const id = stringField(v, 'id') ?? '';
            if (id === 'FAIL')
                continue;
            const msg = stringField(v, 'msg') ?? '';
            const target = joinTarget(scalarText(meta.target), stringField(v, 'url') ?? '');
            out.push(makeFinding({
                tool: 'nikto',
                source: `nikto ${scalarText(meta.version) ?? ''}`,
                mode: scalarText(meta.mode) ?? '',
                category: classifyText(msg),
                title: `Nikto ${id}: ${short(msg, 120)}`,
                severity: 'info',
                target,
                evidence: msg,
                confidence: CONFIDENCE.estimated,
                dedupe_key: `nikto|${id}|${pathOf(target)}|${messageKey(msg)}`,
            }));
        }
    }
    return out;
}
