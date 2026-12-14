// Semgrep の JSON（results / errors）を指摘へ変換する。所有：Semgrep アダプタ（V07）。
// 深刻度の対応：ERROR→high、WARNING→medium、INFO→low。それ以外（欠落・未知の値）は info に寄せる。
// errors は走査側の問題なので、結果の指摘とは分けて未確認の指摘を 1 件だけ出す（testssl の走査状態と同じ扱い）。
// 証拠にはコード断片（extra.lines）は入れず、path:line と短いメッセージだけにする。長いリテラルは伏せる。
// タイトル・対象・出典・統合鍵も証拠と同じ伏せ方にする（検査 ID やパスに秘密が入っても報告書に残さない）。
// 統合の鍵は（検査 ID、対象、行）。同じ箇所の重複だけを common の dedupe でまとめる。
//
// 型付けメモ:
// - report は未信頼の Semgrep JSON として unknown で受け、実行時に絞ってから使う（境界の検証）。
//   report / results が想定外の形（結果が配列でない等）なら例外にせず未確認の指摘を 1 件出す。空の正しい報告は 0 件のままにする。
//   check_id が空でない文字列でない結果は指摘にしない。path / 行 / メッセージの欠落は既定値に寄せる。
// - Finding / FindingInput は normalize/common.mts（元の型は ../web-types.mts）から import する。
//   実行時 import は './common.mjs' のまま（NodeNext の型解決で common.mts へ解決される）。
import { CONFIDENCE, classifyFromCwe, classifyText, makeFinding, redact, short } from './common.mjs';
// Semgrep の深刻度（extra.severity）から指摘の深刻度への対応。未知の値は info に寄せる。
const SEMGREP_SEVERITY = Object.freeze({
    ERROR: 'high',
    WARNING: 'medium',
    INFO: 'low',
});
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
// レコードでなければ空のレコードとして扱う（欠けた欄の参照を例外にしない）。
function asRecord(value) {
    return isRecord(value) ? value : {};
}
// unknown の配列だけを readonly unknown[] として取り出す型ガード（境界をアサーションなしで絞る）。
function isUnknownArray(value) {
    return Array.isArray(value);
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
function childRecords(record, key) {
    const raw = record[key];
    return Array.isArray(raw) ? raw.map((item) => asRecord(item)) : [];
}
function severityOf(value) {
    const key = (scalarText(value) ?? '').trim().toUpperCase();
    return Object.hasOwn(SEMGREP_SEVERITY, key) ? SEMGREP_SEVERITY[key] ?? 'info' : 'info';
}
// 位置（start / end）の line。1 以上の有限数だけ採り、整数にそろえる。それ以外は undefined。
function lineOf(position) {
    const value = isRecord(position) ? position['line'] : undefined;
    return typeof value === 'number' && Number.isFinite(value) && value >= 1 ? Math.floor(value) : undefined;
}
// 文字列・数値・それらの配列を文字列の一覧にそろえる（metadata.cwe / owasp の形の違いを吸収する）。
// 再帰は使わない（深く入れ子した悪意ある値でスタックを溢れさせない）。深さの上限を超えた入れ子は捨てる。
const STRING_LIST_MAX_DEPTH = 10000;
function stringListOf(value) {
    const out = [];
    const stack = [{ value, depth: 0 }];
    while (stack.length > 0) {
        const frame = stack.pop();
        if (!frame)
            break;
        const current = frame.value;
        if (typeof current === 'string') {
            out.push(current);
        }
        else if (typeof current === 'number' && Number.isFinite(current)) {
            out.push(String(current));
        }
        else if (Array.isArray(current) && frame.depth < STRING_LIST_MAX_DEPTH) {
            for (let i = current.length - 1; i >= 0; i--) {
                stack.push({ value: current[i], depth: frame.depth + 1 });
            }
        }
    }
    return out;
}
// metadata.cwe（"CWE-79: …"、"79"、配列など）から CWE 番号を取り出す。番号だけを classifyFromCwe に渡す。
function cweIdsOf(metadata) {
    const ids = [];
    for (const candidate of stringListOf(metadata['cwe'])) {
        const hits = [...candidate.matchAll(/CWE-(\d+)/gi)].map((match) => match[1]).filter((hit) => hit !== undefined);
        if (hits.length > 0) {
            ids.push(...hits);
        }
        else if (/^\d+$/.test(candidate.trim())) {
            ids.push(candidate.trim());
        }
    }
    return [...new Set(ids)];
}
// CWE 番号で分類できたものを先に採る。無ければ検査 ID とメッセージと OWASP の文面から決める。
function categoryOf({ checkId, message, owaspText, cweIds }) {
    for (const cweId of cweIds) {
        const category = classifyFromCwe(cweId);
        if (category !== null && category !== '')
            return category;
    }
    return classifyText(`${checkId.replace(/[_-]+/g, ' ')} ${message} ${owaspText}`);
}
// 認証情報らしい形でなくても、長い一語のリテラル（鍵やトークンに見える並び）は報告書に残さない。
// 引用符で囲まれた長い一語も同じにする。対象（path:line）はここでは扱わない。
function redactLongLiterals(text) {
    return text
        .replace(/'[^'\s\n]{32,}'|"[^"\s\n]{32,}"/g, '[redacted]')
        .replace(/\b(?=[A-Za-z0-9+/=_-]*\d)(?=[A-Za-z0-9+/=_-]*[A-Za-z])[A-Za-z0-9+/=_-]{32,}\b/g, '[redacted]');
}
// 報告書に出す文字列（証拠・タイトル・対象・出典・統合鍵）へ共通で適用する伏せ方。
// common の redact（token= の形など）に加え、区切りなしの形（"token <値>"、"Bearer <値>"、Authorization <scheme> <値>）と JWT を伏せる。
function redactSensitive(text) {
    return redactLongLiterals(redact(text)
        .replace(/\b(authorization\s*[:=]?\s*(?:bearer|basic|token|digest)\s+)\S+/gi, '$1[redacted]')
        .replace(/\b(password|passwd|token|secret|api[_-]?key|bearer|basic)\s+\S+/gi, '$1 [redacted]')
        .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, '[redacted]')
        .replace(/\beyJ[A-Za-z0-9_-]{8,}\b/g, '[redacted]'));
}
// 証拠：path:line と短いメッセージ。コード断片は入れない。メッセージは伏せて短くする
// （common の short が認証情報らしい値を伏せ、makeFinding が全体を 240 字に収める）。
function evidenceOf({ target, line, message }) {
    const safeTarget = redactSensitive(target);
    const location = safeTarget ? (line === undefined ? safeTarget : `${safeTarget}:${String(line)}`) : '';
    const text = redactSensitive(short(message, 160));
    return [location, text].filter(Boolean).join(' ');
}
function sourceLabel(version) {
    let text;
    if (typeof version === 'string')
        text = version.trim();
    else if (typeof version === 'number' && Number.isFinite(version))
        text = String(version);
    else if (version === undefined || version === null)
        text = '';
    else
        text = 'unknown';
    while (/^semgrep\b/i.test(text))
        text = text.replace(/^semgrep\b[\s-]*/i, '');
    const label = text ? `semgrep ${text}` : 'semgrep';
    return redactSensitive(label);
}
// 統合鍵の中だけパス表記をそろえる（"./src/a.ts" と "src/a.ts" を同じ箇所にする）。
function dedupeTargetOf(target) {
    let out = target;
    while (out.startsWith('./'))
        out = out.slice(2);
    return out;
}
// errors の 1 件から文面を取る。文字列の行と message / detail / error の欄に対応する。
function errorTextOf(row) {
    if (typeof row === 'string')
        return row;
    if (!isRecord(row))
        return '';
    return stringField(row, 'message') ?? stringField(row, 'detail') ?? stringField(row, 'error') ?? '';
}
export function normalizeSemgrep(report, meta = {}) {
    const out = [];
    const source = sourceLabel(meta.version);
    const reportRecord = isRecord(report) ? report : null;
    if (!reportRecord || !Array.isArray(reportRecord['results'])) {
        const rawErrors = reportRecord?.['errors'];
        const messages = isUnknownArray(rawErrors)
            ? rawErrors
                .map((row) => redactSensitive(short(errorTextOf(row), 120)))
                .filter((text) => text !== '')
            : [];
        const detail = messages.length > 0 ? `: ${messages.slice(0, 3).join('; ')}` : '';
        out.push(makeFinding({
            tool: 'semgrep',
            source,
            ...(meta.mode !== undefined ? { mode: meta.mode } : {}),
            category: 'web-other',
            title: 'Malformed Semgrep report',
            severity: 'info',
            target: redactSensitive(meta.target ?? ''),
            evidence: `Semgrep report was malformed (results missing or not an array)${detail}`,
            confidence: CONFIDENCE.unverified,
            remediation: '',
            dedupe_key: 'semgrep|malformed-report',
        }));
        return out;
    }
    const results = childRecords(reportRecord, 'results');
    for (const [index, result] of results.entries()) {
        const rawCheckId = result['check_id'];
        if (typeof rawCheckId !== 'string' || rawCheckId.trim() === '')
            continue;
        const checkId = rawCheckId.trim();
        const safeCheckId = redactSensitive(checkId);
        const extra = asRecord(result['extra']);
        const metadata = asRecord(extra['metadata']);
        const rawMessage = extra['message'];
        const message = typeof rawMessage === 'string' ? rawMessage : '';
        const rawPath = result['path'];
        const filePath = typeof rawPath === 'string' && rawPath !== '' ? rawPath : '';
        const target = filePath !== '' ? filePath : (meta.target ?? '');
        const safeTarget = redactSensitive(target);
        const line = lineOf(result['start']) ?? lineOf(result['end']);
        const evidence = evidenceOf({ target, line, message }) || safeCheckId;
        const lineText = line === undefined ? '' : String(line);
        const baseKey = `semgrep|${safeCheckId}|${dedupeTargetOf(safeTarget)}|${lineText}`;
        const dedupeKey = !filePath || line === undefined ? `${baseKey}#${String(index)}` : baseKey;
        out.push(makeFinding({
            tool: 'semgrep',
            source,
            ...(meta.mode !== undefined ? { mode: meta.mode } : {}),
            category: categoryOf({
                checkId,
                message,
                owaspText: stringListOf(metadata['owasp']).join(' '),
                cweIds: cweIdsOf(metadata),
            }),
            title: safeCheckId,
            severity: severityOf(extra['severity']),
            target: safeTarget,
            evidence,
            confidence: CONFIDENCE.estimated,
            remediation: '',
            dedupe_key: dedupeKey,
        }));
    }
    // 走査のエラーは結果の指摘と区別する。エラーがあれば未確認の指摘を 1 件だけ添える（黙って捨てない）。
    const rawErrors = reportRecord['errors'];
    const errorRows = isUnknownArray(rawErrors) ? rawErrors : [];
    if (errorRows.length > 0) {
        const messages = errorRows
            .map((row) => redactSensitive(short(errorTextOf(row), 120)))
            .filter((text) => text !== '');
        const detail = messages.length > 0 ? `: ${messages.slice(0, 3).join('; ')}` : '';
        out.push(makeFinding({
            tool: 'semgrep',
            source,
            ...(meta.mode !== undefined ? { mode: meta.mode } : {}),
            category: 'web-other',
            title: 'Semgrep scan errors',
            severity: 'info',
            target: redactSensitive(meta.target ?? ''),
            evidence: `Semgrep reported ${String(errorRows.length)} error(s)${detail}`,
            confidence: CONFIDENCE.unverified,
            remediation: '',
            dedupe_key: 'semgrep|scan-errors',
        }));
    }
    return out;
}
