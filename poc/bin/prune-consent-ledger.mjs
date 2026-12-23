#!/usr/bin/env node
// 同意台帳の保存期限切れ掃除 (運用者向け単発ツール)。
// pruneExpired は本番経路からは呼ばれないため、台帳が 1 MiB 上限に
// 達して書込みが停止する前に、運用者が本ツールを明示的に実行する。
// 実行時は診断サーバーを止めるか、書き込みと競合しない運用とする
// (台帳とヘッドの世代整合は store の書込みロックで保たれるが、
// ヘッドファイルの有無の判定は実行前に行うため)。
// 実行時動作は従来の prune-consent-ledger.mjs と同一に保つ。
import { realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createConsentStore, createFileConsentLedgerIO } from '../src/web-consent-store.mjs';
const USAGE = 'Usage: node bin/prune-consent-ledger.mjs [--retention-days DAYS]';
const DEFAULT_RETENTION_DAYS = 30;
const REQUIRED_ENV = ['PORTFOLIO_CONSENT_FILE', 'SECURI_CONSENT_INTEGRITY_KEY'];
function usageError(message) {
    return Object.assign(new Error(message), { exitCode: 2 });
}
/** エラーオブジェクトの exitCode（整数のときだけ）を返す。 */
function errorExitCode(value) {
    if (typeof value !== 'object' || value === null || !('exitCode' in value))
        return undefined;
    const code = value['exitCode'];
    return typeof code === 'number' && Number.isInteger(code) ? code : undefined;
}
function parseRetentionDays(args, env) {
    let value;
    for (let index = 0; index < args.length; index += 1) {
        const arg = args[index];
        if (arg === '--retention-days') {
            const next = args[index + 1];
            if (value !== undefined || next === undefined || next === '' || next.startsWith('--'))
                throw usageError(USAGE);
            value = next;
            index += 1;
        }
        else if (arg !== undefined && arg.startsWith('--retention-days=')) {
            if (value !== undefined)
                throw usageError(USAGE);
            value = arg.slice('--retention-days='.length);
            if (value === '')
                throw usageError(USAGE);
        }
        else {
            throw usageError(USAGE);
        }
    }
    const raw = value ?? env['PORTFOLIO_CONSENT_RETENTION_DAYS'];
    if (raw === undefined)
        return DEFAULT_RETENTION_DAYS;
    const text = raw.trim();
    if (!/^\d+$/.test(text) || !Number.isSafeInteger(Number(text))) {
        throw usageError('Retention days must be a non-negative integer (--retention-days or PORTFOLIO_CONSENT_RETENTION_DAYS).');
    }
    return Number(text);
}
async function pruneConsentLedger({ env = process.env, args = [], now = new Date() } = {}) {
    const missing = REQUIRED_ENV.filter((name) => {
        const envValue = env[name];
        return envValue === undefined || envValue === '';
    });
    if (missing.length > 0) {
        throw usageError(`Missing required environment variables: ${missing.join(', ')}.`);
    }
    const retentionDays = parseRetentionDays(args, env);
    const consentFileValue = env['PORTFOLIO_CONSENT_FILE'];
    const integrityKeyValue = env['SECURI_CONSENT_INTEGRITY_KEY'];
    if (consentFileValue === undefined || consentFileValue === '' || integrityKeyValue === undefined || integrityKeyValue === '') {
        throw usageError(`Missing required environment variables: ${missing.join(', ')}.`);
    }
    const consentFile = consentFileValue;
    const integrityKey = integrityKeyValue;
    // 本番配線 (portfolio.mjs buildConsentStore) と同じヘッドファイルを使う。
    // ヘッドが存在する台帳では世代を揃えて書き、存在しない台帳 (Tier A のみ) では
    // ヘッドなしで掃除する。ヘッド読込みの失敗 (権限等) は fail-closed で止める。
    const headFileValue = env['PORTFOLIO_CONSENT_HEAD_FILE'];
    const headFile = headFileValue !== undefined && headFileValue !== '' ? headFileValue : consentFile + '.head.json';
    const headIO = createFileConsentLedgerIO(headFile);
    const headText = await headIO.read();
    const store = createConsentStore({
        ledger: createFileConsentLedgerIO(consentFile),
        ...(headText !== null && headText.trim() !== '' ? { headLedger: headIO } : {}),
        integrityKey,
    });
    const result = await store.pruneExpired(now, { retentionDays });
    return { prunedCount: result.prunedCount, keptCount: result.keptCount };
}
function isMainModule() {
    const entryArg = process.argv[1];
    if (entryArg === undefined)
        return false;
    let entryPath;
    try {
        entryPath = realpathSync(entryArg);
    }
    catch {
        entryPath = resolve(entryArg);
    }
    const modulePath = fileURLToPath(import.meta.url);
    let realModulePath = modulePath;
    try {
        realModulePath = realpathSync(modulePath);
    }
    catch {
        // Fall back to the unresolved module path when it cannot be read.
    }
    return entryPath === realModulePath;
}
if (isMainModule()) {
    try {
        const result = await pruneConsentLedger({ args: process.argv.slice(2) });
        console.log(JSON.stringify(result));
    }
    catch (error) {
        // 必須 env の不足は名前だけを示し、値は出さない (usageError)。
        // 運用エラーはメッセージを出すが、鍵の値はメッセージに含まれない。
        console.error(error instanceof Error ? error.message : String(error));
        process.exitCode = errorExitCode(error) ?? 1;
    }
}
