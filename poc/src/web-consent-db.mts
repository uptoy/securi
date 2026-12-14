// 同意台帳の SQLite バックエンド (注入 I/O)。
//
// 台帳の検証・署名・書込み直列化は web-consent-store が担い、本モジュールは
// ConsentLedgerIO / ConsentAppendSinkIO の保存先を SQLite へ差し替えるだけ。
// DB が空で seedText が渡された場合はファイル台帳からの一度だけの取り込み
// として seed を返す (初回の書込みで DB へ移行する)。
// 分離ヘッド (Tier B) は DB モードでは付けない (台帳内ヘッドの Tier A)。
import type { AuditDatabase } from './web-db.mjs';
import type { ConsentAppendSinkIO, ConsentLedgerIO } from './web-consent-store.mjs';

export function createDbConsentLedgerIO(
  database: AuditDatabase,
  seedText: string | null = null,
): ConsentLedgerIO {
  return {
    read(): Promise<string | null> {
      return Promise.resolve(database.readConsentLedgerText() ?? seedText);
    },
    write(text: string): Promise<void> {
      database.replaceConsentLedgerText(text);
      return Promise.resolve();
    },
  };
}

export function createDbConsentAppendSinkIO(database: AuditDatabase): ConsentAppendSinkIO {
  return {
    appendLine(line: string): Promise<void> {
      database.appendConsentDenialText(line);
      return Promise.resolve();
    },
  };
}
