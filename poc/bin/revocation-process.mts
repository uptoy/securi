// 失効検証器の本体は src/revocation-process.mts（src/revocation-process.mjs は生成物）へ移した。
// ここは既存の import 先（bin/verify-archived-revocation.mjs など）を保つための再公開だけを行う。
export {
  REVOCATION_RESULT_MAX_BYTES,
  isRevocationKind,
  parseRevocationResult,
  revocationCommand,
} from '../src/revocation-process.mjs';
