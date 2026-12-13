# SECRET-HANDLING

- 秘密はenvファイル (配置はoperations/INFRASTRUCTURE.mdの表)。works-auth.envはgitignore対象 (今回明示)。
- pre-commit (scripts/check-secrets.sh) は命中値を表示しない (今回修正)。BASIC_CREDENTIALS等の検出パターンを追加済み。
- マスキングは複数系統ある (maskSecrets/maskSecretValues/redactSecrets/redact等)。使い分けはR04-03/D11-05原簿参照。新しい出力面を追加する場合は既存マスカーのうち最も広いものを前提にテストする。PEMマスクの4重実装はR05-01。
- ログ・エラー文へ入力値や秘密をそのまま出さない (R07-12/R11-09)。
- 履歴に残るインフラ情報はR11-01。現行ツリーに実資格情報は無い (R11結論) が履歴書換えは別途承認事項。
