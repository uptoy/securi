# 受入基準

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

固定した正解データで正常・既知版・修正版・版不明・矛盾・通信失敗・権限拒否を検証。TP/FP/FN/TNを記録し、Precision=TP/(TP+FP)、Recall=TP/(TP+FN)、FPR=FP/(FP+TN)、F1を算出。分母0は未定義。分類別件数と対象範囲を公開。目標Precision95%、Recall90%、FPR5%以下、重大所見証拠100%。未達は理由と改善策を記録。全回帰・型チェック・ビルド・権限境界・PDF一致を必須ゲートとする。
