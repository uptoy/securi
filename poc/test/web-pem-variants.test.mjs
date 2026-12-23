// AL39 (AL13 F1): PEM PRIVATE KEY 見出し変種の回帰テスト。
//
// 同一の変種マトリクスを 3 系統で共有する:
// - web-lab-result.mts: redactSecrets / containsSecretLike /
//   normalizeLabResult の message
// - web-history-sink.mts: validateHistoryEntry (記録時伏字化) /
//   serializeHistoryEntry (JSONL) / parseHistoryLine (厳格読み戻し)
//
// 旧実装は /-----BEGIN [A-Z ]*PRIVATE KEY-----/i 固定で、変種本文が
// ラボ結果と履歴 JSONL に平文で残り、containsSecretLike も素通りした。
// 修正後は web-assets.mts の AK291 線形走査と同型の走査で全変種を
// 伏字化する (NBSP 空白と単一 '-'・'_' の接頭辞単語は fail-closed な
// 拡張)。良性 CERTIFICATE 等は従来どおり保持する。
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { containsSecretLike, isLabResult, normalizeLabResult, redactSecrets, } from "../src/web-lab-result.mjs";
import { parseHistoryLine, serializeHistoryEntry, validateHistoryEntry, } from "../src/web-history-sink.mjs";
const TS = "2026-01-02T03:04:05.000Z";
const CANARY = "pemVariantCanaryAL39";
// 終端のある変種と dangling (END なし) の変種。expected は
// redactSecrets の出力であり、履歴の記録後 reason とも一致する。
const VARIANTS = [
    {
        name: "canonical",
        input: `before-----BEGIN PRIVATE KEY-----\n${CANARY}\n-----END PRIVATE KEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "doubleSpace",
        input: `before-----BEGIN PRIVATE  KEY-----\n${CANARY}\n-----END PRIVATE  KEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "tabSeparator",
        input: `before-----BEGIN PRIVATE\tKEY-----\n${CANARY}\n-----END PRIVATE\tKEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "tabAfterBegin",
        input: `before-----BEGIN\tPRIVATE KEY-----\n${CANARY}\n-----END\tPRIVATE KEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "newlineInHeader",
        input: `before-----BEGIN\nPRIVATE KEY-----\n${CANARY}\n-----END\nPRIVATE KEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "newlineSeparator",
        input: `before-----BEGIN PRIVATE\nKEY-----\n${CANARY}\n-----END PRIVATE\nKEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "noDash",
        // 本文中の '=' がブレイカーとなり BEGIN 見出しが最初のラベルで
        // 終わる (ブレイカーが無ければ貪欲に終端まで伏字化する)。
        input: `beforeBEGIN PRIVATE KEY ${CANARY}== END PRIVATE KEY after`,
        expected: "before[REDACTED] after",
    },
    {
        name: "fourDash",
        input: `before----BEGIN PRIVATE KEY----${CANARY}----END PRIVATE KEY----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "noSeparator",
        input: `before-----BEGIN PRIVATEKEY-----\n${CANARY}\n-----END PRIVATEKEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "hyphenSeparator",
        input: `before-----BEGIN PRIVATE-KEY-----\n${CANARY}\n-----END PRIVATE-KEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "underscoreSeparator",
        input: `before-----BEGIN PRIVATE_KEY-----\n${CANARY}\n-----END PRIVATE_KEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "pkcs8Prefix",
        input: `before-----BEGIN PKCS8 PRIVATE KEY-----\n${CANARY}\n-----END PKCS8 PRIVATE KEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "pkcs8NoSeparator",
        input: `before-----BEGIN PKCS8 PRIVATEKEY-----\n${CANARY}\n-----END PKCS8 PRIVATEKEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "rsaPrefix",
        input: `before-----BEGIN RSA PRIVATE KEY-----\n${CANARY}\n-----END RSA PRIVATE KEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "hyphenPrefixWord",
        input: `before-----BEGIN FOO-BAR PRIVATE KEY-----\n${CANARY}\n-----END FOO-BAR PRIVATE KEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "underscorePrefixWord",
        input: `before-----BEGIN FOO_BAR PRIVATE KEY-----\n${CANARY}\n-----END FOO_BAR PRIVATE KEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "mixedCase",
        input: `before-----BeGiN private KEY-----\n${CANARY}\n-----EnD Private key-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "nbspHeader",
        input: `before-----BEGIN\u00A0PRIVATE KEY-----\n${CANARY}\n-----END\u00A0PRIVATE KEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "nbspSeparator",
        input: `before-----BEGIN PRIVATE\u00A0KEY-----\n${CANARY}\n-----END PRIVATE\u00A0KEY-----after`,
        expected: "before[REDACTED]after",
    },
    {
        name: "danglingDoubleSpace",
        input: `before-----BEGIN PRIVATE  KEY-----${CANARY}tail`,
        expected: "before[REDACTED]",
    },
    {
        name: "danglingNoDash",
        input: `beforeBEGIN PRIVATE KEY ${CANARY} tail`,
        expected: "before[REDACTED]",
    },
];
// 良性テキストは 3 系統とも変更しない (単一行形で共有する)。
const BENIGN = [
    {
        name: "certificateBlockWithLabelProse",
        input: "-----BEGIN CERTIFICATE-----QUJDREVGRw==-----END CERTIFICATE-----" +
            " the PRIVATE KEY label is documented",
    },
    {
        name: "labelProseOnly",
        input: "the PRIVATE  KEY label and PRIVATE-KEY form are documented here",
    },
    {
        name: "pluralKeys",
        input: "before-----BEGIN PRIVATE KEYS-----QUJD-----END PRIVATE KEYS-----after",
    },
    {
        name: "pluralKeysNoSeparator",
        input: "before-----BEGIN PRIVATEKEYS-----QUJD-----END PRIVATEKEYS-----after",
    },
];
describe("PEM variants shared matrix: lab redactSecrets / containsSecretLike", () => {
    for (const { name, input, expected } of VARIANTS) {
        test(`variant ${name} is masked and detected`, () => {
            const redacted = redactSecrets(input);
            assert.equal(redacted, expected);
            assert.equal(redacted.includes(CANARY), false, redacted);
            assert.equal(containsSecretLike(input), true, name);
            assert.equal(containsSecretLike(redacted), false, name);
        });
    }
    for (const { name, input } of BENIGN) {
        test(`benign ${name} is unchanged and not secret-like`, () => {
            assert.equal(redactSecrets(input), input);
            assert.equal(containsSecretLike(input), false, name);
        });
    }
    test("multiline CERTIFICATE block is unchanged (lab only)", () => {
        const cert = "-----BEGIN CERTIFICATE-----\nMIIBfakecertdata\n-----END CERTIFICATE-----\n" +
            "the PRIVATE KEY label is documented";
        assert.equal(redactSecrets(cert), cert);
        assert.equal(containsSecretLike(cert), false);
    });
    test("normalizeLabResult message masks a variant PEM body", () => {
        const result = normalizeLabResult({
            tool: "nuclei",
            exitCode: 1,
            message: `failed -----BEGIN PKCS8 PRIVATE KEY-----${CANARY}-----END PKCS8 PRIVATE KEY----- done`,
        });
        assert.equal(result.message.includes(CANARY), false, result.message);
        assert.equal(result.message.includes("BEGIN"), false, result.message);
        assert.equal(result.message, "failed [REDACTED] done");
        assert.equal(isLabResult(result), true);
    });
});
describe("PEM variants shared matrix: history validate / serialize / strict read-back", () => {
    for (const { name, input, expected } of VARIANTS) {
        test(`variant ${name} is masked before recording and rejected when stored raw`, () => {
            const validated = validateHistoryEntry({
                ts: TS,
                kind: "rejected",
                host: "example.com",
                mode: "full",
                reason: input,
            });
            assert.equal(validated.ok, true, JSON.stringify(validated));
            assert.equal(validated.entry.reason, expected);
            assert.equal(validated.entry.reason.includes(CANARY), false);
            const serialized = serializeHistoryEntry(validated.entry);
            assert.equal(serialized.ok, true, JSON.stringify(serialized));
            assert.equal(serialized.line.includes(CANARY), false, serialized.line);
            assert.equal(serialized.line.includes("BEGIN"), false, serialized.line);
            // 記録後の行は厳格読み戻しを通る。
            assert.equal(parseHistoryLine(serialized.line).ok, true);
            // 変種 PEM を平文で含む外部保存行は厳格読み戻しで拒否する。
            const storedRaw = JSON.stringify({
                ts: TS,
                kind: "rejected",
                host: "example.com",
                mode: "full",
                reason: input,
            });
            const parsed = parseHistoryLine(storedRaw);
            assert.equal(parsed.ok, false, name);
            assert.ok(parsed.errors.some((m) => m.startsWith("reason:")), parsed.errors.join("; "));
        });
    }
    for (const { name, input } of BENIGN) {
        test(`benign ${name} is recorded unchanged`, () => {
            const validated = validateHistoryEntry({
                ts: TS,
                kind: "rejected",
                host: "example.com",
                mode: "full",
                reason: input,
            });
            assert.equal(validated.ok, true, JSON.stringify(validated));
            assert.equal(validated.entry.reason, input);
            const serialized = serializeHistoryEntry(validated.entry);
            assert.equal(serialized.ok, true, JSON.stringify(serialized));
            assert.equal(parseHistoryLine(serialized.line).ok, true, name);
        });
    }
});
describe("PEM variants: dense BEGIN inputs stay linear (AK291)", () => {
    const denseCases = [
        ["canonicalRepeat", "-----BEGIN PRIVATE KEY-----".repeat(20_000), "[REDACTED]"],
        ["variantRepeat", "-----BEGIN PRIVATE  KEY-----".repeat(20_000), "[REDACTED]"],
        ["noSeparatorRepeat", "-----BEGIN PRIVATEKEY-----".repeat(20_000), "[REDACTED]"],
        ["bareBegin", "BEGIN ".repeat(20_000), "BEGIN ".repeat(20_000)],
        ["beginFoo", "BEGIN FOO ".repeat(10_000), "BEGIN FOO ".repeat(10_000)],
        [
            "beginPrivateNoKey",
            "BEGIN PRIVATE ".repeat(10_000),
            "BEGIN PRIVATE ".repeat(10_000),
        ],
        ["gluedBegin", "BEGIN".repeat(20_000), "BEGIN".repeat(20_000)],
        [
            "longPrefixChain",
            "BEGIN " + "FOO ".repeat(5_000) + "PRIVATE KEY\n" + CANARY,
            "[REDACTED]",
        ],
        [
            "danglingEndSearch",
            "-----BEGIN PRIVATE KEY-----" + "END ".repeat(20_000) + CANARY,
            "[REDACTED]",
        ],
    ];
    for (const [name, input, expected] of denseCases) {
        test(`dense ${name} completes in linear time`, () => {
            const start = performance.now();
            const redacted = redactSecrets(input);
            const elapsedMs = performance.now() - start;
            assert.ok(elapsedMs < 1000, `${name} elapsed=${String(elapsedMs)}ms`);
            assert.equal(redacted, expected, name);
            assert.equal(redacted.includes(CANARY), false, name);
        });
    }
    test("history sink masks a dense variant repeat in linear time", () => {
        const start = performance.now();
        const validated = validateHistoryEntry({
            ts: TS,
            kind: "rejected",
            host: "example.com",
            mode: "full",
            reason: "-----BEGIN PRIVATE  KEY-----".repeat(20_000),
        });
        const elapsedMs = performance.now() - start;
        assert.ok(elapsedMs < 1000, `elapsed=${String(elapsedMs)}ms`);
        assert.equal(validated.ok, true, JSON.stringify(validated));
        assert.equal(validated.entry.reason, "[REDACTED]");
    });
});
