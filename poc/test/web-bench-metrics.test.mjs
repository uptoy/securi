import { test } from "node:test";
import assert from "node:assert/strict";
import { computeBenchmarkMetrics } from "../src/web-bench-metrics.mjs";

/** 陽性正解項目を作る。 */
function gt(itemId, target, expectedCategory, expectedSeverity, verification) {
  const item = { itemId, target, expectedCategory, expectedSeverity };
  if (verification !== undefined) item.verification = verification;
  return item;
}

/** 陰性正解項目を作る。 */
function negative(itemId, target) {
  return { itemId, target, expectedCategory: null, expectedSeverity: null };
}

/** 予測項目を作る。 */
function pred(itemId, target, category, confidence, severity) {
  return { itemId, target, category, confidence, severity };
}

test("完全一致: 確定予測×完全一致のみで主系列TPになり適合率・再現率・F1が1", () => {
  const result = computeBenchmarkMetrics(
    [
      gt("g1", "/a", "missing-alt", 3),
      gt("g2", "/b", "low-contrast", 2),
    ],
    [
      pred("p1", "/a", "missing-alt", "confirmed", 3),
      pred("p2", "/b", "low-contrast", "confirmed", 2),
    ],
  );
  assert.equal(result.metricFamily, "benchmark-detection");
  assert.equal(result.counts.tpMain, 2);
  assert.equal(result.counts.fpMain, 0);
  assert.equal(result.counts.fnMain, 0);
  assert.deepEqual(result.micro, { precision: 1, recall: 1, f1: 1 });
  assert.deepEqual(result.macro, {
    precision: 1,
    recall: 1,
    f1: 1,
    categoryCount: 2,
  });
});

test("候補のみ: 主系列はTPにならず副系列の候補系列でのみTPになる", () => {
  const result = computeBenchmarkMetrics(
    [gt("g1", "/a", "missing-alt", 3)],
    [pred("p1", "/a", "missing-alt", "candidate", 3)],
  );
  assert.equal(result.counts.tpMain, 0);
  assert.equal(result.counts.fnMain, 1);
  assert.equal(result.counts.candidateExactMatches, 1);
  // 確定予測が無いため主系列の適合率は分母0で null、再現率は0。
  assert.equal(result.micro.precision, null);
  assert.equal(result.micro.recall, 0);
  assert.equal(result.micro.f1, null);
  assert.deepEqual(result.secondary.candidate, {
    tp: 1,
    fp: 0,
    precision: 1,
    recall: 1,
    f1: 1,
  });
});

test("未確認: 再現率の分母に残し成功にも失敗にも数えない", () => {
  const result = computeBenchmarkMetrics(
    [
      gt("g1", "/a", "missing-alt", 3),
      gt("g2", "/b", "low-contrast", 2, "unconfirmed"),
      gt("g3", "/c", "heading-order", 4, "unconfirmed"),
    ],
    [
      pred("p1", "/a", "missing-alt", "confirmed", 3),
      pred("p2", "/c", "heading-order", "confirmed", 4),
    ],
  );
  assert.equal(result.counts.positiveTotal, 3);
  assert.equal(result.counts.unconfirmedTotal, 2);
  assert.equal(result.counts.unconfirmedMatched, 1);
  assert.equal(result.counts.unconfirmedUnmatched, 1);
  assert.equal(result.counts.tpMain, 1);
  assert.equal(result.counts.fnMain, 0);
  assert.equal(result.counts.fpMain, 0);
  // 再現率は分母3（未確認2件を含む）のまま1/3、適合率は判定対象1件で1。
  assert.equal(result.micro.recall, 1 / 3);
  assert.equal(result.micro.precision, 1);
});

test("重複予測: 同一キーへの2件目の確定予測は誤検知になる", () => {
  const result = computeBenchmarkMetrics(
    [gt("g1", "/a", "missing-alt", 3)],
    [
      pred("p1", "/a", "missing-alt", "confirmed", 3),
      pred("p2", "/a", "missing-alt", "confirmed", 3),
    ],
  );
  assert.equal(result.counts.tpMain, 1);
  assert.equal(result.counts.fpMain, 1);
  assert.equal(result.counts.duplicateConfirmedPredictions, 1);
  assert.equal(result.micro.precision, 1 / 2);
  assert.equal(result.micro.recall, 1);
});

test("分母0: 空入力では割合を出さず null にし件数のみを報告する", () => {
  const result = computeBenchmarkMetrics([], []);
  assert.deepEqual(result.micro, { precision: null, recall: null, f1: null });
  assert.deepEqual(result.macro, {
    precision: null,
    recall: null,
    f1: null,
    categoryCount: 0,
  });
  assert.equal(result.counts.groundTruthTotal, 0);
  assert.equal(result.counts.predictionsTotal, 0);
  assert.equal(result.negative.falsePositiveRate, null);
  assert.equal(result.secondary.candidate.precision, null);
  assert.equal(result.secondary.recallIncludingConfirmedPartial, null);
});

test("分母0: 陰性項目のみで予測がなければ誤検知率は0、再現率は null", () => {
  const result = computeBenchmarkMetrics([negative("n1", "/ok")], []);
  assert.equal(result.micro.recall, null);
  assert.equal(result.micro.precision, null);
  assert.equal(result.negative.totalItems, 1);
  assert.equal(result.negative.falseAlarmItems, 0);
  assert.equal(result.negative.trueNegativeItems, 1);
  assert.equal(result.negative.falsePositiveRate, 0);
});

test("部分一致: 深刻度1段階差は主系列TPにせず副系列に数える", () => {
  const result = computeBenchmarkMetrics(
    [gt("g1", "/a", "missing-alt", 3)],
    [pred("p1", "/a", "missing-alt", "confirmed", 2)],
  );
  assert.equal(result.counts.tpMain, 0);
  assert.equal(result.counts.confirmedPartialMatches, 1);
  assert.equal(result.counts.fnMain, 1);
  assert.equal(result.micro.precision, 0);
  assert.equal(result.micro.recall, 0);
  assert.equal(result.secondary.recallIncludingConfirmedPartial, 1);
});

test("深刻度2段階差: 部分一致にもならず主系列FPとFNになる", () => {
  const result = computeBenchmarkMetrics(
    [gt("g1", "/a", "missing-alt", 3)],
    [pred("p1", "/a", "missing-alt", "confirmed", 5)],
  );
  assert.equal(result.counts.tpMain, 0);
  assert.equal(result.counts.confirmedPartialMatches, 0);
  assert.equal(result.counts.fpMain, 1);
  assert.equal(result.counts.fnMain, 1);
  assert.equal(result.secondary.recallIncludingConfirmedPartial, 0);
});

test("場所不一致・分類不一致: 対応付けられずFPとFNになる", () => {
  const result = computeBenchmarkMetrics(
    [gt("g1", "/a", "missing-alt", 3)],
    [pred("p1", "/x", "other-category", "confirmed", 3)],
  );
  assert.equal(result.counts.tpMain, 0);
  assert.equal(result.counts.fpMain, 1);
  assert.equal(result.counts.fnMain, 1);
  assert.equal(result.byCategory["other-category"].fp, 1);
  assert.equal(result.byCategory["other-category"].recall, null);
  assert.equal(result.byCategory["missing-alt"].fn, 1);
  assert.equal(result.byCategory["missing-alt"].precision, null);
});

test("陰性項目: 確定予測がある陰性項目で誤検知率を計算する", () => {
  const result = computeBenchmarkMetrics(
    [negative("n1", "/ok1"), negative("n2", "/ok2")],
    [
      pred("p1", "/ok1", "missing-alt", "confirmed", 3),
      pred("p2", "/ok2", "low-contrast", "candidate", 2),
    ],
  );
  assert.equal(result.negative.totalItems, 2);
  assert.equal(result.negative.falseAlarmItems, 1);
  assert.equal(result.negative.trueNegativeItems, 1);
  assert.equal(result.negative.falsePositiveRate, 1 / 2);
  assert.equal(result.negative.confirmedFalsePredictions, 1);
  assert.equal(result.negative.candidateFalsePredictions, 1);
});

test("microとmacro: 種別ごとの平均を併記する", () => {
  const result = computeBenchmarkMetrics(
    [
      gt("g1", "/a", "cat-a", 3),
      gt("g2", "/b", "cat-b", 3),
      gt("g3", "/c", "cat-b", 3),
    ],
    [
      pred("p1", "/a", "cat-a", "confirmed", 3),
      pred("p2", "/b", "cat-b", "confirmed", 3),
    ],
  );
  assert.equal(result.micro.recall, 2 / 3);
  assert.equal(result.byCategory["cat-a"].recall, 1);
  assert.equal(result.byCategory["cat-b"].recall, 1 / 2);
  assert.equal(result.macro.recall, (1 + 1 / 2) / 2);
  assert.equal(result.macro.precision, 1);
  assert.equal(result.macro.categoryCount, 2);
});

test("候補部分一致: 深刻度1段階差の候補予測は副系列の部分一致に数える", () => {
  const result = computeBenchmarkMetrics(
    [gt("g1", "/a", "missing-alt", 3)],
    [pred("p1", "/a", "missing-alt", "candidate", 4)],
  );
  assert.equal(result.counts.candidateExactMatches, 0);
  assert.equal(result.counts.candidatePartialMatches, 1);
  assert.equal(result.secondary.candidate.tp, 0);
  assert.equal(result.secondary.candidate.fp, 1);
  assert.equal(result.secondary.candidate.precision, 0);
});
