import { test } from "node:test";
import assert from "node:assert/strict";
import {
  computeBenchmarkMetrics,
  type BenchmarkGroundTruthItem,
  type BenchmarkMetricsResult,
  type BenchmarkPrediction,
  type CategoryMetrics,
  type ConfidenceTier,
  type SeverityLevel,
  type VerificationState,
} from "../src/web-bench-metrics.mjs";

/** 陽性正解項目を作る。 */
function gt(
  itemId: string,
  target: string,
  expectedCategory: string,
  expectedSeverity: SeverityLevel,
  verification?: VerificationState,
): BenchmarkGroundTruthItem {
  return verification === undefined
    ? { itemId, target, expectedCategory, expectedSeverity }
    : { itemId, target, expectedCategory, expectedSeverity, verification };
}

/** 陰性正解項目を作る。 */
function negative(itemId: string, target: string): BenchmarkGroundTruthItem {
  return { itemId, target, expectedCategory: null, expectedSeverity: null };
}

/** 予測項目を作る。 */
function pred(
  itemId: string,
  target: string,
  category: string,
  confidence: ConfidenceTier,
  severity: SeverityLevel,
): BenchmarkPrediction {
  return { itemId, target, category, confidence, severity };
}

/** 種別別集計を取り出す (存在しない種別はテスト失敗にする)。 */
function categoryOf(result: BenchmarkMetricsResult, category: string): CategoryMetrics {
  const entry = result.byCategory[category];
  if (entry === undefined) assert.fail(`missing category: ${category}`);
  return entry;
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
  assert.equal(categoryOf(result, "other-category").fp, 1);
  assert.equal(categoryOf(result, "other-category").recall, null);
  assert.equal(categoryOf(result, "missing-alt").fn, 1);
  assert.equal(categoryOf(result, "missing-alt").precision, null);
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
  assert.equal(categoryOf(result, "cat-a").recall, 1);
  assert.equal(categoryOf(result, "cat-b").recall, 1 / 2);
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

// 対応付けは入力順ではなく優先順位（rank）順に行う。候補完全一致が先に来ても
// 確定_exact が正解を奪い、同一予測の候補の中では完全一致が部分一致より優先する。
test("対応付け順: rank が入力順より優先する（候補が先でも確定完全一致が勝つ）", () => {
  const result = computeBenchmarkMetrics(
    [gt("g1", "/a", "x", 3)],
    [
      pred("p0", "/a", "x", "candidate", 3),
      pred("p1", "/a", "x", "confirmed", 3),
    ],
  );
  assert.equal(result.counts.tpMain, 1);
  assert.equal(result.counts.candidateExactMatches, 0);
  assert.equal(result.counts.fpMain, 0);
  assert.equal(result.secondary.candidate.tp, 0);
  assert.equal(result.secondary.candidate.fp, 1);
  assert.equal(result.secondary.candidate.precision, 0);

  const within = computeBenchmarkMetrics(
    [gt("g0", "/a", "x", 5), gt("g1", "/a", "x", 4)],
    [pred("p0", "/a", "x", "confirmed", 4)],
  );
  assert.equal(within.counts.tpMain, 1);
  assert.equal(within.counts.confirmedPartialMatches, 0);
  assert.equal(within.counts.fnMain, 1);
});

// 同一キー（場所＋分類）の正解は複数件とも対応付け候補に残す。
// 後勝ちで上書きされると先の正解だけが候補から落ちる。
test("同一キーの正解が複数件: 先の正解も候補に残る", () => {
  const result = computeBenchmarkMetrics(
    [gt("g0", "/a", "x", 3), gt("g1", "/a", "x", 5)],
    [
      pred("p0", "/a", "x", "confirmed", 3),
      pred("p1", "/a", "x", "confirmed", 5),
    ],
  );
  assert.equal(result.counts.tpMain, 2);
  assert.equal(result.counts.fnMain, 0);
  assert.equal(result.counts.fpMain, 0);
});

// 深刻度2段階差の候補予測は完全一致にも部分一致にもならない。
test("候補予測の深刻度2段階差: 副系列のどちらにも数えない", () => {
  const result = computeBenchmarkMetrics(
    [gt("g1", "/a", "x", 3)],
    [pred("p0", "/a", "x", "candidate", 5)],
  );
  assert.equal(result.counts.candidateExactMatches, 0);
  assert.equal(result.counts.candidatePartialMatches, 0);
  assert.equal(result.counts.fnMain, 1);
  assert.equal(result.secondary.candidate.tp, 0);
  assert.equal(result.secondary.candidate.fp, 1);
  assert.equal(result.secondary.candidate.precision, 0);
});

// 同一 rank では予測の入力順が決定的に効く。先の候補予測が確認済み正解への
// 部分一致を先に受け、後続は未確認の正解に届かない。
test("予測順の同順位: 先の予測が対応付けを先に受ける", () => {
  const result = computeBenchmarkMetrics(
    [gt("g0", "/a", "x", 3), gt("g1", "/a", "x", 5, "unconfirmed")],
    [
      pred("p0", "/a", "x", "candidate", 4),
      pred("p1", "/a", "x", "candidate", 2),
    ],
  );
  assert.equal(result.counts.candidatePartialMatches, 1);
  assert.equal(result.counts.unconfirmedMatched, 0);
  assert.equal(result.counts.unconfirmedUnmatched, 1);
  assert.equal(result.secondary.candidate.tp, 0);
  assert.equal(result.secondary.candidate.fp, 2);
});

// 同一 rank・同一予測では正解の入力順が決定的に効く（未確認を先に当てると
// 成功にも失敗にも数えず、確認済みを先に当てると主系列TPになる）。
test("正解順の同順位: 未確認が先なら未確認対応、確認済みが先なら主系列TP", () => {
  const unconfirmedFirst = computeBenchmarkMetrics(
    [gt("g0", "/a", "x", 3, "unconfirmed"), gt("g1", "/a", "x", 3)],
    [pred("p0", "/a", "x", "confirmed", 3)],
  );
  assert.equal(unconfirmedFirst.counts.unconfirmedMatched, 1);
  assert.equal(unconfirmedFirst.counts.tpMain, 0);
  assert.equal(unconfirmedFirst.counts.fpMain, 0);
  assert.equal(unconfirmedFirst.counts.fnMain, 1);
  assert.equal(unconfirmedFirst.micro.precision, null);

  const confirmedFirst = computeBenchmarkMetrics(
    [gt("g0", "/a", "x", 3), gt("g1", "/a", "x", 3, "unconfirmed")],
    [pred("p0", "/a", "x", "confirmed", 3)],
  );
  assert.equal(confirmedFirst.counts.tpMain, 1);
  assert.equal(confirmedFirst.counts.unconfirmedMatched, 0);
  assert.equal(confirmedFirst.counts.unconfirmedUnmatched, 1);
  assert.equal(confirmedFirst.counts.fnMain, 0);
});

// 重複確定予測は、同一キーの正解のいずれかが対応付けられていれば数える
// （全件一致でなくてよい）。
test("重複予測: 同一キーの正解1件だけ対応付けられても重複として数える", () => {
  const result = computeBenchmarkMetrics(
    [gt("g0", "/a", "x", 3), gt("g1", "/a", "x", 5)],
    [
      pred("p0", "/a", "x", "confirmed", 3),
      pred("p1", "/a", "x", "confirmed", 3),
    ],
  );
  assert.equal(result.counts.tpMain, 1);
  assert.equal(result.counts.fpMain, 1);
  assert.equal(result.counts.duplicateConfirmedPredictions, 1);
});

// 種別別集計は確定予測だけを数え、未確認正解への対応はTPにもFPにも入れず、
// 対応付けの rank が主系列でない確定予測はFPとして数える。
test("種別別: 候補予測と未確認対応を除き、部分一致の確定予測はFPとして数える", () => {
  const candidateOnly = computeBenchmarkMetrics(
    [gt("g1", "/a", "x", 3)],
    [pred("p0", "/a", "x", "candidate", 3)],
  );
  assert.equal(categoryOf(candidateOnly, "x").tp, 0);
  assert.equal(categoryOf(candidateOnly, "x").fp, 0);
  assert.equal(categoryOf(candidateOnly, "x").precision, null);
  assert.equal(categoryOf(candidateOnly, "x").recall, 0);
  assert.equal(categoryOf(candidateOnly, "x").fn, 1);

  const unconfirmedExact = computeBenchmarkMetrics(
    [gt("g1", "/a", "x", 3, "unconfirmed")],
    [pred("p0", "/a", "x", "confirmed", 3)],
  );
  assert.equal(categoryOf(unconfirmedExact, "x").tp, 0);
  assert.equal(categoryOf(unconfirmedExact, "x").fp, 0);
  assert.equal(categoryOf(unconfirmedExact, "x").precision, null);

  const unconfirmedPartial = computeBenchmarkMetrics(
    [gt("g1", "/a", "x", 3, "unconfirmed")],
    [pred("p0", "/a", "x", "confirmed", 2)],
  );
  assert.equal(categoryOf(unconfirmedPartial, "x").tp, 0);
  assert.equal(categoryOf(unconfirmedPartial, "x").fp, 0);
  assert.equal(categoryOf(unconfirmedPartial, "x").precision, null);

  const partial = computeBenchmarkMetrics(
    [gt("g1", "/a", "x", 3)],
    [pred("p0", "/a", "x", "confirmed", 2)],
  );
  assert.equal(categoryOf(partial, "x").tp, 0);
  assert.equal(categoryOf(partial, "x").fp, 1);
  assert.equal(categoryOf(partial, "x").precision, 0);
});

// 種別別適合率の分母は tp+fp。TPとFPが同数なら 1/2 になる。
test("種別別適合率: TP1・FP1 なら 1/2（分母は tp+fp）", () => {
  const result = computeBenchmarkMetrics(
    [gt("g1", "/a", "x", 3)],
    [
      pred("p0", "/a", "x", "confirmed", 3),
      pred("p1", "/a", "x", "confirmed", 3),
    ],
  );
  assert.equal(categoryOf(result, "x").tp, 1);
  assert.equal(categoryOf(result, "x").fp, 1);
  assert.equal(categoryOf(result, "x").precision, 1 / 2);
});

// macro 平均は null の指標を持つ種類を分母から除く（precision と recall の両方）。
test("macro平均: null の適合率・再現率の種類を分母から除く", () => {
  const precisionNull = computeBenchmarkMetrics(
    [gt("g1", "/a", "x", 3), gt("g2", "/b", "y", 3)],
    [pred("p0", "/a", "x", "confirmed", 3)],
  );
  assert.equal(categoryOf(precisionNull, "y").precision, null);
  assert.equal(precisionNull.macro.precision, 1);
  assert.equal(precisionNull.macro.recall, 1 / 2);
  assert.equal(precisionNull.macro.categoryCount, 2);

  const recallNull = computeBenchmarkMetrics(
    [gt("g1", "/a", "x", 3)],
    [
      pred("p0", "/a", "x", "confirmed", 3),
      pred("p1", "/b", "y", "confirmed", 3),
    ],
  );
  assert.equal(categoryOf(recallNull, "y").recall, null);
  assert.equal(recallNull.macro.recall, 1);
  assert.equal(recallNull.macro.precision, 1 / 2);
  assert.equal(recallNull.macro.categoryCount, 2);
});

// 陰性項目への誤り予測は確度別に非対称な件数でも正しく数え、誤検知項目は
// 確定予測の対象一致だけで判定する（候補だけでは誤検知にしない）。
test("陰性項目: 確度別の件数と誤検知項目の判定を非対称ケースで固定する", () => {
  const asymmetric = computeBenchmarkMetrics(
    [negative("n1", "/ok1"), negative("n2", "/ok2")],
    [
      pred("p0", "/ok1", "x", "confirmed", 3),
      pred("p1", "/ok1", "x", "confirmed", 3),
      pred("p2", "/ok2", "x", "candidate", 3),
    ],
  );
  assert.equal(asymmetric.negative.confirmedFalsePredictions, 2);
  assert.equal(asymmetric.negative.candidateFalsePredictions, 1);
  assert.equal(asymmetric.negative.falseAlarmItems, 1);
  assert.equal(asymmetric.negative.falsePositiveRate, 1 / 2);

  const candidateOnly = computeBenchmarkMetrics(
    [negative("n1", "/ok1")],
    [pred("p0", "/ok1", "x", "candidate", 3)],
  );
  assert.equal(candidateOnly.negative.falseAlarmItems, 0);
  assert.equal(candidateOnly.negative.falsePositiveRate, 0);
  assert.equal(candidateOnly.negative.confirmedFalsePredictions, 0);
  assert.equal(candidateOnly.negative.candidateFalsePredictions, 1);

  const confirmedOnly = computeBenchmarkMetrics(
    [negative("n1", "/ok1")],
    [pred("p0", "/ok1", "x", "confirmed", 3)],
  );
  assert.equal(confirmedOnly.negative.falseAlarmItems, 1);
  assert.equal(confirmedOnly.negative.falsePositiveRate, 1);
  assert.equal(confirmedOnly.negative.confirmedFalsePredictions, 1);
  assert.equal(confirmedOnly.negative.candidateFalsePredictions, 0);
});
