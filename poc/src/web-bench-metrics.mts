/**
 * web-bench-metrics: ベンチマーク検出指標（適合率・再現率・F1）の計算。
 *
 * 本モジュールは純粋関数のみを提供し、web-score には依存しない。
 * 本モジュールの結果は検出精度の指標（確定予測×完全一致を主系列とする
 * 適合率・再現率・F1）であり、診断カバー率（web-score の充足度）とは
 * 別物である。両者を混同しないこと（`metricFamily` で明示する）。
 *
 * 主系列と副系列:
 * - 主系列: 確定予測（confirmed）×完全一致（場所＋分類＋深刻度すべて一致）
 *   のみで適合率・再現率・F1 を計算する。micro 集計を基本とし、
 *   種別（分類）別と macro 平均を併記する。
 * - 副系列: 候補予測（candidate）の完全一致と、深刻度が1段階差までの
 *   部分一致を、主系列とは分けて件数と参考指標として報告する。
 * - 未確認（verification: "unconfirmed" の正解項目）は再現率の分母に
 *   残したまま、成功（TP）にも失敗（FN／FP 判定）にも数えない。
 * - 同一キー（場所＋分類）への重複予測は一対一対応付けの残りとして
 *   誤検知（FP）に数える。
 * - 陰性項目（期待分類なし）への確定予測で誤検知率を計算する。
 * - 分母が0の場合は割合を出さず null とし、件数のみを報告する。
 */

/** 深刻度レベル（1 が低、5 が高）。 */
export type SeverityLevel = 1 | 2 | 3 | 4 | 5;

/** 予測の確度区分。 */
export type ConfidenceTier = "confirmed" | "candidate";

/** 正解項目の確認状態。省略時は confirmed とみなす。 */
export type VerificationState = "confirmed" | "unconfirmed";

/** ベンチマーク正解項目。 */
export interface BenchmarkGroundTruthItem {
  /** 項目ID。 */
  readonly itemId: string;
  /** 対象（場所）。対応付けキーの一部。 */
  readonly target: string;
  /** 期待分類。null は陰性項目（検出してはいけない対象）。 */
  readonly expectedCategory: string | null;
  /** 期待深刻度。陰性項目では null。 */
  readonly expectedSeverity: SeverityLevel | null;
  /**
   * 確認状態。unconfirmed の項目は再現率の分母に残し、成功にも
   * 失敗にも数えない（対応付けられた予測も TP/FP のどちらにも入れない）。
   */
  readonly verification?: VerificationState;
}

/** ベンチマーク予測項目。 */
export interface BenchmarkPrediction {
  /** 予測行の項目ID（追跡用）。対応付けには使わない。 */
  readonly itemId: string;
  /** 対象（場所）。対応付けキーの一部。 */
  readonly target: string;
  /** 予測分類。対応付けキーの一部。 */
  readonly category: string;
  /** 確度区分（confirmed が主系列の母集団、candidate は副系列）。 */
  readonly confidence: ConfidenceTier;
  /** 予測深刻度。 */
  readonly severity: SeverityLevel;
}

/** 適合率・再現率・F1。分母が0の指標は null（割合を出さず件数のみ報告する）。 */
export interface PrecisionRecallF1 {
  readonly precision: number | null;
  readonly recall: number | null;
  readonly f1: number | null;
}

/** 種別（分類）別の主系列集計。 */
export interface CategoryMetrics extends PrecisionRecallF1 {
  readonly category: string;
  /** 主系列TP（確定×完全一致、確認済み正解とのみ）。 */
  readonly tp: number;
  /** 主系列FP（未確認正解に対応付けられた確定予測を除く確定予測の残り）。 */
  readonly fp: number;
  /** 主系列FN（未確認正解を除き、主系列で未対応の正解）。 */
  readonly fn: number;
}

/** ベンチマーク検出指標の件数内訳。 */
export interface BenchmarkMetricsCounts {
  readonly groundTruthTotal: number;
  /** 陽性正解項目数（陰性項目を除く。再現率の分母）。 */
  readonly positiveTotal: number;
  readonly negativeTotal: number;
  /** verification が unconfirmed の陽性正解項目数。 */
  readonly unconfirmedTotal: number;
  readonly predictionsTotal: number;
  readonly confirmedTotal: number;
  readonly candidateTotal: number;
  /** 主系列TP: 確定予測×完全一致（一対一対応付け済み）。 */
  readonly tpMain: number;
  /** 主系列FP: 未確認正解に対応付けられた確定予測を除く確定予測の残り。 */
  readonly fpMain: number;
  /** 主系列FN: 未確認正解を除き、主系列で対応付けられなかった陽性正解。 */
  readonly fnMain: number;
  /** 副系列: 確定予測の部分一致（深刻度1段階差）。主系列TPには入れない。 */
  readonly confirmedPartialMatches: number;
  /** 副系列: 候補予測の完全一致。 */
  readonly candidateExactMatches: number;
  /** 副系列: 候補予測の部分一致（深刻度1段階差）。 */
  readonly candidatePartialMatches: number;
  /** 未確認正解に対応付けられた予測数（成功にも失敗にも数えない）。 */
  readonly unconfirmedMatched: number;
  /** 未確認だが未対応の陽性正解数（再現率の分母に残る）。 */
  readonly unconfirmedUnmatched: number;
  /**
   * 重複した確定予測数。同一キーの正解が既に対応付けられていたため
   * 対応付けられなかった確定予測（主系列FPに含まれる）。
   */
  readonly duplicateConfirmedPredictions: number;
}

/** ベンチマーク検出指標の計算結果。診断カバー率とは別物である。 */
export interface BenchmarkMetricsResult {
  /** 診断カバー率ではなく検出指標であることを示す識別子。 */
  readonly metricFamily: "benchmark-detection";
  readonly counts: BenchmarkMetricsCounts;
  /** 主系列の micro 集計（全種別を合算）。 */
  readonly micro: PrecisionRecallF1;
  /**
   * 種別（分類）別の macro 平均。各指標は該当指標が null でない
   * 種類目のみを平均する。categoryCount は byCategory の種類数。
   */
  readonly macro: PrecisionRecallF1 & { readonly categoryCount: number };
  /** 副系列（候補・部分一致）。主系列とは合算しない参考指標。 */
  readonly secondary: {
    /** 候補予測×完全一致をTPとする適合率・再現率・F1。 */
    readonly candidate: PrecisionRecallF1 & {
      readonly tp: number;
      readonly fp: number;
    };
    readonly confirmedPartialMatches: number;
    readonly candidatePartialMatches: number;
    /** 主系列TP＋確定部分一致を分子とする参考再現率。 */
    readonly recallIncludingConfirmedPartial: number | null;
  };
  /** 陰性項目に対する誤検知率（確定予測のみを主指標とする）。 */
  readonly negative: {
    readonly totalItems: number;
    readonly falseAlarmItems: number;
    readonly trueNegativeItems: number;
    /** falseAlarmItems / totalItems。陰性項目がなければ null。 */
    readonly falsePositiveRate: number | null;
    /** 陽性正解に対応付けられなかった確定予測のうち、陰性対象への件数。 */
    readonly confirmedFalsePredictions: number;
    readonly candidateFalsePredictions: number;
  };
  /** 種別（期待分類／予測分類の和集合）別の主系列集計。 */
  readonly byCategory: Readonly<Record<string, CategoryMetrics>>;
}

/** 対応付けの優先順位（小さいほど優先）。深刻度2段階差以上は対応付けない。 */
const RANK_MAIN = 0;
const RANK_CONFIRMED_PARTIAL = 1;
const RANK_CANDIDATE_EXACT = 2;
const RANK_CANDIDATE_PARTIAL = 3;

interface MatchCandidate {
  readonly predictionIndex: number;
  readonly groundTruthIndex: number;
  readonly rank: number;
}

function keyOf(target: string, category: string): string {
  return `${target}\u0000${category}`;
}

function ratio(numerator: number, denominator: number): number | null {
  return denominator > 0 ? numerator / denominator : null;
}

function f1Of(precision: number | null, recall: number | null): number | null {
  if (precision === null || recall === null || precision + recall <= 0) {
    return null;
  }
  return (2 * precision * recall) / (precision + recall);
}

function meanOrNull(values: readonly number[]): number | null {
  if (values.length === 0) {
    return null;
  }
  return values.reduce((sum, value) => sum + value, 0) / values.length;
}

/**
 * 正解項目と予測項目からベンチマーク検出指標を計算する純粋関数。
 *
 * 対応付けは場所＋分類の完全一致をキーに一対一で行い、確定×完全一致、
 * 確定×部分一致（深刻度1段階差）、候補×完全一致、候補×部分一致の
 * 順に優先して割り当てる。入力配列は変更しない。
 */
export function computeBenchmarkMetrics(
  groundTruth: readonly BenchmarkGroundTruthItem[],
  predictions: readonly BenchmarkPrediction[],
): BenchmarkMetricsResult {
  const positives: BenchmarkGroundTruthItem[] = [];
  const negatives: BenchmarkGroundTruthItem[] = [];
  for (const item of groundTruth) {
    if (item.expectedCategory === null) {
      negatives.push(item);
    } else {
      positives.push(item);
    }
  }

  const isUnconfirmed = (item: BenchmarkGroundTruthItem): boolean =>
    item.verification === "unconfirmed";

  // 場所＋分類キーで陽性正解を引けるようにする。
  const gtByKey = new Map<string, number[]>();
  positives.forEach((item, index) => {
    if (item.expectedCategory === null) {
      return;
    }
    const key = keyOf(item.target, item.expectedCategory);
    const list = gtByKey.get(key);
    if (list === undefined) {
      gtByKey.set(key, [index]);
    } else {
      list.push(index);
    }
  });

  // 対応候補を収集する。深刻度2段階差以上は完全一致にも部分一致にもならない。
  const candidates: MatchCandidate[] = [];
  predictions.forEach((prediction, predictionIndex) => {
    const gtIndices = gtByKey.get(keyOf(prediction.target, prediction.category));
    if (gtIndices === undefined) {
      return;
    }
    for (const groundTruthIndex of gtIndices) {
      const gt = positives[groundTruthIndex];
      if (gt === undefined || gt.expectedSeverity === null) {
        continue;
      }
      const diff = Math.abs(prediction.severity - gt.expectedSeverity);
      let rank: number | null = null;
      if (prediction.confidence === "confirmed" && diff === 0) {
        rank = RANK_MAIN;
      } else if (prediction.confidence === "confirmed" && diff === 1) {
        rank = RANK_CONFIRMED_PARTIAL;
      } else if (prediction.confidence === "candidate" && diff === 0) {
        rank = RANK_CANDIDATE_EXACT;
      } else if (prediction.confidence === "candidate" && diff === 1) {
        rank = RANK_CANDIDATE_PARTIAL;
      }
      if (rank !== null) {
        candidates.push({ predictionIndex, groundTruthIndex, rank });
      }
    }
  });

  // 一対一対応付け: 優先順位→予測順→正解順の決定的な貪欲割当。
  candidates.sort(
    (a, b) =>
      a.rank - b.rank ||
      a.predictionIndex - b.predictionIndex ||
      a.groundTruthIndex - b.groundTruthIndex,
  );
  const assignments: MatchCandidate[] = [];
  const matchedPrediction = new Set<number>();
  const matchedGroundTruth = new Set<number>();
  for (const candidate of candidates) {
    if (
      matchedPrediction.has(candidate.predictionIndex) ||
      matchedGroundTruth.has(candidate.groundTruthIndex)
    ) {
      continue;
    }
    matchedPrediction.add(candidate.predictionIndex);
    matchedGroundTruth.add(candidate.groundTruthIndex);
    assignments.push(candidate);
  }
  const assignmentByPrediction = new Map<number, MatchCandidate>();
  for (const assignment of assignments) {
    assignmentByPrediction.set(assignment.predictionIndex, assignment);
  }

  // 対応付け済みペアの分類。未確認正解との対応は成功にも失敗にも数えない。
  let tpMain = 0;
  let confirmedPartialMatches = 0;
  let candidateExactMatches = 0;
  let candidatePartialMatches = 0;
  let unconfirmedMatched = 0;
  let confirmedMatchedToUnconfirmed = 0;
  let candidateMatchedToUnconfirmed = 0;
  const mainMatchedGroundTruth = new Set<number>();
  for (const assignment of assignments) {
    const prediction = predictions[assignment.predictionIndex];
    const gt = positives[assignment.groundTruthIndex];
    if (prediction === undefined || gt === undefined) {
      continue;
    }
    if (isUnconfirmed(gt)) {
      unconfirmedMatched += 1;
      if (prediction.confidence === "confirmed") {
        confirmedMatchedToUnconfirmed += 1;
      } else {
        candidateMatchedToUnconfirmed += 1;
      }
      continue;
    }
    if (assignment.rank === RANK_MAIN) {
      tpMain += 1;
      mainMatchedGroundTruth.add(assignment.groundTruthIndex);
    } else if (assignment.rank === RANK_CONFIRMED_PARTIAL) {
      confirmedPartialMatches += 1;
    } else if (assignment.rank === RANK_CANDIDATE_EXACT) {
      candidateExactMatches += 1;
    } else {
      candidatePartialMatches += 1;
    }
  }

  let unconfirmedTotal = 0;
  let unconfirmedUnmatched = 0;
  positives.forEach((item, index) => {
    if (!isUnconfirmed(item)) {
      return;
    }
    unconfirmedTotal += 1;
    if (!matchedGroundTruth.has(index)) {
      unconfirmedUnmatched += 1;
    }
  });
  // 主系列FNは「未確認を除き主系列で未対応」の件数。部分一致・候補一致で
  // 対応付けられた正解も主系列では未対応のためFNに含める。
  const fnMain = positives.filter(
    (item, index) => !isUnconfirmed(item) && !mainMatchedGroundTruth.has(index),
  ).length;

  const confirmedTotal = predictions.filter(
    (prediction) => prediction.confidence === "confirmed",
  ).length;
  const candidateTotal = predictions.length - confirmedTotal;
  const confirmedJudged = confirmedTotal - confirmedMatchedToUnconfirmed;
  const candidateJudged = candidateTotal - candidateMatchedToUnconfirmed;
  const fpMain = confirmedJudged - tpMain;
  const candidateFp = candidateJudged - candidateExactMatches;

  // 重複確定予測: 同一キーの正解が既に対応付けられた確定予測の残り。
  let duplicateConfirmedPredictions = 0;
  predictions.forEach((prediction, index) => {
    if (prediction.confidence !== "confirmed" || matchedPrediction.has(index)) {
      return;
    }
    const gtIndices = gtByKey.get(keyOf(prediction.target, prediction.category));
    if (
      gtIndices !== undefined &&
      gtIndices.some((gtIndex) => matchedGroundTruth.has(gtIndex))
    ) {
      duplicateConfirmedPredictions += 1;
    }
  });

  // 種別（分類）別集計。対象は期待分類と予測分類の和集合。
  const categories = new Set<string>();
  for (const item of positives) {
    if (item.expectedCategory !== null) {
      categories.add(item.expectedCategory);
    }
  }
  for (const prediction of predictions) {
    categories.add(prediction.category);
  }

  const byCategory: Record<string, CategoryMetrics> = {};
  for (const category of categories) {
    let tp = 0;
    let fp = 0;
    let fn = 0;
    let gtTotalInCategory = 0;
    positives.forEach((item, index) => {
      if (item.expectedCategory !== category) {
        return;
      }
      gtTotalInCategory += 1;
      if (!isUnconfirmed(item) && !mainMatchedGroundTruth.has(index)) {
        fn += 1;
      }
    });
    predictions.forEach((prediction, index) => {
      if (
        prediction.category !== category ||
        prediction.confidence !== "confirmed"
      ) {
        return;
      }
      const assignment = assignmentByPrediction.get(index);
      if (assignment !== undefined) {
        const gt = positives[assignment.groundTruthIndex];
        if (gt !== undefined && isUnconfirmed(gt)) {
          // 未確認正解に対応付けられた確定予測はTPにもFPにも数えない。
          return;
        }
        if (assignment.rank === RANK_MAIN) {
          tp += 1;
          return;
        }
      }
      fp += 1;
    });
    const precision = ratio(tp, tp + fp);
    const recall = ratio(tp, gtTotalInCategory);
    byCategory[category] = {
      category,
      tp,
      fp,
      fn,
      precision,
      recall,
      f1: f1Of(precision, recall),
    };
  }

  const microPrecision = ratio(tpMain, confirmedJudged);
  const microRecall = ratio(tpMain, positives.length);
  const categoryValues = Object.values(byCategory);
  const macroPrecision = meanOrNull(
    categoryValues.flatMap((entry) =>
      entry.precision === null ? [] : [entry.precision],
    ),
  );
  const macroRecall = meanOrNull(
    categoryValues.flatMap((entry) =>
      entry.recall === null ? [] : [entry.recall],
    ),
  );
  const macroF1 = meanOrNull(
    categoryValues.flatMap((entry) => (entry.f1 === null ? [] : [entry.f1])),
  );

  const candidatePrecision = ratio(candidateExactMatches, candidateJudged);
  const candidateRecall = ratio(candidateExactMatches, positives.length);

  // 陰性項目: 陽性正解に対応付けられなかった予測のうち陰性対象へのものを数える。
  const negativeTargets = new Set(negatives.map((item) => item.target));
  let confirmedFalsePredictions = 0;
  let candidateFalsePredictions = 0;
  predictions.forEach((prediction, index) => {
    if (matchedPrediction.has(index) || !negativeTargets.has(prediction.target)) {
      return;
    }
    if (prediction.confidence === "confirmed") {
      confirmedFalsePredictions += 1;
    } else {
      candidateFalsePredictions += 1;
    }
  });
  const falseAlarmItems = negatives.filter((item) =>
    predictions.some(
      (prediction, index) =>
        !matchedPrediction.has(index) &&
        prediction.confidence === "confirmed" &&
        prediction.target === item.target,
    ),
  ).length;

  return {
    metricFamily: "benchmark-detection",
    counts: {
      groundTruthTotal: groundTruth.length,
      positiveTotal: positives.length,
      negativeTotal: negatives.length,
      unconfirmedTotal,
      predictionsTotal: predictions.length,
      confirmedTotal,
      candidateTotal,
      tpMain,
      fpMain,
      fnMain,
      confirmedPartialMatches,
      candidateExactMatches,
      candidatePartialMatches,
      unconfirmedMatched,
      unconfirmedUnmatched,
      duplicateConfirmedPredictions,
    },
    micro: {
      precision: microPrecision,
      recall: microRecall,
      f1: f1Of(microPrecision, microRecall),
    },
    macro: {
      precision: macroPrecision,
      recall: macroRecall,
      f1: macroF1,
      categoryCount: categoryValues.length,
    },
    secondary: {
      candidate: {
        tp: candidateExactMatches,
        fp: candidateFp,
        precision: candidatePrecision,
        recall: candidateRecall,
        f1: f1Of(candidatePrecision, candidateRecall),
      },
      confirmedPartialMatches,
      candidatePartialMatches,
      recallIncludingConfirmedPartial: ratio(
        tpMain + confirmedPartialMatches,
        positives.length,
      ),
    },
    negative: {
      totalItems: negatives.length,
      falseAlarmItems,
      trueNegativeItems: negatives.length - falseAlarmItems,
      falsePositiveRate: ratio(falseAlarmItems, negatives.length),
      confirmedFalsePredictions,
      candidateFalsePredictions,
    },
    byCategory,
  };
}
