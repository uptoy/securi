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
/** 対応付けの優先順位（小さいほど優先）。深刻度2段階差以上は対応付けない。 */
const RANK_MAIN = 0;
const RANK_CONFIRMED_PARTIAL = 1;
const RANK_CANDIDATE_EXACT = 2;
const RANK_CANDIDATE_PARTIAL = 3;
function keyOf(target, category) {
    return `${target}\u0000${category}`;
}
function ratio(numerator, denominator) {
    return denominator > 0 ? numerator / denominator : null;
}
function f1Of(precision, recall) {
    if (precision === null || recall === null || precision + recall <= 0) {
        return null;
    }
    return (2 * precision * recall) / (precision + recall);
}
function meanOrNull(values) {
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
export function computeBenchmarkMetrics(groundTruth, predictions) {
    const positives = [];
    const negatives = [];
    for (const item of groundTruth) {
        if (item.expectedCategory === null) {
            negatives.push(item);
        }
        else {
            positives.push(item);
        }
    }
    const isUnconfirmed = (item) => item.verification === "unconfirmed";
    // 場所＋分類キーで陽性正解を引けるようにする。
    const gtByKey = new Map();
    positives.forEach((item, index) => {
        if (item.expectedCategory === null) {
            return;
        }
        const key = keyOf(item.target, item.expectedCategory);
        const list = gtByKey.get(key);
        if (list === undefined) {
            gtByKey.set(key, [index]);
        }
        else {
            list.push(index);
        }
    });
    // 対応候補を収集する。深刻度2段階差以上は完全一致にも部分一致にもならない。
    const candidates = [];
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
            let rank = null;
            if (prediction.confidence === "confirmed" && diff === 0) {
                rank = RANK_MAIN;
            }
            else if (prediction.confidence === "confirmed" && diff === 1) {
                rank = RANK_CONFIRMED_PARTIAL;
            }
            else if (prediction.confidence === "candidate" && diff === 0) {
                rank = RANK_CANDIDATE_EXACT;
            }
            else if (prediction.confidence === "candidate" && diff === 1) {
                rank = RANK_CANDIDATE_PARTIAL;
            }
            if (rank !== null) {
                candidates.push({ predictionIndex, groundTruthIndex, rank });
            }
        }
    });
    // 一対一対応付け: 優先順位→予測順→正解順の決定的な貪欲割当。
    candidates.sort((a, b) => a.rank - b.rank ||
        a.predictionIndex - b.predictionIndex ||
        a.groundTruthIndex - b.groundTruthIndex);
    const assignments = [];
    const matchedPrediction = new Set();
    const matchedGroundTruth = new Set();
    for (const candidate of candidates) {
        if (matchedPrediction.has(candidate.predictionIndex) ||
            matchedGroundTruth.has(candidate.groundTruthIndex)) {
            continue;
        }
        matchedPrediction.add(candidate.predictionIndex);
        matchedGroundTruth.add(candidate.groundTruthIndex);
        assignments.push(candidate);
    }
    const assignmentByPrediction = new Map();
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
    const mainMatchedGroundTruth = new Set();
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
            }
            else {
                candidateMatchedToUnconfirmed += 1;
            }
            continue;
        }
        if (assignment.rank === RANK_MAIN) {
            tpMain += 1;
            mainMatchedGroundTruth.add(assignment.groundTruthIndex);
        }
        else if (assignment.rank === RANK_CONFIRMED_PARTIAL) {
            confirmedPartialMatches += 1;
        }
        else if (assignment.rank === RANK_CANDIDATE_EXACT) {
            candidateExactMatches += 1;
        }
        else {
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
    const fnMain = positives.filter((item, index) => !isUnconfirmed(item) && !mainMatchedGroundTruth.has(index)).length;
    const confirmedTotal = predictions.filter((prediction) => prediction.confidence === "confirmed").length;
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
        if (gtIndices !== undefined &&
            gtIndices.some((gtIndex) => matchedGroundTruth.has(gtIndex))) {
            duplicateConfirmedPredictions += 1;
        }
    });
    // 種別（分類）別集計。対象は期待分類と予測分類の和集合。
    const categories = new Set();
    for (const item of positives) {
        if (item.expectedCategory !== null) {
            categories.add(item.expectedCategory);
        }
    }
    for (const prediction of predictions) {
        categories.add(prediction.category);
    }
    const byCategory = {};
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
            if (prediction.category !== category ||
                prediction.confidence !== "confirmed") {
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
    const macroPrecision = meanOrNull(categoryValues.flatMap((entry) => entry.precision === null ? [] : [entry.precision]));
    const macroRecall = meanOrNull(categoryValues.flatMap((entry) => entry.recall === null ? [] : [entry.recall]));
    const macroF1 = meanOrNull(categoryValues.flatMap((entry) => (entry.f1 === null ? [] : [entry.f1])));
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
        }
        else {
            candidateFalsePredictions += 1;
        }
    });
    const falseAlarmItems = negatives.filter((item) => predictions.some((prediction, index) => !matchedPrediction.has(index) &&
        prediction.confidence === "confirmed" &&
        prediction.target === item.target)).length;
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
            recallIncludingConfirmedPartial: ratio(tpMain + confirmedPartialMatches, positives.length),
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
