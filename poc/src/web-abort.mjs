// 外部中断（AbortSignal）と局所タイムアウトを合成し、区別できる形で伝える補助。
// a13 設計レビュー C1・C2 への対応: 工程境界での既中断確認（throwIfAborted）、
// 中断理由を保持する信号合成（combineSignals）、
// 「外部中断」と「タイムアウト」を timedOut() と理由（AbortError／TimeoutError）で区別する withTimeoutSignal。
const MAX_TIMEOUT_MS = 2147483647;
// 中断理由が未設定の信号でも、呼び出し側が理由の名前で判別できるようにする。
function defaultAbortReason() {
    return new DOMException("This operation was aborted", "AbortError");
}
function timeoutReason() {
    // AbortSignal.timeout の理由と同じ名前・文面にする（区別は名前で行える）。
    return new DOMException("The operation was aborted due to timeout", "TimeoutError");
}
// AbortSignal と同じ受け口（aborted・addEventListener・removeEventListener）を持つかを検査する。
function assertSignalLike(value, name) {
    if (value === null || typeof value !== "object") {
        throw new TypeError(`${name} は AbortSignal を指定してください`);
    }
    if (!("aborted" in value) || typeof value.aborted !== "boolean") {
        throw new TypeError(`${name} は AbortSignal を指定してください`);
    }
    if (!("addEventListener" in value) || typeof value.addEventListener !== "function") {
        throw new TypeError(`${name} は AbortSignal を指定してください`);
    }
    if (!("removeEventListener" in value) || typeof value.removeEventListener !== "function") {
        throw new TypeError(`${name} は AbortSignal を指定してください`);
    }
}
// 信号が中断されていれば理由をそのまま投げる。中断されていなければ（含、信号が無い場合）何もしない。
// 工程境界での確認用（a13 C1: 中断しても次の工程へ進まないための受け口）。
export function throwIfAborted(signal) {
    if (signal?.aborted !== true)
        return;
    if (typeof signal.throwIfAborted === "function")
        signal.throwIfAborted();
    throw signal.reason ?? defaultAbortReason();
}
// 外部中断による失敗かを理由の名前で判定する。タイムアウト（TimeoutError）は含めない。
export function isAbortError(error) {
    if (error === null || (typeof error !== "object" && typeof error !== "function"))
        return false;
    if ("name" in error && error.name === "AbortError")
        return true;
    return "code" in error && error.code === 20;
}
// 複数の信号のうちどれかが中断したら中断する信号を返す。最初に中断した信号の理由を保持する。
// null・undefined の要素は「信号なし」として無視する（任意の信号をそのまま並べられるように）。
// AbortSignal.any が使える環境ではそちらに委ね、無い環境では手動で合成する（a13 C1）。
export function combineSignals(signals) {
    if (!Array.isArray(signals)) {
        throw new TypeError("signals は配列で指定してください");
    }
    const list = signals.filter((signal) => signal != null);
    for (const signal of list)
        assertSignalLike(signal, "signals の要素");
    // Node 22 の AbortSignal.any は信号様オブジェクトを例外なしで受け取り、決して中断しない信号を返す。
    // そのため、全要素が本物の AbortSignal のときだけ使い、それ以外は手動合成にする（L8）。
    if (typeof AbortSignal.any === "function" && list.every((signal) => signal instanceof AbortSignal)) {
        try {
            return AbortSignal.any(list);
        }
        catch {
            // 検証を通った信号様オブジェクトでも AbortSignal.any の
            // ブランド検査で弾かれることがある。手動合成に落とす（L8）。
        }
    }
    const controller = new AbortController();
    // 既に中断している信号があれば、リスナーを付ける前に合成を確定する。
    for (const source of list) {
        if (source.aborted) {
            controller.abort(source.reason);
            return controller.signal;
        }
    }
    // 確定時の後片付け: 合成信号が中断したら、どの信号が先に来ても全ソースのリスナーを外す。
    // AbortSignal に「確定」の通知は abort しか無いため、どの信号も中断しない合成では
    // リスナーはソースが中断するまで保持される（保持は中断まで、というのがこの合成の契約）。
    const pairs = [];
    let settled = false;
    const detachAll = () => {
        if (settled)
            return;
        settled = true;
        for (const [source, handler] of pairs) {
            try {
                source.removeEventListener("abort", handler);
            }
            catch {
                // 片付けに失敗しても他の信号の解除と合成の中断は続ける。
            }
        }
    };
    controller.signal.addEventListener("abort", detachAll, { once: true });
    for (const source of list) {
        const handler = () => {
            detachAll();
            controller.abort(source.reason);
        };
        pairs.push([source, handler]);
    }
    // 登録後の再確認は、登録という副作用の後に現在の状態を問い直す。
    const readAborted = (candidate) => candidate.aborted;
    try {
        for (const [source, handler] of pairs) {
            // 登録の途中で別の信号が中断し合成が確定済みなら、それ以上リスナーを付けない。
            if (controller.signal.aborted)
                break;
            if (source.aborted) {
                handler();
                break;
            }
            source.addEventListener("abort", handler, { once: true });
            // 登録中にソース自身が中断し、ハンドラの保存前に中断が通知されると
            // ハンドラへ届かない場合がある。登録後に再確認し、中断していれば
            // ハンドラ経路で合成を確定する（AK98 P2e）。
            if (readAborted(source)) {
                handler();
                break;
            }
        }
    }
    catch (error) {
        detachAll();
        throw error;
    }
    // 登録中に確定した場合は、付けたリスナーを取り残さない。
    if (controller.signal.aborted)
        detachAll();
    return controller.signal;
}
// 外部信号とタイムアウト（ms ミリ秒）を合成した信号を返す。
// 外部中断が先に来ればその理由を保持し timedOut() は false、タイムアウトが先に来れば
// TimeoutError の理由で中断し timedOut() は true になる（a13 C1・C2 の区別）。
// ms が Infinity のときはタイムアウトを張らない。clear() はタイマーと外部リスナーを解除する（冪等）。
// clear() の後は外部中断も波及しなくなるため、使い終わった合成信号は必ず clear() すること。
export function withTimeoutSignal(signal, ms) {
    if (signal != null)
        assertSignalLike(signal, "signal");
    const externalSignal = signal ?? null;
    if (typeof ms !== "number" || Number.isNaN(ms) || ms < 0) {
        throw new TypeError("ms は 0 以上の数で指定してください");
    }
    const controller = new AbortController();
    let timedOutFlag = false;
    let timer = null;
    let cleared = false;
    function onExternalAbort() {
        detach();
        if (externalSignal !== null)
            controller.abort(externalSignal.reason);
    }
    const detach = () => {
        if (timer !== null) {
            clearTimeout(timer);
            timer = null;
        }
        externalSignal?.removeEventListener("abort", onExternalAbort);
    };
    const clear = () => {
        if (cleared)
            return;
        cleared = true;
        detach();
    };
    const timedOut = () => timedOutFlag;
    if (externalSignal?.aborted === true) {
        controller.abort(externalSignal.reason);
        return { signal: controller.signal, clear, timedOut };
    }
    if (externalSignal !== null)
        externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    if (Number.isFinite(ms)) {
        const deadline = Date.now() + ms;
        const schedule = () => {
            const remaining = deadline - Date.now();
            if (remaining <= 0) {
                timer = null;
                if (cleared || controller.signal.aborted)
                    return;
                timedOutFlag = true;
                externalSignal?.removeEventListener("abort", onExternalAbort);
                controller.abort(timeoutReason());
                return;
            }
            // setTimeout の上限を超える ms でも、将来の時刻を上限ごとに再評価して正しく発火させる。
            timer = setTimeout(schedule, Math.min(remaining, MAX_TIMEOUT_MS));
        };
        // 初回もタイマーで発火させる（ms が 0 でも構築中には中断せず、AbortSignal.timeout と同じく非同期に倒す）。
        timer = setTimeout(schedule, Math.min(ms, MAX_TIMEOUT_MS));
    }
    return { signal: controller.signal, clear, timedOut };
}
