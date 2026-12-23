import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import type { RequestOptions } from "node:https";
import type { PeerCertificate } from "node:tls";
import { test } from "node:test";

import { fetchSameOriginAssets, MAX_ASSET_BYTES } from "../src/web-assets.mjs";
import type {
  AssetReader,
  AssetReaderRequest,
  AssetReaderResult,
  AssetFetchResult,
  FetchSameOriginAssetsResult,
} from "../src/web-assets.mjs";
import {
  WebAssetReaderError,
  createPinnedAssetReader,
} from "../src/web-asset-reader.mjs";
import type { CheckServerIdentityFn } from "../src/web-asset-reader.mjs";
import { isRecord } from "../src/web-types.mjs";

const HOST = "example.com";
const ADDRESS = "8.8.8.8";
const ORIGIN = `https://${HOST}`;

// ---- 型境界の検証用ヘルパー（不正型の引数は unknown 経由で呼ぶ） ----

function callUnknown(fn: unknown, args: readonly unknown[]): unknown {
  if (typeof fn !== "function") assert.fail("call target must be a function");
  const result: unknown = Reflect.apply(fn, undefined, [...args]);
  return result;
}

function isAssetReader(value: unknown): value is AssetReader {
  return typeof value === "function";
}

function createReaderUnknown(host: unknown, address: unknown, options?: unknown): AssetReader {
  const args: unknown[] = options === undefined ? [host, address] : [host, address, options];
  const result: unknown = callUnknown(createPinnedAssetReader, args);
  if (!isAssetReader(result)) assert.fail("created reader must be a function");
  return result;
}

function isPromiseOfUnknown(value: unknown): value is Promise<unknown> {
  return value instanceof Promise;
}

function callReaderUnknown(reader: unknown, request: unknown): Promise<unknown> {
  const result: unknown = callUnknown(reader, [request]);
  if (!isPromiseOfUnknown(result)) assert.fail("reader must return a promise");
  return result;
}

type RequestCheckFn = NonNullable<RequestOptions["checkServerIdentity"]>;

function checkWith(check: RequestCheckFn, hostname: string, certificate: unknown): unknown {
  return callUnknown(check, [hostname, certificate]);
}

function tlsErrorCode(value: unknown): unknown {
  if (value === undefined) return undefined;
  if (!isRecord(value)) return undefined;
  return value["code"];
}

function firstCall(calls: readonly RequestOptions[]): RequestOptions {
  const options: RequestOptions | undefined = calls[0];
  if (options === undefined) assert.fail("asset request must be issued");
  return options;
}

function requiredCheck(options: RequestOptions): RequestCheckFn {
  const check = options.checkServerIdentity;
  if (typeof check !== "function") assert.fail("checkServerIdentity must be a function");
  return check;
}

function requiredSignal(options: RequestOptions): AbortSignal {
  const signal = options.signal;
  if (signal === undefined) assert.fail("request signal must exist");
  return signal;
}

function fetchedAt(result: FetchSameOriginAssetsResult, index: number): AssetFetchResult {
  const row: AssetFetchResult | undefined = result.fetched[index];
  if (row === undefined) assert.fail("fetched row must exist");
  return row;
}

function requireText(value: string | null): string {
  if (value === null) assert.fail("error text must exist");
  return value;
}

function assetRequest(overrides: Partial<AssetReaderRequest> = {}): AssetReaderRequest {
  return {
    url: `${ORIGIN}/assets/app.js`,
    origin: ORIGIN,
    kind: "script",
    timeoutMs: 5_000,
    maxBytes: MAX_ASSET_BYTES,
    redirect: "error",
    ...overrides,
  };
}

interface FakeTransportOptions {
  readonly statusCode?: unknown;
  readonly headers?: Record<string, unknown>;
  readonly chunks?: readonly unknown[];
  readonly complete?: boolean;
  readonly failWith?: Error | null;
}

interface FakeFactoryOptions {
  readonly checkServerIdentity?: CheckServerIdentityFn;
  readonly signal?: AbortSignal;
}

/** 検証用フェイクが返す送信リクエスト（end だけ足した EventEmitter）。 */
class FakeRequest extends EventEmitter {
  end: () => void = (): void => {};
}

/** 検証用フェイク応答。型不正ケースのため statusCode と chunk は unknown で受ける。 */
class FakeResponse {
  statusCode: unknown;
  headers: Record<string, unknown>;
  complete: boolean;
  destroyed = false;
  chunks: readonly unknown[];

  constructor(statusCode: unknown, headers: Record<string, unknown>, complete: boolean, chunks: readonly unknown[]) {
    this.statusCode = statusCode;
    this.headers = headers;
    this.complete = complete;
    this.chunks = chunks;
  }

  destroy(): void {
    this.destroyed = true;
  }

  async *[Symbol.asyncIterator](): AsyncGenerator {
    await Promise.resolve();
    yield* this.chunks;
  }
}

type FakeHttpsRequestFn = (
  options: RequestOptions,
  callback: (response: FakeResponse) => void,
) => FakeRequest;

// フェイク送信: 実ネットワークへは接続せず、options を記録して固定応答を返す。
function fakeTransport({
  statusCode = 200,
  headers = { "content-type": "application/javascript" },
  chunks = [Buffer.from("console.log(1);", "utf8")],
  complete = true,
  failWith = null,
}: FakeTransportOptions = {}): { httpsRequest: FakeHttpsRequestFn; calls: RequestOptions[] } {
  const calls: RequestOptions[] = [];
  const httpsRequest: FakeHttpsRequestFn = (options, callback) => {
    calls.push(options);
    const req = new FakeRequest();
    req.end = (): void => {
      if (failWith !== null) {
        req.emit("error", failWith);
        return;
      }
      callback(new FakeResponse(statusCode, headers, complete, chunks));
    };
    return req;
  };
  return { httpsRequest, calls };
}

function makeReader(
  transportOptions?: FakeTransportOptions,
  factoryOptions?: FakeFactoryOptions,
): { reader: AssetReader; calls: RequestOptions[] } {
  const transport = fakeTransport(transportOptions);
  const reader = createReaderUnknown(HOST, ADDRESS, {
    httpsRequest: transport.httpsRequest,
    ...factoryOptions,
  });
  return { reader, calls: transport.calls };
}

test("allowed same-origin script URL resolves with pinned HTTPS options", async () => {
  const { reader, calls } = makeReader();
  const result = await reader(assetRequest());
  assert.deepEqual(result, { status: 200, bodyText: "console.log(1);" });
  assert.equal(calls.length, 1);
  const options = firstCall(calls);
  assert.equal(options.hostname, ADDRESS);
  assert.equal(options.servername, HOST);
  assert.equal(options.port, 443);
  assert.equal(options.family, 4);
  assert.equal(options.agent, false);
  assert.equal(options.rejectUnauthorized, true);
  assert.equal(typeof options.checkServerIdentity, "function");
  assert.equal(options.method, "GET");
  assert.equal(options.path, "/assets/app.js");
  assert.deepEqual(options.headers, {
    host: HOST,
    connection: "close",
    "accept-encoding": "identity",
  });
  assert.equal(options.maxHeaderSize, 16_384);
  assert.ok(options.signal instanceof AbortSignal);
  assert.equal(requiredSignal(options).aborted, false);
});

test("stylesheet URL with query keeps path and query, CSS body resolves", async () => {
  const { reader, calls } = makeReader({
    headers: { "content-type": "text/css; charset=utf-8" },
    chunks: [Buffer.from("body{color:red}", "utf8")],
  });
  const result = await reader(
    assetRequest({
      url: `${ORIGIN}/assets/site.css?ver=42`,
      kind: "stylesheet",
    }),
  );
  assert.deepEqual(result, { status: 200, bodyText: "body{color:red}" });
  assert.equal(firstCall(calls).path, "/assets/site.css?ver=42");
});

test("certificate callback verifies the pinned host name (real node:tls)", async () => {
  const { reader, calls } = makeReader();
  await reader(assetRequest());
  const check = requiredCheck(firstCall(calls));
  // 一致する証明書は成功し、渡されたホスト名ではなく固定ホストで検証する。
  assert.equal(
    checkWith(check, "8.8.8.8", { subjectaltname: `DNS:${HOST}` }),
    undefined,
  );
  assert.equal(
    checkWith(check, "other.example", { subjectaltname: `DNS:${HOST}` }),
    undefined,
  );
  // 不一致・IP SAN のみの証明書は名前不一致エラーになる。
  assert.equal(
    tlsErrorCode(checkWith(check, "8.8.8.8", { subjectaltname: "DNS:other.example" })),
    "ERR_TLS_CERT_ALTNAME_INVALID",
  );
  assert.equal(
    tlsErrorCode(checkWith(check, "8.8.8.8", { subjectaltname: `IP Address:${ADDRESS}` })),
    "ERR_TLS_CERT_ALTNAME_INVALID",
  );
});

test("certificate callback delegates to the injected verifier with pinned host", async () => {
  const seen: { hostname: string; certificate: PeerCertificate }[] = [];
  const { reader, calls } = makeReader(undefined, {
    checkServerIdentity(hostname, certificate) {
      seen.push({ hostname, certificate });
      return undefined;
    },
  });
  await reader(assetRequest());
  const cert = { subjectaltname: `DNS:${HOST}` };
  assert.equal(checkWith(requiredCheck(firstCall(calls)), "203.0.113.9", cert), undefined);
  assert.deepEqual(seen, [{ hostname: HOST, certificate: cert }]);
});

test("cross-origin and non-canonical URLs are rejected without sending", async () => {
  const { reader, calls } = makeReader();
  for (const request of [
    assetRequest({ url: "https://cdn.example.net/app.js" }),
    assetRequest({ url: `${ORIGIN}/app.js`, origin: "https://other.example" }),
    assetRequest({ url: `http://${HOST}/app.js` }),
    assetRequest({ url: `https://user:secret@${HOST}/app.js` }),
    assetRequest({ url: `${ORIGIN}/app.js#fragment` }),
    assetRequest({ url: `https://${HOST.toUpperCase()}/app.js` }),
    assetRequest({ url: `https://${HOST}:443/app.js` }),
  ]) {
    await assert.rejects(reader(request), {
      name: "WebAssetReaderError",
      code: "asset-url-not-allowed",
    });
  }
  assert.equal(calls.length, 0);
});

test("invalid request shapes and types are rejected without sending", async () => {
  const { reader, calls } = makeReader();
  const invalidRequests: readonly unknown[] = [
    null,
    "https://example.com/app.js",
    { ...assetRequest(), url: 42 },
    { ...assetRequest(), url: "" },
    { ...assetRequest(), origin: 443 },
    { ...assetRequest(), origin: "not-a-url" },
    { ...assetRequest(), kind: "banana" },
    { ...assetRequest(), timeoutMs: 0 },
    { ...assetRequest(), timeoutMs: 120_001 },
    { ...assetRequest(), timeoutMs: 1.5 },
    { ...assetRequest(), timeoutMs: "5000" },
    { ...assetRequest(), maxBytes: 0 },
    { ...assetRequest(), maxBytes: -1 },
    { ...assetRequest(), maxBytes: "512000" },
    { ...assetRequest(), redirect: "follow" },
    { ...assetRequest(), redirect: undefined },
  ];
  for (const request of invalidRequests) {
    await assert.rejects(callReaderUnknown(reader, request), {
      name: "WebAssetReaderError",
      code: "asset-request-invalid",
    });
  }
  assert.equal(calls.length, 0);
});

test("redirects are not followed and non-2xx statuses fail explicitly", async () => {
  for (const statusCode of [301, 302, 307, 404, 500]) {
    const { reader, calls } = makeReader({ statusCode });
    await assert.rejects(reader(assetRequest()), (error: unknown): boolean => {
      if (!(error instanceof WebAssetReaderError)) assert.fail("expected WebAssetReaderError");
      assert.equal(error.code, "asset-http-error");
      assert.equal(error.status, statusCode);
      return true;
    });
    assert.equal(calls.length, 1, `status ${String(statusCode)} must be sent once`);
  }
});

test("size limit: declared content-length over limit fails explicitly", async () => {
  const { reader, calls } = makeReader({
    headers: {
      "content-type": "application/javascript",
      "content-length": String(MAX_ASSET_BYTES + 1),
    },
  });
  await assert.rejects(reader(assetRequest()), {
    name: "WebAssetReaderError",
    code: "asset-too-large",
  });
  assert.equal(calls.length, 1);
});

test("size limit: streamed bytes over limit fail, exact limit succeeds", async () => {
  const over = makeReader({
    chunks: [Buffer.alloc(6, 0x61), Buffer.alloc(6, 0x62)],
  });
  await assert.rejects(over.reader(assetRequest({ maxBytes: 10 })), {
    name: "WebAssetReaderError",
    code: "asset-too-large",
  });

  const exact = makeReader({
    chunks: [Buffer.alloc(6, 0x61), Buffer.alloc(4, 0x62)],
  });
  const result = await exact.reader(assetRequest({ maxBytes: 10 }));
  assert.equal(result.status, 200);
  assert.equal(Buffer.byteLength(result.bodyText, "utf8"), 10);
});

test("type mismatches fail explicitly instead of succeeding silently", async () => {
  const cases: readonly FakeTransportOptions[] = [
    // script なのに CSS の Content-Type
    { headers: { "content-type": "text/css" } },
    // gzip 圧縮は identity 要求に反する
    { headers: { "content-type": "application/javascript", "content-encoding": "gzip" } },
    // charset が utf-8 以外
    { headers: { "content-type": "application/javascript; charset=shift_jis" } },
    // Content-Length の型不正
    { headers: { "content-type": "application/javascript", "content-length": "many" } },
    // statusCode の型不正
    { statusCode: "200" },
    // 本文が文字列チャンク (Uint8Array でない)
    { chunks: ["console.log(1);"] },
    // 不正な UTF-8 バイト列
    {
      chunks: [Buffer.from([0xff, 0xfe, 0x41])],
    },
  ];
  for (const transportOptions of cases) {
    const { reader } = makeReader(transportOptions);
    await assert.rejects(reader(assetRequest()), {
      name: "WebAssetReaderError",
      code: "asset-type-mismatch",
    });
  }
  // stylesheet なのに JS の Content-Type
  const cssReader = makeReader({
    headers: { "content-type": "application/javascript" },
  });
  await assert.rejects(
    cssReader.reader(assetRequest({ kind: "stylesheet" })),
    { name: "WebAssetReaderError", code: "asset-type-mismatch" },
  );
});

test("factory rejects non-public pinned addresses and invalid hosts", () => {
  const badAddresses: readonly unknown[] = [
    "127.0.0.1",
    "10.0.0.8",
    "169.254.169.254",
    "172.16.0.1",
    "192.168.1.1",
    "0.0.0.0",
    "198.18.0.1",
    "999.1.1.1",
    "8.8.8",
    "not-an-ip",
    42,
    null,
  ];
  for (const address of badAddresses) {
    assert.throws(() => createReaderUnknown(HOST, address), {
      name: "WebAssetReaderError",
      code: "asset-endpoint-not-allowed",
    });
  }
  const badHosts: readonly unknown[] = [
    "8.8.8.8",
    "127.0.0.1",
    "localhost",
    "example.com.",
    "-bad.example.com",
    "bad_host.example.com",
    "",
    42,
  ];
  for (const host of badHosts) {
    assert.throws(() => createReaderUnknown(host, ADDRESS), {
      name: "WebAssetReaderError",
      code: "asset-endpoint-not-allowed",
    });
  }
  assert.throws(
    () => createReaderUnknown(HOST, ADDRESS, { httpsRequest: 42 }),
    { name: "WebAssetReaderError", code: "asset-request-invalid" },
  );
  assert.throws(
    () => createReaderUnknown(HOST, ADDRESS, { checkServerIdentity: "x" }),
    { name: "WebAssetReaderError", code: "asset-request-invalid" },
  );
});

test("transport errors and incomplete responses fail explicitly", async () => {
  const failing = makeReader({ failWith: new Error("ECONNRESET") });
  await assert.rejects(failing.reader(assetRequest()), {
    name: "WebAssetReaderError",
    code: "asset-request-failed",
  });

  const incomplete = makeReader({ complete: false });
  await assert.rejects(incomplete.reader(assetRequest()), {
    name: "WebAssetReaderError",
    code: "asset-request-failed",
  });
});

test("empty 200 body fails explicitly; multi-byte text split across chunks resolves", async () => {
  const empty = makeReader({ chunks: [] });
  await assert.rejects(empty.reader(assetRequest()), (error: unknown): boolean => {
    if (!(error instanceof WebAssetReaderError)) assert.fail("expected WebAssetReaderError");
    assert.equal(error.code, "asset-empty-body");
    assert.equal(error.status, 200);
    return true;
  });

  const text = "/* あいうえお */";
  const bytes = Buffer.from(text, "utf8");
  const split = makeReader({
    chunks: [bytes.subarray(0, 4), bytes.subarray(4, 9), bytes.subarray(9)],
  });
  const result = await split.reader(assetRequest());
  assert.equal(result.bodyText, text);
});

test("missing or blank content-type and 204 empty body fail explicitly (R2)", async () => {
  for (const headers of [{}, { "content-type": "" }, { "content-type": "  " }]) {
    const { reader } = makeReader({ headers });
    await assert.rejects(reader(assetRequest()), {
      name: "WebAssetReaderError",
      code: "asset-type-mismatch",
    });
  }
  // HTML interstitial served for a script asset is a type mismatch.
  const html = makeReader({
    headers: { "content-type": "text/html; charset=utf-8" },
    chunks: [Buffer.from("<html>interstitial</html>", "utf8")],
  });
  await assert.rejects(html.reader(assetRequest()), {
    name: "WebAssetReaderError",
    code: "asset-type-mismatch",
  });
  const noContent = makeReader({
    headers: { "content-type": "text/css" },
    statusCode: 204,
    chunks: [],
  });
  await assert.rejects(
    noContent.reader(assetRequest({ kind: "stylesheet" })),
    (error: unknown): boolean => {
      if (!(error instanceof WebAssetReaderError)) assert.fail("expected WebAssetReaderError");
      assert.equal(error.code, "asset-empty-body");
      assert.equal(error.status, 204);
      return true;
    },
  );
});

test("integration: empty or typeless 200 via pinned reader is a failed fetch row, never clean", async () => {
  const emptyReader = makeReader({ chunks: [] }).reader;
  const emptyResult = await fetchSameOriginAssets({
    pageUrl: `${ORIGIN}/page/index.html`,
    assets: [{ url: "/assets/app.js", kind: "script" }],
    reader: emptyReader,
  });
  const emptyRow = fetchedAt(emptyResult, 0);
  assert.equal(emptyRow.ok, false);
  assert.equal(emptyRow.maskedText, null);
  assert.match(requireText(emptyRow.error), /asset-empty-body/);
  assert.equal(emptyRow.status, 200);

  const typelessReader = makeReader({ headers: {} }).reader;
  const typelessResult = await fetchSameOriginAssets({
    pageUrl: `${ORIGIN}/page/index.html`,
    assets: [{ url: "/assets/app.js", kind: "script" }],
    reader: typelessReader,
  });
  const typelessRow = fetchedAt(typelessResult, 0);
  assert.equal(typelessRow.ok, false);
  assert.equal(typelessRow.maskedText, null);
  assert.match(requireText(typelessRow.error), /asset-type-mismatch/);
  assert.equal(typelessRow.status, 200);
});

test("factory external signal cancels the in-flight asset request", async () => {
  const controller = new AbortController();
  const captured: { signal: AbortSignal | undefined } = { signal: undefined };
  const httpsRequest = (options: RequestOptions, _callback: (response: FakeResponse) => void): FakeRequest => {
    captured.signal = options.signal;
    const req = new FakeRequest();
    req.end = (): void => {
      const sig = options.signal;
      if (sig !== undefined) {
        sig.addEventListener("abort", (): void => { req.emit("error", new Error("aborted")); }, { once: true });
      }
    };
    return req;
  };
  const reader = createReaderUnknown(HOST, ADDRESS, { httpsRequest, signal: controller.signal });
  const pending = reader(assetRequest());
  for (let i = 0; i < 50 && captured.signal === undefined; i += 1) {
    await new Promise<void>((resolve) => { setImmediate((): void => { resolve(); }); });
  }
  assert.ok(captured.signal, "asset request must be issued");
  assert.equal(captured.signal.aborted, false);
  controller.abort();
  assert.equal(captured.signal.aborted, true);
  await assert.rejects(pending, { code: "asset-request-failed" });
});

test("factory with pre-aborted external signal sends nothing", async () => {
  const controller = new AbortController();
  controller.abort();
  const { reader, calls } = makeReader(undefined, { signal: controller.signal });
  await assert.rejects(reader(assetRequest()), { code: "asset-request-failed" });
  assert.equal(calls.length, 0);
});

test("factory rejects a malformed signal option", () => {
  assert.throws(() => createReaderUnknown(HOST, ADDRESS, { signal: {} }), {
    code: "asset-request-invalid",
  });
});

test("integration: abort during first asset stops further reader calls", async () => {
  const controller = new AbortController();
  let calls = 0;
  const reader: AssetReader = (): Promise<AssetReaderResult> => {
    calls += 1;
    controller.abort();
    return Promise.resolve({ status: 200, contentType: "application/javascript", bodyText: "console.log(1);" });
  };
  const result = await fetchSameOriginAssets({
    pageUrl: `${ORIGIN}/page/index.html`,
    assets: [
      { url: "/assets/a.js", kind: "script" },
      { url: "/assets/b.js", kind: "script" },
      { url: "/assets/c.js", kind: "script" },
    ],
    reader,
    signal: controller.signal,
  });
  assert.equal(calls, 1);
  assert.equal(result.fetched.length, 1);
  assert.ok(fetchedAt(result, 0).ok);
});

test("integration: fetchSameOriginAssets drives the pinned reader", async () => {
  const bodies = new Map([
    [`${ORIGIN}/assets/app.js`, "console.log('ok');"],
    [`${ORIGIN}/assets/site.css`, "body{margin:0}"],
  ]);
  const calls: (string | null | undefined)[] = [];
  const httpsRequest = (options: RequestOptions, callback: (response: FakeResponse) => void): FakeRequest => {
    calls.push(options.path);
    const req = new FakeRequest();
    req.end = (): void => {
      const path: string = options.path ?? "";
      const body = bodies.get(`${ORIGIN}${path}`);
      if (body === undefined) {
        callback(new FakeResponse(404, {}, true, [Buffer.from("missing", "utf8")]));
        return;
      }
      callback(new FakeResponse(200, {
        "content-type": path.endsWith(".css")
          ? "text/css"
          : "application/javascript",
      }, true, [Buffer.from(body, "utf8")]));
    };
    return req;
  };
  const reader = createReaderUnknown(HOST, ADDRESS, { httpsRequest });
  const result = await fetchSameOriginAssets({
    pageUrl: `${ORIGIN}/page/index.html`,
    assets: [
      { url: "/assets/app.js", kind: "script" },
      { url: "/assets/site.css", kind: "stylesheet" },
      { url: "/assets/missing.js", kind: "script" },
      { url: "https://cdn.example.net/ext.js", kind: "script" },
    ],
    reader,
  });
  assert.equal(calls.length, 3);
  assert.equal(result.fetched.length, 3);
  const firstRow = fetchedAt(result, 0);
  const secondRow = fetchedAt(result, 1);
  const thirdRow = fetchedAt(result, 2);
  assert.ok(firstRow.ok && firstRow.attempted);
  assert.equal(firstRow.maskedText, "console.log('ok');");
  assert.ok(secondRow.ok);
  assert.equal(secondRow.maskedText, "body{margin:0}");
  assert.equal(thirdRow.ok, false);
  assert.equal(thirdRow.maskedText, null);
  assert.match(requireText(thirdRow.error), /HTTP 404/);
  assert.equal(result.external.length, 1);
  const externalRow = result.external[0];
  if (externalRow === undefined) assert.fail("external row must exist");
  assert.equal(externalRow.url, "https://cdn.example.net/ext.js");
});
