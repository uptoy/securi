import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { test } from "node:test";

import { fetchSameOriginAssets, MAX_ASSET_BYTES } from "../src/web-assets.mjs";
import {
  WebAssetReaderError,
  createPinnedAssetReader,
} from "../src/web-asset-reader.mjs";

const HOST = "example.com";
const ADDRESS = "8.8.8.8";
const ORIGIN = `https://${HOST}`;

function assetRequest(overrides = {}) {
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

// フェイク送信: 実ネットワークへは接続せず、options を記録して固定応答を返す。
function fakeTransport({
  statusCode = 200,
  headers = { "content-type": "application/javascript" },
  chunks = [Buffer.from("console.log(1);", "utf8")],
  complete = true,
  failWith = null,
} = {}) {
  const calls = [];
  const httpsRequest = (options, callback) => {
    calls.push(options);
    const req = new EventEmitter();
    req.end = () => {
      if (failWith !== null) {
        req.emit("error", failWith);
        return;
      }
      const response = {
        statusCode,
        headers,
        complete,
        destroyed: false,
        destroy() {
          this.destroyed = true;
        },
        async *[Symbol.asyncIterator]() {
          for (const chunk of chunks) {
            yield chunk;
          }
        },
      };
      callback(response);
    };
    return req;
  };
  return { httpsRequest, calls };
}

function makeReader(transportOptions, factoryOptions = {}) {
  const transport = fakeTransport(transportOptions);
  const reader = createPinnedAssetReader(HOST, ADDRESS, {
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
  const options = calls[0];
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
  assert.equal(options.signal.aborted, false);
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
  assert.equal(calls[0].path, "/assets/site.css?ver=42");
});

test("certificate callback verifies the pinned host name (real node:tls)", async () => {
  const { reader, calls } = makeReader();
  await reader(assetRequest());
  const check = calls[0].checkServerIdentity;
  // 一致する証明書は成功し、渡されたホスト名ではなく固定ホストで検証する。
  assert.equal(
    check("8.8.8.8", { subjectaltname: `DNS:${HOST}` }),
    undefined,
  );
  assert.equal(
    check("other.example", { subjectaltname: `DNS:${HOST}` }),
    undefined,
  );
  // 不一致・IP SAN のみの証明書は名前不一致エラーになる。
  assert.equal(
    check("8.8.8.8", { subjectaltname: "DNS:other.example" })?.code,
    "ERR_TLS_CERT_ALTNAME_INVALID",
  );
  assert.equal(
    check("8.8.8.8", { subjectaltname: `IP Address:${ADDRESS}` })?.code,
    "ERR_TLS_CERT_ALTNAME_INVALID",
  );
});

test("certificate callback delegates to the injected verifier with pinned host", async () => {
  const seen = [];
  const { reader, calls } = makeReader(undefined, {
    checkServerIdentity(hostname, certificate) {
      seen.push({ hostname, certificate });
      return undefined;
    },
  });
  await reader(assetRequest());
  const cert = { subjectaltname: `DNS:${HOST}` };
  assert.equal(calls[0].checkServerIdentity("203.0.113.9", cert), undefined);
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
  for (const request of [
    null,
    "https://example.com/app.js",
    assetRequest({ url: 42 }),
    assetRequest({ url: "" }),
    assetRequest({ origin: 443 }),
    assetRequest({ origin: "not-a-url" }),
    assetRequest({ kind: "banana" }),
    assetRequest({ timeoutMs: 0 }),
    assetRequest({ timeoutMs: 120_001 }),
    assetRequest({ timeoutMs: 1.5 }),
    assetRequest({ timeoutMs: "5000" }),
    assetRequest({ maxBytes: 0 }),
    assetRequest({ maxBytes: -1 }),
    assetRequest({ maxBytes: "512000" }),
    assetRequest({ redirect: "follow" }),
    assetRequest({ redirect: undefined }),
  ]) {
    await assert.rejects(reader(request), {
      name: "WebAssetReaderError",
      code: "asset-request-invalid",
    });
  }
  assert.equal(calls.length, 0);
});

test("redirects are not followed and non-2xx statuses fail explicitly", async () => {
  for (const statusCode of [301, 302, 307, 404, 500]) {
    const { reader, calls } = makeReader({ statusCode });
    await assert.rejects(reader(assetRequest()), (error) => {
      assert.ok(error instanceof WebAssetReaderError);
      assert.equal(error.code, "asset-http-error");
      assert.equal(error.status, statusCode);
      return true;
    });
    assert.equal(calls.length, 1, `status ${statusCode} must be sent once`);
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
  const cases = [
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
  for (const address of [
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
  ]) {
    assert.throws(() => createPinnedAssetReader(HOST, address), {
      name: "WebAssetReaderError",
      code: "asset-endpoint-not-allowed",
    });
  }
  for (const host of [
    "8.8.8.8",
    "127.0.0.1",
    "localhost",
    "example.com.",
    "-bad.example.com",
    "bad_host.example.com",
    "",
    42,
  ]) {
    assert.throws(() => createPinnedAssetReader(host, ADDRESS), {
      name: "WebAssetReaderError",
      code: "asset-endpoint-not-allowed",
    });
  }
  assert.throws(
    () => createPinnedAssetReader(HOST, ADDRESS, { httpsRequest: 42 }),
    { name: "WebAssetReaderError", code: "asset-request-invalid" },
  );
  assert.throws(
    () => createPinnedAssetReader(HOST, ADDRESS, { checkServerIdentity: "x" }),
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
  await assert.rejects(empty.reader(assetRequest()), (error) => {
    assert.ok(error instanceof WebAssetReaderError);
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
    (error) => {
      assert.ok(error instanceof WebAssetReaderError);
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
  assert.equal(emptyResult.fetched[0].ok, false);
  assert.equal(emptyResult.fetched[0].maskedText, null);
  assert.match(emptyResult.fetched[0].error, /asset-empty-body/);
  assert.equal(emptyResult.fetched[0].status, 200);

  const typelessReader = makeReader({ headers: {} }).reader;
  const typelessResult = await fetchSameOriginAssets({
    pageUrl: `${ORIGIN}/page/index.html`,
    assets: [{ url: "/assets/app.js", kind: "script" }],
    reader: typelessReader,
  });
  assert.equal(typelessResult.fetched[0].ok, false);
  assert.equal(typelessResult.fetched[0].maskedText, null);
  assert.match(typelessResult.fetched[0].error, /asset-type-mismatch/);
  assert.equal(typelessResult.fetched[0].status, 200);
});

test("factory external signal cancels the in-flight asset request", async () => {
  const controller = new AbortController();
  let capturedSignal;
  const httpsRequest = (options, _callback) => {
    capturedSignal = options.signal;
    const req = new EventEmitter();
    req.end = () => {
      options.signal.addEventListener("abort", () => req.emit("error", new Error("aborted")), { once: true });
    };
    return req;
  };
  const reader = createPinnedAssetReader(HOST, ADDRESS, { httpsRequest, signal: controller.signal });
  const pending = reader(assetRequest());
  for (let i = 0; i < 50 && !capturedSignal; i += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.ok(capturedSignal, "asset request must be issued");
  assert.equal(capturedSignal.aborted, false);
  controller.abort();
  assert.equal(capturedSignal.aborted, true);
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
  assert.throws(() => createPinnedAssetReader(HOST, ADDRESS, { signal: {} }), {
    code: "asset-request-invalid",
  });
});

test("integration: abort during first asset stops further reader calls", async () => {
  const controller = new AbortController();
  let calls = 0;
  const reader = async () => {
    calls += 1;
    controller.abort();
    return { status: 200, contentType: "application/javascript", bodyText: "console.log(1);" };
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
  assert.ok(result.fetched[0].ok);
});

test("integration: fetchSameOriginAssets drives the pinned reader", async () => {
  const bodies = new Map([
    [`${ORIGIN}/assets/app.js`, "console.log('ok');"],
    [`${ORIGIN}/assets/site.css`, "body{margin:0}"],
  ]);
  const calls = [];
  const httpsRequest = (options, callback) => {
    calls.push(options.path);
    const req = new EventEmitter();
    req.end = () => {
      const body = bodies.get(`${ORIGIN}${options.path}`);
      if (body === undefined) {
        callback({
          statusCode: 404,
          headers: {},
          complete: true,
          destroy() {},
          async *[Symbol.asyncIterator]() {
            yield Buffer.from("missing", "utf8");
          },
        });
        return;
      }
      callback({
        statusCode: 200,
        headers: {
          "content-type": options.path.endsWith(".css")
            ? "text/css"
            : "application/javascript",
        },
        complete: true,
        destroy() {},
        async *[Symbol.asyncIterator]() {
          yield Buffer.from(body, "utf8");
        },
      });
    };
    return req;
  };
  const reader = createPinnedAssetReader(HOST, ADDRESS, { httpsRequest });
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
  assert.ok(result.fetched[0].ok && result.fetched[0].attempted);
  assert.equal(result.fetched[0].maskedText, "console.log('ok');");
  assert.ok(result.fetched[1].ok);
  assert.equal(result.fetched[1].maskedText, "body{margin:0}");
  assert.equal(result.fetched[2].ok, false);
  assert.equal(result.fetched[2].maskedText, null);
  assert.match(result.fetched[2].error, /HTTP 404/);
  assert.equal(result.external.length, 1);
  assert.equal(result.external[0].url, "https://cdn.example.net/ext.js");
});
