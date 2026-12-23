// 防御用プリロード。TCP の全 listen 形式をループバックへ制限する。
'use strict';

import { Server } from 'node:net';
import { isAbsolute } from 'node:path';

const originalListen: unknown = Object.getOwnPropertyDescriptor(Server.prototype, 'listen')?.value;
const LOOPBACK = '127.0.0.1';
const safeHosts = new Set([LOOPBACK, '::1']);

function restrictHost(host: unknown): string {
  if (host == null || host === '' || host === 'localhost') return LOOPBACK;
  if (typeof host !== 'string' || !safeHosts.has(host)) throw new Error('検証環境はループバックの TCP 待ち受けだけ許可します。');
  return host;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function callOriginalListen(thisArg: Server, args: unknown[]): Server {
  if (typeof originalListen !== 'function') throw new Error('元の listen を取得できませんでした。');
  const result: unknown = Reflect.apply(originalListen, thisArg, args);
  if (result instanceof Server) return result;
  // Genuine listen returns the receiver; a wrapped listen returning otherwise keeps callers on the same server.
  return thisArg;
}

function loopbackOnlyListen(this: Server, ...args: unknown[]): Server {
  const first: unknown = args[0];
  if (typeof first === 'number' || (typeof first === 'string' && /^\d+$/.test(first))) {
    const hasHost = typeof args[1] === 'string';
    const host = restrictHost(hasHost ? args[1] : undefined);
    return callOriginalListen(this, [first, host, ...args.slice(hasHost ? 2 : 1)]);
  }
  if (isRecord(first) && first['port'] !== undefined && first['path'] === undefined
      && first['fd'] === undefined && first['handle'] === undefined) {
    return callOriginalListen(this, [{ ...first, host: restrictHost(first['host']) }, ...args.slice(1)]);
  }
  // Unix domain paths are local. Inherited descriptors and unrecognized handles are not verifiable here.
  if (typeof first === 'string' && isAbsolute(first)) return callOriginalListen(this, args);
  if (isRecord(first) && typeof first['path'] === 'string' && isAbsolute(first['path'])
      && first['fd'] === undefined && first['handle'] === undefined && first['port'] === undefined) {
    return callOriginalListen(this, args);
  }
  throw new Error('検証環境で許可されていない待ち受け形式です。');
}

Server.prototype.listen = loopbackOnlyListen;
