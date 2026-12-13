// 防御用プリロード。TCP の全 listen 形式をループバックへ制限する。
'use strict';

const net = require('node:net');
const path = require('node:path');
const originalListen = net.Server.prototype.listen;
const LOOPBACK = '127.0.0.1';
const safeHosts = new Set([LOOPBACK, '::1']);

function restrictHost(host) {
  if (host == null || host === '' || host === 'localhost') return LOOPBACK;
  if (!safeHosts.has(host)) throw new Error('検証環境はループバックの TCP 待ち受けだけ許可します。');
  return host;
}

net.Server.prototype.listen = function loopbackOnlyListen(...args) {
  const first = args[0];
  if (typeof first === 'number' || (typeof first === 'string' && /^\d+$/.test(first))) {
    const hasHost = typeof args[1] === 'string';
    const host = restrictHost(hasHost ? args[1] : undefined);
    return originalListen.call(this, first, host, ...args.slice(hasHost ? 2 : 1));
  }
  if (first && typeof first === 'object' && first.port !== undefined && first.path === undefined
      && first.fd === undefined && first.handle === undefined) {
    return originalListen.call(this, { ...first, host: restrictHost(first.host) }, ...args.slice(1));
  }
  // Unix domain paths are local. Inherited descriptors and unrecognized handles are not verifiable here.
  if (typeof first === 'string' && path.isAbsolute(first)) return originalListen.apply(this, args);
  if (first && typeof first === 'object' && typeof first.path === 'string' && path.isAbsolute(first.path)
      && first.fd === undefined && first.handle === undefined && first.port === undefined) {
    return originalListen.apply(this, args);
  }
  throw new Error('検証環境で許可されていない待ち受け形式です。');
};
