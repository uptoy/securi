// 非公開・特殊用途 IPv4 帯域の正本（SSRF・DNS リバインディング対策の判定材料）。
// 帯域の値はこのモジュールにだけ置く（[オクテット4つ, プレフィックス長] 表記）。
// probe.mjs と web-passive.mjs は NONPUBLIC_CIDRS から node:net の BlockList を
// 組み立てて判定し、web-asset-reader.mts は isPublicIPv4 で判定する。
// シェル側には poc/deploy/m1/guest-egress.sh（iptables の REJECT 一覧）と
// poc/deploy/cloud-run/unbound-recursive.conf（do-not-query-address）が
// 同じ帯域をドット表記で複製する。一致は test/nonpublic.test.mjs が検証する。

/** 特殊用途・非公開 IPv4 帯域（[オクテット, プレフィックス長]）。 */
const NONPUBLIC_RANGES: readonly (readonly [readonly number[], number])[] = [
  [[0, 0, 0, 0], 8],
  [[10, 0, 0, 0], 8],
  [[100, 64, 0, 0], 10],
  [[127, 0, 0, 0], 8],
  [[169, 254, 0, 0], 16],
  [[172, 16, 0, 0], 12],
  [[192, 0, 0, 0], 24],
  [[192, 0, 2, 0], 24],
  [[192, 88, 99, 0], 24],
  [[192, 168, 0, 0], 16],
  [[198, 18, 0, 0], 15],
  [[198, 51, 100, 0], 24],
  [[203, 0, 113, 0], 24],
  [[224, 0, 0, 0], 3],
];

/** 帯域（ドット表記アドレス, プレフィックス長）。NONPUBLIC_RANGES から導く。 */
export const NONPUBLIC_CIDRS: readonly (readonly [string, number])[] =
  NONPUBLIC_RANGES.map(
    ([octets, prefix]): readonly [string, number] => [octets.join("."), prefix],
  );

/** `アドレス/プレフィックス` 表記（guest-egress.sh の一覧と突合する形）。 */
export const NONPUBLIC_PREFIXES: readonly string[] = NONPUBLIC_CIDRS.map(
  ([address, prefix]) => `${address}/${String(prefix)}`,
);

function parseIPv4(value: string): number | null {
  const parts = value.split(".");
  if (parts.length !== 4) {
    return null;
  }
  let result = 0;
  for (const part of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) {
      return null;
    }
    const octet = Number(part);
    if (octet > 255) {
      return null;
    }
    result = result * 256 + octet;
  }
  return result;
}

/** 数値組（基底アドレスを 32bit 整数にした形）。NONPUBLIC_CIDRS から導く。 */
export const NONPUBLIC_SUBNETS: readonly (readonly [number, number])[] =
  NONPUBLIC_CIDRS.map(([address, prefix]): readonly [number, number] => {
    const base = parseIPv4(address);
    if (base === null) {
      throw new Error(`nonpublic subnet literal is invalid: ${address}`);
    }
    return [base, prefix];
  });

/** 公開 IPv4 なら true。非公開帯域・不正な表記は false（厳格な数値解析）。 */
export function isPublicIPv4(value: string): boolean {
  const ip = parseIPv4(value);
  if (ip === null) {
    return false;
  }
  for (const [base, prefix] of NONPUBLIC_SUBNETS) {
    const shift = 32 - prefix;
    if ((ip >>> shift) === (base >>> shift)) {
      return false;
    }
  }
  return true;
}
