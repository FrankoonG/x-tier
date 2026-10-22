/* Pure address helpers for the network drafts. Mirrors Go netip rules closely
 * enough to name the exact problem before the daemon refuses it. */
// The framework's pure parsers, imported from source so the Node test runner can load them.
import { parseIPv4Bytes, parseIPv6 } from '../../../../ui-framework/src/network/AddressInput/address.ts';

export const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
export const NODE_ID_PATTERN = /^xtier-v2-ed25519-[a-z2-7]{52}$/;
/** A realm ID: `realm-` and 16 random bytes as unpadded lowercase base32. */
export const REALM_ID_PATTERN = /^realm-[a-z2-7]{26}$/;

export function idProblem(value: string, what = 'ID'): string | null {
  return ID_PATTERN.test(value)
    ? null
    : `The ${what} must start with a letter or digit and use letters, digits, ".", "_" or "-" (64 at most).`;
}

/** IPv4 text → 32-bit unsigned integer, or null. Leading zeros are refused. */
export function ipv4ToInt(value: string): number | null {
  const bytes = parseIPv4Bytes(value.trim());
  if (!bytes) return null;
  return ((bytes[0]! << 24) >>> 0) + (bytes[1]! << 16) + (bytes[2]! << 8) + bytes[3]!;
}

export function intToIPv4(value: number): string {
  return [24, 16, 8, 0].map((shift) => (value >>> shift) & 255).join('.');
}

export function isPrivate4(value: number): boolean {
  const a = value >>> 24;
  const b = (value >>> 16) & 255;
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

export function isUsableUnicast4(value: number): boolean {
  const a = value >>> 24;
  return value !== 0 && a !== 127 && !(a >= 224 && a <= 239) && value !== 0xffffffff;
}

export interface Prefix4 { address: number; bits: number; network: number; broadcast: number }

export function parsePrefix4(value: string): Prefix4 | null {
  const [host, bitsText, ...rest] = value.trim().split('/');
  if (rest.length || host === undefined || bitsText === undefined || !/^\d{1,2}$/.test(bitsText)) return null;
  const address = ipv4ToInt(host);
  const bits = Number(bitsText);
  if (address === null || bits > 32) return null;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  const network = (address & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  return { address, bits, network, broadcast };
}

export type Family = 4 | 6;

/** Canonical `IP:port` / `[IPv6]:port`, or null. Hostnames are refused. */
export function canonicalAddrPort(value: string): { text: string; host: string; port: number; family: Family } | null {
  const input = value.trim();
  let host: string;
  let port: string;
  if (input.startsWith('[')) {
    const close = input.indexOf(']');
    if (close < 0 || input[close + 1] !== ':') return null;
    host = input.slice(1, close);
    port = input.slice(close + 2);
  } else {
    const at = input.lastIndexOf(':');
    if (at < 0 || input.indexOf(':') !== at) return null;
    host = input.slice(0, at);
    port = input.slice(at + 1);
  }
  if (!/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535) return null;
  const v4 = ipv4ToInt(host);
  if (v4 !== null) return { text: `${intToIPv4(v4)}:${Number(port)}`, host: intToIPv4(v4), port: Number(port), family: 4 };
  const v6 = parseIPv6(host, { allowZone: false });
  if (v6.ok && !v6.normalized.startsWith('::ffff:')) {
    return { text: `[${v6.normalized}]:${Number(port)}`, host: v6.normalized, port: Number(port), family: 6 };
  }
  return null;
}

/** A port typed into a text field, or null when it is not 1–65535. */
export function portNumber(value: string): number | null {
  const text = value.trim();
  if (!/^\d{1,5}$/.test(text)) return null;
  const port = Number(text);
  return port >= 1 && port <= 65535 ? port : null;
}

/** A canonical CIDR with no host bits (IPv4 or IPv6), or null. */
export function canonicalCIDR(value: string): { text: string; family: Family; prefix4?: Prefix4 } | null {
  const input = value.trim();
  const slash = input.indexOf('/');
  if (slash < 0) return null;
  const host = input.slice(0, slash);
  const bitsText = input.slice(slash + 1);
  if (!/^\d{1,3}$/.test(bitsText)) return null;
  const prefix4 = parsePrefix4(input);
  if (prefix4) {
    if (prefix4.address !== prefix4.network) return null;
    return { text: `${intToIPv4(prefix4.network)}/${prefix4.bits}`, family: 4, prefix4 };
  }
  const v6 = parseIPv6(host, { allowZone: false });
  const bits = Number(bitsText);
  if (!v6.ok || bits > 128 || v6.normalized.startsWith('::ffff:')) return null;
  // Host bits must be zero: check the trailing (128 - bits) bits of the address.
  const bytes = v6.bytes as number[] | undefined;
  if (bytes) {
    for (let bit = bits; bit < 128; bit += 1) {
      if ((bytes[bit >> 3]! >> (7 - (bit & 7))) & 1) return null;
    }
  }
  return { text: `${v6.normalized}/${bits}`, family: 6 };
}
