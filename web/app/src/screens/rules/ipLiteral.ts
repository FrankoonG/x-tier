/*
 * IP, CIDR and host-name syntax as the daemon's Go parsers accept it
 * (net/netip, configstore.DNSHostName). Pure, no React, unit-tested.
 * These are editor hints; the daemon's dry run stays the authority.
 */

export interface ParsedIP {
  family: 4 | 6;
  bytes: number[];
  zone: string;
  /** The form Go's netip.Addr.String() prints. */
  canonical: string;
}

function parseIPv4Bytes(text: string): number[] | null {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part) || (part.length > 1 && part.startsWith('0'))) return null;
    const value = Number(part);
    if (value > 255) return null;
    out.push(value);
  }
  return out;
}

function parseIPv6Bytes(text: string): number[] | null {
  if (!text.includes(':')) return null;
  let head = text;
  let tail: number[] | null = null;
  // An embedded IPv4 tail occupies the last two groups: parse it, then stand
  // two zero groups in for it so the group arithmetic below stays uniform.
  const lastColon = head.lastIndexOf(':');
  if (head.slice(lastColon + 1).includes('.')) {
    tail = parseIPv4Bytes(head.slice(lastColon + 1));
    if (!tail) return null;
    head = `${head.slice(0, lastColon + 1)}0:0`;
  }
  const groupsWanted = 8;
  const halves = head.split('::');
  if (halves.length > 2) return null;
  const parseGroups = (part: string): number[] | null => {
    if (part === '') return [];
    const groups = part.split(':');
    const out: number[] = [];
    for (const group of groups) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
      out.push(parseInt(group, 16));
    }
    return out;
  };
  let groups: number[];
  if (halves.length === 2) {
    const left = parseGroups(halves[0]!);
    const right = parseGroups(halves[1]!);
    if (!left || !right) return null;
    const missing = groupsWanted - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...Array<number>(missing).fill(0), ...right];
  } else {
    const all = parseGroups(head);
    if (!all || all.length !== groupsWanted) return null;
    groups = all;
  }
  const bytes: number[] = [];
  for (const group of groups) bytes.push(group >> 8, group & 0xff);
  if (tail) bytes.splice(12, 4, ...tail);
  return bytes;
}

function formatIPv6(bytes: number[]): string {
  const groups: number[] = [];
  for (let i = 0; i < 16; i += 2) groups.push((bytes[i]! << 8) | bytes[i + 1]!);
  // RFC 5952: compress the longest run of two or more zero groups, the first on a tie.
  let bestStart = -1;
  let bestLength = 1;
  for (let i = 0; i < 8;) {
    if (groups[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLength) { bestStart = i; bestLength = j - i; }
    i = j;
  }
  const hex = (from: number, to: number) => groups.slice(from, to).map((group) => group.toString(16)).join(':');
  if (bestStart < 0) return hex(0, 8);
  return `${hex(0, bestStart)}::${hex(bestStart + bestLength, 8)}`;
}

export function isIPv4Mapped(ip: ParsedIP): boolean {
  return ip.family === 6 && ip.bytes.slice(0, 10).every((b) => b === 0) && ip.bytes[10] === 0xff && ip.bytes[11] === 0xff;
}

/** Parses an IPv4 or IPv6 literal; null when it is not one. */
export function parseIP(text: string): ParsedIP | null {
  const v4 = parseIPv4Bytes(text);
  if (v4) return { family: 4, bytes: v4, zone: '', canonical: v4.join('.') };
  const [address = '', zone = '', ...extra] = text.split('%');
  if (extra.length || (text.includes('%') && !zone)) return null;
  const v6 = parseIPv6Bytes(address);
  if (!v6) return null;
  const ip: ParsedIP = { family: 6, bytes: v6, zone, canonical: '' };
  ip.canonical = isIPv4Mapped(ip)
    ? `::ffff:${v6.slice(12).join('.')}`
    : formatIPv6(v6);
  if (zone) ip.canonical += `%${zone}`;
  return ip;
}

export function compareIP(a: ParsedIP, b: ParsedIP): number {
  for (let i = 0; i < a.bytes.length; i++) {
    if (a.bytes[i] !== b.bytes[i]) return a.bytes[i]! - b.bytes[i]!;
  }
  return 0;
}

/** A plain literal with no zone and no IPv4-in-IPv6 form. */
export function plainIP(text: string): ParsedIP | null {
  const ip = parseIP(text);
  return ip && !ip.zone && !isIPv4Mapped(ip) ? ip : null;
}

export function parseCIDR(text: string): { ip: ParsedIP; bits: number } | null {
  const slash = text.indexOf('/');
  if (slash < 0) return null;
  const ip = plainIP(text.slice(0, slash));
  const bitsText = text.slice(slash + 1);
  if (!ip || !/^(0|[1-9]\d{0,2})$/.test(bitsText)) return null;
  const bits = Number(bitsText);
  if (bits > (ip.family === 4 ? 32 : 128)) return null;
  return { ip, bits };
}

/** configstore.DNSHostName: lowercase labels of letters, digits, '-' and '_', no trailing dot. */
export function isDNSHostName(name: string): boolean {
  if (!name || name.length > 253 || name !== name.toLowerCase() || name.endsWith('.') || name.trim() !== name) return false;
  return name.split('.').every((label) => label.length > 0 && label.length <= 63
    && !label.startsWith('-') && !label.endsWith('-') && /^[a-z0-9_-]+$/.test(label));
}
