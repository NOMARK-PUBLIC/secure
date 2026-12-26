// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
// Private-network (SSRF) destination detection for URLs and host arguments.
// Pattern adapted from cloudflare/agents packages/agents/src/web/url-policy.ts (MIT).
//
// Intent: say whether a URL or host a tool call names lands on loopback, a private range,
// link-local cloud metadata, or a local-only name, after the WHATWG URL parser has
// canonicalised integer, octal, hex and IPv4-mapped forms.
// Failure Mode: a host the parser leaves numeric-looking, or an IPv6 literal that does not
// expand to eight groups, counts as private: unsure means flagged.
// Trust Boundary: the text is agent-supplied. There is no DNS resolution, so a public name
// that resolves to a private address is not caught, and obfuscated shell is not read.

const PRIVATE_IPV4: readonly (readonly [number, number])[] = (
  [
    [[0, 0, 0, 0], 8],
    [[10, 0, 0, 0], 8],
    [[100, 64, 0, 0], 10],
    [[127, 0, 0, 0], 8],
    [[169, 254, 0, 0], 16],
    [[172, 16, 0, 0], 12],
    [[192, 168, 0, 0], 16],
  ] as const
).map(([octets, bits]) => [toUint32(octets), 32 - bits] as const);

const LOCAL_NAMES = ["localhost", "metadata.google.internal"];
const LOCAL_SUFFIXES = [".localhost", ".internal"];

function toUint32(octets: readonly number[]): number {
  return octets.reduce((acc, octet) => acc * 256 + octet, 0);
}

function isPrivateIpv4(address: number): boolean {
  return PRIVATE_IPV4.some(([network, shift]) => Math.floor(address / 2 ** shift) === Math.floor(network / 2 ** shift));
}

function isPrivateIpv6(text: string): boolean {
  const [head = "", tail = ""] = text.split("::");
  const groups = (part: string): number[] => (part ? part.split(":").map((g) => Number.parseInt(g, 16)) : []);
  const left = groups(head);
  const right = groups(tail);
  const fill = text.includes("::") ? Math.max(0, 8 - left.length - right.length) : 0;
  const g = [...left, ...new Array<number>(fill).fill(0), ...right];
  if (g.length !== 8 || g.some((n) => Number.isNaN(n))) return true;
  const zero = (from: number, to: number): boolean => g.slice(from, to).every((n) => n === 0);
  if (zero(0, 7) && (g[7] === 0 || g[7] === 1)) return true;
  if (zero(0, 5) && g[5] === 0xffff) return isPrivateIpv4(g[6]! * 0x10000 + g[7]!);
  if ((g[0]! & 0xfe00) === 0xfc00) return true;
  return (g[0]! & 0xffc0) === 0xfe80;
}

/** Whether a host, in the form URL.hostname gives it, is loopback, private, metadata or local-only. */
export function isPrivateNetworkHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  if (host.length === 0) return false;
  if (host.startsWith("[")) return isPrivateIpv6(host.slice(1, -1));
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (v4) {
    const octets = v4.slice(1).map(Number);
    return octets.some((n) => n > 255) || isPrivateIpv4(toUint32(octets));
  }
  if (/(?:^|\.)(?:\d+|0x[0-9a-f]*)$/.test(host)) return true;
  return LOCAL_NAMES.includes(host) || LOCAL_SUFFIXES.some((suffix) => host.endsWith(suffix));
}

function asUrlText(target: string): string {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(target)) return target;
  if (/^[0-9a-f:.]+$/i.test(target) && (target.match(/:/g) ?? []).length >= 2) return `http://[${target}]/`;
  return `http://${target}`;
}

/** Whether a URL, or a bare host[:port][/path] as curl and wget accept it, reaches a private network. */
export function reachesPrivateNetwork(target: string): boolean {
  const text = target.trim();
  if (text.length === 0) return false;
  let url: URL;
  try {
    url = new URL(asUrlText(text));
  } catch {
    return false;
  }
  return isPrivateNetworkHost(url.hostname);
}

function isSmallCount(token: string): boolean {
  return /^\d+$/.test(token) && Number(token) < 2 ** 24;
}

/** Whether any destination a curl or wget segment names reaches a private network. Flags are skipped. */
export function segmentReachesPrivateNetwork(segment: string): boolean {
  if (!/^(?:curl|wget)\b/.test(segment)) return false;
  return segment
    .split(/\s+/)
    .slice(1)
    .map((token) => token.replace(/^["']+|["']+$/g, ""))
    .filter((token) => token.length > 0 && !token.startsWith("-") && !isSmallCount(token))
    .some(reachesPrivateNetwork);
}
