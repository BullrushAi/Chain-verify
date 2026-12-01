import { isIP } from "node:net";

/**
 * The address the pre-authentication limiter keys on (H-M2).
 *
 * With `trustedHops` 0 the socket peer is the client and X-Forwarded-For is ignored entirely, so a
 * client cannot pick its own bucket by sending the header. With N trusted proxies in front, each
 * proxy appends the address it received the request from, so the right-most N entries were written by
 * trusted proxies and the N-th from the right is the address the outermost trusted proxy saw: the
 * client. Entries further left are client-supplied and never used. A header with fewer than N entries,
 * or whose chosen entry is not an IP address, falls back to the socket peer.
 */
export function resolveClientAddress(socketAddress: string | undefined, forwardedFor: string | readonly string[] | undefined, trustedHops: number): string {
  const socket = socketAddress === undefined ? "unknown" : normalizeAddress(socketAddress);
  if (trustedHops < 1 || forwardedFor === undefined) return socket;
  const header = typeof forwardedFor === "string" ? forwardedFor : forwardedFor.join(",");
  const hops = header
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part !== "");
  if (hops.length < trustedHops) return socket;
  const candidate = hops[hops.length - trustedHops];
  return candidate !== undefined && isIP(candidate) !== 0 ? normalizeAddress(candidate) : socket;
}

const MAPPED_IPV4 = /^\[::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})\]$/;

/**
 * One spelling per client (P05d), so one client cannot hold several limiter buckets: an IPv4-mapped
 * IPv6 address (`::ffff:203.0.113.5`, `::ffff:cb00:7105`, any case or expansion) becomes the plain
 * IPv4 address, and any other IPv6 address takes its canonical RFC 5952 form (lower case, longest
 * zero run compressed) via the WHATWG URL serializer. IPv4 is already canonical once isIP accepts it.
 * Anything else (including a scoped `fe80::1%eth0`) is only lower-cased.
 */
export function normalizeAddress(address: string): string {
  if (isIP(address) !== 6) return address;
  let canonical: string;
  try {
    canonical = new URL(`http://[${address}]/`).hostname;
  } catch {
    return address.toLowerCase();
  }
  const mapped = MAPPED_IPV4.exec(canonical);
  if (mapped !== null) {
    const high = Number.parseInt(mapped[1] ?? "0", 16);
    const low = Number.parseInt(mapped[2] ?? "0", 16);
    return `${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`;
  }
  return canonical.slice(1, -1);
}
