/**
 * Visitor-address helpers for the web app's server routes (A-M2, RULINGS X1/X5).
 *
 * TRUST_PROXY_HOPS has the same meaning as on the API (apps/api/src/common/trust-proxy.ts):
 * the number of trusted proxies in front of this server, each of which appends to
 * X-Forwarded-For. The visitor is the entry `hops` places from the right; anything
 * further left was supplied by the client and is never used. Strict parse: plain
 * non-negative integer <= 10; unset/empty/invalid -> 1. `0` means "no trusted proxy":
 * X-Forwarded-For is ignored entirely.
 *
 * Production host is Vercel, whose edge overwrites X-Forwarded-For with the real
 * client address (one entry), so the default of 1 selects exactly that entry.
 */
export const DEFAULT_TRUST_PROXY_HOPS = 1;
export const MAX_TRUST_PROXY_HOPS = 10;

export function webTrustProxyHops(raw: string | undefined = process.env.TRUST_PROXY_HOPS): number {
  if (raw === undefined) return DEFAULT_TRUST_PROXY_HOPS;
  const trimmed = raw.trim();
  if (!/^[0-9]+$/.test(trimmed)) return DEFAULT_TRUST_PROXY_HOPS;
  const hops = Number(trimmed);
  return Number.isSafeInteger(hops) && hops <= MAX_TRUST_PROXY_HOPS ? hops : DEFAULT_TRUST_PROXY_HOPS;
}

function canonicalIpv6(ip: string): string | null {
  try {
    return new URL(`http://[${ip}]/`).hostname.slice(1, -1);
  } catch {
    return null;
  }
}

/** Same rules as the API's normalizeIp: strip port/brackets/zone, unwrap IPv4-mapped IPv6, canonicalize IPv6. */
export function normalizeIp(raw: string): string {
  let ip = raw.trim();
  if (!ip) return 'unknown';
  if (ip.startsWith('[')) ip = ip.slice(1);
  const closeBracket = ip.indexOf(']');
  if (closeBracket !== -1) ip = ip.slice(0, closeBracket);
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+$/.test(ip)) ip = ip.split(':')[0]!;
  const zone = ip.indexOf('%');
  if (zone !== -1) ip = ip.slice(0, zone);
  const v4Mapped = ip.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i);
  if (v4Mapped) ip = v4Mapped[1]!;
  if (ip.includes(':')) {
    const canonical = canonicalIpv6(ip);
    if (canonical) {
      ip = canonical;
      const hexMapped = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
      if (hexMapped) {
        const hi = parseInt(hexMapped[1]!, 16);
        const lo = parseInt(hexMapped[2]!, 16);
        ip = `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
      }
    } else {
      ip = ip.toLowerCase();
    }
  }
  return ip || 'unknown';
}

/** Visitor address from the right-hand side of X-Forwarded-For, counting trusted hops. */
export function visitorIpFromHeaders(
  forwardedFor: string | null,
  fallback: string | undefined,
  hops: number = webTrustProxyHops(),
): string {
  if (hops > 0 && forwardedFor) {
    const entries = forwardedFor
      .split(',')
      .map((e) => e.trim())
      .filter(Boolean);
    if (entries.length > 0) {
      // Mirrors Express `trust proxy = hops`: with fewer entries than hops, every
      // entry was added by a trusted proxy, so the leftmost is the furthest known.
      return normalizeIp(entries[Math.max(0, entries.length - hops)]!);
    }
  }
  return normalizeIp(fallback ?? 'unknown');
}

/**
 * Visitor address for this server's per-IP limits and the signed relay.
 *
 * Decision (Kraken AM2r2-I3): on Vercel, prefer `x-vercel-forwarded-for`. Vercel's
 * edge sets it to the real client address, and unlike X-Forwarded-For it is not
 * rewritten by an extra proxy placed in front of Vercel, so it stays correct without
 * retuning TRUST_PROXY_HOPS. It is honoured ONLY when `VERCEL === '1'` (a Vercel
 * system env var): off Vercel nothing overwrites it, so a client could set it, and
 * it is ignored. The rightmost entry is used and must be a valid IP; otherwise we
 * fall back to the right side of X-Forwarded-For per TRUST_PROXY_HOPS.
 */
export function visitorIpFromRequestHeaders(
  headers: { get(name: string): string | null },
  fallback: string | undefined,
  env: Record<string, string | undefined> = process.env,
): string {
  if (env.VERCEL === '1') {
    const vercel = headers.get('x-vercel-forwarded-for');
    const last = vercel
      ?.split(',')
      .map((e) => e.trim())
      .filter(Boolean)
      .pop();
    if (last) {
      const ip = normalizeIp(last);
      if (isIpLiteral(ip)) return ip;
    }
  }
  return visitorIpFromHeaders(headers.get('x-forwarded-for'), fallback);
}

function isIpLiteral(ip: string): boolean {
  if (/^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(ip)) return true;
  return ip.includes(':') && canonicalIpv6(ip) !== null;
}
