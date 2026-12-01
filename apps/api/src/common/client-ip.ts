/**
 * Client-address helpers shared by every per-IP limit (A-M2, RULINGS X1/X5).
 */
import { Logger } from '@nestjs/common';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { isIP, isIPv6 } from 'node:net';

/** Canonical RFC 5952 text for a valid IPv6 address (lowercase, zero-compressed). */
function canonicalIpv6(ip: string): string {
  try {
    return new URL(`http://[${ip}]/`).hostname.slice(1, -1);
  } catch {
    return ip.toLowerCase();
  }
}

// Normalize an IP so the same client never gets bucketed under two keys
// (HKO HK-3). Strips IPv6 zone identifier (`fe80::1%eth0` → `fe80::1`) and
// the IPv4-in-IPv6 mapping prefix (`::ffff:127.0.0.1` → `127.0.0.1`).
export function normalizeIp(raw: string): string {
  let ip = raw.trim();
  if (!ip) return 'unknown';
  // Strip surrounding brackets from "[::1]:65432"-style entries.
  if (ip.startsWith('[')) ip = ip.slice(1);
  const closeBracket = ip.indexOf(']');
  if (closeBracket !== -1) ip = ip.slice(0, closeBracket);
  // Drop port suffix on plain IPv4 (e.g. "1.2.3.4:5678"). IPv6 addresses
  // contain colons, so only treat a single trailing :port as a port.
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+$/.test(ip)) {
    ip = ip.split(':')[0];
  }
  // Strip IPv6 zone identifier.
  const zone = ip.indexOf('%');
  if (zone !== -1) ip = ip.slice(0, zone);
  // Unwrap IPv4-mapped IPv6 ("::ffff:1.2.3.4").
  const v4Mapped = ip.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i);
  if (v4Mapped) ip = v4Mapped[1];
  // Canonicalize IPv6 so `2001:DB8:0::1` and `2001:db8::1` share one key, and
  // unwrap the hex spelling of an IPv4-mapped address (`::ffff:cb00:7109`).
  if (isIPv6(ip)) {
    ip = canonicalIpv6(ip);
    const hexMapped = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexMapped) {
      const hi = parseInt(hexMapped[1], 16);
      const lo = parseInt(hexMapped[2], 16);
      ip = `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
    }
  } else if (ip.includes(':')) {
    // Not a valid address; still lowercase so hashing is stable.
    ip = ip.toLowerCase();
  }
  return ip || 'unknown';
}

// ---------------------------------------------------------------------------
// IPv6 /64 bucketing (Kraken AM2-L2). An IPv6 subscriber usually controls a whole
// /64, so per-address keys let one client rotate through 2^64 identities. Per-IP
// limits therefore key IPv6 by its /64 prefix; IPv4 keys stay per address.
// ---------------------------------------------------------------------------

/** Expand a canonical IPv6 address to 8 hextets (no embedded IPv4 tail expected). */
function expandIpv6(ip: string): string[] | null {
  if (ip.includes('.')) return null;
  const [head, tail] = ip.split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined ? (tail ? tail.split(':') : []) : [];
  const fill = ip.includes('::') ? 8 - h.length - t.length : 0;
  const parts = [...h, ...Array(Math.max(0, fill)).fill('0'), ...t];
  return parts.length === 8 ? parts.map((p) => p.replace(/^0+(?=.)/, '')) : null;
}

/** Key for per-IP limits: IPv4 address as-is, IPv6 as its /64 (`2001:db8:1:2::/64`). */
export function ipLimitKey(normalizedIp: string): string {
  if (!isIPv6(normalizedIp)) return normalizedIp;
  const parts = expandIpv6(normalizedIp);
  return parts ? `${parts.slice(0, 4).join(':')}::/64` : normalizedIp;
}

// ---------------------------------------------------------------------------
// Direct-caller identity (Kraken CYCLE-01-RULING-CV-HM2-XFF, H-M2). Measured on
// 2026-11-15 against the live API and a same-edge echo (Cloudflare -> Render,
// L1/HM2-EDGE-FIX.md): the identity behind `trust proxy` = 1 followed the
// caller's LEFTMOST X-Forwarded-For entry, so no hop count is proven. The edge
// does prove one header: a caller-supplied `True-Client-IP` is replaced with the
// real client address (CF-Connecting-IP forgeries are refused by Cloudflare,
// X-Real-IP is stripped). So the direct identity is True-Client-IP when it is a
// single valid address, else the TCP socket peer. X-Forwarded-For and `req.ip`
// are never read here. The broker keys on `directClientIp` (same rule), never `req.ip`.
// ---------------------------------------------------------------------------

/** Request header the Render/Cloudflare edge overwrites with the real client address. */
export const EDGE_CLIENT_IP_HEADER = 'true-client-ip';

/** Rate-limits the "edge header missing" log line (it carries no address). */
const EDGE_MISSING_LOG_INTERVAL_MS = 60_000;
let edgeMissingCount = 0;
let edgeMissingLoggedAt: number | undefined;
let edgeMissingLogger: (message: string) => void = (m) => new Logger('ClientIp').warn(m);

/** Test hook: route the "edge header missing" log line elsewhere. */
export function setEdgeMissingLogger(log: (message: string) => void): void {
  edgeMissingLogger = log;
}
/** Requests since boot (or the last reset) that fell back to the socket peer. */
export function getEdgeMissingCount(): number {
  return edgeMissingCount;
}
/** Test hook: zero the fallback counter and the log rate limit. */
export function resetEdgeMissing(): void {
  edgeMissingCount = 0;
  edgeMissingLoggedAt = undefined;
}

/** Normalized edge client address, or null when the header is missing, repeated, a list, or not an IP. */
export function edgeClientIp(req: RequestLike): string | null {
  const raw = req.headers?.[EDGE_CLIENT_IP_HEADER];
  if (typeof raw !== 'string') return null;
  const value = raw.trim();
  if (!value || value.includes(',') || isIP(value) === 0) return null;
  return normalizeIp(value);
}

/** Normalized TCP peer address (the hop that connected to this process). */
export function socketPeerIp(req: RequestLike): string {
  return normalizeIp(req.socket?.remoteAddress ?? 'unknown');
}

/** Client address for a direct caller: True-Client-IP from the edge, else the socket peer. */
export function directClientIp(req: RequestLike, nowMs: number = Date.now()): string {
  const edge = edgeClientIp(req);
  if (edge) return edge;
  edgeMissingCount += 1;
  if (edgeMissingLoggedAt === undefined || nowMs - edgeMissingLoggedAt >= EDGE_MISSING_LOG_INTERVAL_MS) {
    edgeMissingLoggedAt = nowMs;
    edgeMissingLogger(`client-ip: ${EDGE_CLIENT_IP_HEADER} missing or invalid; using socket peer (count=${edgeMissingCount})`);
  }
  return socketPeerIp(req);
}

// ---------------------------------------------------------------------------
// Signed visitor-IP relay from the Chain Verify web proxy (A-M2 option (a);
// RULINGS X2-X4; Kraken AM2-M1). The web app calls this API server-to-server,
// so the edge client address is the web server's egress. The web proxy therefore sends
//   X-InvoiceProof-Client-IP:     <visitor ip>
//   X-InvoiceProof-Client-IP-Ts:  <unix seconds>
//   X-InvoiceProof-Client-IP-Sig: hex HMAC-SHA256(secret, ip|ts|METHOD|path)
// The secret itself never travels. The API honours the IP only when the secret
// is configured, the signature verifies (constant time), |now - ts| <= 60 s and
// the IP parses (net.isIP). Any failure: ignore the headers and use directClientIp()
// (never fail open). None of these headers is CORS-allowed (common/cors.ts).
// ---------------------------------------------------------------------------

export const CLIENT_IP_HEADER = 'x-invoiceproof-client-ip';
export const CLIENT_IP_TS_HEADER = 'x-invoiceproof-client-ip-ts';
export const CLIENT_IP_SIG_HEADER = 'x-invoiceproof-client-ip-sig';
/** Env var NAME of the HMAC key (same name on the web host). The value is never logged or echoed. */
export const EDGE_HMAC_SECRET_ENV = 'INVOICEPROOF_EDGE_HMAC_SECRET';
/** A configured key shorter than this is treated as unset (fail closed). */
export const MIN_EDGE_HMAC_SECRET_LENGTH = 32;
/** Maximum clock skew / signature age accepted, in seconds. */
export const CLIENT_IP_MAX_SKEW_SECONDS = 60;

type HeaderBag = Record<string, string | string[] | undefined>;
type RequestLike = {
  ip?: string;
  socket?: { remoteAddress?: string } | null;
  method?: string;
  originalUrl?: string;
  url?: string;
  headers?: HeaderBag;
};

function singleHeader(headers: HeaderBag | undefined, name: string): string | undefined {
  const value = headers?.[name];
  // A repeated header arrives as an array or comma-joined; accept exactly one value.
  return typeof value === 'string' && value.length > 0 && !value.includes(',') ? value : undefined;
}

/** Canonical string both sides sign. `path` excludes the query string. */
export function clientIpSigningInput(ip: string, ts: string, method: string, path: string): string {
  return `${ip}|${ts}|${method.toUpperCase()}|${path}`;
}

/** Optional second key accepted during rotation (Kraken AM2r2-L5). API-side only; the web signs with the primary. */
export const EDGE_HMAC_SECRET_PREVIOUS_ENV = 'INVOICEPROOF_EDGE_HMAC_SECRET_PREVIOUS';

/**
 * Keys currently accepted: the primary (required), plus PREVIOUS while it is set.
 * Each must be >= MIN_EDGE_HMAC_SECRET_LENGTH. With no usable primary, nothing is
 * accepted (PREVIOUS alone never re-opens the relay).
 */
function acceptedKeys(env: NodeJS.ProcessEnv): string[] {
  const primary = env[EDGE_HMAC_SECRET_ENV];
  if (!primary || primary.length < MIN_EDGE_HMAC_SECRET_LENGTH) return [];
  const previous = env[EDGE_HMAC_SECRET_PREVIOUS_ENV];
  return previous && previous.length >= MIN_EDGE_HMAC_SECRET_LENGTH && previous !== primary ? [primary, previous] : [primary];
}

const TS_FORMAT = /^[0-9]{1,12}$/;
const SIG_FORMAT = /^[0-9a-f]{64}$/i;

function tsFresh(ts: string, nowMs: number): boolean {
  return TS_FORMAT.test(ts) && Math.abs(nowMs / 1000 - Number(ts)) <= CLIENT_IP_MAX_SKEW_SECONDS;
}

/**
 * Verify the web proxy's signature against every accepted key. Keys are read from
 * the environment on every call, so rotation needs only env changes (Render restarts
 * the service on an env change), never a code change. The compare is constant time:
 * the hex-format check guarantees `provided` is 32 bytes, the same as an HMAC-SHA256
 * digest, and every accepted key is always compared (no early exit). Guarded by
 * client-ip-followups.spec.ts (spy + static check, Kraken AM2r2-L4).
 */
export function verifyClientIpSignature(
  input: { ip: string; ts: string; sig: string; method: string; path: string },
  env: NodeJS.ProcessEnv = process.env,
  nowMs: number = Date.now(),
): boolean {
  const keys = acceptedKeys(env);
  if (keys.length === 0) return false;
  if (!tsFresh(input.ts, nowMs)) return false;
  if (!SIG_FORMAT.test(input.sig)) return false;
  const provided = Buffer.from(input.sig, 'hex');
  const message = clientIpSigningInput(input.ip, input.ts, input.method, input.path);
  let match = false;
  for (const key of keys) {
    const digest = createHmac('sha256', key).update(message, 'utf8').digest();
    match = timingSafeEqual(provided, digest) || match;
  }
  return match;
}

// ---------------------------------------------------------------------------
// Reject signal (Kraken AM2r2-L3): when relay headers are present but refused,
// count the reason and log one value-free line per reason per minute. Never the
// key, the signature, the timestamp or the IP. A silent secret mismatch would
// otherwise bring the shared-egress-bucket problem (AM2-M1) back unnoticed.
// ---------------------------------------------------------------------------
export const RELAY_REJECT_REASONS = [
  'unsigned',
  'bad-signature',
  'stale',
  'key-unset-or-short',
  'duplicate-header',
  'bad-ip',
] as const;
export type RelayRejectReason = (typeof RELAY_REJECT_REASONS)[number];
export const RELAY_REJECT_LOG_INTERVAL_MS = 60_000;

const defaultRejectLogger = (message: string) => new Logger('ClientIpRelay').warn(message);
let rejectLogger: (message: string) => void = defaultRejectLogger;
const rejectCounts = new Map<RelayRejectReason, number>();
const lastLoggedAt = new Map<RelayRejectReason, number>();

/** Test / wiring hook: replace the warn sink (null restores the Nest Logger). */
export function setRelayRejectLogger(logger: ((message: string) => void) | null): void {
  rejectLogger = logger ?? defaultRejectLogger;
}
export function resetRelayRejectState(): void {
  rejectCounts.clear();
  lastLoggedAt.clear();
}
/** Per-reason rejection counters since boot (or the last reset). */
export function getRelayRejectCounts(): Record<RelayRejectReason, number> {
  return Object.fromEntries(RELAY_REJECT_REASONS.map((r) => [r, rejectCounts.get(r) ?? 0])) as Record<RelayRejectReason, number>;
}

function reject(reason: RelayRejectReason, nowMs: number): null {
  rejectCounts.set(reason, (rejectCounts.get(reason) ?? 0) + 1);
  const last = lastLoggedAt.get(reason);
  if (last === undefined || nowMs - last >= RELAY_REJECT_LOG_INTERVAL_MS) {
    lastLoggedAt.set(reason, nowMs);
    rejectLogger(`client-ip relay rejected: ${reason}`);
  }
  return null;
}

/** Normalized visitor IP from a valid signed relay, else null (rejections are counted and logged). */
export function signedRelayIp(req: RequestLike, env: NodeJS.ProcessEnv = process.env, nowMs: number = Date.now()): string | null {
  const names = [CLIENT_IP_HEADER, CLIENT_IP_TS_HEADER, CLIENT_IP_SIG_HEADER];
  const raw = names.map((n) => req.headers?.[n]);
  // No relay headers at all: an ordinary direct caller, not a rejection.
  if (raw.every((v) => v === undefined || v === '')) return null;
  if (raw.some((v) => Array.isArray(v) || (typeof v === 'string' && v.includes(',')))) return reject('duplicate-header', nowMs);
  const [ip, ts, sig] = names.map((n) => singleHeader(req.headers, n));
  if (!ip || !ts || !sig) return reject('unsigned', nowMs);
  if (isIP(ip.trim()) === 0) return reject('bad-ip', nowMs);
  if (acceptedKeys(env).length === 0) return reject('key-unset-or-short', nowMs);
  if (!tsFresh(ts, nowMs)) return reject('stale', nowMs);
  const path = (req.originalUrl ?? req.url ?? '').split('?')[0] ?? '';
  if (!verifyClientIpSignature({ ip, ts, sig, method: req.method ?? '', path }, env, nowMs)) return reject('bad-signature', nowMs);
  return normalizeIp(ip);
}

/**
 * Client identity for InvoiceProof per-IP limits (free-scan gate, throttler tracker):
 * the signed web-proxy visitor IP when valid (unchanged), else directClientIp()
 * (the edge-overwritten True-Client-IP, else the socket peer; never any
 * X-Forwarded-For entry), then keyed by ipLimitKey (IPv6 /64).
 */
export function resolveClientIp(req: RequestLike | undefined | null, env: NodeJS.ProcessEnv = process.env, nowMs: number = Date.now()): string {
  if (!req) return 'unknown';
  const ip = signedRelayIp(req, env, nowMs) ?? directClientIp(req, nowMs);
  return ipLimitKey(ip);
}
