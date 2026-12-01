import type { NextRequest } from 'next/server';

import { visitorIpFromRequestHeaders } from '@/lib/client-ip';

// Best-effort in-memory IP limiter for the public invoice scan proxies.
// It only blunts abuse within a single server instance; authoritative quota and
// free-scan gating are enforced by the Chain Verify API.

const WINDOW_MS = 60_000;
const MAX_PER_WINDOW = 60;

const globalForRateLimit = globalThis as typeof globalThis & {
  __invoiceProofRequests?: Map<string, number[]>;
};
const requests = (globalForRateLimit.__invoiceProofRequests ??= new Map<string, number[]>());

/**
 * Visitor address: the X-Forwarded-For entry appended by the trusted edge (counting
 * TRUST_PROXY_HOPS from the right, default 1), never the client-supplied leftmost
 * entry or a client-supplied X-Real-IP (A-M2, RULINGS X1). See lib/client-ip.ts.
 */
export function clientKey(req: NextRequest): string {
  return visitorIpFromRequestHeaders(req.headers, (req as { ip?: string }).ip);
}

/** Returns true when the request is within the limit, false when it should be rejected with 429. */
export function allowRequest(req: NextRequest): boolean {
  const key = clientKey(req);
  const now = Date.now();
  const recent = (requests.get(key) ?? []).filter((t) => now - t < WINDOW_MS);
  if (recent.length >= MAX_PER_WINDOW) {
    requests.set(key, recent);
    return false;
  }
  recent.push(now);
  requests.set(key, recent);
  return true;
}
