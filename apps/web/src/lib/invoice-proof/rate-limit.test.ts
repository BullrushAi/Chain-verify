/**
 * A-M2 fold-in (RULINGS X1): the web InvoiceProof limiter must key on the address
 * the trusted edge appended (right side of X-Forwarded-For, counting
 * TRUST_PROXY_HOPS, default 1), never on a client-supplied leftmost entry.
 * On Vercel the edge overwrites X-Forwarded-For with the real client, so hops=1
 * picks that single entry; behind any appending proxy it picks the appended one.
 */
import { NextRequest } from 'next/server';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { allowRequest, clientKey } from './rate-limit';

const REAL = '203.0.113.9';

function req(headers: Record<string, string>): NextRequest {
  return new NextRequest('https://chainverify.org/api/scan/invoices', { method: 'POST', headers });
}

describe('web InvoiceProof rate limiter: spoofed X-Forwarded-For', () => {
  const saved = process.env.TRUST_PROXY_HOPS;
  beforeEach(() => {
    delete process.env.TRUST_PROXY_HOPS; // default 1
    (globalThis as { __invoiceProofRequests?: Map<string, number[]> }).__invoiceProofRequests?.clear();
  });
  afterEach(() => {
    if (saved === undefined) delete process.env.TRUST_PROXY_HOPS;
    else process.env.TRUST_PROXY_HOPS = saved;
  });

  it('keys on the edge-appended (rightmost) entry, not the forged leftmost one', () => {
    expect(clientKey(req({ 'x-forwarded-for': `6.6.6.6, ${REAL}` }))).toBe(REAL);
  });

  it('ignores a forged X-Real-IP', () => {
    expect(clientKey(req({ 'x-forwarded-for': REAL, 'x-real-ip': '6.6.6.6' }))).toBe(REAL);
  });

  it('TRUST_PROXY_HOPS=2 takes the second entry from the right', () => {
    process.env.TRUST_PROXY_HOPS = '2';
    expect(clientKey(req({ 'x-forwarded-for': `6.6.6.6, ${REAL}, 10.0.0.1` }))).toBe(REAL);
  });

  it('normalizes IPv4-mapped IPv6 to the same key (X5)', () => {
    expect(clientKey(req({ 'x-forwarded-for': `6.6.6.6, ::ffff:${REAL}` }))).toBe(REAL);
  });

  it('a client cannot escape the 60/min limit by rotating a forged leftmost entry', () => {
    for (let i = 0; i < 60; i += 1) {
      expect(allowRequest(req({ 'x-forwarded-for': `198.51.100.${i}, ${REAL}` }))).toBe(true);
    }
    expect(allowRequest(req({ 'x-forwarded-for': `198.51.100.250, ${REAL}` }))).toBe(false);
  });
});
