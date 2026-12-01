/**
 * A-M2 option (a): Kraken AM2-M1 + RULINGS X2/X4. The web proxy drops every inbound
 * relay / forwarding header, stops forwarding X-Forwarded-For and X-Real-IP, and
 * signs the visitor IP its host vouches for with HMAC-SHA256(ip|ts|METHOD|path).
 */
import { NextRequest } from 'next/server';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { forwardHeaders, signClientIp } from './proxy';

const KEY = 'synthetic-test-only-hmac-key-0000000000'; // test-only, not a real secret
const REAL = '203.0.113.9';
const UPSTREAM = 'https://chain-verify-api-63eg.onrender.com/api/invoice-proof/scan?email=a%40b.co';
const NOW = 1_794_770_000_000;
// Golden vector shared with apps/api/src/common/client-ip-relay.spec.ts (same inputs -> same hex).
const GOLDEN = '6cefd75f5b9a7971eb0e8194b75a388579818cf01061c714812b28be99c922ff';

function inbound(headers: Record<string, string>): NextRequest {
  return new NextRequest('https://chainverify.org/api/scan/invoices', { method: 'POST', headers });
}
const lower = (h: Record<string, string>) => Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]));

describe('web proxy signed client-IP relay', () => {
  const saved = { key: process.env.INVOICEPROOF_EDGE_HMAC_SECRET, hops: process.env.TRUST_PROXY_HOPS };
  beforeEach(() => {
    delete process.env.TRUST_PROXY_HOPS;
    process.env.INVOICEPROOF_EDGE_HMAC_SECRET = KEY;
  });
  afterEach(() => {
    for (const [k, v] of [['INVOICEPROOF_EDGE_HMAC_SECRET', saved.key], ['TRUST_PROXY_HOPS', saved.hops]] as const) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  it('golden vector: signature matches the API-side canonical string', () => {
    expect(signClientIp(KEY, REAL, '1794770000', 'POST', '/api/invoice-proof/scan')).toBe(GOLDEN);
  });

  it('signs the edge-derived visitor IP over ip|ts|POST|path (query excluded)', () => {
    const h = lower(forwardHeaders(inbound({ 'x-forwarded-for': REAL }), UPSTREAM, 'POST', NOW));
    expect(h['x-invoiceproof-client-ip']).toBe(REAL);
    expect(h['x-invoiceproof-client-ip-ts']).toBe('1794770000');
    expect(h['x-invoiceproof-client-ip-sig']).toBe(GOLDEN);
  });

  it('strips forged inbound relay headers and never forwards XFF / X-Real-IP', () => {
    const h = lower(
      forwardHeaders(
        inbound({
          'x-forwarded-for': `6.6.6.6, ${REAL}`,
          'x-real-ip': '6.6.6.6',
          'x-invoiceproof-client-ip': '6.6.6.6',
          'x-invoiceproof-client-ip-ts': '1',
          'x-invoiceproof-client-ip-sig': 'f'.repeat(64),
        }),
        UPSTREAM,
        'POST',
        NOW,
      ),
    );
    expect(h['x-invoiceproof-client-ip']).toBe(REAL);
    expect(h['x-invoiceproof-client-ip-sig']).not.toBe('f'.repeat(64));
    expect(h['x-forwarded-for']).toBeUndefined();
    expect(h['x-real-ip']).toBeUndefined();
    expect(Object.values(h)).not.toContain('6.6.6.6');
  });

  it('never sends the key itself', () => {
    const h = forwardHeaders(inbound({ 'x-forwarded-for': REAL }), UPSTREAM, 'POST', NOW);
    expect(JSON.stringify(h)).not.toContain(KEY);
  });

  it('key unset: sends no relay headers (the API then uses req.ip)', () => {
    delete process.env.INVOICEPROOF_EDGE_HMAC_SECRET;
    const h = lower(forwardHeaders(inbound({ 'x-forwarded-for': REAL, 'x-invoiceproof-client-ip': '6.6.6.6' }), UPSTREAM, 'POST', NOW));
    expect(h['x-invoiceproof-client-ip']).toBeUndefined();
    expect(h['x-invoiceproof-client-ip-sig']).toBeUndefined();
  });

  it('two visitors produce two different signed IPs', () => {
    const a = lower(forwardHeaders(inbound({ 'x-forwarded-for': '203.0.113.21' }), UPSTREAM, 'POST', NOW));
    const b = lower(forwardHeaders(inbound({ 'x-forwarded-for': '203.0.113.22' }), UPSTREAM, 'POST', NOW));
    expect(a['x-invoiceproof-client-ip']).toBe('203.0.113.21');
    expect(b['x-invoiceproof-client-ip']).toBe('203.0.113.22');
    expect(a['x-invoiceproof-client-ip-sig']).not.toBe(b['x-invoiceproof-client-ip-sig']);
  });

  it('still forwards API key / Authorization unchanged', () => {
    const h = lower(forwardHeaders(inbound({ 'x-forwarded-for': REAL, authorization: 'Bearer t', 'x-chain-verify-api-key': 'k' }), UPSTREAM));
    expect(h.authorization).toBe('Bearer t');
    expect(h['x-chain-verify-api-key']).toBe('k');
  });
});
