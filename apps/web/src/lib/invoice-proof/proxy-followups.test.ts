/**
 * Kraken AM2r2 LOW follow-ups on the web side of the signed client-IP relay:
 *  L2 refuse a key shorter than 32 characters (same rule as the API), log once;
 *  L5 sign with the primary key only (PREVIOUS is API-side only);
 *  I3 prefer x-vercel-forwarded-for, but only when actually running on Vercel.
 */
import { createHmac } from 'node:crypto';

import { NextRequest } from 'next/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { clientKey } from './rate-limit';
import { forwardHeaders } from './proxy';

const KEY = 'synthetic-test-only-hmac-key-0000000000'; // test-only, not a real secret
const OLD = 'synthetic-test-only-hmac-key-previous00'; // test-only, not a real secret
const UPSTREAM = 'https://chain-verify-api-63eg.onrender.com/api/invoice-proof/scan';
const NOW = 1_794_770_000_000;
const SHORT = 'z'.repeat(31); // one below the 32-character minimum

const inbound = (headers: Record<string, string>) =>
  new NextRequest('https://chainverify.org/api/scan/invoices', { method: 'POST', headers });
const lower = (h: Record<string, string>) => Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]));
const ENV_KEYS = ['INVOICEPROOF_EDGE_HMAC_SECRET', 'INVOICEPROOF_EDGE_HMAC_SECRET_PREVIOUS', 'TRUST_PROXY_HOPS', 'VERCEL'] as const;

describe('web relay follow-ups', () => {
  const saved = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));
  beforeEach(() => {
    for (const k of ENV_KEYS) delete process.env[k];
  });
  afterEach(() => {
    for (const k of ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
    vi.restoreAllMocks();
  });

  it('L2: a 31-character key sends no relay headers and warns once, value-free', () => {
    process.env.INVOICEPROOF_EDGE_HMAC_SECRET = SHORT;
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const a = lower(forwardHeaders(inbound({ 'x-forwarded-for': '203.0.113.9' }), UPSTREAM, 'POST', NOW));
    forwardHeaders(inbound({ 'x-forwarded-for': '203.0.113.9' }), UPSTREAM, 'POST', NOW);
    expect(a['x-invoiceproof-client-ip']).toBeUndefined();
    expect(a['x-invoiceproof-client-ip-sig']).toBeUndefined();
    expect(warn).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(warn.mock.calls)).not.toContain(SHORT);
  });

  it('L2: exactly 32 characters is accepted', () => {
    process.env.INVOICEPROOF_EDGE_HMAC_SECRET = 'k'.repeat(32);
    const h = lower(forwardHeaders(inbound({ 'x-forwarded-for': '203.0.113.9' }), UPSTREAM, 'POST', NOW));
    expect(h['x-invoiceproof-client-ip']).toBe('203.0.113.9');
  });

  it('L5: signs with the primary key only, even when PREVIOUS is set', () => {
    process.env.INVOICEPROOF_EDGE_HMAC_SECRET = KEY;
    process.env.INVOICEPROOF_EDGE_HMAC_SECRET_PREVIOUS = OLD;
    const h = lower(forwardHeaders(inbound({ 'x-forwarded-for': '203.0.113.9' }), UPSTREAM, 'POST', NOW));
    const expected = createHmac('sha256', KEY).update(`203.0.113.9|1794770000|POST|/api/invoice-proof/scan`).digest('hex');
    expect(h['x-invoiceproof-client-ip-sig']).toBe(expected);
  });

  it('L5: PREVIOUS alone (primary unset) sends nothing', () => {
    process.env.INVOICEPROOF_EDGE_HMAC_SECRET_PREVIOUS = OLD;
    const h = lower(forwardHeaders(inbound({ 'x-forwarded-for': '203.0.113.9' }), UPSTREAM, 'POST', NOW));
    expect(h['x-invoiceproof-client-ip']).toBeUndefined();
  });

  it('I3: on Vercel (VERCEL=1), x-vercel-forwarded-for wins over a proxy-rewritten x-forwarded-for', () => {
    process.env.VERCEL = '1';
    expect(clientKey(inbound({ 'x-vercel-forwarded-for': '203.0.113.9', 'x-forwarded-for': '198.18.0.99' }))).toBe('203.0.113.9');
  });

  it('I3: off Vercel, a client-sent x-vercel-forwarded-for is ignored (spoof guard)', () => {
    expect(clientKey(inbound({ 'x-vercel-forwarded-for': '6.6.6.6', 'x-forwarded-for': '203.0.113.9' }))).toBe('203.0.113.9');
  });

  it('I3: on Vercel without the header, falls back to the rightmost x-forwarded-for', () => {
    process.env.VERCEL = '1';
    expect(clientKey(inbound({ 'x-forwarded-for': '6.6.6.6, 203.0.113.9' }))).toBe('203.0.113.9');
  });

  it('I3: a non-IP x-vercel-forwarded-for value falls back to x-forwarded-for', () => {
    process.env.VERCEL = '1';
    expect(clientKey(inbound({ 'x-vercel-forwarded-for': 'garbage', 'x-forwarded-for': '203.0.113.9' }))).toBe('203.0.113.9');
  });
});
