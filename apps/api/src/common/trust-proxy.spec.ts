import { describe, expect, it, vi } from 'vitest';

import {
  DEFAULT_TRUST_PROXY_HOPS,
  MAX_TRUST_PROXY_HOPS,
  parseTrustProxyHops,
  trustProxyHops,
} from './trust-proxy.js';

describe('TRUST_PROXY_HOPS parsing (A-M2 / A-L1)', () => {
  it('defaults to 1 (Render edge) when unset or blank', () => {
    expect(DEFAULT_TRUST_PROXY_HOPS).toBe(1);
    expect(parseTrustProxyHops(undefined)).toEqual({ hops: 1, source: 'default' });
    expect(parseTrustProxyHops('')).toEqual({ hops: 1, source: 'default' });
    expect(parseTrustProxyHops('   ')).toEqual({ hops: 1, source: 'default' });
  });

  it('accepts plain non-negative integers up to the cap', () => {
    expect(parseTrustProxyHops('0')).toEqual({ hops: 0, source: 'env' });
    expect(parseTrustProxyHops('1')).toEqual({ hops: 1, source: 'env' });
    expect(parseTrustProxyHops(' 2 ')).toEqual({ hops: 2, source: 'env' });
    expect(parseTrustProxyHops(String(MAX_TRUST_PROXY_HOPS))).toEqual({ hops: MAX_TRUST_PROXY_HOPS, source: 'env' });
  });

  it.each(['-1', '1.5', '1e0', '0x1', '+1', 'true', 'all', 'loopback', '1,2', '١', '11', '99999999999999999999'])(
    'rejects %j as invalid and falls back to the default (never `true`)',
    (raw) => {
      expect(parseTrustProxyHops(raw)).toEqual({ hops: DEFAULT_TRUST_PROXY_HOPS, source: 'invalid' });
    },
  );

  it('warns (not silently) on an invalid value and never throws', () => {
    const warn = vi.fn();
    expect(trustProxyHops({ TRUST_PROXY_HOPS: 'true' }, warn)).toBe(1);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0][0]).not.toContain('true');
    const quiet = vi.fn();
    expect(trustProxyHops({ TRUST_PROXY_HOPS: '1' }, quiet)).toBe(1);
    expect(trustProxyHops({}, quiet)).toBe(1);
    expect(quiet).not.toHaveBeenCalled();
  });
});
