import { describe, expect, it } from 'vitest';

import { normalizeIp, visitorIpFromHeaders, webTrustProxyHops } from './client-ip';

describe('web TRUST_PROXY_HOPS (same semantics as the API)', () => {
  it.each([
    [undefined, 1],
    ['', 1],
    ['0', 0],
    ['1', 1],
    [' 2 ', 2],
    ['10', 10],
    ['11', 1],
    ['-1', 1],
    ['1.5', 1],
    ['true', 1],
    ['0x1', 1],
  ])('%j -> %d', (raw, hops) => {
    expect(webTrustProxyHops(raw)).toBe(hops);
  });
});

describe('visitorIpFromHeaders', () => {
  it('hops=0 ignores X-Forwarded-For', () => {
    expect(visitorIpFromHeaders('6.6.6.6, 203.0.113.9', undefined, 0)).toBe('unknown');
  });
  it('hops=1 picks the rightmost entry', () => {
    expect(visitorIpFromHeaders('6.6.6.6, 203.0.113.9', undefined, 1)).toBe('203.0.113.9');
  });
  it('no header falls back to the platform-provided ip', () => {
    expect(visitorIpFromHeaders(null, '::ffff:203.0.113.9', 1)).toBe('203.0.113.9');
  });
});

describe('web normalizeIp (X5)', () => {
  it.each([
    ['::ffff:203.0.113.9', '203.0.113.9'],
    ['::ffff:cb00:7109', '203.0.113.9'],
    ['2001:DB8:0:0:0:0:0:1', '2001:db8::1'],
    ['[2001:db8::1]:8080', '2001:db8::1'],
    ['203.0.113.9:443', '203.0.113.9'],
  ])('%j -> %j', (raw, expected) => {
    expect(normalizeIp(raw)).toBe(expected);
  });
});
