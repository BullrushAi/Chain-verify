import { describe, expect, it } from 'vitest';

import { ipLimitKey, normalizeIp } from './client-ip.js';

describe('normalizeIp (RULINGS X5)', () => {
  it.each([
    ['203.0.113.9', '203.0.113.9'],
    [' 203.0.113.9 ', '203.0.113.9'],
    ['203.0.113.9:5678', '203.0.113.9'],
    ['::ffff:203.0.113.9', '203.0.113.9'],
    ['::FFFF:203.0.113.9', '203.0.113.9'],
    ['::ffff:cb00:7109', '203.0.113.9'],
    ['[::ffff:203.0.113.9]:443', '203.0.113.9'],
    ['2001:DB8:0:0:0:0:0:1', '2001:db8::1'],
    ['2001:db8::1', '2001:db8::1'],
    ['[2001:db8::1]:8080', '2001:db8::1'],
    ['fe80::1%eth0', 'fe80::1'],
    ['', 'unknown'],
    ['   ', 'unknown'],
  ])('%j -> %j', (raw, expected) => {
    expect(normalizeIp(raw)).toBe(expected);
  });
});

describe('ipLimitKey: IPv6 keyed by /64 (Kraken AM2-L2)', () => {
  it.each([
    ['203.0.113.9', '203.0.113.9'],
    ['2001:db8:1:2::1', '2001:db8:1:2::/64'],
    ['2001:db8:1:2:aaaa:bbbb:cccc:dddd', '2001:db8:1:2::/64'],
    ['2001:db8::1', '2001:db8:0:0::/64'],
    ['::1', '0:0:0:0::/64'],
    ['fe80::1', 'fe80:0:0:0::/64'],
    ['unknown', 'unknown'],
  ])('%j -> %j', (ip, key) => {
    expect(ipLimitKey(ip)).toBe(key);
  });

  it('three addresses in one /64 share a key; a different /64 does not', () => {
    const keys = ['2001:db8:1:2::1', '2001:db8:1:2::2', '2001:db8:1:2:ffff::9'].map(ipLimitKey);
    expect(new Set(keys).size).toBe(1);
    expect(ipLimitKey('2001:db8:1:3::1')).not.toBe(keys[0]);
  });
});
