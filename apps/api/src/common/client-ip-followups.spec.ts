/**
 * Kraken AM2r2 LOW follow-ups (CYCLE-01-AUDIT-AM2-r2.md) on the signed client-IP relay:
 *  L3 rate-limited, value-free reject signal; L4 constant-time compare guard;
 *  L5 two-key rotation (INVOICEPROOF_EDGE_HMAC_SECRET_PREVIOUS).
 */
import * as nodeCrypto from 'node:crypto';
import { readFileSync } from 'node:fs';

import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('node:crypto', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:crypto')>();
  return { ...actual, timingSafeEqual: vi.fn(actual.timingSafeEqual) };
});

import * as clientIp from './client-ip.js';

const { createHmac } = await vi.importActual<typeof import('node:crypto')>('node:crypto');

const KEY = 'synthetic-test-only-hmac-key-0000000000'; // test-only, not a real secret
const OLD = 'synthetic-test-only-hmac-key-previous00'; // test-only, not a real secret
const NOW = 1_794_770_000_000;
const TS = String(Math.floor(NOW / 1000));
const PATH = '/api/invoice-proof/scan';

const sign = (ip: string, key = KEY, ts = TS) => createHmac('sha256', key).update(`${ip}|${ts}|POST|${PATH}`).digest('hex');
const env = (primary?: string, previous?: string) =>
  ({ INVOICEPROOF_EDGE_HMAC_SECRET: primary, INVOICEPROOF_EDGE_HMAC_SECRET_PREVIOUS: previous }) as NodeJS.ProcessEnv;
const req = (headers: Record<string, string | string[]>) => ({ ip: '198.18.0.10', method: 'POST', originalUrl: PATH, headers });
const relay = (ip: string, key = KEY, ts = TS) => ({
  'x-invoiceproof-client-ip': ip,
  'x-invoiceproof-client-ip-ts': ts,
  'x-invoiceproof-client-ip-sig': sign(ip, key, ts),
});

describe('L5: two-key rotation on the API', () => {
  it('accepts a signature made with INVOICEPROOF_EDGE_HMAC_SECRET_PREVIOUS while it is set', () => {
    expect(clientIp.signedRelayIp(req(relay('203.0.113.5', OLD)), env(KEY, OLD), NOW)).toBe('203.0.113.5');
  });
  it('still accepts the primary key when PREVIOUS is set', () => {
    expect(clientIp.signedRelayIp(req(relay('203.0.113.5', KEY)), env(KEY, OLD), NOW)).toBe('203.0.113.5');
  });
  it('rejects the old key once PREVIOUS is removed', () => {
    expect(clientIp.signedRelayIp(req(relay('203.0.113.5', OLD)), env(KEY), NOW)).toBeNull();
  });
  it('ignores a PREVIOUS key shorter than 32 characters', () => {
    expect(clientIp.signedRelayIp(req(relay('203.0.113.5', 'short')), env(KEY, 'short'), NOW)).toBeNull();
  });
  it('PREVIOUS alone (primary unset) is not enough: fail closed', () => {
    expect(clientIp.signedRelayIp(req(relay('203.0.113.5', OLD)), env(undefined, OLD), NOW)).toBeNull();
  });
});

describe('L3: rate-limited, value-free reject signal', () => {
  const warn = vi.fn();
  beforeEach(() => {
    warn.mockClear();
    clientIp.resetRelayRejectState();
    clientIp.setRelayRejectLogger(warn);
  });

  it.each([
    ['unsigned', { 'x-invoiceproof-client-ip': '203.0.113.5' }, env(KEY)],
    ['bad-signature', { ...relay('203.0.113.5'), 'x-invoiceproof-client-ip-sig': 'f'.repeat(64) }, env(KEY)],
    ['bad-signature', { ...relay('203.0.113.5'), 'x-invoiceproof-client-ip-sig': 'zz' }, env(KEY)],
    ['stale', relay('203.0.113.5', KEY, String(Number(TS) - 61)), env(KEY)],
    ['stale', { ...relay('203.0.113.5'), 'x-invoiceproof-client-ip-ts': '1e9' }, env(KEY)],
    ['key-unset-or-short', relay('203.0.113.5'), env(undefined)],
    ['key-unset-or-short', relay('203.0.113.5', 'short'), env('short')],
    ['duplicate-header', { ...relay('203.0.113.5'), 'x-invoiceproof-client-ip': ['203.0.113.5', '203.0.113.5'] }, env(KEY)],
    ['duplicate-header', { ...relay('203.0.113.5'), 'x-invoiceproof-client-ip': '203.0.113.5, 6.6.6.6' }, env(KEY)],
    ['bad-ip', relay('not-an-ip'), env(KEY)],
  ] as const)('reason %s', (reason, headers, e) => {
    expect(clientIp.signedRelayIp(req(headers as never), e, NOW)).toBeNull();
    expect(clientIp.getRelayRejectCounts()[reason]).toBe(1);
    expect(warn).toHaveBeenCalledTimes(1);
    const line = String(warn.mock.calls[0][0]);
    expect(line).toBe(`client-ip relay rejected: ${reason}`);
  });

  it('never logs the key, the signature or the IP', () => {
    const h = { ...relay('203.0.113.77'), 'x-invoiceproof-client-ip-sig': sign('203.0.113.77', 'wrong-key-wrong-key-wrong-key-wrong') };
    clientIp.signedRelayIp(req(h), env(KEY), NOW);
    const all = JSON.stringify(warn.mock.calls);
    for (const secretish of [KEY, h['x-invoiceproof-client-ip-sig'], '203.0.113.77', '203.0.113']) {
      expect(all).not.toContain(secretish);
    }
  });

  it('logs at most once per reason per minute but counts every rejection', () => {
    const bad = { ...relay('203.0.113.5'), 'x-invoiceproof-client-ip-sig': 'f'.repeat(64) };
    for (let i = 0; i < 25; i += 1) clientIp.signedRelayIp(req(bad), env(KEY), NOW + i * 1000);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(clientIp.getRelayRejectCounts()['bad-signature']).toBe(25);
    clientIp.signedRelayIp(req(bad), env(KEY), NOW + 61_000);
    expect(warn).toHaveBeenCalledTimes(2);
  });

  it('no relay headers at all is not a rejection (direct callers stay silent)', () => {
    expect(clientIp.signedRelayIp(req({}), env(KEY), NOW)).toBeNull();
    expect(warn).not.toHaveBeenCalled();
    expect(Object.values(clientIp.getRelayRejectCounts()).reduce((a, b) => a + b, 0)).toBe(0);
  });

  it('a valid relay is not counted', () => {
    expect(clientIp.signedRelayIp(req(relay('203.0.113.5')), env(KEY), NOW)).toBe('203.0.113.5');
    expect(warn).not.toHaveBeenCalled();
  });
});

describe('L4: the signature compare is constant time', () => {
  const tse = vi.mocked(nodeCrypto.timingSafeEqual);
  beforeEach(() => {
    tse.mockClear();
  });

  it('every signature check goes through crypto.timingSafeEqual on two 32-byte buffers (valid and invalid)', () => {
    clientIp.verifyClientIpSignature({ ip: '203.0.113.5', ts: TS, sig: sign('203.0.113.5'), method: 'POST', path: PATH }, env(KEY), NOW);
    clientIp.verifyClientIpSignature({ ip: '203.0.113.5', ts: TS, sig: 'a'.repeat(64), method: 'POST', path: PATH }, env(KEY), NOW);
    expect(tse.mock.calls.length).toBeGreaterThanOrEqual(2);
    for (const [a, b] of tse.mock.calls) {
      expect((a as Buffer).length).toBe(32);
      expect((b as Buffer).length).toBe(32);
    }
  });

  it('static guard: no === / !== / .equals( / .compare( on the signature bytes in client-ip.ts', () => {
    const src = readFileSync(new URL('./client-ip.ts', import.meta.url), 'utf8');
    const start = src.indexOf('export function verifyClientIpSignature');
    expect(start).toBeGreaterThan(-1);
    const body = src.slice(start, src.indexOf('\n}\n', start));
    expect(body).toContain('timingSafeEqual(');
    expect(body).not.toMatch(/\.equals\s*\(|Buffer\.compare\s*\(|\.compare\s*\(/);
    expect(body).not.toMatch(/(sig|provided|expected|digest)[\w.()'"]*\s*[!=]==|[!=]==\s*[\w.]*(sig|provided|expected|digest)/i);
    expect(body).not.toMatch(/toString\(\s*['"]hex['"]\s*\)\s*[!=]==/);
  });
});
