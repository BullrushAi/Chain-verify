/**
 * H-M2 (Kraken CYCLE-01-RULING-CV-HM2-XFF): direct-caller identity on the chain
 * shapes measured live on 2026-11-15 (L1/HM2-EDGE-FIX.md, L1/hm2-edge-evidence/):
 *
 *   (a) no extra headers   XFF "<real>, <cf-edge>, <render-10.x>"; True-Client-IP = real
 *   (b) forged XFF         XFF "<forged...>,<real>, <cf-edge>, <render-10.x>"; True-Client-IP = real
 *   (c) forged edge hdrs   True-Client-IP overwritten with real; X-Real-IP stripped;
 *                          CF-Connecting-IP forgery refused by Cloudflare (error 1000)
 *
 * Live, the old `req.ip` (trust proxy = 1) followed the leftmost forged entry, so the
 * resolver trusts only True-Client-IP, else the socket peer. All addresses are
 * TEST-NET / documentation ranges (RFC 5737, RFC 3849) or private.
 */
import 'reflect-metadata';
import { createHmac } from 'node:crypto';

import { Controller, Get, Module, Req } from '@nestjs/common';
import type { Request } from 'express';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { createConfiguredApp } from '../app-factory.js';
import {
  CLIENT_IP_HEADER,
  CLIENT_IP_SIG_HEADER,
  CLIENT_IP_TS_HEADER,
  EDGE_CLIENT_IP_HEADER,
  EDGE_HMAC_SECRET_ENV,
  directClientIp,
  edgeClientIp,
  getEdgeMissingCount,
  resetEdgeMissing,
  resolveClientIp,
  setEdgeMissingLogger,
  socketPeerIp,
} from './client-ip.js';

const REAL = '203.0.113.77';
const CF_EDGE = '172.68.0.1';
const RENDER = '10.30.0.1';
const PEER = '10.30.0.2';
const KEY = 'synthetic-test-only-hmac-key-0000000000'; // test-only, not a real secret
const NOW = 1_794_770_000_000;
const TS = String(Math.floor(NOW / 1000));

type H = Record<string, string | string[]>;
const mk = (headers: H, ip = '198.51.100.61') => ({
  ip, // what `trust proxy` produced live: the forged value. Must never be used.
  method: 'POST',
  originalUrl: '/api/invoice-proof/scan',
  headers,
  socket: { remoteAddress: `::ffff:${PEER}` },
});
const chain = (forged?: string) => `${forged ? `${forged},` : ''}${REAL}, ${CF_EDGE}, ${RENDER}`;
const sign = (ip: string, ts = TS) =>
  createHmac('sha256', KEY).update(`${ip}|${ts}|POST|/api/invoice-proof/scan`).digest('hex');
const env = { [EDGE_HMAC_SECRET_ENV]: KEY } as NodeJS.ProcessEnv;

let logs: string[] = [];
beforeEach(() => {
  logs = [];
  resetEdgeMissing();
  setEdgeMissingLogger((m) => logs.push(m));
});
afterEach(() => resetEdgeMissing());

describe('observed chain shapes', () => {
  it('(a) no extra headers: the edge client address', () => {
    expect(resolveClientIp(mk({ 'x-forwarded-for': chain(), [EDGE_CLIENT_IP_HEADER]: REAL }), env, NOW)).toBe(REAL);
  });
  it('(b) forged single XFF entry is ignored', () => {
    expect(resolveClientIp(mk({ 'x-forwarded-for': chain('198.51.100.61'), [EDGE_CLIENT_IP_HEADER]: REAL }), env, NOW)).toBe(REAL);
  });
  it('(b) forged XFF list is ignored', () => {
    const r = mk({ 'x-forwarded-for': chain('203.0.113.72, 198.51.100.73'), [EDGE_CLIENT_IP_HEADER]: REAL }, '203.0.113.72');
    expect(resolveClientIp(r, env, NOW)).toBe(REAL);
  });
  it('(c) forged X-Real-IP / CF-Connecting-IP never become the identity', () => {
    const r = mk({ 'x-forwarded-for': chain(), [EDGE_CLIENT_IP_HEADER]: REAL, 'x-real-ip': '198.51.100.65', 'cf-connecting-ip': '198.51.100.63' });
    expect(resolveClientIp(r, env, NOW)).toBe(REAL);
  });
  it('(c) a forged True-Client-IP reaches the app already replaced by the edge, so rotating it is not possible', () => {
    // The edge overwrites the header; every request from one client carries the same value.
    const ids = ['198.51.100.64', '198.51.100.65'].map(() => resolveClientIp(mk({ [EDGE_CLIENT_IP_HEADER]: REAL }), env, NOW));
    expect(new Set(ids)).toEqual(new Set([REAL]));
  });
  it('the old req.ip value (forged leftmost) is never read', () => {
    expect(directClientIp(mk({ [EDGE_CLIENT_IP_HEADER]: REAL }, '198.51.100.99'), NOW)).toBe(REAL);
    expect(directClientIp(mk({}, '198.51.100.99'), NOW)).toBe(PEER);
  });
});

describe('header missing or malformed: socket peer, never XFF', () => {
  it('missing True-Client-IP -> socket peer (normalized), even with a forged XFF', () => {
    expect(resolveClientIp(mk({ 'x-forwarded-for': chain('198.51.100.61') }), env, NOW)).toBe(PEER);
  });
  it.each([
    ['empty', ''],
    ['comma list', `198.51.100.61, ${REAL}`],
    ['not an IP', 'unknown'],
    ['bracketed', `[2001:db8::1]`],
    ['with port', `${REAL}:443`],
  ])('%s -> socket peer', (_n, v) => {
    expect(edgeClientIp(mk({ [EDGE_CLIENT_IP_HEADER]: v }))).toBeNull();
    expect(directClientIp(mk({ [EDGE_CLIENT_IP_HEADER]: v }), NOW)).toBe(PEER);
  });
  it('repeated header (array) -> socket peer', () => {
    expect(directClientIp(mk({ [EDGE_CLIENT_IP_HEADER]: ['198.51.100.61', REAL] }), NOW)).toBe(PEER);
  });
  it('no socket either -> "unknown"', () => {
    expect(socketPeerIp({ headers: {} })).toBe('unknown');
    expect(resolveClientIp(null)).toBe('unknown');
  });
  it('counts every fallback and logs at most once per minute, with no address in the line', () => {
    directClientIp(mk({}), NOW);
    directClientIp(mk({}), NOW + 1_000);
    directClientIp(mk({}), NOW + 61_000);
    expect(getEdgeMissingCount()).toBe(3);
    expect(logs).toHaveLength(2);
    for (const l of logs) expect(l).not.toMatch(/\d+\.\d+\.\d+\.\d+|::/);
  });
  it('a valid edge header is not counted as a fallback', () => {
    directClientIp(mk({ [EDGE_CLIENT_IP_HEADER]: REAL }), NOW);
    expect(getEdgeMissingCount()).toBe(0);
    expect(logs).toHaveLength(0);
  });
});

describe('IPv6', () => {
  it('canonicalizes and buckets by /64', () => {
    expect(resolveClientIp(mk({ [EDGE_CLIENT_IP_HEADER]: '2001:DB8:aa:bb:0:0:0:7' }), env, NOW)).toBe('2001:db8:aa:bb::/64');
    expect(resolveClientIp(mk({ [EDGE_CLIENT_IP_HEADER]: '2001:db8:aa:bb::8' }), env, NOW)).toBe('2001:db8:aa:bb::/64');
  });
  it('IPv4-mapped IPv6 and plain IPv4 share one key', () => {
    expect(resolveClientIp(mk({ [EDGE_CLIENT_IP_HEADER]: `::ffff:${REAL}` }), env, NOW)).toBe(REAL);
  });
  it('IPv6 socket peer fallback is /64-bucketed', () => {
    const r = { headers: { 'x-forwarded-for': '198.51.100.61' }, socket: { remoteAddress: '2001:db8:1:2::9' } };
    expect(resolveClientIp(r, env, NOW)).toBe('2001:db8:1:2::/64');
  });
});

describe('HMAC web relay precedence unchanged', () => {
  it('a valid signed relay wins over True-Client-IP (the web server egress)', () => {
    const r = mk({ [EDGE_CLIENT_IP_HEADER]: '198.18.0.10', [CLIENT_IP_HEADER]: REAL, [CLIENT_IP_TS_HEADER]: TS, [CLIENT_IP_SIG_HEADER]: sign(REAL) });
    expect(resolveClientIp(r, env, NOW)).toBe(REAL);
  });
  it('an unsigned or badly signed relay falls back to True-Client-IP', () => {
    expect(resolveClientIp(mk({ [EDGE_CLIENT_IP_HEADER]: '198.18.0.10', [CLIENT_IP_HEADER]: REAL }), env, NOW)).toBe('198.18.0.10');
    const bad = mk({ [EDGE_CLIENT_IP_HEADER]: '198.18.0.10', [CLIENT_IP_HEADER]: REAL, [CLIENT_IP_TS_HEADER]: TS, [CLIENT_IP_SIG_HEADER]: '0'.repeat(64) });
    expect(resolveClientIp(bad, env, NOW)).toBe('198.18.0.10');
  });
});

// Real production bootstrap (createConfiguredApp: default TRUST_PROXY_HOPS) over a socket.
class IpProbe {
  ip(req: Request) {
    return { reqIp: req.ip, resolved: resolveClientIp(req) };
  }
}
Controller('probe')(IpProbe);
{
  const d = Object.getOwnPropertyDescriptor(IpProbe.prototype, 'ip')!;
  Get('ip')(IpProbe.prototype, 'ip', d);
  Req()(IpProbe.prototype, 'ip', 0);
}
class ProbeModule {}
Module({ controllers: [IpProbe] })(ProbeModule);

describe('production bootstrap: forged headers never change the resolved identity', () => {
  const saved = process.env.TRUST_PROXY_HOPS;
  afterEach(() => {
    if (saved === undefined) delete process.env.TRUST_PROXY_HOPS;
    else process.env.TRUST_PROXY_HOPS = saved;
  });
  it('forged XFF, X-Real-IP, CF-Connecting-IP with a real True-Client-IP -> True-Client-IP', async () => {
    delete process.env.TRUST_PROXY_HOPS;
    const app = await createConfiguredApp(ProbeModule);
    await app.init();
    try {
      const res = await request(app.getHttpServer())
        .get('/probe/ip')
        .set('X-Forwarded-For', '198.51.100.61')
        .set('X-Real-IP', '198.51.100.65')
        .set('CF-Connecting-IP', '198.51.100.63')
        .set('True-Client-IP', REAL);
      expect(res.body.resolved).toBe(REAL);
      // Shows why req.ip is not used: with one trusted hop it is the forged value here.
      expect(res.body.reqIp).toBe('198.51.100.61');
      const noEdge = await request(app.getHttpServer()).get('/probe/ip').set('X-Forwarded-For', '198.51.100.61');
      expect(noEdge.body.resolved).toMatch(/^(127\.0\.0\.1|::1)$/);
    } finally {
      await app.close();
    }
  });
});
