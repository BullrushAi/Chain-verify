/**
 * A-M2 option (a) per Kraken AM2-M1 and RULINGS X2-X5: the HMAC-signed client-IP
 * relay at the unit level, the global throttler keyed on it, and the CORS
 * exclusion of the relay headers (behavioural, via the real app factory).
 */
import 'reflect-metadata';
import { createHmac } from 'node:crypto';

import { Controller, Get, Module, type INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import { SkipThrottle, Throttle } from '@nestjs/throttler';
import type express from 'express';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { createConfiguredApp } from '../app-factory.js';
import {
  CLIENT_IP_HEADER,
  CLIENT_IP_SIG_HEADER,
  CLIENT_IP_TS_HEADER,
  EDGE_HMAC_SECRET_ENV,
  MIN_EDGE_HMAC_SECRET_LENGTH,
  resolveClientIp,
  signedRelayIp,
  verifyClientIpSignature,
} from './client-ip.js';
import { corsOptionsDelegate } from './cors.js';
import { RateLimitingModule } from './rate-limiting.module.js';

const KEY = 'synthetic-test-only-hmac-key-0000000000'; // test-only, not a real secret
const env = (v?: string) => ({ [EDGE_HMAC_SECRET_ENV]: v }) as NodeJS.ProcessEnv;
const NOW = 1_794_770_000_000; // fixed clock (ms)
const TS = String(Math.floor(NOW / 1000));

function sign(ip: string, ts: string, method: string, path: string, key = KEY): string {
  return createHmac('sha256', key).update(`${ip}|${ts}|${method}|${path}`).digest('hex');
}
function relayHeaders(ip: string, opts: { ts?: string; method?: string; path?: string; key?: string } = {}) {
  const ts = opts.ts ?? TS;
  return {
    [CLIENT_IP_HEADER]: ip,
    [CLIENT_IP_TS_HEADER]: ts,
    [CLIENT_IP_SIG_HEADER]: sign(ip, ts, opts.method ?? 'POST', opts.path ?? '/api/invoice-proof/scan', opts.key),
  };
}
// req.ip plays a forged-XFF result (H-M2: never read); the socket peer is the fallback.
const req = (headers: Record<string, string | string[]>, extra: Record<string, string> = {}) => ({
  ip: '6.6.6.6',
  socket: { remoteAddress: '::ffff:198.18.0.10' },
  method: 'POST',
  originalUrl: '/api/invoice-proof/scan?email=a%40b.co',
  headers,
  ...extra,
});

describe('verifyClientIpSignature / signedRelayIp (AM2-M1, X3)', () => {
  it('golden vector shared with apps/web/src/lib/invoice-proof/proxy.test.ts', () => {
    const golden = '6cefd75f5b9a7971eb0e8194b75a388579818cf01061c714812b28be99c922ff';
    expect(sign('203.0.113.9', '1794770000', 'POST', '/api/invoice-proof/scan')).toBe(golden);
    expect(
      verifyClientIpSignature(
        { ip: '203.0.113.9', ts: '1794770000', sig: golden, method: 'POST', path: '/api/invoice-proof/scan' },
        env(KEY),
        1_794_770_000_000,
      ),
    ).toBe(true);
  });

  it('accepts a valid signature inside the 60 s window', () => {
    expect(MIN_EDGE_HMAC_SECRET_LENGTH).toBeLessThanOrEqual(KEY.length);
    expect(signedRelayIp(req(relayHeaders('203.0.113.5')), env(KEY), NOW)).toBe('203.0.113.5');
  });
  it('signs METHOD and path (query excluded): a signature for another route or method is refused', () => {
    expect(signedRelayIp(req(relayHeaders('203.0.113.5', { path: '/api/invoice-proof/scan-pdf' })), env(KEY), NOW)).toBeNull();
    expect(signedRelayIp(req(relayHeaders('203.0.113.5', { method: 'GET' })), env(KEY), NOW)).toBeNull();
  });
  it('unsigned / bad signature / wrong key / tampered ip -> refused', () => {
    expect(signedRelayIp(req({ [CLIENT_IP_HEADER]: '203.0.113.5' }), env(KEY), NOW)).toBeNull();
    expect(signedRelayIp(req({ ...relayHeaders('203.0.113.5'), [CLIENT_IP_SIG_HEADER]: 'f'.repeat(64) }), env(KEY), NOW)).toBeNull();
    expect(signedRelayIp(req({ ...relayHeaders('203.0.113.5'), [CLIENT_IP_SIG_HEADER]: 'zz' }), env(KEY), NOW)).toBeNull();
    expect(signedRelayIp(req(relayHeaders('203.0.113.5', { key: `${KEY}-other` })), env(KEY), NOW)).toBeNull();
    expect(signedRelayIp(req({ ...relayHeaders('203.0.113.5'), [CLIENT_IP_HEADER]: '203.0.113.6' }), env(KEY), NOW)).toBeNull();
  });
  it('stale or future timestamps beyond 60 s -> refused; within 60 s -> accepted', () => {
    const at = (offset: number) => String(Number(TS) + offset);
    expect(signedRelayIp(req(relayHeaders('203.0.113.5', { ts: at(-61) })), env(KEY), NOW)).toBeNull();
    expect(signedRelayIp(req(relayHeaders('203.0.113.5', { ts: at(61) })), env(KEY), NOW)).toBeNull();
    expect(signedRelayIp(req(relayHeaders('203.0.113.5', { ts: at(-60) })), env(KEY), NOW)).toBe('203.0.113.5');
    expect(signedRelayIp(req(relayHeaders('203.0.113.5', { ts: '1e9' })), env(KEY), NOW)).toBeNull();
  });
  it('secret unset, empty or < 32 chars -> refused (fail closed)', () => {
    expect(signedRelayIp(req(relayHeaders('203.0.113.5')), env(undefined), NOW)).toBeNull();
    expect(signedRelayIp(req(relayHeaders('203.0.113.5')), env(''), NOW)).toBeNull();
    expect(signedRelayIp(req(relayHeaders('203.0.113.5', { key: 'short' })), env('short'), NOW)).toBeNull();
  });
  it('non-IP, repeated or comma-joined values -> refused even when correctly signed', () => {
    expect(signedRelayIp(req(relayHeaders('not-an-ip')), env(KEY), NOW)).toBeNull();
    expect(signedRelayIp(req(relayHeaders('203.0.113.5, 6.6.6.6')), env(KEY), NOW)).toBeNull();
    const h = relayHeaders('203.0.113.5');
    expect(signedRelayIp(req({ ...h, [CLIENT_IP_HEADER]: ['203.0.113.5', '203.0.113.5'] }), env(KEY), NOW)).toBeNull();
  });
  it('re-reads the key per call (rotation without a code change)', () => {
    const e = env(KEY);
    const h = relayHeaders('203.0.113.5');
    expect(signedRelayIp(req(h), e, NOW)).toBe('203.0.113.5');
    e[EDGE_HMAC_SECRET_ENV] = `${KEY}-rotated`;
    expect(signedRelayIp(req(h), e, NOW)).toBeNull();
  });
  it('verifyClientIpSignature never throws on odd lengths', () => {
    expect(verifyClientIpSignature({ ip: '1.2.3.4', ts: TS, sig: 'ab', method: 'POST', path: '/' }, env(KEY), NOW)).toBe(false);
  });
});

describe('resolveClientIp (X3, X5, AM2-L1/L2)', () => {
  it('falls back to the direct identity (socket peer here, never req.ip) on any relay failure', () => {
    expect(resolveClientIp(req({}), env(KEY), NOW)).toBe('198.18.0.10');
    expect(resolveClientIp(req({ [CLIENT_IP_HEADER]: '203.0.113.5' }), env(KEY), NOW)).toBe('198.18.0.10');
  });
  it('normalizes and /64-buckets the signed visitor IP', () => {
    expect(resolveClientIp(req(relayHeaders('::ffff:203.0.113.5')), env(KEY), NOW)).toBe('203.0.113.5');
    expect(resolveClientIp(req(relayHeaders('2001:DB8:1:2::7')), env(KEY), NOW)).toBe('2001:db8:1:2::/64');
  });
});

// Throttler probe (decorators applied as calls; specs are not decorator-compiled).
class ProbeController {
  scan() {
    return { ok: true };
  }
}
Controller('probe')(ProbeController);
{
  const proto = ProbeController.prototype;
  const d = Object.getOwnPropertyDescriptor(proto, 'scan')!;
  for (const dec of [Get('scan'), SkipThrottle({ default: true, strict: true }), Throttle({ public: { ttl: 60000, limit: 2 } })]) {
    dec(proto, 'scan', d);
  }
}

describe('global throttler keys on the resolved client IP (per-IP limits)', () => {
  let app: INestApplication;
  const saved = process.env[EDGE_HMAC_SECRET_ENV];
  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({ imports: [RateLimitingModule], controllers: [ProbeController] }).compile();
    app = moduleRef.createNestApplication();
    (app.getHttpAdapter().getInstance() as express.Express).set('trust proxy', 1);
    await app.init();
  });
  afterAll(async () => {
    await app?.close();
  });
  beforeEach(() => {
    process.env[EDGE_HMAC_SECRET_ENV] = KEY;
  });
  afterEach(() => {
    if (saved === undefined) delete process.env[EDGE_HMAC_SECRET_ENV];
    else process.env[EDGE_HMAC_SECRET_ENV] = saved;
  });

  const viaWeb = (visitor: string, signed: boolean) => {
    const ts = String(Math.floor(Date.now() / 1000));
    const r = request(app.getHttpServer()).get('/probe/scan').set('True-Client-IP', '198.18.0.20').set(CLIENT_IP_HEADER, visitor);
    return signed ? r.set(CLIENT_IP_TS_HEADER, ts).set(CLIENT_IP_SIG_HEADER, sign(visitor, ts, 'GET', '/probe/scan')) : r;
  };

  it('signed visitors get separate buckets; the same visitor is limited', async () => {
    await viaWeb('203.0.113.31', true).expect(200);
    await viaWeb('203.0.113.31', true).expect(200);
    await viaWeb('203.0.113.31', true).expect(429);
    await viaWeb('203.0.113.32', true).expect(200);
  });

  it('unsigned visitor headers are ignored: one shared edge-address bucket', async () => {
    await viaWeb('203.0.113.41', false).expect(200);
    await viaWeb('203.0.113.42', false).expect(200);
    await viaWeb('203.0.113.43', false).expect(429);
  });

  it('H-M2: a direct caller cannot rotate a forged leftmost XFF to escape the limit', async () => {
    const s = app.getHttpServer();
    // Observed live chain shape: caller XFF kept on the left, edge appends after it.
    const xff = (forged: string) => `${forged},203.0.113.51, 172.68.0.1, 10.0.0.1`;
    await request(s).get('/probe/scan').set('True-Client-IP', '203.0.113.51').set('X-Forwarded-For', xff('6.6.6.1')).expect(200);
    await request(s).get('/probe/scan').set('True-Client-IP', '203.0.113.51').set('X-Forwarded-For', xff('6.6.6.2')).expect(200);
    await request(s).get('/probe/scan').set('True-Client-IP', '::ffff:203.0.113.51').set('X-Forwarded-For', xff('6.6.6.3')).expect(429);
  });

  it('H-M2: without the edge header, forged XFF values share the socket-peer bucket', async () => {
    const s = app.getHttpServer();
    await request(s).get('/probe/scan').set('X-Forwarded-For', '6.6.7.1').expect(200);
    await request(s).get('/probe/scan').set('X-Forwarded-For', '6.6.7.2').expect(200);
    await request(s).get('/probe/scan').set('X-Forwarded-For', '6.6.7.3').expect(429);
  });

  it('an IPv6 client cannot rotate inside its /64 (AM2-L2)', async () => {
    const s = app.getHttpServer();
    await request(s).get('/probe/scan').set('True-Client-IP', '2001:db8:9:9::1').expect(200);
    await request(s).get('/probe/scan').set('True-Client-IP', '2001:db8:9:9::2').expect(200);
    await request(s).get('/probe/scan').set('True-Client-IP', '2001:db8:9:9::3').expect(429);
  });
});

class EmptyModule {}
Module({})(EmptyModule);

describe('CORS never allows the relay headers (X2)', () => {
  const RELAY = [CLIENT_IP_HEADER, CLIENT_IP_TS_HEADER, CLIENT_IP_SIG_HEADER];
  const ACRH = `content-type, authorization, ${RELAY.join(', ')}`;
  async function preflight(app: INestApplication, acrh: string) {
    await app.init();
    try {
      return await request(app.getHttpServer())
        .options('/api/invoice-proof/scan')
        .set('Origin', 'https://evil.example')
        .set('Access-Control-Request-Method', 'POST')
        .set('Access-Control-Request-Headers', acrh);
    } finally {
      await app.close();
    }
  }
  const base = () => NestFactory.create(EmptyModule, { cors: true, logger: false });

  it('base config `cors: true` reflects them (the gap this closes)', async () => {
    const res = await preflight(await base(), ACRH);
    expect(String(res.headers['access-control-allow-headers']).toLowerCase()).toContain(CLIENT_IP_HEADER);
  });

  it('the real app factory drops all three relay headers and keeps the rest', async () => {
    const res = await preflight(await createConfiguredApp(EmptyModule), ACRH);
    const allowed = String(res.headers['access-control-allow-headers'] ?? '').toLowerCase();
    for (const h of RELAY) expect(allowed.split(/\s*,\s*/)).not.toContain(h);
    expect(allowed).toContain('content-type');
    expect(allowed).toContain('authorization');
    expect(res.headers['access-control-allow-origin']).toBe('*');
  });

  it('otherwise behaves exactly like `cors: true`', async () => {
    const acrh = 'content-type, x-chain-verify-api-key';
    const a = await preflight(await base(), acrh);
    const b = await preflight(await NestFactory.create(EmptyModule, { cors: corsOptionsDelegate, logger: false }), acrh);
    for (const h of ['access-control-allow-origin', 'access-control-allow-methods', 'access-control-allow-headers', 'vary']) {
      expect(b.headers[h]).toBe(a.headers[h]);
    }
    expect(b.status).toBe(a.status);
  });
});
