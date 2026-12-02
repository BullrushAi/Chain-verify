/**
 * Kraken AM2-L3: behavioural wiring test. Builds the app through the same factory
 * main.ts uses and checks the effective `trust proxy` and resulting req.ip, plus a
 * whitespace-tolerant structural guard that `trust proxy` is set in exactly one
 * place, so a second `app.set('trust proxy', 2)` anywhere (KM5) fails.
 */
import 'reflect-metadata';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

import { Controller, Get, Module, Req, type INestApplication } from '@nestjs/common';
import request from 'supertest';
import { afterEach, describe, expect, it } from 'vitest';

import { createConfiguredApp } from './app-factory.js';

class ProbeController {
  ip(req: { ip?: string }) {
    return { ip: req.ip };
  }
}
Controller('probe')(ProbeController);
{
  const proto = ProbeController.prototype;
  const d = Object.getOwnPropertyDescriptor(proto, 'ip')!;
  Get('ip')(proto, 'ip', d);
  Req()(proto, 'ip', 0);
}
class ProbeModule {}
Module({ controllers: [ProbeController] })(ProbeModule);

const SRC = fileURLToPath(new URL('.', import.meta.url));

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return sourceFiles(p);
    return /\.ts$/.test(name) && !/\.(spec|test)\.ts$/.test(name) ? [p] : [];
  });
}

describe('createConfiguredApp (the factory main.ts uses)', () => {
  const saved = process.env.TRUST_PROXY_HOPS;
  let app: INestApplication | undefined;
  afterEach(async () => {
    await app?.close();
    app = undefined;
    if (saved === undefined) delete process.env.TRUST_PROXY_HOPS;
    else process.env.TRUST_PROXY_HOPS = saved;
  });

  async function probe(hopsEnv: string | undefined, xff: string) {
    if (hopsEnv === undefined) delete process.env.TRUST_PROXY_HOPS;
    else process.env.TRUST_PROXY_HOPS = hopsEnv;
    app = await createConfiguredApp(ProbeModule);
    await app.init();
    const res = await request(app.getHttpServer()).get('/probe/ip').set('X-Forwarded-For', xff);
    return { setting: app.getHttpAdapter().getInstance().get('trust proxy'), ip: res.body.ip as string };
  }

  it.each([
    [undefined, 1, '203.0.113.9'],
    ['1', 1, '203.0.113.9'],
    ['garbage', 1, '203.0.113.9'],
    ['2', 2, '6.6.6.6'],
  ])('TRUST_PROXY_HOPS=%j -> trust proxy %d, req.ip %s for "6.6.6.6, 203.0.113.9"', async (env, hops, ip) => {
    const r = await probe(env, '6.6.6.6, 203.0.113.9');
    expect(r.setting).toBe(hops);
    expect(r.ip).toBe(ip);
  });

  it('TRUST_PROXY_HOPS=0 ignores X-Forwarded-For', async () => {
    const r = await probe('0', '6.6.6.6, 203.0.113.9');
    expect(r.setting).toBe(0);
    expect(r.ip).toMatch(/127\.0\.0\.1|::1/);
  });

  it('default production config: the forged leftmost entry never becomes req.ip', async () => {
    expect((await probe(undefined, '6.6.6.6, 203.0.113.9')).ip).not.toBe('6.6.6.6');
  });

  it('`trust proxy` is set in exactly one source file (common/trust-proxy.ts), exactly once', () => {
    const hits = sourceFiles(SRC).flatMap((file) => {
      const n = (readFileSync(file, 'utf8').match(/\.(?:set|enable|disable)\(\s*['"`]\s*trust\s+proxy/gi) ?? []).length;
      return n ? [[relative(SRC, file).replace(/\\/g, '/'), n] as const] : [];
    });
    expect(hits).toEqual([['common/trust-proxy.ts', 1]]);
  });

  it('main.ts builds the app only through createConfiguredApp', () => {
    const main = readFileSync(join(SRC, 'main.ts'), 'utf8');
    expect(main).toMatch(/createConfiguredApp\s*\(\s*AppModule\s*\)/);
    expect(main).not.toMatch(/NestFactory/);
  });
});
