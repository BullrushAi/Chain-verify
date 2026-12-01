import 'reflect-metadata';

import { request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';

import type { NestExpressApplication } from '@nestjs/platform-express';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import { APTRIA_BROKER_ENV as ENV } from './broker-config.js';
import { hideBrokerTables, holdBrokerDbFileLock, openTestDb, resetBrokerTables, restoreHiddenBrokerTables, testDbUrl, type TestDb } from './__tests__/db.js';
import { ed25519, makeInstall, publicPem, tempDir, writeRegistry } from './__tests__/support.js';

/**
 * C3 / A-H4 with the REAL AppModule built by the host's createConfiguredApp (app-factory.ts), as main.ts does: a broker configuration fault
 * never stops the host from booting, and /api/usage and /api/verify answer exactly as they do with
 * the broker off. Private loopback Postgres only.
 */
const url = testDbUrl();
const suite = url === null ? describe.skip : describe;

const BROKER_KEYS = Object.values(ENV);

function get(port: number, method: string, path: string, headers: Record<string, string> = {}, body?: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: '127.0.0.1', port, method, path, headers: body === undefined ? headers : { ...headers, 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)) } }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

suite('C3: the host boots and serves with any broker configuration', () => {
  let db: TestDb;
  let registryFile: string;
  let dispose: () => void;
  let authorityPem: string;
  let app: NestExpressApplication | undefined;
  const saved = new Map<string, string | undefined>();

  holdBrokerDbFileLock(url); // H1: first hook, so no other DB spec file runs while this one does

  beforeAll(async () => {
    db = openTestDb(url as string);
    await resetBrokerTables(db.prisma);
    process.env.DATABASE_URL = url as string;
    const t = tempDir();
    dispose = t.dispose;
    registryFile = join(t.dir, 'registry.json');
    const authority = ed25519();
    authorityPem = publicPem(authority.publicKey);
    writeRegistry(registryFile, authority.privateKey, 1, [makeInstall()]);
    for (const key of [...BROKER_KEYS, 'TRUST_PROXY_HOPS', 'NODE_TLS_REJECT_UNAUTHORIZED']) saved.set(key, process.env[key]);
  });

  afterEach(async () => {
    await app?.close();
    app = undefined;
    restoreEnv();
  });

  afterAll(async () => {
    dispose();
    await db.prisma.$disconnect();
  });

  /** Boots the real AppModule exactly as main.ts does (createConfiguredApp), with a fresh module graph for this env. */
  function restoreEnv(): void {
    for (const [key, value] of saved) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }

  async function bootHost(env: Record<string, string | undefined>): Promise<number> {
    // Each boot starts from the saved env, so one fault case never leaks into the next.
    restoreEnv();
    for (const [key, value] of Object.entries(env)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    vi.resetModules();
    const { AppModule } = await import('../../app.module.js');
    const { createConfiguredApp } = await import('../../app-factory.js');
    const created = await createConfiguredApp(AppModule);
    created.useLogger(false);
    created.setGlobalPrefix('api');
    await created.listen(0, '127.0.0.1');
    app = created;
    return (created.getHttpServer().address() as AddressInfo).port;
  }

  async function hostAnswers(port: number) {
    const usage = await get(port, 'GET', '/api/usage');
    const verify = await get(port, 'POST', '/api/verify', {}, JSON.stringify({ source_type: 'workflow_event', output: { a: 1 } }));
    const health = await get(port, 'GET', '/api/aptria/v1/health');
    return { usage: usage.status, usageBody: usage.body, verify: verify.status, verifyBody: verify.body, brokerHealth: health.status };
  }

  it('flag off, flag on with faults, and flag on healthy: /api/usage and /api/verify are unchanged', async () => {
    const off = await hostAnswers(await bootHost({ [ENV.enabled]: undefined }));
    expect(off.brokerHealth).toBe(404);
    expect(off.verify).toBe(401);
    expect(off.usage).toBeLessThan(500);

    const faults: Array<Record<string, string | undefined>> = [
      { [ENV.enabled]: 'true' },
      { [ENV.enabled]: 'true', [ENV.enrollmentPublicKey]: 'garbage', [ENV.registryFile]: registryFile },
      { [ENV.enabled]: 'true', [ENV.enrollmentPublicKey]: authorityPem, [ENV.registryFile]: 'Z:/missing.json' },
      { [ENV.enabled]: 'true', [ENV.enrollmentPublicKey]: authorityPem, [ENV.registryFile]: registryFile, NODE_TLS_REJECT_UNAUTHORIZED: '0' },
      { [ENV.enabled]: 'true', [ENV.enrollmentPublicKey]: authorityPem, [ENV.registryFile]: registryFile, [ENV.maxConcurrent]: '-3' },
    ];
    for (const env of faults) {
      const port = await bootHost(env);
      const on = await hostAnswers(port);
      expect({ ...on, brokerHealth: undefined }).toEqual({ ...off, brokerHealth: undefined });
      expect(on.brokerHealth).toBe(503);
      await app?.close();
      app = undefined;
    }

    const healthy = await hostAnswers(await bootHost({ [ENV.enabled]: 'true', [ENV.enrollmentPublicKey]: authorityPem, [ENV.registryFile]: registryFile }));
    expect({ ...healthy, brokerHealth: undefined }).toEqual({ ...off, brokerHealth: undefined });
    expect(healthy.brokerHealth).toBe(200);
    await app?.close();
    app = undefined;

    // HM2F-M2: an explicit TRUST_PROXY_HOPS (including values that used to be a mount gate) still leaves the host routes unchanged.
    const explicit = await hostAnswers(await bootHost({ [ENV.enabled]: 'true', [ENV.enrollmentPublicKey]: authorityPem, [ENV.registryFile]: registryFile, TRUST_PROXY_HOPS: '2' }));
    expect({ ...explicit, brokerHealth: undefined }).toEqual({ ...off, brokerHealth: undefined });
    expect(explicit.brokerHealth).toBe(200);
  });

  it('Kraken A-M2 FINAL (1): broker routes sit on the host app from createConfiguredApp and inherit its CORS; Origin is refused in front of it', async () => {
    const port = await bootHost({ [ENV.enabled]: 'true', [ENV.enrollmentPublicKey]: authorityPem, [ENV.registryFile]: registryFile });
    const { AptriaBrokerService } = await import('./aptria-broker.service.js');
    // Same app instance: the broker service resolves from the app main.ts builds, and the host and
    // broker routes answer on the one server it listens on.
    expect(app?.get(AptriaBrokerService, { strict: false })).toBeDefined();
    expect((await get(port, 'GET', '/api/aptria/v1/health')).status).toBe(200);
    expect((await get(port, 'GET', '/api/usage')).status).toBeLessThan(500);

    const preflight = (path: string) =>
      new Promise<{ status: number; headers: Record<string, string | string[] | undefined> }>((resolve, reject) => {
        const req = httpRequest(
          { host: '127.0.0.1', port, method: 'OPTIONS', path, headers: { origin: 'https://evil.example', 'access-control-request-method': 'POST', 'access-control-request-headers': 'content-type, x-invoiceproof-client-ip' } },
          (res) => {
            res.resume();
            res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers }));
          },
        );
        req.on('error', reject);
        req.end();
      });
    // The host's CORS delegate (common/cors.ts) is live on this app: the relay header is never granted.
    const host = await preflight('/api/verify');
    expect(host.status).toBe(204);
    expect(String(host.headers['access-control-allow-headers'] ?? '').toLowerCase()).not.toContain('x-invoiceproof-client-ip');
    // Broker paths: the C16 gate runs before that same CORS middleware and refuses any Origin with no grant.
    const broker = await preflight('/api/aptria/v1/proof/verify');
    expect(broker.status).toBe(403);
    expect(broker.headers['access-control-allow-origin']).toBeUndefined();
  });

  it('C3 (Kraken M2-i): flag on but the broker tables are missing: disabled mode STORE_UNAVAILABLE, /api/usage and /api/verify unchanged', async () => {
    const off = await hostAnswers(await bootHost({ [ENV.enabled]: undefined }));
    await app?.close();
    app = undefined;
    await hideBrokerTables(db.prisma);
    try {
      const on = await hostAnswers(await bootHost({ [ENV.enabled]: 'true', [ENV.enrollmentPublicKey]: authorityPem, [ENV.registryFile]: registryFile }));
      expect({ ...on, brokerHealth: undefined }).toEqual({ ...off, brokerHealth: undefined });
      expect(on.brokerHealth).toBe(503);
      const { AptriaBrokerService } = await import('./aptria-broker.service.js');
      expect(app?.get(AptriaBrokerService, { strict: false }).status()).toEqual({ enabled: false, reason: 'STORE_UNAVAILABLE' });
    } finally {
      await app?.close();
      app = undefined;
      await restoreHiddenBrokerTables(db.prisma);
    }
  });


  it('HM2F-M2: TRUST_PROXY_HOPS=0 or invalid still mounts (identity no longer uses req.ip)', async () => {
    const off = await hostAnswers(await bootHost({ [ENV.enabled]: undefined }));
    expect(off.brokerHealth).toBe(404);
    await app?.close();
    app = undefined;
    for (const hops of ['0', 'abc', '-1', '1.5']) {
      const on = await hostAnswers(await bootHost({ [ENV.enabled]: 'true', [ENV.enrollmentPublicKey]: authorityPem, [ENV.registryFile]: registryFile, TRUST_PROXY_HOPS: hops }));
      expect({ ...on, brokerHealth: undefined }).toEqual({ ...off, brokerHealth: undefined });
      expect(on.brokerHealth).toBe(200);
      await app?.close();
      app = undefined;
    }
  });

  it('the broker module never builds its own app or CORS (no NestFactory, no enableCors)', async () => {
    const { readdirSync, readFileSync } = await import('node:fs');
    const dir = new URL('.', import.meta.url);
    for (const name of readdirSync(dir).filter((n) => n.endsWith('.ts') && !n.endsWith('.spec.ts'))) {
      const text = readFileSync(new URL(name, dir), 'utf8');
      expect({ name, hit: /\.enableCors\(|NestFactory\.create\(|\.createNestApplication\(/.test(text) }).toEqual({ name, hit: false });
    }
  });
});
