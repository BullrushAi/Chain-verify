import 'reflect-metadata';

import { request as httpRequest, type IncomingHttpHeaders } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';

import { BadRequestException, ServiceUnavailableException } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import { RateLimitingModule } from '../../common/rate-limiting.module.js';
import { corsOptionsDelegate } from '../../common/cors.js';
import { configureTrustProxy } from '../../common/trust-proxy.js';
import { PROOF_BILLING } from '../adapters/ports.js';
import { DatabaseModule } from '../database/database.module.js';
import { InvoiceProofService } from '../invoice-proof/invoice-proof.service.js';
import { VerifyRunnerService } from '../verification/verify-api.controller.js';
import { AptriaBrokerController, APTRIA_BROKER_THROTTLE_PER_MINUTE } from './aptria-broker.controller.js';
import { AptriaBrokerModule } from './aptria-broker.module.js';
import { APTRIA_BROKER_LOG_SINK } from './aptria-broker.service.js';
import { installAptriaBrokerBodyGate } from './body-gate.js';
import { APTRIA_BROKER_ENV as ENV } from './broker-config.js';
import { hideBrokerTables, holdBrokerDbFileLock, openTestDb, restoreHiddenBrokerTables, resetBrokerTables, seedOrgAndIdentity, testDbUrl, type TestDb } from './__tests__/db.js';
import {
  BROKER_PATHS,
  ed25519,
  invoiceBody,
  makeInstall,
  operationId,
  publicPem,
  signedHeaders,
  tempDir,
  verifyBody,
  writeRegistry,
  type Ed25519Pair,
  type InstallFixture,
} from './__tests__/support.js';

/**
 * In-host broker over real HTTP (C3, C5, C7-C13, C15-C18). Runs against the PRIVATE loopback
 * Postgres cluster only (APTRIA_BROKER_TEST_DATABASE_URL, migrated from empty); the verification
 * run, InvoiceProof scan and billing port are fakes, so no LLM or network call is made.
 */
const url = testDbUrl();
const suite = url === null ? describe.skip : describe;
if (url !== null) process.env.DATABASE_URL = url;

interface Reply {
  status: number;
  headers: IncomingHttpHeaders;
  body: { status?: string; error?: { code?: string }; [key: string]: unknown };
}

/** Raw node:http client: sends exactly the given headers (no User-Agent, no Accept-Encoding: C18). */
function send(port: number, method: string, path: string, headers: Record<string, string | string[]>, body?: Buffer, chunked = false): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: '127.0.0.1', port, method, path, headers: chunked || body === undefined ? headers : { ...headers, 'content-length': String(body.length) } }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let parsed: Reply['body'] = {};
        try {
          parsed = text === '' ? {} : (JSON.parse(text) as Reply['body']);
        } catch {
          parsed = { raw: text };
        }
        resolve({ status: res.statusCode ?? 0, headers: res.headers, body: parsed });
      });
    });
    req.on('error', reject);
    if (body !== undefined) {
      if (chunked) {
        for (let i = 0; i < body.length; i += 16_384) req.write(body.subarray(i, i + 16_384));
      } else {
        req.write(body);
      }
    }
    req.end();
  });
}

const VERIFY_OK = { proof_id: 'proof_synthetic_1', chain_hash: 'chain_synthetic_1', status: 'verified', verification_status: 'verified', recommended_action: 'none', confidence: 0.92 };
const SCAN_OK = { scanId: 'scan_synthetic_1', riskLevel: 'LOW', findings: [] };

suite('in-host Aptria broker over HTTP (private Postgres)', () => {
  let db: TestDb;
  let authority: Ed25519Pair;
  let dir: { dir: string; dispose: () => void };
  let registryFile: string;
  let install: InstallFixture;
  const apps: NestExpressApplication[] = [];
  const logs: string[] = [];
  const runner = { runVerification: vi.fn() };
  const invoice = { scan: vi.fn() };
  const billing = { getActiveEntitlement: vi.fn() };

  async function boot(patch: Record<string, string | undefined> = {}): Promise<{ app: NestExpressApplication; port: number }> {
    const env: Record<string, string | undefined> = {
      [ENV.enabled]: 'true',
      [ENV.enrollmentPublicKey]: publicPem(authority.publicKey),
      [ENV.registryFile]: registryFile,
      ...patch,
    };
    const moduleRef = await Test.createTestingModule({ imports: [RateLimitingModule, DatabaseModule, AptriaBrokerModule.register(env)] })
      .overrideProvider(VerifyRunnerService)
      .useValue(runner)
      .overrideProvider(InvoiceProofService)
      .useValue(invoice)
      .overrideProvider(PROOF_BILLING)
      .useValue(billing)
      .overrideProvider(APTRIA_BROKER_LOG_SINK)
      .useValue((line: string) => logs.push(line))
      .compile();
    // Same HTTP setup as the host's createConfiguredApp (app-factory.ts), on a test module graph.
    const app = moduleRef.createNestApplication<NestExpressApplication>({ cors: corsOptionsDelegate, rawBody: true, logger: false });
    configureTrustProxy(app, env, () => undefined);
    installAptriaBrokerBodyGate(app, env);
    app.setGlobalPrefix('api');
    await app.listen(0, '127.0.0.1');
    apps.push(app);
    return { app, port: (app.getHttpServer().address() as AddressInfo).port };
  }

  async function closeAll(): Promise<void> {
    while (apps.length > 0) await apps.pop()?.close();
  }

  function post(port: number, product: keyof typeof BROKER_PATHS, body: Buffer, who: InstallFixture = install, extra: Record<string, string | string[]> = {}): Promise<Reply> {
    const path = BROKER_PATHS[product];
    return send(port, 'POST', path, { ...signedHeaders(who, path, body), ...extra }, body);
  }

  holdBrokerDbFileLock(url); // H1: first hook, so no other DB spec file runs while this one does

  beforeAll(async () => {
    db = openTestDb(url as string);
    authority = ed25519();
  });

  afterAll(async () => {
    await closeAll();
    await db.prisma.$disconnect();
  });

  beforeEach(async () => {
    await resetBrokerTables(db.prisma);
    dir = tempDir();
    registryFile = join(dir.dir, 'registry.json');
    install = makeInstall();
    writeRegistry(registryFile, authority.privateKey, 1, [install]);
    await seedOrgAndIdentity(db.prisma, install.organizationId, install.apiIdentityId, { tenantId: install.tenantId });
    logs.length = 0;
    runner.runVerification.mockReset().mockResolvedValue(VERIFY_OK);
    invoice.scan.mockReset().mockResolvedValue(SCAN_OK);
    billing.getActiveEntitlement.mockReset().mockResolvedValue({ id: 'ent_synthetic' });
  });

  afterEach(async () => {
    await closeAll();
    dir.dispose();
  });

  it('C18/C9: a signed verify call with no User-Agent and no Accept-Encoding passes in-process', async () => {
    const { port } = await boot();
    const body = verifyBody();
    const reply = await post(port, 'verify_api', body);
    expect(reply.status).toBe(200);
    expect(reply.body).toMatchObject({ status: 'pass', product: 'verify_api', proof: { proofId: 'proof_synthetic_1', chainHash: 'chain_synthetic_1' } });
    expect(reply.headers['cache-control']).toBe('no-store');
    expect(runner.runVerification).toHaveBeenCalledTimes(1);
    const [sentBody, user] = runner.runVerification.mock.calls[0] as [Record<string, unknown>, Record<string, unknown>];
    expect(sentBody).toEqual({ source_type: 'workflow_event', output: { event: 'invoice.approved', amount: 125 } });
    // C5 / A-H2: the user is the bound identity with its own organization; never a user.id fallback.
    expect(user).toEqual({ id: install.apiIdentityId, organizationId: install.organizationId });
    expect(billing.getActiveEntitlement).toHaveBeenCalledWith(install.organizationId, 'verify_api');
  });

  it('C8/C13: invoice scan gets only the six fields, the direct client address, and never an email', async () => {
    const { port } = await boot();
    const reply = await post(port, 'invoice_proof', invoiceBody(), install, { 'x-forwarded-for': '203.0.113.9' });
    expect(reply.status).toBe(200);
    expect(invoice.scan).toHaveBeenCalledTimes(1);
    const args = invoice.scan.mock.calls[0] as unknown[];
    expect(args[0]).toEqual({ invoices: [{ vendor: 'Acme Supplies', invoiceNo: 'INV-1001', amount: 420.5, po: 'PO-77' }] });
    expect(args[1]).toEqual({ id: install.apiIdentityId, organizationId: install.organizationId });
    // Forged XFF is ignored; with no True-Client-IP the identity is the socket peer (C13 / HM2F-M2).
    expect(args[2]).toBe('127.0.0.1');
    expect(args[3]).toBeUndefined();
    expect(args).toHaveLength(4);
  });

  it('C9: a replayed request (same nonce) is refused before any verification runs', async () => {
    const { port } = await boot();
    const body = verifyBody();
    const headers = signedHeaders(install, BROKER_PATHS.verify_api, body);
    expect((await send(port, 'POST', BROKER_PATHS.verify_api, headers, body)).status).toBe(200);
    const replay = await send(port, 'POST', BROKER_PATHS.verify_api, headers, body);
    expect(replay.status).toBe(401);
    expect(replay.body.error?.code).toBe('REQUEST_REPLAYED');
    expect(runner.runVerification).toHaveBeenCalledTimes(1);
  });

  it('C9: the nonce is durable across a restart and shared by two instances', async () => {
    const first = await boot();
    const second = await boot();
    const body = verifyBody();
    const headers = signedHeaders(install, BROKER_PATHS.verify_api, body);
    expect((await send(first.port, 'POST', BROKER_PATHS.verify_api, headers, body)).status).toBe(200);
    const other = await send(second.port, 'POST', BROKER_PATHS.verify_api, headers, body);
    expect(other.body.error?.code).toBe('REQUEST_REPLAYED');
    await closeAll();
    const restarted = await boot();
    const again = await send(restarted.port, 'POST', BROKER_PATHS.verify_api, headers, body);
    expect(again.body.error?.code).toBe('REQUEST_REPLAYED');
    expect(runner.runVerification).toHaveBeenCalledTimes(1);
  });

  it('C10: a re-serialized body, or a signature over the path without /api/aptria, fails', async () => {
    const { port } = await boot();
    const body = verifyBody();
    const headers = signedHeaders(install, BROKER_PATHS.verify_api, body);
    const reserialized = Buffer.from(JSON.stringify(JSON.parse(body.toString('utf8')), null, 1));
    const a = await send(port, 'POST', BROKER_PATHS.verify_api, headers, reserialized);
    expect(a.status).toBe(401);
    expect(a.body.error?.code).toBe('UNAUTHENTICATED');
    const shortPath = signedHeaders(install, '/v1/proof/verify', body);
    const b = await send(port, 'POST', BROKER_PATHS.verify_api, shortPath, body);
    expect(b.body.error?.code).toBe('UNAUTHENTICATED');
    expect(runner.runVerification).not.toHaveBeenCalled();
  });

  it('C10: 64 KiB cap before any parse (declared length, chunked stream); exactly 64 KiB is read', async () => {
    const { port } = await boot();
    const over = Buffer.alloc(65_537, 0x20);
    const declared = await send(port, 'POST', BROKER_PATHS.verify_api, { 'content-type': 'application/json' }, over);
    expect(declared.status).toBe(413);
    expect(declared.body).toMatchObject({ status: 'hold', error: { code: 'BODY_TOO_LARGE' } });
    const chunked = await send(port, 'POST', BROKER_PATHS.verify_api, { 'content-type': 'application/json' }, over, true);
    expect(chunked.status).toBe(413);
    expect(chunked.body.error?.code).toBe('BODY_TOO_LARGE');
    const atCap = await send(port, 'POST', BROKER_PATHS.verify_api, { 'content-type': 'application/json' }, Buffer.alloc(65_536, 0x20));
    expect(atCap.status).toBe(401);
    expect(atCap.body.error?.code).toBe('UNAUTHENTICATED');
  });

  it.each([['authorization', 'Bearer synthetic'], ['x-chain-verify-api-key', 'synthetic'], ['cookie', 'session=synthetic']])(
    'C7: %s header is refused with 400 before authentication',
    async (name, value) => {
      const { port } = await boot();
      const reply = await post(port, 'verify_api', verifyBody(), install, { [name]: value });
      expect(reply.status).toBe(400);
      expect(reply.body.error?.code).toBe('CREDENTIAL_HEADER_REFUSED');
      const health = await send(port, 'GET', '/api/aptria/v1/health', { [name]: value });
      expect(health.status).toBe(400);
      expect(runner.runVerification).not.toHaveBeenCalled();
    },
  );

  it('C7: only three POST routes and health; no read, list or lookup route', async () => {
    const { port } = await boot();
    expect((await send(port, 'GET', '/api/aptria/v1/health', {})).status).toBe(200);
    for (const path of [BROKER_PATHS.verify_api, '/api/aptria/v1/proofs/proof_synthetic_1', '/api/aptria/v1/usage', '/api/aptria/v1/proof/proof_synthetic_1']) {
      expect((await send(port, 'GET', path, {})).status).toBe(404);
    }
    expect(Reflect.getMetadata('THROTTLER:LIMITdefault', AptriaBrokerController)).toBe(APTRIA_BROKER_THROTTLE_PER_MINUTE);
    expect(APTRIA_BROKER_THROTTLE_PER_MINUTE).toBeLessThan(120);
  });

  it('C16: any Origin header (and a CORS preflight) is refused 403 with no CORS grant', async () => {
    const { port } = await boot();
    const reply = await post(port, 'verify_api', verifyBody(), install, { origin: 'https://evil.example' });
    expect(reply.status).toBe(403);
    expect(reply.body.error?.code).toBe('ORIGIN_REFUSED');
    expect(reply.headers['access-control-allow-origin']).toBeUndefined();
    const preflight = await send(port, 'OPTIONS', BROKER_PATHS.verify_api, { origin: 'https://evil.example', 'access-control-request-method': 'POST' });
    expect(preflight.status).toBe(403);
    expect(preflight.headers['access-control-allow-origin']).toBeUndefined();
    expect(runner.runVerification).not.toHaveBeenCalled();
  });

  it.each([
    ['unknown identity', async (i: InstallFixture) => db.prisma.apiIdentity.delete({ where: { id: i.apiIdentityId } })],
    ['inactive identity', async (i: InstallFixture) => db.prisma.apiIdentity.update({ where: { id: i.apiIdentityId }, data: { active: false } })],
    ['not on the operator allow-list', async () => resetBrokerTables(db.prisma)],
    [
      'identity moved to another organization (org mismatch)',
      async (i: InstallFixture) => {
        await db.prisma.organization.create({ data: { id: `${i.organizationId}_b`, name: 'Synthetic B', slug: `${i.organizationId}_b` } });
        await db.prisma.apiIdentity.update({ where: { id: i.apiIdentityId }, data: { organizationId: `${i.organizationId}_b` } });
      },
    ],
  ])('C5: %s -> 403 IDENTITY_NOT_BOUND, no verify, no billing', async (_name, mutate) => {
    await mutate(install);
    const { port } = await boot();
    const reply = await post(port, 'verify_api', verifyBody());
    expect(reply.status).toBe(403);
    expect(reply.body.error?.code).toBe('IDENTITY_NOT_BOUND');
    expect(runner.runVerification).not.toHaveBeenCalled();
    expect(billing.getActiveEntitlement).not.toHaveBeenCalled();
  });

  it('C5: a registry pin to another organization than the identity is refused', async () => {
    const other = makeInstall({ apiIdentityId: install.apiIdentityId, organizationId: 'org_someone_else' });
    writeRegistry(registryFile, authority.privateKey, 2, [other]);
    const { port } = await boot();
    const reply = await post(port, 'verify_api', verifyBody(), other);
    expect(reply.body.error?.code).toBe('IDENTITY_NOT_BOUND');
    expect(runner.runVerification).not.toHaveBeenCalled();
  });

  it.each([
    ['software_delivery value', { kind: 'software_delivery' }],
    ['source_type field', { source_type: 'software_delivery' }],
    ['url field', { invoice_url: 'https://example.com/i.pdf' }],
    ['repo field', { repo: 'org/repo', branch: 'main' }],
  ])('C8: %s is refused 400 PAYLOAD_NOT_ALLOWED before verification', async (_n, output) => {
    const { port } = await boot();
    const reply = await post(port, 'verify_api', verifyBody(operationId(), output));
    expect(reply.status).toBe(400);
    expect(reply.body.error?.code).toBe('PAYLOAD_NOT_ALLOWED');
    expect(runner.runVerification).not.toHaveBeenCalled();
  });

  it('C12: no entitlement -> 402 ENTITLEMENT_REQUIRED; nothing runs', async () => {
    billing.getActiveEntitlement.mockResolvedValue(null);
    const { port } = await boot();
    const reply = await post(port, 'verify_api', verifyBody());
    expect(reply.status).toBe(402);
    expect(reply.body.error?.code).toBe('ENTITLEMENT_REQUIRED');
    expect(runner.runVerification).not.toHaveBeenCalled();
  });

  it('C12: daily tenant cap -> 429 DAILY_QUOTA_EXHAUSTED; per-minute install quota -> 429', async () => {
    const daily = await boot({ [ENV.tenantPerDay]: '2' });
    expect((await post(daily.port, 'verify_api', verifyBody())).status).toBe(200);
    expect((await post(daily.port, 'verify_api', verifyBody())).status).toBe(200);
    const third = await post(daily.port, 'verify_api', verifyBody());
    expect(third.status).toBe(429);
    expect(third.body.error?.code).toBe('DAILY_QUOTA_EXHAUSTED');
    await closeAll();
    await resetBrokerTables(db.prisma);
    await seedOrgAndIdentity(db.prisma, install.organizationId, install.apiIdentityId, { tenantId: install.tenantId });
    const minute = await boot({ [ENV.installPerMinute]: '1' });
    expect((await post(minute.port, 'verify_api', verifyBody())).status).toBe(200);
    const second = await post(minute.port, 'verify_api', verifyBody());
    expect(second.status).toBe(429);
    expect(second.body.error?.code).toBe('INSTALL_QUOTA_EXHAUSTED');
    expect(runner.runVerification).toHaveBeenCalledTimes(3);
  });

  it('idempotent replay of the same operation runs once; a 5xx run is a sticky HOLD; a 400 run clears', async () => {
    const { port } = await boot();
    const op = operationId();
    expect((await post(port, 'verify_api', verifyBody(op))).status).toBe(200);
    const again = await post(port, 'verify_api', verifyBody(op));
    expect(again.status).toBe(200);
    expect(again.headers['x-aptria-idempotent-replay']).toBe('true');
    expect(runner.runVerification).toHaveBeenCalledTimes(1);

    runner.runVerification.mockRejectedValueOnce(new ServiceUnavailableException('LLM unavailable'));
    const held = operationId();
    expect((await post(port, 'verify_api', verifyBody(held))).body.error?.code).toBe('UPSTREAM_UNAVAILABLE');
    expect((await post(port, 'verify_api', verifyBody(held))).body.error?.code).toBe('UPSTREAM_OUTCOME_UNKNOWN');

    runner.runVerification.mockRejectedValueOnce(new BadRequestException('bad output'));
    const cleared = operationId();
    expect((await post(port, 'verify_api', verifyBody(cleared))).body.error?.code).toBe('UPSTREAM_REJECTED');
    expect((await post(port, 'verify_api', verifyBody(cleared))).status).toBe(200);
  });

  it('C15: decision logs carry no signature, nonce, key, payload or response body', async () => {
    const { port } = await boot();
    const body = verifyBody(operationId(), { event: 'invoice.approved', marker: 'PAYLOAD-MARKER-7f3a' });
    const headers = signedHeaders(install, BROKER_PATHS.verify_api, body);
    await send(port, 'POST', BROKER_PATHS.verify_api, headers, body);
    await post(port, 'verify_api', verifyBody(), install, { authorization: 'Bearer SECRET-MARKER-91c2' }); // gitleaks:allow
    const text = logs.join('\n');
    expect(logs.length).toBeGreaterThanOrEqual(2);
    for (const forbidden of [headers['x-aptria-signature'], headers['x-aptria-nonce'], 'PAYLOAD-MARKER-7f3a', 'SECRET-MARKER-91c2', 'proof_synthetic_1', 'chain_synthetic_1', 'BEGIN PUBLIC KEY', publicPem(install.keys.publicKey).split('\n')[1]]) { // gitleaks:allow (synthetic C15 markers, not credentials)
      expect(text).not.toContain(forbidden);
    }
    const allowed = new Set(['event', 'requestId', 'route', 'product', 'remote', 'tenantId', 'installId', 'operationId', 'consent', 'replay', 'code', 'httpStatus', 'outcome', 'ignoredFieldCount', 'durationMs']);
    for (const line of logs.filter((l) => l.startsWith('{'))) {
      for (const key of Object.keys(JSON.parse(line) as Record<string, unknown>)) expect(allowed.has(key)).toBe(true);
    }
  });

  it.each([
    ['TRUST_PROXY_HOPS=0', { TRUST_PROXY_HOPS: '0' }],
    ['TRUST_PROXY_HOPS=abc', { TRUST_PROXY_HOPS: 'abc' }],
    ['TRUST_PROXY_HOPS=-1', { TRUST_PROXY_HOPS: '-1' }],
    ['TRUST_PROXY_HOPS=1.5', { TRUST_PROXY_HOPS: '1.5' }],
  ])('HM2F-M2: %s still serves (mount is not gated on TRUST_PROXY_HOPS)', async (_n, patch) => {
    const { port } = await boot(patch);
    const reply = await post(port, 'verify_api', verifyBody());
    expect(reply.status).toBe(200);
    expect(runner.runVerification).toHaveBeenCalled();
  });

  it.each([
    ['enrollment key invalid', { [ENV.enrollmentPublicKey]: 'garbage' }, 'ENROLLMENT_KEY_INVALID'],
    ['NODE_TLS_REJECT_UNAUTHORIZED=0 (C17)', { NODE_TLS_REJECT_UNAUTHORIZED: '0' }, 'NODE_TLS_VERIFICATION_DISABLED'],
    ['registry file missing', { [ENV.registryFile]: 'Z:/missing/registry.json' }, 'REGISTRY_FILE_MISSING'],
  ])('C3: %s -> disabled-mode 503 on every broker route, one fixed log line', async (_n, patch, reason) => {
    const { port } = await boot(patch);
    const reply = await post(port, 'verify_api', verifyBody());
    expect(reply.status).toBe(503);
    expect(reply.body.error?.code).toBe('BROKER_DISABLED');
    expect((await send(port, 'GET', '/api/aptria/v1/health', {})).status).toBe(503);
    expect(logs.filter((l) => l.startsWith('aptria.broker.disabled'))).toEqual([`aptria.broker.disabled reason=${reason}`]);
    expect(runner.runVerification).not.toHaveBeenCalled();
  });

  it('C11: an empty registry refuses proof calls with 503', async () => {
    writeRegistry(registryFile, authority.privateKey, 1, []);
    const { port } = await boot();
    const reply = await post(port, 'verify_api', verifyBody());
    expect(reply.status).toBe(503);
    expect(reply.body.error?.code).toBe('BROKER_DISABLED');
  });

  it('C11: a registry rolled back below the durable high-water mark is refused after restart', async () => {
    writeRegistry(registryFile, authority.privateKey, 9, [install]);
    const first = await boot();
    expect((await post(first.port, 'verify_api', verifyBody())).status).toBe(200);
    await closeAll();
    writeRegistry(registryFile, authority.privateKey, 8, [install]);
    const { port } = await boot();
    const reply = await post(port, 'verify_api', verifyBody());
    expect(reply.status).toBe(503);
    expect(logs).toContain('aptria.broker.disabled reason=REGISTRY_INVALID');
  });

  it('C9 (Kraken M2-ii): a nonce-store error gives 503 STORE_UNAVAILABLE and the verify run is never called', async () => {
    const { port } = await boot();
    await hideBrokerTables(db.prisma, ['aptria_broker_nonce']);
    try {
      const reply = await post(port, 'verify_api', verifyBody());
      expect(reply.status).toBe(503);
      expect(reply.body.error?.code).toBe('STORE_UNAVAILABLE');
      const scan = await post(port, 'invoice_proof', invoiceBody());
      expect(scan.status).toBe(503);
      expect(scan.body.error?.code).toBe('STORE_UNAVAILABLE');
    } finally {
      await restoreHiddenBrokerTables(db.prisma);
    }
    expect(runner.runVerification).not.toHaveBeenCalled();
    expect(invoice.scan).not.toHaveBeenCalled();
  });

  it('C3: flag off mounts nothing (404)', async () => {
    const { port } = await boot({ [ENV.enabled]: 'false' });
    expect((await post(port, 'verify_api', verifyBody())).status).toBe(404);
    expect((await send(port, 'GET', '/api/aptria/v1/health', {})).status).toBe(404);
  });

  describe('HM2F-M2: broker client identity is directClientIp (never XFF or req.ip)', () => {
    it('forged X-Forwarded-For is ignored when True-Client-IP is present', async () => {
      const { port } = await boot();
      const reply = await post(port, 'invoice_proof', invoiceBody(), install, {
        'x-forwarded-for': '203.0.113.9',
        'true-client-ip': '198.51.100.20',
      });
      expect(reply.status).toBe(200);
      expect(invoice.scan).toHaveBeenCalledTimes(1);
      const args = invoice.scan.mock.calls[0] as unknown[];
      expect(args[2]).toBe('198.51.100.20');
    });

    it('forged X-Forwarded-For is ignored when True-Client-IP is missing (socket fallback)', async () => {
      const { port } = await boot();
      const reply = await post(port, 'invoice_proof', invoiceBody(), install, { 'x-forwarded-for': '203.0.113.9' });
      expect(reply.status).toBe(200);
      const args = invoice.scan.mock.calls[0] as unknown[];
      expect(args[2]).toBe('127.0.0.1');
    });

    it('duplicate True-Client-IP (comma list) is invalid per directClientIp and falls back to the socket, not XFF', async () => {
      const { port } = await boot();
      const reply = await post(port, 'invoice_proof', invoiceBody(), install, {
        'true-client-ip': '198.51.100.20, 203.0.113.50',
        'x-forwarded-for': '192.0.2.7',
      });
      expect(reply.status).toBe(200);
      const args = invoice.scan.mock.calls[0] as unknown[];
      expect(args[2]).toBe('127.0.0.1');
    });

    it('duplicate True-Client-IP (repeated header) is invalid per directClientIp and falls back to the socket', async () => {
      const { port } = await boot();
      const reply = await post(port, 'invoice_proof', invoiceBody(), install, {
        'true-client-ip': ['198.51.100.20', '203.0.113.50'],
        'x-forwarded-for': '192.0.2.7',
      });
      expect(reply.status).toBe(200);
      const args = invoice.scan.mock.calls[0] as unknown[];
      expect(args[2]).toBe('127.0.0.1');
    });

    it('missing True-Client-IP falls back to the socket peer', async () => {
      const { port } = await boot();
      const reply = await post(port, 'invoice_proof', invoiceBody(), install);
      expect(reply.status).toBe(200);
      const args = invoice.scan.mock.calls[0] as unknown[];
      expect(args[2]).toBe('127.0.0.1');
    });

    it('IPv6 addresses in the same /64 share a key; different /64s do not', async () => {
      const { port } = await boot();
      expect((await post(port, 'invoice_proof', invoiceBody(), install, { 'true-client-ip': '2001:db8:1:2::1' })).status).toBe(200);
      expect((await post(port, 'invoice_proof', invoiceBody(), install, { 'true-client-ip': '2001:db8:1:2::ffff' })).status).toBe(200);
      expect((await post(port, 'invoice_proof', invoiceBody(), install, { 'true-client-ip': '2001:db8:1:3::1' })).status).toBe(200);
      const ips = invoice.scan.mock.calls.map((c) => (c as unknown[])[2]);
      expect(ips).toEqual(['2001:db8:1:2::/64', '2001:db8:1:2::/64', '2001:db8:1:3::/64']);
    });

    it('pre-auth limiter keys IPv6 by /64 (same prefix shares the bucket; a different prefix does not)', async () => {
      const { port } = await boot({ [ENV.preAuthPerMinute]: '1' });
      expect((await post(port, 'invoice_proof', invoiceBody(), install, { 'true-client-ip': '2001:db8:aa:bb::1' })).status).toBe(200);
      const same = await post(port, 'invoice_proof', invoiceBody(), install, { 'true-client-ip': '2001:db8:aa:bb::99' });
      expect(same.status).toBe(429);
      expect(same.body.error?.code).toBe('RATE_LIMITED');
      expect((await post(port, 'invoice_proof', invoiceBody(), install, { 'true-client-ip': '2001:db8:aa:cc::1' })).status).toBe(200);
    });
  });
});
