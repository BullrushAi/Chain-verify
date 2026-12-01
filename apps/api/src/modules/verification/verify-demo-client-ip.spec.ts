/**
 * A-M2 fold-in (RULINGS X1, X6): the VerifyAPI anonymous demo quota is keyed per
 * client IP. A caller must not reset it by forging a leftmost X-Forwarded-For.
 * Real Express pipeline with `trust proxy` = 1 (as main.ts). H-M2: the identity is
 * the edge-overwritten True-Client-IP, else the socket peer; XFF is never read.
 */
import 'reflect-metadata';

import express, { type Request } from 'express';
import request from 'supertest';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('@chain-verify/config', () => ({
  verifyApiPlanConfigs: [{ slug: 'free', monthlyRuns: 10, overageCents: null, retentionDays: 7 }],
}));

import { VerifyApiController, verifyApiRuleTestHooks as _hooks } from './verify-api.controller.js';

// eslint-disable-next-line @typescript-eslint/no-non-null-assertion
const hooks = _hooks!;
const DEMO_LIMIT = 50;
const REAL = '203.0.113.9';

function periodKey(): string {
  const now = new Date();
  return `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, '0')}`;
}

function buildApp() {
  const controller = new VerifyApiController(
    { queueVerification: vi.fn().mockResolvedValue({ id: 'run_x' }), updateVerificationStatus: vi.fn().mockResolvedValue({ riskLevel: 'LOW' }) } as never,
    { createProof: vi.fn().mockResolvedValue({ id: 'p', chain_hash: 'c'.repeat(64) }) } as never,
    { organizationSubscription: { findUnique: vi.fn().mockResolvedValue(null) }, verificationRun: { count: vi.fn().mockResolvedValue(0), update: vi.fn().mockResolvedValue({}) } } as never,
    {} as never,
    { generateClaimToken: vi.fn().mockReturnValue('claim') } as never,
    { analyze: vi.fn().mockResolvedValue({ llm_unavailable: false, issues: [], ai_summary: 's', risk_assessment: 'low' }) } as never,
    {} as never,
    { reserve: vi.fn().mockResolvedValue(undefined) } as never,
  );
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json());
  app.post('/verify/demo', async (req: Request, res) => {
    try {
      res.status(201).json(await controller.verifyDemo({ task: 'document', output: { title: 't', summary: 's' } }, req));
    } catch (err) {
      const status = (err as { getStatus?: () => number }).getStatus?.() ?? 500;
      res.status(status).json({ error: String((err as Error).message) });
    }
  });
  app.get('/usage', async (req: Request, res) => {
    res.json(await controller.getUsage(null, req, undefined));
  });
  return app;
}

describe('A-M2: VerifyAPI demo per-IP quota cannot be bypassed via X-Forwarded-For', () => {
  beforeEach(() => {
    hooks.demoIpCounters.clear();
    hooks.demoIpCounters.set(REAL, { count: DEMO_LIMIT, periodKey: periodKey() });
  });

  it('an exhausted client stays limited (429) when it forges a fresh leftmost XFF', async () => {
    const res = await request(buildApp())
      .post('/verify/demo')
      .set('X-Forwarded-For', `6.6.6.6, ${REAL}`)
      .set('True-Client-IP', REAL)
      .send({});
    expect(res.status).toBe(429);
    expect(hooks.demoIpCounters.has('6.6.6.6')).toBe(false);
  });

  it('GET /usage reports the real (edge-reported) client, not the forged one', async () => {
    const res = await request(buildApp()).get('/usage').set('X-Forwarded-For', `6.6.6.6, ${REAL}`).set('True-Client-IP', REAL);
    expect(res.body.used).toBe(DEMO_LIMIT);
    expect(res.body.remaining).toBe(0);
  });

  it('IPv4-mapped IPv6 and plain IPv4 share one demo bucket (X5)', async () => {
    const res = await request(buildApp())
      .post('/verify/demo')
      .set('True-Client-IP', `::ffff:${REAL}`)
      .send({});
    expect(res.status).toBe(429);
  });

  it('AM2-L2: an exhausted IPv6 client cannot reset the quota by rotating inside its /64', async () => {
    hooks.demoIpCounters.set('2001:db8:5:5::/64', { count: DEMO_LIMIT, periodKey: periodKey() });
    const res = await request(buildApp()).post('/verify/demo').set('True-Client-IP', '2001:db8:5:5::beef').send({});
    expect(res.status).toBe(429);
  });

  it('H-M2: the observed live chain (forged XFF on the left, real address after it) does not reset the quota', async () => {
    const res = await request(buildApp())
      .post('/verify/demo')
      .set('X-Forwarded-For', `198.51.100.61,${REAL}, 172.68.0.1, 10.0.0.1`)
      .set('True-Client-IP', REAL)
      .send({});
    expect(res.status).toBe(429);
    expect(hooks.demoIpCounters.has('198.51.100.61')).toBe(false);
  });

  it('H-M2: without True-Client-IP, a forged XFF is ignored (socket peer, not the forged value)', async () => {
    await request(buildApp()).post('/verify/demo').set('X-Forwarded-For', '198.51.100.62').send({});
    expect(hooks.demoIpCounters.has('198.51.100.62')).toBe(false);
  });
});
