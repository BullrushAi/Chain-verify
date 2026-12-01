import 'reflect-metadata';

import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { Test } from '@nestjs/testing';
import type { INestApplication } from '@nestjs/common';
import request from 'supertest';

vi.mock('@chain-verify/config', () => ({
  verifyApiPlanConfigs: [
    { slug: 'free', monthlyRuns: 10, overageCents: null, retentionDays: 7 },
    { slug: 'pro', monthlyRuns: 1000, overageCents: null, retentionDays: 365 },
  ],
}));

import { IDENTITY_CONTEXT } from '../adapters/ports.js';
import { PrismaService } from '../database/prisma.service.js';
import { ProofBillingService } from '../billing/proof-billing.service.js';
import { VerificationService } from './verification.service.js';
import { ProofService } from './proof.service.js';
import { ProofClaimService } from './proof-claim.service.js';
import { AiAnalysisService } from './ai-analysis.service.js';
import { SoftwareDeliveryService } from './software-delivery/software-delivery.service.js';
import { VerifyApiUsageService } from './software-delivery/verify-api-usage.service.js';
import { VerifyApiAuthGuard } from './verify-api-auth.guard.js';
import { VerifyApiController, verifyApiRuleTestHooks } from './verify-api.controller.js';

/**
 * C4 (P05f(a), A-H3) characterization of POST /api/verify and POST /api/verify/demo.
 *
 * Written and committed GREEN on unmodified chain-verify main debccf60, BEFORE the R1 move of
 * runVerification into VerifyRunnerService. It drives the real controller over HTTP (supertest)
 * with deterministic stubs for every collaborator that would reach the LLM, the network, Stripe or
 * the database, and records for every case: the HTTP status, the full response body and every
 * collaborator call with its arguments. The snapshot file next to this spec was generated on
 * debccf60; the move must leave it byte-identical (vitest fails on any mismatch).
 */

const FIXED_PERIOD_START = new Date('2026-11-01T00:00:00.000Z');
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

/** Replaces wall-clock values (Date objects, ISO strings) so a snapshot depends only on behaviour. */
function normalize(value: unknown): unknown {
  if (value instanceof Date) return '<date>';
  if (typeof value === 'string') return ISO.test(value) ? '<iso>' : value;
  if (Array.isArray(value)) return value.map((item) => normalize(item));
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      out[key] = normalize((value as Record<string, unknown>)[key]);
    }
    return out;
  }
  return value;
}

interface Knobs {
  runCount: number;
  quota: { source: 'entitlement' | 'free'; planSlug: string; monthlyLimit: number | null };
  llmUnavailable: boolean;
  aiIssues: Array<{ rule: string; severity: string; message: string }>;
}

const knobs: Knobs = {
  runCount: 0,
  quota: { source: 'free', planSlug: 'free', monthlyLimit: null },
  llmUnavailable: false,
  aiIssues: [],
};

const verificationService = {
  queueVerification: vi.fn(async () => ({ id: 'run_char_001' })),
  updateVerificationStatus: vi.fn(
    async (_id: unknown, _org: unknown, _status: unknown, opts?: { riskLevel?: string }) => ({
      riskLevel: opts?.riskLevel ?? 'LOW',
      outputSummary: 'characterization summary',
    }),
  ),
};
const proofService = {
  createProof: vi.fn(async () => ({
    id: 'proof_char_001',
    chain_hash: 'c'.repeat(64),
    proof_signature: null,
    signingStatus: 'UNSIGNED',
  })),
};
const prisma = {
  organizationSubscription: { findUnique: vi.fn(async () => null) },
  verificationRun: {
    count: vi.fn(async () => knobs.runCount),
    update: vi.fn(async () => ({})),
  },
};
const proofBilling = {
  resolveProofQuota: vi.fn(async () => ({
    limit: knobs.quota.monthlyLimit,
    monthlyLimit: knobs.quota.monthlyLimit,
    used: 0,
    remaining: null,
    planSlug: knobs.quota.planSlug,
    source: knobs.quota.source,
  })),
  getActiveProofEntitlement: vi.fn(async () => ({ periodStart: FIXED_PERIOD_START })),
  isVerifyApiMeteredOverageReady: vi.fn(async () => false),
  createVerifyApiOverageEvent: vi.fn(async () => null),
  reportUsageEventToStripeBestEffort: vi.fn(async () => false),
  attachProofIdToUsageEvent: vi.fn(async () => undefined),
};
const proofClaim = { generateClaimToken: vi.fn(() => 'claim_char_001') };
const aiAnalysis = {
  analyze: vi.fn(async () => ({
    llm_unavailable: knobs.llmUnavailable,
    issues: knobs.aiIssues,
    ai_summary: 'deterministic stub summary',
    risk_assessment: knobs.aiIssues.length === 0 ? 'low' : 'high',
  })),
};
const softwareDelivery = { verify: vi.fn(async () => ({ stubbed: true })) };
const verifyApiUsage = { reserve: vi.fn(async () => undefined) };

const fakes = {
  verificationService,
  proofService,
  prisma,
  proofBilling,
  proofClaim,
  aiAnalysis,
  softwareDelivery,
  verifyApiUsage,
} as const;

/** Test identity: header x-char-user carries a JSON user; no header means no credential. */
const identity = {
  currentUser: vi.fn(async (req: { headers: Record<string, string | undefined> }) => {
    const raw = req.headers['x-char-user'];
    return raw === undefined ? null : (JSON.parse(raw) as { id: string; organizationId?: string });
  }),
};

function recordedCalls(): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [service, methods] of Object.entries(fakes)) {
    const walk = (prefix: string, node: Record<string, unknown>) => {
      for (const [name, member] of Object.entries(node)) {
        if (typeof member === 'function' && 'mock' in member) {
          const calls = (member as unknown as { mock: { calls: unknown[][] } }).mock.calls;
          if (calls.length > 0) out[`${prefix}.${name}`] = normalize(calls);
        } else if (member !== null && typeof member === 'object') {
          walk(`${prefix}.${name}`, member as Record<string, unknown>);
        }
      }
    };
    walk(service, methods as unknown as Record<string, unknown>);
  }
  return out;
}

const ORG_USER = { id: 'apiid_char_001', organizationId: 'org_char_001' };
const NO_ORG_USER = { id: 'apiid_char_noorg' };

describe('C4 characterization: POST /api/verify and /api/verify/demo (debccf60 behaviour)', () => {
  let app: INestApplication;

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      controllers: [VerifyApiController],
      providers: [
        VerifyApiAuthGuard,
        { provide: IDENTITY_CONTEXT, useValue: identity },
        { provide: VerificationService, useValue: verificationService },
        { provide: ProofService, useValue: proofService },
        { provide: PrismaService, useValue: prisma },
        { provide: ProofBillingService, useValue: proofBilling },
        { provide: ProofClaimService, useValue: proofClaim },
        { provide: AiAnalysisService, useValue: aiAnalysis },
        { provide: SoftwareDeliveryService, useValue: softwareDelivery },
        { provide: VerifyApiUsageService, useValue: verifyApiUsage },
      ],
    }).compile();
    app = moduleRef.createNestApplication({ logger: false });
    app.setGlobalPrefix('api');
    await app.init();
  });

  afterAll(async () => {
    await app.close();
  });

  beforeEach(() => {
    vi.clearAllMocks();
    verifyApiRuleTestHooks!.demoIpCounters.clear();
    knobs.runCount = 0;
    knobs.quota = { source: 'free', planSlug: 'free', monthlyLimit: null };
    knobs.llmUnavailable = false;
    knobs.aiIssues = [];
  });

  async function call(path: '/api/verify' | '/api/verify/demo', body: unknown, user?: object) {
    let req = request(app.getHttpServer()).post(path).set('content-type', 'application/json');
    if (user !== undefined) req = req.set('x-char-user', JSON.stringify(user));
    const res = await req.send(JSON.stringify(body));
    return { status: res.status, body: normalize(res.body), calls: recordedCalls() };
  }

  const doc = { title: 'Quarterly summary', summary: 'All milestones met on schedule.' };

  const cases: Array<[string, '/api/verify' | '/api/verify/demo', unknown, object | undefined, Partial<Knobs>?]> = [
    // --- authentication ---
    ['verify: no credential is 401', '/api/verify', { source_type: 'document', output: doc }, undefined],
    // --- each 400 branch ---
    ['400 missing output', '/api/verify', { source_type: 'document' }, ORG_USER],
    ['400 null output', '/api/verify', { source_type: 'document', output: null }, ORG_USER],
    ['400 empty-object output', '/api/verify', { source_type: 'document', output: {} }, ORG_USER],
    ['400 oversized output', '/api/verify', { source_type: 'document', output: 'x'.repeat(50_001) }, ORG_USER],
    ['400 missing source_type (verify)', '/api/verify', { output: doc }, ORG_USER],
    ['400 unknown source_type', '/api/verify', { source_type: 'not_a_type', output: doc }, ORG_USER],
    ['400 software_delivery plain string', '/api/verify', { source_type: 'software_delivery', output: 'shipped it' }, ORG_USER],
    [
      '400 software_delivery git path invalid DTO (authenticated)',
      '/api/verify',
      { source_type: 'software_delivery', output: { repoOwner: '' } },
      ORG_USER,
    ],
    [
      '400 demo software_delivery disallowed credential field',
      '/api/verify/demo',
      { source_type: 'software_delivery', output: { delivery_statement: 'done', netlifyToken: 'nf_demo_value' } },
      undefined,
    ],
    [
      '413 request body over the host JSON parser limit',
      '/api/verify',
      { source_type: 'document', output: doc, evidence: Array.from({ length: 13 }, () => ({ blob: 'e'.repeat(9_000) })) },
      ORG_USER,
    ],
    [
      '400 evidence payload over 100KB',
      '/api/verify',
      { source_type: 'document', output: doc, evidence: [{ blob: 'e'.repeat(100_480) }] },
      ORG_USER,
    ],
    [
      '400 evidence string over 10000 chars',
      '/api/verify',
      { source_type: 'document', output: doc, evidence: { note: 'n'.repeat(10_001) } },
      ORG_USER,
    ],
    ['400 demo missing output', '/api/verify/demo', { task: 'document' }, undefined],
    // --- each source_type, authenticated org ---
    ['ok api_output (org)', '/api/verify', { source_type: 'api_output', output: doc }, ORG_USER],
    ['ok agent_activity (org)', '/api/verify', { source_type: 'agent_activity', task: 'agent_activity', output: doc }, ORG_USER],
    [
      'ok audit_proof (org)',
      '/api/verify',
      {
        source_type: 'audit_proof',
        task: 'audit_proof',
        output: {
          proof_event_id: '7a4c1f2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b',
          subject_key: 'books:je:SYN-0001',
          event_type: 'journal_entry.posted',
          payload: { amount: 125.5, currency: 'USD', memo: 'synthetic' },
          payload_hash: 'a'.repeat(64),
        },
      },
      ORG_USER,
    ],
    ['ok document (org)', '/api/verify', { source_type: 'document', task: 'document', output: doc }, ORG_USER],
    ['ok workflow_event (org)', '/api/verify', { source_type: 'workflow_event', output: { event: 'invoice.approved', step: 3 } }, ORG_USER],
    [
      'ok software_delivery document path (org)',
      '/api/verify',
      {
        source_type: 'software_delivery',
        output: { delivery_statement: 'Release 2.3.0 delivered to production.', release_notes: 'Adds sync.' },
      },
      ORG_USER,
    ],
    [
      'ok invoice_extraction (org)',
      '/api/verify',
      {
        source_type: 'document',
        task: 'invoice_extraction',
        output: { invoice_number: 'INV-SYN-1001', vendor_name: 'Synthetic Vendor', amount_total: 1000, due_date: '2026-08-01' },
      },
      ORG_USER,
    ],
    // --- anonymous (demo) vs authenticated ---
    ['ok demo default source_type (anonymous)', '/api/verify/demo', { output: doc }, undefined],
    ['ok demo document task (anonymous)', '/api/verify/demo', { task: 'document', output: doc }, undefined],
    [
      'ok demo software_delivery document path (anonymous)',
      '/api/verify/demo',
      { source_type: 'software_delivery', output: { delivery_statement: 'Release delivered.' } },
      undefined,
    ],
    ['ok authenticated user without organizationId (user.id fallback)', '/api/verify', { source_type: 'api_output', output: doc }, NO_ORG_USER],
    // --- quota ---
    [
      '429 entitlement quota exhausted',
      '/api/verify',
      { source_type: 'api_output', output: doc },
      ORG_USER,
      { runCount: 3, quota: { source: 'entitlement', planSlug: 'pro', monthlyLimit: 3 } },
    ],
    ['429 free plan quota exhausted (no entitlement)', '/api/verify', { source_type: 'api_output', output: doc }, ORG_USER, { runCount: 10 }],
    ['ok anonymous pool below 500', '/api/verify/demo', { output: doc }, undefined, { runCount: 499 }],
    ['429 anonymous pool exhausted at 500', '/api/verify/demo', { output: doc }, undefined, { runCount: 500 }],
    // --- AI findings and LLM outage ---
    [
      'ok critical AI finding -> failed',
      '/api/verify',
      { source_type: 'document', task: 'document', output: doc },
      ORG_USER,
      { aiIssues: [{ rule: 'unsupported_claim', severity: 'critical', message: 'Unsupported claim.' }] },
    ],
    ['503 LLM unavailable', '/api/verify', { source_type: 'document', task: 'document', output: doc }, ORG_USER, { llmUnavailable: true }],
  ];

  it.each(cases)('%s', async (_name, path, body, user, overrides) => {
    Object.assign(knobs, overrides ?? {});
    const result = await call(path, body, user);
    expect(result).toMatchSnapshot();
  });

  it('records every case (no case silently skipped)', () => {
    expect(cases.length).toBe(31);
  });
});
