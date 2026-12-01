/**
 * A-M2 option (a), RULINGS X6: end-to-end identity for the anonymous free-scan
 * gate. Real Express pipeline (trust proxy = 1, the Render topology) -> real
 * InvoiceProofController.scan -> real InvoiceProofService.checkScanGate /
 * recordFreeScan keyed on ipHash, over an in-memory proofFreeScan table.
 *
 * The loopback socket plays Render's edge; True-Client-IP plays the header the edge
 * overwrites (H-M2), which is the web server's egress when the call comes through
 * the web proxy.
 */
import 'reflect-metadata';
import { createHash, createHmac } from 'node:crypto';

import express, { type Request } from 'express';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('./invoice-proof-scan.runner.js', () => ({
  hashFingerprint: (v: string) => createHash('sha256').update(v).digest('hex'),
  parseInvoiceScanBody: vi.fn(),
  runInvoiceScan: vi.fn(),
}));

import { InvoiceProofController } from './invoice-proof.controller.js';
import { InvoiceProofService } from './invoice-proof.service.js';

// Synthetic, test-only HMAC key (>= 32 chars). Not a real secret.
const SECRET = 'synthetic-test-only-hmac-key-0000000000';
const STALE = Symbol('stale');
const WEB_EGRESS = '198.18.0.10'; // the web server's egress, as the edge reports it in True-Client-IP
const VISITOR_A = '203.0.113.21';
const VISITOR_B = '203.0.113.22';

type Row = { userId?: string; ipHash?: string; emailHash?: string; product: string };

function buildApp(entitledOrgs: string[] = []) {
  const rows: Row[] = [];
  const matches = (where: Record<string, unknown>) => (r: Row) =>
    Object.entries(where).every(([k, v]) => (r as Record<string, unknown>)[k] === v);
  const prisma = {
    proofFreeScan: {
      findFirst: vi.fn(async ({ where }: { where: Record<string, unknown> }) => rows.find(matches(where)) ?? null),
      create: vi.fn(async ({ data }: { data: Row }) => {
        rows.push(data);
        return data;
      }),
    },
    proofProductEntitlement: {
      findFirst: vi.fn(async ({ where }: { where: { organizationId: string } }) =>
        entitledOrgs.includes(where.organizationId) ? { id: `ent-${where.organizationId}` } : null,
      ),
    },
  };
  const real = new InvoiceProofService(prisma as never, {} as never, {} as never, {} as never, {} as never);
  const service = {
    // Same gate sequence InvoiceProofService.scan runs before any scanning work.
    scan: async (_body: unknown, user: { id: string } | null, ip: string) => {
      const gate = await real.checkScanGate(user as never, ip);
      if (!gate.allowed) return { status: gate.status, ip };
      if (gate.recordFreeScan) await real.recordFreeScan(user as never, ip);
      return { status: 200, ip };
    },
  };
  const controller = new InvoiceProofController(service as never);
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json());
  app.post('/scan', async (req: Request, res) => {
    // Stand-in for JwtAuthGuard/CurrentUser (not under test): identity from a test header.
    const uid = req.headers['x-test-user'];
    const user = typeof uid === 'string' ? { id: uid, email: `${uid}@example.com`, organizationId: undefined } : null;
    const out = (await controller.scan({} as never, user as never, req, undefined)) as { status: number; ip: string };
    res.status(out.status).json(out);
  });
  return { app, rows };
}

/**
 * A call that arrives through the web proxy: Render's edge appended the web server's
 * egress IP; the web proxy signed the visitor IP with HMAC-SHA256(key, ip|ts|POST|/scan).
 * `key` null = unsigned (forged header only); STALE = valid signature 120 s old.
 */
function viaWeb(
  app: express.Express,
  visitor: string,
  key: string | null | typeof STALE,
  extra: Record<string, string> = {},
) {
  const r = request(app).post('/scan').set('True-Client-IP', WEB_EGRESS);
  r.set('X-InvoiceProof-Client-IP', visitor);
  if (key !== null) {
    const ts = String(Math.floor(Date.now() / 1000) - (key === STALE ? 120 : 0));
    const k = key === STALE ? SECRET : key;
    r.set('X-InvoiceProof-Client-IP-Ts', ts);
    r.set('X-InvoiceProof-Client-IP-Sig', createHmac('sha256', k).update(`${visitor}|${ts}|POST|/scan`).digest('hex'));
  }
  for (const [kk, v] of Object.entries(extra)) r.set(kk, v);
  return r.send({});
}

describe('A-M2 (a): anonymous free-scan identity (RULINGS X6)', () => {
  const saved = process.env.INVOICEPROOF_EDGE_HMAC_SECRET;
  beforeEach(() => {
    process.env.INVOICEPROOF_EDGE_HMAC_SECRET = SECRET;
  });
  afterEach(() => {
    if (saved === undefined) delete process.env.INVOICEPROOF_EDGE_HMAC_SECRET;
    else process.env.INVOICEPROOF_EDGE_HMAC_SECRET = saved;
  });

  it('X6.1 direct caller: a forged leftmost XFF does not change identity (2nd scan blocked)', async () => {
    const { app } = buildApp();
    await request(app).post('/scan').set('X-Forwarded-For', `6.6.6.1, ${VISITOR_A}`).set('True-Client-IP', VISITOR_A).send({}).expect(200);
    const second = await request(app).post('/scan').set('X-Forwarded-For', `6.6.6.2, ${VISITOR_A}`).set('True-Client-IP', VISITOR_A).send({});
    expect(second.status).toBe(403);
  });

  it('X6.2a forged visitor header WITHOUT a signature is ignored (identity = edge address)', async () => {
    const { app } = buildApp();
    const first = await viaWeb(app, VISITOR_A, null);
    expect(first.status).toBe(200);
    expect(first.body.ip).toBe(WEB_EGRESS);
    const second = await viaWeb(app, VISITOR_B, null);
    expect(second.status).toBe(403);
  });

  it('X6.2b visitor header signed with a WRONG key is ignored', async () => {
    const { app } = buildApp();
    const first = await viaWeb(app, VISITOR_A, `${SECRET.slice(0, -1)}X`);
    expect(first.body.ip).toBe(WEB_EGRESS);
    expect((await viaWeb(app, VISITOR_B, 'wrong-key-wrong-key-wrong-key-wrong-key')).status).toBe(403);
  });

  it('X6.2e a correctly signed but stale (>60 s) relay is ignored', async () => {
    const { app } = buildApp();
    expect((await viaWeb(app, VISITOR_A, STALE)).body.ip).toBe(WEB_EGRESS);
  });

  it('X6.2c key env UNSET: even a correctly signed relay is ignored (never fail open)', async () => {
    delete process.env.INVOICEPROOF_EDGE_HMAC_SECRET;
    const { app } = buildApp();
    expect((await viaWeb(app, VISITOR_A, SECRET)).body.ip).toBe(WEB_EGRESS);
    expect((await viaWeb(app, VISITOR_B, SECRET)).status).toBe(403);
  });

  it('X6.2d key env set but too short (<32 chars) is treated as unset', async () => {
    process.env.INVOICEPROOF_EDGE_HMAC_SECRET = 'tooshort';
    const { app } = buildApp();
    expect((await viaWeb(app, VISITOR_A, 'tooshort')).body.ip).toBe(WEB_EGRESS);
  });

  it('X6.3 two distinct visitors through the proxy (valid signatures) get separate limits', async () => {
    const { app } = buildApp();
    const a = await viaWeb(app, VISITOR_A, SECRET);
    const b = await viaWeb(app, VISITOR_B, SECRET);
    expect(a.status).toBe(200);
    expect(a.body.ip).toBe(VISITOR_A);
    expect(b.status).toBe(200);
    expect(b.body.ip).toBe(VISITOR_B);
  });

  it('X6.4 the same proxied visitor is limited on the 2nd anonymous scan', async () => {
    const { app } = buildApp();
    expect((await viaWeb(app, VISITOR_A, SECRET)).status).toBe(200);
    expect((await viaWeb(app, VISITOR_A, SECRET)).status).toBe(403);
  });

  it('X6.5a signed-in user: per-user gate unchanged; visitor IP does not reset it', async () => {
    const { app } = buildApp();
    expect((await viaWeb(app, VISITOR_A, SECRET, { 'x-test-user': 'u1' })).status).toBe(200);
    expect((await viaWeb(app, VISITOR_B, SECRET, { 'x-test-user': 'u1' })).status).toBe(402);
  });

  it('X6.5b entitled API-key identity: unlimited, whatever the IP headers say', async () => {
    const { app, rows } = buildApp(['apikey-1']);
    for (const v of [VISITOR_A, VISITOR_A, VISITOR_B]) {
      expect((await viaWeb(app, v, SECRET, { 'x-test-user': 'apikey-1' })).status).toBe(200);
    }
    expect((await request(app).post('/scan').set('x-test-user', 'apikey-1').send({})).status).toBe(200);
    expect(rows).toHaveLength(0);
  });

  it('X6.7 IPv4-mapped IPv6 and plain IPv4 are one identity (direct)', async () => {
    const { app } = buildApp();
    await request(app).post('/scan').set('True-Client-IP', `::ffff:${VISITOR_A}`).send({}).expect(200);
    expect((await request(app).post('/scan').set('True-Client-IP', VISITOR_A).send({})).status).toBe(403);
  });

  it('X6.7 IPv4-mapped IPv6 and plain IPv4 are one identity (proxied visitor header)', async () => {
    const { app } = buildApp();
    expect((await viaWeb(app, `::ffff:${VISITOR_A}`, SECRET)).status).toBe(200);
    expect((await viaWeb(app, VISITOR_A, SECRET)).status).toBe(403);
  });

  it('AM2-L2 an IPv6 client cannot get a 2nd free scan by rotating inside its /64', async () => {
    const { app } = buildApp();
    await request(app).post('/scan').set('True-Client-IP', '2001:db8:1:2::1').send({}).expect(200);
    expect((await request(app).post('/scan').set('True-Client-IP', '2001:db8:1:2::2').send({})).status).toBe(403);
    expect((await request(app).post('/scan').set('True-Client-IP', '2001:db8:1:3::1').send({})).status).toBe(200);
  });

  it('a non-IP visitor header, even correctly signed, falls back to the edge address', async () => {
    const { app } = buildApp();
    expect((await viaWeb(app, 'not-an-ip', SECRET)).body.ip).toBe(WEB_EGRESS);
  });
});
