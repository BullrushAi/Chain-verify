/**
 * A-M2 (Kraken, CYCLE-01-AUDIT-P05f): InvoiceProof must not take the client
 * address from the leftmost X-Forwarded-For entry, which the caller controls.
 *
 * Real Express request pipeline (supertest over a loopback socket, which plays
 * the role of Render's edge proxy) with `trust proxy` = TRUST_PROXY_HOPS=1, the
 * same setting main.ts applies. The caller forges a leftmost entry; the proxy
 * appended the real address on the right. The IP handed to InvoiceProofService
 * (free-scan gate ipHash, recordFreeScan) must be the proxy-appended one.
 */
import 'reflect-metadata';

import express, { type Request } from 'express';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { InvoiceProofController } from './invoice-proof.controller.js';

const SPOOFED = '6.6.6.6';
const PROXY_APPENDED = '203.0.113.9';

function buildApp(hops: number) {
  const service = {
    scan: vi.fn().mockResolvedValue({ ok: true }),
    scanUrl: vi.fn().mockResolvedValue({ ok: true }),
    scanPdf: vi.fn().mockResolvedValue({ ok: true }),
  };
  const controller = new InvoiceProofController(service as never);
  const app = express();
  app.set('trust proxy', hops);
  app.use(express.json());
  app.post('/scan', async (req: Request, res) => {
    res.json(await controller.scan({ invoices: [] } as never, null, req, undefined));
  });
  app.post('/scan-url', async (req: Request, res) => {
    res.json(await controller.scanUrl({ url: 'https://vendor.example.com/i' }, null, req, undefined));
  });
  app.post('/scan-pdf', async (req: Request, res) => {
    const file = { buffer: Buffer.from('%PDF-1.4'), mimetype: 'application/pdf', size: 8, originalname: 'a.pdf' };
    res.json(await controller.scanPdf(file as never, null, req, undefined));
  });
  return { app, service };
}

describe('A-M2: InvoiceProof clientIp ignores a spoofed leftmost X-Forwarded-For', () => {
  const saved = process.env.TRUST_PROXY_HOPS;
  beforeEach(() => {
    process.env.TRUST_PROXY_HOPS = '1';
  });
  afterEach(() => {
    if (saved === undefined) delete process.env.TRUST_PROXY_HOPS;
    else process.env.TRUST_PROXY_HOPS = saved;
  });

  it('scan: records the edge True-Client-IP address, not the forged XFF entry', async () => {
    const { app, service } = buildApp(Number(process.env.TRUST_PROXY_HOPS));
    await request(app).post('/scan').set('X-Forwarded-For', `${SPOOFED}, ${PROXY_APPENDED}`).set('True-Client-IP', PROXY_APPENDED).send({}).expect(200);
    expect(service.scan).toHaveBeenCalledTimes(1);
    const ip = service.scan.mock.calls[0][2];
    expect(ip).not.toBe(SPOOFED);
    expect(ip).toBe(PROXY_APPENDED);
  });

  it('scan-url: same rule', async () => {
    const { app, service } = buildApp(Number(process.env.TRUST_PROXY_HOPS));
    await request(app).post('/scan-url').set('X-Forwarded-For', `${SPOOFED}, ${PROXY_APPENDED}`).set('True-Client-IP', PROXY_APPENDED).send({}).expect(200);
    expect(service.scanUrl.mock.calls[0][2]).toBe(PROXY_APPENDED);
  });

  it('scan-pdf: same rule', async () => {
    const { app, service } = buildApp(Number(process.env.TRUST_PROXY_HOPS));
    await request(app).post('/scan-pdf').set('X-Forwarded-For', `${SPOOFED}, ${PROXY_APPENDED}`).set('True-Client-IP', PROXY_APPENDED).send({}).expect(200);
    expect(service.scanPdf.mock.calls[0][2]).toBe(PROXY_APPENDED);
  });

  it('no edge header: X-Forwarded-For is ignored entirely; the socket peer is used', async () => {
    const { app, service } = buildApp(0);
    await request(app).post('/scan').set('X-Forwarded-For', `${SPOOFED}, ${PROXY_APPENDED}`).send({}).expect(200);
    const ip = service.scan.mock.calls[0][2] as string;
    expect(ip).not.toBe(SPOOFED);
    expect(ip).not.toBe(PROXY_APPENDED);
    expect(ip).toMatch(/127\.0\.0\.1|::1/);
  });
});
