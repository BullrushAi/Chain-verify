/**
 * Work Item 2 (URL intake for InvoiceProof) — controller wiring for
 * POST /invoice-proof/scan-url: public route, delegates to
 * InvoiceProofService.scanUrl() with a trimmed URL + resolved client IP,
 * rejects a missing/blank url BEFORE ever calling the service.
 */
import 'reflect-metadata';

import { BadRequestException } from '@nestjs/common';
import type { Request } from 'express';
import { describe, expect, it, vi } from 'vitest';

import { IS_PUBLIC_KEY } from '../auth/decorators/public.decorator.js';
import { InvoiceProofController } from './invoice-proof.controller.js';

function makeRequest(overrides: Partial<Request> = {}): Request {
  return {
    headers: { 'true-client-ip': '203.0.113.5' },
    ip: '6.6.6.6', // never read (H-M2)
    socket: { remoteAddress: '10.0.0.9' },
    ...overrides,
  } as unknown as Request;
}

describe('POST /invoice-proof/scan-url — route wiring', () => {
  it('is marked @Public() — matches scan/scan-pdf (anonymous free-scan gate applies, not JWT)', () => {
    expect(Reflect.getMetadata(IS_PUBLIC_KEY, InvoiceProofController.prototype.scanUrl)).toBe(true);
  });

  it('delegates to invoiceProof.scanUrl with the trimmed url, user, client IP, and email', async () => {
    const scanUrl = vi.fn().mockResolvedValue({ status: 'SCANNED', ok: true, extraction: null, scan: null });
    const controller = new InvoiceProofController({ scanUrl } as never);
    const user = { id: 'user-1', email: 'u@x.co', displayName: 'U', role: 'USER' };

    await controller.scanUrl(
      { url: '  https://vendor.example.com/invoice  ' },
      user as never,
      makeRequest(),
      'notify@example.com',
    );

    expect(scanUrl).toHaveBeenCalledWith(
      'https://vendor.example.com/invoice', // trimmed
      user,
      '203.0.113.5',
      'notify@example.com',
    );
  });

  it('uses the edge True-Client-IP, never req.ip or the leftmost X-Forwarded-For (A-M2, H-M2)', async () => {
    const scanUrl = vi.fn().mockResolvedValue({ status: 'SCANNED', ok: true, extraction: null, scan: null });
    const controller = new InvoiceProofController({ scanUrl } as never);

    await controller.scanUrl(
      { url: 'https://vendor.example.com/invoice' },
      null,
      makeRequest({ headers: { 'x-forwarded-for': '198.51.100.7, 10.0.0.1', 'true-client-ip': '203.0.113.5' } }),
      undefined,
    );

    expect(scanUrl.mock.calls[0][2]).toBe('203.0.113.5');
  });

  it('rejects a missing url BEFORE calling the service', async () => {
    const scanUrl = vi.fn();
    const controller = new InvoiceProofController({ scanUrl } as never);

    await expect(controller.scanUrl({}, null, makeRequest(), undefined)).rejects.toBeInstanceOf(
      BadRequestException,
    );
    expect(scanUrl).not.toHaveBeenCalled();
  });

  it('rejects a blank/whitespace-only url BEFORE calling the service', async () => {
    const scanUrl = vi.fn();
    const controller = new InvoiceProofController({ scanUrl } as never);

    await expect(controller.scanUrl({ url: '   ' }, null, makeRequest(), undefined)).rejects.toBeInstanceOf(
      BadRequestException,
    );
    expect(scanUrl).not.toHaveBeenCalled();
  });
});
