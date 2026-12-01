import { Controller, Get, HttpCode, Post, Req, Res } from '@nestjs/common';
import { ApiExcludeController } from '@nestjs/swagger';
import { Throttle } from '@nestjs/throttler';
import type { Request, Response } from 'express';

import { directClientIp } from '../../common/client-ip.js';
import type { ProofProduct } from './core/identity.js';
import { gatedRawBody } from './body-gate.js';
import { AptriaBrokerService, type BrokerReply, type BrokerRequest } from './aptria-broker.service.js';

/** Host ThrottlerGuard stays on (C12) with a lower per-address limit than the host default (120/min). */
export const APTRIA_BROKER_THROTTLE_PER_MINUTE = 30;

function toBrokerRequest(req: Request): BrokerRequest {
  return {
    method: req.method,
    path: req.originalUrl,
    headers: req.headers,
    ip: directClientIp(req),
    rawBody: gatedRawBody(req),
  };
}

function send(res: Response, reply: BrokerReply): void {
  res
    .status(reply.httpStatus)
    .set({
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'x-request-id': reply.requestId,
      ...(reply.replay === true ? { 'x-aptria-idempotent-replay': 'true' } : {}),
    })
    .json(reply.body);
}

/**
 * Keyless Aptria proof broker (P05f(a)). Exactly three POST routes and a health route; no read,
 * list, proof-lookup or usage route (C7). Authentication is the install signature only: the host
 * API-key guard is not applied and any host credential header is refused (C7).
 */
@ApiExcludeController()
@Throttle({ default: { ttl: 60_000, limit: APTRIA_BROKER_THROTTLE_PER_MINUTE } })
@Controller('aptria/v1')
export class AptriaBrokerController {
  constructor(private readonly broker: AptriaBrokerService) {}

  @Post('proof/invoice-proof')
  @HttpCode(200)
  async invoiceProof(@Req() req: Request, @Res() res: Response): Promise<void> {
    send(res, await this.broker.handle('invoice_proof' satisfies ProofProduct, toBrokerRequest(req)));
  }

  @Post('proof/verify')
  @HttpCode(200)
  async verify(@Req() req: Request, @Res() res: Response): Promise<void> {
    send(res, await this.broker.handle('verify_api', toBrokerRequest(req)));
  }

  @Post('proof/audit-proof')
  @HttpCode(200)
  async auditProof(@Req() req: Request, @Res() res: Response): Promise<void> {
    send(res, await this.broker.handle('audit_proof', toBrokerRequest(req)));
  }

  @Get('health')
  async health(@Req() req: Request, @Res() res: Response): Promise<void> {
    send(res, await this.broker.health(toBrokerRequest(req)));
  }
}
