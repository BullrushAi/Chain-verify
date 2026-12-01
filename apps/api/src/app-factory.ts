import type { Type } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';

import { corsOptionsDelegate } from './common/cors.js';
import { configureTrustProxy } from './common/trust-proxy.js';
import { installAptriaBrokerBodyGate } from './modules/aptria-broker/body-gate.js';

/**
 * Creates the Nest app with the request-identity settings every per-IP limit
 * depends on: CORS that never allows the signed client-IP relay headers, and
 * Express `trust proxy` from TRUST_PROXY_HOPS. main.ts must build the app through
 * here (asserted behaviourally in app-factory.spec.ts).
 */
export async function createConfiguredApp(rootModule: Type<unknown>): Promise<NestExpressApplication> {
  const app = await NestFactory.create<NestExpressApplication>(rootModule, { cors: corsOptionsDelegate, rawBody: true });
  configureTrustProxy(app);
  // P05f(a): the in-host Aptria broker's raw-body/Origin gate, on this same app, before Nest's
  // body parsers and CORS (registered at init). No-op unless APTRIA_BROKER_ENABLED=true.
  installAptriaBrokerBodyGate(app);
  return app;
}
