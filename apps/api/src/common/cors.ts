import type { CorsOptions, CorsOptionsDelegate } from '@nestjs/common/interfaces/external/cors-options.interface.js';

import { CLIENT_IP_HEADER, CLIENT_IP_SIG_HEADER, CLIENT_IP_TS_HEADER } from './client-ip.js';

/**
 * Headers a browser must never be allowed to send cross-origin (RULINGS X2): the
 * web proxy's signed visitor-IP relay headers. They are only ever set
 * server-to-server by the Chain Verify web proxy.
 */
export const CORS_FORBIDDEN_HEADERS: ReadonlySet<string> = new Set([CLIENT_IP_HEADER, CLIENT_IP_TS_HEADER, CLIENT_IP_SIG_HEADER]);

/** Same defaults as Nest's `cors: true` (the `cors` package defaults). */
const BASE_CORS: CorsOptions = {
  origin: '*',
  methods: 'GET,HEAD,PUT,PATCH,POST,DELETE',
  preflightContinue: false,
  optionsSuccessStatus: 204,
};

type CorsRequest = { headers?: Record<string, string | string[] | undefined> };

/**
 * Behaves exactly like `cors: true` (allowed headers reflect the preflight's
 * Access-Control-Request-Headers) except that the forbidden headers are dropped
 * from the reflected list, so a browser preflight for them fails.
 */
export const corsOptionsDelegate: CorsOptionsDelegate<CorsRequest> = (req, callback) => {
  const raw = req?.headers?.['access-control-request-headers'];
  const requested = (Array.isArray(raw) ? raw.join(',') : raw ?? '')
    .split(',')
    .map((h) => h.trim())
    .filter(Boolean);
  const allowed = requested.filter((h) => !CORS_FORBIDDEN_HEADERS.has(h.toLowerCase()));
  // Nothing forbidden requested: leave allowedHeaders unset so the cors package
  // reflects (and sets Vary) exactly as before.
  callback(null, allowed.length === requested.length ? { ...BASE_CORS } : { ...BASE_CORS, allowedHeaders: allowed });
};
