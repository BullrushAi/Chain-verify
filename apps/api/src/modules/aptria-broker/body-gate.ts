import type { IncomingMessage, ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';

import { BROKER_DEFAULT_LIMITS, brokerFlagOn, type BrokerEnv } from './broker-config.js';
import type { AnyBrokerErrorCode } from './broker-errors.js';

/** Mount path of the broker routes (global prefix `api` + controller `aptria/v1`). */
export const APTRIA_BROKER_MOUNT = '/api/aptria';

/** Raw request bytes captured by the gate, keyed by the request object (no property on req). */
const gatedBodies = new WeakMap<IncomingMessage, Buffer>();

export function gatedRawBody(req: IncomingMessage): Buffer | undefined {
  return gatedBodies.get(req);
}

type Next = (error?: unknown) => void;

function refuse(res: ServerResponse, status: number, code: AnyBrokerErrorCode, retryable: boolean): void {
  const requestId = randomUUID();
  if (res.headersSent) return;
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'x-request-id': requestId,
  });
  res.end(JSON.stringify({ status: 'hold', error: { code, retryable }, requestId }));
}

/**
 * C10 / C16 gate for `/api/aptria/*`, installed with `app.use` BEFORE Nest registers its JSON
 * parser and CORS (both are added later, at app.init), so for these routes:
 *  - any request carrying an Origin header (including a CORS preflight) is refused 403 before the
 *    host's global `cors:true` can answer it;
 *  - a POST body is read raw with the 64 KiB cap enforced while reading (and on Content-Length
 *    first), BEFORE any JSON parse. The bytes are kept for signature verification over the exact
 *    raw body; the stream is then fully consumed, so the host JSON parser finds the request
 *    finished and never parses it.
 * The gate never throws; it is a no-op for every other path.
 */
export function aptriaBrokerBodyGate(maxBytes: number = BROKER_DEFAULT_LIMITS.maxBodyBytes) {
  return (req: IncomingMessage, res: ServerResponse, next: Next): void => {
    if (req.headers.origin !== undefined) {
      refuse(res, 403, 'ORIGIN_REFUSED', false);
      req.resume();
      return;
    }
    if (req.method !== 'POST') {
      next();
      return;
    }
    const declared = req.headers['content-length'];
    if (typeof declared === 'string' && /^\d+$/.test(declared) && Number(declared) > maxBytes) {
      refuse(res, 413, 'BODY_TOO_LARGE', false);
      req.resume();
      return;
    }
    const chunks: Buffer[] = [];
    let total = 0;
    let done = false;
    const finish = (error?: AnyBrokerErrorCode) => {
      if (done) return;
      done = true;
      if (error === 'BODY_TOO_LARGE') {
        // Answer now; the rest of the stream is drained and discarded, never buffered.
        chunks.length = 0;
        refuse(res, 413, 'BODY_TOO_LARGE', false);
        return;
      }
      if (error !== undefined) {
        refuse(res, 400, error, false);
        return;
      }
      gatedBodies.set(req, Buffer.concat(chunks));
      next();
    };
    req.on('data', (chunk: Buffer | string) => {
      if (done) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBytes) {
        finish('BODY_TOO_LARGE');
        return;
      }
      chunks.push(buf);
    });
    req.on('end', () => finish());
    req.on('error', () => finish('INVALID_REQUEST'));
    req.on('aborted', () => finish('INVALID_REQUEST'));
  };
}

/** Minimal surface of the Nest app used to install the gate (app-factory.ts and tests). */
export interface UsesMiddleware {
  use(path: string, handler: (req: IncomingMessage, res: ServerResponse, next: Next) => void): unknown;
}

/**
 * Installs the gate when the broker flag is on. Called from the host's createConfiguredApp (app-factory.ts) right after NestFactory.create
 * and before listen/init. Never throws (C3): a failure here leaves the broker routes without a gate,
 * which the service treats as disabled-mode (BODY_GATE_MISSING -> 503).
 */
export function installAptriaBrokerBodyGate(app: UsesMiddleware, env: BrokerEnv = process.env): boolean {
  try {
    if (!brokerFlagOn(env)) return false;
    app.use(APTRIA_BROKER_MOUNT, aptriaBrokerBodyGate());
    return true;
  } catch {
    return false;
  }
}
