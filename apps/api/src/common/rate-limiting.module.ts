import 'reflect-metadata';
import { Injectable, Module, type ExecutionContext } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { ThrottlerGuard, ThrottlerModule, type ThrottlerModuleOptions } from '@nestjs/throttler';

import { resolveClientIp } from './client-ip.js';

/** Metadata key prefix @nestjs/throttler v6 uses for `@Throttle` limits (not exported by the package). */
const THROTTLER_LIMIT = 'THROTTLER:LIMIT';

/** Window for every named throttler, in milliseconds (@nestjs/throttler v6 unit). */
export const RATE_LIMIT_TTL_MS = 60_000;
/** Applies to every route that does not carry its own `@Throttle({ default })` override. */
export const DEFAULT_RATE_LIMIT = 120;
/** Applies only to routes that opt in with `@Throttle({ public: ... })` (unauthenticated intake). */
export const PUBLIC_RATE_LIMIT = 20;

/**
 * `@Throttle({ [name]: ... })` stores its limit under `THROTTLER_LIMIT + name` on the
 * route handler or controller class. ThrottlerGuard runs EVERY configured throttler on
 * EVERY route unless skipped, so a named throttler that only some routes opt into must
 * skip itself when no such override is present.
 */
function hasRouteOverride(name: string, context: ExecutionContext): boolean {
  const key = THROTTLER_LIMIT + name;
  return (
    Reflect.getMetadata(key, context.getHandler()) !== undefined ||
    Reflect.getMetadata(key, context.getClass()) !== undefined
  );
}

export function buildThrottlerOptions(): ThrottlerModuleOptions {
  return {
    throttlers: [
      { name: 'default', ttl: RATE_LIMIT_TTL_MS, limit: DEFAULT_RATE_LIMIT },
      {
        name: 'public',
        ttl: RATE_LIMIT_TTL_MS,
        limit: PUBLIC_RATE_LIMIT,
        skipIf: (context) => !hasRouteOverride('public', context),
      },
    ],
  };
}

/**
 * Throttler keyed on the same client identity as the InvoiceProof free-scan gate:
 * the edge's True-Client-IP (else the socket peer; H-M2), or the web proxy's visitor IP
 * only when the shared proxy secret matches (A-M2, RULINGS X3/X5). Without this, every
 * website visitor proxied through the web app would share the web server's bucket.
 */
@Injectable()
export class ClientIpThrottlerGuard extends ThrottlerGuard {
  protected override async getTracker(req: Record<string, any>): Promise<string> {
    return resolveClientIp(req as Parameters<typeof resolveClientIp>[0]);
  }
}

/**
 * Global rate limiting. In-memory storage (per API instance); the tracker is the
 * resolved client IP (see ClientIpThrottlerGuard).
 */
@Module({
  imports: [ThrottlerModule.forRoot(buildThrottlerOptions())],
  providers: [{ provide: APP_GUARD, useClass: ClientIpThrottlerGuard }],
  exports: [ThrottlerModule],
})
export class RateLimitingModule {}
