import { BrokerError, type BrokerErrorCode } from "./errors.js";
import type { QuotaStore } from "./stores.js";

/**
 * In-process fixed-window counter, used only for the pre-authentication flood limiter. That limiter
 * protects this process (and the durable store) from unauthenticated traffic; it carries no
 * security state, so it deliberately does not cost a database round trip per request.
 */
export class FixedWindowLimiter {
  private readonly windows = new Map<string, { start: number; count: number }>();

  constructor(
    private readonly limit: number,
    private readonly windowMs: number,
    private readonly maxKeys = 50_000,
  ) {}

  /** Consumes one unit for `key`; false when the window is already full. */
  take(key: string, now: number): boolean {
    const current = this.windows.get(key);
    if (current === undefined || now - current.start >= this.windowMs) {
      if (current === undefined && this.windows.size >= this.maxKeys) this.prune(now);
      if (current === undefined && this.windows.size >= this.maxKeys) return false;
      this.windows.set(key, { start: now, count: 1 });
      return true;
    }
    if (current.count >= this.limit) return false;
    current.count += 1;
    return true;
  }

  private prune(now: number): void {
    for (const [key, window] of this.windows) if (now - window.start >= this.windowMs) this.windows.delete(key);
  }
}

/** Caps upstream calls in flight in this process. */
export class ConcurrencyGate {
  private active = 0;

  constructor(private readonly max: number) {}

  tryAcquire(): boolean {
    if (this.active >= this.max) return false;
    this.active += 1;
    return true;
  }

  release(): void {
    if (this.active > 0) this.active -= 1;
  }
}

export interface QuotaLimits {
  installPerMinute: number;
  tenantPerMinute: number;
  globalPerMinute: number;
}

/**
 * Per-install, per-tenant and global quotas held in the durable quota store (atomic increments), so
 * a restart does not reset them and every instance shares them. Checked in that order, before any
 * upstream call; buckets are namespaced by verified identity.
 */
export class QuotaGuard {
  constructor(
    private readonly limits: QuotaLimits,
    private readonly store: QuotaStore,
    private readonly windowMs = 60_000,
  ) {}

  async consume(tenantId: string, installId: string, now: number): Promise<void> {
    const checks: Array<[string, number, BrokerErrorCode]> = [
      [`install\n${tenantId}\n${installId}`, this.limits.installPerMinute, "INSTALL_QUOTA_EXHAUSTED"],
      [`tenant\n${tenantId}`, this.limits.tenantPerMinute, "TENANT_QUOTA_EXHAUSTED"],
      ["global", this.limits.globalPerMinute, "GLOBAL_QUOTA_EXHAUSTED"],
    ];
    for (const [bucket, limit, code] of checks) {
      if (!(await this.store.take(bucket, limit, this.windowMs, now))) throw new BrokerError(code);
    }
  }
}