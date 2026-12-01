import { Prisma, type PrismaClient } from '@prisma/client';


import { BrokerError } from './core/errors.js';
import { namespacedKey, parseNamespacedKey, type IdempotencyDecision, type OperationKey, type StoredResponse } from './core/idempotency.js';
import {
  IDEMPOTENCY_TTL_MS,
  idempotencyDecision,
  NO_REGISTRY_ACCEPTED,
  quotaWindowStart,
  type HeldOperation,
  type IdempotencyRow,
  type IdempotencyState,
  type OperatorClear,
  type RegistryHighWater,
} from './core/stores.js';

/**
 * The database port the broker stores use: parameterized raw SQL only (Prisma.sql tagged templates,
 * never string concatenation), plus one narrow identity read that selects id and organizationId only.
 */
export interface BrokerDb {
  queryRaw<T>(query: Prisma.Sql): Promise<T[]>;
  executeRaw(query: Prisma.Sql): Promise<number>;
  findActiveIdentity(id: string): Promise<{ id: string; organizationId: string | null } | null>;
}

/** The host PrismaService (a PrismaClient) seen through the BrokerDb port. */
export function brokerDbFromPrisma(prisma: PrismaClient): BrokerDb {
  return {
    queryRaw: <T>(query: Prisma.Sql) => prisma.$queryRaw<T[]>(query),
    executeRaw: (query: Prisma.Sql) => prisma.$executeRaw(query),
    findActiveIdentity: (id: string) =>
      prisma.apiIdentity.findFirst({ where: { id, active: true }, select: { id: true, organizationId: true } }),
  };
}

/** The six additive tables of migration 20261116000000_aptria_broker (C14). */
export const BROKER_TABLES = [
  'aptria_broker_nonce',
  'aptria_broker_idempotency',
  'aptria_broker_quota',
  'aptria_broker_registry_state',
  'aptria_broker_operator_audit',
  'aptria_broker_identity_binding',
] as const;

/** Bounded cleanup: at most this many rows per statement, at most once a minute (C14). */
export const PRUNE_BATCH = 500;
const PRUNE_EVERY_MS = 60_000;

function num(value: unknown): number {
  const n = typeof value === 'bigint' ? Number(value) : typeof value === 'string' ? Number(value) : value;
  if (typeof n !== 'number' || !Number.isFinite(n)) throw new BrokerError('STORE_UNAVAILABLE', 'durable store returned a malformed number');
  return n;
}

export interface BoundIdentity {
  readonly id: string;
  readonly organizationId: string;
}

export type BindingCheck =
  | { readonly ok: true; readonly identity: BoundIdentity }
  | { readonly ok: false; readonly reason: 'UNKNOWN_OR_INACTIVE' | 'NO_ORGANIZATION' | 'ORG_MISMATCH' | 'NOT_ALLOW_LISTED' };

/**
 * Postgres-backed broker state on the HOST database (option C of the packet). Every store error
 * becomes STORE_UNAVAILABLE (503), raised before any verification runs (C9).
 */
export class PrismaBrokerStores {
  private lastPrune = 0;

  constructor(
    private readonly db: BrokerDb,
    private readonly staleMs: number,
  ) {}

  private async q<T>(query: Prisma.Sql): Promise<T[]> {
    try {
      return await this.db.queryRaw<T>(query);
    } catch {
      throw new BrokerError('STORE_UNAVAILABLE', 'durable store query failed');
    }
  }

  private async x(query: Prisma.Sql): Promise<number> {
    try {
      return await this.db.executeRaw(query);
    } catch {
      throw new BrokerError('STORE_UNAVAILABLE', 'durable store statement failed');
    }
  }

  /** C3: the tables must exist and be readable; otherwise the broker stays in disabled-mode. */
  async assertSchema(): Promise<void> {
    await this.q(Prisma.sql`SELECT 1 FROM aptria_broker_nonce LIMIT 0`);
    await this.q(Prisma.sql`SELECT 1 FROM aptria_broker_idempotency LIMIT 0`);
    await this.q(Prisma.sql`SELECT 1 FROM aptria_broker_quota LIMIT 0`);
    await this.q(Prisma.sql`SELECT 1 FROM aptria_broker_registry_state LIMIT 0`);
    await this.q(Prisma.sql`SELECT 1 FROM aptria_broker_operator_audit LIMIT 0`);
    await this.q(Prisma.sql`SELECT 1 FROM aptria_broker_identity_binding LIMIT 0`);
  }

  /** C9: INSERT ... ON CONFLICT DO NOTHING semantics; an expired nonce row may be reclaimed. */
  async claimNonce(installId: string, nonce: string, now: number, ttlMs: number): Promise<boolean> {
    this.maybePrune(now);
    const rows = await this.q<{ ok: number }>(Prisma.sql`
      INSERT INTO aptria_broker_nonce (install_id, nonce, expires_at) VALUES (${installId}, ${nonce}, ${BigInt(now + ttlMs)})
      ON CONFLICT (install_id, nonce) DO UPDATE SET expires_at = EXCLUDED.expires_at
      WHERE aptria_broker_nonce.expires_at <= ${BigInt(now)}
      RETURNING 1 AS ok`);
    return rows.length === 1;
  }

  async peek(key: OperationKey, payloadHash: string, now: number): Promise<IdempotencyDecision> {
    const rows = await this.q<{ payload_hash: unknown; state: unknown; http_status: unknown; response: unknown; at_ms: unknown }>(
      Prisma.sql`SELECT payload_hash, state, http_status, response, at_ms FROM aptria_broker_idempotency WHERE op_key = ${namespacedKey(key)}`,
    );
    const row = rows[0];
    if (row === undefined) return idempotencyDecision(undefined, payloadHash, now, this.staleMs);
    if (typeof row.payload_hash !== 'string' || (row.state !== 'in_flight' && row.state !== 'done' && row.state !== 'unknown')) {
      throw new BrokerError('STORE_UNAVAILABLE', 'durable store returned a malformed idempotency row');
    }
    const state: IdempotencyState = row.state;
    const response: StoredResponse | null =
      state === 'done' ? { httpStatus: num(row.http_status), body: row.response as StoredResponse['body'] } : null;
    const parsed: IdempotencyRow = { payloadHash: row.payload_hash, state, atMs: num(row.at_ms), response };
    return idempotencyDecision(parsed, payloadHash, now, this.staleMs);
  }

  async begin(key: OperationKey, payloadHash: string, now: number): Promise<boolean> {
    const rows = await this.q<{ ok: number }>(Prisma.sql`
      INSERT INTO aptria_broker_idempotency (op_key, payload_hash, state, at_ms) VALUES (${namespacedKey(key)}, ${payloadHash}, 'in_flight', ${BigInt(now)})
      ON CONFLICT (op_key) DO UPDATE
        SET payload_hash = EXCLUDED.payload_hash, state = 'in_flight', http_status = NULL, response = NULL, at_ms = EXCLUDED.at_ms
      WHERE aptria_broker_idempotency.state = 'done' AND aptria_broker_idempotency.at_ms <= ${BigInt(now - IDEMPOTENCY_TTL_MS)}
      RETURNING 1 AS ok`);
    return rows.length === 1;
  }

  async complete(key: OperationKey, payloadHash: string, response: StoredResponse, now: number): Promise<void> {
    await this.x(Prisma.sql`
      UPDATE aptria_broker_idempotency SET state = 'done', http_status = ${response.httpStatus}, response = ${JSON.stringify(response.body)}::jsonb, at_ms = ${BigInt(now)}
      WHERE op_key = ${namespacedKey(key)} AND payload_hash = ${payloadHash} AND state = 'in_flight'`);
  }

  async markUnknown(key: OperationKey, payloadHash: string, now: number): Promise<void> {
    await this.x(Prisma.sql`
      UPDATE aptria_broker_idempotency SET state = 'unknown', at_ms = ${BigInt(now)}
      WHERE op_key = ${namespacedKey(key)} AND payload_hash = ${payloadHash} AND state = 'in_flight'`);
  }

  async clear(key: OperationKey, payloadHash: string): Promise<void> {
    await this.x(Prisma.sql`
      DELETE FROM aptria_broker_idempotency WHERE op_key = ${namespacedKey(key)} AND payload_hash = ${payloadHash} AND state = 'in_flight'`);
  }

  /** Atomic fixed-window counter shared by every instance (per-minute and per-day buckets). */
  async take(bucket: string, limit: number, windowMs: number, now: number): Promise<boolean> {
    const rows = await this.q<{ used: number }>(Prisma.sql`
      INSERT INTO aptria_broker_quota (bucket, window_start, used) VALUES (${bucket}, ${BigInt(quotaWindowStart(now, windowMs))}, 1)
      ON CONFLICT (bucket, window_start) DO UPDATE SET used = aptria_broker_quota.used + 1
      WHERE aptria_broker_quota.used < ${limit}
      RETURNING used`);
    return rows.length === 1;
  }

  async highestSerial(): Promise<RegistryHighWater> {
    const rows = await this.q<{ highest_serial: unknown; signature_sha256: unknown }>(
      Prisma.sql`SELECT highest_serial, signature_sha256 FROM aptria_broker_registry_state WHERE id = 1`,
    );
    const row = rows[0];
    if (row === undefined) return NO_REGISTRY_ACCEPTED;
    if (typeof row.signature_sha256 !== 'string') throw new BrokerError('STORE_UNAVAILABLE', 'durable store returned a malformed registry mark');
    return { serial: num(row.highest_serial), signatureDigest: row.signature_sha256 };
  }

  async recordSerial(mark: RegistryHighWater): Promise<void> {
    if (mark.serial < 1) return;
    await this.x(Prisma.sql`
      INSERT INTO aptria_broker_registry_state (id, highest_serial, signature_sha256) VALUES (1, ${BigInt(mark.serial)}, ${mark.signatureDigest})
      ON CONFLICT (id) DO UPDATE SET highest_serial = EXCLUDED.highest_serial, signature_sha256 = EXCLUDED.signature_sha256
      WHERE aptria_broker_registry_state.highest_serial < EXCLUDED.highest_serial`);
  }

  /**
   * C5 (A-H1 / A-H2): the two-sided binding. The api_identities row is read by id with active=true,
   * selecting ONLY id and organizationId (never apiKeyHash). It must carry a non-empty organization
   * equal to the registry pin, and the id must be on the operator-written allow-list with the same
   * organization. The user handed to verification is built from this row only.
   */
  async checkBinding(apiIdentityId: string, pinnedOrganizationId: string): Promise<BindingCheck> {
    let row: { id: string; organizationId: string | null } | null;
    try {
      row = await this.db.findActiveIdentity(apiIdentityId);
    } catch {
      throw new BrokerError('STORE_UNAVAILABLE', 'identity lookup failed');
    }
    if (row === null) return { ok: false, reason: 'UNKNOWN_OR_INACTIVE' };
    if (typeof row.organizationId !== 'string' || row.organizationId.trim() === '') return { ok: false, reason: 'NO_ORGANIZATION' };
    if (row.organizationId !== pinnedOrganizationId) return { ok: false, reason: 'ORG_MISMATCH' };
    const allowed = await this.q<{ organization_id: unknown }>(
      Prisma.sql`SELECT organization_id FROM aptria_broker_identity_binding WHERE api_identity_id = ${row.id}`,
    );
    const binding = allowed[0];
    if (binding === undefined || binding.organization_id !== row.organizationId) return { ok: false, reason: 'NOT_ALLOW_LISTED' };
    return { ok: true, identity: { id: row.id, organizationId: row.organizationId } };
  }

  async listHeld(now: number, limit: number): Promise<HeldOperation[]> {
    const rows = await this.q<{ op_key: unknown; state: unknown; at_ms: unknown }>(Prisma.sql`
      SELECT op_key, state, at_ms FROM aptria_broker_idempotency
      WHERE state = 'unknown' OR (state = 'in_flight' AND at_ms <= ${BigInt(now - this.staleMs)})
      ORDER BY at_ms, op_key LIMIT ${limit}`);
    return rows.map((row) => this.heldRow(row));
  }

  /** One statement: remove the held record and write its audit row, or change nothing. */
  async clearHeld(key: OperationKey, clear: OperatorClear, now: number): Promise<HeldOperation | null> {
    const rows = await this.q<{ op_key: unknown; state: unknown; at_ms: unknown }>(Prisma.sql`
      WITH gone AS (
        DELETE FROM aptria_broker_idempotency
        WHERE op_key = ${namespacedKey(key)} AND (state = 'unknown' OR (state = 'in_flight' AND at_ms <= ${BigInt(now - this.staleMs)}))
        RETURNING op_key, state, at_ms
      ), audited AS (
        INSERT INTO aptria_broker_operator_audit (at_ms, action, subject, prior_state, operator, reason)
        SELECT ${BigInt(now)}, 'clear_hold', op_key, state, ${clear.operator}, ${clear.reason} FROM gone
        RETURNING 1
      )
      SELECT gone.op_key, gone.state, gone.at_ms FROM gone, audited`);
    const row = rows[0];
    return row === undefined ? null : this.heldRow(row);
  }

  private heldRow(row: { op_key: unknown; state: unknown; at_ms: unknown }): HeldOperation {
    const parts = typeof row.op_key === 'string' ? parseNamespacedKey(row.op_key) : null;
    if (parts === null || (row.state !== 'unknown' && row.state !== 'in_flight')) {
      throw new BrokerError('STORE_UNAVAILABLE', 'durable store returned a malformed held operation');
    }
    return { ...parts, state: row.state, atMs: num(row.at_ms) };
  }

  /** Expired rows only, in bounded batches, off the request path; held records are never pruned. */
  private maybePrune(now: number): void {
    if (now - this.lastPrune < PRUNE_EVERY_MS) return;
    this.lastPrune = now;
    void this.pruneOnce(now).catch(() => undefined);
  }

  /** Exposed for tests: one bounded pass. Returns rows deleted per table. */
  async pruneOnce(now: number): Promise<{ nonce: number; quota: number; idempotency: number }> {
    const nonce = await this.x(Prisma.sql`
      DELETE FROM aptria_broker_nonce WHERE ctid IN (
        SELECT ctid FROM aptria_broker_nonce WHERE expires_at <= ${BigInt(now)} LIMIT ${PRUNE_BATCH})`);
    const quota = await this.x(Prisma.sql`
      DELETE FROM aptria_broker_quota WHERE ctid IN (
        SELECT ctid FROM aptria_broker_quota WHERE window_start < ${BigInt(now - 2 * 86_400_000)} LIMIT ${PRUNE_BATCH})`);
    const idempotency = await this.x(Prisma.sql`
      DELETE FROM aptria_broker_idempotency WHERE ctid IN (
        SELECT ctid FROM aptria_broker_idempotency WHERE state = 'done' AND at_ms <= ${BigInt(now - IDEMPOTENCY_TTL_MS)} LIMIT ${PRUNE_BATCH})`);
    return { nonce, quota, idempotency };
  }
}
