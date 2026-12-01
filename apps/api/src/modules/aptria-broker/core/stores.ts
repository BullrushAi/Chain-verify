import type { IdempotencyDecision, OperationKey, StoredResponse } from "./idempotency.js";

/**
 * Durable broker state (F05-1). Production uses the Postgres implementation (`pg-stores.ts`),
 * which `startFromEnv` always builds from APTRIA_PROOF_BROKER_DATABASE_URL. There is no in-memory
 * implementation in `src/`: the only one is a test double under `test/helpers/`, so it cannot be
 * selected by any production configuration.
 */
export interface NonceStore {
  /** Atomically records the nonce for `ttlMs`. True when new (or expired); false on replay. */
  claim(installId: string, nonce: string, now: number, ttlMs: number): Promise<boolean>;
}

export interface IdempotencyStore {
  peek(key: OperationKey, payloadHash: string, now: number): Promise<IdempotencyDecision>;
  /** Atomically claims the operation as in flight. False if a live record already exists. */
  begin(key: OperationKey, payloadHash: string, now: number): Promise<boolean>;
  complete(key: OperationKey, payloadHash: string, response: StoredResponse, now: number): Promise<void>;
  /** The vendor may or may not have acted: the record becomes a sticky HOLD. */
  markUnknown(key: OperationKey, payloadHash: string, now: number): Promise<void>;
  /** A definite, non-committed vendor refusal: the in-flight claim is released so the client may retry. */
  clear(key: OperationKey, payloadHash: string): Promise<void>;
}

/** An operation held in an ambiguous state: never re-sent automatically (H-L1). */
export interface HeldOperation {
  readonly tenantId: string;
  readonly installId: string;
  readonly product: string;
  readonly operationId: string;
  /** "unknown": the vendor may have acted. "in_flight": a claim left by a stopped process (stale). */
  readonly state: "unknown" | "in_flight";
  readonly atMs: number;
}

export interface OperatorClear {
  /** Who cleared it (operator handle). Recorded in the audit table. */
  readonly operator: string;
  /** Why (e.g. the vendor confirmed no proof was minted). Recorded in the audit table. */
  readonly reason: string;
}

/**
 * Operator path for held operations (H-L1). A held operation stays HOLD forever unless an operator,
 * after checking with the vendor, clears it by its full key; every clear is recorded in the durable
 * audit table in the same statement. There is no HTTP route for this: it is the offline CLI only.
 */
export interface HeldOperationStore {
  /** Unknown-outcome records, and in-flight records older than the stale threshold. Oldest first. */
  listHeld(now: number, limit: number): Promise<HeldOperation[]>;
  /** Removes one held record and audits it atomically. Null when no held record matched (nothing changed). */
  clearHeld(key: OperationKey, clear: OperatorClear, now: number): Promise<HeldOperation | null>;
}

export interface QuotaStore {
  /** Atomically consumes one unit of `bucket` in the current fixed window; false when full. */
  take(bucket: string, limit: number, windowMs: number, now: number): Promise<boolean>;
}

/** The highest accepted enrollment-registry serial and the sha256 of that document's signature. */
export interface RegistryHighWater {
  readonly serial: number;
  /** Hex sha256 of the accepted document's signature; "" when nothing has been accepted yet. */
  readonly signatureDigest: string;
}

export const NO_REGISTRY_ACCEPTED: RegistryHighWater = { serial: 0, signatureDigest: "" };

/**
 * Durable high-water mark of accepted registry documents, so a restart can neither accept a
 * rolled-back registry (lower serial) nor a different document that reuses the accepted serial.
 */
export interface RegistrySerialStore {
  highest(): Promise<RegistryHighWater>;
  /** Raises the mark atomically; a serial at or below the stored one leaves it unchanged. */
  record(mark: RegistryHighWater): Promise<void>;
}

export interface BrokerStores {
  readonly nonces: NonceStore;
  readonly idempotency: IdempotencyStore;
  readonly quotas: QuotaStore;
  readonly registrySerial: RegistrySerialStore;
  readonly held: HeldOperationStore;
  close(): Promise<void>;
}

/**
 * Completed (`done`) records are kept this long: the replay window for a client retry. Unknown-outcome
 * records and stale in-flight records never expire (H-L1): they stay HOLD, and are never re-sent,
 * until an operator clears them (HeldOperationStore, `main.js operator clear-hold`).
 */
export const IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000;

/**
 * An in-flight claim older than this belonged to a request whose process stopped mid-call. Its
 * vendor outcome is unknown, so it is reported as a sticky HOLD and never re-sent.
 */
export function inFlightStaleMs(upstreamTimeoutMs: number): number {
  return upstreamTimeoutMs + 60_000;
}

export type IdempotencyState = "in_flight" | "done" | "unknown";

export interface IdempotencyRow {
  readonly payloadHash: string;
  readonly state: IdempotencyState;
  readonly atMs: number;
  readonly response: StoredResponse | null;
}

/** The one decision rule shared by every store implementation. */
export function idempotencyDecision(row: IdempotencyRow | undefined, payloadHash: string, now: number, staleMs: number): IdempotencyDecision {
  if (row === undefined) return { kind: "new" };
  if (row.state === "done" && now - row.atMs >= IDEMPOTENCY_TTL_MS) return { kind: "new" };
  if (row.payloadHash !== payloadHash) return { kind: "conflict" };
  if (row.state === "done") {
    return row.response === null ? { kind: "unknown" } : { kind: "replay", response: row.response };
  }
  if (row.state === "in_flight") return now - row.atMs >= staleMs ? { kind: "unknown" } : { kind: "in_flight" };
  return { kind: "unknown" };
}

/** Start of the fixed window that contains `now` (windows are aligned, so every instance agrees). */
export function quotaWindowStart(now: number, windowMs: number): number {
  return Math.floor(now / windowMs) * windowMs;
}