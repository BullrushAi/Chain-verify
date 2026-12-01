import type { ProofProduct } from "./identity.js";
import type { JsonValue } from "./canonical.js";
import { sha256Hex } from "./canonical.js";

/** A stored, replayable broker answer (only definitive vendor outcomes are stored). */
export interface StoredResponse {
  readonly httpStatus: number;
  readonly body: JsonValue;
}

export type IdempotencyDecision =
  | { readonly kind: "new" }
  | { readonly kind: "replay"; readonly response: StoredResponse }
  | { readonly kind: "conflict" }
  | { readonly kind: "in_flight" }
  /** The upstream call may or may not have happened: never retried automatically (HOLD). */
  | { readonly kind: "unknown" };

export interface OperationKey {
  tenantId: string;
  installId: string;
  product: ProofProduct;
  operationId: string;
}

/** Records are namespaced by (tenant, install, product, operation id). The stores live in stores.ts / pg-stores.ts. */
export function namespacedKey(key: OperationKey): string {
  return [key.tenantId, key.installId, key.product, key.operationId].join("\n");
}

/** Inverse of namespacedKey; null when the stored key is not four non-empty parts. */
export function parseNamespacedKey(text: string): { tenantId: string; installId: string; product: string; operationId: string } | null {
  const parts = text.split("\n");
  if (parts.length !== 4 || parts.some((part) => part === "")) return null;
  const [tenantId, installId, product, operationId] = parts as [string, string, string, string];
  return { tenantId, installId, product, operationId };
}

/** The Idempotency-Key sent upstream: a hash of the namespaced tuple (no raw tenant or install id). */
export function upstreamIdempotencyKey(key: OperationKey): string {
  return sha256Hex(`aptria-proof-broker/v1\n${namespacedKey(key)}`);
}