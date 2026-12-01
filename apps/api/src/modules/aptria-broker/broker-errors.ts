import { BROKER_ERRORS, BrokerError, type BrokerErrorCode } from './core/errors.js';

/**
 * Host-only refusal codes of the in-host broker (P05f(a)). The vendored core/errors.ts stays
 * byte-identical; these extend it on the wire with the same `{status:"hold", error:{code,retryable}}`
 * shape, so a client can never read a refusal as a pass.
 */
export const HOST_BROKER_ERRORS = {
  /** C3: config/boot fault, empty registry, or missing body gate. No detail on the wire. */
  BROKER_DISABLED: { http: 503, retryable: true },
  /** C7: Authorization, x-chain-verify-api-key or Cookie on a broker route. */
  CREDENTIAL_HEADER_REFUSED: { http: 400, retryable: false },
  /** C16: any request carrying an Origin header (desktop main-process clients send none). */
  ORIGIN_REFUSED: { http: 403, retryable: false },
  /** C5: identity unknown/inactive, org missing or mismatched, or not on the operator allow-list. */
  IDENTITY_NOT_BOUND: { http: 403, retryable: false },
  /** C8: a field outside the Aptria allow-list (source_type, task, evidence, URL or git fields...). */
  PAYLOAD_NOT_ALLOWED: { http: 400, retryable: false },
  /** C12: no active entitlement for the product (PROOF_BILLING, as the existing routes use). */
  ENTITLEMENT_REQUIRED: { http: 402, retryable: false },
  /** C12: daily cap (tenant or global) reached; the per-minute buckets are the vendored codes. */
  DAILY_QUOTA_EXHAUSTED: { http: 429, retryable: true },
} as const satisfies Record<string, { http: number; retryable: boolean }>;

export type HostBrokerErrorCode = keyof typeof HOST_BROKER_ERRORS;
export type AnyBrokerErrorCode = BrokerErrorCode | HostBrokerErrorCode;

export class HostBrokerError extends Error {
  readonly code: HostBrokerErrorCode;
  readonly httpStatus: number;
  readonly retryable: boolean;

  constructor(code: HostBrokerErrorCode, detail?: string) {
    super(detail === undefined ? code : `${code}: ${detail}`);
    this.name = 'HostBrokerError';
    this.code = code;
    this.httpStatus = HOST_BROKER_ERRORS[code].http;
    this.retryable = HOST_BROKER_ERRORS[code].retryable;
  }
}

export interface WireError {
  readonly code: AnyBrokerErrorCode;
  readonly httpStatus: number;
  readonly retryable: boolean;
}

/** Any thrown value becomes a fixed wire error; unknown errors are INTERNAL_ERROR (500) with no detail. */
export function toWireError(error: unknown): WireError {
  if (error instanceof HostBrokerError || error instanceof BrokerError) {
    return { code: error.code, httpStatus: error.httpStatus, retryable: error.retryable };
  }
  return { code: 'INTERNAL_ERROR', httpStatus: BROKER_ERRORS.INTERNAL_ERROR.http, retryable: BROKER_ERRORS.INTERNAL_ERROR.retryable };
}
