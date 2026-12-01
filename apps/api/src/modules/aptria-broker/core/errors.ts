/**
 * Typed broker errors. Every failure the broker can return is one of these codes, each with a fixed
 * HTTP status and a retryable flag. The wire body is always `{status:"hold", error:{code, retryable}}`
 * so a client can never mistake a failure for a Chain Verify pass. Messages never carry secrets.
 */
export const BROKER_ERRORS = {
  INVALID_REQUEST: { http: 400, retryable: false },
  UNAUTHENTICATED: { http: 401, retryable: false },
  REQUEST_EXPIRED: { http: 401, retryable: false },
  REQUEST_REPLAYED: { http: 401, retryable: false },
  CREDENTIAL_EXPIRED: { http: 401, retryable: false },
  INSTALL_REVOKED: { http: 403, retryable: false },
  TENANT_MISMATCH: { http: 403, retryable: false },
  CONSENT_DENIED: { http: 403, retryable: false },
  NOT_FOUND: { http: 404, retryable: false },
  METHOD_NOT_ALLOWED: { http: 405, retryable: false },
  IDEMPOTENCY_CONFLICT: { http: 409, retryable: false },
  OPERATION_IN_PROGRESS: { http: 409, retryable: true },
  BODY_TOO_LARGE: { http: 413, retryable: false },
  UNSUPPORTED_MEDIA_TYPE: { http: 415, retryable: false },
  RATE_LIMITED: { http: 429, retryable: true },
  INSTALL_QUOTA_EXHAUSTED: { http: 429, retryable: true },
  TENANT_QUOTA_EXHAUSTED: { http: 429, retryable: true },
  GLOBAL_QUOTA_EXHAUSTED: { http: 429, retryable: true },
  CONCURRENCY_LIMIT: { http: 429, retryable: true },
  UPSTREAM_AUTH_REJECTED: { http: 502, retryable: false },
  UPSTREAM_REJECTED: { http: 502, retryable: false },
  UPSTREAM_UNAVAILABLE: { http: 502, retryable: false },
  UPSTREAM_INVALID_RESPONSE: { http: 502, retryable: false },
  UPSTREAM_OUTCOME_UNKNOWN: { http: 502, retryable: false },
  UPSTREAM_QUOTA_EXHAUSTED: { http: 503, retryable: false },
  UPSTREAM_RATE_LIMITED: { http: 503, retryable: true },
  BROKER_KEY_MISSING: { http: 503, retryable: true },
  STORE_UNAVAILABLE: { http: 503, retryable: false },
  UPSTREAM_TIMEOUT: { http: 504, retryable: false },
  INTERNAL_ERROR: { http: 500, retryable: false },
} as const satisfies Record<string, { http: number; retryable: boolean }>;

export type BrokerErrorCode = keyof typeof BROKER_ERRORS;

export class BrokerError extends Error {
  readonly code: BrokerErrorCode;
  readonly httpStatus: number;
  readonly retryable: boolean;

  constructor(code: BrokerErrorCode, detail?: string) {
    super(detail === undefined ? code : `${code}: ${detail}`);
    this.name = "BrokerError";
    this.code = code;
    this.httpStatus = BROKER_ERRORS[code].http;
    this.retryable = BROKER_ERRORS[code].retryable;
  }
}

/** Startup/configuration refusal. The broker process must not start when this is thrown. */
export class BrokerConfigError extends Error {
  readonly code:
    | "BROKER_KEY_MISSING"
    | "BROKER_KEY_INVALID"
    | "BROKER_CONFIG_INVALID"
    | "BROKER_STORE_MISSING"
    | "BROKER_STORE_UNAVAILABLE"
    | "BROKER_STORE_TLS_REQUIRED"
    | "BROKER_STORE_TLS_UNVERIFIED_BY_ENV"
    | "BROKER_UPSTREAM_TLS_UNVERIFIED_BY_ENV"
    | "BROKER_REGISTRY_INVALID";

  constructor(code: BrokerConfigError["code"], detail: string) {
    super(`${code}: ${detail}`);
    this.name = "BrokerConfigError";
    this.code = code;
  }
}

export function isBrokerError(value: unknown): value is BrokerError {
  return value instanceof BrokerError;
}
