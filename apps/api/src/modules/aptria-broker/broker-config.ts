import { existsSync, statSync } from 'node:fs';
import type { KeyObject } from 'node:crypto';

import { parseEnrollmentAuthorityKey } from './core/registry.js';
import { parseTrustProxyHops, type TrustProxyHops } from '../../common/trust-proxy.js';

/**
 * Env NAMES of the in-host Aptria broker (P05f(a)). No value is a secret: the enrollment keys are
 * PUBLIC keys and the registry file is authority-signed public data. There is no Chain Verify key.
 */
export const APTRIA_BROKER_ENV = {
  enabled: 'APTRIA_BROKER_ENABLED',
  enrollmentPublicKey: 'APTRIA_BROKER_ENROLLMENT_PUBLIC_KEY',
  enrollmentNextPublicKey: 'APTRIA_BROKER_ENROLLMENT_NEXT_PUBLIC_KEY',
  registryFile: 'APTRIA_BROKER_REGISTRY_FILE',
  preAuthPerMinute: 'APTRIA_BROKER_PREAUTH_PER_MINUTE',
  installPreAuthPerMinute: 'APTRIA_BROKER_INSTALL_PREAUTH_PER_MINUTE',
  installPerMinute: 'APTRIA_BROKER_INSTALL_PER_MINUTE',
  tenantPerMinute: 'APTRIA_BROKER_TENANT_PER_MINUTE',
  globalPerMinute: 'APTRIA_BROKER_GLOBAL_PER_MINUTE',
  tenantPerDay: 'APTRIA_BROKER_TENANT_PER_DAY',
  globalPerDay: 'APTRIA_BROKER_GLOBAL_PER_DAY',
  maxConcurrent: 'APTRIA_BROKER_MAX_CONCURRENT',
} as const;

/** Host settings the broker reads but does not own. */
export const HOST_ENV = {
  trustProxyHops: 'TRUST_PROXY_HOPS',
  nodeTlsRejectUnauthorized: 'NODE_TLS_REJECT_UNAUTHORIZED',
} as const;

export type BrokerEnv = Readonly<Record<string, string | undefined>>;

/** Lower than the standalone broker (600/min global): every accepted call runs paid LLM work (C12). */
export const BROKER_DEFAULT_LIMITS = {
  preAuthPerMinute: 60,
  installPreAuthPerMinute: 60,
  installPerMinute: 20,
  tenantPerMinute: 40,
  globalPerMinute: 120,
  tenantPerDay: 1_000,
  globalPerDay: 5_000,
  maxConcurrent: 8,
  clockSkewMs: 60_000,
  maxBodyBytes: 64 * 1024,
} as const;

export interface BrokerLimits {
  readonly preAuthPerMinute: number;
  readonly installPreAuthPerMinute: number;
  readonly installPerMinute: number;
  readonly tenantPerMinute: number;
  readonly globalPerMinute: number;
  readonly tenantPerDay: number;
  readonly globalPerDay: number;
  readonly maxConcurrent: number;
  readonly clockSkewMs: number;
  readonly maxBodyBytes: number;
}

export interface BrokerConfig {
  readonly authorityKeys: readonly KeyObject[];
  readonly registryFile: string;
  readonly limits: BrokerLimits;
  readonly trustProxyHops: number;
}

/**
 * Disabled-mode reasons (C3). Each is a fixed code: no env value, path or key material is ever
 * carried in a reason, so the one boot log line cannot leak configuration.
 */
export type DisabledReason =
  | 'ENROLLMENT_KEY_MISSING'
  | 'ENROLLMENT_KEY_INVALID'
  | 'ENROLLMENT_NEXT_KEY_INVALID'
  | 'REGISTRY_FILE_MISSING'
  | 'REGISTRY_INVALID'
  | 'REGISTRY_EMPTY'
  | 'NODE_TLS_VERIFICATION_DISABLED'
  | 'LIMIT_INVALID'
  | 'STORE_UNAVAILABLE'
  | 'BODY_GATE_MISSING'
  | 'INIT_FAILED';

export type ConfigResult =
  | { readonly ok: true; readonly config: BrokerConfig }
  | { readonly ok: false; readonly reason: DisabledReason };

/** Exactly "true" mounts the module; anything else (unset, "1", "TRUE") leaves no routes (404). */
export function brokerFlagOn(env: BrokerEnv): boolean {
  return env[APTRIA_BROKER_ENV.enabled] === 'true';
}

/**
 * C13 (HM2F-M2): the broker keys on directClientIp (edge True-Client-IP, else the socket
 * peer; never X-Forwarded-For or Express `req.ip`), so mount is no longer gated on
 * TRUST_PROXY_HOPS. That variable remains the host's Express trust-proxy hop count only.
 * Other fail-closed checks (TLS verification, enrollment keys, registry, limits, store)
 * are unchanged. The argument is accepted so existing callers keep compiling.
 */
export function brokerMayMount(_parsed?: TrustProxyHops): boolean {
  return true;
}

/** The hop count Express will use (informational; never a mount gate). */
export function brokerTrustProxyHops(env: BrokerEnv): number {
  return parseTrustProxyHops(env[HOST_ENV.trustProxyHops]).hops;
}

/** C17: Node skips TLS verification process-wide exactly when this is "0". */
export function nodeTlsVerificationDisabled(env: BrokerEnv): boolean {
  return env[HOST_ENV.nodeTlsRejectUnauthorized] === '0';
}

function limit(env: BrokerEnv, name: string, fallback: number, max: number): number | null {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  if (!/^[0-9]{1,9}$/.test(raw)) return null;
  const value = Number(raw);
  return value >= 1 && value <= max ? value : null;
}

/**
 * Reads the broker configuration. NEVER throws (C3 / A-H4): every fault is returned as a
 * disabled-mode reason, so a bad env change can only disable the broker routes, never the host.
 */
export function loadBrokerConfig(env: BrokerEnv): ConfigResult {
  try {
    if (nodeTlsVerificationDisabled(env)) return { ok: false, reason: 'NODE_TLS_VERIFICATION_DISABLED' };
    const hops = brokerTrustProxyHops(env);

    const keyText = env[APTRIA_BROKER_ENV.enrollmentPublicKey];
    if (keyText === undefined || keyText.trim() === '') return { ok: false, reason: 'ENROLLMENT_KEY_MISSING' };
    const keys: KeyObject[] = [];
    try {
      keys.push(parseEnrollmentAuthorityKey(keyText));
    } catch {
      return { ok: false, reason: 'ENROLLMENT_KEY_INVALID' };
    }
    const nextText = env[APTRIA_BROKER_ENV.enrollmentNextPublicKey];
    if (nextText !== undefined && nextText.trim() !== '') {
      try {
        keys.push(parseEnrollmentAuthorityKey(nextText));
      } catch {
        return { ok: false, reason: 'ENROLLMENT_NEXT_KEY_INVALID' };
      }
    }

    const registryFile = env[APTRIA_BROKER_ENV.registryFile];
    if (registryFile === undefined || registryFile.trim() === '') return { ok: false, reason: 'REGISTRY_FILE_MISSING' };
    if (!existsSync(registryFile) || !statSync(registryFile).isFile()) return { ok: false, reason: 'REGISTRY_FILE_MISSING' };

    const d = BROKER_DEFAULT_LIMITS;
    const values = {
      preAuthPerMinute: limit(env, APTRIA_BROKER_ENV.preAuthPerMinute, d.preAuthPerMinute, 100_000),
      installPreAuthPerMinute: limit(env, APTRIA_BROKER_ENV.installPreAuthPerMinute, d.installPreAuthPerMinute, 100_000),
      installPerMinute: limit(env, APTRIA_BROKER_ENV.installPerMinute, d.installPerMinute, 10_000),
      tenantPerMinute: limit(env, APTRIA_BROKER_ENV.tenantPerMinute, d.tenantPerMinute, 10_000),
      globalPerMinute: limit(env, APTRIA_BROKER_ENV.globalPerMinute, d.globalPerMinute, 100_000),
      tenantPerDay: limit(env, APTRIA_BROKER_ENV.tenantPerDay, d.tenantPerDay, 1_000_000),
      globalPerDay: limit(env, APTRIA_BROKER_ENV.globalPerDay, d.globalPerDay, 10_000_000),
      maxConcurrent: limit(env, APTRIA_BROKER_ENV.maxConcurrent, d.maxConcurrent, 256),
    };
    for (const value of Object.values(values)) if (value === null) return { ok: false, reason: 'LIMIT_INVALID' };
    const limits: BrokerLimits = {
      preAuthPerMinute: values.preAuthPerMinute as number,
      installPreAuthPerMinute: values.installPreAuthPerMinute as number,
      installPerMinute: values.installPerMinute as number,
      tenantPerMinute: values.tenantPerMinute as number,
      globalPerMinute: values.globalPerMinute as number,
      tenantPerDay: values.tenantPerDay as number,
      globalPerDay: values.globalPerDay as number,
      maxConcurrent: values.maxConcurrent as number,
      clockSkewMs: d.clockSkewMs,
      maxBodyBytes: d.maxBodyBytes,
    };
    return { ok: true, config: { authorityKeys: keys, registryFile, limits, trustProxyHops: hops } };
  } catch {
    return { ok: false, reason: 'INIT_FAILED' };
  }
}
