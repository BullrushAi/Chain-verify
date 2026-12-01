/**
 * Test-only helpers for the in-host Aptria broker specs. Every key here is generated per run
 * (synthetic); nothing is read from disk or the environment except the private test database URL.
 */
import { generateKeyPairSync, randomBytes, type KeyObject } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { signBindingRegistry } from '../binding-registry.js';
import { signBrokerRequest, type ProofProduct } from '../core/identity.js';
import type { JsonValue } from '../core/canonical.js';

export interface Ed25519Pair {
  readonly publicKey: KeyObject;
  readonly privateKey: KeyObject;
}

export function ed25519(): Ed25519Pair {
  return generateKeyPairSync('ed25519');
}

export function publicPem(key: KeyObject): string {
  return key.export({ type: 'spki', format: 'pem' }).toString();
}

export interface InstallFixture {
  readonly installId: string;
  readonly tenantId: string;
  readonly keys: Ed25519Pair;
  readonly apiIdentityId: string;
  readonly organizationId: string;
  readonly status?: 'active' | 'revoked';
  readonly notAfter?: string;
  readonly consent?: Partial<Record<ProofProduct, boolean>>;
}

export function makeInstall(overrides: Partial<InstallFixture> = {}): InstallFixture {
  const suffix = randomBytes(6).toString('hex');
  return {
    installId: `inst_${suffix}`,
    tenantId: `tenant_${suffix}`,
    keys: ed25519(),
    apiIdentityId: `apiid_${suffix}`,
    organizationId: `org_${suffix}`,
    ...overrides,
  };
}

export function registryEntry(install: InstallFixture): JsonValue {
  return {
    installId: install.installId,
    tenantId: install.tenantId,
    publicKey: publicPem(install.keys.publicKey),
    status: install.status ?? 'active',
    notAfter: install.notAfter ?? '2099-01-01T00:00:00.000Z',
    consent: { invoice_proof: true, verify_api: true, audit_proof: true, ...(install.consent ?? {}) },
    apiIdentityId: install.apiIdentityId,
    organizationId: install.organizationId,
  };
}

/** Signs a v4 registry with a synthetic authority key and writes it as the registry file. */
export function writeRegistry(file: string, authority: KeyObject, serial: number, installs: readonly InstallFixture[]): void {
  const signed = signBindingRegistry(
    { serial, issuedAt: new Date(Date.UTC(2026, 10, 16) + serial * 1000).toISOString(), installs: installs.map(registryEntry) },
    authority,
  );
  writeFileSync(file, `${JSON.stringify(signed)}\n`, 'utf8');
}

export function tempDir(): { dir: string; dispose: () => void } {
  const dir = mkdtempSync(join(tmpdir(), 'aptria-broker-'));
  return { dir, dispose: () => rmSync(dir, { recursive: true, force: true }) };
}

export const BROKER_PATHS: Readonly<Record<ProofProduct, string>> = {
  invoice_proof: '/api/aptria/v1/proof/invoice-proof',
  verify_api: '/api/aptria/v1/proof/verify',
  audit_proof: '/api/aptria/v1/proof/audit-proof',
};

/** Signs exactly the bytes that will be sent, over the full request path (C10). */
export function signedHeaders(install: InstallFixture, path: string, body: Buffer, at: number = Date.now()): Record<string, string> {
  return {
    'content-type': 'application/json',
    ...signBrokerRequest({ privateKey: install.keys.privateKey, installId: install.installId, method: 'POST', path, body, timestamp: at }),
  };
}

let opCounter = 0;
export function operationId(): string {
  opCounter += 1;
  return `op-${Date.now()}-${opCounter}-${randomBytes(3).toString('hex')}`;
}

export function verifyBody(opId: string = operationId(), output: JsonValue = { event: 'invoice.approved', amount: 125 }): Buffer {
  return Buffer.from(JSON.stringify({ operationId: opId, payload: { output } }), 'utf8');
}

export function invoiceBody(opId: string = operationId()): Buffer {
  return Buffer.from(
    JSON.stringify({ operationId: opId, payload: { invoices: [{ vendor: 'Acme Supplies', invoiceNo: 'INV-1001', amount: 420.5, po: 'PO-77' }] } }),
    'utf8',
  );
}

/** Private database gate (C21): tests needing Postgres use only APTRIA_BROKER_TEST_DATABASE_URL. */
export const TEST_DB_URL = process.env.APTRIA_BROKER_TEST_DATABASE_URL;

type Env = Readonly<Record<string, string | undefined>>;

function flagOn(value: string | undefined): boolean {
  if (value === undefined) return false;
  const v = value.trim().toLowerCase();
  return v !== '' && v !== '0' && v !== 'false' && v !== 'no';
}

/**
 * Kraken M1: DB-backed broker specs are REQUIRED (missing URL fails loudly, never skips) when CI is
 * set, or when APTRIA_BROKER_REQUIRE_DB_TESTS / REQUIRE_BROKER_DB asks for it.
 */
export function brokerDbTestsRequired(env: Env = process.env): boolean {
  return flagOn(env.CI) || flagOn(env.APTRIA_BROKER_REQUIRE_DB_TESTS) || flagOn(env.REQUIRE_BROKER_DB);
}
export const REQUIRE_DB = brokerDbTestsRequired();

/** Safe default: only the two private loopback clusters used for this work. */
export const DEFAULT_TEST_DB_PORTS: readonly string[] = ['55605', '55607'];

/** Kraken M1/L2: the port allow-list comes from APTRIA_BROKER_TEST_DB_PORTS (comma list), else the safe default. */
export function allowedTestDbPorts(env: Env = process.env): readonly string[] {
  const raw = env.APTRIA_BROKER_TEST_DB_PORTS;
  if (raw === undefined || raw.trim() === '') return DEFAULT_TEST_DB_PORTS;
  const ports = raw.split(',').map((p) => p.trim());
  for (const p of ports) {
    if (!/^[0-9]{1,5}$/.test(p) || Number(p) < 1 || Number(p) > 65_535) {
      throw new Error('APTRIA_BROKER_TEST_DB_PORTS must be a comma-separated list of TCP ports');
    }
  }
  return ports;
}

/** Refuses any database that is not loopback on an allowed port (default 55605/55607). */
export function assertPrivateTestDb(url: string, env: Env = process.env): void {
  const parsed = new URL(url.replace(/^postgres(ql)?:\/\//i, 'http://'));
  const loopback = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost' || parsed.hostname === '[::1]';
  const port = parsed.port === '' ? '5432' : parsed.port;
  const allowed = allowedTestDbPorts(env);
  if (!loopback || !allowed.includes(port)) {
    throw new Error(`broker DB tests run only against a loopback Postgres on an allowed port (${allowed.join(',')}; set APTRIA_BROKER_TEST_DB_PORTS)`);
  }
}
