/** Private-DB helpers for broker specs (C21). Only a loopback cluster on an allowed port is accepted (default 55605/55607). */
import { PrismaClient } from '@prisma/client';
import { afterAll, beforeAll, vi } from 'vitest';

import { assertPrivateTestDb, brokerDbTestsRequired } from './support.js';

export interface TestDb {
  readonly url: string;
  readonly prisma: PrismaClient;
}

/** Kraken M1: thrown (never a silent skip) when DB-backed broker specs are required but no test DB is configured. */
export class BrokerTestDbMissingError extends Error {
  constructor() {
    super(
      'BrokerTestDbMissingError: DB-backed Aptria broker specs are required here (CI, APTRIA_BROKER_REQUIRE_DB_TESTS or REQUIRE_BROKER_DB is set) ' +
        'but APTRIA_BROKER_TEST_DATABASE_URL is not set; refusing to skip them',
    );
    this.name = 'BrokerTestDbMissingError';
  }
}

/** Pure form of testDbUrl for the guard spec. */
export function resolveTestDbUrl(env: Readonly<Record<string, string | undefined>>): string | null {
  const url = env.APTRIA_BROKER_TEST_DATABASE_URL;
  if (url === undefined || url.trim() === '') {
    if (brokerDbTestsRequired(env)) throw new BrokerTestDbMissingError();
    return null;
  }
  assertPrivateTestDb(url, env);
  return url;
}

/** Returns null (skip) only when no URL is set and DB tests are not required; required + missing fails loudly. */
export function testDbUrl(): string | null {
  return resolveTestDbUrl(process.env);
}

/** Session advisory-lock key shared by every DB-backed broker spec file (H1). */
export const BROKER_DB_FILE_LOCK_KEY = 50_050_001;
/** A file may wait for the others to finish; generous so a loaded machine never turns a wait into a red run. */
export const BROKER_DB_LOCK_WAIT_MS = 1_800_000;
/** Per-test ceiling for the DB-backed broker files (they boot real Nest apps). */
export const BROKER_DB_TEST_TIMEOUT_MS = 600_000;

const BROKER_TABLES = [
  'aptria_broker_nonce',
  'aptria_broker_idempotency',
  'aptria_broker_quota',
  'aptria_broker_registry_state',
  'aptria_broker_operator_audit',
  'aptria_broker_identity_binding',
] as const;
const HIDDEN_SUFFIX = '_p05f_hidden';

/**
 * Kraken H1: the DB-backed spec files share one database (TRUNCATE + the registry high-water mark), so each
 * file holds a session-level pg_advisory_lock on a dedicated single-connection client for its whole
 * lifetime. Files without the DB still run in parallel; DB files run one at a time. A crashed worker's
 * session ends and Postgres releases the lock. Call first in the suite so the lock is taken before any
 * other hook and released after every other afterAll (vitest runs afterAll hooks in stack order).
 */
export function holdBrokerDbFileLock(url: string | null): void {
  if (url === null) return;
  // These files boot real Nest apps against Postgres; on a loaded machine one test can take far more than
  // vitest's 5 s default. File-scoped, so the rest of the suite keeps the defaults.
  vi.setConfig({ testTimeout: BROKER_DB_TEST_TIMEOUT_MS, hookTimeout: BROKER_DB_LOCK_WAIT_MS });
  let lock: PrismaClient | undefined;
  beforeAll(async () => {
    const u = new URL(url);
    u.searchParams.set('connection_limit', '1');
    lock = new PrismaClient({ datasources: { db: { url: u.toString() } } });
    await lock.$queryRawUnsafe(`SELECT pg_advisory_lock(${BROKER_DB_FILE_LOCK_KEY})::text AS locked`);
    await restoreHiddenBrokerTables(lock);
  }, BROKER_DB_LOCK_WAIT_MS);
  afterAll(async () => {
    if (lock === undefined) return;
    try {
      await lock.$queryRawUnsafe(`SELECT pg_advisory_unlock(${BROKER_DB_FILE_LOCK_KEY})::text AS unlocked`);
    } finally {
      await lock.$disconnect();
    }
  }, BROKER_DB_LOCK_WAIT_MS);
}

/** M2 fault injection (only while holding the file lock): renames broker tables away, as if the migration were missing. */
export async function hideBrokerTables(prisma: PrismaClient, tables: readonly string[] = BROKER_TABLES): Promise<void> {
  for (const t of tables) await prisma.$executeRawUnsafe(`ALTER TABLE "${t}" RENAME TO "${t}${HIDDEN_SUFFIX}"`);
}

/** Puts back any table hideBrokerTables renamed (also run on lock acquire, so a crashed run cannot poison the next). */
export async function restoreHiddenBrokerTables(prisma: PrismaClient): Promise<void> {
  for (const t of BROKER_TABLES) {
    const rows = await prisma.$queryRawUnsafe<Array<{ hidden: boolean; live: boolean }>>(
      'SELECT to_regclass($1) IS NOT NULL AS hidden, to_regclass($2) IS NOT NULL AS live',
      `public."${t}${HIDDEN_SUFFIX}"`,
      `public."${t}"`,
    );
    if (rows[0]?.hidden === true && rows[0]?.live === false) {
      await prisma.$executeRawUnsafe(`ALTER TABLE "${t}${HIDDEN_SUFFIX}" RENAME TO "${t}"`);
    }
  }
}

export function openTestDb(url: string): TestDb {
  return { url, prisma: new PrismaClient({ datasources: { db: { url } } }) };
}

/** Empties the broker tables and the synthetic orgs/identities a spec created (never anything else). */
export async function resetBrokerTables(prisma: PrismaClient): Promise<void> {
  await prisma.$executeRawUnsafe(
    'TRUNCATE aptria_broker_nonce, aptria_broker_idempotency, aptria_broker_quota, aptria_broker_registry_state, aptria_broker_operator_audit, aptria_broker_identity_binding',
  );
}

export async function seedOrgAndIdentity(prisma: PrismaClient, orgId: string, apiIdentityId: string, opts: { active?: boolean; bind?: boolean; tenantId?: string } = {}): Promise<void> {
  await prisma.organization.upsert({ where: { id: orgId }, update: {}, create: { id: orgId, name: `Synthetic ${orgId}`, slug: orgId.toLowerCase() } });
  await prisma.apiIdentity.upsert({
    where: { id: apiIdentityId },
    update: { active: opts.active ?? true, organizationId: orgId },
    create: { id: apiIdentityId, organizationId: orgId, label: `aptria-broker:${opts.tenantId ?? 'tenant_synthetic'}`, apiKeyHash: `synthetic-${apiIdentityId}`, keyPrefix: null, active: opts.active ?? true },
  });
  if (opts.bind ?? true) {
    await prisma.$executeRawUnsafe(
      'INSERT INTO aptria_broker_identity_binding (api_identity_id, organization_id, tenant_id, created_at_ms, created_by) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (api_identity_id) DO NOTHING',
      apiIdentityId,
      orgId,
      opts.tenantId ?? 'tenant_synthetic',
      BigInt(Date.now()),
      'spec',
    );
  }
}
