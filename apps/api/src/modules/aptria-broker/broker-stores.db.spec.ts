import { Prisma } from '@prisma/client';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { brokerDbFromPrisma, PRUNE_BATCH, PrismaBrokerStores } from './broker-stores.js';
import { BROKER_IDENTITY_LABEL_PREFIX, OperatorUsageError, runOperatorCli } from './operator-cli.js';
import { holdBrokerDbFileLock, openTestDb, resetBrokerTables, seedOrgAndIdentity, testDbUrl, type TestDb } from './__tests__/db.js';

/** C5/C6/C9/C14 store and operator behaviour on the PRIVATE loopback Postgres (migrated from empty). */
const url = testDbUrl();
const suite = url === null ? describe.skip : describe;

suite('broker stores and operator CLI (private Postgres)', () => {
  let db: TestDb;
  let stores: PrismaBrokerStores;
  const lines: string[] = [];
  const io = { out: (line: string) => void lines.push(line), now: () => 1_800_000_000_000 };

  holdBrokerDbFileLock(url); // H1: first hook, so no other DB spec file runs while this one does

  beforeAll(() => {
    db = openTestDb(url as string);
    stores = new PrismaBrokerStores(brokerDbFromPrisma(db.prisma), 300_000);
  });
  afterAll(async () => db.prisma.$disconnect());
  beforeEach(async () => {
    await resetBrokerTables(db.prisma);
    lines.length = 0;
  });

  it('C9: a nonce is claimed once, by whichever store instance is first', async () => {
    const other = new PrismaBrokerStores(brokerDbFromPrisma(db.prisma), 300_000);
    const now = Date.now();
    expect(await stores.claimNonce('inst_synthetic01', 'nonce-aaaaaaaaaaaaaaaa', now, 121_000)).toBe(true);
    expect(await other.claimNonce('inst_synthetic01', 'nonce-aaaaaaaaaaaaaaaa', now, 121_000)).toBe(false);
    expect(await other.claimNonce('inst_synthetic02', 'nonce-aaaaaaaaaaaaaaaa', now, 121_000)).toBe(true);
  });

  it('C14: cleanup deletes expired rows in bounded batches and never a held record', async () => {
    const now = Date.now();
    await db.prisma.$executeRaw(Prisma.sql`
      INSERT INTO aptria_broker_nonce (install_id, nonce, expires_at)
      SELECT 'inst_bulk', 'n' || g, ${BigInt(now - 1)} FROM generate_series(1, ${PRUNE_BATCH + 120}) AS g`);
    await db.prisma.$executeRaw(Prisma.sql`
      INSERT INTO aptria_broker_idempotency (op_key, payload_hash, state, at_ms) VALUES ('held-key', 'h', 'unknown', ${BigInt(now - 10 * 86_400_000)})`);
    const first = await stores.pruneOnce(now);
    expect(first.nonce).toBe(PRUNE_BATCH);
    const second = await stores.pruneOnce(now);
    expect(second.nonce).toBe(120);
    const held = await db.prisma.$queryRaw<Array<{ n: bigint }>>(Prisma.sql`SELECT count(*)::bigint AS n FROM aptria_broker_idempotency`);
    expect(Number(held[0]?.n)).toBe(1);
  });

  it('C6: create-identity makes a keyless identity bound to the org, audited, and prints ids only', async () => {
    await db.prisma.organization.upsert({ where: { id: 'org_synthetic_cli' }, update: {}, create: { id: 'org_synthetic_cli', name: 'Synthetic CLI', slug: 'org-synthetic-cli' } });
    const code = await runOperatorCli(['create-identity', '--org', 'org_synthetic_cli', '--tenant', 'tenant_cli_0001', '--operator', 'spec', '--reason', 'synthetic test'], db.prisma, io);
    expect(code).toBe(0);
    expect(lines).toHaveLength(1);
    const printed = JSON.parse(lines[0] as string) as Record<string, string>;
    expect(Object.keys(printed).sort()).toEqual(['apiIdentityId', 'organizationId', 'tenantId']);
    const identity = await db.prisma.apiIdentity.findUnique({ where: { id: printed.apiIdentityId as string } });
    expect(identity).toMatchObject({ organizationId: 'org_synthetic_cli', keyPrefix: null, active: true, label: `${BROKER_IDENTITY_LABEL_PREFIX}tenant_cli_0001` });
    expect(lines[0]).not.toContain(identity?.apiKeyHash as string);
    const check = await stores.checkBinding(printed.apiIdentityId as string, 'org_synthetic_cli');
    expect(check.ok).toBe(true);
    const audit = await db.prisma.$queryRaw<Array<{ action: string }>>(Prisma.sql`SELECT action FROM aptria_broker_operator_audit`);
    expect(audit.map((a) => a.action)).toEqual(['create_identity']);
  });

  it('C5: bind refuses a customer API-key identity and a cross-org bind; the binding table is written only here', async () => {
    await seedOrgAndIdentity(db.prisma, 'org_synthetic_a', 'apiid_customer_key', { bind: false });
    await db.prisma.apiIdentity.update({ where: { id: 'apiid_customer_key' }, data: { keyPrefix: 'cv_live_ab12', label: 'customer key' } });
    await expect(
      runOperatorCli(['bind', '--api-identity', 'apiid_customer_key', '--org', 'org_synthetic_a', '--tenant', 'tenant_cli_0002', '--operator', 'spec', '--reason', 'x'], db.prisma, io),
    ).rejects.toBeInstanceOf(OperatorUsageError);
    await seedOrgAndIdentity(db.prisma, 'org_synthetic_a', 'apiid_broker_made', { bind: false });
    await expect(
      runOperatorCli(['bind', '--api-identity', 'apiid_broker_made', '--org', 'org_synthetic_b', '--tenant', 'tenant_cli_0002', '--operator', 'spec', '--reason', 'x'], db.prisma, io),
    ).rejects.toBeInstanceOf(OperatorUsageError);
    expect(await stores.checkBinding('apiid_broker_made', 'org_synthetic_a')).toEqual({ ok: false, reason: 'NOT_ALLOW_LISTED' });
    expect(await runOperatorCli(['bind', '--api-identity', 'apiid_broker_made', '--org', 'org_synthetic_a', '--tenant', 'tenant_cli_0002', '--operator', 'spec', '--reason', 'x'], db.prisma, io)).toBe(0);
    expect((await stores.checkBinding('apiid_broker_made', 'org_synthetic_a')).ok).toBe(true);
    expect(await runOperatorCli(['unbind', '--api-identity', 'apiid_broker_made', '--operator', 'spec', '--reason', 'x'], db.prisma, io)).toBe(0);
    expect(await stores.checkBinding('apiid_broker_made', 'org_synthetic_a')).toEqual({ ok: false, reason: 'NOT_ALLOW_LISTED' });
  });

  it('held operations: list-held shows an unknown outcome and clear-hold removes it with an audit row', async () => {
    const key = { tenantId: 'tenant_hold_01', installId: 'inst_hold_0001', product: 'verify_api' as const, operationId: 'op-hold-0001' };
    expect(await stores.begin(key, 'hash-1', io.now())).toBe(true);
    await stores.markUnknown(key, 'hash-1', io.now());
    expect(await runOperatorCli(['list-held'], db.prisma, io)).toBe(0);
    expect(JSON.parse(lines[0] as string)).toMatchObject({ tenantId: 'tenant_hold_01', state: 'unknown' });
    expect(
      await runOperatorCli(['clear-hold', '--tenant', 'tenant_hold_01', '--install', 'inst_hold_0001', '--product', 'verify_api', '--operation', 'op-hold-0001', '--operator', 'spec', '--reason', 'vendor confirmed'], db.prisma, io),
    ).toBe(0);
    const audit = await db.prisma.$queryRaw<Array<{ action: string; prior_state: string }>>(Prisma.sql`SELECT action, prior_state FROM aptria_broker_operator_audit`);
    expect(audit).toEqual([{ action: 'clear_hold', prior_state: 'unknown' }]);
  });
});
