import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { BROKER_IDENTITY_LABEL_PREFIX, OperatorUsageError, runOperatorCli } from './operator-cli.js';
import { RegistryCliError, runRegistryCli } from './registry-cli.js';
import { holdBrokerDbFileLock, openTestDb, resetBrokerTables, seedOrgAndIdentity, testDbUrl, type TestDb } from './__tests__/db.js';
import { ed25519, makeInstall, publicPem, registryEntry, tempDir } from './__tests__/support.js';

/** C11 offline registry CLI: synthetic keys only; the private key is never printed. */
describe('C11 registry CLI', () => {
  const t = tempDir();
  afterAll(() => t.dispose());

  it('signs a v4 registry, verifies it with current or next key, refuses a foreign key', () => {
    const current = ed25519();
    const next = ed25519();
    const foreign = ed25519();
    const keyFile = join(t.dir, 'authority.pem');
    writeFileSync(keyFile, current.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string);
    const files = { cur: join(t.dir, 'cur.pub'), next: join(t.dir, 'next.pub'), foreign: join(t.dir, 'foreign.pub') };
    writeFileSync(files.cur, publicPem(current.publicKey));
    writeFileSync(files.next, publicPem(next.publicKey));
    writeFileSync(files.foreign, publicPem(foreign.publicKey));
    const unsigned = join(t.dir, 'unsigned.json');
    const signed = join(t.dir, 'registry.json');
    writeFileSync(unsigned, JSON.stringify({ serial: 7, issuedAt: '2026-11-16T00:00:00.000Z', installs: [registryEntry(makeInstall()), registryEntry(makeInstall())] }));

    const lines: string[] = [];
    expect(runRegistryCli(['sign', '--key', keyFile, '--in', unsigned, '--out', signed], (l) => lines.push(l))).toBe(0);
    expect(runRegistryCli(['verify', '--pub', files.cur, '--in', signed], (l) => lines.push(l))).toBe(0);
    expect(runRegistryCli(['verify', '--pub', files.next, '--pub', files.cur, '--in', signed], (l) => lines.push(l))).toBe(0);
    expect(lines.map((l) => JSON.parse(l))).toEqual([
      { signed: true, serial: 7, installs: 2 },
      { verified: true, serial: 7, installs: 2 },
      { verified: true, serial: 7, installs: 2 },
    ]);
    expect(lines.join('\n')).not.toMatch(/PRIVATE KEY|BEGIN/);
    expect(() => runRegistryCli(['verify', '--pub', files.foreign, '--in', signed], () => undefined)).toThrow();
    expect(() => runRegistryCli(['sign', '--in', unsigned, '--out', signed], () => undefined)).toThrow(RegistryCliError);
    expect(() => runRegistryCli(['publish'], () => undefined)).toThrow(RegistryCliError);
  });

  it('refuses to sign an entry missing its apiIdentityId/orgId pins (C5)', () => {
    const authority = ed25519();
    const keyFile = join(t.dir, 'a2.pem');
    writeFileSync(keyFile, authority.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string);
    const entry = registryEntry(makeInstall()) as Record<string, unknown>;
    delete entry.organizationId;
    const unsigned = join(t.dir, 'unpinned.json');
    writeFileSync(unsigned, JSON.stringify({ serial: 1, issuedAt: '2026-11-16T00:00:00.000Z', installs: [entry] }));
    expect(() => runRegistryCli(['sign', '--key', keyFile, '--in', unsigned, '--out', join(t.dir, 'x.json')], () => undefined)).toThrow();
  });
});

/** C5/C6 operator CLI against the private loopback cluster only. */
const url = testDbUrl();
const suite = url === null ? describe.skip : describe;

suite('C5/C6 operator CLI', () => {
  let db: TestDb;
  const orgId = `org_cli${randomBytes(4).toString('hex')}`;
  const out: string[] = [];
  const io = { out: (l: string) => out.push(l), now: () => 1_800_000_000_000 };
  const run = (argv: string[]) => runOperatorCli(argv, db.prisma, io);
  const who = ['--operator', 'ben', '--reason', 'synthetic spec'];

  holdBrokerDbFileLock(url); // H1: first hook, so no other DB spec file runs while this one does

  beforeAll(async () => {
    db = openTestDb(url as string);
    await resetBrokerTables(db.prisma);
    await seedOrgAndIdentity(db.prisma, orgId, `apiid_cli${randomBytes(4).toString('hex')}`, { bind: false });
  });
  afterAll(async () => {
    await db.prisma.$disconnect();
  });

  it('create-identity makes a keyless identity (unusable key hash, no prefix), binds it, audits it, prints ids only', async () => {
    out.length = 0;
    expect(await run(['create-identity', '--org', orgId, '--tenant', 'tenant_cli', ...who])).toBe(0);
    const printed = JSON.parse(out[0] as string) as { apiIdentityId: string; organizationId: string; tenantId: string };
    expect(Object.keys(printed).sort()).toEqual(['apiIdentityId', 'organizationId', 'tenantId']);
    expect(printed).toMatchObject({ organizationId: orgId, tenantId: 'tenant_cli' });
    const row = await db.prisma.apiIdentity.findUniqueOrThrow({ where: { id: printed.apiIdentityId } });
    expect(row).toMatchObject({ organizationId: orgId, keyPrefix: null, active: true, label: `${BROKER_IDENTITY_LABEL_PREFIX}tenant_cli` });
    expect(row.apiKeyHash).toMatch(/^[0-9a-f]{64}$/);
    expect(out.join('\n')).not.toContain(row.apiKeyHash);
    const binding = await db.prisma.$queryRawUnsafe<Array<{ organization_id: string; tenant_id: string }>>(
      'SELECT organization_id, tenant_id FROM aptria_broker_identity_binding WHERE api_identity_id = $1', printed.apiIdentityId);
    expect(binding).toEqual([{ organization_id: orgId, tenant_id: 'tenant_cli' }]);

    // unbind, then re-bind; each write has exactly one audit row
    out.length = 0;
    expect(await run(['unbind', '--api-identity', printed.apiIdentityId, ...who])).toBe(0);
    expect(await run(['unbind', '--api-identity', printed.apiIdentityId, ...who])).toBe(1);
    expect(await run(['bind', '--api-identity', printed.apiIdentityId, '--org', orgId, '--tenant', 'tenant_cli', ...who])).toBe(0);
    await expect(run(['bind', '--api-identity', printed.apiIdentityId, '--org', orgId, '--tenant', 'tenant_cli', ...who])).rejects.toThrow('already bound');
    const audit = await db.prisma.$queryRawUnsafe<Array<{ action: string }>>(
      'SELECT action FROM aptria_broker_operator_audit WHERE subject = $1 ORDER BY id', printed.apiIdentityId);
    expect(audit.map((a) => a.action)).toEqual(['create_identity', 'unbind', 'bind']);
  });

  it('refuses to bind a customer API-key identity or one from another organization (A-H1/C5)', async () => {
    const keyed = await db.prisma.apiIdentity.create({ data: { organizationId: orgId, label: 'customer key', apiKeyHash: `h${randomBytes(8).toString('hex')}`, keyPrefix: 'cv_live_x', active: true } });
    await expect(run(['bind', '--api-identity', keyed.id, '--org', orgId, '--tenant', 'tenant_cli', ...who])).rejects.toThrow(OperatorUsageError);
    const otherOrg = `org_oth${randomBytes(4).toString('hex')}`;
    await db.prisma.organization.create({ data: { id: otherOrg, name: 'Synthetic other', slug: otherOrg } });
    await expect(run(['bind', '--api-identity', keyed.id, '--org', otherOrg, '--tenant', 'tenant_cli', ...who])).rejects.toThrow('different organization');
    await expect(run(['create-identity', '--org', 'org_missing0', '--tenant', 'tenant_cli', ...who])).rejects.toThrow('organization not found');
  });

  it('rejects unknown commands and flags; list-held runs read-only', async () => {
    await expect(run(['drop-all'])).rejects.toThrow(OperatorUsageError);
    await expect(run(['list-held', '--limit', '0'])).rejects.toThrow(OperatorUsageError);
    await expect(run(['unbind', '--api-identity', 'x', '--operator', 'b', '--reason', 'r', '--force', '1'])).rejects.toThrow('unknown flag');
    out.length = 0;
    expect(await run(['list-held'])).toBe(0);
    expect(out).toEqual([]);
  });
});
