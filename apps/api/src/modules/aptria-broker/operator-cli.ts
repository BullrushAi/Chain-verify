import { createHash, randomBytes } from 'node:crypto';

import { Prisma, type PrismaClient } from '@prisma/client';

import { PROOF_PRODUCTS, ID_SHAPE, type ProofProduct } from './core/identity.js';
import { HOST_ID_SHAPE } from './binding-registry.js';
import { brokerDbFromPrisma, PrismaBrokerStores } from './broker-stores.js';
import { inFlightStaleMs } from './core/stores.js';

/**
 * Offline operator tool for the in-host broker (C5, C6, held operations). There is no HTTP route
 * for any of this. Every write is one transaction together with its audit row. Output is JSON with
 * ids only: no key, hash, or other secret is ever printed.
 *
 *   create-identity --org <organizationId> --tenant <tenantId> --operator <handle> --reason <text>
 *   bind            --api-identity <id> --org <organizationId> --tenant <tenantId> --operator <h> --reason <t>
 *   unbind          --api-identity <id> --operator <handle> --reason <text>
 *   list-held       [--limit <n>]
 *   clear-hold      --tenant <t> --install <i> --product <p> --operation <id> --operator <h> --reason <t>
 */
export const BROKER_IDENTITY_LABEL_PREFIX = 'aptria-broker:';
const RUN_BUDGET_MS = 120_000;

export interface OperatorIo {
  out(line: string): void;
  now(): number;
}

export class OperatorUsageError extends Error {}

function flags(args: readonly string[]): Map<string, string> {
  const map = new Map<string, string>();
  for (let i = 0; i < args.length; i += 2) {
    const name = args[i];
    const value = args[i + 1];
    if (name === undefined || !name.startsWith('--') || value === undefined || value.startsWith('--')) {
      throw new OperatorUsageError(`expected --name value pairs, got ${JSON.stringify(name ?? '')}`);
    }
    if (map.has(name)) throw new OperatorUsageError(`${name} given twice`);
    map.set(name, value);
  }
  return map;
}

function need(map: Map<string, string>, name: string, shape?: RegExp): string {
  const value = map.get(name);
  if (value === undefined || value.trim() === '') throw new OperatorUsageError(`${name} is required`);
  if (shape !== undefined && !shape.test(value)) throw new OperatorUsageError(`${name} has an invalid shape`);
  return value;
}

function onlyFlags(map: Map<string, string>, allowed: readonly string[]): void {
  for (const name of map.keys()) if (!allowed.includes(name)) throw new OperatorUsageError(`unknown flag ${name}`);
}

const TEXT = /^[\x20-\x7e]{1,500}$/;

/** A key nobody holds: sha256 over 32 random bytes that are dropped immediately (C6). */
function unusableKeyHash(): string {
  return createHash('sha256').update(randomBytes(32)).digest('hex');
}

async function audit(tx: Prisma.TransactionClient, at: number, action: string, subject: string, prior: string | null, operator: string, reason: string): Promise<void> {
  await tx.$executeRaw(Prisma.sql`
    INSERT INTO aptria_broker_operator_audit (at_ms, action, subject, prior_state, operator, reason)
    VALUES (${BigInt(at)}, ${action}, ${subject}, ${prior}, ${operator}, ${reason})`);
}

export async function runOperatorCli(argv: readonly string[], prisma: PrismaClient, io: OperatorIo): Promise<number> {
  const [command, ...rest] = argv;
  const map = flags(rest);
  const now = io.now();
  if (command === 'create-identity') {
    onlyFlags(map, ['--org', '--tenant', '--operator', '--reason']);
    const organizationId = need(map, '--org', HOST_ID_SHAPE);
    const tenantId = need(map, '--tenant', ID_SHAPE);
    const operator = need(map, '--operator', TEXT);
    const reason = need(map, '--reason', TEXT);
    const created = await prisma.$transaction(async (tx) => {
      const org = await tx.organization.findUnique({ where: { id: organizationId }, select: { id: true } });
      if (org === null) throw new OperatorUsageError('organization not found');
      const identity = await tx.apiIdentity.create({
        data: { organizationId, label: `${BROKER_IDENTITY_LABEL_PREFIX}${tenantId}`, apiKeyHash: unusableKeyHash(), keyPrefix: null, active: true },
        select: { id: true, organizationId: true },
      });
      await tx.$executeRaw(Prisma.sql`
        INSERT INTO aptria_broker_identity_binding (api_identity_id, organization_id, tenant_id, created_at_ms, created_by)
        VALUES (${identity.id}, ${organizationId}, ${tenantId}, ${BigInt(now)}, ${operator})`);
      await audit(tx, now, 'create_identity', identity.id, null, operator, reason);
      return identity;
    });
    io.out(JSON.stringify({ apiIdentityId: created.id, organizationId: created.organizationId, tenantId }));
    return 0;
  }
  if (command === 'bind') {
    onlyFlags(map, ['--api-identity', '--org', '--tenant', '--operator', '--reason']);
    const apiIdentityId = need(map, '--api-identity', HOST_ID_SHAPE);
    const organizationId = need(map, '--org', HOST_ID_SHAPE);
    const tenantId = need(map, '--tenant', ID_SHAPE);
    const operator = need(map, '--operator', TEXT);
    const reason = need(map, '--reason', TEXT);
    await prisma.$transaction(async (tx) => {
      const identity = await tx.apiIdentity.findUnique({ where: { id: apiIdentityId }, select: { id: true, organizationId: true, active: true, label: true, keyPrefix: true } });
      if (identity === null || !identity.active) throw new OperatorUsageError('identity not found or inactive');
      if (identity.organizationId !== organizationId) throw new OperatorUsageError('identity belongs to a different organization');
      // Only keyless broker identities may be bound: never a customer's own API-key identity (A-H1).
      if (identity.keyPrefix !== null || identity.label === null || !identity.label.startsWith(BROKER_IDENTITY_LABEL_PREFIX)) {
        throw new OperatorUsageError('only identities made by create-identity can be bound');
      }
      const inserted = await tx.$executeRaw(Prisma.sql`
        INSERT INTO aptria_broker_identity_binding (api_identity_id, organization_id, tenant_id, created_at_ms, created_by)
        VALUES (${apiIdentityId}, ${organizationId}, ${tenantId}, ${BigInt(now)}, ${operator})
        ON CONFLICT (api_identity_id) DO NOTHING`);
      if (inserted !== 1) throw new OperatorUsageError('identity is already bound');
      await audit(tx, now, 'bind', apiIdentityId, null, operator, reason);
    });
    io.out(JSON.stringify({ bound: apiIdentityId, organizationId, tenantId }));
    return 0;
  }
  if (command === 'unbind') {
    onlyFlags(map, ['--api-identity', '--operator', '--reason']);
    const apiIdentityId = need(map, '--api-identity', HOST_ID_SHAPE);
    const operator = need(map, '--operator', TEXT);
    const reason = need(map, '--reason', TEXT);
    const removed = await prisma.$transaction(async (tx) => {
      const n = await tx.$executeRaw(Prisma.sql`DELETE FROM aptria_broker_identity_binding WHERE api_identity_id = ${apiIdentityId}`);
      if (n === 1) await audit(tx, now, 'unbind', apiIdentityId, 'bound', operator, reason);
      return n;
    });
    io.out(JSON.stringify({ unbound: removed === 1 ? apiIdentityId : null }));
    return removed === 1 ? 0 : 1;
  }
  const stores = new PrismaBrokerStores(brokerDbFromPrisma(prisma), inFlightStaleMs(RUN_BUDGET_MS));
  if (command === 'list-held') {
    onlyFlags(map, ['--limit']);
    const raw = map.get('--limit') ?? '100';
    if (!/^[1-9][0-9]{0,3}$/.test(raw)) throw new OperatorUsageError('--limit must be 1-9999');
    for (const held of await stores.listHeld(now, Number(raw))) io.out(JSON.stringify(held));
    return 0;
  }
  if (command === 'clear-hold') {
    onlyFlags(map, ['--tenant', '--install', '--product', '--operation', '--operator', '--reason']);
    const productName = need(map, '--product');
    const product: ProofProduct | undefined = PROOF_PRODUCTS.find((p) => p === productName);
    if (product === undefined) throw new OperatorUsageError('--product is not a proof product');
    const key = {
      tenantId: need(map, '--tenant', ID_SHAPE),
      installId: need(map, '--install', ID_SHAPE),
      product,
      operationId: need(map, '--operation', /^[A-Za-z0-9._:-]{8,128}$/),
    };
    const cleared = await stores.clearHeld(key, { operator: need(map, '--operator', TEXT), reason: need(map, '--reason', TEXT) }, now);
    io.out(JSON.stringify({ cleared: cleared !== null, ...(cleared === null ? {} : { prior: cleared.state }) }));
    return cleared === null ? 1 : 0;
  }
  throw new OperatorUsageError('command must be create-identity, bind, unbind, list-held or clear-hold');
}
