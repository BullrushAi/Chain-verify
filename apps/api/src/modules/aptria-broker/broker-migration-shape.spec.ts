import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

/**
 * Aptria Master's 6-table ruling (2026-11-15): migration 20261116000000_aptria_broker is CREATE TABLE plus
 * CREATE INDEX for exactly the six aptria_broker_* tables, with no ALTER, no FOREIGN KEY / REFERENCES and no
 * INSERT / UPDATE / DELETE; the rollback drops exactly those six and nothing else.
 */
const PRISMA = new URL('../../../prisma/', import.meta.url);
const MIGRATION = new URL('migrations/20261116000000_aptria_broker/migration.sql', PRISMA);
const ROLLBACK = new URL('rollback/20261116000000_aptria_broker.down.sql', PRISMA);

export const APPROVED_TABLES = [
  'aptria_broker_idempotency',
  'aptria_broker_identity_binding',
  'aptria_broker_nonce',
  'aptria_broker_operator_audit',
  'aptria_broker_quota',
  'aptria_broker_registry_state',
] as const;

/** Statements with comments removed and whitespace collapsed. */
export function sqlStatements(sql: string): string[] {
  return sql
    .replace(/\r\n/g, '\n')
    .replace(/--[^\n]*/g, '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .split(';')
    .map((s) => s.replace(/\s+/g, ' ').trim())
    .filter((s) => s !== '');
}

export function checkMigration(sql: string): string[] {
  const problems: string[] = [];
  const stmts = sqlStatements(sql);
  const body = stmts.join(';\n');
  for (const [name, re] of [
    ['ALTER', /\bALTER\b/i],
    ['FOREIGN KEY', /\bFOREIGN\s+KEY\b/i],
    ['REFERENCES', /\bREFERENCES\b/i],
    ['INSERT', /\bINSERT\b/i],
    ['UPDATE', /\bUPDATE\b/i],
    ['DELETE', /\bDELETE\b/i],
    ['DROP', /\bDROP\b/i],
    ['TRUNCATE', /\bTRUNCATE\b/i],
  ] as const) {
    if (re.test(body)) problems.push(`forbidden ${name}`);
  }
  const created: string[] = [];
  for (const s of stmts) {
    const table = /^CREATE TABLE "(aptria_broker_[a-z_]+)" \(/.exec(s);
    const index = /^CREATE INDEX "aptria_broker_[a-z_]+" ON "(aptria_broker_[a-z_]+)" ?\(/.exec(s);
    if (table) created.push(table[1]);
    else if (index) {
      if (!(APPROVED_TABLES as readonly string[]).includes(index[1])) problems.push(`index on unapproved table ${index[1]}`);
    } else problems.push(`statement is not CREATE TABLE / CREATE INDEX on aptria_broker_*: ${s.slice(0, 60)}`);
  }
  if (JSON.stringify([...created].sort()) !== JSON.stringify([...APPROVED_TABLES])) problems.push(`tables created: ${[...created].sort().join(',')}`);
  return problems;
}

export function checkRollback(sql: string): string[] {
  const problems: string[] = [];
  const dropped: string[] = [];
  for (const s of sqlStatements(sql)) {
    const m = /^DROP TABLE (?:IF EXISTS )?"(aptria_broker_[a-z_]+)"$/.exec(s);
    if (m) dropped.push(m[1]);
    else problems.push(`statement is not DROP TABLE aptria_broker_*: ${s.slice(0, 60)}`);
  }
  if (JSON.stringify([...dropped].sort()) !== JSON.stringify([...APPROVED_TABLES])) problems.push(`tables dropped: ${[...dropped].sort().join(',')}`);
  return problems;
}

describe('migration 20261116000000_aptria_broker matches the approved 6-table scope', () => {
  it('migration.sql: only CREATE TABLE + CREATE INDEX for exactly the six tables; no ALTER, FK/REFERENCES or DML', () => {
    expect(checkMigration(readFileSync(MIGRATION, 'utf8'))).toEqual([]);
  });

  it('down.sql: drops exactly the six tables and nothing else', () => {
    expect(checkRollback(readFileSync(ROLLBACK, 'utf8'))).toEqual([]);
  });

  it('the checks are not vacuous: each forbidden shape is caught', () => {
    const ok = readFileSync(MIGRATION, 'utf8');
    expect(checkMigration(`${ok}\nALTER TABLE "Organization" ADD COLUMN x INT;`).length).toBeGreaterThan(0);
    expect(checkMigration(ok.replace('"organization_id" TEXT NOT NULL,', '"organization_id" TEXT NOT NULL REFERENCES "Organization"("id"),'))).toContain('forbidden REFERENCES');
    expect(checkMigration(`${ok}\nINSERT INTO "aptria_broker_quota" VALUES ('b', 0, 0);`)).toContain('forbidden INSERT');
    expect(checkMigration(`${ok}\nCREATE TABLE "aptria_broker_extra" ("id" TEXT);`).length).toBeGreaterThan(0);
    expect(checkMigration(ok.replace(/CREATE TABLE "aptria_broker_quota"[\s\S]*?\);/, '')).length).toBeGreaterThan(0);
    const down = readFileSync(ROLLBACK, 'utf8');
    expect(checkRollback(`${down}\nDROP TABLE "Organization";`).length).toBeGreaterThan(0);
    expect(checkRollback(down.replace('DROP TABLE IF EXISTS "aptria_broker_nonce";', '')).length).toBeGreaterThan(0);
  });
});
