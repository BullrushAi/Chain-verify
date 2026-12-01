import { describe, expect, it } from 'vitest';

import { BrokerTestDbMissingError, resolveTestDbUrl } from './__tests__/db.js';
import { allowedTestDbPorts, assertPrivateTestDb, brokerDbTestsRequired, DEFAULT_TEST_DB_PORTS } from './__tests__/support.js';

/** Kraken M1: under CI (or an explicit flag) the DB-backed broker specs fail loudly instead of skipping; the port allow-list is env-configurable with safe defaults. */
describe('broker test-DB guard (Kraken M1)', () => {
  const URL_55605 = 'postgresql://spec@127.0.0.1:55605/aptria_spec';

  it.each([
    [{ CI: 'true' }],
    [{ CI: '1' }],
    [{ REQUIRE_BROKER_DB: '1' }],
    [{ APTRIA_BROKER_REQUIRE_DB_TESTS: '1' }],
    [{ CI: 'true', APTRIA_BROKER_TEST_DATABASE_URL: '' }],
  ])('required and no URL (%o) -> BrokerTestDbMissingError, never a skip', (env) => {
    expect(brokerDbTestsRequired(env)).toBe(true);
    expect(() => resolveTestDbUrl(env)).toThrow(BrokerTestDbMissingError);
    try {
      resolveTestDbUrl(env);
    } catch (e) {
      expect((e as Error).name).toBe('BrokerTestDbMissingError');
      expect((e as Error).message).toContain('APTRIA_BROKER_TEST_DATABASE_URL is not set');
    }
  });

  it.each([[{}], [{ CI: '' }], [{ CI: 'false' }], [{ CI: '0' }], [{ REQUIRE_BROKER_DB: '0' }]])('not required and no URL (%o) -> null (local skip)', (env) => {
    expect(brokerDbTestsRequired(env)).toBe(false);
    expect(resolveTestDbUrl(env)).toBeNull();
  });

  it('default allow-list is the two private loopback clusters only', () => {
    expect(DEFAULT_TEST_DB_PORTS).toEqual(['55605', '55607']);
    expect(allowedTestDbPorts({})).toEqual(['55605', '55607']);
    expect(() => assertPrivateTestDb(URL_55605, {})).not.toThrow();
    expect(() => assertPrivateTestDb('postgresql://u@localhost:55607/x', {})).not.toThrow();
    expect(() => assertPrivateTestDb('postgresql://u@localhost:5432/x', {})).toThrow(/allowed port/);
    expect(() => assertPrivateTestDb('postgresql://u@localhost/x', {})).toThrow(/allowed port/);
    expect(resolveTestDbUrl({ CI: 'true', APTRIA_BROKER_TEST_DATABASE_URL: URL_55605 })).toBe(URL_55605);
  });

  it('APTRIA_BROKER_TEST_DB_PORTS replaces the allow-list (e.g. a CI service container on 5432)', () => {
    const env = { APTRIA_BROKER_TEST_DB_PORTS: ' 5432 ' };
    expect(allowedTestDbPorts(env)).toEqual(['5432']);
    expect(() => assertPrivateTestDb('postgresql://u:p@localhost:5432/chain_verify', env)).not.toThrow();
    expect(() => assertPrivateTestDb('postgresql://u:p@localhost/chain_verify', env)).not.toThrow();
    expect(() => assertPrivateTestDb(URL_55605, env)).toThrow(/allowed port/);
    expect(allowedTestDbPorts({ APTRIA_BROKER_TEST_DB_PORTS: '5432,55607' })).toEqual(['5432', '55607']);
  });

  it('never accepts a non-loopback host, whatever the allow-list', () => {
    const env = { APTRIA_BROKER_TEST_DB_PORTS: '5432' };
    for (const host of ['10.0.0.5', 'db.example.com', 'postgres', '0.0.0.0']) {
      expect(() => assertPrivateTestDb(`postgresql://u@${host}:5432/x`, env)).toThrow(/loopback/);
    }
    expect(() => resolveTestDbUrl({ CI: 'true', APTRIA_BROKER_TEST_DB_PORTS: '5432', APTRIA_BROKER_TEST_DATABASE_URL: 'postgresql://u@db.example.com:5432/x' })).toThrow(/loopback/);
  });

  it.each(['abc', '0', '65536', '5432,', '-1', '1.5'])('a malformed allow-list (%s) is refused', (raw) => {
    expect(() => allowedTestDbPorts({ APTRIA_BROKER_TEST_DB_PORTS: raw })).toThrow(/comma-separated list of TCP ports/);
  });
});
