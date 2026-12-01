import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { BINDING_REGISTRY_SCHEME, FileBindingRegistry, signBindingRegistry, verifyBindingRegistry } from './binding-registry.js';
import { APTRIA_BROKER_ENV, BROKER_DEFAULT_LIMITS, brokerFlagOn, brokerMayMount, loadBrokerConfig, type BrokerEnv } from './broker-config.js';
import { HostBrokerError } from './broker-errors.js';
import { assertPayloadAllowed, forbiddenMemberName } from './payload-policy.js';
import { parseTrustProxyHops, trustProxyHops as hostTrustProxyHops } from '../../common/trust-proxy.js';
import type { JsonValue } from './core/canonical.js';
import type { RegistryHighWater } from './core/stores.js';
import { ed25519, makeInstall, publicPem, registryEntry, tempDir, writeRegistry } from './__tests__/support.js';

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()?.();
});

function fixture() {
  const t = tempDir();
  cleanups.push(t.dispose);
  const authority = ed25519();
  const file = join(t.dir, 'registry.json');
  writeRegistry(file, authority.privateKey, 1, [makeInstall()]);
  const env: Record<string, string | undefined> = {
    [APTRIA_BROKER_ENV.enabled]: 'true',
    [APTRIA_BROKER_ENV.enrollmentPublicKey]: publicPem(authority.publicKey),
    [APTRIA_BROKER_ENV.registryFile]: file,
  };
  return { env, authority, file, dir: t.dir };
}

describe('C3 flag and config never throw', () => {
  it('only the exact string "true" mounts the broker', () => {
    for (const value of [undefined, '', '1', 'TRUE', 'yes', ' true']) {
      expect(brokerFlagOn({ [APTRIA_BROKER_ENV.enabled]: value })).toBe(false);
    }
    expect(brokerFlagOn({ [APTRIA_BROKER_ENV.enabled]: 'true' })).toBe(true);
  });

  it('a valid config loads with the lowered default limits (C12)', () => {
    const { env } = fixture();
    const result = loadBrokerConfig(env);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.config.limits).toEqual({ ...BROKER_DEFAULT_LIMITS });
      expect(result.config.limits.globalPerMinute).toBeLessThan(600);
      expect(result.config.limits.maxBodyBytes).toBe(65_536);
    }
  });

  it.each([
    ['ENROLLMENT_KEY_MISSING', { [APTRIA_BROKER_ENV.enrollmentPublicKey]: undefined }],
    ['ENROLLMENT_KEY_INVALID', { [APTRIA_BROKER_ENV.enrollmentPublicKey]: 'not a key' }],
    ['ENROLLMENT_NEXT_KEY_INVALID', { [APTRIA_BROKER_ENV.enrollmentNextPublicKey]: '-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----' }],
    ['REGISTRY_FILE_MISSING', { [APTRIA_BROKER_ENV.registryFile]: undefined }],
    ['REGISTRY_FILE_MISSING', { [APTRIA_BROKER_ENV.registryFile]: 'Z:/does/not/exist.json' }],
    ['LIMIT_INVALID', { [APTRIA_BROKER_ENV.globalPerDay]: '0' }],
    ['LIMIT_INVALID', { [APTRIA_BROKER_ENV.maxConcurrent]: 'eight' }],
    ['NODE_TLS_VERIFICATION_DISABLED', { NODE_TLS_REJECT_UNAUTHORIZED: '0' }],
  ] as const)('fault %s is a disabled-mode reason, not a throw (C3/C13/C17)', (reason, patch) => {
    const { env } = fixture();
    const merged: BrokerEnv = { ...env, ...patch };
    expect(() => loadBrokerConfig(merged)).not.toThrow();
    expect(loadBrokerConfig(merged)).toEqual({ ok: false, reason });
  });

  it('TRUST_PROXY_HOPS is recorded on the config but never a mount gate (C13 / HM2F-M2)', () => {
    const { env } = fixture();
    for (const [hops, expected] of [[undefined, 1], ['', 1], ['1', 1], ['2', 2], [' 2', 2], ['0', 0], ['abc', 1], ['-1', 1], ['1.5', 1], ['11', 1]] as const) {
      const result = loadBrokerConfig({ ...env, TRUST_PROXY_HOPS: hops });
      expect(result.ok).toBe(true);
      expect('config' in result ? result.config.trustProxyHops : null).toBe(expected);
    }
  });

  it('a disabled-mode reason never carries a config value', () => {
    const { env, file } = fixture();
    const result = loadBrokerConfig({ ...env, [APTRIA_BROKER_ENV.enrollmentPublicKey]: 'secret-looking-value' });
    expect(JSON.stringify(result)).not.toContain('secret-looking-value');
    expect(JSON.stringify(result)).not.toContain(file);
  });
});

describe('C11 signed v4 registry: authority keys, rollback, empty', () => {
  function sink() {
    const marks: RegistryHighWater[] = [];
    return { marks, persist: async (mark: RegistryHighWater) => void marks.push(mark) };
  }

  it('signs with apiIdentityId and organizationId pinned in each entry', () => {
    const { file, authority } = fixture();
    const install = makeInstall();
    writeRegistry(file, authority.privateKey, 2, [install]);
    const verified = verifyBindingRegistry(readFileSync(file, 'utf8'), [authority.publicKey]);
    expect(verified.records[0]).toMatchObject({ installId: install.installId, apiIdentityId: install.apiIdentityId, organizationId: install.organizationId });
    expect(BINDING_REGISTRY_SCHEME).toBe('APTRIA-CHAIN-VERIFY-BROKER-REGISTRY-V4');
  });

  it('refuses to sign an entry without both binding pins', () => {
    const { authority } = fixture();
    const entry = registryEntry(makeInstall()) as { [key: string]: JsonValue };
    for (const pin of ['apiIdentityId', 'organizationId']) {
      const copy: { [key: string]: JsonValue } = { ...entry };
      delete copy[pin];
      expect(() =>
        signBindingRegistry({ serial: 1, issuedAt: '2026-11-16T00:00:00.000Z', installs: [copy] }, authority.privateKey),
      ).toThrow(new RegExp(pin));
    }
  });

  it('refuses a v3 (standalone-format) document', () => {
    const { file, authority } = fixture();
    const doc = JSON.parse(readFileSync(file, 'utf8')) as { version: number };
    writeFileSync(file, JSON.stringify({ ...doc, version: 3 }));
    expect(() => verifyBindingRegistry(readFileSync(file, 'utf8'), [authority.publicKey])).toThrow(/version 4/);
  });

  it('accepts a document signed by the NEXT authority key (rotation) and refuses an unknown key', async () => {
    const { file } = fixture();
    const current = ed25519();
    const next = ed25519();
    const stranger = ed25519();
    writeRegistry(file, next.privateKey, 3, [makeInstall()]);
    const s = sink();
    const ok = await FileBindingRegistry.create(file, [current.publicKey, next.publicKey], { floor: { serial: 0, signatureDigest: '' }, persist: s.persist });
    expect('registry' in ok).toBe(true);
    writeRegistry(file, stranger.privateKey, 4, [makeInstall()]);
    const refused = await FileBindingRegistry.create(file, [current.publicKey, next.publicKey], { floor: { serial: 0, signatureDigest: '' }, persist: s.persist });
    expect('refused' in refused).toBe(true);
  });

  it('refuses a rollback below the durable high-water mark, at boot and at runtime', async () => {
    const { file, authority } = fixture();
    const s = sink();
    writeRegistry(file, authority.privateKey, 5, [makeInstall()]);
    const created = await FileBindingRegistry.create(file, [authority.publicKey], { floor: { serial: 0, signatureDigest: '' }, persist: s.persist });
    if (!('registry' in created)) throw new Error('expected an accepted registry');
    expect(s.marks.map((m) => m.serial)).toEqual([5]);
    await new Promise((resolve) => setTimeout(resolve, 20));
    writeRegistry(file, authority.privateKey, 4, [makeInstall()]);
    expect(await created.registry.ready()).toBe(false);
    const reboot = await FileBindingRegistry.create(file, [authority.publicKey], { floor: s.marks[0] as RegistryHighWater, persist: s.persist });
    expect('refused' in reboot).toBe(true);
  });

  it('refuses a different document that reuses the accepted serial', async () => {
    const { file, authority } = fixture();
    const s = sink();
    writeRegistry(file, authority.privateKey, 7, [makeInstall()]);
    const first = await FileBindingRegistry.create(file, [authority.publicKey], { floor: { serial: 0, signatureDigest: '' }, persist: s.persist });
    expect('registry' in first).toBe(true);
    writeRegistry(file, authority.privateKey, 7, [makeInstall()]);
    const second = await FileBindingRegistry.create(file, [authority.publicKey], { floor: s.marks[0] as RegistryHighWater, persist: s.persist });
    expect('refused' in second).toBe(true);
  });

  it('an empty registry is accepted but never ready, so proof calls are refused (503)', async () => {
    const { file, authority } = fixture();
    writeRegistry(file, authority.privateKey, 1, []);
    const s = sink();
    const created = await FileBindingRegistry.create(file, [authority.publicKey], { floor: { serial: 0, signatureDigest: '' }, persist: s.persist });
    if (!('registry' in created)) throw new Error('expected an accepted registry');
    expect(created.registry.installCount).toBe(0);
    expect(await created.registry.ready()).toBe(false);
  });
});

describe('C8 payload allow-list', () => {
  it.each([
    ['source_type'],
    ['sourceType'],
    ['task'],
    ['evidence'],
    ['rules'],
    ['software_delivery'],
    ['repo_url'],
    ['repoOwner'],
    ['git_ref'],
    ['branch'],
    ['before_sha'],
    ['deploy_platform'],
    ['url'],
    ['invoiceUrl'],
    ['callback_uri'],
    ['href'],
    ['website'],
    ['useSessionHistory'],
    ['webhook'],
  ])('refuses a %s member anywhere in the request', (key) => {
    expect(forbiddenMemberName(key)).toBe(true);
    const nested = { operationId: 'op-12345678', payload: { output: { inner: [{ [key]: 'x' }] } } };
    expect(() => assertPayloadAllowed(nested)).toThrow(HostBrokerError);
    try {
      assertPayloadAllowed(nested);
    } catch (error) {
      expect((error as HostBrokerError).code).toBe('PAYLOAD_NOT_ALLOWED');
      expect((error as HostBrokerError).httpStatus).toBe(400);
    }
  });

  it('refuses the value software_delivery even under an innocent key', () => {
    expect(() => assertPayloadAllowed({ payload: { output: { kind: 'software_delivery' } } })).toThrow(HostBrokerError);
  });

  it('allows the Aptria shapes', () => {
    expect(() =>
      assertPayloadAllowed({
        operationId: 'op-12345678',
        payload: { invoices: [{ vendor: 'Acme', invoiceNo: 'INV-1', amount: 10, po: 'PO-1', lineItemsTotal: 10, bankRoutingLast4: '1234' }] },
      }),
    ).not.toThrow();
    expect(() =>
      assertPayloadAllowed({
        operationId: '5b0b8f3e-8a51-4f7e-9d7b-1c2d3e4f5a6b',
        payload: { output: { proof_event_id: '5b0b8f3e-8a51-4f7e-9d7b-1c2d3e4f5a6b', subject_key: 'inv:1', event_type: 'invoice.approved', payload: { amount: 1 }, payload_hash: 'a'.repeat(64) } },
      }),
    ).not.toThrow();
  });
});

describe('C13 (HM2F-M2): parseTrustProxyHops is unchanged; brokerMayMount no longer depends on it', () => {
  it.each([
    [undefined, { hops: 1, source: 'default' }],
    ['', { hops: 1, source: 'default' }],
    ['1', { hops: 1, source: 'env' }],
    [' 2', { hops: 2, source: 'env' }],
    ['10', { hops: 10, source: 'env' }],
    ['0', { hops: 0, source: 'env' }],
    ['abc', { hops: 1, source: 'invalid' }],
    ['-1', { hops: 1, source: 'invalid' }],
    ['1.5', { hops: 1, source: 'invalid' }],
    ['1e0', { hops: 1, source: 'invalid' }],
    ['11', { hops: 1, source: 'invalid' }],
  ] as const)('TRUST_PROXY_HOPS=%j parses to %j and the broker still mounts', (raw, parsed) => {
    expect(parseTrustProxyHops(raw)).toEqual(parsed);
    expect(brokerMayMount(parseTrustProxyHops(raw))).toBe(true);
    const { env } = fixture();
    const result = loadBrokerConfig({ ...env, TRUST_PROXY_HOPS: raw });
    expect(result).toEqual(expect.objectContaining({ ok: true }));
    if ('config' in result) expect(result.config.trustProxyHops).toBe(parsed.hops);
  });

  it('the host keeps its own fallback (A-M2 is Backend): invalid values still give 1 there; the broker stays enabled', () => {
    for (const raw of ['abc', '-1', '1.5']) {
      expect(hostTrustProxyHops({ TRUST_PROXY_HOPS: raw }, () => undefined)).toBe(1);
      expect(brokerMayMount(parseTrustProxyHops(raw))).toBe(true);
    }
  });
});

describe('HM2F-M2: brokerMayMount is not gated on TRUST_PROXY_HOPS', () => {
  it('TRUST_PROXY_HOPS=0 or invalid still loads a valid config (identity no longer uses req.ip)', () => {
    const { env } = fixture();
    for (const hops of ['0', 'abc', '-1', '1.5', '2.0e-1', '-0.5', '11']) {
      const result = loadBrokerConfig({ ...env, TRUST_PROXY_HOPS: hops });
      expect(result.ok).toBe(true);
    }
  });
});
