import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { canonicalJson, parseJsonStrict, toJsonValue } from './core/canonical.js';
import { prepareOperation } from './core/products.js';
import { BROKER_ERRORS } from './core/errors.js';
import { AUTH_HEADERS, authenticate, InMemoryInstallRegistry, parseInstallEntries, requestSigningMessage, signBrokerRequest, SIGNATURE_SCHEME } from './core/identity.js';
import { parseEnrollmentAuthorityKey, signRegistryDocument, verifyRegistryDocument } from './core/registry.js';
import { ed25519, makeInstall, publicPem } from './__tests__/support.js';

const coreDir = join(dirname(fileURLToPath(import.meta.url)), 'core');

interface Pin {
  readonly host: string;
  readonly upstream: string;
}

function manifest(): Map<string, Pin> {
  const lines = readFileSync(join(coreDir, 'VENDORED.sha256'), 'utf8').split(/\r?\n/).filter((line) => line.trim() !== '');
  return new Map(
    lines.map((line) => {
      const match = /^([0-9a-f]{64}) {2}([a-z-]+\.ts) {2}upstream=([0-9a-f]{64})$/.exec(line);
      if (match === null) throw new Error(`malformed manifest line: ${line}`);
      return [match[2] as string, { host: match[1] as string, upstream: match[3] as string }];
    }),
  );
}

/** The documented host-compile adaptation (VENDORED.md) as [host text, upstream text] pairs. */
const ADAPTATION: Readonly<Record<string, ReadonlyArray<readonly [string, string]>>> = {
  'canonical.ts': [
    [
      '  if (value === null) return null;\n  if (typeof value === "boolean" || typeof value === "string") return value;',
      '  if (value === null || typeof value === "boolean" || typeof value === "string") return value;',
    ],
  ],
  'products.ts': [['    if (node === null) return null;\n    if (typeof node === "boolean") return node;', '    if (node === null || typeof node === "boolean") return node;']],
};

const sha256 = (data: Buffer | string): string => createHash('sha256').update(data).digest('hex');

describe('C20 vendored core is pinned by sha256', () => {
  it('every vendored file matches its manifest hash, and no file is unlisted', () => {
    const pinned = manifest();
    const present = readdirSync(coreDir).filter((name) => name.endsWith('.ts')).sort();
    expect(present).toEqual([...pinned.keys()].sort());
    expect(present).toHaveLength(10);
    for (const name of present) {
      expect({ name, sha256: sha256(readFileSync(join(coreDir, name))) }).toEqual({ name, sha256: pinned.get(name)?.host });
    }
  });

  it('undoing exactly the documented adaptation gives the upstream bytes of aab59b4dc', () => {
    for (const [name, pin] of manifest()) {
      let text = readFileSync(join(coreDir, name), 'utf8');
      const edits = ADAPTATION[name] ?? [];
      if (edits.length === 0) expect(pin.host).toBe(pin.upstream);
      for (const [host, upstream] of edits) {
        expect(text.split(host)).toHaveLength(2);
        text = text.replace(host, upstream);
      }
      expect({ name, upstream: sha256(text) }).toEqual({ name, upstream: pin.upstream });
    }
    expect(Object.keys(ADAPTATION).sort()).toEqual(['canonical.ts', 'products.ts']);
  });
});

describe('C20 parity: canonical, registry (v3) and identity behave as in the standalone broker', () => {
  it('canonical JSON sorts keys and refuses prototype keys; null survives the adaptation', () => {
    expect(toJsonValue(null)).toBeNull();
    expect(toJsonValue({ a: null, b: [null, true] })).toEqual({ a: null, b: [null, true] });
    const prepared = prepareOperation('verify_api', Buffer.from(JSON.stringify({ operationId: 'op-12345678', payload: { output: { a: null, b: false } } })));
    expect(prepared.upstreamBody).toEqual({ source_type: 'workflow_event', output: { a: null, b: false } });
    expect(canonicalJson({ b: 1, a: [true, null, 'x'] })).toBe('{"a":[true,null,"x"],"b":1}');
    expect(() => parseJsonStrict('{"__proto__":{"x":1}}')).toThrow();
  });

  it('the standalone v3 registry still signs and verifies in host (vendored, unchanged)', () => {
    const authority = ed25519();
    const install = makeInstall();
    const doc = signRegistryDocument(
      {
        serial: 1,
        issuedAt: '2026-11-16T00:00:00.000Z',
        installs: [{ installId: install.installId, tenantId: install.tenantId, publicKey: publicPem(install.keys.publicKey), status: 'active', notAfter: '2099-01-01T00:00:00.000Z', consent: { invoice_proof: true, verify_api: false, audit_proof: true } }],
      },
      authority.privateKey,
    );
    const verified = verifyRegistryDocument(JSON.stringify(doc), parseEnrollmentAuthorityKey(publicPem(authority.publicKey)));
    expect(verified.records.map((r) => r.installId)).toEqual([install.installId]);
    expect(() => verifyRegistryDocument(JSON.stringify(doc), ed25519().publicKey)).toThrow();
  });

  it('identity: signature over the full path and raw body; replayed nonce refused; tenant from the registry', async () => {
    const install = makeInstall();
    const [record] = parseInstallEntries([{ installId: install.installId, tenantId: install.tenantId, publicKey: publicPem(install.keys.publicKey), status: 'active', notAfter: '2099-01-01T00:00:00.000Z', consent: { invoice_proof: true, verify_api: true, audit_proof: true } }]);
    if (record === undefined) throw new Error('no record');
    const registry = new InMemoryInstallRegistry([record]);
    const seen = new Set<string>();
    const nonces = {
      claim: async (id: string, nonce: string): Promise<boolean> => {
        const key = `${id}\n${nonce}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      },
    };
    const body = Buffer.from('{"operationId":"op-12345678","payload":{}}');
    const path = '/api/aptria/v1/proof/verify';
    const now = Date.now();
    const headers = signBrokerRequest({ privateKey: install.keys.privateKey, installId: install.installId, method: 'POST', path, body, timestamp: now });
    const input = { headers, method: 'POST', path, rawBody: body, registry, nonces, nonceTtlMs: 121_000, now, clockSkewMs: 60_000 };
    await expect(authenticate(input)).resolves.toMatchObject({ tenantId: install.tenantId });
    await expect(authenticate(input)).rejects.toMatchObject({ code: 'REQUEST_REPLAYED' });
    const fresh = signBrokerRequest({ privateKey: install.keys.privateKey, installId: install.installId, method: 'POST', path: '/v1/proof/verify', body, timestamp: now });
    await expect(authenticate({ ...input, headers: fresh })).rejects.toMatchObject({ code: 'UNAUTHENTICATED' });
    expect(requestSigningMessage('post', path, 'i', 't', 'n', body).toString().split('\n').slice(0, 3)).toEqual([SIGNATURE_SCHEME, 'POST', path]);
    expect(AUTH_HEADERS.signature).toBe('x-aptria-signature');
    expect(BROKER_ERRORS.REQUEST_REPLAYED.http).toBe(401);
  });
});
