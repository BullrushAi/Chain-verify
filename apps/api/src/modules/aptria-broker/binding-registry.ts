import { sign, verify, type KeyObject } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';

import { canonicalJson, isPlainObject, ownMember, parseJsonStrict, sha256Hex, toJsonValue, type JsonValue } from './core/canonical.js';
import { ID_SHAPE, parseInstallEntries, type InstallRecord, type InstallRegistry } from './core/identity.js';
import type { RegistryHighWater } from './core/stores.js';

/**
 * In-host enrollment registry, version 4 (P05f(a), C5 / A-H1).
 *
 * Same verify-then-parse custody as the standalone broker's v3 registry (core/registry.ts, vendored
 * unchanged), plus a two-sided identity binding: every install entry is signed together with the
 * `apiIdentityId` AND the `organizationId` it may act as. The request path then checks both against
 * the host database (an active api_identities row whose organization equals the pinned one, AND an
 * operator-written row in aptria_broker_identity_binding). The enrollment key alone can therefore no
 * longer bind an install to an arbitrary customer's identity.
 *
 * A different signature scheme line is used so a v3 document (or its signature) can never be
 * replayed as v4. v2 and v3 documents are refused.
 */
export const BINDING_REGISTRY_SCHEME = 'APTRIA-CHAIN-VERIFY-BROKER-REGISTRY-V4';
export const BINDING_REGISTRY_VERSION = 4;

const SIGNATURE_SHAPE = /^[A-Za-z0-9_-]{86}$/;
const PAYLOAD_SHAPE = /^[A-Za-z0-9_-]+$/;
const MAX_REGISTRY_BYTES = 8 * 1024 * 1024;
/** Prisma cuid/uuid-like ids: printable, no separators that could alias another value. */
export const HOST_ID_SHAPE = /^[A-Za-z0-9_-]{8,64}$/;
const BINDING_FIELDS = ['apiIdentityId', 'organizationId'] as const;

export interface BoundInstall extends InstallRecord {
  readonly apiIdentityId: string;
  readonly organizationId: string;
}

export interface UnsignedBindingRegistry {
  readonly serial: number;
  readonly issuedAt: string;
  readonly installs: readonly JsonValue[];
}

export interface SignedBindingRegistry {
  readonly version: 4;
  readonly payload: string;
  readonly signature: string;
}

export interface VerifiedBindingRegistry {
  readonly serial: number;
  readonly signature: string;
  readonly records: BoundInstall[];
}

export function bindingPayloadBytes(doc: UnsignedBindingRegistry): Buffer {
  const body: JsonValue = { version: BINDING_REGISTRY_VERSION, serial: doc.serial, issuedAt: doc.issuedAt, installs: [...doc.installs] };
  return Buffer.from(canonicalJson(body), 'utf8');
}

export function bindingSigningMessage(payload: Buffer): Buffer {
  return Buffer.concat([Buffer.from(`${BINDING_REGISTRY_SCHEME}\n`, 'utf8'), payload]);
}

function checkHeader(serial: unknown, issuedAt: unknown): { serial: number; issuedAt: string } {
  if (typeof serial !== 'number' || !Number.isSafeInteger(serial) || serial < 1) throw new TypeError('registry serial must be a positive integer');
  if (typeof issuedAt !== 'string' || !Number.isFinite(Date.parse(issuedAt))) throw new TypeError('registry issuedAt must be an ISO date');
  return { serial, issuedAt };
}

function exactMembers(object: Record<string, unknown>, fields: readonly string[], what: string): void {
  for (const member of Object.keys(object)) if (!fields.includes(member)) throw new TypeError(`${what} has an unexpected field ${JSON.stringify(member)}`);
  for (const field of fields) if (!Object.hasOwn(object, field)) throw new TypeError(`${what} is missing ${JSON.stringify(field)}`);
}

/**
 * Splits each v4 entry into the six standalone fields (validated by the vendored, unchanged
 * parseInstallEntries) and the two binding pins, which are required, own, and id-shaped.
 */
export function parseBoundEntries(installs: readonly unknown[]): BoundInstall[] {
  const base: Record<string, unknown>[] = [];
  const pins: Array<{ apiIdentityId: string; organizationId: string }> = [];
  installs.forEach((entry, index) => {
    if (!isPlainObject(entry)) throw new TypeError(`installs[${index}] is not an object`);
    const apiIdentityId = ownMember(entry, 'apiIdentityId');
    const organizationId = ownMember(entry, 'organizationId');
    if (typeof apiIdentityId !== 'string' || !HOST_ID_SHAPE.test(apiIdentityId)) throw new TypeError(`installs[${index}].apiIdentityId is invalid`);
    if (typeof organizationId !== 'string' || !HOST_ID_SHAPE.test(organizationId)) throw new TypeError(`installs[${index}].organizationId is invalid`);
    const rest: Record<string, unknown> = {};
    for (const key of Object.keys(entry)) if (!(BINDING_FIELDS as readonly string[]).includes(key)) rest[key] = entry[key];
    base.push(rest);
    pins.push({ apiIdentityId, organizationId });
  });
  const records = parseInstallEntries(base);
  return records.map((record, index) => {
    const pin = pins[index];
    if (pin === undefined) throw new TypeError(`installs[${index}] lost its binding`);
    return { ...record, apiIdentityId: pin.apiIdentityId, organizationId: pin.organizationId };
  });
}

/** Enrollment authority side (offline). Validates every entry, then signs the exact payload bytes. */
export function signBindingRegistry(doc: UnsignedBindingRegistry, authorityPrivateKey: KeyObject): SignedBindingRegistry {
  if (authorityPrivateKey.type !== 'private' || authorityPrivateKey.asymmetricKeyType !== 'ed25519') {
    throw new TypeError('the enrollment authority signing key must be an Ed25519 private key');
  }
  const { serial, issuedAt } = checkHeader(doc.serial, doc.issuedAt);
  const installs = doc.installs.map((entry) => toJsonValue(entry));
  parseBoundEntries(installs);
  const payload = bindingPayloadBytes({ serial, issuedAt, installs });
  return {
    version: BINDING_REGISTRY_VERSION,
    payload: payload.toString('base64url'),
    signature: sign(null, bindingSigningMessage(payload), authorityPrivateKey).toString('base64url'),
  };
}

/**
 * Verify-then-parse (H-M1 carried). The signature is checked over the exact payload bytes against
 * the current OR the next enrollment public key (C11 rotation), before anything is parsed.
 */
export function verifyBindingRegistry(text: string, authorities: readonly KeyObject[]): VerifiedBindingRegistry {
  if (typeof text !== 'string') throw new TypeError('registry document must be the registry file text');
  if (Buffer.byteLength(text, 'utf8') > MAX_REGISTRY_BYTES) throw new TypeError('registry document is too large');
  if (authorities.length === 0) throw new TypeError('no enrollment authority key');
  const envelope = parseJsonStrict(text);
  if (!isPlainObject(envelope)) throw new TypeError('registry document must be an object');
  if (ownMember(envelope, 'version') !== BINDING_REGISTRY_VERSION) {
    throw new TypeError('registry document must be version 4 (v2 and v3 are refused in-host)');
  }
  exactMembers(envelope, ['version', 'payload', 'signature'], 'registry document');
  const payloadText = ownMember(envelope, 'payload');
  const signature = ownMember(envelope, 'signature');
  if (typeof signature !== 'string' || !SIGNATURE_SHAPE.test(signature)) throw new TypeError('registry document is not signed by the enrollment authority');
  if (typeof payloadText !== 'string' || !PAYLOAD_SHAPE.test(payloadText)) throw new TypeError('registry payload must be base64url');
  const payload = Buffer.from(payloadText, 'base64url');
  if (payload.toString('base64url') !== payloadText) throw new TypeError('registry payload is not canonical base64url');
  const message = bindingSigningMessage(payload);
  const signatureBytes = Buffer.from(signature, 'base64url');
  if (!authorities.some((key) => verify(null, message, key, signatureBytes))) {
    throw new TypeError('registry signature does not verify against the enrollment authority keys');
  }
  const signedText = payload.toString('utf8');
  if (Buffer.from(signedText, 'utf8').compare(payload) !== 0) throw new TypeError('registry payload is not UTF-8');
  const body = parseJsonStrict(signedText);
  if (canonicalJson(body) !== signedText) throw new TypeError('registry payload is not in canonical form');
  if (!isPlainObject(body)) throw new TypeError('registry payload must be an object');
  exactMembers(body, ['version', 'serial', 'issuedAt', 'installs'], 'registry payload');
  if (ownMember(body, 'version') !== BINDING_REGISTRY_VERSION) throw new TypeError('registry payload version does not match');
  const { serial } = checkHeader(ownMember(body, 'serial'), ownMember(body, 'issuedAt'));
  const installs = ownMember(body, 'installs');
  if (!Array.isArray(installs)) throw new TypeError('registry installs must be an array');
  return { serial, signature, records: parseBoundEntries(installs) };
}

export interface BindingRegistryOptions {
  floor: RegistryHighWater;
  persist: (mark: RegistryHighWater) => Promise<void>;
  onReject?: (reason: string) => void;
}

/** Registry lookup that also exposes the pins (identity.ts `authenticate` uses `lookup`). */
export interface BoundInstallRegistry extends InstallRegistry {
  lookup(installId: string): Promise<BoundInstall | undefined>;
  readonly installCount: number;
}

/**
 * File-backed v4 registry: re-read when the file changes, refused on rollback (lower serial) or a
 * different document reusing the accepted serial, durable high-water mark persisted before a newly
 * accepted document answers any lookup. Any failure afterwards refuses every lookup (fail closed).
 * Construction never throws: `create` returns null with the refusal reason instead (C3).
 */
export class FileBindingRegistry implements BoundInstallRegistry {
  private stamp = '';
  private current: Map<string, BoundInstall> | null = null;
  private highestSerial: number;
  private acceptedDigest: string;
  private pendingMark: RegistryHighWater | null = null;

  private constructor(
    private readonly path: string,
    private readonly authorities: readonly KeyObject[],
    private readonly options: BindingRegistryOptions,
  ) {
    this.highestSerial = options.floor.serial;
    this.acceptedDigest = options.floor.signatureDigest;
  }

  static async create(
    path: string,
    authorities: readonly KeyObject[],
    options: BindingRegistryOptions,
  ): Promise<{ registry: FileBindingRegistry } | { refused: string }> {
    const registry = new FileBindingRegistry(path, authorities, options);
    const refusal = registry.refresh();
    if (refusal !== null) return { refused: refusal };
    try {
      await registry.flushHighWater();
    } catch {
      return { refused: 'registry high-water mark could not be recorded durably' };
    }
    return { registry };
  }

  get serial(): number {
    return this.highestSerial;
  }

  get installCount(): number {
    return this.current?.size ?? 0;
  }

  /** Returns null when the current document is accepted, else a non-secret refusal reason. */
  private refresh(): string | null {
    let stamp: string;
    try {
      const info = statSync(this.path);
      stamp = `${info.mtimeMs}:${info.size}`;
    } catch {
      this.current = null;
      this.stamp = '';
      return 'registry file is missing or unreadable';
    }
    if (stamp === this.stamp) return this.current === null ? 'registry document refused' : null;
    try {
      const verified = verifyBindingRegistry(readFileSync(this.path, 'utf8'), this.authorities);
      if (verified.serial < this.highestSerial) throw new TypeError('registry serial is older than one already accepted (rollback refused)');
      const digest = sha256Hex(verified.signature);
      if (verified.serial === this.highestSerial && this.acceptedDigest !== '' && digest !== this.acceptedDigest) {
        throw new TypeError('a different registry document reuses an accepted serial');
      }
      const advanced = verified.serial > this.highestSerial;
      this.current = new Map(verified.records.map((record) => [record.installId, record]));
      this.highestSerial = verified.serial;
      this.acceptedDigest = digest;
      this.stamp = stamp;
      if (advanced) this.pendingMark = { serial: verified.serial, signatureDigest: digest };
      return null;
    } catch (error) {
      this.current = null;
      this.stamp = stamp;
      return error instanceof Error ? error.message : 'registry document refused';
    }
  }

  async flushHighWater(): Promise<void> {
    const pending = this.pendingMark;
    if (pending === null) return;
    await this.options.persist(pending);
    if (this.pendingMark === pending) this.pendingMark = null;
  }

  /**
   * Re-reads the file if it changed and makes a newly accepted high-water mark durable. True only
   * when an accepted document lists at least one install; an empty, refused or rolled-back registry
   * answers false, and the broker then refuses every proof call with 503 (C11).
   */
  async ready(): Promise<boolean> {
    const refusal = this.refresh();
    if (refusal !== null) {
      this.options.onReject?.(refusal);
      return false;
    }
    try {
      await this.flushHighWater();
    } catch {
      this.options.onReject?.('registry high-water mark could not be recorded durably; lookups refused');
      return false;
    }
    return this.installCount > 0;
  }

  async lookup(installId: string): Promise<BoundInstall | undefined> {
    const refusal = this.refresh();
    if (refusal !== null) {
      this.options.onReject?.(refusal);
      return undefined;
    }
    try {
      await this.flushHighWater();
    } catch {
      this.options.onReject?.('registry high-water mark could not be recorded durably; lookups refused');
      return undefined;
    }
    if (!ID_SHAPE.test(installId)) return undefined;
    return this.current?.get(installId);
  }
}
