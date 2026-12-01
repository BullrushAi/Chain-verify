import { createPublicKey, sign, verify, type KeyObject } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { canonicalJson, isPlainObject, ownMember, parseJsonStrict, sha256Hex, toJsonValue, type JsonValue } from "./canonical.js";
import { InMemoryInstallRegistry, parseInstallEntries, type InstallRecord, type InstallRegistry } from "./identity.js";
import type { RegistryHighWater } from "./stores.js";

/**
 * Enrollment authority and registry custody (F05-2).
 *
 * The install registry is a document signed by the enrollment authority's Ed25519 key. The broker
 * holds only the authority's PUBLIC key (APTRIA_PROOF_BROKER_ENROLLMENT_PUBLIC_KEY). Writing the
 * registry file is therefore not enough to enroll an install: without the authority's private key
 * (kept offline by the operator, never on the broker) a written document fails verification and
 * the broker refuses every lookup until a validly signed document is back. Each document carries a
 * serial; an older serial (rollback to a pre-revocation registry) is refused, including across
 * restarts via the durable registry-serial store.
 */
export const REGISTRY_SIGNATURE_SCHEME = "APTRIA-PROOF-BROKER-REGISTRY-V3";
export const REGISTRY_VERSION = 3;

const SIGNATURE_SHAPE = /^[A-Za-z0-9_-]{86}$/;
const PAYLOAD_SHAPE = /^[A-Za-z0-9_-]+$/;
const ENVELOPE_FIELDS = ["version", "payload", "signature"] as const;
const PAYLOAD_FIELDS = ["version", "serial", "issuedAt", "installs"] as const;
/** A registry larger than this is refused before it is decoded (thousands of installs fit easily). */
const MAX_REGISTRY_BYTES = 8 * 1024 * 1024;

export interface UnsignedRegistry {
  readonly serial: number;
  readonly issuedAt: string;
  readonly installs: readonly JsonValue[];
}

/**
 * The registry file (H-M1, verify-then-parse). `payload` is base64url of the exact signed bytes: the
 * canonical JSON of `{version, serial, issuedAt, installs}`. The broker verifies the signature over
 * those bytes as received, before anything is parsed from them, and then parses only those bytes.
 */
export interface SignedRegistryDocument {
  readonly version: 3;
  readonly payload: string;
  readonly signature: string;
}

export interface VerifiedRegistry {
  readonly serial: number;
  readonly signature: string;
  readonly records: InstallRecord[];
}

/**
 * Parses the enrollment authority's public key: a PEM `PUBLIC KEY` block, or base64 of the SPKI DER
 * (one line, convenient for a deployment env var). A private key, or any non-Ed25519 key, is refused.
 */
export function parseEnrollmentAuthorityKey(text: string): KeyObject {
  const trimmed = text.trim();
  if (/PRIVATE KEY/.test(trimmed)) {
    throw new TypeError("the enrollment authority setting must be a public key, never a private key");
  }
  let key: KeyObject;
  try {
    key = trimmed.startsWith("-----BEGIN")
      ? createPublicKey(trimmed)
      : createPublicKey({ key: Buffer.from(trimmed, "base64"), format: "der", type: "spki" });
  } catch {
    throw new TypeError("the enrollment authority key is not a valid public key");
  }
  if (key.type !== "public" || key.asymmetricKeyType !== "ed25519") {
    throw new TypeError("the enrollment authority key must be an Ed25519 public key");
  }
  return key;
}

/** Short, non-secret identifier of a public key (first 16 hex of sha256 over its SPKI DER). */
export function publicKeyFingerprint(key: KeyObject): string {
  return sha256Hex(key.export({ type: "spki", format: "der" })).slice(0, 16);
}

/** The payload bytes the authority signs: canonical JSON of the document body. */
export function registryPayloadBytes(doc: UnsignedRegistry): Buffer {
  const body: JsonValue = { version: REGISTRY_VERSION, serial: doc.serial, issuedAt: doc.issuedAt, installs: [...doc.installs] };
  return Buffer.from(canonicalJson(body), "utf8");
}

/** The exact bytes the authority's signature covers: the scheme line, then the payload bytes verbatim. */
export function registrySigningMessage(payload: Buffer): Buffer {
  return Buffer.concat([Buffer.from(`${REGISTRY_SIGNATURE_SCHEME}\n`, "utf8"), payload]);
}

function checkHeader(serial: unknown, issuedAt: unknown): { serial: number; issuedAt: string } {
  if (typeof serial !== "number" || !Number.isSafeInteger(serial) || serial < 1) {
    throw new TypeError("registry serial must be a positive integer");
  }
  if (typeof issuedAt !== "string" || !Number.isFinite(Date.parse(issuedAt))) {
    throw new TypeError("registry issuedAt must be an ISO date");
  }
  return { serial, issuedAt };
}

/** Enrollment authority side (offline tool): validates the installs and signs the exact payload bytes. */
export function signRegistryDocument(doc: UnsignedRegistry, authorityPrivateKey: KeyObject): SignedRegistryDocument {
  if (authorityPrivateKey.type !== "private" || authorityPrivateKey.asymmetricKeyType !== "ed25519") {
    throw new TypeError("the enrollment authority signing key must be an Ed25519 private key");
  }
  const { serial, issuedAt } = checkHeader(doc.serial, doc.issuedAt);
  const installs = doc.installs.map((entry) => toJsonValue(entry));
  parseInstallEntries(installs);
  const payload = registryPayloadBytes({ serial, issuedAt, installs });
  return {
    version: REGISTRY_VERSION,
    payload: payload.toString("base64url"),
    signature: sign(null, registrySigningMessage(payload), authorityPrivateKey).toString("base64url"),
  };
}

function exactMembers(object: Record<string, unknown>, fields: readonly string[], what: string): void {
  for (const member of Object.keys(object)) {
    if (!fields.includes(member)) throw new TypeError(`${what} has an unexpected field ${JSON.stringify(member)}`);
  }
  for (const field of fields) {
    if (!Object.hasOwn(object, field)) throw new TypeError(`${what} is missing ${JSON.stringify(field)}`);
  }
}

/**
 * Broker side, verify-then-parse (H-M1). `text` is the registry file exactly as read.
 *  1. The envelope is parsed strictly (null-prototype objects, forbidden member names refused) and
 *     must be exactly `{version:3, payload, signature}`. Nothing in it is trusted yet.
 *  2. `payload` is decoded to bytes, and the authority signature is verified over those bytes as
 *     received. No install, tenant or consent value has been parsed at this point.
 *  3. Only then are the same verified bytes parsed, strictly, and the canonical form of the parse must
 *     equal the verified bytes, so a parse can never drop, merge (duplicate keys) or alter a member
 *     relative to what the authority signed.
 */
export function verifyRegistryDocument(text: string, authority: KeyObject): VerifiedRegistry {
  if (typeof text !== "string") throw new TypeError("registry document must be the registry file text");
  if (Buffer.byteLength(text, "utf8") > MAX_REGISTRY_BYTES) throw new TypeError("registry document is too large");
  const envelope = parseJsonStrict(text);
  if (!isPlainObject(envelope)) throw new TypeError("registry document must be an object");
  if (ownMember(envelope, "version") !== REGISTRY_VERSION) {
    throw new TypeError("registry document must be version 3, signed by the enrollment authority");
  }
  exactMembers(envelope, ENVELOPE_FIELDS, "registry document");
  const payloadText = ownMember(envelope, "payload");
  const signature = ownMember(envelope, "signature");
  if (typeof signature !== "string" || !SIGNATURE_SHAPE.test(signature)) {
    throw new TypeError("registry document is not signed by the enrollment authority");
  }
  if (typeof payloadText !== "string" || !PAYLOAD_SHAPE.test(payloadText)) {
    throw new TypeError("registry payload must be base64url");
  }
  const payload = Buffer.from(payloadText, "base64url");
  if (payload.toString("base64url") !== payloadText) throw new TypeError("registry payload is not canonical base64url");
  if (!verify(null, registrySigningMessage(payload), authority, Buffer.from(signature, "base64url"))) {
    throw new TypeError("registry signature does not verify against the enrollment authority key");
  }

  // Verified bytes from here on. Parse only these bytes, strictly.
  const signedText = payload.toString("utf8");
  if (Buffer.from(signedText, "utf8").compare(payload) !== 0) throw new TypeError("registry payload is not UTF-8");
  const body = parseJsonStrict(signedText);
  if (canonicalJson(body) !== signedText) {
    throw new TypeError("registry payload is not in canonical form (duplicate, reordered or altered members)");
  }
  if (!isPlainObject(body)) throw new TypeError("registry payload must be an object");
  exactMembers(body, PAYLOAD_FIELDS, "registry payload");
  if (ownMember(body, "version") !== REGISTRY_VERSION) throw new TypeError("registry payload version does not match");
  const { serial } = checkHeader(ownMember(body, "serial"), ownMember(body, "issuedAt"));
  const installs = ownMember(body, "installs");
  if (!Array.isArray(installs)) throw new TypeError("registry installs must be an array");
  return { serial, signature, records: parseInstallEntries(installs) };
}

export interface FileRegistryOptions {
  /**
   * The durable high-water mark at start: a lower serial is refused, and so is a different
   * document (different signature) that reuses this serial.
   */
  floor?: RegistryHighWater;
  /**
   * Durably records the mark of a newly accepted (higher-serial) document (H-L2). It is awaited before
   * that document answers any lookup; while it fails, every lookup is refused (fail closed) and the
   * write is retried on the next lookup, so a restart can never fall back below a document that served.
   */
  persist?: (mark: RegistryHighWater) => Promise<void>;
  /** Called when a document with a higher serial is accepted. */
  onAccept?: (mark: RegistryHighWater) => void;
  /** Called with a non-secret reason when a written document is refused. */
  onReject?: (reason: string) => void;
}

/**
 * Registry backed by an authority-signed JSON file. Re-read whenever the file's mtime or size
 * changes, so a signed revocation takes effect without a restart. A document that is unsigned,
 * signed by another key, altered after signing, malformed, or older than one already accepted is
 * refused, and every lookup is then refused (fail closed) until a valid document is back.
 */
export class FileInstallRegistry implements InstallRegistry {
  private stamp = "";
  private current: InMemoryInstallRegistry | null = null;
  private highestSerial: number;
  private acceptedDigest: string;
  /** A newly accepted mark not yet confirmed durable by `persist`. */
  private pendingMark: RegistryHighWater | null = null;

  constructor(
    private readonly path: string,
    private readonly authority: KeyObject,
    private readonly options: FileRegistryOptions = {},
  ) {
    this.highestSerial = options.floor?.serial ?? 0;
    this.acceptedDigest = options.floor?.signatureDigest ?? "";
    this.refresh(true);
  }

  /** Serial of the document currently accepted (0 if none yet). */
  get serial(): number {
    return this.highestSerial;
  }

  /** The mark of the document currently accepted, to persist in the durable store. */
  get highWater(): RegistryHighWater {
    return { serial: this.highestSerial, signatureDigest: this.acceptedDigest };
  }

  private refresh(initial: boolean): void {
    let stamp: string;
    try {
      const info = statSync(this.path);
      stamp = `${info.mtimeMs}:${info.size}`;
    } catch (error) {
      if (initial) throw error;
      if (this.current !== null) this.options.onReject?.("registry file is missing or unreadable");
      this.current = null;
      this.stamp = "";
      return;
    }
    if (stamp === this.stamp) return;
    try {
      const verified = verifyRegistryDocument(readFileSync(this.path, "utf8"), this.authority);
      if (verified.serial < this.highestSerial) {
        throw new TypeError("registry serial is older than one already accepted (rollback refused)");
      }
      const digest = sha256Hex(verified.signature);
      if (verified.serial === this.highestSerial && this.acceptedDigest !== "" && digest !== this.acceptedDigest) {
        throw new TypeError("a different registry document reuses an accepted serial");
      }
      const advanced = verified.serial > this.highestSerial;
      this.current = new InMemoryInstallRegistry(verified.records);
      this.highestSerial = verified.serial;
      this.acceptedDigest = digest;
      this.stamp = stamp;
      if (advanced) {
        const mark = { serial: verified.serial, signatureDigest: digest };
        if (this.options.persist !== undefined) this.pendingMark = mark;
        this.options.onAccept?.(mark);
      }
    } catch (error) {
      if (initial) throw error;
      this.current = null;
      this.stamp = stamp;
      this.options.onReject?.(error instanceof Error ? error.message : "registry document refused");
    }
  }

  /** Persists a pending mark; throws if the durable write fails (used at start, where it must succeed). */
  async flushHighWater(): Promise<void> {
    const pending = this.pendingMark;
    if (pending === null || this.options.persist === undefined) return;
    await this.options.persist(pending);
    if (this.pendingMark === pending) this.pendingMark = null;
  }

  async lookup(installId: string): Promise<InstallRecord | undefined> {
    this.refresh(false);
    try {
      await this.flushHighWater();
    } catch {
      this.options.onReject?.("registry high-water mark could not be recorded durably; lookups refused until it is");
      return undefined;
    }
    return this.current?.lookup(installId);
  }
}