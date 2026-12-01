import { createPublicKey, generateKeyPairSync, randomBytes, sign, verify, type KeyObject } from "node:crypto";
import type { IncomingHttpHeaders } from "node:http";
import { isPlainObject, ownMember, sha256Hex } from "./canonical.js";
import { BrokerError } from "./errors.js";
import type { NonceStore } from "./stores.js";

export const PROOF_PRODUCTS = ["invoice_proof", "verify_api", "audit_proof"] as const;
export type ProofProduct = (typeof PROOF_PRODUCTS)[number];

export type InstallStatus = "active" | "revoked";

/** One enrolled install. Holds a PUBLIC key only; the registry never contains secrets. */
export interface InstallRecord {
  readonly installId: string;
  readonly tenantId: string;
  readonly publicKey: KeyObject;
  readonly status: InstallStatus;
  /** Registration expiry, epoch ms. */
  readonly notAfter: number;
  readonly consent: Readonly<Record<ProofProduct, boolean>>;
}

export interface InstallRegistry {
  /** May be asynchronous: the signed file registry first makes a newly accepted high-water mark durable (H-L2). */
  lookup(installId: string): InstallRecord | undefined | Promise<InstallRecord | undefined>;
}

export const ID_SHAPE = /^[A-Za-z0-9_-]{8,64}$/;

/** Parses a public key and requires Ed25519. A private key, or any other key type, is refused. */
export function parseInstallPublicKey(pem: string): KeyObject {
  if (/PRIVATE KEY/.test(pem)) {
    throw new TypeError("registry entries must hold a public key, never a private key");
  }
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== "ed25519") throw new TypeError("install keys must be Ed25519");
  return key;
}

const ENTRY_FIELDS = ["installId", "tenantId", "publicKey", "status", "notAfter", "consent"] as const;

/**
 * Validates the `installs` array of an enrollment registry into install records. The array is only
 * trusted after its enclosing document's enrollment-authority signature has been verified over the
 * exact payload bytes (registry.ts `verifyRegistryDocument`). Every field is read as an own member
 * (never through a prototype); an entry must carry exactly the six fields, and `consent` exactly the
 * three products, each an explicit boolean (H-M1).
 */
export function parseInstallEntries(installs: readonly unknown[]): InstallRecord[] {
  const seen = new Set<string>();
  return installs.map((entry: unknown, index: number): InstallRecord => {
    if (!isPlainObject(entry)) throw new TypeError(`installs[${index}] is not an object`);
    for (const member of Object.keys(entry)) {
      if (!(ENTRY_FIELDS as readonly string[]).includes(member)) throw new TypeError(`installs[${index}] has an unexpected field ${JSON.stringify(member)}`);
    }
    const installId = ownMember(entry, "installId");
    const tenantId = ownMember(entry, "tenantId");
    const publicKey = ownMember(entry, "publicKey");
    const status = ownMember(entry, "status");
    const notAfter = ownMember(entry, "notAfter");
    const consent = ownMember(entry, "consent");
    if (typeof installId !== "string" || !ID_SHAPE.test(installId)) throw new TypeError(`installs[${index}].installId is invalid`);
    if (seen.has(installId)) throw new TypeError(`installs[${index}].installId is duplicated`);
    seen.add(installId);
    if (typeof tenantId !== "string" || !ID_SHAPE.test(tenantId)) throw new TypeError(`installs[${index}].tenantId is invalid`);
    if (typeof publicKey !== "string") throw new TypeError(`installs[${index}].publicKey is required`);
    if (status !== "active" && status !== "revoked") throw new TypeError(`installs[${index}].status is invalid`);
    const expiry = typeof notAfter === "string" ? Date.parse(notAfter) : Number.NaN;
    if (!Number.isFinite(expiry)) throw new TypeError(`installs[${index}].notAfter must be an ISO date`);
    if (!isPlainObject(consent)) throw new TypeError(`installs[${index}].consent is required`);
    for (const member of Object.keys(consent)) {
      if (!(PROOF_PRODUCTS as readonly string[]).includes(member)) throw new TypeError(`installs[${index}].consent has an unexpected product ${JSON.stringify(member)}`);
    }
    const consentRecord = Object.create(null) as Record<ProofProduct, boolean>;
    for (const product of PROOF_PRODUCTS) {
      const granted = ownMember(consent, product);
      if (typeof granted !== "boolean") throw new TypeError(`installs[${index}].consent.${product} must be an explicit boolean`);
      consentRecord[product] = granted;
    }
    return {
      installId,
      tenantId,
      publicKey: parseInstallPublicKey(publicKey),
      status,
      notAfter: expiry,
      consent: Object.freeze(consentRecord),
    };
  });
}

/** Registry held in memory (the parsed form of the signed file registry, and tests). */
export class InMemoryInstallRegistry implements InstallRegistry {
  private readonly records = new Map<string, InstallRecord>();

  constructor(records: readonly InstallRecord[] = []) {
    for (const record of records) this.records.set(record.installId, record);
  }

  lookup(installId: string): InstallRecord | undefined {
    return this.records.get(installId);
  }

  upsert(record: InstallRecord): void {
    this.records.set(record.installId, record);
  }

  /** Central revocation of one install. Other installs are unaffected. */
  revoke(installId: string): void {
    const record = this.records.get(installId);
    if (record !== undefined) this.records.set(installId, { ...record, status: "revoked" });
  }
}

export const SIGNATURE_SCHEME = "APTRIA-PROOF-BROKER-V1";

export const AUTH_HEADERS = {
  installId: "x-aptria-install-id",
  timestamp: "x-aptria-timestamp",
  nonce: "x-aptria-nonce",
  signature: "x-aptria-signature",
  tenantId: "x-aptria-tenant-id",
} as const;

/** The exact bytes an install signs: scheme, method, path, install, timestamp, nonce, body hash. */
export function requestSigningMessage(
  method: string,
  path: string,
  installId: string,
  timestamp: string,
  nonce: string,
  rawBody: Buffer,
): Buffer {
  return Buffer.from([SIGNATURE_SCHEME, method.toUpperCase(), path, installId, timestamp, nonce, sha256Hex(rawBody)].join("\n"), "utf8");
}

export interface SignRequestInput {
  privateKey: KeyObject;
  installId: string;
  method: string;
  path: string;
  body: Buffer;
  timestamp?: number;
  nonce?: string;
}

/** Client-side signer (used by tests now and by the Hub install client in P19). */
export function signBrokerRequest(input: SignRequestInput): Record<string, string> {
  const timestamp = String(input.timestamp ?? Date.now());
  const nonce = input.nonce ?? randomBytes(18).toString("base64url");
  const message = requestSigningMessage(input.method, input.path, input.installId, timestamp, nonce, input.body);
  return {
    [AUTH_HEADERS.installId]: input.installId,
    [AUTH_HEADERS.timestamp]: timestamp,
    [AUTH_HEADERS.nonce]: nonce,
    [AUTH_HEADERS.signature]: sign(null, message, input.privateKey).toString("base64url"),
  };
}

function header(headers: IncomingHttpHeaders, name: string): string | undefined {
  const value = headers[name];
  return typeof value === "string" ? value : undefined;
}

export interface AuthenticateInput {
  headers: IncomingHttpHeaders;
  method: string;
  path: string;
  rawBody: Buffer;
  registry: InstallRegistry;
  nonces: NonceStore;
  nonceTtlMs: number;
  now: number;
  clockSkewMs: number;
}

const TIMESTAMP_SHAPE = /^\d{13}$/;
const NONCE_SHAPE = /^[A-Za-z0-9_-]{16,128}$/;
const SIGNATURE_SHAPE = /^[A-Za-z0-9_-]{86}$/;

/**
 * A key no install holds. An unknown install id is checked against it, so an unknown id costs the
 * same signature verification as a known one and fails the same way (F05-5: no install-id enumeration).
 */
const DECOY_PUBLIC_KEY: KeyObject = generateKeyPairSync("ed25519").publicKey;

/**
 * Verifies the install's signature and returns its registry record. The tenant comes from that
 * record only. Order: shape, signature (unknown install and bad signature are indistinguishable),
 * freshness, registration status, tenant header, nonce (durable store).
 */
export async function authenticate(input: AuthenticateInput): Promise<InstallRecord> {
  const installId = header(input.headers, AUTH_HEADERS.installId);
  const timestamp = header(input.headers, AUTH_HEADERS.timestamp);
  const nonce = header(input.headers, AUTH_HEADERS.nonce);
  const signature = header(input.headers, AUTH_HEADERS.signature);
  if (
    installId === undefined || !ID_SHAPE.test(installId) ||
    timestamp === undefined || !TIMESTAMP_SHAPE.test(timestamp) ||
    nonce === undefined || !NONCE_SHAPE.test(nonce) ||
    signature === undefined || !SIGNATURE_SHAPE.test(signature)
  ) {
    throw new BrokerError("UNAUTHENTICATED", "missing or malformed install signature headers");
  }
  const record = await input.registry.lookup(installId);
  const message = requestSigningMessage(input.method, input.path, installId, timestamp, nonce, input.rawBody);
  const signatureBytes = Buffer.from(signature, "base64url");
  const verified = signatureBytes.length === 64 && verify(null, message, record?.publicKey ?? DECOY_PUBLIC_KEY, signatureBytes);
  if (record === undefined || !verified) {
    throw new BrokerError("UNAUTHENTICATED", "install signature does not verify");
  }
  if (Math.abs(input.now - Number(timestamp)) > input.clockSkewMs) {
    throw new BrokerError("REQUEST_EXPIRED", "signed timestamp outside the allowed window");
  }
  if (record.status !== "active") throw new BrokerError("INSTALL_REVOKED", "install identity revoked");
  if (input.now >= record.notAfter) throw new BrokerError("CREDENTIAL_EXPIRED", "install registration expired");
  const claimedTenant = header(input.headers, AUTH_HEADERS.tenantId);
  if (claimedTenant !== undefined && claimedTenant !== record.tenantId) {
    throw new BrokerError("TENANT_MISMATCH", "tenant header does not match the install's tenant");
  }
  if (!(await input.nonces.claim(installId, nonce, input.now, input.nonceTtlMs))) {
    throw new BrokerError("REQUEST_REPLAYED", "nonce already used");
  }
  return record;
}