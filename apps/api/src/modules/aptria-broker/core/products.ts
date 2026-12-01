import { canonicalJson, isPlainObject, sha256Hex, type JsonValue } from "./canonical.js";
import { BrokerError } from "./errors.js";
import type { ProofProduct } from "./identity.js";

/** The only upstream the broker talks to. Not configurable: there is no proxy and no URL override. */
export const CHAIN_VERIFY_ORIGIN = "https://api.chainverify.org";

export interface ProductRoute {
  readonly product: ProofProduct;
  readonly brokerPath: string;
  readonly upstreamPath: "/api/invoice-proof/scan" | "/api/verify";
}

/** Exactly three typed operations, each pinned to its Chain Verify endpoint. */
export const PRODUCT_ROUTES: readonly ProductRoute[] = [
  { product: "invoice_proof", brokerPath: "/v1/proof/invoice-proof", upstreamPath: "/api/invoice-proof/scan" },
  { product: "verify_api", brokerPath: "/v1/proof/verify", upstreamPath: "/api/verify" },
  { product: "audit_proof", brokerPath: "/v1/proof/audit-proof", upstreamPath: "/api/verify" },
];

export function routeForPath(path: string): ProductRoute | undefined {
  return PRODUCT_ROUTES.find((route) => route.brokerPath === path);
}

export interface PreparedOperation {
  readonly operationId: string;
  /** The minimized body sent upstream; never contains tenant, install or caller-only fields. */
  readonly upstreamBody: JsonValue;
  /** sha256 of the canonical upstream body. */
  readonly payloadHash: string;
  /** Names (never values) of caller fields that were ignored or dropped. */
  readonly ignoredFields: string[];
}

const OPERATION_ID = /^[A-Za-z0-9._:-]{8,128}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX64 = /^[0-9a-f]{64}$/;
const EVENT_TYPE = /^[A-Za-z0-9._:-]{1,128}$/;
/** Field names that look like credentials are never forwarded upstream. */
const CREDENTIAL_NAME = /api[_-]?key|authori[sz]ation|password|passwd|secret|token|private[_-]?key|bearer|credential/i;

function invalid(detail: string): BrokerError {
  return new BrokerError("INVALID_REQUEST", detail);
}

function boundedString(value: unknown, field: string, max: number): string {
  if (typeof value !== "string") throw invalid(`${field} must be a string`);
  const trimmed = value.trim();
  if (trimmed === "" || trimmed.length > max) throw invalid(`${field} must be 1-${max} characters`);
  return trimmed;
}

function money(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || Math.abs(value) > 1e12) {
    throw invalid(`${field} must be a finite number`);
  }
  return value;
}

/** Checks an arbitrary JSON object for size, depth and credential-like keys. */
function checkGenericObject(value: unknown, field: string): JsonValue {
  if (!isPlainObject(value)) throw invalid(`${field} must be an object`);
  let nodes = 0;
  const visit = (node: unknown, depth: number, path: string): JsonValue => {
    nodes += 1;
    if (nodes > 2000) throw invalid(`${field} has too many values`);
    if (depth > 8) throw invalid(`${field} is nested too deeply`);
    if (node === null) return null;
    if (typeof node === "boolean") return node;
    if (typeof node === "number") {
      if (!Number.isFinite(node)) throw invalid(`${path} must be finite`);
      return node;
    }
    if (typeof node === "string") {
      if (node.length > 4096) throw invalid(`${path} is too long`);
      return node;
    }
    if (Array.isArray(node)) return node.map((item, index) => visit(item, depth + 1, `${path}[${index}]`));
    if (isPlainObject(node)) {
      const out: { [key: string]: JsonValue } = {};
      for (const [key, child] of Object.entries(node)) {
        if (key.length > 128) throw invalid(`${path} has an over-long key`);
        if (CREDENTIAL_NAME.test(key)) throw invalid(`${path} carries a credential-like field; refused`);
        out[key] = visit(child, depth + 1, `${path}.${key}`);
      }
      return out;
    }
    throw invalid(`${path} is not JSON`);
  };
  return visit(value, 0, field);
}

function prepareInvoice(payload: Record<string, unknown>, ignored: string[]): JsonValue {
  for (const key of Object.keys(payload)) if (key !== "invoices") ignored.push(`payload.${key}`);
  const invoices = payload.invoices;
  if (!Array.isArray(invoices) || invoices.length < 1 || invoices.length > 50) {
    throw invalid("payload.invoices must hold 1-50 invoices");
  }
  const allowed = new Set(["vendor", "invoiceNo", "amount", "po", "lineItemsTotal", "bankRoutingLast4"]);
  return invoices.map((raw: unknown, index: number): JsonValue => {
    const at = `payload.invoices[${index}]`;
    if (!isPlainObject(raw)) throw invalid(`${at} must be an object`);
    for (const key of Object.keys(raw)) if (!allowed.has(key)) ignored.push(`${at}.${key}`);
    const out: { [key: string]: JsonValue } = {
      vendor: boundedString(raw.vendor, `${at}.vendor`, 200),
      invoiceNo: boundedString(raw.invoiceNo, `${at}.invoiceNo`, 100),
      amount: money(raw.amount, `${at}.amount`),
    };
    if (raw.po !== undefined) out.po = boundedString(raw.po, `${at}.po`, 100);
    if (raw.lineItemsTotal !== undefined) out.lineItemsTotal = money(raw.lineItemsTotal, `${at}.lineItemsTotal`);
    if (raw.bankRoutingLast4 !== undefined) {
      // Money-boundary rule kept from proof-client: only masked last-4 routing digits ever leave.
      if (typeof raw.bankRoutingLast4 !== "string" || !/^\d{4}$/.test(raw.bankRoutingLast4)) {
        throw invalid(`${at}.bankRoutingLast4 must be exactly 4 digits`);
      }
      out.bankRouting = raw.bankRoutingLast4;
    }
    return out;
  });
}

function prepareAudit(payload: Record<string, unknown>, operationId: string, ignored: string[]): JsonValue {
  for (const key of Object.keys(payload)) if (key !== "output") ignored.push(`payload.${key}`);
  const output = payload.output;
  if (!isPlainObject(output)) throw invalid("payload.output must be an object");
  const allowed = new Set(["proof_event_id", "subject_key", "event_type", "payload", "payload_hash"]);
  for (const key of Object.keys(output)) if (!allowed.has(key)) ignored.push(`payload.output.${key}`);
  const proofEventId = output.proof_event_id;
  if (typeof proofEventId !== "string" || !UUID.test(proofEventId)) throw invalid("payload.output.proof_event_id must be a UUID");
  // The Books outbox idempotency key is preserved: the operation id IS the proof event id.
  if (operationId !== proofEventId) throw invalid("operationId must equal payload.output.proof_event_id");
  const eventType = output.event_type;
  if (typeof eventType !== "string" || !EVENT_TYPE.test(eventType)) throw invalid("payload.output.event_type is invalid");
  const payloadHash = output.payload_hash;
  if (typeof payloadHash !== "string" || !HEX64.test(payloadHash)) throw invalid("payload.output.payload_hash must be 64 hex characters");
  return {
    source_type: "audit_proof",
    task: "audit_proof",
    output: {
      proof_event_id: proofEventId,
      subject_key: boundedString(output.subject_key, "payload.output.subject_key", 256),
      event_type: eventType,
      payload: checkGenericObject(output.payload, "payload.output.payload"),
      payload_hash: payloadHash,
    },
  };
}

/** Validates a broker request body for one product into the minimized upstream body. */
export function prepareOperation(product: ProofProduct, rawBody: Buffer): PreparedOperation {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody.toString("utf8"));
  } catch {
    throw invalid("body is not JSON");
  }
  if (!isPlainObject(parsed)) throw invalid("body must be a JSON object");
  const ignored: string[] = [];
  // Tenant and install come from the verified identity only. Any other top-level field (including a
  // body `tenantId`) is ignored: not used, not forwarded.
  for (const key of Object.keys(parsed)) if (key !== "operationId" && key !== "payload") ignored.push(key);
  const operationId = parsed.operationId;
  if (typeof operationId !== "string" || !OPERATION_ID.test(operationId)) {
    throw invalid("operationId must be 8-128 characters of [A-Za-z0-9._:-]");
  }
  const payload = parsed.payload;
  if (!isPlainObject(payload)) throw invalid("payload must be an object");

  let upstreamBody: JsonValue;
  if (product === "invoice_proof") {
    upstreamBody = { invoices: prepareInvoice(payload, ignored) };
  } else if (product === "verify_api") {
    for (const key of Object.keys(payload)) if (key !== "output") ignored.push(`payload.${key}`);
    // Plain Verify API: no `task` field (docs/CHAIN-VERIFY-CUTOVER.md endpoint table).
    upstreamBody = { source_type: "workflow_event", output: checkGenericObject(payload.output, "payload.output") };
  } else {
    upstreamBody = prepareAudit(payload, operationId, ignored);
  }
  return { operationId, upstreamBody, payloadHash: sha256Hex(canonicalJson(upstreamBody)), ignoredFields: ignored };
}

/** A sanitized vendor label: short, plain characters only; anything else is replaced. */
function label(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") return "[unrecognized]";
  return /^[A-Za-z0-9 _.-]{0,64}$/.test(value) ? value : "[unrecognized]";
}

function optionalString(record: Record<string, unknown>, key: string): string | undefined {
  const value = record[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") throw new BrokerError("UPSTREAM_INVALID_RESPONSE", `${key} has the wrong type`);
  return value;
}

function requiredId(record: Record<string, unknown>, key: string): string {
  const value = record[key];
  if (typeof value !== "string" || value.trim() === "" || value.length > 256 || !/^[\x21-\x7e]+$/.test(value)) {
    throw new BrokerError("UPSTREAM_INVALID_RESPONSE", `${key} is missing or malformed`);
  }
  return value;
}

/** Explicit-affirmative vocabulary, identical to packages/proof-client (anything else HOLDs). */
const AFFIRMATIVE_STATUSES = new Set(["verified", "confirmed", "passed", "pass", "approved"]);
const AFFIRMATIVE_ACTIONS = new Set(["none", "no_action", "approve", "approved", "accept", "proceed"]);

export interface VendorVerdict {
  readonly pass: boolean;
  readonly proof: { proofId: string; chainHash: string; verificationId?: string };
  readonly assessment: { [key: string]: JsonValue };
}

/** Interprets a 2xx vendor JSON body. Throws UPSTREAM_INVALID_RESPONSE on any shape problem. */
export function interpretVendorBody(product: ProofProduct, body: unknown): VendorVerdict {
  if (!isPlainObject(body)) throw new BrokerError("UPSTREAM_INVALID_RESPONSE", "vendor body is not an object");
  if (product === "invoice_proof") {
    const scanId = requiredId(body, "scanId");
    const riskLevel = optionalString(body, "riskLevel");
    const findings = body.findings;
    const flags: string[] = [];
    if (findings !== undefined) {
      if (!Array.isArray(findings)) throw new BrokerError("UPSTREAM_INVALID_RESPONSE", "findings has the wrong type");
      for (const finding of findings) {
        if (!isPlainObject(finding) || typeof finding.pattern !== "string") {
          throw new BrokerError("UPSTREAM_INVALID_RESPONSE", "finding has the wrong shape");
        }
        flags.push(label(finding.pattern) ?? "[unrecognized]");
      }
    }
    const proofId = optionalString(body, "proofId");
    const chainHash = optionalString(body, "chainHash");
    const assessment: { [key: string]: JsonValue } = { flags };
    const risk = label(riskLevel);
    if (risk !== undefined) assessment.riskLevel = risk;
    return {
      // Only an explicit LOW risk is a pass (docs/INVOICEPROOF_ROUTING_SPEC.md RISK_TO_VERDICT).
      pass: (riskLevel ?? "").trim().toUpperCase() === "LOW",
      proof: {
        proofId: proofId !== undefined && proofId.trim() !== "" ? requiredId(body, "proofId") : scanId,
        chainHash: chainHash !== undefined && chainHash.trim() !== "" ? requiredId(body, "chainHash") : scanId,
      },
      assessment,
    };
  }
  const proofId = requiredId(body, "proof_id");
  const chainHash = requiredId(body, "chain_hash");
  const status = optionalString(body, "status");
  const verificationStatus = optionalString(body, "verification_status");
  const recommendedAction = optionalString(body, "recommended_action");
  const verificationId = optionalString(body, "verification_id");
  const confidence = body.confidence;
  if (confidence !== undefined && confidence !== null && typeof confidence !== "number") {
    throw new BrokerError("UPSTREAM_INVALID_RESPONSE", "confidence has the wrong type");
  }
  const norm = (value: string) => value.trim().toLowerCase();
  let pass = status !== undefined || verificationStatus !== undefined;
  for (const value of [status, verificationStatus]) if (value !== undefined && !AFFIRMATIVE_STATUSES.has(norm(value))) pass = false;
  if (recommendedAction !== undefined && !AFFIRMATIVE_ACTIONS.has(norm(recommendedAction))) pass = false;
  if (typeof confidence === "number" && !(Number.isFinite(confidence) && confidence > 0)) pass = false;
  const assessment: { [key: string]: JsonValue } = {};
  const entries: Array<[string, string | undefined]> = [
    ["status", label(status)],
    ["verificationStatus", label(verificationStatus)],
    ["recommendedAction", label(recommendedAction)],
  ];
  for (const [key, value] of entries) if (value !== undefined) assessment[key] = value;
  if (typeof confidence === "number" && Number.isFinite(confidence)) assessment.confidence = confidence;
  const proof: VendorVerdict["proof"] = { proofId, chainHash };
  if (verificationId !== undefined && verificationId.trim() !== "") proof.verificationId = requiredId(body, "verification_id");
  return { pass, proof, assessment };
}
