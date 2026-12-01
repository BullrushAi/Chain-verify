import { createHash } from "node:crypto";

/** A JSON value as parsed by JSON.parse. */
export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };

/**
 * Member names that can reach or replace an object's prototype in JavaScript. A document that carries
 * one of them anywhere is refused rather than interpreted (H-M1): an own `"__proto__"` member copied
 * with `out[key] = value` silently becomes the prototype instead of a member, so it disappears from
 * canonical bytes while still being readable through property lookups.
 */
export const FORBIDDEN_MEMBER_NAMES: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"]);

function assertMemberName(key: string): void {
  if (FORBIDDEN_MEMBER_NAMES.has(key)) throw new TypeError(`JSON member name ${JSON.stringify(key)} is not allowed`);
}

/**
 * Canonical JSON: object keys sorted by code unit, no whitespace. Two payloads that differ only in
 * key order hash the same; any value change hashes differently. A forbidden member name is refused.
 */
export function canonicalJson(value: JsonValue): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("non-finite number in canonical JSON");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  const keys = Object.keys(value).sort();
  for (const key of keys) assertMemberName(key);
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key] as JsonValue)}`).join(",")}}`;
}

export function sha256Hex(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Checks that a parsed value is plain JSON (as produced by JSON.parse) and returns a copy built from
 * own members only, on null-prototype objects. A forbidden member name anywhere in the tree is
 * refused, so nothing can be hidden in (or read through) a prototype.
 */
export function toJsonValue(value: unknown, depth = 0): JsonValue {
  if (depth > 32) throw new TypeError("JSON value is nested too deeply");
  if (value === null) return null;
  if (typeof value === "boolean" || typeof value === "string") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("non-finite number in JSON value");
    return value;
  }
  if (Array.isArray(value)) return value.map((item) => toJsonValue(item, depth + 1));
  if (isPlainObject(value)) {
    const out = Object.create(null) as { [key: string]: JsonValue };
    for (const key of Object.keys(value)) {
      assertMemberName(key);
      Object.defineProperty(out, key, { value: toJsonValue(value[key], depth + 1), enumerable: true, writable: false, configurable: false });
    }
    return out;
  }
  throw new TypeError("value is not JSON");
}

/**
 * Strict parse of JSON text: JSON.parse, then the null-prototype copy above (forbidden names refused
 * at every depth). Duplicate member names are not detectable after JSON.parse; callers that need the
 * parse to be exactly the text (the signed registry) also require the canonical form to equal the text.
 */
export function parseJsonStrict(text: string): JsonValue {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new TypeError("not valid JSON");
  }
  return toJsonValue(parsed);
}

/** Own-member read: never consults a prototype. */
export function ownMember(object: Record<string, unknown>, key: string): unknown {
  return Object.hasOwn(object, key) ? object[key] : undefined;
}
