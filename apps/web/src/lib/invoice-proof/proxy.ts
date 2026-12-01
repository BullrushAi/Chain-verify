import { createHmac } from 'node:crypto';

import { type NextRequest, NextResponse } from 'next/server';

import { resolveProofApiBase } from '@/lib/proof-api';

import { clientKey } from './rate-limit';

export const UPGRADE_HREF = '/invoice-proof#plans';

/** Header carrying a Chain Verify API key (the API also accepts Authorization: Bearer). */
const API_KEY_HEADER = 'x-chain-verify-api-key';

export function upstreamUrl(path: string, request: NextRequest): string {
  const email = request.nextUrl.searchParams.get('email');
  const query = email ? `?email=${encodeURIComponent(email)}` : '';
  return `${resolveProofApiBase()}/api/invoice-proof${path}${query}`;
}

/**
 * Signed visitor-IP relay to the API (A-M2 option (a); RULINGS X2-X4; Kraken AM2-M1).
 * The web calls the API server-to-server, so the API's req.ip is this server's egress
 * address. The visitor address travels in X-InvoiceProof-Client-IP with a timestamp
 * and an HMAC-SHA256 signature over `ip|ts|METHOD|path`; the key never leaves this
 * server. Names must match apps/api/src/common/client-ip.ts.
 */
export const CLIENT_IP_HEADER = 'X-InvoiceProof-Client-IP';
export const CLIENT_IP_TS_HEADER = 'X-InvoiceProof-Client-IP-Ts';
export const CLIENT_IP_SIG_HEADER = 'X-InvoiceProof-Client-IP-Sig';
/** Env var NAME of the HMAC key (same name on the API). The value is never logged. */
export const EDGE_HMAC_SECRET_ENV = 'INVOICEPROOF_EDGE_HMAC_SECRET';
/**
 * Same rule as the API (MIN_EDGE_HMAC_SECRET_LENGTH): a shorter key is treated as
 * unset, so the web never sends a relay the API would refuse (Kraken AM2r2-L2).
 * Rotation: the web signs with this primary key only; the API alone reads
 * INVOICEPROOF_EDGE_HMAC_SECRET_PREVIOUS during the switch-over (AM2r2-L5).
 */
export const MIN_EDGE_HMAC_SECRET_LENGTH = 32;
let warnedShortKey = false;

/** Same canonical string the API verifies. `path` excludes the query string. */
export function signClientIp(key: string, ip: string, ts: string, method: string, path: string): string {
  return createHmac('sha256', key).update(`${ip}|${ts}|${method.toUpperCase()}|${path}`, 'utf8').digest('hex');
}

/**
 * Headers for the upstream API call. The object is built from scratch, so nothing
 * the browser sent is copied through: inbound X-InvoiceProof-Client-IP(-Ts/-Sig),
 * X-Forwarded-For and X-Real-IP are all dropped. The proxy no longer forwards
 * X-Forwarded-For / X-Real-IP at all (the API ignores caller XFF anyway). When the
 * key is configured, the signed relay is always set here from the visitor IP this
 * server's host vouches for (clientKey: right side of XFF per TRUST_PROXY_HOPS).
 */
export function forwardHeaders(
  request: NextRequest,
  upstream: string,
  method = 'POST',
  nowMs: number = Date.now(),
): Record<string, string> {
  const headers: Record<string, string> = {};
  // Read per request so the key rotates with an env change, no code change.
  const configured = process.env[EDGE_HMAC_SECRET_ENV];
  const key = configured && configured.length >= MIN_EDGE_HMAC_SECRET_LENGTH ? configured : undefined;
  if (configured && !key && !warnedShortKey) {
    warnedShortKey = true;
    // Value-free: names the variable and the rule, never the key or its length.
    console.warn(`${EDGE_HMAC_SECRET_ENV} is shorter than ${MIN_EDGE_HMAC_SECRET_LENGTH} characters; treating it as unset (no client-IP relay).`);
  }
  if (key) {
    const ip = clientKey(request);
    const ts = String(Math.floor(nowMs / 1000));
    const path = new URL(upstream).pathname;
    headers[CLIENT_IP_HEADER] = ip;
    headers[CLIENT_IP_TS_HEADER] = ts;
    headers[CLIENT_IP_SIG_HEADER] = signClientIp(key, ip, ts, method, path);
  }
  const auth = request.headers.get('authorization');
  if (auth) headers.Authorization = auth;
  const apiKey = request.headers.get(API_KEY_HEADER);
  if (apiKey) headers[API_KEY_HEADER] = apiKey;
  return headers;
}

function asObject(payload: unknown): Record<string, unknown> {
  return payload && typeof payload === 'object' && !Array.isArray(payload)
    ? (payload as Record<string, unknown>)
    : {};
}

/**
 * Relays an upstream API response. 402/403 (quota or free-scan gate) always point the
 * browser at the plans section instead of whatever URL the API reported.
 */
export async function relayUpstream(
  upstream: Response,
  extra: Record<string, unknown> = {},
): Promise<NextResponse> {
  const parsed: unknown = await upstream.json().catch(() => ({ error: 'Invalid upstream response' }));
  const body: unknown = Array.isArray(parsed) ? parsed : { ...asObject(parsed), ...extra };
  const headers: Record<string, string> = { 'Cache-Control': 'no-store' };

  if (!Array.isArray(body) && (upstream.status === 402 || upstream.status === 403)) {
    Object.assign(body as Record<string, unknown>, { upgradeUrl: UPGRADE_HREF });
    headers['X-InvoiceProof-Upgrade'] = UPGRADE_HREF;
  }
  return NextResponse.json(body, { status: upstream.status, headers });
}

export async function proxyToApi(
  url: string,
  init: RequestInit,
  extra?: Record<string, unknown>,
): Promise<NextResponse> {
  try {
    const upstream = await fetch(url, { ...init, cache: 'no-store' });
    return await relayUpstream(upstream, extra);
  } catch {
    return NextResponse.json(
      { error: 'InvoiceProof service is temporarily unreachable. Try again shortly.' },
      { status: 502, headers: { 'Cache-Control': 'no-store' } },
    );
  }
}
