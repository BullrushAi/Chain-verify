# Signed client-IP relay (web → API)

The web proxy (Vercel) tells the API who the visitor is with three headers, which
the API trusts only when the HMAC checks out:

| Header | Value |
| --- | --- |
| `x-invoiceproof-client-ip` | visitor IP |
| `x-invoiceproof-client-ip-ts` | unix seconds; accepted within ±60 s |
| `x-invoiceproof-client-ip-sig` | hex HMAC-SHA256(key, `ip\|ts\|METHOD\|path`); path has no query string |

Code: `apps/api/src/common/client-ip.ts` and `apps/web/src/lib/invoice-proof/proxy.ts`.

## Keys

| Env var | Where | Meaning |
| --- | --- | --- |
| `INVOICEPROOF_EDGE_HMAC_SECRET` | API (Render) **and** web (Vercel) | Primary key. Under 32 characters counts as unset on both sides: the web sends no relay and the API accepts none. |
| `INVOICEPROOF_EDGE_HMAC_SECRET_PREVIOUS` | API only, during a rotation | The API also accepts signatures made with this key. Ignored if it's under 32 characters or the primary is unusable. The web never reads it. |

If the relay is missing or invalid, the API falls back to its own `req.ip`
(`TRUST_PROXY_HOPS`). That's safe, but every web visitor then shares the web
egress IP bucket.

## Rotation (no gap)

Both sides read keys on every request. Changing an env var only needs a
restart or redeploy, not a code change.

1. **API:** set `INVOICEPROOF_EDGE_HMAC_SECRET_PREVIOUS` to the **current** key.
2. **API:** set `INVOICEPROOF_EDGE_HMAC_SECRET` to the **new** key (at least 32
   characters), then let Render restart. The API now accepts old and new keys, and
   the web keeps signing with the old one.
3. **Web:** set `INVOICEPROOF_EDGE_HMAC_SECRET` on Vercel to the **new** key and
   redeploy. The web now signs with the new key.
4. Check that the API logs show no `client-ip relay rejected: bad-signature`
   lines (see below). Then **API:** remove
   `INVOICEPROOF_EDGE_HMAC_SECRET_PREVIOUS` and restart. The old key is dead.

Never put the key in logs, tickets or chat. Generate it with, for example,
`openssl rand -hex 32` straight into the platform's secret field.

## Reject signal

When relay headers are present but refused, the API counts the reason and logs a
warning from the `ClientIpRelay` logger: `client-ip relay rejected: <reason>`. It
logs at most once per reason per 60 s. The line never contains the key, the
signature, the timestamp or the IP.

| Reason | Meaning |
| --- | --- |
| `unsigned` | some relay headers sent, but not all three |
| `duplicate-header` | a relay header repeated or comma-joined |
| `bad-ip` | the IP header isn't an IP |
| `key-unset-or-short` | the API has no usable primary key |
| `stale` | the timestamp is malformed or outside ±60 s |
| `bad-signature` | malformed signature, or no accepted key matches (for example, the keys differ between Render and Vercel) |

Counters are available in-process through `getRelayRejectCounts()`. Requests with
no relay headers at all, such as direct API callers, are not rejections and aren't
logged.

## Web visitor source

On Vercel (`VERCEL=1`), the web uses the rightmost valid IP in
`x-vercel-forwarded-for`. Vercel's edge sets it, and it survives an extra proxy in
front of Vercel. Off Vercel the header is ignored, because nothing overwrites it
there and a client could forge it. The fallback is the right side of
`X-Forwarded-For` per `TRUST_PROXY_HOPS` (default 1).
