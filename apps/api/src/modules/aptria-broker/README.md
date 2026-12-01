# In-host Aptria proof broker (P05f(a))

Keyless proof broker for Aptria desktop installs, running **inside** `chain-verify-api` (design:
`P05f-DEPLOY.md`; conditions: Kraken `CYCLE-01-AUDIT-P05f.md` C1-C21). An install signs each
request with its own Ed25519 key; the broker verifies it against an offline-signed registry and
runs the existing verification **in-process** (no HTTPS hop, no `CHAIN_VERIFY_API_KEY`).

## Routes (C7)

Only these, under the global `/api` prefix. No read, list, proof-lookup or usage route.

| Method | Path | Product |
| --- | --- | --- |
| POST | `/api/aptria/v1/proof/invoice-proof` | `invoice_proof` (InvoiceProofService.scan) |
| POST | `/api/aptria/v1/proof/verify` | `verify_api` (VerifyRunnerService.runVerification) |
| POST | `/api/aptria/v1/proof/audit-proof` | `audit_proof` (VerifyRunnerService.runVerification) |
| GET | `/api/aptria/v1/health` | 200 when enabled and the registry lists an install, else 503 |

Refused before authentication: `Authorization`, `x-chain-verify-api-key` or `Cookie` (400
`CREDENTIAL_HEADER_REFUSED`), any `Origin` header including CORS preflights (403 `ORIGIN_REFUSED`,
answered by the body gate before the host's CORS middleware), bodies over 64 KiB (413, counted
while reading, before any JSON parse).

## Request signature (C9, C10)

Headers `x-aptria-install-id`, `x-aptria-timestamp` (ms), `x-aptria-nonce`, `x-aptria-signature`
(optional `x-aptria-tenant-id`). Message, exactly as the standalone broker (`core/identity.ts`):

    APTRIA-PROOF-BROKER-V1\nPOST\n<full path incl. /api/aptria/v1/...>\n<install>\n<ts>\n<nonce>\n<sha256(raw body)>

Clock skew 60 s. The nonce is claimed in Postgres (`aptria_broker_nonce`) before anything runs, so
a replay fails after a restart and across instances.

## Clients (C18, P19)

The broker accepts requests with no `User-Agent` and no `Accept-Encoding` and never relies on
either. The P19 Hub/Books client should send `User-Agent: Aptria-Hub/<version>` (or
`Aptria-Books/<version>`) for operator log readability only; it is not an access control.

## Configuration (C3, C11, C12, C13, C17)

`APTRIA_BROKER_ENABLED` must be exactly `true`; anything else mounts no route (404). With the flag
on, every fault below puts the broker in disabled-mode (all broker routes 503 `BROKER_DISABLED`,
one log line `aptria.broker.disabled reason=<CODE>`); the host boots and `/api/usage`,
`/api/verify` are unaffected.

| Variable | Meaning |
| --- | --- |
| `APTRIA_BROKER_ENROLLMENT_PUBLIC_KEY` | current enrollment-authority Ed25519 public key (PEM). Private key offline; custodian Ben. |
| `APTRIA_BROKER_ENROLLMENT_NEXT_PUBLIC_KEY` | optional next key, for rotation |
| `APTRIA_BROKER_REGISTRY_FILE` | v4 signed registry (`APTRIA-CHAIN-VERIFY-BROKER-REGISTRY-V4`); each entry pins `apiIdentityId` and `organizationId`; v2/v3 refused; serial high-water mark kept in `aptria_broker_registry_state` (rollback refused) |
| `APTRIA_BROKER_PREAUTH_PER_MINUTE` ... `_MAX_CONCURRENT` | limits; defaults 60 pre-auth/address, 60 pre-auth/install, 20/install/min, 40/tenant/min, 120 global/min, 1000/tenant/day, 5000 global/day, 8 concurrent |

Host setting `TRUST_PROXY_HOPS` is the host's Express hop count only; the broker no longer
mounts or refuses to mount based on it (the host keeps its own fallback). The broker keys
limits and the InvoiceProof `ipHash` on `directClientIp` (edge `True-Client-IP`, else the TCP
socket peer; never X-Forwarded-For and never Express `req.ip`), through the host's
`normalizeIp`/`ipLimitKey` (`common/client-ip.ts`). The web HMAC relay must never apply to
broker routes. The broker is
mounted on the host's own app: `createConfiguredApp` (`app-factory.ts`) installs its body gate, so
it inherits the host CORS delegate and `trust proxy`; the module never creates an app or calls
`enableCors`. `NODE_TLS_REJECT_UNAUTHORIZED=0` is disabled-mode. Trust-store checklist for the
`chain-verify-api` environment (not enforced by code, the broker makes no outbound TLS call
in-host): `NODE_USE_SYSTEM_CA`, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, and
`NODE_OPTIONS` containing `--use-system-ca` or `--use-openssl-ca` should all be unset.

The host `ThrottlerGuard` stays on; broker routes use 30/min per address. Entitlement comes from
`PROOF_BILLING` (402 `ENTITLEMENT_REQUIRED`); daily caps answer 429 `DAILY_QUOTA_EXHAUSTED`.

## Identity binding (C5, C6, A-H1, A-H2)

A request runs as the registry-pinned `apiIdentityId` only when (a) that `api_identities` row is
active and its organization equals the pinned `organizationId`, and (b) the identity is on the
operator allow-list `aptria_broker_identity_binding` with the same organization. Otherwise 403
`IDENTITY_NOT_BOUND`. The user passed to verification is `{ id, organizationId }` from that row, so
the host's `resolveOrgForUser` never falls back to `user.id`. The allow-list is written only by the
offline operator tool:

    node dist/aptria-broker-operator.js create-identity --org <org> --tenant <tenant> --operator <h> --reason <t>
    node dist/aptria-broker-operator.js bind|unbind|list-held|clear-hold ...
    node dist/aptria-broker-registry.js sign|verify ...

`create-identity` creates a keyless identity (label `aptria-broker:<tenant>`, no key prefix,
`apiKeyHash` = sha256 of 32 random bytes that are discarded, so no API key can ever match it) and
binds it in one transaction with an audit row; it prints ids only. `bind` refuses any identity not
made that way.

## Payload (C8)

Refused with 400 `PAYLOAD_NOT_ALLOWED`, anywhere in the request: `source_type`, `task`,
`evidence`, `rules`, `software_delivery` (as a key or a value), repo/git/branch/sha/deploy fields,
any URL/URI/link/website field, `useSessionHistory`. The vendored `products.ts` then builds the
minimized body. InvoiceProof is never given a client email; its client address is edge True-Client-IP, else the socket peer, keyed by `ipLimitKey` (IPv6 /64).

## Logs (C15)

One decision line per request, closed field list (`requestId, route, product, remote` (hash),
`tenantId, installId, operationId, consent, replay, code, httpStatus, outcome, ignoredFieldCount,
durationMs`), passed through `redactVerifyLogText`. No signature, nonce, key, payload or response.

## Database (C14)

Migration `20261116000000_aptria_broker`: six additive tables, no foreign key, no `ALTER`.
Rollback: `prisma/rollback/20261116000000_aptria_broker.down.sql`, applied as a new forward
migration. Expired nonces, old quota windows and done idempotency records are pruned in batches of
500 at most once a minute; held records are never pruned.

## Vendored core (C20)

See `core/VENDORED.md`.

## Runtime record (C2)

Recorded on the dev box (AceMagic, Windows) for this branch; logs in `bob-p05f2-logs`:

- Node `v24.21.0` (portable), `process.versions.openssl` = `3.5.8`. Ed25519 request and registry
  signatures (`node:crypto` sign/verify, PEM SPKI/PKCS8) behave as in the standalone broker: the
  vendored-core parity tests (C20) and every signed HTTP test pass unchanged on OpenSSL 3.5.
- Prisma CLI and `@prisma/client` `5.22.0`, engines `605197351a3c8bdd595af2d2a9bc3025bca48ea2`
  (Node-API query engine library, schema-engine-cli). `prisma generate`, `migrate deploy` from an
  empty PostgreSQL 16 database through all 8 migrations, and `migrate diff` (live DB vs schema and
  migrations vs schema) all behave as expected; diff is empty.
- Raw SQL for nonce/quota/idempotency goes through `$executeRaw`/`$queryRaw` tagged templates
  (bound parameters); BigInt columns round-trip as `bigint`.

## Not changed here

CSP is unchanged (C16). The broker uses only edge True-Client-IP, else the socket peer; never XFF or `req.ip` (C13).
