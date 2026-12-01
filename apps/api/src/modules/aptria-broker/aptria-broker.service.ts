import { randomUUID } from 'node:crypto';
import type { IncomingHttpHeaders } from 'node:http';

import { HttpException, Inject, Injectable, Logger, type OnModuleInit } from '@nestjs/common';

import { PROOF_BILLING, type ProofBillingPort } from '../adapters/ports.js';
import type { AuthenticatedUser } from '../auth/types.js';
import { PrismaService } from '../database/prisma.service.js';
import { InvoiceProofService } from '../invoice-proof/invoice-proof.service.js';
import { redactVerifyLogText, VerifyRunnerService } from '../verification/verify-api.controller.js';
import { loadBrokerConfig, type BrokerConfig, type BrokerEnv, type DisabledReason } from './broker-config.js';
import { HostBrokerError, toWireError } from './broker-errors.js';
import { brokerDbFromPrisma, PrismaBrokerStores, type BrokerDb } from './broker-stores.js';
import { FileBindingRegistry, type BoundInstall } from './binding-registry.js';
import { gatedRawBody } from './body-gate.js';
import { assertPayloadAllowed } from './payload-policy.js';
import { sha256Hex, type JsonValue } from './core/canonical.js';
import { ipLimitKey, normalizeIp } from '../../common/client-ip.js';
import { BrokerError, type BrokerErrorCode } from './core/errors.js';
import type { OperationKey } from './core/idempotency.js';
import { authenticate, type ProofProduct } from './core/identity.js';
import { interpretVendorBody, prepareOperation, type VendorVerdict } from './core/products.js';
import { ConcurrencyGate, FixedWindowLimiter, QuotaGuard } from './core/quota.js';
import { inFlightStaleMs } from './core/stores.js';

/** DI tokens: the environment (process.env in production), clock and decision-log sink. */
export const APTRIA_BROKER_ENV = Symbol('APTRIA_BROKER_ENV');
export const APTRIA_BROKER_CLOCK = Symbol('APTRIA_BROKER_CLOCK');
export const APTRIA_BROKER_LOG_SINK = Symbol('APTRIA_BROKER_LOG_SINK');
export const APTRIA_BROKER_DB = Symbol('APTRIA_BROKER_DB');

export type BrokerClock = () => number;
export type BrokerLogSink = (line: string) => void;

/** The in-process run is bounded like the standalone upstream call was; a stale claim becomes a HOLD. */
const RUN_TIMEOUT_BUDGET_MS = 120_000;
const DAY_MS = 86_400_000;
const CREDENTIAL_HEADERS = ['authorization', 'x-chain-verify-api-key', 'cookie'] as const;

export interface BrokerRequest {
  readonly method: string;
  /** The full request target as received (req.originalUrl): the signed path includes /api/aptria/v1. */
  readonly path: string;
  readonly headers: IncomingHttpHeaders;
  /** The host's direct client address (edge True-Client-IP, else socket peer; never X-Forwarded-For or Express req.ip). */
  readonly ip: string | undefined;
  /** Raw bytes captured by the body gate before any JSON parse; undefined when the gate did not run. */
  readonly rawBody: Buffer | undefined;
}

export interface BrokerReply {
  readonly httpStatus: number;
  readonly body: JsonValue;
  readonly requestId: string;
  readonly replay?: boolean;
}

/** Fields allowed in a decision log line (C15): no signature, nonce, key, payload or response body. */
interface DecisionLog {
  requestId: string;
  route?: string;
  product?: ProofProduct;
  remote?: string;
  tenantId?: string;
  installId?: string;
  operationId?: string;
  consent?: boolean;
  replay?: boolean;
  code?: string;
  httpStatus?: number;
  outcome?: string;
  ignoredFieldCount?: number;
  durationMs?: number;
}

type Mode =
  | { readonly kind: 'disabled'; readonly reason: DisabledReason }
  | {
      readonly kind: 'enabled';
      readonly config: BrokerConfig;
      readonly registry: FileBindingRegistry;
      readonly stores: PrismaBrokerStores;
      readonly quotas: QuotaGuard;
      readonly preAuth: FixedWindowLimiter;
      readonly perInstall: FixedWindowLimiter;
      readonly concurrency: ConcurrencyGate;
    };

/** Result of one in-process run, mapped the way the standalone broker mapped the upstream answer. */
interface RunOutcome {
  readonly reply: { httpStatus: number; body: JsonValue };
  readonly record: 'done' | 'unknown' | 'clear';
  readonly code: string;
}

@Injectable()
export class AptriaBrokerService implements OnModuleInit {
  private readonly logger = new Logger('AptriaBroker');
  private mode: Mode = { kind: 'disabled', reason: 'INIT_FAILED' };

  constructor(
    private readonly prisma: PrismaService,
    private readonly runner: VerifyRunnerService,
    private readonly invoiceProof: InvoiceProofService,
    @Inject(PROOF_BILLING) private readonly billing: ProofBillingPort,
    @Inject(APTRIA_BROKER_ENV) private readonly env: BrokerEnv,
    @Inject(APTRIA_BROKER_CLOCK) private readonly now: BrokerClock,
    @Inject(APTRIA_BROKER_LOG_SINK) private readonly sink: BrokerLogSink,
    @Inject(APTRIA_BROKER_DB) private readonly dbOverride: BrokerDb | null,
  ) {}

  /** C3 / A-H4: never throws. Any fault leaves the broker in disabled-mode with ONE log line. */
  async onModuleInit(): Promise<void> {
    try {
      this.mode = await this.initialize();
    } catch {
      this.mode = { kind: 'disabled', reason: 'INIT_FAILED' };
    }
    try {
      if (this.mode.kind === 'disabled') {
        this.emit(`aptria.broker.disabled reason=${this.mode.reason}`);
      } else {
        this.emit(`aptria.broker.enabled registrySerial=${this.mode.registry.serial} installs=${this.mode.registry.installCount}`);
      }
    } catch {
      // logging must never take the host down
    }
  }

  /** Current mode, for health and tests. Never includes configuration values. */
  status(): { enabled: boolean; reason?: DisabledReason } {
    return this.mode.kind === 'enabled' ? { enabled: true } : { enabled: false, reason: this.mode.reason };
  }

  private emit(line: string): void {
    this.sink(redactVerifyLogText(line));
  }

  private async initialize(): Promise<Mode> {
    const loaded = loadBrokerConfig(this.env);
    if ('reason' in loaded) return { kind: 'disabled', reason: loaded.reason };
    const config = loaded.config;
    const db = this.dbOverride ?? brokerDbFromPrisma(this.prisma);
    const stores = new PrismaBrokerStores(db, inFlightStaleMs(RUN_TIMEOUT_BUDGET_MS));
    try {
      await stores.assertSchema();
    } catch {
      return { kind: 'disabled', reason: 'STORE_UNAVAILABLE' };
    }
    let floor;
    try {
      floor = await stores.highestSerial();
    } catch {
      return { kind: 'disabled', reason: 'STORE_UNAVAILABLE' };
    }
    const created = await FileBindingRegistry.create(config.registryFile, config.authorityKeys, {
      floor,
      persist: (mark) => stores.recordSerial(mark),
      onReject: () => this.emit('aptria.broker.registry_refused'),
    });
    if ('refused' in created) return { kind: 'disabled', reason: 'REGISTRY_INVALID' };
    return {
      kind: 'enabled',
      config,
      registry: created.registry,
      stores,
      quotas: new QuotaGuard(
        {
          installPerMinute: config.limits.installPerMinute,
          tenantPerMinute: config.limits.tenantPerMinute,
          globalPerMinute: config.limits.globalPerMinute,
        },
        { take: (bucket, limit, windowMs, now) => stores.take(bucket, limit, windowMs, now) },
      ),
      preAuth: new FixedWindowLimiter(config.limits.preAuthPerMinute, 60_000),
      perInstall: new FixedWindowLimiter(config.limits.installPreAuthPerMinute, 60_000),
      concurrency: new ConcurrencyGate(config.limits.maxConcurrent),
    };
  }

  async health(req: BrokerRequest): Promise<BrokerReply> {
    const requestId = randomUUID();
    try {
      this.refuseCredentialHeaders(req.headers);
      if (this.mode.kind === 'disabled' || !(await this.mode.registry.ready())) throw new HostBrokerError('BROKER_DISABLED');
      return { httpStatus: 200, body: { ok: true, enabled: true }, requestId };
    } catch (error) {
      return this.errorReply(error, requestId);
    }
  }

  async handle(product: ProofProduct, req: BrokerRequest): Promise<BrokerReply> {
    const requestId = randomUUID();
    const started = this.now();
    const log: DecisionLog = { requestId, product, route: product };
    let reply: BrokerReply;
    try {
      reply = await this.process(product, req, requestId, log);
    } catch (error) {
      reply = this.errorReply(error, requestId);
      log.code = toWireError(error).code;
    }
    const body = reply.body;
    if (typeof body === 'object' && body !== null && !Array.isArray(body) && typeof body.status === 'string') log.outcome = body.status;
    log.httpStatus = reply.httpStatus;
    log.durationMs = this.now() - started;
    this.logDecision(log);
    return reply;
  }

  private errorReply(error: unknown, requestId: string): BrokerReply {
    const wire = toWireError(error);
    return { httpStatus: wire.httpStatus, body: { status: 'hold', error: { code: wire.code, retryable: wire.retryable }, requestId }, requestId };
  }

  private logDecision(log: DecisionLog): void {
    const record: Record<string, string | number | boolean> = { event: 'aptria.broker.decision' };
    for (const [key, value] of Object.entries(log)) if (value !== undefined) record[key] = value;
    try {
      this.emit(JSON.stringify(record));
    } catch {
      // never fail a request on logging
    }
  }

  /** C7: broker routes never accept a host credential of any kind. */
  private refuseCredentialHeaders(headers: IncomingHttpHeaders): void {
    for (const name of CREDENTIAL_HEADERS) if (headers[name] !== undefined) throw new HostBrokerError('CREDENTIAL_HEADER_REFUSED');
    if (headers.origin !== undefined) throw new HostBrokerError('ORIGIN_REFUSED');
  }

  private async process(product: ProofProduct, req: BrokerRequest, requestId: string, log: DecisionLog): Promise<BrokerReply> {
    this.refuseCredentialHeaders(req.headers);
    const mode = this.mode;
    if (mode.kind === 'disabled') throw new HostBrokerError('BROKER_DISABLED');
    if (req.rawBody === undefined) {
      this.emit('aptria.broker.body_gate_missing');
      throw new HostBrokerError('BROKER_DISABLED');
    }
    const path = req.path;
    if (!path.startsWith('/') || path.startsWith('//') || path.includes('?') || path.includes('#')) {
      throw new BrokerError('INVALID_REQUEST', 'request target must be a plain path');
    }
    if (req.method !== 'POST') throw new BrokerError('METHOD_NOT_ALLOWED');

    // C13: edge True-Client-IP, else socket peer; never X-Forwarded-For, never Express req.ip,
    // and never the web HMAC relay headers. directClientIp already normalizes; ipLimitKey makes
    // the pre-auth bucket and the recorded ipHash use the same IPv6 /64 keying as the host gate.
    const clientKey = ipLimitKey(normalizeIp(req.ip ?? 'unknown'));
    const remote = sha256Hex(clientKey).slice(0, 16);
    log.remote = remote;
    if (!mode.preAuth.take(remote, this.now())) throw new BrokerError('RATE_LIMITED');
    const contentType = req.headers['content-type'];
    if (typeof contentType !== 'string' || !/^application\/json(\s*;.*)?$/i.test(contentType)) throw new BrokerError('UNSUPPORTED_MEDIA_TYPE');
    if (!(await mode.registry.ready())) throw new HostBrokerError('BROKER_DISABLED');

    // C9 / C10: Ed25519 over method + FULL path + sha256(raw body bytes) + timestamp + nonce + install,
    // skew <= 60 s; the nonce is claimed durably in Postgres before anything below runs.
    let bound: BoundInstall | undefined;
    const install = await authenticate({
      headers: req.headers,
      method: req.method,
      path,
      rawBody: req.rawBody,
      registry: {
        lookup: async (installId: string) => {
          bound = await mode.registry.lookup(installId);
          return bound;
        },
      },
      nonces: { claim: (installId, nonce, now, ttlMs) => mode.stores.claimNonce(installId, nonce, now, ttlMs) },
      nonceTtlMs: mode.config.limits.clockSkewMs * 2 + 1_000,
      now: this.now(),
      clockSkewMs: mode.config.limits.clockSkewMs,
    });
    if (bound === undefined || bound.installId !== install.installId) throw new BrokerError('UNAUTHENTICATED');
    log.tenantId = install.tenantId;
    log.installId = install.installId;
    if (!mode.perInstall.take(install.installId, this.now())) throw new BrokerError('RATE_LIMITED');

    const consented = Object.hasOwn(install.consent, product) && install.consent[product] === true;
    log.consent = consented;
    if (!consented) throw new BrokerError('CONSENT_DENIED');

    // C5: two-sided binding, checked against the host DB on every request.
    const binding = await mode.stores.checkBinding(bound.apiIdentityId, bound.organizationId);
    if ('reason' in binding) throw new HostBrokerError('IDENTITY_NOT_BOUND', binding.reason);
    const user: AuthenticatedUser = { id: binding.identity.id, organizationId: binding.identity.organizationId };

    // C8: refuse anything outside the Aptria allow-list, then minimize.
    let parsed: unknown;
    try {
      parsed = JSON.parse(req.rawBody.toString('utf8'));
    } catch {
      throw new BrokerError('INVALID_REQUEST', 'body is not JSON');
    }
    assertPayloadAllowed(parsed);
    const prepared = prepareOperation(product, req.rawBody);
    log.operationId = prepared.operationId;
    if (prepared.ignoredFields.length > 0) log.ignoredFieldCount = prepared.ignoredFields.length;

    // C12: entitlement through PROOF_BILLING, exactly the port the existing routes use.
    const entitlement = await this.billing.getActiveEntitlement(binding.identity.organizationId, product);
    if (entitlement === null || entitlement === undefined) throw new HostBrokerError('ENTITLEMENT_REQUIRED');

    const opKey: OperationKey = { tenantId: install.tenantId, installId: install.installId, product, operationId: prepared.operationId };
    const decision = await mode.stores.peek(opKey, prepared.payloadHash, this.now());
    if (decision.kind === 'replay') {
      log.replay = true;
      return { httpStatus: decision.response.httpStatus, body: decision.response.body, requestId, replay: true };
    }
    if (decision.kind === 'conflict') throw new BrokerError('IDEMPOTENCY_CONFLICT');
    if (decision.kind === 'in_flight') throw new BrokerError('OPERATION_IN_PROGRESS');
    if (decision.kind === 'unknown') throw new BrokerError('UPSTREAM_OUTCOME_UNKNOWN');

    await mode.quotas.consume(install.tenantId, install.installId, this.now());
    if (!(await mode.stores.take(`day\ntenant\n${install.tenantId}`, mode.config.limits.tenantPerDay, DAY_MS, this.now()))) {
      throw new HostBrokerError('DAILY_QUOTA_EXHAUSTED');
    }
    if (!(await mode.stores.take('day\nglobal', mode.config.limits.globalPerDay, DAY_MS, this.now()))) {
      throw new HostBrokerError('DAILY_QUOTA_EXHAUSTED');
    }
    if (!mode.concurrency.tryAcquire()) throw new BrokerError('CONCURRENCY_LIMIT');
    let settled = true;
    try {
      if (!(await mode.stores.begin(opKey, prepared.payloadHash, this.now()))) throw new BrokerError('OPERATION_IN_PROGRESS');
      settled = false;
      const outcome = await this.runInProcess(product, prepared.upstreamBody, user, clientKey, prepared.operationId, requestId);
      log.code = outcome.code;
      if (outcome.record === 'done') {
        await mode.stores.complete(opKey, prepared.payloadHash, outcome.reply, this.now());
      } else if (outcome.record === 'unknown') {
        await mode.stores.markUnknown(opKey, prepared.payloadHash, this.now());
      } else {
        await mode.stores.clear(opKey, prepared.payloadHash);
      }
      settled = true;
      return { ...outcome.reply, requestId };
    } finally {
      if (!settled) await mode.stores.markUnknown(opKey, prepared.payloadHash, this.now()).catch(() => undefined);
      mode.concurrency.release();
    }
  }

  /** Runs the existing verification in-process (no HTTPS hop, no key) and maps it like the vendor answer. */
  private async runInProcess(
    product: ProofProduct,
    body: JsonValue,
    user: AuthenticatedUser,
    ip: string,
    operationId: string,
    requestId: string,
  ): Promise<RunOutcome> {
    const fail = (code: BrokerErrorCode, record: 'unknown' | 'clear'): RunOutcome => {
      const wire = toWireError(new BrokerError(code));
      return { reply: { httpStatus: wire.httpStatus, body: { status: 'hold', error: { code: wire.code, retryable: wire.retryable }, requestId } }, record, code };
    };
    let result: unknown;
    try {
      if (product === 'invoice_proof') {
        // Never a client-chosen email (C8); the client address is edge True-Client-IP, else the socket peer, keyed by ipLimitKey (C13).
        result = await this.invoiceProof.scan(body as Parameters<InvoiceProofService['scan']>[0], user, ip, undefined);
      } else {
        result = await this.runner.runVerification(body as Parameters<VerifyRunnerService['runVerification']>[0], user);
      }
    } catch (error) {
      if (error instanceof HttpException) {
        const status = error.getStatus();
        if (status === 401 || status === 403) return fail('UPSTREAM_AUTH_REJECTED', 'clear');
        if (status === 402) return fail('UPSTREAM_QUOTA_EXHAUSTED', 'clear');
        if (status === 429) return fail('UPSTREAM_RATE_LIMITED', 'clear');
        if (status === 408 || status >= 500) return fail('UPSTREAM_UNAVAILABLE', 'unknown');
        return fail('UPSTREAM_REJECTED', 'clear');
      }
      // Anything else may have happened after the run was recorded: sticky HOLD, never re-run.
      return fail('UPSTREAM_OUTCOME_UNKNOWN', 'unknown');
    }
    let verdict: VendorVerdict;
    try {
      verdict = interpretVendorBody(product, result);
    } catch {
      return fail('UPSTREAM_INVALID_RESPONSE', 'unknown');
    }
    const replyBody: JsonValue = {
      status: verdict.pass ? 'pass' : 'hold',
      product,
      operationId,
      proof: verdict.proof,
      assessment: verdict.assessment,
      ...(verdict.pass ? {} : { holdReason: 'VENDOR_NOT_AFFIRMATIVE' }),
      requestId,
    };
    return { reply: { httpStatus: 200, body: replyBody }, record: 'done', code: verdict.pass ? 'PASS' : 'VENDOR_NOT_AFFIRMATIVE' };
  }
}
