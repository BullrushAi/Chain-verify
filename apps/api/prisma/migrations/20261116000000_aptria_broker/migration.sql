-- P05f(a): Aptria keyless proof broker, in-host (Kraken C14).
-- Additive only: six new tables, no foreign key, no ALTER of any existing table, no data change.
-- Rollback: apps/api/prisma/rollback/20261116000000_aptria_broker.down.sql (kept outside migrations/).

-- CreateTable
CREATE TABLE "aptria_broker_nonce" (
    "install_id" TEXT NOT NULL,
    "nonce" TEXT NOT NULL,
    "expires_at" BIGINT NOT NULL,

    CONSTRAINT "aptria_broker_nonce_pkey" PRIMARY KEY ("install_id","nonce")
);

-- CreateTable
CREATE TABLE "aptria_broker_idempotency" (
    "op_key" TEXT NOT NULL,
    "payload_hash" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "http_status" INTEGER,
    "response" JSONB,
    "at_ms" BIGINT NOT NULL,

    CONSTRAINT "aptria_broker_idempotency_pkey" PRIMARY KEY ("op_key"),
    CONSTRAINT "aptria_broker_idempotency_state_check" CHECK ("state" IN ('in_flight', 'done', 'unknown'))
);

-- CreateTable
CREATE TABLE "aptria_broker_quota" (
    "bucket" TEXT NOT NULL,
    "window_start" BIGINT NOT NULL,
    "used" INTEGER NOT NULL,

    CONSTRAINT "aptria_broker_quota_pkey" PRIMARY KEY ("bucket","window_start"),
    CONSTRAINT "aptria_broker_quota_used_check" CHECK ("used" >= 0)
);

-- CreateTable
CREATE TABLE "aptria_broker_registry_state" (
    "id" SMALLINT NOT NULL,
    "highest_serial" BIGINT NOT NULL,
    "signature_sha256" TEXT NOT NULL,

    CONSTRAINT "aptria_broker_registry_state_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "aptria_broker_registry_state_single_row" CHECK ("id" = 1),
    CONSTRAINT "aptria_broker_registry_state_serial_check" CHECK ("highest_serial" >= 0)
);

-- CreateTable
CREATE TABLE "aptria_broker_operator_audit" (
    "id" BIGSERIAL NOT NULL,
    "at_ms" BIGINT NOT NULL,
    "action" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "prior_state" TEXT,
    "operator" TEXT NOT NULL,
    "reason" TEXT NOT NULL,

    CONSTRAINT "aptria_broker_operator_audit_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "aptria_broker_identity_binding" (
    "api_identity_id" TEXT NOT NULL,
    "organization_id" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "created_at_ms" BIGINT NOT NULL,
    "created_by" TEXT NOT NULL,

    CONSTRAINT "aptria_broker_identity_binding_pkey" PRIMARY KEY ("api_identity_id")
);

-- CreateIndex
CREATE INDEX "aptria_broker_nonce_expires_idx" ON "aptria_broker_nonce"("expires_at");

-- CreateIndex
CREATE INDEX "aptria_broker_idempotency_state_at_idx" ON "aptria_broker_idempotency"("state", "at_ms");

-- CreateIndex
CREATE INDEX "aptria_broker_quota_window_idx" ON "aptria_broker_quota"("window_start");

-- CreateIndex
CREATE INDEX "aptria_broker_operator_audit_at_idx" ON "aptria_broker_operator_audit"("at_ms");

-- CreateIndex
CREATE INDEX "aptria_broker_identity_binding_org_idx" ON "aptria_broker_identity_binding"("organization_id");
