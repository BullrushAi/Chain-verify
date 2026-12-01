-- Rollback of migration 20261116000000_aptria_broker (P05f(a), Kraken C14).
-- Run ONLY after the broker routes are off (APTRIA_BROKER_ENABLED unset) on every instance.
-- Drops exactly the six broker tables; touches nothing else. Broker state (nonces, idempotency
-- records, quotas, the registry high-water mark, the operator audit and identity bindings) is lost.
-- Applied as a FORWARD step: copy into a new migration directory so the _prisma_migrations history
-- stays linear, e.g. prisma/migrations/<timestamp>_drop_aptria_broker/migration.sql, together with
-- removing the six models from schema.prisma; never edit or delete the applied migration.
DROP TABLE IF EXISTS "aptria_broker_identity_binding";
DROP TABLE IF EXISTS "aptria_broker_operator_audit";
DROP TABLE IF EXISTS "aptria_broker_registry_state";
DROP TABLE IF EXISTS "aptria_broker_quota";
DROP TABLE IF EXISTS "aptria_broker_idempotency";
DROP TABLE IF EXISTS "aptria_broker_nonce";
