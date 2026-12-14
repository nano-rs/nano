-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6104: Durable PostgreSQL checkpoints and multi-replica leases for
-- native zero-Vector cloud pull ingestion (Kafka, Azure Event Hubs, AWS
-- S3/SQS, CrowdStrike FDR, GCP Pub/Sub).
--
-- Checkpoints persist the next offset/cursor per (source_configuration_id,
-- partition_key) ONLY after downstream nanostore WAL durability is confirmed,
-- guaranteeing at-least-once delivery across runner restarts and deployments.
-- Leases serialize ownership per source_configuration_id so multi-replica
-- nano-connector-runner pods never double-consume a pull source.
-- Additive, forward-only, idempotent (N-1 expand/contract safe).

CREATE TABLE IF NOT EXISTS cloud_pull_checkpoints (
    source_configuration_id UUID NOT NULL REFERENCES source_configurations(id) ON DELETE CASCADE,
    partition_key TEXT NOT NULL,
    offset_value BIGINT NOT NULL,
    cursor_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (source_configuration_id, partition_key)
);

CREATE TABLE IF NOT EXISTS cloud_pull_leases (
    source_configuration_id UUID PRIMARY KEY REFERENCES source_configurations(id) ON DELETE CASCADE,
    owner_node TEXT NOT NULL,
    leased_until TIMESTAMPTZ NOT NULL,
    status TEXT NOT NULL DEFAULT 'running',
    last_error TEXT,
    events_ingested BIGINT NOT NULL DEFAULT 0,
    last_event_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cloud_pull_checkpoints_updated_at
    ON cloud_pull_checkpoints (updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_cloud_pull_leases_leased_until
    ON cloud_pull_leases (leased_until);

CREATE INDEX IF NOT EXISTS idx_cloud_pull_leases_owner_node
    ON cloud_pull_leases (owner_node);

COMMENT ON TABLE cloud_pull_checkpoints IS
    'Durable per-partition offset and cursor checkpoints for native zero-Vector cloud pull sources (NAN-6104)';

COMMENT ON TABLE cloud_pull_leases IS
    'Single-owner expiry leases and runtime progress counters preventing duplicate consumption across connector-runner replicas (NAN-6104)';
