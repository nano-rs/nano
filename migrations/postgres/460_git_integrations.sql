-- Unified Customer Git / GitHub SIEM Integration (NAN-6442, v2.7.8 Phase 1)
-- Strictly additive (N-1 expand/contract safe): introduces customer Git
-- integration tables while keeping first-party signed content channels
-- (*_repositories) and legacy push targets (detection_code_targets) untouched.

-- =============================================================================
-- 1. Customer Git Integrations (1:1 active connection per enclave/deployment)
-- =============================================================================

CREATE TABLE IF NOT EXISTS git_integrations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    owner TEXT NOT NULL,
    repo TEXT NOT NULL,
    base_branch TEXT NOT NULL DEFAULT 'main',
    auth_mode TEXT NOT NULL,
    sync_mode TEXT NOT NULL DEFAULT 'strict',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    auto_activate_new_rules BOOLEAN NOT NULL DEFAULT FALSE,
    manifest_path_overrides JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- AES-256-GCM encrypted JSON envelope (EncryptedData { ciphertext, nonce })
    -- via EncryptionService. Never plaintext, never returned in GET responses.
    encrypted_credentials BYTEA,
    github_app_id BIGINT,
    github_installation_id BIGINT,
    -- AES-256-GCM encrypted JSON envelope (EncryptedData { ciphertext, nonce })
    -- holding the inbound GitHub webhook HMAC-SHA256 secret.
    encrypted_webhook_secret BYTEA,
    last_synced_sha TEXT,
    last_synced_at TIMESTAMPTZ,
    last_sync_status TEXT,
    last_sync_error TEXT,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT git_integrations_auth_mode_check
        CHECK (auth_mode IN ('github_app_manifest', 'github_app_managed', 'pat')),
    CONSTRAINT git_integrations_sync_mode_check
        CHECK (sync_mode IN ('strict', 'auto')),
    CONSTRAINT git_integrations_last_sync_status_check
        CHECK (last_sync_status IS NULL OR last_sync_status IN ('running', 'succeeded', 'partial', 'failed'))
);

COMMENT ON TABLE git_integrations IS 'Unified customer Git/GitHub SIEM repository integrations (NAN-6442)';
COMMENT ON COLUMN git_integrations.encrypted_credentials IS 'AES-256-GCM EncryptedData JSON bytes for PAT or GitHub App private key material';
COMMENT ON COLUMN git_integrations.encrypted_webhook_secret IS 'AES-256-GCM EncryptedData JSON bytes for GitHub webhook HMAC-SHA256 verification';

-- Enforce 1:1 active customer Git connection per enclave/deployment while
-- allowing disabled draft/archived connections to remain safely in the table.
CREATE UNIQUE INDEX IF NOT EXISTS idx_git_integrations_single_enabled
    ON git_integrations ((1)) WHERE enabled = TRUE;

-- =============================================================================
-- 2. Rolling Batched PRs (Anti-PR-Spam: at most ONE open PR per domain)
-- =============================================================================

CREATE TABLE IF NOT EXISTS git_rolling_prs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    integration_id UUID NOT NULL REFERENCES git_integrations(id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    branch_name TEXT NOT NULL,
    pr_number BIGINT NOT NULL,
    pr_url TEXT NOT NULL,
    head_sha TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'open',
    change_count INT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT git_rolling_prs_domain_check
        CHECK (domain IN ('rules', 'parsers', 'etch', 'playbooks', 'hunts', 'soar')),
    CONSTRAINT git_rolling_prs_state_check
        CHECK (state IN ('open', 'merged', 'closed'))
);

COMMENT ON TABLE git_rolling_prs IS 'Tracks at most one open rolling batched PR per artifact domain to prevent GitHub PR spam (NAN-6442)';

CREATE UNIQUE INDEX IF NOT EXISTS idx_git_rolling_prs_open_domain
    ON git_rolling_prs (integration_id, domain) WHERE state = 'open';

CREATE INDEX IF NOT EXISTS idx_git_rolling_prs_integration_updated
    ON git_rolling_prs (integration_id, updated_at DESC);

-- =============================================================================
-- 3. Sync Runs Audit History
-- =============================================================================

CREATE TABLE IF NOT EXISTS git_sync_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    integration_id UUID NOT NULL REFERENCES git_integrations(id) ON DELETE CASCADE,
    direction TEXT NOT NULL,
    trigger TEXT NOT NULL,
    commit_sha TEXT,
    pr_number BIGINT,
    pr_url TEXT,
    domain TEXT,
    files_changed INT NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    error TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    CONSTRAINT git_sync_runs_direction_check
        CHECK (direction IN ('pull', 'push')),
    CONSTRAINT git_sync_runs_trigger_check
        CHECK (trigger IN ('webhook', 'poll', 'manual', 'tuner', 'etch', 'hunt_graduate')),
    CONSTRAINT git_sync_runs_domain_check
        CHECK (domain IS NULL OR domain IN ('rules', 'parsers', 'etch', 'playbooks', 'hunts', 'soar')),
    CONSTRAINT git_sync_runs_status_check
        CHECK (status IN ('running', 'succeeded', 'partial', 'failed', 'skipped'))
);

COMMENT ON TABLE git_sync_runs IS 'Audit trail of pull and push sync runs for customer Git integrations (NAN-6442)';

CREATE INDEX IF NOT EXISTS idx_git_sync_runs_integration_started
    ON git_sync_runs (integration_id, started_at DESC);

-- =============================================================================
-- 4. Inbound Webhook Delivery Deduplication (Replay Protection)
-- =============================================================================

CREATE TABLE IF NOT EXISTS git_webhook_deliveries (
    delivery_id TEXT PRIMARY KEY,
    integration_id UUID REFERENCES git_integrations(id) ON DELETE SET NULL,
    event_type TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE git_webhook_deliveries IS 'Deduplicates X-GitHub-Delivery IDs to prevent inbound webhook replay attacks (NAN-6442)';

CREATE INDEX IF NOT EXISTS idx_git_webhook_deliveries_received_at
    ON git_webhook_deliveries (received_at DESC);

-- =============================================================================
-- 4b. GitHub App Manifest CSRF State Tokens (Single-Use, User-Bound, 15m TTL)
-- =============================================================================

CREATE TABLE IF NOT EXISTS git_app_manifest_states (
    state_sha256 TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE git_app_manifest_states IS 'Single-use, user-bound CSRF state tokens for 1-click GitHub App Manifest callbacks (NAN-6442)';

CREATE INDEX IF NOT EXISTS idx_git_app_manifest_states_expires_at
    ON git_app_manifest_states (expires_at);

-- =============================================================================
-- 5. Updated Timestamp Triggers
-- =============================================================================

CREATE OR REPLACE FUNCTION update_git_integration_timestamp()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS update_git_integrations_timestamp ON git_integrations;
CREATE TRIGGER update_git_integrations_timestamp
    BEFORE UPDATE ON git_integrations
    FOR EACH ROW
    EXECUTE FUNCTION update_git_integration_timestamp();

DROP TRIGGER IF EXISTS update_git_rolling_prs_timestamp ON git_rolling_prs;
CREATE TRIGGER update_git_rolling_prs_timestamp
    BEFORE UPDATE ON git_rolling_prs
    FOR EACH ROW
    EXECUTE FUNCTION update_git_integration_timestamp();
