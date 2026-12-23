-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Add agent_lane flag to api_keys so read-only analytical AI keys created
-- under Settings -> API Keys automatically route through the isolated
-- Agent Lane pool and admission class without ClickHouse-gate setup.

ALTER TABLE public.api_keys
    ADD COLUMN IF NOT EXISTS agent_lane BOOLEAN NOT NULL DEFAULT FALSE;
