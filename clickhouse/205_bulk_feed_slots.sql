-- Migration 205: Multi-slot declarative BulkFeed support (IP context, IP geo override & slot commits).
--
-- Adds atomic slot commit tracking (`enrichment_slot_commits`), additive IP context storage
-- (`ip_context_enrichments` — e.g. Spur Anonymous Residential / DCH / IP Context, 90d TTL),
-- and a split `IP_TRIE` + `HASHED` dictionary pair (`ip_context_trie_dict` +
-- `ip_context_attrs_dict`) matching the memory-bounded one-generation pattern established in
-- migration 185.
--
-- Slot precedence & rollback-fence safety (P1-6):
-- - Existing `ipinfo_lite` signed `.nanfeed` bundles commit into `platform_feed_commits`
--   and store rows in `ip_enrichments` with `platform_feed = 1`.
-- - Declarative BulkFeeds overriding `ip_geo` (`replaces_slot: ip_geo` or `slot: ip_geo`)
--   store rows in `ip_enrichments` with `platform_feed = 2` and commit ONLY into
--   `enrichment_slot_commits` (`slot = 'ip_geo'`). They NEVER write into
--   `platform_feed_commits` under `feed_id = 'ipinfo_lite'`, so signed bundle `high_water()`
--   rollback fences are never poisoned and `reclaim()` never collides across markers.
-- - `ip_enrichment_dict_refresh` serves:
--     1. Active bulk `ip_geo` override (`platform_feed = 2`, active `enrichment_slot_commits`)
--     2. Else active signed `ipinfo_lite` bundle (`platform_feed = 1`, `platform_feed_commits`)
--     3. Else legacy `platform_feed = 0` rows only until any `ipinfo_lite` bundle commits.
--   Withdrawing the bulk override (committing empty `storage_key` in `enrichment_slot_commits`)
--   cleanly restores signed `ipinfo_lite`.
-- - `ip_context_dict_refresh` deduplicates per `(slug, network)` before merging per `network`
--   so multiple feeds covering the same CIDR (e.g. Spur anonymous-residential + DCH) merge
--   instead of shadowing each other.
-- - All aggregating dictionary and refresh MV queries carry explicit memory-bound SETTINGS
--   (`max_bytes_before_external_group_by`, `max_memory_usage`, `max_threads`) and use the
--   dedicated `{clickhouse_dict_user}` identity (migration 202).
--
-- Idempotent: CREATE TABLE IF NOT EXISTS, ALTER TABLE ... MODIFY TTL / MODIFY QUERY,
-- CREATE MATERIALIZED VIEW IF NOT EXISTS, CREATE OR REPLACE DICTIONARY, and GRANT.

CREATE TABLE IF NOT EXISTS nanosiem.enrichment_slot_commits
(
    slot LowCardinality(String),
    slug LowCardinality(String),
    generation UInt64,
    storage_key String,
    replaces_slot LowCardinality(String) DEFAULT '',
    committed_at DateTime64(3) DEFAULT now64(3)
)
ENGINE = MergeTree
ORDER BY (slot, slug, generation);

CREATE TABLE IF NOT EXISTS nanosiem.ip_context_enrichments
(
    network String,
    slot LowCardinality(String),
    slug LowCardinality(String),
    namespace LowCardinality(String),
    source_id String,
    attrs_json String,
    updated_at DateTime64(3),
    deleted UInt8 DEFAULT 0
)
ENGINE = MergeTree
ORDER BY (slot, slug, network)
TTL toDateTime(updated_at) + toIntervalDay(90);

ALTER TABLE nanosiem.ip_context_enrichments
    MODIFY TTL toDateTime(updated_at) + toIntervalDay(90);

CREATE TABLE IF NOT EXISTS nanosiem.ip_context_dict_staging
(
    network String,
    namespace String,
    slug String,
    attrs_json String
)
ENGINE = MergeTree /* nano:keep-local-engine */
ORDER BY network;

CREATE TABLE IF NOT EXISTS nanosiem.ip_context_attrs_history
(
    ctx_id UInt64,
    namespace String,
    slug String,
    attrs_json String,
    seen_at DateTime DEFAULT now()
)
ENGINE = ReplacingMergeTree(seen_at) /* nano:keep-local-engine */
ORDER BY ctx_id
TTL seen_at + INTERVAL 30 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS nanosiem.ip_context_dict_refresh
REFRESH EVERY 6 HOUR TO nanosiem.ip_context_dict_staging AS
SELECT
    network,
    namespace_merged AS namespace,
    slug_merged AS slug,
    attrs_merged AS attrs_json
FROM (
    SELECT
        network,
        if(count() = 1, any(namespace), 'multi') AS namespace_merged,
        if(count() = 1, any(slug), arrayStringConcat(arraySort(groupArray(slug)), ',')) AS slug_merged,
        if(
            count() = 1,
            any(attrs_json),
            concat('{', arrayStringConcat(arraySort(groupArray(concat('"', replaceAll(slug, '"', ''), '":', attrs_json))), ','), '}')
        ) AS attrs_merged
    FROM (
        SELECT
            slug,
            network,
            argMax(namespace, updated_at) AS namespace,
            argMax(attrs_json, updated_at) AS attrs_json
        FROM nanosiem.ip_context_enrichments
        WHERE source_id GLOBAL IN (
            SELECT storage_key FROM (
                SELECT argMax(storage_key, (generation, committed_at)) AS storage_key
                FROM nanosiem.enrichment_slot_commits
                WHERE slot = 'ip_context'
                GROUP BY slot, slug
            )
            WHERE storage_key != ''
        )
        GROUP BY slug, network
        HAVING argMax(deleted, updated_at) = 0
    )
    GROUP BY network
)
SETTINGS max_bytes_before_external_group_by = 268435456, max_memory_usage = 1000000000, max_threads = 2;

ALTER TABLE nanosiem.ip_context_dict_refresh
MODIFY QUERY SELECT
    network,
    namespace_merged AS namespace,
    slug_merged AS slug,
    attrs_merged AS attrs_json
FROM (
    SELECT
        network,
        if(count() = 1, any(namespace), 'multi') AS namespace_merged,
        if(count() = 1, any(slug), arrayStringConcat(arraySort(groupArray(slug)), ',')) AS slug_merged,
        if(
            count() = 1,
            any(attrs_json),
            concat('{', arrayStringConcat(arraySort(groupArray(concat('"', replaceAll(slug, '"', ''), '":', attrs_json))), ','), '}')
        ) AS attrs_merged
    FROM (
        SELECT
            slug,
            network,
            argMax(namespace, updated_at) AS namespace,
            argMax(attrs_json, updated_at) AS attrs_json
        FROM nanosiem.ip_context_enrichments
        WHERE source_id GLOBAL IN (
            SELECT storage_key FROM (
                SELECT argMax(storage_key, (generation, committed_at)) AS storage_key
                FROM nanosiem.enrichment_slot_commits
                WHERE slot = 'ip_context'
                GROUP BY slot, slug
            )
            WHERE storage_key != ''
        )
        GROUP BY slug, network
        HAVING argMax(deleted, updated_at) = 0
    )
    GROUP BY network
)
SETTINGS max_bytes_before_external_group_by = 268435456, max_memory_usage = 1000000000, max_threads = 2;

ALTER TABLE nanosiem.ip_enrichment_dict_refresh
MODIFY QUERY SELECT network, argMax(country, updated_at) AS country, argMax(country_code, updated_at) AS country_code, argMax(continent, updated_at) AS continent, argMax(continent_code, updated_at) AS continent_code, argMax(asn, updated_at) AS asn, argMax(as_name, updated_at) AS as_name, argMax(as_domain, updated_at) AS as_domain
FROM nanosiem.ip_enrichments
WHERE (platform_feed = 2 AND source_id GLOBAL IN (SELECT storage_key FROM (SELECT argMax(storage_key, (generation, committed_at)) AS storage_key FROM nanosiem.enrichment_slot_commits WHERE slot = 'ip_geo' GROUP BY slot) WHERE storage_key != '')) OR (platform_feed = 1 AND 'ip_geo' GLOBAL NOT IN (SELECT slot FROM (SELECT slot, argMax(storage_key, (generation, committed_at)) AS storage_key FROM nanosiem.enrichment_slot_commits WHERE slot = 'ip_geo' GROUP BY slot) WHERE storage_key != '') AND source_id GLOBAL IN (SELECT argMax(storage_key, (sequence, committed_at)) FROM nanosiem.platform_feed_commits GROUP BY feed_id)) OR (platform_feed = 0 AND 'ip_geo' GLOBAL NOT IN (SELECT slot FROM (SELECT slot, argMax(storage_key, (generation, committed_at)) AS storage_key FROM nanosiem.enrichment_slot_commits WHERE slot = 'ip_geo' GROUP BY slot) WHERE storage_key != '') AND 'ipinfo_lite' GLOBAL NOT IN (SELECT feed_id FROM nanosiem.platform_feed_commits WHERE storage_key != ''))
GROUP BY network
HAVING argMax(deleted, updated_at) = 0
SETTINGS max_bytes_before_external_group_by = 268435456, max_memory_usage = 1500000000, max_threads = 2, min_insert_block_size_rows = 262144, min_insert_block_size_bytes = 67108864, max_insert_block_size = 262144;

CREATE MATERIALIZED VIEW IF NOT EXISTS nanosiem.ip_context_attrs_history_refresh
REFRESH EVERY 6 HOUR APPEND TO nanosiem.ip_context_attrs_history AS
SELECT
    cityHash64(namespace, slug, attrs_json) AS ctx_id,
    namespace,
    slug,
    attrs_json,
    now() AS seen_at
FROM nanosiem.ip_context_dict_staging
GROUP BY ctx_id, namespace, slug, attrs_json
SETTINGS max_bytes_before_external_group_by = 268435456, max_memory_usage = 1000000000, max_threads = 2;

CREATE OR REPLACE DICTIONARY nanosiem.ip_context_attrs_dict /* nano:fatal */
(
    ctx_id UInt64,
    namespace String DEFAULT '',
    slug String DEFAULT '',
    attrs_json String DEFAULT ''
)
PRIMARY KEY ctx_id
SOURCE(CLICKHOUSE(
    HOST '{clickhouse_self_host}'
    PORT {clickhouse_self_port}
    USER '{clickhouse_dict_user}'
    PASSWORD '{clickhouse_dict_password}'
    DB 'nanosiem'
    QUERY 'SELECT ctx_id, any(namespace) AS namespace, any(slug) AS slug, any(attrs_json) AS attrs_json FROM (SELECT cityHash64(namespace, slug, attrs_json) AS ctx_id, namespace, slug, attrs_json FROM nanosiem.ip_context_dict_staging UNION ALL SELECT ctx_id, namespace, slug, attrs_json FROM nanosiem.ip_context_attrs_history) GROUP BY ctx_id SETTINGS max_bytes_before_external_group_by = 268435456, max_memory_usage = 1000000000, max_threads = 2'
))
LIFETIME(0)
LAYOUT(HASHED())
SETTINGS(max_result_rows = 0, max_result_bytes = 0)
COMMENT '{clickhouse_dict_fingerprint}';

CREATE OR REPLACE DICTIONARY nanosiem.ip_context_trie_dict /* nano:fatal */
(
    network String,
    ctx_id UInt64 DEFAULT 0
)
PRIMARY KEY network
SOURCE(CLICKHOUSE(
    HOST '{clickhouse_self_host}'
    PORT {clickhouse_self_port}
    USER '{clickhouse_dict_user}'
    PASSWORD '{clickhouse_dict_password}'
    DB 'nanosiem'
    QUERY 'SELECT network, cityHash64(namespace, slug, attrs_json) AS ctx_id FROM nanosiem.ip_context_dict_staging'
))
LIFETIME(0)
LAYOUT(IP_TRIE())
SETTINGS(max_result_rows = 0, max_result_bytes = 0)
COMMENT '{clickhouse_dict_fingerprint}';

GRANT{grant_on_cluster} SELECT ON nanosiem.ip_context_dict_staging TO nanosiem_dict;
GRANT{grant_on_cluster} SELECT ON nanosiem.ip_context_attrs_history TO nanosiem_dict;
GRANT{grant_on_cluster} dictGet ON nanosiem.ip_context_trie_dict TO nanosiem_vector;
GRANT{grant_on_cluster} dictGet ON nanosiem.ip_context_attrs_dict TO nanosiem_vector;
GRANT{grant_on_cluster} dictGet ON nanosiem.ip_context_trie_dict TO nanosiem_ingest;
GRANT{grant_on_cluster} dictGet ON nanosiem.ip_context_attrs_dict TO nanosiem_ingest;
