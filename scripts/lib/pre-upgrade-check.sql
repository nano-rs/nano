-- SPDX-License-Identifier: AGPL-3.0-or-later
-- NAN-6339: what will this upgrade change for THIS installation?
--
-- One psql script for every install type. It ships with the new version, reads
-- the PostgreSQL database of the version that still runs (v2.7.6), and prints
-- a report. `scripts/lib/pre-upgrade-check.sh` runs it for Docker Compose; the
-- Helm charts run it as a Job. Do not run it by hand without those: they pass
-- the settings below.
--
-- Rules for this file:
--   * It only reads. The session is read-only and every statement has a time
--     limit. One failing check is reported as "could not be checked"; it never
--     stops the others.
--   * It prints names (sources, rules, roles, tokens), never a token, a
--     credential, a query text or an event.
--   * Errors are printed as an SQLSTATE code only: a PostgreSQL message can
--     quote the value it did not like.
--   * Every check stores {"items": [...]} or {"skip": "why"} in r_<check>. A
--     check that can find many rows starts with :capped, which adds the exact
--     "total" and keeps the first 500.
--
-- Settings (psql variables, all optional):
--   format          text | json
--   details         yes: also list what cannot be checked when nothing is found
--   details_hint    how to get that list, for the one-line answer
--   engine          nano | clickhouse | unknown (then the checks of both run)
--   install_token   none | public | private    (the shared token in .env)
--   install_shared  yes: nano's own services use the same token
--   allowlist_off   yes: the running services have NANO_IP_ALLOWLIST_DISABLED=true
--   allowlist_leftover  yes: .env has NANO_IP_ALLOWLIST_DISABLED=true, and the running services do not
--   settings_incomplete yes: the settings of some servers could not be read. Then a check that
--                   needs them and finds nothing counts as "could not be checked"
--   log_filter_core yes: RUST_LOG names nanosiem_core but not nanosiem_rules
--   edge_lb         none | configured | live | removed | unknown   (Helm only)
--   install         compose | helm-nano | helm-nanosiem
--   api_service     name of the API's Service                (Helm only)

-- Until the session is safe, any error ends the script without a report.
\set ON_ERROR_STOP on
\set VERBOSITY sqlstate
\set QUIET on
\pset pager off
\pset format unaligned
\pset tuples_only on

SET default_transaction_read_only = on;
SET statement_timeout = '5s';
SET lock_timeout = '1s';
SET idle_in_transaction_session_timeout = '30s';
SET client_min_messages = error;
SET application_name = 'nano-pre-upgrade-check';
SET search_path = pg_catalog, public;
-- Rows hidden by a row security policy become an error, not "nothing found".
SET row_security = off;
\set ON_ERROR_STOP off

\if :{?format} \else \set format text \endif
\if :{?details} \else \set details no \endif
\if :{?details_hint} \else \set details_hint 'see docs/administration/upgrades.md' \endif
\if :{?engine} \else \set engine unknown \endif
\if :{?install_token} \else \set install_token none \endif
\if :{?install_shared} \else \set install_shared no \endif
\if :{?allowlist_off} \else \set allowlist_off no \endif
\if :{?allowlist_leftover} \else \set allowlist_leftover no \endif
\if :{?settings_incomplete} \else \set settings_incomplete no \endif
\if :{?log_filter_core} \else \set log_filter_core no \endif
\if :{?edge_lb} \else \set edge_lb none \endif
\if :{?install} \else \set install compose \endif
\if :{?api_service} \else \set api_service '<release>-api' \endif

SELECT :'engine' <> 'clickhouse' AS on_nano,
       :'engine' <> 'nano' AS on_vector,
       to_regclass('hunt_specs') IS NOT NULL AS has_hunts,
       to_regclass('agentlane_tokens') IS NOT NULL AS has_agentlane,
       to_regclass('marketplace_catalog') IS NOT NULL AS has_marketplace,
       to_regclass('bulk_feed_installs') IS NOT NULL AS has_bulk_feeds,
       to_regclass('integration_instances') IS NOT NULL AS has_collectors,
       current_setting('server_version_num')::int >= 160000 AS has_valid_input,
       to_regclass('soar_flows') IS NOT NULL AS has_soar,
       to_regclass('forged_parsers') IS NOT NULL AS has_forge
\gset

-- v2.7.6 ends at migration 451. A database with a later one already runs the
-- new version, and then this report would be about the past.
SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version BETWEEN 452 AND 8999999) AS already_new \gset
\if :{?already_new} \else \set already_new false \endif
\if :already_new
SELECT CASE WHEN :'format' = 'json'
            THEN '{"format": 1, "already_upgraded": true, "affected": 0, "not_checked": 0, "checks": [], "cannot_be_checked_here": []}'
            ELSE 'Pre-upgrade check: this database already has the new version. Nothing to check.' END;
\quit
\endif

-- '' means: the check did not finish.
\set r_text_lost '{"skip": "only with nano/spool"}'
\set r_install_token ''
\set r_install_token_weak ''
\set r_source_off ''
\set r_source_config ''
\set r_pubsub ''
\set r_azure ''
\set r_ip_allowlist ''
\set r_allowlist_leftover ''
\set r_edge_lb ''
\set r_permissions ''
\set r_hunt_scope ''
\set r_tenant_roles ''
\set r_agentlane ''
\set r_risk_fields ''
\set r_sql_functions ''
\set r_feed_url ''
\set r_query_syntax ''
\set r_parse_groks ''
\set r_lookup_retry ''
\set r_log_filter ''

-- :capped AS r_x FROM (SELECT line, row_number() OVER (ORDER BY ...) AS n FROM ...) c
\set capped 'SELECT jsonb_build_object(''total'', count(*), ''items'', COALESCE(jsonb_agg(left(line, 2000) ORDER BY n) FILTER (WHERE n <= 500), ''[]''))::text'

-- Shared SQL, used below as :stored_queries and :source_ever_deployed.
-- Only text is defined here; nothing runs yet.
SELECT $q$
    SELECT 'Detection rule' AS kind, name, query, false AS is_sql, dataset
      FROM detection_rules WHERE NOT COALESCE(archived, false)
    UNION ALL
    SELECT 'Saved search', name, query, query ~* '^[\s(]*(--|/\*|(select|with)\M)', NULL FROM saved_searches
    UNION ALL
    SELECT 'Library query', name, query, query ~* '^[\s(]*(--|/\*|(select|with)\M)', NULL
      FROM query_library WHERE NOT COALESCE(is_builtin, false)
    UNION ALL
    SELECT 'Report', name, source_query, source_query ~* '^[\s(]*(--|/\*|(select|with)\M)', NULL
      FROM report_definitions WHERE source_query IS NOT NULL
    UNION ALL
    SELECT 'Dashboard', d.name || ' (panel ' || COALESCE(NULLIF(p.value ->> 'title', ''), 'without a title') || ')',
           p.value ->> 'query', COALESCE(p.value ->> 'queryMode', '') = 'sql', NULL
      FROM dashboards d
     CROSS JOIN LATERAL jsonb_array_elements(
           CASE WHEN jsonb_typeof(d.panels) = 'array' THEN d.panels ELSE '[]'::jsonb END) AS p(value)
     WHERE p.value ->> 'query' IS NOT NULL
$q$ AS stored_queries_base,
$q$
    UNION ALL
    SELECT 'Hunt', pb.title, h.sweep_query, false, NULL
      FROM hunt_specs h JOIN playbooks pb ON pb.id = h.playbook_id WHERE h.sweep_query IS NOT NULL
$q$ AS stored_queries_hunts,
-- The same rule the new version uses: a source that was deployed once and is
-- switched off does not receive. One that never was deployed still does.
$q$ (ls.deployed OR ls.deployed_at IS NOT NULL OR ls.first_deployed_at IS NOT NULL
     OR EXISTS (SELECT 1 FROM log_source_deployments d
                 WHERE d.log_source_id = ls.id AND d.action IN ('deploy', 'undeploy')
                   AND d.status = 'success')) $q$ AS source_ever_deployed
\gset
\if :has_hunts
SELECT :'stored_queries_base' || :'stored_queries_hunts' AS stored_queries \gset
\else
\set stored_queries :stored_queries_base
\endif

-- 1. The install token (VECTOR_AUTH_TOKEN) on nano/spool ingest. Switched off by
-- an admin, itself or the source it is bound to: refused at once. Public, or in
-- strict mode without a source: an upgraded installation keeps it, with a warning.
\if :on_nano
SELECT jsonb_build_object('items', COALESCE(jsonb_agg(why || CASE WHEN :'install_shared' = 'yes'
               THEN '. nano''s own services use the same token, so it keeps working, with a warning in the log, until you set a separate NANO_INGEST_TOKEN'
               ELSE '' END) FILTER (WHERE off), '[]'))::text AS r_install_token,
       jsonb_build_object('items', COALESCE(jsonb_agg(why) FILTER (WHERE NOT off), '[]'))::text AS r_install_token_weak
  FROM (SELECT off, CASE
                 WHEN NOT enabled THEN 'The install token is switched off, and senders can still use it today'
                 WHEN off THEN 'The install token is bound to the log source "' || source || '", which is switched off'
                 WHEN public THEN 'The install token is a publicly known example value, so anyone can send logs with it'
                 ELSE 'The install token is in strict mode and is not bound to a log source'
               END AS why
          FROM (SELECT enabled, public, strict, source,
                       NOT enabled OR (source_off AND (strict OR public)) AS off
                  FROM (SELECT COALESCE(s.install_token_enabled, true) AS enabled,
                               :'install_token' = 'public' AS public,
                               COALESCE(s.install_token_mode, '') = 'strict' AS strict,
                               ls.name AS source,
                               ls.id IS NOT NULL AND NOT ls.enabled AND :source_ever_deployed AS source_off
                          FROM (VALUES (1)) one(row)
                          LEFT JOIN ingest_token_settings s ON true
                          LEFT JOIN log_sources ls ON ls.id = s.install_token_source_id
                         WHERE :'install_token' <> 'none') facts) token
         WHERE off OR public OR (strict AND source IS NULL)) found
\gset
\else
\set r_install_token '{"skip": "Vector already refuses these tokens"}'
\set r_install_token_weak '{"skip": "Vector already refuses these tokens"}'
\endif

-- 2. Tokens of sources that are switched off, and that somebody still uses.
:capped AS r_source_off FROM (SELECT
           'Log source "' || ls.name || '" is switched off, but its token "' || t.name || '" was last used on '
           || to_char(t.last_used_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC' AS line,
           row_number() OVER (ORDER BY t.last_used_at DESC, t.id) AS n
  FROM ingest_tokens t JOIN log_sources ls ON ls.id = t.source_id
 WHERE t.revoked_at IS NULL AND t.last_used_at IS NOT NULL
   AND NOT ls.enabled AND :source_ever_deployed) c
\gset

-- 3. Vector source configurations that a restart used to start.
\if :on_vector
:capped AS r_source_config FROM (SELECT
           'Source configuration "' || c.name || '" is switched on but not deployed' AS line,
           row_number() OVER (ORDER BY c.name, c.id) AS n
  FROM source_configurations c
 WHERE c.enabled AND NOT c.deployed
   AND COALESCE((SELECT d.status FROM source_configuration_deployments d
                  WHERE d.source_configuration_id = c.id
                  ORDER BY d.deployed_at DESC, d.id DESC LIMIT 1), '') NOT LIKE 'quarantin%') f
\gset
\else
\set r_source_config '{"skip": "only for installs with Vector"}'
\endif

-- 4. Pub/Sub endpoints. The address itself is not printed: it can hold a login.
:capped AS r_pubsub FROM (SELECT
           'Source configuration "' || name || '"' || CASE WHEN enabled THEN '' ELSE ' (switched off)' END AS line,
           row_number() OVER (ORDER BY name) AS n
  FROM (SELECT name, enabled, btrim(COALESCE(connection_config ->> 'endpoint', '')) AS endpoint
          FROM source_configurations WHERE config_type IN ('gcp_pubsub', 'pubsub')) c
 WHERE endpoint <> ''
   AND endpoint !~* '^https://(pubsub\.googleapis\.com|[a-z0-9-]+-pubsub\.googleapis\.com|pubsub\.[a-z0-9-]+\.rep\.googleapis\.com|pubsub\.p\.googleapis\.com|pubsub-[a-z0-9-]+\.p\.googleapis\.com)\.?(:443)?/?$') f
\gset

-- 5. Azure connection strings with a repeated part. Prints the part's name only.
:capped AS r_azure FROM (SELECT line, row_number() OVER (ORDER BY line) AS n FROM (SELECT DISTINCT
           'Source configuration "' || name || '" repeats ' ||
           CASE WHEN part ~ '^[a-z]{1,40}$' THEN '"' || part || '"' ELSE '(non-standard key)' END ||
           CASE WHEN enabled THEN '' ELSE ' (switched off)' END AS line
  FROM (SELECT c.name, c.enabled, f.field, lower(btrim(split_part(piece, '=', 1))) AS part
          FROM source_configurations c
         CROSS JOIN LATERAL (VALUES ('connection_string'), ('checkpoint_connection_string')) f(field)
         CROSS JOIN LATERAL unnest(string_to_array(c.connection_config ->> f.field, ';')) piece
         WHERE piece LIKE '%=%'
         GROUP BY c.id, c.name, c.enabled, f.field, 4 HAVING count(*) > 1) repeated) d) c
\gset

-- 6. IP allowlists that only hold private or loopback addresses. An address passes
-- when its own scope or "global" lists it. nano skips a row it cannot read, and so
-- does this check.
\if :has_valid_input
\set readable_cidr 'pg_input_is_valid(cidr, ''inet'')'
\else
\set readable_cidr 'cidr ~ ''^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(\\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}(/(3[0-2]|[12]?[0-9]))?|(::1|f[cd][0-9a-f]{2}:(:|([0-9a-f]{1,4}:){1,6}:))(/(12[0-8]|1[01][0-9]|[1-9]?[0-9]))?)$'''
\endif
\if :on_nano
SELECT CASE WHEN :'allowlist_off' = 'yes' THEN '{"skip": "the IP allowlist is off (NANO_IP_ALLOWLIST_DISABLED)"}'::jsonb ELSE (
    WITH readable AS MATERIALIZED (
        SELECT scope, cidr, CASE WHEN :readable_cidr THEN cidr::inet END AS net FROM ip_allowlists WHERE enabled
    ), rows AS (SELECT * FROM readable WHERE net IS NOT NULL
    ), scopes AS (
        SELECT scope FROM rows WHERE scope <> 'global' GROUP BY scope
        UNION ALL
        SELECT 'global' WHERE (SELECT count(DISTINCT scope) FROM rows WHERE scope <> 'global') < 3
                          AND EXISTS (SELECT 1 FROM rows WHERE scope = 'global')
    )
    SELECT jsonb_build_object('items', COALESCE(jsonb_agg(
               'The "' || scope || '" allowlist holds only ' ||
               CASE WHEN only_loopback THEN 'loopback' ELSE 'private' END || ' addresses: ' || cidrs ORDER BY scope), '[]'))
      FROM (SELECT s.scope,
                   bool_and(r.net <<= '127.0.0.0/8' OR r.net = '::1') AS only_loopback,
                   bool_and(r.net <<= ANY ('{127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,::1/128,fc00::/7,fe80::/10}'::inet[])) AS only_private,
                   left(string_agg(DISTINCT r.cidr, ', '), 160) AS cidrs
              FROM scopes s JOIN rows r ON r.scope IN (s.scope, 'global') GROUP BY s.scope) a
     WHERE only_private) END::text AS r_ip_allowlist
\gset
\else
\set r_ip_allowlist '{"skip": "only for nano/spool"}'
\endif

-- 6b. A line in .env that did nothing until now and that switches the allowlist off.
SELECT CASE WHEN :'allowlist_leftover' = 'yes'
            THEN '{"items": ["The .env file has NANO_IP_ALLOWLIST_DISABLED, and the running version does not use it"]}' ELSE '{"items": []}' END AS r_allowlist_leftover
\gset

-- 7. Helm: the edge on a load balancer without TLS.
SELECT (CASE :'edge_lb'
    WHEN 'live' THEN '{"items": ["The edge Service is a LoadBalancer, but your values do not ask for one"]}'
    WHEN 'removed' THEN '{"items": ["The edge Service is a LoadBalancer, and your values set edge.keepExistingLoadBalancer=false"]}'
    WHEN 'configured' THEN '{"items": ["Your values set edge.serviceType=LoadBalancer"]}'
    WHEN 'unknown' THEN '{"items": ["Your values do not ask for a load balancer, and this run cannot see whether the edge Service has one. Look with: kubectl get service"]}'
    ELSE '{"items": []}' END) AS r_edge_lb
\gset

-- 8. Custom roles and API keys that lose something, with the right to add.
SELECT EXISTS (SELECT 1 FROM custom_enrichments WHERE config::text ~* '"private_key"\s*:\s*"') AS has_inline_key \gset
-- Every place the new version looks for credentials of an integration: the entry, a
-- secret in its config, the connection of a feed, and (enterprise) a collector.
\if :has_marketplace
SELECT $q$ EXISTS (SELECT 1 FROM marketplace_catalog WHERE credentials_encrypted IS NOT NULL
     OR config::text ~* '"(sasl_password|secret_access_key|session_token|credentials_json|connection_string|checkpoint_connection_string|azure_client_secret|key_content|token|api_key|password|client_secret|valid_tokens|secret|secret_key|private_key|passphrase|auth_token|bearer_token|access_token|refresh_token)"\s*:\s*("[^"]|\[\s*")') $q$ ||
       CASE WHEN :'has_bulk_feeds' = 't' THEN $q$ OR EXISTS (SELECT 1 FROM bulk_feed_installs WHERE connection_id IS NOT NULL) $q$ ELSE '' END ||
       CASE WHEN :'has_collectors' = 't' THEN $q$ OR EXISTS (SELECT 1 FROM integration_instances WHERE credentials_encrypted IS NOT NULL) $q$ ELSE '' END AS feed_credentials
\gset
SELECT :feed_credentials AS has_feed_credentials \gset
\endif
\if :{?has_inline_key} \else \set has_inline_key true \endif
\if :{?has_feed_credentials} \else \set has_feed_credentials :has_marketplace \endif
WITH rule(needs_now, needs_new, keeps, applies) AS (VALUES
    ('search:save', 'search:share', 'sharing saved searches and changing the query library', true),
    ('source_configs:edit', 'source_configs:deploy', 'starting a source configuration, or changing one that nano took out of service', :'on_vector'::boolean),
    ('enrichments:configure', 'credentials:edit', 'changing where an enrichment with stored credentials connects to', :'has_feed_credentials'::boolean),
    ('enrichments:custom:create', 'credentials:use', 'changing or testing an enrichment that holds a private key', :'has_inline_key'::boolean),
    ('parsers:edit', 'log_sources:deploy', 'activating a draft log source by promoting a parser', :'on_nano'::boolean AND :'has_forge'::boolean),
    ('soar:view', 'hunts:view', 'seeing and approving flow runs that a hunt started', :'has_soar'::boolean),
    ('soar:view', 'prevalence:view', 'seeing and approving flow runs that a behavior baseline started', :'has_soar'::boolean),
    ('notebooks:view', 'cases:view', 'opening the notebook of a case', true),
    ('cases:comment', 'cases:edit', 'adding action and attachment entries to a case through the API', true)
), holder(who, perms, has_owner) AS (
    SELECT 'Role "' || r.name || '"', array_agg(p.permission_id::text), true
      FROM roles r JOIN role_permissions p ON p.role_id = r.id
     WHERE NOT r.is_system AND r.name NOT ILIKE 'mssp:%' GROUP BY r.id, r.name
    UNION ALL
    SELECT 'API key "' || name || '"', permissions, created_by IS NOT NULL
      FROM api_keys WHERE enabled AND (expires_at IS NULL OR expires_at > now())
), lost AS (
    SELECT who, 'add ' || needs_new || ' to keep ' || string_agg(keeps, ' and ' ORDER BY keeps) AS what
      FROM holder JOIN rule ON applies AND needs_now = ANY (perms) AND NOT perms && ARRAY[needs_new, '*']
     GROUP BY who, needs_new
    UNION ALL
    SELECT who, 'create it again from a user account to keep the live event stream of cases'
      FROM holder WHERE NOT has_owner AND perms && ARRAY['cases:view', '*']
    UNION ALL
    SELECT 'Role "' || r.name || '"', 'its name alone no longer gives rights over the parsers of every tenant. To keep them, add '
           || string_agg(n.perm, ', ' ORDER BY n.perm)
      FROM roles r CROSS JOIN unnest('{parsers:edit,source_scopes:view_all,settings:system,users:edit,roles:edit,apikeys:create,apikeys:edit,audit:view}'::text[]) n(perm)
     WHERE NOT r.is_system AND lower(r.name) IN ('admin', 'super_admin')
       AND NOT EXISTS (SELECT 1 FROM role_permissions p WHERE p.role_id = r.id AND p.permission_id IN (n.perm, '*'))
     GROUP BY r.id, r.name
)
:capped AS r_permissions
  FROM (SELECT line, row_number() OVER (ORDER BY line) AS n FROM (SELECT who || ': ' || string_agg(what, '; ' ORDER BY what) AS line FROM lost GROUP BY who) lines) c
\gset

-- 9. Hunt managers who may not read every log source.
\if :has_hunts
:capped AS r_hunt_scope FROM (SELECT 'Role "' || r.name || '"' AS line, row_number() OVER (ORDER BY r.name) AS n
  FROM roles r
 WHERE EXISTS (SELECT 1 FROM restricted_source_types)
   AND EXISTS (SELECT 1 FROM role_permissions p WHERE p.role_id = r.id AND p.permission_id = 'hunts:manage')
   AND NOT EXISTS (SELECT 1 FROM role_permissions p WHERE p.role_id = r.id AND p.permission_id IN ('source_scopes:view_all', '*'))) c
\gset
\else
\set r_hunt_scope '{"skip": "this edition has no hunts"}'
\endif

-- 10. Roles that limit people to one tenant.
:capped AS r_tenant_roles
  FROM (SELECT 'Role "' || name || '"' AS line, row_number() OVER (ORDER BY name) AS n FROM roles WHERE name ILIKE 'tenant:%') c
\gset

-- 11. Agent Lane tokens of people who cannot sign in.
\if :has_agentlane
:capped AS r_agentlane FROM (SELECT
           'Agent Lane token "' || t.name || '": the account of its owner is ' ||
           CASE WHEN u.id IS NULL THEN 'deleted' WHEN u.status = 'active' THEN 'locked' ELSE u.status END ||
           COALESCE(', last used on ' || to_char(t.last_used_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') || ' UTC', ', never used') AS line,
           row_number() OVER (ORDER BY t.last_used_at DESC NULLS LAST, t.name, t.id) AS n
  FROM agentlane_tokens t LEFT JOIN users u ON u.id = t.owner_id
 WHERE t.revoked_at IS NULL AND t.expired_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now())
   AND ((u.id IS NULL AND lower(t.purpose) NOT IN ('hunts', 'internal'))
        OR u.status <> 'active' OR u.locked_until > now())) c
\gset
\else
\set r_agentlane '{"skip": "this version has no Agent Lane"}'
\endif

-- 12. Rules that read a risk field nothing in the query writes.
-- A field counts as written by `| risk`, or as the target of eval, rename, `as`,
-- by, top, rare, lookup or a named group in rex.
:capped AS r_risk_fields FROM (SELECT 'Detection rule "' || name || '" reads ' || fields AS line, row_number() OVER (ORDER BY name) AS n
  FROM (SELECT r.name, string_agg(f.field, ', ' ORDER BY f.field) AS fields
          FROM detection_rules r
         CROSS JOIN (VALUES ('raw_risk_score'), ('risk_weight'), ('risk_entity'), ('risk_entity_field'),
                            ('risk_entity_type'), ('risk_factors')) f(field)
         WHERE NOT COALESCE(r.archived, false) AND r.query ~* '\mrisk_|\mraw_risk_score\M'
           AND COALESCE(r.dataset, '') <> 'risk' AND r.query !~* '\mdataset\s*=\s*"?risk\M'
           AND r.query ~* ('\m' || f.field || '\M')
           AND r.query !~* ('(\meval\M|,)\s*["`]?' || f.field || '["`]?\s*=[^=]')
           AND r.query !~* ('\mas\s+["`]?' || f.field || '\M')
           AND r.query !~* ('\|\s*(stats|chart|timechart|top|rare)\M[^|]*\m' || f.field || '\M')
           AND r.query !~* ('\|\s*lookup\M[^|]*\moutput(new)?\M[^|]*\m' || f.field || '\M')
           AND r.query !~* ('\(\?P?<' || f.field || '>')
           AND NOT (r.query ~* '\|\s*risk\M' AND f.field IN ('raw_risk_score', 'risk_entity', 'risk_factors'))
           AND NOT (r.query ~* '\|\s*risk\M[^|]*\mweight\s*=' AND f.field = 'risk_weight')
           AND NOT (r.query ~* '\|\s*risk\M[^|]*\mentity\s*=' AND f.field = 'risk_entity_field')
         GROUP BY r.id, r.name) found) c
\gset

-- 13. SQL functions the new version refuses. Strings and comments are taken out in
-- one pass, so the first one that opens counts: a quote inside a comment is not a
-- string, and "--" inside a string is not a comment. PostgreSQL gives a pattern
-- with "|" one greediness (always the longest match), so ".*?" would run to the
-- last "*/": each part below can only match up to its own end. A comment with
-- another one inside is not matched at all, so it counts as still open. Names in double
-- quotes stay. If anything is still open after that, or the text uses $tag$
-- strings, the whole text is searched as it is: better one hit too many.
\if :on_nano
:capped AS r_sql_functions FROM (SELECT line, row_number() OVER (ORDER BY line) AS n
  FROM (SELECT kind || ' "' || name || '" may call ' || string_agg(DISTINCT m[1] || '()', ', ') AS line
          FROM (:stored_queries) s
         CROSS JOIN LATERAL (SELECT $re$("(?:[^"]|"")*")|\me'(?:[^'\\]|\\.|'')*'|'(?:[^']|'')*'|--[^\n]*|/\*(?:[^*/]|/+[^*/]|\*+[^*/])*\*+/$re$ AS quoted) p
         CROSS JOIN LATERAL regexp_matches(lower(regexp_replace(s.query, p.quoted, ' \1', 'gi') ||
                                                 CASE WHEN regexp_replace(s.query, p.quoted, ' ', 'gi') ~ '[''"]|/\*|\*/|\$[^[:space:]''"]*\$'
                                                      THEN ' ' || s.query ELSE '' END),
                                           '\m([a-z_][a-z0-9_]*)"?\s*\(', 'g') m
         WHERE s.is_sql AND (m[1] = ANY (string_to_array(
               'array_reduce array_resize bitstring can_cast_implicitly cast_to_type col_description combine constant_or_null '
               'create_sort_key current_catalog current_connection_id current_database current_query current_query_id '
               'current_role current_schema current_schemas current_setting current_transaction_id currval '
               'damerau_levenshtein finalize format_pg_type format_type from_json from_json_strict get_block_size get_type '
               'getenv getvariable glob in_search_path invoke is_histogram_other_bin json_contains json_deserialize_sql '
               'json_serialize_plan json_serialize_sql json_transform json_transform_strict list_reduce list_resize '
               'make_type nextval obj_description pg_get_constraintdef pg_get_expr pg_get_viewdef pg_sleep '
               'pg_postmaster_start_time reduce replace_type setseed setval shobj_description sleep_ms stats '
               'to_aggregate_state txid_current unpivot_list vector_type version write_log', ' '))
               OR m[1] ~ '^(duckdb_|pragma_|read_|variant_|st_|has_[a-z_]+_privilege$|parquet_|sniff_)')
         GROUP BY kind, name) found) c
\gset
\else
\set r_sql_functions '{"skip": "only for nano/spool"}'
\endif

-- 14. `ioc in feed("https://...")`.
:capped AS r_feed_url FROM (SELECT line, row_number() OVER (ORDER BY line) AS n
  FROM (SELECT DISTINCT kind || ' "' || name || '"' AS line FROM (:stored_queries) s
         WHERE query ~* '\mfeed\s*\(\s*["'']?https?://') found) c
\gset

-- 15. Query text the new parser refuses: a quote after = that is never closed,
-- and not(a, b) with two values. Closed strings are taken out first.
:capped AS r_query_syntax FROM (SELECT line, row_number() OVER (ORDER BY line) AS n
  FROM (SELECT DISTINCT kind || ' "' || name || '": ' ||
               CASE WHEN bare ~ '=\s*["'']' THEN 'a quote is opened and never closed' ELSE 'not(...) has two values' END AS line
          FROM (SELECT kind, name, regexp_replace(query, '"(\\.|[^"\\])*"|''(\\.|[^''\\])*''', ' x ', 'g') AS bare
                  FROM (:stored_queries) q WHERE NOT is_sql) s
         WHERE bare ~ '=\s*["'']' OR bare ~* '\mnot\s*\(\s*[a-z0-9_.]+\s*,\s*[a-z0-9_.]+\s*\)') found) c
\gset

-- For 0 and 16. :reads_files: does the VRL in "code" give parse_groks a pattern
-- file? Strings become "", and comments a space. A string that is never closed goes to
-- the end of the text: a search from each quote would run into the time limit.
-- The argument has a name, or it is the fourth one after a list and an object. An
-- empty list is still accepted.
-- :plan_steps: the steps of a processing plan (v), which are JSON in its first
-- line, or NULL. v2.7.6 does not run a plan when the rest of the text (:plan_body)
-- was changed. Before PostgreSQL 16, text that is not JSON ends the query, so only
-- item 0 reads the steps there, and item 16 can still name the other parsers.
SELECT $q$ CASE WHEN strpos(code, 'parse_groks') > 0 THEN
             regexp_replace(regexp_replace(code, $re$(#[^\n]*)|"(?:[^"\\]|\\.)*(?:"|\\?$)|\m[rst]'(?:[^'\\]|\\.)*(?:'|\\?$)$re$, '\1""', 'g'), '#[^\n]*', ' ', 'g')
             ~ $re$\malias_sources\s*:(?!\s*\[\s*\])|\mparse_groks!?\s*\([^][{},]*,\s*(?:patterns\s*:\s*)?\[[^][]*\]\s*,\s*(?:aliases\s*:\s*)?\{[^{}]*\}\s*,\s*\[(?!\s*\])$re$
           ELSE false END $q$ AS reads_files,
       $q$ starts_with(v.parser_vrl, '# nano-pipe-v2 ') $q$ AS is_plan,
       $q$ substr(v.parser_vrl, strpos(v.parser_vrl, E'\n') + 1) = E'# Processing plan compiled by Nano at publication.\nnano_pipe_plan_v2()' $q$ AS plan_body
\gset
SELECT $q$ CASE WHEN $q$ || :'plan_body' || $q$ THEN
             CASE WHEN $q$ || CASE WHEN :'has_valid_input'::boolean
                                   THEN $q$ pg_input_is_valid(split_part(substr(v.parser_vrl, 16), E'\n', 1), 'jsonb') $q$ ELSE 'true' END || $q$ THEN
               CASE WHEN jsonb_typeof(split_part(substr(v.parser_vrl, 16), E'\n', 1)::jsonb -> 'steps') = 'array'
                    THEN split_part(substr(v.parser_vrl, 16), E'\n', 1)::jsonb -> 'steps' END END END $q$ AS plan_steps
\gset
SELECT CASE WHEN :'has_valid_input'::boolean THEN :'plan_steps' || 'IS NULL' ELSE 'NOT ' || :'plan_body' END AS plan_unreadable \gset

-- 0. nano/spool: running parsers that the new version refuses. It then withholds
-- the text of their events, because the parser could be one that masks secrets.
-- This item stops an upgrade, so it lists only what is sure: the version that runs
-- (should_reconcile_as_nanostore_pipeline in v2.7.6, which does not look at
-- "deployed"), and no plan with a step that only Vector has. Item 16 lists the rest.
\if :on_nano
\set r_text_lost ''
:capped AS r_text_lost FROM (SELECT 'Log source "' || ls.name || '"' AS line, row_number() OVER (ORDER BY ls.name, ls.id) AS n
  FROM log_sources ls JOIN log_source_versions v ON v.log_source_id = ls.id AND v.is_active
 CROSS JOIN LATERAL (SELECT :is_plan AS plan, CASE WHEN ls.enabled AND ls.kind = 'log' AND :is_plan THEN :plan_steps END AS steps,
                            v.extension_enabled AND btrim(COALESCE(v.extension_vrl, '')) <> '' AS extended) k
 WHERE ls.enabled AND ls.kind = 'log'
   AND (k.plan OR k.extended OR v.change_reason IS DISTINCT FROM 'forged via ocsf-forge')
   AND (NOT k.plan OR k.steps IS NOT NULL)
   AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(k.steps) step
                    WHERE step ->> 'enabled' = 'true' AND step ->> 'kind' IN ('dedupe', 'combine', 'route', 'split'))
   AND EXISTS (SELECT 1 FROM (
           SELECT v.parser_vrl AS code WHERE NOT k.plan
           UNION ALL SELECT v.extension_vrl WHERE k.extended
           UNION ALL SELECT unnest(ARRAY[step ->> 'condition', step -> 'config' ->> CASE step ->> 'kind'
                                         WHEN 'vrl' THEN 'code' WHEN 'filter' THEN 'predicate' WHEN 'sample' THEN 'exempt' END])
             FROM jsonb_array_elements(k.steps) step WHERE step ->> 'enabled' = 'true') programs
        WHERE :reads_files)) c
\gset
\endif

-- 16. Parsers that read grok patterns from a file on the server. Vector skips a
-- refused extension, and a refused sampling condition switches sampling off.
\if :has_forge
SELECT $q$ UNION SELECT 'Generated parser "' || name || '"' FROM forged_parsers WHERE yaml_body ~ '\malias_sources\M' $q$ AS forged_groks \gset
\else
\set forged_groks ''
\endif
:capped AS r_parse_groks FROM (SELECT line, row_number() OVER (ORDER BY line) AS n
  FROM (SELECT 'Log source "' || ls.name || '"' ||
               CASE WHEN bool_or(part = 'plan') THEN ': its processing plan could not be read' WHEN bool_or(part = 'parser') THEN ''
                    WHEN bool_or(part = 'extension') THEN CASE WHEN :'on_nano'::boolean THEN '' ELSE ': only its extension stops, the parser goes on' END
                    WHEN bool_or(part = 'sampling') THEN ': only its sampling condition stops, so every event is stored'
                    ELSE ': its enrichment program stops' END AS line
          FROM log_sources ls LEFT JOIN log_source_versions v ON v.log_source_id = ls.id AND v.is_active
         CROSS JOIN LATERAL (VALUES ('parser', ls.parser_vrl), ('parser', v.parser_vrl), ('enrichment', ls.normalize_vrl),
                                    ('extension', CASE WHEN ls.extension_enabled THEN ls.extension_vrl END),
                                    ('extension', CASE WHEN v.extension_enabled THEN v.extension_vrl END),
                                    ('sampling', CASE WHEN :'on_vector'::boolean THEN ls.sampling_exclude_condition END),
                                    ('plan', CASE WHEN :'on_nano'::boolean AND ls.enabled AND :is_plan THEN v.parser_vrl END)) p(part, code)
         WHERE CASE WHEN part = 'plan' THEN code IS NOT NULL AND :plan_unreadable
                    ELSE code ~ '\malias_sources\M' OR :reads_files END
         GROUP BY ls.id, ls.name
        :forged_groks) found
 WHERE NOT COALESCE(NULLIF(:'r_text_lost', '')::jsonb -> 'items' ? line, false)) c
\gset

-- 17. Lookup schedules above the new retry limits.
:capped AS r_lookup_retry FROM (SELECT
           'Schedule "' || name || '": ' || retry_max || ' retries, ' || retry_delay_secs || ' seconds apart' AS line,
           row_number() OVER (ORDER BY name, id) AS n
  FROM scheduled_jobs
 WHERE enabled AND (retry_max > 10 OR retry_delay_secs > 900 OR retry_max::bigint * retry_delay_secs > 900)) c
\gset

-- 18. RUST_LOG.
SELECT CASE WHEN :'log_filter_core' = 'yes'
            THEN '{"items": ["RUST_LOG names nanosiem_core, but not nanosiem_rules"]}' ELSE '{"items": []}' END AS r_log_filter
\gset

-- ---------------------------------------------------------------------------
-- The report. `result` is '' when a check did not finish.
WITH checks(ord, id, result, title, what_happens, what_to_do, how_to_go_back) AS (VALUES
    (0, 'event_text_lost', :'r_text_lost', 'nano will not keep the text of these events',
     'With nano/spool, the new version refuses a parser that reads patterns from a file (alias_sources in parse_groks). From the upgrade on, it stores "[withheld: ...]" and a hash in place of each event of these log sources. You cannot get that text back.' || CASE WHEN :'engine' = 'unknown' THEN ' With Vector, the raw text is kept, and only the parsed fields are missing.' ELSE '' END,
     'Move the patterns into "aliases" in the parser or its extension, and publish it. Then run the upgrade again.',
     'Publish the corrected parser. New events are stored again. The text of those that arrived in between is lost.'),
    (1, 'install_token', :'r_install_token', 'Senders that use the install token will be refused',
     'nano answers 401 to senders that use the install token (VECTOR_AUTH_TOKEN). Their logs are not stored.',
     'Before you upgrade, give each sender its own token on Log Sources > Credentials.',
     'Switch the install token, or its log source, on again.'),
    (1.5, 'install_token_weak', :'r_install_token_weak', 'The install token still works, but change it soon',
     'Senders that use the install token (VECTOR_AUTH_TOKEN) keep working after this upgrade, and System Health shows a warning. A later release will refuse the token. New installations already do.',
     'Give each sender its own token on Log Sources > Credentials, or bind the install token to its log source. If the token is public, also set a new random VECTOR_AUTH_TOKEN.',
     'Nothing to undo: this upgrade does not cut off these senders.'),
    (2, 'source_off', :'r_source_off', 'Log sources that are switched off will stop receiving',
     'nano now refuses the tokens of a log source that is switched off, on every way in. Logs that still arrive are not stored.',
     'Switch the log source on if you want its logs. If not, stop the sender.',
     'Switch the log source on. Its tokens work again without a new token.'),
    (3, 'source_config', :'r_source_config', 'Source configurations that will not start by themselves',
     'A restart, so also this upgrade, no longer starts a source configuration that is switched on but not deployed.',
     'Open the source configuration and deploy it if you need its logs.',
     'Deploy it at any time. Nothing is deleted.'),
    (4, 'pubsub_endpoint', :'r_pubsub', 'Pub/Sub sources with an address outside googleapis.com will stop',
     'nano no longer connects to a Pub/Sub endpoint that is not Google''s. The source stops pulling. Messages wait in your subscription for as long as it keeps them.',
     'Empty the endpoint field, or enter a Google address such as https://pubsub.googleapis.com.',
     'There is no switch to allow another address. Pulling starts again when the address is a Google one.'),
    (5, 'azure_connection_string', :'r_azure', 'Azure sources with a repeated part in the connection string will stop',
     'nano refuses a connection string that has the same part twice. The source stops pulling.',
     'Copy the connection string from the Azure portal again and save it.',
     'Save a corrected connection string. Pulling starts again.'),
    (6, 'ip_allowlist', :'r_ip_allowlist', 'An IP allowlist may lock people out',
     'nano now sees the real address of each user, not the address of its own proxy. If the list holds only the proxy''s address, nobody gets in.',
     'Add the real addresses of your users before you upgrade. If the list already holds them (for example an office network), do nothing.' ||
     CASE :'install' WHEN 'helm-nanosiem' THEN ' With an Ingress in front, also set edge.trustedProxyCidrs.'
          WHEN 'helm-nano' THEN ' With an Ingress in front, also set nano.trustedProxyCidrs.' ELSE '' END,
     'nano always lets in requests from inside its own API container. ' ||
     CASE :'install' WHEN 'helm-nanosiem' THEN 'Run "kubectl port-forward svc/' || :'api_service' || ' 3000:3000" and correct the list through http://localhost:3000. Or set ipAllowlistDisabled=true and upgrade again, correct the list, and set it back.'
          WHEN 'helm-nano' THEN 'Run "kubectl port-forward svc/' || :'api_service' || ' 3000:3000" and correct the list through http://localhost:3000. Or set nano.ipAllowlistDisabled=true and upgrade again, correct the list, and set it back.'
          ELSE 'Run "docker exec -it <API container> curl ... http://localhost:3000/api/settings/ip-allowlist" to correct the list. Or add NANO_IP_ALLOWLIST_DISABLED=true to .env, run "scripts/nano restart", correct the list, and remove the line again. v2.7.6 does not read that line on Docker Compose.' END ||
     ' The documentation page "IP allowlist" has the details under "Getting back in".'),
    (6.5, 'ip_allowlist_leftover', :'r_allowlist_leftover', 'The upgrade will turn your IP allowlist off',
     'Your .env file has a line NANO_IP_ALLOWLIST_DISABLED. Until now Docker Compose ignored it. The new version reads it, turns the IP allowlist off, and then any address can reach nano.',
     'Remove the line from .env on every server before you upgrade. If this report also says that an IP allowlist may lock people out, correct the list first.',
     'Remove the line and run "scripts/nano restart". The allowlist is on again.'),
    (7, 'edge_load_balancer', :'r_edge_lb', 'The edge may be open on a load balancer without TLS',
     CASE WHEN :'edge_lb' = 'removed' THEN 'This upgrade removes the load balancer of the edge, because edge.keepExistingLoadBalancer is false. Users and senders that connect through it are cut off at once.'
          ELSE 'The chart no longer asks for a load balancer, because the edge speaks plain HTTP. "helm upgrade" keeps the one you have. GitOps tools and "helm template" cannot see it and remove it, and then users and senders are cut off.' END,
     CASE WHEN :'edge_lb' = 'removed' THEN 'If you still need it, remove that value before you upgrade. ' ELSE 'With GitOps, set edge.serviceType=LoadBalancer before you upgrade if you still need it. ' END ||
     'Then move users to ingress and senders to ingestIngress, both with TLS.',
     'Set edge.serviceType=LoadBalancer and upgrade again. The address can change.'),
    (8, 'permissions', :'r_permissions', 'Custom roles and API keys that can do less',
     'Some actions now need one more right. These roles and keys do not have it.',
     'Add the right in Settings > Roles, or make a new API key with it. Leave it out if the role should not have it.',
     'Add the right at any time. It works on the next request.'),
    (9, 'hunt_access', :'r_hunt_scope', 'Some people can no longer change hunts',
     'A hunt reads every log source. People who may not read every source can no longer create or change hunts, run recon or import hunts. Hunts that exist keep running.',
     'Ask somebody with access to every source to change hunts, or give the role source_scopes:view_all.',
     'Give the role source_scopes:view_all, or give its group access to each restricted source.'),
    (10, 'tenant_roles', :'r_tenant_roles', 'People with a tenant role will see and change less',
     'They see only detection rules, SOAR connections and accounts of their own tenant. Shared rules without a tenant no longer appear for them, and they can no longer change settings for the whole installation.',
     'Add the tag "tenant:<name>" to rules they must see. Keep one administrator without a tenant role.',
     'Remove the tenant role from a person who must work on the whole installation.'),
    (11, 'agent_lane_owner', :'r_agentlane', 'Agent Lane tokens that will stop working',
     'A token now works only while the account that made it is active. These tokens get 401.',
     'Make a new token from an active account and put it in the tool that uses it.',
     'Unlock or enable the account. A token of a deleted account cannot be used again.'),
    (12, 'risk_fields', :'r_risk_fields', 'Detection rules that take the risk score from the event',
     'nano ignores risk fields that come with an event, so a sender cannot change a rule''s score. The rule still runs, with its own score and entity.',
     'If the value should count, write it in the query, for example: | eval raw_risk_score=vendor_score',
     'Add the eval line at any time. It counts from the next run.'),
    (13, 'sql_functions', :'r_sql_functions', 'SQL that may be affected: some functions are no longer allowed',
     'If the query calls such a function, it stops with an error that names the function. Functions that read settings, files or the catalog are refused, and so are list_reduce and similar ones.',
     'Open each query and look for the function. If it is only a word in a text or a comment, do nothing. If not, change the query. For example, use list_sum or list_aggregate instead of list_reduce, and json_extract instead of json_transform.',
     'There is no switch. Your query text is kept, so you can correct it later.'),
    (14, 'feed_url', :'r_feed_url', 'Queries that may download a list from a web address',
     'ioc in feed("https://...") no longer downloads. The query finds nothing from that list.',
     'Add the list as a feed or a lookup table and use its name.',
     'There is no switch. Your query text is kept.'),
    (15, 'query_syntax', :'r_query_syntax', 'Queries that may be refused',
     'nano now refuses a query with a quote that is never closed, and not(...) with two values. A detection rule with such a query stops finding events.',
     'Open it in the editor, correct the text and save it. You can do that before the upgrade.',
     'Correct and save it after the upgrade. The text is kept.'),
    (16, 'parse_groks_files', :'r_parse_groks', 'Parsers that read patterns from a file',
     CASE WHEN :'engine' = 'nano' THEN 'parse_groks no longer accepts alias_sources. nano found that in these, or could not read them, and it is not sure that they use it or that they run. If one does, nano will not keep the text of its events.'
          ELSE 'parse_groks no longer accepts alias_sources. From the upgrade on, the events of these log sources are stored unparsed, until you move the patterns into "aliases". With Vector, the raw text is kept. The list says so if only a part of a log source stops.' END,
     'Do this before you upgrade: put the patterns in the parser itself, in "aliases", and deploy it.',
     'There is no switch. Move the patterns into "aliases" and deploy the parser. Then new events are parsed again.'),
    (17, 'lookup_retries', :'r_lookup_retry', 'Lookup schedules that retry less',
     'One run now makes at most 10 retries and waits at most 15 minutes in total. The schedule keeps working.',
     'A longer delay or more retries can no longer be saved. Do nothing, unless the server is often away for longer. Then run the schedule more often.',
     'There is no switch.'),
    (18, 'log_filter', :'r_log_filter', 'Log lines of the detection engine will be missing',
     'The detection engine now logs as nanosiem_rules. Your RUST_LOG setting does not name it.',
     'Add nanosiem_rules with the same level to RUST_LOG.',
     'Change RUST_LOG and restart nano.')
), parsed AS (
    SELECT c.*, CASE WHEN c.result <> '' THEN c.result::jsonb END AS r,
           :'settings_incomplete' = 'yes' AND id IN ('install_token', 'install_token_weak', 'ip_allowlist_leftover', 'log_filter') AS needs_settings
      FROM checks c
), state AS (
    SELECT p.*,
           CASE WHEN r IS NULL THEN 'not_checked' WHEN r ? 'skip' THEN 'not_needed'
                WHEN jsonb_array_length(r -> 'items') > 0 THEN 'affected'
                WHEN needs_settings THEN 'not_checked' ELSE 'clear' END AS status,
           r IS NOT NULL AND needs_settings AS no_settings,
           COALESCE((r ->> 'total')::bigint, jsonb_array_length(r -> 'items'), 0) AS total,
           -- Names come from people: no control characters, also not the 8-bit ones, and
           -- nothing that changes the direction or the line of the text around it.
           COALESCE((SELECT jsonb_agg(left(regexp_replace(i.value, '[\u0001-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]+', ' ', 'g'), 2000) ORDER BY i.n)
                       FROM jsonb_array_elements_text(r -> 'items') WITH ORDINALITY i(value, n) WHERE i.n <= 500), '[]') AS items
      FROM parsed p
), elsewhere(ord, id, look) AS (VALUES
    (1, 'edge_app_tokens', 'Hosted (Cloudflare) app tokens: a token that sends to /v1/direct-ocsf without the direct_ocsf mode gets 403 from now on. The modes are stored on the edge, not in this database. Look at the mode of each app token there.'),
    (2, 'encrypted_credentials', 'Stored credentials are encrypted: if a Pub/Sub key has a token_uri outside googleapis.com, or an Azure connection string saved as a credential repeats a part, that source stops. Look at those credentials where you made them.'),
    (3, 'risk_fields_in_events', 'Risk fields that arrive inside events: nano ignores them now, also for rules that do not name them. Look at rules whose score comes from the sender.'),
    (4, 'deep_queries', 'Very long or deeply nested queries, and SQL that builds very long texts or series: nano refuses them with a message. Open your largest rules and dashboards after the upgrade.'),
    (5, 'soar_event_values', 'SOAR flow searches: a value from an event now matches only itself. Look at flows that expect a * or an IP range such as 10.0.0.0/8 inside an event value.'),
    (6, 'parser_memory', 'Hand-written parsers, extensions, sampling conditions, pipelines, enrichment programs and identity normalizers: one that needs more than 128 MiB of memory to compile can no longer be saved, published, imported or reverted to, until it is smaller. If it is already published, it goes on running. The largest parser that comes with nano needs about 26 MiB. After the upgrade, save your largest one again to test it.'),
    (7, 'syslog_pipelines', 'Syslog events that your own pipeline handles no longer get the syslog host added afterwards. Look at pipelines that read syslog.'),
    (8, 'sso', 'Switching off or deleting a sign-in provider now signs out everyone who uses it. Check that a local administrator can sign in first.'),
    (9, 'large_files', 'Uploads and lookup files with more than 1,000,000 records or 10,000 columns are refused. Look at the size of the files you load.'),
    (12, 'vector_summaries', 'Vector-to-nano senders: one push whose summary metrics expand past 512 MiB is refused. Look at senders that push many summary metrics at once, and make their batches smaller.'),
    (10, 'ai_rulings', 'Replacing another person''s ruling on an AI verdict now needs settings:system. The built-in Editor role does not have it, so an administrator must do it.'),
    (13, 'direct_pipelines', 'nano/spool pipelines that you sent straight to its internal API are not in this database. If one uses parse_groks with alias_sources, move the patterns into "aliases" first, or nano will not keep the text of its events.'),
    (11, 'legacy_kubernetes', 'The old plain Kubernetes manifests: the Vector port 6000 is closed to other pods. Read their README if a sender uses it.')
), report AS (
    SELECT (SELECT count(*) FROM state WHERE status = 'affected') AS affected,
           (SELECT count(*) FROM state WHERE status = 'not_checked') AS unfinished,
           :'settings_incomplete' = 'yes' OR EXISTS (SELECT 1 FROM state WHERE status = 'not_checked') AS incomplete,
           (SELECT count(*) FROM state WHERE status IN ('affected', 'clear')) AS done,
           (SELECT count(*) FROM elsewhere) AS manual,
           :'engine' = 'nano' AND EXISTS (SELECT 1 FROM state WHERE id = 'event_text_lost' AND status = 'affected') AS wait
)
SELECT CASE WHEN :'format' = 'json' THEN (
    SELECT jsonb_pretty(jsonb_build_object(
        'format', 1, 'engine', :'engine', 'affected', r.affected, 'not_checked', r.unfinished, 'incomplete', r.incomplete, 'do_not_upgrade_yet', r.wait,
        'checks', (SELECT jsonb_agg(jsonb_build_object('id', id, 'status', status, 'title', title, 'count', total,
                     'items', items, 'what_happens', what_happens, 'what_to_do', what_to_do,
                     'how_to_go_back', how_to_go_back) || CASE WHEN r ? 'skip' THEN jsonb_build_object('reason', r -> 'skip')
                          WHEN status = 'not_checked' AND no_settings THEN jsonb_build_object('reason', 'the settings of some servers could not be read')
                          ELSE '{}' END ORDER BY ord) FROM state),
        'cannot_be_checked_here', (SELECT jsonb_agg(jsonb_build_object('id', id, 'look_at', look) ORDER BY ord) FROM elsewhere)))
      FROM report r)
ELSE (
    SELECT concat_ws(E'\n',
        -- scripts/nano upgrade and install.sh stop when the report starts with these words.
        CASE WHEN r.wait THEN 'Pre-upgrade check: DO NOT UPGRADE YET. nano would lose the text of some events. See item 1.' END,
        CASE WHEN r.incomplete
             THEN 'Pre-upgrade check: INCOMPLETE. ' || r.unfinished || ' of ' || (r.done + r.unfinished) || ' checks could not be made, and '
                  || r.affected || CASE WHEN r.affected = 1 THEN ' needs' ELSE ' need' END || ' your attention.' || r.advice
             WHEN r.affected = 0
             THEN 'Pre-upgrade check: nothing found in ' || r.done || ' checks.' || CASE WHEN :'details' = 'yes' THEN ''
                  ELSE ' ' || r.manual || ' more things cannot be checked here (' || :'details_hint' || ').' END
             ELSE 'Pre-upgrade check: ' || r.affected || ' of ' || r.done || ' checks need your attention.'
                  || r.advice END,
        (SELECT string_agg(E'\n' || row_number || '. ' || title || E'\n   What happens: ' || what_happens
                || E'\n   What to do:   ' || what_to_do || E'\n   To go back:   ' || how_to_go_back || E'\n'
                || (SELECT string_agg('     - ' || i.value, E'\n' ORDER BY i.n) FROM jsonb_array_elements_text(items) WITH ORDINALITY i(value, n) WHERE i.n <= 25)
                || CASE WHEN total > 25 THEN E'\n     and ' || (total - 25) || ' more (the JSON form lists up to 500)' ELSE '' END,
                E'\n' ORDER BY ord)
           FROM (SELECT row_number() OVER (ORDER BY ord), * FROM state WHERE status = 'affected') a),
        (SELECT E'\nCould not be checked (this nano version is too old for the check, the database was too slow, or the check may not read it): ' || string_agg(title, '; ' ORDER BY ord) || '.'
           FROM state WHERE status = 'not_checked' AND NOT no_settings),
        (SELECT E'\nCould not be checked, because the settings of some servers could not be read: ' || string_agg(title, '; ' ORDER BY ord) || '.'
           FROM state WHERE status = 'not_checked' AND no_settings),
        CASE WHEN r.affected > 0 OR r.incomplete OR :'details' = 'yes' THEN
             (SELECT E'\nCannot be checked here:\n' || string_agg('  - ' || look, E'\n' ORDER BY ord) FROM elsewhere) END)
      FROM (SELECT *, CASE WHEN wait AND :'install' = 'compose' THEN '' ELSE ' This is a warning. It does not stop the upgrade.' END AS advice FROM report) r)
END;
