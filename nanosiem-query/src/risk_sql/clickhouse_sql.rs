// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared ClickHouse SQL builder for accumulated (decayed) entity risk (NAN-1803).
//!
//! The decayed accumulated risk score is computed at query time over the
//! append-only findings stream (`logs WHERE source_type = 'findings'`,
//! `risk_entity` / `risk_score` columns) by applying a `multiIf` TTL-decay
//! weight per finding over four age buckets:
//!
//! - 0-24h: `decay_0_24h` (default 1.0)
//! - 1-3d:  `decay_1_3d`  (default 0.7)
//! - 3-5d:  `decay_3_5d`  (default 0.4)
//! - 5-7d:  `decay_5_7d`  (default 0.2)
//! - >7d:   excluded (0.0)
//!
//! Before this module the CTE was copy-synced by comment discipline across
//! four `RiskRepository` readers (entity list, decayed overview, threshold
//! view, per-rule contributions). This is the single source of truth for that
//! SQL — the enterprise repository and (P2, NAN-1798) the nPL `dataset=risk`
//! generator both build from here, so drift is structurally impossible.
//!
//! Semantics deliberately preserved from the pre-extraction inline queries
//! (`nanosiem-enterprise/src/risk/repository.rs`):
//!
//! - `round()` (not truncating `toInt64`) on decayed sums so headline scores
//!   match the per-rule contribution breakdown (NAN-1658 / R3).
//! - Cleared-entity boundary via `arrayElement(?, indexOf(?, lower(entity)))`
//!   parallel arrays with a trailing `''`/0 sentinel (R4). The clear keys are
//!   ASCII-lowercased ([`risk_entity_key`]) so a clear matches the entity
//!   whatever case a rule stamped it in (NAN-6140).
//! - Entity type: [`ENTITY_TYPE_SQL`] (NAN-5615). An `@` value is `email`;
//!   otherwise the write-side stamp (`risk_entity_type`, NAN-1806) when it is
//!   one of `ip` / `hostname` / `user` / `hash` / `cloud_account`; otherwise
//!   the value inference (ip/hostname/user). That is a per-FINDING type;
//!   the entity grain groups on the VALUE alone and resolves one type per
//!   value with [`ENTITY_TYPE_RESOLVE_SQL`] (NAN-5659), so two rules that
//!   stamp one value differently never split its score.
//! - OCSF profile reads the nano risk fields from the stored `unmapped`
//!   spill; UDM reads the real columns (NAN-1254 / NAN-1443).
//!
//! Decay factors and cleared boundaries are threaded as explicit parameters;
//! the cached config provider is a later phase (NAN-1798 P2).

use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};

use super::types::{RiskDecayConfig, RiskTimeWindow};
use super::score_weights::EntityScoreWeights;

/// An entity type the read-side VALUE inference can never produce (account
/// ids are opaque strings); it comes from the write-side stamp (NAN-1806 /
/// NAN-1798 P4), like every stamped type since NAN-5615. See
/// [`ENTITY_TYPE_SQL`].
pub const CLOUD_ACCOUNT_ENTITY_TYPE: &str = "cloud_account";

// ---------------------------------------------------------------------------
// SQL fragments
//
// These concatenate into the statements the repository inlined before the
// extraction, minus their SQL comments: the sibling tests assert every output
// token-identical to the pre-refactor statements (equal after stripping `--`
// comments and collapsing whitespace).
//
// NAN-5818: keep `--` and `/* */` comments out of the SQL text. These
// fragments are inlined into generated nPL SQL (`dataset=risk`), where the
// generated-SQL tripwire flags any comment. Explanations go in Rust comments.
// ---------------------------------------------------------------------------

/// Opens the `signal_scores` CTE. Followed by a per-variant SELECT column
/// list, then [`DECAY_FACTOR_EXPR`], then a findings WHERE fragment.
const CTE_OPEN: &str = r#"
            WITH signal_scores AS (
                SELECT
"#;

/// Per-finding decay weight by age bucket.
/// Binds: `(cutoff_24h_us, decay_0_24h, cutoff_3d_us, decay_1_3d,
/// cutoff_5d_us, decay_3_5d, cutoff_7d_us, decay_5_7d)` — see
/// [`decay_factor_binds`]. Branches in order: 0-24h `decay_0_24h`, 1-3d
/// `decay_1_3d`, 3-5d `decay_3_5d`, 5-7d `decay_5_7d`; older than 7d is 0.0
/// (excluded).
const DECAY_FACTOR_EXPR: &str = r#"                    multiIf(
                        toUnixTimestamp64Micro(timestamp) >= ? , ?,
                        toUnixTimestamp64Micro(timestamp) >= ? , ?,
                        toUnixTimestamp64Micro(timestamp) >= ? , ?,
                        toUnixTimestamp64Micro(timestamp) >= ? , ?,
                        0.0
                    ) as decay_factor
"#;

/// Extra `signal_scores` SELECT columns for the nPL `dataset=risk` base source
/// (NAN-1798 P2): the per-finding `rule_id` (feeds `distinct_rules_24h/7d`) and
/// the finding's MITRE tactic list (feeds `distinct_tactics_24h/7d`). Placed
/// BEFORE [`ENTITY_SELECT_COLS`] so [`DECAY_FACTOR_EXPR`] stays the last
/// column ahead of the findings WHERE. Tactics ride the finding `metadata`
/// JSON on UDM (`findings.rs` `to_log_json`) and the stored `unmapped` vendor extension
/// under OCSF (`build_ocsf_finding_event`) — see
/// [`RiskFindingsSource::tactics_col`].
const DATASET_EXTRA_SELECT_COLS: &str = r#"                    __RULE_ID__ as rule_id,
                    __MITRE_TACTICS__ as tactics,
"#;

/// How a risk finding's entity is TYPED (NAN-5615), shared by every reader
/// (the entity-grain score queries here and the enterprise entity
/// suggestions): the write-side stamp (`risk_entity_type`, NAN-1806) wins
/// whenever the finding carries one. The finding logger stamps it from the
/// rule's `risk_entity_field` (`FindingLogger::infer_entity_type`:
/// `device.hostname` is `hostname`, an endpoint `ip` field `ip`, a user field
/// `user`, a hash field `hash`, cloud account ids `cloud_account`), the only
/// place the KIND of entity is known: the value alone cannot tell a dotless
/// hostname (`host-a-17`) from a user name, so the read-side value inference
/// used to type every such host `user`.
///
/// In order:
/// 1. a value with `@` is `email`, whatever the stamp (the logger types an
///    email by its field, `user` for `actor.user.email_addr`, and by value
///    tests the dot before the `@`; one email must stay one entity);
/// 2. an allow-listed stamp (`ip`, `hostname`, `user`, `hash`,
///    `cloud_account`) as written. `domain` is NOT honored (NAN-3226
///    read-time contract: nothing written at detection time may pin a name
///    to the domain type, so internal names are never read as external
///    domains), nor is anything else;
/// 3. the value inference, for unstamped rows (pre-NAN-1806) and the rest.
///
/// This types ONE finding. The entity grain never groups on it: see
/// [`ENTITY_TYPE_RESOLVE_SQL`].
///
/// Still a template: `__RISK_ENTITY_TYPE__` / `__RISK_ENTITY__` are
/// substituted by [`RiskFindingsSource::substitute`].
pub const ENTITY_TYPE_SQL: &str = r#"multiIf(position(__RISK_ENTITY__, '@') > 0, 'email', __RISK_ENTITY_TYPE__ IN ('ip', 'hostname', 'user', 'hash', 'cloud_account'), __RISK_ENTITY_TYPE__, match(__RISK_ENTITY__, '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$'), 'ip', position(__RISK_ENTITY__, '.') > 0, 'hostname', 'user')"#;

/// The entity-type precedence (NAN-5659), most specific first: when the
/// findings for one entity VALUE carry different types (rule A on
/// `device.hostname` stamps `hostname`, rule B on a field with no recognised
/// token falls back to the logger's value inference and stamps `user`), the
/// entity takes the first type in this list that any of its findings has.
/// `user` is last because it is the inference fallback for any dotless value,
/// so it never outranks a real stamp (the trade-off: a genuine `user` stamp
/// also loses to a `hostname` stamp on the same value, e.g. `admin` seen both
/// as an account and as a host types `hostname`); `email` is first because
/// [`ENTITY_TYPE_SQL`] derives it from the value itself. Every type
/// [`ENTITY_TYPE_SQL`] can emit is listed.
pub const ENTITY_TYPE_PRECEDENCE: [&str; 6] =
    ["email", "cloud_account", "hash", "ip", "hostname", "user"];

/// The aggregate that resolves ONE type per entity value (NAN-5659) from the
/// per-finding `row_entity_type` ([`ENTITY_TYPE_SQL`]) by
/// [`ENTITY_TYPE_PRECEDENCE`]. Every entity-grain reader groups on the value
/// alone (`GROUP BY entity`). (Pre-NAN-5615 readers grouped on
/// `(value, type)`, but the type was a function of the value, so in practice
/// one row per value, except `cloud_account`.) So:
///
/// - one value is one entity with one combined score, whatever mix of types
///   the rules stamped (never split across `(value, type)` keys, each half
///   possibly under the notable threshold);
/// - the type is deterministic: it depends only on WHICH types occur among
///   the in-window findings, not on how often or in what order (it changes
///   only when the last finding carrying a higher-ranked type ages out of the
///   7d window or is cleared);
/// - the entity set and scores are those of the pre-NAN-5615 value-typed
///   readers (an upgrade re-labels a dotless host `user` → `hostname`; it
///   does not re-key, reset or split anything; the notable dedup and cooldown
///   key on the value, never the type). The one difference: an account id
///   only some rules stamped `cloud_account`, which those readers split
///   themselves, now merges into one entity.
pub const ENTITY_TYPE_RESOLVE_SQL: &str = "argMin(row_entity_type, indexOf(['email', 'cloud_account', 'hash', 'ip', 'hostname', 'user'], row_entity_type))";

/// `signal_scores` SELECT columns for the entity-grain score queries.
///
/// `row_entity_type` is the PER-FINDING type ([`ENTITY_TYPE_SQL`]); the
/// aggregated CTEs resolve the entity's one type from it with
/// [`ENTITY_TYPE_RESOLVE_SQL`]. (Named apart from the output `entity_type` so
/// the aggregate alias never shadows the source column.)
const ENTITY_SELECT_COLS: &str = r#"                    __RISK_ENTITY__ as entity,
                    multiIf(position(__RISK_ENTITY__, '@') > 0, 'email', __RISK_ENTITY_TYPE__ IN ('ip', 'hostname', 'user', 'hash', 'cloud_account'), __RISK_ENTITY_TYPE__, match(__RISK_ENTITY__, '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$'), 'ip', position(__RISK_ENTITY__, '.') > 0, 'hostname', 'user') as row_entity_type,
                    toInt32(__RISK_SCORE__) as risk_score,
                    toUnixTimestamp64Micro(timestamp) as ts_micros,
                    __RULE_NAME__ as rule_name,
                    __SEVERITY__ as severity,
"#;

/// `signal_scores` SELECT columns for the overview aggregate (trimmed to what
/// the banding needs — no entity-type inference or last-* columns).
const OVERVIEW_SELECT_COLS: &str = r#"                    __RISK_ENTITY__ as entity,
                    toInt32(__RISK_SCORE__) as risk_score,
                    toUnixTimestamp64Micro(timestamp) as ts_micros,
"#;

/// `signal_scores` SELECT columns for the per-rule contribution breakdown
/// (rule-grain: carries `rule_id`, drops the entity columns).
const CONTRIB_SELECT_COLS: &str = r#"                    toInt32(__RISK_SCORE__) as risk_score,
                    toUnixTimestamp64Micro(timestamp) as ts_micros,
                    __RULE_ID__ as rule_id,
                    __RULE_NAME__ as rule_name,
                    __SEVERITY__ as severity,
"#;

/// Findings WHERE for the entity-grain queries: excludes empty/`unknown`
/// entities, bounds to the 7d horizon, applies the cleared-entity boundary.
/// Binds: `(cutoff_7d_us, boundaries_micros[], entities[])`.
/// The cleared-entity boundary: for a cleared entity keep only post-clear
/// findings (ts > its boundary); every other entity falls through
/// `indexOf = 0` -> `arrayElement(_, 0) = 0` -> `ts > 0` (R4).
const ENTITY_FINDINGS_WHERE: &str = r#"                FROM __LOGS_TBL__
                WHERE source_type = 'findings'
                  AND __RISK_ENTITY__ != ''
                  AND __RISK_ENTITY__ != 'unknown'
                  AND toUnixTimestamp64Micro(timestamp) >= ?
                  AND toUnixTimestamp64Micro(timestamp) > arrayElement(?, indexOf(?, lower(__RISK_ENTITY__)))__RISK_SOURCE_SCOPE__
            ),
"#;

/// Findings WHERE for the contribution breakdown: restricted to the supplied
/// entity values, matched case-insensitively on `lower(entity)` against
/// [`risk_entity_key`]-lowered values, and applying the cleared-entity
/// boundary so the breakdown sums to the (cleared) headline (NAN-6140).
/// Binds: `(entities_lowered[], cutoff_7d_us, boundaries_micros[], entities[])`.
const CONTRIB_FINDINGS_WHERE: &str = r#"                FROM __LOGS_TBL__
                WHERE source_type = 'findings'
                  AND lower(__RISK_ENTITY__) IN ?
                  AND toUnixTimestamp64Micro(timestamp) >= ?
                  AND toUnixTimestamp64Micro(timestamp) > arrayElement(?, indexOf(?, lower(__RISK_ENTITY__)))__RISK_SOURCE_SCOPE__
            )
"#;

/// Entity-grain `aggregated` CTE + row projection.
/// Binds: `(cutoff_24h_us, cutoff_24h_us, cutoff_24h_us)`.
///
/// `entity_type` is one type per entity value, by precedence (NAN-5659).
/// `risk_score_*` are raw (undecayed) sums, kept for backwards compatibility.
/// The decayed scores are the primary metric; `round()` (not a truncating
/// `toInt64`) keeps the headline equal to the per-rule contribution
/// breakdown, which also rounds (NAN-1658 / R3). `watch_weight` is the
/// entity value's read-time score weight (0 when none applies), so
/// `decayed_score_*` are the EFFECTIVE (weighted) scores.
// NAN-4926: `watch_weight` is wrapped in toFloat64 because a bound
// sentinel-only weight array (`[0]`) types as Array(UInt8), which the Float64
// row field rejects ("schema mismatch ... UInt8 as f64").
const ENTITY_AGGREGATED_SELECT: &str = r#"            aggregated AS (
                SELECT
                    entity,
                    argMin(row_entity_type, indexOf(['email', 'cloud_account', 'hash', 'ip', 'hostname', 'user'], row_entity_type)) as entity_type,
                    sumIf(risk_score, ts_micros >= ?) as risk_score_24h,
                    sum(risk_score) as risk_score_7d,
                    toInt64(round(sumIf(risk_score * decay_factor, ts_micros >= ?))) as base_decayed_score_24h,
                    toInt64(round(sum(risk_score * decay_factor))) as base_decayed_score_7d,
                    toFloat64(arrayElement(?, indexOf(?, lower(entity)))) as watch_weight,
                    toInt64(round(base_decayed_score_24h * (1 + watch_weight))) as decayed_score_24h,
                    toInt64(round(base_decayed_score_7d * (1 + watch_weight))) as decayed_score_7d,
                    countIf(ts_micros >= ?) as signal_count_24h,
                    count() as signal_count_7d,
                    max(ts_micros) as last_signal_at,
                    argMax(rule_name, ts_micros) as last_rule_name,
                    argMax(severity, ts_micros) as last_severity
                FROM signal_scores
                GROUP BY entity
            )
            SELECT
                entity,
                entity_type,
                risk_score_24h,
                risk_score_7d,
                decayed_score_24h,
                decayed_score_7d,
                signal_count_24h,
                signal_count_7d,
                last_signal_at,
                last_rule_name,
                last_severity,
                base_decayed_score_24h,
                base_decayed_score_7d,
                watch_weight
            FROM aggregated
"#;

/// Entity-grain `aggregated` CTE + row projection for the nPL `dataset=risk`
/// base source (NAN-1798 P2). SAME grain, GROUP BY, decay expressions, and
/// `round()` semantics as [`ENTITY_AGGREGATED_SELECT`] — `score_24h/7d` are the
/// EXACT `decayed_score_24h/7d` expressions, `raw_score_*`/`findings_*`/
/// `last_*` the exact raw-sum/count/argMax expressions — under the dataset's
/// public column names, plus the dataset-only distinct-rule/tactic widths
/// (`uniqIf(rule_id)` / `uniqArrayIf(tactics)`). `last_finding_at` converts the
/// shared `max(ts_micros)` to a DateTime64(6) so nPL time comparisons and the
/// default `ORDER BY last_finding_at DESC` read naturally. No selection tail —
/// filtering/ordering/limiting belong to the nPL pipeline composed on top.
/// Binds: `(cutoff_24h_us ×5)`. The read-time weight makes a weighted entity
/// cross a notable threshold sooner; `raw_score_*` are the undecayed sums
/// (parity with `TimeWindowedRiskScore`).
const DATASET_AGGREGATED_SELECT: &str = r#"            aggregated AS (
                SELECT
                    entity,
                    argMin(row_entity_type, indexOf(['email', 'cloud_account', 'hash', 'ip', 'hostname', 'user'], row_entity_type)) as entity_type,
                    toInt64(round(sumIf(risk_score * decay_factor, ts_micros >= ?))) as base_score_24h,
                    toInt64(round(sum(risk_score * decay_factor))) as base_score_7d,
                    toFloat64(arrayElement(?, indexOf(?, lower(entity)))) as watch_weight,
                    toInt64(round(base_score_24h * (1 + watch_weight))) as score_24h,
                    toInt64(round(base_score_7d * (1 + watch_weight))) as score_7d,
                    sumIf(risk_score, ts_micros >= ?) as raw_score_24h,
                    sum(risk_score) as raw_score_7d,
                    countIf(ts_micros >= ?) as findings_24h,
                    count() as findings_7d,
                    uniqIf(rule_id, ts_micros >= ?) as distinct_rules_24h,
                    uniq(rule_id) as distinct_rules_7d,
                    uniqArrayIf(tactics, ts_micros >= ?) as distinct_tactics_24h,
                    uniqArray(tactics) as distinct_tactics_7d,
                    fromUnixTimestamp64Micro(max(ts_micros)) as last_finding_at,
                    argMax(rule_name, ts_micros) as last_rule_name,
                    argMax(severity, ts_micros) as last_severity
                FROM signal_scores
                GROUP BY entity
            )
            SELECT
                entity,
                entity_type,
                score_24h,
                score_7d,
                raw_score_24h,
                raw_score_7d,
                findings_24h,
                findings_7d,
                distinct_rules_24h,
                distinct_rules_7d,
                distinct_tactics_24h,
                distinct_tactics_7d,
                last_finding_at,
                last_rule_name,
                last_severity
            FROM aggregated
"#;

/// Tail for [`EntityScoreSelection::MinScores`] (the Risk page entity list):
/// inclusive floors, hottest-first. Binds: `(min_24h, min_7d, limit)`.
const TAIL_MIN_SCORES: &str = r#"            WHERE decayed_score_24h >= ? OR decayed_score_7d >= ?
            ORDER BY decayed_score_24h DESC, decayed_score_7d DESC
            LIMIT ?
        "#;

/// Tail for the leaderboard (`get_risky_entities`, NAN-1798 P4): floor on the
/// window's decayed score, entities ACTIVE in the window only (`__SCOUNT__ >
/// 0` — mirrors the old PG `updated_at >= cutoff` window filter; a no-op for
/// the 7d window, where every CTE row has an in-window finding), optional
/// entity-type filter (spliced via `__TYPE_FILTER__`), hottest-first by the
/// same window's score then finding count — mirroring the old PG `ORDER BY
/// risk_score DESC, signal_count DESC` under the decayed metric.
/// Binds: `(min_score, [max_score], [entity_type], limit, offset)`.
const TAIL_RISKY_ENTITIES: &str = r#"            WHERE __DSCORE__ >= ?__MAX_FILTER__ AND __SCOUNT__ > 0__TYPE_FILTER__
            ORDER BY __DSCORE__ DESC, __SCOUNT__ DESC
            LIMIT ? OFFSET ?
        "#;

/// Tail for the dossier badge (`get_risk_for_entities`, NAN-1798 P4): the
/// single highest-scored identity, ranked by the 7d decayed score exactly as
/// the old PG reader ranked the persisted `decayed_score`. No binds.
const TAIL_TOP_BY_DECAYED_7D: &str = r#"            ORDER BY decayed_score_7d DESC
            LIMIT 1
        "#;

/// Findings WHERE for entity-grain queries restricted to an identity-resolved
/// entity set (dossier badge): [`ENTITY_FINDINGS_WHERE`] plus a
/// case-insensitive `lower(entity) IN` filter over [`risk_entity_key`]-lowered
/// values (NAN-6140; the same matching the contribution breakdown uses).
/// Binds: `(entities_lowered[], cutoff_7d_us, boundaries_micros[], entities[])`.
/// The cleared-entity boundary: for a cleared entity keep only post-clear
/// findings (ts > its boundary); every other entity falls through
/// `indexOf = 0` -> `arrayElement(_, 0) = 0` -> `ts > 0` (R4).
const ENTITY_FINDINGS_WHERE_IN: &str = r#"                FROM __LOGS_TBL__
                WHERE source_type = 'findings'
                  AND __RISK_ENTITY__ != ''
                  AND __RISK_ENTITY__ != 'unknown'
                  AND lower(__RISK_ENTITY__) IN ?
                  AND toUnixTimestamp64Micro(timestamp) >= ?
                  AND toUnixTimestamp64Micro(timestamp) > arrayElement(?, indexOf(?, lower(__RISK_ENTITY__)))__RISK_SOURCE_SCOPE__
            ),
"#;

/// Findings WHERE for the entity-set scores:
/// [`ENTITY_FINDINGS_WHERE`] restricted to a set of normalized (lowercased)
/// member values, matched on `lower(entity)` the same way the weight lookup
/// matches. Binds: `(values[], cutoff_7d_us, boundaries_micros[], entities[])`.
const ENTITY_FINDINGS_WHERE_LOWER_IN: &str = r#"                FROM __LOGS_TBL__
                WHERE source_type = 'findings'
                  AND __RISK_ENTITY__ != ''
                  AND __RISK_ENTITY__ != 'unknown'
                  AND lower(__RISK_ENTITY__) IN ?
                  AND toUnixTimestamp64Micro(timestamp) >= ?
                  AND toUnixTimestamp64Micro(timestamp) > arrayElement(?, indexOf(?, lower(__RISK_ENTITY__)))__RISK_SOURCE_SCOPE__
            ),
"#;

/// Tail for the entity-set scores: hottest first, bounded.
/// Binds: `(limit)`.
const TAIL_ENTITY_SET: &str = r#"            ORDER BY decayed_score_7d DESC, entity ASC
            LIMIT ?
        "#;

/// Findings WHERE for the lateral-graph batch (NAN-1798 P4): the graph's node
/// ids are `normalize_id`'d (lowercased + FQDN-stripped) while `risk_entity`
/// is stored verbatim, so match on both the lowered form and the lowered
/// first DNS label — the same double-match the old PG reader performed with
/// `lower(entity) = ANY($1) OR lower(split_part(entity, '.', 1)) = ANY($1)`.
/// Binds: `(cutoff_7d_us, boundaries_micros[], entities[], ids[], ids[])`.
/// Applies the cleared-entity boundary (R4) as well: the persisted
/// decayed_score this replaces was zeroed on clear.
const LATERAL_FINDINGS_WHERE: &str = r#"                FROM __LOGS_TBL__
                WHERE source_type = 'findings'
                  AND __RISK_ENTITY__ != ''
                  AND __RISK_ENTITY__ != 'unknown'
                  AND toUnixTimestamp64Micro(timestamp) >= ?
                  AND toUnixTimestamp64Micro(timestamp) > arrayElement(?, indexOf(?, lower(__RISK_ENTITY__)))
                  AND (
                      lower(__RISK_ENTITY__) IN ?
                      OR lower(arrayElement(splitByChar('.', __RISK_ENTITY__), 1)) IN ?
                  )__RISK_SOURCE_SCOPE__
            ),
"#;

/// Lateral-graph `aggregated` CTE + projection: one 7d decayed score per
/// entity value — the recompute-on-read equivalent of the old PG
/// `MAX(decayed_score) GROUP BY entity`. No binds.
const LATERAL_AGGREGATED_SELECT: &str = r#"            aggregated AS (
                SELECT
                    entity,
                    toInt64(round(sum(risk_score * decay_factor))) as base_decayed_score_7d,
                    toFloat64(arrayElement(?, indexOf(?, lower(entity)))) as watch_weight,
                    toInt64(round(base_decayed_score_7d * (1 + watch_weight))) as decayed_score_7d
                FROM signal_scores
                GROUP BY entity
            )
            SELECT entity, decayed_score_7d FROM aggregated
        "#;

/// Entity-type facet `aggregated` CTE + projection (`get_entity_types`,
/// NAN-1798 P4): distinct entities per inferred type over the 7d findings
/// window — the recompute-on-read equivalent of the old PG
/// `COUNT(*) GROUP BY entity_type` over the rollup rows. Each entity value
/// counts once, under its resolved type ([`ENTITY_TYPE_RESOLVE_SQL`],
/// NAN-5659). Deterministic
/// tie-break on the type name. No binds.
const FACET_AGGREGATED_SELECT: &str = r#"            aggregated AS (
                SELECT entity, argMin(row_entity_type, indexOf(['email', 'cloud_account', 'hash', 'ip', 'hostname', 'user'], row_entity_type)) as entity_type
                FROM signal_scores
                GROUP BY entity
            )
            SELECT entity_type, count() as entity_count
            FROM aggregated
            GROUP BY entity_type
            ORDER BY entity_count DESC, entity_type ASC
        "#;

/// Overview `aggregated` CTE: per-entity decayed scores and finding counts
/// for BOTH windows (the band projection picks one, or both). The bands
/// count EFFECTIVE (read-time weighted) scores.
/// Binds: `(cutoff_24h_us, weights[], entities[], cutoff_24h_us)`.
const OVERVIEW_AGGREGATED_CTE: &str = r#"            aggregated AS (
                SELECT
                    entity,
                    toInt64(round(sumIf(risk_score * decay_factor, ts_micros >= ?))) as base_decayed_score_24h,
                    toInt64(round(sum(risk_score * decay_factor))) as base_decayed_score_7d,
                    toFloat64(arrayElement(?, indexOf(?, lower(entity)))) as watch_weight,
                    toInt64(round(base_decayed_score_24h * (1 + watch_weight))) as decayed_score_24h,
                    toInt64(round(base_decayed_score_7d * (1 + watch_weight))) as decayed_score_7d,
                    countIf(ts_micros >= ?) as signal_count_24h,
                    count() as signal_count_7d
                FROM signal_scores
                GROUP BY entity
            )
"#;

/// Single-window band-count projection over [`OVERVIEW_AGGREGATED_CTE`].
/// `__DSCORE__` / `__SCOUNT__` select the banding window (24h vs 7d
/// columns); bands use the same 30/50/70 thresholds as the frontend
/// `getRiskLevel`. No binds.
const OVERVIEW_BAND_SELECT: &str = r#"            SELECT
                count() AS total_entities,
                countIf(__DSCORE__ > 70) AS critical_entities,
                countIf(__DSCORE__ > 50 AND __DSCORE__ <= 70) AS high_entities,
                countIf(__DSCORE__ > 30 AND __DSCORE__ <= 50) AS medium_entities,
                countIf(__DSCORE__ > 0 AND __DSCORE__ <= 30) AS low_entities,
                toInt64(sum(__SCOUNT__)) AS total_signals,
                if(count() > 0, avg(__DSCORE__), 0.0) AS avg_risk_score
            FROM aggregated
            WHERE __DSCORE__ > 0
        "#;

/// One window's band columns for [`decayed_overview_windows_query`]: the
/// [`OVERVIEW_BAND_SELECT`] aggregates with its `WHERE __DSCORE__ > 0` folded
/// into each aggregate's condition (`-If` combinators), suffixed `__W__`, so
/// both windows come out of one scan with the same values the single-window
/// statement returns. No binds.
const OVERVIEW_WINDOW_BAND_COLS: &str = r#"                countIf(__DSCORE__ > 0) AS total_entities__W__,
                countIf(__DSCORE__ > 0 AND __DSCORE__ > 70) AS critical_entities__W__,
                countIf(__DSCORE__ > 0 AND __DSCORE__ > 50 AND __DSCORE__ <= 70) AS high_entities__W__,
                countIf(__DSCORE__ > 0 AND __DSCORE__ > 30 AND __DSCORE__ <= 50) AS medium_entities__W__,
                countIf(__DSCORE__ > 0 AND __DSCORE__ <= 30) AS low_entities__W__,
                toInt64(sumIf(__SCOUNT__, __DSCORE__ > 0)) AS total_signals__W__,
                if(countIf(__DSCORE__ > 0) > 0, avgIf(__DSCORE__, __DSCORE__ > 0), 0.0) AS avg_risk_score__W__"#;

/// Rule-grain projection for the contribution breakdown (NAN-1658). Summing
/// `decayed_contribution_24h/7d` across the returned rules reproduces the
/// entity's `decayed_score_24h/7d` headline.
/// Binds: `(cutoff_24h_us, cutoff_24h_us)`.
const CONTRIB_FINAL_SELECT: &str = r#"            SELECT
                rule_id,
                argMax(rule_name, ts_micros) as rule_name,
                argMax(severity, ts_micros) as severity,
                countIf(ts_micros >= ?) as fires_24h,
                count() as fires_7d,
                toInt64(round(sumIf(risk_score * decay_factor, ts_micros >= ?))) as decayed_contribution_24h,
                toInt64(round(sum(risk_score * decay_factor))) as decayed_contribution_7d,
                max(ts_micros) as last_fire_at,
                argMax(risk_score, ts_micros) as last_fire_score
            FROM signal_scores
            GROUP BY rule_id
            ORDER BY decayed_contribution_7d DESC
            LIMIT 50
        "#;

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

/// One bound parameter of a built risk query, in `?` placeholder order.
///
/// Variants mirror the exact Rust types the repository bound before the
/// extraction (`i64` cutoffs/limits, `f64` decay factors, string/int arrays
/// for the cleared boundary and entity sets) so the client-side serialization
/// is unchanged.
#[derive(Debug, Clone, PartialEq)]
pub enum RiskSqlBind {
    I64(i64),
    F64(f64),
    Str(String),
    StrList(Vec<String>),
    I64List(Vec<i64>),
    F64List(Vec<f64>),
}

/// A built ClickHouse risk statement: SQL with `?` placeholders plus its
/// ordered binds. Keeping the binds structurally attached to the SQL is the
/// point — placeholder order and bind order can no longer drift apart.
#[derive(Debug, Clone, PartialEq)]
pub struct RiskChQuery {
    pub sql: String,
    pub binds: Vec<RiskSqlBind>,
}

impl RiskChQuery {
    /// Bind every parameter onto `client`, ready to fetch.
    #[cfg(feature = "clickhouse")]
    pub fn to_clickhouse_query(&self, client: &clickhouse::Client) -> clickhouse::query::Query {
        let mut query = client.query(&self.sql);
        for bind in &self.binds {
            query = match bind {
                RiskSqlBind::I64(v) => query.bind(*v),
                RiskSqlBind::F64(v) => query.bind(*v),
                RiskSqlBind::Str(v) => query.bind(v.as_str()),
                RiskSqlBind::StrList(v) => query.bind(v.as_slice()),
                RiskSqlBind::I64List(v) => query.bind(v.as_slice()),
                RiskSqlBind::F64List(v) => query.bind(v.as_slice()),
            };
        }
        query
    }

    /// Render the statement with every bind inlined as a ClickHouse literal, in
    /// placeholder order — for callers that execute plain SQL strings rather
    /// than client-bound queries (the nPL `dataset=risk` derived base source,
    /// NAN-1798 P2). Values render exactly as the client-side binder would send
    /// them: integers bare, floats with a decimal point (so a `1.0` decay
    /// factor stays Float64), string arrays as `['…', …]` with
    /// [`escape_sql_string`](crate::sql_hygiene::escape_sql_string) escaping.
    /// None of the fragment templates contain `?` inside string literals or
    /// comments, so sequential substitution is exact (asserted by tests).
    pub fn to_inline_sql(&self) -> String {
        debug_assert_eq!(
            self.sql.matches('?').count(),
            self.binds.len(),
            "placeholder/bind count mismatch in risk SQL"
        );
        let mut out = String::with_capacity(self.sql.len() + 64 * self.binds.len());
        let mut binds = self.binds.iter();
        let mut pieces = self.sql.split('?').peekable();
        while let Some(piece) = pieces.next() {
            out.push_str(piece);
            if pieces.peek().is_none() {
                break;
            }
            match binds.next() {
                // Fewer binds than placeholders is a builder bug; keep the raw
                // `?` so the statement fails loudly instead of silently gluing
                // the surrounding SQL together.
                None => out.push('?'),
                Some(bind) => match bind {
                    RiskSqlBind::I64(v) => out.push_str(&v.to_string()),
                    // `{:?}` keeps a decimal point on round floats ("1.0", not
                    // "1"), preserving Float64 typing in the multiIf branches.
                    RiskSqlBind::F64(v) => out.push_str(&format!("{v:?}")),
                    RiskSqlBind::Str(v) => {
                        out.push_str(&format!("'{}'", crate::sql_hygiene::escape_sql_string(v)))
                    }
                    RiskSqlBind::StrList(v) => {
                        let items = v
                            .iter()
                            .map(|s| format!("'{}'", crate::sql_hygiene::escape_sql_string(s)))
                            .collect::<Vec<_>>()
                            .join(", ");
                        out.push_str(&format!("[{items}]"));
                    }
                    RiskSqlBind::I64List(v) => {
                        let items = v
                            .iter()
                            .map(|n| n.to_string())
                            .collect::<Vec<_>>()
                            .join(", ");
                        out.push_str(&format!("[{items}]"));
                    }
                    RiskSqlBind::F64List(v) => {
                        let items = v
                            .iter()
                            .map(|n| format!("{n:?}"))
                            .collect::<Vec<_>>()
                            .join(", ");
                        out.push_str(&format!("[{items}]"));
                    }
                },
            }
        }
        out
    }
}

/// Where finding rows live and how the nano risk fields are read.
///
/// Under the OCSF profile, findings are OCSF Detection Finding (class_uid
/// 2004) rows and the nano fields are read from the stored `unmapped` spill
/// (NAN-1443; `event` is EPHEMERAL); under UDM they are real columns. The
/// table is the cluster-aware **read** name (`_distributed` wrapper when
/// clustered) so scans fan out across shards (R7).
///
/// NAN-5550: each OCSF field reads ONE `unmapped` path, as
/// `JSONExtract*(ifNull(toJSONString(unmapped.<path>), 'null'))`. The old
/// `JSONExtract*(toString(unmapped), '<path>')` serialized the WHOLE vendor
/// extension (including `matched_events_sample`) for every finding row in
/// the 7-day window — the same cost NAN-5454 removed from the tuning stats.
/// The new form reads only that path's subcolumn from disk, and stays
/// value-identical: `toString(unmapped)` renders each path with the same
/// JSON serialization as `toJSONString(<path>)`, and the same `JSONExtract*`
/// function parses it (an absent path is `NULL` → `'null'` → `''` / `0` /
/// `[]`, exactly what a missing key returned).
#[derive(Debug, Clone, PartialEq)]
pub struct RiskFindingsSource {
    ocsf: bool,
    logs_table: String,
    /// Normalized bind payload for a restricted viewer: the explicit deny set
    /// plus the unresolved-provenance sentinel. Empty means unrestricted and
    /// emits no predicate, preserving every pre-scope SQL byte.
    source_deny: Vec<String>,
}

impl RiskFindingsSource {
    /// Explicit construction (tests, callers that already resolved profile
    /// and table routing).
    pub fn new(ocsf: bool, logs_table: impl Into<String>) -> Self {
        Self {
            ocsf,
            logs_table: logs_table.into(),
            source_deny: Vec::new(),
        }
    }

    /// Resolve from the active schema profile (env) and cluster topology —
    /// the same resolution the repository performed inline before the
    /// extraction.
    pub fn resolve(is_clustered: bool) -> Self {
        let ocsf = crate::schema::active_profile_from_env()
            .map(|p| p.id() == crate::schema::SchemaId::Ocsf)
            .unwrap_or(false);
        let logs_table =
            crate::table_names::TableNames::new(is_clustered).read_bare(crate::schema::active_logs_table());
        Self {
            ocsf,
            logs_table,
            source_deny: Vec::new(),
        }
    }

    /// Apply a caller's effective source scope to finding-origin provenance.
    ///
    /// Restricted viewers fail closed: a row is visible only when its persisted
    /// origin array is non-empty and disjoint from the deny set. This hides
    /// legacy/malformed rows with missing provenance and hides an entire
    /// mixed-origin finding when any contributor is denied. An unrestricted
    /// scope stores an empty bind payload and therefore emits no SQL at all.
    pub fn with_source_scope(mut self, scope: &impl crate::scope::SourceDenyScope) -> Self {
        self.source_deny = crate::scope::deny_bind_values(scope.deny_set());
        self
    }

    /// Apply an already-composed effective deny set. Used by the nPL SQL
    /// generator, which carries the set directly rather than a `ScopeSet`.
    pub fn with_source_deny(mut self, denied: &std::collections::BTreeSet<String>) -> Self {
        self.source_deny = crate::scope::deny_bind_values(denied);
        self
    }

    fn entity_col(&self) -> &'static str {
        if self.ocsf {
            "JSONExtractString(ifNull(toJSONString(unmapped.risk_entity), 'null'))"
        } else {
            "risk_entity"
        }
    }

    fn score_col(&self) -> &'static str {
        if self.ocsf {
            "JSONExtractInt(ifNull(toJSONString(unmapped.risk_score), 'null'))"
        } else {
            "risk_score"
        }
    }

    fn rule_name_col(&self) -> &'static str {
        if self.ocsf {
            "JSONExtractString(ifNull(toJSONString(unmapped.rule_name), 'null'))"
        } else {
            "rule_name"
        }
    }

    fn rule_id_col(&self) -> &'static str {
        if self.ocsf {
            "JSONExtractString(ifNull(toJSONString(unmapped.rule_id), 'null'))"
        } else {
            "rule_id"
        }
    }

    fn severity_col(&self) -> &'static str {
        if self.ocsf {
            "lower(severity)"
        } else {
            "severity"
        }
    }

    /// The write-side entity-type stamp (`risk_entity_type`, NAN-1806). UDM
    /// findings carry it in the `metadata` JSON string (`Finding::to_log_json`);
    /// OCSF findings carry it in the stored `unmapped` vendor extension
    /// (`build_ocsf_finding_event`). Pre-stamp rows extract as `''` and fall
    /// through to the value inference.
    fn stamped_type_col(&self) -> &'static str {
        if self.ocsf {
            "JSONExtractString(ifNull(toJSONString(unmapped.risk_entity_type), 'null'))"
        } else {
            "JSONExtractString(metadata, 'risk_entity_type')"
        }
    }

    /// The finding's MITRE tactic list (`Array(String)`), for the nPL
    /// `dataset=risk` distinct-tactics widths (NAN-1798 P2). UDM findings carry
    /// it in the `metadata` JSON string (`Finding::to_log_json`); OCSF findings
    /// carry it in the stored `unmapped` vendor extension
    /// (`build_ocsf_finding_event`) — the same spill the risk fields read from.
    fn tactics_col(&self) -> &'static str {
        if self.ocsf {
            "JSONExtract(ifNull(toJSONString(unmapped.mitre_tactics), 'null'), 'Array(String)')"
        } else {
            "JSONExtract(metadata, 'mitre_tactics', 'Array(String)')"
        }
    }

    /// Full-origin provenance persisted by the finding writer (NAN-1800).
    fn origin_source_types_col(&self) -> &'static str {
        if self.ocsf {
            "JSONExtract(ifNull(toJSONString(unmapped.origin_source_types), 'null'), 'Array(String)')"
        } else {
            "JSONExtract(metadata, 'origin_source_types', 'Array(String)')"
        }
    }

    /// SQL appended to a findings WHERE clause for a restricted viewer.
    ///
    /// The two terms are deliberately inseparable: `notEmpty` is the legacy
    /// fail-closed rule, while `hasAny` implements conservative overlap for
    /// mixed-origin findings. Stored values are normalized defensively so
    /// malformed historical casing/whitespace cannot bypass a normalized deny.
    fn source_scope_predicate(&self) -> &'static str {
        if self.source_deny.is_empty() {
            ""
        } else {
            r#"
                  AND notEmpty(__ORIGIN_SOURCE_TYPES__)
                  AND NOT hasAny(
                      arrayMap(origin -> lowerUTF8(trimBoth(origin)), __ORIGIN_SOURCE_TYPES__),
                      ?
                  )"#
        }
    }

    pub fn push_scope_bind(&self, binds: &mut Vec<RiskSqlBind>) {
        if !self.source_deny.is_empty() {
            binds.push(RiskSqlBind::StrList(self.source_deny.clone()));
        }
    }

    /// Render a profile-aware finding query template. Enterprise's two
    /// hand-written finding readers use this same substitution so their origin
    /// policy cannot drift from the accumulated-score builders.
    pub fn render_template(&self, template: &str) -> String {
        self.substitute(template.to_string())
    }

    /// Restricted-viewer bind payload, if the rendered template contains the
    /// `__RISK_SOURCE_SCOPE__` marker. Callers bind it at that marker's position.
    pub fn source_scope_bind_values(&self) -> Option<&[String]> {
        (!self.source_deny.is_empty()).then_some(self.source_deny.as_slice())
    }

    /// Replace the column/table sentinels in an assembled template.
    /// `__RISK_ENTITY_TYPE__` must substitute BEFORE `__RISK_ENTITY__`
    /// (the former contains the latter as a prefix).
    pub fn substitute(&self, template: String) -> String {
        template
            .replace("__RISK_SOURCE_SCOPE__", self.source_scope_predicate())
            .replace("__ORIGIN_SOURCE_TYPES__", self.origin_source_types_col())
            .replace("__RISK_ENTITY_TYPE__", self.stamped_type_col())
            .replace("__RISK_ENTITY__", self.entity_col())
            .replace("__RISK_SCORE__", self.score_col())
            .replace("__RULE_NAME__", self.rule_name_col())
            .replace("__RULE_ID__", self.rule_id_col())
            .replace("__SEVERITY__", self.severity_col())
            .replace("__MITRE_TACTICS__", self.tactics_col())
            .replace("__LOGS_TBL__", &self.logs_table)
    }
}

/// The case-folded key a risk entity VALUE is matched on (clears, contributions,
/// timeline buckets, recent signals, activity): ASCII-lowercased, exactly as
/// ClickHouse `lower()` folds (it is ASCII-only, so Rust's Unicode
/// `to_lowercase` would produce keys `lower(entity)` can never equal).
pub fn risk_entity_key(entity: &str) -> String {
    entity.to_ascii_lowercase()
}

/// [`risk_entity_key`] over a value list, de-duplicated (order kept).
pub fn lowered_entity_keys(entities: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::with_capacity(entities.len());
    entities
        .iter()
        .map(|e| risk_entity_key(e))
        .filter(|k| seen.insert(k.clone()))
        .collect()
}

/// Fold a value-keyed clear map onto [`risk_entity_key`] keys, keeping the most
/// recent `cleared_at` when several stored values differ only in case.
pub fn normalize_cleared_map(
    cleared: &HashMap<String, DateTime<Utc>>,
) -> HashMap<String, DateTime<Utc>> {
    let mut out: HashMap<String, DateTime<Utc>> = HashMap::with_capacity(cleared.len());
    for (entity, cleared_at) in cleared {
        out.entry(risk_entity_key(entity))
            .and_modify(|at| {
                if *cleared_at > *at {
                    *at = *cleared_at;
                }
            })
            .or_insert(*cleared_at);
    }
    out
}

/// Look up a clear boundary for `entity` case-insensitively. Works whether the
/// map was normalized ([`normalize_cleared_map`]) or still carries the stored
/// values verbatim (an exact hit is tried first, then the folded key).
pub fn cleared_at_for<'a>(
    cleared: &'a HashMap<String, DateTime<Utc>>,
    entity: &str,
) -> Option<&'a DateTime<Utc>> {
    if cleared.is_empty() {
        return None;
    }
    let exact = cleared.get(entity);
    let folded = cleared.get(&risk_entity_key(entity));
    match (exact, folded) {
        (Some(a), Some(b)) => Some(if a >= b { a } else { b }),
        (a, b) => a.or(b),
    }
}

/// The `(entities, boundary_micros)` parallel arrays that drive the in-SQL
/// cleared-boundary filter. A trailing sentinel (the empty entity, already
/// excluded by `risk_entity != ''`) guarantees the arrays are non-empty so
/// ClickHouse can type `indexOf` / `arrayElement` even when nothing is
/// cleared. For a cleared entity the finding is kept only when
/// `ts > boundary`; for anything not in the set `indexOf` returns 0,
/// `arrayElement(_, 0)` yields the default 0, and `ts > 0` keeps the row.
#[derive(Debug, Clone, PartialEq)]
pub struct ClearedBoundaries {
    entities: Vec<String>,
    boundaries_micros: Vec<i64>,
    /// Read-time score weights ride with the clear state: both are
    /// PostgreSQL-owned read-time inputs every entity-grain score query binds.
    weights: EntityScoreWeights,
}

impl ClearedBoundaries {
    /// Build from the value-keyed clear map (`get_cleared_entities`).
    ///
    /// Keys are folded with [`risk_entity_key`] (the SQL looks them up by
    /// `lower(entity)`); clears whose values differ only in case collapse to
    /// the most recent boundary (NAN-6140).
    pub fn from_map(cleared: &HashMap<String, DateTime<Utc>>) -> Self {
        let normalized = normalize_cleared_map(cleared);
        let mut entities = Vec::with_capacity(normalized.len() + 1);
        let mut boundaries_micros = Vec::with_capacity(normalized.len() + 1);
        for (entity, cleared_at) in normalized {
            if entity.is_empty() {
                continue;
            }
            entities.push(entity);
            boundaries_micros.push(cleared_at.timestamp_micros());
        }
        entities.push(String::new());
        boundaries_micros.push(0);
        Self {
            entities,
            boundaries_micros,
            weights: EntityScoreWeights::default(),
        }
    }

    /// Attach the read-time score weights.
    pub fn with_score_weights(mut self, weights: EntityScoreWeights) -> Self {
        self.weights = weights;
        self
    }

    pub fn score_weights(&self) -> &EntityScoreWeights {
        &self.weights
    }

    /// Binds for the `arrayElement(?, indexOf(?, lower(entity)))` weight
    /// lookup, in placeholder order (weights, then entities).
    fn push_watch_binds(&self, binds: &mut Vec<RiskSqlBind>) {
        let (entities, weights) = self.weights.parallel_arrays();
        binds.push(RiskSqlBind::F64List(weights));
        binds.push(RiskSqlBind::StrList(entities));
    }

    pub fn entities(&self) -> &[String] {
        &self.entities
    }

    pub fn boundaries_micros(&self) -> &[i64] {
        &self.boundaries_micros
    }
}

/// Final row selection for the entity-grain score query.
///
/// (The `ExceedsThresholds` variant — the retired `RiskNotableScheduler`'s
/// candidate view, last served by `GET /api/risk/thresholds` — was removed in
/// NAN-1806 after P3 made risk alerting a `dataset=risk` detection rule.)
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum EntityScoreSelection {
    /// Inclusive floors ordered hottest-first — the Risk page entity list
    /// (`get_time_windowed_risk_scores`).
    MinScores {
        min_score_24h: i64,
        min_score_7d: i64,
        limit: i64,
    },
}

/// Microsecond cutoffs for the decay buckets, anchored at `now`.
struct DecayCutoffs {
    cutoff_24h_us: i64,
    cutoff_3d_us: i64,
    cutoff_5d_us: i64,
    cutoff_7d_us: i64,
}

impl DecayCutoffs {
    fn at(now: DateTime<Utc>) -> Self {
        Self {
            cutoff_24h_us: (now - Duration::hours(24)).timestamp_micros(),
            cutoff_3d_us: (now - Duration::hours(72)).timestamp_micros(),
            cutoff_5d_us: (now - Duration::hours(120)).timestamp_micros(),
            cutoff_7d_us: (now - Duration::hours(168)).timestamp_micros(),
        }
    }
}

/// Binds for [`DECAY_FACTOR_EXPR`], in placeholder order.
fn decay_factor_binds(cutoffs: &DecayCutoffs, decay: &RiskDecayConfig) -> Vec<RiskSqlBind> {
    vec![
        RiskSqlBind::I64(cutoffs.cutoff_24h_us),
        RiskSqlBind::F64(decay.decay_0_24h),
        RiskSqlBind::I64(cutoffs.cutoff_3d_us),
        RiskSqlBind::F64(decay.decay_1_3d),
        RiskSqlBind::I64(cutoffs.cutoff_5d_us),
        RiskSqlBind::F64(decay.decay_3_5d),
        RiskSqlBind::I64(cutoffs.cutoff_7d_us),
        RiskSqlBind::F64(decay.decay_5_7d),
    ]
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

/// Entity-grain decayed score query (one row per entity): raw + decayed
/// 24h/7d sums, finding counts, and last-fire metadata, filtered/ordered per
/// `selection`. This is the canonical accumulated-risk computation — the Risk
/// page list and the alerting threshold view are the same statement with
/// different tails.
pub fn entity_scores_query(
    source: &RiskFindingsSource,
    now: DateTime<Utc>,
    decay: &RiskDecayConfig,
    cleared: &ClearedBoundaries,
    selection: EntityScoreSelection,
) -> RiskChQuery {
    let mut sql = String::new();
    sql.push_str(CTE_OPEN);
    sql.push_str(ENTITY_SELECT_COLS);
    sql.push_str(DECAY_FACTOR_EXPR);
    sql.push_str(ENTITY_FINDINGS_WHERE);
    sql.push_str(ENTITY_AGGREGATED_SELECT);
    sql.push_str(match selection {
        EntityScoreSelection::MinScores { .. } => TAIL_MIN_SCORES,
    });

    let cutoffs = DecayCutoffs::at(now);
    let mut binds = decay_factor_binds(&cutoffs, decay);
    // ENTITY_FINDINGS_WHERE: 7d horizon, then boundary/entity arrays in
    // `arrayElement(?, indexOf(?, …))` placeholder order.
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_7d_us));
    binds.push(RiskSqlBind::I64List(cleared.boundaries_micros.clone()));
    binds.push(RiskSqlBind::StrList(cleared.entities.clone()));
    source.push_scope_bind(&mut binds);
    // ENTITY_AGGREGATED_SELECT: 24h bounds for raw sum, decayed sum, count.
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    cleared.push_watch_binds(&mut binds);
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    match selection {
        EntityScoreSelection::MinScores {
            min_score_24h,
            min_score_7d,
            limit,
        } => {
            binds.push(RiskSqlBind::I64(min_score_24h));
            binds.push(RiskSqlBind::I64(min_score_7d));
            binds.push(RiskSqlBind::I64(limit));
        }
    }

    RiskChQuery {
        sql: source.substitute(sql),
        binds,
    }
}

/// The `(decayed score, finding count)` column pair a [`RiskTimeWindow`]
/// selects on the entity-grain projection: `Last24Hours` → the 24h columns,
/// `Last7Days`/`All` → the 7d columns. The findings horizon is 7 days, so
/// `All` deliberately equals `Last7Days` — the design's leaderboard pivot
/// from the retired cumulative accumulator to the decayed sums (NAN-1798 P4).
fn window_columns(window: RiskTimeWindow) -> (&'static str, &'static str) {
    if matches!(window, RiskTimeWindow::Last24Hours) {
        ("decayed_score_24h", "signal_count_24h")
    } else {
        ("decayed_score_7d", "signal_count_7d")
    }
}

/// Leaderboard query (`get_risky_entities` / `GET /api/risk/entities`,
/// NAN-1798 P4): the SAME entity-grain decayed computation as
/// [`entity_scores_query`], selected/ordered on the `window`'s decayed score
/// with an optional entity-type filter and LIMIT/OFFSET pagination — replacing
/// the retired PG read of the cumulative `entity_risk_scores` accumulator.
/// Same projection (deserializes into the same row type).
#[allow(clippy::too_many_arguments)]
pub fn risky_entities_query(
    source: &RiskFindingsSource,
    now: DateTime<Utc>,
    decay: &RiskDecayConfig,
    cleared: &ClearedBoundaries,
    window: RiskTimeWindow,
    entity_type: Option<&str>,
    min_score: i64,
    max_score: Option<i64>,
    limit: i64,
    offset: i64,
) -> RiskChQuery {
    let (dscore, scount) = window_columns(window);

    let mut sql = String::new();
    sql.push_str(CTE_OPEN);
    sql.push_str(ENTITY_SELECT_COLS);
    sql.push_str(DECAY_FACTOR_EXPR);
    sql.push_str(ENTITY_FINDINGS_WHERE);
    sql.push_str(ENTITY_AGGREGATED_SELECT);
    sql.push_str(TAIL_RISKY_ENTITIES);
    let sql = sql
        .replace(
            "__MAX_FILTER__",
            if max_score.is_some() {
                " AND __DSCORE__ <= ?"
            } else {
                ""
            },
        )
        .replace("__DSCORE__", dscore)
        .replace("__SCOUNT__", scount)
        .replace(
            "__TYPE_FILTER__",
            if entity_type.is_some() {
                " AND entity_type = ?"
            } else {
                ""
            },
        );

    let cutoffs = DecayCutoffs::at(now);
    let mut binds = decay_factor_binds(&cutoffs, decay);
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_7d_us));
    binds.push(RiskSqlBind::I64List(cleared.boundaries_micros.clone()));
    binds.push(RiskSqlBind::StrList(cleared.entities.clone()));
    source.push_scope_bind(&mut binds);
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    cleared.push_watch_binds(&mut binds);
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    // TAIL_RISKY_ENTITIES: floor, optional type filter, limit, offset.
    binds.push(RiskSqlBind::I64(min_score));
    if let Some(max_score) = max_score {
        binds.push(RiskSqlBind::I64(max_score));
    }
    if let Some(entity_type) = entity_type {
        binds.push(RiskSqlBind::Str(entity_type.to_string()));
    }
    binds.push(RiskSqlBind::I64(limit));
    binds.push(RiskSqlBind::I64(offset));

    RiskChQuery {
        sql: source.substitute(sql),
        binds,
    }
}

/// Dossier-badge query (`get_risk_for_entities`, NAN-1798 P4): the single
/// highest-risk row across an identity-resolved entity set, ranked by the 7d
/// decayed score — the live recompute of the retired PG reader's
/// `ORDER BY decayed_score DESC LIMIT 1` over the 15-min sweep snapshot.
/// Same entity-grain projection as [`entity_scores_query`].
pub fn risk_for_entities_query(
    source: &RiskFindingsSource,
    now: DateTime<Utc>,
    decay: &RiskDecayConfig,
    cleared: &ClearedBoundaries,
    entities: &[String],
) -> RiskChQuery {
    let mut sql = String::new();
    sql.push_str(CTE_OPEN);
    sql.push_str(ENTITY_SELECT_COLS);
    sql.push_str(DECAY_FACTOR_EXPR);
    sql.push_str(ENTITY_FINDINGS_WHERE_IN);
    sql.push_str(ENTITY_AGGREGATED_SELECT);
    sql.push_str(TAIL_TOP_BY_DECAYED_7D);

    let cutoffs = DecayCutoffs::at(now);
    let mut binds = decay_factor_binds(&cutoffs, decay);
    // ENTITY_FINDINGS_WHERE_IN: lowered entity set precedes the 7d horizon,
    // then the boundary/entity arrays in `arrayElement(?, indexOf(?, …))` order.
    binds.push(RiskSqlBind::StrList(lowered_entity_keys(entities)));
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_7d_us));
    binds.push(RiskSqlBind::I64List(cleared.boundaries_micros.clone()));
    binds.push(RiskSqlBind::StrList(cleared.entities.clone()));
    source.push_scope_bind(&mut binds);
    // ENTITY_AGGREGATED_SELECT: 24h bounds for raw sum, decayed sum, count.
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    cleared.push_watch_binds(&mut binds);
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));

    RiskChQuery {
        sql: source.substitute(sql),
        binds,
    }
}

/// Entity-set scores: the entity-grain rows (base and
/// effective 24h/7d scores) for a set of normalized member values, matched
/// case-insensitively. Same projection as [`entity_scores_query`].
pub fn entity_set_scores_query(
    source: &RiskFindingsSource,
    now: DateTime<Utc>,
    decay: &RiskDecayConfig,
    cleared: &ClearedBoundaries,
    normalized_values: &[String],
    limit: i64,
) -> RiskChQuery {
    let mut sql = String::new();
    sql.push_str(CTE_OPEN);
    sql.push_str(ENTITY_SELECT_COLS);
    sql.push_str(DECAY_FACTOR_EXPR);
    sql.push_str(ENTITY_FINDINGS_WHERE_LOWER_IN);
    sql.push_str(ENTITY_AGGREGATED_SELECT);
    sql.push_str(TAIL_ENTITY_SET);

    let cutoffs = DecayCutoffs::at(now);
    let mut binds = decay_factor_binds(&cutoffs, decay);
    binds.push(RiskSqlBind::StrList(normalized_values.to_vec()));
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_7d_us));
    binds.push(RiskSqlBind::I64List(cleared.boundaries_micros.clone()));
    binds.push(RiskSqlBind::StrList(cleared.entities.clone()));
    source.push_scope_bind(&mut binds);
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    cleared.push_watch_binds(&mut binds);
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    binds.push(RiskSqlBind::I64(limit));

    RiskChQuery {
        sql: source.substitute(sql),
        binds,
    }
}

/// Entity-type facet query (`get_entity_types` / `GET /api/risk/overview`,
/// NAN-1798 P4): distinct entities per inferred type over the same
/// `signal_scores` scan as [`entity_scores_query`] — so the facet counts the
/// exact entity set the leaderboard/entity list shows, instead of the retired
/// all-time PG rollup rows. (The decay column rides along in the shared CTE;
/// ClickHouse prunes it from the unaggregated projection.)
pub fn entity_types_query(
    source: &RiskFindingsSource,
    now: DateTime<Utc>,
    decay: &RiskDecayConfig,
    cleared: &ClearedBoundaries,
) -> RiskChQuery {
    let mut sql = String::new();
    sql.push_str(CTE_OPEN);
    sql.push_str(ENTITY_SELECT_COLS);
    sql.push_str(DECAY_FACTOR_EXPR);
    sql.push_str(ENTITY_FINDINGS_WHERE);
    sql.push_str(FACET_AGGREGATED_SELECT);

    let cutoffs = DecayCutoffs::at(now);
    let mut binds = decay_factor_binds(&cutoffs, decay);
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_7d_us));
    binds.push(RiskSqlBind::I64List(cleared.boundaries_micros.clone()));
    binds.push(RiskSqlBind::StrList(cleared.entities.clone()));
    source.push_scope_bind(&mut binds);

    RiskChQuery {
        sql: source.substitute(sql),
        binds,
    }
}

/// Tail for the precomputed Risk page snapshot (NAN-5841): every entity,
/// hottest-first by the 7d base score, bounded so one statement can never
/// return an unbounded set. Binds: `(limit)`.
const TAIL_SNAPSHOT: &str = r#"            ORDER BY base_decayed_score_7d DESC, entity ASC
            LIMIT ?
        "#;

/// Risk page snapshot (NAN-5841): the SAME entity-grain decayed computation
/// as [`risky_entities_query`] with no score floor, no window filter and no
/// pagination, so one scan yields every row the leaderboard, the band
/// overview and the entity-type facet derive from.
///
/// `cleared` must carry NO score weights: the snapshot stores BASE scores and
/// the reader applies the live score weights (and any clear stamped after
/// the snapshot) at read time, which is what lets the cache serve risk state
/// changes immediately.
pub fn entity_snapshot_query(
    source: &RiskFindingsSource,
    now: DateTime<Utc>,
    decay: &RiskDecayConfig,
    cleared: &ClearedBoundaries,
    limit: i64,
) -> RiskChQuery {
    let mut sql = String::new();
    sql.push_str(CTE_OPEN);
    sql.push_str(ENTITY_SELECT_COLS);
    sql.push_str(DECAY_FACTOR_EXPR);
    sql.push_str(ENTITY_FINDINGS_WHERE);
    sql.push_str(ENTITY_AGGREGATED_SELECT);
    sql.push_str(TAIL_SNAPSHOT);

    let cutoffs = DecayCutoffs::at(now);
    let mut binds = decay_factor_binds(&cutoffs, decay);
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_7d_us));
    binds.push(RiskSqlBind::I64List(cleared.boundaries_micros.clone()));
    binds.push(RiskSqlBind::StrList(cleared.entities.clone()));
    source.push_scope_bind(&mut binds);
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    cleared.push_watch_binds(&mut binds);
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    binds.push(RiskSqlBind::I64(limit));

    RiskChQuery {
        sql: source.substitute(sql),
        binds,
    }
}

/// Lateral-graph risk batch (NAN-1798 P4): one 7d decayed score per matching
/// entity value, restricted in SQL to the graph's normalized node ids
/// (lowered, or lowered first DNS label — the FQDN double-match the retired
/// PG reader performed). One batched statement for the whole node set; the
/// caller maps entity values back to normalized ids.
///
/// `normalized_ids` MUST already be `normalize_id`'d (lowercase) — the SQL
/// lowers only the stored entity side.
pub fn lateral_scores_query(
    source: &RiskFindingsSource,
    now: DateTime<Utc>,
    decay: &RiskDecayConfig,
    cleared: &ClearedBoundaries,
    normalized_ids: &[String],
) -> RiskChQuery {
    let mut sql = String::new();
    sql.push_str(CTE_OPEN);
    sql.push_str(OVERVIEW_SELECT_COLS);
    sql.push_str(DECAY_FACTOR_EXPR);
    sql.push_str(LATERAL_FINDINGS_WHERE);
    sql.push_str(LATERAL_AGGREGATED_SELECT);

    let cutoffs = DecayCutoffs::at(now);
    let mut binds = decay_factor_binds(&cutoffs, decay);
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_7d_us));
    binds.push(RiskSqlBind::I64List(cleared.boundaries_micros.clone()));
    binds.push(RiskSqlBind::StrList(cleared.entities.clone()));
    // LATERAL_FINDINGS_WHERE: the id set twice (lowered entity, lowered first
    // DNS label).
    binds.push(RiskSqlBind::StrList(normalized_ids.to_vec()));
    binds.push(RiskSqlBind::StrList(normalized_ids.to_vec()));
    source.push_scope_bind(&mut binds);
    // LATERAL_AGGREGATED_SELECT: score weight lookup.
    cleared.push_watch_binds(&mut binds);

    RiskChQuery {
        sql: source.substitute(sql),
        binds,
    }
}

/// Decayed risk overview aggregate: entity counts per severity band
/// (30/50/70), total findings, and average score over the SAME decayed
/// computation as [`entity_scores_query`], banded on the `window`'s decayed
/// field (`Last24Hours` → 24h, else 7d).
///
/// NAN-5550: production reads both windows through
/// [`decayed_overview_windows_query`]; this single-window statement is kept
/// as the reference oracle its equivalence tests compare against.
pub fn decayed_overview_query(
    source: &RiskFindingsSource,
    now: DateTime<Utc>,
    decay: &RiskDecayConfig,
    cleared: &ClearedBoundaries,
    window: RiskTimeWindow,
) -> RiskChQuery {
    let (dscore, scount) = if matches!(window, RiskTimeWindow::Last24Hours) {
        ("decayed_score_24h", "signal_count_24h")
    } else {
        ("decayed_score_7d", "signal_count_7d")
    };
    let band = OVERVIEW_BAND_SELECT
        .replace("__DSCORE__", dscore)
        .replace("__SCOUNT__", scount);
    overview_statement(source, now, decay, cleared, &band)
}

/// Both overview windows in ONE pass over the findings (NAN-5550): one row
/// carrying the [`decayed_overview_query`] columns for 24h (`*_24h`) and 7d
/// (`*_7d`). The aggregated CTE already computes both windows per entity;
/// the per-window `WHERE decayed > 0` filter becomes each aggregate's `-If`
/// condition, so every column equals the single-window statement's value
/// (an empty window still yields zeros: `countIf`/`sumIf` over no matching
/// rows are 0, and the average falls back to 0.0 exactly as before).
pub fn decayed_overview_windows_query(
    source: &RiskFindingsSource,
    now: DateTime<Utc>,
    decay: &RiskDecayConfig,
    cleared: &ClearedBoundaries,
) -> RiskChQuery {
    let window_cols = |dscore: &str, scount: &str, suffix: &str| {
        OVERVIEW_WINDOW_BAND_COLS
            .replace("__DSCORE__", dscore)
            .replace("__SCOUNT__", scount)
            .replace("__W__", suffix)
    };
    let band = format!(
        "            SELECT\n{},\n{}\n            FROM aggregated\n        ",
        window_cols("decayed_score_24h", "signal_count_24h", "_24h"),
        window_cols("decayed_score_7d", "signal_count_7d", "_7d"),
    );
    overview_statement(source, now, decay, cleared, &band)
}

/// The shared overview statement: decayed findings CTE + aggregated CTE,
/// then `band` (a projection over `aggregated` that binds nothing).
fn overview_statement(
    source: &RiskFindingsSource,
    now: DateTime<Utc>,
    decay: &RiskDecayConfig,
    cleared: &ClearedBoundaries,
    band: &str,
) -> RiskChQuery {
    let mut sql = String::new();
    sql.push_str(CTE_OPEN);
    sql.push_str(OVERVIEW_SELECT_COLS);
    sql.push_str(DECAY_FACTOR_EXPR);
    sql.push_str(ENTITY_FINDINGS_WHERE);
    sql.push_str(OVERVIEW_AGGREGATED_CTE);
    sql.push_str(band);

    let cutoffs = DecayCutoffs::at(now);
    let mut binds = decay_factor_binds(&cutoffs, decay);
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_7d_us));
    binds.push(RiskSqlBind::I64List(cleared.boundaries_micros.clone()));
    binds.push(RiskSqlBind::StrList(cleared.entities.clone()));
    source.push_scope_bind(&mut binds);
    // OVERVIEW_AGGREGATED_CTE: 24h bound for the decayed sum, the
    // score weight lookup, 24h bound for the count.
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    cleared.push_watch_binds(&mut binds);
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));

    RiskChQuery {
        sql: source.substitute(sql),
        binds,
    }
}

/// Exact per-rule contributions to the given entities' decayed scores
/// (NAN-1658): same source, window, decay curve and cleared-entity boundary
/// as [`entity_scores_query`], grouped by rule, so the breakdown sums to the
/// headline even after a clear (NAN-6140). Entities match case-insensitively.
/// No empty/`unknown` filters — the caller supplies the resolved entity set.
pub fn rule_contributions_query(
    source: &RiskFindingsSource,
    now: DateTime<Utc>,
    decay: &RiskDecayConfig,
    cleared: &ClearedBoundaries,
    entities: &[String],
) -> RiskChQuery {
    let mut sql = String::new();
    sql.push_str(CTE_OPEN);
    sql.push_str(CONTRIB_SELECT_COLS);
    sql.push_str(DECAY_FACTOR_EXPR);
    sql.push_str(CONTRIB_FINDINGS_WHERE);
    sql.push_str(CONTRIB_FINAL_SELECT);

    let cutoffs = DecayCutoffs::at(now);
    let mut binds = decay_factor_binds(&cutoffs, decay);
    // CONTRIB_FINDINGS_WHERE: lowered entity IN-set, the 7d horizon, then the
    // boundary/entity arrays in `arrayElement(?, indexOf(?, …))` order.
    binds.push(RiskSqlBind::StrList(lowered_entity_keys(entities)));
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_7d_us));
    binds.push(RiskSqlBind::I64List(cleared.boundaries_micros.clone()));
    binds.push(RiskSqlBind::StrList(cleared.entities.clone()));
    source.push_scope_bind(&mut binds);
    // CONTRIB_FINAL_SELECT: 24h bounds for fire count and decayed sum.
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));

    RiskChQuery {
        sql: source.substitute(sql),
        binds,
    }
}

/// Entity-grain derived base source for the nPL `dataset=risk` (NAN-1798 P2):
/// one row per entity with the dataset's public column universe (`entity`,
/// `entity_type`, `score_24h/7d`, `raw_score_24h/7d`, `findings_24h/7d`,
/// `distinct_rules_24h/7d`, `distinct_tactics_24h/7d`, `last_finding_at`,
/// `last_rule_name`, `last_severity`).
///
/// Composes the SAME fragments as [`entity_scores_query`] — CTE open, entity
/// select columns, decay `multiIf`, findings WHERE with the cleared-entity
/// boundary — plus the dataset-only `rule_id`/`tactics` inputs, so the decayed
/// `score_24h`/`score_7d` an nPL query sees are structurally the SAME
/// computation as the Risk page / leaderboard (`decayed_score_24h/7d`), never a
/// re-derivation. No selection tail: filtering/ordering/limiting compose in the
/// nPL pipeline on top of this source.
pub fn risk_dataset_base_query(
    source: &RiskFindingsSource,
    now: DateTime<Utc>,
    decay: &RiskDecayConfig,
    cleared: &ClearedBoundaries,
) -> RiskChQuery {
    let mut sql = String::new();
    sql.push_str(CTE_OPEN);
    sql.push_str(DATASET_EXTRA_SELECT_COLS);
    sql.push_str(ENTITY_SELECT_COLS);
    sql.push_str(DECAY_FACTOR_EXPR);
    sql.push_str(ENTITY_FINDINGS_WHERE);
    sql.push_str(DATASET_AGGREGATED_SELECT);

    let cutoffs = DecayCutoffs::at(now);
    let mut binds = decay_factor_binds(&cutoffs, decay);
    // ENTITY_FINDINGS_WHERE: 7d horizon, then boundary/entity arrays in
    // `arrayElement(?, indexOf(?, …))` placeholder order.
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_7d_us));
    binds.push(RiskSqlBind::I64List(cleared.boundaries_micros.clone()));
    binds.push(RiskSqlBind::StrList(cleared.entities.clone()));
    source.push_scope_bind(&mut binds);
    // DATASET_AGGREGATED_SELECT: 24h bounds for decayed sum, raw sum, finding
    // count, distinct rules, distinct tactics.
    binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    // Score weight lookup, then the remaining four bounds.
    cleared.push_watch_binds(&mut binds);
    for _ in 0..4 {
        binds.push(RiskSqlBind::I64(cutoffs.cutoff_24h_us));
    }

    RiskChQuery {
        sql: source.substitute(sql),
        binds,
    }
}

/// One entity's finding-origin manifest (NAN-5697): the distinct normalized
/// `origin_source_types` of its findings since the horizon, plus how many of
/// those findings carry no origin at all (legacy / malformed rows).
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[cfg_attr(feature = "clickhouse", derive(clickhouse::Row))]
pub struct RiskOriginRow {
    /// The finding's `risk_entity`, verbatim (the risk grain's `entity`).
    /// Empty for the whole-window form of [`risk_origin_query`].
    pub entity: String,
    pub origin_source_types: Vec<String>,
    pub unresolved: u64,
}

/// Origin manifest of the findings behind risk-dataset rows (NAN-5697).
///
/// A `dataset=risk` rule's rows are entity aggregates over the findings
/// stream, so their provenance is the union of the contributing findings'
/// persisted `origin_source_types`. The query is deliberately a SUPERSET of
/// what the grain read: no cleared-entity boundary, no upper time bound and an
/// earlier horizon than the grain's 7d. Over-attributing hides a notable from
/// more source-restricted viewers, never fewer (the fail-closed direction).
///
/// `entities = Some(..)` returns one row per listed entity that has findings;
/// `None` returns a single row (entity `''`) over every finding since the
/// horizon, for rows that cannot be keyed to one entity.
///
/// The horizon compares the raw `timestamp` column (never a function of it),
/// so the daily partitions and the `ORDER BY` timestamp prune.
///
/// Binds: `(horizon_start_us[, entities[]])`.
pub fn risk_origin_query(
    source: &RiskFindingsSource,
    horizon_start_us: i64,
    entities: Option<&[String]>,
) -> RiskChQuery {
    let (entity_select, entity_filter, group_by) = match entities {
        Some(_) => ("entity", "\n                  AND __RISK_ENTITY__ IN ?", "\n            GROUP BY entity"),
        None => ("'' AS entity", "", ""),
    };
    let sql = format!(
        r#"
            SELECT
                {entity_select},
                groupUniqArrayArray(origins) AS origin_source_types,
                toUInt64(countIf(empty(origins))) AS unresolved
            FROM (
                SELECT
                    __RISK_ENTITY__ AS entity,
                    arrayFilter(o -> o != '', arrayMap(o -> lowerUTF8(trimBoth(o)), __ORIGIN_SOURCE_TYPES__)) AS origins
                FROM __LOGS_TBL__
                WHERE source_type = 'findings'
                  AND __RISK_ENTITY__ != ''
                  AND timestamp >= fromUnixTimestamp64Micro(toInt64(?), 'UTC'){entity_filter}
            ){group_by}
        "#
    );
    let mut binds = vec![RiskSqlBind::I64(horizon_start_us)];
    if let Some(entities) = entities {
        binds.push(RiskSqlBind::StrList(entities.to_vec()));
    }
    RiskChQuery {
        // No `__RISK_SOURCE_SCOPE__` marker: the engine attributes as the
        // system, over every finding, whatever scope `source` carries.
        sql: source.substitute(sql),
        binds,
    }
}

/// The per-request configuration the nPL `dataset=risk` base source is built
/// from (NAN-1798 P2): the SAME decay factors and cleared-entity boundaries
/// the enterprise `RiskRepository` binds, plus the evaluation anchor for the
/// fixed trailing 24h/7d windows. Resolved per request by the cached
/// [`RiskQueryConfigProvider`](super::config_provider::RiskQueryConfigProvider)
/// and handed to the SQL generator by `core_search`.
#[derive(Debug, Clone, PartialEq)]
pub struct RiskQueryConfig {
    pub decay: RiskDecayConfig,
    pub cleared: ClearedBoundaries,
    /// Anchor for the decay-bucket cutoffs and the trailing 24h/7d windows —
    /// generation time in production; pinned by tests for deterministic SQL.
    pub now: DateTime<Utc>,
}

impl Default for RiskQueryConfig {
    /// Built-in defaults (shipped decay curve, nothing cleared, anchored at
    /// `Utc::now()`): the fallback when a generator is pointed at the risk
    /// dataset without a resolved per-request config — e.g. a bare
    /// `with_dataset(Risk)` in tests. `core_search` always resolves the real
    /// config so production scores match the Risk page / leaderboard.
    fn default() -> Self {
        Self {
            decay: RiskDecayConfig::default(),
            cleared: ClearedBoundaries::from_map(&HashMap::new()),
            now: Utc::now(),
        }
    }
}

#[cfg(test)]
#[path = "clickhouse_sql_tests.rs"]
mod clickhouse_sql_tests;
