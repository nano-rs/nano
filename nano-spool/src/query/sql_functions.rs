// SPDX-License-Identifier: AGPL-3.0-or-later

//! The DuckDB functions and types a caller's own SQL may use.
//!
//! Every function of the bundled DuckDB is in exactly one list below, and a test compares the two
//! lists with `duckdb_functions()`. A DuckDB upgrade that adds a function fails that test until
//! somebody has read what the function does. At run time a name in neither list is refused.
//! Types work the same way.
//!
//! A function belongs in [`REFUSED`] when it does any of these:
//! - reads the catalog, settings, session, files, environment or network
//! - parses or runs SQL, or turns text into a type (`json_serialize_sql`, `from_json`, `make_type`)
//! - sleeps, writes a log or changes state
//! - can crash the process on hostile data (`json_contains`, `json_merge_patch_diff` and the
//!   `VARIANT` functions recurse once per JSON level) or reserves memory outside DuckDB's limit
//! - is an internal helper with no use in a query

use std::collections::HashSet;
use std::sync::OnceLock;

/// What the review of a function name says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunctionReview {
    Allowed,
    Refused,
    /// In neither list: treat it as refused.
    Unknown,
}

/// Functions a query may call, separated by white space.
const ALLOWED: &str = r#"
    != !~~ !~~* % & && * ** + - ->> / // < <-> << <= <=> <@ = > >= >> @ @> ^ ^@ abs acos acosh
    add age aggregate ago alias any_value apply approx_count_distinct approx_quantile
    approx_top_k arbitrary arg_max arg_max_null arg_max_nulls_last arg_min arg_min_null
    arg_min_nulls_last argmax argmin array_agg array_aggr array_aggregate array_append
    array_apply array_cat array_concat array_contains array_cosine_distance
    array_cosine_similarity array_cross_product array_distance array_distinct array_dot_product
    array_extract array_filter array_grade_up array_has array_has_all array_has_any
    array_indexof array_inner_product array_intersect array_length array_negative_dot_product
    array_negative_inner_product array_pop_back array_pop_front array_position array_prepend
    array_push_back array_push_front array_reverse array_reverse_sort array_select
    array_slice array_sort array_to_json array_to_string array_to_string_comma_default
    array_transform array_unique array_value array_where array_zip ascii asin asinh assert_true
    atan atan2 atanh avg bar base64 bin binom bit_and bit_count bit_length bit_or bit_position
    bit_xor bitstring_agg bool_and bool_or cardinality cbrt ceil ceiling century char_length
    character_length chr concat concat_ws contains corr cos cosh cot count count_if count_star
    countif covar_pop covar_samp cume_dist current_date current_localtime current_localtimestamp
    current_time current_timestamp date_add date_diff date_part date_sub date_trunc datediff
    datepart datesub datetrunc day dayname dayofmonth dayofweek dayofyear days_in_month decade
    decimal_average decimal_division decode degrees dense_rank divide editdist3 element_at
    encode ends_with entropy enum_code enum_first enum_last enum_range enum_range_boundary epoch
    epoch_ms epoch_ns epoch_us equi_width_bins era error even exp factorial favg fdiv fill
    filter first first_value flatten floor fmod format format_bytes formatreadabledecimalsize
    formatreadablesize from_base64 from_binary from_hex fsum gamma gcd gen_random_uuid
    generate_series generate_subscripts geomean geometric_mean get_bit get_current_time
    get_current_timestamp grade_up greatest greatest_common_divisor group_concat hamming hash
    hex histogram histogram_exact hour if ilike_escape instr isfinite isinf isnan isodow isoyear
    jaccard jaro_similarity jaro_winkler_similarity json json_array json_array_length
    json_deep_merge json_exists json_extract json_extract_path json_extract_path_text
    json_extract_string json_group_array json_group_object json_group_structure json_insert
    json_keys json_merge_patch json_normalize json_object json_pretty
    json_quote json_remove json_replace json_set json_strip_nulls json_structure json_type
    json_valid json_value julian kahan_sum kurtosis kurtosis_pop lag last last_day last_value
    lcase lcm lead least least_common_multiple left left_grapheme len length length_grapheme
    levenshtein lgamma like_escape list list_aggr list_aggregate list_any_value list_append
    list_apply list_approx_count_distinct list_avg list_bit_and list_bit_or list_bit_xor
    list_bool_and list_bool_or list_cat list_concat list_contains list_cosine_distance
    list_cosine_similarity list_count list_distance list_distinct list_dot_product list_element
    list_entropy list_extract list_filter list_first list_grade_up list_has list_has_all
    list_has_any list_histogram list_indexof list_inner_product list_intersect list_kurtosis
    list_kurtosis_pop list_last list_mad list_max list_median list_min list_mode
    list_negative_dot_product list_negative_inner_product list_pack list_position list_prepend
    list_product list_reverse list_reverse_sort list_select list_sem list_skewness
    list_slice list_sort list_stddev_pop list_stddev_samp list_string_agg list_sum
    list_transform list_unique list_value list_var_pop list_var_samp list_where list_zip listagg
    ln localtime localtimestamp log log10 log2 lower lpad ltrim lttb mad make_date make_time
    make_timestamp make_timestamp_ms make_timestamp_ns map map_concat map_contains
    map_contains_entry map_contains_value map_entries map_extract map_extract_value
    map_from_entries map_keys map_values max max_by md5 md5_number md5_number_lower
    md5_number_upper mean median microsecond millennium millisecond min min_by minute mismatches
    mod mode month monthname multiply nano_cidr_match nano_like nano_lower nano_regex
    nano_trunc_utf8 nanosecond nextafter nfc_normalize not_ilike_escape not_like_escape now
    nth_value ntile nullif octet_length ord overlay parse_dirname parse_dirpath parse_filename
    parse_formatted_bytes parse_path path_join percent_rank pg_size_pretty pg_typeof pi position
    pow power prefix printf product quantile quantile_cont quantile_disc quarter radians random
    range rank rank_dense regexp_escape regexp_extract regexp_extract_all
    regexp_full_match regexp_matches regexp_replace regexp_split_to_array regexp_split_to_table
    regr_avgx regr_avgy regr_count regr_intercept regr_r2 regr_slope regr_sxx regr_sxy regr_syy
    repeat replace reservoir_quantile reverse right right_grapheme round round_even roundbankers
    row row_number row_to_json rpad rtrim second sem set_bit sha1 sha256 sign signbit sin sinh
    skewness split split_part sqrt starts_with stddev stddev_pop stddev_samp str_split
    str_split_regex strftime string_agg string_split string_split_regex string_to_array
    strip_accents strlen strpos strptime struct_concat struct_contains struct_extract
    struct_extract_at struct_has struct_indexof struct_insert struct_keys struct_pack
    struct_position struct_update struct_values substr substring substring_grapheme subtract
    suffix sum sum_no_overflow sumkahan switch tan tanh time_bucket timezone timezone_hour
    timezone_minute to_base to_base64 to_binary to_centuries to_days to_decades to_hex to_hours
    to_json to_microseconds to_millennia to_milliseconds to_minutes to_months to_quarters
    to_seconds to_timestamp to_weeks to_years today transaction_timestamp translate trim trunc
    try_strptime typeof ucase unbin unhex unicode union_extract union_tag union_value unnest
    upper url_decode url_encode uuid uuid_extract_timestamp uuid_extract_version uuidv4 uuidv7
    var_pop var_samp variance wavg week weekday weekofyear weighted_avg xor year yearweek | || ~
    ~~ ~~* ~~~
"#;

/// Functions a query must never call, separated by white space.
const REFUSED: &str = r#"
    !__postfix __between __cast __internal_barrier __internal_compress_geometry_point
    __internal_compress_integral_ubigint __internal_compress_integral_uinteger
    __internal_compress_integral_usmallint __internal_compress_integral_utinyint
    __internal_compress_string_hugeint __internal_compress_string_ubigint
    __internal_compress_string_uhugeint __internal_compress_string_uinteger
    __internal_compress_string_usmallint __internal_compress_string_utinyint
    __internal_compressed_materialization_cast __internal_decompress_geometry_point
    __internal_decompress_integral_bigint __internal_decompress_integral_hugeint
    __internal_decompress_integral_integer __internal_decompress_integral_smallint
    __internal_decompress_integral_ubigint __internal_decompress_integral_uhugeint
    __internal_decompress_integral_uinteger __internal_decompress_integral_usmallint
    __internal_decompress_string __internal_json_copy_to_geojson __internal_json_copy_to_json
    __internal_tablefilter_bloom_filter __internal_tablefilter_dynamic
    __internal_tablefilter_optional __internal_tablefilter_prefix_range
    __internal_tablefilter_selectivity_optional array_reduce array_resize bitstring bitstring_byte_comparable
    can_cast_implicitly cast_to_type col_description combine combine_aggr constant_or_null
    create_sort_key current_catalog current_connection_id current_database current_query
    current_query_id current_role current_schema current_schemas current_setting
    current_transaction_id current_user currval damerau_levenshtein finalize format_pg_type
    format_type from_json from_json_strict get_block_size get_type getvariable
    has_any_column_privilege has_column_privilege has_database_privilege
    has_foreign_data_wrapper_privilege has_function_privilege has_language_privilege
    has_schema_privilege has_sequence_privilege has_server_privilege has_table_privilege
    has_tablespace_privilege hive_partition_component in_search_path index_key inet_client_addr
    inet_client_port inet_server_addr inet_server_port invoke is_histogram_other_bin
    json_contains json_copy_strftime_if_date json_copy_strftime_if_timestamp
    json_deserialize_sql json_merge_patch_diff json_serialize_plan json_serialize_sql json_transform
    json_transform_strict list_reduce list_resize make_type map_to_pg_oid map_type_id_to_pg_oid nextval
    normalized_interval obj_description parse_duckdb_log_message pg_collation_is_visible
    pg_conf_load_time pg_conversion_is_visible pg_function_is_visible pg_get_constraintdef
    pg_get_expr pg_get_viewdef pg_has_role pg_is_other_temp_schema pg_my_temp_schema
    pg_opclass_is_visible pg_operator_is_visible pg_opfamily_is_visible pg_postmaster_start_time
    pg_sleep pg_table_is_visible pg_ts_config_is_visible pg_ts_dict_is_visible
    pg_ts_parser_is_visible pg_ts_template_is_visible pg_type_is_visible reduce remap_struct
    replace_type session_user setseed setval shobj_description sleep_ms st_asbinary st_asgeojson
    st_astext st_aswkb st_aswkt st_crs st_geomfromgeojson st_geomfromwkb st_intersects_extent
    st_setcrs stats timetz_byte_comparable to_aggregate_state txid_current unpivot_list user
    variant_array_length variant_bytes_to_variant variant_comparator variant_contains
    variant_exists variant_extract variant_extract_string variant_group_array
    variant_group_object variant_keys variant_normalize variant_to_parquet_variant variant_type
    variant_typeof vector_type version vertex_extract write_log
"#;

/// Operators whose name has spaces in it.
const ALLOWED_OPERATORS: [&str; 2] = ["is distinct from", "is not distinct from"];

/// Types a query may name.
const ALLOWED_TYPES: &str = "\
bool boolean logical bit bitstring \
tinyint smallint integer bigint hugeint int int1 int2 int4 int8 int16 int32 int64 int128 integral \
short long signed oid \
utinyint usmallint uinteger ubigint uhugeint uint8 uint16 uint32 uint64 uint128 \
float float4 float8 real double dec decimal numeric bignum varint \
varchar char bpchar nvarchar string text json blob bytea binary varbinary uuid guid \
date time timetz time_ns datetime timestamp timestamptz timestamp_s timestamp_ms timestamp_us \
timestamp_ns timestamptz_ns interval \
list array struct row tuple map union enum null";

const ALLOWED_TYPES_WITH_SPACES: [&str; 2] =
    ["timestamp with time zone", "time with time zone"];

/// Types that build deep values from text and recurse once per level, and the type of types.
#[cfg(test)]
const REFUSED_TYPES: [&str; 4] = ["variant", "parquet_variant", "geometry", "type"];

/// The schemas and databases of the sandbox. `x.lower()` is a call on the column `x` when `x` is
/// none of these.
const SANDBOX_SCHEMAS: [&str; 7] =
    ["duckdb_internal", "information_schema", "main", "memory", "pg_catalog", "system", "temp"];

/// Whether `name.f()` can mean a function of a schema instead of a call on the column `name`.
pub fn is_database_or_schema(name: &str) -> bool {
    SANDBOX_SCHEMAS.iter().any(|known| name.eq_ignore_ascii_case(known))
}

/// Whether a query may name the type `name`. Type names ignore case, as in DuckDB.
pub fn is_allowed_type(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ALLOWED_TYPES_WITH_SPACES.contains(&lower.as_str())
        || ALLOWED_TYPES.split(' ').any(|allowed| allowed == lower)
}

/// Look `name` up in the reviewed lists. Function names ignore case, as in DuckDB.
pub fn review_function(name: &str) -> FunctionReview {
    static LISTS: OnceLock<(HashSet<&'static str>, HashSet<&'static str>)> = OnceLock::new();
    let (allowed, refused) = LISTS.get_or_init(|| {
        (
            ALLOWED.split_whitespace().chain(ALLOWED_OPERATORS).collect(),
            REFUSED.split_whitespace().collect(),
        )
    });
    let lower = name.to_ascii_lowercase();
    if refused.contains(lower.as_str()) {
        FunctionReview::Refused
    } else if allowed.contains(lower.as_str()) {
        FunctionReview::Allowed
    } else {
        FunctionReview::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::gear2_duckdb::{DuckDbConfig, DuckDbExecutor};
    use crate::query::sql_ast::with_select_tree;
    use serde_json::Value;

    /// Everything an expression can call. The guard refuses every call in `FROM`, so functions
    /// that only work there are left out.
    fn functions() -> Vec<(String, String, Option<String>)> {
        let db = DuckDbExecutor::open_sandboxed(DuckDbConfig::default()).unwrap();
        let mut stmt = db
            .connection()
            .prepare(
                "SELECT DISTINCT function_name, function_type, macro_definition \
                 FROM duckdb_functions() \
                 WHERE function_type NOT IN ('table', 'table_macro', 'pragma')",
            )
            .unwrap();
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap();
        rows.map(Result::unwrap).collect()
    }

    #[test]
    fn every_duckdb_function_has_been_reviewed() {
        let all = functions();
        assert!(all.len() > 500, "only {} functions listed", all.len());
        let unknown: Vec<_> = all
            .iter()
            .filter(|(name, _, _)| review_function(name) == FunctionReview::Unknown)
            .map(|(name, kind, body)| format!("{name} ({kind}) {}", body.as_deref().unwrap_or("")))
            .collect();
        assert!(
            unknown.is_empty(),
            "read what these DuckDB functions do, then add each to ALLOWED or REFUSED: {unknown:#?}"
        );
        let both: Vec<_> = ALLOWED
            .split_whitespace()
            .filter(|n| REFUSED.split_whitespace().any(|r| r == *n))
            .collect();
        assert!(both.is_empty(), "in both lists: {both:?}");
    }

    #[test]
    fn every_duckdb_type_has_been_reviewed() {
        let db = DuckDbExecutor::open_sandboxed(DuckDbConfig::default()).unwrap();
        let mut stmt = db
            .connection()
            .prepare("SELECT DISTINCT lower(type_name) FROM duckdb_types()")
            .unwrap();
        let types: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(types.len() > 60, "{types:?}");
        for name in types {
            assert!(
                is_allowed_type(&name) != REFUSED_TYPES.contains(&name.as_str()),
                "review the DuckDB type {name}, then add it to ALLOWED_TYPES or REFUSED_TYPES"
            );
        }
        assert!(is_allowed_type("VARCHAR") && !is_allowed_type("Variant") && !is_allowed_type(""));
    }

    #[test]
    fn allowed_macros_only_call_allowed_functions() {
        fn called(node: &Value, out: &mut Vec<String>) {
            match node {
                Value::Array(items) => items.iter().for_each(|i| called(i, out)),
                Value::Object(map) => {
                    if let Some(name) = map.get("function_name").and_then(Value::as_str) {
                        out.push(name.to_string());
                    }
                    map.values().for_each(|v| called(v, out));
                }
                _ => {}
            }
        }
        let mut checked = 0;
        for (name, _, body) in functions() {
            let Some(body) = body else { continue };
            if review_function(&name) != FunctionReview::Allowed {
                continue;
            }
            let calls = with_select_tree(&format!("SELECT {body}"), |tree| {
                let mut out = Vec::new();
                called(tree, &mut out);
                out
            })
            .unwrap_or_else(|e| panic!("{name}: {body}: {e}"));
            for call in calls {
                assert_eq!(
                    review_function(&call),
                    FunctionReview::Allowed,
                    "macro {name} calls {call}: {body}"
                );
            }
            checked += 1;
        }
        assert!(checked > 40, "only {checked} macros checked");
    }

    #[test]
    fn known_dangerous_functions_are_refused() {
        for name in [
            "json_serialize_sql", "json_merge_patch_diff", "JSON_SERIALIZE_PLAN", "json_deserialize_sql", "sleep_ms",
            "pg_sleep", "current_setting", "getvariable", "pg_get_viewdef", "format_type",
            "get_block_size", "current_query", "txid_current", "from_json", "variant_normalize",
        ] {
            assert_eq!(review_function(name), FunctionReview::Refused, "{name}");
        }
        for name in ["read_text", "getenv", "a_function_from_the_future"] {
            assert_eq!(review_function(name), FunctionReview::Unknown, "{name}");
        }
    }

    /// DuckDB itself refuses a wildcard in a path that comes from rows. The guard relies on it.
    #[test]
    fn duckdb_refuses_wildcards_in_paths_from_rows() {
        let conn = duckdb::Connection::open_in_memory().unwrap();
        let read = |sql: &str| conn.query_row(sql, [], |row| row.get::<_, Option<String>>(0));
        for sql in [
            "SELECT json_extract('{\"a\":1}', p)::VARCHAR FROM (VALUES ('$.**')) v(p)",
            "SELECT json_extract('{\"a\":1}', p)::VARCHAR FROM (SELECT '$.**' AS p)",
            "WITH c AS (SELECT '$.**' AS p) SELECT json_extract('{\"a\":1}', c.p)::VARCHAR FROM c",
            "SELECT json_extract('{\"a\":1}', (SELECT '$.**'))::VARCHAR",
            "SELECT json_extract('{\"a\":1}', '$.*' || p)::VARCHAR FROM (SELECT '*' AS p)",
            "SELECT list_transform(['$.**'], lambda p: json_extract('{\"a\":1}', p))::VARCHAR",
        ] {
            let error = read(sql).expect_err(sql).to_string();
            assert!(error.contains("wildcards"), "{sql}: {error}");
        }
        assert!(read("SELECT json_extract('{\"a\":1}', '$.**')::VARCHAR").is_ok());
    }

    /// `x.lower()` is a call on the column `x`, because the sandbox has no other schema than these.
    #[test]
    fn every_schema_of_the_sandbox_is_known() {
        let conn = duckdb::Connection::open_in_memory().unwrap();
        let mut names = conn
            .prepare("SELECT schema_name FROM duckdb_schemas() UNION SELECT database_name FROM duckdb_databases(internal := true)")
            .or_else(|_| conn.prepare("SELECT schema_name FROM duckdb_schemas() UNION SELECT database_name FROM duckdb_databases()"))
            .unwrap();
        let names: Vec<String> =
            names.query_map([], |row| row.get(0)).unwrap().map(Result::unwrap).collect();
        assert!(names.len() >= 5, "{names:?}");
        for name in names {
            assert!(SANDBOX_SCHEMAS.contains(&name.as_str()), "{name}");
        }
    }
}
