// SPDX-License-Identifier: AGPL-3.0-or-later

//! Native O(N) Rust execution engine for `# NAN-2421 residual spill` VRL blocks (`NAN-6245`).
//!
//! `nano-rs/parsers` appends a ~330-line generated `# NAN-2421 residual spill` footer to every
//! OCSF parser to spill unconsumed source leaves into `.unmapped`. Interpreting that footer in
//! VRL runs 4+ full `parse_json!(encode_json(...))` round-trips, O(N^2) `__repr` string
//! concatenation, recursive `map_keys`, and per-field regex + substring scans on every event
//! (~5.7x CPU tax per vCPU on live 20 TB/day GKE ingest soaks).
//!
//! At VRL compile time, [`lower_residual_spill`] verifies that the delimited
//! `# NAN-2421 residual spill.` ... `# END NAN-2421 residual spill` block matches the exact
//! canonical template and strictly parses its declarative `# BEGIN parser-specific transformations`
//! rules (`lowercase`, `epoch_ms` with optional `local_clock`, `scale`, `hex`, `enum`,
//! optional `__reference_consumed`, `__decl`, and `__preserve`).
//!
//! **Fail-safe invariant:** If ANY statement outside `# BEGIN ... # END` differs from the verified
//! template, or if ANY transform/rule construct inside `# BEGIN ... # END` is unrecognized,
//! [`lower_residual_spill`] returns `None` and the caller compiles and runs the original VRL
//! untouched — never silently dropping unmapped fields or altering semantics.

use chrono::SecondsFormat;
use convert_case::{Case, Casing};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use vrl::compiler::conversion::Conversion;
use vrl::compiler::value::VrlValueArithmetic;
use vrl::compiler::{Program, TargetValue, TimeZone};
use vrl::value::{KeyString, ObjectMap, Value as VrlValue};

/// Exact marker opening a generated NAN-2421 residual spill block.
pub const RESIDUAL_SPILL_START_MARKER: &str = "# NAN-2421 residual spill.";
/// Exact marker closing a generated NAN-2421 residual spill block.
pub const RESIDUAL_SPILL_END_MARKER: &str = "# END NAN-2421 residual spill";

const TRANSFORMS_BEGIN_MARKER: &str = "# BEGIN parser-specific transformations";
const TRANSFORMS_END_MARKER: &str = "# END parser-specific transformations";

/// Metadata key written by the lowered VRL bridge (`%__nano_rs_spill = { ... }`) and immediately
/// popped by [`CompiledResidualSpill::apply`] before any downstream VRL or JSON conversion runs.
const BRIDGE_METADATA_KEY: &str = "__nano_rs_spill";

/// Maximum scalar leaves kept in a linear [`ReprBucket::Small`] before promoting to a
/// [`ReprBucket::Large`] hash set to guarantee O(N) runtime even on huge arrays.
const SMALL_REPR_BUCKET_LIMIT: usize = 16;

/// Container nesting limit matching `serde_json`'s default 128-level recursion limit (`remaining_depth = 128`,
/// error when entering the 128th nested `{` or `[`), preventing stack overflows on adversarial VRL-constructed
/// objects and matching raw VRL `parse_json!(encode_json(...))` error semantics exactly.
const MAX_JSON_RECURSION_DEPTH: usize = 128;

const RECURSION_LIMIT_ERR: &str = "residual spill recursion limit exceeded";

/// Canonical non-comment VRL code lines of the v2/v3 `scripts/residual/spill.vrl` prefix
/// (between `# NAN-2421 residual spill.` and `# BEGIN parser-specific transformations`).
const CANONICAL_PREFIX_CODE: &[&str] = &[
    "__mapped = .",
    "__discard = del(__mapped.raw_data)",
    "__existing = del(__mapped.unmapped)",
    "__existing = object(parse_json!(encode_json(__existing))) ?? {}",
    "__mapped = object!(parse_json!(encode_json(__mapped)))",
    "if __mapped.message == __raw_body { __discard = del(__mapped.message) }",
    r#"__copy = object!(parse_json!(encode_json({"source": __source_kv, "existing": __existing})))"#,
    r#"__repr = """#,
    "for_each(flatten(__mapped)) -> |path, value| {",
    "__p = encode_json(path)",
    "if is_array(value) {",
    "for_each(array!(value)) -> |_i, item| {",
    "if is_object(item) {",
    "for_each(flatten(object!(item))) -> |sub, leaf| {",
    r#"__q = encode_json(path + "." + sub)"#,
    "if is_array(leaf) {",
    "for_each(array!(leaf)) -> |_j, x| {",
    "if !is_object(x) && !is_array(x) {",
    r#"__repr = __repr + ("," + __q + "=" + encode_json(encode_json(x)))"#,
    r#"if is_string(x) || is_float(x) { __repr = __repr + ("," + __q + "=" + encode_json(to_string!(x))) }"#,
    "}",
    "}",
    "} else {",
    r#"__repr = __repr + ("," + __q + "=" + encode_json(encode_json(leaf)))"#,
    r#"if is_string(leaf) || is_float(leaf) { __repr = __repr + ("," + __q + "=" + encode_json(to_string!(leaf))) }"#,
    "}",
    "}",
    "} else if !is_array(item) {",
    r#"__repr = __repr + ("," + __p + "=" + encode_json(encode_json(item)))"#,
    r#"if is_string(item) || is_float(item) { __repr = __repr + ("," + __p + "=" + encode_json(to_string!(item))) }"#,
    "}",
    "}",
    "} else {",
    r#"__repr = __repr + ("," + __p + "=" + encode_json(encode_json(value)))"#,
    r#"if is_string(value) || is_float(value) { __repr = __repr + ("," + __p + "=" + encode_json(to_string!(value))) }"#,
    "}",
    "}",
    r#"__consumed = """#,
    "__escaped = object!(__copy.source)",
    "__tilde = false",
    r#"if match(encode_json(__escaped), r'[.~](?:[^"\\]|\\.)*":') {"#,
    "__escaped = map_keys(__escaped, recursive: true) -> |key| {",
    r#"replace(replace(key, "~", "~0"), ".", "~1")"#,
    "}",
    r#"__tilde = contains(encode_json(__escaped), "~")"#,
    "}",
    "__flat = flatten(__escaped)",
];

/// Canonical non-comment VRL code lines of the v2 `scripts/residual/spill.vrl` suffix
/// (between `# END parser-specific transformations` and `# END NAN-2421 residual spill`).
/// Retained for backward compatibility with existing and custom user parsers.
const CANONICAL_SUFFIX_CODE: &[&str] = &[
    "for_each(__flat) -> |key, value| {",
    "__kt = encode_json(key)",
    r#"if match(__kt, r'[\x28\x29\x5B\x5D\x7B\x7D]') {"#,
    r#"__kt = replace(replace(replace(replace(replace(replace(__kt, r'\x28', "\\u0028"), r'\x29', "\\u0029"), r'\x5B', "\\u005b"), r'\x5D', "\\u005d"), r'\x7B', "\\u007b"), r'\x7D', "\\u007d")"#,
    "}",
    r#"__at = find(__decl, "\n" + __kt + "\t")"#,
    "if is_integer(__at) && !is_object(value) {",
    "__rest = slice!(__decl, int!(__at) + strlen(__kt) + 2)",
    "__hit = false",
    r#"for_each(array!(parse_json!(slice!(__rest, 0, int!(find(__rest, "\n")))))) -> |_i, target| {"#,
    r#"__tok = "," + encode_json(target) + "=""#,
    "if !__hit && is_array(value) {",
    "__all = !is_empty(array!(value))",
    "for_each(array!(value)) -> |_j, item| {",
    "if __all {",
    "__all = !is_object(item) && !is_array(item) && (contains(__repr, __tok + encode_json(encode_json(item))) || ((is_string(item) || is_float(item)) && contains(__repr, __tok + encode_json(to_string!(item)))))",
    "}",
    "}",
    "__hit = __all",
    "} else if !__hit {",
    "__hit = contains(__repr, __tok + encode_json(encode_json(value))) || ((is_string(value) || is_float(value)) && contains(__repr, __tok + encode_json(to_string!(value))))",
    "}",
    "}",
    r#"if __hit { __consumed = __consumed + ("," + encode_json(key)) }"#,
    "}",
    "}",
    "__distinct = true",
    "if __tilde {",
    r#"__distinct = length(map_keys(__flat) -> |key| { replace(replace(key, "~1", "."), "~0", "~") }) == length(__flat)"#,
    "}",
    "__kept = {}",
    "__names = {}",
    "if __distinct {",
    "__kept = filter(__flat) -> |key, value| {",
    r#"value != __raw_body && !contains(__consumed, "," + encode_json(key))"#,
    "}",
    "__names = map_keys(__kept) -> |key| {",
    r#"if __tilde { key = replace(replace(key, "~1", "."), "~0", "~") }"#,
    r#"__parts = map_values(split(key, ".")) -> |part| { snakecase(string!(part)) }"#,
    r#"join!(__parts, ".")"#,
    "}",
    "}",
    "__residual = {}",
    "if __distinct && length(__names) == length(__kept) {",
    "__residual = map_values(__names) -> |value| {",
    "if is_array(value) || is_object(value) {",
    "if __tilde {",
    r#"value = get!(map_keys({"v": value}, recursive: true) -> |inner| {"#,
    r#"replace(replace(inner, "~1", "."), "~0", "~")"#,
    r#"}, ["v"])"#,
    "}",
    "__complex = is_object(value)",
    "if is_array(value) {",
    "for_each(array!(value)) -> |_index, item| {",
    "if is_object(item) || is_array(item) { __complex = true }",
    "}",
    "}",
    "if __complex { value = encode_json(value) }",
    "}",
    "value",
    "}",
    "} else {",
    "__spilled = filter(__flat) -> |key, value| {",
    r#"value != __raw_body && !contains(__consumed, "," + encode_json(key))"#,
    "}",
    "__plain = map_values(keys(__spilled)) -> |key| {",
    r#"key = replace(replace(string!(key), "~1", "."), "~0", "~")"#,
    r#"join!(map_values(split(key, ".")) -> |part| { snakecase(string!(part)) }, ".")"#,
    "}",
    "__shared = filter(tally!(__plain)) -> |_name, count| { count > 1 }",
    r#"__shared = "\n" + join!(map_values(keys(__shared)) -> |name| { encode_json(name) }, "\n") + "\n""#,
    "__escaped_names = map_values(keys(__spilled)) -> |key| {",
    "key = string!(key)",
    r#"if contains(key, "~1") {"#,
    r#"join!(map_values(split(key, ".")) -> |segment| {"#,
    r#"join!(map_values(split(string!(segment), "~1")) -> |piece| {"#,
    r#"replace(snakecase(replace(string!(piece), "~0", "~")), "~", "~0")"#,
    r#"}, "~1")"#,
    r#"}, ".")"#,
    r#"} else { "" }"#,
    "}",
    "__escaped_shared = filter(tally!(__escaped_names)) -> |_name, count| { count > 1 }",
    r#"__escaped_shared = "\n" + join!(map_values(keys(__escaped_shared)) -> |name| { encode_json(name) }, "\n") + "\n""#,
    "for_each(__flat) -> |key, value| {",
    r#"__token = "," + encode_json(key)"#,
    "__escaped_key = key",
    r#"key = replace(replace(key, "~1", "."), "~0", "~")"#,
    "if is_array(value) || is_object(value) {",
    r#"value = get!(map_keys({"v": value}, recursive: true) -> |inner| {"#,
    r#"replace(replace(inner, "~1", "."), "~0", "~")"#,
    r#"}, ["v"])"#,
    "}",
    "if !contains(__consumed, __token) && value != __raw_body {",
    r#"__parts = map_values(split(key, ".")) -> |part| { snakecase(string!(part)) }"#,
    r#"__base = join!(__parts, ".")"#,
    r#"if contains(__escaped_key, "~1") && contains(__shared, "\n" + encode_json(__base) + "\n") {"#,
    r#"__escaped_name = join!(map_values(split(__escaped_key, ".")) -> |segment| {"#,
    r#"join!(map_values(split(string!(segment), "~1")) -> |piece| {"#,
    r#"replace(snakecase(replace(string!(piece), "~0", "~")), "~", "~0")"#,
    r#"}, "~1")"#,
    r#"}, ".")"#,
    r#"if !contains(__escaped_shared, "\n" + encode_json(__escaped_name) + "\n") { __base = __escaped_name }"#,
    "}",
    "__key = __base",
    "__suffix = 2",
    "if includes(keys(__residual), __key) {",
    "for_each(__flat) -> |_other_key, _other_value| {",
    "if includes(keys(__residual), __key) {",
    r#"__key = __base + "_" + to_string(__suffix)"#,
    "__suffix = __suffix + 1",
    "}",
    "}",
    "}",
    "__complex = is_object(value)",
    "if is_array(value) {",
    "for_each(array!(value)) -> |_index, item| {",
    "if is_object(item) || is_array(item) { __complex = true }",
    "}",
    "}",
    "__spill = if __complex { encode_json(value) } else { value }",
    "__residual = set!(__residual, [__key], __spill)",
    "}",
    "}",
    "}",
    r#"if match(encode_json(keys(__residual)), r'"nano(?:"|\.|~1|_time_assumed_tz"|_time_source"|_operational")') {"#,
    "for_each(object!(__residual)) -> |key, value| {",
    r#"if includes(["nano", "nano_time_assumed_tz", "nano_time_source", "nano_operational"], key) || starts_with(key, "nano.") || starts_with(key, "nano~1") {"#,
    r#"__rk = "source_" + key"#,
    "__rn = 2",
    "if includes(keys(__residual), __rk) {",
    "for_each(__residual) -> |_other_key, _other_value| {",
    "if includes(keys(__residual), __rk) {",
    r#"__rk = "source_" + key + "_" + to_string(__rn)"#,
    "__rn = __rn + 1",
    "}",
    "}",
    "}",
    "__residual = remove!(__residual, [key])",
    "__residual = set!(__residual, [__rk], value)",
    "}",
    "}",
    "}",
    "__original_values = null",
    "for_each(flatten(__existing)) -> |key, value| {",
    r#"if !is_null(value) && value != "" && !is_array(value) && !is_object(value) && value != __raw_body {"#,
    "__json = encode_json(value)",
    r#"__as_json = "," + encode_json(__json)"#,
    "__as_string = __as_json",
    r#"if is_string(value) { __as_string = "," + __json } else if is_float(value) { __as_string = "," + encode_json(to_string!(value)) }"#,
    "if __original_values == null {",
    "__original_values = join!(map_values(values(flatten(__source_kv))) -> |source_value| {",
    "__source_json = encode_json(source_value)",
    r#"__tokens = "," + encode_json(__source_json)"#,
    "if is_string(source_value) {",
    r#"__tokens = __tokens + "," + __source_json"#,
    "} else if !is_object(source_value) && !is_array(source_value) && !is_integer(source_value) && !is_boolean(source_value) {",
    r#"__tokens = __tokens + "," + encode_json(to_string(source_value) ?? "")"#,
    "}",
    "__tokens",
    r#"}, "")"#,
    "}",
    "__source_set = string!(__original_values)",
    "__keep = !contains(__source_set, __as_json) && !contains(__source_set, __as_string)",
    r#"if __keep && is_string(value) && match(string!(value), r'^[ \t\n\r]*[\x5B\x7B]') {"#,
    "__decoded, __decode_err = parse_json(string!(value))",
    "__keep = !(__decode_err == null && (is_object(__decoded) || is_array(__decoded)))",
    "}",
    "if __keep {",
    "__key = snakecase(key)",
    "if !includes(keys(__residual), __key) { __residual = set!(__residual, [__key], value) }",
    "}",
    "}",
    "}",
    "for_each(__preserve) -> |_index, key| {",
    "__derived = get!(object!(__copy.existing), [string!(key)])",
    "if __derived != null { __residual = set!(__residual, [string!(key)], __derived) }",
    "}",
    r#"if __time_assumed && !__time_inline { __residual = set!(__residual, ["nano_time_assumed_tz"], __src_tz_label) }"#,
    "__discard = del(.unmapped)",
    "if !is_empty(__residual) { .unmapped = __residual }",
    ".",
];

/// Canonical non-comment VRL code lines of the v3 `scripts/residual/spill.vrl` suffix
/// (`NAN-6299` / `FRO-992` / Mythos `f024`: adds `__next_suffix = {}` and `__taken` early-stop
/// bounded collision loops for both general snake-case collisions and reserved `source_*` renames).
const CANONICAL_SUFFIX_CODE_V3_BOUNDED: &[&str] = &[
    "for_each(__flat) -> |key, value| {",
    "__kt = encode_json(key)",
    r#"if match(__kt, r'[\x28\x29\x5B\x5D\x7B\x7D]') {"#,
    r#"__kt = replace(replace(replace(replace(replace(replace(__kt, r'\x28', "\\u0028"), r'\x29', "\\u0029"), r'\x5B', "\\u005b"), r'\x5D', "\\u005d"), r'\x7B', "\\u007b"), r'\x7D', "\\u007d")"#,
    "}",
    r#"__at = find(__decl, "\n" + __kt + "\t")"#,
    "if is_integer(__at) && !is_object(value) {",
    "__rest = slice!(__decl, int!(__at) + strlen(__kt) + 2)",
    "__hit = false",
    r#"for_each(array!(parse_json!(slice!(__rest, 0, int!(find(__rest, "\n")))))) -> |_i, target| {"#,
    r#"__tok = "," + encode_json(target) + "=""#,
    "if !__hit && is_array(value) {",
    "__all = !is_empty(array!(value))",
    "for_each(array!(value)) -> |_j, item| {",
    "if __all {",
    "__all = !is_object(item) && !is_array(item) && (contains(__repr, __tok + encode_json(encode_json(item))) || ((is_string(item) || is_float(item)) && contains(__repr, __tok + encode_json(to_string!(item)))))",
    "}",
    "}",
    "__hit = __all",
    "} else if !__hit {",
    "__hit = contains(__repr, __tok + encode_json(encode_json(value))) || ((is_string(value) || is_float(value)) && contains(__repr, __tok + encode_json(to_string!(value))))",
    "}",
    "}",
    r#"if __hit { __consumed = __consumed + ("," + encode_json(key)) }"#,
    "}",
    "}",
    "__distinct = true",
    "if __tilde {",
    r#"__distinct = length(map_keys(__flat) -> |key| { replace(replace(key, "~1", "."), "~0", "~") }) == length(__flat)"#,
    "}",
    "__kept = {}",
    "__names = {}",
    "if __distinct {",
    "__kept = filter(__flat) -> |key, value| {",
    r#"value != __raw_body && !contains(__consumed, "," + encode_json(key))"#,
    "}",
    "__names = map_keys(__kept) -> |key| {",
    r#"if __tilde { key = replace(replace(key, "~1", "."), "~0", "~") }"#,
    r#"__parts = map_values(split(key, ".")) -> |part| { snakecase(string!(part)) }"#,
    r#"join!(__parts, ".")"#,
    "}",
    "}",
    "__residual = {}",
    "__next_suffix = {}",
    "if __distinct && length(__names) == length(__kept) {",
    "__residual = map_values(__names) -> |value| {",
    "if is_array(value) || is_object(value) {",
    "if __tilde {",
    r#"value = get!(map_keys({"v": value}, recursive: true) -> |inner| {"#,
    r#"replace(replace(inner, "~1", "."), "~0", "~")"#,
    r#"}, ["v"])"#,
    "}",
    "__complex = is_object(value)",
    "if is_array(value) {",
    "for_each(array!(value)) -> |_index, item| {",
    "if is_object(item) || is_array(item) { __complex = true }",
    "}",
    "}",
    "if __complex { value = encode_json(value) }",
    "}",
    "value",
    "}",
    "} else {",
    "__spilled = filter(__flat) -> |key, value| {",
    r#"value != __raw_body && !contains(__consumed, "," + encode_json(key))"#,
    "}",
    "__plain = map_values(keys(__spilled)) -> |key| {",
    r#"key = replace(replace(string!(key), "~1", "."), "~0", "~")"#,
    r#"join!(map_values(split(key, ".")) -> |part| { snakecase(string!(part)) }, ".")"#,
    "}",
    "__shared = filter(tally!(__plain)) -> |_name, count| { count > 1 }",
    r#"__shared = "\n" + join!(map_values(keys(__shared)) -> |name| { encode_json(name) }, "\n") + "\n""#,
    "__escaped_names = map_values(keys(__spilled)) -> |key| {",
    "key = string!(key)",
    r#"if contains(key, "~1") {"#,
    r#"join!(map_values(split(key, ".")) -> |segment| {"#,
    r#"join!(map_values(split(string!(segment), "~1")) -> |piece| {"#,
    r#"replace(snakecase(replace(string!(piece), "~0", "~")), "~", "~0")"#,
    r#"}, "~1")"#,
    r#"}, ".")"#,
    r#"} else { "" }"#,
    "}",
    "__escaped_shared = filter(tally!(__escaped_names)) -> |_name, count| { count > 1 }",
    r#"__escaped_shared = "\n" + join!(map_values(keys(__escaped_shared)) -> |name| { encode_json(name) }, "\n") + "\n""#,
    "for_each(__flat) -> |key, value| {",
    r#"__token = "," + encode_json(key)"#,
    "__escaped_key = key",
    r#"key = replace(replace(key, "~1", "."), "~0", "~")"#,
    "if is_array(value) || is_object(value) {",
    r#"value = get!(map_keys({"v": value}, recursive: true) -> |inner| {"#,
    r#"replace(replace(inner, "~1", "."), "~0", "~")"#,
    r#"}, ["v"])"#,
    "}",
    "if !contains(__consumed, __token) && value != __raw_body {",
    r#"__parts = map_values(split(key, ".")) -> |part| { snakecase(string!(part)) }"#,
    r#"__base = join!(__parts, ".")"#,
    r#"if contains(__escaped_key, "~1") && contains(__shared, "\n" + encode_json(__base) + "\n") {"#,
    r#"__escaped_name = join!(map_values(split(__escaped_key, ".")) -> |segment| {"#,
    r#"join!(map_values(split(string!(segment), "~1")) -> |piece| {"#,
    r#"replace(snakecase(replace(string!(piece), "~0", "~")), "~", "~0")"#,
    r#"}, "~1")"#,
    r#"}, ".")"#,
    r#"if !contains(__escaped_shared, "\n" + encode_json(__escaped_name) + "\n") { __base = __escaped_name }"#,
    "}",
    "__key = __base",
    "if includes(keys(__residual), __key) {",
    "__suffix = int(get!(__next_suffix, [__base])) ?? 2",
    r#"__key = __base + "_" + to_string(__suffix)"#,
    "__taken = includes(keys(__residual), __key)",
    "if __taken {",
    "for_each(__flat) -> |_other_key, _other_value| {",
    "if __taken {",
    "__suffix = __suffix + 1",
    r#"__key = __base + "_" + to_string(__suffix)"#,
    "__taken = includes(keys(__residual), __key)",
    "}",
    "}",
    "}",
    "__next_suffix = set!(__next_suffix, [__base], __suffix + 1)",
    "}",
    "__complex = is_object(value)",
    "if is_array(value) {",
    "for_each(array!(value)) -> |_index, item| {",
    "if is_object(item) || is_array(item) { __complex = true }",
    "}",
    "}",
    "__spill = if __complex { encode_json(value) } else { value }",
    "__residual = set!(__residual, [__key], __spill)",
    "}",
    "}",
    "}",
    r#"if match(encode_json(keys(__residual)), r'"nano(?:"|\.|~1|_time_assumed_tz"|_time_source"|_operational")') {"#,
    "for_each(object!(__residual)) -> |key, value| {",
    r#"if includes(["nano", "nano_time_assumed_tz", "nano_time_source", "nano_operational"], key) || starts_with(key, "nano.") || starts_with(key, "nano~1") {"#,
    r#"__rk = "source_" + key"#,
    "__rn = 2",
    "__taken = includes(keys(__residual), __rk)",
    "if __taken {",
    "for_each(__residual) -> |_other_key, _other_value| {",
    "if __taken {",
    r#"__rk = "source_" + key + "_" + to_string(__rn)"#,
    "__rn = __rn + 1",
    "__taken = includes(keys(__residual), __rk)",
    "}",
    "}",
    "}",
    "__residual = remove!(__residual, [key])",
    "__residual = set!(__residual, [__rk], value)",
    "}",
    "}",
    "}",
    "__original_values = null",
    "for_each(flatten(__existing)) -> |key, value| {",
    r#"if !is_null(value) && value != "" && !is_array(value) && !is_object(value) && value != __raw_body {"#,
    "__json = encode_json(value)",
    r#"__as_json = "," + encode_json(__json)"#,
    "__as_string = __as_json",
    r#"if is_string(value) { __as_string = "," + __json } else if is_float(value) { __as_string = "," + encode_json(to_string!(value)) }"#,
    "if __original_values == null {",
    "__original_values = join!(map_values(values(flatten(__source_kv))) -> |source_value| {",
    "__source_json = encode_json(source_value)",
    r#"__tokens = "," + encode_json(__source_json)"#,
    "if is_string(source_value) {",
    r#"__tokens = __tokens + "," + __source_json"#,
    "} else if !is_object(source_value) && !is_array(source_value) && !is_integer(source_value) && !is_boolean(source_value) {",
    r#"__tokens = __tokens + "," + encode_json(to_string(source_value) ?? "")"#,
    "}",
    "__tokens",
    r#"}, "")"#,
    "}",
    "__source_set = string!(__original_values)",
    "__keep = !contains(__source_set, __as_json) && !contains(__source_set, __as_string)",
    r#"if __keep && is_string(value) && match(string!(value), r'^[ \t\n\r]*[\x5B\x7B]') {"#,
    "__decoded, __decode_err = parse_json(string!(value))",
    "__keep = !(__decode_err == null && (is_object(__decoded) || is_array(__decoded)))",
    "}",
    "if __keep {",
    "__key = snakecase(key)",
    "if !includes(keys(__residual), __key) { __residual = set!(__residual, [__key], value) }",
    "}",
    "}",
    "}",
    "for_each(__preserve) -> |_index, key| {",
    "__derived = get!(object!(__copy.existing), [string!(key)])",
    "if __derived != null { __residual = set!(__residual, [string!(key)], __derived) }",
    "}",
    r#"if __time_assumed && !__time_inline { __residual = set!(__residual, ["nano_time_assumed_tz"], __src_tz_label) }"#,
    "__discard = del(.unmapped)",
    "if !is_empty(__residual) { .unmapped = __residual }",
    ".",
];

type TargetId = usize;

/// Pre-encoded expected value for an `enum` transform rule (`encode_json(__expected)`).
#[derive(Debug, Clone)]
enum EnumExpected {
    Int(i64),
    Bool(bool),
    Str(String),
    /// Any other JSON scalar (e.g. float), stored as its exact `encode_json` token.
    OtherJsonToken(String),
}

/// One compiled declarative transform rule from `# BEGIN parser-specific transformations`.
#[derive(Debug, Clone)]
enum TransformRule {
    Lowercase {
        target: TargetId,
    },
    EpochMs {
        target: TargetId,
        conversion: Conversion,
        has_local_clock: bool,
    },
    Scale {
        target: TargetId,
        factor: f64,
    },
    Hex {
        target: TargetId,
    },
    Enum {
        target: TargetId,
        values: HashMap<String, EnumExpected>,
    },
}

/// Compiled native Rust residual-spill plan extracted from a verified `# NAN-2421 residual spill`
/// VRL footer. Immutable and `Send + Sync` so it can live behind `Arc` on `CompiledParser`.
#[derive(Debug, Clone)]
pub struct CompiledResidualSpill {
    /// Escaped flattened source key -> transform rules matching that key.
    transforms_by_key: HashMap<String, Vec<TransformRule>>,
    /// Escaped flattened source key -> declared target path IDs (`__decl`).
    decl: HashMap<String, Vec<TargetId>>,
    /// Watched OCSF target path -> dense `TargetId` (`0..num_targets`).
    target_ids: HashMap<String, TargetId>,
    /// All dot-separated prefixes (including full paths) of `target_ids`, allowing O(1) subtree
    /// pruning when walking the mapped OCSF output object.
    watched_prefixes: HashSet<String>,
    num_targets: usize,
    /// Top-level keys of existing `.unmapped` preserved verbatim after source spill (`__preserve`).
    preserve: Vec<String>,
    /// Whether any `epoch_ms` transform rule references `__lc_shifted`.
    has_local_clock: bool,
    /// Whether the block merges `__reference_consumed` (e.g. `windows_sysmon`).
    has_reference_consumed: bool,
    /// Deterministic SHA-256 hex digest of the `# BEGIN ... # END` transforms section for
    /// parser fingerprinting when callers hot-swap a compiled program without raw source bytes.
    transforms_sha256_hex: String,
}

impl CompiledResidualSpill {
    /// Deterministic SHA-256 hex digest of the compiled `# BEGIN ... # END` transforms section.
    #[inline]
    pub(crate) fn transforms_fingerprint(&self) -> &str {
        &self.transforms_sha256_hex
    }
}

/// Output of compile-time `# NAN-2421 residual spill` lowering.
#[derive(Debug, Clone)]
pub struct LoweredResidualSpill {
    /// VRL source before `# NAN-2421 residual spill.` plus the compact `%__nano_rs_spill` bridge.
    pub pre_vrl: String,
    /// Optional non-empty executable VRL statements following `# END NAN-2421 residual spill`
    /// (e.g. an `extension_vrl` or Nano Pipe step appended after the parser).
    pub post_vrl: Option<String>,
    /// Compiled native Rust residual-spill executor.
    pub spill: CompiledResidualSpill,
}

/// A compiled VRL 0.38 [`Program`] paired with an optional native Rust [`CompiledResidualSpill`]
/// and optional standalone post-spill [`Program`].
#[derive(Debug)]
pub struct CompiledVrlProgram {
    pub program: Program,
    pub residual_spill: Option<CompiledResidualSpill>,
    pub post_program: Option<Program>,
}

impl CompiledVrlProgram {
    /// Wrap a raw unmodified VRL [`Program`] with zero native residual-spill overhead.
    #[inline]
    pub fn from_raw_program(program: Program) -> Self {
        Self {
            program,
            residual_spill: None,
            post_program: None,
        }
    }

    /// Returns `true` when this program uses the native Rust `# NAN-2421` residual-spill engine.
    #[inline]
    pub fn has_native_residual_spill(&self) -> bool {
        self.residual_spill.is_some()
    }
}

/// Attempt to lower a VRL program's `# NAN-2421 residual spill` block into a native Rust
/// [`CompiledResidualSpill`] plus a 1-statement `%__nano_rs_spill` metadata bridge.
///
/// Returns `None` immediately (O(1) substring check) when no `# NAN-2421 residual spill.` marker
/// is present, or fail-safely returns `None` if ANY line outside `# BEGIN ... # END` or ANY
/// construct inside `# BEGIN ... # END` is unrecognized.
pub fn lower_residual_spill(source: &str) -> Option<LoweredResidualSpill> {
    if !source.contains(RESIDUAL_SPILL_START_MARKER) {
        return None;
    }

    // Normalize CRLF without touching normal LF sources.
    let normalized: Cow<'_, str> = if source.contains('\r') {
        Cow::Owned(source.replace("\r\n", "\n"))
    } else {
        Cow::Borrowed(source)
    };
    let src = normalized.as_ref();

    // Locate the unique start and end lines of the `# NAN-2421 residual spill.` block.
    let lines: Vec<&str> = src.split('\n').collect();
    let mut start_line: Option<(usize, &str)> = None;
    let mut end_line: Option<usize> = None;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed_start = line.trim_start_matches([' ', '\t']);
        if trimmed_start.starts_with(RESIDUAL_SPILL_START_MARKER) {
            // Multiple residual spill blocks are unexpected -> fail-safe.
            if start_line.is_some() {
                return None;
            }
            let indent = &line[..line.len() - trimmed_start.len()];
            start_line = Some((idx, indent));
        } else if trimmed_start.trim_end() == RESIDUAL_SPILL_END_MARKER {
            if start_line.is_none() || end_line.is_some() {
                return None;
            }
            end_line = Some(idx);
        }
    }

    let (start_idx, indent) = start_line?;
    let end_idx = end_line?;
    if end_idx <= start_idx {
        return None;
    }

    // Strip the uniform leading indentation of the block so indented blocks match cleanly.
    let mut block_lines: Vec<&str> = Vec::with_capacity(end_idx - start_idx + 1);
    for &line in &lines[start_idx..=end_idx] {
        if line.trim().is_empty() {
            block_lines.push("");
        } else if let Some(stripped) = line.strip_prefix(indent) {
            block_lines.push(stripped);
        } else {
            return None;
        }
    }

    // Split the block around `# BEGIN parser-specific transformations` and
    // `# END parser-specific transformations`.
    let mut begin_rel: Option<usize> = None;
    let mut end_rel: Option<usize> = None;
    for (i, line) in block_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed == TRANSFORMS_BEGIN_MARKER {
            if begin_rel.is_some() {
                return None;
            }
            begin_rel = Some(i);
        } else if trimmed == TRANSFORMS_END_MARKER {
            if begin_rel.is_none() || end_rel.is_some() {
                return None;
            }
            end_rel = Some(i);
        }
    }
    let begin_i = begin_rel?;
    let end_i = end_rel?;
    if end_i <= begin_i {
        return None;
    }

    // 1. Verify canonical prefix & suffix VRL code lines byte-for-byte.
    //    Accept both v2 (`CANONICAL_SUFFIX_CODE`) for existing/custom parsers and v3 bounded
    //    (`CANONICAL_SUFFIX_CODE_V3_BOUNDED`, NAN-6299 / Mythos f024) for updated parsers.
    let prefix_code = extract_code_lines(&block_lines[..begin_i]);
    if prefix_code != CANONICAL_PREFIX_CODE {
        return None;
    }
    let suffix_code = extract_code_lines(&block_lines[end_i + 1..]);
    if suffix_code != CANONICAL_SUFFIX_CODE && suffix_code != CANONICAL_SUFFIX_CODE_V3_BOUNDED {
        return None;
    }

    // 2. Strictly parse `# BEGIN parser-specific transformations` ... `# END ...`.
    let spill = parse_transforms_section(&block_lines[begin_i + 1..end_i])?;

    // 3. Build `pre_vrl` (everything before `# NAN-2421` + compact metadata bridge) and optional
    //    `post_vrl` (only if non-comment executable code follows `# END NAN-2421`).
    //    Fail-safe: refuse lowering if user VRL outside the block touches `%` metadata (or leaves
    //    a quoted literal unclosed) or mentions our internal bridge metadata key, preventing
    //    dynamic `% = parse_json!(...)` writes from spoofing `%__nano_rs_spill` across early
    //    `return` or clobbering `%` metadata!
    let trailing_slice = &lines[end_idx + 1..];
    if vrl_touches_metadata_or_unclosed_literal(&lines[..start_idx])
        || vrl_touches_metadata_or_unclosed_literal(trailing_slice)
        || lines[..start_idx]
            .iter()
            .chain(trailing_slice.iter())
            .any(|l| l.contains(BRIDGE_METADATA_KEY))
    {
        return None;
    }

    let mut pre_vrl = String::with_capacity(src.len().min(4096) + 256);
    for line in &lines[..start_idx] {
        pre_vrl.push_str(line);
        pre_vrl.push('\n');
    }
    pre_vrl.push_str(indent);
    pre_vrl.push_str("%__nano_rs_spill = {\n");
    pre_vrl.push_str(indent);
    pre_vrl.push_str("    \"src\": __source_kv,\n");
    pre_vrl.push_str(indent);
    pre_vrl.push_str("    \"raw\": __raw_body,\n");
    pre_vrl.push_str(indent);
    pre_vrl.push_str("    \"ta\": __time_assumed && !__time_inline,\n");
    pre_vrl.push_str(indent);
    pre_vrl.push_str("    \"tz\": __src_tz_label,\n");
    if spill.has_local_clock {
        pre_vrl.push_str(indent);
        pre_vrl.push_str("    \"lc\": __lc_shifted,\n");
    }
    if spill.has_reference_consumed {
        pre_vrl.push_str(indent);
        pre_vrl.push_str("    \"ref\": array!(__reference_consumed),\n");
    }
    pre_vrl.push_str(indent);
    pre_vrl.push_str("}\n");
    pre_vrl.push_str(indent);
    pre_vrl.push_str(".\n");

    let has_trailing_code = trailing_slice.iter().any(|l| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    });
    let post_vrl = if has_trailing_code {
        Some(trailing_slice.join("\n"))
    } else {
        None
    };

    Some(LoweredResidualSpill {
        pre_vrl,
        post_vrl,
        spill,
    })
}

fn extract_code_lines<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    lines
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// Returns `true` if `lines` contains any `%` token outside VRL comments (`#...`), double-quoted
/// strings (`"..."`), and single-quoted literals (`'...'`), OR if a quoted literal is left
/// unclosed at the end of `lines`.
fn vrl_touches_metadata_or_unclosed_literal(lines: &[&str]) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum LexState {
        Code,
        DoubleQuote,
        SingleQuote,
    }

    let mut state = LexState::Code;
    for line in lines {
        let mut chars = line.chars();
        while let Some(ch) = chars.next() {
            match state {
                LexState::Code => match ch {
                    '#' => break,
                    '"' => state = LexState::DoubleQuote,
                    '\'' => state = LexState::SingleQuote,
                    '%' => return true,
                    _ => {}
                },
                LexState::DoubleQuote => match ch {
                    '\\' => {
                        let _ = chars.next();
                    }
                    '"' => state = LexState::Code,
                    _ => {}
                },
                LexState::SingleQuote => match ch {
                    '\\' => {
                        let _ = chars.next();
                    }
                    '\'' => state = LexState::Code,
                    _ => {}
                },
            }
        }
    }
    state != LexState::Code
}

/// Scan a single plain double-quoted VRL string literal from the start of `input`, returning the
/// decoded string and remaining slice.
///
/// Strictly rejects VRL template interpolation (`{{` / `}}`), raw control characters, and
/// JSON-only escapes illegal in VRL (`\uXXXX` without braces, `\/`, `\b`, `\f`, etc.). Only the
/// canonical VRL escapes `\\`, `\"`, `\n`, `\r`, `\t`, and `\u{HEX}` are accepted; anything else
/// returns `None` so lowering declines cleanly and raw VRL handles it.
fn scan_plain_vrl_string_literal(input: &str) -> Option<(String, &str)> {
    let body = input.strip_prefix('"')?;
    let mut out = String::with_capacity(body.len().min(256));
    let mut chars = body.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => {
                return Some((out, &body[idx + 1..]));
            }
            '\\' => {
                let (_, esc) = chars.next()?;
                match esc {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let (_, open) = chars.next()?;
                        if open != '{' {
                            return None;
                        }
                        let mut hex = String::with_capacity(6);
                        let mut closed = false;
                        for (_, hc) in chars.by_ref() {
                            if hc == '}' {
                                closed = true;
                                break;
                            }
                            if !hc.is_ascii_hexdigit() || hex.len() >= 6 {
                                return None;
                            }
                            hex.push(hc);
                        }
                        if !closed || hex.is_empty() {
                            return None;
                        }
                        let cp = u32::from_str_radix(&hex, 16).ok()?;
                        let decoded = char::from_u32(cp)?;
                        out.push(decoded);
                    }
                    _ => return None,
                }
            }
            '{' if chars.peek().is_some_and(|&(_, next)| next == '{') => return None,
            '}' if chars.peek().is_some_and(|&(_, next)| next == '}') => return None,
            c if c.is_control() => return None,
            c => out.push(c),
        }
    }
    None
}

fn parse_plain_vrl_string_literal(lit: &str) -> Option<String> {
    let (decoded, rest) = scan_plain_vrl_string_literal(lit)?;
    if !rest.is_empty() {
        return None;
    }
    Some(decoded)
}

fn parse_plain_vrl_string_array(lit: &str) -> Option<Vec<String>> {
    let mut rest = lit.strip_prefix('[')?.trim_start_matches([' ', '\t']);
    let mut out = Vec::new();
    if let Some(after) = rest.strip_prefix(']') {
        return after.is_empty().then_some(out);
    }
    loop {
        let (item, after_item) = scan_plain_vrl_string_literal(rest)?;
        out.push(item);
        rest = after_item.trim_start_matches([' ', '\t']);
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim_start_matches([' ', '\t']);
        } else if let Some(after_close) = rest.strip_prefix(']') {
            return after_close.is_empty().then_some(out);
        } else {
            return None;
        }
    }
}

/// Canonical VRL numeric literal grammar: optional leading `-`, one or more ASCII digits,
/// optional `.` followed by one or more ASCII digits. Rejects `+1000.0`, `.5`, `1.`, `1e3`,
/// `NaN`, `inf`, and numeric underscores so non-canonical or invalid VRL tokens fall back safely.
fn is_canonical_vrl_number_literal(s: &str) -> bool {
    let rest = s.strip_prefix('-').unwrap_or(s);
    if rest.is_empty() {
        return false;
    }
    match rest.split_once('.') {
        Some((int_part, frac_part)) => {
            !int_part.is_empty()
                && !frac_part.is_empty()
                && int_part.bytes().all(|b| b.is_ascii_digit())
                && frac_part.bytes().all(|b| b.is_ascii_digit())
        }
        None => rest.bytes().all(|b| b.is_ascii_digit()),
    }
}

fn parse_plain_vrl_enum_map(lit: &str) -> Option<HashMap<String, EnumExpected>> {
    let mut rest = lit.strip_prefix('{')?.trim_start_matches([' ', '\t']);
    let mut values = HashMap::new();
    if let Some(after) = rest.strip_prefix('}') {
        return after.is_empty().then_some(values);
    }
    loop {
        let (key, after_key) = scan_plain_vrl_string_literal(rest)?;
        rest = after_key.trim_start_matches([' ', '\t']);
        rest = rest.strip_prefix(':')?.trim_start_matches([' ', '\t']);

        let (expected_opt, after_val) = if rest.starts_with('"') {
            let (s, rem) = scan_plain_vrl_string_literal(rest)?;
            (Some(EnumExpected::Str(s)), rem)
        } else {
            let tok_end = rest
                .find([',', '}', ' ', '\t'])
                .unwrap_or(rest.len());
            let tok = &rest[..tok_end];
            let rem = &rest[tok_end..];
            match tok {
                "true" => (Some(EnumExpected::Bool(true)), rem),
                "false" => (Some(EnumExpected::Bool(false)), rem),
                "null" => (None, rem),
                num if is_canonical_vrl_number_literal(num) => {
                    if num.contains('.') {
                        let f: f64 = num.parse().ok()?;
                        if !f.is_finite() {
                            return None;
                        }
                        (
                            Some(EnumExpected::OtherJsonToken(serde_json::to_string(&f).ok()?)),
                            rem,
                        )
                    } else {
                        let i: i64 = num.parse().ok()?;
                        (Some(EnumExpected::Int(i)), rem)
                    }
                }
                _ => return None,
            }
        };

        match expected_opt {
            Some(expected) => {
                values.insert(key, expected);
            }
            None => {
                // `null` values never pass `if __expected != null`, and overwriting an earlier
                // duplicate key with `null` removes it (matching VRL object literal last-wins).
                values.remove(&key);
            }
        }

        rest = after_val.trim_start_matches([' ', '\t']);
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim_start_matches([' ', '\t']);
        } else if let Some(after_close) = rest.strip_prefix('}') {
            return after_close.is_empty().then_some(values);
        } else {
            return None;
        }
    }
}

/// Exact canonical VRL `__kt` encoding of `key` inside `__decl`: `encode_json(key)` with the 6
/// bracket characters `()[]{}` replaced by lowercase `\u0028`..`\u007d`.
fn canonical_decl_key_json(key: &str) -> Option<String> {
    let encoded = serde_json::to_string(key).ok()?;
    if !encoded.contains(['(', ')', '[', ']', '{', '}']) {
        return Some(encoded);
    }
    let mut out = String::with_capacity(encoded.len() + 16);
    for ch in encoded.chars() {
        match ch {
            '(' => out.push_str(r"\u0028"),
            ')' => out.push_str(r"\u0029"),
            '[' => out.push_str(r"\u005b"),
            ']' => out.push_str(r"\u005d"),
            '{' => out.push_str(r"\u007b"),
            '}' => out.push_str(r"\u007d"),
            _ => out.push(ch),
        }
    }
    Some(out)
}

/// Register a watched target path and all of its dot-separated prefixes, returning its `TargetId`.
fn intern_target(
    target_path: &str,
    target_ids: &mut HashMap<String, TargetId>,
    watched_prefixes: &mut HashSet<String>,
) -> TargetId {
    if let Some(&id) = target_ids.get(target_path) {
        return id;
    }
    let id = target_ids.len();
    target_ids.insert(target_path.to_string(), id);
    watched_prefixes.insert(target_path.to_string());
    for (dot_idx, _) in target_path.match_indices('.') {
        watched_prefixes.insert(target_path[..dot_idx].to_string());
    }
    id
}

/// Strictly parse the `# BEGIN parser-specific transformations` ... `# END ...` section.
fn parse_transforms_section(lines: &[&str]) -> Option<CompiledResidualSpill> {
    let code = extract_code_lines(lines);
    let mut pos = 0usize;

    let mut target_ids: HashMap<String, TargetId> = HashMap::new();
    let mut watched_prefixes: HashSet<String> = HashSet::new();
    let mut transforms_by_key: HashMap<String, Vec<TransformRule>> = HashMap::new();
    let mut has_local_clock = false;
    let mut has_reference_consumed = false;

    // 1. Optional `for_each(__flat) -> |key, value| { ... }`
    if code.get(pos) == Some(&"for_each(__flat) -> |key, value| {") {
        pos += 1;
        while pos < code.len() && code[pos] != "}" {
            // Expect `if match(key, r'(?x)`
            if code[pos] != "if match(key, r'(?x)" {
                return None;
            }
            pos += 1;
            if code.get(pos) != Some(&r"\A(?:") {
                return None;
            }
            pos += 1;

            let mut matched_keys: Vec<String> = Vec::new();
            while pos < code.len() && code[pos] != r")\z') {" {
                let raw_branch = code[pos];
                let escaped_pat = if matched_keys.is_empty() {
                    raw_branch
                } else {
                    raw_branch.strip_prefix("| ")?
                };
                let literal_key = unescape_key_regex_branch(escaped_pat)?;
                matched_keys.push(literal_key);
                pos += 1;
            }
            if matched_keys.is_empty() || code.get(pos) != Some(&r")\z') {") {
                return None;
            }
            pos += 1;

            // Collect body lines until the closing `}` of this `if match(...) { ... }` block.
            let body_start = pos;
            let mut brace_depth = 1i32;
            while pos < code.len() && brace_depth > 0 {
                brace_depth += count_unquoted_brace_delta(code[pos]);
                if brace_depth == 0 {
                    break;
                }
                pos += 1;
            }
            if brace_depth != 0 || code.get(pos) != Some(&"}") {
                return None;
            }
            let body = &code[body_start..pos];
            pos += 1; // consume closing `}` of `if match`

            let rule = parse_transform_rule_body(body, &mut target_ids, &mut watched_prefixes)?;
            if matches!(
                rule,
                TransformRule::EpochMs {
                    has_local_clock: true,
                    ..
                }
            ) {
                has_local_clock = true;
            }
            for k in matched_keys {
                transforms_by_key.entry(k).or_default().push(rule.clone());
            }
        }
        if code.get(pos) != Some(&"}") {
            return None;
        }
        pos += 1; // consume closing `}` of `for_each(__flat)`
    }

    // 2. Optional `for_each(array!(__reference_consumed)) -> |_index, key| { ... }`
    if code.get(pos) == Some(&"for_each(array!(__reference_consumed)) -> |_index, key| {") {
        if code.get(pos + 1) != Some(&r#"__consumed = __consumed + ("," + encode_json(key))"#)
            || code.get(pos + 2) != Some(&"}")
        {
            return None;
        }
        has_reference_consumed = true;
        pos += 3;
    }

    // 3. Required `__decl = "..."`
    let decl_line = *code.get(pos)?;
    let decl_lit = decl_line.strip_prefix("__decl = ")?;
    let decl_str = parse_plain_vrl_string_literal(decl_lit)?;
    let decl = parse_decl_string(&decl_str, &mut target_ids, &mut watched_prefixes)?;
    pos += 1;

    // 4. Required `__preserve = [...]`
    let preserve_line = *code.get(pos)?;
    let preserve_lit = preserve_line.strip_prefix("__preserve = ")?;
    let preserve = parse_plain_vrl_string_array(preserve_lit)?;
    pos += 1;

    // 5. Fail-safe: reject any unrecognized trailing statements inside `# BEGIN ... # END`.
    if pos != code.len() {
        return None;
    }

    let transforms_digest = crate::storage::sha256(code.join("\n").as_bytes());
    let transforms_sha256_hex = crate::storage::hex_encode(&transforms_digest);

    let num_targets = target_ids.len();
    Some(CompiledResidualSpill {
        transforms_by_key,
        decl,
        target_ids,
        watched_prefixes,
        num_targets,
        preserve,
        has_local_clock,
        has_reference_consumed,
        transforms_sha256_hex,
    })
}

/// Strictly unescape a single branch emitted by `scripts/residual_spill.py::key_regex()`.
///
/// Only literal characters, `\xHH` ASCII escapes (for brackets), and escaped regex metacharacters
/// are accepted. Any unescaped regex metacharacter or character class (`\d`, `\w`, `\s`, etc.)
/// returns `None` so custom regexes fail-safe back to VRL.
fn unescape_key_regex_branch(branch: &str) -> Option<String> {
    if branch.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(branch.len());
    let mut chars = branch.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                let next = chars.next()?;
                if next == 'x' {
                    let h1 = chars.next()?;
                    let h2 = chars.next()?;
                    let mut hex = [0u8; 2];
                    if !h1.is_ascii_hexdigit() || !h2.is_ascii_hexdigit() {
                        return None;
                    }
                    hex[0] = h1 as u8;
                    hex[1] = h2 as u8;
                    let hex_str = std::str::from_utf8(&hex).ok()?;
                    let byte = u8::from_str_radix(hex_str, 16).ok()?;
                    if !byte.is_ascii() || byte.is_ascii_control() {
                        return None;
                    }
                    out.push(byte as char);
                } else if matches!(
                    next,
                    '\\' | '.'
                        | '+'
                        | '*'
                        | '?'
                        | '|'
                        | '^'
                        | '$'
                        | '#'
                        | '&'
                        | '-'
                        | '~'
                        | ' '
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                ) {
                    out.push(next);
                } else {
                    // Reject regex classes (`\d`, `\w`, `\s`, `\A`, `\z`, etc.).
                    return None;
                }
            }
            // Reject any unescaped regex syntax, raw `'` (which terminates VRL `r'...'`),
            // and any Unicode whitespace or control characters (preventing `(?x)` divergence).
            '\'' | '(' | ')' | '[' | ']' | '{' | '}' | '.' | '+' | '*' | '?' | '|' | '^' | '$'
            | '#' => return None,
            c if c.is_whitespace() || c.is_control() => return None,
            _ => out.push(ch),
        }
    }
    Some(out)
}

/// Track net `{` minus `}` outside double-quoted and single-quoted VRL literals on a single line.
fn count_unquoted_brace_delta(line: &str) -> i32 {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut delta = 0i32;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'\'' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            b'{' => {
                delta += 1;
                i += 1;
            }
            b'}' => {
                delta -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    delta
}

/// Extract the target path from `if contains(__repr, "," + "<json_target>" + "=" + encode_json(encode_json(__expected))) { __consumed = __consumed + ("," + encode_json(key)) }`.
fn parse_match_consume_line(line: &str) -> Option<String> {
    let rest = line.strip_prefix(r#"if contains(__repr, "," + "#)?;
    let lit = rest.strip_suffix(
        r#" + "=" + encode_json(encode_json(__expected))) { __consumed = __consumed + ("," + encode_json(key)) }"#,
    )?;
    decode_double_json_target(lit)
}

/// Extract the target path from the local-clock guard line:
/// `if __lc_shifted != "" && !(contains(__repr, "," + "<json_target>" + "=" + encode_json(encode_json(__expected)))) {`
fn parse_lc_guard_line(line: &str) -> Option<String> {
    let rest = line.strip_prefix(r#"if __lc_shifted != "" && !(contains(__repr, "," + "#)?;
    let lit = rest.strip_suffix(r#" + "=" + encode_json(encode_json(__expected)))) {"#)?;
    decode_double_json_target(lit)
}

fn decode_double_json_target(vrl_lit: &str) -> Option<String> {
    let inner_json = parse_plain_vrl_string_literal(vrl_lit)?;
    let target: String = serde_json::from_str(&inner_json).ok()?;
    if target.is_empty() || inner_json != serde_json::to_string(&target).ok()? {
        return None;
    }
    Some(target)
}

/// Strictly match one of the 5 canonical `scripts/residual/transforms.vrl` rule bodies.
fn parse_transform_rule_body(
    body: &[&str],
    target_ids: &mut HashMap<String, TargetId>,
    watched_prefixes: &mut HashSet<String>,
) -> Option<TransformRule> {
    if body.first() != Some(&"__value = value") {
        return None;
    }

    // 1. `lowercase` (5 lines)
    if body.len() == 5
        && body[1] == "if is_string(__value) {"
        && body[2] == "__expected = downcase(string!(__value))"
        && body[4] == "}"
    {
        let target_path = parse_match_consume_line(body[3])?;
        let target = intern_target(&target_path, target_ids, watched_prefixes);
        return Some(TransformRule::Lowercase { target });
    }

    // 2. `epoch_ms` without local_clock (6 lines)
    if body.len() == 6
        && body[2] == "if __clock_err == null {"
        && body[3] == r#"__expected = to_unix_timestamp(__clock, unit: "milliseconds")"#
        && body[5] == "}"
    {
        let fmt = parse_epoch_ms_format_line(body[1])?;
        let target_path = parse_match_consume_line(body[4])?;
        let target = intern_target(&target_path, target_ids, watched_prefixes);
        let conversion = Conversion::timestamp(&fmt, TimeZone::Named(chrono_tz::Tz::UTC));
        return Some(TransformRule::EpochMs {
            target,
            conversion,
            has_local_clock: false,
        });
    }

    // 3. `epoch_ms` with local_clock (13 lines)
    if body.len() == 13
        && body[2] == "if __clock_err == null {"
        && body[3] == r#"__expected = to_unix_timestamp(__clock, unit: "milliseconds")"#
        && body[5] == r#"__lc_at = find(__lc_shifted, "\n" + to_string(__expected) + "\t")"#
        && body[6] == "if is_integer(__lc_at) {"
        && body[7] == "__lc_rest = slice!(__lc_shifted, int!(__lc_at) + strlen(to_string(__expected)) + 2)"
        && body[8] == r#"__expected = to_int(slice!(__lc_rest, 0, int!(find(__lc_rest, "\n")))) ?? __expected"#
        && body[9] == "}"
        && body[10] == "}"
        && body[12] == "}"
    {
        let fmt = parse_epoch_ms_format_line(body[1])?;
        let lc_target = parse_lc_guard_line(body[4])?;
        let target_path = parse_match_consume_line(body[11])?;
        if lc_target != target_path {
            return None;
        }
        let target = intern_target(&target_path, target_ids, watched_prefixes);
        let conversion = Conversion::timestamp(&fmt, TimeZone::Named(chrono_tz::Tz::UTC));
        return Some(TransformRule::EpochMs {
            target,
            conversion,
            has_local_clock: true,
        });
    }

    // 4. `scale` (6 lines)
    if body.len() == 6
        && body[1] == "__number, __number_err = to_float(__value)"
        && body[2] == "if __number_err == null && __value != null && !is_boolean(__value) {"
        && body[5] == "}"
    {
        let factor_str = body[3]
            .strip_prefix("__expected = to_int(__number * ")?
            .strip_suffix(')')?;
        if !is_canonical_vrl_number_literal(factor_str) {
            return None;
        }
        let factor: f64 = if factor_str.contains('.') {
            factor_str.parse::<f64>().ok()?
        } else {
            factor_str.parse::<i64>().ok()? as f64
        };
        if !factor.is_finite() || factor == 0.0 {
            return None;
        }
        let target_path = parse_match_consume_line(body[4])?;
        let target = intern_target(&target_path, target_ids, watched_prefixes);
        return Some(TransformRule::Scale { target, factor });
    }

    // 5. `hex` (7 lines)
    if body.len() == 7
        && body[1] == r#"__hex = replace(downcase(string(__value) ?? ""), r'^0x', "")"#
        && body[2] == "__integer, __integer_err = parse_int(__hex, base: 16)"
        && body[3] == r#"if is_string(__value) && starts_with(downcase(string(__value) ?? ""), "0x") && __integer_err == null {"#
        && body[4] == "__expected = __integer"
        && body[6] == "}"
    {
        let target_path = parse_match_consume_line(body[5])?;
        let target = intern_target(&target_path, target_ids, watched_prefixes);
        return Some(TransformRule::Hex { target });
    }

    // 6. `enum` (7 lines)
    if body.len() == 7
        && body[1] == "if __value != null {"
        && body[3] == "if __expected != null {"
        && body[5] == "}"
        && body[6] == "}"
    {
        let map_vrl = body[2]
            .strip_prefix("__expected = get!(")?
            .strip_suffix(r#", [downcase(to_string(__value) ?? "")])"#)?;
        let values = parse_plain_vrl_enum_map(map_vrl)?;
        let target_path = parse_match_consume_line(body[4])?;
        let target = intern_target(&target_path, target_ids, watched_prefixes);
        return Some(TransformRule::Enum { target, values });
    }

    None
}

fn parse_epoch_ms_format_line(line: &str) -> Option<String> {
    let rest = line.strip_prefix(r#"__clock, __clock_err = parse_timestamp(string(__value) ?? "", "#)?;
    let fmt_lit = rest.strip_suffix(r#", timezone: "UTC")"#)?;
    let fmt = parse_plain_vrl_string_literal(fmt_lit)?;
    if fmt.is_empty() {
        return None;
    }
    Some(fmt)
}

fn parse_decl_string(
    decl_str: &str,
    target_ids: &mut HashMap<String, TargetId>,
    watched_prefixes: &mut HashSet<String>,
) -> Option<HashMap<String, Vec<TargetId>>> {
    let mut decl = HashMap::new();
    if decl_str.is_empty() || decl_str == "\n" {
        return Some(decl);
    }
    if !decl_str.starts_with('\n') || !decl_str.ends_with('\n') {
        return None;
    }
    let inner = &decl_str[1..decl_str.len() - 1];
    for entry in inner.split('\n') {
        if entry.is_empty() {
            continue;
        }
        let (key_json, targets_json) = entry.split_once('\t')?;
        let key: String = serde_json::from_str(key_json).ok()?;
        if key_json != canonical_decl_key_json(&key)? {
            return None;
        }
        let targets: Vec<String> = serde_json::from_str(targets_json).ok()?;
        let ids: Vec<TargetId> = targets
            .iter()
            .map(|t| intern_target(t, target_ids, watched_prefixes))
            .collect();
        // VRL `find()` always returns the first occurrence if a key ever repeats.
        decl.entry(key).or_insert(ids);
    }
    Some(decl)
}

// ============================================================================
// Native O(N) Runtime Execution Engine
// ============================================================================

/// A JSON-normalized scalar leaf stored inside [`ReprBucket`], borrowing `&str` directly from the
/// mapped OCSF object in the 99.9% valid-UTF-8 case.
#[derive(Debug)]
enum ReprLeaf<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(Cow<'a, str>),
}

impl<'a> ReprLeaf<'a> {
    /// Convert a VRL scalar (not `Array` / `Object`) into its JSON-normalized representation
    /// matching `parse_json!(encode_json(v))`.
    #[inline]
    fn from_vrl(v: &'a VrlValue) -> Self {
        match v {
            VrlValue::Null => Self::Null,
            VrlValue::Boolean(b) => Self::Bool(*b),
            VrlValue::Integer(i) => Self::Int(*i),
            VrlValue::Float(f) => {
                let x = f.into_inner();
                if x.is_finite() {
                    Self::Float(x)
                } else {
                    Self::Null
                }
            }
            VrlValue::Bytes(b) => match std::str::from_utf8(b) {
                Ok(s) => Self::Str(Cow::Borrowed(s)),
                Err(_) => Self::Str(Cow::Owned(String::from_utf8_lossy(b).into_owned())),
            },
            VrlValue::String(s) => Self::Str(Cow::Borrowed(s.as_ref())),
            VrlValue::Timestamp(ts) => {
                Self::Str(Cow::Owned(ts.to_rfc3339_opts(SecondsFormat::AutoSi, true)))
            }
            VrlValue::Regex(r) => Self::Str(Cow::Borrowed(r.as_str())),
            VrlValue::Array(_) | VrlValue::Object(_) => {
                unreachable!("ReprLeaf::from_vrl called on container")
            }
        }
    }

    /// Insert the 1 or 2 exact `__repr` tokens for this leaf into `set`:
    /// `encode_json(v)` and (for string or float) `to_string!(v)`.
    fn insert_tokens_into(&self, set: &mut HashSet<String>) {
        match self {
            Self::Null => {
                set.insert("null".to_string());
            }
            Self::Bool(true) => {
                set.insert("true".to_string());
            }
            Self::Bool(false) => {
                set.insert("false".to_string());
            }
            Self::Int(i) => {
                set.insert(i.to_string());
            }
            Self::Float(f) => {
                if let Ok(j) = serde_json::to_string(f) {
                    set.insert(j);
                }
                set.insert(f.to_string());
            }
            Self::Str(s) => {
                if let Ok(j) = serde_json::to_string(s.as_ref()) {
                    set.insert(j);
                }
                set.insert(s.as_ref().to_string());
            }
        }
    }

    /// Exact match against a single `encode_json(__expected)` token for `Int(expected)`.
    #[inline]
    fn matches_strict_int(&self, expected: i64, expected_buf: &str) -> bool {
        match self {
            Self::Int(i) => *i == expected,
            Self::Str(s) => s.as_ref() == expected_buf,
            Self::Float(f) => {
                // `serde_json::to_string` always emits `.0` or exponent, never plain integer text,
                // unless `to_string()` matches `expected_buf`.
                f.to_string() == expected_buf
                    || serde_json::to_string(f).is_ok_and(|j| j == expected_buf)
            }
            Self::Null | Self::Bool(_) => false,
        }
    }

    /// Exact match against a single `encode_json(expected_str)` token.
    #[inline]
    fn matches_strict_str(&self, expected: &str) -> bool {
        match self {
            Self::Str(s) => {
                if s.as_ref() == expected {
                    return true;
                }
                // Edge case: `mapped` leaf is a literal JSON-quoted string (e.g. `"\"foo\""`)
                // whose `to_string!(leaf)` equals `encode_json("foo")`.
                if s.starts_with('"') && s.ends_with('"') {
                    return serde_json::to_string(expected).is_ok_and(|j| j == s.as_ref());
                }
                false
            }
            _ => false,
        }
    }

    /// Exact match against a single `encode_json(expected_bool)` token (`"true"` / `"false"`).
    #[inline]
    fn matches_strict_bool(&self, expected: bool) -> bool {
        let tok = if expected { "true" } else { "false" };
        match self {
            Self::Bool(b) => *b == expected,
            Self::Str(s) => s.as_ref() == tok,
            _ => false,
        }
    }

    /// Exact match against an arbitrary precomputed `encode_json` token string.
    fn matches_strict_token(&self, token: &str) -> bool {
        match self {
            Self::Null => token == "null",
            Self::Bool(b) => token == if *b { "true" } else { "false" },
            Self::Int(i) => {
                let buf = StackI64Buf::new(*i);
                token == buf.as_str()
            }
            Self::Float(f) => {
                f.to_string() == token || serde_json::to_string(f).is_ok_and(|j| j == token)
            }
            Self::Str(s) => {
                s.as_ref() == token || serde_json::to_string(s.as_ref()).is_ok_and(|j| j == token)
            }
        }
    }

    /// Exact loose match (`mapped_tokens(self) ∩ mapped_tokens(other) != ∅`) used by `__decl`.
    #[inline]
    fn matches_loose(&self, other: &ReprLeaf<'_>) -> bool {
        match (self, other) {
            (ReprLeaf::Null, ReprLeaf::Null) => true,
            (ReprLeaf::Bool(a), ReprLeaf::Bool(b)) => a == b,
            (ReprLeaf::Int(a), ReprLeaf::Int(b)) => a == b,
            (ReprLeaf::Str(a), ReprLeaf::Str(b)) => {
                let a = a.as_ref();
                let b = b.as_ref();
                if a == b {
                    return true;
                }
                if a.starts_with('"')
                    && a.ends_with('"')
                    && serde_json::to_string(b).is_ok_and(|jb| jb == a)
                {
                    return true;
                }
                if b.starts_with('"')
                    && b.ends_with('"')
                    && serde_json::to_string(a).is_ok_and(|ja| ja == b)
                {
                    return true;
                }
                false
            }
            (ReprLeaf::Int(i), ReprLeaf::Str(s)) | (ReprLeaf::Str(s), ReprLeaf::Int(i)) => {
                let buf = StackI64Buf::new(*i);
                s.as_ref() == buf.as_str()
            }
            (ReprLeaf::Bool(b), ReprLeaf::Str(s)) | (ReprLeaf::Str(s), ReprLeaf::Bool(b)) => {
                s.as_ref() == if *b { "true" } else { "false" }
            }
            (ReprLeaf::Null, ReprLeaf::Str(s)) | (ReprLeaf::Str(s), ReprLeaf::Null) => {
                s.as_ref() == "null"
            }
            (ReprLeaf::Float(f), other) => {
                let fj = serde_json::to_string(f).unwrap_or_default();
                let fs = f.to_string();
                other.matches_strict_token(&fj) || (fs != fj && other.matches_strict_token(&fs))
            }
            (other, ReprLeaf::Float(f)) => {
                let fj = serde_json::to_string(f).unwrap_or_default();
                let fs = f.to_string();
                other.matches_strict_token(&fj) || (fs != fj && other.matches_strict_token(&fs))
            }
            _ => false,
        }
    }
}

/// Zero-allocation stack decimal formatter for `i64`.
struct StackI64Buf {
    buf: [u8; 24],
    start: usize,
}

impl StackI64Buf {
    #[inline]
    fn new(v: i64) -> Self {
        let mut buf = [0u8; 24];
        let mut pos = buf.len();
        let neg = v < 0;
        let mut n = v.unsigned_abs();
        if n == 0 {
            pos -= 1;
            buf[pos] = b'0';
        } else {
            while n > 0 {
                pos -= 1;
                buf[pos] = b'0' + (n % 10) as u8;
                n /= 10;
            }
        }
        if neg {
            pos -= 1;
            buf[pos] = b'-';
        }
        Self { buf, start: pos }
    }

    #[inline]
    fn as_str(&self) -> &str {
        // SAFETY: `buf[start..]` contains only ASCII digits and optional leading '-'.
        std::str::from_utf8(&self.buf[self.start..]).expect("ascii digits")
    }
}

enum ReprBucket<'a> {
    Small(Vec<ReprLeaf<'a>>),
    Large(HashSet<String>),
}

impl<'a> Default for ReprBucket<'a> {
    fn default() -> Self {
        Self::Small(Vec::new())
    }
}

impl<'a> ReprBucket<'a> {
    fn push(&mut self, leaf: ReprLeaf<'a>) {
        match self {
            Self::Small(items) => {
                if items.len() < SMALL_REPR_BUCKET_LIMIT {
                    items.push(leaf);
                } else {
                    let mut set = HashSet::with_capacity(items.len() * 2 + 4);
                    for existing in items.drain(..) {
                        existing.insert_tokens_into(&mut set);
                    }
                    leaf.insert_tokens_into(&mut set);
                    *self = Self::Large(set);
                }
            }
            Self::Large(set) => {
                leaf.insert_tokens_into(set);
            }
        }
    }

    #[inline]
    fn contains_strict_int(&self, expected: i64) -> bool {
        let buf = StackI64Buf::new(expected);
        let s = buf.as_str();
        match self {
            Self::Small(items) => items.iter().any(|m| m.matches_strict_int(expected, s)),
            Self::Large(set) => set.contains(s),
        }
    }

    #[inline]
    fn contains_strict_str(&self, expected: &str) -> bool {
        match self {
            Self::Small(items) => items.iter().any(|m| m.matches_strict_str(expected)),
            Self::Large(set) => {
                serde_json::to_string(expected).is_ok_and(|tok| set.contains(&tok))
            }
        }
    }

    #[inline]
    fn contains_strict_enum(&self, expected: &EnumExpected) -> bool {
        match expected {
            EnumExpected::Int(i) => self.contains_strict_int(*i),
            EnumExpected::Str(s) => self.contains_strict_str(s),
            EnumExpected::Bool(b) => match self {
                Self::Small(items) => items.iter().any(|m| m.matches_strict_bool(*b)),
                Self::Large(set) => set.contains(if *b { "true" } else { "false" }),
            },
            EnumExpected::OtherJsonToken(tok) => match self {
                Self::Small(items) => items.iter().any(|m| m.matches_strict_token(tok)),
                Self::Large(set) => set.contains(tok),
            },
        }
    }

    #[inline]
    fn contains_loose(&self, query: &ReprLeaf<'_>) -> bool {
        match self {
            Self::Small(items) => items.iter().any(|m| m.matches_loose(query)),
            Self::Large(set) => match query {
                ReprLeaf::Null => set.contains("null"),
                ReprLeaf::Bool(b) => set.contains(if *b { "true" } else { "false" }),
                ReprLeaf::Int(i) => {
                    let buf = StackI64Buf::new(*i);
                    set.contains(buf.as_str())
                }
                ReprLeaf::Float(f) => {
                    serde_json::to_string(f).is_ok_and(|j| set.contains(&j))
                        || set.contains(&f.to_string())
                }
                ReprLeaf::Str(s) => {
                    set.contains(s.as_ref())
                        || serde_json::to_string(s.as_ref()).is_ok_and(|j| set.contains(&j))
                }
            },
        }
    }
}

impl CompiledResidualSpill {
    /// Execute the lowered `# NAN-2421 residual spill` directly on `target` in native O(N) Rust.
    ///
    /// Returns:
    /// - `Ok(false)` when the bridge metadata key was NOT written (e.g., parser executed an early
    ///   `return` before reaching the spill block — caller must skip any post-program too).
    /// - `Ok(true)` when residual spill completed cleanly and updated `target.value["unmapped"]`.
    /// - `Err(msg)` when a fallible VRL invariant fails (e.g. `.` or `__source_kv` is not an object),
    ///   matching the original VRL's `!` runtime error behavior.
    pub fn apply(&self, target: &mut TargetValue) -> Result<bool, String> {
        let Some(bridge_val) = (match &mut target.metadata {
            VrlValue::Object(meta) => meta.remove(BRIDGE_METADATA_KEY),
            _ => None,
        }) else {
            return Ok(false);
        };

        let VrlValue::Object(mut bridge) = bridge_val else {
            return Err("internal residual spill bridge was not an object".to_string());
        };

        // Matches VRL line 25: `__mapped = object!(parse_json!(encode_json(__mapped)))`
        let VrlValue::Object(output_obj) = &mut target.value else {
            return Err("residual spill expected root event to be an object".to_string());
        };

        // Matches VRL line 64: `__escaped = object!(__copy.source)`
        let raw_source_val = bridge.remove("src").unwrap_or(VrlValue::Null);
        let VrlValue::Object(raw_source_obj) = raw_source_val else {
            return Err("residual spill expected __source_kv to be an object".to_string());
        };

        let raw_body = bridge.remove("raw").unwrap_or(VrlValue::Null);
        let time_assumed_not_inline = bridge
            .remove("ta")
            .and_then(|v| v.as_boolean())
            .unwrap_or(false);
        let src_tz_label = bridge.remove("tz").unwrap_or(VrlValue::Null);
        let lc_shifted_val = if self.has_local_clock {
            bridge.remove("lc")
        } else {
            None
        };
        let lc_shifted_cow: Cow<'_, str> = lc_shifted_val
            .as_ref()
            .and_then(vrl_as_str_lossy)
            .unwrap_or(Cow::Borrowed(""));
        let lc_shifted = lc_shifted_cow.as_ref();

        // 0. Enforce `serde_json`-matching recursion depth on non-Object `.unmapped`
        //    (matches VRL line: `__existing = object(parse_json!(encode_json(__existing))) ?? {}`).
        //    Object `.unmapped` depth (inside `{"source": ..., "existing": __existing}`, max 127)
        //    is validated below before mutating `output_obj`.
        match output_obj.get("unmapped") {
            Some(VrlValue::Object(_)) | None => {}
            Some(other) => check_value_depth(other, 1)?,
        }

        // 1. Build watched `__repr` buckets directly from `output_obj` (ZERO event copy, skipping
        //    `raw_data`, `unmapped`, and `message == __raw_body`, and pruning unwatched subtrees).
        //    Also validates the 128-level container recursion limit across `__mapped` even when
        //    `self.num_targets == 0`, matching `parse_json!(encode_json(__mapped))`.
        let mut repr_buckets: Vec<ReprBucket<'_>> = (0..self.num_targets)
            .map(|_| ReprBucket::default())
            .collect();
        if self.num_targets > 0 {
            self.index_mapped_object(output_obj, &raw_body, &mut repr_buckets)?;
        } else {
            for (k, v) in output_obj.iter() {
                let ks = k.as_str();
                if ks == "raw_data" || ks == "unmapped" {
                    continue;
                }
                check_value_depth(v, 2)?;
            }
        }

        // 2. Flatten `__source_kv` with RFC-6901 `~` -> `~0`, `.` -> `~1` segment escaping and
        //    in-memory JSON normalization (avoiding any `encode_json` / `parse_json` round-trip!).
        //    Starts at depth 2 because raw VRL wraps `{"source": __source_kv, "existing": __existing}`
        //    before `parse_json!(encode_json(...))`.
        let mut flat_entries: Vec<(String, VrlValue)> = Vec::with_capacity(raw_source_obj.len() * 2);
        let mut path_buf = String::with_capacity(64);
        flatten_source_escaped(&raw_source_obj, &mut path_buf, false, 2, &mut flat_entries)?;

        // 3. Evaluate parser-specific transforms, `__reference_consumed`, and `__decl` mappings.
        //    Track consumption via `Vec<bool>` indexed by `flat_entries` position so the hot path
        //    allocates ZERO `HashSet<String>` / `String::clone` when `!self.has_reference_consumed`.
        let ref_consumed: Option<HashSet<String>> = if self.has_reference_consumed {
            let ref_val = bridge.remove("ref").unwrap_or(VrlValue::Null);
            let VrlValue::Array(ref_items) = ref_val else {
                return Err(
                    "residual spill expected __reference_consumed to be an array".to_string(),
                );
            };
            let mut set = HashSet::with_capacity(ref_items.len());
            for item in ref_items {
                if let Some(s) = vrl_as_str_lossy(&item) {
                    set.insert(s.into_owned());
                }
            }
            Some(set)
        } else {
            None
        };

        let mut consumed_flags = vec![false; flat_entries.len()];
        for (idx, (key, value)) in flat_entries.iter().enumerate() {
            if ref_consumed
                .as_ref()
                .is_some_and(|set| set.contains(key.as_str()))
            {
                consumed_flags[idx] = true;
                continue;
            }
            let mut is_consumed = false;

            if let Some(rules) = self.transforms_by_key.get(key.as_str()) {
                for rule in rules {
                    if eval_transform_rule(rule, value, &repr_buckets, lc_shifted) {
                        is_consumed = true;
                        break;
                    }
                }
            }

            if !is_consumed {
                if let Some(targets) = self.decl.get(key.as_str()) {
                    if !matches!(value, VrlValue::Object(_))
                        && eval_decl_targets(targets, value, &repr_buckets)
                    {
                        is_consumed = true;
                    }
                }
            }

            consumed_flags[idx] = is_consumed;
        }

        // 4. Build `__residual`: fast path when all spilled plain names are unique, slow path with
        //    NAN-5894 RFC-6901 collision escaping + `_2`/`_3` suffixing only on actual collisions.
        let mut residual = build_residual(flat_entries, &consumed_flags, &raw_body);

        // 5. Rename reserved `nano` namespace / marker keys to `source_<name>[_N]` so vendor logs
        //    cannot forge markers or collide with `unmapped.nano.ingest.*`.
        rename_reserved_nano_keys(&mut residual);

        // 6. Merge existing derived evidence from `.unmapped` (dropping nulls, empty strings,
        //    containers, copies of `__raw_body`, copies of raw `__source_kv` values, and JSON
        //    object/array strings) plus parser-declared `__preserve` entries.
        let existing_opt = match output_obj.get("unmapped") {
            Some(VrlValue::Object(m)) if !m.is_empty() => Some(m),
            _ => None,
        };
        if let Some(existing_raw) = existing_opt {
            merge_existing_derived_evidence(
                existing_raw,
                &raw_source_obj,
                &raw_body,
                &self.preserve,
                &mut residual,
            )?;
        }

        // 7. Stamp `nano_time_assumed_tz` when a local clock used an assumed timezone.
        if time_assumed_not_inline {
            residual.insert(KeyString::from("nano_time_assumed_tz"), src_tz_label);
        }

        // 8. Final write to `.unmapped` (omitting key entirely when residual is empty).
        output_obj.remove("unmapped");
        if !residual.is_empty() {
            output_obj.insert(KeyString::from("unmapped"), VrlValue::Object(residual));
        }

        Ok(true)
    }

    /// Populate `buckets` for all watched target paths present in `output_obj`, matching VRL's
    /// `for_each(flatten(__mapped))` with 2-level array unrolling and exact dotted-key overwrite
    /// semantics if any key contains `.`.
    fn index_mapped_object<'a>(
        &self,
        output_obj: &'a ObjectMap,
        raw_body: &VrlValue,
        buckets: &mut [ReprBucket<'a>],
    ) -> Result<(), String> {
        let mut has_dotted_key = false;
        let mut skip_message = false;
        for (k, v) in output_obj {
            let ks = k.as_str();
            if ks == "raw_data" || ks == "unmapped" {
                continue;
            }
            if ks == "message" {
                check_value_depth(v, 2)?;
                if vrl_json_normalized_eq(v, raw_body, 2)? {
                    skip_message = true;
                    continue;
                }
            }
            // Do not break early on `has_dotted_key` so every field of `__mapped` is still
            // checked against the 128-level recursion depth limit matching `parse_json!(encode_json(__mapped))`.
            if subtree_has_dotted_key(v, 2)? || ks.contains('.') {
                has_dotted_key = true;
            }
        }

        if has_dotted_key {
            // Exact `BTreeMap` overwrite semantics matching `flatten(__mapped)`.
            let mut flattened: BTreeMap<String, (&'a VrlValue, usize)> = BTreeMap::new();
            let mut prefix = String::with_capacity(64);
            for (k, v) in output_obj {
                let ks = k.as_str();
                if ks == "raw_data" || ks == "unmapped" || (ks == "message" && skip_message) {
                    continue;
                }
                prefix.clear();
                prefix.push_str(ks);
                flatten_object_refs(v, &mut prefix, 2, &mut flattened)?;
            }
            for (path, (val, depth)) in flattened {
                if self.watched_prefixes.contains(path.as_str()) {
                    self.record_mapped_leaf_or_array(&path, val, depth, buckets)?;
                }
            }
            return Ok(());
        }

        // Fast zero-copy recursive walk with O(1) prefix pruning (99.99% of events).
        let mut path_buf = String::with_capacity(64);
        for (k, v) in output_obj {
            let ks = k.as_str();
            if ks == "raw_data" || ks == "unmapped" || (ks == "message" && skip_message) {
                continue;
            }
            if !self.watched_prefixes.contains(ks) {
                continue;
            }
            path_buf.clear();
            path_buf.push_str(ks);
            self.walk_mapped_no_dots(v, &mut path_buf, 2, buckets)?;
        }
        Ok(())
    }

    fn walk_mapped_no_dots<'a>(
        &self,
        val: &'a VrlValue,
        path_buf: &mut String,
        depth: usize,
        buckets: &mut [ReprBucket<'a>],
    ) -> Result<(), String> {
        match val {
            VrlValue::Object(map) => {
                if depth >= MAX_JSON_RECURSION_DEPTH {
                    return Err(RECURSION_LIMIT_ERR.to_string());
                }
                let base_len = path_buf.len();
                for (k, child) in map {
                    path_buf.push('.');
                    path_buf.push_str(k.as_str());
                    if self.watched_prefixes.contains(path_buf.as_str()) {
                        self.walk_mapped_no_dots(child, path_buf, depth + 1, buckets)?;
                    }
                    path_buf.truncate(base_len);
                }
                Ok(())
            }
            _ => self.record_mapped_leaf_or_array(path_buf, val, depth, buckets),
        }
    }

    fn record_mapped_leaf_or_array<'a>(
        &self,
        path: &str,
        value: &'a VrlValue,
        depth: usize,
        buckets: &mut [ReprBucket<'a>],
    ) -> Result<(), String> {
        match value {
            VrlValue::Array(items) => {
                if depth >= MAX_JSON_RECURSION_DEPTH {
                    return Err(RECURSION_LIMIT_ERR.to_string());
                }
                let direct_target = self.target_ids.get(path).copied();
                for item in items {
                    match item {
                        VrlValue::Object(obj) => {
                            if subtree_has_dotted_key(item, depth + 1)? {
                                let mut sub_flat: BTreeMap<String, (&'a VrlValue, usize)> =
                                    BTreeMap::new();
                                let mut sub_buf = String::with_capacity(path.len() + 32);
                                sub_buf.push_str(path);
                                for (sk, sv) in obj {
                                    sub_buf.truncate(path.len());
                                    sub_buf.push('.');
                                    sub_buf.push_str(sk.as_str());
                                    flatten_object_refs(sv, &mut sub_buf, depth + 2, &mut sub_flat)?;
                                }
                                for (full_path, (leaf, _)) in sub_flat {
                                    if let Some(&tid) = self.target_ids.get(full_path.as_str()) {
                                        record_level2_leaf(leaf, &mut buckets[tid]);
                                    }
                                }
                            } else {
                                let mut full_buf = String::with_capacity(path.len() + 32);
                                full_buf.push_str(path);
                                self.walk_array_item_object(obj, &mut full_buf, depth + 1, buckets)?;
                            }
                        }
                        VrlValue::Array(_) => {
                            // VRL line 48: `else if !is_array(item)` skips nested arrays at level 1.
                        }
                        scalar => {
                            if let Some(tid) = direct_target {
                                buckets[tid].push(ReprLeaf::from_vrl(scalar));
                            }
                        }
                    }
                }
                Ok(())
            }
            VrlValue::Object(_) => Ok(()),
            scalar => {
                if let Some(&tid) = self.target_ids.get(path) {
                    buckets[tid].push(ReprLeaf::from_vrl(scalar));
                }
                Ok(())
            }
        }
    }

    fn walk_array_item_object<'a>(
        &self,
        obj: &'a ObjectMap,
        path_buf: &mut String,
        depth: usize,
        buckets: &mut [ReprBucket<'a>],
    ) -> Result<(), String> {
        if depth >= MAX_JSON_RECURSION_DEPTH {
            return Err(RECURSION_LIMIT_ERR.to_string());
        }
        let base_len = path_buf.len();
        for (k, v) in obj {
            path_buf.push('.');
            path_buf.push_str(k.as_str());
            if self.watched_prefixes.contains(path_buf.as_str()) {
                match v {
                    VrlValue::Object(child) => {
                        self.walk_array_item_object(child, path_buf, depth + 1, buckets)?;
                    }
                    leaf => {
                        if let Some(&tid) = self.target_ids.get(path_buf.as_str()) {
                            record_level2_leaf(leaf, &mut buckets[tid]);
                        }
                    }
                }
            }
            path_buf.truncate(base_len);
        }
        Ok(())
    }
}

#[inline]
fn record_level2_leaf<'a>(leaf: &'a VrlValue, bucket: &mut ReprBucket<'a>) {
    match leaf {
        VrlValue::Array(arr) => {
            for x in arr {
                if !matches!(x, VrlValue::Object(_) | VrlValue::Array(_)) {
                    bucket.push(ReprLeaf::from_vrl(x));
                }
            }
        }
        VrlValue::Object(_) => {}
        scalar => bucket.push(ReprLeaf::from_vrl(scalar)),
    }
}

fn check_value_depth(v: &VrlValue, depth: usize) -> Result<(), String> {
    match v {
        VrlValue::Object(map) => {
            if depth >= MAX_JSON_RECURSION_DEPTH {
                return Err(RECURSION_LIMIT_ERR.to_string());
            }
            for child in map.values() {
                check_value_depth(child, depth + 1)?;
            }
            Ok(())
        }
        VrlValue::Array(items) => {
            if depth >= MAX_JSON_RECURSION_DEPTH {
                return Err(RECURSION_LIMIT_ERR.to_string());
            }
            for item in items {
                check_value_depth(item, depth + 1)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn subtree_has_dotted_key(v: &VrlValue, depth: usize) -> Result<bool, String> {
    match v {
        VrlValue::Object(map) => {
            if depth >= MAX_JSON_RECURSION_DEPTH {
                return Err(RECURSION_LIMIT_ERR.to_string());
            }
            let mut has_dot = false;
            for (k, child) in map {
                if k.contains('.') {
                    has_dot = true;
                }
                if subtree_has_dotted_key(child, depth + 1)? {
                    has_dot = true;
                }
            }
            Ok(has_dot)
        }
        VrlValue::Array(_) => {
            check_value_depth(v, depth)?;
            Ok(false)
        }
        _ => Ok(false),
    }
}

fn flatten_object_refs<'a>(
    v: &'a VrlValue,
    prefix: &mut String,
    depth: usize,
    out: &mut BTreeMap<String, (&'a VrlValue, usize)>,
) -> Result<(), String> {
    match v {
        VrlValue::Object(map) => {
            if depth >= MAX_JSON_RECURSION_DEPTH {
                return Err(RECURSION_LIMIT_ERR.to_string());
            }
            let base_len = prefix.len();
            for (k, child) in map {
                prefix.push('.');
                prefix.push_str(k.as_str());
                flatten_object_refs(child, prefix, depth + 1, out)?;
                prefix.truncate(base_len);
            }
            Ok(())
        }
        other => {
            out.insert(prefix.clone(), (other, depth));
            Ok(())
        }
    }
}

/// Recursively flatten `raw_source_obj` with RFC-6901 escaping (`~` -> `~0`, `.` -> `~1`) on object
/// path keys while leaving keys of objects inside arrays untouched (since VRL escapes and then
/// decodes them back before spilling) and applying in-memory JSON normalization.
fn flatten_source_escaped(
    obj: &ObjectMap,
    path_buf: &mut String,
    has_parent: bool,
    depth: usize,
    out: &mut Vec<(String, VrlValue)>,
) -> Result<(), String> {
    if depth >= MAX_JSON_RECURSION_DEPTH {
        return Err(RECURSION_LIMIT_ERR.to_string());
    }
    let base_len = path_buf.len();
    for (k, v) in obj {
        if has_parent {
            path_buf.push('.');
        }
        push_escaped_key_segment(k.as_str(), path_buf);
        match v {
            VrlValue::Object(child) => {
                // Empty objects produce 0 entries, matching VRL `flatten()`.
                flatten_source_escaped(child, path_buf, true, depth + 1, out)?;
            }
            other => {
                out.push((path_buf.clone(), json_normalize_value(other, depth + 1)?));
            }
        }
        path_buf.truncate(base_len);
    }
    Ok(())
}

#[inline]
fn push_escaped_key_segment(seg: &str, out: &mut String) {
    if !seg.contains(['~', '.']) {
        out.push_str(seg);
        return;
    }
    for ch in seg.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '.' => out.push_str("~1"),
            _ => out.push(ch),
        }
    }
}

/// In-memory equivalent of `parse_json!(encode_json(v))` for a `vrl::value::Value`, enforcing
/// `serde_json`'s 128-level container recursion depth limit.
fn json_normalize_value(v: &VrlValue, depth: usize) -> Result<VrlValue, String> {
    match v {
        VrlValue::Null => Ok(VrlValue::Null),
        VrlValue::Boolean(b) => Ok(VrlValue::Boolean(*b)),
        VrlValue::Integer(i) => Ok(VrlValue::Integer(*i)),
        VrlValue::Float(f) => {
            if f.into_inner().is_finite() {
                Ok(VrlValue::Float(*f))
            } else {
                Ok(VrlValue::Null)
            }
        }
        VrlValue::Bytes(b) => match std::str::from_utf8(b) {
            Ok(_) => Ok(VrlValue::Bytes(b.clone())), // O(1) Bytes refcount clone
            Err(_) => Ok(VrlValue::Bytes(
                String::from_utf8_lossy(b).into_owned().into_bytes().into(),
            )),
        },
        VrlValue::String(s) => Ok(VrlValue::Bytes(s.as_bytes().to_vec().into())),
        VrlValue::Timestamp(ts) => Ok(VrlValue::Bytes(
            ts.to_rfc3339_opts(SecondsFormat::AutoSi, true)
                .into_bytes()
                .into(),
        )),
        VrlValue::Regex(r) => Ok(VrlValue::Bytes(r.as_str().as_bytes().to_vec().into())),
        VrlValue::Array(items) => {
            if depth >= MAX_JSON_RECURSION_DEPTH {
                return Err(RECURSION_LIMIT_ERR.to_string());
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_normalize_value(item, depth + 1)?);
            }
            Ok(VrlValue::Array(out))
        }
        VrlValue::Object(map) => {
            if depth >= MAX_JSON_RECURSION_DEPTH {
                return Err(RECURSION_LIMIT_ERR.to_string());
            }
            let mut out = ObjectMap::new();
            for (k, child) in map {
                out.insert(k.clone(), json_normalize_value(child, depth + 1)?);
            }
            Ok(VrlValue::Object(out))
        }
    }
}

/// Compare JSON-normalized `a` against raw VRL value `b` using VRL's `eq_lossy` (`==`) semantics
/// without cloning `a` in the common case.
#[inline]
fn vrl_json_normalized_eq(a: &VrlValue, b: &VrlValue, depth: usize) -> Result<bool, String> {
    Ok(match (a, b) {
        (VrlValue::Bytes(ab), VrlValue::Bytes(bb)) => {
            if std::str::from_utf8(ab).is_ok() {
                ab == bb
            } else {
                String::from_utf8_lossy(ab).as_bytes() == bb.as_ref()
            }
        }
        (VrlValue::Null, VrlValue::Null) => true,
        (VrlValue::Boolean(x), VrlValue::Boolean(y)) => x == y,
        (VrlValue::Integer(_), VrlValue::Integer(_) | VrlValue::Float(_)) => a.eq_lossy(b),
        (VrlValue::Float(x), VrlValue::Integer(_) | VrlValue::Float(_)) => {
            x.into_inner().is_finite() && a.eq_lossy(b)
        }
        (VrlValue::Float(x), VrlValue::Null) => !x.into_inner().is_finite(),
        _ => json_normalize_value(a, depth)?.eq_lossy(b),
    })
}

#[inline]
fn vrl_as_str_lossy(v: &VrlValue) -> Option<Cow<'_, str>> {
    match v {
        VrlValue::Bytes(b) => Some(String::from_utf8_lossy(b)),
        VrlValue::String(s) => Some(Cow::Borrowed(s.as_ref())),
        _ => None,
    }
}

/// Evaluate a single compiled [`TransformRule`] against a JSON-normalized flattened source value.
fn eval_transform_rule(
    rule: &TransformRule,
    value: &VrlValue,
    repr_buckets: &[ReprBucket<'_>],
    lc_shifted: &str,
) -> bool {
    match rule {
        TransformRule::Lowercase { target } => {
            let Some(s) = vrl_as_str_lossy(value) else {
                return false;
            };
            let lowered = s.to_lowercase();
            repr_buckets[*target].contains_strict_str(&lowered)
        }
        TransformRule::EpochMs {
            target,
            conversion,
            has_local_clock,
        } => {
            let bytes = match value {
                VrlValue::Bytes(b) => b.clone(),
                VrlValue::String(s) => vrl::prelude::Bytes::copy_from_slice(s.as_bytes()),
                _ => vrl::prelude::Bytes::new(),
            };
            let Ok(VrlValue::Timestamp(dt)) = conversion.convert::<VrlValue>(bytes) else {
                return false;
            };
            let mut expected_ms = dt.timestamp_millis();
            if repr_buckets[*target].contains_strict_int(expected_ms) {
                return true;
            }
            if *has_local_clock && !lc_shifted.is_empty() {
                let buf = StackI64Buf::new(expected_ms);
                let needle = format!("\n{}\t", buf.as_str());
                if let Some(at) = lc_shifted.find(&needle) {
                    let rest = &lc_shifted[at + needle.len()..];
                    if let Some(nl) = rest.find('\n') {
                        if let Ok(shifted) = rest[..nl].parse::<i64>() {
                            expected_ms = shifted;
                        }
                    }
                }
                return repr_buckets[*target].contains_strict_int(expected_ms);
            }
            false
        }
        TransformRule::Scale { target, factor } => {
            let num: f64 = match value {
                VrlValue::Float(f) => f.into_inner(),
                VrlValue::Integer(i) => *i as f64,
                VrlValue::Bytes(b) => {
                    let s = String::from_utf8_lossy(b);
                    match s.parse::<f64>() {
                        Ok(f) if !f.is_nan() => f,
                        _ => return false,
                    }
                }
                VrlValue::String(s) => match s.parse::<f64>() {
                    Ok(f) if !f.is_nan() => f,
                    _ => return false,
                },
                // Null, Boolean, Array, Object are skipped (`__value != null && !is_boolean(__value)`).
                _ => return false,
            };
            #[allow(clippy::cast_possible_truncation)]
            let expected = (num * *factor) as i64;
            repr_buckets[*target].contains_strict_int(expected)
        }
        TransformRule::Hex { target } => {
            let Some(s) = vrl_as_str_lossy(value) else {
                return false;
            };
            let lowered = s.to_lowercase();
            let Some(hex) = lowered.strip_prefix("0x") else {
                return false;
            };
            let Ok(expected) = i64::from_str_radix(hex, 16) else {
                return false;
            };
            repr_buckets[*target].contains_strict_int(expected)
        }
        TransformRule::Enum { target, values } => {
            if value.is_null() {
                return false;
            }
            let key = match vrl_to_string_lossy(value) {
                Some(s) => s.to_lowercase(),
                None => String::new(),
            };
            let Some(expected) = values.get(&key) else {
                return false;
            };
            repr_buckets[*target].contains_strict_enum(expected)
        }
    }
}

/// Evaluate declared `__decl` target paths against a JSON-normalized flattened source value.
fn eval_decl_targets(
    targets: &[TargetId],
    value: &VrlValue,
    repr_buckets: &[ReprBucket<'_>],
) -> bool {
    match value {
        VrlValue::Array(items) => {
            if items.is_empty() {
                return false;
            }
            for &tid in targets {
                let bucket = &repr_buckets[tid];
                let all_match = items.iter().all(|item| {
                    !matches!(item, VrlValue::Object(_) | VrlValue::Array(_))
                        && bucket.contains_loose(&ReprLeaf::from_vrl(item))
                });
                if all_match {
                    return true;
                }
            }
            false
        }
        VrlValue::Object(_) => false,
        scalar => {
            let leaf = ReprLeaf::from_vrl(scalar);
            targets
                .iter()
                .any(|&tid| repr_buckets[tid].contains_loose(&leaf))
        }
    }
}

/// Exact equivalent of VRL 0.38's `to_string(value)` (`vrl/src/stdlib/to_string.rs`).
#[inline]
fn vrl_to_string_lossy(v: &VrlValue) -> Option<Cow<'_, str>> {
    match v {
        VrlValue::Bytes(b) => Some(String::from_utf8_lossy(b)),
        VrlValue::String(s) => Some(Cow::Borrowed(s.as_ref())),
        VrlValue::Integer(i) => Some(Cow::Owned(i.to_string())),
        VrlValue::Float(f) => Some(Cow::Owned(f.into_inner().to_string())),
        VrlValue::Boolean(b) => Some(Cow::Borrowed(if *b { "true" } else { "false" })),
        VrlValue::Timestamp(ts) => {
            Some(Cow::Owned(ts.to_rfc3339_opts(SecondsFormat::AutoSi, true)))
        }
        VrlValue::Null => Some(Cow::Borrowed("")),
        VrlValue::Array(_) | VrlValue::Object(_) | VrlValue::Regex(_) => None,
    }
}

/// Exact equivalent of VRL 0.38's `snakecase(part)` (`part.remove_empty().to_case(Case::Snake)`),
/// with a zero-allocation fast path for strings that are already canonical ASCII snake_case.
#[inline]
fn vrl_snakecase(part: &str) -> Cow<'_, str> {
    if is_already_canonical_snakecase(part) {
        return Cow::Borrowed(part);
    }
    Cow::Owned(part.remove_empty().to_case(Case::Snake))
}

/// Returns `true` ONLY when `convert_case 0.12.0`'s `s.remove_empty().to_case(Case::Snake)` is
/// guaranteed to return `s` unchanged (empty string, or lowercase ASCII letters `a..=z` separated
/// by single interior `_` — deliberately excluding digits because `convert_case` inserts a
/// boundary on `lower_digit` / `digit_lower`, e.g. `s3` -> `s_3`).
#[inline]
fn is_already_canonical_snakecase(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return true;
    }
    if bytes[0] == b'_' || bytes[bytes.len() - 1] == b'_' {
        return false;
    }
    let mut prev_underscore = false;
    for &b in bytes {
        if b.is_ascii_lowercase() {
            prev_underscore = false;
        } else if b == b'_' && !prev_underscore {
            prev_underscore = true;
        } else {
            return false;
        }
    }
    true
}

#[inline]
fn decode_escaped_key(escaped: &str) -> Cow<'_, str> {
    if !escaped.contains('~') {
        return Cow::Borrowed(escaped);
    }
    Cow::Owned(escaped.replace("~1", ".").replace("~0", "~"))
}

fn plain_spill_name(escaped_key: &str) -> String {
    let decoded = decode_escaped_key(escaped_key);
    let mut out = String::with_capacity(decoded.len() + 4);
    for (i, part) in decoded.split('.').enumerate() {
        if i > 0 {
            out.push('.');
        }
        out.push_str(&vrl_snakecase(part));
    }
    out
}

/// NAN-5894 escaped collision name for a literal dotted key (`contains(escaped_key, "~1")`):
/// preserves literal dots as `~1` and tildes as `~0` while snake-casing each piece.
fn escaped_collision_name(escaped_key: &str) -> String {
    let mut out = String::with_capacity(escaped_key.len() + 4);
    for (si, segment) in escaped_key.split('.').enumerate() {
        if si > 0 {
            out.push('.');
        }
        for (pi, piece) in segment.split("~1").enumerate() {
            if pi > 0 {
                out.push_str("~1");
            }
            let unescaped_tilde: Cow<'_, str> = if piece.contains("~0") {
                Cow::Owned(piece.replace("~0", "~"))
            } else {
                Cow::Borrowed(piece)
            };
            let snaked = vrl_snakecase(&unescaped_tilde);
            if snaked.contains('~') {
                out.push_str(&snaked.replace('~', "~0"));
            } else {
                out.push_str(&snaked);
            }
        }
    }
    out
}

/// Convert a spilled value, JSON-encoding objects and arrays that contain objects/arrays
/// (scalar-only arrays remain typed arrays).
fn format_spill_value(value: VrlValue) -> VrlValue {
    match &value {
        VrlValue::Object(_) => {
            let encoded = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
            VrlValue::Bytes(encoded.into_bytes().into())
        }
        VrlValue::Array(items) => {
            let complex = items
                .iter()
                .any(|item| matches!(item, VrlValue::Object(_) | VrlValue::Array(_)));
            if complex {
                let encoded = serde_json::to_string(&value).unwrap_or_else(|_| "[]".to_string());
                VrlValue::Bytes(encoded.into_bytes().into())
            } else {
                value
            }
        }
        _ => value,
    }
}

/// Build `__residual` from unconsumed flattened source entries, taking the zero-overhead fast path
/// when all spilled plain names are distinct and falling back to the exact NAN-5894 collision
/// disambiguation slow path in `BTreeMap` escaped-key order when any plain name repeats.
fn build_residual(
    mut flat_entries: Vec<(String, VrlValue)>,
    consumed_flags: &[bool],
    raw_body: &VrlValue,
) -> ObjectMap {
    let mut idx = 0usize;
    flat_entries.retain(|(_, v)| {
        let keep = !consumed_flags[idx] && !v.eq_lossy(raw_body);
        idx += 1;
        keep
    });
    if flat_entries.is_empty() {
        return ObjectMap::new();
    }

    let plains: Vec<String> = flat_entries
        .iter()
        .map(|(escaped_key, _)| plain_spill_name(escaped_key))
        .collect();

    // Fast duplicate check borrowing `&str` slices (zero `String::clone` in the 99.9% fast path!).
    let mut seen: HashSet<&str> = HashSet::with_capacity(plains.len());
    let has_collision = plains.iter().any(|p| !seen.insert(p.as_str()));
    drop(seen);

    let mut residual = ObjectMap::new();
    if !has_collision {
        for ((_escaped_key, value), plain) in flat_entries.into_iter().zip(plains) {
            residual.insert(KeyString::from(plain), format_spill_value(value));
        }
        return residual;
    }

    // Slow path: pair and sort by escaped key to match VRL `BTreeMap` iteration order of `flatten(__escaped)`.
    let mut plain_counts: HashMap<&str, usize> = HashMap::with_capacity(plains.len());
    for p in &plains {
        *plain_counts.entry(p.as_str()).or_insert(0) += 1;
    }
    let shared_plains: HashSet<String> = plain_counts
        .into_iter()
        .filter(|(_, count)| *count > 1)
        .map(|(p, _)| p.to_string())
        .collect();

    let mut spilled: Vec<(String, String, VrlValue)> = flat_entries
        .into_iter()
        .zip(plains)
        .map(|((ek, v), p)| (ek, p, v))
        .collect();
    spilled.sort_by(|a, b| a.0.cmp(&b.0));

    let mut escaped_counts: HashMap<String, usize> = HashMap::new();
    let escaped_names: Vec<Option<String>> = spilled
        .iter()
        .map(|(escaped_key, _, _)| {
            if escaped_key.contains("~1") {
                let name = escaped_collision_name(escaped_key);
                *escaped_counts.entry(name.clone()).or_insert(0) += 1;
                Some(name)
            } else {
                None
            }
        })
        .collect();

    // Track the next candidate suffix per `base` so collision disambiguation is strictly amortized
    // O(1) probes per key (preventing O(N^2 log N) CPU DoS on thousands of colliding keys).
    let mut next_suffix: HashMap<String, usize> = HashMap::new();
    for ((_escaped_key, plain, value), esc_opt) in spilled.into_iter().zip(escaped_names) {
        let mut base = plain;
        if let Some(esc_name) = esc_opt {
            let plain_shared = shared_plains.contains(&base);
            let esc_shared = escaped_counts.get(&esc_name).copied().unwrap_or(0) > 1;
            if plain_shared && !esc_shared {
                base = esc_name;
            }
        }
        let final_key = if !residual.contains_key(base.as_str()) {
            base
        } else {
            let suffix = match next_suffix.get_mut(&base) {
                Some(s) => s,
                None => next_suffix.entry(base.clone()).or_insert(2),
            };
            let base_len = base.len();
            loop {
                base.truncate(base_len);
                let _ = write!(&mut base, "_{}", *suffix);
                *suffix += 1;
                if !residual.contains_key(base.as_str()) {
                    break base;
                }
            }
        };
        residual.insert(KeyString::from(final_key), format_spill_value(value));
    }

    residual
}

#[inline]
fn is_reserved_nano_key(key: &str) -> bool {
    matches!(
        key,
        "nano" | "nano_time_assumed_tz" | "nano_time_source" | "nano_operational"
    ) || key.starts_with("nano.")
        || key.starts_with("nano~1")
}

/// Rename reserved `nano` namespace/marker keys to `source_<name>[_N]` in sorted key order.
///
/// Every key in `reserved` is distinct (`BTreeMap` keys), and each existing or newly inserted key
/// `e` in `residual` can match at most one `source_{ks}` and at most one `source_{ks'}_{rn}` (since
/// the final `_{digits}` segment determines `ks'` uniquely). Total `contains_key` probes across all
/// reserved keys are therefore strictly O(N) (never quadratic/cubic under Mythos f024 payloads).
fn rename_reserved_nano_keys(residual: &mut ObjectMap) {
    // Every key starting with `"nano"` lies strictly within `["nano", "nanp")` in BTreeMap order,
    // making the 99.99% case without any `nano*` key a single O(log K) range probe.
    let reserved: Vec<KeyString> = residual
        .range::<str, _>((
            std::ops::Bound::Included("nano"),
            std::ops::Bound::Excluded("nanp"),
        ))
        .filter_map(|(k, _)| is_reserved_nano_key(k.as_str()).then(|| k.clone()))
        .collect();
    if reserved.is_empty() {
        return;
    }
    for key in reserved {
        let Some(val) = residual.remove(&key) else {
            continue;
        };
        let ks = key.as_str();
        let mut rk = String::with_capacity("source_".len() + ks.len() + 8);
        rk.push_str("source_");
        rk.push_str(ks);
        let base_len = rk.len();
        let mut rn = 2usize;
        while residual.contains_key(rk.as_str()) {
            rk.truncate(base_len);
            let _ = write!(&mut rk, "_{rn}");
            rn += 1;
        }
        residual.insert(KeyString::from(rk), val);
    }
}

/// Merge existing derived evidence from `.unmapped` and parser-declared `__preserve` keys.
fn merge_existing_derived_evidence(
    existing_raw: &ObjectMap,
    raw_source_obj: &ObjectMap,
    raw_body: &VrlValue,
    preserve: &[String],
    residual: &mut ObjectMap,
) -> Result<(), String> {
    // Normalize existing once (mirrors `__existing = object(parse_json!(encode_json(__existing))) ?? {}`
    // wrapped inside `{"source": __source_kv, "existing": __existing}` -> children start at depth 3).
    let mut existing_norm = ObjectMap::new();
    for (k, v) in existing_raw {
        existing_norm.insert(k.clone(), json_normalize_value(v, 3)?);
    }

    // Flatten normalized `__existing` in exact BTreeMap order.
    let mut flat_existing: BTreeMap<String, (&VrlValue, usize)> = BTreeMap::new();
    let mut path_buf = String::with_capacity(64);
    for (k, v) in &existing_norm {
        path_buf.clear();
        path_buf.push_str(k.as_str());
        flatten_object_refs(v, &mut path_buf, 3, &mut flat_existing)?;
    }

    // Build `__original_values` lazily on first qualifying existing leaf.
    let mut original_tokens: Option<HashSet<String>> = None;

    for (key, (value, _)) in flat_existing {
        if value.is_null()
            || matches!(value, VrlValue::Array(_) | VrlValue::Object(_))
            || is_empty_vrl_string(value)
            || value.eq_lossy(raw_body)
        {
            continue;
        }

        let source_tokens = match original_tokens.as_ref() {
            Some(toks) => toks,
            None => {
                let built = build_raw_source_value_token_set(raw_source_obj)?;
                original_tokens.insert(built)
            }
        };

        let val_json = serde_json::to_string(value).unwrap_or_default();
        let val_as_str: Option<Cow<'_, str>> = match value {
            VrlValue::Bytes(b) => Some(String::from_utf8_lossy(b)),
            VrlValue::String(s) => Some(Cow::Borrowed(s.as_ref())),
            VrlValue::Float(f) => Some(Cow::Owned(f.into_inner().to_string())),
            _ => None,
        };

        let mut keep = !source_tokens.contains(&val_json)
            && val_as_str
                .as_deref()
                .is_none_or(|s| !source_tokens.contains(s));

        if keep {
            if let Some(text) = vrl_as_str_lossy(value) {
                let trimmed = text.trim_start_matches([' ', '\t', '\n', '\r']);
                if trimmed.starts_with('[') || trimmed.starts_with('{') {
                    if let Ok(decoded) = serde_json::from_str::<serde_json::Value>(text.as_ref()) {
                        if decoded.is_object() || decoded.is_array() {
                            keep = false;
                        }
                    }
                }
            }
        }

        if keep {
            // Note: VRL line 291 calls `snakecase(key)` on the whole flattened key (not split on '.').
            let out_key = vrl_snakecase(&key);
            if !residual.contains_key(out_key.as_ref()) {
                residual.insert(KeyString::from(out_key.as_ref()), value.clone());
            }
        }
    }

    // Parser-declared derived evidence (`__preserve`) is merged last, overwriting any key.
    for key in preserve {
        if let Some(derived) = existing_norm.get(key.as_str()) {
            if !derived.is_null() {
                residual.insert(KeyString::from(key.as_str()), derived.clone());
            }
        }
    }
    Ok(())
}

#[inline]
fn is_empty_vrl_string(v: &VrlValue) -> bool {
    match v {
        VrlValue::Bytes(b) => b.is_empty(),
        VrlValue::String(s) => s.is_empty(),
        _ => false,
    }
}

/// Exact equivalent of VRL lines 271–280 (`__original_values` over raw `flatten(__source_kv)`).
fn build_raw_source_value_token_set(raw_source_obj: &ObjectMap) -> Result<HashSet<String>, String> {
    let mut flat_raw: BTreeMap<String, (&VrlValue, usize)> = BTreeMap::new();
    let mut path_buf = String::with_capacity(64);
    for (k, v) in raw_source_obj {
        path_buf.clear();
        path_buf.push_str(k.as_str());
        flatten_object_refs(v, &mut path_buf, 3, &mut flat_raw)?;
    }

    let mut set = HashSet::with_capacity(flat_raw.len() * 2);
    for (source_value, _) in flat_raw.into_values() {
        if let Ok(json_tok) = serde_json::to_string(source_value) {
            set.insert(json_tok);
        }
        match source_value {
            VrlValue::Bytes(b) => {
                set.insert(String::from_utf8_lossy(b).into_owned());
            }
            VrlValue::String(s) => {
                set.insert(s.to_string());
            }
            VrlValue::Object(_)
            | VrlValue::Array(_)
            | VrlValue::Integer(_)
            | VrlValue::Boolean(_) => {}
            other => {
                // Float, Timestamp, Null, Regex: `to_string(source_value) ?? ""`.
                let s = vrl_to_string_lossy(other)
                    .map(Cow::into_owned)
                    .unwrap_or_default();
                set.insert(s);
            }
        }
    }
    Ok(set)
}

#[cfg(test)]
#[path = "residual_spill_tests.rs"]
mod parity_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_snakecase_fast_path_matches_convert_case_exhaustively() {
        let samples = [
            "",
            "a",
            "abc",
            "project_id",
            "a_b_c",
            "_leading",
            "trailing_",
            "double__underscore",
            "camelCase",
            "PascalCase",
            "s3BucketDetails",
            "s3",
            "v2",
            "2fa",
            "kebab-case",
            "with space",
            "XMLHttpRequest",
            "a.b",
            "a~1b",
            "a~0b",
            "USER_NAME",
            "Über",
            "--foo--bar",
            "principalEmail",
            "callerSuppliedUserAgent",
        ];
        for s in samples {
            let expected = s.remove_empty().to_case(Case::Snake);
            let actual = vrl_snakecase(s);
            assert_eq!(actual.as_ref(), expected, "snakecase mismatch for {s:?}");
        }
    }

    #[test]
    fn key_regex_unescaper_accepts_literals_and_rejects_wildcards() {
        assert_eq!(
            unescape_key_regex_branch(r"protoPayload\.status\.code"),
            Some("protoPayload.status.code".to_string())
        );
        assert_eq!(
            unescape_key_regex_branch(r"x\x28y\x29\x5B\x5D\x7B\x7D"),
            Some("x(y)[]{}".to_string())
        );
        assert_eq!(
            unescape_key_regex_branch(r"a\.b\ c\#d\~1e"),
            Some("a.b c#d~1e".to_string())
        );
        // Wildcards & regex character classes MUST fail-safe to None.
        assert_eq!(unescape_key_regex_branch(r"foo\..*"), None);
        assert_eq!(unescape_key_regex_branch(r"foo\d+"), None);
        assert_eq!(unescape_key_regex_branch(r"foo|bar"), None);
        assert_eq!(unescape_key_regex_branch(r"(foo)"), None);
        assert_eq!(unescape_key_regex_branch(r"foo.bar"), None);
        assert_eq!(unescape_key_regex_branch(""), None);
    }
}
