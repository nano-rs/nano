// SPDX-License-Identifier: AGPL-3.0-or-later
//! NAN-3494: deeply nested tenant VRL must be refused with an error, never
//! overflow the stack (which aborts the whole API process).
//!
//! Without the guard every `refused_*` test below aborts the test binary with
//! "thread has overflowed its stack" — that is the reproduction.

use super::*;

/// A 2 MiB stack: tokio workers and `spawn_blocking` threads, where the API
/// compiles and runs tenant VRL.
const WORKER_STACK: usize = 2 * 1024 * 1024;

fn on_worker_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("join")
}

/// Every construct whose depth the VRL parser/compiler/runtime recurse on.
const SHAPES: &[&str] = &[
    "paren",
    "array",
    "object",
    "block",
    "if_nest",
    "else_if",
    "plus",
    "concat",
    "not",
    "minus",
    "coalesce",
    "and",
    "or",
    "eq_chain",
    "path",
    "index",
    "call",
    "fallible_call",
    "assign",
    "multiline_plus",
    "multiline_else_if",
    "closure",
    // NAN-4912 P3: prefix keyword productions.
    "return",
    "abort",
    "return_group",
    "abort_in_block",
    "not_spaced",
];

fn shape(kind: &str, n: usize) -> String {
    match kind {
        "paren" => format!(".x = {}1{}", "(".repeat(n), ")".repeat(n)),
        "array" => format!(".x = {}1{}", "[".repeat(n), "]".repeat(n)),
        "object" => format!(".x = {}1{}", "{\"a\": ".repeat(n), "}".repeat(n)),
        "block" => format!(".x = {}1{}", "{ ".repeat(n), " }".repeat(n)),
        "if_nest" => format!("{}.x = 1{}", "if .a == 1 { ".repeat(n), " }".repeat(n)),
        "else_if" => {
            let mut s = String::from("if .a == 0 { .x = 0 }");
            for i in 1..n {
                s.push_str(&format!(" else if .a == {i} {{ .x = {i} }}"));
            }
            s
        }
        "multiline_else_if" => {
            let mut s = String::from("if .a == 0 {\n  .x = 0\n}");
            for i in 1..n {
                s.push_str(&format!(" else if .a == {i} {{\n  .x = {i}\n}}"));
            }
            s
        }
        "plus" => format!(".x = 1{}", " + 1".repeat(n)),
        "multiline_plus" => format!(".x = 1{}", " +\n  1".repeat(n)),
        "concat" => format!(".x = \"a\"{}", " + \"a\"".repeat(n)),
        "not" => format!(".x = {}true", "!".repeat(n)),
        "minus" => format!(".x = 1{}", " - 1".repeat(n)),
        "coalesce" => format!(".x = .a{}", " ?? .a".repeat(n)),
        "and" => format!(".x = true{}", " && true".repeat(n)),
        "or" => format!(".x = false{}", " || false".repeat(n)),
        "eq_chain" => format!(".x = 1{}", " == 1".repeat(n)),
        "path" => format!(".x = .a{}", ".b".repeat(n)),
        "index" => format!(".x = .a{}", "[0]".repeat(n)),
        "call" => format!(".x = {}\"a\"{}", "upcase(".repeat(n), ")".repeat(n)),
        "fallible_call" => format!(".x = {}\"1\"{}", "to_string!(".repeat(n), ")".repeat(n)),
        "assign" => format!("{}1", ".a = ".repeat(n)),
        // The commas in `|k, v|` must not reset the `!` chain the closure
        // body nests under.
        "closure" => format!(
            ".x = {}true{}",
            "!!!!!!!! map_values(.a) -> |k, v| { ".repeat(n),
            " }".repeat(n)
        ),
        "return" => format!("{}.", "return ".repeat(n)),
        "abort" => format!("{}\"x\"", "abort ".repeat(n)),
        "return_group" => format!("{}.{}", "return (".repeat(n), ")".repeat(n)),
        "abort_in_block" => format!("{}\"x\"{}", "if .a == 1 { abort ".repeat(n), " }".repeat(n)),
        "not_spaced" => format!(".x = {}true", "! ".repeat(n)),
        other => panic!("unknown shape {other}"),
    }
}

fn fns() -> Vec<Box<dyn Function>> {
    crate::parsers::vrl_functions::parser_vrl_functions()
}

fn assert_refused(kind: &str, n: usize) {
    let src = shape(kind, n);
    let len = src.len();
    let err = on_worker_stack(move || compile(&src, &fns()).err());
    match err {
        Some(VrlCompileError::Guard(
            VrlGuardError::TooDeep { .. }
            | VrlGuardError::TooLarge { .. }
            | VrlGuardError::TooCostly { .. },
        )) => {}
        other => panic!("{kind} x{n} ({len} bytes): expected a guard refusal, got {other:?}"),
    }
}

#[test]
fn refused_every_deep_shape() {
    for kind in SHAPES {
        for n in [700, 3_000] {
            assert_refused(kind, n);
        }
    }
}

/// The two inputs from the NAN-3490 / #5936 attack suite.
#[test]
fn refused_5936_attack_inputs() {
    assert_refused("not", 50_000);
    assert_refused("plus", 60_000);
}

/// Not a stack overflow but a CPU wedge: type-checking doubles per nested
/// call (22 nested `to_string!` took 26 s in release, 30 would take hours),
/// well inside the depth cap.
#[test]
fn refused_exponential_nested_calls() {
    for n in [24, 30, 63] {
        for src in [
            shape("fallible_call", n),
            format!(".x = {}.a{}", "to_string(".repeat(n), ")".repeat(n)),
            format!(".x = {}.a{}", "to_string(1 + ".repeat(n), ")".repeat(n)),
        ] {
            let started = std::time::Instant::now();
            let err = on_worker_stack(move || compile(&src, &fns()).err());
            assert!(
                matches!(
                    err,
                    Some(VrlCompileError::Guard(VrlGuardError::TooCostly { .. }))
                ),
                "x{n}: {err:?}"
            );
            assert!(started.elapsed() < std::time::Duration::from_secs(1));
        }
    }
}

/// The review's attack: a `return` / `abort` chain that fills the 1 MiB
/// source cap (well over 100k nested nodes) is refused by the scan before
/// the parser recurses — run on a small worker stack, it must return.
#[test]
fn refused_max_size_return_and_abort_chains_on_a_small_stack() {
    for (kind, unit) in [("return", 7usize), ("abort", 6)] {
        let n = (MAX_VRL_SOURCE_BYTES - 16) / unit;
        assert_refused(kind, n);
    }
}

/// `return` / `abort` are keywords only where they can be: a path segment
/// or a key named `return` stays a leaf.
#[test]
fn keyword_named_fields_are_not_prefix_productions() {
    let src = format!(".x = .a{}", ".return".repeat(20));
    assert_eq!(nesting_depth(&src, usize::MAX), nesting_depth(&format!(".x = .a{}", ".b".repeat(20)), usize::MAX));
    assert!(check("if .error != null { abort }\n.x = 1\nreturn .").is_ok());
}

#[test]
fn refused_oversized_source() {
    let src = format!(".x = \"{}\"", "a".repeat(MAX_VRL_SOURCE_BYTES));
    assert!(matches!(check(&src), Err(VrlGuardError::TooLarge { .. })));
}

/// The cap must sit well under what the compiler, the runtime and `Drop`
/// can handle on an ordinary worker stack, for every shape: compile with the
/// raw compiler (no large-stack thread), resolve, and drop the program on a
/// 2 MiB thread at the deepest size the guard accepts.
#[test]
fn deepest_accepted_program_of_every_shape_is_safe_on_a_worker_stack() {
    for kind in SHAPES {
        // Largest n the guard accepts (accepting is monotonic in n).
        let (mut lo, mut hi) = (1usize, 4096usize);
        assert!(
            check(&shape(kind, lo)).is_ok(),
            "{kind}: smallest program refused"
        );
        assert!(check(&shape(kind, hi)).is_err(), "{kind}: 4096 accepted");
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            if check(&shape(kind, mid)).is_ok() {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        // Realistic programs must keep room: a 40-arm else-if ladder, a
        // 40-term `??` / `+` chain, 40 levels of brackets.
        // (`closure` spends ~14 levels per repetition by construction.)
        // (`call` shapes are bounded by the type-work budget instead.)
        let floor = match *kind {
            "closure" => 5,
            "call" | "fallible_call" => 12,
            "assign" => 25,
            _ => 40,
        };
        assert!(lo >= floor, "{kind}: guard accepts only {lo} levels");
        let src = shape(kind, lo);
        eprintln!("{kind}: deepest accepted n = {lo} ({} bytes)", src.len());
        let started = std::time::Instant::now();
        on_worker_stack(move || {
            use vrl::compiler::{runtime::Runtime, TargetValue, TimeZone};
            use vrl::value::{Secrets, Value};
            let Ok(result) = vrl::compiler::compile(&src, &fns()) else {
                return; // a type error is fine; it did not crash
            };
            let mut target = TargetValue {
                value: Value::from(serde_json::json!({"a": 0})),
                metadata: Value::Object(Default::default()),
                secrets: Secrets::new(),
            };
            let _ = Runtime::default().resolve(&mut target, &result.program, &TimeZone::Local);
            drop(result);
        });
        eprintln!(
            "{kind}: compiled, ran and dropped in {:?}",
            started.elapsed()
        );
    }
}

#[test]
fn strings_literals_and_comments_do_not_count() {
    let noise = "((([[[{{{!!!+++???&&||==".repeat(400);
    for src in [
        format!(".x = \"{noise}\""),
        format!(".x = \"\\\"{noise}\""),
        format!(".x = s'{noise}'"),
        format!(".x = s'\\'{noise}'"),
        format!(".x = match(.m, r'{noise}') ?? false"),
        format!("# {noise}\n.x = 1"),
    ] {
        let depth = nesting_depth(&src, usize::MAX);
        assert!(depth < 10, "depth {depth} for {}", &src[..40]);
        assert!(check(&src).is_ok());
    }
}

#[test]
fn statements_and_siblings_do_not_accumulate() {
    // 5,000 statements, each a short chain: siblings, not nesting.
    let many = ".a = .b ?? .c ?? \"x\"\n".repeat(5_000);
    assert!(nesting_depth(&many, usize::MAX) < 10);
    // A 2,000-element array / object literal / call argument list.
    let array = format!(".x = [{}]", "1, ".repeat(2_000));
    assert!(nesting_depth(&array, usize::MAX) < 10);
    let object = format!(".x = {{ {} }}", "\"k\": .a.b ?? 1, ".repeat(2_000));
    assert!(nesting_depth(&object, usize::MAX) < 10);
}

#[test]
fn a_realistic_parser_is_shallow() {
    let src = r#"
# Apache combined log
parsed, err = parse_regex(.message, r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+)')
if err != null {
    .parse_error = err
} else {
    .src_ip = parsed.ip
    .user = if parsed.user == "-" { null } else { parsed.user }
    .timestamp = parse_timestamp(parsed.ts, "%d/%b/%Y:%H:%M:%S %z") ?? now()
    .status = to_int!(parsed.status ?? "0")
    .tags = map_values(compact([.a, .b, .c])) -> |v| { upcase(to_string(v) ?? "") }
}
"#;
    let depth = nesting_depth(src, usize::MAX);
    assert!(depth <= 16, "depth {depth}");
}

/// Entry points: every in-process path that compiles or parses tenant VRL
/// returns an error for each deep shape and the process survives.
#[tokio::test]
async fn entry_points_refuse_deep_vrl() {
    use crate::parsers::VrlValidator;
    let validator = VrlValidator::new();
    for kind in SHAPES {
        let src = shape(kind, 3_000);

        // Parser validate / save / AI parser editor (validate_vrl_collect_errors).
        let result = validator.validate_vrl(&src).await.expect("validator ran");
        assert!(!result.valid, "{kind}: validate_vrl accepted it");
        let (result, errors) = validator
            .validate_vrl_collect_errors(&src)
            .await
            .expect("validator ran");
        assert!(
            !result.valid && !errors.is_empty(),
            "{kind}: collect_errors accepted it"
        );

        // Parser test / live test.
        let tested = validator.test_vrl(&src, "{}").await;
        assert!(
            tested.map(|r| !r.success).unwrap_or(true),
            "{kind}: test_vrl ran it"
        );

    }
}

/// Conservative check: returns `true` ONLY when `meta` is guaranteed to
/// evaluate to `false` in production (`cfg(test)` = false).
fn cfg_meta_false_without_test(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(p) => p.is_ident("test"),
        syn::Meta::List(list) => {
            let nested: syn::Result<
                syn::punctuated::Punctuated<syn::Meta, syn::Token![,]>,
            > = list.parse_args_with(syn::punctuated::Punctuated::parse_terminated);
            let Ok(items) = nested else {
                return false;
            };
            if list.path.is_ident("all") {
                items.iter().any(cfg_meta_false_without_test)
            } else if list.path.is_ident("any") {
                !items.is_empty() && items.iter().all(cfg_meta_false_without_test)
            } else {
                // `not(...)` or unknown predicate: do not assume test-only.
                false
            }
        }
        syn::Meta::NameValue(_) => false,
    }
}

/// Conservative check: returns `true` ONLY when `attrs` contains a `#[cfg(...)]`
/// predicate guaranteed to evaluate to `false` in production (`cfg(test)` = false).
///
/// - `#[cfg(test)]` -> `true` (test-only, safe to skip)
/// - `#[cfg(all(unix, test))]` -> `true` (test-only, safe to skip)
/// - `#[cfg(any(test, unix))]` -> `false` (compiles in production, must inspect)
/// - `#[cfg(not(test))]` -> `false` (compiles in production, must inspect)
fn is_test_only_cfg(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        attr.parse_args::<syn::Meta>()
            .map(|meta| cfg_meta_false_without_test(&meta))
            .unwrap_or(false)
    })
}

const FORBIDDEN_VRL_COMPILER_ITEMS: &[&str] = &[
    "compile",
    "compile_with_external",
    "compile_with_state",
    "Compiler",
];

fn normalize_ident(ident: &syn::Ident) -> String {
    let raw = ident.to_string();
    raw.strip_prefix("r#").unwrap_or(&raw).to_string()
}

#[derive(Clone, Debug)]
struct VrlAliases {
    /// Crate-root aliases to `vrl` (always seeded with `"vrl"`).
    crates: std::collections::BTreeSet<String>,
    /// Module aliases to `vrl::compiler` (e.g., `use vrl::compiler as c;`).
    compilers: std::collections::BTreeSet<String>,
    /// Module aliases to `vrl::parser` (e.g., `use vrl::parser as p;`).
    parsers: std::collections::BTreeSet<String>,
}

impl VrlAliases {
    fn new() -> Self {
        Self {
            crates: std::collections::BTreeSet::from(["vrl".to_string()]),
            compilers: std::collections::BTreeSet::new(),
            parsers: std::collections::BTreeSet::new(),
        }
    }
}

/// Collect `vrl` crate-root, `vrl::compiler`, and `vrl::parser` aliases across
/// ALL production ASTs in a crate (via `extern crate vrl as alias;` and
/// `[pub] use [crate::|super::|...]vrl as alias;`, transitively to a fixed
/// point) so cross-module re-exports like `crate::my_vrl::compiler::compile`
/// are caught everywhere in the crate.
fn collect_vrl_aliases_across_files<'a>(
    asts: impl IntoIterator<Item = &'a syn::File>,
) -> VrlAliases {
    let ast_list: Vec<&syn::File> = asts.into_iter().collect();

    struct AliasCollector {
        aliases: VrlAliases,
        changed: bool,
    }

    impl AliasCollector {
        fn scan_use_tree(&mut self, prefix: &[String], tree: &syn::UseTree) {
            match tree {
                syn::UseTree::Path(p) => {
                    let mut next = prefix.to_vec();
                    next.push(normalize_ident(&p.ident));
                    self.scan_use_tree(&next, &p.tree);
                }
                syn::UseTree::Rename(r) => {
                    let orig = normalize_ident(&r.ident);
                    let rename = normalize_ident(&r.rename);
                    if rename == "_" {
                        return;
                    }
                    let mut target = prefix.to_vec();
                    if orig != "self" {
                        target.push(orig);
                    }
                    let refs: Vec<&str> = target.iter().map(String::as_str).collect();
                    let Some(&last) = refs.last() else {
                        return;
                    };
                    if self.aliases.crates.contains(last) {
                        if self.aliases.crates.insert(rename) {
                            self.changed = true;
                        }
                        return;
                    }
                    if self.aliases.compilers.contains(last)
                        || (refs.len() >= 2
                            && last == "compiler"
                            && self.aliases.crates.contains(refs[refs.len() - 2]))
                    {
                        if self.aliases.compilers.insert(rename) {
                            self.changed = true;
                        }
                        return;
                    }
                    if self.aliases.parsers.contains(last)
                        || (refs.len() >= 2
                            && last == "parser"
                            && self.aliases.crates.contains(refs[refs.len() - 2]))
                    {
                        if self.aliases.parsers.insert(rename) {
                            self.changed = true;
                        }
                    }
                }
                syn::UseTree::Group(g) => {
                    for item in &g.items {
                        self.scan_use_tree(prefix, item);
                    }
                }
                syn::UseTree::Name(_) | syn::UseTree::Glob(_) => {}
            }
        }
    }

    impl<'ast> syn::visit::Visit<'ast> for AliasCollector {
        fn visit_item(&mut self, item: &'ast syn::Item) {
            if is_test_only_cfg(item_attrs(item)) {
                return;
            }
            match item {
                syn::Item::ExternCrate(ec) => {
                    let orig = normalize_ident(&ec.ident);
                    if self.aliases.crates.contains(&orig) {
                        if let Some((_, rename)) = &ec.rename {
                            let alias = normalize_ident(rename);
                            if alias != "_" && self.aliases.crates.insert(alias) {
                                self.changed = true;
                            }
                        }
                    }
                }
                syn::Item::Use(u) => {
                    self.scan_use_tree(&[], &u.tree);
                }
                _ => {}
            }
            syn::visit::visit_item(self, item);
        }

        fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
            if is_test_only_cfg(impl_item_attrs(item)) {
                return;
            }
            syn::visit::visit_impl_item(self, item);
        }

        fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
            if is_test_only_cfg(trait_item_attrs(item)) {
                return;
            }
            syn::visit::visit_trait_item(self, item);
        }
    }

    let mut collector = AliasCollector {
        aliases: VrlAliases::new(),
        changed: true,
    };
    while collector.changed {
        collector.changed = false;
        for ast in &ast_list {
            if !is_test_only_cfg(&ast.attrs) {
                syn::visit::Visit::visit_file(&mut collector, ast);
            }
        }
    }
    collector.aliases
}

fn item_attrs(item: &syn::Item) -> &[syn::Attribute] {
    match item {
        syn::Item::Const(i) => &i.attrs,
        syn::Item::Enum(i) => &i.attrs,
        syn::Item::ExternCrate(i) => &i.attrs,
        syn::Item::Fn(i) => &i.attrs,
        syn::Item::ForeignMod(i) => &i.attrs,
        syn::Item::Impl(i) => &i.attrs,
        syn::Item::Macro(i) => &i.attrs,
        syn::Item::Mod(i) => &i.attrs,
        syn::Item::Static(i) => &i.attrs,
        syn::Item::Struct(i) => &i.attrs,
        syn::Item::Trait(i) => &i.attrs,
        syn::Item::TraitAlias(i) => &i.attrs,
        syn::Item::Type(i) => &i.attrs,
        syn::Item::Union(i) => &i.attrs,
        syn::Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn impl_item_attrs(item: &syn::ImplItem) -> &[syn::Attribute] {
    match item {
        syn::ImplItem::Const(i) => &i.attrs,
        syn::ImplItem::Fn(i) => &i.attrs,
        syn::ImplItem::Type(i) => &i.attrs,
        syn::ImplItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn trait_item_attrs(item: &syn::TraitItem) -> &[syn::Attribute] {
    match item {
        syn::TraitItem::Const(i) => &i.attrs,
        syn::TraitItem::Fn(i) => &i.attrs,
        syn::TraitItem::Type(i) => &i.attrs,
        syn::TraitItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

struct VrlCompileAstScanner<'a> {
    rel: String,
    allow_compiler: bool,
    allow_parser_parse: bool,
    aliases: &'a VrlAliases,
    offenders: Vec<String>,
}

impl<'a> VrlCompileAstScanner<'a> {
    fn check_use_tree(&mut self, prefix: &[String], tree: &syn::UseTree) {
        match tree {
            syn::UseTree::Path(p) => {
                let mut next = prefix.to_vec();
                next.push(normalize_ident(&p.ident));
                self.check_use_tree(&next, &p.tree);
            }
            syn::UseTree::Name(n) => {
                let mut full = prefix.to_vec();
                full.push(normalize_ident(&n.ident));
                self.check_imported_path(&full, false);
            }
            syn::UseTree::Rename(r) => {
                let mut full = prefix.to_vec();
                full.push(normalize_ident(&r.ident));
                self.check_imported_path(&full, false);
            }
            syn::UseTree::Glob(_) => {
                self.check_imported_path(prefix, true);
            }
            syn::UseTree::Group(g) => {
                for item in &g.items {
                    self.check_use_tree(prefix, item);
                }
            }
        }
    }

    fn check_imported_path(&mut self, segs: &[String], is_glob: bool) {
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        let suffix = if is_glob { "::*" } else { "" };
        for (idx, seg) in refs.iter().enumerate() {
            let rest = &refs[idx + 1..];
            if self.aliases.crates.contains(*seg) {
                if !self.allow_compiler {
                    match rest {
                        // `use [crate::]vrl::compiler;` / `use crate::my_vrl::compiler::*;`
                        ["compiler"] | ["compiler", "self"] => {
                            self.offenders.push(format!(
                                "{}: forbidden import `use {}{suffix}`",
                                self.rel,
                                refs.join("::")
                            ));
                            return;
                        }
                        ["compiler", item, ..]
                            if FORBIDDEN_VRL_COMPILER_ITEMS.contains(item) =>
                        {
                            self.offenders.push(format!(
                                "{}: forbidden import `use {}`",
                                self.rel,
                                refs.join("::")
                            ));
                            return;
                        }
                        _ => {}
                    }
                }
                if !self.allow_parser_parse {
                    match rest {
                        ["parser"] | ["parser", "self"] => {
                            self.offenders.push(format!(
                                "{}: forbidden import `use {}{suffix}`",
                                self.rel,
                                refs.join("::")
                            ));
                            return;
                        }
                        ["parser", "parse", ..] => {
                            self.offenders.push(format!(
                                "{}: forbidden import `use {}`",
                                self.rel,
                                refs.join("::")
                            ));
                            return;
                        }
                        _ => {}
                    }
                }
            }
            if !self.allow_compiler && self.aliases.compilers.contains(*seg) {
                match rest {
                    [] | ["self"] => {
                        self.offenders.push(format!(
                            "{}: forbidden import `use {}{suffix}`",
                            self.rel,
                            refs.join("::")
                        ));
                        return;
                    }
                    [item, ..] if FORBIDDEN_VRL_COMPILER_ITEMS.contains(item) => {
                        self.offenders.push(format!(
                            "{}: forbidden import `use {}`",
                            self.rel,
                            refs.join("::")
                        ));
                        return;
                    }
                    _ => {}
                }
            }
            if !self.allow_parser_parse && self.aliases.parsers.contains(*seg) {
                match rest {
                    [] | ["self"] => {
                        self.offenders.push(format!(
                            "{}: forbidden import `use {}{suffix}`",
                            self.rel,
                            refs.join("::")
                        ));
                        return;
                    }
                    ["parse", ..] => {
                        self.offenders.push(format!(
                            "{}: forbidden import `use {}`",
                            self.rel,
                            refs.join("::")
                        ));
                        return;
                    }
                    _ => {}
                }
            }
        }
    }

    fn check_path(&mut self, path: &syn::Path) {
        let segs: Vec<String> = path.segments.iter().map(|s| normalize_ident(&s.ident)).collect();
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        for (idx, seg) in refs.iter().enumerate() {
            let rest = &refs[idx + 1..];
            if self.aliases.crates.contains(*seg) {
                if !self.allow_compiler {
                    if let ["compiler", item, ..] = rest {
                        if FORBIDDEN_VRL_COMPILER_ITEMS.contains(item) {
                            self.offenders.push(format!(
                                "{}: forbidden path `{}`",
                                self.rel,
                                refs.join("::")
                            ));
                            return;
                        }
                    }
                }
                if !self.allow_parser_parse {
                    if let ["parser", "parse", ..] = rest {
                        self.offenders.push(format!(
                            "{}: forbidden path `{}`",
                            self.rel,
                            refs.join("::")
                        ));
                        return;
                    }
                }
            }
            if !self.allow_compiler && self.aliases.compilers.contains(*seg) {
                if let [item, ..] = rest {
                    if FORBIDDEN_VRL_COMPILER_ITEMS.contains(item) {
                        self.offenders.push(format!(
                            "{}: forbidden path `{}`",
                            self.rel,
                            refs.join("::")
                        ));
                        return;
                    }
                }
            }
            if !self.allow_parser_parse && self.aliases.parsers.contains(*seg) {
                if let ["parse", ..] = rest {
                    self.offenders.push(format!(
                        "{}: forbidden path `{}`",
                        self.rel,
                        refs.join("::")
                    ));
                    return;
                }
            }
        }
    }
}

impl<'ast> syn::visit::Visit<'ast> for VrlCompileAstScanner<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if is_test_only_cfg(item_attrs(item)) {
            return;
        }
        if let syn::Item::Use(u) = item {
            self.check_use_tree(&[], &u.tree);
        }
        syn::visit::visit_item(self, item);
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        if is_test_only_cfg(impl_item_attrs(item)) {
            return;
        }
        syn::visit::visit_impl_item(self, item);
    }

    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        if is_test_only_cfg(trait_item_attrs(item)) {
            return;
        }
        syn::visit::visit_trait_item(self, item);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        self.check_path(path);
        syn::visit::visit_path(self, path);
    }
}

fn scan_vrl_compile_ast(
    rel: &str,
    ast: &syn::File,
    allow_compiler: bool,
    allow_parser_parse: bool,
    aliases: &VrlAliases,
) -> Vec<String> {
    if is_test_only_cfg(&ast.attrs) {
        return Vec::new();
    }
    let mut scanner = VrlCompileAstScanner {
        rel: rel.to_string(),
        allow_compiler,
        allow_parser_parse,
        aliases,
        offenders: Vec::new(),
    };
    syn::visit::Visit::visit_file(&mut scanner, ast);
    scanner.offenders
}

fn scan_vrl_compile_source(
    rel: &str,
    source: &str,
    allow_compiler: bool,
    allow_parser_parse: bool,
) -> Vec<String> {
    let ast = syn::parse_file(source)
        .unwrap_or_else(|e| panic!("failed to parse {rel} as Rust AST: {e}"));
    let aliases = collect_vrl_aliases_across_files([&ast]);
    scan_vrl_compile_ast(rel, &ast, allow_compiler, allow_parser_parse, &aliases)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct VrlModNode {
    file: std::path::PathBuf,
    module_dir: std::path::PathBuf,
}

fn normalize_fs_path(path: &std::path::Path) -> std::path::PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Extract direct `#[path = "..."]` AND conditional `#[cfg_attr(<cond>, path = "...")]`
/// (recursively for nested `cfg_attr`) from `attrs`.
///
/// Returns `(unconditional_path, conditional_paths)` where each conditional entry
/// is `(path_str, cond_is_test_only)`. Unless `<cond>` is strictly test-only,
/// `cond_is_test_only` is `false` so a conditionally-loaded file fails closed as
/// production code.
fn extract_mod_path_attrs(attrs: &[syn::Attribute]) -> (Option<String>, Vec<(String, bool)>) {
    fn skip_to_top_level_comma(input: syn::parse::ParseStream) -> syn::Result<()> {
        while !input.is_empty() && !input.peek(syn::Token![,]) {
            input.step(|cursor| {
                if let Some((_, next)) = cursor.token_tree() {
                    Ok(((), next))
                } else {
                    Err(cursor.error("unexpected end of cfg_attr token stream"))
                }
            })?;
        }
        Ok(())
    }

    fn collect_cfg_attr_paths(
        list: &syn::MetaList,
        enclosing_test_only: bool,
        out: &mut Vec<(String, bool)>,
    ) {
        // Split `cfg_attr(<cond>, <attr1>, <attr2>, ...)` on top-level commas FIRST
        // so Rust 1.88+ boolean predicates like `#[cfg_attr(true, path = "t.rs")]`
        // (which `syn::Meta` rejects) conservatively fail closed (`cond_test_only =
        // false`) while every emitted attribute after the first comma is still
        // parsed independently.
        let _ = syn::parse::Parser::parse2(
            |input: syn::parse::ParseStream| -> syn::Result<()> {
                // Element 0: predicate up to the first top-level comma.
                let pred_test_only = {
                    let fork = input.fork();
                    match fork.parse::<syn::Meta>() {
                        Ok(cond) if fork.is_empty() || fork.peek(syn::Token![,]) => {
                            let _ = input.parse::<syn::Meta>()?;
                            cfg_meta_false_without_test(&cond)
                        }
                        _ => {
                            // `true`, `false`, or any unrecognized cfg syntax: fail closed.
                            skip_to_top_level_comma(input)?;
                            false
                        }
                    }
                };
                let cond_test_only = enclosing_test_only || pred_test_only;

                // Elements 1..N: emitted attributes separated by top-level commas.
                while input.peek(syn::Token![,]) {
                    let _ = input.parse::<syn::Token![,]>()?;
                    if input.is_empty() {
                        break;
                    }
                    let fork = input.fork();
                    match fork.parse::<syn::Meta>() {
                        Ok(applied) if fork.is_empty() || fork.peek(syn::Token![,]) => {
                            let _ = input.parse::<syn::Meta>()?;
                            match applied {
                                syn::Meta::NameValue(nv) if nv.path.is_ident("path") => {
                                    if let syn::Expr::Lit(syn::ExprLit {
                                        lit: syn::Lit::Str(s),
                                        ..
                                    }) = &nv.value
                                    {
                                        out.push((s.value(), cond_test_only));
                                    }
                                }
                                syn::Meta::List(nested) if nested.path.is_ident("cfg_attr") => {
                                    collect_cfg_attr_paths(&nested, cond_test_only, out);
                                }
                                _ => {}
                            }
                        }
                        _ => {
                            // Skip unrecognized emitted attribute without dropping later ones.
                            skip_to_top_level_comma(input)?;
                        }
                    }
                }
                Ok(())
            },
            list.tokens.clone(),
        );
    }

    let mut unconditional = None;
    let mut conditional = Vec::new();
    for attr in attrs {
        if attr.path().is_ident("path") {
            if let syn::Meta::NameValue(nv) = &attr.meta {
                if let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) = &nv.value
                {
                    unconditional = Some(s.value());
                }
            }
        } else if attr.path().is_ident("cfg_attr") {
            if let syn::Meta::List(list) = &attr.meta {
                collect_cfg_attr_paths(list, false, &mut conditional);
            }
        }
    }
    (unconditional, conditional)
}

fn resolve_vrl_mod_targets(
    file_dir: &std::path::Path,
    module_dir: &std::path::Path,
    in_inline_mod: bool,
    mod_name: &str,
    path_override: Option<&str>,
    known_files: &std::collections::BTreeSet<std::path::PathBuf>,
) -> Vec<VrlModNode> {
    let mut out = Vec::new();
    if let Some(override_rel) = path_override {
        let base = if in_inline_mod { module_dir } else { file_dir };
        let target = normalize_fs_path(&base.join(override_rel));
        if known_files.contains(&target) {
            let child_dir =
                normalize_fs_path(target.parent().unwrap_or_else(|| std::path::Path::new(".")));
            out.push(VrlModNode {
                file: target,
                module_dir: child_dir,
            });
        }
    } else {
        let child_dir = normalize_fs_path(&module_dir.join(mod_name));
        for candidate in [
            module_dir.join(format!("{mod_name}.rs")),
            module_dir.join(mod_name).join("mod.rs"),
        ] {
            let target = normalize_fs_path(&candidate);
            if known_files.contains(&target) {
                out.push(VrlModNode {
                    file: target,
                    module_dir: child_dir.clone(),
                });
            }
        }
    }
    out
}

fn collect_vrl_mod_edges(
    file_dir: &std::path::Path,
    module_dir: &std::path::Path,
    in_inline_mod: bool,
    items: &[syn::Item],
    enclosing_test_only: bool,
    known_files: &std::collections::BTreeSet<std::path::PathBuf>,
    out: &mut Vec<(VrlModNode, bool)>,
) {
    for item in items {
        if let syn::Item::Mod(m) = item {
            let mod_test_only = enclosing_test_only || is_test_only_cfg(&m.attrs);
            let (unconditional_path, conditional_paths) = extract_mod_path_attrs(&m.attrs);
            let mod_name = normalize_ident(&m.ident);
            if let Some((_, sub_items)) = &m.content {
                let mut child_dirs: Vec<(std::path::PathBuf, bool)> = Vec::new();
                if let Some(override_rel) = unconditional_path.as_deref() {
                    let base = if in_inline_mod { module_dir } else { file_dir };
                    child_dirs.push((normalize_fs_path(&base.join(override_rel)), mod_test_only));
                } else {
                    child_dirs.push((normalize_fs_path(&module_dir.join(&mod_name)), mod_test_only));
                }
                for (cond_rel, cond_test_only) in &conditional_paths {
                    let base = if in_inline_mod { module_dir } else { file_dir };
                    child_dirs.push((
                        normalize_fs_path(&base.join(cond_rel)),
                        mod_test_only || *cond_test_only,
                    ));
                }
                for (child_module_dir, dir_test_only) in child_dirs {
                    collect_vrl_mod_edges(
                        file_dir,
                        &child_module_dir,
                        true,
                        sub_items,
                        dir_test_only,
                        known_files,
                        out,
                    );
                }
            } else {
                for target in resolve_vrl_mod_targets(
                    file_dir,
                    module_dir,
                    in_inline_mod,
                    &mod_name,
                    unconditional_path.as_deref(),
                    known_files,
                ) {
                    out.push((target, mod_test_only));
                }
                for (cond_rel, cond_test_only) in &conditional_paths {
                    for target in resolve_vrl_mod_targets(
                        file_dir,
                        module_dir,
                        in_inline_mod,
                        &mod_name,
                        Some(cond_rel.as_str()),
                        known_files,
                    ) {
                        out.push((target, mod_test_only || *cond_test_only));
                    }
                }
            }
        }
    }
}

/// Scan every `.rs` file under `src_root`, resolving module declarations from
/// crate roots (`src/lib.rs`, `src/main.rs`, `src/bin/*.rs`, `src/bin/*/main.rs`).
///
/// A file (even one named `tests.rs` or `foo_tests.rs` or under `tests/`) is
/// skipped ONLY if it has inner `#![cfg(test)]` OR it is reachable from a crate
/// root AND EVERY `mod` declaration loading it is `#[cfg(test)]`-only. Any
/// production-loaded or orphan file fails closed and is scanned.
fn scan_crate_src_tree(
    crate_name: &str,
    src_root: &std::path::Path,
    allowed_compiler: &[&str],
    allowed_parser_parse: &[&str],
) -> Vec<String> {
    let mut all_files = Vec::new();
    let mut stack = vec![src_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                all_files.push(normalize_fs_path(&path));
            }
        }
    }
    all_files.sort();
    let known_files: std::collections::BTreeSet<std::path::PathBuf> =
        all_files.iter().cloned().collect();

    let mut parsed: std::collections::BTreeMap<std::path::PathBuf, syn::File> =
        std::collections::BTreeMap::new();
    for path in &all_files {
        let text = std::fs::read_to_string(path).expect("read");
        let ast = syn::parse_file(&text)
            .unwrap_or_else(|e| panic!("failed to parse {} as Rust AST: {e}", path.display()));
        parsed.insert(path.clone(), ast);
    }

    // Crate roots: `src/lib.rs`, `src/main.rs`, `src/bin/*.rs`, `src/bin/*/main.rs`.
    let src_canon = normalize_fs_path(src_root);
    let mut root_nodes = Vec::new();
    for candidate in [src_canon.join("lib.rs"), src_canon.join("main.rs")] {
        let canon = normalize_fs_path(&candidate);
        if known_files.contains(&canon) {
            root_nodes.push(VrlModNode {
                file: canon,
                module_dir: src_canon.clone(),
            });
        }
    }
    let bin_dir = src_canon.join("bin");
    if bin_dir.is_dir() {
        for entry in std::fs::read_dir(&bin_dir).expect("read_dir src/bin") {
            let path = entry.expect("entry").path();
            if path.is_file() && path.extension().is_some_and(|e| e == "rs") {
                let canon = normalize_fs_path(&path);
                if known_files.contains(&canon) {
                    root_nodes.push(VrlModNode {
                        file: canon,
                        module_dir: normalize_fs_path(&bin_dir),
                    });
                }
            } else if path.is_dir() {
                let main_rs = normalize_fs_path(&path.join("main.rs"));
                if known_files.contains(&main_rs) {
                    root_nodes.push(VrlModNode {
                        file: main_rs,
                        module_dir: normalize_fs_path(&path),
                    });
                }
            }
        }
    }

    // Walk reachable module graph and build `(parent, child, edge_test_only)` edges.
    let mut visited: std::collections::BTreeSet<VrlModNode> = std::collections::BTreeSet::new();
    let mut edges: Vec<(VrlModNode, VrlModNode, bool)> = Vec::new();
    let mut queue: std::collections::VecDeque<VrlModNode> = root_nodes.iter().cloned().collect();
    while let Some(node) = queue.pop_front() {
        if !visited.insert(node.clone()) {
            continue;
        }
        let Some(ast) = parsed.get(&node.file) else {
            continue;
        };
        let file_dir =
            normalize_fs_path(node.file.parent().unwrap_or_else(|| std::path::Path::new(".")));
        let mut child_edges = Vec::new();
        collect_vrl_mod_edges(
            &file_dir,
            &node.module_dir,
            false,
            &ast.items,
            is_test_only_cfg(&ast.attrs),
            &known_files,
            &mut child_edges,
        );
        for (child, edge_test_only) in child_edges {
            edges.push((node.clone(), child.clone(), edge_test_only));
            if !visited.contains(&child) {
                queue.push_back(child);
            }
        }
    }

    // Fixed-point: a reachable node is test-only iff EVERY incoming path from
    // crate roots passes through a `#[cfg(test)]` gate.
    let root_set: std::collections::BTreeSet<&VrlModNode> = root_nodes.iter().collect();
    let mut node_test_only: std::collections::BTreeMap<VrlModNode, bool> = visited
        .iter()
        .map(|n| {
            let init = if root_set.contains(n) {
                parsed.get(&n.file).is_some_and(|a| is_test_only_cfg(&a.attrs))
            } else {
                true
            };
            (n.clone(), init)
        })
        .collect();
    loop {
        let mut changed = false;
        for (parent, child, edge_test_only) in &edges {
            let parent_test_only = *node_test_only.get(parent).unwrap_or(&false);
            let incoming_test_only = parent_test_only || *edge_test_only;
            let entry = node_test_only.entry(child.clone()).or_insert(false);
            let next = *entry && incoming_test_only;
            if *entry != next {
                *entry = next;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut nodes_by_file: std::collections::BTreeMap<&std::path::PathBuf, Vec<&VrlModNode>> =
        std::collections::BTreeMap::new();
    for node in &visited {
        nodes_by_file.entry(&node.file).or_default().push(node);
    }

    let production_files: Vec<(&std::path::PathBuf, &syn::File)> = parsed
        .iter()
        .filter(|(path, ast)| {
            let whole_file_test_only = is_test_only_cfg(&ast.attrs)
                || nodes_by_file.get(path).is_some_and(|nodes| {
                    !nodes.is_empty() && nodes.iter().all(|n| node_test_only[*n])
                });
            !whole_file_test_only
        })
        .collect();

    // Propagate `vrl` crate-root / compiler / parser aliases across ALL
    // production files in the crate before scanning individual ASTs.
    let crate_aliases =
        collect_vrl_aliases_across_files(production_files.iter().map(|(_, ast)| *ast));

    let mut offenders = Vec::new();
    for (path, ast) in production_files {
        let rel = path
            .strip_prefix(&src_canon)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let allow_compiler = allowed_compiler.contains(&rel.as_str());
        let allow_parser_parse = allowed_parser_parse.contains(&rel.as_str());
        let display = format!("{crate_name}/src/{rel}");
        offenders.extend(scan_vrl_compile_ast(
            &display,
            ast,
            allow_compiler,
            allow_parser_parse,
            &crate_aliases,
        ));
    }
    offenders
}

/// Every production VRL compile in `nanosiem-parsers` and `nanosiem-core` goes
/// through `parsers/vrl_guard.rs`. Module reachability is resolved from crate
/// roots (`src/lib.rs` / `src/bin/*.rs`) so `*_tests.rs` files are skipped ONLY
/// when every `mod` declaration loading them is `#[cfg(test)]`-only, and parsed
/// with `syn::visit::Visit` so `compile`, `compile_with_external`,
/// `compile_with_state`, `Compiler`, crate-root aliases (`use vrl as my_vrl;`,
/// `extern crate vrl as my_vrl;`), module aliases, glob imports, and production
/// items placed AFTER a `#[cfg(test)]` module are all caught.
#[test]
fn no_unguarded_compile_in_production_code() {
    // Only `vrl_guard.rs` may call `vrl::compiler::compile*` / `Compiler`.
    const ALLOWED_COMPILER: &[&str] = &["parsers/vrl_guard.rs"];
    // Only these files may call `vrl::parser::parse` directly (each runs
    // `vrl_guard::check` first); they still may NOT call `vrl::compiler::compile*`.
    const ALLOWED_PARSER_PARSE: &[&str] = &[
        "parsers/vrl_guard.rs",
        // safe_set_abort calls vrl_guard::check on the compiler-selected
        // expression before parsing it to prove a literal set() path safe.
        "parsers/vrl_diagnostics.rs",
        // NAN-4919: pipe::condition runs vrl_guard::check before parsing a
        // pipeline condition to prove it is one read-only expression; the
        // program itself is compiled through vrl_guard::compile.
        "parsers/pipe.rs",
    ];
    let parsers_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let core_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../nanosiem-core/src");
    assert!(core_root.is_dir(), "nanosiem-core/src must exist");
    let mut offenders = Vec::new();
    offenders.extend(scan_crate_src_tree(
        "nanosiem-parsers",
        &parsers_root,
        ALLOWED_COMPILER,
        ALLOWED_PARSER_PARSE,
    ));
    offenders.extend(scan_crate_src_tree("nanosiem-core", &core_root, &[], &[]));
    assert!(
        offenders.is_empty(),
        "unguarded VRL compile:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn vrl_compile_ast_guard_catches_alternative_entrypoints_and_post_test_items() {
    // 1. Direct `compile_with_external` (the entry point vrl_guard itself uses).
    let hits = scan_vrl_compile_source(
        "fixture.rs",
        "fn bad() { let _ = vrl::compiler::compile_with_external(\"\", &[], &env, cfg); }",
        false,
        false,
    );
    assert!(
        hits.iter().any(|h| h.contains("vrl::compiler::compile_with_external")),
        "expected compile_with_external to be caught: {hits:?}"
    );

    // 2. `compile_with_state` and `Compiler::compile`.
    let hits = scan_vrl_compile_source(
        "fixture.rs",
        "fn bad() { let _ = vrl::compiler::compile_with_state(\"\", &[], &mut s, cfg); let _ = vrl::compiler::Compiler::compile; }",
        false,
        false,
    );
    assert!(hits.iter().any(|h| h.contains("compile_with_state")), "{hits:?}");
    assert!(hits.iter().any(|h| h.contains("vrl::compiler::Compiler")), "{hits:?}");

    // 3. Aliased / glob / module imports.
    let hits = scan_vrl_compile_source(
        "fixture.rs",
        "use vrl::compiler::compile_with_external as c;\nuse vrl::compiler::*;\nuse vrl::compiler as vc;",
        false,
        false,
    );
    assert_eq!(hits.len(), 3, "expected all 3 forbidden imports caught: {hits:?}");

    // 4. Production function placed AFTER `#[cfg(test)] mod tests` must still be scanned.
    let hits = scan_vrl_compile_source(
        "fixture.rs",
        r#"
#[cfg(test)]
mod tests {
    fn ok_in_test() {
        let _ = vrl::compiler::compile_with_external("", &[], &env, cfg);
    }
}

pub fn sneaky_after_tests() {
    let _ = vrl::compiler::compile_with_external("", &[], &env, cfg);
}
"#,
        false,
        false,
    );
    assert_eq!(
        hits.len(),
        1,
        "only the post-test production function should be flagged: {hits:?}"
    );
    assert!(hits[0].contains("compile_with_external"), "{hits:?}");

    // 5. `#[cfg(any(test, unix))]` compiles in production and MUST be flagged.
    let hits = scan_vrl_compile_source(
        "fixture.rs",
        r#"
#[cfg(any(test, unix))]
fn compiles_on_unix() {
    let _ = vrl::compiler::compile("", &[]);
}
"#,
        false,
        false,
    );
    assert_eq!(hits.len(), 1, "cfg(any(test, unix)) must be scanned: {hits:?}");

    // 6. Parser-only allowlist permits `vrl::parser::parse` but still blocks `vrl::compiler::compile*`.
    let hits = scan_vrl_compile_source(
        "parsers/pipe.rs",
        "fn ok() { let _ = vrl::parser::parse(\"\"); }\nfn bad() { let _ = vrl::compiler::compile_with_external(\"\", &[], &e, c); }",
        false,
        true,
    );
    assert_eq!(hits.len(), 1, "parser-only allowlist must still block compiler calls: {hits:?}");
    assert!(hits[0].contains("compile_with_external"), "{hits:?}");

    // 7. Genuine `#[cfg(test)]` and `#[cfg(all(unix, test))]` items are skipped cleanly.
    let hits = scan_vrl_compile_source(
        "fixture.rs",
        r#"
use vrl::compiler::{Program, TargetValue, TimeZone};
#[cfg(test)]
mod tests {
    use vrl::compiler::compile;
    fn t() { let _ = compile("", &[]); }
}
#[cfg(all(unix, test))]
fn unix_test_helper() { let _ = vrl::compiler::compile_with_external("", &[], &e, c); }
"#,
        false,
        false,
    );
    assert!(hits.is_empty(), "valid type imports and test-only items must pass: {hits:?}");

    // 8. Crate-root aliases (`use vrl as my_vrl;`, `extern crate vrl as ext_vrl;`,
    //    chained aliases, and out-of-order item declarations) MUST be caught!
    let hits = scan_vrl_compile_source(
        "fixture.rs",
        r#"
fn call_before_use() {
    let _ = my_vrl::compiler::compile("", &[]);
    let _ = ext_vrl::compiler::compile_with_external("", &[], &env, cfg);
    let _ = chained::compiler::compile_with_state("", &[], &mut state, cfg);
}
use vrl as my_vrl;
extern crate vrl as ext_vrl;
use my_vrl as chained;
use my_vrl::parser::parse;
"#,
        false,
        false,
    );
    assert!(
        hits.iter().any(|h| h.contains("my_vrl::compiler::compile")),
        "use vrl as my_vrl must be caught: {hits:?}"
    );
    assert!(
        hits.iter().any(|h| h.contains("ext_vrl::compiler::compile_with_external")),
        "extern crate vrl as ext_vrl must be caught: {hits:?}"
    );
    assert!(
        hits.iter().any(|h| h.contains("chained::compiler::compile_with_state")),
        "chained vrl crate alias must be caught: {hits:?}"
    );
    assert!(
        hits.iter().any(|h| h.contains("my_vrl::parser::parse")),
        "aliased parser::parse import must be caught: {hits:?}"
    );

    // 9. Module-graph resolution: an ungated `foo_tests.rs` (or dual-loaded file
    //    loaded by both `#[cfg(test)]` and production `mod`) MUST be caught,
    //    whereas a genuinely `#[cfg(test)]`-only `ok_tests.rs` is skipped.
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(src_dir.join("tests")).unwrap();
    std::fs::write(
        src_dir.join("lib.rs"),
        r#"
mod foo_tests;
#[cfg(test)]
mod ok_tests;
#[cfg(test)]
mod dual_loaded;
#[path = "dual_loaded.rs"]
mod prod_dual_loaded;
mod tests;
"#,
    )
    .unwrap();
    std::fs::write(
        src_dir.join("foo_tests.rs"),
        "pub fn sneaked_in() { let _ = vrl::compiler::compile_with_external(\"\", &[], &e, c); }\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("ok_tests.rs"),
        "fn legit_test() { let _ = vrl::compiler::compile(\"\", &[]); }\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("dual_loaded.rs"),
        "pub fn dual() { use vrl as my_vrl; let _ = my_vrl::compiler::compile(\"\", &[]); }\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("tests/mod.rs"),
        "pub fn prod_in_tests_dir() { let _ = vrl::compiler::compile(\"\", &[]); }\n",
    )
    .unwrap();

    let tree_hits = scan_crate_src_tree("fixture-crate", &src_dir, &[], &[]);
    assert!(
        tree_hits.iter().any(|h| h.contains("fixture-crate/src/foo_tests.rs")),
        "ungated foo_tests.rs must be caught by module-graph scan: {tree_hits:?}"
    );
    assert!(
        tree_hits.iter().any(|h| h.contains("fixture-crate/src/dual_loaded.rs")),
        "dual-loaded module must be caught by module-graph scan: {tree_hits:?}"
    );
    assert!(
        tree_hits.iter().any(|h| h.contains("fixture-crate/src/tests/mod.rs")),
        "ungated tests/mod.rs must be caught by module-graph scan: {tree_hits:?}"
    );
    assert!(
        !tree_hits.iter().any(|h| h.contains("ok_tests.rs")),
        "genuinely #[cfg(test)]-only ok_tests.rs must be skipped: {tree_hits:?}"
    );

    // 10. Crate-wide alias propagation & qualified path matching (`crate::my_vrl`,
    //     `super::my_vrl`, `parent::my_vrl`) PLUS `#[cfg_attr(..., path = "...")]`
    //     dual-loading fail-closed check.
    let tmp2 = tempfile::tempdir().expect("tempdir");
    let src2 = tmp2.path().join("src");
    std::fs::create_dir_all(src2.join("nested")).unwrap();
    std::fs::write(
        src2.join("lib.rs"),
        r#"
pub use vrl as my_vrl;
mod child;
mod nested;
#[cfg(test)]
mod t;
#[cfg_attr(not(windows), path = "t.rs")]
mod prod_t;
#[cfg(test)]
mod t_true;
#[cfg_attr(true, path = "t_true.rs")]
mod prod_t_true;
#[cfg(test)]
mod t_nested_true;
#[cfg_attr(true, cfg_attr(true, path = "t_nested_true.rs"))]
mod prod_t_nested_true;
#[cfg(test)]
mod cfg_attr_test_only;
#[cfg_attr(all(unix, test), path = "cfg_attr_test_only.rs")]
mod still_test_only;
"#,
    )
    .unwrap();
    std::fs::write(
        src2.join("child.rs"),
        "pub fn sneak() { let _ = crate::my_vrl::compiler::compile(\"\", &[]); }\n",
    )
    .unwrap();
    std::fs::write(
        src2.join("nested/mod.rs"),
        r#"
pub use super::my_vrl as nested_vrl;
mod leaf;
"#,
    )
    .unwrap();
    std::fs::write(
        src2.join("nested/leaf.rs"),
        "pub fn deep() { let _ = super::nested_vrl::compiler::compile_with_external(\"\", &[], &e, c); }\n",
    )
    .unwrap();
    std::fs::write(
        src2.join("t.rs"),
        "pub fn dual_via_cfg_attr() { let _ = vrl::compiler::compile(\"\", &[]); }\n",
    )
    .unwrap();
    std::fs::write(
        src2.join("t_true.rs"),
        "pub fn dual_via_cfg_attr_true() { let _ = vrl::compiler::compile(\"\", &[]); }\n",
    )
    .unwrap();
    std::fs::write(
        src2.join("t_nested_true.rs"),
        "pub fn dual_via_nested_true() { let _ = vrl::compiler::compile_with_external(\"\", &[], &e, c); }\n",
    )
    .unwrap();
    std::fs::write(
        src2.join("cfg_attr_test_only.rs"),
        "fn ok_in_test() { let _ = vrl::compiler::compile(\"\", &[]); }\n",
    )
    .unwrap();

    let hits2 = scan_crate_src_tree("fixture-crate-2", &src2, &[], &[]);
    assert!(
        hits2
            .iter()
            .any(|h| h.contains("fixture-crate-2/src/child.rs") && h.contains("crate::my_vrl::compiler::compile")),
        "cross-file crate::my_vrl::compiler::compile must be caught: {hits2:?}"
    );
    assert!(
        hits2.iter().any(|h| {
            h.contains("fixture-crate-2/src/nested/leaf.rs")
                && h.contains("super::nested_vrl::compiler::compile_with_external")
        }),
        "chained super::nested_vrl::compiler::compile_with_external must be caught: {hits2:?}"
    );
    assert!(
        hits2.iter().any(|h| h.contains("fixture-crate-2/src/t.rs")),
        "#[cfg_attr(not(windows), path = \"t.rs\")] dual-load must fail closed: {hits2:?}"
    );
    assert!(
        hits2.iter().any(|h| h.contains("fixture-crate-2/src/t_true.rs")),
        "#[cfg_attr(true, path = \"t_true.rs\")] dual-load (Rust 1.88+ bool cfg) must fail closed: {hits2:?}"
    );
    assert!(
        hits2
            .iter()
            .any(|h| h.contains("fixture-crate-2/src/t_nested_true.rs")),
        "nested #[cfg_attr(true, cfg_attr(true, path = \"t_nested_true.rs\"))] must fail closed: {hits2:?}"
    );
    assert!(
        !hits2
            .iter()
            .any(|h| h.contains("cfg_attr_test_only.rs")),
        "strictly test-only cfg_attr(all(unix, test), path = ...) must stay skipped: {hits2:?}"
    );
}

/// Calibration aid: `NAN3494_VRL_CORPUS=<dir of .vrl files>` prints the
/// deepest real programs and fails if any is refused. A no-op otherwise.
#[test]
fn corpus_depths() {
    let Ok(dir) = std::env::var("NAN3494_VRL_CORPUS") else {
        return;
    };
    let mut rows = Vec::new();
    for entry in std::fs::read_dir(dir).expect("corpus dir") {
        let path = entry.expect("entry").path();
        let src = std::fs::read_to_string(&path).expect("read");
        let shape = scan(&src, usize::MAX, u64::MAX);
        rows.push((shape.depth, shape.type_work, path.display().to_string()));
    }
    rows.sort();
    for (depth, work, path) in rows.iter().rev().take(10) {
        println!("depth {depth}\twork {work}\t{path}");
    }
    rows.sort_by_key(|r| r.1);
    for (depth, work, path) in rows.iter().rev().take(10) {
        println!("work {work}\tdepth {depth}\t{path}");
    }
    assert!(rows
        .iter()
        .all(|r| r.0 <= MAX_VRL_NESTING_DEPTH && r.1 <= MAX_VRL_TYPE_WORK));
}
