// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use axum::{body::Body, http::StatusCode, middleware::from_fn, routing::any, Router};
use nanosiem_api_lib::tenant_routes::TenantAccess;
use tower::ServiceExt;

use super::*;
use crate::handlers::test_callers::caller;

/// Listeners that never see a session: they are merged outside the session
/// auth layer, or are not part of these services' routers.
const OWN_LISTENERS: &[&str] = &[
    "nanosiem-api/src/bin/jobs.rs",
    "nanosiem-api/src/metrics.rs",
    "nanosiem-api/src/pipe_tap_relay.rs",
    "nanosiem-search/src/internal_cache.rs",
    "nanosiem-search/src/internal_dashboards.rs",
    "nanosiem-search/src/internal_observability.rs",
    "nanosiem-search/src/metrics.rs",
];

/// Compiled only into the enterprise edition, which lists their routes.
const ENTERPRISE_FILES: &[&str] = &["nanosiem-api/src/handlers/mssp_enclave.rs"];

/// Paths registered through a constant.
const NAMED_PATHS: &[(&str, &str)] = &[
    ("GATE_CONFIG_PATH", "/api/internal/agentlane/gate-config"),
    ("GATE_STATUS_PATH", "/api/internal/agentlane/gate-status"),
    ("PATH", "/api/_sentry-test"),
];

/// Swagger UI registers its own.
const GENERATED_PATHS: &[&str] =
    &["/swagger-ui", "/swagger-ui/", "/swagger-ui/{*rest}", "/api-docs/openapi.json"];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Code,
    Literal,
    Comment,
}

/// What each byte of a Rust source is, so brackets in texts do not count.
fn kinds(source: &str) -> Vec<Kind> {
    let bytes = source.as_bytes();
    let raw_string = regex::Regex::new(r##"^b?r(#*)""##).unwrap();
    let char_literal = regex::Regex::new(r"^'(?:\\(?:u\{[0-9a-fA-F_]+\}|x..|.)|[^\\'])'").unwrap();
    let mut kinds = vec![Kind::Code; bytes.len()];
    let mut at = 0;
    while at < bytes.len() {
        let rest = &bytes[at..];
        let in_word = at > 0 && (bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_');
        let text = source.is_char_boundary(at).then(|| &source[at..]).unwrap_or_default();
        let (kind, len) = if rest.starts_with(b"//") {
            (Kind::Comment, text.find('\n').unwrap_or(rest.len()))
        } else if rest.starts_with(b"/*") {
            let (mut depth, mut end) = (0, 0);
            while end < rest.len() {
                if rest[end..].starts_with(b"/*") {
                    depth += 1;
                    end += 2;
                } else if rest[end..].starts_with(b"*/") {
                    depth -= 1;
                    end += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    end += 1;
                }
            }
            (Kind::Comment, end)
        } else if let Some(open) = raw_string.captures(text).filter(|_| !in_word) {
            let close = format!("\"{}", &open[1]);
            let body = open[0].len();
            let end = text[body..].find(&close).expect("unclosed raw string");
            (Kind::Literal, body + end + close.len())
        } else if rest[0] == b'"' {
            let mut end = 1;
            while rest[end] != b'"' {
                end += if rest[end] == b'\\' { 2 } else { 1 };
            }
            (Kind::Literal, end + 1)
        } else if let Some(found) = char_literal.find(text) {
            (Kind::Literal, found.end())
        } else {
            (Kind::Code, 1)
        };
        kinds[at..at + len].fill(kind);
        at += len;
    }
    kinds
}

/// The end of the block whose opening bracket ends right before `start`.
fn block_end(code: &str, kinds: &[Kind], start: usize, open: u8, close: u8) -> usize {
    let mut depth = 1;
    for (at, byte) in code.bytes().enumerate().skip(start) {
        if kinds[at] != Kind::Code {
            continue;
        }
        if byte == open {
            depth += 1;
        } else if byte == close {
            depth -= 1;
            if depth == 0 {
                return at;
            }
        }
    }
    panic!("unbalanced block at byte {start}");
}

/// The source with its comments and inline test modules blanked. Code after a
/// test module stays: `soar.rs` registers its routes there.
fn production_code(source: &str) -> (String, Vec<Kind>) {
    let test_module = regex::Regex::new(
        r"#\[cfg\((?:all\()?test\b[^\n]*\s*(?:#\[[^\n]*\s*)*(?:pub\S* )?mod \w+ \{",
    )
    .unwrap();
    let kinds = kinds(source);
    let mut code = source.as_bytes().to_vec();
    let mut blank = |range: std::ops::Range<usize>| {
        for byte in &mut code[range] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    };
    for (at, kind) in kinds.iter().enumerate() {
        if *kind == Kind::Comment {
            blank(at..at + 1);
        }
    }
    for module in test_module.find_iter(source) {
        if kinds[module.start()] == Kind::Code {
            blank(module.start()..block_end(source, &kinds, module.end(), b'{', b'}') + 1);
        }
    }
    (String::from_utf8(code).unwrap(), kinds)
}

/// The argument text of each `.route(` call.
fn route_calls<'a>(code: &'a str, kinds: &[Kind]) -> Vec<&'a str> {
    code.match_indices(".route(")
        .filter(|(at, _)| kinds[*at] == Kind::Code)
        .map(|(at, open)| {
            let start = at + open.len();
            &code[start..block_end(code, kinds, start, b'(', b')')]
        })
        .collect()
}

#[test]
fn the_scan_reads_past_a_test_module() {
    let source = r##"
        // .route("/comment", get(a))
        fn before() { r.route("/before", get(a)) }
        #[cfg(test)]
        mod tests {
            const ODD: &str = "}"; const RAW: &str = r#"" } "#; const C: char = '}'; // }
            fn t<'a>() { r.route("/test", get(a)) }
        }
        fn after() { r.route("/after)", get(a).post(b)) }
    "##;
    let (code, kinds) = production_code(source);
    assert_eq!(
        route_calls(&code, &kinds),
        [r#""/before", get(a)"#, r#""/after)", get(a).post(b)"#]
    );
}

/// `(method, path) -> file` of every route the services register.
fn registered_routes() -> BTreeMap<(String, String), String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let methods = regex::Regex::new(r"(?:^|[^\w])(get|post|put|patch|delete|any)\(").unwrap();
    let mut routes = BTreeMap::new();
    let mut crates = vec!["nanosiem-api", "nanosiem-search"];
    if cfg!(feature = "enterprise") {
        crates.push("nanosiem-enterprise");
    }
    for krate in crates {
        let src = root.join(krate).join("src");
        let mut files = Vec::new();
        rust_files(&src, &mut files);
        for file in files {
            let name = file.strip_prefix(root).unwrap().to_string_lossy().into_owned();
            let is_test = file
                .strip_prefix(&src)
                .unwrap()
                .iter()
                .any(|part| part.to_string_lossy().trim_end_matches(".rs").ends_with("tests"));
            let other_edition =
                !cfg!(feature = "enterprise") && ENTERPRISE_FILES.contains(&name.as_str());
            if is_test || other_edition || OWN_LISTENERS.contains(&name.as_str()) {
                continue;
            }
            let (code, kinds) = production_code(&std::fs::read_to_string(&file).unwrap());
            for call in route_calls(&code, &kinds) {
                let (path, handlers) = call.split_once(',').unwrap_or((call, ""));
                let path = path.trim();
                let path = match path.strip_prefix('"').and_then(|p| p.strip_suffix('"')) {
                    Some(literal) => literal,
                    None => {
                        NAMED_PATHS
                            .iter()
                            .find(|(constant, _)| *constant == path)
                            .unwrap_or_else(|| panic!("{name}: name the path {path} in NAMED_PATHS"))
                            .1
                    }
                };
                let served: Vec<_> = methods.captures_iter(handlers).collect();
                assert!(!served.is_empty(), "{name}: no method found for {path}");
                for method in served {
                    routes.insert((method[1].to_uppercase(), path.to_string()), name.clone());
                }
            }
        }
    }
    for path in GENERATED_PATHS {
        routes.insert(("GET".into(), (*path).into()), "swagger".into());
    }
    routes
}

#[test]
fn every_route_is_classified_for_tenant_callers() {
    let registered = registered_routes();
    assert!(registered.len() > 1000, "the scan found only {} routes", registered.len());

    let mut listed: BTreeMap<(String, String), TenantAccess> = BTreeMap::new();
    let mut problems = Vec::new();
    for group in TABLES.iter().flat_map(|table| table.iter()) {
        assert!(!group.reason.trim().is_empty(), "every decision needs a reason");
        for (method, path) in group.entries() {
            let route = (method.to_string(), path.to_string());
            if listed.insert(route, group.access).is_some_and(|other| other != group.access) {
                problems.push(format!("{method} {path} has two different decisions"));
            }
        }
    }
    for ((method, path), file) in &registered {
        if !listed.contains_key(&(method.clone(), path.clone())) {
            problems.push(format!("{method} {path} ({file}) is not classified"));
        }
    }
    for (method, path) in listed.keys() {
        if !registered.contains_key(&(method.clone(), path.clone())) {
            problems.push(format!("{method} {path} is classified but not registered"));
        }
    }
    assert!(
        problems.is_empty(),
        "Decide what each route does for a caller limited to one tenant, and list it in \
         TENANT_ROUTES of its crate (nanosiem_api_lib::tenant_routes explains the choices):\n{}",
        problems.join("\n")
    );
}

/// A file whose routes the scan stops seeing must fail here, not vanish.
#[test]
fn the_scan_sees_every_file_that_registers_routes() {
    /// The routes of each file on 2026-12-29. Raise a number when a file grows;
    /// lower it only in the change that removes the routes.
    const AT_LEAST: &[(&str, usize)] = &[
        ("nanosiem-api/src/handlers/mssp_enclave.rs", 14),
        ("nanosiem-api/src/handlers/source_scopes.rs", 6),
        ("nanosiem-api/src/routes.rs", 1017),
        ("nanosiem-api/src/sentry_test_trigger.rs", 1),
        ("nanosiem-enterprise/src/handlers/agentlane.rs", 6),
        ("nanosiem-enterprise/src/handlers/agentlane_gate.rs", 2),
        ("nanosiem-enterprise/src/handlers/agentlane_network.rs", 6),
        ("nanosiem-enterprise/src/handlers/agentlane_schema.rs", 1),
        ("nanosiem-enterprise/src/handlers/agentlane_usage.rs", 1),
        ("nanosiem-enterprise/src/handlers/evidence_pack.rs", 6),
        ("nanosiem-enterprise/src/handlers/ioc_lists.rs", 8),
        ("nanosiem-enterprise/src/handlers/melod/edit_session.rs", 1),
        ("nanosiem-enterprise/src/handlers/scim/admin.rs", 4),
        ("nanosiem-enterprise/src/handlers/scim/mod.rs", 20),
        ("nanosiem-enterprise/src/handlers/soar.rs", 60),
        ("nanosiem-enterprise/src/handlers/soar_agent.rs", 4),
        ("nanosiem-enterprise/src/handlers/system_updates.rs", 7),
        ("nanosiem-enterprise/src/handlers/threat_intel.rs", 5),
        ("nanosiem-search/src/lib.rs", 55),
    ];
    let mut found: BTreeMap<String, usize> = BTreeMap::new();
    for file in registered_routes().into_values().filter(|file| file != "swagger") {
        *found.entry(file).or_default() += 1;
    }
    for (file, at_least) in AT_LEAST {
        let other_edition = file.starts_with("nanosiem-enterprise") || ENTERPRISE_FILES.contains(file);
        if other_edition && !cfg!(feature = "enterprise") {
            continue;
        }
        let seen = found.remove(*file).unwrap_or(0);
        assert!(seen >= *at_least, "{file}: the scan sees {seen} routes, expected {at_least}");
    }
    assert!(found.is_empty(), "add these files to AT_LEAST: {found:?}");
}

/// The scan above reads source text. The published API documents are a second,
/// independent list of routes: whatever they name must be decided on too.
#[test]
fn every_documented_operation_is_classified_for_tenant_callers() {
    /// Documented for operators, served on a listener that never sees a session.
    const OTHER_LISTENER: &[&str] = &[];
    // The documents and the router name path parameters differently.
    let parameter = regex::Regex::new(r"\{[^}]*\}").unwrap();
    let shape = |path: &str| parameter.replace_all(path, "{}").into_owned();
    let listed: BTreeSet<(String, String)> = TABLES
        .iter()
        .flat_map(|table| table.iter())
        .flat_map(|group| group.entries())
        .map(|(method, path)| (method.to_string(), shape(path)))
        .collect();
    let mut documented = 0;
    let mut missing = BTreeSet::new();
    for spec in [crate::openapi::build_openapi(), nanosiem_search::openapi::build_openapi()] {
        let spec = serde_json::to_value(&spec).unwrap();
        for (path, item) in spec["paths"].as_object().unwrap() {
            for method in ["get", "post", "put", "patch", "delete"] {
                if item.get(method).is_none() {
                    continue;
                }
                documented += 1;
                let method = method.to_uppercase();
                if !OTHER_LISTENER.contains(&path.as_str())
                    && !listed.contains(&(method.clone(), shape(path)))
                {
                    missing.insert(format!("{method} {path}"));
                }
            }
        }
    }
    let least = if cfg!(feature = "enterprise") { 700 } else { 600 };
    assert!(documented > least, "only {documented} documented operations");
    assert!(missing.is_empty(), "documented but not in TENANT_ROUTES:\n{missing:#?}");
}

/// Cases, incidents, notebooks, and SOAR flows, runs and approvals wait for the follow-up ticket
/// filed from the NAN-6308 review. Nothing else may join them.
#[test]
fn known_gaps_are_only_the_agreed_ones() {
    let areas: BTreeSet<_> = TABLES
        .iter()
        .flat_map(|table| table.iter())
        .filter(|group| group.access == TenantAccess::KnownGap)
        .flat_map(|group| group.entries())
        .map(|(_, path)| path)
        .filter(|path| {
            ![
                "/api/cases",
                "/api/incidents",
                "/api/notebooks",
                "/api/melod/notebook/",
                "/api/playbook-runs",
                "/api/playbooks/{id}/runs",
                "/api/playbooks/{id}/analytics",
                "/api/queues",
                "/api/soar/approvals",
                "/api/soar/dead-letters",
                "/api/soar/flows",
                "/api/soar/playbook-runs/",
                "/api/soar/playbooks/",
                "/api/soar/runs",
            ]
            .iter()
            .any(|area| path.starts_with(area))
        })
        .collect();
    assert!(areas.is_empty(), "{areas:?}");
}

#[tokio::test]
async fn only_tenant_limited_callers_are_refused() {
    let app = |roles: &[&str]| {
        Router::new()
            .route("/api/rules", any(|| async { "ok" }))
            .route("/api/credentials/{id}", any(|| async { "ok" }))
            .route("/api/brand-new", any(|| async { "ok" }))
            .layer(from_fn(tenant_route_middleware))
            .layer(axum::Extension(caller(roles, &["*"], &[])))
    };
    let status = |roles: &'static [&'static str], path: &'static str| {
        let app = app(roles);
        async move {
            let request = Request::builder().uri(path).body(Body::empty()).unwrap();
            app.oneshot(request).await.unwrap().status()
        }
    };
    for unlimited in [&["admin"][..], &["analyst"], &["viewer"]] {
        for path in ["/api/rules", "/api/credentials/1", "/api/brand-new"] {
            assert_eq!(status(unlimited, path).await, StatusCode::OK, "{unlimited:?} {path}");
        }
    }
    // One tenant, a malformed claim, two claims at once.
    for limited in
        [&["admin", "tenant:acme"][..], &["admin", "tenant:"], &["tenant:acme", "tenant:globex"]]
    {
        assert_eq!(status(limited, "/api/rules").await, StatusCode::OK);
        assert_eq!(status(limited, "/api/credentials/1").await, StatusCode::FORBIDDEN);
        assert_eq!(status(limited, "/api/brand-new").await, StatusCode::FORBIDDEN);
        assert_eq!(status(limited, "/api/nothing-here").await, StatusCode::NOT_FOUND);
    }
}

/// Hunts, artifacts, Evidence Packs and query library entries carry no tenant
/// until NAN-6325, so every route of theirs is refused to a user of one tenant,
/// with one message, and stays open to everybody else.
#[tokio::test]
async fn records_without_a_tenant_are_refused_on_every_route() {
    use crate::findings_sql_fixture::{in_enclave_process, ENCLAVE};
    if !in_enclave_process(concat!(
        module_path!(),
        "::records_without_a_tenant_are_refused_on_every_route"
    )) {
        return;
    }
    let mut routes = Vec::new();
    for (method, path) in
        TABLES.iter().flat_map(|table| table.iter()).flat_map(|group| group.entries())
    {
        let belongs = |root: &str| path == root || path.starts_with(&format!("{root}/"));
        if (belongs("/api/hunts") && path != "/api/hunts/nrt-settings")
            || belongs("/api/artifacts")
            || belongs("/api/compliance/evidence-packs")
            || (belongs("/api/query-library") && method != "GET")
        {
            routes.push((method, path));
        }
    }
    for part in ["hunts/", "artifacts", "query-library"] {
        assert!(routes.iter().any(|(_, path)| path.contains(part)), "{part}");
    }
    assert!(!cfg!(feature = "enterprise") || routes.iter().any(|(_, p)| p.contains("evidence-packs")));

    let parameter = regex::Regex::new(r"\{[^}]*\}").unwrap();
    let operator = format!("tenant:{ENCLAVE}");
    let callers: [(&str, Vec<&str>, bool); 6] = [
        ("tenant analyst", vec!["analyst", "tenant:acme"], true),
        ("tenant admin", vec!["admin", "tenant:acme"], true),
        ("malformed claim", vec!["admin", "tenant:"], true),
        ("analyst", vec!["analyst"], false),
        ("admin", vec!["admin"], false),
        ("enclave operator", vec!["admin", operator.as_str()], false),
    ];
    for (who, roles, refused) in callers {
        let paths: BTreeSet<&str> = routes.iter().map(|(_, path)| *path).collect();
        let app = paths
            .into_iter()
            .fold(Router::new(), |app, path| app.route(path, any(|| async { "ok" })))
            .layer(from_fn(tenant_route_middleware))
            .layer(axum::Extension(caller(&roles, &["*"], &[])));
        for (method, path) in &routes {
            let request = Request::builder()
                .method(*method)
                .uri(parameter.replace_all(path, "x").as_ref())
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 1 << 16).await.unwrap();
            let body = String::from_utf8_lossy(&body);
            if refused {
                assert_eq!(status, StatusCode::FORBIDDEN, "{who} {method} {path}");
                assert!(body.contains(nanosiem_core::auth::ONE_TENANT_REFUSAL), "{who} {path}: {body}");
            } else {
                assert_eq!(status, StatusCode::OK, "{who} {method} {path}: {body}");
            }
        }
    }
}
