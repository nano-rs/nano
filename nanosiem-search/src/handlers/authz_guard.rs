// SPDX-License-Identifier: AGPL-3.0-or-later

//! Fail-closed authorization contract for the search-microservice handlers
//! (NAN-2028 / NAN-2030).
//!
//! `auth_middleware` proves *who* a caller is (a valid token, else 401); it does
//! NOT decide *what* they may do. Every handler that reads log / OTEL data must
//! therefore gate on `search:execute` — via [`super::require_search_execute`] —
//! as its first statement. Eight OTEL handlers (NAN-2030) and the SSE
//! `search_stream` handler shipped without that gate: authenticated but
//! unauthorized, because gating was an easy-to-forget per-handler convention.
//!
//! These tests turn the convention into an enforced contract:
//!
//! 1. [`search_execute_gate_forbids_under_scoped_keys`] — the gate itself
//!    refuses zero-/wrong-permission callers and admits `search:execute`.
//! 2. [`every_handler_is_authorization_accounted_for`] — a source scan over the
//!    whole `handlers/` tree that FAILS if any `pub async fn` route handler
//!    neither performs a `search:execute` check nor is explicitly listed in
//!    [`NON_SEARCH_EXECUTE`] with the alternative authorization it relies on. A
//!    new handler cannot ship without making a *visible* authorization decision.
//!
//! The scan is deliberately static. A true end-to-end router test needs a live
//! `DualPool` (both ClickHouse and PostgreSQL) to build `SearchState`, so it
//! belongs to the integration suite, not `cargo test`. The scan catches the
//! exact regression a helper-only unit test cannot: a handler that never calls
//! the helper at all.

use super::require_search_execute;
use crate::error::SearchError;
use nanosiem_core::auth::{permissions, types::TokenClaims};

fn auth_with(perms: &[&str]) -> crate::AuthContext {
    crate::AuthContext::from_jwt(TokenClaims {
        sid: None,
        iss: "test".to_string(),
        aud: "test".to_string(),
        sub: uuid::Uuid::nil(),
        roles: Vec::new(),
        permissions: perms.iter().map(|s| s.to_string()).collect(),
        exp: i64::MAX,
        iat: 0,
        jti: uuid::Uuid::nil(),
        purpose: "access".to_string(),
    })
}

/// NAN-2028/NAN-2030: an under-scoped principal (including zero-permission) is
/// refused by the shared gate; a principal holding `search:execute` passes.
#[test]
fn search_execute_gate_forbids_under_scoped_keys() {
    // Zero permissions — the originally reported repro.
    assert!(matches!(
        require_search_execute(&auth_with(&[])),
        Err(SearchError::Forbidden(_))
    ));
    // Holds an unrelated permission but not search:execute.
    assert!(matches!(
        require_search_execute(&auth_with(&["dashboards:view"])),
        Err(SearchError::Forbidden(_))
    ));
    // A real principal holding search:execute is allowed past the gate.
    assert!(require_search_execute(&auth_with(&[permissions::SEARCH_EXECUTE])).is_ok());

    // RC3 WS3: malformed or conflicting `tenant:` role claims (`INVALID_TENANT_SENTINEL`)
    // MUST return Forbidden (403) instead of silently proceeding to return 200 with 0 results.
    for bad_roles in [
        vec!["tenant:acme".to_string(), "tenant:globex".to_string()],
        vec!["tenant:../escape".to_string()],
        vec!["tenant:".to_string()],
    ] {
        let mut auth = auth_with(&[permissions::SEARCH_EXECUTE]);
        auth.claims.roles = bad_roles.clone();
        assert!(
            matches!(require_search_execute(&auth), Err(SearchError::Forbidden(_))),
            "require_search_execute must reject {bad_roles:?} with Forbidden"
        );
    }
}

/// NAN-5612: searching the detections needs `detections:view` (what a
/// rule's stored matches need) on top of `search:execute`, whether the
/// request names `dataset=signals` or reaches it through a subsearch.
#[test]
fn signals_dataset_needs_detections_view() {
    let search_only = auth_with(&[permissions::SEARCH_EXECUTE]);
    let both = auth_with(&[permissions::SEARCH_EXECUTE, permissions::DETECTIONS_VIEW]);
    for (dataset, query) in [
        (Some("signals"), "*"),
        (Some("SIGNALS"), "rule_name=x"),
        (None, "* | join risk_entity [dataset=signals severity=high]"),
    ] {
        assert!(
            matches!(super::require_dataset_access(&search_only, dataset, query), Err(SearchError::Forbidden(_))),
            "{dataset:?} {query}"
        );
        assert!(super::require_dataset_access(&both, dataset, query).is_ok());
    }
    // Other datasets are unaffected.
    for dataset in [None, Some("logs"), Some("risk"), Some("spans")] {
        assert!(super::require_dataset_access(&search_only, dataset, "status=500").is_ok());
    }
}

/// NAN-2109: the cross-user admin surface requires BOTH capabilities.
///
/// The reported repro is step 5-7: a `settings:system`-only key is refused its
/// OWN job list (`search:execute` gate, NAN-2032) yet could read every other
/// principal's job id, user id and query preview through the admin variant.
/// `settings:system` administers the service; it does not authorize search
/// content.
#[test]
fn admin_job_surface_requires_settings_system_and_search_execute() {
    use super::search_jobs::require_search_admin;

    // Zero permissions.
    assert!(matches!(
        require_search_admin(&auth_with(&[])),
        Err(SearchError::Forbidden(_))
    ));
    // Unrelated permission only.
    assert!(matches!(
        require_search_admin(&auth_with(&["dashboards:view"])),
        Err(SearchError::Forbidden(_))
    ));
    // The reported bypass: settings:system without search:execute.
    assert!(matches!(
        require_search_admin(&auth_with(&[permissions::SETTINGS_SYSTEM])),
        Err(SearchError::Forbidden(_))
    ));
    // search:execute alone is not admin authority either.
    assert!(matches!(
        require_search_admin(&auth_with(&[permissions::SEARCH_EXECUTE])),
        Err(SearchError::Forbidden(_))
    ));
    // Both — the only admitted combination.
    assert!(
        require_search_admin(&auth_with(&[
            permissions::SETTINGS_SYSTEM,
            permissions::SEARCH_EXECUTE
        ]))
        .is_ok()
    );
}

/// NAN-2100: `DELETE /api/search/{request_id}` issues ClickHouse `KILL QUERY`,
/// so revoking `search:execute` must revoke cancellation authority too. The
/// static scan below proves the handler performs the gate; this pins the
/// decision the gate makes for an under-scoped key (the reported repro used a
/// key holding only `enrichments:custom:delete`).
#[test]
fn cancellation_requires_search_execute() {
    assert!(matches!(
        require_search_execute(&auth_with(&["enrichments:custom:delete"])),
        Err(SearchError::Forbidden(_))
    ));
    assert!(require_search_execute(&auth_with(&[permissions::SEARCH_EXECUTE])).is_ok());
}

/// NAN-2100: query ownership is keyed on the CREDENTIAL, so two api keys owned
/// by the same human are two principals and cannot cancel each other's work.
#[test]
fn credential_principal_separates_keys_from_their_owner() {
    use nanosiem_core::auth::ApiKeyInfo;

    let owner = uuid::Uuid::now_v7();
    let key = |id: uuid::Uuid| {
        crate::AuthContext::from_api_key(&ApiKeyInfo {
            id,
            name: "k".to_string(),
            permissions: vec![permissions::SEARCH_EXECUTE.to_string()],
            user_id: Some(owner),
            agent_lane: false,
        })
    };

    let key_a = key(uuid::Uuid::now_v7());
    let key_b = key(uuid::Uuid::now_v7());

    // Each key is its own principal…
    assert_eq!(key_a.credential_principal_id(), key_a.api_key_id.unwrap());
    assert_ne!(
        key_a.credential_principal_id(),
        key_b.credential_principal_id()
    );
    // …and neither collapses into the human owner, whose interactive session
    // resolves to the user id.
    assert_ne!(key_a.credential_principal_id(), owner);
    assert_ne!(key_b.credential_principal_id(), owner);

    let mut session_claims = auth_with(&[permissions::SEARCH_EXECUTE]);
    session_claims.claims.sub = owner;
    assert_eq!(session_claims.credential_principal_id(), owner);
}

/// NAN-2096: the unit tests above prove the PREDICATE
/// (`SearchJob::result_visible_under`) is correct, but a predicate nobody calls
/// protects nothing. This scans the handler source so deleting the call from
/// `get_search_job` — or dropping the scope argument from the admin list —
/// fails the suite instead of silently reopening stored-result access.
///
/// Source-level, deliberately: an end-to-end router test needs a live
/// `SearchState` (ClickHouse + Postgres) and belongs to the integration lane.
#[test]
fn stored_result_reads_are_wired_to_the_scope_predicate() {
    let src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/handlers/search_jobs.rs"
    ))
    .expect("read search_jobs.rs");

    let region = |name: &str| -> String {
        let marker = format!("pub async fn {}(", name);
        let start = src
            .find(&marker)
            .unwrap_or_else(|| panic!("handler {name} not found — did it move or get renamed?"));
        let rest = &src[start + marker.len()..];
        let end = rest.find("pub async fn ").unwrap_or(rest.len());
        rest[..end].to_string()
    };

    // The result-bearing poll route must re-decide source scope on every read.
    let poll = region("get_search_job");
    assert!(
        poll.contains("result_visible_under"),
        "get_search_job no longer applies the NAN-2096 source-scope re-check — a \
         stored result would survive revocation of the caller's source access"
    );

    // The cross-user admin list must pass the viewer's scope into `list_all`,
    // which is where the predicate lives.
    let admin = region("admin_list_search_jobs");
    assert!(
        admin.contains("list_all(super::search::effective_scope(&auth).deny_set())"),
        "admin_list_search_jobs must pass the admin's CURRENT effective scope to \
         list_all — an unscoped call re-exposes every principal's query preview"
    );

    // NAN-4915: durable jobs get the same two guarantees. The poll route's
    // durable branch and the result-page route both read through
    // `load_readable_job`, which applies the predicate; the admin list filters
    // durable rows through it too.
    assert!(
        poll.contains("load_readable_job"),
        "get_search_job's durable branch must read through load_readable_job (scope re-check)"
    );
    assert!(
        admin.contains("job.result_visible_under(viewer_scope.deny_set())"),
        "admin_list_search_jobs must filter durable ClickHouse jobs by the admin's current scope"
    );
    assert!(
        admin.contains("is_visible_under(job.id, &viewer_scope)"),
        "admin_list_search_jobs must filter durable nano/spool jobs by the admin's full viewer scope"
    );
    let bg = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/handlers/background_jobs.rs"
    ))
    .expect("read background_jobs.rs");
    let fn_region = |marker: &str| -> String {
        let start = bg
            .find(marker)
            .unwrap_or_else(|| panic!("{marker} not found in background_jobs.rs"));
        let rest = &bg[start + marker.len()..];
        let end = rest.find("\nfn ").or_else(|| rest.find("async fn ")).unwrap_or(rest.len());
        rest[..end].to_string()
    };
    assert!(
        fn_region("pub(crate) async fn load_readable_job(").contains("result_visible_under"),
        "load_readable_job no longer applies the NAN-2096 source-scope re-check"
    );
    assert!(
        fn_region("pub async fn get_search_job_results(").contains("load_readable_job"),
        "the durable result-page route must read through load_readable_job"
    );
}

/// Route handlers that do NOT gate on `search:execute`, each paired with the
/// authorization it relies on instead. This is the search router's authorization
/// ledger: adding a handler forces a choice — gate it, or list it here with a
/// reason. The scan below fails on any unlisted, ungated handler, and on any
/// stale entry here that no longer names a real handler.
///
/// IMPORTANT — an entry here asserts ONLY that the handler does not use the
/// `search:execute` gate. It is NOT a claim that the stated alternative
/// authorization is correct or sufficient; that must be verified per handler.
/// Entries tagged `AUDITED` have an OPEN finding disputing their current
/// authorization — do NOT read them as an all-clear.
const NON_SEARCH_EXECUTE: &[(&str, &str)] = &[
    // Public, unauthenticated liveness / readiness probes.
    ("health", "public health probe — no auth"),
    ("ready", "public readiness probe — no auth"),
    ("livez", "public shallow liveness probe — no auth"),
    // Raw-SQL search is a STRICTER capability (search:sql) than search:execute.
    ("search_sql", "gated on search:sql (stricter raw-SQL capability)"),
    // Identity resolution is an enrichment read, gated on enrichments:view.
    ("resolve_identity", "gated on enrichments:view"),
    // Saved-search surface: create needs search:save; mutations are owner-scoped
    // (owner_id equality); reads return only the caller's own / shared rows.
    ("create_saved_search", "gated on search:save"),
    // Saved-search surface gates on its own feature capabilities (NAN-2033),
    // additive to the repository's per-record ownership/visibility checks. These
    // are not `search:execute`, so they belong here with their real capability.
    ("update_saved_search", "gated on search:save (+ owner-only repo check)"),
    ("delete_saved_search", "gated on search:save (+ owner-only repo check)"),
    ("share_saved_search", "gated on search:share (+ owner-only repo check)"),
    ("list_saved_searches", "gated on search:view (+ per-record visibility)"),
    ("list_shared_searches", "gated on search:view (+ per-record visibility)"),
    ("list_my_saved_searches", "gated on search:view (+ per-record visibility)"),
    ("get_saved_search", "gated on search:view (+ per-record visibility)"),
    // Async-job control now gates on search:execute (NAN-2032) via the shared
    // helper, so get_search_job / cancel_search_job / list_search_jobs are
    // covered by the scan directly and are intentionally NOT listed here.
    //
    // NAN-2100 (cancel_search) and NAN-2109 (the three admin_* handlers) removed
    // the remaining exemptions: cancellation is a destructive search-plane
    // operation and the admin job/stats surface returns other principals' query
    // text, so all four now gate on search:execute — the admin trio via
    // `require_search_admin`, which ANDs it with settings:system.
];

/// A handler "gates on search:execute" if its body calls the shared helper, the
/// composite admin helper (`require_search_admin` = settings:system AND
/// search:execute, NAN-2109), OR checks the `SEARCH_EXECUTE` permission inline
/// (retro / cloud / asset-dossier still gate inline — all three forms are the
/// same positive authorization decision).
fn body_gates_on_search_execute(region: &str) -> bool {
    region.contains("require_search_execute(&auth)")
        || region.contains("require_search_admin(&auth)")
        || region.contains("SEARCH_EXECUTE")
}

/// Every `pub async fn` route handler across `handlers/` must either gate on
/// `search:execute` or be classified in [`NON_SEARCH_EXECUTE`]. Fails closed:
/// an unrecognized handler is a failure, not a silent pass.
#[test]
fn every_handler_is_authorization_accounted_for() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/handlers");
    let exempt: std::collections::HashMap<&str, &str> =
        NON_SEARCH_EXECUTE.iter().copied().collect();

    let mut discovered: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut ungated: Vec<String> = Vec::new();

    for entry in std::fs::read_dir(dir).expect("read handlers dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let file_name = path.file_name().unwrap().to_str().unwrap().to_string();
        // mod.rs holds the shared gate + re-exports; this file is the contract.
        if file_name == "mod.rs" || file_name == "authz_guard.rs" {
            continue;
        }
        let src = std::fs::read_to_string(&path).expect("read handler file");

        // Split the file into per-handler regions on the `pub async fn` marker.
        // Each region runs to the next handler (or EOF) — enough to see whether
        // that handler's body performs the gate.
        //
        // NAN-2229: the marker must open a LINE, not merely appear somewhere in
        // one. A bare `match_indices` also matched the marker inside string
        // literals — `assets.rs`'s `let marker = "pub async fn
        // get_asset_true_time_range(";` and `search.rs`'s `const MARKER: &str =
        // "pub async fn ";`, both in unrelated tests. Each minted a phantom
        // region starting mid-file: the first duplicated a real handler's name
        // with a body containing no gate (reporting a correctly-gated handler as
        // ungated), the second produced an empty name (`search.rs::`). This
        // guard therefore failed closed against itself and sat red on main,
        // which is worse than useless — a check whose normal state is red gets
        // ignored, then deleted.
        //
        // Real handlers are free functions at module scope, so their definition
        // always begins a line. Leading whitespace is tolerated; a marker
        // preceded by anything else on its line (`= "`, `// `) is not a
        // definition.
        const MARKER: &str = "pub async fn ";
        let starts: Vec<usize> = src
            .match_indices(MARKER)
            .map(|(i, _)| i)
            .filter(|&i| {
                let line_start = src[..i].rfind('\n').map_or(0, |nl| nl + 1);
                src[line_start..i].chars().all(char::is_whitespace)
            })
            .collect();
        for (idx, &start) in starts.iter().enumerate() {
            let end = starts.get(idx + 1).copied().unwrap_or(src.len());
            let region = &src[start..end];

            // Handler name: between the marker and the opening paren.
            let name: String = region[MARKER.len()..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            discovered.insert(name.clone());

            if !body_gates_on_search_execute(region) && !exempt.contains_key(name.as_str()) {
                ungated.push(format!("{file_name}::{name}"));
            }
        }
    }

    // Sanity: the scan must actually find the handler corpus. A path/marker
    // change that silently matched nothing would otherwise pass vacuously.
    assert!(
        discovered.len() >= 30,
        "handler scan found only {} handlers — did the path or `pub async fn` marker change?",
        discovered.len()
    );

    // NAN-2229: an empty name means the marker matched something that is not a
    // function definition — the exact signature of the string-literal matches
    // that used to poison this scan. Assert it directly, because the symptom
    // ("handler `search.rs::` is ungated") reads like a missing gate and sent
    // the last reader looking for an authorization bug that did not exist.
    assert!(
        !discovered.contains(""),
        "handler scan produced an empty handler name — the `pub async fn` marker \
         matched a non-definition (string literal or comment); fix the scan, do \
         not add an exemption"
    );

    assert!(
        ungated.is_empty(),
        "search handler(s) neither gate on search:execute nor are listed in \
         NON_SEARCH_EXECUTE — gate them (require_search_execute(&auth)) or classify \
         them explicitly with their real authorization: {ungated:?}",
    );

    // Keep the ledger honest: every exemption must name a handler that still
    // exists, so a stale entry can't quietly mask a newly-ungated handler that
    // happens to reuse the same name.
    let stale: Vec<&str> = NON_SEARCH_EXECUTE
        .iter()
        .map(|(n, _)| *n)
        .filter(|n| !discovered.contains(*n))
        .collect();
    assert!(
        stale.is_empty(),
        "NON_SEARCH_EXECUTE lists handler(s) that no longer exist: {stale:?}",
    );
}

/// NAN-5723: cancel authorizes on the raw request id and then KILLs its
/// derived companion ids, so both the reservation and the cancel must refuse
/// ids that could share a derived id with another principal's search
/// (`job-base-count` vs `job`). The property itself is proven in
/// `nanosiem-core` (`distinct_valid_request_ids_never_share_a_derived_query_id`);
/// this pins that the handlers call it, before ownership is recorded or a KILL
/// is issued.
#[test]
fn request_ids_are_validated_before_reservation_and_cancel() {
    use nanosiem_core::search::companion_query_id::validate_client_request_id;
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/handlers/search.rs"))
        .expect("read search.rs");
    let body = |marker: &str| -> &str {
        let start = src.find(marker).unwrap_or_else(|| panic!("{marker} not found"));
        let rest = &src[start..];
        &rest[..rest[1..].find("\npub ").map_or(rest.len(), |e| e + 1)]
    };
    let reserve = body("pub(crate) async fn reserve_query_owner(");
    let v = reserve.find("validate_client_request_id").expect("reserve_query_owner validates");
    assert!(v < reserve.find("state.reserve_query_owner").unwrap(), "validate before reserving");

    let cancel = body("pub async fn cancel_search(");
    let v = cancel.find("validate_client_request_id").expect("cancel_search validates");
    assert!(v < cancel.find(".cancel_query(").unwrap(), "validate before KILL");

    // The crafted ids from the review are refused at ingress.
    for id in ["job-base-count", "job-count", "job-chunk-0", "job-base"] {
        assert!(validate_client_request_id(id).is_err(), "{id}");
    }
    assert!(validate_client_request_id(&uuid::Uuid::now_v7().to_string()).is_ok());

    // An abandoned stream KILLs its queries, not just its Rust futures.
    let streaming = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/handlers/streaming.rs"))
        .expect("read streaming.rs");
    let drop_impl = &streaming[streaming.find("impl Drop for StreamSearchTask").expect("drop impl")..];
    assert!(drop_impl.contains(".cancel_query(&request_id)"), "stream drop must KILL the request's queries");
}
