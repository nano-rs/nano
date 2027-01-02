// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-4915 contract tests for the background-job HTTP surface that need no
//! database: the opt-in header, the 409 for unready pages, and the S5 "never a
//! silent empty 200" shape of a job answer.

use axum::extract::FromRequestParts;
use axum::http::{Request, StatusCode};

use super::*;
use crate::handlers::SearchResultResponse;

async fn accept_async(header: Option<&str>) -> bool {
    let mut builder = Request::builder().uri("/api/search");
    if let Some(value) = header {
        builder = builder.header(HEADER_ACCEPT_ASYNC, value);
    }
    let (mut parts, _) = builder.body(()).unwrap().into_parts();
    AcceptAsync::from_request_parts(&mut parts, &()).await.unwrap().0
}

#[tokio::test]
async fn job_answers_are_strictly_opt_in() {
    assert!(!accept_async(None).await, "no header → never a job answer");
    assert!(accept_async(Some("1")).await);
    assert!(accept_async(Some("true")).await);
    assert!(accept_async(Some(" TRUE ")).await);
    assert!(!accept_async(Some("0")).await, "explicit opt-out");
    assert!(!accept_async(Some("yes")).await, "only 1/true opt in");
}

#[test]
fn unready_job_pages_are_a_409_not_an_empty_page() {
    let err = SearchError::JobNotReady("Search job is still running".into());
    assert_eq!(err.status_code(), StatusCode::CONFLICT);
    assert_eq!(err.code(), "JOB_NOT_READY");
}

#[test]
fn a_job_answer_never_serializes_a_results_key() {
    // S5: a client reading `.results` off a job answer must get "absent", not
    // `[]` — an empty array is indistinguishable from "searched, no matches".
    let answer = SearchResultResponse::Async(AsyncSearchResponse {
        job_id: "sjob_01hzzzzzzzzzzzzzzzzzzzzzzz".into(),
        status: "queued".into(),
        attached: Some(false),
        origin: Some(JobOrigin::Escalated),
    });
    let json = serde_json::to_value(&answer).unwrap();
    assert!(json.get("results").is_none(), "job answer leaked a results key: {json}");
    assert!(json.get("total_count").is_none());
    assert_eq!(json["job_id"], "sjob_01hzzzzzzzzzzzzzzzzzzzzzzz");
    assert_eq!(json["origin"], "escalated");
    assert_eq!(json["attached"], false);
}

/// NAN-5277: a `| ai` search is never handed off to a background job (the
/// re-run repeated the model call and held a background worker for minutes).
#[test]
fn ai_searches_are_not_handoff_eligible() {
    assert!(!handoff_eligible(r#"class_uid=1007 | head 20 | ai prompt="Classify""#));
    assert!(!handoff_eligible(
        r#"* | ai prompt="Classify" | where ai_verdict="MALICIOUS""#
    ));
    assert!(handoff_eligible("* | stats count by class_uid"));
    assert!(handoff_eligible("class_uid=3002 | timechart span=1h count by user.name"));
    // An unparseable query keeps the existing behaviour.
    assert!(handoff_eligible("| | |"));
}

/// NAN-6099: `load_readable_job` and `load_owned_job` enforce symmetric tenant matching:
/// - tenant-less callers (even `settings:system` admins) cannot read or cancel tenant-scoped jobs;
/// - tenant-scoped callers cannot read or cancel untenant-scoped jobs.
#[tokio::test]
async fn nan_6099_symmetric_tenant_gate_on_readable_and_owned_jobs() {
    use chrono::Utc;
    use nanosiem_core::{
        DualPool, TimeRangeInput,
        auth::types::TokenClaims,
    };
    use std::sync::Arc;
    use crate::{AuthContext, AuthState, SearchState, nano_ocsf::NanoOcsfBackend};

    let dir = std::env::temp_dir().join(format!(
        "nan_6099_bg_sym_tenant_{}",
        uuid::Uuid::now_v7()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
    let pool = DualPool::new_lazy_standalone("postgres://unused@127.0.0.1:1/nanosiem").unwrap();
    let state = SearchState::new_standalone(pool, AuthState::disabled(), Arc::clone(&backend)).await;

    let now = Utc::now();
    let req = SearchRequest {
        query: "*".to_string(),
        time_range: TimeRangeInput::new(
            now - chrono::Duration::minutes(15),
            now + chrono::Duration::minutes(1),
        ),
        limit: Some(10),
        offset: Some(0),
        include_sql: None,
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: true,
        priority: None,
        dataset: None,
        deep_scan: None,
    };

    let mk_auth = |sub: uuid::Uuid, tenant: Option<&str>, is_admin: bool| -> AuthContext {
        let mut perms = vec![permissions::SEARCH_EXECUTE.to_string()];
        if is_admin {
            perms.push(permissions::SETTINGS_SYSTEM.to_string());
        }
        let roles = tenant.map(|t| vec![format!("tenant:{t}")]).unwrap_or_default();
        AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: "nanosiem".to_string(),
            aud: "nanosiem-search".to_string(),
            sub,
            roles,
            permissions: perms,
            exp: i64::MAX,
            iat: 0,
            jti: uuid::Uuid::now_v7(),
            purpose: "access".to_string(),
        })
    };

    let user_a = uuid::Uuid::now_v7();
    let user_global = uuid::Uuid::now_v7();
    let auth_a = mk_auth(user_a, Some("tenant_a"), false);
    let auth_a_admin = mk_auth(uuid::Uuid::now_v7(), Some("tenant_a"), true);
    let auth_b_admin = mk_auth(uuid::Uuid::now_v7(), Some("tenant_b"), true);
    let auth_global_owner = mk_auth(user_global, None, false);
    let auth_global_admin = mk_auth(uuid::Uuid::now_v7(), None, true);
    let scope_a = crate::handlers::search::effective_scope(&auth_a);
    let scope_global = crate::handlers::search::effective_scope(&auth_global_owner);

    let job_a = submit_job(&state, &auth_a, &req, &scope_a, JobOrigin::Submitted)
        .await
        .unwrap()
        .job
        .public_id();
    let job_global = submit_job(
        &state,
        &auth_global_owner,
        &req,
        &scope_global,
        JobOrigin::Submitted,
    )
    .await
    .unwrap()
    .job
    .public_id();

    // 1. Tenant-less admin (`None`) MUST get 404 for `tenant_a`'s job on BOTH readable & owned!
    assert!(matches!(
        load_readable_job(&state, &auth_global_admin, &job_a).await,
        Err(SearchError::NotFound(_))
    ));
    assert!(matches!(
        load_owned_job(&state, &auth_global_admin, &job_a).await,
        Err(SearchError::NotFound(_))
    ));

    // 2. `tenant_a` admin MUST get 404 for global (`None`) job on BOTH readable & owned!
    assert!(matches!(
        load_readable_job(&state, &auth_a_admin, &job_global).await,
        Err(SearchError::NotFound(_))
    ));
    assert!(matches!(
        load_owned_job(&state, &auth_a_admin, &job_global).await,
        Err(SearchError::NotFound(_))
    ));

    // 3. Cross-tenant admin (`tenant_b`) gets 404 for `tenant_a`'s job.
    assert!(matches!(
        load_readable_job(&state, &auth_b_admin, &job_a).await,
        Err(SearchError::NotFound(_))
    ));
    assert!(matches!(
        load_owned_job(&state, &auth_b_admin, &job_a).await,
        Err(SearchError::NotFound(_))
    ));

    // 4. Matching tenant owner & same-tenant admin succeed!
    assert!(load_readable_job(&state, &auth_a, &job_a).await.is_ok());
    assert!(load_owned_job(&state, &auth_a, &job_a).await.is_ok());
    assert!(load_readable_job(&state, &auth_a_admin, &job_a).await.is_ok());
    assert!(load_owned_job(&state, &auth_a_admin, &job_a).await.is_ok());
    assert!(load_readable_job(&state, &auth_global_owner, &job_global).await.is_ok());
    assert!(load_owned_job(&state, &auth_global_admin, &job_global).await.is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

/// NAN-6510: security & DoS boundary tests for opt-in `deep_scan: true`.
/// - Synchronous `POST /api/search` (`async_mode: false`) MUST reject `deep_scan: true` with 400.
/// - SSE `POST /api/search/stream` MUST reject `deep_scan: true` with 400.
/// - Agent API keys MUST NOT be allowed to submit `deep_scan: true` (even with `async_mode: true`).
/// - Cache keys and durable background job dedup hashes MUST distinguish `deep_scan: true` from
///   normal interactive/background jobs while keeping `None` == `Some(false)`.
#[test]
fn nan_6510_deep_scan_sync_sse_and_agent_guards() {
    // Run on an 8 MiB stack thread because debug-build `search` / `search_stream`
    // handler futures exceed Rust's default 2 MiB test-thread stack before boxing.
    std::thread::Builder::new()
        .name("nan_6510_guards".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(nan_6510_deep_scan_sync_sse_and_agent_guards_impl());
        })
        .unwrap()
        .join()
        .unwrap();
}

async fn nan_6510_deep_scan_sync_sse_and_agent_guards_impl() {
    use axum::extract::{Extension, State};
    use axum::http::HeaderMap;
    use chrono::Utc;
    use nanosiem_core::{DualPool, TimeRangeInput, auth::types::TokenClaims};
    use std::sync::Arc;
    use crate::{
        AuthContext, AuthState, SearchState,
        cache::{CacheBypass, SearchResultCache},
        handlers::search::SearchBody,
        nano_ocsf::NanoOcsfBackend,
    };

    let dir = std::env::temp_dir().join(format!(
        "nan_6510_deep_scan_guards_{}",
        uuid::Uuid::now_v7()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
    let pool = DualPool::new_lazy_standalone("postgres://unused@127.0.0.1:1/nanosiem").unwrap();
    let state = SearchState::new_standalone(pool, AuthState::disabled(), Arc::clone(&backend)).await;

    let now = Utc::now();
    let base_req = SearchRequest {
        query: r#"device.hostname="web-01" | asset"#.to_string(),
        time_range: TimeRangeInput::new(
            now - chrono::Duration::hours(24),
            now,
        ),
        limit: Some(100),
        offset: Some(0),
        include_sql: None,
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority: None,
        dataset: None,
        deep_scan: Some(true),
    };

    let analyst = AuthContext::from_jwt(TokenClaims {
        sid: None,
        iss: "nanosiem".to_string(),
        aud: "nanosiem-search".to_string(),
        sub: uuid::Uuid::now_v7(),
        roles: vec![],
        permissions: vec![permissions::SEARCH_EXECUTE.to_string()],
        exp: i64::MAX,
        iat: 0,
        jti: uuid::Uuid::now_v7(),
        purpose: "access".to_string(),
    });

    // 1. Sync POST /api/search rejects `deep_scan: true` with 400 BadRequest.
    let sync_err = Box::pin(crate::handlers::search::search(
        State(state.clone()),
        Extension(analyst.clone()),
        CacheBypass(false),
        AcceptAsync(false),
        HeaderMap::new(),
        SearchBody { request: base_req.clone(), explicit_use_cache: None },
    ))
    .await
    .expect_err("sync search must reject deep_scan=true");
    assert_eq!(sync_err.status_code(), StatusCode::BAD_REQUEST);

    // 2. SSE POST /api/search/stream rejects `deep_scan: true` with 400 BadRequest.
    let sse_err = match Box::pin(crate::handlers::streaming::search_stream(
        State(state.clone()),
        Extension(analyst.clone()),
        CacheBypass(false),
        AcceptAsync(false),
        HeaderMap::new(),
        SearchBody { request: base_req.clone(), explicit_use_cache: None },
    ))
    .await
    {
        Ok(_) => panic!("SSE search_stream must reject deep_scan=true"),
        Err(err) => err,
    };
    assert_eq!(sse_err.status_code(), StatusCode::BAD_REQUEST);

    // 3. Agent credentials cannot run `deep_scan: true` even with `async_mode: true`.
    let mut agent_auth = analyst.clone();
    agent_auth.agent_credential = true;
    let mut async_deep_req = base_req.clone();
    async_deep_req.async_mode = true;
    let agent_err = Box::pin(crate::handlers::search::search(
        State(state.clone()),
        Extension(agent_auth),
        CacheBypass(false),
        AcceptAsync(true),
        HeaderMap::new(),
        SearchBody { request: async_deep_req.clone(), explicit_use_cache: None },
    ))
    .await
    .expect_err("agent credentials must not execute deep_scan=true");
    assert_eq!(agent_err.status_code(), StatusCode::FORBIDDEN);

    // 4. Cache identity key separates `deep_scan: true` from `None`/`Some(false)`.
    let scope = crate::handlers::search::effective_scope(&analyst);
    let mut normal_req = async_deep_req.clone();
    normal_req.deep_scan = None;
    let mut false_req = async_deep_req.clone();
    false_req.deep_scan = Some(false);
    let k_none = SearchResultCache::search_identity_key("search", &normal_req, &scope, &[]);
    let k_false = SearchResultCache::search_identity_key("search", &false_req, &scope, &[]);
    let k_deep = SearchResultCache::search_identity_key("search", &async_deep_req, &scope, &[]);
    assert_eq!(k_none, k_false);
    assert_ne!(k_none, k_deep);

    // 5. Async durable background job accepts `deep_scan: true` and keeps distinct identity from
    //    an identical non-deep background job (never attaches a deep scan to a capped job!).
    let job_normal = submit_job(&state, &analyst, &normal_req, &scope, JobOrigin::Submitted)
        .await
        .expect("normal async job submits")
        .job
        .public_id();
    let job_deep = submit_job(&state, &analyst, &async_deep_req, &scope, JobOrigin::Submitted)
        .await
        .expect("deep_scan async job submits")
        .job
        .public_id();
    assert_ne!(
        job_normal, job_deep,
        "deep_scan=true job must never attach to a non-deep_scan background job"
    );

    // 6. POST /api/search/jobs explicitly rejects `| ai` + `deep_scan: true` with 400.
    let mut ai_deep_req = async_deep_req.clone();
    ai_deep_req.query = r#"* | ai prompt="Classify""#.to_string();
    let ai_err = Box::pin(submit_search_job(
        State(state.clone()),
        Extension(analyst.clone()),
        HeaderMap::new(),
        SearchBody {
            request: ai_deep_req,
            explicit_use_cache: None,
        },
    ))
    .await
    .expect_err("POST /api/search/jobs must reject | ai + deep_scan=true");
    assert_eq!(ai_err.status_code(), StatusCode::BAD_REQUEST);
    assert!(
        ai_err.to_string().contains("deep_scan"),
        "expected deep_scan rejection message, got: {ai_err}"
    );

    // 7. ClickHouse cloud-signal revocation helper fails closed when `_cloud_overview`
    //    is present without `_cloud_signals_included: false`.
    assert!(rows_contain_cloud_signals(&[serde_json::json!({
        "_cloud_overview": {},
        "_cloud_signals_included": true
    })]));
    assert!(rows_contain_cloud_signals(&[serde_json::json!({
        "_cloud_overview": {}
    })]));
    assert!(!rows_contain_cloud_signals(&[serde_json::json!({
        "_cloud_overview": {},
        "_cloud_signals_included": false
    })]));
    assert!(!rows_contain_cloud_signals(&[serde_json::json!({
        "_display_type": "asset"
    })]));

    let _ = std::fs::remove_dir_all(&dir);
}
