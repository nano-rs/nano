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
