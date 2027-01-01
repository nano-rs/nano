// SPDX-License-Identifier: AGPL-3.0-or-later

//! Demo mode guard middleware
//!
//! Blocks admin/settings endpoints for demo users. Must be layered after
//! auth_middleware so AuthContext is available in request extensions.
//! Only active when DEPLOYMENT_MODE=demo.

use axum::{
    extract::{Request, State},
    http::{Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};

use super::auth::AuthContext;
use crate::config::DeploymentMode;
use crate::error::{ErrorDetail, ErrorResponse};

/// Path prefixes that are completely blocked for demo users (any HTTP method).
const BLOCKED_PREFIXES: &[&str] = &[
    "/api/admin",
    "/api/settings",
    "/api/users",
    "/api/groups",
    "/api/roles",
    "/api/api-keys",
    "/api/sessions",
    "/api/credentials",
    "/api/ip-allowlist",
    "/api/gdpr",
    "/api/system",
    "/api/auth/oidc/admin",
    // nano/spool PKI, ingest tokens, and air-gap bundle control plane
    "/api/vector-native",
    "/api/ingest-tokens",
    "/api/airgap",
    // Unified Customer Git / GitHub SIEM Integration (NAN-6442)
    "/api/git",
];

/// Specific paths blocked for demo users (write methods only).
const BLOCKED_WRITE_PATHS: &[&str] = &[
    "/api/parsers",               // Can view (incl. nano/etch /api/parsers/forge), not create/edit
    "/api/feeds",                 // Defense-in-depth legacy alias
    "/api/connector-feeds",       // Mounted connector pull feeds: can view, not create/edit/reset
    "/api/log-sources",           // Can view (incl. add-feed-sessions), not manage
    "/api/source-configs",        // Defense-in-depth legacy alias
    "/api/source-configurations", // Mounted source configurations: can view, not manage/deploy
    "/api/pipelines",             // Can view pipelines, not create/edit/delete
    "/api/enrichment",            // Mounted enrichment sources, platform-feeds & agent lookup
    "/api/enrichments",           // Defense-in-depth legacy alias
    "/api/content/channels",      // Mounted content channel sync/import/opt-out
    "/api/custom-enrichments",    // Can view, not author/deploy/run
    "/api/lookup-tables",         // Mounted lookup tables (POST /api/lookup-tables/query exempt below)
    "/api/lookups",               // Defense-in-depth legacy alias
    "/api/onboarding",            // Mounted onboarding wizard mutations
    "/api/add-feed",              // Defense-in-depth legacy alias
    "/api/upload",                // No file uploads
    "/api/scheduler",             // No job management
    "/api/identity",              // No identity provider management
    "/api/marketplace",           // No marketplace installs
    // NAN-5676: deployment-wide settings that live outside /api/settings.
    // GETs stay open (the rule editor reads the AI tuning mode to explain a
    // disabled Tune action).
    "/api/melod/settings",    // AI tuning mode
    "/api/tuning/exceptions", // Rule exception lease renewals / removals (NAN-6447)
    "/api/tuning/settings",   // Per-rule auto-tuning / auto-apply flags
    "/api/folder-settings",   // Shared rule-folder icons
];

/// Read-only `POST` query endpoints inside `BLOCKED_WRITE_PATHS` that demo users
/// are allowed to invoke (exact path match, `POST` only).
///
/// `POST /api/lookup-tables/query` executes pure single/batch reads guarded by
/// `lookup:view` (which `DEMO_PERMISSIONS` grants).
const ALLOWED_READ_POST_PATHS: &[&str] = &["/api/lookup-tables/query"];

/// Paths that demo users CAN write to (exceptions within blocked prefixes).
const ALLOWED_SELF_PATHS: &[&str] = &[
    "/api/users/me/preferences",
    "/api/auth/password",
    "/api/auth/logout",
    "/api/auth/refresh",
    "/api/auth/me",
    "/api/auth/validate",
];

/// Settings reads that demo users are allowed to access.
///
/// Demo users have `settings:ai` so the search UI can detect whether meloD is
/// configured and enable natural-language query building. Keep this list tight:
/// read-only probes only, not general settings access.
///
/// `/api/system/deployment` (NAN-5724) is two booleans (air-gap, managed);
/// the repository and Marketplace pages demo visitors may open read them.
const ALLOWED_SAFE_PATHS: &[&str] = &["/api/settings/ai-availability", "/api/system/deployment"];

/// Middleware that blocks admin endpoints for demo users.
///
/// Must be layered **after** auth_middleware (inner to it) so that
/// `AuthContext` is available in request extensions.
pub async fn demo_guard(
    State(mode): State<DeploymentMode>,
    request: Request,
    next: Next,
) -> Result<Response, Response> {
    // Only apply in demo mode
    if !mode.is_demo() {
        return Ok(next.run(request).await);
    }

    // Check if request has an auth context with demo role
    let is_demo_user = request
        .extensions()
        .get::<AuthContext>()
        .map(|auth| auth.claims.roles.contains(&"demo_analyst".to_string()))
        .unwrap_or(false);

    if !is_demo_user {
        return Ok(next.run(request).await);
    }

    let path = request.uri().path().to_string();
    let method = request.method().clone();

    // Always allow self-service paths
    for allowed in ALLOWED_SELF_PATHS {
        if path == *allowed || path.starts_with(allowed) {
            return Ok(next.run(request).await);
        }
    }

    // Allow specific read-only endpoints needed for the demo analyst workflow.
    if is_allowed_safe_path(&path, &method) {
        return Ok(next.run(request).await);
    }

    // Block completely restricted prefixes
    for prefix in BLOCKED_PREFIXES {
        if path.starts_with(prefix) {
            return Err(demo_forbidden(&path));
        }
    }

    // Block writes to partially restricted paths (GET is allowed; exact read-only POST queries exempt)
    if !is_safe_method(&method) && !is_allowed_read_post_path(&path, &method) {
        for prefix in BLOCKED_WRITE_PATHS {
            if path.starts_with(prefix) {
                return Err(demo_forbidden(&path));
            }
        }
    }

    Ok(next.run(request).await)
}

fn is_safe_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

fn is_allowed_safe_path(path: &str, method: &Method) -> bool {
    is_safe_method(method)
        && ALLOWED_SAFE_PATHS
            .iter()
            .any(|allowed| path == *allowed)
}

fn is_allowed_read_post_path(path: &str, method: &Method) -> bool {
    *method == Method::POST
        && ALLOWED_READ_POST_PATHS
            .iter()
            .any(|allowed| path == *allowed)
}

fn demo_forbidden(path: &str) -> Response {
    let body = ErrorResponse {
        error: ErrorDetail {
            code: "DEMO_RESTRICTED".to_string(),
            message: "This action is not available in demo mode. Sign up for full access."
                .to_string(),
            details: Some(serde_json::json!({
                "path": path,
                "demo": true,
            })),
        },
    };
    (StatusCode::FORBIDDEN, Json(body)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::Request,
        middleware::from_fn_with_state,
        routing::{delete, get, post, put},
        Router,
    };
    use tower::ServiceExt;

    use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
    use nanosiem_core::auth::TokenClaims;
    use uuid::Uuid;

    fn demo_auth_context() -> AuthContext {
        AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: Uuid::now_v7(),
            roles: vec!["demo_analyst".to_string()],
            permissions: vec![],
            exp: chrono::Utc::now().timestamp() + 3600,
            iat: chrono::Utc::now().timestamp(),
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        })
    }

    fn app() -> Router {
        Router::new()
            .route("/api/settings/ai-availability", get(|| async { "ok" }))
            .route("/api/settings/search", get(|| async { "ok" }))
            .route("/api/system/deployment", get(|| async { "ok" }).post(|| async { "ok" }))
            .route("/api/system/config", get(|| async { "ok" }))
            .route("/api/system/updates/status", get(|| async { "ok" }))
            .route("/api/system/updates/preflight", post(|| async { "ok" }))
            .route("/api/system/updates/start", post(|| async { "ok" }))
            .route("/api/system/updates/runs", get(|| async { "ok" }))
            .route("/api/system/updates/runs/{id}", get(|| async { "ok" }))
            .route("/api/system/updates/runs/{id}/rollback", post(|| async { "ok" }))
            .route("/api/system/updates/runs/{id}/resume", post(|| async { "ok" }))
            .route("/api/admin/storage-migration/status", get(|| async { "ok" }))
            .route("/api/admin/storage-migration/start", post(|| async { "ok" }))
            .route("/api/admin/storage-migration/dismiss", post(|| async { "ok" }))
            .route("/api/admin/users/{id}/mfa", delete(|| async { "ok" }))
            .route(
                "/api/melod/settings/ai-tuning",
                get(|| async { "ok" }).put(|| async { "ok" }),
            )
            .route("/api/tuning/settings/{rule_id}", get(|| async { "ok" }).put(|| async { "ok" }))
            .route("/api/tuning/exceptions", get(|| async { "ok" }))
            .route("/api/tuning/exceptions/{id}/renew", post(|| async { "ok" }))
            .route("/api/tuning/exceptions/{id}/keep-permanent", post(|| async { "ok" }))
            .route("/api/tuning/exceptions/{id}/remove", post(|| async { "ok" }))
            .route("/api/folder-settings/{name}", put(|| async { "ok" }))
            .route("/api/folder-settings", get(|| async { "ok" }))
            .route("/api/vector-native/status", get(|| async { "ok" }))
            .route("/api/vector-native/certs", get(|| async { "ok" }).post(|| async { "ok" }))
            .route("/api/ingest-tokens", get(|| async { "ok" }).post(|| async { "ok" }))
            .route("/api/airgap/parsers/import", post(|| async { "ok" }))
            .route(
                "/api/git/integrations",
                get(|| async { "ok" }).post(|| async { "ok" }),
            )
            .route("/api/parsers/forge/status", get(|| async { "ok" }))
            .route("/api/parsers/forge/promote", post(|| async { "ok" }))
            .route("/api/pipelines", get(|| async { "ok" }).post(|| async { "ok" }))
            .route("/api/custom-enrichments", get(|| async { "ok" }).post(|| async { "ok" }))
            .route("/api/lookup-tables", get(|| async { "ok" }).post(|| async { "ok" }))
            .route(
                "/api/lookup-tables/{name}",
                get(|| async { "ok" }).delete(|| async { "ok" }),
            )
            .route(
                "/api/lookup-tables/{name}/rows",
                get(|| async { "ok" }).post(|| async { "ok" }),
            )
            .route(
                "/api/lookup-tables/query",
                post(|| async { "ok" }).delete(|| async { "ok" }),
            )
            .route("/api/lookup-tables/query/extra", post(|| async { "ok" }))
            .route("/api/lookups", get(|| async { "ok" }).post(|| async { "ok" }))
            .route("/api/enrichment/sources", get(|| async { "ok" }))
            .route("/api/enrichment/sources/{id}/enable", post(|| async { "ok" }))
            .route("/api/enrichment/platform-feeds/import", post(|| async { "ok" }))
            .route("/api/enrichment/agent/lookup", post(|| async { "ok" }))
            .route("/api/content/channels", get(|| async { "ok" }))
            .route("/api/content/channels/import", post(|| async { "ok" }))
            .route("/api/source-configurations", get(|| async { "ok" }).post(|| async { "ok" }))
            .route("/api/connector-feeds", get(|| async { "ok" }).post(|| async { "ok" }))
            .route("/api/log-sources/add-feed-sessions", post(|| async { "ok" }))
            .route("/api/onboarding/progress", get(|| async { "ok" }).put(|| async { "ok" }))
            .route("/api/onboarding/complete-step", post(|| async { "ok" }))
            .route("/api/onboarding/session", post(|| async { "ok" }))
            .route("/api/add-feed/sessions", post(|| async { "ok" }))
            .layer(from_fn_with_state(DeploymentMode::Demo, demo_guard))
    }

    async fn demo_status(method: Method, uri: &str) -> StatusCode {
        app()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .method(method)
                    .extension(demo_auth_context())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    /// NAN-5676: deployment-wide settings outside `/api/settings` are
    /// read-only for demo visitors; the reads the UI needs stay open.
    #[tokio::test]
    async fn demo_user_cannot_write_settings_outside_the_settings_prefix() {
        for (method, uri) in [
            (Method::PUT, "/api/melod/settings/ai-tuning"),
            (Method::PUT, "/api/tuning/settings/rule-1"),
            (Method::POST, "/api/tuning/exceptions/lease-1/renew"),
            (Method::POST, "/api/tuning/exceptions/lease-1/keep-permanent"),
            (Method::POST, "/api/tuning/exceptions/lease-1/remove"),
            (Method::PUT, "/api/folder-settings/Windows"),
        ] {
            assert_eq!(demo_status(method.clone(), uri).await, StatusCode::FORBIDDEN, "{method} {uri}");
        }
        for uri in [
            "/api/melod/settings/ai-tuning",
            "/api/tuning/settings/rule-1",
            "/api/tuning/exceptions",
            "/api/folder-settings",
        ] {
            assert_eq!(demo_status(Method::GET, uri).await, StatusCode::OK, "GET {uri}");
        }
    }

    /// NAN-5724: the deployment flags are readable by demo visitors (the
    /// repository and Marketplace pages they may open read it); the rest of
    /// `/api/system` and any write stay refused.
    #[tokio::test]
    async fn demo_user_can_read_only_the_deployment_flags_under_system() {
        assert_eq!(demo_status(Method::GET, "/api/system/deployment").await, StatusCode::OK);
        assert_eq!(demo_status(Method::POST, "/api/system/deployment").await, StatusCode::FORBIDDEN);
        assert_eq!(demo_status(Method::GET, "/api/system/config").await, StatusCode::FORBIDDEN);
        for (method, uri) in [
            (Method::GET, "/api/system/updates/status"),
            (Method::POST, "/api/system/updates/preflight"),
            (Method::POST, "/api/system/updates/start"),
            (Method::GET, "/api/system/updates/runs"),
            (Method::GET, "/api/system/updates/runs/upg_1"),
            (Method::POST, "/api/system/updates/runs/upg_1/rollback"),
            (Method::POST, "/api/system/updates/runs/upg_1/resume"),
        ] {
            assert_eq!(
                demo_status(method.clone(), uri).await,
                StatusCode::FORBIDDEN,
                "{method} {uri} must be blocked in demo mode"
            );
        }
        assert!(!is_allowed_safe_path("/api/system/deployment/x", &Method::GET));
    }

    #[test]
    fn allows_demo_read_for_ai_availability_probe() {
        assert!(is_allowed_safe_path(
            "/api/settings/ai-availability",
            &Method::GET
        ));
    }

    #[test]
    fn blocks_demo_writes_for_ai_provider_settings() {
        assert!(!is_allowed_safe_path(
            "/api/settings/ai-providers",
            &Method::POST
        ));
        assert!(!is_allowed_safe_path(
            "/api/settings/ai-providers",
            &Method::GET
        ));
        assert!(!is_allowed_safe_path("/api/settings/ai-providers/openai", &Method::GET));
    }

    #[test]
    fn keeps_other_settings_paths_blocked() {
        assert!(!is_allowed_safe_path("/api/settings/search", &Method::GET));
        assert!(!is_allowed_safe_path(
            "/api/settings/organizational-context",
            &Method::GET
        ));
    }

    #[tokio::test]
    async fn demo_user_can_read_ai_availability_probe() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/api/settings/ai-availability")
                    .method(Method::GET)
                    .extension(demo_auth_context())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn demo_user_cannot_read_other_settings_paths() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/api/settings/search")
                    .method(Method::GET)
                    .extension(demo_auth_context())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn demo_user_is_gated_on_nano_spool_control_plane_and_write_paths() {
        for (method, uri) in [
            // Completely blocked prefixes (admin, vector-native, ingest-tokens, airgap)
            (Method::GET, "/api/admin/storage-migration/status"),
            (Method::POST, "/api/admin/storage-migration/start"),
            (Method::POST, "/api/admin/storage-migration/dismiss"),
            (Method::DELETE, "/api/admin/users/123/mfa"),
            (Method::GET, "/api/vector-native/status"),
            (Method::GET, "/api/vector-native/certs"),
            (Method::POST, "/api/vector-native/certs"),
            (Method::GET, "/api/ingest-tokens"),
            (Method::POST, "/api/ingest-tokens"),
            (Method::POST, "/api/airgap/parsers/import"),
            (Method::GET, "/api/git/integrations"),
            (Method::POST, "/api/git/integrations"),
            // Write-blocked mounted routes (lookup-tables, enrichment, content/channels,
            // source-configurations, connector-feeds, log-sources, onboarding, parsers, etc.)
            (Method::POST, "/api/lookup-tables"),
            (Method::DELETE, "/api/lookup-tables/123"),
            (Method::POST, "/api/lookup-tables/my_table/rows"),
            (Method::DELETE, "/api/lookup-tables/query"),
            (Method::POST, "/api/lookup-tables/query/extra"),
            (Method::POST, "/api/enrichment/platform-feeds/import"),
            (Method::POST, "/api/enrichment/sources/123/enable"),
            (Method::POST, "/api/enrichment/agent/lookup"),
            (Method::POST, "/api/content/channels/import"),
            (Method::POST, "/api/source-configurations"),
            (Method::POST, "/api/connector-feeds"),
            (Method::POST, "/api/log-sources/add-feed-sessions"),
            (Method::PUT, "/api/onboarding/progress"),
            (Method::POST, "/api/onboarding/complete-step"),
            (Method::POST, "/api/onboarding/session"),
            (Method::POST, "/api/parsers/forge/promote"),
            (Method::POST, "/api/pipelines"),
            (Method::POST, "/api/custom-enrichments"),
            // Defense-in-depth legacy aliases
            (Method::POST, "/api/lookups"),
            (Method::POST, "/api/add-feed/sessions"),
        ] {
            assert_eq!(
                demo_status(method.clone(), uri).await,
                StatusCode::FORBIDDEN,
                "{method} {uri} must be blocked in demo mode"
            );
        }
        for uri in [
            "/api/lookup-tables",
            "/api/lookup-tables/123",
            "/api/enrichment/sources",
            "/api/content/channels",
            "/api/source-configurations",
            "/api/connector-feeds",
            "/api/onboarding/progress",
            "/api/parsers/forge/status",
            "/api/pipelines",
            "/api/custom-enrichments",
            "/api/lookups",
        ] {
            assert_eq!(
                demo_status(Method::GET, uri).await,
                StatusCode::OK,
                "GET {uri} should stay readable in demo mode"
            );
        }
        // Read-only lookup query POST (guarded by `lookup:view`) stays open.
        assert_eq!(
            demo_status(Method::POST, "/api/lookup-tables/query").await,
            StatusCode::OK,
            "POST /api/lookup-tables/query is a read-only query endpoint and should stay allowed"
        );
    }
}
