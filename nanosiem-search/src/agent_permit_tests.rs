// SPDX-License-Identifier: AGPL-3.0-or-later

//! An agent credential gets a slot back when its work has really ended, not when the client has
//! gone away or the time is up. Otherwise reconnecting would pile up work.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::middleware::{self, Next};
use nanosiem_core::auth::{permissions, types::TokenClaims};
use nanosiem_core::DualPool;
use serde_json::json;
use tower::ServiceExt;

use crate::middleware::AuthContext;
use crate::nano_ocsf::agentlane::{AgentLaneCancelToken, AgentLaneExecutor, AgentLaneQuota};
use crate::nano_ocsf::NanoOcsfBackend;
use crate::{build_service_routes, AuthState, SearchServiceRole, SearchState};

/// Holds the blocking work of one backend until the test lets it end.
#[derive(Default)]
struct Hold {
    started: AtomicBool,
    told_to_stop: AtomicBool,
    may_end: AtomicBool,
}

static HOLDS: LazyLock<Mutex<HashMap<usize, Arc<Hold>>>> = LazyLock::new(Default::default);

/// All views of one backend share its lane controller.
fn key(backend: &NanoOcsfBackend) -> usize {
    Arc::as_ptr(backend.lane_controller()) as usize
}

/// Called at the start of blocking search work.
pub(crate) fn hold_worker(backend: &NanoOcsfBackend, cancel: &AgentLaneCancelToken) {
    let hold = HOLDS.lock().unwrap().get(&key(backend)).cloned();
    let Some(hold) = hold else { return };
    hold.started.store(true, Ordering::SeqCst);
    while !hold.may_end.load(Ordering::SeqCst) {
        if cancel.is_cancelled() {
            hold.told_to_stop.store(true, Ordering::SeqCst);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..1_000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never happened: {what}");
}

#[tokio::test(flavor = "multi_thread")]
async fn slots_are_held_until_the_work_has_ended() {
    let now = chrono::Utc::now();
    let (start, end) = (now - chrono::Duration::hours(1), now);
    for (path, uses_lane_slot) in [("/api/search/retro", true), ("/api/search/field-stats", false)] {
        for client_leaves in [true, false] {
            let case = format!("{path}, client leaves: {client_leaves}");
            let dir = std::env::temp_dir().join(format!("agent_permit_{}", uuid::Uuid::now_v7()));
            std::fs::create_dir_all(&dir).unwrap();
            let pool = DualPool::new_lazy_standalone("postgres://unused@127.0.0.1:1/nanosiem").unwrap();
            let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
            let hold = Arc::new(Hold::default());
            HOLDS.lock().unwrap().insert(key(&backend), Arc::clone(&hold));
            let mut state =
                SearchState::new_standalone(pool, AuthState::disabled(), Arc::clone(&backend)).await;
            state.agentlane = Arc::new(AgentLaneExecutor::new(AgentLaneQuota {
                timeout_secs: if client_leaves { 60 } else { 1 },
                ..AgentLaneQuota::default()
            }));
            let mut auth = AuthContext::from_jwt(TokenClaims {
                sid: None,
                iss: "nanosiem".to_string(),
                aud: "nanosiem-search".to_string(),
                sub: uuid::Uuid::now_v7(),
                roles: vec!["Analyst".to_string()],
                permissions: vec![permissions::SEARCH_EXECUTE.to_string()],
                exp: i64::MAX,
                iat: 0,
                jti: uuid::Uuid::now_v7(),
                purpose: "access".to_string(),
            });
            auth.agent_credential = true;
            let app = build_service_routes(SearchServiceRole::All)
                .with_state(state.clone())
                .layer(middleware::from_fn(move |mut request: Request, next: Next| {
                    let auth = auth.clone();
                    async move {
                        request.extensions_mut().insert(auth);
                        next.run(request).await
                    }
                }));
            let body = json!({
                "query": "ioc in (\"203.0.113.9\") | retro", "axis": "",
                "time_range": { "start": start, "end": end }, "start": start, "end": end,
            });
            let body = if uses_lane_slot { body } else {
                json!({ "query": "class_uid=1007", "start": start, "end": end })
            };
            let request = Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let sent = tokio::spawn(app.oneshot(request));
            until(&format!("{case}: work starts"), || hold.started.load(Ordering::SeqCst)).await;

            if client_leaves {
                sent.abort();
                let _ = sent.await;
            } else {
                let status = sent.await.unwrap().unwrap().status().as_u16();
                assert_eq!(status, 504, "{case}");
            }
            until(&format!("{case}: work is told to stop"), || hold.told_to_stop.load(Ordering::SeqCst)).await;
            let admitted = || async {
                state.search.admission_controller().unwrap().stats().await.active_adhoc
            };
            assert_eq!(admitted().await, 1, "{case}: the work still runs");
            assert_eq!(state.agentlane.stats().active_queries, usize::from(uses_lane_slot), "{case}");

            hold.may_end.store(true, Ordering::SeqCst);
            until(&format!("{case}: slot is free"), || state.agentlane.stats().active_queries == 0).await;
            for _ in 0..500 {
                if admitted().await == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(admitted().await, 0, "{case}");
            HOLDS.lock().unwrap().remove(&key(&backend));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
