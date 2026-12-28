// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end live-test coverage for VRL-backed bundled connectors (Slack,
//! Netskope) executing through a real sandboxed `vrl-worker` child process
//! (NAN-6186 Fable R1 P1-3 & P1-4).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::{TimeZone, Utc};
use nano_connector::auth::Credentials;
use nano_connector::live_test::{
    ConnectorLiveTestRequest, ConnectorTestErrorKind, peek_connector_feed_with_transport,
};
use nano_connector::policy::EgressDeny;
use nano_connector::preview::{Recorded, ReplayTransport};
use nano_connector::sandbox::{self, Rlimits};
use serde_json::{Map, Value, json};

fn worker_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nano-connector"))
}

#[test]
fn sandbox_harden_command_disables_jemalloc_background_threads_for_workers() {
    let mut cmd = tokio::process::Command::new("/bin/true");
    sandbox::harden_command(
        &mut cmd,
        Rlimits {
            address_space_bytes: 1536 * 1024 * 1024,
            cpu_secs: 10,
            stack_bytes: 64 * 1024 * 1024,
        },
    );
    let envs: HashMap<String, Option<String>> = cmd
        .as_std()
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|val| val.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert_eq!(
        envs.get("_RJEM_MALLOC_CONF").and_then(|v| v.as_deref()),
        Some("background_thread:false,narenas:1")
    );
    assert_eq!(
        envs.get("MALLOC_CONF").and_then(|v| v.as_deref()),
        Some("background_thread:false,narenas:1")
    );
    assert_eq!(
        envs.get("MALLOC_ARENA_MAX").and_then(|v| v.as_deref()),
        Some("1")
    );
}

#[tokio::test]
async fn slack_vrl_connector_live_test_parses_events_and_surfaces_missing_scope() {
    let now = Utc.with_ymd_and_hms(2026, 12, 25, 18, 0, 0).unwrap();
    let rec_ok = Recorded {
        method: Some("GET".into()),
        host: "slack.com".into(),
        path: "/api/team.accessLogs".into(),
        query: HashMap::new(),
        status: 200,
        headers: HashMap::new(),
        body: json!({
            "ok": true,
            "logins": [
                {
                    "user_id": "U01",
                    "username": "dana",
                    "date_first": now.timestamp() - 120,
                    "date_last": now.timestamp() - 30,
                    "count": 2,
                    "ip": "203.0.113.10",
                    "user_agent": "SlackDesktop/4.39",
                    "country": "US"
                }
            ]
        }),
    };
    let replay = Arc::new(ReplayTransport::new(vec![rec_ok]));
    let outcome = peek_connector_feed_with_transport(
        ConnectorLiveTestRequest {
            connector: "slack".into(),
            config: Map::new(),
            credentials: Credentials::new(HashMap::from([(
                "USER_TOKEN".to_string(),
                "test-slack-user-token-123".to_string(),
            )])),
            max_events: 50,
            vrl_worker_exe: Some(worker_bin()),
            platform_deny: Some(EgressDeny::default()),
            egress_deny: EgressDeny::default(),
            now: Some(now),
        },
        replay,
    )
    .await;

    assert!(outcome.ok, "slack live test failed: {:?}", outcome.error);
    assert!(outcome.reached_host);
    assert!(outcome.auth_accepted);
    assert_eq!(outcome.http_status, Some(200));
    assert_eq!(outcome.source_type, "slack_access_log");
    assert_eq!(outcome.raw_events.len(), 1);
    assert_eq!(outcome.raw_events[0]["username"], "dana");

    // Slack returns HTTP 200 with `ok: false, error: "missing_scope"` on missing admin scope.
    let rec_err = Recorded {
        method: Some("GET".into()),
        host: "slack.com".into(),
        path: "/api/team.accessLogs".into(),
        query: HashMap::new(),
        status: 200,
        headers: HashMap::new(),
        body: json!({
            "ok": false,
            "error": "missing_scope"
        }),
    };
    let err_outcome = peek_connector_feed_with_transport(
        ConnectorLiveTestRequest {
            connector: "slack".into(),
            config: Map::new(),
            credentials: Credentials::new(HashMap::from([(
                "USER_TOKEN".to_string(),
                "test-slack-user-token-123".to_string(),
            )])),
            max_events: 50,
            vrl_worker_exe: Some(worker_bin()),
            platform_deny: Some(EgressDeny::default()),
            egress_deny: EgressDeny::default(),
            now: Some(now),
        },
        Arc::new(ReplayTransport::new(vec![rec_err])),
    )
    .await;

    assert!(!err_outcome.ok);
    assert!(err_outcome.reached_host);
    assert!(!err_outcome.auth_accepted);
    assert_eq!(err_outcome.error_kind, Some(ConnectorTestErrorKind::Auth));
}

#[tokio::test]
async fn netskope_vrl_connector_handles_oversized_2500_event_page_cleanly() {
    let now = Utc.with_ymd_and_hms(2026, 12, 25, 18, 0, 0).unwrap();
    let mut rows: Vec<Value> = Vec::with_capacity(2_500);
    for i in 0..2_500 {
        rows.push(json!({
            "_id": format!("ns-{i:04}"),
            "timestamp": now.timestamp() - (2_600 - i as i64),
            "record_type": "alert",
            "user": "dana@acme.com",
            "srcip": "203.0.113.42",
            "app": "Dropbox",
            "activity": "Download"
        }));
    }
    let rec = Recorded {
        method: Some("GET".into()),
        host: "acme.goskope.com".into(),
        path: "/api/v2/events/dataexport/events/alert".into(),
        query: HashMap::new(),
        status: 200,
        headers: HashMap::new(),
        body: json!({
            "ok": 1,
            "result": rows,
            "wait_time": 0
        }),
    };
    let mut cfg = Map::new();
    cfg.insert("TENANT_HOST".into(), json!("acme.goskope.com"));
    cfg.insert("STREAMS".into(), json!("alert,audit"));
    let replay = Arc::new(ReplayTransport::new(vec![rec]));
    let seen_index = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

    struct IndexCaptureTransport {
        inner: Arc<ReplayTransport>,
        seen_index: Arc<std::sync::Mutex<Vec<String>>>,
    }
    #[async_trait::async_trait]
    impl nano_connector::engine::Transport for IndexCaptureTransport {
        async fn send_once(
            &self,
            req: &nano_connector::broker::OutboundRequest,
            hosts: &nano_connector::policy::HostPolicy,
            caps: nano_connector::broker::BodyCaps,
        ) -> Result<nano_connector::broker::InboundResponse, nano_connector::broker::BrokerError> {
            for (k, v) in req.url.query_pairs() {
                if k == "index" {
                    self.seen_index.lock().unwrap().push(v.into_owned());
                }
            }
            self.inner.send_once(req, hosts, caps).await
        }
        async fn send_once_without_client_auth(
            &self,
            req: &nano_connector::broker::OutboundRequest,
            hosts: &nano_connector::policy::HostPolicy,
            caps: nano_connector::broker::BodyCaps,
        ) -> Result<nano_connector::broker::InboundResponse, nano_connector::broker::BrokerError> {
            self.send_once(req, hosts, caps).await
        }
    }

    let capture = Arc::new(IndexCaptureTransport {
        inner: replay.clone(),
        seen_index: seen_index.clone(),
    });
    let outcome = peek_connector_feed_with_transport(
        ConnectorLiveTestRequest {
            connector: "netskope".into(),
            config: cfg,
            credentials: Credentials::new(HashMap::from([(
                "API_TOKEN".to_string(),
                "netskope-secret-token-xyz".to_string(),
            )])),
            max_events: 50,
            vrl_worker_exe: Some(worker_bin()),
            platform_deny: Some(EgressDeny::default()),
            egress_deny: EgressDeny::default(),
            now: Some(now),
        },
        capture,
    )
    .await;

    assert!(outcome.ok, "netskope oversized page failed: {:?}", outcome.error);
    assert!(outcome.reached_host);
    assert!(outcome.auth_accepted);
    assert!(outcome.page_truncated);
    assert_eq!(outcome.source_type, "netskope_alert");
    assert_eq!(outcome.raw_events.len(), 50);
    assert_eq!(outcome.raw_events[0]["_id"], "ns-2499");
    // Must isolate Netskope index with an ephemeral `_test_` suffix and hit only 1 page.
    let log = replay.log.lock().unwrap();
    assert_eq!(log.len(), 1);
    let indices = seen_index.lock().unwrap();
    assert_eq!(indices.len(), 1);
    assert!(
        indices[0].contains("_test_") && indices[0].ends_with("_alert"),
        "expected isolated ephemeral Netskope index, got: {}",
        indices[0]
    );
}
