//! GitHub Organization/Enterprise Audit Log generator (`source_type = "github_audit"`).
//!
//! Emits exact GitHub Audit Log JSON accepted by
//! `deploy/parsers-ocsf/github_audit/parser.yaml` (`match_values: ["github_audit"]`)
//! -> OCSF 1.10.0 API Activity (`6003`) / User Management (`3007`) / Group Management (`3006`).
//!
//! Routine baseline models developers performing normal `git.clone`, `git.push`,
//! `pull_request.create`, and `repo.download_zip` on their deterministic team repos.

use chrono::{DateTime, Utc};
use rand::Rng;

use crate::entity::Entity;
use crate::event::Event;
use crate::generators::stable_hash;

const TEAM_REPOS: &[&str] = &[
    "acme-corp/frontend-web",
    "acme-corp/billing-service",
    "acme-corp/mobile-app",
    "acme-corp/docs-portal",
    "acme-corp/design-system",
    "acme-corp/orders-api",
    "acme-corp/analytics-ui",
    "acme-corp/sdk-typescript",
];

const ROUTINE_ACTIONS: &[(&str, &str)] = &[
    ("git.clone", "access"),
    ("git.push", "modify"),
    ("pull_request.create", "create"),
    ("repo.download_zip", "access"),
];

const DEV_HOME_NETS: &[(&str, &str)] = &[
    ("73.162.10", "US"),
    ("107.142.20", "US"),
    ("67.42.30", "US"),
    ("70.52.40", "CA"),
    ("82.14.50", "GB"),
    ("84.132.60", "DE"),
];

#[derive(Default)]
pub struct GithubAuditGenerator;

impl GithubAuditGenerator {
    pub fn new() -> Self {
        Self
    }

    /// Generate a routine developer GitHub audit event (`git.clone`, `git.push`,
    /// `pull_request.create`, `repo.download_zip`) on their normal team repos.
    pub fn generate(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        _oom_stress_rate: f64,
        rng: &mut impl Rng,
    ) -> Event {
        let login = entity
            .user
            .split('\\')
            .next_back()
            .unwrap_or("jdoe")
            .to_ascii_lowercase();
        let h = stable_hash(&login);
        let (ip_prefix, country) = DEV_HOME_NETS[h % DEV_HOME_NETS.len()];
        let actor_ip = format!("{ip_prefix}.{}", (h % 200) + 10);

        // Each developer stably works on 2-3 habitual team repos.
        let repo_idx = (h % TEAM_REPOS.len() + rng.random_range(0..3)) % TEAM_REPOS.len();
        let repo = TEAM_REPOS[repo_idx];
        let (action, op_type) = ROUTINE_ACTIONS[rng.random_range(0..ROUTINE_ACTIONS.len())];

        self.generate_scripted(
            ts,
            action,
            op_type,
            &login,
            100_000 + (h % 900_000) as u64,
            &actor_ip,
            country,
            Some(repo),
            None,
            None,
            rng,
        )
    }

    /// Build a parser-compatible GitHub Audit Log JSON event.
    #[allow(clippy::too_many_arguments)]
    pub fn generate_scripted(
        &self,
        ts: DateTime<Utc>,
        action: &str,
        operation_type: &str,
        actor: &str,
        actor_id: u64,
        actor_ip: &str,
        country_code: &str,
        repo: Option<&str>,
        programmatic_access_type: Option<&str>,
        extra_name: Option<&str>,
        rng: &mut impl Rng,
    ) -> Event {
        let ts_ms = ts.timestamp_millis();
        let doc_id = format!(
            "gh-{:08x}-{:08x}{:04x}",
            rng.random::<u32>(),
            rng.random::<u32>(),
            rng.random::<u16>()
        );
        let mut payload = serde_json::json!({
            "@timestamp": ts_ms,
            "created_at": ts_ms,
            "_document_id": doc_id,
            "action": action,
            "actor": actor,
            "actor_id": actor_id,
            "actor_ip": actor_ip,
            "actor_location": { "country_code": country_code },
            "operation_type": operation_type,
            "org": "acme-corp",
            "org_id": 98765,
            "business": "acme-enterprise",
        });
        if let Some(r) = repo {
            payload["repo"] = serde_json::json!(r);
            payload["repository"] = serde_json::json!(r);
            payload["repository_public"] = serde_json::json!(false);
            payload["visibility"] = serde_json::json!("private");
        }
        if let Some(pat_type) = programmatic_access_type {
            payload["programmatic_access_type"] = serde_json::json!(pat_type);
        }
        if let Some(n) = extra_name {
            payload["name"] = serde_json::json!(n);
        }

        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "github_audit".to_string(),
            display_label: format!("[github_audit] {actor} {action}"),
        }
    }
}
