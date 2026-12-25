//! Kubernetes API Server Audit Log generator (`source_type = "kubernetes_audit"`).
//!
//! Emits exact Kubernetes `audit.k8s.io/v1` JSON accepted by
//! `deploy/parsers-ocsf/kubernetes_audit/parser.yaml` (`match_values: ["kubernetes_audit"]`)
//! -> OCSF 1.10.0 API Activity (`class_uid = 6003`).
//!
//! Routine baseline models authentic K8s control-plane background noise from
//! `coredns`, `argocd-application-controller`, `prometheus-k8s`, `cert-manager`,
//! `kubelet`, and routine app service accounts performing normal `get`/`list`/`watch`
//! on `configmaps`, `endpoints`, `pods`, and `services`.

use chrono::{DateTime, Utc};
use rand::Rng;

use crate::entity::Entity;
use crate::event::Event;

struct ControlPlaneProfile {
    username: &'static str,
    uid: &'static str,
    groups: &'static [&'static str],
    source_ip: &'static str,
    user_agent: &'static str,
    namespaces: &'static [&'static str],
    resources: &'static [&'static str],
    reason: &'static str,
}

const CONTROL_PLANE_PROFILES: &[ControlPlaneProfile] = &[
    ControlPlaneProfile {
        username: "system:serviceaccount:kube-system:coredns",
        uid: "11111111-1111-4111-8111-000000000001",
        groups: &[
            "system:serviceaccounts",
            "system:serviceaccounts:kube-system",
            "system:authenticated",
        ],
        source_ip: "10.2.40.11",
        user_agent: "coredns/v1.11.3 (linux/amd64) kubernetes/$Format",
        namespaces: &["kube-system", "default", "prod", "app"],
        resources: &["services", "endpoints", "pods", "configmaps"],
        reason: "RBAC: allowed by ClusterRoleBinding \"system:coredns\"",
    },
    ControlPlaneProfile {
        username: "system:serviceaccount:argocd:argocd-application-controller",
        uid: "11111111-1111-4111-8111-000000000002",
        groups: &[
            "system:serviceaccounts",
            "system:serviceaccounts:argocd",
            "system:authenticated",
        ],
        source_ip: "10.2.40.12",
        user_agent: "argocd-application-controller/v2.12.3 (linux/amd64)",
        namespaces: &["argocd", "prod", "app", "staging"],
        resources: &["configmaps", "pods", "services", "endpoints"],
        reason: "RBAC: allowed by ClusterRoleBinding \"argocd-application-controller\"",
    },
    ControlPlaneProfile {
        username: "system:serviceaccount:monitoring:prometheus-k8s",
        uid: "11111111-1111-4111-8111-000000000003",
        groups: &[
            "system:serviceaccounts",
            "system:serviceaccounts:monitoring",
            "system:authenticated",
        ],
        source_ip: "10.2.40.13",
        user_agent: "prometheus/2.54.1 (linux/amd64)",
        namespaces: &["monitoring", "kube-system", "prod", "app"],
        resources: &["endpoints", "pods", "services", "configmaps"],
        reason: "RBAC: allowed by ClusterRoleBinding \"prometheus-k8s\"",
    },
    ControlPlaneProfile {
        username: "system:serviceaccount:cert-manager:cert-manager",
        uid: "11111111-1111-4111-8111-000000000004",
        groups: &[
            "system:serviceaccounts",
            "system:serviceaccounts:cert-manager",
            "system:authenticated",
        ],
        source_ip: "10.2.40.14",
        user_agent: "cert-manager-controller/v1.15.2 (linux/amd64)",
        namespaces: &["cert-manager", "kube-system", "prod"],
        resources: &["configmaps", "pods", "services", "endpoints"],
        reason: "RBAC: allowed by ClusterRoleBinding \"cert-manager-controller\"",
    },
    ControlPlaneProfile {
        username: "system:kubelet",
        uid: "11111111-1111-4111-8111-000000000005",
        groups: &["system:nodes", "system:authenticated"],
        source_ip: "10.2.40.15",
        user_agent: "kubelet/v1.30.4 (linux/amd64) kubernetes/92a944a",
        namespaces: &["kube-system", "prod", "app", "default"],
        resources: &["pods", "services", "configmaps", "endpoints"],
        reason: "RBAC: allowed by ClusterRoleBinding \"system:node\"",
    },
    // Routine app workload service account (strictly read-only on own namespace configmaps/pods)
    // so Scenario 9 (`k8s_sa_token_theft_priv_escape`) pops cleanly against a matured baseline.
    ControlPlaneProfile {
        username: "system:serviceaccount:app:payments-api",
        uid: "11111111-1111-4111-8111-000000000006",
        groups: &[
            "system:serviceaccounts",
            "system:serviceaccounts:app",
            "system:authenticated",
        ],
        source_ip: "10.2.40.25",
        user_agent: "payments-api/2.4.1 (linux/amd64) client-go/v0.30.0",
        namespaces: &["app"],
        resources: &["configmaps", "pods"],
        reason: "RBAC: allowed by RoleBinding \"payments-api-reader/app\"",
    },
];

const ROUTINE_VERBS: &[&str] = &["get", "list", "watch"];

const OBJECT_NAMES: &[&str] = &[
    "kube-root-ca.crt",
    "app-feature-flags",
    "payments-api-config",
    "coredns",
    "metrics-service",
];

#[derive(Default)]
pub struct KubernetesAuditGenerator;

impl KubernetesAuditGenerator {
    pub fn new() -> Self {
        Self
    }

    /// Generate a routine Kubernetes control-plane audit event (`get`/`list`/`watch`
    /// on `configmaps`, `endpoints`, `pods`, `services`).
    pub fn generate(
        &self,
        ts: DateTime<Utc>,
        _entity: &Entity,
        _oom_stress_rate: f64,
        rng: &mut impl Rng,
    ) -> Event {
        let profile = &CONTROL_PLANE_PROFILES[rng.random_range(0..CONTROL_PLANE_PROFILES.len())];
        let verb = ROUTINE_VERBS[rng.random_range(0..ROUTINE_VERBS.len())];
        let ns = profile.namespaces[rng.random_range(0..profile.namespaces.len())];
        let resource = profile.resources[rng.random_range(0..profile.resources.len())];

        let obj_name = if verb == "get" {
            Some(OBJECT_NAMES[rng.random_range(0..OBJECT_NAMES.len())])
        } else {
            None
        };
        let request_uri = match (verb, obj_name) {
            ("get", Some(name)) => format!("/api/v1/namespaces/{ns}/{resource}/{name}"),
            ("watch", _) => format!("/api/v1/namespaces/{ns}/{resource}?watch=true"),
            _ => format!("/api/v1/namespaces/{ns}/{resource}"),
        };

        self.generate_scripted(
            ts,
            profile.username,
            profile.uid,
            profile.groups,
            profile.source_ip,
            verb,
            resource,
            None,
            Some(ns),
            obj_name,
            None,
            &request_uri,
            200,
            profile.user_agent,
            "allow",
            profile.reason,
            None,
            rng,
        )
    }

    /// Build a fully parser-compatible Kubernetes `audit.k8s.io/v1` JSON event.
    #[allow(clippy::too_many_arguments)]
    pub fn generate_scripted(
        &self,
        ts: DateTime<Utc>,
        username: &str,
        user_uid: &str,
        groups: &[&str],
        source_ip: &str,
        verb: &str,
        resource: &str,
        subresource: Option<&str>,
        namespace: Option<&str>,
        name: Option<&str>,
        api_group: Option<&str>,
        request_uri: &str,
        status_code: u16,
        user_agent: &str,
        decision: &str,
        reason: &str,
        request_object: Option<serde_json::Value>,
        rng: &mut impl Rng,
    ) -> Event {
        let audit_id = format!(
            "{:08x}-{:04x}-4{:03x}-8{:03x}-{:012x}",
            rng.random::<u32>(),
            rng.random::<u16>(),
            rng.random::<u16>() & 0x0fff,
            rng.random::<u16>() & 0x0fff,
            rng.random::<u64>() & 0x0000_ffff_ffff_ffff
        );
        let req_ts = ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string();
        let stage_ts = (ts + chrono::Duration::milliseconds(8))
            .format("%Y-%m-%dT%H:%M:%S%.6fZ")
            .to_string();

        let mut obj_ref = serde_json::json!({
            "resource": resource,
            "apiVersion": "v1",
        });
        if let Some(ns) = namespace {
            obj_ref["namespace"] = serde_json::json!(ns);
        }
        if let Some(n) = name {
            obj_ref["name"] = serde_json::json!(n);
        }
        if let Some(sub) = subresource {
            obj_ref["subresource"] = serde_json::json!(sub);
        }
        if let Some(grp) = api_group {
            obj_ref["apiGroup"] = serde_json::json!(grp);
        }

        let resp_status = if status_code >= 400 {
            serde_json::json!({
                "metadata": {},
                "status": "Failure",
                "reason": "Forbidden",
                "message": format!("{resource} is forbidden: User \"{username}\" cannot {verb} resource \"{resource}\""),
                "code": status_code,
            })
        } else {
            serde_json::json!({
                "metadata": {},
                "code": status_code,
            })
        };

        let mut payload = serde_json::json!({
            "kind": "Event",
            "apiVersion": "audit.k8s.io/v1",
            "level": if request_object.is_some() { "RequestResponse" } else { "Metadata" },
            "auditID": audit_id,
            "stage": if status_code == 101 { "ResponseStarted" } else { "ResponseComplete" },
            "requestURI": request_uri,
            "verb": verb,
            "user": {
                "username": username,
                "uid": user_uid,
                "groups": groups,
            },
            "sourceIPs": [source_ip],
            "userAgent": user_agent,
            "objectRef": obj_ref,
            "responseStatus": resp_status,
            "requestReceivedTimestamp": req_ts,
            "stageTimestamp": stage_ts,
            "annotations": {
                "authorization.k8s.io/decision": decision,
                "authorization.k8s.io/reason": reason,
            },
        });
        if let Some(ro) = request_object {
            payload["requestObject"] = ro;
        }

        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "kubernetes_audit".to_string(),
            display_label: format!("[k8s_audit] {username} {verb} {resource}"),
        }
    }
}
