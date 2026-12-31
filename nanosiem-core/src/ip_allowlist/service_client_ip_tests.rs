// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-5015: the loopback pass is for the TCP peer, not for a header claim.

use super::*;

#[tokio::test]
async fn a_forwarded_loopback_claim_gets_no_free_pass() {
    let svc = IpAllowlistService::with_cached_rules(&[("203.0.113.0/24", IpAllowlistScope::Global)]);
    // Exploit: `CF-Connecting-IP: 127.0.0.1` through a trusted proxy.
    assert!(!svc.is_allowed_client("127.0.0.1", false, IpAllowlistScope::Search).await.is_allowed());
    assert!(!svc.is_allowed_client("::1", false, IpAllowlistScope::Search).await.is_allowed());
}

#[tokio::test]
async fn real_local_callers_and_listed_clients_still_pass() {
    let svc = IpAllowlistService::with_cached_rules(&[("203.0.113.0/24", IpAllowlistScope::Global)]);
    // The socket peer really is local (health probes, sidecars).
    assert!(svc.is_allowed_client("127.0.0.1", true, IpAllowlistScope::Search).await.is_allowed());
    // A listed client, whether vouched for by a proxy or seen directly.
    assert!(svc.is_allowed_client("203.0.113.9", false, IpAllowlistScope::Search).await.is_allowed());
    assert!(svc.is_allowed_client("203.0.113.9", true, IpAllowlistScope::Search).await.is_allowed());
    // An unlisted one is denied.
    assert!(!svc.is_allowed_client("198.51.100.7", false, IpAllowlistScope::Search).await.is_allowed());
}

/// NAN-6322: hosted enclaves saw every user as 127.0.0.1 and refused a list without it. Such a list
/// must not lock everyone out once real addresses are seen, there and only there.
#[test]
fn a_loopback_only_list_is_ignored_where_asked_and_enforced_elsewhere() {
    let entry = |cidr: &str, scope| IpAllowlistEntry {
        id: Uuid::nil(),
        scope,
        cidr: cidr.into(),
        description: None,
        enabled: true,
        created_by: None,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    use IpAllowlistScope::{Api, Global, Search};
    let user: IpAddr = "198.51.100.7".parse().unwrap();
    let old_list = || vec![entry("127.0.0.1/32", Global), entry("::1", Api), entry("127.0.0.0/8", Search)];

    let hosted = RuleSet::new(old_list(), true);
    assert!(rules_match(&hosted, &user, Api) && rules_match(&hosted, &user, Search));
    assert!(hosted.ignored_warning().unwrap().contains("api, search, frontend"));

    let self_hosted = RuleSet::new(old_list(), false);
    assert!(!rules_match(&self_hosted, &user, Api));
    assert_eq!(self_hosted.ignored_warning(), None);

    // One real address, for this scope or all, turns enforcement on.
    let mut list = old_list();
    list.push(entry("203.0.113.0/24", Api));
    let hosted = RuleSet::new(list, true);
    assert!(!rules_match(&hosted, &user, Api));
    assert!(rules_match(&hosted, &"203.0.113.9".parse().unwrap(), Api));
    assert!(rules_match(&hosted, &user, Search), "search still has loopback only");
    assert!(hosted.ignored_warning().unwrap().contains("for: search, frontend."));

    // A network that merely includes loopback is a real rule.
    for wide in ["0.0.0.0/1", "127.0.0.0/7", "::/0"] {
        let rules = RuleSet::new(vec![entry(wide, Global)], true);
        assert_eq!(rules.ignored_warning(), None, "{wide}");
    }
    assert!(RuleSet::new(vec![], true).ignored_warning().is_none());
}
