// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-5015: the shared client-IP extractor believes forwarded headers only
//! from a trusted proxy, and only the headers an operator opted in to.

use std::net::SocketAddr;

use axum::http::HeaderMap;

use super::{
    extract_client_ip_origin, extract_client_ip_with, is_internal, is_trusted_proxy,
    parse_trusted_client_ip_headers, ClientIp, ClientIpHeader, ProxyHosts,
    ResolvedProxyHosts, TRUSTED_PROXY_HOSTS,
};

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.insert(
            axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    h
}

fn peer(ip: &str) -> SocketAddr {
    format!("{ip}:44321").parse().unwrap()
}

fn spoof() -> HeaderMap {
    headers(&[
        ("CF-Connecting-IP", "127.0.0.1"),
        ("True-Client-IP", "127.0.0.1"),
        ("X-Real-IP", "127.0.0.1"),
        ("X-Forwarded-For", "127.0.0.1, 203.0.113.9"),
    ])
}

#[test]
fn an_untrusted_peer_is_never_believed() {
    let default = parse_trusted_client_ip_headers(None);
    let got = extract_client_ip_with(&spoof(), Some(&peer("198.51.100.7")), &default, false);
    assert_eq!(
        got,
        Some(ClientIp { ip: "198.51.100.7".into(), from_socket: true }),
        "a direct caller's forwarded headers must be ignored"
    );
}

#[test]
fn a_trusted_proxy_is_believed_only_for_x_forwarded_for_by_default() {
    let default = parse_trusted_client_ip_headers(None);
    assert_eq!(default, vec![ClientIpHeader::XForwardedFor]);
    let got = extract_client_ip_with(&spoof(), Some(&peer("172.18.0.5")), &default, true);
    // Rightmost XFF entry (the one the proxy appended), NOT the CF / True-Client
    // loopback claim, and flagged as header-derived.
    assert_eq!(got, Some(ClientIp { ip: "203.0.113.9".into(), from_socket: false }));
}

#[test]
fn cdn_headers_are_honoured_only_after_opt_in() {
    let opted = parse_trusted_client_ip_headers(Some("cf-connecting-ip, X-Forwarded-For"));
    assert_eq!(opted, vec![ClientIpHeader::CfConnectingIp, ClientIpHeader::XForwardedFor]);
    let h = headers(&[("CF-Connecting-IP", "192.0.2.44"), ("X-Forwarded-For", "203.0.113.9")]);
    let got = extract_client_ip_with(&h, Some(&peer("10.0.0.2")), &opted, true);
    assert_eq!(got, Some(ClientIp { ip: "192.0.2.44".into(), from_socket: false }));
    // Still never from an untrusted peer.
    let got = extract_client_ip_with(&h, Some(&peer("198.51.100.7")), &opted, false);
    assert_eq!(got.unwrap().ip, "198.51.100.7");
}

#[test]
fn a_trusted_proxy_without_forwarded_headers_falls_back_to_the_socket() {
    let default = parse_trusted_client_ip_headers(None);
    let got = extract_client_ip_with(&HeaderMap::new(), Some(&peer("127.0.0.1")), &default, true);
    assert_eq!(got, Some(ClientIp { ip: "127.0.0.1".into(), from_socket: true }));
    assert_eq!(extract_client_ip_with(&HeaderMap::new(), None, &default, true), None);
}

#[test]
fn unknown_or_empty_header_lists_fall_back_to_the_default() {
    assert_eq!(
        parse_trusted_client_ip_headers(Some("x-evil, ")),
        vec![ClientIpHeader::XForwardedFor]
    );
    assert_eq!(parse_trusted_client_ip_headers(Some("")), vec![ClientIpHeader::XForwardedFor]);
}

#[test]
fn xff_non_ascii_prefix_and_duplicate_headers_cannot_bypass_allowlist() {
    let default = parse_trusted_client_ip_headers(None);
    // Carbon-21 P0-1: non-ASCII obs-text prefix must NOT poison rightmost proxy-appended IP.
    let mut h = HeaderMap::new();
    h.insert(
        axum::http::header::HeaderName::from_static("x-forwarded-for"),
        axum::http::HeaderValue::from_bytes(b"\xff, 203.0.113.9").unwrap(),
    );
    let got = extract_client_ip_with(&h, Some(&peer("127.0.0.1")), &default, true);
    assert_eq!(got, Some(ClientIp { ip: "203.0.113.9".into(), from_socket: false }));

    // Unparseable forwarding header from trusted proxy fails closed (never falls back to loopback).
    let mut bad = HeaderMap::new();
    bad.insert(
        axum::http::header::HeaderName::from_static("x-forwarded-for"),
        axum::http::HeaderValue::from_bytes(b"127.0.0.1, \xffgarbage").unwrap(),
    );
    assert_eq!(extract_client_ip_with(&bad, Some(&peer("127.0.0.1")), &default, true), None);

    // Duplicate X-Forwarded-For headers must inspect the LAST (proxy-appended) entry.
    let mut dup = HeaderMap::new();
    dup.append(
        axum::http::header::HeaderName::from_static("x-forwarded-for"),
        "10.0.0.5".parse().unwrap(),
    );
    dup.append(
        axum::http::header::HeaderName::from_static("x-forwarded-for"),
        "203.0.113.9".parse().unwrap(),
    );
    let got = extract_client_ip_with(&dup, Some(&peer("127.0.0.1")), &default, true);
    assert_eq!(got, Some(ClientIp { ip: "203.0.113.9".into(), from_socket: false }));
}

/// NAN-6322: a proxy trusted by name is trusted at its own address only. A neighbour on the
/// same network, and the client behind the proxy, cannot choose the address nano sees. A proxy
/// that has just started is picked up on its first request, once DNS confirms it.
#[test]
fn a_proxy_trusted_by_name_is_the_only_peer_believed() {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let proxy = "10.42.7.9";
    let lookups = Arc::new(Mutex::new(Vec::new()));
    let dns = Arc::new(Mutex::new(vec![proxy]));
    let (seen, answer) = (lookups.clone(), dns.clone());
    let proxies = ProxyHosts::start(vec!["edge".into()], move |_| {
        seen.lock().unwrap().push(Instant::now());
        Ok(answer.lock().unwrap().iter().map(|ip| ip.parse().unwrap()).collect())
    });
    TRUSTED_PROXY_HOSTS.set(proxies.unwrap()).ok().unwrap();
    let wait_until = |what: &str, done: &dyn Fn() -> bool| {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(4), "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    wait_until("first lookup", &|| is_trusted_proxy(Some(&peer(proxy))));

    assert!(is_trusted_proxy(Some(&"[::ffff:10.42.7.9]:80".parse().unwrap())));
    for other in ["10.42.7.8", "10.42.7.10", "127.0.0.1", "203.0.113.9"] {
        assert!(!is_trusted_proxy(Some(&peer(other))), "{other}");
    }
    assert!(!is_trusted_proxy(None));

    // The bundled edge overwrites X-Forwarded-For with the address it sees.
    let from_edge = headers(&[("X-Forwarded-For", "203.0.113.9")]);
    let believed = Some(ClientIp { ip: "203.0.113.9".into(), from_socket: false });
    assert_eq!(extract_client_ip_origin(&from_edge, Some(&peer(proxy))), believed);

    // A new edge starts. Its first request is not believed, but asks DNS, which confirms it.
    dns.lock().unwrap().push("10.42.7.20");
    let new_edge = peer("10.42.7.20");
    let own = Some(ClientIp { ip: "10.42.7.20".into(), from_socket: true });
    assert_eq!(extract_client_ip_origin(&from_edge, Some(&new_edge)), own);
    wait_until("lookup on demand", &|| is_trusted_proxy(Some(&new_edge)));
    assert_eq!(extract_client_ip_origin(&from_edge, Some(&new_edge)), believed);

    // A neighbouring pod claiming an allowed address keeps its own, however often it asks, and
    // cannot make nano ask DNS more than once a second.
    let neighbour = Some(ClientIp { ip: "10.42.7.8".into(), from_socket: true });
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(2500) {
        assert_eq!(extract_client_ip_origin(&spoof(), Some(&peer("10.42.7.8"))), neighbour);
    }
    let times = lookups.lock().unwrap();
    for pair in times.windows(2) {
        assert!(pair[1] - pair[0] >= Duration::from_millis(990), "{:?}", pair[1] - pair[0]);
    }
}

#[test]
fn only_internal_peers_can_ask_for_a_lookup() {
    for ip in ["10.0.0.1", "172.18.0.4", "192.168.1.1", "100.64.3.2", "fd00::1", "fe80::1"] {
        assert!(is_internal(ip.parse().unwrap()), "{ip}");
    }
    for ip in ["203.0.113.9", "100.128.0.1", "127.0.0.1", "::1", "2001:db8::1"] {
        assert!(!is_internal(ip.parse().unwrap()), "{ip}");
    }
}

#[test]
fn proxy_names_follow_dns_and_expire() {
    use std::time::{Duration, Instant};
    let hosts = vec!["edge".to_string(), "missing".to_string()];
    let start = Instant::now();
    let mut resolved = ResolvedProxyHosts::default();
    let answer = |ips: &'static [&'static str]| {
        move |host: &str| match host {
            "edge" if !ips.is_empty() => Ok(ips.iter().map(|ip| ip.parse().unwrap()).collect()),
            _ => Err(std::io::Error::other("no such name")),
        }
    };
    let set = |ips: &[&str]| ips.iter().map(|ip| ip.parse().unwrap()).collect();
    let at = |secs| start + Duration::from_secs(secs);

    assert_eq!(
        resolved.refresh(&hosts, start, answer(&["10.0.0.1", "10.0.0.2"])),
        set(&["10.0.0.1", "10.0.0.2"])
    );
    // A replaced proxy pod keeps its trust while it finishes its last requests, then loses it.
    assert_eq!(
        resolved.refresh(&hosts, at(5), answer(&["10.0.0.3"])),
        set(&["10.0.0.1", "10.0.0.2", "10.0.0.3"])
    );
    assert_eq!(resolved.refresh(&hosts, at(20), answer(&["10.0.0.3"])), set(&["10.0.0.3"]));
    // A short DNS outage keeps the last address; a long one drops it.
    assert_eq!(resolved.refresh(&hosts, at(45), answer(&[])), set(&["10.0.0.3"]));
    assert_eq!(resolved.refresh(&hosts, at(81), answer(&[])), set(&[]));
}
