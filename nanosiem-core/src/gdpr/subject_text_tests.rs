use super::*;
use crate::gdpr::nanostore_jobs::{subject_len, subject_sha256};
use crate::gdpr::subject_fit::tests::examples;

const P: &str = GDPR_REDACTED_PLACEHOLDER;

/// What a search shows of `text` while the erasure runs, and after it is finished.
fn shown(subject: &str, text: &str) -> [String; 2] {
    [false, true].map(|is_finished| {
        let redactor = GdprRedactor::new(&tombstones(&[subject], is_finished), None);
        redactor.mask(text).unwrap_or_else(|| text.to_string())
    })
}

/// Everything that an erasure calls sure or unclear is hidden, with and without the plaintext.
fn check_hidden(subject: &str, matcher: &SubjectMatcher, text: &str, wrong: &mut Vec<String>) -> SubjectFit {
    let fit = matcher.text_fit(text);
    if fit != SubjectFit::Other {
        for (out, state) in shown(subject, text).iter().zip(["running", "finished"]) {
            if out == text || matcher.text_fit(out) != SubjectFit::Other {
                wrong.push(format!("{fit:?}, {state}: {subject:?} in {text:?} -> {out:?}"));
            }
        }
    }
    fit
}

#[test]
fn what_an_erasure_finds_is_hidden_in_the_shared_examples() {
    let mut wrong = Vec::new();
    for (subject, text, _) in examples() {
        if text.chars().any(continues_word) {
            continue; // `bobé` is another name, see `a_letter_with_an_accent_continues_a_word`.
        }
        check_hidden(&subject, &SubjectMatcher::new(&subject).unwrap(), &text, &mut wrong);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn what_an_erasure_finds_is_hidden_in_random_text() {
    const PIECES: &[&str] = &[
        " ", "  ", "\n", "\t", "\"", "\\\"", "\\n", "\\u0022", "\\\\", "'", "\u{2019}", "'s", ".", "..", ",", ";", ":", "::",
        "/", "\\", "@", "%", "%20", "%2F", "%2520", "%ff", "%31", "&", "&#64;", "=", "+", "-", "_", "[", "]", "{", "}", "(",
        ")", "<", ">", "a", "x1", "0", "fe80:", "eth0", ".uk", "user", "語", "\u{ad}", "\u{1f600}", "\u{1}",
    ];
    let subjects: &[(&str, &[&str])] = &[
        ("bob", &["bob", "Bob", "%62ob", "b\\u006fb"]),
        ("alice@corp.local", &["alice@corp.local", "ALICE@corp.local", "alice%40corp.local", "alice%2540corp.local", "alice\\u0040corp.local"]),
        ("10.0.0.1", &["10.0.0.1", "10%2E0.0.1", "::ffff:10.0.0.1"]),
        ("2001:db8::1", &["2001:db8::1", "2001:0DB8:0:0:0:0:0:1", "2001%3Adb8%3A%3A1"]),
        ("2001:0db8::1", &["2001:0db8::1", "2001:db8::1"]),
        ("::ffff:10.0.0.1", &["::ffff:10.0.0.1", "::ffff:a00:1", "0:0:0:0:0:FFFF:10.0.0.1"]),
        ("john doe", &["john doe", "John  Doe", "john%20doe", "john\ndoe"]),
        ("...", &["...", "%2E.."]),
    ];
    // NANO_GDPR_FUZZ_ROUNDS makes the run longer.
    let rounds = std::env::var("NANO_GDPR_FUZZ_ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(1_500);
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut pick = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % n as u64).unwrap()
    };
    let mut wrong = Vec::new();
    for (subject, spellings) in subjects {
        let matcher = SubjectMatcher::new(subject).unwrap();
        let mut seen = [0; 3];
        let mut wrong_here = Vec::new();
        for _ in 0..rounds {
            let mut text = String::new();
            for _ in 0..=pick(2) {
                for _ in 0..pick(4) {
                    text.push_str(PIECES[pick(PIECES.len())]);
                }
                text.push_str(spellings[pick(spellings.len())]);
            }
            for _ in 0..pick(4) {
                text.push_str(PIECES[pick(PIECES.len())]);
            }
            let fit = check_hidden(subject, &matcher, &text, &mut wrong_here);
            seen[fit as usize] += 1;
            // An erasure takes out everything it is sure about, and only that.
            match matcher.replace_sure(&text) {
                Some(out) => assert!(fit == SubjectFit::Sure && matcher.text_fit(&out) != fit, "{subject:?} in {text:?} -> {out:?}"),
                None => assert_ne!(fit, SubjectFit::Sure),
            }
        }
        assert!(seen[1] > 0 && seen[2] > 0, "{subject}: {seen:?}");
        // The shortest ones say the most.
        wrong_here.sort_by_key(String::len);
        wrong.extend(wrong_here.into_iter().take(12));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn an_erasure_replaces_only_the_subject() {
    for (subject, text, want) in [
        ("bob", "Bob logged in,  bob left; bobby and bob@web-1 stayed", Some(format!("{P} logged in,  {P} left; bobby and bob@web-1 stayed"))),
        ("bob", "bob bob\tbob", Some(format!("{P} {P}\t{P}"))),
        ("bob", "bob,bob", Some(format!("{P},{P}"))),
        ("bob", "bob bob@corp.local", Some(format!("{P} bob@corp.local"))),
        ("abc", "x-abc;abc", Some(format!("x-abc;{P}"))),
        ("alice@corp.local", "GET /?u=alice%40corp.local&x=1", Some(format!("GET /?u={P}&x=1"))),
        ("2001:db8::1", " 2001:0DB8:0:0:0:0:0:1 ", Some(P.to_string())),
        ("alice@corp.local", "alice@corp.local.uk", None),
        (
            "alice@corp.local",
            "To: alice@corp.local;alice@corp.local;carol@corp.local",
            Some(format!("To: {P};{P};carol@corp.local")),
        ),
        ("bob", "bob;bob;bob;bob;bob;bob;bob;bob;bob;bob;bob;x", Some(format!("{}x", format!("{P};").repeat(11)))),
        (
            "bob",
            "name: vpn\n# sample: bob;bob;carol\nvrl: |\n  .user.name = \"x\"\n",
            Some(format!("name: vpn\n# sample: {P};{P};carol\nvrl: |\n  .user.name = \"x\"\n")),
        ),
    ] {
        assert_eq!(SubjectMatcher::new(subject).unwrap().replace_sure(text), want, "{text}");
    }
}

#[test]
fn a_finished_erasure_hides_the_same_text() {
    for (subject, text, want) in [
        ("john doe", "login by John Doe.", format!("login by {P}.")),
        ("2001:0db8::1", "from 2001:0db8::1 to x", format!("from {P} to x")),
        ("2001:0db8::1", "..2001:0db8::1 src:2001:0DB8:0::1", format!("..{P} src:{P}")),
        ("jose\u{301}", "login jos\u{e9} ok", format!("login {P} ok")),
        ("alice@corp.local", "<alice@corp.local>, bobcat", format!("<{P}>, bobcat")),
        ("alice@corp.local", "see https://x/?u=alic%65%40corp.local now", format!("see {P} now")),
        ("bob", "bobcat and 100% of the bobs", "bobcat and 100% of the bobs".to_string()),
    ] {
        assert_eq!(shown(subject, text), [want.clone(), want], "{subject:?} in {text:?}");
    }
}

/// An IPv6 address can end with an IPv4 address.
#[test]
fn a_finished_erasure_hides_an_address_with_an_ipv4_part() {
    let mapped = "::ffff:10.0.0.1";
    for (subject, text, want) in [
        (mapped, "::ffff:10.0.0.1", P.to_string()),
        (mapped, "peer ::ffff:10.0.0.1.", format!("peer {P}.")),
        (mapped, "::ffff:10.0.0.1:443", format!("{P}:443")),
        (mapped, "[::ffff:10.0.0.1]:443", format!("[{P}]:443")),
        (mapped, "peer 0:0:0:0:0:ffff:10.0.0.1:443 up", format!("peer {P}:443 up")),
        (mapped, "0:0:0:0:0:FFFF:10.0.0.1", P.to_string()),
        (mapped, "::ffff:a00:1", P.to_string()),
        (mapped, "::ffff:10.0.0.10", "::ffff:10.0.0.10".to_string()),
        (mapped, "10.0.0.1", "10.0.0.1".to_string()),
        ("::ffff:255.255.255.255", "0000:0000:0000:0000:0000:ffff:255.255.255.255", P.to_string()),
        ("2001:db8::192.0.2.1", "2001:db8::192.0.2.1", P.to_string()),
        ("2001:db8::192.0.2.1", "2001:db8::c000:201", P.to_string()),
        ("10.0.0.1", "peer ::ffff:10.0.0.1.", format!("peer ::ffff:{P}.")),
    ] {
        assert_eq!(shown(subject, text), [want.clone(), want.clone()], "{subject:?} in {text:?}");
        let redactor = GdprRedactor::new(&tombstones(&[subject], true), None);
        if want == P {
            assert!(redactor.names_subject(text), "{subject:?} in {text:?}");
        }
    }
}

fn tombstones(subjects: &[&str], is_finished: bool) -> Vec<GdprTombstone> {
    let hash = |subject: &str| format!("{}:{}", subject_len(subject), subject_sha256(subject));
    subjects
        .iter()
        .map(|subject| GdprTombstone {
            tenant_id: "acme".into(),
            subject_identifier: if is_finished { String::new() } else { subject.to_string() },
            subject_hash: Some(if is_finished { hash(subject) } else { "salted".into() }),
            subject_type: if subject.contains(':') { "ip" } else { "username" }.into(),
            request_id: uuid::Uuid::nil(),
        })
        .collect()
}

#[test]
fn a_letter_with_an_accent_continues_a_word() {
    for is_finished in [false, true] {
        let redactor = GdprRedactor::new(&tombstones(&["mar", "bob"], is_finished), None);
        assert_eq!(redactor.mask("mar\u{ed}a, \u{e9}bob, bobe\u{301}"), None);
        assert_eq!(redactor.mask("\u{7528}\u{6237}bob\u{767b}\u{5f55}"), Some(format!("\u{7528}\u{6237}{P}\u{767b}\u{5f55}")));
    }
}

/// A record goes only when it certainly names the person. A longer name is masked instead.
#[test]
fn a_longer_name_does_not_drop_a_record() {
    for is_finished in [false, true] {
        let redactor =
            GdprRedactor::new(&tombstones(&["bob", "web", "mar", "2001:db8::1"], is_finished), None);
        for text in ["bob", " BOB ", "login by bob.", "from 2001:db8::1", "2001:0DB8:0:0:0:0:0:1"] {
            assert!(redactor.names_subject(text) && redactor.mask(text).is_some(), "{text}");
        }
        for text in ["bob.smith", "bob@corp.local", "bob-pc", "web-prod-01", "x.web.y"] {
            assert!(!redactor.names_subject(text) && redactor.mask(text).is_some(), "{text}");
        }
        for text in ["mar\u{ed}a", "bobby", "webhook", "2001:db8::12", ""] {
            assert!(!redactor.names_subject(text) && redactor.mask(text).is_none(), "{text}");
        }
    }
}

/// Log text made to be slow is hidden as a whole, and is never shown.
#[test]
fn hostile_text_has_a_limit() {
    let many: Vec<String> = (0..100).map(|i| format!("user{i}{}", "x".repeat(i % 30))).collect();
    let mut many: Vec<&str> = many.iter().map(String::as_str).collect();
    many.push("2001:db8::1");
    let redactor = GdprRedactor::new(&tombstones(&many, true), None);
    let started = std::time::Instant::now();
    for (text, is_hidden) in [
        (format!("%{}", ".".repeat(65_536)), true),
        ("0:0:".repeat(16_384), true),
        ("1.1:1.1:".repeat(8_192), true),
        (":".repeat(65_536), false),
        ("a.".repeat(32_768), true),
    ] {
        let shown = redactor.mask(&text);
        assert!(shown.is_none() || shown.as_deref() == Some(P));
        assert!(!is_hidden || shown.is_some(), "{}", &text[..8]);
        assert!(!redactor.names_subject(&text));
    }
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    // An ordinary long log line is far from the limit.
    let log = r#"{"time":"2026-12-29T13:43:12Z","src_endpoint":{"ip":"10.1.2.3"},"msg":"a \"b\" c"},"#.repeat(700);
    assert_eq!(redactor.mask(&log), None);
}

/// One long value of punctuation cannot hold up a search or an erasure.
#[test]
fn hostile_text_takes_linear_time() {
    let started = std::time::Instant::now();
    for subject in [".".repeat(MAX_SUBJECT_LEN), "a.".repeat(MAX_SUBJECT_LEN / 2), "a:".repeat(MAX_SUBJECT_LEN / 2)] {
        let text = subject.repeat(256);
        SubjectMatcher::new(&subject).unwrap().replace_sure(&text);
        hide_subject(&text, &subject);
        let _ = recover_subject(&text, &subject_sha256("x"), MAX_SUBJECT_LEN);
    }
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
    assert_eq!(recover_subject("aaaa", &subject_sha256("aaaa"), MAX_SUBJECT_LEN + 1), Ok(None));
}
