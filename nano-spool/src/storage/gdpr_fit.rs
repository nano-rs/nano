//! Whether a piece of text that looks like an erased GDPR subject is really that subject
//! (NAN-6332).
//!
//! An erasure deletes or rewrites stored records and cannot be undone. So it only touches a
//! record when the whole name, address or host is certainly that person. `alice@corp.local` is
//! not `mary.alice@corp.local`, `10.0.0.1` is not `1.10.0.0.1`, and the user `bob` is not
//! `bob@corp.local`. A match that could belong to someone else stays and is counted, so that a
//! person can look at it.
//!
//! Every stored surface (hot segments, WAL replay, cold objects, prevalence, the entity
//! directory, the behavior ledger and OTel data) decides through [`subject_fit`].
//!
//! Text is compared as it is stored. The one other spelling that counts is `%40` for the `@` of an
//! email address. A match next to `%`, `\` or another escape needs decoding before anybody can
//! say who it is, so it is unclear.
//!
//! nanosiem-core has the same rule as a regular expression for SQL (`gdpr/subject_fit.rs`), and
//! neither crate can use the other. Both are tested against
//! `nanosiem-core/src/gdpr/subject_examples.json`, so that they stay equal.

use std::net::{IpAddr, Ipv4Addr};

/// How well a stretch of text fits an erased subject. Ordered: the best fit wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Fit {
    /// Another word, or no match.
    No,
    /// Could be someone else. An erasure leaves it and counts it.
    Unclear,
    /// Certainly the subject.
    Exact,
}

/// The best fit of `fits`; stops at the first exact one.
pub(crate) fn best_fit(fits: impl IntoIterator<Item = Fit>) -> Fit {
    let mut best = Fit::No;
    for f in fits {
        best = best.max(f);
        if best == Fit::Exact {
            break;
        }
    }
    best
}

/// A longer run of joiners (`-----`) is a drawn line, not part of a name. The cap also keeps the
/// walk constant per match.
const MAX_JOINERS: usize = 8;

/// One character next to a match.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unit {
    Char(char),
    /// A piece of an escape (`%20`, `\n`, `\u0040`, `&#64;`).
    Encoded,
}

fn all_hex(b: &[u8]) -> bool {
    b.iter().all(u8::is_ascii_hexdigit)
}

/// The character that ends at `at`, and where it starts.
fn unit_before(hay: &str, at: usize) -> Option<(Unit, usize)> {
    let b = hay.as_bytes();
    let c = hay[..at].chars().next_back()?;
    let encoded = matches!(c, '%' | '\\')
        || (at >= 3 && b[at - 3] == b'%' && all_hex(&b[at - 2..at]))
        || (at >= 6
            && b[at - 6] == b'\\'
            && b[at - 5].eq_ignore_ascii_case(&b'u')
            && all_hex(&b[at - 4..at]))
        || (at >= 2 && b[at - 2] == b'\\' && matches!(c.to_ascii_lowercase(), 'n' | 'r' | 't'))
        || (c == ';' && ends_html_reference(&b[..at - 1]));
    let unit = if encoded { Unit::Encoded } else { Unit::Char(c) };
    Some((unit, at - c.len_utf8()))
}

/// Whether `b` ends with `&#64` or `&#x40`, the start of an HTML character reference.
fn ends_html_reference(b: &[u8]) -> bool {
    let digits = b
        .iter()
        .rev()
        .take(8)
        .take_while(|c| c.is_ascii_hexdigit() || c.eq_ignore_ascii_case(&b'x'))
        .count();
    digits > 0 && b[..b.len() - digits].ends_with(b"&#")
}

/// The character that starts at `at`, and where it ends.
fn unit_after(hay: &str, at: usize) -> Option<(Unit, usize)> {
    let c = hay[at..].chars().next()?;
    let encoded = matches!(c, '%' | '\\') || hay[at..].starts_with("&#");
    let unit = if encoded { Unit::Encoded } else { Unit::Char(c) };
    Some((unit, at + c.len_utf8()))
}

/// What a character next to a match does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    /// An ASCII letter or digit: the match is a piece of another word.
    Word,
    /// Could continue the word.
    MaybeWord,
    /// Joins name parts when a word follows (`mary.alice`, `bob-pc`, `alice+tag`, `o'brien`).
    Joiner(char),
    /// Ends a word.
    Boundary,
}

fn role(unit: Unit, subject_is_ip: bool) -> Role {
    let c = match unit {
        Unit::Encoded => return Role::MaybeWord,
        Unit::Char(c) => c,
    };
    match c {
        c if c.is_ascii_alphanumeric() => Role::Word,
        '_' | '\u{ff3f}' => Role::MaybeWord,
        '.' | '\u{ff0e}' => Role::Joiner('.'),
        '-' | '\u{ff0d}' | '\u{2010}' | '\u{2011}' => Role::Joiner('-'),
        '@' | '\u{ff20}' => Role::Joiner('@'),
        '+' | '\u{ff0b}' => Role::Joiner('+'),
        '$' | '\u{ff04}' => Role::Joiner('$'),
        '\'' | '\u{2019}' => Role::Joiner('\''),
        c if c.is_ascii() => Role::Boundary,
        // Soft hyphen, zero-width joiners and word joiner are invisible inside a word.
        '\u{ad}' | '\u{200c}' | '\u{200d}' | '\u{2060}' => Role::MaybeWord,
        // No script writes an address with letters, but digits of any script may continue it.
        c if c.is_alphabetic() && subject_is_ip => Role::Boundary,
        c if c.is_alphanumeric() || unicode_normalization::char::is_combining_mark(c) => {
            Role::MaybeWord
        }
        _ => Role::Boundary,
    }
}

/// Cheap test for a scan over every position: no subject starts at `at`, clear or not.
pub(crate) fn inside_ascii_word(hay: &str, at: usize) -> bool {
    let b = hay.as_bytes();
    at > 0
        && b[at - 1].is_ascii_alphanumeric()
        && !(at >= 2 && b[at - 2] == b'\\')
        && !(at >= 3 && b[at - 3] == b'%')
        && !(at >= 6 && b[at - 6] == b'\\')
}

/// How well `hay[start..end]`, which equals an erased subject, stands alone in `hay`.
pub(crate) fn subject_fit(hay: &str, start: usize, end: usize) -> Fit {
    let subject = &hay[start..end];
    let ip: Option<IpAddr> = subject.parse().ok();
    match start_fit(hay, start, subject, ip) {
        Fit::No => Fit::No,
        left => left.min(end_fit(hay, end, subject, ip)),
    }
}

fn start_fit(hay: &str, start: usize, subject: &str, ip: Option<IpAddr>) -> Fit {
    let b = hay.as_bytes();
    let Some((unit, mut at)) = unit_before(hay, start) else {
        return Fit::Exact;
    };
    match role(unit, ip.is_some()) {
        Role::Word => return Fit::No,
        Role::MaybeWord => return Fit::Unclear,
        Role::Boundary => {
            if unit == Unit::Char(':') && !colon_before_is_label(b, at, subject, ip) {
                return Fit::Unclear;
            }
            return Fit::Exact;
        }
        Role::Joiner('@') if ip.is_none() => {
            // `ssh root@web-1` or `mary@corp.local`: part of an account name.
            return match unit_before(hay, at) {
                None => Fit::Exact,
                Some((Unit::Char(c), _)) if c.is_whitespace() || "\"([{<,;:=".contains(c) => Fit::Exact,
                _ => Fit::Unclear,
            };
        }
        Role::Joiner('@') => return Fit::Exact,
        // `$bob` is a variable or a hidden share.
        Role::Joiner('$') => return Fit::Unclear,
        // `.corp.local` stands for every host below it.
        Role::Joiner('.') if !hay[..at].ends_with('.') => return Fit::Unclear,
        Role::Joiner(_) => {}
    }
    for _ in 0..MAX_JOINERS {
        let Some((unit, next)) = unit_before(hay, at) else {
            return Fit::Exact;
        };
        match role(unit, ip.is_some()) {
            Role::Joiner(_) => at = next,
            Role::Boundary => return Fit::Exact,
            Role::Word | Role::MaybeWord => return Fit::Unclear,
        }
    }
    Fit::Exact
}

fn end_fit(hay: &str, end: usize, subject: &str, ip: Option<IpAddr>) -> Fit {
    let b = hay.as_bytes();
    let Some((unit, mut at)) = unit_after(hay, end) else {
        return Fit::Exact;
    };
    match role(unit, ip.is_some()) {
        Role::Word => return Fit::No,
        // `bob@` starts an address; `bob$` is a computer account.
        Role::MaybeWord | Role::Joiner('@') | Role::Joiner('$') => return Fit::Unclear,
        Role::Boundary => {
            let v6_goes_on = unit == Unit::Char(':')
                && subject.contains(':')
                && (b.get(at) == Some(&b':') || is_hextet(word_at(&b[at..])));
            return if v6_goes_on { Fit::Unclear } else { Fit::Exact };
        }
        // `bob's`
        Role::Joiner('\'') if b.get(at).is_some_and(|c| c.eq_ignore_ascii_case(&b's')) => {
            at += 1;
            if unit_after(hay, at).is_some_and(|(u, _)| role(u, false) == Role::Word) {
                return Fit::Unclear;
            }
        }
        Role::Joiner(_) => {}
    }
    for _ in 0..MAX_JOINERS {
        let Some((unit, next)) = unit_after(hay, at) else {
            return Fit::Exact;
        };
        match role(unit, ip.is_some()) {
            Role::Joiner('@') | Role::Joiner('$') => return Fit::Unclear,
            Role::Joiner(_) => at = next,
            Role::Boundary => return Fit::Exact,
            Role::Word | Role::MaybeWord => return Fit::Unclear,
        }
    }
    Fit::Exact
}

/// The ASCII letters and digits at the start of `b` (five are enough to tell a hextet).
fn word_at(b: &[u8]) -> &[u8] {
    let n = b.iter().take(5).take_while(|c| c.is_ascii_alphanumeric()).count();
    &b[..n]
}

fn is_hextet(word: &[u8]) -> bool {
    (1..=4).contains(&word.len()) && word.iter().all(u8::is_ascii_hexdigit)
}

/// Whether the `:` at `colon`, right before the subject, ends a label (`src:10.0.0.1`) and is not
/// a part of a longer IPv6 address.
fn colon_before_is_label(b: &[u8], colon: usize, subject: &str, ip: Option<IpAddr>) -> bool {
    let v6_or_mac = subject.contains(':');
    if !v6_or_mac && ip.is_none() {
        return true;
    }
    // One or two colons after a word that cannot be part of an address (`src:`, `rule::v1::`).
    let double = colon > 0 && b[colon - 1] == b':';
    let word_end = if double { colon - 1 } else { colon };
    let word = b[..word_end]
        .iter()
        .rev()
        .take(5)
        .take_while(|c| c.is_ascii_alphanumeric())
        .count();
    let word = &b[word_end - word..word_end];
    if word.is_empty() {
        // A colon that stands alone. `::` in front starts an address, or continues one.
        if !double {
            return true;
        }
    } else if !is_hextet(word) {
        return true;
    }
    if v6_or_mac {
        return false;
    }
    // An IPv4 address can be the tail of an IPv6 one. Only the mapped form names the same host.
    let run = b[..=colon]
        .iter()
        .rev()
        .take(40)
        .take_while(|c| c.is_ascii_hexdigit() || **c == b':')
        .count();
    let run: String = b[colon + 1 - run..=colon].iter().map(|c| char::from(*c)).collect();
    let v6_like = run.contains("::") || run.matches(':').count() >= 6;
    !v6_like || format!("{run}{subject}").parse::<std::net::Ipv6Addr>().is_ok_and(|v6| {
        v6.to_ipv4_mapped() == subject.parse::<Ipv4Addr>().ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fit(text: &str, subject: &str) -> Fit {
        best_fit(
            text.match_indices(subject)
                .map(|(i, m)| subject_fit(text, i, i + m.len())),
        )
    }

    /// The same table is the test of nanosiem-core's rule.
    #[test]
    fn shared_examples() {
        let core = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../nanosiem-core");
        if !core.is_dir() {
            // The standalone nano-rs/spool mirror.
            eprintln!("skipped: nanosiem-core with the shared examples is not in this checkout");
            return;
        }
        let path = core.join("src/gdpr/subject_examples.json");
        let json = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let examples: Vec<(String, String, String)> = serde_json::from_str(&json).unwrap();
        let mut wrong = Vec::new();
        for (subject, text, want) in &examples {
            for hashed in [false, true] {
                let got = match super::super::live_store::gdpr_text_fit_for_tests(subject, text, hashed) {
                    Fit::Exact => "sure",
                    Fit::Unclear => "unclear",
                    Fit::No => "other",
                };
                if got != want {
                    wrong.push(format!("{subject:?} in {text:?} (hashed: {hashed}): {got}, not {want}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn labels_before_an_address() {
        for (text, subject, want) in [
            ("rule::v1::10.0.0.1", "10.0.0.1", Fit::Exact),
            ("rule::v1::2001:db8::1", "2001:db8::1", Fit::Exact),
            ("src:2001:db8::1", "2001:db8::1", Fit::Exact),
            ("12:30:10.0.0.1", "10.0.0.1", Fit::Exact),
            ("::ffff:10.0.0.1", "10.0.0.1", Fit::Exact),
            ("2001:db8::10.0.0.1", "10.0.0.1", Fit::Unclear),
            ("1::2001:db8::1", "2001:db8::1", Fit::Unclear),
            ("1:2:db8::1", "db8::1", Fit::Unclear),
        ] {
            assert_eq!(fit(text, subject), want, "{text}");
        }
    }

    #[test]
    fn text_in_other_scripts() {
        assert_eq!(fit("\u{5c71}\u{7530}\u{3001}ok", "\u{5c71}\u{7530}"), Fit::Exact);
        assert_eq!(fit("\u{5c71}\u{7530}\u{592a}\u{90ce}", "\u{5c71}\u{7530}"), Fit::Unclear);
        assert_eq!(fit("\u{304b}\u{3089}10.0.0.1\u{3078}", "10.0.0.1"), Fit::Exact);
        assert_eq!(fit("\u{304b}\u{3089}bob\u{3078}", "bob"), Fit::Unclear);
        assert_eq!(fit("10.0.0.1\u{ff15}", "10.0.0.1"), Fit::Unclear);
        assert_eq!(fit("bob\u{200d}x", "bob"), Fit::Unclear);
    }

    /// Walks over long runs of joiners and hex digits stay bounded.
    #[test]
    fn long_runs_are_cheap_and_never_panic() {
        for filler in ["-", ".", ":", "a:", "\\", "%4", "\u{e9}", "'"] {
            let run = filler.repeat(200_000 / filler.len());
            let text = format!("{run}bob{run}");
            let started = std::time::Instant::now();
            for at in (0..text.len()).filter(|i| text.is_char_boundary(*i)) {
                if !inside_ascii_word(&text, at) && text.is_char_boundary((at + 3).min(text.len())) {
                    let _ = subject_fit(&text, at, (at + 3).min(text.len()));
                }
            }
            assert!(started.elapsed().as_secs() < 20, "{filler:?}");
        }
    }
}
