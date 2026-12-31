//! Finds an erased subject in the free text and JSON of PostgreSQL records and of stored events
//! (NAN-6332).
//!
//! An erasure touches a record only when the whole name, address or host is certainly that person.
//! `bob` is not `bob@corp.local`, and `10.0.0.1` is not `1.10.0.0.1`. What could be someone else
//! stays and is counted.
//!
//! Text is compared as it is stored; JSON is compared by its parsed strings. The one other
//! spelling that counts is `%40` for the `@` of an email address. A match next to `%`, `\` or
//! another escape needs decoding before anybody can say who it is, so it is unclear.
//!
//! The rule is a regular expression because the baseline erasure runs inside SQL. It has to work
//! in PostgreSQL and in the `regex` crate, so it uses no lookaround. nano-spool has the same rule
//! in `storage/gdpr_fit.rs`, and neither crate can use the other. Both are tested against
//! `subject_examples.json`, so that they stay equal.

use super::nanostore_jobs::gdpr_fold;

/// JSON text of `$expr` with its escapes undone: an escaped quote, line break or control character
/// becomes a space (PostgreSQL writes no other escapes), and a real backslash becomes `chr(1)`, so
/// that the `n` in `CORP\\nalice` is not taken for a line break.
macro_rules! json_text_sql {
    ($expr:literal) => {
        concat!(
            "regexp_replace(replace(lower((", $expr, ")::text), '\\\\', chr(1)), '\\\\(u00[01][0-9a-f]|[nrtbf\"])', ' ', 'g')"
        )
    };
}
pub(super) use json_text_sql;

/// Stands for a backslash of JSON text, see [`json_text_sql`].
const BACKSLASH: char = '\u{1}';

/// Non-ASCII characters that may continue a word: letters, marks, digits, joiners and invisible
/// characters. The rest (quotes, dashes, spaces, CJK punctuation, emoji) ends a word.
const OTHER_WORD: &str = "\u{aa}\u{ad}\u{b5}\u{ba}\u{c0}-\u{1fff}\u{200c}\u{200d}\u{2010}\u{2011}\u{2060}\
    \u{20d0}-\u{20ff}\u{2c00}-\u{2dff}\u{3005}-\u{3007}\u{3021}-\u{302f}\u{3031}-\u{fe0f}\u{fe20}-\u{fe2f}\
    \u{fe70}-\u{fefc}\u{ff0b}\u{ff0d}\u{ff0e}\u{ff10}-\u{ff19}\u{ff20}-\u{ff3a}\u{ff3f}\u{ff41}-\u{ff5a}\
    \u{ff66}-\u{ffdc}\u{10000}-\u{1efff}\u{20000}-\u{3ffff}\u{2019}";

/// The same next to an IP address: a letter of another script cannot continue an address.
const OTHER_WORD_IP: &str =
    "\u{ad}\u{200c}\u{200d}\u{2010}\u{2011}\u{2019}\u{2060}\u{ff0b}\u{ff0d}\u{ff0e}\u{ff10}-\u{ff19}\u{ff20}\u{ff3f}";

fn escape(subject: &str) -> String {
    let mut out = String::with_capacity(subject.len() + 8);
    for ch in subject.chars() {
        if matches!(
            ch,
            '\\' | '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// The subject and, for an email address, its spelling in a URL.
fn raw_spellings(subject: &str) -> String {
    let plain = escape(subject);
    match subject.contains('@') {
        true => format!("({plain}|{})", escape(&subject.replace('@', "%40"))),
        false => plain,
    }
}

/// A regular expression that finds `subject_lower` in lowercase text where it is certainly the
/// whole name or address. Returns `""` when `subject_lower` is blank.
pub(crate) fn build_gdpr_token_boundary_regex(subject_lower: &str) -> String {
    token_boundary_regex(subject_lower, "", "")
}

/// [`build_gdpr_token_boundary_regex`] with `open` and `close` around the subject itself.
fn token_boundary_regex(subject_lower: &str, open: &str, close: &str) -> String {
    let subject = subject_lower.trim();
    if subject.is_empty() {
        return String::new();
    }
    let is_ip = subject.parse::<std::net::IpAddr>().is_ok();
    let has_colon = subject.contains(':');
    let other = if is_ip { OTHER_WORD_IP } else { OTHER_WORD };

    let mut before = vec![
        "^".to_string(),
        format!("[^a-z0-9_.@+$'%;:\\\\{BACKSLASH}{other}-]"),
        // `;`, but not the end of an HTML character reference (`&#64;`).
        "(^|[^0-9a-f]|(^|[^#x0-9a-f])[0-9a-f]+);".to_string(),
        // `root@web-1` belongs to an account name, `root@10.0.0.1` names the host for certain.
        if is_ip { "@" } else { "(^|[ \t\r\n\"(\\[{<,;:=])@" }.to_string(),
    ];
    if is_ip || has_colon {
        // A label (`src:10.0.0.1`, `rule::v1::10.0.0.1`), not the start of an IPv6 address.
        before.push("([g-z_][a-z0-9_]*|[0-9a-f]{5})::?|(^|[^a-z0-9_:]):".to_string());
        if !has_colon {
            before.push("(^|[^a-z0-9_:])(::ffff:|([0-9a-f]{1,4}:){1,5})".to_string());
        }
    } else {
        before.push(":".to_string());
    }

    let colon = if has_colon { ":" } else { "" };
    let mut after = vec![
        "$".to_string(),
        format!("[^a-z0-9_.@+$'%&\\\\{BACKSLASH}{colon}{other}-]"),
        "&($|[^#])".to_string(),
    ];
    if has_colon {
        after.push(":($|[^a-z0-9_:]|[0-9a-f]{0,4}[g-z_]|[0-9a-f]{5})".to_string());
    }
    format!(
        "({})(['\u{2019}+-]|\\.\\.+)*{open}{}{close}(['\u{2019}]s)?[.'\u{2019}+-]*({})",
        before.join("|"),
        raw_spellings(subject),
        after.join("|"),
    )
}

/// Finds `subject_lower` where it stands apart from ASCII letters and digits, clear or not. What
/// this finds after an erasure was left because it could be someone else.
pub(super) fn build_possible_match_regex(subject_lower: &str) -> String {
    let subject = subject_lower.trim();
    if subject.is_empty() {
        return String::new();
    }
    let escapes = format!("[\\\\{BACKSLASH}]([nrt]|u[0-9a-f]{{4}})|%[0-9a-f]{{2}}");
    let spellings = escape(subject).replace('@', "(@|%(25)?40|\\\\u0040)");
    format!("(^|[^a-z0-9]|{escapes}){spellings}($|[^a-z0-9])")
}

/// How well a text or an event fits the subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SubjectFit {
    /// The subject is not in it.
    Other,
    /// It could be someone else. An erasure leaves it and counts it.
    Unclear,
    /// Certainly the subject.
    Sure,
}

/// Tells what an erasure of one subject selects.
pub(crate) struct SubjectMatcher {
    subject: String,
    folded: String,
    sure: regex::Regex,
    possible: regex::Regex,
    possible_folded: regex::Regex,
}

impl SubjectMatcher {
    pub(crate) fn new(subject: &str) -> Result<Self, regex::Error> {
        let subject = subject.trim().to_ascii_lowercase();
        let folded = gdpr_fold(&subject);
        Ok(Self {
            sure: regex::Regex::new(&token_boundary_regex(&subject, "(?P<subject>", ")"))?,
            possible: regex::Regex::new(&build_possible_match_regex(&subject))?,
            possible_folded: regex::Regex::new(&build_possible_match_regex(&folded))?,
            subject,
            folded,
        })
    }

    /// The fit of raw text, or of one string of parsed JSON.
    pub(crate) fn text_fit(&self, text: &str) -> SubjectFit {
        if self.subject.is_empty() {
            return SubjectFit::Other;
        }
        let lower = text.to_ascii_lowercase();
        if lower.trim() == self.subject || self.sure.is_match(&lower) {
            return SubjectFit::Sure;
        }
        let folded = gdpr_fold(text);
        // The whole value is the same IPv6 address in another notation.
        if folded == self.folded && lower.trim().parse::<std::net::Ipv6Addr>().is_ok() {
            return SubjectFit::Sure;
        }
        if self.possible.is_match(&lower) || self.possible_folded.is_match(&folded) {
            return SubjectFit::Unclear;
        }
        SubjectFit::Other
    }

    /// `text` with the subject replaced wherever it is certain, or `None` when it is nowhere.
    pub(super) fn replace_sure(&self, text: &str) -> Option<String> {
        if self.text_fit(text) != SubjectFit::Sure {
            return None;
        }
        // The delimiter of one match can be needed for the next one (`bob;bob`), so look again.
        const PASSES: usize = 3;
        let mut out = text.to_string();
        for _ in 0..PASSES {
            let lower = out.to_ascii_lowercase();
            let mut ranges = Vec::new();
            let mut from = 0;
            while let Some(found) =
                self.sure.captures_at(&lower, from).and_then(|found| found.name("subject"))
            {
                ranges.push((found.start(), found.end()));
                from = found.end();
            }
            if ranges.is_empty() {
                // The whole text is the same address in another notation.
                break;
            }
            out = super::subject_text::replace_ranges(&out, &ranges);
            if self.text_fit(&out) != SubjectFit::Sure {
                return Some(out);
            }
        }
        Some(crate::search::external_executor::GDPR_REDACTED_PLACEHOLDER.to_string())
    }

    /// The best fit of the values and keys of parsed JSON.
    pub(crate) fn json_fit(&self, value: &serde_json::Value) -> SubjectFit {
        use serde_json::Value;
        let best = |fits: &mut dyn Iterator<Item = SubjectFit>| {
            let mut best = SubjectFit::Other;
            for fit in fits {
                best = best.max(fit);
                if best == SubjectFit::Sure {
                    break;
                }
            }
            best
        };
        match value {
            Value::String(s) => self.text_fit(s),
            Value::Number(n) if n.to_string() == self.subject => SubjectFit::Sure,
            Value::Array(items) => best(&mut items.iter().map(|v| self.json_fit(v))),
            Value::Object(map) => {
                best(&mut map.iter().map(|(k, v)| self.text_fit(k).max(self.json_fit(v))))
            }
            _ => SubjectFit::Other,
        }
    }

    /// What to search for: an event is a candidate when it has every piece of one of these lists.
    /// The search finds a piece of text anywhere, and [`Self::in_event`] decides.
    pub(super) fn search_pieces(&self) -> Vec<Vec<String>> {
        let mut out = vec![vec![self.subject.clone()], vec![self.folded.clone()]];
        if let Ok(std::net::IpAddr::V6(v6)) = self.subject.parse() {
            // `2001:db8::1` can also be written `2001:0db8:0:0:0:0:0:1`. Each spelling has every
            // group that is not zero, and a colon after it unless it is the last one.
            let groups = v6.segments();
            out.extend([":", "%3a"].map(|colon| {
                (0..8)
                    .filter(|i| groups[*i] != 0)
                    .map(|i| format!("{:x}{}", groups[i], if i < 7 { colon } else { "" }))
                    .collect()
            }));
        }
        if self.subject.contains('@') {
            out.push(vec![self.subject.replace('@', "%40")]);
            out.push(vec![self.subject.replace('@', "\\u0040")]);
        }
        out.retain(|pieces| !pieces.is_empty());
        out.sort();
        out.dedup();
        out
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// (subject, text, `sure` | `unclear` | `other`). nano-spool is tested against the same file.
    pub(in crate::gdpr) fn examples() -> Vec<(String, String, String)> {
        serde_json::from_str(include_str!("subject_examples.json")).unwrap()
    }

    #[test]
    fn shared_examples() {
        let mut wrong = Vec::new();
        for (subject, text, want) in examples() {
            let got = match SubjectMatcher::new(&subject).unwrap().text_fit(&text) {
                SubjectFit::Sure => "sure",
                SubjectFit::Unclear => "unclear",
                SubjectFit::Other => "other",
            };
            if got != want {
                wrong.push(format!("{subject:?} in {text:?}: {got}, not {want}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        assert_eq!(build_gdpr_token_boundary_regex("  "), "");
    }
}
