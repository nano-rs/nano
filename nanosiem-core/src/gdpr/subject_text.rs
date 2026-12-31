//! Hides erased subjects in what a search shows, and finds them when only their hash is left
//! (NAN-6331).
//!
//! Two questions are kept apart. **Masking** a text changes nothing that is stored, so it goes
//! far: it hides all that an erasure calls sure or unclear, also when that hides a part of
//! someone else's name. **Dropping** a record takes it away from the reader, so it needs the
//! strict rule of [`super::subject_fit`].

use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use super::nanostore_jobs::gdpr_fold;
use super::subject_fit::{SubjectFit, SubjectMatcher};
use crate::search::external_executor::{GdprTombstone, GDPR_REDACTED_PLACEHOLDER};

/// Longest subject that an erasure takes.
pub(crate) const MAX_SUBJECT_LEN: usize = 512;

/// How much one text may cost when only hashes are left: one for each 64 bytes hashed and for
/// each piece tried as an address. A text over the limit is hidden as a whole.
const MAX_SEARCH_COST: usize = 100_000;

/// Whether a text up to here ends with an escape (`%2F`, `\n`, `\u0022`), which is no letter.
fn ends_with_escape(before: &[u8]) -> bool {
    let hex = |part: &[u8]| part.iter().all(u8::is_ascii_hexdigit);
    matches!(before, [.., b'\\' | 1, b'n' | b'r' | b't'])
        || matches!(before, [.., b'%', a, b] if hex(&[*a, *b]))
        || matches!(before, [.., b'\\' | 1, b'u', a, b, c, d] if hex(&[*a, *b, *c, *d]))
}

/// Whether `text[start..end]` stands apart from ASCII letters and digits.
fn stands_apart(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    (start == 0 || !bytes[start - 1].is_ascii_alphanumeric() || ends_with_escape(&bytes[..start]))
        && (end == bytes.len() || !bytes[end].is_ascii_alphanumeric())
}

/// A letter or accent that continues a Latin, Greek or Cyrillic word: `mar` is not in `maría`.
/// Scripts without spaces between words do end a name (`用户bob登录`).
fn continues_word(ch: char) -> bool {
    matches!(ch, '\u{300}'..='\u{36f}')
        || (matches!(ch, '\u{80}'..='\u{52f}' | '\u{1e00}'..='\u{1fff}') && ch.is_alphabetic())
}

/// How an `@` can be written in lowercase text that is encoded.
const ENCODED_AT: [&str; 3] = ["%2540", "%40", "\\u0040"];

/// Where `subject` stands apart in `text`, also with an encoded `@`. Both are lowercase.
fn find_subject(text: &str, subject: &str) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    if subject.is_empty() {
        return found;
    }
    let is_ip = subject.parse::<std::net::IpAddr>().is_ok();
    let is_alone = |start: usize, end: usize| {
        stands_apart(text, start, end)
            && (is_ip
                || !(text[..start].chars().next_back().is_some_and(continues_word)
                    || text[end..].chars().next().is_some_and(continues_word)))
    };
    let mut spellings = vec![subject.to_string()];
    if subject.contains('@') {
        spellings.extend(ENCODED_AT.map(|at| subject.replace('@', at)));
    }
    for spelling in spellings {
        let mut from = 0;
        while let Some(at) = text[from..].find(&spelling) {
            let (start, end) = (from + at, from + at + spelling.len());
            let is_match = is_alone(start, end);
            if is_match {
                found.push((start, end));
            }
            // The next match can overlap one that does not stand apart.
            let first = text[start..].chars().next().map_or(1, char::len_utf8);
            from = if is_match { end } else { start + first };
        }
    }
    found.sort_unstable();
    found.dedup_by(|next, last| next.0 < last.1);
    found
}

/// Runs that can be or have an IPv6 address, with their start. Dots belong to an IPv4 part
/// (`::ffff:10.0.0.1`).
fn address_runs(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let ends_run = |ch: char| !(ch.is_ascii_hexdigit() || matches!(ch, ':' | '.'));
    let mut start = 0;
    text.split_inclusive(ends_run)
        .map(move |part| {
            let run = part.trim_end_matches(ends_run);
            start += part.len();
            (start - part.len(), run)
        })
        .filter(|(_, run)| run.matches(':').nth(1).is_some())
}

/// The first IPv6 address that `is_subject` accepts at each place of `text`, in any notation.
fn find_ipv6(text: &str, mut is_subject: impl FnMut(&str) -> bool) -> Vec<(usize, usize)> {
    const LONGEST: usize = 45;
    let mut found: Vec<(usize, usize)> = Vec::new();
    for (offset, run) in address_runs(text) {
        // An address can stand behind a label (`src:`), before a port or at the end of a
        // sentence, so try each group.
        let bytes = run.as_bytes();
        let is_edge = |at: usize| {
            at == 0 || at == run.len() || [bytes[at - 1], bytes[at]].iter().any(|b| b":.".contains(b))
        };
        let mut start = 0;
        while start < run.len() {
            let is_start =
                is_edge(start) || ends_with_escape(&text.as_bytes()[..offset + start]);
            let end = (start + 2..=run.len().min(start + LONGEST))
                .rev()
                .filter(|&end| is_start && is_edge(end))
                .find(|&end| is_subject(&run[start..end]));
            if let Some(end) = end {
                found.push((offset + start, offset + end));
            }
            start = end.unwrap_or(start + 1);
        }
    }
    found
}

/// `text` with the given pieces replaced by the placeholder.
pub(super) fn replace_ranges(text: &str, ranges: &[(usize, usize)]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for &(start, end) in ranges {
        out.push_str(&text[last..start]);
        out.push_str(GDPR_REDACTED_PLACEHOLDER);
        last = end;
    }
    out.push_str(&text[last..]);
    out
}

/// Whether [`gdpr_fold`] can bring out a subject that the text does not show as it is.
fn can_be_encoded(text: &str) -> bool {
    !text.is_ascii()
        || text.contains(['%', '\\', '\n', '\t', '\r'])
        || text.contains("  ")
        || address_runs(text).next().is_some()
}

/// `text` with every possible mention of `subject` hidden, or `None` when there is none. An
/// encoded mention hides the whole word, or the whole text if it is not within one word.
fn hide_subject(text: &str, subject: &str) -> Option<String> {
    let subject = subject.trim().to_ascii_lowercase();
    if subject.is_empty() {
        return None;
    }
    let folded_subject = gdpr_fold(&subject);
    let encoded = |part: &str| !find_subject(&gdpr_fold(part), &folded_subject).is_empty();

    let mut out = replace_ranges(text, &find_subject(&text.to_ascii_lowercase(), &subject));
    if let Ok(subject) = folded_subject.parse::<Ipv6Addr>() {
        let ranges = find_ipv6(&out, |part| part.parse() == Ok(subject));
        out = replace_ranges(&out, &ranges);
    }
    if can_be_encoded(&out) && encoded(&out) {
        out = out
            .split_inclusive(char::is_whitespace)
            .map(|word| match encoded(word) {
                true => {
                    let space = &word[word.trim_end().len()..];
                    format!("{GDPR_REDACTED_PLACEHOLDER}{space}")
                }
                false => word.to_string(),
            })
            .collect();
        if encoded(&out) {
            return Some(GDPR_REDACTED_PLACEHOLDER.to_string());
        }
    }
    (out != text).then_some(out)
}

/// The forms of a text in which a hash can be found, each made once.
struct Forms<'a> {
    text: &'a str,
    lower: String,
    folded: Option<String>,
}

impl<'a> Forms<'a> {
    fn new(text: &'a str) -> Self {
        let folded = can_be_encoded(text).then(|| gdpr_fold(text));
        Self { text, lower: text.to_ascii_lowercase(), folded }
    }

    /// Whether `subject` is anywhere in the text. Quick, and never misses one that is there.
    fn may_have(&self, subject: &str, folded_subject: &str) -> bool {
        // The `@` can be encoded, so look for the part before it.
        let name = |full: &'_ str| full.split('@').next().filter(|name| !name.is_empty()).unwrap_or(full).to_string();
        self.lower.contains(&name(subject))
            || self.folded.as_ref().is_some_and(|folded| folded.contains(&name(folded_subject)))
            || (folded_subject.contains(':') && address_runs(self.text).next().is_some())
    }

    fn each(&self, mut visit: impl FnMut(&str)) {
        visit(&self.lower);
        // Folding can join an accent to the last letter of a name, so an `@` is also decoded alone.
        if ENCODED_AT.iter().any(|at| self.lower.contains(at)) {
            visit(&ENCODED_AT.iter().fold(self.lower.clone(), |text, at| text.replace(at, "@")));
        }
        let Some(folded) = self.folded.as_ref().filter(|folded| **folded != self.lower) else {
            return;
        };
        visit(folded);
        // `%2540` is a `%40` that was encoded again.
        if folded.contains(['%', '\\']) {
            let twice = gdpr_fold(folded);
            if twice != *folded {
                visit(&twice);
            }
        }
        // Bad percent codes stop the folding of a text, so its words are folded one by one as well.
        if folded.contains('%') {
            for word in self.text.split_whitespace().filter(|word| word.contains(['%', '\\'])) {
                visit(&gdpr_fold(&gdpr_fold(word)));
            }
        }
    }
}

/// Subjects of finished erasures, by the length and SHA-256 of their folded form (see
/// [`super::nanostore_jobs::subject_sha256`]).
#[derive(Default)]
struct FinishedSubjects {
    by_len: HashMap<usize, HashSet<[u8; 32]>>,
    has_ipv6: bool,
}

/// A text would cost more to search than [`MAX_SEARCH_COST`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TooCostly;

impl FinishedSubjects {
    fn add(&mut self, len: usize, sha256: &str, can_be_ipv6: bool) {
        let mut hash = [0; 32];
        if (1..=MAX_SUBJECT_LEN).contains(&len) && hex::decode_to_slice(sha256, &mut hash).is_ok() {
            self.by_len.entry(len).or_default().insert(hash);
            self.has_ipv6 |= can_be_ipv6;
        }
    }

    fn has(&self, part: &str, cost: &mut usize) -> bool {
        let Some(hashes) = self.by_len.get(&part.len()) else {
            return false;
        };
        *cost += 1 + part.len() / 64;
        hashes.contains(&<[u8; 32]>::from(Sha256::digest(part.as_bytes())))
    }

    /// Every subject that stands as a word of its own in one of the forms.
    fn find(&self, forms: &Forms<'_>) -> Result<Vec<String>, TooCostly> {
        let mut found: Vec<String> = Vec::new();
        let mut cost = 0;
        if self.by_len.is_empty() {
            return Ok(found);
        }
        forms.each(|form| {
            if self.has_ipv6 {
                find_ipv6(form, |part| {
                    cost += 1;
                    if cost > MAX_SEARCH_COST {
                        return false;
                    }
                    let Ok(address) = part.parse::<Ipv6Addr>() else {
                        return false;
                    };
                    let address = address.to_string();
                    let is_subject = self.has(&address, &mut cost);
                    if is_subject && !found.contains(&address) {
                        found.push(address);
                    }
                    is_subject
                });
            }
            // No name, address or email has one of these, so a subject lies between two of them.
            let ends_run = |ch: char| {
                ch.is_ascii_control() || matches!(ch, '"' | '\\' | '\'' | ',' | ';' | ':' | '<' | '>' | '(' | ')' | '[' | ']' | '*' | '?')
            };
            let mut offset = 0;
            for part in form.split_inclusive(ends_run) {
                let run_end = offset + part.trim_end_matches(ends_run).len();
                for start in offset..run_end {
                    if cost > MAX_SEARCH_COST {
                        return;
                    }
                    let is_start = form.is_char_boundary(start) && stands_apart(form, start, form.len());
                    if !is_start {
                        continue;
                    }
                    for &len in self.by_len.keys() {
                        let end = start + len;
                        if end <= run_end
                            && form.is_char_boundary(end)
                            && (end == form.len() || !form.as_bytes()[end].is_ascii_alphanumeric())
                            && self.has(&form[start..end], &mut cost)
                            && !found.iter().any(|known| known == &form[start..end])
                        {
                            found.push(form[start..end].to_string());
                        }
                    }
                }
                offset += part.len();
            }
        });
        if cost > MAX_SEARCH_COST {
            return Err(TooCostly);
        }
        Ok(found)
    }
}

/// The subject with this hash and length, if `text` has it as a word of its own. A finished
/// erasure keeps only the hash.
pub(crate) fn recover_subject(
    text: &str,
    sha256: &str,
    len: usize,
) -> Result<Option<String>, TooCostly> {
    let mut finished = FinishedSubjects::default();
    finished.add(len, sha256, true);
    Ok(finished.find(&Forms::new(text))?.into_iter().next())
}

/// A subject whose erasure still runs, or one that a finished erasure left in a text.
struct NamedSubject {
    subject: String,
    folded: String,
    matcher: OnceLock<Option<SubjectMatcher>>,
}

impl NamedSubject {
    fn new(subject: &str) -> Self {
        let subject = subject.trim().to_ascii_lowercase();
        Self { folded: gdpr_fold(&subject), subject, matcher: OnceLock::new() }
    }

    fn is_certain_in(&self, text: &str) -> bool {
        self.matcher
            .get_or_init(|| SubjectMatcher::new(&self.subject).ok())
            .as_ref()
            .is_some_and(|matcher| matcher.text_fit(text) == SubjectFit::Sure)
    }
}

/// The erased subjects of one tenant, ready to search many texts. Make one for a whole response:
/// making it costs more than searching a short text.
pub struct GdprRedactor {
    named: Vec<NamedSubject>,
    finished: FinishedSubjects,
    /// Salted hashes of old requests that have neither the subject nor a job.
    salted: HashSet<String>,
    salt: String,
}

impl GdprRedactor {
    pub fn new(tombstones: &[GdprTombstone], salt: Option<&str>) -> Self {
        let mut redactor = Self {
            named: Vec::new(),
            finished: FinishedSubjects::default(),
            salted: HashSet::new(),
            salt: salt.unwrap_or_default().to_string(),
        };
        for tombstone in tombstones {
            let hash = tombstone.subject_hash.as_deref().unwrap_or_default();
            if !tombstone.subject_identifier.trim().is_empty() {
                redactor.named.push(NamedSubject::new(&tombstone.subject_identifier));
            } else if let Some((len, sha256)) = hash.split_once(':') {
                let is_ip = tombstone.subject_type == "ip";
                redactor.finished.add(len.parse().unwrap_or(0), sha256, is_ip);
            } else if !hash.is_empty() && !redactor.salt.is_empty() {
                redactor.salted.insert(hash.to_string());
            }
        }
        redactor
    }

    pub fn is_empty(&self) -> bool {
        self.named.is_empty() && self.finished.by_len.is_empty() && self.salted.is_empty()
    }

    /// [`Self::mask`] in place.
    pub fn mask_in_place(&self, text: &mut String) {
        if let Some(masked) = self.mask(text) {
            *text = masked;
        }
    }

    /// `text` with every possible mention of an erased subject hidden, or `None` when nothing has
    /// to be hidden. Only for text that is shown: use [`Self::names_subject`] to drop a record.
    pub fn mask(&self, text: &str) -> Option<String> {
        if text.is_empty() {
            return None;
        }
        let forms = Forms::new(text);
        let Ok(found) = self.finished.find(&forms) else {
            return Some(GDPR_REDACTED_PLACEHOLDER.to_string());
        };
        let named = self
            .named
            .iter()
            .filter(|named| forms.may_have(&named.subject, &named.folded))
            .map(|named| named.subject.as_str());
        let mut out = None;
        for subject in named.chain(found.iter().map(String::as_str)) {
            if let Some(hidden) = hide_subject(out.as_deref().unwrap_or(text), subject) {
                out = Some(hidden);
            }
        }
        if !self.salted.is_empty() {
            if self.is_salted(text.trim()) {
                return Some(GDPR_REDACTED_PLACEHOLDER.to_string());
            }
            let current = out.as_deref().unwrap_or(text);
            let ranges: Vec<_> =
                words(current).filter(|&(start, end)| self.is_salted(&current[start..end])).collect();
            if !ranges.is_empty() {
                out = Some(replace_ranges(current, &ranges));
            }
        }
        out.filter(|out| out != text)
    }

    /// Whether `text` certainly names an erased subject. This is the question to ask before a
    /// whole record is dropped: `bob.smith` stays when `bob` was erased.
    pub fn names_subject(&self, text: &str) -> bool {
        if text.is_empty() {
            return false;
        }
        let forms = Forms::new(text);
        self.named
            .iter()
            .any(|named| forms.may_have(&named.subject, &named.folded) && named.is_certain_in(text))
            || self
                .finished
                .find(&forms)
                .unwrap_or_default()
                .iter()
                .any(|subject| NamedSubject::new(subject).is_certain_in(text))
            || (!self.salted.is_empty()
                && (self.is_salted(text.trim())
                    || words(text).any(|(start, end)| self.is_salted(&text[start..end]))))
    }

    fn is_salted(&self, word: &str) -> bool {
        let mut hasher = Sha256::new();
        hasher.update(self.salt.as_bytes());
        hasher.update(word.to_lowercase().as_bytes());
        self.salted.contains(&hex::encode(hasher.finalize()))
    }
}

/// The words of a text, for the salted hashes of old requests.
fn words(text: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    let is_end = |ch: char| {
        ch.is_whitespace()
            || matches!(ch, '=' | '"' | '\'' | ',' | ';' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}')
    };
    let mut end = 0;
    text.split_inclusive(is_end)
        .map(move |part| {
            let start = end;
            end += part.len();
            (start, start + part.trim_end_matches(is_end).len())
        })
        .filter(|(start, end)| start < end)
}

#[cfg(test)]
#[path = "subject_text_tests.rs"]
mod tests;
