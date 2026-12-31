// SPDX-License-Identifier: AGPL-3.0-or-later

//! Hides the identity of rules a caller may not read (NAN-6308).
//!
//! A tenant's own events can be scored by a rule the tenant may not see (a
//! shared rule, for example). The score, count and time belong to the tenant,
//! the rule's name, id and MITRE tags do not. Such entries stay in the answer
//! under [`PLATFORM_RULE_LABEL`].

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use regex::{Regex, RegexBuilder};
use serde_json::Value;
use sqlx::PgExecutor;
use uuid::Uuid;

use super::RuleReadScope;

/// What a caller reads in place of the name of a rule it may not see.
pub const PLATFORM_RULE_LABEL: &str = "Platform rule";

/// How long search reuses one tenant's list of hidden rules.
const CACHE_TTL: Duration = Duration::from_secs(15);

/// The rules one limited caller may not read, by id and by name.
#[derive(Debug, Default)]
pub struct HiddenRules {
    visible_ids: HashSet<Uuid>,
    /// Lower case.
    visible_names: HashSet<String>,
    /// Lower-case ids and names.
    hidden: HashSet<String>,
    /// Any rule id or name inside a longer text. Built on first use: only
    /// search needs it. `None` when it could not be built.
    in_text: OnceLock<Option<Regex>>,
}

fn key(text: &str) -> String {
    text.trim().to_lowercase()
}

impl HiddenRules {
    /// `None` when the caller is not limited: nothing to hide.
    pub async fn load<'e>(
        scope: &RuleReadScope,
        db: impl PgExecutor<'e>,
    ) -> Result<Option<Self>, sqlx::Error> {
        if !scope.is_limited() {
            return Ok(None);
        }
        let rules: Vec<(Uuid, String, Vec<String>)> =
            sqlx::query_as("SELECT id, name, COALESCE(tags, '{}'::text[]) FROM detection_rules")
                .fetch_all(db)
                .await?;
        Ok(Some(Self::from_rules(
            rules.into_iter().map(|(id, name, tags)| (id, name, scope.allows(&tags))),
        )))
    }

    /// `(id, name, readable)` of every rule.
    pub(crate) fn from_rules(rules: impl IntoIterator<Item = (Uuid, String, bool)>) -> Self {
        let mut out = Self::default();
        let mut hidden = Vec::new();
        for (id, name, readable) in rules {
            if readable {
                out.visible_ids.insert(id);
                out.visible_names.insert(key(&name));
            } else {
                hidden.push((id, key(&name)));
            }
        }
        for (id, name) in hidden {
            out.hidden.insert(id.to_string());
            // The caller already knows a name one of its own rules carries.
            if !name.is_empty() && !out.visible_names.contains(&name) {
                out.hidden.insert(name);
            }
        }
        out
    }

    fn build_matcher(&self) -> Option<Regex> {
        // With the caller's own names: "Acme VPN logon" is found before "VPN logon".
        let mut words: Vec<&String> = self.hidden.iter().chain(&self.visible_names).collect();
        words.sort_by_key(|word| std::cmp::Reverse(word.len()));
        let pattern = words.iter().map(|w| regex::escape(w)).collect::<Vec<_>>().join("|");
        RegexBuilder::new(&pattern)
            .case_insensitive(true)
            .size_limit(256 << 20)
            .build()
            .map_err(|error| tracing::error!(%error, "hidden rule matcher not built"))
            .ok()
    }

    /// Whether an entry that names its rule by `id` and `name` must be
    /// relabeled. An id that is no readable rule hides the entry, so a deleted
    /// rule stays hidden too.
    pub fn hides(&self, id: &str, name: &str) -> bool {
        match Uuid::parse_str(id.trim()) {
            Ok(id) => !self.visible_ids.contains(&id),
            Err(_) => self.hides_name(name),
        }
    }

    /// For entries that carry a name only. An unknown name is hidden as well.
    pub fn hides_name(&self, name: &str) -> bool {
        let name = key(name);
        !name.is_empty() && !self.visible_names.contains(&name)
    }

    /// `text` without the hidden names in it; `None` when it has none.
    fn relabel_text(&self, text: &str) -> Option<String> {
        if self.hidden.is_empty() || self.visible_names.contains(&key(text)) {
            return None;
        }
        let Some(matcher) = self.in_text.get_or_init(|| self.build_matcher()) else {
            // The matcher could not be built: withhold any text with a hidden name.
            let text = text.to_lowercase();
            let names_one = self.hidden.iter().any(|word| text.contains(word.as_str()));
            return names_one.then(|| PLATFORM_RULE_LABEL.to_string());
        };
        let mut out = String::new();
        let mut copied = 0;
        for hit in matcher.find_iter(text) {
            let part_of_word = text[..hit.start()].ends_with(char::is_alphanumeric)
                || text[hit.end()..].starts_with(char::is_alphanumeric);
            if part_of_word || !self.hidden.contains(&key(hit.as_str())) {
                continue;
            }
            out.push_str(&text[copied..hit.start()]);
            out.push_str(PLATFORM_RULE_LABEL);
            copied = hit.end();
        }
        (copied > 0).then(|| out + &text[copied..])
    }

    /// Replace the hidden names and ids in every text of `value`, for example in
    /// the message of the caller's own finding.
    pub fn replace_names(&self, value: &mut Value) {
        match value {
            Value::String(text) => {
                if let Some(relabeled) = self.relabel_text(text) {
                    *text = relabeled;
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|item| self.replace_names(item)),
            Value::Object(map) => map.values_mut().for_each(|item| self.replace_names(item)),
            _ => {}
        }
    }

    /// Replace the rule name in `row[field]` if it is hidden.
    pub fn hide_name_at(&self, row: &mut Value, field: &str) {
        if let Some(Value::String(name)) = row.get_mut(field) {
            if self.hides_name(name) {
                *name = PLATFORM_RULE_LABEL.to_string();
            }
        }
    }
}

type Cached = HashMap<String, (Instant, Arc<HiddenRules>)>;

/// [`HiddenRules`] for the search paths, which know the caller by its explicit
/// tenant (`ScopeSet::watch_tenant`) and must not query Postgres per search.
/// `None` when that caller is not limited.
pub async fn hidden_rules_for_tenant(
    tenant: Option<&str>,
    pool: Option<sqlx::PgPool>,
) -> Result<Option<Arc<HiddenRules>>, sqlx::Error> {
    static CACHE: OnceLock<RwLock<Cached>> = OnceLock::new();
    let scope = RuleReadScope::for_caller(tenant);
    let (true, Some(tenant)) = (scope.is_limited(), tenant) else {
        return Ok(None);
    };
    // Without the list of rules every name is hidden.
    let Some(pool) = pool else {
        return Ok(Some(Arc::default()));
    };
    let cache = CACHE.get_or_init(Default::default);
    let tenant = tenant.to_ascii_lowercase();
    let fresh = cache
        .read()
        .ok()
        .and_then(|map| map.get(&tenant).cloned())
        .filter(|(at, _)| at.elapsed() < CACHE_TTL);
    if let Some((_, rules)) = fresh {
        return Ok(Some(rules));
    }
    let Some(rules) = HiddenRules::load(&scope, &pool).await?.map(Arc::new) else {
        return Ok(None);
    };
    if let Ok(mut map) = cache.write() {
        map.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
        map.insert(tenant, (Instant::now(), Arc::clone(&rules)));
    }
    Ok(Some(rules))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const OWN: Uuid = Uuid::from_u128(1);
    const SHARED: Uuid = Uuid::from_u128(2);

    fn rules() -> HiddenRules {
        HiddenRules::from_rules([
            (OWN, "Acme VPN logon".to_string(), true),
            (SHARED, "Shared DCSync".to_string(), false),
            (Uuid::from_u128(3), "acme vpn LOGON".to_string(), false),
        ])
    }

    #[test]
    fn without_a_matcher_the_whole_text_is_withheld() {
        let mut rules = HiddenRules::from_rules([(OWN, "Shared Beacon".to_string(), false)]);
        rules.in_text = OnceLock::from(None);
        for (text, shown) in [("Alert: shared beacon on h1", PLATFORM_RULE_LABEL), ("other", "other")] {
            let mut value = json!(text);
            rules.replace_names(&mut value);
            assert_eq!(value, shown);
        }
    }

    #[test]
    fn a_hidden_rule_is_known_by_id_and_by_name() {
        let rules = rules();
        assert!(!rules.hides(&OWN.to_string(), "anything"));
        assert!(rules.hides(&SHARED.to_string(), "Shared DCSync"));
        assert!(rules.hides(&Uuid::from_u128(9).to_string(), "Deleted rule"));
        assert!(!rules.hides_name("acme vpn logon"), "one of its own rules has this name");
        assert!(rules.hides_name("Shared DCSync"));
        assert!(!rules.hides_name(""));
    }

    #[test]
    fn hidden_names_inside_the_callers_own_finding_are_replaced() {
        let mut row = json!({
            "finding_info.title": "Acme VPN logon", "attacks": ["T1078"], "risk_score": 40,
            "message": "follows shared dcsync, not xShared DCSync",
            "related": [SHARED.to_string(), { "name": "Shared DCSync" }],
        });
        rules().replace_names(&mut row);
        assert_eq!(row, json!({
            "finding_info.title": "Acme VPN logon", "attacks": ["T1078"], "risk_score": 40,
            "message": "follows Platform rule, not xShared DCSync",
            "related": [PLATFORM_RULE_LABEL, { "name": PLATFORM_RULE_LABEL }],
        }));
    }

    #[test]
    fn a_hidden_name_inside_the_callers_own_rule_name_stays() {
        let rules = HiddenRules::from_rules([
            (OWN, "Acme VPN logon".to_string(), true),
            (SHARED, "VPN logon".to_string(), false),
        ]);
        let mut row = json!({ "title": "Acme VPN logon", "message": "Acme VPN logon after VPN logon" });
        rules.replace_names(&mut row);
        assert_eq!(row, json!({ "title": "Acme VPN logon", "message": "Acme VPN logon after Platform rule" }));
    }

    #[tokio::test]
    async fn without_the_list_of_rules_every_name_is_hidden() {
        let hidden = hidden_rules_for_tenant(Some("acme"), None).await.unwrap().unwrap();
        assert!(hidden.hides_name("Any rule") && hidden.hides(&OWN.to_string(), "Any rule"));
        assert!(hidden_rules_for_tenant(None, None).await.unwrap().is_none());
    }
}
