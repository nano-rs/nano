// SPDX-License-Identifier: AGPL-3.0-or-later

//! Which detection rules a caller may READ (NAN-6308).
//!
//! The write side is [`check_caller_can_mutate_rule_scope`]; this is its read
//! counterpart. A tenant-scoped caller sees only rules pinned to its own
//! tenant: not other tenants' rules, and not shared (unpinned) rules. Callers
//! without a tenant claim are not limited here.
//!
//! [`check_caller_can_mutate_rule_scope`]: super::check_caller_can_mutate_rule_scope

use sqlx::PgExecutor;
use uuid::Uuid;

use super::scope::{is_local_enclave_tenant, is_valid_tenant_id, rule_tenant_scope_from_tags};

/// The answer to a caller limited to one tenant where the records carry no
/// tenant, on every route and in every AI tool.
pub const ONE_TENANT_REFUSAL: &str = "This covers every tenant on this deployment, so an account \
     limited to one tenant cannot use it. Ask a platform administrator.";

/// Stands for "no rule" in the ids from [`RuleReadScope::hidden_rule_ids`]. The
/// SQL that applies them reads `COALESCE(rule_id, NO_RULE)`.
pub const NO_RULE: Uuid = Uuid::nil();

#[derive(Debug, Clone, PartialEq, Eq)]
enum Reach {
    /// No tenant claim.
    Everything,
    /// Malformed or conflicting tenant claim: fail closed.
    Nothing,
    Tenant {
        id: String,
        /// The operator of a single-customer MSSP enclave
        /// (`tenant:<NANO_ENCLAVE_ID>`). Rules there are stored without a tenant
        /// tag (see `reconcile_rule_tags_for_create`), so untagged means "ours".
        owns_untagged: bool,
    },
}

/// The rules one caller may read. Build it with [`RuleReadScope::for_caller`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleReadScope(Reach);

tokio::task_local! {
    static CURRENT: RuleReadScope;
}

impl RuleReadScope {
    /// `caller_tenant` is the caller's explicit tenant claim
    /// (`AuthContext::explicit_tenant_id()`).
    pub fn for_caller(caller_tenant: Option<&str>) -> Self {
        Self::with_enclave_check(caller_tenant, is_local_enclave_tenant)
    }

    fn with_enclave_check(
        caller_tenant: Option<&str>,
        is_local_enclave: impl Fn(&str) -> bool,
    ) -> Self {
        Self(match caller_tenant {
            None => Reach::Everything,
            Some(id) if !is_valid_tenant_id(id) => Reach::Nothing,
            Some(id) => Reach::Tenant {
                // `allows_sql` relies on a valid id.
                id: id.to_ascii_lowercase(),
                owns_untagged: is_local_enclave(id),
            },
        })
    }

    /// [`Self::for_caller`] for someone who holds these roles.
    pub fn for_roles(roles: &[String]) -> Self {
        Self::for_caller(super::explicit_tenant_from_roles(roles).as_deref())
    }

    /// Run `fut` with this scope as [`RuleReadScope::current`]. For work that
    /// leaves the request, such as an AI job, whose rule reads are many calls
    /// away from the handler that knows the caller.
    pub async fn bind<F: std::future::Future>(self, fut: F) -> F::Output {
        CURRENT.scope(self, fut).await
    }

    /// The scope bound around this task; unrestricted for background work.
    pub fn current() -> Self {
        CURRENT.try_with(Clone::clone).unwrap_or(Self(Reach::Everything))
    }

    pub fn is_unrestricted(&self) -> bool {
        self.0 == Reach::Everything
    }

    /// Whether the caller sees only part of this deployment. The operator of a
    /// single-customer enclave, who owns all of it, is not limited.
    pub fn is_limited(&self) -> bool {
        !matches!(self.0, Reach::Everything | Reach::Tenant { owns_untagged: true, .. })
    }

    /// Whether a rule carrying `tags` is readable.
    pub fn allows(&self, tags: &[String]) -> bool {
        match &self.0 {
            Reach::Everything => true,
            Reach::Nothing => false,
            Reach::Tenant { id, owns_untagged } => match rule_tenant_scope_from_tags(tags) {
                Some(rule_tenant) => rule_tenant == *id,
                None => *owns_untagged,
            },
        }
    }

    /// Whether the caller may read rule `rule_id`. A missing rule is `false`,
    /// so callers answer both cases with the same 404.
    pub async fn allows_rule<'e>(
        &self,
        db: impl PgExecutor<'e>,
        rule_id: Uuid,
    ) -> Result<bool, sqlx::Error> {
        if self.is_unrestricted() {
            return Ok(true);
        }
        let tags: Option<Vec<String>> = sqlx::query_scalar(
            "SELECT COALESCE(tags, '{}'::text[]) FROM detection_rules WHERE id = $1",
        )
        .bind(rule_id)
        .fetch_optional(db)
        .await?;
        Ok(tags.is_some_and(|tags| self.allows(&tags)))
    }

    /// Whether the caller may read alert `alert_id`, decided by its rule. False
    /// for a missing alert, and for an alert without a rule when the caller is
    /// limited (see [`RuleReadScope::hidden_rule_ids`]).
    pub async fn allows_alert<'e>(
        &self,
        db: impl PgExecutor<'e>,
        alert_id: Uuid,
    ) -> Result<bool, sqlx::Error> {
        if self.is_unrestricted() {
            return Ok(true);
        }
        let row: Option<(Option<Uuid>, Vec<String>)> = sqlx::query_as(
            "SELECT a.rule_id, COALESCE(r.tags, '{}'::text[]) FROM alerts a \
             LEFT JOIN detection_rules r ON r.id = a.rule_id WHERE a.id = $1",
        )
        .bind(alert_id)
        .fetch_optional(db)
        .await?;
        Ok(row.is_some_and(|(rule, tags)| match rule {
            Some(_) => self.allows(&tags),
            None => !self.is_limited(),
        }))
    }

    /// Ids of every readable rule, archived ones included, for aggregates that
    /// filter in SQL. `None` means "no limit": bind it as a nullable `uuid[]`
    /// and write `($n::uuid[] IS NULL OR rule_id = ANY($n))`.
    pub async fn visible_rule_ids<'e>(
        &self,
        db: impl PgExecutor<'e>,
    ) -> Result<Option<Vec<Uuid>>, sqlx::Error> {
        if self.is_unrestricted() {
            return Ok(None);
        }
        let sql = format!("SELECT id FROM detection_rules WHERE {}", self.allows_sql("tags"));
        Ok(Some(sqlx::query_scalar(sqlx::AssertSqlSafe(sql)).fetch_all(db).await?))
    }

    /// Ids of every rule the caller may NOT read, for alert lists. Empty for an
    /// unrestricted caller. A limited caller's ids include [`NO_RULE`]: an alert
    /// without a rule (observability, risk notables) carries no tenant, so it
    /// cannot be shown to one.
    pub async fn hidden_rule_ids<'e>(
        &self,
        db: impl PgExecutor<'e>,
    ) -> Result<Vec<Uuid>, sqlx::Error> {
        if self.is_unrestricted() {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT id FROM detection_rules WHERE NOT {}",
            self.allows_sql("COALESCE(tags, '{}')")
        );
        let mut hidden: Vec<Uuid> =
            sqlx::query_scalar(sqlx::AssertSqlSafe(sql)).fetch_all(db).await?;
        if self.is_limited() {
            hidden.push(NO_RULE);
        }
        Ok(hidden)
    }

    /// [`RuleReadScope::allows`] as a SQL condition on `tags`, a `text[]`
    /// expression, so lists and counts filter in the database. Where the two
    /// could differ (exotic characters in a tag), this one is the stricter.
    pub fn allows_sql(&self, tags: &str) -> String {
        let (id, owns_untagged) = match &self.0 {
            Reach::Everything => return "TRUE".into(),
            Reach::Nothing => return "FALSE".into(),
            Reach::Tenant { id, owns_untagged } => (id, *owns_untagged),
        };
        // `[^!-~]` is any space or non-ASCII character. A valid tenant id holds
        // only letters, digits, `-`, `_` and `.`, so it cannot leave the literal.
        const PIN: &str = "^[^!-~]*tenant[^!-~]*[:=]";
        let own = format!(
            "(t ~* '{PIN}\\s*{}\\s*$' AND octet_length(t) = char_length(t))",
            id.replace('.', "\\.")
        );
        let any = |condition: String| {
            format!("EXISTS (SELECT 1 FROM unnest({tags}) AS pin(t) WHERE {condition})")
        };
        let only_own = format!("NOT {}", any(format!("t ~* '{PIN}' AND NOT {own}")));
        if owns_untagged {
            format!("({only_own})")
        } else {
            format!("({} AND {only_own})", any(own))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::INVALID_TENANT_SENTINEL;

    fn scope(tenant: Option<&str>) -> RuleReadScope {
        RuleReadScope::with_enclave_check(tenant, |_| false)
    }

    fn tags(tags: &[&str]) -> Vec<String> {
        tags.iter().map(|t| t.to_string()).collect()
    }

    #[test]
    fn a_tenant_caller_reads_only_rules_pinned_to_its_own_tenant() {
        let acme = scope(Some("Acme"));
        assert!(acme.allows(&tags(&["windows", "tenant:acme"])));
        assert!(acme.allows(&tags(&["tenant=ACME"])));
        assert!(!acme.allows(&tags(&["tenant:globex"])));
        assert!(!acme.allows(&tags(&["windows"])), "a shared rule is hidden");
        assert!(!acme.allows(&[]));
        assert!(!acme.allows(&tags(&["tenant:acme", "tenant:globex"])), "conflicting pins");
        assert!(!acme.allows(&tags(&["tenant:"])), "malformed pin");
        assert!(!scope(Some("default")).allows(&[]), "`default` is a tenant like any other");
    }

    /// The SQL form must never show a rule the parser hides.
    #[tokio::test]
    #[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
    async fn the_sql_form_agrees_with_the_tag_parser() {
        let url = std::env::var("NANOSIEM_TEST_DATABASE_URL").unwrap();
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        let rules: Vec<Vec<String>> = [
            &[][..],
            &["windows"],
            &["tenant:acme"],
            &["TENANT = Acme ", "windows"],
            &["\ttenant\t:\tacme"],
            &["tenant:acme", "tenant=ACME"],
            &["tenant:acme", "tenant:globex"],
            &["tenant:acme", "tenant:"],
            &["tenant:acme", "tenant\u{a0}:globex"],
            &["tenant:ac.me"],
            &["tenant:acxme"],
            &["tenant:ac.me.evil"],
            &["my-tenant:acme"],
            &["tenant:acme\ntenant:globex"],
            &["tenants:acme"],
            &["tenant:globex"],
            &["tenant:tas\u{212a}"],
        ]
        .iter()
        .map(|rule| tags(rule))
        .collect();
        let owner = RuleReadScope::with_enclave_check(Some("acme"), |_| true);
        let bad = scope(Some(INVALID_TENANT_SENTINEL));
        for scope in
            [scope(None), bad, owner, scope(Some("Acme")), scope(Some("ac.me")), scope(Some("task"))]
        {
            let sql = format!("SELECT {}", scope.allows_sql("$1::text[]"));
            for rule in &rules {
                let shown: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.clone()))
                    .bind(rule)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                assert_eq!(shown, scope.allows(rule), "{scope:?} {rule:?}");
            }
        }
    }

    #[test]
    fn no_claim_reads_everything_and_a_bad_claim_reads_nothing() {
        for rule in [tags(&[]), tags(&["tenant:acme"]), tags(&["tenant:a", "tenant:b"])] {
            assert!(scope(None).allows(&rule));
            assert!(!scope(Some(INVALID_TENANT_SENTINEL)).allows(&rule));
        }
    }

    #[test]
    fn the_local_enclave_operator_also_reads_its_untagged_rules() {
        let id = "0192f0c1-2222-7000-8000-000000000001";
        let operator = RuleReadScope::with_enclave_check(Some(id), |t| t == id);
        assert!(operator.allows(&[]));
        assert!(operator.allows(&tags(&[&format!("tenant:{id}")])));
        assert!(!operator.allows(&tags(&["tenant:globex"])));
        assert!(!operator.is_limited() && !scope(None).is_limited());
        assert!(scope(Some("acme")).is_limited());
        assert!(scope(Some(INVALID_TENANT_SENTINEL)).is_limited());
    }
}
