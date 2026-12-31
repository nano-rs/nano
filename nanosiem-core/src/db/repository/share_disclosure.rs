// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a share response may say about the people who lost access.
//!
//! A resource owner may share with any group and then remove it again. Listing
//! every removed member back to the owner turned that into a way to read the
//! members and email addresses of any group. The full list still drives the
//! "you lost access" notifications; only the response is limited.

use std::collections::HashSet;

use sqlx::PgPool;
use uuid::Uuid;

/// A person named in a share response.
pub trait AffectedPerson {
    fn user_id(&self) -> Uuid;
    fn clear_email(&mut self);
}

macro_rules! affected_person {
    ($($ty:ty),+ $(,)?) => {$(
        impl AffectedPerson for $ty {
            fn user_id(&self) -> Uuid {
                self.user_id
            }
            fn clear_email(&mut self) {
                self.user_email.clear();
            }
        }
    )+};
}
affected_person!(
    crate::models::case::CaseAffectedUser,
    crate::models::dashboard::DashboardAffectedUser,
    crate::models::notebook::NotebookAffectedUser,
);

/// Limit `people` to what the sharer may already know. A caller who may list
/// users or groups gets the list unchanged. Anyone else gets only people they
/// share a group with, without email addresses. The built-in Everyone group,
/// which holds every user, does not count.
///
/// The share has already been saved when this runs, so a failed lookup is
/// logged and answers with an empty list instead of an error.
pub async fn limit_affected_people<T: AffectedPerson>(
    pool: &PgPool,
    sharer: Uuid,
    may_list_people: bool,
    people: &mut Vec<T>,
) {
    if may_list_people || people.is_empty() {
        return;
    }
    let ids: Vec<Uuid> = people.iter().map(AffectedPerson::user_id).collect();
    let known: Result<Vec<Uuid>, sqlx::Error> = sqlx::query_scalar(
        "SELECT DISTINCT theirs.user_id FROM user_groups theirs \
         JOIN user_groups mine ON mine.group_id = theirs.group_id \
         WHERE mine.user_id = $1 AND theirs.user_id = ANY($2) AND theirs.group_id <> $3",
    )
    .bind(sharer)
    .bind(&ids)
    .bind(crate::auth::builtin_groups::EVERYONE_ID)
    .fetch_all(pool)
    .await;
    let known: HashSet<Uuid> = match known {
        Ok(ids) => ids.into_iter().collect(),
        Err(err) => {
            tracing::warn!(error = %err, "could not check which affected people the sharer may see");
            HashSet::new()
        }
    };
    people.retain(|p| known.contains(&p.user_id()));
    people.iter_mut().for_each(AffectedPerson::clear_email);
}
