// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-5695 / NAN-5696: saved-search description normalization.

use super::*;

#[test]
fn absent_description_stays_absent() {
    assert_eq!(normalize_saved_search_description(None).unwrap(), None);
}

#[test]
fn blank_description_is_stored_as_null() {
    assert_eq!(normalize_saved_search_description(Some("")).unwrap(), None);
    assert_eq!(normalize_saved_search_description(Some("  \n\t ")).unwrap(), None);
}

#[test]
fn description_is_trimmed() {
    assert_eq!(
        normalize_saved_search_description(Some("  failed console logins by user \n")).unwrap(),
        Some("failed console logins by user".to_string())
    );
}

#[test]
fn description_at_the_limit_is_kept_and_over_it_is_rejected() {
    let at_limit = "é".repeat(SAVED_SEARCH_DESCRIPTION_MAX_CHARS);
    assert_eq!(
        normalize_saved_search_description(Some(&at_limit)).unwrap(),
        Some(at_limit.clone())
    );
    let over = format!("{at_limit}x");
    assert!(matches!(
        normalize_saved_search_description(Some(&over)),
        Err(SavedSearchRepositoryError::InvalidInput(_))
    ));
}

#[test]
fn non_owner_mutation_of_a_hidden_search_is_not_found() {
    let id = Uuid::new_v4();
    assert!(matches!(
        owned_mutation_denied_error(id, false),
        SavedSearchRepositoryError::NotFound(got) if got == id
    ));
}

#[test]
fn non_owner_mutation_of_a_visible_search_is_access_denied() {
    assert!(matches!(
        owned_mutation_denied_error(Uuid::new_v4(), true),
        SavedSearchRepositoryError::AccessDenied
    ));
}

#[test]
fn saved_search_principal_from_parts_prefers_api_key_and_fails_closed() {
    let sub = Uuid::new_v4();
    let key = Uuid::new_v4();
    assert_eq!(
        SavedSearchPrincipal::from_parts(sub, false, None),
        SavedSearchPrincipal::User(sub)
    );
    assert_eq!(
        SavedSearchPrincipal::from_parts(sub, false, Some(key)),
        SavedSearchPrincipal::ApiKey(key)
    );
    assert_eq!(
        SavedSearchPrincipal::from_parts(sub, true, Some(key)),
        SavedSearchPrincipal::ApiKey(key)
    );
    // Fail-closed: if `is_api_key` is true even without `api_key_id`, never downgrade to `User`.
    assert_eq!(
        SavedSearchPrincipal::from_parts(sub, true, None),
        SavedSearchPrincipal::ApiKey(sub)
    );
}

#[test]
fn saved_search_principal_owns_row_enforces_api_key_isolation() {
    let owner_user = Uuid::new_v4();
    let other_user = Uuid::new_v4();
    let key_a = Uuid::new_v4();
    let key_b = Uuid::new_v4();

    // Human owner owns both UI-created searches and searches created by their API keys.
    let human = SavedSearchPrincipal::User(owner_user);
    assert!(human.owns_row(Some(owner_user), None));
    assert!(human.owns_row(Some(owner_user), Some(key_a)));
    assert!(!human.owns_row(Some(other_user), None));
    assert!(!human.owns_row(None, Some(key_a)));

    // API key A owns ONLY searches stamped with key_a — never its human owner's UI
    // searches (created_by_api_key_id = None) and never key_b's searches (NAN-2145 + NAN-6425).
    let caller_a = SavedSearchPrincipal::ApiKey(key_a);
    assert!(caller_a.owns_row(Some(owner_user), Some(key_a)));
    assert!(!caller_a.owns_row(Some(owner_user), None));
    assert!(!caller_a.owns_row(Some(owner_user), Some(key_b)));
    assert!(!caller_a.owns_row(Some(key_a), None));
}

#[tokio::test]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL with migrations through 458 applied"]
async fn api_key_saved_search_lifecycle_and_isolation_pg() {
    let url = std::env::var("NANOSIEM_TEST_DATABASE_URL")
        .expect("NANOSIEM_TEST_DATABASE_URL must be set");
    let pool = PgPool::connect(&url).await.expect("connect test pg");
    let repo = SavedSearchRepository::new(pool.clone());

    let user_id = Uuid::now_v7();
    let key_a = Uuid::now_v7();
    let key_b = Uuid::now_v7();
    let group_id = Uuid::now_v7();
    let email = format!("nan6425-{}@test.invalid", user_id.simple());

    sqlx::query("INSERT INTO users (id, email, name, password_hash) VALUES ($1, $2, 'Admin', 'x')")
        .bind(user_id)
        .bind(&email)
        .execute(&pool)
        .await
        .expect("seed user");
    for (kid, name) in [(key_a, "key-a"), (key_b, "key-b")] {
        sqlx::query(
            "INSERT INTO api_keys (id, name, key_prefix, key_hash, permissions, created_by) \
             VALUES ($1, $2, 'nano_tst', 'hash', ARRAY['search:view','search:save','search:share'], $3)",
        )
        .bind(kid)
        .bind(name)
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("seed api key");
    }
    sqlx::query("INSERT INTO groups (id, name) VALUES ($1, $2)")
        .bind(group_id)
        .bind(format!("nan6425-grp-{}", group_id.simple()))
        .execute(&pool)
        .await
        .expect("seed group");
    sqlx::query("INSERT INTO user_groups (user_id, group_id) VALUES ($1, $2)")
        .bind(user_id)
        .bind(group_id)
        .execute(&pool)
        .await
        .expect("seed user_groups");

    let human = SavedSearchPrincipal::User(user_id);
    let pa = SavedSearchPrincipal::ApiKey(key_a);
    let pb = SavedSearchPrincipal::ApiKey(key_b);

    // 1. Key A creates a private saved search (user_id = human owner, created_by_api_key_id = key_a)
    let created_by_a = repo
        .create_with_api_key(
            &NewSavedSearch {
                name: "Key A search".into(),
                query: "class_uid=4003".into(),
                description: Some("created by key A".into()),
                time_range: None,
                visibility: Some("private".into()),
                group_ids: None,
            },
            user_id,
            Some(key_a),
        )
        .await
        .expect("key A create");
    assert_eq!(created_by_a.user_id, Some(user_id));
    assert_eq!(created_by_a.created_by_api_key_id, Some(key_a));

    // 2. Human creates a private UI search and a group-shared UI search
    let human_private = repo
        .create(
            &NewSavedSearch {
                name: "Human private".into(),
                query: "class_uid=3002".into(),
                description: None,
                time_range: None,
                visibility: Some("private".into()),
                group_ids: None,
            },
            user_id,
        )
        .await
        .expect("human private create");
    let human_group = repo
        .create(
            &NewSavedSearch {
                name: "Human group".into(),
                query: "class_uid=1007".into(),
                description: None,
                time_range: None,
                visibility: Some("group".into()),
                group_ids: Some(vec![group_id]),
            },
            user_id,
        )
        .await
        .expect("human group create");

    // 3. Key A sees its own search with is_owner=true, owner_name="Admin", and CAN update & share it
    let fetched_a = repo
        .find_by_id_for_principal(created_by_a.id, pa)
        .await
        .expect("key A fetch own");
    assert!(fetched_a.is_owner);
    assert_eq!(fetched_a.owner_name.as_deref(), Some("Admin"));

    let mine_a = repo.list_owned_by_principal(pa).await.expect("key A mine");
    assert_eq!(mine_a.iter().map(|s| s.id).collect::<Vec<_>>(), vec![created_by_a.id]);

    let updated_a = repo
        .update_for_principal(
            created_by_a.id,
            &UpdateSavedSearch {
                name: Some("Key A search v2".into()),
                query: None,
                description: None,
                time_range: None,
            },
            pa,
        )
        .await
        .expect("key A update own");
    assert_eq!(updated_a.name, "Key A search v2");

    // 4. Key A CANNOT see or mutate human's private or group-shared searches (NAN-2145 preserved)
    //    Hidden rows return NotFound (not AccessDenied) to avoid an existence oracle.
    assert!(matches!(
        repo.find_by_id_for_principal(human_private.id, pa).await,
        Err(SavedSearchRepositoryError::NotFound(_))
    ));
    assert!(matches!(
        repo.find_by_id_for_principal(human_group.id, pa).await,
        Err(SavedSearchRepositoryError::NotFound(_))
    ));
    assert!(matches!(
        repo.update_for_principal(
            human_private.id,
            &UpdateSavedSearch { name: Some("hijack".into()), query: None, description: None, time_range: None },
            pa,
        ).await,
        Err(SavedSearchRepositoryError::NotFound(_))
    ));

    // list_for_principal & list_shared_with_principal isolation for Key A and Key B
    let all_a = repo.list_for_principal(pa).await.expect("key A list_for_principal");
    assert!(all_a.iter().any(|s| s.id == created_by_a.id && s.is_owner));
    assert!(!all_a.iter().any(|s| s.id == human_private.id || s.id == human_group.id));
    let shared_for_a = repo.list_shared_with_principal(pa).await.expect("key A list_shared");
    assert!(!shared_for_a.iter().any(|s| s.id == created_by_a.id || s.id == human_group.id));

    let all_b_before = repo.list_for_principal(pb).await.expect("key B list_for_principal");
    assert!(!all_b_before.iter().any(|s| s.id == created_by_a.id || s.id == human_group.id));

    // 5. Key B CANNOT see or mutate Key A's private search; Key A shares it to `group` first
    //    and retains full ownership/mutation while Key B stays isolated; then shares public.
    assert!(matches!(
        repo.find_by_id_for_principal(created_by_a.id, pb).await,
        Err(SavedSearchRepositoryError::NotFound(_))
    ));
    let shared_group_a = repo
        .share_for_principal(
            created_by_a.id,
            &ShareSavedSearchRequest {
                visibility: "group".into(),
                group_ids: Some(vec![group_id]),
            },
            pa,
        )
        .await
        .expect("key A share group");
    assert!(shared_group_a.search.is_owner);
    assert_eq!(shared_group_a.search.visibility, "group");
    assert_eq!(shared_group_a.search.shared_groups.len(), 1);
    // Key B still cannot see or mutate Key A's group-shared search even though owner is in group
    assert!(matches!(
        repo.find_by_id_for_principal(created_by_a.id, pb).await,
        Err(SavedSearchRepositoryError::NotFound(_))
    ));

    // A second human in the shared group sees Key A's group search with is_owner=false
    let peer_user = Uuid::now_v7();
    sqlx::query("INSERT INTO users (id, email, name, password_hash) VALUES ($1, $2, 'Peer', 'x')")
        .bind(peer_user)
        .bind(format!("nan6425-peer-{}@test.invalid", peer_user.simple()))
        .execute(&pool)
        .await
        .expect("seed peer user");
    sqlx::query("INSERT INTO user_groups (user_id, group_id) VALUES ($1, $2)")
        .bind(peer_user)
        .bind(group_id)
        .execute(&pool)
        .await
        .expect("seed peer user_groups");
    let seen_by_peer = repo
        .find_by_id_for_principal(created_by_a.id, SavedSearchPrincipal::User(peer_user))
        .await
        .expect("peer human sees group-shared search");
    assert!(!seen_by_peer.is_owner);

    let shared_a = repo
        .share_for_principal(
            created_by_a.id,
            &ShareSavedSearchRequest { visibility: "public".into(), group_ids: None },
            pa,
        )
        .await
        .expect("key A share public");
    assert!(shared_a.search.is_owner);
    assert_eq!(shared_a.search.visibility, "public");

    let seen_by_b = repo
        .find_by_id_for_principal(created_by_a.id, pb)
        .await
        .expect("key B sees public");
    assert!(!seen_by_b.is_owner);
    let shared_for_b = repo.list_shared_with_principal(pb).await.expect("key B list_shared");
    assert!(shared_for_b.iter().any(|s| s.id == created_by_a.id && !s.is_owner));
    assert!(matches!(
        repo.update_for_principal(
            created_by_a.id,
            &UpdateSavedSearch { name: Some("b hijack".into()), query: None, description: None, time_range: None },
            pb,
        ).await,
        Err(SavedSearchRepositoryError::AccessDenied)
    ));

    // 6. Human owner STILL sees is_owner=true on Key A's search and can manage it in the UI
    let seen_by_human = repo
        .find_by_id_for_principal(created_by_a.id, human)
        .await
        .expect("human sees key A search");
    assert!(seen_by_human.is_owner);

    // 7. Create a second Key A search to verify `ON DELETE SET NULL` when `key_a` is revoked/deleted
    let surviving_a = repo
        .create_with_api_key(
            &NewSavedSearch {
                name: "Key A surviving".into(),
                query: "class_uid=4001".into(),
                description: None,
                time_range: None,
                visibility: Some("private".into()),
                group_ids: None,
            },
            user_id,
            Some(key_a),
        )
        .await
        .expect("key A create second");

    // 8. Key A deletes its first search cleanly
    repo.delete_for_principal(created_by_a.id, pa)
        .await
        .expect("key A delete own");

    // 9. Deleting key_a sets `created_by_api_key_id = NULL` (row survives; human keeps ownership; no API key owns it)
    sqlx::query("DELETE FROM api_keys WHERE id = $1")
        .bind(key_a)
        .execute(&pool)
        .await
        .expect("delete key_a");
    let after_key_del = repo.find_by_id(surviving_a.id).await.expect("row survives key delete");
    assert_eq!(after_key_del.created_by_api_key_id, None);
    let human_after_del = repo
        .find_by_id_for_principal(surviving_a.id, human)
        .await
        .expect("human retains ownership");
    assert!(human_after_del.is_owner);
    assert!(matches!(
        repo.find_by_id_for_principal(surviving_a.id, pa).await,
        Err(SavedSearchRepositoryError::NotFound(_))
    ));

    // Cleanup
    let _ = repo.delete_for_principal(surviving_a.id, human).await;
    let _ = repo.delete_for_principal(human_private.id, human).await;
    let _ = repo.delete_for_principal(human_group.id, human).await;
    let _ = sqlx::query("DELETE FROM api_keys WHERE id = $1").bind(key_b).execute(&pool).await;
    let _ = sqlx::query("DELETE FROM groups WHERE id = $1").bind(group_id).execute(&pool).await;
    let _ = sqlx::query("DELETE FROM users WHERE id IN ($1, $2)").bind(user_id).bind(peer_user).execute(&pool).await;
}
