// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6182 live PostgreSQL test: the degraded audit read applies the routine
//! filter to its rows and its total, and to nothing that failed.
//!
//! `NANOSIEM_TEST_DATABASE_URL=postgres://… cargo test -p nanosiem-core --lib -- outbox_routine --ignored`

use super::*;
use crate::audit::{AuditSource, ROUTINE_AUDIT_ACTIONS};

#[tokio::test]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL"]
async fn the_fallback_read_leaves_out_successful_routine_rows() {
    let schema = nanosiem_test_db::PgSchema::create("nan6182_outbox", 2).await.unwrap();
    schema.clone_public_tables(&["security_audit_events"]).await;
    let outbox = SecurityAuditOutbox::new(schema.pool.clone());
    for action in ROUTINE_AUDIT_ACTIONS.into_iter().chain(["login_success"]) {
        for success in [true, false] {
            let event = AuditEvent::builder(AuditSource::Auth, action).success(success).build();
            outbox.enqueue(&event, false).await.unwrap();
        }
    }
    let ask = |exclude_routine, limit| {
        let query = ClickHouseAuditQuery { exclude_routine, limit, ..Default::default() };
        let outbox = &outbox;
        async move { outbox.query(&query).await.unwrap() }
    };
    let (all, total) = ask(false, None).await;
    assert_eq!((all.len(), total), (8, 8));
    let (kept, total) = ask(true, None).await;
    assert_eq!((kept.len(), total), (5, 5));
    assert!(kept.iter().all(|e| !e.is_routine()));
    assert_eq!(all.iter().filter(|e| e.is_routine()).count(), 3);
    let (page, total) = ask(true, Some(2)).await;
    assert_eq!((page.len(), total), (2, 5));
    schema.drop().await;
}
