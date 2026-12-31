// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tests for `identity::gate` with VRL `CompiledNormalizer` (NAN-3483 / NAN-6171)
//! plus `parsers::SourceType` ↔ `log_sources::ingest_transport` vocabulary parity.

use nanosiem_core::identity::gate::{
    verdict, IdentityRecordGate, NormalizerOrigin, SyncTally, SyncVerdict,
};
use nanosiem_core::identity::normalizers::{
    builtin_identity_normalizer, BUILTIN_IDENTITY_NORMALIZERS,
};
use nanosiem_core::log_sources::ingest_transport::{canonical, dispatch_compatible, is_fetch};
use nanosiem_parsers::parsers::{
    is_fetch_source_type, CompiledNormalizer, SourceType, VrlIdentityNormalizerCompiler,
};
use serde_json::json;

fn tagged(mut user: serde_json::Value, source: &str) -> serde_json::Value {
    user["kind"] = json!("identity");
    user["source"] = json!(source);
    user["provider_id"] = json!("okta-test");
    user
}

fn okta_user(id: &str) -> serde_json::Value {
    json!({
        "id": id, "status": "ACTIVE",
        "profile": {"login": format!("{id}@example.com"), "email": format!("{id}@example.com"),
                    "firstName": "Test", "lastName": "User"}
    })
}

async fn builtin_gate(source: &str) -> IdentityRecordGate {
    let b = builtin_identity_normalizer(source).unwrap();
    let compiler = VrlIdentityNormalizerCompiler;
    IdentityRecordGate::new(source, NormalizerOrigin::Builtin, b.normalize_vrl, &compiler).await.unwrap()
}

#[tokio::test]
async fn every_builtin_compiles_into_a_gate() {
    let compiler = VrlIdentityNormalizerCompiler;
    for b in BUILTIN_IDENTITY_NORMALIZERS {
        IdentityRecordGate::new(b.source, NormalizerOrigin::Builtin, b.normalize_vrl, &compiler).await
            .unwrap_or_else(|e| panic!("{}: {e}", b.source));
    }
}

#[test]
fn every_builtin_passes_the_user_registry_contract() {
    for b in BUILTIN_IDENTITY_NORMALIZERS {
        nanosiem_parsers::parsers::validate_enrichment_encoding_contract(
            "identity",
            b.normalize_vrl,
        )
        .unwrap_or_else(|e| panic!("{}: {e}", b.source));
    }
}

#[tokio::test]
async fn okta_records_pass_the_okta_normalizer() {
    let gate = builtin_gate("okta").await;
    let mut tally = SyncTally::default();
    let records = vec![
        tagged(okta_user("00u1"), "okta"),
        tagged(okta_user("00u2"), "okta"),
    ];
    gate.tally(&records, &mut tally).await.unwrap();
    assert_eq!(
        tally,
        SyncTally {
            total: 2,
            dead_lettered: 0,
            first_reason: None
        }
    );
    assert_eq!(verdict(&tally, &gate), SyncVerdict::Completed);
}

/// The CT106 failure: Okta records through the AD normalizer. Every one
/// is rejected, and the verdict is `failed` with the VRL's own reason.
#[tokio::test]
async fn okta_records_through_the_ad_normalizer_all_dead_letter() {
    let gate = builtin_gate("ad").await;
    let mut tally = SyncTally::default();
    let records: Vec<_> = (0..3)
        .map(|i| tagged(okta_user(&format!("00u{i}")), "okta"))
        .collect();
    gate.tally(&records, &mut tally).await.unwrap();
    assert_eq!(tally.total, 3);
    assert_eq!(tally.dead_lettered, 3);
    let reason = tally.first_reason.clone().unwrap();
    assert!(reason.contains("missing external_id"), "reason: {reason}");
    match verdict(&tally, &gate) {
        SyncVerdict::Failed(m) => {
            assert!(m.contains("all 3 records"), "{m}");
            assert!(m.contains("enrichment_normalize_ad (built-in)"), "{m}");
            assert!(m.contains("missing external_id"), "{m}");
        }
        other => panic!("expected failed, got {other:?}"),
    }
}

#[tokio::test]
async fn some_dead_lettered_is_partial_with_counts() {
    let gate = builtin_gate("okta").await;
    let mut tally = SyncTally::default();
    let records = vec![
        tagged(okta_user("00u1"), "okta"),
        tagged(json!({"status": "ACTIVE", "profile": {}}), "okta"),
        tagged(okta_user("00u3"), "okta"),
    ];
    gate.tally(&records, &mut tally).await.unwrap();
    assert_eq!(tally.synced(), 2);
    let v = verdict(&tally, &gate);
    assert_eq!(v.status(), "partial");
    let m = v.error().unwrap();
    assert!(
        m.starts_with("1 of 3 records dead-lettered by enrichment_normalize_okta"),
        "{m}"
    );
    assert!(m.contains("missing id"), "{m}");
}

/// NAN-3483 status alignment: Okta SUSPENDED stays `suspended`.
#[test]
fn okta_suspended_maps_to_suspended() {
    let b = builtin_identity_normalizer("okta").unwrap();
    let program = CompiledNormalizer::compile(b.normalize_vrl).unwrap();
    let mut user = tagged(okta_user("00u9"), "okta");
    user["status"] = json!("SUSPENDED");
    let out = program.run(&user).unwrap();
    assert_eq!(out["account_status"], "suspended");
    assert_eq!(out["account_enabled"], 0);
    user["status"] = json!("DEPROVISIONED");
    assert_eq!(program.run(&user).unwrap()["account_status"], "disabled");
}

#[tokio::test]
async fn empty_directory_is_completed() {
    let gate = builtin_gate("okta").await;
    assert_eq!(
        verdict(&SyncTally::default(), &gate),
        SyncVerdict::Completed
    );
}

#[tokio::test]
async fn a_normalizer_that_does_not_compile_fails_loudly() {
    nanosiem_parsers::parsers::test_sandbox::permit_in_process_for_test_harness();
    let compiler = VrlIdentityNormalizerCompiler;
    let err = IdentityRecordGate::new(
        "okta",
        NormalizerOrigin::Imported("okta_identity".into()),
        "this is not vrl (",
        &compiler,
    )
    .await
    .unwrap_err();
    assert!(err.contains("source 'okta'"), "{err}");
    assert!(err.contains("imported parser okta_identity"), "{err}");
}

/// NAN-6314: an imported program is somebody's text. It gives the same verdict as a built-in one
/// over more records than one job takes, and one that never ends fails the sync with a reason.
#[tokio::test]
async fn an_imported_normalizer_gives_the_same_verdict_and_is_bounded() {
    nanosiem_parsers::parsers::test_sandbox::permit_in_process_for_test_harness();
    let imported = |vrl: String| async move {
        IdentityRecordGate::new(
            "okta",
            NormalizerOrigin::Imported("custom".into()),
            &vrl,
            &VrlIdentityNormalizerCompiler,
        )
        .await
        .unwrap()
    };
    let records: Vec<_> = (0..2_300)
        .map(|i| match i % 100 {
            7 => tagged(json!({"status": "ACTIVE", "profile": {}}), "okta"),
            _ => tagged(okta_user(&format!("00u{i}")), "okta"),
        })
        .collect();
    let builtin_vrl = builtin_identity_normalizer("okta").unwrap().normalize_vrl;
    let (mut from_imported, mut from_builtin) = (SyncTally::default(), SyncTally::default());
    let gate = imported(builtin_vrl.to_string()).await;
    gate.tally(&records, &mut from_imported).await.unwrap();
    builtin_gate("okta").await.tally(&records, &mut from_builtin).await.unwrap();
    assert_eq!(from_imported, from_builtin);
    assert_eq!((from_imported.total, from_imported.dead_lettered), (2_300, 23));

    let endless = imported(ENDLESS.to_string()).await;
    let error = endless.tally(&records[..1], &mut SyncTally::default()).await.unwrap_err();
    assert!(error.contains("enrichment_normalize_okta (imported parser custom)"), "{error}");
    assert!(error.contains("time budget"), "{error}");
}

/// 10^10 steps.
const ENDLESS: &str = "n = 0\nxs = range!(0, 100000)\nfor_each(xs) -> |_i, _a| { for_each(xs) -> |_j, _b| { n = n + 1 } }\n.n = n\n";

/// NAN-5789 round 2: parser vocabulary parity with `ingest_transport`.
#[test]
fn parser_source_type_vocabulary_matches_ingest_transport() {
    for (alias, want) in [
        ("sqs", "aws_sqs"),
        ("fdr", "crowdstrike_fdr"),
        ("event_hubs", "azure_event_hubs"),
        ("eventhubs", "azure_event_hubs"),
        ("EventHubs", "azure_event_hubs"),
    ] {
        assert_eq!(canonical(alias), Some(want), "{alias}");
        assert!(is_fetch(alias), "{alias}");
        assert!(is_fetch_source_type(alias), "{alias}");
        assert!(dispatch_compatible(alias, want), "{alias} config feeding {want}");
        assert!(dispatch_compatible(want, alias), "{want} config feeding {alias}");
    }
    for alias in [
        "kafka",
        "aws_s3",
        "s3",
        "aws_sqs",
        "sqs",
        "crowdstrike_fdr",
        "fdr",
        "gcp_pubsub",
        "pubsub",
        "azure_event_hubs",
    ] {
        assert!(SourceType::from_str(alias).is_some(), "{alias}");
        assert!(is_fetch(alias), "{alias}");
    }
}
