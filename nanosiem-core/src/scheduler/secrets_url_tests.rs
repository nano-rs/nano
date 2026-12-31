// SPDX-License-Identifier: AGPL-3.0-or-later

//! Secrets inside a scheduled job's URL.

use super::*;

const M: &str = REDACTED_PLACEHOLDER;

#[test]
fn url_secrets_are_hidden_and_ordinary_urls_are_unchanged() {
    for (raw, editor, viewer) in [
        ("https://a.example/f.csv", "https://a.example/f.csv".to_string(), "https://a.example/f.csv".to_string()),
        (
            "https://a.example/f?format=csv&API-Key=k3y",
            format!("https://a.example/f?format=csv&API-Key={M}"),
            format!("https://a.example/f?format={M}&API-Key={M}"),
        ),
        (
            "https://user:pa%40ss@a.example:8443/f?x=1#frag",
            format!("https://{M}@a.example:8443/f?x=1#frag"),
            format!("https://{M}@a.example:8443/f?x={M}#{M}"),
        ),
        // An encoded parameter name is still that parameter.
        ("https://a.example/f?t%6Fken=k3y", format!("https://a.example/f?t%6Fken={M}"), format!("https://a.example/f?t%6Fken={M}")),
        ("https://a.example/f?k3y", "https://a.example/f?k3y".to_string(), format!("https://a.example/f?{M}")),
        ("not a url token=k3y", M.to_string(), M.to_string()),
    ] {
        assert_eq!(redact_job_url(raw, false), editor, "{raw}");
        assert_eq!(redact_job_url(raw, true), viewer, "{raw}");
    }
    // No secret, but not in normalized form: returned exactly as stored.
    assert_eq!(redact_job_url("HTTPS://A.example/f?x=1", false), "HTTPS://A.example/f?x=1");
}

#[test]
fn a_url_that_comes_back_masked_keeps_its_stored_secrets() {
    let stored = "https://user:pa%40ss@a.example/f?format=csv&key=k%2B1&key=k2";
    for all in [false, true] {
        assert_eq!(restore_job_url(&redact_job_url(stored, all), Some(stored)).unwrap(), stored);
    }
    // Other parts can change; an HTML form may percent-encode the mask.
    assert_eq!(
        restore_job_url(
            &format!("https://{M}@a.example/v2?format=json&key=%2A%2A%2AREDACTED%2A%2A%2A&key={M}"),
            Some(stored)
        )
        .unwrap(),
        "https://user:pa%40ss@a.example/v2?format=json&key=k%2B1&key=k2"
    );
    // A new value replaces the stored one.
    let new = "https://a.example/f?key=new";
    assert_eq!(restore_job_url(new, Some(stored)).unwrap(), new);
}

#[test]
fn a_masked_url_never_carries_a_secret_to_another_origin() {
    let stored = "https://user:pw@a.example/f?key=k3y";
    for incoming in [
        format!("https://evil.example/f?key={M}"),
        format!("http://a.example/f?key={M}"),
        format!("https://a.example:444/f?key={M}"),
        format!("https://{M}@evil.example/f"),
        format!("https://a.example/f?other={M}"),
        format!("https://a.example/{M}"),
        format!("https://a.example/f?key=x{M}"),
        M.to_string(),
    ] {
        assert_eq!(restore_job_url(&incoming, Some(stored)), Err(JobUrlNotRestorable), "{incoming}");
    }
    assert_eq!(restore_job_url(&format!("https://a.example/f?key={M}"), None), Err(JobUrlNotRestorable));
}

#[test]
fn a_job_response_carries_no_secret_in_any_field() {
    let job = |error: Option<&str>| super::super::ScheduledJob {
        id: uuid::Uuid::nil(),
        name: "j".into(),
        description: None,
        cron_expression: "0 * * * *".into(),
        url: "https://a.example/f?key=k3y secret".into(),
        auth_headers: Some(HashMap::from([("Authorization".to_string(), "k3y".to_string())])),
        connection_id: None,
        destination: crate::upload::UploadDestination::LookupTable {
            table_name: "t".into(),
            primary_key: None,
            mode: Default::default(),
        },
        parser_config: Default::default(),
        retry_policy: Default::default(),
        enabled: true,
        last_run_at: None,
        last_run_status: None,
        last_run_error: error.map(str::to_string),
        next_run_at: None,
        lookup_table_name: "t".into(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        claim_generation: 0,
        claim_run_id: None,
    };
    for can_edit in [true, false] {
        let mut shown = job(Some("error sending request for url (https://a.example/f?key=k3y%20secret)"));
        redact_job_for_response(&mut shown, can_edit);
        let text = serde_json::to_string(&shown).unwrap();
        assert!(!text.contains("k3y"), "{text}");
        assert!(shown.last_run_error.unwrap().contains("error sending request"));
    }
}

#[test]
fn retry_policies_are_bounded_and_the_default_is_unchanged() {
    use super::super::RetryPolicy;
    let policy = |max_retries, retry_delay_secs| RetryPolicy { max_retries, retry_delay_secs };
    let b = policy(u32::MAX, u64::MAX).bounded();
    assert_eq!((b.max_retries, b.retry_delay_secs), (10, 90));
    let b = policy(0, u64::MAX).bounded();
    assert_eq!((b.max_retries, b.retry_delay_secs), (0, 900));
    let b = RetryPolicy::default().bounded();
    assert_eq!((b.max_retries, b.retry_delay_secs), (3, 60));

    assert!(RetryPolicy::default().check().is_ok());
    assert!(policy(10, 90).check().is_ok());
    // Without retries the delay is unused, but it is stored and has to fit.
    assert!(policy(0, 900).check().is_ok());
    for delay in [901, i32::MAX as u64 + 1, u64::MAX] {
        assert!(policy(0, delay).check().is_err(), "{delay}");
    }
    assert_eq!(policy(u32::MAX, u64::MAX).as_columns(), (i32::MAX, i32::MAX));
    assert!(policy(11, 1).check().is_err());
    assert!(policy(10, 91).check().is_err());
    assert!(policy(u32::MAX, u64::MAX).check().is_err());
}

/// The last error can quote a URL the job no longer has, or a redirect.
#[test]
fn errors_hide_secrets_of_every_url_they_quote() {
    let now = "https://new.example/feed?page=2";
    let old = "error sending request for url (https://u:PW1@old.example/f?token=SECRET1&feed=SECRET2): timed out";
    for can_edit in [true, false] {
        let shown = redact_job_error(old, now, can_edit);
        assert!(!shown.contains("SECRET") && !shown.contains("PW1"), "{shown}");
        assert!(shown.contains("old.example/f?") && shown.ends_with("): timed out"), "{shown}");
        for tail in ["HTTPS://x.example/a?key=SECRET", "got https://x.example/a?sig=SECRET).", "a://b?key=SECRET http://c.example/?key=SECRET", "bad https://?key=SECRET x"] {
            let shown = redact_job_error(tail, now, can_edit);
            assert!(!shown.contains("SECRET"), "{shown}");
        }
    }
    let same = format!("HTTP 500 from {now}");
    assert_eq!(redact_job_error(&same, now, true), same);
    assert_eq!(redact_job_error("no URL here :// at all", now, false).matches("at all").count(), 1);
    // Idempotent for a URL that holds a secret itself.
    let keyed = "https://a.example/f?key=SECRET (x)&y=1";
    let shown = redact_job_error(&format!("failed: {keyed}"), keyed, true);
    assert!(!shown.contains("SECRET"), "{shown}");
}
