// SPDX-License-Identifier: AGPL-3.0-or-later

//! Process-isolated integration tests verifying `AIRGAP_MODE=true` transport
//! chokepoints (`UrlFetcher`, `InputLookupService`, `GitHubWriteClient`) refuse
//! outbound egress before DNS resolution or network connection.
//!
//! Kept in its own integration-test binary so mutating `AIRGAP_MODE=true`
//! cannot race with parallel unit tests in `nanosiem-core`.

use nanosiem_rules::detection_code_target::{GitHubWriteClient, GitHubWriteError};
use nanosiem_core::inputlookup::{
    FetchError, InputLookupConfig, InputLookupError, InputLookupFormat, InputLookupParams,
    InputLookupService, UrlFetcher, UrlTemplate,
};

#[tokio::test]
async fn airgap_mode_env_blocks_url_fetcher_inputlookup_and_github_write_client() {
    // SAFETY: this integration test binary contains only this single test function.
    unsafe {
        std::env::set_var("AIRGAP_MODE", "true");
    }

    // 1. UrlFetcher::fetch refuses with FetchError::AirGapDisabled before DNS/connect.
    let fetcher = UrlFetcher::new(InputLookupConfig::default());
    let fetch_err = fetcher
        .fetch("https://example.com/iocs.csv", Some(5), 60)
        .await
        .expect_err("UrlFetcher must refuse outbound fetch in AIRGAP_MODE=true");
    assert!(
        matches!(fetch_err, FetchError::AirGapDisabled),
        "expected FetchError::AirGapDisabled, got {fetch_err:?}"
    );

    // 2. InputLookupService data-source and enrichment modes both refuse external URLs.
    let svc = InputLookupService::new(InputLookupConfig::default());
    let ds_params = InputLookupParams {
        url: UrlTemplate::new("https://example.com/iocs.json"),
        format: InputLookupFormat::Json,
        key_field: None,
        timeout_secs: 5,
        max_rows: 100,
        cache_ttl_secs: 60,
    };
    let ds_err = svc
        .fetch_data_source(&ds_params)
        .await
        .expect_err("InputLookupService data source must refuse external URL in AIRGAP_MODE=true");
    assert!(
        matches!(ds_err, InputLookupError::FetchError(FetchError::AirGapDisabled)),
        "expected InputLookupError::FetchError(AirGapDisabled), got {ds_err:?}"
    );

    let enrich_params = InputLookupParams {
        url: UrlTemplate::new("https://example.com/{src_ip}/json"),
        format: InputLookupFormat::Json,
        key_field: Some("src_ip".to_string()),
        timeout_secs: 5,
        max_rows: 100,
        cache_ttl_secs: 60,
    };
    let enrich_err = svc
        .enrich_results(
            vec![serde_json::json!({ "src_ip": "198.51.100.7" })],
            &enrich_params,
        )
        .await
        .expect_err("InputLookupService enrichment must refuse external URL in AIRGAP_MODE=true");
    assert!(
        matches!(
            enrich_err,
            InputLookupError::FetchError(FetchError::AirGapDisabled)
        ),
        "expected InputLookupError::FetchError(AirGapDisabled), got {enrich_err:?}"
    );

    // 3. GitHubWriteClient refuses before DNS resolution or HTTP connect.
    let gh = GitHubWriteClient::new("ghp_dummy_token".to_string());
    let gh_err = gh
        .check_access("https://github.com/nano-rs/rules")
        .await
        .expect_err("GitHubWriteClient must refuse outbound calls in AIRGAP_MODE=true");
    assert!(
        matches!(gh_err, GitHubWriteError::BlockedEndpoint(ref m) if m.contains("AIRGAP_MODE")),
        "expected BlockedEndpoint mentioning AIRGAP_MODE, got {gh_err:?}"
    );
}
