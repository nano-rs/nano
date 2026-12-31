// SPDX-License-Identifier: AGPL-3.0-or-later
//! NAN-6314 (f083): a process without a worker executable runs the IR compiler's own output and
//! refuses everything else. A separate test binary, because registration is per process.

use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use ocsf_forge::verifier::{compile_vrl_checked, CompileError};

#[tokio::test]
async fn submitted_vrl_fails_closed_and_synthesis_still_works() {
    let error = compile_vrl_checked(".ok = true").err().unwrap();
    assert!(
        matches!(&error, CompileError::NotChecked(why) if why.contains("isolation is unavailable")),
        "comparisons must see that it was not checked: {error:?}"
    );

    let samples: Vec<String> = (0..8)
        .map(|i| {
            format!(
                r#"{{"time":"2026-01-02T03:04:0{i}Z","event":"login","user":"u{i}","src_ip":"10.0.0.{i}","result":"success"}}"#
            )
        })
        .collect();
    let artifact = ForgeEngine::offline(ForgeConfig::default()).forge(&samples, None).await.unwrap();
    assert!(artifact.verification.gate2_runtime_ok, "{:?}", artifact.verification.errors);
}
