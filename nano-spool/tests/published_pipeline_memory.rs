// SPDX-License-Identifier: AGPL-3.0-or-later
//! NAN-6314: a new program over 128 MiB cannot get onto an ingest node, but one that was published
//! before that limit existed keeps running. With the real `nano-spool` executable as the worker.

use nano_spool::ingest::forge_bridge::ForgeAutoSynthesizer;
use nano_spool::ingest::pipeline_control::{PipelineControlStore, PipelinePromoteRequest};
use nano_spool::ingest::registry::ParserRegistry;
use ocsf_forge::vrl_sandbox::register_worker_executable;

fn request(name: &str, vrl_source: String) -> PipelinePromoteRequest {
    PipelinePromoteRequest {
        tenant_id: "default".to_string(),
        name: name.to_string(),
        match_values: vec![name.to_string()],
        vrl_source,
        ocsf_version: None,
        revision: Some(1),
        log_source_id: Some(format!("lsrc_{name}")),
        force: true,
    }
}

const EVENT: &str = ". = {\"class_uid\": 3002, \"category_uid\": 3, \"activity_id\": 1, \"time\": 1700000000000}\n";

/// About 2 MiB for each regular expression.
fn large_program() -> String {
    let regexes = (0..120)
        .map(|i| format!("a{i} = match(string!(.message), r'(a{{100}}){{{}}}')\n", 100 + i % 7));
    regexes.chain([EVENT.to_string()]).collect()
}

#[test]
fn a_large_program_runs_only_if_it_was_published_before() {
    register_worker_executable(env!("CARGO_BIN_EXE_nano-spool").into());
    let registry = ParserRegistry::new();
    let store = PipelineControlStore::new();
    let class_of = |name| registry.parse_raw_for_tenant("default", Some(name), "x", 1_700_000_000_000, 1).class_uid;

    // Publish, deploy, revert and the reconciler all send this request, with `force` or without.
    for force in [true, false] {
        let mut new = request("old", large_program());
        new.force = force;
        let refused = format!("{:?}", store.promote_pipeline(&registry, None, new).unwrap_err());
        assert!(refused.contains("of memory to compile"), "{refused}");
        assert!(refused.contains("shorter repeats") && refused.contains("keeps running"), "{refused}");
    }
    // The forge.
    let yaml = format!(
        "name: old\nmatch_values: [old]\nocsf_version: \"1.10.0\"\nsamples:\n  - raw: 'x'\n    expect:\n      class_uid: 3002\nparser_vrl: |\n  {}\n",
        large_program().trim_end().replace('\n', "\n  ")
    );
    let forged = ForgeAutoSynthesizer::offline().promote_parser_yaml_with_replace_mode_and_raw_vrl(
        &registry, &yaml, Some("default"), None, &[], Some("old"), &["x".to_string()], None, None, false, false, false, true,
    );
    let refused = match forged {
        Ok(result) => {
            assert!(!result.promoted);
            format!("{:?} {:?}", result.rejection_reason, result.diagnostics)
        }
        Err(error) => format!("{error:#}"),
    };
    assert!(refused.contains("of memory to compile"), "{refused}");
    assert_eq!(class_of("old"), 0, "nothing was installed");

    store
        .apply_snapshot(&registry, None, vec![request("old", large_program()), request("small", EVENT.to_string())])
        .unwrap();
    assert_eq!((class_of("old"), class_of("small")), (3002, 3002));
}
