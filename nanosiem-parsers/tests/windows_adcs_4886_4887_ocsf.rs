// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6532: Verify Windows AD CS Event IDs 4886 (Certificate Request Received)
//! and 4887 (Certificate Approved & Issued) parse cleanly into valid OCSF 1.10.0
//! `Entity Management (3004)` records across BOTH `windows_event` (JSON) and
//! `windows_event_xml` (native XML) parsers with zero OCSF contract errors.

use nanosiem_parsers::parser_repository::parse_parser_yaml;
use nanosiem_parsers::parsers::{validate_ocsf_event, VrlValidator};

const WINDOWS_EVENT_JSON_YAML: &str =
    include_str!("../../deploy/parsers-ocsf/windows_event/parser.yaml");
const WINDOWS_EVENT_XML_YAML: &str =
    include_str!("../../deploy/parsers-ocsf/windows_event_xml/parser.yaml");

#[tokio::test]
async fn windows_adcs_4886_and_4887_parse_into_valid_ocsf_3004_json_and_xml() {
    nanosiem_parsers::parsers::test_sandbox::permit_in_process_for_test_harness();
    let validator = VrlValidator::new();

    for (label, yaml_src) in [
        ("windows_event", WINDOWS_EVENT_JSON_YAML),
        ("windows_event_xml", WINDOWS_EVENT_XML_YAML),
    ] {
        let parsed = parse_parser_yaml(yaml_src).expect("valid parser.yaml");
        let vrl = parsed.parser_vrl.as_deref().expect("parser_vrl present");
        let samples = parsed.samples.unwrap_or_default();

        // Filter to our 4886 and 4887 samples.
        let adcs_samples: Vec<_> = samples
            .iter()
            .filter(|s| s.raw.contains("4886") || s.raw.contains("4887"))
            .collect();
        assert_eq!(
            adcs_samples.len(),
            2,
            "{label} must bundle both 4886 and 4887 samples"
        );

        let inputs: Vec<String> = adcs_samples
            .iter()
            .map(|s| serde_json::json!({ "message": s.raw }).to_string())
            .collect();
        let results = validator
            .test_vrl_batch(vrl, &inputs)
            .await
            .expect("VRL batch execution");

        for (idx, res) in results.into_iter().enumerate() {
            assert!(
                res.success,
                "{label} sample #{idx} VRL failed: {:?}",
                res.error
            );
            let output = res.output.expect("VRL output JSON");
            let report = validate_ocsf_event(&output);
            assert!(
                report.valid,
                "{label} sample #{idx} failed OCSF 1.10.0 validation: {:?}",
                report.errors
            );

            assert_eq!(output["class_uid"], 3004);
            assert_eq!(output["activity_id"], 1);
            assert_eq!(output["entity"]["type"], "Certificate");
            assert_eq!(output["entity"]["uid"], "42");
            assert_eq!(output["entity"]["user"]["name"], "alice");
            assert_eq!(output["actor"]["user"]["name"], "alice");
            assert_eq!(output["unmapped"]["adcs_template"], "ESC1-User");
            assert!(
                output["unmapped"]["adcs_san"]
                    .as_str()
                    .is_some_and(|s| s.contains("upn=administrator@")),
                "{label} sample #{idx} must extract AD CS SAN attribute"
            );
            let event_code = output["metadata"]["event_code"].as_str().unwrap_or("");
            assert!(
                event_code == "4886" || event_code == "4887",
                "{label} sample #{idx} unexpected event_code {event_code}"
            );
            assert_eq!(output["severity_id"], 4, "{label} SAN sample must be High (4)");
        }
    }
}

/// Fable Round 1 P2-4 regression:
/// 1. Numeric Windows AD CS `Disposition = "30"` (Denied) AND `DispositionMessage = "Denied ..."`
///    map to `status_id = 2` ("Failure") across BOTH JSON and XML parsers!
/// 2. Non-SAN `4886` certificate requests emit identical `severity_id = 2` ("Low") across
///    BOTH `windows_event` (JSON) and `windows_event_xml` (XML) parsers!
#[tokio::test]
async fn windows_adcs_numeric_disposition_denied_and_json_xml_severity_parity() {
    nanosiem_parsers::parsers::test_sandbox::permit_in_process_for_test_harness();
    let validator = VrlValidator::new();

    let json_parser = parse_parser_yaml(WINDOWS_EVENT_JSON_YAML).expect("json parser.yaml");
    let xml_parser = parse_parser_yaml(WINDOWS_EVENT_XML_YAML).expect("xml parser.yaml");
    let json_vrl = json_parser.parser_vrl.as_deref().unwrap();
    let xml_vrl = xml_parser.parser_vrl.as_deref().unwrap();

    // Case 1: Numeric Disposition = "30" (Windows AD CS Denied) + DispositionMessage
    let denied_json_raw = serde_json::json!({
        "EventID": 4887,
        "Channel": "Security",
        "Computer": "CA01.corp.example",
        "TimeCreated": "2026-08-18T12:12:00Z",
        "EventData": {
            "RequestId": "43",
            "Requester": "CORP\\bob",
            "Disposition": "30",
            "DispositionMessage": "Denied by Policy Module",
            "Attributes": "CertificateTemplate:User"
        }
    })
    .to_string();
    let denied_xml_raw = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-CertificationAuthority"/><EventID>4887</EventID><Level>4</Level><TimeCreated SystemTime="2026-08-18T12:12:00Z"/><EventRecordID>703</EventRecordID><Channel>Security</Channel><Computer>CA01.corp.example</Computer></System><EventData><Data Name="RequestId">43</Data><Data Name="Requester">CORP\bob</Data><Data Name="Disposition">30</Data><Data Name="DispositionMessage">Denied by Policy Module</Data><Data Name="Attributes">CertificateTemplate:User</Data></EventData></Event>"#;

    // Case 2: Non-SAN 4886 request (must match severity_id == 2 "Low" on BOTH JSON and XML!)
    let nosan_json_raw = serde_json::json!({
        "EventID": 4886,
        "Channel": "Security",
        "Computer": "CA01.corp.example",
        "TimeCreated": "2026-08-18T12:13:00Z",
        "EventData": {
            "RequestId": "44",
            "Requester": "CORP\\carol",
            "Attributes": "CertificateTemplate:WorkstationAuth"
        }
    })
    .to_string();
    let nosan_xml_raw = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-CertificationAuthority"/><EventID>4886</EventID><Level>4</Level><TimeCreated SystemTime="2026-08-18T12:13:00Z"/><EventRecordID>704</EventRecordID><Channel>Security</Channel><Computer>CA01.corp.example</Computer></System><EventData><Data Name="RequestId">44</Data><Data Name="Requester">CORP\carol</Data><Data Name="Attributes">CertificateTemplate:WorkstationAuth</Data></EventData></Event>"#;

    // Case 3: DispositionMessage = "Denied" with numeric Disposition = "20" absent / empty
    let msg_denied_json_raw = serde_json::json!({
        "EventID": 4887,
        "Channel": "Security",
        "Computer": "CA01.corp.example",
        "TimeCreated": "2026-08-18T12:14:00Z",
        "EventData": {
            "RequestId": "45",
            "Requester": "CORP\\dave",
            "DispositionMessage": "Request Denied by Administrator",
            "Attributes": "CertificateTemplate:User"
        }
    })
    .to_string();
    let msg_denied_xml_raw = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-CertificationAuthority"/><EventID>4887</EventID><Level>4</Level><TimeCreated SystemTime="2026-08-18T12:14:00Z"/><EventRecordID>705</EventRecordID><Channel>Security</Channel><Computer>CA01.corp.example</Computer></System><EventData><Data Name="RequestId">45</Data><Data Name="Requester">CORP\dave</Data><Data Name="DispositionMessage">Request Denied by Administrator</Data><Data Name="Attributes">CertificateTemplate:User</Data></EventData></Event>"#;

    for (label, vrl, inputs) in [
        (
            "windows_event",
            json_vrl,
            vec![denied_json_raw, nosan_json_raw, msg_denied_json_raw],
        ),
        (
            "windows_event_xml",
            xml_vrl,
            vec![
                denied_xml_raw.to_string(),
                nosan_xml_raw.to_string(),
                msg_denied_xml_raw.to_string(),
            ],
        ),
    ] {
        let wrapped: Vec<String> = inputs
            .into_iter()
            .map(|raw| serde_json::json!({ "message": raw }).to_string())
            .collect();
        let results = validator
            .test_vrl_batch(vrl, &wrapped)
            .await
            .expect("VRL batch execution");
        assert_eq!(results.len(), 3);

        // 0: Numeric Disposition=30 -> Failure (status_id=2)
        let out0 = results[0].output.as_ref().expect("out0");
        assert!(validate_ocsf_event(out0).valid);
        assert_eq!(out0["status_id"], 2, "{label}: Disposition=30 must map to status_id=2");
        assert_eq!(out0["status"], "Failure");
        assert_eq!(out0["severity_id"], 2, "{label}: non-SAN denied 4887 must have severity_id=2");

        // 1: Non-SAN 4886 -> Success (1) & Low severity_id=2 parity across JSON & XML
        let out1 = results[1].output.as_ref().expect("out1");
        assert!(validate_ocsf_event(out1).valid);
        assert_eq!(out1["status_id"], 1);
        assert_eq!(
            out1["severity_id"], 2,
            "{label}: non-SAN 4886 must have severity_id=2 parity across JSON and XML"
        );
        assert_eq!(out1["severity"], "Low");

        // 2: DispositionMessage denied -> Failure (status_id=2)
        let out2 = results[2].output.as_ref().expect("out2");
        assert!(validate_ocsf_event(out2).valid);
        assert_eq!(
            out2["status_id"], 2,
            "{label}: DispositionMessage 'Denied' must map to status_id=2"
        );
    }
}
