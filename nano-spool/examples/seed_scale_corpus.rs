// SPDX-License-Identifier: AGPL-3.0-or-later

//! Fast parallel local scale-corpus generator mirroring `path.nano.rs` multi-class topology.
//!
//! Writes `N` multi-class OCSF 1.10.0 `.seg` files spanning `[now - 30d, now]` directly to disk
//! (including `class_uid=2004` Detection Findings with nested `evidences[]` arrays, `raw_data`,
//! `message == raw_data` segments, and segment boundaries that straddle sliding 24h and 7d query
//! windows), then reconciles an authoritative `manifest.json` via [`ManifestCoordinator::open`].
//!
//! Run via:
//!   cargo run --release -p nano-spool --example seed_scale_corpus -- \
//!     --out-dir /tmp/nano-ocsf-scale --rows 2000000 --segments 72

use anyhow::{Context, Result};
use clap::Parser;
use nano_spool::storage::live_store::{write_segment_atomic_with_sidecar, ManifestCoordinator};
use nano_spool::storage::WriterConfig;
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, MS_PER_DAY};
use rayon::prelude::*;
use serde_json::json;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MS_PER_HOUR: i64 = 3_600_000;

#[derive(Parser, Debug)]
#[command(
    name = "seed_scale_corpus",
    about = "Generate a multi-million-row multi-class OCSF segment corpus for local scale hammering"
)]
struct Args {
    /// Output directory for `.seg` files and `manifest.json`.
    #[arg(long, default_value = "/tmp/nano-ocsf-scale")]
    out_dir: PathBuf,

    /// Total rows to generate across all segments.
    #[arg(long, default_value_t = 2_000_000)]
    rows: usize,

    /// Number of segments to emit (distributed across 24h, 7d, and 30d buckets).
    #[arg(long, default_value_t = 72)]
    segments: usize,

    /// Wipe any existing files in `--out-dir` before generating.
    #[arg(long, default_value_t = false)]
    clean: bool,
}

#[derive(Clone, Copy)]
struct SegSpec {
    idx: usize,
    class_uid: u32,
    source_type_id: u16,
    source_type: &'static str,
    start_ms: i64,
    end_ms: i64,
    rows: usize,
    msg_eq_raw: bool,
}

fn build_record(spec: &SegSpec, row_idx: usize, ts_ms: i64) -> OcsfRecord {
    let seq = ((spec.idx as u64) << 24) | (row_idx as u64);
    let id = mint_uuidv8(ts_ms, spec.class_uid, 0, seq);
    let host_idx = (row_idx + spec.idx * 17) % 512;
    let hostname = format!("wkstn-{:03}.corp.internal", host_idx);
    let user_idx = (row_idx + spec.idx * 7) % 200;
    let username = if row_idx % 23 == 0 {
        format!("svc-admin-{:02}", user_idx % 20)
    } else {
        format!("user-{:03}", user_idx)
    };
    let src_ip = format!("10.{}.{}.{}", (spec.idx % 16) + 1, (row_idx / 250) % 250, (row_idx % 250) + 1);
    let dst_ip = format!("198.51.{}.{}", (row_idx / 200) % 250, ((row_idx * 3) % 250) + 1);
    let severity_id = match row_idx % 20 {
        0 => 4,
        1..=3 => 3,
        4..=8 => 2,
        _ => 1,
    };

    let (payload, wire_bytes) = match spec.class_uid {
        1007 => {
            let cmd = if row_idx % 97 == 0 {
                format!(
                    "powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIAB7AH0AKQA= --seq={seq}"
                )
            } else if row_idx % 19 == 0 {
                format!("C:\\Windows\\System32\\svchost.exe -k netsvcs -p --timeout=30 --host={hostname}")
            } else {
                format!("C:\\Program Files\\App\\worker.exe --job={row_idx} --host={hostname} --user={username}")
            };
            let raw = format!(
                "{{\"EventID\":1,\"UtcTime\":\"2026-12-08T00:00:00Z\",\"Computer\":\"{hostname}\",\"User\":\"CORP\\\\{username}\",\"CommandLine\":\"{cmd}\",\"Image\":\"C:\\\\Windows\\\\System32\\\\powershell.exe\",\"ParentImage\":\"C:\\\\Windows\\\\explorer.exe\",\"Hashes\":\"SHA256={:064x}\",\"LogonGuid\":\"00000000-0000-0000-0000-{:012x}\",\"ProcessId\":{},\"ParentProcessId\":{},\"IntegrityLevel\":\"Medium\",\"TerminalSessionId\":1,\"padding\":\"{}\"}}",
                seq,
                seq,
                1000 + (row_idx % 50_000),
                400 + (row_idx % 1000),
                "sysmon_telemetry_payload_v1_".repeat(12)
            );
            let msg = if row_idx % 17 == 0 {
                format!("Process creation error on {hostname}: {cmd}")
            } else {
                format!("Process started on {hostname} by {username}: {cmd}")
            };
            let wb = raw.len();
            (
                json!({
                    "class_uid": 1007,
                    "class_name": "Process Activity",
                    "category_uid": 1,
                    "activity_id": 1,
                    "severity_id": severity_id,
                    "status_id": 1,
                    "time": ts_ms,
                    "message": msg,
                    "raw_data": raw,
                    "metadata": { "version": "1.10.0", "product": { "name": "Sysmon", "vendor_name": "Microsoft" }, "log_source": spec.source_type },
                    "device": { "hostname": hostname, "ip": src_ip, "os": { "name": "Windows 11", "type_id": 100 } },
                    "actor": { "user": { "name": username, "uid": format!("S-1-5-21-1000-{}", user_idx) }, "process": { "name": "explorer.exe", "pid": 400 + (row_idx % 1000) } },
                    "process": { "name": if row_idx % 97 == 0 { "powershell.exe" } else { "worker.exe" }, "pid": 1000 + (row_idx % 50_000), "cmd_line": cmd, "file": { "path": "C:\\Windows\\System32\\powershell.exe" } },
                    "unmapped": { "sysmon_rule": format!("rule_{}", row_idx % 16), "event_record_id": seq }
                }),
                wb,
            )
        }
        3002 => {
            let failed = row_idx % 5 == 0;
            let status_id = if failed { 2 } else { 1 };
            let msg = if failed {
                format!("Authentication error timeout for {username} from {src_ip} on {hostname}")
            } else {
                format!("Authentication succeeded for {username} from {src_ip} on {hostname}")
            };
            let raw = format!(
                "{{\"actor\":\"{username}\",\"client_ip\":\"{src_ip}\",\"host\":\"{hostname}\",\"outcome\":\"{}\",\"reason\":\"{}\",\"session\":\"sess-{seq}\",\"user_agent\":\"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)\",\"padding\":\"{}\"}}",
                if failed { "FAILURE" } else { "SUCCESS" },
                if failed { "INVALID_CREDENTIALS_TIMEOUT" } else { "OK" },
                "auth_event_context_field_".repeat(12)
            );
            let wb = raw.len();
            (
                json!({
                    "class_uid": 3002,
                    "class_name": "Authentication",
                    "category_uid": 3,
                    "activity_id": 1,
                    "severity_id": severity_id,
                    "status_id": status_id,
                    "auth_protocol": "OIDC",
                    "time": ts_ms,
                    "message": msg,
                    "raw_data": raw,
                    "metadata": { "version": "1.10.0", "product": { "name": "Okta", "vendor_name": "Okta" }, "log_source": spec.source_type },
                    "device": { "hostname": hostname, "ip": src_ip },
                    "actor": { "user": { "name": username, "email_addr": format!("{username}@corp.internal") } },
                    "src_endpoint": { "ip": src_ip, "port": 40000 + (row_idx % 20000) },
                    "dst_endpoint": { "hostname": "sso.corp.internal", "port": 443 },
                    "service": { "name": "okta-sso" },
                    "unmapped": { "mfa_factor": if row_idx % 2 == 0 { "webauthn" } else { "push" } }
                }),
                wb,
            )
        }
        4001 => {
            let bytes_out = ((row_idx % 500) + 1) as u64 * 1024;
            let bytes_in = ((row_idx % 200) + 1) as u64 * 512;
            let raw = format!(
                "{{\"ts\":{ts_ms},\"uid\":\"C{seq:012x}\",\"id.orig_h\":\"{src_ip}\",\"id.resp_h\":\"{dst_ip}\",\"id.resp_p\":443,\"proto\":\"tcp\",\"conn_state\":\"{}\",\"orig_bytes\":{bytes_out},\"resp_bytes\":{bytes_in},\"host\":\"{hostname}\",\"note\":\"{}\",\"padding\":\"{}\"}}",
                if row_idx % 13 == 0 { "S0_TIMEOUT" } else { "SF" },
                if row_idx % 13 == 0 { "connection timeout error" } else { "normal flow" },
                "network_flow_wire_record_".repeat(12)
            );
            let msg = if spec.msg_eq_raw {
                raw.clone()
            } else {
                format!("TCP flow {src_ip} -> {dst_ip}:443 ({bytes_out}B out)")
            };
            let wb = raw.len();
            (
                json!({
                    "class_uid": 4001,
                    "class_name": "Network Activity",
                    "category_uid": 4,
                    "activity_id": 6,
                    "severity_id": severity_id,
                    "status_id": 1,
                    "time": ts_ms,
                    "message": msg,
                    "raw_data": raw,
                    "metadata": { "version": "1.10.0", "product": { "name": "Zeek", "vendor_name": "Zeek" }, "log_source": spec.source_type },
                    "device": { "hostname": hostname, "ip": src_ip },
                    "src_endpoint": { "ip": src_ip, "port": 30000 + (row_idx % 30000) },
                    "dst_endpoint": { "ip": dst_ip, "port": 443 },
                    "connection_info": { "protocol_name": "tcp", "direction": "Outbound" },
                    "traffic": { "bytes_out": bytes_out, "bytes_in": bytes_in, "packets": (row_idx % 80) + 2 },
                    "unmapped": { "conn_state": if row_idx % 13 == 0 { "S0" } else { "SF" } }
                }),
                wb,
            )
        }
        4003 => {
            let qname = format!("api-{:03}.service-{:02}.example.com", row_idx % 300, spec.idx % 10);
            let raw = format!(
                "{{\"query\":\"{qname}\",\"qtype\":\"A\",\"rcode\":\"NOERROR\",\"src\":\"{src_ip}\",\"host\":\"{hostname}\",\"answers\":[\"{dst_ip}\"],\"padding\":\"{}\"}}",
                "dns_resolution_record_".repeat(10)
            );
            let wb = raw.len();
            (
                json!({
                    "class_uid": 4003,
                    "class_name": "DNS Activity",
                    "category_uid": 4,
                    "activity_id": 1,
                    "severity_id": 1,
                    "status_id": 1,
                    "time": ts_ms,
                    "message": format!("DNS query {qname} from {src_ip}"),
                    "raw_data": raw,
                    "metadata": { "version": "1.10.0", "product": { "name": "Zeek DNS", "vendor_name": "Zeek" }, "log_source": spec.source_type },
                    "device": { "hostname": hostname, "ip": src_ip },
                    "src_endpoint": { "ip": src_ip, "port": 51000 + (row_idx % 10000) },
                    "dst_endpoint": { "ip": "10.0.0.53", "port": 53 },
                    "query": { "hostname": qname, "type": "A" },
                    "answers": [
                        { "rdata": dst_ip, "type": "A", "ttl": 300 },
                        { "rdata": "198.51.100.1", "type": "A", "ttl": 300 }
                    ]
                }),
                wb,
            )
        }
        6003 => {
            let op = match row_idx % 5 {
                0 => "AssumeRole",
                1 => "GetObject",
                2 => "PutBucketPolicy",
                3 => "DescribeInstances",
                _ => "ListBuckets",
            };
            let raw = format!(
                "{{\"eventName\":\"{op}\",\"awsRegion\":\"us-east-1\",\"sourceIPAddress\":\"{src_ip}\",\"userIdentity\":{{\"userName\":\"{username}\"}},\"requestID\":\"req-{seq}\",\"padding\":\"{}\"}}",
                "cloudtrail_api_audit_".repeat(12)
            );
            let wb = raw.len();
            (
                json!({
                    "class_uid": 6003,
                    "class_name": "API Activity",
                    "category_uid": 6,
                    "activity_id": 1,
                    "severity_id": severity_id,
                    "status_id": 1,
                    "time": ts_ms,
                    "message": format!("AWS CloudTrail {op} by {username}"),
                    "raw_data": raw,
                    "metadata": { "version": "1.10.0", "product": { "name": "CloudTrail", "vendor_name": "AWS" }, "log_source": spec.source_type },
                    "device": { "hostname": hostname, "ip": src_ip },
                    "actor": { "user": { "name": username } },
                    "api": { "operation": op, "service": { "name": "iam.amazonaws.com" } },
                    "cloud": { "provider": "AWS", "region": "us-east-1", "account": { "uid": "123456789012" } },
                    "src_endpoint": { "ip": src_ip }
                }),
                wb,
            )
        }
        2004 => {
            let title = match row_idx % 8 {
                0 => "Encoded PowerShell Execution",
                1 => "Kerberoasting Service Ticket Spike",
                2 => "Suspicious Cloud IAM Policy Change",
                3 => "Outbound C2 Beacon Pattern",
                4 => "Repeated Admin Authentication Failures",
                5 => "LSASS Credential Access Attempt",
                6 => "Anomalous DNS Tunneling Volume",
                _ => "Lateral Movement via SMB Admin Share",
            };
            let raw = format!(
                "{{\"finding_title\":\"{title}\",\"host\":\"{hostname}\",\"actor\":\"{username}\",\"src_ip\":\"{src_ip}\",\"rule_id\":\"rule-{}\",\"padding\":\"{}\"}}",
                row_idx % 8,
                "detection_finding_evidence_blob_".repeat(10)
            );
            let wb = raw.len();
            (
                json!({
                    "class_uid": 2004,
                    "class_name": "Detection Finding",
                    "category_uid": 2,
                    "activity_id": 1,
                    "severity_id": 3 + (row_idx % 3) as u32,
                    "status_id": 1,
                    "time": ts_ms,
                    "message": format!("Detection Finding: {title} on {hostname} ({username})"),
                    "raw_data": raw,
                    "metadata": { "version": "1.10.0", "product": { "name": "nano", "vendor_name": "nano" }, "log_source": spec.source_type },
                    "device": { "hostname": hostname, "ip": src_ip },
                    "actor": { "user": { "name": username } },
                    "finding_info": {
                        "uid": format!("finding-{seq}"),
                        "title": title,
                        "analytic": { "uid": format!("rule-{}", row_idx % 8), "name": title }
                    },
                    "evidences": [
                        {
                            "actor": { "user": { "name": username } },
                            "device": { "hostname": hostname, "ip": src_ip },
                            "process": { "name": "powershell.exe", "cmd_line": "powershell -encodedcommand SQBFAFgA" },
                            "src_endpoint": { "ip": src_ip },
                            "dst_endpoint": { "ip": dst_ip, "port": 443 }
                        },
                        {
                            "actor": { "user": { "name": username } },
                            "device": { "hostname": hostname, "ip": src_ip },
                            "query": { "hostname": "beacon.example.com" }
                        }
                    ]
                }),
                wb,
            )
        }
        _ => unreachable!(),
    };

    OcsfRecord {
        id,
        event_time_ms: ts_ms,
        ingest_time_ms: ts_ms + 50,
        class_uid: spec.class_uid,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: spec.source_type_id,
        source_type: spec.source_type.to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    let t0 = Instant::now();
    if args.clean && args.out_dir.exists() {
        std::fs::remove_dir_all(&args.out_dir)
            .with_context(|| format!("clean {}", args.out_dir.display()))?;
    }
    std::fs::create_dir_all(&args.out_dir)
        .with_context(|| format!("mkdir {}", args.out_dir.display()))?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock before epoch")?
        .as_millis() as i64;

    let seg_count = args.segments.max(12);
    let mut specs: Vec<SegSpec> = Vec::with_capacity(seg_count);

    // Ensure realistic path.nano.rs distribution:
    // - ~50% of segments in last 24h (including segments straddling now-24h!)
    // - ~33% of segments across 1d..7d (including segments straddling now-7d!)
    // - ~17% of segments across 7d..30d
    // - Include class_uid=2004 Detection Findings (with evidences[]) in EVERY time bucket!
    let classes: &[(u32, u16, &str, bool)] = &[
        (1007, 1, "windows_sysmon", false),
        (3002, 2, "okta", false),
        (4001, 3, "zeek_conn", false),
        (4001, 4, "squid_proxy", true),
        (4003, 5, "zeek_dns", false),
        (6003, 6, "aws_cloudtrail", false),
        (2004, 7, "detection_finding", false),
    ];

    let n_24h = (seg_count / 2).max(7);
    let n_7d = (seg_count / 3).max(7);
    let n_30d = seg_count.saturating_sub(n_24h + n_7d).max(4);
    let total_segs = n_24h + n_7d + n_30d;

    // 2004 segments get smaller realistic row counts (~5k rows each); telemetry segments split the rest.
    let mut idx = 0usize;
    let mut push_bucket = |count: usize, span_start_ms: i64, span_end_ms: i64| {
        let step = ((span_end_ms - span_start_ms) / count as i64).max(1_000);
        for i in 0..count {
            let (cls, stid, st, msg_eq_raw) = classes[idx % classes.len()];
            // Deliberately let the earliest segment in each window straddle the exact 24h / 7d boundary!
            let s_ms = if i == 0 {
                span_start_ms - 30 * 60 * 1_000
            } else {
                span_start_ms + (i as i64) * step
            };
            let e_ms = (span_start_ms + ((i as i64) + 1) * step).min(now_ms - 5_000);
            specs.push(SegSpec {
                idx,
                class_uid: cls,
                source_type_id: stid,
                source_type: st,
                start_ms: s_ms,
                end_ms: e_ms.max(s_ms + 1_000),
                rows: 0,
                msg_eq_raw,
            });
            idx += 1;
        }
    };

    push_bucket(n_24h, now_ms - 24 * MS_PER_HOUR, now_ms - 10_000);
    push_bucket(n_7d, now_ms - 7 * MS_PER_DAY, now_ms - 24 * MS_PER_HOUR);
    push_bucket(n_30d, now_ms - 30 * MS_PER_DAY, now_ms - 7 * MS_PER_DAY);

    let c2004_segs = specs.iter().filter(|s| s.class_uid == 2004).count();
    let c2004_rows_each = (args.rows / 200).clamp(1_000, 10_000);
    let c2004_total = c2004_segs * c2004_rows_each;
    let telemetry_segs = specs.len().saturating_sub(c2004_segs).max(1);
    let telemetry_rows_each = args.rows.saturating_sub(c2004_total).div_ceil(telemetry_segs).max(1_000);

    for s in &mut specs {
        s.rows = if s.class_uid == 2004 {
            c2004_rows_each
        } else {
            telemetry_rows_each
        };
    }

    let out_dir = &args.out_dir;
    let metas: Vec<(u32, u64, u64)> = specs
        .par_iter()
        .map(|spec| -> Result<(u32, u64, u64)> {
            let mut records = Vec::with_capacity(spec.rows);
            let span = (spec.end_ms - spec.start_ms).max(1);
            for r in 0..spec.rows {
                let ts = spec.start_ms + ((r as i64) * span) / (spec.rows as i64).max(1);
                records.push(build_record(spec, r, ts));
            }
            let seg_name = format!("scale_c{}_{:04}.seg", spec.class_uid, spec.idx);
            let seg_path = out_dir.join(&seg_name);
            let cfg = WriterConfig {
                stripe_rows: 8_192,
                tenant_id: "default".to_string(),
                logical_path: Some(seg_name),
                ..WriterConfig::default()
            };
            let (meta, _) = write_segment_atomic_with_sidecar(&seg_path, records, cfg)?;
            Ok((meta.class_uid, meta.row_count, meta.segment_file_bytes))
        })
        .collect::<Result<Vec<_>>>()?;

    let _coord = ManifestCoordinator::open(&args.out_dir)?;

    let total_rows: u64 = metas.iter().map(|m| m.1).sum();
    let total_bytes: u64 = metas.iter().map(|m| m.2).sum();
    let c2004_rows: u64 = metas.iter().filter(|m| m.0 == 2004).map(|m| m.1).sum();
    println!(
        "Seeded {} segments ({} total rows, {} class_uid=2004 findings w/ evidences[], {:.1} MiB on disk) in {:.2}s -> {}",
        total_segs,
        total_rows,
        c2004_rows,
        total_bytes as f64 / (1024.0 * 1024.0),
        t0.elapsed().as_secs_f64(),
        args.out_dir.display(),
    );
    Ok(())
}
