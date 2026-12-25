//! AWS VPC Flow Logs generator (`source_type = "aws_vpc_flow"`).
//!
//! Emits exact CloudWatch Logs JSON VPC Flow records accepted by
//! `deploy/parsers-ocsf/aws_vpc_flow/parser.yaml` (`match_values: ["aws_vpc_flow"]`)
//! -> OCSF 1.10.0 Network Activity (`class_uid = 4001`, `activity_id = 6` Traffic).
//!
//! Routine baseline models internal VPC network flows:
//! - `app-lnx-*` (`10.2.20.1..8`) -> `kafka-uat-01` (`10.2.50.10:9092`) internal Kafka producers
//! - Normal app -> DB flows (`10.2.20.1..8` -> `10.2.30.1..4:5432`, `:6379`)
//! - Normal host -> AD DC (`10.2.0.10:389` / `:88`) and internal HTTPS (`:443`) flows

use chrono::{DateTime, Utc};
use rand::Rng;

use crate::entity::Entity;
use crate::event::Event;

/// Deterministic IP & EC2 instance ID of `kafka-uat-01.corp.local` shared across
/// baseline VPC Flow, baseline CloudTrail, baseline Linux Sysmon, and Scenario 6.
pub const KAFKA_UAT_HOST: &str = "kafka-uat-01.corp.local";
pub const KAFKA_UAT_IP: &str = "10.2.50.10";
pub const KAFKA_UAT_INSTANCE_ID: &str = "i-0a8f91c2b3d4e5f60";
pub const KAFKA_UAT_ROLE_ARN: &str =
    "arn:aws:sts::811596193553:assumed-role/kafka-uat-ec2-role/i-0a8f91c2b3d4e5f60";

const APP_PRODUCER_IPS: &[&str] = &[
    "10.2.20.1",
    "10.2.20.2",
    "10.2.20.3",
    "10.2.20.4",
    "10.2.20.5",
    "10.2.20.6",
    "10.2.20.7",
    "10.2.20.8",
];

const DB_SERVER_IPS: &[(&str, u16, &str)] = &[
    ("10.2.30.1", 5432, "i-0db0001a2b3c4d5e1"),
    ("10.2.30.2", 5432, "i-0db0001a2b3c4d5e2"),
    ("10.2.30.3", 5432, "i-0db0001a2b3c4d5e3"),
    ("10.2.30.10", 6379, "i-0rd0001a2b3c4d5e4"),
];

#[derive(Default)]
pub struct AwsVpcFlowGenerator;

impl AwsVpcFlowGenerator {
    pub fn new() -> Self {
        Self
    }

    /// Generate routine internal enterprise VPC Flow traffic.
    pub fn generate(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let r: f64 = rng.random();
        if r < 0.40 {
            // Routine internal Kafka producer traffic from `app-lnx-*` -> `kafka-uat-01:9092`
            let src_ip = APP_PRODUCER_IPS[rng.random_range(0..APP_PRODUCER_IPS.len())];
            self.generate_scripted_flow(
                ts,
                src_ip,
                KAFKA_UAT_IP,
                rng.random_range(36000u16..60999),
                9092,
                6,
                rng.random_range(12u64..180),
                rng.random_range(4_096u64..98_304),
                "ACCEPT",
                "ingress",
                KAFKA_UAT_INSTANCE_ID,
                "us-east-1",
            )
        } else if r < 0.75 {
            // Routine app -> PostgreSQL / Redis database traffic on expected hosts
            let src_ip = APP_PRODUCER_IPS[rng.random_range(0..APP_PRODUCER_IPS.len())];
            let (dst_ip, dst_port, inst_id) =
                DB_SERVER_IPS[rng.random_range(0..DB_SERVER_IPS.len())];
            self.generate_scripted_flow(
                ts,
                src_ip,
                dst_ip,
                rng.random_range(36000u16..60999),
                dst_port,
                6,
                rng.random_range(8u64..120),
                rng.random_range(2_048u64..65_536),
                "ACCEPT",
                "egress",
                inst_id,
                "us-east-1",
            )
        } else {
            // Routine host -> internal AD DC (LDAP/Kerberos) or internal HTTPS API
            let (dst_ip, dst_port, inst_id) = match rng.random_range(0u8..3) {
                0 => ("10.2.0.10", 389u16, "i-0dc0001a2b3c4d501"),
                1 => ("10.2.0.10", 88u16, "i-0dc0001a2b3c4d501"),
                _ => ("10.2.20.1", 443u16, "i-0ap0001a2b3c4d501"),
            };
            self.generate_scripted_flow(
                ts,
                &entity.ip,
                dst_ip,
                rng.random_range(49152u16..65500),
                dst_port,
                6,
                rng.random_range(5u64..60),
                rng.random_range(1_024u64..16_384),
                "ACCEPT",
                "egress",
                inst_id,
                "us-east-1",
            )
        }
    }

    /// Build a CloudWatch JSON VPC Flow Log event matching `deploy/parsers-ocsf/aws_vpc_flow/parser.yaml`.
    #[allow(clippy::too_many_arguments)]
    pub fn generate_scripted_flow(
        &self,
        ts: DateTime<Utc>,
        src_ip: &str,
        dst_ip: &str,
        src_port: u16,
        dst_port: u16,
        protocol: u8,
        packets: u64,
        bytes: u64,
        action: &str,
        direction: &str,
        instance_id: &str,
        region: &str,
    ) -> Event {
        let start_sec = ts.timestamp();
        let end_sec = start_sec + 5;
        let payload = serde_json::json!({
            "version": 5,
            "account_id": "811596193553",
            "interface_id": format!("eni-{}", &instance_id[instance_id.len().saturating_sub(12)..]),
            "srcaddr": src_ip,
            "dstaddr": dst_ip,
            "srcport": src_port,
            "dstport": dst_port,
            "protocol": protocol,
            "packets": packets,
            "bytes": bytes,
            "start": start_sec,
            "end": end_sec,
            "action": action,
            "log_status": "OK",
            "vpc_id": "vpc-0a1b2c3d4e5f67890",
            "subnet_id": "subnet-0a1b2c3d4e5f67890",
            "instance_id": instance_id,
            "region": region,
            "az_id": "use1-az1",
            "flow-direction": direction,
            "type": "IPv4",
        });

        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "aws_vpc_flow".to_string(),
            display_label: format!("[vpc_flow] {src_ip} -> {dst_ip}:{dst_port} {action}"),
        }
    }
}
