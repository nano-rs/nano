//! Sysmon for Linux XML generator (`source_type = "linux_sysmon"`).
//!
//! Emits exact `<Event><System>...<EventData><Data Name="...">...</Data></EventData></Event>`
//! XML parsed by `deploy/parsers-ocsf/sysmon_linux_xml/parser.yaml`
//! (`match_values: ["linux_sysmon"]`).
//!
//! Models realistic Linux enterprise servers (web/app/K8s/DB/CI hosts), including:
//! - Habitual "ugly" legacy web workers (`java -> /bin/sh -c /opt/deploy/healthcheck.sh`,
//!   `php-fpm8.2 -> /usr/sbin/sendmail -t -i`, `node -> /usr/bin/convert /tmp/upload_<hex>.png`)
//! - Volatile K8s hashed pod names, CI runner pools, Docker image build tags, dated backups
//! - Realistic EID 3 network connects with `DestinationHostname="-"` and Zipfian internal/external
//!   `ip:port` destinations (exercising placeholder rejection + internal lateral tracking).

use chrono::{DateTime, Utc};
use rand::Rng;

use crate::entity::Entity;
use crate::event::Event;
use crate::generators::stable_hash;

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub struct LinuxSysmonGenerator;

impl LinuxSysmonGenerator {
    pub fn new() -> Self {
        Self
    }

    pub fn generate(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        oom_stress_rate: f64,
        rng: &mut impl Rng,
    ) -> Event {
        let h = stable_hash(&entity.hostname);
        // Routine baseline on `kafka-uat-01.corp.local` (10.2.50.10) so the host
        // matures cleanly before Scenario 6 (`kafka_unauth_rce_imds_cloud_k8s`) hits it.
        if rng.random_bool(0.06) {
            if rng.random_bool(0.35) {
                return self.build_eid3_xml(
                    ts,
                    crate::generators::aws_vpc_flow::KAFKA_UAT_HOST,
                    rng.random_range(1200u32..9000),
                    "/usr/lib/jvm/java-21/bin/java",
                    "kafka",
                    crate::generators::aws_vpc_flow::KAFKA_UAT_IP,
                    "10.2.30.1",
                    "-",
                    2181,
                    rng,
                );
            }
            let (user, parent_img, img, cmd) = if rng.random_bool(0.6) {
                (
                    "dd-agent",
                    "/opt/datadog-agent/bin/agent/datadog-agent",
                    "/usr/bin/ps",
                    "ps -ef",
                )
            } else {
                (
                    "kafka",
                    "/usr/lib/systemd/systemd",
                    "/usr/lib/jvm/java-21/bin/java",
                    "/usr/lib/jvm/java-21/bin/java -Xmx4g -cp /opt/kafka/libs/kafka.jar kafka.Kafka /etc/kafka/server.properties",
                )
            };
            return self.build_eid1_xml(
                ts,
                crate::generators::aws_vpc_flow::KAFKA_UAT_HOST,
                rng.random_range(2000u32..50000),
                rng.random_range(200u32..1999),
                user,
                parent_img,
                img,
                cmd,
                rng,
            );
        }

        let linux_host = if rng.random::<f64>() < oom_stress_rate.clamp(0.0, 0.85) {
            // Adversarial K8s hashed pod / CI runner churn (tests `canonical_subject` folding!)
            if rng.random_bool(0.5) {
                format!(
                    "payments-api-{:08x}a1-{:05x}",
                    rng.random::<u32>(),
                    rng.random::<u32>() & 0xfffff
                )
            } else {
                format!("github-runner-linux-{}", rng.random_range(10000u32..999999))
            }
        } else {
            match h % 4 {
                0 => format!("web-lnx-{:03}.corp.local", (h % 64) + 1),
                1 => format!("app-lnx-{:03}.corp.local", (h % 64) + 1),
                2 => format!("db-lnx-{:03}.corp.local", (h % 32) + 1),
                _ => format!("ci-lnx-{:03}.corp.local", (h % 32) + 1),
            }
        };

        // 75% EID 1 ProcessCreate, 25% EID 3 NetworkConnect
        if rng.random_bool(0.25) {
            return self.generate_net_connect(ts, &linux_host, entity, h, rng);
        }
        self.generate_proc_create(ts, &linux_host, h, rng)
    }

    fn generate_proc_create(
        &self,
        ts: DateTime<Utc>,
        host: &str,
        h: usize,
        rng: &mut impl Rng,
    ) -> Event {
        let role = h % 4;
        let hex8 = format!("{:08x}", rng.random::<u32>());
        let build_num = rng.random_range(10_000u32..999_999);

        let (user, parent_img, img, cmd) = match role {
            // Role 0: Linux web servers (with habitual ugly helpers + Ansible/Qualys/SRE noise + routine apache2->curl)
            0 => match rng.random_range(0u8..9) {
                0 => (
                    "tomcat",
                    "/usr/lib/jvm/java-21/bin/java",
                    "/bin/sh",
                    "/bin/sh -c /opt/deploy/healthcheck.sh --port 8080".to_string(),
                ),
                1 => (
                    "www-data",
                    "/usr/sbin/php-fpm8.2",
                    "/usr/sbin/sendmail",
                    "/usr/sbin/sendmail -t -i".to_string(),
                ),
                2 => (
                    "nodeapp",
                    "/usr/bin/node",
                    "/usr/bin/convert",
                    format!("/usr/bin/convert /tmp/upload_{hex8}{hex8}.png -resize 800x600 /tmp/out_{hex8}.webp"),
                ),
                3 => (
                    "dd-agent",
                    "/opt/datadog-agent/bin/agent/datadog-agent",
                    "/usr/bin/curl",
                    "curl -s http://127.0.0.1:8080/health".to_string(),
                ),
                4 => (
                    "sre-ops",
                    "/usr/sbin/sshd",
                    "/usr/bin/whoami",
                    "whoami".to_string(),
                ),
                5 => (
                    "ansible",
                    "/usr/sbin/sshd",
                    "/usr/bin/python3",
                    format!("/usr/bin/python3 /home/ansible/.ansible/tmp/ansible-tmp-1734900000.{build_num}-{build_num}-{hex8}/AnsiballZ_setup.py"),
                ),
                6 => (
                    "root",
                    "/usr/local/qualys/cloud-agent/bin/qualys-cloud-agent",
                    "/usr/bin/lsof",
                    "/usr/bin/lsof -i -P -n".to_string(),
                ),
                7 => (
                    // Routine habitual apache2 -> curl (hidden config URL) on Linux web servers!
                    // Establishes apache2->curl as 0-bit normal so Scenario 13 proves process->network catches `curl -> ajsd833.tk`.
                    "www-data",
                    "/usr/sbin/apache2",
                    "/usr/bin/curl",
                    "/usr/bin/curl -sS -K /etc/apache2/webhook.cfg".to_string(),
                ),
                _ => (
                    "root",
                    "/usr/lib/systemd/systemd",
                    "/usr/sbin/logrotate",
                    "/usr/sbin/logrotate /etc/logrotate.conf".to_string(),
                ),
            },
            // Role 1: App / K8s nodes (includes massive Java classpath + volatile JVM tmpdir)
            1 => match rng.random_range(0u8..5) {
                0 => (
                    "root",
                    "/usr/bin/containerd",
                    "/usr/bin/runc",
                    format!("/usr/bin/runc --root /run/containerd/runc/k8s.io start pod-{hex8}"),
                ),
                1 => (
                    "app",
                    "/usr/bin/python3",
                    "/usr/bin/gunicorn",
                    "gunicorn --workers 4 app.wsgi:application".to_string(),
                ),
                2 => (
                    "app",
                    "/usr/lib/systemd/systemd",
                    "/usr/lib/jvm/java-21/bin/java",
                    format!("/usr/lib/jvm/java-21/bin/java -Xmx8g -Djava.io.tmpdir=/tmp/jvm_{hex8} -cp /opt/billing/lib/core.jar:/opt/billing/lib/spring.jar:/opt/billing/lib/netty.jar com.acme.LedgerService --instance={build_num}"),
                ),
                3 => (
                    "root",
                    "/usr/sbin/cron",
                    "/usr/bin/find",
                    "/usr/bin/find /var/tmp -mtime +7 -delete".to_string(),
                ),
                _ => (
                    "dd-agent",
                    "/opt/datadog-agent/bin/agent/datadog-agent",
                    "/usr/bin/ps",
                    "ps -ef".to_string(),
                ),
            },
            // Role 2: DB servers (dated backup archives exercising embedded-digit skeleton folding!)
            2 => match rng.random_range(0u8..3) {
                0 => (
                    "postgres",
                    "/usr/sbin/cron",
                    "/usr/bin/pg_dump",
                    format!("/usr/bin/pg_dump -Fc prod_db -f /var/backups/db202612{}.dump", rng.random_range(10u8..28)),
                ),
                1 => (
                    "root",
                    "/usr/sbin/cron",
                    "/usr/bin/tar",
                    format!("/usr/bin/tar -czf /var/backups/wal202612{build_num}.tar.gz /var/lib/postgresql/wal"),
                ),
                _ => (
                    "postgres",
                    "/usr/lib/postgresql/17/bin/postgres",
                    "/usr/bin/gzip",
                    format!("/usr/bin/gzip /var/backups/wal_{build_num}.log"),
                ),
            },
            // Role 3: CI runners (Docker build tags exercising `collapse_delimited_volatile_nums`)
            _ => match rng.random_range(0u8..3) {
                0 => (
                    "runner",
                    "/opt/actions-runner/bin/Runner.Worker",
                    "/usr/bin/docker",
                    format!("docker build -t registry.corp.example/app:20261223-{build_num} ."),
                ),
                1 => (
                    "runner",
                    "/opt/actions-runner/bin/Runner.Worker",
                    "/usr/bin/git",
                    "git fetch origin --prune".to_string(),
                ),
                _ => (
                    "runner",
                    "/opt/actions-runner/bin/Runner.Worker",
                    "/usr/bin/kubectl",
                    format!("kubectl rollout status deploy/payments -n prod --revision={build_num}"),
                ),
            },
        };

        self.build_eid1_xml(
            ts,
            host,
            rng.random_range(2000u32..60000),
            rng.random_range(200u32..1999),
            user,
            parent_img,
            img,
            &cmd,
            rng,
        )
    }

    fn generate_net_connect(
        &self,
        ts: DateTime<Utc>,
        host: &str,
        entity: &Entity,
        h: usize,
        rng: &mut impl Rng,
    ) -> Event {
        // Zipfian habitual internal/external destinations (realistic server traffic!)
        let (proc_img, dst_ip, dst_host, dst_port) = match (h + rng.random_range(0..5)) % 6 {
            0 => ("/usr/lib/jvm/java-21/bin/java", "10.10.20.5", "-", 5432u16),
            1 => ("/usr/bin/node", "10.10.20.8", "-", 6379u16),
            2 => (
                "/opt/datadog-agent/bin/agent/datadog-agent",
                "34.120.50.10",
                "intake.datadoghq.com",
                443u16,
            ),
            3 => ("/usr/bin/curl", "10.10.1.10", "-", 443u16),
            4 => ("/usr/bin/curl", "54.187.174.169", "api.stripe.com", 443u16),
            _ => ("/usr/sbin/chronyd", "162.159.200.1", "-", 123u16),
        };
        self.build_eid3_xml(
            ts,
            host,
            rng.random_range(1000u32..60000),
            proc_img,
            "app",
            &entity.ip,
            dst_ip,
            dst_host,
            dst_port,
            rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_eid1_xml(
        &self,
        ts: DateTime<Utc>,
        host: &str,
        pid: u32,
        ppid: u32,
        user: &str,
        parent_img: &str,
        img: &str,
        cmd: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let sys_time = ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string();
        let utc_time = ts.format("%Y-%m-%d %H:%M:%S%.3f").to_string();
        let xml = format!(
            "<Event><System><Provider Name=\"Linux-Sysmon\" Guid=\"{{ff032593-a8d3-4f13-b0d6-01fc615a0f97}}\"/><EventID>1</EventID><Version>5</Version><Level>4</Level><Task>1</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime=\"{sys_time}\"/><EventRecordID>{}</EventRecordID><Channel>Linux-Sysmon/Operational</Channel><Computer>{}</Computer></System><EventData><Data Name=\"RuleName\">-</Data><Data Name=\"UtcTime\">{utc_time}</Data><Data Name=\"ProcessGuid\">{{{:08x}-0000-0000-0000-{:012x}}}</Data><Data Name=\"ProcessId\">{pid}</Data><Data Name=\"Image\">{}</Data><Data Name=\"CommandLine\">{}</Data><Data Name=\"CurrentDirectory\">/var/www</Data><Data Name=\"User\">{}</Data><Data Name=\"Hashes\">-</Data><Data Name=\"ParentProcessGuid\">{{{:08x}-0000-0000-0000-{:012x}}}</Data><Data Name=\"ParentProcessId\">{ppid}</Data><Data Name=\"ParentImage\">{}</Data><Data Name=\"ParentCommandLine\">{}</Data></EventData></Event>",
            rng.random_range(10_000u64..99_999_999),
            xml_escape(host),
            rng.random::<u32>(),
            rng.random::<u64>() & 0x0000_ffff_ffff_ffff,
            xml_escape(img),
            xml_escape(cmd),
            xml_escape(user),
            rng.random::<u32>(),
            rng.random::<u64>() & 0x0000_ffff_ffff_ffff,
            xml_escape(parent_img),
            xml_escape(parent_img),
        );
        Event {
            message: xml,
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "linux_sysmon".to_string(),
            display_label: format!("[linux_sysmon:1] {host} {img}"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_eid3_xml(
        &self,
        ts: DateTime<Utc>,
        host: &str,
        pid: u32,
        img: &str,
        user: &str,
        src_ip: &str,
        dst_ip: &str,
        dst_hostname: &str,
        dst_port: u16,
        rng: &mut impl Rng,
    ) -> Event {
        let sys_time = ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string();
        let utc_time = ts.format("%Y-%m-%d %H:%M:%S%.3f").to_string();
        let xml = format!(
            "<Event><System><Provider Name=\"Linux-Sysmon\" Guid=\"{{ff032593-a8d3-4f13-b0d6-01fc615a0f97}}\"/><EventID>3</EventID><Version>5</Version><Level>4</Level><Task>3</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime=\"{sys_time}\"/><EventRecordID>{}</EventRecordID><Channel>Linux-Sysmon/Operational</Channel><Computer>{}</Computer></System><EventData><Data Name=\"RuleName\">-</Data><Data Name=\"UtcTime\">{utc_time}</Data><Data Name=\"ProcessGuid\">{{{:08x}-0000-0000-0000-{:012x}}}</Data><Data Name=\"ProcessId\">{pid}</Data><Data Name=\"Image\">{}</Data><Data Name=\"User\">{}</Data><Data Name=\"Protocol\">tcp</Data><Data Name=\"Initiated\">true</Data><Data Name=\"SourceIp\">{}</Data><Data Name=\"SourcePort\">{}</Data><Data Name=\"DestinationIp\">{}</Data><Data Name=\"DestinationHostname\">{}</Data><Data Name=\"DestinationPort\">{dst_port}</Data></EventData></Event>",
            rng.random_range(10_000u64..99_999_999),
            xml_escape(host),
            rng.random::<u32>(),
            rng.random::<u64>() & 0x0000_ffff_ffff_ffff,
            xml_escape(img),
            xml_escape(user),
            xml_escape(src_ip),
            rng.random_range(32768u16..60999),
            xml_escape(dst_ip),
            xml_escape(dst_hostname),
        );
        Event {
            message: xml,
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "linux_sysmon".to_string(),
            display_label: format!("[linux_sysmon:3] {host} -> {dst_ip}:{dst_port}"),
        }
    }
}
