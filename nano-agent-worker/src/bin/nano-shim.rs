// SPDX-License-Identifier: AGPL-3.0-or-later

//! `nano-shim` — Tiny zero-credential CLI and air-gapped JSON-RPC 2.0 MCP stdio server.
//!
//! Communicates ONLY over `NANO_SHIM_SOCK` (Unix domain socket owned by the supervisor).
//! Holds ZERO API tokens, ZERO database credentials, and opens ZERO network sockets.

use anyhow::Result;
use clap::{Parser, Subcommand};
use serde_json::Value;
use tokio::io::BufReader;

use nano_agent_worker::shim::client::ShimClient;
use nano_agent_worker::shim::mcp_stdio::{run_mcp_stdio, McpServerMode};
use nano_agent_worker::shim::{
    validate_action_propose, validate_action_run, validate_note_trail, validate_propose_detection,
    validate_record_knowledge, validate_record_lead, validate_record_suppression, NoteTrailParams,
    ProposeDetectionParams, QueryDataset, RecordKnowledgeParams, RecordLeadParams,
    RecordSuppressionParams, ShimQueryParams, ShimRequest,
};

#[derive(Parser, Debug)]
#[command(
    name = "nano-shim",
    version,
    about = "Zero-credential UDS shim CLI & air-gapped MCP stdio server for sandboxed NanoSIEM sweeps"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Execute an OCSF nPL query via the supervisor UDS proxy.
    Query {
        /// OCSF nPL query string.
        npl: String,

        /// Maximum rows to return (clamped to 1..=5000).
        #[arg(long, default_value_t = 200)]
        limit: u32,

        /// Optional earliest timestamp (RFC3339 or relative).
        #[arg(long)]
        earliest: Option<String>,

        /// Optional latest timestamp (RFC3339 or relative).
        #[arg(long)]
        latest: Option<String>,

        /// Include process exit / terminated records when applicable.
        #[arg(long)]
        include_exits: bool,

        /// Target dataset (`events`, `signals`, or `risk`).
        #[arg(long, default_value = "events")]
        dataset: QueryDataset,
    },

    /// Read the active sweep context summary.
    Context,

    /// Record a corroborated lead candidate in the supervisor-owned capture ledger.
    RecordLead {
        #[arg(long)]
        entity_type: String,
        #[arg(long)]
        entity_value: String,
        #[arg(long)]
        mitre_technique: Option<String>,
        /// Stable signal identifiers (pass multiple times or comma-separated).
        #[arg(long = "signal", value_delimiter = ',', required = true)]
        signals: Vec<String>,
        /// Corroborating canonical event IDs (pass multiple times or comma-separated).
        #[arg(long = "evidence", value_delimiter = ',')]
        evidence_event_ids: Vec<String>,
        #[arg(long)]
        narrative: Option<String>,
    },

    /// Append a reasoning breadcrumb to the sweep trail.
    NoteTrail {
        /// Breadcrumb text explaining what you observed and why you are pivoting next.
        note: String,
    },

    /// Record a durable estate knowledge fact.
    RecordKnowledge {
        #[arg(long)]
        category: String,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        fact: String,
        #[arg(long)]
        confidence: Option<f64>,
        #[arg(long = "evidence", value_delimiter = ',')]
        evidence_event_ids: Vec<String>,
        #[arg(long)]
        ttl_days: Option<i64>,
    },

    /// Record a confirmed-benign suppression justification for a finding filed in this sweep.
    RecordSuppression {
        #[arg(long)]
        entity_type: String,
        #[arg(long)]
        entity_value: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        ttl_days: Option<i64>,
        #[arg(long = "evidence", value_delimiter = ',')]
        evidence_event_ids: Vec<String>,
    },

    /// Propose a candidate nPL detection rule.
    ProposeDetection {
        #[arg(long)]
        title: String,
        #[arg(long)]
        query: String,
        #[arg(long)]
        severity: Option<String>,
        #[arg(long)]
        mitre_technique: Option<String>,
        #[arg(long)]
        rationale: Option<String>,
        #[arg(long = "evidence", value_delimiter = ',')]
        evidence_event_ids: Vec<String>,
    },

    /// Discover, run (read-only/artifact-download), or propose (write/destructive) SOAR actions.
    Action {
        #[command(subcommand)]
        subcommand: ActionCommands,
    },

    /// Run an air-gapped JSON-RPC 2.0 MCP server on stdin/stdout backed solely by `NANO_SHIM_SOCK`.
    McpStdio {
        /// Tool subset to advertise (`all`, `nano`, or `hunt`).
        #[arg(long, default_value = "all")]
        server: McpServerMode,
    },
}

#[derive(Subcommand, Debug)]
enum ActionCommands {
    /// List callable (read-only / artifact-download) and proposable (write / destructive) SOAR actions and budget.
    List,

    /// Execute a read-only or artifact-download SOAR action via the supervisor UDS proxy.
    Run {
        /// Fully-qualified SOAR action name (`<pack>.<action>`).
        action: String,

        /// Optional SOAR integration connection ID.
        #[arg(long = "connection")]
        connection_id: Option<String>,

        /// Action input parameter as `key=value` (repeatable).
        #[arg(long = "input", value_name = "KEY=VALUE")]
        inputs: Vec<String>,

        /// Action input parameters as a JSON object (`'{...}'`).
        #[arg(long = "input-json", value_name = "JSON")]
        input_json: Option<String>,
    },

    /// Propose a write or destructive SOAR action for human analyst approval.
    Propose {
        /// Fully-qualified SOAR action name (`<pack>.<action>`).
        action: String,

        /// Concise evidence-backed justification for human approval.
        #[arg(long)]
        rationale: String,

        /// Optional SOAR integration connection ID.
        #[arg(long = "connection")]
        connection_id: Option<String>,

        /// Corroborating canonical event IDs (repeatable or comma-separated).
        #[arg(long = "evidence", value_delimiter = ',')]
        evidence_event_ids: Vec<String>,

        /// Action input parameter as `key=value` (repeatable).
        #[arg(long = "input", value_name = "KEY=VALUE")]
        inputs: Vec<String>,

        /// Action input parameters as a JSON object (`'{...}'`).
        #[arg(long = "input-json", value_name = "JSON")]
        input_json: Option<String>,
    },
}

fn merge_action_inputs(input_json: Option<&str>, kv_inputs: &[String]) -> Result<Value> {
    let mut map = match input_json {
        Some(raw) => {
            let parsed: Value = serde_json::from_str(raw)
                .map_err(|e| anyhow::anyhow!("invalid --input-json payload: {e}"))?;
            match parsed {
                Value::Object(obj) => obj,
                _ => anyhow::bail!("--input-json must decode to a JSON object"),
            }
        }
        None => serde_json::Map::new(),
    };

    for pair in kv_inputs {
        let Some((key, val)) = pair.split_once('=') else {
            anyhow::bail!("invalid --input '{pair}': expected KEY=VALUE format");
        };
        let key = key.trim();
        if key.is_empty() {
            anyhow::bail!("invalid --input '{pair}': key must be non-empty");
        }
        map.insert(key.to_string(), Value::String(val.to_string()));
    }

    Ok(Value::Object(map))
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let client = ShimClient::from_env()?;

    match cli.command {
        Commands::Query {
            npl,
            limit,
            earliest,
            latest,
            include_exits,
            dataset,
        } => {
            let req = ShimRequest::Query(ShimQueryParams {
                npl,
                limit,
                earliest,
                latest,
                include_exits,
                dataset,
            });
            let data = client.call(&req).await?;
            if data.get("truncated").and_then(Value::as_bool) == Some(true) {
                let row_count = data.get("row_count").and_then(Value::as_u64).unwrap_or(0);
                let total_count = data.get("total_count").and_then(Value::as_u64).unwrap_or(0);
                let msg = data
                    .get("warning")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        format!(
                            "WARNING: query result TRUNCATED ({row_count} of {total_count} rows returned). Narrow query or aggregate with `| stats`."
                        )
                    });
                eprintln!("{msg}");
            }
            println!("{}", serde_json::to_string_pretty(&data)?);
        }

        Commands::Context => {
            let data = client.call(&ShimRequest::Context).await?;
            println!("{}", serde_json::to_string_pretty(&data)?);
        }

        Commands::RecordLead {
            entity_type,
            entity_value,
            mitre_technique,
            signals,
            evidence_event_ids,
            narrative,
        } => {
            let params = RecordLeadParams {
                entity_type,
                entity_value,
                mitre_technique,
                signals,
                evidence_event_ids,
                narrative,
            };
            validate_record_lead(&params).map_err(|m| anyhow::anyhow!("{m}"))?;
            let data = client.call(&ShimRequest::RecordLead(params)).await?;
            println!("{}", serde_json::to_string_pretty(&data)?);
        }

        Commands::NoteTrail { note } => {
            let params = NoteTrailParams { note };
            validate_note_trail(&params).map_err(|m| anyhow::anyhow!("{m}"))?;
            let data = client.call(&ShimRequest::NoteTrail(params)).await?;
            println!("{}", serde_json::to_string_pretty(&data)?);
        }

        Commands::RecordKnowledge {
            category,
            subject,
            fact,
            confidence,
            evidence_event_ids,
            ttl_days,
        } => {
            let params = RecordKnowledgeParams {
                category,
                subject,
                fact,
                confidence,
                evidence_event_ids,
                ttl_days,
            };
            validate_record_knowledge(&params).map_err(|m| anyhow::anyhow!("{m}"))?;
            let data = client.call(&ShimRequest::RecordKnowledge(params)).await?;
            println!("{}", serde_json::to_string_pretty(&data)?);
        }

        Commands::RecordSuppression {
            entity_type,
            entity_value,
            reason,
            ttl_days,
            evidence_event_ids,
        } => {
            let params = RecordSuppressionParams {
                entity_type,
                entity_value,
                reason,
                ttl_days,
                evidence_event_ids,
            };
            validate_record_suppression(&params).map_err(|m| anyhow::anyhow!("{m}"))?;
            let data = client.call(&ShimRequest::RecordSuppression(params)).await?;
            println!("{}", serde_json::to_string_pretty(&data)?);
        }

        Commands::ProposeDetection {
            title,
            query,
            severity,
            mitre_technique,
            rationale,
            evidence_event_ids,
        } => {
            let params = ProposeDetectionParams {
                title,
                query,
                severity,
                mitre_technique,
                rationale,
                evidence_event_ids,
            };
            validate_propose_detection(&params).map_err(|m| anyhow::anyhow!("{m}"))?;
            let data = client.call(&ShimRequest::ProposeDetection(params)).await?;
            println!("{}", serde_json::to_string_pretty(&data)?);
        }

        Commands::Action { subcommand } => match subcommand {
            ActionCommands::List => {
                let data = client.call(&ShimRequest::ActionList).await?;
                println!("{}", serde_json::to_string_pretty(&data)?);
            }
            ActionCommands::Run {
                action,
                connection_id,
                inputs,
                input_json,
            } => {
                let merged_inputs = merge_action_inputs(input_json.as_deref(), &inputs)?;
                validate_action_run(&action, &merged_inputs).map_err(|m| anyhow::anyhow!("{m}"))?;
                let data = client
                    .call(&ShimRequest::ActionRun {
                        action,
                        connection_id,
                        inputs: merged_inputs,
                    })
                    .await?;
                println!("{}", serde_json::to_string_pretty(&data)?);
            }
            ActionCommands::Propose {
                action,
                rationale,
                connection_id,
                evidence_event_ids,
                inputs,
                input_json,
            } => {
                let merged_inputs = merge_action_inputs(input_json.as_deref(), &inputs)?;
                validate_action_propose(&action, &merged_inputs, &rationale)
                    .map_err(|m| anyhow::anyhow!("{m}"))?;
                let data = client
                    .call(&ShimRequest::ActionPropose {
                        action,
                        connection_id,
                        inputs: merged_inputs,
                        rationale,
                        evidence_event_ids,
                    })
                    .await?;
                println!("{}", serde_json::to_string_pretty(&data)?);
            }
        },

        Commands::McpStdio { server } => {
            let stdin = tokio::io::stdin();
            let mut reader = BufReader::new(stdin);
            let mut stdout = tokio::io::stdout();
            run_mcp_stdio(&client, server, &mut reader, &mut stdout).await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_action_inputs_combines_json_and_kv_pairs() {
        let merged = merge_action_inputs(
            Some(r#"{"limit":10,"host":"orig","flags":["a","b"]}"#),
            &[
                "host=override-01".to_string(),
                "filter=a=b,c=d".to_string(),
            ],
        )
        .unwrap();
        assert_eq!(merged["limit"], 10);
        assert_eq!(merged["host"], "override-01");
        assert_eq!(merged["filter"], "a=b,c=d");
        assert_eq!(merged["flags"], serde_json::json!(["a", "b"]));

        assert!(merge_action_inputs(Some("[1,2,3]"), &[]).is_err());
        assert!(merge_action_inputs(None, &["missing_equals".to_string()]).is_err());
        assert!(merge_action_inputs(None, &["=no_key".to_string()]).is_err());
    }

    #[test]
    fn action_cli_subcommands_parse_cleanly() {
        let list_cli = Cli::try_parse_from(["nano-shim", "action", "list"]).unwrap();
        assert!(matches!(
            list_cli.command,
            Commands::Action {
                subcommand: ActionCommands::List
            }
        ));

        let run_cli = Cli::try_parse_from([
            "nano-shim",
            "action",
            "run",
            "edr.fetch_file",
            "--connection",
            "conn_1",
            "--input",
            "host=web-01",
            "--input",
            "path=/tmp/a,b",
            "--input-json",
            r#"{"timeout_secs":30}"#,
        ])
        .unwrap();
        match run_cli.command {
            Commands::Action {
                subcommand:
                    ActionCommands::Run {
                        action,
                        connection_id,
                        inputs,
                        input_json,
                    },
            } => {
                assert_eq!(action, "edr.fetch_file");
                assert_eq!(connection_id.as_deref(), Some("conn_1"));
                assert_eq!(inputs, vec!["host=web-01", "path=/tmp/a,b"]);
                assert_eq!(input_json.as_deref(), Some(r#"{"timeout_secs":30}"#));
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let prop_cli = Cli::try_parse_from([
            "nano-shim",
            "action",
            "propose",
            "edr.isolate_host",
            "--rationale",
            "Confirmed C2 beacon",
            "--connection",
            "conn_2",
            "--evidence",
            "evt_1,evt_2",
            "--evidence",
            "evt_3",
            "--input",
            "host_id=h-42",
        ])
        .unwrap();
        match prop_cli.command {
            Commands::Action {
                subcommand:
                    ActionCommands::Propose {
                        action,
                        rationale,
                        connection_id,
                        evidence_event_ids,
                        inputs,
                        ..
                    },
            } => {
                assert_eq!(action, "edr.isolate_host");
                assert_eq!(rationale, "Confirmed C2 beacon");
                assert_eq!(connection_id.as_deref(), Some("conn_2"));
                assert_eq!(evidence_event_ids, vec!["evt_1", "evt_2", "evt_3"]);
                assert_eq!(inputs, vec!["host_id=h-42"]);
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }
    }
}
