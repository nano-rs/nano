// SPDX-License-Identifier: AGPL-3.0-or-later

//! Air-gapped JSON-RPC 2.0 stdio MCP server (`nano-shim mcp-stdio`) exposing
//! `nano` and `hunt` tools exclusively over `NANO_SHIM_SOCK` (zero `npx`, zero internet!).

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt};

use crate::adapters::stream::{next_bounded_line, BoundedLine};
use crate::shim::client::ShimClient;
use crate::shim::{
    validate_action_propose, validate_action_run, NoteTrailParams, ProposeDetectionParams,
    QueryDataset, RecordKnowledgeParams, RecordLeadParams, RecordSuppressionParams,
    ShimQueryParams, ShimRequest, MAX_SHIM_FRAME_BYTES,
};

/// Which tool namespace this `mcp-stdio` instance exposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum McpServerMode {
    #[default]
    All,
    Nano,
    Hunt,
}

impl std::str::FromStr for McpServerMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" => Ok(McpServerMode::All),
            "nano" => Ok(McpServerMode::Nano),
            "hunt" => Ok(McpServerMode::Hunt),
            other => Err(format!(
                "invalid MCP server mode '{other}' (expected all, nano, or hunt)"
            )),
        }
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

/// Run the stdio MCP loop on arbitrary async reader/writer (enables full unit & integration testing!).
pub async fn run_mcp_stdio<R, W>(
    client: &ShimClient,
    mode: McpServerMode,
    reader: &mut R,
    writer: &mut W,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let Some(raw_json) = read_jsonrpc_message(reader).await? else {
            break;
        };

        let req: JsonRpcRequest = match serde_json::from_str(&raw_json) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32700,
                        message: format!("parse error: {e}"),
                    }),
                };
                write_jsonrpc_message(writer, &err_resp).await?;
                continue;
            }
        };

        // Notifications carry no `id` and expect no reply.
        let Some(id) = req.id.clone() else {
            continue;
        };

        let resp = handle_rpc(client, mode, id, &req.method, &req.params).await;
        write_jsonrpc_message(writer, &resp).await?;
    }
    Ok(())
}

async fn read_jsonrpc_message<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Option<String>> {
    loop {
        match next_bounded_line(reader, MAX_SHIM_FRAME_BYTES).await? {
            BoundedLine::Eof => return Ok(None),
            BoundedLine::TooLong => anyhow::bail!("MCP JSON-RPC message exceeded size limit"),
            BoundedLine::Line(bytes) => {
                let line = String::from_utf8_lossy(&bytes).trim().to_string();
                if line.is_empty() {
                    continue;
                }
                // Support optional Content-Length framing as well as newline-delimited JSON-RPC.
                if let Some(rest) = line.strip_prefix("Content-Length:") {
                    let len: usize = rest.trim().parse().unwrap_or(0);
                    // Drain header separator blank line
                    loop {
                        match next_bounded_line(reader, 4096).await? {
                            BoundedLine::Eof => return Ok(None),
                            BoundedLine::Line(hdr) if hdr.is_empty() => break,
                            _ => {}
                        }
                    }
                    if len == 0 || len > MAX_SHIM_FRAME_BYTES {
                        anyhow::bail!("invalid Content-Length: {len}");
                    }
                    let mut buf = vec![0u8; len];
                    tokio::io::AsyncReadExt::read_exact(reader, &mut buf).await?;
                    return Ok(Some(String::from_utf8_lossy(&buf).to_string()));
                }
                return Ok(Some(line));
            }
        }
    }
}

async fn write_jsonrpc_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &JsonRpcResponse,
) -> Result<()> {
    let mut out = serde_json::to_vec(resp)?;
    out.push(b'\n');
    writer.write_all(&out).await?;
    writer.flush().await?;
    Ok(())
}

async fn handle_rpc(
    client: &ShimClient,
    mode: McpServerMode,
    id: Value,
    method: &str,
    params: &Value,
) -> JsonRpcResponse {
    match method {
        "initialize" => {
            let server_name = match mode {
                McpServerMode::All => "nano-shim",
                McpServerMode::Nano => "nano",
                McpServerMode::Hunt => "hunt",
            };
            JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": server_name,
                        "version": env!("CARGO_PKG_VERSION")
                    }
                })),
                error: None,
            }
        }
        "ping" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({})),
            error: None,
        },
        "tools/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({ "tools": tool_definitions(mode) })),
            error: None,
        },
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match dispatch_tool_call(client, mode, name, args).await {
                Ok(text) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": false
                    })),
                    error: None,
                },
                Err(msg) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true
                    })),
                    error: None,
                },
            }
        }
        other => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32601,
                message: format!("method not found: {other}"),
            }),
        },
    }
}

pub fn tool_definitions(mode: McpServerMode) -> Vec<Value> {
    let mut tools = Vec::new();

    if matches!(mode, McpServerMode::All | McpServerMode::Nano) {
        tools.push(json!({
            "name": "search",
            "description": "Execute an OCSF nPL query against the SIEM via the supervisor UDS proxy. Always check `truncated` in the response.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "OCSF nPL query string" },
                    "limit": { "type": "integer", "default": 200, "minimum": 1, "maximum": 5000 },
                    "earliest": { "type": "string", "description": "RFC3339 or relative start time" },
                    "latest": { "type": "string", "description": "RFC3339 or relative end time" },
                    "include_exits": { "type": "boolean", "default": false },
                    "dataset": { "type": "string", "enum": ["events", "signals", "risk"], "default": "events" }
                },
                "required": ["query"]
            }
        }));
        tools.push(json!({
            "name": "get_context",
            "description": "Read the active sweep context, time window, hunt hypothesis, and environment brief.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }));
        tools.push(json!({
            "name": "soar_list_actions",
            "description": "List configured SOAR integration actions callable directly (read-only / artifact download) or proposable for human approval (write / destructive), along with remaining per-sweep action and artifact budgets.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }));
        tools.push(json!({
            "name": "soar_run_action",
            "description": "Execute a read-only or artifact-download SOAR action via the supervisor zero-credential proxy. When an action yields a file artifact, the supervisor downloads and SHA-256 verifies it into workbench `artifacts/` and returns `local_artifact.path`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "description": "Fully-qualified SOAR action name (`<pack>.<action>`)" },
                    "connection_id": { "type": "string", "description": "Optional SOAR integration connection ID" },
                    "inputs": { "type": "object", "description": "JSON object of action input parameters matching the action's inputs_schema", "default": {} }
                },
                "required": ["action"]
            }
        }));
        tools.push(json!({
            "name": "soar_propose_action",
            "description": "Queue a write or destructive SOAR action for human analyst approval. Never executes automatically; returns `run_id`, `approval_id`, and `pending_approval` status.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "description": "Fully-qualified SOAR action name (`<pack>.<action>`)" },
                    "connection_id": { "type": "string", "description": "Optional SOAR integration connection ID" },
                    "inputs": { "type": "object", "description": "JSON object of action input parameters matching the action's inputs_schema", "default": {} },
                    "rationale": { "type": "string", "description": "Concise evidence-backed justification explaining why this action should be approved" },
                    "evidence_event_ids": { "type": "array", "items": { "type": "string" }, "description": "Canonical event IDs corroborating this proposal", "default": [] }
                },
                "required": ["action", "rationale"]
            }
        }));
    }

    if matches!(mode, McpServerMode::All | McpServerMode::Hunt) {
        tools.push(json!({
            "name": "record_lead",
            "description": "Record a corroborated candidate finding in the supervisor-owned capture ledger.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "entity_type": { "type": "string", "description": "Canonical entity type (host, user, ip, process, domain, file, account, asset, service, url, hash, email)" },
                    "entity_value": { "type": "string", "description": "Entity identifier observed in telemetry" },
                    "mitre_technique": { "type": "string", "description": "Optional ATT&CK technique id (e.g. T1059.001)" },
                    "signals": { "type": "array", "items": { "type": "string" }, "description": "Stable signal identifiers backing the finding" },
                    "evidence_event_ids": { "type": "array", "items": { "type": "string" }, "description": "Canonical event IDs corroborating the finding" },
                    "narrative": { "type": "string", "description": "Concise evidence-backed summary" }
                },
                "required": ["entity_type", "entity_value", "signals"]
            }
        }));
        tools.push(json!({
            "name": "note_trail",
            "description": "Append an investigation reasoning breadcrumb before running the next search.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "note": { "type": "string", "description": "What you observed and why you are running the next pivot" }
                },
                "required": ["note"]
            }
        }));
        tools.push(json!({
            "name": "record_knowledge",
            "description": "Record a durable environment fact learned during this sweep.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "category": { "type": "string" },
                    "subject": { "type": "string" },
                    "fact": { "type": "string" },
                    "confidence": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                    "evidence_event_ids": { "type": "array", "items": { "type": "string" } },
                    "ttl_days": { "type": "integer" }
                },
                "required": ["category", "subject", "fact"]
            }
        }));
        tools.push(json!({
            "name": "record_suppression",
            "description": "Record a benign explanation for a recurring finding filed in this sweep.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "entity_type": { "type": "string" },
                    "entity_value": { "type": "string" },
                    "reason": { "type": "string" },
                    "ttl_days": { "type": "integer", "minimum": 1, "maximum": 30 },
                    "evidence_event_ids": { "type": "array", "items": { "type": "string" } }
                },
                "required": ["entity_type", "entity_value", "reason"]
            }
        }));
        tools.push(json!({
            "name": "propose_detection",
            "description": "Propose a candidate detection rule derived from this sweep's findings.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": { "type": "string" },
                    "query": { "type": "string" },
                    "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                    "mitre_technique": { "type": "string" },
                    "rationale": { "type": "string" },
                    "evidence_event_ids": { "type": "array", "items": { "type": "string" } }
                },
                "required": ["title", "query"]
            }
        }));
    }

    tools
}

async fn dispatch_tool_call(
    client: &ShimClient,
    mode: McpServerMode,
    name: &str,
    args: Value,
) -> std::result::Result<String, String> {
    let allow_nano = matches!(mode, McpServerMode::All | McpServerMode::Nano);
    let allow_hunt = matches!(mode, McpServerMode::All | McpServerMode::Hunt);

    let req = match name {
        "search" | "query" if allow_nano => {
            let npl = args
                .get("query")
                .or_else(|| args.get("npl"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|v| v as u32)
                .unwrap_or(200);
            let earliest = args
                .get("earliest")
                .and_then(Value::as_str)
                .map(str::to_string);
            let latest = args
                .get("latest")
                .and_then(Value::as_str)
                .map(str::to_string);
            let include_exits = args
                .get("include_exits")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let dataset = args
                .get("dataset")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<QueryDataset>().ok())
                .unwrap_or(QueryDataset::Events);
            ShimRequest::Query(ShimQueryParams {
                npl,
                limit,
                earliest,
                latest,
                include_exits,
                dataset,
            })
        }
        "get_context" | "context" if allow_nano => ShimRequest::Context,
        "soar_list_actions" if allow_nano => ShimRequest::ActionList,
        "soar_run_action" if allow_nano => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let connection_id = args
                .get("connection_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let inputs = args.get("inputs").cloned().unwrap_or_else(|| json!({}));
            validate_action_run(&action, &inputs)
                .map_err(|e| format!("invalid soar_run_action args: {e}"))?;
            ShimRequest::ActionRun {
                action,
                connection_id,
                inputs,
            }
        }
        "soar_propose_action" if allow_nano => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let connection_id = args
                .get("connection_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let inputs = args.get("inputs").cloned().unwrap_or_else(|| json!({}));
            let rationale = args
                .get("rationale")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let evidence_event_ids = match args.get("evidence_event_ids") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_string)
                            .ok_or_else(|| "evidence_event_ids entries must be strings".to_string())
                    })
                    .collect::<std::result::Result<Vec<_>, _>>()?,
                Some(_) => {
                    return Err(
                        "invalid soar_propose_action args: evidence_event_ids must be an array of strings"
                            .to_string(),
                    );
                }
            };
            validate_action_propose(&action, &inputs, &rationale)
                .map_err(|e| format!("invalid soar_propose_action args: {e}"))?;
            ShimRequest::ActionPropose {
                action,
                connection_id,
                inputs,
                rationale,
                evidence_event_ids,
            }
        }
        "record_lead" if allow_hunt => {
            let p: RecordLeadParams =
                serde_json::from_value(args).map_err(|e| format!("invalid record_lead args: {e}"))?;
            ShimRequest::RecordLead(p)
        }
        "note_trail" if allow_hunt => {
            let p: NoteTrailParams =
                serde_json::from_value(args).map_err(|e| format!("invalid note_trail args: {e}"))?;
            ShimRequest::NoteTrail(p)
        }
        "record_knowledge" if allow_hunt => {
            let p: RecordKnowledgeParams = serde_json::from_value(args)
                .map_err(|e| format!("invalid record_knowledge args: {e}"))?;
            ShimRequest::RecordKnowledge(p)
        }
        "record_suppression" if allow_hunt => {
            let p: RecordSuppressionParams = serde_json::from_value(args)
                .map_err(|e| format!("invalid record_suppression args: {e}"))?;
            ShimRequest::RecordSuppression(p)
        }
        "propose_detection" if allow_hunt => {
            let p: ProposeDetectionParams = serde_json::from_value(args)
                .map_err(|e| format!("invalid propose_detection args: {e}"))?;
            ShimRequest::ProposeDetection(p)
        }
        other => return Err(format!("unknown or disallowed tool: '{other}'")),
    };

    let is_soar_tool = matches!(
        name,
        "soar_list_actions" | "soar_run_action" | "soar_propose_action"
    );

    let data = match client.call(&req).await {
        Ok(d) => d,
        Err(e) => {
            let msg = e.to_string();
            return Err(if is_soar_tool {
                fence_untrusted_soar_output(&msg)
            } else {
                msg
            });
        }
    };
    let text = serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?;
    if is_soar_tool {
        Ok(fence_untrusted_soar_output(&text))
    } else {
        Ok(text)
    }
}

/// Wrap SOAR MCP tool output in a structural `<untrusted_case_data>` fence and
/// neutralize embedded `<untrusted_case_data` / `</untrusted_case_data` tags
/// (case- and whitespace-insensitive) plus triple-backtick fences so hostile
/// EDR/endpoint data cannot break out of the data boundary.
fn fence_untrusted_soar_output(content: &str) -> String {
    static FENCE_TAG: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = FENCE_TAG.get_or_init(|| {
        regex::Regex::new(r"(?i)<\s*/?\s*untrusted_case_data").expect("static regex")
    });
    let neutralized = re
        .replace_all(content, |caps: &regex::Captures| {
            caps[0].replacen('<', "‹", 1)
        })
        .replace("```", "'''");
    format!(
        "<untrusted_case_data source=\"soar_action_output\">\n{neutralized}\n</untrusted_case_data>"
    )
}
