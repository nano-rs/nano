// SPDX-License-Identifier: AGPL-3.0-or-later

//! Model routing and ordered failover across `claude -> codex -> agy`.

use crate::adapters::AgentEngine;
use crate::lifecycle::EngineHealthState;

/// Parsed target from an OpenAI `model` field (e.g., `cli_harness/claude-opus`, `codex`, `auto`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedModelTarget {
    /// Requested engine, or `None` for `"auto"` / empty.
    pub engine: Option<AgentEngine>,
    /// Resolved CLI `--model` / `-m` argument, or `None` to use the CLI's account default.
    pub cli_model: Option<String>,
}

/// Final routed engine + model after health evaluation and optional failover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedEngine {
    pub engine: AgentEngine,
    pub cli_model: Option<String>,
    pub failed_over_from: Option<AgentEngine>,
    pub failover_reason: Option<String>,
}

/// Error returned when no usable CLI engine can serve the request.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{unavailable_reason}")]
pub struct FailoverError {
    pub unavailable_reason: String,
}

/// Parse an OpenAI `model` string into its target CLI engine and CLI model flag.
///
/// Strips optional `"cli_harness/"` prefix and routes directly:
/// - `<engine>/<any-slug>` (`claude/...`, `codex/...`, `agy/...`) -> verbatim passthrough to that engine
/// - `claude*` / `opus*` / `sonnet*` / `haiku*` / `fable*` / `mythos*` -> `ClaudeAdapter` (`--model <resolved>`)
/// - `codex*` / `gpt-*` / `o1*` / `o3*` / `o4*` / `chatgpt*` -> `CodexAdapter` (`-m <resolved>`)
/// - `agy*` / `gemini*` -> `AgyAdapter` (`--model <resolved>`)
/// - `auto` / empty -> active healthy engine from `NANO_AGENT_ENGINE_ORDER`
pub fn parse_model_target(raw_model: Option<&str>) -> ParsedModelTarget {
    let Some(raw) = raw_model.map(str::trim).filter(|s| !s.is_empty()) else {
        return ParsedModelTarget {
            engine: None,
            cli_model: None,
        };
    };

    let stripped = raw
        .strip_prefix("cli_harness/")
        .or_else(|| raw.strip_prefix("cli-harness/"))
        .unwrap_or(raw)
        .trim();

    if stripped.is_empty() || stripped.eq_ignore_ascii_case("auto") {
        return ParsedModelTarget {
            engine: None,
            cli_model: None,
        };
    }

    let lower = stripped.to_ascii_lowercase();

    // Slash-form: `claude/<model>`, `codex/<model>`, `agy/<model>`
    if let Some((prefix, rest)) = stripped.split_once('/') {
        if let Some(eng) = AgentEngine::from_id(prefix) {
            let model = normalize_engine_model(eng, rest);
            return ParsedModelTarget {
                engine: Some(eng),
                cli_model: model,
            };
        }
    }

    // Claude family
    if lower == "claude"
        || lower.starts_with("claude-")
        || lower.starts_with("opus")
        || lower.starts_with("sonnet")
        || lower.starts_with("haiku")
        || lower.starts_with("fable")
        || lower.starts_with("mythos")
    {
        let model = normalize_engine_model(AgentEngine::Claude, stripped);
        return ParsedModelTarget {
            engine: Some(AgentEngine::Claude),
            cli_model: model,
        };
    }

    // Codex / OpenAI family
    if lower == "codex"
        || lower.starts_with("codex-")
        || lower.starts_with("gpt-")
        || lower == "o1"
        || lower.starts_with("o1-")
        || lower.starts_with("o3")
        || lower.starts_with("o4")
        || lower == "chatgpt"
        || lower.starts_with("chatgpt-")
    {
        let model = normalize_engine_model(AgentEngine::Codex, stripped);
        return ParsedModelTarget {
            engine: Some(AgentEngine::Codex),
            cli_model: model,
        };
    }

    // Agy / Gemini family
    if lower == "agy" || lower.starts_with("agy-") || lower.starts_with("gemini") {
        let model = normalize_engine_model(AgentEngine::Agy, stripped);
        return ParsedModelTarget {
            engine: Some(AgentEngine::Agy),
            cli_model: model,
        };
    }

    // Unknown model string -> let active healthy engine handle default
    ParsedModelTarget {
        engine: None,
        cli_model: None,
    }
}

fn normalize_engine_model(engine: AgentEngine, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    match engine {
        AgentEngine::Claude => match lower.as_str() {
            "" | "default" | "claude" | "claude-default" => None,
            "claude-opus" | "opus" => Some("opus".to_string()),
            "claude-sonnet" | "sonnet" => Some("sonnet".to_string()),
            "claude-haiku" | "haiku" => Some("haiku".to_string()),
            "claude-fable" | "fable" => Some("fable".to_string()),
            "claude-mythos" | "mythos" => Some("mythos".to_string()),
            _ => Some(trimmed.to_string()),
        },
        AgentEngine::Codex => match lower.as_str() {
            "" | "default" | "codex" | "codex-default" => None,
            _ => Some(trimmed.to_string()),
        },
        AgentEngine::Agy => match lower.as_str() {
            "" | "default" | "agy" | "agy-default" => None,
            _ => Some(trimmed.to_string()),
        },
    }
}

/// Select the engine + CLI model for a completion or sweep, performing ordered failover
/// across `state.engine_order` when the requested engine is expired or incompatible.
pub fn resolve_engine_with_failover(
    requested_model: Option<&str>,
    state: &EngineHealthState,
) -> Result<RoutedEngine, FailoverError> {
    let parsed = parse_model_target(requested_model);

    match parsed.engine {
        Some(target) => {
            let snap = state.get_engine(target);
            if snap.auth_status.is_usable() {
                return Ok(RoutedEngine {
                    engine: target,
                    cli_model: parsed.cli_model,
                    failed_over_from: None,
                    failover_reason: None,
                });
            }

            if !state.failover_enabled {
                return Err(FailoverError {
                    unavailable_reason: format!(
                        "requested engine {} is {} (failover disabled){}",
                        target.id(),
                        snap.auth_status,
                        snap.last_error
                            .as_deref()
                            .map(|e| format!(": {e}"))
                            .unwrap_or_default()
                    ),
                });
            }

            // Fail over to the next healthy engine in `engine_order` — deliberately
            // drop the engine-specific model string so e.g. `claude-opus` is never handed to `codex`.
            for candidate in &state.engine_order {
                if *candidate == target {
                    continue;
                }
                if state.get_engine(*candidate).auth_status.is_usable() {
                    let reason = format!(
                        "{} is {}{}",
                        target.id(),
                        snap.auth_status,
                        snap.last_error
                            .as_deref()
                            .map(|e| format!(" ({e})"))
                            .unwrap_or_default()
                    );
                    tracing::warn!(
                        from = %target,
                        to = %candidate,
                        reason = %reason,
                        "CLI harness failover triggered"
                    );
                    return Ok(RoutedEngine {
                        engine: *candidate,
                        cli_model: None,
                        failed_over_from: Some(target),
                        failover_reason: Some(reason),
                    });
                }
            }

            Err(FailoverError {
                unavailable_reason: state
                    .unavailable_reason()
                    .unwrap_or_else(|| format!("engine {} is {}", target.id(), snap.auth_status)),
            })
        }
        None => {
            if let Some(active) = state.active_engine() {
                Ok(RoutedEngine {
                    engine: active,
                    cli_model: None,
                    failed_over_from: None,
                    failover_reason: None,
                })
            } else {
                Err(FailoverError {
                    unavailable_reason: state
                        .unavailable_reason()
                        .unwrap_or_else(|| "no healthy CLI engines available".to_string()),
                })
            }
        }
    }
}
