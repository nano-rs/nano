// SPDX-License-Identifier: AGPL-3.0-or-later

//! Direct (non-gateway) AI provider endpoints.
//!
//! An AI provider row carries a JSONB `config`. When that config holds a
//! non-empty `base_url`, nano sends inference straight to that endpoint and the
//! managed Cloudflare AI Gateway is out of the path entirely (NAN-1207). This
//! started as the air-gapped inference story but is equally the
//! bring-your-own-model story: a self-hosted operator who does not want
//! inference traffic transiting Cloudflare — data-residency rules being the
//! usual reason — points nano at their own endpoint (NAN-2231).
//!
//! Two things have to be resolved from that config, in exactly the same way on
//! both the request path (`AiGatewayClient`) and the "Test connection" probe
//! (the AI-providers handler), which is why they live here rather than in
//! either crate:
//!
//! 1. **Where** to send the request — the trimmed `base_url`.
//! 2. **What wire format** to speak — [`DirectApiStyle`], read from
//!    `config.api_style` and otherwise inferred.
//!
//! The inference default is deliberately conservative. Before NAN-2231 every
//! direct endpoint was assumed OpenAI-compatible, so anything other than
//! "OpenAI-compatible unless we are certain" would silently re-shape requests
//! for an existing air-gapped deployment. Certainty here means Anthropic's own
//! API host: everything else stays OpenAI-compatible until an operator says
//! otherwise via `api_style`.

/// Provider key for Anthropic in the `ai_provider_credentials` table.
pub const ANTHROPIC_PROVIDER: &str = "anthropic";

/// Machine-readable 403 code returned when a hosted tenant in included-only AI mode
/// attempts to use an AI feature outside Search query building and `nano/etch`.
pub const BYO_AI_REQUIRED: &str = "byo_ai_required";

/// User-facing 403 message returned for [`BYO_AI_REQUIRED`].
pub const BYO_AI_REQUIRED_MESSAGE: &str =
    "This AI feature requires your own AI provider key. Add a provider in Settings -> AI Providers. Included Nano AI covers Search query building and nano/etch.";

/// Provider key for the internal CLI-harness enclave bridge (`nano-agent-worker`).
///
/// Speaks OpenAI-compatible `/v1/chat/completions` and `/v1/models` over an
/// internal ClusterIP / loopback bridge URL (`NANO_AGENT_WORKER_URL` or explicit
/// `config.base_url`).
pub const CLI_HARNESS_PROVIDER: &str = "cli_harness";

/// Environment variable holding the default `nano-agent-worker` bridge base URL
/// (e.g. `http://nano-agent-worker:8090/v1`), allowing Helm/Compose deployments
/// to auto-wire `cli_harness` with zero manual UI URL entry.
pub const CLI_HARNESS_URL_ENV: &str = "NANO_AGENT_WORKER_URL";

/// Environment variable holding the bearer token for the `nano-agent-worker`
/// bridge. When unset/blank, [`cli_harness_default_token`] falls back to reading
/// the file named by [`CLI_HARNESS_TOKEN_FILE_ENV`].
pub const CLI_HARNESS_TOKEN_ENV: &str = "NANO_AGENT_WORKER_BRIDGE_TOKEN";

/// Environment variable naming a file (e.g. Kubernetes Secret mount) that
/// contains the `nano-agent-worker` bridge bearer token.
pub const CLI_HARNESS_TOKEN_FILE_ENV: &str = "NANO_AGENT_WORKER_BRIDGE_TOKEN_FILE";

/// Anthropic's public API host. A direct endpoint here speaks the native
/// Messages API, so it is the one case where the wire format can be inferred
/// rather than configured.
const ANTHROPIC_API_HOST: &str = "api.anthropic.com";

/// The wire format spoken by a directly-configured provider endpoint.
///
/// This is *not* the same axis as the provider itself: Claude can be reached
/// over either format (Anthropic publishes an OpenAI-compatible layer at
/// `api.anthropic.com/v1/`), and an OpenAI-shaped corporate proxy can front
/// almost any model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectApiStyle {
    /// OpenAI-compatible `POST {base_url}/chat/completions`, bearer auth.
    /// vLLM, Ollama, TGI, LM Studio, LiteLLM and friends — and Anthropic's own
    /// compatibility layer.
    OpenAi,
    /// Anthropic Messages `POST {base_url}/messages`, `x-api-key` +
    /// `anthropic-version`. The full Claude feature set (prompt caching,
    /// strict tool schemas) rather than the compat layer's lossy subset.
    Anthropic,
}

/// Alias for [`DirectApiStyle`] used across bridge/provider resolution sites.
pub type ApiStyle = DirectApiStyle;

impl DirectApiStyle {
    /// Parse an explicit operator choice from `config.api_style`.
    ///
    /// Anything unrecognised — including the UI's "auto" and an empty string —
    /// returns `None` so the caller falls back to inference. An unknown value
    /// must never hard-fail a provider that was working before.
    fn from_config_value(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "anthropic" | "anthropic_messages" | "messages" => Some(Self::Anthropic),
            "openai" | "openai_compatible" | "chat_completions" => Some(Self::OpenAi),
            _ => None,
        }
    }
}

/// A resolved direct endpoint: where to send inference, and how to shape it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectEndpoint {
    /// Base URL with any trailing slash removed. Expected to already carry the
    /// API version segment (e.g. `https://api.anthropic.com/v1`), so callers
    /// append only the path.
    pub base_url: String,
    /// Wire format to speak at that URL.
    pub style: DirectApiStyle,
    /// Where the URL came from. Decides the network path: an operator URL is
    /// SSRF-checked and pinned, a vendor default is a fixed public host that
    /// honors the env proxy like the managed gateway does (NAN-6108).
    pub source: EndpointSource,
}

/// Where a [`DirectEndpoint`]'s base URL came from (NAN-6108).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointSource {
    /// The operator typed it into `config.base_url`. It can point anywhere,
    /// so it is SSRF-validated, pinned, and its error bodies are withheld.
    Configured,
    /// No `base_url` and no managed AI gateway: nano calls the vendor's own
    /// public API ([`vendor_default_base_url`]). A fixed, trusted host.
    VendorDefault,
}

impl DirectEndpoint {
    /// Whether this is the vendor's public API, picked because nothing else
    /// was configured (NAN-6108).
    pub fn is_vendor_default(&self) -> bool {
        self.source == EndpointSource::VendorDefault
    }

    /// Whether this endpoint speaks Anthropic's native Messages API.
    pub fn is_anthropic_native(&self) -> bool {
        self.style == DirectApiStyle::Anthropic
    }

    /// The chat endpoint URL for this style.
    pub fn chat_url(&self) -> String {
        match self.style {
            DirectApiStyle::Anthropic => format!("{}/messages", self.base_url),
            DirectApiStyle::OpenAi => format!("{}/chat/completions", self.base_url),
        }
    }

    /// The OpenAI-compatible model-listing endpoint (`GET {base_url}/models`).
    pub fn models_url(&self) -> String {
        openai_models_url(&self.base_url)
    }
}

/// The direct base URL configured on a provider, if any.
///
/// A blank or whitespace-only `base_url` is treated as unset, so clearing the
/// field in the UI falls back to the managed gateway instead of leaving a
/// half-configured empty string behind. A non-object `config` yields `None`.
pub fn direct_base_url(config: &serde_json::Value) -> Option<String> {
    config.get("base_url").and_then(|v| v.as_str()).and_then(normalize_base_url)
}

/// A typed base URL, made the one form every request path builds on
/// (NAN-6108). Trims whitespace and trailing slashes; blank is `None`.
///
/// For a known vendor API host typed without its version segment
/// (`https://api.anthropic.com`), adds it: `/v1` for Anthropic and OpenAI,
/// `/v1beta/openai` for Gemini. Without it the native Messages path worked
/// (it was built elsewhere) but chat completions, streaming and the tool
/// loop posted to `https://api.anthropic.com/chat/completions` and got a 404.
/// Only a bare host gets the segment, so an existing version is never
/// doubled. Any other URL (a proxy, an on-prem server) is left as typed.
pub fn normalize_base_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let Ok(url) = url::Url::parse(trimmed) else {
        return Some(trimmed.to_string());
    };
    let bare = matches!(url.path(), "" | "/") && url.query().is_none() && url.fragment().is_none();
    let segment = match url.host_str().map(str::to_ascii_lowercase).as_deref() {
        Some("api.anthropic.com" | "api.openai.com") => "/v1",
        Some("generativelanguage.googleapis.com") => "/v1beta/openai",
        _ => "",
    };
    if bare && !segment.is_empty() {
        Some(format!("{trimmed}{segment}"))
    } else {
        Some(trimmed.to_string())
    }
}

/// Whether a provider config points at a direct endpoint rather than the
/// managed gateway.
pub fn has_direct_base_url(config: &serde_json::Value) -> bool {
    direct_base_url(config).is_some()
}

/// Resolve a provider's direct endpoint, or `None` when it should use the
/// managed Cloudflare AI Gateway.
///
/// Style resolution, in order:
///
/// 1. An explicit `config.api_style` of `anthropic` or `openai` wins. This is
///    the escape hatch for Claude behind an OpenAI-shaped proxy, or for an
///    Anthropic-compatible endpoint on a host we cannot recognise.
/// 2. Otherwise: Anthropic-native only when this is the `anthropic` provider
///    *and* the URL points at Anthropic's own API host.
/// 3. Otherwise: OpenAI-compatible — the pre-NAN-2231 behaviour, and the right
///    default for every on-prem inference server.
pub fn direct_endpoint(provider: &str, config: &serde_json::Value) -> Option<DirectEndpoint> {
    let base_url = direct_base_url(config)?;
    Some(DirectEndpoint {
        style: resolve_api_style(provider, config, &base_url),
        base_url,
        source: EndpointSource::Configured,
    })
}

/// Resolve the wire format spoken by a direct endpoint.
///
/// `cli_harness` always speaks [`DirectApiStyle::OpenAi`] (OpenAI-compatible
/// `/v1/chat/completions` and `/v1/models` to the internal `nano-agent-worker`
/// enclave bridge). For all other providers, an explicit `config.api_style`
/// wins, otherwise Anthropic's own host infers [`DirectApiStyle::Anthropic`]
/// and everything else defaults to [`DirectApiStyle::OpenAi`].
pub fn resolve_api_style(
    provider: &str,
    config: &serde_json::Value,
    base_url: &str,
) -> DirectApiStyle {
    if is_cli_harness_provider(provider) {
        return DirectApiStyle::OpenAi;
    }
    config
        .get("api_style")
        .and_then(|v| v.as_str())
        .and_then(DirectApiStyle::from_config_value)
        .unwrap_or_else(|| {
            if provider.eq_ignore_ascii_case(ANTHROPIC_PROVIDER) && is_anthropic_host(base_url) {
                DirectApiStyle::Anthropic
            } else {
                DirectApiStyle::OpenAi
            }
        })
}

/// Whether `provider` is the internal CLI-harness enclave bridge provider.
pub fn is_cli_harness_provider(provider: &str) -> bool {
    provider.eq_ignore_ascii_case(CLI_HARNESS_PROVIDER)
}

/// Default base URL for the `cli_harness` provider, read from
/// `NANO_AGENT_WORKER_URL` and normalized (trimmed, trailing slash removed).
///
/// Allows Helm/Compose deployments to auto-wire `nanosiem-api` to
/// `nano-agent-worker` without manual UI configuration.
pub fn cli_harness_default_url() -> Option<String> {
    std::env::var(CLI_HARNESS_URL_ENV)
        .ok()
        .and_then(|v| normalize_base_url(&v))
}

/// Default bearer token for the `cli_harness` bridge (`nano-agent-worker`).
///
/// Reads `NANO_AGENT_WORKER_BRIDGE_TOKEN` first; when unset or blank, reads the
/// file path named by `NANO_AGENT_WORKER_BRIDGE_TOKEN_FILE` (e.g. a mounted
/// Kubernetes Secret).
pub fn cli_harness_default_token() -> Option<String> {
    cli_harness_default_token_from(
        |key| std::env::var(key).ok(),
        |path| std::fs::read_to_string(path).ok(),
    )
}

fn cli_harness_default_token_from<E, F>(env_lookup: E, read_file: F) -> Option<String>
where
    E: Fn(&str) -> Option<String>,
    F: Fn(&str) -> Option<String>,
{
    if let Some(token) = env_lookup(CLI_HARNESS_TOKEN_ENV)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    {
        return Some(token);
    }
    let path = env_lookup(CLI_HARNESS_TOKEN_FILE_ENV)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())?;
    read_file(&path)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

// ============================================================================
// Vendor default endpoints (NAN-6108)
// ============================================================================

/// Vendor providers that work with just an API key when no managed AI gateway
/// is configured. These are `provider_credentials.provider` keys. Azure and
/// Bedrock are not here: they have no single public endpoint (Azure needs the
/// resource's `api_base`, Bedrock a region and signing), so they still need
/// the gateway or an explicit `base_url`.
pub const VENDOR_DEFAULT_PROVIDERS: &[&str] = &["anthropic", "openai", "google"];

/// The vendor's own public API base for a provider, when it has one nano can
/// speak to directly (NAN-6108).
///
/// These are the same hosts the "Test connection" probe already calls. Each
/// base carries the version segment, so callers append only the path, exactly
/// like an operator-set `base_url`:
///
/// - Anthropic: `/v1` serves native Messages and the OpenAI-compatible layer.
/// - OpenAI: `/v1`.
/// - Google: the Gemini API's OpenAI-compatible base. The direct path speaks
///   OpenAI Chat Completions, and this is where Gemini serves it.
pub fn vendor_default_base_url(provider: &str) -> Option<&'static str> {
    match provider.to_ascii_lowercase().as_str() {
        "anthropic" => Some("https://api.anthropic.com/v1"),
        "openai" => Some("https://api.openai.com/v1"),
        "google" | "gemini" => Some("https://generativelanguage.googleapis.com/v1beta/openai"),
        _ => None,
    }
}

/// Whether a vendor provider with no `base_url` should call the vendor's
/// public API directly: only when there is no managed gateway to send it
/// through, and never in air-gap mode, where a public host is an outbound
/// beacon (NAN-6108).
pub fn vendor_default_allowed(gateway_configured: bool, airgap: bool) -> bool {
    !gateway_configured && !airgap
}

/// The managed AI gateway URL (`CLOUDFLARE_AI_GATEWAY_URL`), when set to
/// something other than blank. Every caller treats blank as unset.
pub fn managed_gateway_url() -> Option<String> {
    std::env::var("CLOUDFLARE_AI_GATEWAY_URL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Whether `AIRGAP_MODE` is on. Parsed loosely (`1`/`true`/`on`/`yes`) on
/// purpose: when in doubt, treat the install as air-gapped, which only ever
/// turns the vendor default off.
pub fn airgap_mode_enabled() -> bool {
    matches!(
        std::env::var("AIRGAP_MODE")
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref(),
        Ok("1" | "true" | "on" | "yes")
    )
}

/// Resolve where a provider's requests go, with the vendor default
/// (NAN-6108) and internal `cli_harness` bridge auto-wiring. One rule for
/// every caller:
///
/// 1. An explicit `config.base_url` always wins ([`direct_endpoint`]).
/// 2. Else, for [`CLI_HARNESS_PROVIDER`], fall back to
///    [`cli_harness_default_url`] (`NANO_AGENT_WORKER_URL`), speaking
///    [`DirectApiStyle::OpenAi`] — even in air-gap mode and even when a
///    managed gateway is configured.
/// 3. Else, when [`vendor_default_allowed`], a vendor in
///    [`VENDOR_DEFAULT_PROVIDERS`] goes to [`vendor_default_base_url`].
///    `config.api_style` still applies, as it would to a typed URL.
/// 4. Else `None`: the managed gateway path.
pub fn resolve_endpoint(
    provider: &str,
    config: &serde_json::Value,
    gateway_configured: bool,
    airgap: bool,
) -> Option<DirectEndpoint> {
    let default_cli_url = if is_cli_harness_provider(provider) {
        cli_harness_default_url()
    } else {
        None
    };
    resolve_endpoint_with_cli_harness_url(
        provider,
        config,
        gateway_configured,
        airgap,
        default_cli_url.as_deref(),
    )
}

/// Pure variant of [`resolve_endpoint`] with an explicit optional `cli_harness`
/// default URL (for callers/tests that already resolved `NANO_AGENT_WORKER_URL`).
pub fn resolve_endpoint_with_cli_harness_url(
    provider: &str,
    config: &serde_json::Value,
    gateway_configured: bool,
    airgap: bool,
    cli_harness_url: Option<&str>,
) -> Option<DirectEndpoint> {
    if let Some(endpoint) = direct_endpoint(provider, config) {
        return Some(endpoint);
    }
    if is_cli_harness_provider(provider) {
        let base_url = cli_harness_url.and_then(normalize_base_url)?;
        return Some(DirectEndpoint {
            style: resolve_api_style(provider, config, &base_url),
            base_url,
            source: EndpointSource::Configured,
        });
    }
    if !vendor_default_allowed(gateway_configured, airgap) {
        return None;
    }
    let base_url = vendor_default_base_url(provider)?.to_string();
    Some(DirectEndpoint {
        style: resolve_api_style(provider, config, &base_url),
        base_url,
        source: EndpointSource::VendorDefault,
    })
}

/// SQL predicate over a `provider_credentials` row aliased `p`: the row is a
/// vendor whose key alone is enough to serve, because it falls back to the
/// vendor's public API. The caller decides whether that fallback is allowed
/// ([`vendor_default_allowed`]); the provider list is a fixed constant, so the
/// string is safe to splice.
pub fn vendor_default_servable_sql() -> String {
    let list = VENDOR_DEFAULT_PROVIDERS
        .iter()
        .map(|p| format!("'{p}'"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("(p.credentials_encrypted IS NOT NULL AND p.provider IN ({list}))")
}

/// SQL predicate over a `provider_credentials` row aliased `p`: can it serve
/// a request right now? (NAN-5136, NAN-6108.) `gateway_param` is the bind
/// placeholder (e.g. `$1`) carrying whether the managed AI gateway URL is
/// configured; `airgap` is [`airgap_mode_enabled`].
///
/// `enabled` alone is not enough. A row with a direct `base_url` serves on
/// its own, with a stored key, or without one for the providers that run
/// keyless (self-hosted, Workers AI). A row without a `base_url`: with the
/// managed gateway, needs a stored key unless it is Workers AI; without it,
/// a vendor with a stored key calls the vendor's public API directly, never
/// in air-gap mode.
///
/// One definition for nanosiem-api (availability, fallback picker, sweeps)
/// and the enterprise model catalog (NAN-6110 active provider), so they can
/// never disagree about which provider is usable.
pub fn servable_provider_sql(gateway_param: &str, airgap: bool) -> String {
    servable_provider_sql_with_cli_harness(
        gateway_param,
        airgap,
        cli_harness_default_url().is_some(),
    )
}

/// Pure variant of [`servable_provider_sql`] accepting whether the internal
/// `cli_harness` bridge URL is configured via environment (`NANO_AGENT_WORKER_URL`).
pub fn servable_provider_sql_with_cli_harness(
    gateway_param: &str,
    airgap: bool,
    cli_harness_env_configured: bool,
) -> String {
    let vendor_default = if airgap {
        String::new()
    } else {
        format!(" OR (NOT {gateway_param} AND {})", vendor_default_servable_sql())
    };
    let cli_harness_default = if cli_harness_env_configured {
        format!(" OR p.provider = '{CLI_HARNESS_PROVIDER}'")
    } else {
        String::new()
    };
    format!(
        "p.enabled = true AND ( \
            (COALESCE(p.config->>'base_url', '') <> '' \
             AND (p.credentials_encrypted IS NOT NULL OR p.provider IN ('self-hosted', 'workers-ai', '{CLI_HARNESS_PROVIDER}'))) \
            OR ({gateway_param} AND (p.credentials_encrypted IS NOT NULL OR p.provider = 'workers-ai')){vendor_default}{cli_harness_default} \
        )"
    )
}

/// Whether a URL's host is Anthropic's API.
///
/// Matches the apex API host and any `*.anthropic.com` subdomain, so a future
/// regional or gov endpoint infers correctly without a code change. An
/// unparseable URL is not Anthropic's — it will fail the SSRF guard later
/// regardless, and guessing "native" for it would be the worse failure.
fn is_anthropic_host(base_url: &str) -> bool {
    url::Url::parse(base_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .is_some_and(|host| host == ANTHROPIC_API_HOST || host.ends_with(".anthropic.com"))
}

// ============================================================================
// Self-hosted (OpenAI-compatible) provider (NAN-5136)
// ============================================================================

/// Provider key for the operator's own OpenAI-compatible model server
/// (Ollama, vLLM, LM Studio, LiteLLM, …).
///
/// It gets its own `provider_credentials` row, so its models carry their own
/// `self-hosted/` id prefix. Before NAN-5136 a local model had to borrow a
/// vendor row (usually `openai`), which redirected every `openai/*` model to
/// the local server.
pub const SELF_HOSTED_PROVIDER: &str = "self-hosted";

/// Whether a model id belongs to the self-hosted provider (`self-hosted/<id>`).
///
/// The rest of the id is passed to the server verbatim, so it may contain
/// further slashes (vLLM serves `Qwen/Qwen2.5-7B-Instruct`). Only the first
/// segment is the provider.
pub fn is_self_hosted_model(model_id: &str) -> bool {
    model_id
        .split_once('/')
        .is_some_and(|(prefix, rest)| prefix == SELF_HOSTED_PROVIDER && !rest.is_empty())
}

/// Whether a model id belongs to the internal CLI-harness bridge provider
/// (`cli_harness/<id>`, e.g. `cli_harness/claude-sonnet-4-6`).
pub fn is_cli_harness_model(model_id: &str) -> bool {
    model_id
        .split_once('/')
        .is_some_and(|(prefix, rest)| prefix == CLI_HARNESS_PROVIDER && !rest.is_empty())
}

/// Whether a model id belongs to a bring-your-own local/bridge provider
/// (`self-hosted/*` or `cli_harness/*`).
pub fn is_byo_model(model_id: &str) -> bool {
    is_self_hosted_model(model_id) || is_cli_harness_model(model_id)
}

/// Whether a direct provider row may serve without a stored encrypted key in
/// `provider_credentials` (`self-hosted`, `workers-ai`, or `cli_harness`).
pub fn is_keyless_direct_provider(provider: &str) -> bool {
    matches!(provider, SELF_HOSTED_PROVIDER | "workers-ai" | CLI_HARNESS_PROVIDER)
}

/// `GET {base_url}/models`: the OpenAI-compatible model list. Every server in
/// scope (Ollama, vLLM, LM Studio, LiteLLM) serves it.
pub fn openai_models_url(base_url: &str) -> String {
    format!("{}/models", base_url.trim_end_matches('/'))
}

/// Ollama's native model list, `GET {root}/api/tags`, where `root` is the
/// base URL without its trailing `/v1`. This is the fallback when `/v1/models`
/// is missing (older Ollama builds) or empty.
pub fn ollama_tags_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    let root = trimmed.strip_suffix("/v1").unwrap_or(trimmed);
    format!("{root}/api/tags")
}

/// Model ids from an OpenAI-compatible `/models` body (`{"data":[{"id":…}]}`).
/// Blank ids are dropped and duplicates removed, keeping the server's order.
pub fn parse_openai_model_list(body: &serde_json::Value) -> Vec<String> {
    collect_ids(body.get("data"), "id")
}

/// Model names from an Ollama `/api/tags` body (`{"models":[{"name":…}]}`).
pub fn parse_ollama_tags(body: &serde_json::Value) -> Vec<String> {
    collect_ids(body.get("models"), "name")
}

/// Upper bound on discovered models we return. A LiteLLM proxy can front
/// hundreds of models; this keeps the picker and the response bounded.
pub const MAX_DISCOVERED_MODELS: usize = 500;

fn collect_ids(list: Option<&serde_json::Value>, key: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in list.and_then(|v| v.as_array()).into_iter().flatten() {
        let Some(id) = item.get(key).and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        if id.is_empty() || id.len() > 200 || id.chars().any(char::is_control) {
            continue;
        }
        if !out.iter().any(|existing| existing == id) {
            out.push(id.to_string());
        }
        if out.len() >= MAX_DISCOVERED_MODELS {
            break;
        }
    }
    out
}

#[cfg(test)]
#[path = "ai_provider_self_hosted_tests.rs"]
mod self_hosted_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn no_base_url_means_managed_gateway() {
        assert!(direct_endpoint("anthropic", &json!({})).is_none());
        assert!(direct_endpoint("openai", &json!({ "region": "us-east-1" })).is_none());
    }

    /// A cleared field in the UI must fall back to the gateway, not leave a
    /// half-configured empty endpoint behind.
    #[test]
    fn blank_base_url_means_managed_gateway() {
        assert!(direct_endpoint("anthropic", &json!({ "base_url": "   " })).is_none());
        assert!(direct_endpoint("anthropic", &json!({ "base_url": "" })).is_none());
    }

    /// A non-object config (null from an unset column) must not panic.
    #[test]
    fn non_object_config_means_managed_gateway() {
        assert!(direct_endpoint("anthropic", &serde_json::Value::Null).is_none());
        assert!(!has_direct_base_url(&serde_json::Value::Null));
    }

    #[test]
    fn trailing_slash_is_trimmed() {
        let ep = direct_endpoint("openai", &json!({ "base_url": "http://vllm.internal:8000/v1/" }))
            .expect("endpoint");
        assert_eq!(ep.base_url, "http://vllm.internal:8000/v1");
        assert_eq!(ep.chat_url(), "http://vllm.internal:8000/v1/chat/completions");
    }

    /// The headline NAN-2231 case: BYO Anthropic key, no Cloudflare.
    #[test]
    fn anthropic_provider_on_anthropic_host_infers_native() {
        let ep = direct_endpoint(
            "anthropic",
            &json!({ "base_url": "https://api.anthropic.com/v1" }),
        )
        .expect("endpoint");
        assert_eq!(ep.style, DirectApiStyle::Anthropic);
        assert!(ep.is_anthropic_native());
        assert_eq!(ep.chat_url(), "https://api.anthropic.com/v1/messages");
    }

    #[test]
    fn anthropic_subdomain_infers_native() {
        let ep = direct_endpoint(
            "anthropic",
            &json!({ "base_url": "https://eu.api.anthropic.com/v1" }),
        )
        .expect("endpoint");
        assert_eq!(ep.style, DirectApiStyle::Anthropic);
    }

    /// Zero-regression guard: an existing air-gapped deployment pointing any
    /// provider at an on-prem OpenAI server keeps the OpenAI wire format.
    #[test]
    fn on_prem_host_stays_openai_even_for_anthropic_provider() {
        let ep = direct_endpoint(
            "anthropic",
            &json!({ "base_url": "http://claude-proxy.internal:8000/v1" }),
        )
        .expect("endpoint");
        assert_eq!(ep.style, DirectApiStyle::OpenAi);
        assert_eq!(
            ep.chat_url(),
            "http://claude-proxy.internal:8000/v1/chat/completions"
        );
    }

    /// A lookalike domain must not be mistaken for Anthropic's.
    #[test]
    fn anthropic_lookalike_host_stays_openai() {
        for host in [
            "https://api.anthropic.com.evil.test/v1",
            "https://notanthropic.com/v1",
            "https://anthropic.com.co/v1",
        ] {
            let ep = direct_endpoint("anthropic", &json!({ "base_url": host })).expect("endpoint");
            assert_eq!(ep.style, DirectApiStyle::OpenAi, "host {host} must not infer native");
        }
    }

    /// Claude behind an OpenAI-shaped corporate proxy — the operator overrides
    /// inference the other way.
    #[test]
    fn explicit_api_style_overrides_inference() {
        let forced_openai = direct_endpoint(
            "anthropic",
            &json!({ "base_url": "https://api.anthropic.com/v1", "api_style": "openai" }),
        )
        .expect("endpoint");
        assert_eq!(forced_openai.style, DirectApiStyle::OpenAi);

        let forced_native = direct_endpoint(
            "openai",
            &json!({ "base_url": "https://claude.internal/v1", "api_style": "Anthropic" }),
        )
        .expect("endpoint");
        assert_eq!(forced_native.style, DirectApiStyle::Anthropic);
        assert_eq!(forced_native.chat_url(), "https://claude.internal/v1/messages");
    }

    /// The UI's "auto" option, and any value we do not recognise, must fall
    /// through to inference rather than fail the provider.
    #[test]
    fn unrecognised_api_style_falls_back_to_inference() {
        for raw in ["auto", "", "  ", "bedrock-converse"] {
            let ep = direct_endpoint(
                "anthropic",
                &json!({ "base_url": "https://api.anthropic.com/v1", "api_style": raw }),
            )
            .expect("endpoint");
            assert_eq!(ep.style, DirectApiStyle::Anthropic, "api_style {raw:?}");
        }
    }

    // ---- NAN-6108: vendor default endpoint ---------------------------------

    /// CT122 bug: `https://api.anthropic.com` (no `/v1`) built a 404 URL on
    /// every OpenAI-shaped path. Known vendor hosts get their version segment.
    #[test]
    fn vendor_host_without_version_gets_it() {
        for (raw, want) in [
            ("https://api.anthropic.com", "https://api.anthropic.com/v1"),
            ("https://api.anthropic.com/", "https://api.anthropic.com/v1"),
            ("  https://API.anthropic.com  ", "https://API.anthropic.com/v1"),
            ("https://api.openai.com", "https://api.openai.com/v1"),
            ("https://generativelanguage.googleapis.com", "https://generativelanguage.googleapis.com/v1beta/openai"),
        ] {
            assert_eq!(normalize_base_url(raw).as_deref(), Some(want), "{raw}");
        }
    }

    #[test]
    fn existing_version_is_never_doubled() {
        for raw in [
            "https://api.anthropic.com/v1",
            "https://api.anthropic.com/v1/",
            "https://api.openai.com/v1",
            "https://generativelanguage.googleapis.com/v1beta/openai",
            "https://generativelanguage.googleapis.com/v1beta",
        ] {
            assert_eq!(normalize_base_url(raw).unwrap(), raw.trim_end_matches('/'), "{raw}");
        }
    }

    #[test]
    fn custom_urls_only_lose_a_trailing_slash() {
        for (raw, want) in [
            ("https://llm-proxy.example.com/", "https://llm-proxy.example.com"),
            ("http://vllm.internal:8000/v1/", "http://vllm.internal:8000/v1"),
            ("http://ollama:11434", "http://ollama:11434"),
            ("https://api.anthropic.com.evil.example", "https://api.anthropic.com.evil.example"),
            ("not a url", "not a url"),
        ] {
            assert_eq!(normalize_base_url(raw).as_deref(), Some(want), "{raw}");
        }
        assert_eq!(normalize_base_url("   "), None);
    }

    /// Every path of the endpoint builds on the normalized base.
    #[test]
    fn bare_anthropic_host_builds_correct_urls_both_styles() {
        let native = direct_endpoint(
            "anthropic",
            &json!({ "base_url": "https://api.anthropic.com", "api_style": "anthropic" }),
        )
        .unwrap();
        assert_eq!(native.base_url, "https://api.anthropic.com/v1");
        assert_eq!(native.chat_url(), "https://api.anthropic.com/v1/messages");
        let compat = direct_endpoint(
            "anthropic",
            &json!({ "base_url": "https://api.anthropic.com", "api_style": "openai" }),
        )
        .unwrap();
        assert_eq!(compat.chat_url(), "https://api.anthropic.com/v1/chat/completions");
    }

    /// The customer case: self-hosted (no gateway), Anthropic key, no base_url.
    #[test]
    fn no_gateway_key_only_resolves_to_vendor_api() {
        let ep = resolve_endpoint("anthropic", &json!({}), false, false).expect("endpoint");
        assert_eq!(ep.base_url, "https://api.anthropic.com/v1");
        assert_eq!(ep.source, EndpointSource::VendorDefault);
        assert!(ep.is_vendor_default());
        assert_eq!(ep.style, DirectApiStyle::Anthropic);
        assert_eq!(ep.chat_url(), "https://api.anthropic.com/v1/messages");

        let ep = resolve_endpoint("openai", &serde_json::Value::Null, false, false).expect("openai");
        assert_eq!(ep.chat_url(), "https://api.openai.com/v1/chat/completions");
        assert_eq!(ep.style, DirectApiStyle::OpenAi);

        let ep = resolve_endpoint("google", &json!({}), false, false).expect("google");
        assert_eq!(
            ep.chat_url(),
            "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
        );
        assert_eq!(ep.style, DirectApiStyle::OpenAi);
    }

    /// A blank base_url is unset, so it also gets the vendor default.
    #[test]
    fn blank_base_url_without_gateway_resolves_to_vendor_api() {
        let ep = resolve_endpoint("openai", &json!({ "base_url": "  " }), false, false).expect("endpoint");
        assert_eq!(ep.base_url, "https://api.openai.com/v1");
        assert!(ep.is_vendor_default());
    }

    #[test]
    fn explicit_base_url_wins_over_vendor_default() {
        for gateway in [false, true] {
            let ep = resolve_endpoint(
                "anthropic",
                &json!({ "base_url": "http://claude-proxy.internal:8000/v1" }),
                gateway,
                false,
            )
            .expect("endpoint");
            assert_eq!(ep.base_url, "http://claude-proxy.internal:8000/v1");
            assert_eq!(ep.source, EndpointSource::Configured);
            assert_eq!(ep.style, DirectApiStyle::OpenAi);
        }
    }

    /// Managed installs (gateway set) are unchanged: no base_url means gateway.
    #[test]
    fn gateway_configured_keeps_gateway_path() {
        for provider in VENDOR_DEFAULT_PROVIDERS {
            assert!(resolve_endpoint(provider, &json!({}), true, false).is_none(), "{provider}");
        }
    }

    /// Air-gapped installs must never default to a public vendor host.
    #[test]
    fn airgap_never_defaults_to_vendor_api() {
        for provider in VENDOR_DEFAULT_PROVIDERS {
            assert!(resolve_endpoint(provider, &json!({}), false, true).is_none(), "{provider}");
        }
        // An explicit on-prem endpoint still works air-gapped.
        let ep = resolve_endpoint("openai", &json!({ "base_url": "http://vllm.internal/v1" }), false, true)
            .expect("explicit");
        assert_eq!(ep.source, EndpointSource::Configured);
    }

    /// Azure, Bedrock, Workers AI and self-hosted have no public default.
    #[test]
    fn providers_without_a_public_default_are_unchanged() {
        for provider in ["azure", "bedrock", "workers-ai", SELF_HOSTED_PROVIDER] {
            assert!(vendor_default_base_url(provider).is_none(), "{provider}");
            assert!(resolve_endpoint(provider, &json!({}), false, false).is_none(), "{provider}");
        }
    }

    /// `api_style` still applies to the vendor default, same as a typed URL.
    #[test]
    fn api_style_applies_to_vendor_default() {
        let ep = resolve_endpoint("anthropic", &json!({ "api_style": "openai" }), false, false)
            .expect("endpoint");
        assert!(ep.is_vendor_default());
        assert_eq!(ep.chat_url(), "https://api.anthropic.com/v1/chat/completions");
    }

    #[test]
    fn vendor_default_sql_lists_exactly_the_vendor_providers() {
        assert_eq!(
            vendor_default_servable_sql(),
            "(p.credentials_encrypted IS NOT NULL AND p.provider IN ('anthropic', 'openai', 'google'))"
        );
    }

    #[test]
    fn vendor_default_allowed_only_without_gateway_and_airgap() {
        assert!(vendor_default_allowed(false, false));
        assert!(!vendor_default_allowed(true, false));
        assert!(!vendor_default_allowed(false, true));
        assert!(!vendor_default_allowed(true, true));
    }

    // ---- Pillar 4: cli_harness internal enclave bridge ---------------------

    #[test]
    fn cli_harness_resolves_to_openai_style_and_preserves_bridge_urls() {
        let ep = direct_endpoint(
            CLI_HARNESS_PROVIDER,
            &json!({ "base_url": "http://nano-agent-worker:8090/v1/" }),
        )
        .expect("cli_harness direct endpoint");
        assert_eq!(ep.base_url, "http://nano-agent-worker:8090/v1");
        assert_eq!(ep.style, ApiStyle::OpenAi);
        assert_eq!(ep.source, EndpointSource::Configured);
        assert_eq!(
            ep.chat_url(),
            "http://nano-agent-worker:8090/v1/chat/completions"
        );
        assert_eq!(ep.models_url(), "http://nano-agent-worker:8090/v1/models");
        assert_eq!(
            openai_models_url(&ep.base_url),
            "http://nano-agent-worker:8090/v1/models"
        );
        // Even if config carries an anthropic api_style, cli_harness speaks OpenAI-compatible.
        assert_eq!(
            resolve_api_style(
                CLI_HARNESS_PROVIDER,
                &json!({ "api_style": "anthropic" }),
                "http://nano-agent-worker:8090/v1"
            ),
            DirectApiStyle::OpenAi
        );
    }

    #[test]
    fn cli_harness_falls_back_to_env_url_even_in_airgap_and_with_gateway() {
        for (gateway, airgap) in [(false, false), (true, false), (false, true), (true, true)] {
            let ep = resolve_endpoint_with_cli_harness_url(
                CLI_HARNESS_PROVIDER,
                &json!({}),
                gateway,
                airgap,
                Some("http://nano-agent-worker:8090/v1/"),
            )
            .expect("env fallback must resolve");
            assert_eq!(ep.base_url, "http://nano-agent-worker:8090/v1");
            assert_eq!(ep.style, DirectApiStyle::OpenAi);
            assert_eq!(ep.source, EndpointSource::Configured);
            assert_eq!(
                ep.chat_url(),
                "http://nano-agent-worker:8090/v1/chat/completions"
            );
            assert_eq!(ep.models_url(), "http://nano-agent-worker:8090/v1/models");
        }
        // Explicit config.base_url still wins over env default.
        let explicit = resolve_endpoint_with_cli_harness_url(
            CLI_HARNESS_PROVIDER,
            &json!({ "base_url": "http://custom-enclave:9000/v1" }),
            true,
            true,
            Some("http://nano-agent-worker:8090/v1"),
        )
        .expect("explicit url");
        assert_eq!(explicit.base_url, "http://custom-enclave:9000/v1");
        // Without config.base_url and without env URL, returns None.
        assert!(resolve_endpoint_with_cli_harness_url(
            CLI_HARNESS_PROVIDER,
            &json!({}),
            false,
            false,
            None,
        )
        .is_none());
    }

    #[test]
    fn cli_harness_default_token_prefers_env_then_file() {
        let from_env = cli_harness_default_token_from(
            |k| match k {
                CLI_HARNESS_TOKEN_ENV => Some("  secret-bridge-tok \n".into()),
                CLI_HARNESS_TOKEN_FILE_ENV => Some("/run/secrets/token".into()),
                _ => None,
            },
            |_| Some("file-tok".into()),
        );
        assert_eq!(from_env.as_deref(), Some("secret-bridge-tok"));

        let from_file = cli_harness_default_token_from(
            |k| match k {
                CLI_HARNESS_TOKEN_ENV => Some("   ".into()),
                CLI_HARNESS_TOKEN_FILE_ENV => Some("/run/secrets/token".into()),
                _ => None,
            },
            |p| (p == "/run/secrets/token").then(|| "  file-bridge-tok\n".into()),
        );
        assert_eq!(from_file.as_deref(), Some("file-bridge-tok"));

        let missing = cli_harness_default_token_from(|_| None, |_| None);
        assert_eq!(missing, None);
    }

    #[test]
    fn cli_harness_model_and_servable_sql_helpers() {
        assert!(is_cli_harness_model("cli_harness/claude-sonnet-4-6"));
        assert!(is_byo_model("cli_harness/claude-sonnet-4-6"));
        assert!(is_byo_model("self-hosted/qwen2.5:7b"));
        assert!(!is_cli_harness_model("cli_harness/"));
        assert!(!is_cli_harness_model("anthropic/claude-sonnet-4-6"));
        assert!(!is_byo_model("anthropic/claude-sonnet-4-6"));
        assert!(is_keyless_direct_provider(CLI_HARNESS_PROVIDER));

        let with_env = servable_provider_sql_with_cli_harness("$1", true, true);
        assert!(with_env.contains("'cli_harness'"));
        assert!(with_env.contains("OR p.provider = 'cli_harness'"));

        let without_env = servable_provider_sql_with_cli_harness("$1", true, false);
        assert!(without_env.contains("'cli_harness'"));
        assert!(!without_env.contains("OR p.provider = 'cli_harness'"));
    }
}
