#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""GCS Corpus Publisher, Verifier, and Downloader for `ocsf-forge`.

Keeps git repositories tiny by storing the large 1,000+ feed validation corpus
in Google Cloud Storage (`gs://nano-ocsf-corpus`) while tracking only the
deterministic extraction/sync tooling and SHA-256 verification logic in git.

Zero third-party Python dependencies (Python 3.9+ stdlib + `gcloud storage` CLI
or public HTTPS fallback).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Sequence

BENCHMARKS_DIR = Path(__file__).resolve().parent
if str(BENCHMARKS_DIR) not in sys.path:
    sys.path.insert(0, str(BENCHMARKS_DIR))

import import_external_corpus as imp  # noqa: E402

DEFAULT_BUCKET = "gs://nano-ocsf-corpus"
DEFAULT_VERSION = "v1"
DEFAULT_MAX_SAMPLES_PER_FEED = 20
MANIFEST_SCHEMA_VERSION = 1

# Additional sanitized adversarial/nightmare and AI/LLM gateway regression feeds
# included in the GCS validation corpus (RFC 5737 IPs, RFC 2606 domains, zero PII/secrets).
AI_GATEWAY_SYNTHETIC_FEEDS: tuple[dict[str, Any], ...] = (
    {
        "id": "ai_litellm_proxy_gateway",
        "category": "cat3_nested_polymorphic_json",
        "vendor": "LiteLLM Proxy AI Gateway (Synthetic)",
        "description": "LiteLLM Proxy JSON spend and completion audit logs across OpenAI, Anthropic, and Vertex AI providers with token accounting, finish reasons, trace metadata, cache hits, and upstream failure diagnostics.",
        "expected_format": "json",
        "expected_class_uids": [6003],
        "required_ocsf_fields": ["time", "src_endpoint.ip", "api.operation", "ai_model.name"],
        "wire_authenticity": "native_raw",
        "source_repo": "nano-ocsf-synthetic",
        "source_license": "Apache-2.0",
        "samples": [
            '{"startTime":"2026-11-28T15:01:10.120Z","endTime":"2026-11-28T15:01:11.845Z","request_id":"chatcmpl-litellm-9f81a2c3d4e5","call_type":"acompletion","api_base":"https://openai-upstream.example.net/v1","model":"gpt-5.4-mini","custom_llm_provider":"openai","end_user":"alice@corp.example.com","requester_ip_address":"198.51.100.11","status":"success","finish_reason":"stop","prompt_tokens":412,"completion_tokens":188,"total_tokens":600,"spend":0.00142,"metadata":{"user_api_key_alias":"secops-copilot-prod","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","team_alias":"secops-platform"},"cache_hit":false}',
            '{"startTime":"2026-11-28T15:02:04.210Z","endTime":"2026-11-28T15:02:06.590Z","request_id":"msg-litellm-1a2b3c4d5e6f","call_type":"acompletion","api_base":"https://anthropic-upstream.example.net/v1","model":"claude-sonnet-5-5","custom_llm_provider":"anthropic","end_user":"bob@corp.example.com","requester_ip_address":"198.51.100.24","status":"success","finish_reason":"tool_calls","prompt_tokens":1840,"completion_tokens":312,"total_tokens":2152,"spend":0.0102,"metadata":{"user_api_key_alias":"triage-agent-key","trace_id":"7a9c1e3b5d7f90123456789abcdef012","team_alias":"soc-automation"},"cache_hit":false}',
            '{"startTime":"2026-11-28T15:03:18.005Z","endTime":"2026-11-28T15:03:21.412Z","request_id":"vtx-litellm-2b3c4d5e6f70","call_type":"completion","api_base":"https://vertex-upstream.example.net/v1","model":"gemini-3.5-flash","custom_llm_provider":"vertex_ai","end_user":"carol@corp.example.com","requester_ip_address":"198.51.100.37","status":"success","finish_reason":"length","prompt_tokens":3200,"completion_tokens":4096,"total_tokens":7296,"spend":0.00385,"metadata":{"user_api_key_alias":"threat-intel-summarizer","trace_id":"8b0d2f4c6e80a123456789abcdef0123","team_alias":"threat-intel"},"cache_hit":false}',
            '{"startTime":"2026-11-28T15:04:09.512Z","endTime":"2026-11-28T15:04:09.541Z","request_id":"emb-litellm-3c4d5e6f7081","call_type":"aembedding","api_base":"https://openai-upstream.example.net/v1","model":"gpt-5.4-mini","custom_llm_provider":"openai","end_user":"svc-rag@corp.example.com","requester_ip_address":"198.51.100.52","status":"success","finish_reason":"stop","prompt_tokens":256,"completion_tokens":0,"total_tokens":256,"spend":0.0,"metadata":{"user_api_key_alias":"rag-indexer-prod","trace_id":"9c1e305d7f91b23456789abcdef01234","team_alias":"search-platform"},"cache_hit":true}',
            '{"startTime":"2026-11-28T15:05:31.770Z","endTime":"2026-11-28T15:05:32.018Z","request_id":"msg-litellm-4d5e6f708192","call_type":"acompletion","api_base":"https://anthropic-upstream.example.net/v1","model":"claude-sonnet-5-5","custom_llm_provider":"anthropic","end_user":"dave@corp.example.com","requester_ip_address":"198.51.100.68","status":"failure","finish_reason":"content_filter","prompt_tokens":640,"completion_tokens":0,"total_tokens":640,"spend":0.00192,"metadata":{"user_api_key_alias":"eng-assistant-key","trace_id":"ad2f416e80a2c3456789abcdef012345","team_alias":"product-eng"},"cache_hit":false,"error_str":"ContentPolicyViolationError: prompt blocked by enterprise safety guardrail"}',
            '{"startTime":"2026-11-28T15:06:44.900Z","endTime":"2026-11-28T15:06:45.102Z","request_id":"vtx-litellm-5e6f708192a3","call_type":"completion","api_base":"https://vertex-upstream.example.net/v1","model":"gemini-3.5-flash","custom_llm_provider":"vertex_ai","end_user":"alice@corp.example.com","requester_ip_address":"198.51.100.91","status":"failure","finish_reason":"stop","prompt_tokens":980,"completion_tokens":0,"total_tokens":980,"spend":0.0,"metadata":{"user_api_key_alias":"secops-copilot-prod","trace_id":"be30527f91b3d456789abcdef0123456","team_alias":"secops-platform"},"cache_hit":false,"error_str":"RateLimitError: 429 upstream TPM quota exceeded for deployment gemini-3.5-flash"}',
        ],
    },
    {
        "id": "ai_aws_bedrock_invocation",
        "category": "cat3_nested_polymorphic_json",
        "vendor": "AWS Bedrock ModelInvocationLog (Synthetic)",
        "description": "AWS Bedrock native ModelInvocationLog JSON across InvokeModel, Converse, and InvokeModelWithResponseStream operations with STS identities, token counts, stop reasons, guardrail interventions, and throttling/access errors.",
        "expected_format": "json",
        "expected_class_uids": [6003],
        "required_ocsf_fields": ["time", "src_endpoint.ip", "api.operation", "ai_model.name"],
        "wire_authenticity": "native_raw",
        "source_repo": "nano-ocsf-synthetic",
        "source_license": "Apache-2.0",
        "samples": [
            '{"schemaType":"ModelInvocationLog","schemaVersion":"1.0","timestamp":"2026-11-28T15:10:04.215Z","accountId":"123456789012","region":"us-east-1","requestId":"11111111-2222-4333-8444-555555555501","operation":"Converse","modelId":"anthropic.claude-sonnet-5-5-v1:0","identity":{"arn":"arn:aws:sts::123456789012:assumed-role/BedrockAppRole/svc-copilot"},"sourceIPAddress":"203.0.113.15","input":{"inputContentType":"application/json","inputTokenCount":720},"output":{"outputContentType":"application/json","outputTokenCount":245,"outputBodyJson":{"stop_reason":"end_turn","metrics":{"latencyMs":812}}}}',
            '{"schemaType":"ModelInvocationLog","schemaVersion":"1.0","timestamp":"2026-11-28T15:11:19.480Z","accountId":"123456789012","region":"us-east-1","requestId":"11111111-2222-4333-8444-555555555502","operation":"InvokeModel","modelId":"anthropic.claude-sonnet-5-5-v1:0","identity":{"arn":"arn:aws:sts::123456789012:assumed-role/BedrockAppRole/svc-triage-agent"},"sourceIPAddress":"203.0.113.28","input":{"inputContentType":"application/json","inputTokenCount":1450},"output":{"outputContentType":"application/json","outputTokenCount":310,"outputBodyJson":{"stop_reason":"tool_use","metrics":{"latencyMs":1140}}}}',
            '{"schemaType":"ModelInvocationLog","schemaVersion":"1.0","timestamp":"2026-11-28T15:12:33.091Z","accountId":"123456789012","region":"us-east-1","requestId":"11111111-2222-4333-8444-555555555503","operation":"InvokeModelWithResponseStream","modelId":"amazon.nova-pro-v1:0","identity":{"arn":"arn:aws:sts::123456789012:assumed-role/BedrockAppRole/svc-rag-ingest"},"sourceIPAddress":"203.0.113.42","input":{"inputContentType":"application/json","inputTokenCount":2810},"output":{"outputContentType":"application/json","outputTokenCount":2048,"outputBodyJson":{"stop_reason":"max_tokens","metrics":{"latencyMs":2950}}}}',
            '{"schemaType":"ModelInvocationLog","schemaVersion":"1.0","timestamp":"2026-11-28T15:13:47.612Z","accountId":"123456789012","region":"us-east-1","requestId":"11111111-2222-4333-8444-555555555504","operation":"Converse","modelId":"meta.llama4-70b-instruct-v1:0","identity":{"arn":"arn:aws:sts::123456789012:assumed-role/BedrockAppRole/alice-analyst"},"sourceIPAddress":"203.0.113.67","input":{"inputContentType":"application/json","inputTokenCount":512},"output":{"outputContentType":"application/json","outputTokenCount":18,"outputBodyJson":{"stop_reason":"guardrail_intervened","amazon-bedrock-guardrailAction":"INTERVENED","metrics":{"latencyMs":194}}}}',
            '{"schemaType":"ModelInvocationLog","schemaVersion":"1.0","timestamp":"2026-11-28T15:14:52.830Z","accountId":"123456789012","region":"us-east-1","requestId":"11111111-2222-4333-8444-555555555505","operation":"InvokeModel","modelId":"amazon.nova-pro-v1:0","identity":{"arn":"arn:aws:sts::123456789012:assumed-role/BedrockAppRole/svc-batch-eval"},"sourceIPAddress":"203.0.113.89","input":{"inputContentType":"application/json","inputTokenCount":1920},"output":{"outputContentType":"application/json","outputTokenCount":0,"outputBodyJson":{"stop_reason":"error"}},"errorCode":"ThrottlingException","errorMessage":"Too many requests, please wait before trying again."}',
            '{"schemaType":"ModelInvocationLog","schemaVersion":"1.0","timestamp":"2026-11-28T15:16:08.114Z","accountId":"123456789012","region":"us-east-1","requestId":"11111111-2222-4333-8444-555555555506","operation":"InvokeModelWithResponseStream","modelId":"meta.llama4-70b-instruct-v1:0","identity":{"arn":"arn:aws:sts::123456789012:assumed-role/BedrockAppRole/bob-dev"},"sourceIPAddress":"203.0.113.104","input":{"inputContentType":"application/json","inputTokenCount":340},"output":{"outputContentType":"application/json","outputTokenCount":0,"outputBodyJson":{"stop_reason":"error"}},"errorCode":"AccessDeniedException","errorMessage":"Identity is not authorized to invoke model meta.llama4-70b-instruct-v1:0"}',
        ],
    },
    {
        "id": "ai_cloudflare_kong_gateway",
        "category": "cat3_nested_polymorphic_json",
        "vendor": "Cloudflare AI Gateway / Kong AI Gateway (Synthetic)",
        "description": "Cloudflare AI Gateway and Kong AI Gateway reverse-proxy audit JSON logs combining HTTP request/response metadata with LLM provider, model, token accounting, edge caching, permission enforcement, and stop reasons.",
        "expected_format": "json",
        "expected_class_uids": [4002, 6003],
        "required_ocsf_fields": ["time", "src_endpoint.ip", "http_request.http_method", "http_response.code", "ai_model.name"],
        "wire_authenticity": "native_raw",
        "source_repo": "nano-ocsf-synthetic",
        "source_license": "Apache-2.0",
        "samples": [
            '{"timestamp":"2026-11-28T15:20:11.102Z","gateway_id":"prod-gw","request_id":"gwreq-cf-001a2b3c","trace_id":"10a1b2c3d4e5f60718293a4b5c6d7e8f","client_ip":"198.51.100.101","http_method":"POST","url":"https://gateway.ai.example.net/v1/acct-demo/prod-gw/openai/chat/completions","status_code":200,"user_agent":"OpenAI/Python 1.68.0","ai_provider":"openai","ai_model":"gpt-5.4","tokens_in":890,"tokens_out":342,"cached":false,"duration_ms":914,"permission_result":"allowed","stop_reason":"stop","actor_email":"bob@corp.example.com"}',
            '{"timestamp":"2026-11-28T15:21:25.448Z","gateway_id":"prod-gw","request_id":"gwreq-cf-002b3c4d","trace_id":"21b2c3d4e5f60718293a4b5c6d7e8f90","client_ip":"198.51.100.112","http_method":"POST","url":"https://gateway.ai.example.net/v1/acct-demo/prod-gw/anthropic/v1/messages","status_code":200,"user_agent":"Anthropic/TypeScript 0.42.0","ai_provider":"anthropic","ai_model":"claude-opus-5-5","tokens_in":2140,"tokens_out":615,"cached":false,"duration_ms":1620,"permission_result":"allowed","stop_reason":"stop","actor_email":"alice@corp.example.com"}',
            '{"timestamp":"2026-11-28T15:22:09.812Z","gateway_id":"prod-gw","request_id":"gwreq-cf-003c4d5e","trace_id":"32c3d4e5f60718293a4b5c6d7e8f90a1","client_ip":"198.51.100.125","http_method":"POST","url":"https://gateway.ai.example.net/v1/acct-demo/prod-gw/openai/chat/completions","status_code":200,"user_agent":"nano-copilot/2.4.0","ai_provider":"openai","ai_model":"gpt-5.4","tokens_in":510,"tokens_out":210,"cached":true,"duration_ms":18,"permission_result":"allowed","stop_reason":"stop","actor_email":"svc-search@corp.example.com"}',
            '{"timestamp":"2026-11-28T15:23:41.005Z","gateway_id":"kong-ai-edge-01","request_id":"gwreq-kong-004d5e6f","trace_id":"43d4e5f60718293a4b5c6d7e8f90a1b2","client_ip":"198.51.100.138","http_method":"POST","url":"https://gateway.ai.example.net/v1/acct-demo/prod-gw/anthropic/v1/messages","status_code":403,"user_agent":"python-httpx/0.28.1","ai_provider":"anthropic","ai_model":"claude-opus-5-5","tokens_in":1120,"tokens_out":0,"cached":false,"duration_ms":42,"permission_result":"denied","stop_reason":"content_filter","actor_email":"dave@corp.example.com"}',
            '{"timestamp":"2026-11-28T15:24:53.671Z","gateway_id":"prod-gw","request_id":"gwreq-cf-005e6f70","trace_id":"54e5f60718293a4b5c6d7e8f90a1b2c3","client_ip":"198.51.100.149","http_method":"POST","url":"https://gateway.ai.example.net/v1/acct-demo/prod-gw/workers-ai/v1/chat/completions","status_code":200,"user_agent":"nano-agent-sdk/1.9.0","ai_provider":"workers-ai","ai_model":"gpt-5.4","tokens_in":640,"tokens_out":48,"cached":false,"duration_ms":388,"permission_result":"allowed","stop_reason":"content_filter","actor_email":"carol@corp.example.com"}',
            '{"timestamp":"2026-11-28T15:26:02.990Z","gateway_id":"kong-ai-edge-01","request_id":"gwreq-kong-006f7081","trace_id":"65f60718293a4b5c6d7e8f90a1b2c3d4","client_ip":"198.51.100.162","http_method":"POST","url":"https://gateway.ai.example.net/v1/acct-demo/prod-gw/openai/chat/completions","status_code":429,"user_agent":"OpenAI/Python 1.68.0","ai_provider":"openai","ai_model":"gpt-5.4","tokens_in":4200,"tokens_out":0,"cached":false,"duration_ms":11,"permission_result":"denied","stop_reason":"content_filter","actor_email":"bob@corp.example.com"}',
        ],
    },
    {
        "id": "ai_otel_genai_mcp_agent",
        "category": "cat3_nested_polymorphic_json",
        "vendor": "OpenTelemetry GenAI & MCP Agent Tool Audit (Synthetic)",
        "description": "Authentic OpenTelemetry GenAI (gen_ai.*) and MCP (mcp.*) wire audit JSON exercising all four OCSF 1.10.0 ai_operation profile objects (ai_model, ai_agent, ai_capability, ai_status) alongside W3C trace context, token usage, actor identity, and source endpoint.",
        "expected_format": "json",
        "expected_class_uids": [6003],
        "required_ocsf_fields": ["time", "src_endpoint.ip", "ai_model.name", "ai_agent.name", "ai_capability.name"],
        "wire_authenticity": "native_raw",
        "source_repo": "nano-ocsf-synthetic",
        "source_license": "Apache-2.0",
        "samples": [
            '{"timestamp":"2026-11-28T15:30:05.120Z","end_time":"2026-11-28T15:30:05.940Z","event_name":"mcp.tools.call","trace_id":"a1b2c3d4e5f60718293a4b5c6d7e8f01","span_id":"1a2b3c4d5e6f7081","src_ip":"192.0.2.14","user":{"email":"carol@corp.example.com","name":"carol"},"gen_ai":{"system":"anthropic","request":{"model":"claude-sonnet-5-5"},"response":{"model_id":"anthropic.claude-sonnet-5-5-v1:0","finish_reasons":"tool_use"},"usage":{"input_tokens":1420,"output_tokens":310,"total_tokens":1730},"agent":{"name":"pivt-soc-investigator","id":"agent-pivt-001","version":"2.4.0","type":"autonomous_soc"},"tool":{"name":"query_siem_events","call":{"id":"cap-query-siem-01"}},"task":{"id":"task-hunt-9001"}},"mcp":{"server":{"name":"nanosiem-mcp","uri":"https://mcp.corp.example.net/v1"},"transport":"streamable_http","source":"mcp","annotations":{"destructive_hint":false,"read_only_hint":true,"open_world_hint":false}},"guardrail":{"decision":"allowed"},"status":"success"}',
            '{"timestamp":"2026-11-28T15:31:14.442Z","end_time":"2026-11-28T15:31:14.510Z","event_name":"mcp.tools.call","trace_id":"b2c3d4e5f60718293a4b5c6d7e8f0102","span_id":"2b3c4d5e6f708192","src_ip":"192.0.2.27","user":{"email":"alice@corp.example.com","name":"alice"},"gen_ai":{"system":"openai","request":{"model":"gpt-5.4"},"response":{"model_id":"openai.gpt-5.4","finish_reasons":"guardrail_intervened"},"usage":{"input_tokens":980,"output_tokens":45,"total_tokens":1025},"agent":{"name":"cloud-remediation-bot","id":"agent-cloud-002","version":"1.8.2","type":"remediation_agent"},"tool":{"name":"delete_s3_object","call":{"id":"cap-s3-delete-02"}},"task":{"id":"task-remed-9002"}},"mcp":{"server":{"name":"cloud-ops-mcp","uri":"https://mcp.corp.example.net/v1/cloud"},"transport":"streamable_http","source":"mcp","annotations":{"destructive_hint":true,"read_only_hint":false,"open_world_hint":true}},"guardrail":{"decision":"denied"},"status":"failure"}',
            '{"timestamp":"2026-11-28T15:32:29.780Z","end_time":"2026-11-28T15:32:30.120Z","event_name":"mcp.tools.call","trace_id":"c3d4e5f60718293a4b5c6d7e8f010203","span_id":"3c4d5e6f708192a3","src_ip":"192.0.2.41","user":{"email":"bob@corp.example.com","name":"bob"},"gen_ai":{"system":"anthropic","request":{"model":"claude-opus-5-5"},"response":{"model_id":"anthropic.claude-opus-5-5-v1:0","finish_reasons":"tool_use"},"usage":{"input_tokens":2110,"output_tokens":490,"total_tokens":2600},"agent":{"name":"code-audit-assistant","id":"agent-code-003","version":"3.1.0","type":"coding_assistant"},"tool":{"name":"read_file","call":{"id":"cap-fs-read-03"}},"task":{"id":"task-review-9003"}},"mcp":{"server":{"name":"workspace-fs-mcp","uri":"https://mcp.corp.example.net/v1/stdio-bridge"},"transport":"stdio","source":"mcp","annotations":{"destructive_hint":false,"read_only_hint":true,"open_world_hint":false}},"guardrail":{"decision":"allowed"},"status":"success"}',
            '{"timestamp":"2026-11-28T15:33:41.215Z","end_time":"2026-11-28T15:33:42.015Z","event_name":"gen_ai.agent.invoke","trace_id":"d4e5f60718293a4b5c6d7e8f01020304","span_id":"4d5e6f708192a3b4","src_ip":"192.0.2.58","user":{"email":"svc-soc-agent@corp.example.com","name":"svc-soc-agent"},"gen_ai":{"system":"vertex_ai","request":{"model":"gemini-3.5-flash"},"response":{"model_id":"vertex.gemini-3.5-flash","finish_reasons":"end_turn"},"usage":{"input_tokens":1650,"output_tokens":280,"total_tokens":1930},"agent":{"name":"pivt-soc-investigator","id":"agent-pivt-001","version":"2.4.0","type":"autonomous_soc"},"tool":{"name":"query_siem_events","call":{"id":"cap-query-siem-01"}},"task":{"id":"task-hunt-9004"}},"mcp":{"server":{"name":"nanosiem-mcp","uri":"https://mcp.corp.example.net/v1/sse"},"transport":"sse","source":"mcp","annotations":{"destructive_hint":false,"read_only_hint":true,"open_world_hint":true}},"guardrail":{"decision":"allowed"},"status":"success"}',
            '{"timestamp":"2026-11-28T15:34:55.609Z","end_time":"2026-11-28T15:34:56.819Z","event_name":"gen_ai.agent.invoke","trace_id":"e5f60718293a4b5c6d7e8f0102030405","span_id":"5e6f708192a3b4c5","src_ip":"192.0.2.73","user":{"email":"dave@corp.example.com","name":"dave"},"gen_ai":{"system":"anthropic","request":{"model":"claude-sonnet-5-5"},"response":{"model_id":"anthropic.claude-sonnet-5-5-v1:0","finish_reasons":"end_turn"},"usage":{"input_tokens":1840,"output_tokens":420,"total_tokens":2260},"agent":{"name":"edr-containment-agent","id":"agent-edr-004","version":"1.5.1","type":"incident_response"},"tool":{"name":"isolate_endpoint_host","call":{"id":"cap-edr-isolate-04"}},"task":{"id":"task-ir-9005"}},"mcp":{"server":{"name":"nanosiem-mcp","uri":"https://mcp.corp.example.net/v1"},"transport":"streamable_http","source":"mcp","annotations":{"destructive_hint":true,"read_only_hint":false,"open_world_hint":false}},"guardrail":{"decision":"allowed"},"status":"success"}',
            '{"timestamp":"2026-11-28T15:36:12.884Z","end_time":"2026-11-28T15:36:12.930Z","event_name":"mcp.tools.call","trace_id":"f60718293a4b5c6d7e8f010203040506","span_id":"6f708192a3b4c5d6","src_ip":"192.0.2.96","user":{"email":"carol@corp.example.com","name":"carol"},"gen_ai":{"system":"openai","request":{"model":"gpt-5.4-mini"},"response":{"model_id":"openai.gpt-5.4-mini","finish_reasons":"guardrail_intervened"},"usage":{"input_tokens":750,"output_tokens":30,"total_tokens":780},"agent":{"name":"db-ops-copilot","id":"agent-db-005","version":"1.2.0","type":"ops_copilot"},"tool":{"name":"delete_s3_object","call":{"id":"cap-s3-delete-02"}},"task":{"id":"task-ops-9006"}},"mcp":{"server":{"name":"cloud-ops-mcp","uri":"https://mcp.corp.example.net/v1/sse"},"transport":"sse","source":"mcp","annotations":{"destructive_hint":true,"read_only_hint":false,"open_world_hint":true}},"guardrail":{"decision":"denied"},"status":"failure"}',
        ],
    },
)

NIGHTMARE_SYNTHETIC_FEEDS: tuple[dict[str, Any], ...] = (
    {
        "id": "nightmare_proofpoint_pod_email",
        "category": "cat3_nested_polymorphic_json",
        "vendor": "Proofpoint PoD Email (Synthetic Nightmare)",
        "description": "Deeply nested Proofpoint Protection Server (PoD) SMTP/message/filter/msgParts JSON with wildcard array projections and email authentication verdicts.",
        "expected_format": "json",
        "expected_class_uids": [4009],
        "required_ocsf_fields": ["time", "src_endpoint.ip", "email.from", "email.subject"],
        "wire_authenticity": "native_raw",
        "source_repo": "nano-ocsf-synthetic",
        "source_license": "Apache-2.0",
        "samples": [
            '{"guid":"aOH73jx-Jt3cX8BzsgT0mtadA3boGiIG","ts":"2026-11-28T10:15:32.124586-0500","connection":{"protocol":"smtp:smtp","ip":"198.51.100.72","host":"mail-out01.example.net","sid":"3j6jew035h","resolveStatus":"ok","helo":"mail-out01.example.net","country":"us","tls":{"inbound":{"version":"TLSv1.2","cipher":"ECDHE-RSA-AES256-GCM-SHA384","cipherBits":256}}},"envelope":{"from":"billing@vendor-evil.example.com","rcpts":["cfo@corp.example.com"]},"msg":{"sizeBytes":48210,"header":{"from":["Billing <billing@vendor-evil.example.com>"],"to":["cfo@corp.example.com"],"subject":["URGENT: Overdue Wire Invoice #98234"],"message_id":["<20261128101530.98234@vendor-evil.example.com>"]},"normalizedHeader":{"from":"billing@vendor-evil.example.com","to":"cfo@corp.example.com","subject":"URGENT: Overdue Wire Invoice #98234","message_id":"<20261128101530.98234@vendor-evil.example.com>"}},"msgParts":[{"structureId":"1","labeledMime":"text/plain","detectedExt":"txt","sizeDecodedBytes":412,"md5":"d41d8cd98f00b204e9800998ecf8427e","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},{"structureId":"2","labeledMime":"application/pdf","labeledName":"Invoice_98234.pdf","detectedExt":"pdf","sizeDecodedBytes":34120,"md5":"5d41402abc4b2a76b9719d911017c592","sha256":"cf23df2207d99a74fbe169e3eba035e633b65d9471040e82f0eb3e1b88ba828b","urls":[{"url":"http://evil-track.example.net/login","domain":"evil-track.example.net"}]}],"filter":{"disposition":"quarantine","qid":"27PNO8ta032355","routes":["Inbound_Default"],"modules":{"spam":{"disposition":"spam","score":85},"phish":{"disposition":"phish","triggeredRule":"CredentialHarvesting_Gen","score":95},"spf":{"result":"fail","domain":"vendor-evil.example.com"},"dkimv":{"result":"none","domain":""},"dmarc":{"filterdResult":"reject"}},"quarantine":{"folder":"Phish","module":"phish","rule":"CredentialHarvesting_Gen"}},"pps":{"cid":"corp_hosted","agent":"m0169160.example.net"}}',
            '{"guid":"bPI84ky-Ku4dY9CatgU1nubeB4cpHjJH","ts":"2026-11-28T10:18:11.004210-0500","connection":{"protocol":"smtp:smtp","ip":"198.51.100.45","host":"mail-relay.partner.example.net","sid":"3j6jew099k","resolveStatus":"ok","helo":"mail-relay.partner.example.net","country":"gb","tls":{"inbound":{"version":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384","cipherBits":256}}},"envelope":{"from":"alice@partner.example.com","rcpts":["bob@corp.example.com","carol@corp.example.com"]},"msg":{"sizeBytes":4820,"header":{"from":["alice@partner.example.com"],"to":["bob@corp.example.com","carol@corp.example.com"],"subject":["Q4 Contract Redlines"],"message_id":["<20261128101810.redline@partner.example.com>"]},"normalizedHeader":{"from":"alice@partner.example.com","to":"bob@corp.example.com","subject":"Q4 Contract Redlines","message_id":"<20261128101810.redline@partner.example.com>"}},"msgParts":[{"structureId":"1","labeledMime":"text/html","detectedExt":"html","sizeDecodedBytes":1200,"md5":"098f6bcd4621d373cade4e832627b4f6","sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}],"filter":{"disposition":"continue","qid":"27PNO8ta032401","routes":["Inbound_Default"],"modules":{"spam":{"disposition":"notspam","score":0},"spf":{"result":"pass","domain":"partner.example.com"},"dkimv":{"result":"pass","domain":"partner.example.com"},"dmarc":{"filterdResult":"pass"}},"quarantine":{"folder":"","module":"","rule":""}},"pps":{"cid":"corp_hosted","agent":"m0169160.example.net"}}',
            '{"guid":"cQJ95lz-Lv5eZ0DbuhV2ovcfC5dqIkKI","ts":"2026-11-28T10:21:05.881000-0500","connection":{"protocol":"smtp:smtp","ip":"203.0.113.33","host":"unknown","sid":"3j6jew142m","resolveStatus":"nxdomain","helo":"mailer.spam.example.net","country":"de","tls":{"inbound":{"version":"TLSv1.2","cipher":"ECDHE-RSA-AES128-GCM-SHA256","cipherBits":128}}},"envelope":{"from":"hr-payroll@spoofed.example.com","rcpts":["payroll@corp.example.com"]},"msg":{"sizeBytes":128900,"header":{"from":["HR <hr-payroll@spoofed.example.com>"],"to":["payroll@corp.example.com"],"subject":["Direct Deposit Update Required"],"message_id":["<20261128102104.dd@spoofed.example.com>"]},"normalizedHeader":{"from":"hr-payroll@spoofed.example.com","to":"payroll@corp.example.com","subject":"Direct Deposit Update Required","message_id":"<20261128102104.dd@spoofed.example.com>"}},"msgParts":[{"structureId":"1","labeledMime":"application/zip","labeledName":"bonus_2026.zip","detectedExt":"zip","sizeDecodedBytes":115000,"md5":"5eb63bbbe01eeed093cb22bb8f5acdc3","sha256":"b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"}],"filter":{"disposition":"discard","qid":"27PNO8ta032488","routes":["Inbound_Malware"],"modules":{"av":{"disposition":"infected","virus":"Trojan.Downloader.DocDrop"},"spf":{"result":"softfail","domain":"spoofed.example.com"},"dmarc":{"filterdResult":"reject"}},"quarantine":{"folder":"Malware","module":"av","rule":"virus_discard"}},"pps":{"cid":"corp_hosted","agent":"m0169161.example.net"}}',
            '{"guid":"dRK06ma-Mw6fA1EcviW3pwdgD6erJlLJ","ts":"2026-11-28T10:25:14.220000-0500","connection":{"protocol":"smtp:smtp","ip":"192.0.2.88","host":"relay2.vendor.example.net","sid":"3j6jew199p","resolveStatus":"ok","helo":"relay2.vendor.example.net","country":"us","tls":{"inbound":{"version":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384","cipherBits":256}}},"envelope":{"from":"security@vendor.example.com","rcpts":["soc@corp.example.com"]},"msg":{"sizeBytes":9410,"header":{"from":["Security <security@vendor.example.com>"],"to":["soc@corp.example.com"],"subject":["Monthly Advisory Digest"],"message_id":["<20261128102512.adv@vendor.example.com>"]},"normalizedHeader":{"from":"security@vendor.example.com","to":"soc@corp.example.com","subject":"Monthly Advisory Digest","message_id":"<20261128102512.adv@vendor.example.com>"}},"msgParts":[{"structureId":"1","labeledMime":"text/plain","detectedExt":"txt","sizeDecodedBytes":2048,"md5":"202cb962ac59075b964b07152d234b70","sha256":"a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3"}],"filter":{"disposition":"continue","qid":"27PNO8ta032510","routes":["Inbound_Default"],"modules":{"spam":{"disposition":"notspam","score":2},"spf":{"result":"pass","domain":"vendor.example.com"},"dkimv":{"result":"pass","domain":"vendor.example.com"},"dmarc":{"filterdResult":"pass"}},"quarantine":{"folder":"","module":"","rule":""}},"pps":{"cid":"corp_hosted","agent":"m0169161.example.net"}}',
            '{"guid":"eSL17nb-Nx7gB2FdwjX4qxehE7fsKmMK","ts":"2026-11-28T10:29:49.555000-0500","connection":{"protocol":"smtp:smtp","ip":"198.51.100.190","host":"mx-bulk.promo.example.net","sid":"3j6jew251q","resolveStatus":"ok","helo":"mx-bulk.promo.example.net","country":"ca","tls":{"inbound":{"version":"TLSv1.2","cipher":"ECDHE-RSA-AES256-GCM-SHA384","cipherBits":256}}},"envelope":{"from":"alerts@promo.example.com","rcpts":["sales@corp.example.com"]},"msg":{"sizeBytes":22150,"header":{"from":["Promo <alerts@promo.example.com>"],"to":["sales@corp.example.com"],"subject":["Action Needed: Account Renewal"],"message_id":["<20261128102948.ren@promo.example.com>"]},"normalizedHeader":{"from":"alerts@promo.example.com","to":"sales@corp.example.com","subject":"Action Needed: Account Renewal","message_id":"<20261128102948.ren@promo.example.com>"}},"msgParts":[{"structureId":"1","labeledMime":"text/html","detectedExt":"html","sizeDecodedBytes":8400,"md5":"81dc9bdb52d04dc20036dbd8313ed055","sha256":"03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4","urls":[{"url":"https://renew.promo.example.net/verify","domain":"renew.promo.example.net"}]}],"filter":{"disposition":"quarantine","qid":"27PNO8ta032590","routes":["Inbound_Bulk"],"modules":{"spam":{"disposition":"bulk","score":60},"spf":{"result":"pass","domain":"promo.example.com"},"dkimv":{"result":"fail","domain":"promo.example.com"},"dmarc":{"filterdResult":"quarantine"}},"quarantine":{"folder":"Bulk","module":"spam","rule":"bulk_quarantine"}},"pps":{"cid":"corp_hosted","agent":"m0169160.example.net"}}',
            '{"guid":"fTM28oc-Oy8hC3GexkY5ryfiF8gtLnNL","ts":"2026-11-28T10:33:02.912000-0500","connection":{"protocol":"smtp:smtp","ip":"203.0.113.204","host":"mail.attacker.example.net","sid":"3j6jew304r","resolveStatus":"ok","helo":"mail.attacker.example.net","country":"nl","tls":{"inbound":{"version":"TLSv1.2","cipher":"ECDHE-RSA-AES128-GCM-SHA256","cipherBits":128}}},"envelope":{"from":"it-helpdesk@attacker.example.com","rcpts":["exec@corp.example.com"]},"msg":{"sizeBytes":61440,"header":{"from":["IT Helpdesk <it-helpdesk@attacker.example.com>"],"to":["exec@corp.example.com"],"subject":["MFA Reset Required Immediately"],"message_id":["<20261128103301.mfa@attacker.example.com>"]},"normalizedHeader":{"from":"it-helpdesk@attacker.example.com","to":"exec@corp.example.com","subject":"MFA Reset Required Immediately","message_id":"<20261128103301.mfa@attacker.example.com>"}},"msgParts":[{"structureId":"1","labeledMime":"application/vnd.openxmlformats-officedocument.wordprocessingml.document","labeledName":"MFA_Guide.docx","detectedExt":"docx","sizeDecodedBytes":52000,"md5":"900150983cd24fb0d6963f7d28e17f72","sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","urls":[{"url":"https://mfa-reset.attacker.example.net/sso","domain":"mfa-reset.attacker.example.net"}]}],"filter":{"disposition":"quarantine","qid":"27PNO8ta032644","routes":["Inbound_Phish"],"modules":{"phish":{"disposition":"phish","triggeredRule":"Impostor_Credential_Phish","score":99},"spf":{"result":"fail","domain":"attacker.example.com"},"dkimv":{"result":"none","domain":""},"dmarc":{"filterdResult":"reject"}},"quarantine":{"folder":"Phish","module":"phish","rule":"Impostor_Credential_Phish"}},"pps":{"cid":"corp_hosted","agent":"m0169161.example.net"}}',
        ],
    },
    {
        "id": "nightmare_proofpoint_dlp_itm",
        "category": "cat3_nested_polymorphic_json",
        "vendor": "Proofpoint Enterprise DLP / ITM (Synthetic Nightmare)",
        "description": "Deeply nested Proofpoint Enterprise DLP/ITM finding JSON with header, actor, activity.detector/policy, file.classification/destination, and signals arrays.",
        "expected_format": "json",
        "expected_class_uids": [2004],
        "required_ocsf_fields": ["time", "device.hostname", "policy.name"],
        "wire_authenticity": "native_raw",
        "source_repo": "nano-ocsf-synthetic",
        "source_license": "Apache-2.0",
        "samples": [
            '{"header":{"eventId":"18f9b4c0-7e12-4a3b-91d4-8c8f5e2a1b9c","timestamp":"2026-11-28T14:32:10.123Z","tenantId":"pp-corp-9921","product":"Proofpoint Enterprise DLP","version":"v2"},"actor":{"userId":"jdoe@corp.example.com","username":"jdoe","domain":"CORP","endpointIp":"10.24.10.45","hostname":"CORP-LAPTOP-042"},"activity":{"action":"FILE_COPY","category":"Data Exfiltration","trigger":"it:fs:file:copy","detector":{"detectorId":"det_dlp_usb_01","detectorName":"USB File Exfiltration Detector","detectorType":"Endpoint DLP"},"policy":{"policyId":"pol_98231","policyName":"Block Sensitive Data to Removable Media","enforcementAction":"BLOCK","matchedRule":"PCI-DSS and PII Protection"}},"file":{"fileName":"Q4_Financial_Records_2026.xlsx","filePath":"C:\\\\Users\\\\jdoe\\\\Documents\\\\Finance\\\\Q4_Financial_Records_2026.xlsx","fileSize":2048576,"fileExtension":"xlsx","fileHash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","classification":{"labels":["Confidential","PCI-DSS"],"source":"MIP"},"destination":{"type":"Removable Media","deviceName":"Kingston DataTraveler 3.0","driveLetter":"E:\\\\"}},"signals":[{"kind":"it:signal:dlp","severity":"High","confidence":"Confirmed"}]}',
            '{"header":{"eventId":"29a0c5d1-8f23-4b4c-82e5-9d906f3b2c0d","timestamp":"2026-11-28T14:35:44.456Z","tenantId":"pp-corp-9921","product":"Proofpoint Enterprise DLP","version":"v2"},"actor":{"userId":"mchen@corp.example.com","username":"mchen","domain":"CORP","endpointIp":"10.24.12.88","hostname":"MBP-MCHEN-019"},"activity":{"action":"CLOUD_UPLOAD","category":"Data Exfiltration","trigger":"it:web:file:upload","detector":{"detectorId":"det_dlp_web_04","detectorName":"Personal Cloud Upload Detector","detectorType":"Cloud DLP"},"policy":{"policyId":"pol_98245","policyName":"Prevent Source Code Upload to Unmanaged Cloud","enforcementAction":"ALERT","matchedRule":"Proprietary_Source_Code"}},"file":{"fileName":"core_crypto_keys.tar.gz","filePath":"/Users/mchen/src/core_crypto_keys.tar.gz","fileSize":512000,"fileExtension":"gz","fileHash":"cf23df2207d99a74fbe169e3eba035e633b65d9471040e82f0eb3e1b88ba828b","classification":{"labels":["Restricted","IP"],"source":"Proofpoint Classifier"},"destination":{"type":"Cloud Storage","url":"https://cloud.example.net/upload","domain":"cloud.example.net"}},"signals":[{"kind":"it:signal:dlp","severity":"Critical","confidence":"Confirmed"}]}',
            '{"header":{"eventId":"3ab1d6e2-9034-4c5d-93f6-ae01704c3d1e","timestamp":"2026-11-28T14:39:12.789Z","tenantId":"pp-corp-9921","product":"Proofpoint Enterprise DLP","version":"v2"},"actor":{"userId":"ewilson@corp.example.com","username":"ewilson","domain":"CORP","endpointIp":"10.24.18.101","hostname":"WKST-FIN-055"},"activity":{"action":"EMAIL_SEND","category":"Policy Violation","trigger":"it:email:send","detector":{"detectorId":"det_dlp_mail_02","detectorName":"SSN External Email Detector","detectorType":"Email DLP"},"policy":{"policyId":"pol_98210","policyName":"Block Unencrypted PII External Email","enforcementAction":"QUARANTINE","matchedRule":"US_SSN_Count_GT_5"}},"file":{"fileName":"employee_w2_export.csv","filePath":"C:\\\\Users\\\\ewilson\\\\Downloads\\\\employee_w2_export.csv","fileSize":194560,"fileExtension":"csv","fileHash":"b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9","classification":{"labels":["PII","HR-Confidential"],"source":"MIP"},"destination":{"type":"External Email","recipient":"personal@mail.example.com"}},"signals":[{"kind":"it:signal:dlp","severity":"High","confidence":"Confirmed"}]}',
            '{"header":{"eventId":"4bc2e7f3-a145-4d6e-a407-bf12815d4e2f","timestamp":"2026-11-28T14:42:08.321Z","tenantId":"pp-corp-9921","product":"Proofpoint Enterprise DLP","version":"v2"},"actor":{"userId":"rpatel@corp.example.com","username":"rpatel","domain":"CORP","endpointIp":"10.24.21.14","hostname":"WKST-ENG-112"},"activity":{"action":"PRINT","category":"Data Exfiltration","trigger":"it:print:job","detector":{"detectorId":"det_dlp_print_03","detectorName":"Confidential Document Print Detector","detectorType":"Endpoint DLP"},"policy":{"policyId":"pol_98290","policyName":"Audit Restricted Document Printing","enforcementAction":"ALERT","matchedRule":"Restricted_Watermark"}},"file":{"fileName":"board_deck_q4.pdf","filePath":"C:\\\\Users\\\\rpatel\\\\Desktop\\\\board_deck_q4.pdf","fileSize":4194304,"fileExtension":"pdf","fileHash":"a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3","classification":{"labels":["Board-Confidential"],"source":"MIP"},"destination":{"type":"Printer","deviceName":"HP-LaserJet-Floor4"}},"signals":[{"kind":"it:signal:dlp","severity":"Medium","confidence":"Likely"}]}',
            '{"header":{"eventId":"5cd3f8a4-b256-4e7f-b518-c023926e5f30","timestamp":"2026-11-28T14:46:55.654Z","tenantId":"pp-corp-9921","product":"Proofpoint Enterprise DLP","version":"v2"},"actor":{"userId":"lkim@corp.example.com","username":"lkim","domain":"CORP","endpointIp":"10.24.30.77","hostname":"MBP-LKIM-008"},"activity":{"action":"CLIPBOARD_PASTE","category":"Policy Violation","trigger":"it:clipboard:paste","detector":{"detectorId":"det_dlp_clip_05","detectorName":"API Secret Paste to Browser Detector","detectorType":"Endpoint DLP"},"policy":{"policyId":"pol_98301","policyName":"Block Secrets Pasted to GenAI Sites","enforcementAction":"BLOCK","matchedRule":"Secret_Pattern_HighEntropy"}},"file":{"fileName":"clipboard_snippet.txt","filePath":"/tmp/clipboard_snippet.txt","fileSize":1280,"fileExtension":"txt","fileHash":"03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4","classification":{"labels":["Secret","Internal"],"source":"Proofpoint Classifier"},"destination":{"type":"Web Application","url":"https://ai-chat.example.net/prompt","domain":"ai-chat.example.net"}},"signals":[{"kind":"it:signal:dlp","severity":"High","confidence":"Confirmed"}]}',
            '{"header":{"eventId":"6de409b5-c367-4f80-c629-d134a37f6041","timestamp":"2026-11-28T14:50:31.987Z","tenantId":"pp-corp-9921","product":"Proofpoint Enterprise DLP","version":"v2"},"actor":{"userId":"sbrown@corp.example.com","username":"sbrown","domain":"CORP","endpointIp":"10.24.44.91","hostname":"WKST-HR-003"},"activity":{"action":"FILE_SYNC","category":"Data Exfiltration","trigger":"it:cloud:sync","detector":{"detectorId":"det_dlp_sync_06","detectorName":"Unmanaged Sync Client Detector","detectorType":"Endpoint DLP"},"policy":{"policyId":"pol_98315","policyName":"Block HR Records Sync to Personal Storage","enforcementAction":"BLOCK","matchedRule":"HR_Employee_Roster"}},"file":{"fileName":"payroll_roster_2026.csv","filePath":"C:\\\\Users\\\\sbrown\\\\PersonalSync\\\\payroll_roster_2026.csv","fileSize":820400,"fileExtension":"csv","fileHash":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","classification":{"labels":["HR-Confidential","PII"],"source":"MIP"},"destination":{"type":"Cloud Sync","url":"https://sync.example.net/folder","domain":"sync.example.net"}},"signals":[{"kind":"it:signal:dlp","severity":"Critical","confidence":"Confirmed"}]}',
        ],
    },
    {
        "id": "nightmare_o365_ual_nested",
        "category": "cat3_nested_polymorphic_json",
        "vendor": "Microsoft 365 Unified Audit Log (Synthetic Nightmare)",
        "description": "Multiplexed O365 UAL JSON across Exchange, AzureActiveDirectory, and SharePoint with KV-pair arrays (Parameters, ExtendedProperties, DeviceProperties, ModifiedProperties).",
        "expected_format": "json",
        "expected_class_uids": [3002, 4009, 6003],
        "required_ocsf_fields": ["time", "src_endpoint.ip"],
        "wire_authenticity": "native_raw",
        "source_repo": "nano-ocsf-synthetic",
        "source_license": "Apache-2.0",
        "samples": [
            '{"CreationTime":"2026-11-28T14:32:10Z","Id":"11aa22bb-cc33-dd44-ee55-ff6677889900","Operation":"Set-Mailbox","OrganizationId":"99bb88aa-77cc-66dd-55ee-4433221100ff","RecordType":1,"ResultStatus":"Success","UserKey":"admin@corp.example.com","UserType":0,"Version":1,"Workload":"Exchange","ObjectId":"corp.example.com/Users/cfo","UserId":"admin@corp.example.com","ClientIP":"203.0.113.50:54321","Parameters":[{"Name":"ForwardingSmtpAddress","Value":"smtp:exfil@attacker.example.com"},{"Name":"DeliverToMailboxAndForward","Value":"True"}],"DeviceProperties":[{"Name":"OS","Value":"Windows11"},{"Name":"BrowserType","Value":"Chrome"}],"ExtendedProperties":[{"Name":"AppId","Value":"edef2345-6789-abcd-ef01-23456789abcd"},{"Name":"IsAdminSession","Value":"True"}]}',
            '{"CreationTime":"2026-11-28T14:35:01Z","Id":"c9281a4b-8e3f-4211-9a72-68b329f109bc","Operation":"Update user.","OrganizationId":"99bb88aa-77cc-66dd-55ee-4433221100ff","RecordType":8,"ResultStatus":"Success","UserKey":"100300008A1A2B3C","UserType":0,"Version":1,"Workload":"AzureActiveDirectory","ClientIP":"198.51.100.14","ObjectId":"target-user@corp.example.com","UserId":"secadmin@corp.example.com","Actor":[{"ID":"secadmin@corp.example.com","Type":5},{"ID":"100300008A1A2B3C","Type":3}],"ActorIpAddress":"198.51.100.14","Target":[{"ID":"target-user@corp.example.com","Type":5}],"ModifiedProperties":[{"Name":"StrongAuthenticationMethod","NewValue":"[{\\"MethodType\\":6,\\"Default\\":true}]","OldValue":"[]"},{"Name":"UserPrincipalName","NewValue":"target-user@corp.example.com","OldValue":"target-user@corp.example.com"}],"ExtendedProperties":[{"Name":"ClientAppId","Value":"11111111-2222-3333-4444-555555555555"}]}',
            '{"CreationTime":"2026-11-28T14:37:44Z","Id":"d1029384-7a6b-4c5d-8e9f-0123456789ab","Operation":"UserLoggedIn","OrganizationId":"99bb88aa-77cc-66dd-55ee-4433221100ff","RecordType":15,"ResultStatus":"Success","UserKey":"10032000AA11BB22","UserType":0,"Version":1,"Workload":"AzureActiveDirectory","ClientIP":"203.0.113.33","ObjectId":"00000003-0000-0ff1-ce00-000000000000","UserId":"alice@corp.example.com","Actor":[{"ID":"alice@corp.example.com","Type":5}],"ActorIpAddress":"203.0.113.33","DeviceProperties":[{"Name":"OS","Value":"Linux"},{"Name":"BrowserType","Value":"PythonRequests"}],"ExtendedProperties":[{"Name":"UserAgent","Value":"python-requests/2.32.3"},{"Name":"RequestType","Value":"OAuth2:Token"},{"Name":"ResultStatusDetail","Value":"Success"}]}',
            '{"CreationTime":"2026-11-28T14:40:22Z","Id":"e4455667-8899-40aa-bbcc-ddeeff001122","Operation":"FileDownloaded","OrganizationId":"99bb88aa-77cc-66dd-55ee-4433221100ff","RecordType":6,"ResultStatus":"Succeeded","UserKey":"i:0#.f|membership|bob@corp.example.com","UserType":0,"Version":1,"Workload":"SharePoint","ClientIP":"192.0.2.77","ObjectId":"https://corp.sharepoint.example.com/sites/Finance/Shared Documents/M&A_Targets.xlsx","UserId":"bob@corp.example.com","SiteUrl":"https://corp.sharepoint.example.com/sites/Finance/","SourceFileName":"M&A_Targets.xlsx","SourceFileExtension":"xlsx","UserAgent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"}',
            '{"CreationTime":"2026-11-28T14:43:15Z","Id":"f5566778-99aa-41bb-ccdd-eeff00112233","Operation":"New-InboxRule","OrganizationId":"99bb88aa-77cc-66dd-55ee-4433221100ff","RecordType":1,"ResultStatus":"Success","UserKey":"cfo@corp.example.com","UserType":0,"Version":1,"Workload":"Exchange","ObjectId":"corp.example.com/Users/cfo/HideInvoices","UserId":"cfo@corp.example.com","ClientIP":"198.51.100.89:49102","Parameters":[{"Name":"MoveToFolder","Value":"RSS Feeds"},{"Name":"SubjectContainsWords","Value":"invoice"}],"DeviceProperties":[{"Name":"OS","Value":"macOS"},{"Name":"BrowserType","Value":"Safari"}],"ExtendedProperties":[{"Name":"AppId","Value":"edef2345-6789-abcd-ef01-23456789abcd"}]}',
            '{"CreationTime":"2026-11-28T14:46:02Z","Id":"06677889-aabb-42cc-ddee-ff0011223344","Operation":"UserLoginFailed","OrganizationId":"99bb88aa-77cc-66dd-55ee-4433221100ff","RecordType":15,"ResultStatus":"Failed","UserKey":"10032000AA11BB99","UserType":0,"Version":1,"Workload":"AzureActiveDirectory","ClientIP":"192.0.2.144","ObjectId":"00000003-0000-0ff1-ce00-000000000000","UserId":"carol@corp.example.com","Actor":[{"ID":"carol@corp.example.com","Type":5}],"ActorIpAddress":"192.0.2.144","DeviceProperties":[{"Name":"OS","Value":"Windows10"},{"Name":"BrowserType","Value":"Edge"}],"ExtendedProperties":[{"Name":"UserAgent","Value":"Mozilla/5.0 Edge/131.0"},{"Name":"ResultStatusDetail","Value":"InvalidPassword"}]}',
        ],
    },
    {
        "id": "nightmare_wineventlog_classic_text",
        "category": "cat5_hostile_dirty_drift",
        "vendor": "Windows Classic Multi-Line Event Log (Synthetic Nightmare)",
        "description": "Classic multi-line Windows Event Log text (not XML/JSON) with Header Key=Value plus tab-indented Section: Key:\\t\\tValue blocks across EventCode 4624, 4625, and 4688.",
        "expected_format": "section_kv",
        "expected_class_uids": [1007, 3002],
        "required_ocsf_fields": ["time", "device.hostname"],
        "wire_authenticity": "native_raw",
        "source_repo": "nano-ocsf-synthetic",
        "source_license": "Apache-2.0",
        "samples": [
            "11/28/2026 02:54:32 PM\nLogName=Security\nEventCode=4624\nEventType=0\nComputerName=dc01.corp.example.net\nSourceName=Microsoft Windows security auditing.\nType=Information\nRecordNumber=881265691\nKeywords=Audit Success\nTaskCategory=Logon\nOpCode=Info\nMessage=An account was successfully logged on.\n\nSubject:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\t-\n\tAccount Domain:\t\t-\n\tLogon ID:\t\t0x0\n\nLogon Type:\t\t3\n\nNew Logon:\n\tSecurity ID:\t\tCORP\\john.doe\n\tAccount Name:\t\tjohn.doe\n\tAccount Domain:\t\tCORP\n\tLogon ID:\t\t0x135F601B51\n\tLogon GUID:\t\t{12C0DD76-F92B-07E1-88A5-914C43F7D3D5}\n\nProcess Information:\n\tProcess ID:\t\t0x0\n\tProcess Name:\t\t-\n\nNetwork Information:\n\tWorkstation Name:\tWKST-FIN-01\n\tSource Network Address:\t10.24.1.50\n\tSource Port:\t\t51234\n\nDetailed Authentication Information:\n\tLogon Process:\t\tNtLmSsp\n\tAuthentication Package:\tNTLM",
            "11/28/2026 02:55:10 PM\nLogName=Security\nEventCode=4625\nEventType=0\nComputerName=dc01.corp.example.net\nSourceName=Microsoft Windows security auditing.\nType=Information\nRecordNumber=881265702\nKeywords=Audit Failure\nTaskCategory=Logon\nOpCode=Info\nMessage=An account failed to log on.\n\nSubject:\n\tSecurity ID:\t\tCORP\\DC01$\n\tAccount Name:\t\tDC01$\n\tAccount Domain:\t\tCORP\n\tLogon ID:\t\t0x3e7\n\nLogon Type:\t\t3\n\nAccount For Which Logon Failed:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\tadministrator\n\tAccount Domain:\t\tCORP\n\nFailure Information:\n\tFailure Reason:\t\tUnknown user name or bad password.\n\tStatus:\t\t\t0xC000006D\n\tSub Status:\t\t0xC000006A\n\nNetwork Information:\n\tWorkstation Name:\tKALI-ATK\n\tSource Network Address:\t203.0.113.33\n\tSource Port:\t\t49812\n\nDetailed Authentication Information:\n\tLogon Process:\t\tNtLmSsp\n\tAuthentication Package:\tNTLM",
            "11/28/2026 02:56:04 PM\nLogName=Security\nEventCode=4688\nEventType=0\nComputerName=wkst-fin-01.corp.example.net\nSourceName=Microsoft Windows security auditing.\nType=Information\nRecordNumber=60854906\nKeywords=Audit Success\nTaskCategory=Process Creation\nOpCode=Info\nMessage=A new process has been created.\n\nSubject:\n\tSecurity ID:\t\tCORP\\john.doe\n\tAccount Name:\t\tjohn.doe\n\tAccount Domain:\t\tCORP\n\tLogon ID:\t\t0x3e7\n\nProcess Information:\n\tNew Process ID:\t\t0x808\n\tNew Process Name:\tC:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n\tToken Elevation Type:\tTokenElevationTypeLimited (3)\n\tCreator Process ID:\t0x45c\n\tCreator Process Name:\tC:\\Windows\\System32\\cmd.exe\n\tProcess Command Line:\tpowershell.exe -nop -w hidden -enc SQBFAFgA",
            "11/28/2026 02:57:18 PM\nLogName=Security\nEventCode=4688\nEventType=0\nComputerName=srv-app-02.corp.example.net\nSourceName=Microsoft Windows security auditing.\nType=Information\nRecordNumber=60854912\nKeywords=Audit Success\nTaskCategory=Process Creation\nOpCode=Info\nMessage=A new process has been created.\n\nSubject:\n\tSecurity ID:\t\tNT AUTHORITY\\SYSTEM\n\tAccount Name:\t\tSRV-APP-02$\n\tAccount Domain:\t\tCORP\n\tLogon ID:\t\t0x3e7\n\nProcess Information:\n\tNew Process ID:\t\t0x1a20\n\tNew Process Name:\tC:\\Windows\\System32\\net1.exe\n\tToken Elevation Type:\tTokenElevationTypeDefault (1)\n\tCreator Process ID:\t0x910\n\tCreator Process Name:\tC:\\Windows\\System32\\services.exe\n\tProcess Command Line:\tnet1.exe user tempacct /add",
            "11/28/2026 02:58:09 PM\nLogName=Security\nEventCode=4624\nEventType=0\nComputerName=dc02.corp.example.net\nSourceName=Microsoft Windows security auditing.\nType=Information\nRecordNumber=881265744\nKeywords=Audit Success\nTaskCategory=Logon\nOpCode=Info\nMessage=An account was successfully logged on.\n\nSubject:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\t-\n\tAccount Domain:\t\t-\n\tLogon ID:\t\t0x0\n\nLogon Type:\t\t10\n\nNew Logon:\n\tSecurity ID:\t\tCORP\\svc-backup\n\tAccount Name:\t\tsvc-backup\n\tAccount Domain:\t\tCORP\n\tLogon ID:\t\t0x135F609911\n\tLogon GUID:\t\t{22D1EE87-0A3C-18F2-99B6-025D5408E4E6}\n\nProcess Information:\n\tProcess ID:\t\t0x410\n\tProcess Name:\t\tC:\\Windows\\System32\\svchost.exe\n\nNetwork Information:\n\tWorkstation Name:\tJMP-ADMIN-02\n\tSource Network Address:\t10.24.5.12\n\tSource Port:\t\t54801\n\nDetailed Authentication Information:\n\tLogon Process:\t\tUser32\n\tAuthentication Package:\tNegotiate",
            "11/28/2026 02:59:41 PM\nLogName=Security\nEventCode=4688\nEventType=0\nComputerName=srv-web-04.corp.example.net\nSourceName=Microsoft Windows security auditing.\nType=Information\nRecordNumber=60854988\nKeywords=Audit Success\nTaskCategory=Process Creation\nOpCode=Info\nMessage=A new process has been created.\n\nSubject:\n\tSecurity ID:\t\tCORP\\iis-worker\n\tAccount Name:\t\tiis-worker\n\tAccount Domain:\t\tCORP\n\tLogon ID:\t\t0x5a12\n\nProcess Information:\n\tNew Process ID:\t\t0x2b10\n\tNew Process Name:\tC:\\Windows\\System32\\whoami.exe\n\tToken Elevation Type:\tTokenElevationTypeDefault (1)\n\tCreator Process ID:\t0x11c0\n\tCreator Process Name:\tC:\\Windows\\System32\\inetsrv\\w3wp.exe\n\tProcess Command Line:\twhoami.exe /priv",
        ],
    },
) + AI_GATEWAY_SYNTHETIC_FEEDS


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _normalize_bucket(bucket: str) -> str:
    b = bucket.strip().rstrip("/")
    if not b.startswith("gs://"):
        b = f"gs://{b}"
    return b


def _bucket_name(bucket: str) -> str:
    return _normalize_bucket(bucket)[len("gs://") :]


SENTINEL_KQL_COL_SUFFIXES = ("_s", "_d", "_t", "_b", "_g", "_CF")
SENTINEL_WRAPPER_KEYS = frozenset(
    {
        "TimeGenerated",
        "TimeGenerated [UTC]",
        "TenantId",
        "MG",
        "ManagementGroupName",
        "SourceSystem",
        "_ResourceId",
        "TableName",
        "DeviceEventClassID",
    }
)
CROWDSEC_SCENARIO_RE = re.compile(r"(?:^crowdsec_cve_|_cve_|_bf$|bruteforce|probing|crawl|scan|http_sensitive|http_malformed|http_path_traversal)")


def classify_wire_authenticity(feed: dict[str, Any]) -> str:
    """Classify each corpus feed as `native_raw`, `siem_export`, or `scenario_overlap`."""
    fid = str(feed.get("id", ""))
    src = str(feed.get("source_repo", "core_synthetic"))
    samples = feed.get("samples") or []
    s0 = str(samples[0]).strip() if samples else ""

    if src == "crowdsecurity/hub" and CROWDSEC_SCENARIO_RE.search(fid):
        return "scenario_overlap"

    if src == "Azure/Azure-Sentinel":
        if s0.startswith("{") and s0.endswith("}"):
            try:
                obj = json.loads(s0)
            except ValueError:
                obj = None
            if isinstance(obj, dict):
                if any(k in SENTINEL_WRAPPER_KEYS or k.endswith(SENTINEL_KQL_COL_SUFFIXES) for k in obj):
                    return "siem_export"
                if str(feed.get("source_path", "")).lower().endswith(".csv"):
                    return "siem_export"
        return "native_raw"

    return "native_raw"


def write_nightmare_feeds(out_dir: Path, *, start_index: int | None = None) -> list[Path]:
    """Emit sanitized nightmare and AI/LLM gateway synthetic regression feeds into `out_dir` without colliding with existing files."""
    out_dir.mkdir(parents=True, exist_ok=True)
    if start_index is None:
        max_num = 40
        for fp in out_dir.glob("*.json"):
            m = re.match(r"^([0-9]+)_", fp.name)
            if m:
                max_num = max(max_num, int(m.group(1)))
        idx = max_num + 1
    else:
        idx = start_index

    written: list[Path] = []
    for feed in NIGHTMARE_SYNTHETIC_FEEDS:
        serialized = json.dumps(feed, indent=2, ensure_ascii=False) + "\n"
        imp.assert_no_secrets(serialized, context=feed["id"])
        out_path = out_dir / f"{idx:04d}_{feed['id']}.json"
        out_path.write_text(serialized, encoding="utf-8")
        written.append(out_path)
        idx += 1
    return written


def build_manifest(
    corpus_dir: Path,
    *,
    bucket: str = DEFAULT_BUCKET,
    version: str = DEFAULT_VERSION,
    max_samples: int = DEFAULT_MAX_SAMPLES_PER_FEED,
    min_samples: int = 3,
) -> dict[str, Any]:
    """Validate every feed in `corpus_dir` and build a SHA-256-pinned manifest."""
    files = sorted(corpus_dir.glob("*.json"))
    if not files:
        raise ValueError(f"no feed JSON files found in {corpus_dir}")

    seen_ids: set[str] = set()
    entries: list[dict[str, Any]] = []
    by_source: dict[str, int] = {}
    by_category: dict[str, int] = {}
    by_format: dict[str, int] = {}
    by_authenticity: dict[str, int] = {}
    total_samples = 0
    total_bytes = 0

    for fp in files:
        raw_bytes = fp.read_bytes()
        raw_text = raw_bytes.decode("utf-8")
        imp.assert_no_secrets(raw_text, context=fp.name)
        data = json.loads(raw_text)

        for req_key in (
            "id",
            "category",
            "vendor",
            "description",
            "expected_format",
            "expected_class_uids",
            "required_ocsf_fields",
            "samples",
        ):
            if req_key not in data:
                raise ValueError(f"{fp.name}: missing required key {req_key!r}")

        fid = str(data["id"])
        if fid in seen_ids:
            raise ValueError(f"{fp.name}: duplicate feed id {fid!r}")
        seen_ids.add(fid)

        fmt = str(data["expected_format"])
        if fmt not in imp.SUPPORTED_FORMATS:
            raise ValueError(f"{fp.name}: unsupported expected_format {fmt!r}")

        samples = data["samples"]
        if not isinstance(samples, list) or len(samples) < min_samples:
            raise ValueError(
                f"{fp.name}: expected >= {min_samples} samples, got {len(samples) if isinstance(samples, list) else 0}"
            )
        if len(samples) > max_samples and str(data.get("source_repo", "core_synthetic")) != "core_synthetic":
            raise ValueError(
                f"{fp.name}: sample count {len(samples)} exceeds cap {max_samples}"
            )

        src_license = data.get("source_license")
        if src_license is not None and src_license not in imp.ALLOWED_LICENSES:
            raise imp.LicenseComplianceError(
                f"{fp.name}: disallowed source_license {src_license!r}"
            )

        src_repo = str(data.get("source_repo", "core_synthetic"))
        cat = str(data["category"])
        auth_tier = classify_wire_authenticity(data)
        by_source[src_repo] = by_source.get(src_repo, 0) + 1
        by_category[cat] = by_category.get(cat, 0) + 1
        by_format[fmt] = by_format.get(fmt, 0) + 1
        by_authenticity[auth_tier] = by_authenticity.get(auth_tier, 0) + 1
        total_samples += len(samples)
        total_bytes += len(raw_bytes)

        entries.append(
            {
                "id": fid,
                "filename": fp.name,
                "sha256": _sha256_bytes(raw_bytes),
                "bytes": len(raw_bytes),
                "sample_count": len(samples),
                "category": cat,
                "vendor": str(data["vendor"]),
                "expected_format": fmt,
                "expected_class_uids": list(data["expected_class_uids"]),
                "wire_authenticity": auth_tier,
                "source_repo": src_repo,
                "source_license": src_license or "Apache-2.0 OR MIT",
                "source_commit": data.get("source_commit"),
            }
        )

    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "version": version,
        "bucket": _normalize_bucket(bucket),
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_feeds": len(entries),
        "total_samples": total_samples,
        "total_bytes": total_bytes,
        "max_samples_per_feed": max_samples,
        "by_source": dict(sorted(by_source.items())),
        "by_category": dict(sorted(by_category.items())),
        "by_format": dict(sorted(by_format.items())),
        "by_authenticity": dict(sorted(by_authenticity.items())),
        "feeds": entries,
    }


def render_bucket_readme(manifest: dict[str, Any]) -> str:
    """Generate a concise human-readable README.md for the GCS corpus bucket root."""
    bname = _bucket_name(manifest["bucket"])
    ver = manifest["version"]
    lines = [
        "# Nano OCSF Validation Corpus (`nano-ocsf-corpus`)",
        "",
        f"Sanitized, license-verified (`MIT` / `Apache-2.0` ONLY), SHA-256-pinned security log validation corpus for `ocsf-forge`.",
        "",
        "## Corpus Summary",
        "",
        f"- **Version:** `{ver}`",
        f"- **Total Feeds:** `{manifest['total_feeds']}` distinct vendor/log sources",
        f"- **Total Samples:** `{manifest['total_samples']}` sanitized raw log events (`<= {manifest['max_samples_per_feed']}` per feed)",
        f"- **Total Size:** `{manifest['total_bytes'] / (1024 * 1024):.2f} MiB`",
        f"- **Generated (UTC):** `{manifest['generated_at_utc']}`",
        "",
        "### Feeds by Verified Source Repository",
        "",
        "| Source | Feeds |",
        "|---|---:|",
    ]
    for src, cnt in manifest["by_source"].items():
        lines.append(f"| `{src}` | {cnt} |")
    lines.extend(
        [
            "",
            "### Feeds by Detected Wire Format",
            "",
            "| Format | Feeds |",
            "|---|---:|",
        ]
    )
    for fmt, cnt in manifest["by_format"].items():
        lines.append(f"| `{fmt}` | {cnt} |")
    if manifest.get("by_authenticity"):
        lines.extend(
            [
                "",
                "### Feeds by Wire Authenticity Tier",
                "",
                "| Tier | Feeds | Description |",
                "|---|---:|---|",
            ]
        )
        tier_desc = {
            "native_raw": "Authentic native vendor JSON, syslog, CEF, LEEF, XML, KV, CSV, Apache/NGINX, or section_kv",
            "siem_export": "SIEM table exports (e.g., Sentinel Log Analytics `_CL` / `*_s`/`*_d` flat schemas)",
            "scenario_overlap": "Real wire logs from attack/CVE scenario suites overlapping existing product parsers",
        }
        for tier, cnt in manifest["by_authenticity"].items():
            lines.append(f"| `{tier}` | {cnt} | {tier_desc.get(tier, '')} |")
    lines.extend(
        [
            "",
            "## Bucket Layout",
            "",
            f"- `gs://{bname}/{ver}/manifest.json` — SHA-256-pinned feed index & license ledger",
            f"- `gs://{bname}/{ver}/feeds/*.json` — individual `ocsf-forge` benchmark feed fixtures",
            f"- `gs://{bname}/{ver}/scorecards/latest_offline.json` — latest `$0` offline deterministic benchmark scorecard",
            "",
            "## Downloading & Running",
            "",
            "```bash",
            f"# Download & SHA-256-verify into /tmp/nano-ocsf-corpus",
            f"python3 ocsf-forge/benchmarks/gcs_corpus.py fetch --bucket gs://{bname} --version {ver} --out-dir /tmp/nano-ocsf-corpus",
            "",
            "# Or run the offline benchmark directly from GCS",
            f"./ocsf-forge/benchmarks/run_benchmark.sh --offline --gcs gs://{bname}",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def verify_directory_against_manifest(out_dir: Path, manifest: dict[str, Any], filenames: Sequence[str]) -> None:
    """Verify every downloaded feed's SHA-256 hash and secret hygiene against `manifest`."""
    expected = {e["filename"]: e["sha256"] for e in manifest["feeds"]}
    for fname in filenames:
        fp = out_dir / fname
        if not fp.is_file():
            raise FileNotFoundError(f"missing downloaded feed: {fp}")
        raw = fp.read_bytes()
        actual = _sha256_bytes(raw)
        if actual != expected[fname]:
            raise ValueError(
                f"SHA-256 mismatch for {fname}: expected {expected[fname]}, got {actual}"
            )
        imp.assert_no_secrets(raw.decode("utf-8"), context=fname)


def _http_get_bytes(url: str, *, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "nano-ocsf-corpus/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _gcloud_available() -> bool:
    return shutil.which("gcloud") is not None


def cmd_materialize(args: argparse.Namespace) -> int:
    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    source_keys = [s.strip() for s in args.sources.split(",") if s.strip()]
    core_dir = args.include_core_dir or (BENCHMARKS_DIR / "corpus")

    summary = imp.run_import(
        tier="full",
        out_dir=out_dir,
        source_keys=source_keys,
        local_cache=args.local_cache,
        include_core_dir=core_dir,
        clean_imported=args.clean,
        max_samples=args.max_samples,
    )
    nightmare_written: list[Path] = []
    if not args.no_nightmare:
        nightmare_written = write_nightmare_feeds(out_dir)

    manifest = build_manifest(
        out_dir,
        bucket=args.bucket,
        version=args.version,
        max_samples=max(args.max_samples, 20),
        min_samples=3,
    )
    print(
        f"Materialized {manifest['total_feeds']} feeds ({manifest['total_samples']} samples, "
        f"{manifest['total_bytes'] / (1024 * 1024):.2f} MiB, +{len(nightmare_written)} nightmare) "
        f"into {out_dir}"
    )
    for repo, cnt in sorted(summary["per_source_discovered"].items()):
        lic = summary["verified_licenses"].get(repo, "?")
        print(f"  - {repo} ({lic}): {cnt} feeds")
    return 0


def cmd_publish(args: argparse.Namespace) -> int:
    if not _gcloud_available():
        raise RuntimeError("`gcloud` CLI is required for `publish`")

    corpus_dir: Path = args.corpus_dir
    bucket = _normalize_bucket(args.bucket)
    version = args.version.strip("/")
    manifest = build_manifest(
        corpus_dir,
        bucket=bucket,
        version=version,
        max_samples=args.max_samples,
        min_samples=args.min_samples,
    )

    staging_dir = Path(args.staging_dir) if args.staging_dir else corpus_dir.parent / f".{corpus_dir.name}-gcs-meta"
    staging_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = staging_dir / "manifest.json"
    readme_path = staging_dir / "README.md"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    readme_path.write_text(render_bucket_readme(manifest), encoding="utf-8")

    if args.dry_run:
        print(
            f"[dry-run] Verified {manifest['total_feeds']} feeds ({manifest['total_samples']} samples, "
            f"{manifest['total_bytes'] / (1024 * 1024):.2f} MiB) for {bucket}/{version}/"
        )
        return 0

    # 1. Parallel rsync of feed fixtures (removes stale files in version dir if --delete-unmatched).
    rsync_cmd = [
        "gcloud",
        "storage",
        "rsync",
        str(corpus_dir),
        f"{bucket}/{version}/feeds",
        "--exclude=^\\.",
    ]
    if args.delete_unmatched:
        rsync_cmd.append("--delete-unmatched-destination-objects")
    subprocess.run(rsync_cmd, check=True)

    # 2. Upload manifest.json and bucket root README.md.
    subprocess.run(
        [
            "gcloud",
            "storage",
            "cp",
            "--content-type=application/json",
            str(manifest_path),
            f"{bucket}/{version}/manifest.json",
        ],
        check=True,
    )
    subprocess.run(
        [
            "gcloud",
            "storage",
            "cp",
            "--content-type=text/markdown; charset=utf-8",
            str(readme_path),
            f"{bucket}/README.md",
        ],
        check=True,
    )

    # 3. Upload optional benchmark scorecard JSON.
    if args.scorecard is not None:
        sc_path = Path(args.scorecard)
        if not sc_path.is_file():
            raise FileNotFoundError(f"scorecard not found: {sc_path}")
        subprocess.run(
            [
                "gcloud",
                "storage",
                "cp",
                "--content-type=application/json",
                str(sc_path),
                f"{bucket}/{version}/scorecards/latest_offline.json",
            ],
            check=True,
        )

    print(
        f"Published {manifest['total_feeds']} feeds ({manifest['total_samples']} samples, "
        f"{manifest['total_bytes'] / (1024 * 1024):.2f} MiB) to {bucket}/{version}/"
    )
    return 0


def cmd_fetch(args: argparse.Namespace) -> int:
    bucket = _normalize_bucket(args.bucket)
    bname = _bucket_name(bucket)
    version = args.version.strip("/")
    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    manifest_url = f"https://storage.googleapis.com/{bname}/{version}/manifest.json"
    manifest_bytes: bytes | None = None
    used_public_https = False

    if not args.gcloud_only:
        try:
            manifest_bytes = _http_get_bytes(manifest_url, timeout=20)
            used_public_https = True
        except urllib.error.HTTPError as err:
            if err.code not in (401, 403):
                raise
        except urllib.error.URLError:
            pass

    if manifest_bytes is None:
        if not _gcloud_available():
            raise RuntimeError(
                f"Bucket {bucket} is not publicly readable over HTTPS and `gcloud` CLI is not installed"
            )
        manifest_bytes = subprocess.check_output(
            ["gcloud", "storage", "cat", f"{bucket}/{version}/manifest.json"]
        )

    manifest = json.loads(manifest_bytes.decode("utf-8"))
    regex = re.compile(args.filter) if args.filter else None
    auth_filter = set(args.authenticity.split(",")) if getattr(args, "authenticity", None) else None
    selected = [
        e
        for e in manifest["feeds"]
        if (regex is None or regex.search(e["id"]) or regex.search(e["category"]) or regex.search(e["vendor"]))
        and (auth_filter is None or e.get("wire_authenticity") in auth_filter)
    ]
    if args.limit is not None:
        selected = selected[: args.limit]
    if not selected:
        raise ValueError("filter matched zero feeds in GCS manifest")

    filenames = [e["filename"] for e in selected]
    if used_public_https:
        for entry in selected:
            fname = entry["filename"]
            dest = out_dir / fname
            if dest.is_file() and _sha256_bytes(dest.read_bytes()) == entry["sha256"]:
                continue
            url = f"https://storage.googleapis.com/{bname}/{version}/feeds/{urllib.parse.quote(fname)}"
            dest.write_bytes(_http_get_bytes(url, timeout=30))
    else:
        if regex is None and args.limit is None:
            subprocess.run(
                ["gcloud", "storage", "rsync", f"{bucket}/{version}/feeds", str(out_dir)],
                check=True,
            )
        else:
            missing = [
                f"{bucket}/{version}/feeds/{e['filename']}"
                for e in selected
                if not (
                    (out_dir / e["filename"]).is_file()
                    and _sha256_bytes((out_dir / e["filename"]).read_bytes()) == e["sha256"]
                )
            ]
            if missing:
                # Batch copy via gcloud storage cp -I to avoid argv limits.
                proc = subprocess.run(
                    ["gcloud", "storage", "cp", "-I", str(out_dir)],
                    input=("\n".join(missing) + "\n").encode("utf-8"),
                    check=True,
                )
                _ = proc

    verify_directory_against_manifest(out_dir, manifest, filenames)
    mode_label = "public HTTPS" if used_public_https else "gcloud storage"
    print(
        f"Fetched and SHA-256-verified {len(filenames)} feeds from {bucket}/{version} "
        f"({mode_label}) into {out_dir}"
    )
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Manage the GCS-hosted `ocsf-forge` validation corpus (SHA-256 verified, MIT/Apache-2.0 only)."
    )
    sub = p.add_subparsers(dest="command", required=True)

    m = sub.add_parser("materialize", help="Materialize full MIT/Apache-2.0 corpus + nightmare feeds locally.")
    m.add_argument("--out-dir", type=Path, default=Path("/tmp/nano-ocsf-corpus"))
    m.add_argument("--sources", default=",".join(imp.PINNED_SOURCES.keys()))
    m.add_argument("--include-core-dir", type=Path, default=None)
    m.add_argument("--local-cache", type=Path, default=None)
    m.add_argument("--max-samples", type=int, default=DEFAULT_MAX_SAMPLES_PER_FEED)
    m.add_argument("--bucket", default=DEFAULT_BUCKET)
    m.add_argument("--version", default=DEFAULT_VERSION)
    m.add_argument("--clean", action="store_true")
    m.add_argument("--no-nightmare", action="store_true")
    m.set_defaults(func=cmd_materialize)

    pub = sub.add_parser("publish", help="Validate, hash-manifest, and upload a local corpus directory to GCS.")
    pub.add_argument("--corpus-dir", type=Path, required=True)
    pub.add_argument("--bucket", default=DEFAULT_BUCKET)
    pub.add_argument("--version", default=DEFAULT_VERSION)
    pub.add_argument("--max-samples", type=int, default=DEFAULT_MAX_SAMPLES_PER_FEED)
    pub.add_argument("--min-samples", type=int, default=3)
    pub.add_argument("--scorecard", type=Path, default=None)
    pub.add_argument("--staging-dir", type=Path, default=None)
    pub.add_argument("--delete-unmatched", action="store_true")
    pub.add_argument("--dry-run", action="store_true")
    pub.set_defaults(func=cmd_publish)

    f = sub.add_parser("fetch", help="Download and SHA-256-verify feeds from GCS (HTTPS or gcloud fallback).")
    f.add_argument("--bucket", default=DEFAULT_BUCKET)
    f.add_argument("--version", default=DEFAULT_VERSION)
    f.add_argument("--out-dir", type=Path, default=Path("/tmp/nano-ocsf-corpus"))
    f.add_argument("--filter", default=None)
    f.add_argument(
        "--authenticity",
        default=None,
        help="Optional comma-separated authenticity tiers (native_raw,siem_export,scenario_overlap).",
    )
    f.add_argument("--limit", type=int, default=None)
    f.add_argument("--gcloud-only", action="store_true")
    f.set_defaults(func=cmd_fetch)

    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
