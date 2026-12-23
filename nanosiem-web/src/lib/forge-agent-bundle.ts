// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Pure helper that builds a concise, secret-redacted Markdown prompt & CLI
 * handoff bundle for Open-Core / no-AI users who want to finish a deterministic
 * `ocsf-forge` parser draft with an external coding agent or `ocsf-forge` CLI.
 *
 * Security contract:
 * - Redacts nano ingest tokens (`nit_...`), `Bearer ...`, `Splunk ...`, AWS
 *   access key IDs (`AKIA...`/`ASIA...`), PEM private keys, JWTs, well-known
 *   provider API keys, secret JSON/key-value assignments, and long high-entropy
 *   secret tokens from sample lines and drafts before rendering.
 * - OCSF 1.10.0 paths only (`metadata.log_source`, `class_uid`, `unmapped.*`).
 * - Zero hardcoded LLM vendor or model names.
 */

import type { ForgeVerificationReport } from '@/lib/api/parsers-forge';

export const MAX_BUNDLE_SAMPLES = 10;

export interface ForgeAgentBundleInput {
  /** Target `metadata.log_source` slug (e.g. `acme_firewall`). */
  logSourceSlug: string;
  /** Optional display name for the log source. */
  sourceName?: string | null;
  /** Optional PostgreSQL log source ID (`lsrc_...`) for promote sync. */
  logSourceId?: string | null;
  /** Optional structural fingerprint if available. */
  fingerprint?: string | null;
  /** Target OCSF schema version (defaults to `1.10.0`). */
  ocsfVersion?: string | null;
  /** Raw log sample lines (capped at 10 and secret-redacted). */
  samples: string[];
  /** Optional deterministic or edited `parser.yaml` draft. */
  parserYaml?: string | null;
  /** Optional VRL transform body. */
  parserVrl?: string | null;
  /** Optional 5-Gate verification report. */
  verification?: ForgeVerificationReport | null;
  /** Optional rejection reason from synth/promote. */
  rejectionReason?: string | null;
  /** Optional nano API origin for curl examples (defaults to `https://<nano-host>`). */
  apiBaseUrl?: string | null;
}

export interface ForgeAgentBundleResult {
  markdown: string;
  sampleCountIncluded: number;
  sampleCountTotal: number;
  redactedCount: number;
}

export interface RedactResult {
  text: string;
  redactedCount: number;
}

const PEM_PRIVATE_KEY_BLOCK_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const PEM_PRIVATE_KEY_HEADER_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*/g;
const NANO_INGEST_TOKEN_RE = /(?<![A-Za-z0-9_-])nit_[A-Za-z0-9_-]{4,}(?![A-Za-z0-9_-])/g;
const BEARER_TOKEN_RE = /\b(Bearer)\s+[A-Za-z0-9._~+/=-]{6,}/gi;
const SPLUNK_TOKEN_RE = /\b(Splunk)\s+[A-Za-z0-9._~+/=-]{6,}/gi;
const AWS_KEY_ID_RE = /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const KNOWN_SECRET_PREFIX_RE =
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{30,}|ya29\.[0-9A-Za-z_-]{20,})\b/g;

// JSON `"secret_field": "value"` assignments where key looks credential-bearing.
const JSON_SECRET_FIELD_RE =
  /("(?:password|passwd|secret|client_secret|api[_-]?key|apikey|access[_-]?key|secret[_-]?access[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?token|x-amz-security-token|private[_-]?key|signing[_-]?secret|webhook[_-]?secret)"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*)(")/gi;

// Key=value / query-param secret assignments (e.g. `api_key=xyz`, `x-amz-security-token=...`).
const KV_SECRET_FIELD_RE =
  /(\b(?:password|passwd|secret|client_secret|api[_-]?key|apikey|access[_-]?key|secret[_-]?access[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?token|x-amz-security-token|private[_-]?key|signing[_-]?secret|webhook[_-]?secret)\s*=\s*)(?:"[^"]*"|'[^']*'|[^\s,;&"'}\]]+)/gi;

// Standalone high-entropy opaque secret token (>= 36 chars with mixed letters & digits,
// excluding pure lowercase hex digests like SHA-256 and excluding URLs/filepaths).
const OPAQUE_LONG_TOKEN_RE = /(?<![A-Za-z0-9_./:-])([A-Za-z0-9_+/=-]{36,})(?![A-Za-z0-9_./:-])/g;

function looksLikeOpaqueSecret(token: string): boolean {
  if (token.startsWith('[REDACTED')) return false;
  // Pure hex strings (e.g. MD5/SHA-1/SHA-256 file hashes) are common in security telemetry.
  if (/^[0-9a-f]{32,128}$/i.test(token)) return false;
  // Standard UUIDs are 36 chars with 4 hyphens.
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(token)) return false;
  // Pure words / snake_case identifiers with no digits are unlikely to be secrets.
  const hasLower = /[a-z]/.test(token);
  const hasUpper = /[A-Z]/.test(token);
  const hasDigit = /[0-9]/.test(token);
  const classCount = Number(hasLower) + Number(hasUpper) + Number(hasDigit);
  if (classCount < 2) return false;
  // Require both upper+lower+digit OR >= 44 chars with digits and letters.
  return (hasLower && hasUpper && hasDigit) || (token.length >= 44 && hasDigit && (hasLower || hasUpper));
}

/**
 * Redact credentials and high-entropy secret tokens from untrusted log samples
 * or parser drafts before handing them to an external coding agent.
 */
export function redactSecrets(input: string): RedactResult {
  if (!input) return { text: '', redactedCount: 0 };

  let redactedCount = 0;
  let out = input;

  const replaceAll = (re: RegExp, replacer: string | ((...args: string[]) => string)) => {
    out = out.replace(re, (...args: string[]) => {
      if (typeof replacer === 'function') {
        const result = replacer(...args);
        if (result !== args[0]) redactedCount += 1;
        return result;
      }
      redactedCount += 1;
      return replacer;
    });
  };

  replaceAll(PEM_PRIVATE_KEY_BLOCK_RE, '[REDACTED_PRIVATE_KEY]');
  replaceAll(PEM_PRIVATE_KEY_HEADER_RE, '[REDACTED_PRIVATE_KEY]');
  replaceAll(NANO_INGEST_TOKEN_RE, '[REDACTED_NANO_TOKEN]');
  replaceAll(BEARER_TOKEN_RE, (_m, scheme) => `${scheme} [REDACTED]`);
  replaceAll(SPLUNK_TOKEN_RE, (_m, scheme) => `${scheme} [REDACTED]`);
  replaceAll(AWS_KEY_ID_RE, '[REDACTED_AWS_KEY]');
  replaceAll(JWT_RE, '[REDACTED_JWT]');
  replaceAll(KNOWN_SECRET_PREFIX_RE, '[REDACTED_SECRET]');
  replaceAll(JSON_SECRET_FIELD_RE, (_m, prefix, val, suffix) => {
    if (!val || val.startsWith('[REDACTED')) return _m;
    return `${prefix}[REDACTED]${suffix}`;
  });
  replaceAll(KV_SECRET_FIELD_RE, (_m, prefix) => {
    if (_m.slice(prefix.length).startsWith('[REDACTED')) return _m;
    return `${prefix}[REDACTED]`;
  });
  replaceAll(OPAQUE_LONG_TOKEN_RE, (match) => {
    if (!looksLikeOpaqueSecret(match)) return match;
    return '[REDACTED_TOKEN]';
  });

  return { text: out, redactedCount };
}

function pct(ratio: number): string {
  if (!Number.isFinite(ratio)) return '0.0%';
  return `${(ratio * 100).toFixed(1)}%`;
}

function markdownFence(body: string, lang = ''): string {
  let maxBackticks = 2;
  for (const m of body.matchAll(/`+/g)) {
    if (m[0].length > maxBackticks) maxBackticks = m[0].length;
  }
  const fence = '`'.repeat(maxBackticks + 1);
  return `${fence}${lang}\n${body}\n${fence}`;
}

function gateMark(ok: boolean): string {
  return ok ? 'PASS' : 'FAIL';
}

/**
 * Build a concise, secret-redacted Markdown prompt & CLI handoff bundle for
 * finishing an OCSF 1.10.0 parser externally (coding agent or `ocsf-forge` CLI).
 */
export function buildForgeAgentBundle(input: ForgeAgentBundleInput): ForgeAgentBundleResult {
  const slug = input.logSourceSlug.trim().replace(/[\r\n`]+/g, '') || 'custom_source';
  const ocsfVersion = input.ocsfVersion?.trim().replace(/[\r\n`]+/g, '') || '1.10.0';
  const baseUrl =
    (input.apiBaseUrl?.trim().replace(/[\r\n"'`\s]+/g, '') || 'https://<nano-host>').replace(/\/+$/, '');

  const nonEmptySamples = input.samples.map((s) => s.trim()).filter(Boolean);
  const includedRaw = nonEmptySamples.slice(0, MAX_BUNDLE_SAMPLES);

  let redactedCount = 0;
  const sanitizedSamples = includedRaw.map((sample) => {
    const res = redactSecrets(sample);
    redactedCount += res.redactedCount;
    return res.text;
  });

  const yamlRes = input.parserYaml?.trim() ? redactSecrets(input.parserYaml.trim()) : null;
  if (yamlRes) redactedCount += yamlRes.redactedCount;

  const vrlRes = input.parserVrl?.trim() ? redactSecrets(input.parserVrl.trim()) : null;
  if (vrlRes) redactedCount += vrlRes.redactedCount;

  const diffRes = input.verification?.counterexample_diff?.trim()
    ? redactSecrets(input.verification.counterexample_diff.trim())
    : null;
  if (diffRes) redactedCount += diffRes.redactedCount;

  const lines: string[] = [];

  lines.push(`# OCSF ${ocsfVersion} Parser Handoff — \`${slug}\``);
  lines.push('');
  lines.push('Finish and verify an OCSF parser for nano (`ocsf-forge`) that passes all 5 verification gates.');
  lines.push('');

  // Target metadata
  lines.push('## Target');
  lines.push(`- **\`metadata.log_source\`**: \`${slug}\``);
  if (input.sourceName?.trim()) {
    lines.push(`- **Log source name**: ${input.sourceName.trim().replace(/[\r\n]+/g, ' ')}`);
  }
  if (input.logSourceId?.trim()) {
    lines.push(`- **Log source ID**: \`${input.logSourceId.trim()}\``);
  }
  if (input.fingerprint?.trim()) {
    lines.push(`- **Fingerprint**: \`${input.fingerprint.trim()}\``);
  }
  lines.push(`- **Schema**: OCSF \`${ocsfVersion}\``);
  lines.push('');

  // Strict OCSF contract rules
  lines.push(`## OCSF ${ocsfVersion} Contract Rules`);
  lines.push(`1. Emit canonical OCSF \`${ocsfVersion}\` attribute paths only (never legacy flat UDM keys).`);
  lines.push(
    `2. Always set \`metadata.log_source = "${slug}"\`, \`metadata.version = "${ocsfVersion}"\`, \`class_uid\`, \`category_uid\`, \`activity_id\`, \`type_uid = class_uid * 100 + activity_id\`, and epoch-ms \`time\`.`,
  );
  lines.push(
    '3. Map endpoints (`src_endpoint.ip|port|hostname`, `dst_endpoint.ip|port|hostname`, `device.hostname|ip`), identities (`user.name` on Authentication 3002; `actor.user.name` on Process/File/Network/API), process/file/HTTP/DNS/cloud attributes, and use integer enum IDs (`status_id`, `action_id`, `disposition_id`, `activity_id`).',
  );
  lines.push('4. Put vendor-specific fields with no OCSF slot under `unmapped.*` and keep the `unmapped` ratio low.');
  lines.push('5. Pass all 5 `ocsf-forge` gates: **G1 Compile** (safe fallible VRL), **G2 Runtime** (all samples parse + garbage routes safely to base event), **G3 Contract**, **G4 Linter**, and **G5 Coverage** (entity coverage >= 55%).');
  lines.push('');

  // 5-Gate verification metrics & diagnostics
  if (input.verification || input.rejectionReason?.trim()) {
    lines.push('## Current 5-Gate Verification');
    if (input.rejectionReason?.trim()) {
      const rej = redactSecrets(input.rejectionReason.trim());
      redactedCount += rej.redactedCount;
      lines.push(`- **Status**: ${rej.text}`);
    }
    if (input.verification) {
      const v = input.verification;
      lines.push(
        `- **Overall**: ${v.passed ? 'PASS' : 'FAIL'} (G1 Compile: ${gateMark(v.gate1_compile_ok)}, G2 Runtime: ${gateMark(v.gate2_runtime_ok)}, G3 Contract: ${gateMark(v.gate3_contract_ok)}, G4 Linter: ${gateMark(v.gate4_linter_ok)}, G5 Coverage: ${gateMark(v.gate5_coverage_ok)})`,
      );
      lines.push(
        `- **Metrics**: parsed \`${v.samples_parsed_ok}/${v.samples_tested}\` · entity coverage \`${pct(v.entity_coverage_score)}\` · unmapped \`${pct(v.unmapped_ratio)}\` · compile \`${v.compile_us} µs\``,
      );
      const classEntries = Object.entries(v.class_uid_distribution ?? {});
      if (classEntries.length > 0) {
        lines.push(
          `- **Class distribution**: ${classEntries.map(([uid, count]) => `\`${uid}\`: ${count}`).join(', ')}`,
        );
      }
      if (v.errors.length > 0) {
        lines.push('');
        lines.push('### Diagnostic Errors');
        for (const err of v.errors) {
          const msg = redactSecrets(err.message);
          redactedCount += msg.redactedCount;
          const sug = err.suggestion ? redactSecrets(err.suggestion) : null;
          if (sug) redactedCount += sug.redactedCount;
          const attr = err.attribute_path ? ` \`${err.attribute_path}\`:` : '';
          lines.push(`- **[${err.gate} · ${err.code}]**${attr} ${msg.text}${sug ? ` — _${sug.text}_` : ''}`);
        }
      }
      if (v.warnings.length > 0) {
        lines.push('');
        lines.push('### Warnings');
        for (const warn of v.warnings) {
          const msg = redactSecrets(warn.message);
          redactedCount += msg.redactedCount;
          const attr = warn.attribute_path ? ` \`${warn.attribute_path}\`:` : '';
          lines.push(`- **[${warn.gate} · ${warn.code}]**${attr} ${msg.text}`);
        }
      }
      if (diffRes) {
        lines.push('');
        lines.push('### Counterexample Diff');
        lines.push(markdownFence(diffRes.text, 'diff'));
      }
    }
    lines.push('');
  }

  // Sanitized samples
  lines.push(`## Sanitized Raw Samples (${sanitizedSamples.length} of ${nonEmptySamples.length})`);
  if (sanitizedSamples.length > 0) {
    lines.push(markdownFence(sanitizedSamples.join('\n'), 'ndjson'));
  } else {
    lines.push('_No sample events captured yet — supply 5–10 representative raw log lines._');
  }
  lines.push('');

  // Current draft YAML / VRL
  if (yamlRes) {
    lines.push('## Current Deterministic Draft (`parser.yaml`)');
    lines.push(markdownFence(yamlRes.text, 'yaml'));
    lines.push('');
  }
  if (vrlRes && (!yamlRes || !yamlRes.text.includes(vrlRes.text))) {
    lines.push('## Current VRL Transform');
    lines.push(markdownFence(vrlRes.text, 'vrl'));
    lines.push('');
  }

  // Validate & Promote instructions
  lines.push('## Validate & Promote Back into nano');
  lines.push('1. **UI**: Paste the refined VRL into nano’s **VRL editor**, or paste `parser.yaml` into **OCSF Forge** and click **Validate** → **Promote Draft**.');
  lines.push('2. **CLI**: Validate locally with `ocsf-forge`:');
  lines.push(markdownFence(`ocsf-forge validate parser.yaml --samples samples.ndjson`, 'bash'));
  lines.push('3. **API**: Validate via `POST /api/parsers/forge/validate`, then hot-swap live via `POST /api/parsers/forge/promote`:');

  const promotePayload: Record<string, unknown> = {
    yaml: '<contents of parser.yaml>',
    source_hint: slug,
    ...(input.logSourceId?.trim() ? { log_source_id: input.logSourceId.trim() } : {}),
    ...(input.fingerprint?.trim() ? { fingerprint: input.fingerprint.trim() } : {}),
  };

  const apiCommands = [
    `# 1. Verify all 5 Gates + golden samples`,
    `curl -sS --fail-with-body -X POST "${baseUrl}/api/parsers/forge/validate" \\`,
    `  -H "Authorization: Bearer <NANO_API_TOKEN>" \\`,
    `  -H "Content-Type: application/json" \\`,
    `  -d '{"parser_yaml": "<contents of parser.yaml>"}'`,
    ``,
    `# 2. Promote live (hot-swaps nano/spool and activates the log source)`,
    `curl -sS --fail-with-body -X POST "${baseUrl}/api/parsers/forge/promote" \\`,
    `  -H "Authorization: Bearer <NANO_API_TOKEN>" \\`,
    `  -H "Content-Type: application/json" \\`,
    `  -d '${JSON.stringify(promotePayload)}'`,
  ].join('\n');

  lines.push(markdownFence(apiCommands, 'bash'));

  return {
    markdown: lines.join('\n'),
    sampleCountIncluded: sanitizedSamples.length,
    sampleCountTotal: nonEmptySamples.length,
    redactedCount,
  };
}
