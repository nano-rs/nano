import type { CloudflareWorkerEnv } from "./types.js";

const CF_EMAIL_API_BASE = "https://api.cloudflare.com/client/v4/accounts";
export const REPORT_EMAIL_HTTP_TIMEOUT_MS = 10_000;
export const REPORT_EMAIL_RATE_LIMIT_MAX = 20;
export const REPORT_EMAIL_RATE_LIMIT_WINDOW_MS = 60 * 60 * 1000;
export const MAX_REPORT_EMAIL_BODY_BYTES = 16 * 1024;

const MAX_EMAIL_LEN = 254;
const MAX_LOCAL_PART_LEN = 64;
const MAX_REPORT_ID_LEN = 80;
const MAX_REPORT_NAME_LEN = 160;
const MAX_RAW_REPORT_NAME_LEN = 1024;

const ACCOUNT_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const REPORT_ID_RE = /^[A-Za-z0-9_-]{1,80}$/;
const LOCAL_PART_RE = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$/;
const DOMAIN_LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const DOMAIN_TLD_RE = /^[A-Za-z]{2,63}$/;

export type ReportEmailSourceType = "search" | "dashboard";

export interface ResolvedHostedReportEmailConfig {
  accountId: string;
  apiToken: string;
  from: string | { address: string; name: string };
  fromRaw: string;
}

export interface ValidatedReportEmailPayload {
  recipient_email: string;
  report_id: string;
  report_name: string;
  source_type: ReportEmailSourceType;
  row_count: number | null;
}

export interface RenderedReportEmail {
  subject: string;
  html: string;
  text: string;
  reportsUrl: string;
}

/**
 * Validates a single strict RFC-like recipient email address.
 * Rejects CR/LF/control chars, angle brackets, commas, semicolons, and whitespace
 * on the raw string before trimming so header/recipient injection cannot slip through.
 */
export function isValidRecipientEmail(raw: string): boolean {
  if (typeof raw !== "string" || raw.length === 0) return false;
  if (/[\x00-\x1f\x7f<>,;\s]/.test(raw)) return false;
  if (raw.length > MAX_EMAIL_LEN) return false;

  const atIdx = raw.indexOf("@");
  if (atIdx <= 0 || atIdx !== raw.lastIndexOf("@")) return false;

  const local = raw.slice(0, atIdx);
  const domain = raw.slice(atIdx + 1);
  if (local.length === 0 || local.length > MAX_LOCAL_PART_LEN) return false;
  if (local.startsWith(".") || local.endsWith(".") || local.includes("..")) return false;
  if (!LOCAL_PART_RE.test(local)) return false;

  if (domain.length === 0 || domain.length > 253) return false;
  if (domain.startsWith(".") || domain.endsWith(".")) return false;
  const labels = domain.split(".");
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (!DOMAIN_LABEL_RE.test(label)) return false;
  }
  const tld = labels[labels.length - 1]!;
  if (!DOMAIN_TLD_RE.test(tld)) return false;

  return true;
}

/**
 * Parses RFC 5322 display-name format (`Nano SIEM <reports@nano.rs>`) or a bare address
 * into Cloudflare Email Sending API's expected `from` shape (`string | { address, name }`).
 */
export function parseEmailFrom(raw: string): string | { address: string; name: string } | null {
  if (typeof raw !== "string") return null;
  if (/[\x00-\x1f\x7f]/.test(raw)) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const match = trimmed.match(/^\s*(.*?)\s*<([^<>]+)>\s*$/);
  if (!match) {
    return isValidRecipientEmail(trimmed) ? trimmed : null;
  }
  const name = match[1]!.replace(/^"|"$/g, "").trim();
  const address = match[2]!.trim();
  if (!isValidRecipientEmail(address)) return null;
  return name ? { address, name } : address;
}

/**
 * Resolves Worker-only Cloudflare Email Sending credentials with data-residency fail-closed guard.
 *
 * Security invariant:
 * - `CLOUDFLARE_EMAIL_ACCOUNT_ID`, `CLOUDFLARE_EMAIL_API_TOKEN`, and `EMAIL_FROM` live ONLY
 *   on the Cloudflare Edge Worker and MUST NEVER be passed into customer enclave containers.
 * - Fails closed on restricted residency jurisdictions (`eu`, `fedramp`) unless
 *   `REPORT_EMAIL_ALLOW_RESTRICTED_JURISDICTION="true"` is explicitly opted in.
 */
export function resolveHostedReportEmailConfig(
  env: Pick<
    CloudflareWorkerEnv,
    | "CLOUDFLARE_EMAIL_ACCOUNT_ID"
    | "CLOUDFLARE_EMAIL_API_TOKEN"
    | "EMAIL_FROM"
    | "DO_JURISDICTION"
    | "REPORT_EMAIL_ALLOW_RESTRICTED_JURISDICTION"
  >,
): ResolvedHostedReportEmailConfig | null {
  const accountId = env.CLOUDFLARE_EMAIL_ACCOUNT_ID?.trim() ?? "";
  const apiToken = env.CLOUDFLARE_EMAIL_API_TOKEN?.trim() ?? "";
  const fromRaw = env.EMAIL_FROM?.trim() ?? "";

  if (!accountId || !apiToken || !fromRaw) return null;
  if (!ACCOUNT_ID_RE.test(accountId)) return null;
  if (/[\x00-\x1f\x7f\s]/.test(apiToken)) return null;

  const from = parseEmailFrom(fromRaw);
  if (!from) return null;

  const jurisdiction = env.DO_JURISDICTION?.trim().toLowerCase() ?? "";
  const isRestrictedJurisdiction = Boolean(jurisdiction && jurisdiction !== "default");
  const allowRestricted =
    env.REPORT_EMAIL_ALLOW_RESTRICTED_JURISDICTION?.trim().toLowerCase() === "true";
  if (isRestrictedJurisdiction && !allowRestricted) {
    return null;
  }

  return { accountId, apiToken, from, fromRaw };
}

/** Strictly validates an enclave's `report-ready` email relay payload. */
export function validateReportEmailPayload(
  raw: unknown,
): { ok: true; payload: ValidatedReportEmailPayload } | { ok: false; error: string } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, error: "payload must be a JSON object" };
  }
  const obj = raw as Record<string, unknown>;

  if (typeof obj.recipient_email !== "string") {
    return { ok: false, error: "recipient_email is required" };
  }
  // Reject control chars / angle brackets / delimiters before trimming so injection fails closed.
  if (/[\x00-\x1f\x7f<>,;]/.test(obj.recipient_email)) {
    return { ok: false, error: "recipient_email contains forbidden characters" };
  }
  const recipientEmail = obj.recipient_email.trim();
  if (!isValidRecipientEmail(recipientEmail)) {
    return { ok: false, error: "recipient_email must be a single valid email address" };
  }

  if (typeof obj.report_id !== "string") {
    return { ok: false, error: "report_id is required" };
  }
  if (/[\x00-\x1f\x7f]/.test(obj.report_id)) {
    return { ok: false, error: "report_id contains forbidden control characters" };
  }
  const reportId = obj.report_id.trim();
  if (reportId.length === 0 || reportId.length > MAX_REPORT_ID_LEN || !REPORT_ID_RE.test(reportId)) {
    return {
      ok: false,
      error: "report_id must be 1..=80 ASCII alphanumeric, underscore, or hyphen characters",
    };
  }

  if (typeof obj.report_name !== "string") {
    return { ok: false, error: "report_name is required" };
  }
  if (obj.report_name.length > MAX_RAW_REPORT_NAME_LEN) {
    return { ok: false, error: "report_name exceeds maximum raw length" };
  }
  const cleanedName = obj.report_name
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, MAX_REPORT_NAME_LEN)
    .trim();
  if (!cleanedName) {
    return { ok: false, error: "report_name must not be empty" };
  }

  if (obj.source_type !== "search" && obj.source_type !== "dashboard") {
    return { ok: false, error: "source_type must be 'search' or 'dashboard'" };
  }

  let rowCount: number | null = null;
  if (obj.row_count !== undefined && obj.row_count !== null) {
    if (
      typeof obj.row_count !== "number" ||
      !Number.isSafeInteger(obj.row_count) ||
      obj.row_count < 0
    ) {
      return { ok: false, error: "row_count must be a non-negative integer when provided" };
    }
    rowCount = obj.row_count;
  }

  return {
    ok: true,
    payload: {
      recipient_email: recipientEmail,
      report_id: reportId,
      report_name: cleanedName,
      source_type: obj.source_type,
      row_count: rowCount,
    },
  };
}

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Builds the strict `${EDGE_PUBLIC_URL}/t/${slug}/reports` destination URL (never from Host header). */
export function resolveCanonicalReportsUrl(
  edgePublicUrl: string | undefined,
  slug: string,
): string | null {
  const raw = edgePublicUrl?.trim() ?? "";
  if (!raw || /[\x00-\x1f\x7f\s]/.test(raw)) return null;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
  const origin = `${parsed.protocol}//${parsed.host}`;
  return `${origin}/t/${encodeURIComponent(slug)}/reports`;
}

/**
 * Renders a fixed, HTML-escaped email body entirely on the Edge Worker.
 * Enclave containers NEVER supply raw HTML, custom `from`, or attachments.
 */
export function renderReportReadyEmail(opts: {
  edgePublicUrl: string;
  slug: string;
  payload: ValidatedReportEmailPayload;
}): RenderedReportEmail {
  const reportsUrl = resolveCanonicalReportsUrl(opts.edgePublicUrl, opts.slug);
  if (!reportsUrl) {
    throw new Error("EDGE_PUBLIC_URL is invalid or missing");
  }
  const { payload, slug } = opts;
  const sourceLabel = payload.source_type === "search" ? "Scheduled Search" : "Scheduled Dashboard";
  const subject = `[nano] Scheduled report ready: ${payload.report_name}`;

  const escapedName = escapeHtml(payload.report_name);
  const escapedSlug = escapeHtml(slug);
  const escapedReportId = escapeHtml(payload.report_id);
  const escapedSourceLabel = escapeHtml(sourceLabel);
  const escapedUrl = escapeHtml(reportsUrl);
  const rowCountLineHtml =
    payload.row_count !== null
      ? `<tr><td style="padding:4px 12px 4px 0;color:#64748b;font-size:12px;">Rows</td><td style="padding:4px 0;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:#0f172a;">${payload.row_count.toLocaleString("en-US")}</td></tr>`
      : "";
  const rowCountLineText =
    payload.row_count !== null ? `Rows: ${payload.row_count.toLocaleString("en-US")}\n` : "";

  const html = [
    "<!doctype html>",
    '<html lang="en"><body style="margin:0;padding:24px;background:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#0f172a;">',
    '<div style="max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;padding:24px;">',
    '<p style="margin:0 0 8px 0;font-size:11px;letter-spacing:0.08em;text-transform:uppercase;color:#64748b;">nano SIEM &middot; Scheduled Report</p>',
    `<h1 style="margin:0 0 16px 0;font-size:18px;font-weight:600;color:#0f172a;">${escapedName}</h1>`,
    '<p style="margin:0 0 16px 0;font-size:13px;line-height:1.5;color:#334155;">Your scheduled report has finished running and is ready to review in your enclave.</p>',
    '<table role="presentation" style="border-collapse:collapse;margin:0 0 20px 0;">',
    `<tr><td style="padding:4px 12px 4px 0;color:#64748b;font-size:12px;">Enclave</td><td style="padding:4px 0;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:#0f172a;">${escapedSlug}</td></tr>`,
    `<tr><td style="padding:4px 12px 4px 0;color:#64748b;font-size:12px;">Type</td><td style="padding:4px 0;font-size:12px;color:#0f172a;">${escapedSourceLabel}</td></tr>`,
    rowCountLineHtml,
    `<tr><td style="padding:4px 12px 4px 0;color:#64748b;font-size:12px;">Report ID</td><td style="padding:4px 0;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:#0f172a;">${escapedReportId}</td></tr>`,
    "</table>",
    `<p style="margin:0 0 20px 0;"><a href="${escapedUrl}" style="display:inline-block;padding:10px 16px;background:#0f172a;color:#ffffff;text-decoration:none;font-size:13px;font-weight:500;">Open Reports</a></p>`,
    '<p style="margin:0;font-size:12px;line-height:1.5;color:#64748b;">Sign in to your nano enclave (MFA required) to inspect and download report artifacts. Report contents are never attached to email.</p>',
    "</div>",
    "</body></html>",
  ]
    .filter(Boolean)
    .join("");

  const text =
    `Scheduled report ready: ${payload.report_name}\n\n` +
    `Enclave: ${slug}\n` +
    `Type: ${sourceLabel}\n` +
    rowCountLineText +
    `Report ID: ${payload.report_id}\n\n` +
    `Open Reports (sign in with MFA to download artifacts):\n${reportsUrl}\n\n` +
    `Report contents are never attached to email.\n`;

  return { subject, html, text, reportsUrl };
}

/**
 * Dispatches a rendered report notification through Cloudflare Email Sending API.
 * Uses `redirect: "error"` and a strict 10s timeout; never logs or returns the API token.
 */
export async function sendCloudflareReportEmail(
  config: ResolvedHostedReportEmailConfig,
  recipientEmail: string,
  email: RenderedReportEmail,
  fetchFn: typeof fetch = fetch,
): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
  const endpoint = `${CF_EMAIL_API_BASE}/${encodeURIComponent(config.accountId)}/email/sending/send`;
  let res: Response;
  try {
    res = await fetchFn(endpoint, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(REPORT_EMAIL_HTTP_TIMEOUT_MS),
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${config.apiToken}`,
      },
      body: JSON.stringify({
        from: config.from,
        to: [recipientEmail],
        subject: email.subject,
        html: email.html,
        text: email.text,
      }),
    });
  } catch {
    return { ok: false, status: 502, error: "email provider request failed or timed out" };
  }

  if (!res.ok) {
    return { ok: false, status: 502, error: `email provider returned HTTP ${res.status}` };
  }

  try {
    const data = (await res.json()) as { success?: boolean };
    if (data?.success !== true) {
      return { ok: false, status: 502, error: "email provider rejected delivery" };
    }
  } catch {
    return { ok: false, status: 502, error: "email provider returned malformed response" };
  }

  return { ok: true };
}
