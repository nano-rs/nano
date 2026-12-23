# Opus 5.6 UI Surface, Redundancy & Dead-Control Audit Framework

Automated two-stage UI quality framework that crawls every route & sub-tab in **nano** with Puppeteer and hands a rich visual + DOM + API forensic bundle to **Claude Opus 5.6 (`--model opus`)** via **Herdr** or headless **Claude CLI**.

Designed specifically to catch the UX clutter that scripted functional E2E misses:
- **Duplicate / competing buttons & CTAs** on the same screen
- **Dead / no-op tabs & controls** whose clicks change nothing or aren't wired
- **Zero-value redundant tabs & pages** duplicating another tab or top-level route
- **Toolbar bloat** (`>= 7` competing actions) & internal engineering jargon
- **Layout overlaps, clipped badges & broken empty states**
- **Brand / OCSF / `CLAUDE.md` copy drift** (`ocsf-forge`, `nanostore`, `meloD`, `PIVT`, UDM fields)

Every finding requires **both visual screenshot evidence AND verified React TSX source (`nanosiem-web/src/...:line`)** with a concrete **`DELETE` | `MERGE` | `FIX` | `RENAME`** recommendation.

## Quick Start

### 1. Interactive Opus 5.6 Audit in a Sibling Herdr Pane (Recommended inside Herdr)
```bash
node e2e/ui-audit/run-audit.mjs \
  --base-url https://us-east-01.cloud.nano.rs/t/<slug> \
  --creds-file /path/to/creds.json \
  --runner herdr \
  --model opus \
  --effort high \
  --out /tmp/nano-ui-audit
```
Splits a sibling pane in your current Herdr tab (`--no-focus`), starts Claude Code on `claude-opus-5-6`, feeds it the forensic bundle, and writes `/tmp/nano-ui-audit/audit-report.md` and `/tmp/nano-ui-audit/audit-findings.json`.

### 2. Headless Claude CLI Fan-Out (CI / Overnight / Outside Herdr)
```bash
node e2e/ui-audit/run-audit.mjs \
  --base-url http://127.0.0.1:5173 \
  --creds-file /path/to/creds.json \
  --runner claude-cli \
  --model opus \
  --effort high \
  --concurrency 2 \
  --out /tmp/nano-ui-audit
```
Fans out across the 6 SIEM route groups (`core-soc`, `detections-hunts`, `ingest-parsers`, `automation-soar`, `dashboards-reports`, `settings`), then runs a final Cross-Page Synthesis pass.

### 3. Re-Run Opus on an Already-Crawled Bundle (Zero Browser Wait)
```bash
node e2e/ui-audit/run-audit.mjs \
  --bundle /tmp/nano-ui-audit \
  --runner herdr \
  --model opus
```

### 4. Crawl Only (Deterministic Pre-Checks + Screenshots)
```bash
node e2e/ui-audit/crawl.mjs \
  --base-url https://us-east-01.cloud.nano.rs/t/<slug> \
  --creds-file /path/to/creds.json \
  --out /tmp/nano-ui-audit
```

## Authentication Options (Never Logged or Saved to Artifacts)
- `--creds-file <path>`: JSON `{ "email": "...", "password": "...", "totp_secret": "..." }` (handles forced TOTP MFA automatically)
- `--session-file <path>`: JSON `{ "bearer_token": "...", "cookie_header": "..." }`
- Env vars: `UI_AUDIT_EMAIL`, `UI_AUDIT_PASSWORD`, `UI_AUDIT_TOTP_SECRET`, `UI_AUDIT_BEARER_TOKEN`, `UI_AUDIT_COOKIE`

## Unit Tests
```bash
node --test e2e/ui-audit/test/audit.test.mjs
```
