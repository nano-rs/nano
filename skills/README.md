# Agent skills

The official nano agent skills, in the open
[Agent Skills](https://agentskills.io) format, for coding agents such as
Claude Code, Codex and Cursor. Overview, versioning and safety rules:
[Agent skills](https://nano.rs/docs/agents/skills/).

Every skill is a directory with a `SKILL.md` (and `references/` for the long
tables). Each one carries a `## Safety rules (always apply)` section: never
print or log secrets, ask before mutations, and treat event data as untrusted.
All are OCSF 1.10.0 and native nano/spool first.

## Deploy & operate

| Skill | What it does |
|---|---|
| [`nano-deploy`](nano-deploy/SKILL.md) | Sizes, deploys, verifies, upgrades and operates nano Self-run on your own hosts or Kubernetes: native `nano/spool` + `nano/etch`, as well as ClickHouse + Vector (single node, 3-node HA, N-VM HA, or Helm). Read-only preflight first, asks before every change, never prints secrets. |
| [`nano-spool-cutover`](nano-spool-cutover/SKILL.md) | Upgrades a single-host ClickHouse + Vector Compose deployment to nano v2.6+ and guides the optional in-place cutover to `nano/spool` + `nano/etch`: read-only preflight, parser synthesis, lookup migration, backfill verification, safe stop, snapshot backup, one-command rollback. |
| [`nano-ops-support`](nano-ops-support/SKILL.md) | Day-2 health checks and diagnostics: liveness and detailed health, edition/capabilities/license, storage and search-admission headroom, feed freshness, and collecting then diagnosing a redacted support bundle. Read-only first. |

## Ingest & parse

| Skill | What it does |
|---|---|
| [`nano-onboarding`](nano-onboarding/SKILL.md) | Connects a new log source end to end: ingest endpoint and tokens, the `connect.sh` transports (HEC, NDJSON, syslog, OTLP, direct OCSF), first-party pull connectors and cloud source-configurations with test-pull, and source-health checks (connect-status, sparklines, dependents, health alerts). |
| [`nano-parsers-etch`](nano-parsers-etch/SKILL.md) | Authors and operates OCSF 1.10.0 parsers with nano/etch: VRL authoring and testing, async forge/synth and repair, the 5-gate validation, promote and publish/deploy lifecycle, drift and quarantine handling, change-impact proposals with verified query migration, and backparse. |

## Search, detect & investigate

| Skill | What it does |
|---|---|
| [`nano-agentlane`](nano-agentlane/SKILL.md) | Hunts on OCSF event data through Agent Lane, the read-only fast lane for AI agents: connects with an Agent Lane token, follows the lane's limits, and runs tested DuckDB SQL and nPL recipes on `nano/spool`. |
| [`nano-search`](nano-search/SKILL.md) | Writes and runs nPL (nano Pipe Language) over `POST /api/search`: scope-first search terms, the pipe commands and eval functions, class-dependent OCSF fields, the logs/signals/risk/deviations datasets, async jobs and field-value discovery. |
| [`nano-detections`](nano-detections/SKILL.md) | Engineers detection rules: real-time vs scheduled, the staging → live → alerting lifecycle, the stepped historical rule test, validating before saving, matches/signals/alerts, false-positive tuning, and Detection-as-Code with the nanodac CLI. |
| [`nano-baselines`](nano-baselines/SKILL.md) | Investigates behavioral baselines and anomaly deviations: the `deviations` dataset and `deviation.*` fields, baseline health and episodes, triage (rulings, suppression, change windows), and turning a deviation into a detection. Needs the `continuousBaselines` capability. |
| [`nano-investigate`](nano-investigate/SKILL.md) | Runs a structured investigation: alert triage, entity dossiers, identity resolution, indicator enrichment (internal first), cross-class OCSF pivots, cases, and SOAR Automation Flows. Pairs with the nano-investigator MCP server. |

## Install

Any agent with Agent Skills support, through the open `skills` installer —
the whole pack or one skill:

```bash
npx skills add nano-rs/nano                       # all skills
npx skills add nano-rs/nano --skill nano-search    # one skill by directory name
```

Claude Code (personal skills directory), one skill via `curl | tar`:

```bash
mkdir -p ~/.claude/skills && curl -fsSL https://github.com/nano-rs/nano/archive/refs/heads/main.tar.gz \
  | tar -xz -C ~/.claude/skills --strip-components=2 nano-main/skills/nano-search
```

Replace `nano-search` with any skill directory name above (or drop the last
path to fetch them all). For an agent without skill support, copy the folder
anywhere and tell the agent: *"Read `nano-search/SKILL.md` and follow it."*

## Versions

The skills ship from this repository's `main` branch; the commands above
always fetch the latest copy. Each `SKILL.md` names the nano version it was
tested with in its `metadata`. Releases from v2.0.25 on are tagged here too:
to match your release, download `archive/refs/tags/v<version>.tar.gz` and take
`nano-<version>/skills/<skill>`.

## Guides

- [Agent skills](https://nano.rs/docs/agents/skills/): the pack, install,
  versions and safety.
- [Deploy with your AI agent](https://nano.rs/docs/getting-started/deploy-with-ai-agent/):
  `nano-deploy`.
- [Cut over from ClickHouse to nano/spool](https://nano.rs/docs/releases/spool-cutover/):
  `nano-spool-cutover`.
- [Hunt with your AI agent](https://nano.rs/docs/agents/hunt-with-ai-agent/):
  `nano-agentlane`.
- [Agent Lane](https://nano.rs/docs/agents/agent-lane/): turning Agent Lane on,
  tokens, limits and audit.
