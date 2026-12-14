# Agent skills

The official nano agent skills, in the open
[Agent Skills](https://agentskills.io) format, for coding agents such as
Claude Code, Codex and Cursor. Overview, versioning and safety rules:
[Agent skills](https://nano.rs/docs/agents/skills/).

| Skill | What it does |
|---|---|
| [`nano-deploy`](nano-deploy/SKILL.md) | Sizes, deploys, verifies, upgrades and operates nano Self-run (enterprise, licensed) on your own hosts or Kubernetes: native `nano/spool` + `nano/etch` (single node or Kubernetes `multivm` lake), as well as ClickHouse + Vector (single node, 3-node HA, N-VM HA on existing or AWS/Azure/GCP VMs, or Helm). Runs a read-only preflight first, asks before every change, and never prints secrets. |
| [`nano-spool-cutover`](nano-spool-cutover/SKILL.md) | Upgrades an existing single-host ClickHouse + Vector Docker Compose deployment to nano v2.6 and guides the optional in-place cutover to `nano/spool` + `nano/etch`: 9-check read-only preflight, `nano/etch` OCSF parser synthesis, ClickHouse lookup migration, newest-first backfill verification, safe ClickHouse stop, `nano/spool` snapshot backup verification, and one-command rollback. |
| [`nano-agentlane`](nano-agentlane/SKILL.md) | Hunts and investigates on nano's OCSF 1.10.0 event data through Agent Lane, the read-only fast lane for AI agents: connects over HTTPS with an Agent Lane token, follows the lane's limits, and runs tested DuckDB SQL and nPL recipes on `nano/spool` (free-text hunts, top-N, timecharts, IOC sweeps, prevalence, identity joins, detections by rule). Needs a token from Settings → Agent Lane (nano Self-run). |

## Install

Claude Code (personal skills directory):

```bash
mkdir -p ~/.claude/skills && curl -fsSL https://github.com/nano-rs/nano/archive/refs/heads/main.tar.gz \
  | tar -xz -C ~/.claude/skills --strip-components=2 nano-main/skills/nano-deploy
```

Any agent with Agent Skills support, through the open `skills` installer:

```bash
npx skills add nano-rs/nano --skill nano-deploy
npx skills add nano-rs/nano --skill nano-spool-cutover
npx skills add nano-rs/nano --skill nano-agentlane
```

Replace `nano-deploy` in the `curl | tar` command with `nano-spool-cutover` or
`nano-agentlane` to install the other skills.

For an agent without skill support, copy the folder anywhere and tell the
agent: *"Read `nano-deploy/SKILL.md` and follow it."*

## Versions

The skills ship from this repository's `main` branch; the commands above
always fetch the latest copy. Each `SKILL.md` names the nano version it was
tested with in its `metadata`. Releases from v2.0.25 on are tagged here too:
to match your release, download `archive/refs/tags/v<version>.tar.gz` and take
`nano-<version>/skills/<skill>`.

## Guides

- [Agent skills](https://nano.rs/docs/agents/skills/): all three skills,
  install, versions and safety.
- [Deploy with your AI agent](https://nano.rs/docs/getting-started/deploy-with-ai-agent/):
  `nano-deploy`.
- [Cut over from ClickHouse to nano/spool](https://nano.rs/docs/releases/spool-cutover/):
  `nano-spool-cutover`.
- [Hunt with your AI agent](https://nano.rs/docs/agents/hunt-with-ai-agent/):
  `nano-agentlane`.
- [Agent Lane](https://nano.rs/docs/agents/agent-lane/): turning Agent Lane on,
  tokens, limits and audit.
