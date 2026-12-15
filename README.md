<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./logo_white.svg">
    <source media="(prefers-color-scheme: light)" srcset="./logo_blue.svg">
    <img alt="nano" src="./logo_blue.svg" width="280">
  </picture>
</p>

<p align="center">
  A self-hosted SIEM in Rust. Powered by <strong>nano/spool</strong> (a native OCSF 1.10.0 log lake)
  and <strong>nano/etch</strong> (self-healing parser synthesis), with optional ClickHouse + Vector support.
</p>

<p align="center">
  <a href="./LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg"></a>
  <a href="https://discord.gg/5rk8bwmkj7"><img alt="Discord" src="https://img.shields.io/badge/discord-join-5865F2?logo=discord&logoColor=white"></a>
</p>

<p align="center">
  <a href="https://nano.rs">Website</a>
  ·
  <a href="https://nano.rs/docs/">Docs</a>
  ·
  <a href="https://nano.rs/docs/getting-started/spool-and-etch/">nano/spool + nano/etch</a>
  ·
  <a href="https://discord.gg/5rk8bwmkj7">Discord</a>
  ·
  <a href="https://nano.rs/pricing">Pricing</a>
</p>

<p align="center">
  <img alt="nano search: event timechart, results table and event inspector" src="./docs/img/screenshot-search.png" width="900">
</p>

---

nano is a self-hosted SIEM (security information and event management system). It collects logs from your firewalls, endpoints, cloud accounts and apps, normalizes them into **OCSF 1.10.0**, stores them in **[nano/spool](https://github.com/nano-rs/spool)** (our native Rust log lake) or ClickHouse, and lets you hunt through them with **nPL**, a short piped query language. Detection rules run inline at ingest and on a schedule to turn matches into alerts.

For example, this search finds IP addresses with more than 10 failed logins (class 3002 is authentication, activity 1 is a logon, status 2 is a failure):

```
class_uid=3002 activity_id=1 status_id=2 | stats count by src_endpoint.ip | where count > 10
```

This repository is **nano Open**, the free open-core edition, licensed under AGPL-3.0. The **Paid** tier adds cases, SOAR, AI (`pivt` and scheduled hunts), object-store tiering, SSO and high availability. See [Open vs Paid](#open-vs-paid).

## nano/spool and nano/etch

Starting in v2.6 (`v2.6.2` recommended), nano ships a unified Rust data plane designed to replace ClickHouse, ClickHouse Keeper and Vector with a single engine built natively for OCSF 1.10.0 and high-concurrency agentic hunting:

- **[nano/spool](https://github.com/nano-rs/spool)** ([docs](https://nano.rs/docs/concepts/nano-spool/)): Single Rust binary handling multi-protocol ingest (HTTP JSON, Splunk HEC, OTLP/HTTP, Direct OCSF, Vector mTLS, Syslog), crash-safe WAL, Zstd-compressed columnar `.seg` v3 segments (`84% to 86%` compression), verified object-store tiering (S3, R2, GCS, Azure Blob or local disk, with opt-in Parquet), 8-kind `.prev` SSTable prevalence, a zero-PostgreSQL time-versioned Entity Directory, and a two-gear nPL query engine (pure-Rust SIMD Gear 1 + cgroup-bounded DuckDB Gear 2) across three isolated concurrency lanes. Validated on Kubernetes up to **34.78 TB/day (407,829 EPS)** with **100/100 concurrent agents** completing in **1.27 s** on a 30-day lake.
- **[nano/etch](https://github.com/nano-rs/etch)** ([docs](https://nano.rs/docs/concepts/nano-etch/)): Closed-loop OCSF 1.10.0 to VRL 0.38 parser compiler and drift auto-healer. Unmatched or drifted feeds route to zero-drop Unknown Quarantine (`class_uid=0` with full `raw_data`). `nano/etch` synthesizes or repairs parsers deterministically offline at `$0` API cost (or with opt-in `pivt` AI), verifies every candidate against 5 OCSF 1.10.0 gates plus golden regression, swaps live in under `1 ms` with 1-click rollback, and tracks downstream impact across rules, hunts, dashboards, saved searches and reports.

<p align="center">
  <a href="https://youtu.be/L5-RQF7_JtA">
    <img alt="Watch the 60-second nano/spool and nano/etch walkthrough on YouTube" src="https://img.youtube.com/vi/L5-RQF7_JtA/maxresdefault.jpg" width="900">
  </a>
</p>

<p align="center">
  <em>60-second walkthrough: nano/spool + nano/etch in action. <a href="https://youtu.be/L5-RQF7_JtA">Watch on YouTube</a></em>
</p>

Already running ClickHouse + Vector? Upgrading to v2.6.2 does not force a switch. Cut over in place whenever you are ready with a read-only 9-check preflight, newest-first background backfill and one-command rollback. See [Getting started with nano/spool and nano/etch](https://nano.rs/docs/getting-started/spool-and-etch/) and [Cut over from ClickHouse to nano/spool](https://nano.rs/docs/releases/spool-cutover/).

## Quick start

On a Linux server with Docker, run this as a normal user in the `docker` group (not with `sudo`):

```sh
curl -fsSL https://get.nano.rs | bash
```

To install directly on **`nano/spool`** (skipping ClickHouse and Vector):

```sh
curl -fsSL https://get.nano.rs -o install.sh
bash install.sh --engine spool
```

<p align="center">
  <a href="https://youtu.be/cyL6lkPZfbw">
    <img alt="Watch the 45-second install demo on YouTube" src="https://img.youtube.com/vi/cyL6lkPZfbw/maxresdefault.jpg" width="900">
  </a>
</p>

<p align="center">
  <em>One command, about 45 seconds, and you have a working nano. <a href="https://youtu.be/cyL6lkPZfbw">Watch on YouTube</a></em>
</p>

On a Mac (for a trial), the built-in bash is too old. Install a newer one with Homebrew and run the installer with it:

```sh
brew install bash
curl -fsSL https://get.nano.rs | "$(brew --prefix)/bin/bash"
```

The installer clones this repository to `~/nano`, generates secrets, pulls the images from `ghcr.io/nano-rs`, and starts the stack (PostgreSQL, Valkey, `nano/spool` or ClickHouse + Vector, the nano services and nginx). It then helps you create the first admin account. Open `http://localhost` (or your server's name) when it finishes.

Next step: [Getting started with nano/spool and nano/etch](https://nano.rs/docs/getting-started/spool-and-etch/) or [set up your first feed](https://nano.rs/docs/getting-started/first-feed/).

**Install with no prompts.** Download the installer, put the answers in front of `bash`, and add `--non-interactive`:

```sh
curl -fsSL https://get.nano.rs -o install.sh
NANO_ADMIN_EMAIL=you@example.com \
NANO_ADMIN_PASSWORD='<your password>' \
NANO_BASE_URL=https://nano.example.com \
bash install.sh --engine spool --non-interactive
```

Replace `<your password>` with your own. It needs 12 or more characters, with an uppercase letter, a lowercase letter, a digit and a special character. Every other question takes its default. `NANO_ADMIN_NAME` is optional (it defaults to `Admin`). If a required value is missing or invalid, the installer lists it and stops before it changes anything. To see every question and its variable, run `bash install.sh --help`.

**Migrate an existing ClickHouse install to `nano/spool`.** From `~/nano` on v2.6.1 or newer:

```sh
./install.sh --cutover-preflight      # read-only 9-check readiness audit
./install.sh --cutover-to-nanostore   # in-place cutover with newest-first backfill
./install.sh --rollback-to-clickhouse # one-command rollback if ever needed
```

**If the install stops early.** Until the first admin exists, creating one needs the setup token the installer wrote to `~/nano/.env` (`NANO_SETUP_TOKEN`). Run `./install.sh` again, or open the web UI and enter the token on the setup page.

## A quick look

<p align="center">
  <img alt="nano detection rule editor: lifecycle status, MITRE ATT&amp;CK tags, baseline impact, validation and version history" src="./docs/img/screenshot-detection.png" width="900">
</p>

<p align="center">
  <em>The detection rule editor. Rules move from Staging to Live to Alerting, with MITRE ATT&amp;CK tags, a baseline impact check, validation and version history.</em>
</p>

<p align="center">
  <img alt="nano timechart: process creation by parent command line over time" src="./docs/img/screenshot-timechart.png" width="900">
</p>

<p align="center">
  <em>Hunting with nPL: a timechart of process creation split by parent command line, with the results table underneath.</em>
</p>

<p align="center">
  <img alt="nano marketplace: enrichment providers for IPs, domains, file hashes, identity, assets and geolocation" src="./docs/img/screenshot-marketplace.png" width="900">
</p>

<p align="center">
  <em>The Marketplace: a catalog of enrichment providers for threat intel, identity, assets and geolocation.</em>
</p>

## Requirements

- **Software:** Docker with Compose v2, bash 4.4 or newer, Python 3.9 or newer (`python3`), git, openssl and curl.
- **Smallest host (`nano/spool`):** 2 vCPU, 8 GB RAM and 40 GB free disk. Dynamic cgroup and disk budgets size `nano/spool` automatically to the host.
- **Smallest host (ClickHouse + Vector):** 2 vCPU, 8 GB RAM and 40 GB free disk with enrichment feeds turned off (`PLATFORM_FEEDS_AUTO_UPDATE=false`), or 16 GB RAM with feeds on (ClickHouse needs ~6 GB heap for default IP/IOC dictionaries).
- **Up to 5 GB of logs a day:** plan for 4 vCPU and 16 GB RAM.
- **Bigger installs:** one host handles up to ~100 GB/day. For multi-TB/day clusters on Kubernetes, see [Scale architecture](https://nano.rs/docs/concepts/scale-architecture/) and [Install with Docker Compose](https://nano.rs/docs/getting-started/install-compose/).

The installer checks the host before it asks you anything and stops on a host that is too small.

## Send logs in

On **`nano/spool`**, the native Rust ingest front door receives and parses logs in-process using embedded VRL 0.38 (with `nano/etch` quarantine and auto-heal). On ClickHouse installs, [Vector](https://vector.dev) receives and parses logs. Both backends accept the same inputs:

| Method | Where it listens | Notes |
|---|---|---|
| HTTP (JSON or NDJSON) | `http://<host>/ingest` or port 8080 | Ingest token in `Authorization: Bearer` |
| Splunk HEC | port 8088, `/services/collector/event` | Works with any HEC sender |
| Direct OCSF | `http://<host>/ingest` (`direct_ocsf` token) | Writes pre-normalized OCSF 1.10.0 directly (`nano/spool`) |
| OpenTelemetry (OTLP) | `http://<host>/otlp/v1/logs` (also `traces` and `metrics`); raw gRPC 4317 and HTTP 4318 | `nano/spool` accepts OTLP/HTTP JSON and protobuf; ClickHouse `/otlp` expects protobuf. Raw ports listen on 127.0.0.1 unless opened |
| Vector to Vector | port 6000 | Needs a client certificate per sender |
| Pull from a queue or bucket | Kafka, AWS S3 and SQS, GCP Pub/Sub, Azure Event Hubs | Set up per log source |
| Pull from a vendor API | for example Okta System Log or Google Workspace | Runs in `connector-runner` (`--profile pull-feeds`) |
| Syslog | | Disabled by default. Forward over HTTP/HEC, or enable syslog in your compose configuration |

Each ingest token belongs to one log source, so an event always lands in the source its token was made for. Fluentd, Fluent Bit, Cribl, Tenzir and other log shippers work through the HTTP, HEC or OTLP inputs.

See [Integrations](https://nano.rs/docs/integrations/) for setup guides.

## How events are stored

nano stores every event in [OCSF](https://nano.rs/docs/concepts/ocsf-schema/) (the Open Cybersecurity Schema Framework, **version 1.10.0**), an open standard for security event fields. A source IP is always `src_endpoint.ip` and a user is `actor.user.name`, whichever product the log came from. Fields a parser did not map are kept under `unmapped`, and the raw event is kept too.

- **On `nano/spool`:** Events append to a crash-safe WAL and compact into Zstd-compressed columnar `.seg` v3 files (`84% to 86%` wire compression) with binary-fuse IOC/token filters, min-max pruning, 8-kind `.prev` SSTable prevalence and a zero-PostgreSQL Entity Directory. Paid deployments can tier verified segments to S3, R2, GCS or Azure Blob (native `.seg` v3 by default, or opt-in Apache Parquet).
- **On ClickHouse:** Events stay in ClickHouse for 365 days by default (`NANO_RETENTION_DAYS`).

Older installs may use UDM, nano's earlier flat schema (`src_ip`, `user`). It is kept only so those installs can move to OCSF. See [Migrating from legacy field names](https://nano.rs/docs/reference/migrating-from-udm/).

## What an Open install connects to

These are the only outside hosts an Open install talks to on its own.

| Host | What for | When | How to turn it off |
|---|---|---|---|
| `get.nano.rs` | Serves `install.sh` | When you run the one-line install | Download `install.sh` once and run it from a file |
| `github.com` | Clones and updates this repository | Install and re-runs of the installer | Set `NANO_REPO_URL` to your own copy |
| `api.github.com`, `raw.githubusercontent.com` | Fetches the image list (`images.lock`) for another release | Only when you pin `NANO_VERSION` to a release other than the one checked out | Don't pin `NANO_VERSION`, or set `NANO_REPO_URL` to a non-GitHub copy |
| `ghcr.io`, `pkg-containers.githubusercontent.com` | nano's own images and its Vector build (the second host serves the image layers) | Install and upgrade | Use a registry mirror, or pull the images ahead of time |
| Docker Hub: `registry-1.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com` | PostgreSQL, Valkey, nginx (and ClickHouse on ClickHouse installs) | Install and upgrade | Same as above |
| `api.nano.rs` | Signed content updates: the official parsers, rules, enrichment catalog and MITRE ATT&CK data | On by default, checks hourly | `CONTENT_CHANNELS_AUTO_UPDATE=false` |
| `api.nano.rs` | Signed enrichment feeds: IPinfo Lite (IP location and network owner), ThreatFox and Tor exit nodes | On by default, checks hourly | `PLATFORM_FEEDS_AUTO_UPDATE=false` |
| Cloudflare R2 (`*.r2.cloudflarestorage.com`) | Where the two signed bundles above are downloaded from | Only when a newer bundle exists | Turns off with the two settings above |

Every bundle is signed, and nano checks the signature before it installs anything. You can also point both updates at your own copy (`CONTENT_CHANNELS_URL`, `PLATFORM_FEEDS_URL`).

**Running without internet access.** After install, set both `*_AUTO_UPDATE` settings to `false` in `~/nano/.env` and recreate the containers from `~/nano` with `docker compose -f deploy/compose/docker-compose.nanostore.yml -f docker-compose.tls.yml up -d` on `nano/spool` (or `-f docker-compose.opensource.yml` on ClickHouse; leave out the TLS file if you serve plain HTTP). Then copy bundles in by hand. On a connected machine, the newest feed bundle is named by `https://api.nano.rs/api/feeds/v1/open/current` and each content bundle by `https://api.nano.rs/api/content/v1/open/<channel>/current` (for example `rules.main`); download the `bundle_url` each one returns. Make API keys under **Settings > Access Control > API Keys**, then from `~/nano`:

```sh
# Enrichment feeds (API key with the enrichments:configure permission)
NANO_URL=https://nano.example.com NANO_API_KEY_FILE=feeds.key \
  scripts/nano-feeds update --file bundle.nanfeed

# Content (API key with the settings:system permission). The key is read from
# a file into curl's -H @file form, so it never shows up in your shell history
# or the process list.
printf 'X-API-Key: %s\n' "$(cat content.key)" > content.hdr && chmod 600 content.hdr
curl -X POST -H @content.hdr \
  -H 'Content-Type: application/octet-stream' --data-binary @rules.nancontent \
  https://nano.example.com/api/content/channels/import
rm -f content.hdr
```

Full air-gapped installs (no internet during install either) are a Paid feature.

**What nano does not do.** It sends no usage data, no telemetry and no crash reports. Error reporting only runs if you set `NANO_SENTRY_DSN` yourself, and nano ships with none. The web UI loads no outside scripts or fonts.

**Connections you set up yourself.** Pull feeds (Kafka, cloud queues, vendor APIs), identity providers you turn on in the marketplace (Active Directory, Entra ID, Okta, Google Workspace, Workday), Git repositories you add, and webhooks connect only to the hosts you give them.

The Paid tier adds a license check through `api.nano.rs`, images from nano's private registry, and any AI provider you pick.

## Open vs Paid

**Open** is free and is this repository. **Paid** is one licensed build that also runs on your own servers. See [pricing](https://nano.rs/pricing) for details.

| | Open (free) | Paid |
|---|:---:|:---:|
| **`nano/spool` (single-node)** native Rust OCSF 1.10.0 ingest, `.seg` v3 storage and two-gear nPL search | Yes | Yes |
| **`nano/etch` offline synthesis**: zero-drop quarantine, `$0` deterministic OCSF 1.10.0 parser synthesis, 5-gate verification and `< 1 ms` hot-swap | Yes | Yes |
| Log intake: HTTP, HEC, Direct OCSF, OTLP, Vector, Kafka, S3/SQS, Pub/Sub, Event Hubs, API pull feeds | Yes | Yes |
| Parsers, OCSF 1.10.0 mapping and pipelines (filter, reshape and route events) | Yes | Yes |
| Search with nPL (including joins, subsearches and 8-kind prevalence), dashboards and scheduled reports | Yes | Yes |
| Detection rules, alerts, retro hunts and MITRE ATT&CK coverage | Yes | Yes |
| Rule and parser repositories synced from Git | Yes | Yes |
| Core enrichment feeds (IPinfo Lite, ThreatFox, Tor), lookup tables and zero-PostgreSQL Entity Directory | Yes | Yes |
| Local users, MFA, roles and per-source access | Yes | Yes |
| Baseline-aware SIEM Health, audit log and backups | Yes | Yes |
| Cases, notebooks and incidents | No | Yes |
| SOAR: flows, custom HTTP action packs, RBAC-gated Agent-to-SOAR, approvals and playbooks | No | Yes |
| Hunts: scheduled AI threat hunts, leads, escalations and sandboxed CLI AI harnesses (Claude Code, Codex, agy) | No | Yes |
| `pivt` ambient AI assistant, `nano/etch` parser-change impact auto-remediation and rule auto-tuning | No | Yes |
| Agent Lane: fast read-only lane for outside AI agents | No | Yes |
| Risk scoring and risk watchlists | No | Yes |
| Declarative BulkFeeds (official Spur IPv4/IPv6 feeds), IOC lists and custom enrichments | No | Yes |
| Evidence packs for auditors | No | Yes |
| SSO (OIDC: Okta, Entra ID, Google) and SCIM user sync | No | Yes |
| Object-store cold tiering (AWS S3, R2, GCS, Azure Blob, RustFS, MinIO) | No | Yes |
| Multi-VM high availability and Kubernetes (Helm chart) | No | Yes |
| Air-gapped installs | No | Yes |

An Open install can move to the Paid tier in place: run `scripts/nano convert --to enterprise` with the Paid package. To ask about a license, email [hello@nano.rs](mailto:hello@nano.rs). See [Deployment models](https://nano.rs/docs/concepts/deployment-models/) for the details.

**Official Agent Skills.** If your team uses Claude Code, Codex or Cursor, install our official skills directly from this repo (see [`skills/`](skills/README.md)):

```sh
npx skills add nano-rs/nano --skill nano-spool-cutover
npx skills add nano-rs/nano --skill nano-deploy
npx skills add nano-rs/nano --skill nano-agentlane
```

- [`nano-spool-cutover`](skills/nano-spool-cutover/SKILL.md): guided ClickHouse to `nano/spool` + `nano/etch` upgrade, 9-check preflight, lookup migration, parity check and rollback (asks before every change).
- [`nano-deploy`](skills/nano-deploy/SKILL.md): size, install and operate `nano/spool` or ClickHouse on your hosts.
- [`nano-agentlane`](skills/nano-agentlane/SKILL.md): read-only DuckDB SQL and nPL threat hunting over Agent Lane.

## Serve HTTPS

The default stack serves plain HTTP on port 80. To serve HTTPS, put your certificate chain and private key here:

```
config/nginx/ssl/fullchain.pem   # certificate (leaf + intermediates)
config/nginx/ssl/privkey.pem     # private key
```

Any source works: Let's Encrypt, your own CA, or a self-signed pair for testing (`./config/nginx/generate-ssl.sh`). Then run the installer again from `~/nano` with your HTTPS address and the TLS file:

```sh
cd ~/nano
NANO_BASE_URL=https://nano.example.com NANO_COMPOSE_OVERLAYS=docker-compose.tls.yml ./install.sh
```

The installer checks the certificate, saves both settings in `.env`, turns off plain-HTTP mode (`NANOSIEM_DEV_MODE=false`) so login cookies are marked `Secure`, and restarts the stack. nginx then serves HTTPS on 443 and sends port 80 to 443. See [`config/nginx/ssl/README.md`](./config/nginx/ssl/README.md).

## How it fits together

```
 log senders (HTTP · HEC · OTLP/HTTP · Direct OCSF · Vector mTLS · Syslog)
     |
     v
+-------------------------------+   ArcSwap (< 1 ms)   +------------------------+
|          nano/spool           | <------------------> |       nano/etch        |
|  in-process VRL 0.38 parse    |                      |  quarantine, 5-gate    |
|  BulkFeeds & EntityDir        |                      |  CEGIS synth & repair  |
|  WAL + .seg v3 (hot NVMe)     |                      +------------------------+
|  object store (cold tier)     |
+-------------------------------+
                      ^     ^
                      |     +-------------------+
                      |                         |
+------------+   +----------+            +--------------+
| PostgreSQL |<--| nano-api |            | nano-search  |  Gear 1 Rust SIMD
| rules,     |   |  :3000   |            |    :3002     |  Gear 2 DuckDB
| alerts,    |   +----------+            +--------------+
| users,     |        ^                         ^
| audit      |        |                         |
+------------+   +--------------------------------------+
                 |          nano-web (browser)          |
                 +--------------------------------------+
```

- **nano/spool** receives logs, parses them into OCSF 1.10.0 in-process, enriches them, stores columnar `.seg` v3 files (with optional object-store tiering) and serves event scans. Existing ClickHouse + Vector deployments remain supported alongside it.
- **nano/etch** catches unknown or drifted logs in quarantine, synthesizes/repairs VRL parsers through 5 OCSF 1.10.0 gates and hot-swaps revisions into `nano/spool` without restarting.
- **nano-api** handles rules, alerts, users and settings. Its API docs are at `/swagger-ui/` (sign in first).
- **nano-search** runs two-gear nPL queries and field stats across isolated detection, interactive and retro-hunt lanes.
- **nano-jobs** runs scheduled detections, enrichment syncs and Git repository syncs.

## Build from source

Use the [Quick start](#quick-start) if you just want to run nano. To work on the code you need Rust 1.100 or newer (`rust-toolchain.toml` pins it), Node 22 or newer, and PostgreSQL 16 to 18 (plus ClickHouse 26.3 LTS or newer only if building against the ClickHouse backend). See [CONTRIBUTING.md](./CONTRIBUTING.md) for the steps.

## Docs

- [Getting started with nano/spool and nano/etch](https://nano.rs/docs/getting-started/spool-and-etch/) (fresh installs and ClickHouse migration)
- [How nano/spool works](https://nano.rs/docs/concepts/nano-spool/) · [How nano/etch works](https://nano.rs/docs/concepts/nano-etch/)
- [Scale architecture and verified benchmarks](https://nano.rs/docs/concepts/scale-architecture/)
- [Release notes (v2.6.2)](https://nano.rs/docs/releases/v2-6-2/) · [ClickHouse cutover runbook](https://nano.rs/docs/releases/spool-cutover/)
- [Set up your first feed](https://nano.rs/docs/getting-started/first-feed/) · [Install with Docker Compose](https://nano.rs/docs/getting-started/install-compose/)
- [Integrations](https://nano.rs/docs/integrations/): every way to send logs in
- [Search commands (nPL)](https://nano.rs/docs/search-commands/) · [Detections](https://nano.rs/docs/user-guide/detections/) · [OCSF fields](https://nano.rs/docs/reference/ocsf-fields/)
- [Agent skills](https://nano.rs/docs/agents/skills/) for coding agents

## Related repositories

- [nano-rs/spool](https://github.com/nano-rs/spool): native OCSF 1.10.0 ingest, columnar `.seg` v3 storage and two-gear nPL query engine
- [nano-rs/etch](https://github.com/nano-rs/etch): autonomous OCSF 1.10.0 to VRL 0.38 parser compiler and 5-gate CEGIS drift healer
- [nano-rs/parsers](https://github.com/nano-rs/parsers): OCSF parsers for common log sources
- [nano-rs/rules](https://github.com/nano-rs/rules): detection rules you can import
- [nano-rs/nano-enrichments](https://github.com/nano-rs/nano-enrichments): the enrichment catalog behind the marketplace
- [nano-rs/nanodac](https://github.com/nano-rs/nanodac): manage detection rules as code in Git

## Community and contributing

- **Star this repo** if nano is useful to you. It helps other people find it.
- Ask questions and share what you built on [Discord](https://discord.gg/5rk8bwmkj7).
- See [open issues](https://github.com/nano-rs/nano/issues) for what people are working on.
- Report bugs and request features with the [issue templates](./.github/ISSUE_TEMPLATE/).
- Contributions are welcome under a contributor license agreement (CLA). See [CONTRIBUTING.md](./CONTRIBUTING.md) and [.github/ICLA.md](./.github/ICLA.md). nano is open core, so the CLA gives nano, LLC the right to also use your change in the paid edition.

## Security

Found a vulnerability? Please don't open a public issue. Email [security@nano.rs](mailto:security@nano.rs). See [SECURITY.md](./SECURITY.md) for the full policy.

## License

The code in this repository is licensed under the GNU Affero General Public License v3.0 or later. See [LICENSE](./LICENSE) and [LICENSING.md](./LICENSING.md). If AGPL doesn't fit how you use nano, a commercial license is available from [hello@nano.rs](mailto:hello@nano.rs).
