# Changelog

## Unreleased

### Security

**Read before you upgrade (NAN-6322).** New installs are closed by default. Upgrades keep what
works today and print a warning, except where this list says otherwise.

- **See what affects you first (NAN-6339):** `scripts/nano upgrade-check` lists what this version
  changes for your own installation, what to do, and how to go back. It only reads. The upgrade dry
  run and `install.sh` print it too. For Kubernetes, see "What changes for your installation" in
  `docs/administration/upgrades.md`.
- **Kubernetes, `deploy/helm/nanosiem` with the GKE preset:** the edge speaks plain HTTP and is no
  longer published on a load balancer. `helm upgrade` keeps a load balancer you already have and
  warns. To close it, turn on `ingress` with TLS and move users to it, turn on the new
  `ingestIngress` with TLS and move log senders to it, then set
  `edge.keepExistingLoadBalancer=false`. **GitOps tools and `helm template` cannot see the running
  service:** set `edge.serviceType=LoadBalancer` before you upgrade if you still need it.
- **Legacy manifests in `deploy/k8s`:** the Vector native port (6000) had no login. It now
  listens inside the pod only. Plain manifests cannot detect an upgrade: if senders still use the
  port, add the `vector/open-native-listener` component first. See `deploy/k8s/README.md`.
- **Legacy AWS ClickHouse setup:** new load balancers are internal. The setup script leaves public
  ones as they are and warns.
- **IP allowlist and audit log** (nanostore Compose and Helm): nano now sees the real
  address of each user, not the address of its own proxy. If your allowlist holds the proxy or pod
  address, **add your users' real addresses before you upgrade**, or they are locked out. If a
  TLS Ingress is in front of nano on Helm, also set `nano.trustedProxyCidrs` (`nano` chart) or
  `edge.trustedProxyCidrs` (`nanosiem` chart). To get back in:
  `NANO_IP_ALLOWLIST_DISABLED=true` in `.env`, then `scripts/nano restart`. With Helm:
  `nano.ipAllowlistDisabled=true` (`nano` chart) or `ipAllowlistDisabled=true` (`nanosiem` chart).
- **Docker Compose: check `.env` for `NANO_IP_ALLOWLIST_DISABLED` before you upgrade (NAN-6347).**
  Up to v2.7.6 this line did nothing. Now `true` or `1` turns the IP allowlist off, and any address
  can reach nano. Remove the line if you want to keep the allowlist. `install.sh`,
  `scripts/nano upgrade` and `scripts/nano restart` warn when the line turns it off.
- **Hosted enclaves on Cloudflare:** an enclave's own IP allowlist did not limit anyone before. Now it
  is enforced if it holds any real address, so check it before you upgrade. A list with only
  loopback addresses (`127.0.0.1`) is not enforced, and nano logs a warning. If a customer is locked
  out, an operator can turn the list off for that enclave. See "Getting back in" in
  `docs/administration/ip-allowlist.md`.
- **Agent worker (Helm):** DNS is closed unless the worker needs to look up a name. It stays open,
  with a warning, when the chart cannot tell. That is so with GitOps tools and `helm template`, and
  on a first install without `secrets.existingSecret`, where the next upgrade closes it. Set
  `agentWorker.egress.allowClusterDns` to choose yourself.
- **OCSF content converter:** customer VRL runs without your environment variables. Only functions
  known to work on the event alone are run. Pass `--vector-docker` to run the others in a sandbox.
- **MSSP:** ending an access grant now reaches sleeping customers, and is retried until it is
  delivered. Rolling back a content pack needs the same access as rolling it out.
- **Support bundle:** more kinds of keys and passwords are removed.

### Fixed

- **New `install.sh --engine spool` installs on Linux stopped at start (NAN-6340).** nano-spool runs
  as its own user (uid 999) and could not read the private key for port 6000
  (`config/vector-native/server.key`), so it took in no logs. Each start now gives that file
  group 999 and mode `0640`, so nano-spool can read it. If your host already has a group with id 999,
  its members can read the key too. You do not need `sudo`, and the user who installed nano keeps the
  file. `scripts/nano restore` does the same for the key it writes. If an install failed this way,
  extract the new release over it and run `install.sh` again.
  **To stay on v2.7.6:** run these commands in the install directory, then run `install.sh` again. Do
  the same again each time the installer issues a new port 6000 certificate.

  ```bash
  docker run --rm --user 0 --entrypoint chgrp -v "$PWD/config/vector-native:/k" \
    ghcr.io/nano-rs/nano-ocsf:2.7.6 999 /k/server.key
  chmod 640 config/vector-native/server.key   # as the user who owns the file
  ```

### Changed

- **Logs:** the detection engine moved to its own crate. Its log lines now have the target
  `nanosiem_rules::...` instead of `nanosiem_core::...`. If you set `RUST_LOG` or a log search
  with `nanosiem_core`, add `nanosiem_rules`. Sentry issues grouped by source file may appear
  once more as new. Nothing else changes.
- **Change in behavior — Full-lifecycle autonomous SOC defaults (AI-configured deployments):**
  Deployments with a configured AI provider now run the full autonomous SOC loop out of the box
  instead of requiring separate opt-ins across each subsystem:
  - **Hunts:** New and untouched default hunts now open cases directly on verified reviewer
    escalations (`escalation_mode = 'case'`, `judge_escalation_enabled = true`, day-1
    `judge_escalation_calibration_gate = false` with full citation verification and live
    calibration telemetry) and enable hunt-authored live agent detections
    (`agent_detections_enabled = true`). Operators can still switch any hunt to `notify`/`off` or
    opt into the strict 20-sample / 90% precision calibration gate via
    `POST /api/hunts/{id}/escalation-mode`.
  - **Auto-Tuning:** Detection rules with auto-tuning enabled now default to
    `auto_apply_enabled = true` (retaining validation proof, true-positive preservation,
    critical-rule protection, 7-day auto-revert, and notification-bell alerts). Toggle per-rule in
    Rule Editor or globally in **Settings → AI Tuning**.
  - **Case Auto-Investigation:** `case_auto_investigate_enabled` now defaults to `true` so new
    cases are automatically triaged into their case notebook. Toggle in **Settings → Cases**.
  - **nano/etch Auto-Heal:** Defaults now enable configured AI synthesis
    (`etch_auto_heal_use_ai = true`) and verified `pivt` auto-migration for breaking parser drift
    (`etch_auto_heal_impact_policy = 'pivt_auto_migrate'`, `etch_auto_heal_pivt_auto_migrate = true`).
    Toggle in **Settings → Parser Auto-Heal**.
  - **Zero impact when AI is not configured:** All autonomous loops check AI provider availability
    before executing. Deployments without an AI provider continue to operate identically with no
    errors, no background AI retries, and `$0` deterministic offline Etch synthesis.
- nanostore: all query engines now share one set of comparison rules (numbers compare as
  numbers, text ignores case, lists match any element), and regular expressions are
  case-insensitive by default; write `(?-i)` for a case-sensitive match. See
  [nanostore query semantics](docs/releases/nanostore-query-semantics.md).

### Ingest security (NAN-6309)

- **Hosted ingest tokens:** a token made for one source always stores events under that source,
  whatever the sender says. The name the sender gave is kept in `unmapped.claimed_source_type`.
  Only direct-OCSF tokens may use `/v1/direct-ocsf`; others get a 403, as nanostore already did.
  **Check hosted tokens before you deploy the Worker:** the mode of a token cannot be changed, so
  for each sender that posts to `/v1/direct-ocsf` with a standard token, create a token with
  `ingest_mode` `direct_ocsf` and put it in the sender first.
- **Install token:** an install token that an admin switched off is now refused by nanostore at once,
  with a 401, as Vector already did. New installations also refuse an install token
  (`VECTOR_AUTH_TOKEN`) that is publicly known, or that is in strict mode and not bound to a source.
  Upgraded installations keep accepting such a token on nanostore in this release, so your senders
  keep working, and System Health shows a warning. **A later release will refuse it.** To prepare,
  set a new random token, or bind the token to its source on Log Sources > Credentials. If nano's
  own services use the same token as your senders, set a separate `NANO_INGEST_TOKEN`; until then a
  switched-off token keeps working and a warning is logged.
- **Parsers:** a parser may not set a user, host or address field to a fixed value. Stored parsers
  that do this keep working and log a warning until you next edit them.
- **Syslog:** events handled by your own pipeline no longer get the syslog host or structured data
  added afterwards. Map them in the pipeline if you need them.
- **Limits:** a Vector push whose summary metrics expand past 512 MiB is refused, and Vector drops
  that batch and counts an error. If you see this, send smaller batches: lower `batch.max_bytes` or
  `batch.max_events` on the Vector sink. nano keeps at most
  256 parser drafts per tenant, and fewer when they are large; the oldest go first.

## 2.0.0

nano v2.0.0 is the first v2 release. It makes OCSF the default schema for new
installations, adds signed and journaled compose upgrades, and adds
supported enterprise deployment paths for Kubernetes and role-split sovereign
VMs.

See the [v2.0.0 release notes](docs/releases/v2.0.0.md) and the
[v0.1.x to v2.0.0 upgrade guide](docs/administration/upgrade-v2.md) before
changing an existing deployment.

### Added

- OCSF-first storage and field discovery for new installations, including the
  version-agnostic OCSF store and OCSF content validation.
- Enterprise SOAR playbooks, approvals, schedules, case triggers, connection
  scoping, run traces, and customer notification actions.
- Pipelines with draft, preview, live-tap, deployment, and rollback workflows.
- Source-bound ingest tokens, a unified source setup flow, connector pull feeds,
  and separate app and ingest frontends.
- Search background jobs, shared in-flight work, admission control, expanded
  nPL correctness coverage, and updated search workflows.
- IOC lists, platform-delivered enrichment feeds, identity feeds, risk
  watchlists, and risk explanation views.
- A Helm chart for enterprise Kubernetes and an enterprise role-split compose
  installer for sovereign VMs.
- Encrypted, signed backup and restore tooling for compose installations.
- Ed25519-signed offline release bundles and a dry-run, journaled `nano upgrade`
  coordinator for single-node and role-split compose installations.
- Resource autosizing for compose installations, ingest watchdogs, multi-ingest
  load-balancer coordination, and an optional tenant-health OTLP exporter.

### Changed

- ClickHouse is updated from the v0.1.703 26.4/26.5 deployments to 26.10.3.7.
  v2 enforces the matching configuration, migration, and CPU preflights.
- New installs default to OCSF. The installer still offers UDM, and existing
  UDM installations remain on their recorded schema profile. v2 does not
  automatically backfill, switch, or delete UDM data; `UDM-RETIREMENT.md`
  describes a future retirement plan rather than shipped cutover behavior.
- Base search and piped `search` now evaluate `OR` before explicit or implicit
  `AND`. Parenthesize existing queries whose intended grouping differs.
- Rule promote and demote requests accept an `expected_mode` guard. The field is
  optional for legacy callers in v2.0.0, but bodyless requests are deprecated.
- Kubernetes uses separate app and ingest Gateways by default. The legacy
  ingress compatibility mode is deprecated.

### Security and operations

- First-party images and third-party runtime images are digest-pinned in release
  artifacts.
- Audit events are durable across ClickHouse outages, credential keys can be
  rotated online, and sensitive service metrics require authentication when
  exposed beyond loopback.
- Role-split private traffic uses TLS by default and requires staged key
  material plus explicit firewall rules.
- ClickHouse and Keeper roles require AVX2 on x86-64. The v2 upgrade policy also
  requires at least 8 GiB RAM and 100 GiB free disk for a compose upgrade.

### Breaking changes

- `NANO_VERSION` is required for release compose files. There is no `latest`
  tag; use the exact value `2.0.0`.
- The only direct supported v0.1.x source for a v2.0.0 compose upgrade is
  `v0.1.703`.
- The new-install schema default changes from UDM to OCSF. UDM remains
  selectable; an operator must choose it explicitly for a new UDM install.
- New rule-lifecycle integrations must send `expected_mode`; a stale value
  returns `409 Conflict` without changing the rule.
- Enabling tenant-health export requires a dedicated receiver-scoped health
  token. The deployment license token is never used as a fallback.
- Role-split installs require private TLS unless an explicit test-only plaintext
  mode is selected, and Docker-published ports require `DOCKER-USER` filtering
  in addition to normal host firewall rules.
- Kubernetes schema migrations are forward-only. `helm rollback` is not a
  supported way to cross a schema-changing release.
