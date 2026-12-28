# =============================================================================
# Nano SIEM - Multi-stage Dockerfile
# =============================================================================
# Targets:
#   - api: The main REST API server (HTTP-only, no background jobs)
#   - search: The search microservice
#   - jobs: Background jobs service (detection, enrichment, tuning, cleanup)
#   - connector-runner: Pull-feed runner (NAN-4914; open core, no enterprise code)
#   - ocsf: Native nanostore OCSF 1.10.0 ingest/search/compactor server (`nano-spool`)
#
# Uses cargo-chef for dependency caching: dependencies are only recompiled
# when Cargo.toml/Cargo.lock change. Source-only changes rebuild in seconds.
# =============================================================================

# -----------------------------------------------------------------------------
# Base: Rust with cargo-chef and build tools (cached layer)
# -----------------------------------------------------------------------------
FROM rust:1.100.0-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS chef
ARG TARGETARCH

# NAN-5409: cargo-auditable embeds each binary's exact crate list (name, version,
# source; feature-resolved for that build) in a section of the binary, so syft,
# grype, trivy and the BuildKit SBOM attestation see the Rust dependencies of the
# shipped images. Pinned version, --locked. It wraps only workspace crates
# (RUSTC_WORKSPACE_WRAPPER), so the cooked dependency layer below stays cached.
RUN --mount=type=cache,id=cargo-registry-${TARGETARCH}-chef,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=cargo-git-${TARGETARCH}-chef,target=/usr/local/cargo/git,sharing=locked \
    cargo install cargo-chef --locked \
    && cargo install cargo-auditable --locked --version 0.7.7 \
    && apt-get update && apt-get install -y --no-install-recommends \
        pkg-config \
        mold \
    && rm -rf /var/lib/apt/lists/*

ENV RUSTFLAGS="-C link-arg=-fuse-ld=mold"
# Pin rustup to the digest-pinned base image's pre-installed toolchain so
# `rust-toolchain.toml` (`channel = "1.100"`) after `COPY . .` never triggers
# an unpinned rustup auto-install (e.g. 1.100.1) that busts `cargo chef cook`.
ENV RUSTUP_TOOLCHAIN=1.100.0
ENV RUSTUP_AUTO_INSTALL=0

WORKDIR /app

# -----------------------------------------------------------------------------
# Stage 1: Planner - Extract dependency recipe from source
# -----------------------------------------------------------------------------
FROM chef AS planner

COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# -----------------------------------------------------------------------------
# Stage 2a: API/Jobs Builder - Cook dependencies, then compile `nanosiem-api` bins
# -----------------------------------------------------------------------------
# NAN-6176: split from `builder-search` so building `api`/`jobs` never compiles
# `nanosiem-search`, and building `search` never compiles `nanosiem-api` or
# installs the Node wasm sandbox compiler. Stage name stays `builder` for
# compatibility with existing Dockerfile layout checks.
FROM chef AS builder

ARG TARGETARCH

# Edition flag (NAN-745). `enterprise` (default) compiles in the
# nanosiem-enterprise crate (cases, melod, notebooks, risk, incidents,
# tuning AI, custom + agent enrichment, AI siem health). `open` builds
# without it for the open-core release. Mirrors the frontend Vite default
# in nanosiem-web/Dockerfile.
ARG EDITION=enterprise
RUN test "$EDITION" = "enterprise" || test "$EDITION" = "open" \
    || (echo "Invalid EDITION='$EDITION' (expected 'enterprise' or 'open')" >&2 && exit 1)

# Cook dependencies (cached unless Cargo.toml/Cargo.lock change).
#
# Copy `.cargo/config.toml` and `vendor/` BEFORE `recipe.json` so:
#   1. `cargo chef cook` uses the exact same release profile (`lto = "thin"`,
#      `strip = true`, `incremental = false`) as `cargo auditable build` below
#      instead of rebuilding every crate from scratch once `COPY . .` lands;
#   2. `COPY .cargo` and `COPY vendor` stay BuildKit-cached across version bumps.
#
# NAN-2363: `/app/target` cache mount is strictly scoped per
# `(TARGETARCH, EDITION, STAGE)` (`id=nano-target-${TARGETARCH}-${EDITION}-api`)
# so an `open` build can never mount an `enterprise` target directory, and
# `cargo chef cook` is scoped with `-p nanosiem-api` so feature unification
# matches the build below. Persistent target mounts keep all ~600 precompiled
# crates.io dependencies (including `libduckdb-sys` C++) warm even when
# `auto-version` bumps `[workspace.package] version` in `recipe.json`.
COPY .cargo ./.cargo
# NAN-4983: the workspace [patch.crates-io] points at vendor/sqlx-core (NAN-4955);
# chef cook needs that path dependency present before the source copy.
COPY vendor ./vendor
COPY --from=planner /app/recipe.json recipe.json
RUN --mount=type=cache,id=cargo-registry-${TARGETARCH}-${EDITION}-api,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=cargo-git-${TARGETARCH}-${EDITION}-api,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=nano-target-${TARGETARCH}-${EDITION}-api,target=/app/target,sharing=locked \
    if [ "$EDITION" = "enterprise" ]; then \
        cargo chef cook --release --features enterprise -p nanosiem-api --recipe-path recipe.json; \
    else \
        cargo chef cook --release -p nanosiem-api --recipe-path recipe.json; \
    fi

# Air-gap bundle signing public key (NAN-1210). nanosiem-core/build.rs embeds
# this at compile time so verify_bundle trusts it; left empty -> the release
# guard refuses the dev placeholder (no bundles verify). Non-secret (it's the
# public half), passed as a build-arg from the build workflow. Declared after
# `cargo chef cook` so key changes do not bust the dependency cook layer.
ARG AIRGAP_BUNDLE_PUBLIC_KEY_HEX=""
ENV AIRGAP_BUNDLE_PUBLIC_KEY_HEX=${AIRGAP_BUNDLE_PUBLIC_KEY_HEX}

# Build application (only workspace + vendored path crates recompile; crates.io
# deps stay warm in the persistent BuildKit cache mount).
#
# The three `nanosiem-api` binaries are built in one invocation (sharing graph
# resolution and `libnanosiem_api`; thin LTO + `mold` per NAN-3450 keeps link
# RSS bounded). `nanosiem-search` is compiled in its own dedicated stage
# (`builder-search`) so API-only or Search-only builds compile only their own
# crate graph. Workspace and `vendor/*` path crates are cleaned from the
# persistent target mount before building so stale or backdated-mtime artifacts
# can never survive across commits, and compiled binaries are copied to `/out/`
# inside the same `RUN` step so zero multi-GB `/app/target` data enters any
# image layer.
#
# NOTE: Local Docker Desktop with a small VM may still OOM during thin-LTO link
# steps. If you hit "cannot allocate memory", either bump Docker Desktop's VM
# allocation to 6GB+ in Settings > Resources, or temporarily prepend
# `ENV CARGO_PROFILE_RELEASE_LTO=false` to the RUN command below.
COPY . .
# The stripped open-core mirror deliberately has no enterprise overlay. Keep
# the runtime mount source present there so one conditional, ephemeral mount
# can serve both editions without copying enterprise SQL into an open layer.
RUN mkdir -p /app/clickhouse-enterprise
# NAN-2363: `-p` is load-bearing, do not drop it. Without an explicit package,
# cargo selects EVERY workspace member and unifies features across the whole
# selection. `nanosiem-enterprise` is a member and declares
# `nanosiem-core = { features = ["enterprise"] }`, so an open build silently
# compiled nanosiem-core WITH the enterprise feature — every
# `#[cfg(feature = "enterprise")]` in core took the enterprise branch in
# open-edition images.
#
# It hid well: nanosiem-api's OWN feature was correctly off, so
# `/api/capabilities` reported `edition: "open"` while core was built as
# enterprise underneath. Caught on a tenant when an edition-aware string in
# siem_health rendered the enterprise variant (NAN-2357).
#
# nanosiem-jobs and clickhouse_migrator are [[bin]] targets of nanosiem-api
# (nanosiem-api/Cargo.toml:13-23), hence `-p nanosiem-api` for all three.
#
# `cargo auditable build` (NAN-5409): same build, plus the embedded crate list.
RUN --mount=type=cache,id=cargo-registry-${TARGETARCH}-${EDITION}-api,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=cargo-git-${TARGETARCH}-${EDITION}-api,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=nano-target-${TARGETARCH}-${EDITION}-api,target=/app/target,sharing=locked \
    set -eu; \
    mkdir -p /out; \
    cargo update --workspace --offline || cargo update --workspace; \
    cargo fetch --locked; \
    tree_out=$(cargo tree --workspace --depth 0 --prefix none --offline); \
    pkgs=$(printf '%s\n' "$tree_out" | awk 'NF && !seen[$1]++ {printf " -p %s", $1}'); \
    test -n "$pkgs" || { echo "error: failed to discover workspace packages" >&2; exit 1; }; \
    for vm in vendor/*/Cargo.toml; do \
        [ -f "$vm" ] || continue; \
        vpkg=$(awk -F'"' '/^name[[:space:]]*=/ {print $2; exit}' "$vm"); \
        [ -n "$vpkg" ] && pkgs="$pkgs -p $vpkg"; \
    done; \
    cargo clean --release --offline $pkgs; \
    rm -f /app/target/release/nanosiem-api /app/target/release/nanosiem-jobs /app/target/release/clickhouse_migrator; \
    if [ "$EDITION" = "enterprise" ]; then \
        cargo auditable build --release --locked --features enterprise -p nanosiem-api --bin nanosiem-api --bin nanosiem-jobs --bin clickhouse_migrator; \
    else \
        cargo auditable build --release --locked -p nanosiem-api --bin nanosiem-api --bin nanosiem-jobs --bin clickhouse_migrator; \
    fi; \
    cp /app/target/release/nanosiem-api /app/target/release/nanosiem-jobs /app/target/release/clickhouse_migrator /out/

# NAN-5094: the wasm sandbox's save-time compiler (enterprise only). Pinned
# Node plus the exact-pinned componentize-js worker go to /opt/nano-sandbox.
# The api and jobs stages copy that directory; in the open edition it stays
# empty. Customer code never runs in Node: it is compiled here and executed in
# the embedded wasmtime sandbox. See scripts/ci/install-node-sandbox-compiler.sh.
# (`TARGETARCH` is declared at the top of this stage.)
RUN mkdir -p /opt/nano-sandbox \
    && if [ "$EDITION" = "enterprise" ]; then \
        bash scripts/ci/install-node-sandbox-compiler.sh nanosiem-enterprise/sandbox-compiler /opt/nano-sandbox; \
    fi

# A lab may build a later candidate that carries one real migration without
# adding that fixture to the production migration tree. Both arguments are
# required, the fixture stays under scripts/tests, and release workflows leave
# both at their fail-closed defaults. Keep this after compilation so guarded
# and release-image proofs share the expensive Rust build layer.
ARG NANO_NON_RELEASE_BUILD=0
ARG NANO_LAB_UPGRADE_MIGRATION_FIXTURE=0
RUN case "$NANO_NON_RELEASE_BUILD:$NANO_LAB_UPGRADE_MIGRATION_FIXTURE" in \
      0:0) ;; \
      1:1) \
        cp scripts/tests/fixtures/upgrade/clickhouse/999999999lab_upgrade_probe.sql \
          clickhouse/999999999lab_upgrade_probe.sql \
        && printf 'non-release migration fixture\n' > clickhouse/.nano-test-upgrade-migration ;; \
      *) \
        echo "NANO_LAB_UPGRADE_MIGRATION_FIXTURE=1 requires NANO_NON_RELEASE_BUILD=1; all other combinations are refused" >&2; \
        exit 1 ;; \
    esac

# -----------------------------------------------------------------------------
# Stage 2b: Search Builder - Dedicated `-p nanosiem-search` compilation stage
# -----------------------------------------------------------------------------
# NAN-6176: compiles ONLY `nanosiem-search` (no `nanosiem-api`/`nanosiem-jobs`
# binaries, no Node wasm sandbox compiler) with its own edition-isolated cache
# mount (`id=nano-target-${TARGETARCH}-${EDITION}-search`, NAN-2363).
FROM chef AS builder-search

ARG TARGETARCH
ARG EDITION=enterprise
RUN test "$EDITION" = "enterprise" || test "$EDITION" = "open" \
    || (echo "Invalid EDITION='$EDITION' (expected 'enterprise' or 'open')" >&2 && exit 1)

COPY .cargo ./.cargo
COPY vendor ./vendor
COPY --from=planner /app/recipe.json recipe.json
RUN --mount=type=cache,id=cargo-registry-${TARGETARCH}-${EDITION}-search,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=cargo-git-${TARGETARCH}-${EDITION}-search,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=nano-target-${TARGETARCH}-${EDITION}-search,target=/app/target,sharing=locked \
    if [ "$EDITION" = "enterprise" ]; then \
        cargo chef cook --release --features enterprise -p nanosiem-search --recipe-path recipe.json; \
    else \
        cargo chef cook --release -p nanosiem-search --recipe-path recipe.json; \
    fi

ARG AIRGAP_BUNDLE_PUBLIC_KEY_HEX=""
ENV AIRGAP_BUNDLE_PUBLIC_KEY_HEX=${AIRGAP_BUNDLE_PUBLIC_KEY_HEX}

COPY . .
RUN --mount=type=cache,id=cargo-registry-${TARGETARCH}-${EDITION}-search,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=cargo-git-${TARGETARCH}-${EDITION}-search,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=nano-target-${TARGETARCH}-${EDITION}-search,target=/app/target,sharing=locked \
    set -eu; \
    mkdir -p /out; \
    cargo update --workspace --offline || cargo update --workspace; \
    cargo fetch --locked; \
    tree_out=$(cargo tree --workspace --depth 0 --prefix none --offline); \
    pkgs=$(printf '%s\n' "$tree_out" | awk 'NF && !seen[$1]++ {printf " -p %s", $1}'); \
    test -n "$pkgs" || { echo "error: failed to discover workspace packages" >&2; exit 1; }; \
    for vm in vendor/*/Cargo.toml; do \
        [ -f "$vm" ] || continue; \
        vpkg=$(awk -F'"' '/^name[[:space:]]*=/ {print $2; exit}' "$vm"); \
        [ -n "$vpkg" ] && pkgs="$pkgs -p $vpkg"; \
    done; \
    cargo clean --release --offline $pkgs; \
    rm -f /app/target/release/nanosiem-search; \
    if [ "$EDITION" = "enterprise" ]; then \
        cargo auditable build --release --locked --features enterprise -p nanosiem-search --bin nanosiem-search; \
    else \
        cargo auditable build --release --locked -p nanosiem-search --bin nanosiem-search; \
    fi; \
    cp /app/target/release/nanosiem-search /out/

ARG NANO_NON_RELEASE_BUILD=0
ARG NANO_LAB_UPGRADE_MIGRATION_FIXTURE=0
RUN case "$NANO_NON_RELEASE_BUILD:$NANO_LAB_UPGRADE_MIGRATION_FIXTURE" in \
      0:0) ;; \
      1:1) \
        cp scripts/tests/fixtures/upgrade/clickhouse/999999999lab_upgrade_probe.sql \
          clickhouse/999999999lab_upgrade_probe.sql \
        && printf 'non-release migration fixture\n' > clickhouse/.nano-test-upgrade-migration ;; \
      *) \
        echo "NANO_LAB_UPGRADE_MIGRATION_FIXTURE=1 requires NANO_NON_RELEASE_BUILD=1; all other combinations are refused" >&2; \
        exit 1 ;; \
    esac

# -----------------------------------------------------------------------------
# Stage 3: API Runtime
# -----------------------------------------------------------------------------
# NAN-5411: runtime stages run Debian 13 (trixie) slim, pinned by digest (bump
# tag and digest together). The bookworm builder's binaries need only
# libc/libm/libgcc_s, which trixie's newer glibc (2.41) serves; the runtime
# must never be older than the builder.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS api

# OCI image metadata. The `image.source` label is what binds the GHCR package
# to the nano-rs/nano open-core repo so it appears on the repo's Packages tab
# and on package pages. Only the open edition is published to GHCR (see workflow).
LABEL org.opencontainers.image.source="https://github.com/nano-rs/nano" \
      org.opencontainers.image.url="https://nano.rs" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.vendor="nano" \
      org.opencontainers.image.title="nano-api" \
      org.opencontainers.image.description="nano API server — REST API for the open-core SIEM"

WORKDIR /app

# Install runtime dependencies
RUN apt-get update && apt-get install -y \
    ca-certificates \
    wget \
    curl \
    git \
    libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

ARG EDITION=enterprise

# NAN-5094: wasm sandbox compiler (empty in the open edition). Custom
# enrichment and collector code runs in-process on the embedded wasm sandbox;
# there is no Deno in any image since 2.0.14 (NAN-5100).
COPY --from=builder /opt/nano-sandbox /opt/nano-sandbox

# Copy api binary and the standalone ClickHouse migrator (NAN-607).
# The api image hosts the migrator binary so the same image can be used as
# the entrypoint for the K8s pre-deploy Job / docker-compose `clickhouse-migrate`
# service — no separate image build / version drift between api and migrator.
COPY --from=builder /out/nanosiem-api /usr/local/bin/
COPY --from=builder /out/clickhouse_migrator /usr/local/bin/

# Upgrade coordinators use this immutable image capability marker to decide
# whether API mutations can be drained in place. Older source images lack it,
# so their API container is stopped as part of the exact durable writer plan.
RUN mkdir -p /usr/local/share/nano/capabilities \
    && touch /usr/local/share/nano/capabilities/backup-mutation-fence-v1

# Copy ClickHouse schema (init.sql + numbered migrations). The migrator reads
# numbered files from `./clickhouse/`; the api uses the same files for the
# startup schema-version check.
COPY --from=builder /app/clickhouse ./clickhouse
# Enterprise-only overlay: the builder directory is mounted read-only for this
# RUN and therefore never enters an open-edition layer. Enterprise images copy
# it into the final filesystem; open images assert that it remains absent.
RUN --mount=from=builder,source=/app/clickhouse-enterprise,target=/tmp/clickhouse-enterprise,ro \
    if [ "$EDITION" = "enterprise" ]; then \
      test -n "$(find /tmp/clickhouse-enterprise -maxdepth 1 -type f -name '*.sql' -print -quit)" \
      && cp -a /tmp/clickhouse-enterprise ./clickhouse-enterprise; \
    else \
      test ! -e ./clickhouse-enterprise; \
    fi

# Create non-root user with explicit UID for K8s runAsNonRoot validation
RUN useradd -r -u 999 -s /bin/false nanosiem

# Create writable directories for vector config staging, marketplace data, nanostore scratch,
# dedicated writable sovereign license witness dir, and canonical OCSF 1.10.0 parsers.
RUN mkdir -p /app/config/vector/staging \
             /app/config/vector/backup \
             /app/config/vector/credentials \
             /app/config/vector/sources/parsers \
             /app/config/vector/sources/configs \
             /app/vector-validation \
             /app/data \
             /var/cache/nanostore \
             /var/tmp/nanostore-scratch \
             /var/lib/nanosiem-license-witness \
             /var/lib/nano-license \
             /var/lib/nanosiem/enrichment_feeds \
             /etc/nanosiem/parsers \
    && chown -R nanosiem:nanosiem /app/config \
                                  /app/data \
                                  /app/vector-validation \
                                  /var/cache/nanostore \
                                  /var/tmp/nanostore-scratch \
                                  /var/lib/nanosiem-license-witness \
                                  /var/lib/nano-license \
                                  /var/lib/nanosiem \
                                  /etc/nanosiem/parsers

COPY --chown=nanosiem:nanosiem deploy/parsers-ocsf /etc/nanosiem/parsers

USER 999

EXPOSE 3000

ENV RUST_LOG=info
ENV API_HOST=0.0.0.0
ENV API_PORT=3000
ENV NANO_PARSERS_DIR=/etc/nanosiem/parsers
ENV MALLOC_ARENA_MAX=2

CMD ["nanosiem-api"]

# -----------------------------------------------------------------------------
# Stage 4: Search Runtime
# -----------------------------------------------------------------------------
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS search

LABEL org.opencontainers.image.source="https://github.com/nano-rs/nano" \
      org.opencontainers.image.url="https://nano.rs" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.vendor="nano" \
      org.opencontainers.image.title="nano-search" \
      org.opencontainers.image.description="nano search microservice — query execution against ClickHouse"

WORKDIR /app

# Install runtime dependencies (`libstdc++6` for embedded MIT DuckDB, `curl` for healthchecks)
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    wget \
    libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

# Copy binary from dedicated search builder
COPY --from=builder-search /out/nanosiem-search /usr/local/bin/

# Copy ClickHouse schema (init.sql + numbered migrations) for runtime schema management.
# PostgreSQL migrations are bundled into the binary by sqlx::migrate! at compile time,
# so they don't need to be on disk at runtime.
COPY --from=builder-search /app/clickhouse ./clickhouse

# Create non-root user with explicit UID for K8s runAsNonRoot validation
RUN useradd -r -u 999 -s /bin/false nanosiem \
    && mkdir -p /var/cache/nanostore /var/tmp/nanostore-scratch \
    && chown -R nanosiem:nanosiem /var/cache/nanostore /var/tmp/nanostore-scratch
USER 999

EXPOSE 3002

ENV RUST_LOG=info
ENV SEARCH_PORT=3002
ENV MALLOC_ARENA_MAX=2

CMD ["nanosiem-search"]

# -----------------------------------------------------------------------------
# Stage 5: Jobs Runtime (background tasks: detection, enrichment, tuning, cleanup)
# -----------------------------------------------------------------------------
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS jobs

LABEL org.opencontainers.image.source="https://github.com/nano-rs/nano" \
      org.opencontainers.image.url="https://nano.rs" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.vendor="nano" \
      org.opencontainers.image.title="nano-jobs" \
      org.opencontainers.image.description="nano background jobs — detection, enrichment, tuning, cleanup"

WORKDIR /app

# Install runtime dependencies
# Needs git for repo sync schedulers.
RUN apt-get update && apt-get install -y \
    ca-certificates \
    wget \
    curl \
    git \
    libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

ARG EDITION=enterprise

# NAN-5094: wasm sandbox compiler (empty in the open edition). Custom
# enrichment and collector code runs in-process on the embedded wasm sandbox;
# there is no Deno in any image since 2.0.14 (NAN-5100).
COPY --from=builder /opt/nano-sandbox /opt/nano-sandbox

# Copy binary from builder
COPY --from=builder /out/nanosiem-jobs /usr/local/bin/

# Copy ClickHouse schema (init.sql + numbered migrations) for runtime schema management.
# PostgreSQL migrations are bundled into the binary by sqlx::migrate! at compile time,
# so they don't need to be on disk at runtime.
COPY --from=builder /app/clickhouse ./clickhouse
# Enterprise jobs performs the same startup schema-version check as the API.
# Keep the closed overlay out of open layers by mounting it only for this RUN.
RUN --mount=from=builder,source=/app/clickhouse-enterprise,target=/tmp/clickhouse-enterprise,ro \
    if [ "$EDITION" = "enterprise" ]; then \
      test -n "$(find /tmp/clickhouse-enterprise -maxdepth 1 -type f -name '*.sql' -print -quit)" \
      && cp -a /tmp/clickhouse-enterprise ./clickhouse-enterprise; \
    else \
      test ! -e ./clickhouse-enterprise; \
    fi

# Create non-root user with explicit UID for K8s runAsNonRoot validation
RUN useradd -r -u 999 -s /bin/false nanosiem

# Jobs needs data dir for repo syncs/marketplace, nanostore scratch/cache, writable license witness dir,
# and bundled built-in OCSF parsers (for local nano/etch drift repair + meloD AI selection).
RUN mkdir -p /app/data \
             /var/cache/nanostore \
             /var/tmp/nanostore-scratch \
             /var/lib/nanosiem-license-witness \
             /var/lib/nano-license \
             /var/lib/nanosiem/enrichment_feeds \
             /etc/nanosiem/parsers \
    && chown -R nanosiem:nanosiem /app/data \
                                  /var/cache/nanostore \
                                  /var/tmp/nanostore-scratch \
                                  /var/lib/nanosiem-license-witness \
                                  /var/lib/nano-license \
                                  /var/lib/nanosiem \
                                  /etc/nanosiem/parsers

COPY --chown=nanosiem:nanosiem deploy/parsers-ocsf /etc/nanosiem/parsers

USER 999

EXPOSE 3001

ENV RUST_LOG=info
ENV JOBS_PORT=3001
ENV NANO_PARSERS_DIR=/etc/nanosiem/parsers
ENV MALLOC_ARENA_MAX=2

CMD ["nanosiem-jobs"]

# -----------------------------------------------------------------------------
# Stage 6: Connector runner (NAN-4914 phase 4) — pull feeds
# -----------------------------------------------------------------------------
# Its own open-only cargo invocation: nano-connector has no enterprise
# feature, so the image is identical for both editions. One binary: the
# runner re-execs itself as the sandboxed VRL worker (`vrl-worker`).
FROM chef AS connector-builder
ARG TARGETARCH
ARG EDITION=enterprise
RUN test "$EDITION" = "enterprise" || test "$EDITION" = "open" \
    || (echo "Invalid EDITION='$EDITION' (expected 'enterprise' or 'open')" >&2 && exit 1)
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang \
    && rm -rf /var/lib/apt/lists/*
COPY .cargo ./.cargo
COPY vendor ./vendor
COPY --from=planner /app/recipe.json recipe.json
RUN --mount=type=cache,id=cargo-registry-${TARGETARCH}-${EDITION}-connector,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=cargo-git-${TARGETARCH}-${EDITION}-connector,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=nano-target-${TARGETARCH}-${EDITION}-connector,target=/app/target,sharing=locked \
    cargo chef cook --release --recipe-path recipe.json -p nano-connector
COPY . .
# The open-core tree is stripped of the nanosiem-enterprise workspace member,
# so its Cargo.lock still lists that member and the deps only it pulled in.
# Prune those stale workspace entries (`-w` never bumps a dependency version),
# fetch any missing locked crates if the registry mount was cold/GC'd, clean
# workspace + vendored path crates, then keep --locked so any other drift still
# fails the build. A no-op for the source tree.
RUN --mount=type=cache,id=cargo-registry-${TARGETARCH}-${EDITION}-connector,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=cargo-git-${TARGETARCH}-${EDITION}-connector,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=nano-target-${TARGETARCH}-${EDITION}-connector,target=/app/target,sharing=locked \
    set -eu; \
    mkdir -p /out; \
    cargo update --workspace --offline || cargo update --workspace; \
    cargo fetch --locked; \
    tree_out=$(cargo tree --workspace --depth 0 --prefix none --offline); \
    pkgs=$(printf '%s\n' "$tree_out" | awk 'NF && !seen[$1]++ {printf " -p %s", $1}'); \
    test -n "$pkgs" || { echo "error: failed to discover workspace packages" >&2; exit 1; }; \
    for vm in vendor/*/Cargo.toml; do \
        [ -f "$vm" ] || continue; \
        vpkg=$(awk -F'"' '/^name[[:space:]]*=/ {print $2; exit}' "$vm"); \
        [ -n "$vpkg" ] && pkgs="$pkgs -p $vpkg"; \
    done; \
    cargo clean --release --offline $pkgs; \
    rm -f /app/target/release/nano-connector-runner; \
    cargo auditable build --release --locked -p nano-connector --bin nano-connector-runner; \
    cp /app/target/release/nano-connector-runner /out/

FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS connector-runner

LABEL org.opencontainers.image.source="https://github.com/nano-rs/nano" \
      org.opencontainers.image.url="https://nano.rs" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.vendor="nano" \
      org.opencontainers.image.title="nano-connector-runner" \
      org.opencontainers.image.description="nano pull-feed runner — scheduled SaaS audit-log collectors delivering through HEC"

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 999 -s /bin/false nanosiem \
    && mkdir -p /run/nano-connector && chown 999:999 /run/nano-connector

COPY --from=connector-builder /out/nano-connector-runner /usr/local/bin/

USER 999
ENV RUST_LOG=info
ENV MALLOC_ARENA_MAX=2
ENTRYPOINT ["/usr/local/bin/nano-connector-runner"]

# -----------------------------------------------------------------------------
# Stage 7: Native nanostore OCSF server (`nano-spool`, NAN-6034)
# -----------------------------------------------------------------------------
# Open-core binary serving `--role all | ingest | search | compactor`. Scoped
# explicitly with `-p nano-spool` so workspace feature unification never
# pulls in enterprise features (NAN-2363).
FROM chef AS ocsf-builder
ARG TARGETARCH
ARG EDITION=enterprise
RUN test "$EDITION" = "enterprise" || test "$EDITION" = "open" \
    || (echo "Invalid EDITION='$EDITION' (expected 'enterprise' or 'open')" >&2 && exit 1)
COPY .cargo ./.cargo
COPY vendor ./vendor
COPY --from=planner /app/recipe.json recipe.json
RUN --mount=type=cache,id=cargo-registry-${TARGETARCH}-${EDITION}-ocsf,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=cargo-git-${TARGETARCH}-${EDITION}-ocsf,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=nano-target-${TARGETARCH}-${EDITION}-ocsf,target=/app/target,sharing=locked \
    cargo chef cook --release --recipe-path recipe.json -p nano-spool
COPY . .
RUN --mount=type=cache,id=cargo-registry-${TARGETARCH}-${EDITION}-ocsf,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=cargo-git-${TARGETARCH}-${EDITION}-ocsf,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=nano-target-${TARGETARCH}-${EDITION}-ocsf,target=/app/target,sharing=locked \
    set -eu; \
    mkdir -p /out; \
    cargo update --workspace --offline || cargo update --workspace; \
    cargo fetch --locked; \
    tree_out=$(cargo tree --workspace --depth 0 --prefix none --offline); \
    pkgs=$(printf '%s\n' "$tree_out" | awk 'NF && !seen[$1]++ {printf " -p %s", $1}'); \
    test -n "$pkgs" || { echo "error: failed to discover workspace packages" >&2; exit 1; }; \
    for vm in vendor/*/Cargo.toml; do \
        [ -f "$vm" ] || continue; \
        vpkg=$(awk -F'"' '/^name[[:space:]]*=/ {print $2; exit}' "$vm"); \
        [ -n "$vpkg" ] && pkgs="$pkgs -p $vpkg"; \
    done; \
    cargo clean --release --offline $pkgs; \
    rm -f /app/target/release/nano-spool; \
    cargo auditable build --release --locked -p nano-spool --bin nano-spool; \
    cp /app/target/release/nano-spool /out/

FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS ocsf

LABEL org.opencontainers.image.source="https://github.com/nano-rs/nano" \
      org.opencontainers.image.url="https://nano.rs" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.vendor="nano" \
      org.opencontainers.image.title="nano-ocsf" \
      org.opencontainers.image.description="nano native OCSF 1.10.0 nanostore server (ingest, columnar storage, compaction, Tier-0 signals, OTLP, ocsf-forge)"

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 999 -s /bin/false nanosiem \
    && mkdir -p /var/lib/nanostore \
                /var/lib/nanostore-wal \
                /var/lib/nanostore-compactor \
                /var/cache/nanostore \
                /var/tmp/nanostore-scratch \
                /var/lib/nanosiem/enrichment_feeds \
                /etc/nanosiem/parsers \
    && chown -R nanosiem:nanosiem /var/lib/nanostore \
                                  /var/lib/nanostore-wal \
                                  /var/lib/nanostore-compactor \
                                  /var/cache/nanostore \
                                  /var/tmp/nanostore-scratch \
                                  /var/lib/nanosiem \
                                  /etc/nanosiem/parsers

COPY --from=ocsf-builder /out/nano-spool /usr/local/bin/nano-spool
COPY --chown=nanosiem:nanosiem deploy/parsers-ocsf /etc/nanosiem/parsers

USER 999

EXPOSE 18080 18081

ENV RUST_LOG=info
ENV NANO_PARSERS_DIR=/etc/nanosiem/parsers
# Keep glibc arenas bounded to protect DuckDB/C++ RSS on search & single-VM pods; nano-spool's
# thread-local `zstd_pool` reuses `ZSTD_CCtx`/`ZSTD_DCtx` per thread so zstd no longer contends on
# glibc arenas (NAN-6232).
ENV MALLOC_ARENA_MAX=2

ENTRYPOINT ["/usr/local/bin/nano-spool"]
CMD ["serve", "--role", "all", "--addr", "0.0.0.0:18080", "--out-dir", "/var/lib/nanostore", "--parsers-dir", "/etc/nanosiem/parsers"]

# -----------------------------------------------------------------------------
# nano-backup: scheduled backups (NAN-5204), opt-in `backup` Compose profile.
# -----------------------------------------------------------------------------
# Based on the exact PostgreSQL image the stack runs (same digest as
# docker-compose.opensource.yml), so pg_dump matches the server major. The
# service has no Docker socket: it dumps PostgreSQL over the network as the
# dedicated read-only `nano_backup` role, reads the lookup-table rows through
# ClickHouse SQL as the least-privilege `nano_backup` ClickHouse user, and
# reads .env / certificates from a read-only mount of the install directory.
FROM postgres:17@sha256:846a7ddaa67a4b354ae1d21087b683901aa6113a4ed626d3787cfbf6c85e3e07 AS backup

LABEL org.opencontainers.image.source="https://github.com/nano-rs/nano" \
      org.opencontainers.image.description="nano scheduled backups: PostgreSQL + configuration + lookup tables to a path or S3-compatible bucket"

RUN apt-get update && apt-get install -y --no-install-recommends python3 openssl ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/*

COPY scripts/nano-backup-scheduler.py scripts/nano-manifest.py /opt/nano-backup/
RUN printf '#!/bin/sh\nexec python3 -I /opt/nano-backup/nano-backup-scheduler.py "$@"\n' > /usr/local/bin/nano-backup \
    && chmod 0755 /usr/local/bin/nano-backup /opt/nano-backup/*.py

# Compose runs it as the install owner's uid:gid (it must read the 0600 .env).
USER 999
ENTRYPOINT ["/usr/local/bin/nano-backup"]
CMD ["--install-dir", "/install", "serve"]
