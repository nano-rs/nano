# Vendored crates

`[patch.crates-io]` in the workspace `Cargo.toml` points at these.

- `sqlx-core` 0.9.0 (crates.io, MIT OR Apache-2.0), unmodified except
  `src/net/socket/mod.rs::connect_tcp` (tokio path):
  - opt-in client TCP keepalive via `NANO_SQLX_TCP_KEEPALIVE_SECS` (NAN-4949,
    ported by NAN-4955), plus the `socket2` dependency it needs. With the
    variable unset (every service but the platform feed publisher) behaviour
    is identical to upstream;
  - `TCP_NODELAY` is set again. sqlx 0.8.6 set it; 0.9.0 stopped, which would
    put every PG round trip behind Nagle (NAN-5412).

  The NAN-5214 `NotValidForNameContext` fix in
  `src/net/tls/tls_rustls.rs::NoHostnameTlsVerifier` is upstream as of 0.9.0
  and no longer a local change.

- `src/net/tls/tls_rustls.rs::handshake`:
  - prefers `rustls::crypto::CryptoProvider::get_default().cloned()` before
    falling back to the feature-selected `default_provider()`, and passes that
    provider to `WebPkiServerVerifier::builder_with_provider(...)` so
    PostgreSQL TLS honors the workspace's Phase 1 Hybrid PQC provider
    (`X25519MLKEM768`) and its `NANO_TLS_POST_QUANTUM=false` escape hatch.

- `vrl` 0.38.0 (crates.io, MPL-2.0), changed to compile faster (NAN-6180).
  Upstream clones the whole type state for every function argument and then
  compares the copies, so a parser with many locals compiled in time
  proportional to their number times its calls. What the compiler accepts,
  reports and returns is unchanged, except for `alias_sources` below. Changed files:
  - `src/compiler/state.rs`: locals and the event type sit behind an `Arc`;
    comparing or merging two copies of the same `Arc` does no work;
  - `src/value/kind.rs`, `src/value/kind/collection.rs` and
    `src/value/kind/collection/unknown.rs`: `Kind::eq` compares structure first
    and builds canonical copies only when the structures differ. `kind.rs` also
    has tests that this agrees with upstream's comparison.
  - `src/stdlib/parse_groks.rs`: the `alias_sources` argument, which reads files
    from the host, is always refused (NAN-6314). Upstream refuses it only with
    `enable_system_functions` off, and the `stdlib` feature turns that on.
    `parse_groks_cannot_read_host_files*` in `ocsf-forge` and
    `nanosiem-parsers` fail when this change is lost;
  - `Cargo.toml`: rustc warnings are allowed, not denied, as Cargo does for a
    crates.io dependency.

  One behavior differs from upstream (NAN-6313): `parse_xml` returns an error
  when elements are nested more than 64 levels deep
  (`src/parsing/xml.rs::MAX_XML_DEPTH`). Upstream calls itself once per level,
  so a small hostile document overflows the stack and aborts the process. Keep
  this when moving to a newer VRL.

  Repository tooling (`docs/`, `scripts/`, `.github/`, lint configs) is left
  out. The changed files stay under MPL-2.0, and every public mirror ships this
  directory. VRL's own tests need a copy outside this workspace:

  ```bash
  rsync -a --exclude target vendor/vrl/ "$SCRATCH/vrl/"
  printf '\n[workspace]\n' >> "$SCRATCH/vrl/Cargo.toml"
  (cd "$SCRATCH/vrl" && cargo test --lib --tests)
  ```

  When moving to a newer VRL, re-apply the change and confirm that
  `ocsf-forge/benchmarks/etch-perf.sh --only fingerprint` prints the same lines
  before and after it.
