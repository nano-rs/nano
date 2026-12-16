# Dynamic Forge Profiles (`forge-profiles`)

Declarative YAML profiles that extend `ocsf-forge`'s wire-format unwrapping, OCSF 1.10.0 class scoring, and field-mapping hints **without upgrading the SIEM binary**.

## Sync Sources (Precedence: Local > Remote > Built-in)
1. **Built-in baseline**: Bundled inside `ocsf-forge` for day-1 air-gapped operation.
2. **Remote sync (`POST /api/parsers/forge/profiles/sync`)**:
   - **GitHub repository**: e.g. `https://github.com/nano-rs/forge-profiles` (fetches `*.yaml` / `*.yml` via GitHub Contents API with SSRF & size guards).
   - **Bundle URL (`app.nano.rs` or mirror)**: JSON or YAML `ForgeProfileBundle` (`{ "schema_version": 1, "revision": "...", "profiles": [...] }`).
3. **Local drop-in directory (`NANO_FORGE_PROFILES_DIR`)**: Drop any `*.yaml` file and trigger `POST /api/parsers/forge/profiles/sync` with `{ "local_only": true }` for instant atomic hot-reload.

## Security Model
- Profiles are **strictly declarative data**, with zero executable VRL or arbitrary code.
- Every regex is compiled with a `256 KiB` DFA/AST size cap to prevent ReDoS.
- Every generated parser still passes all **5 OCSF 1.10.0 verification gates** before promotion.
