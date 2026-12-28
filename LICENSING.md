# Licensing

This repository is **dual-licensed**. The license that applies to a given
file is declared via an SPDX-License-Identifier comment at the top of that
file, and Cargo package manifests declare their package-level license in
`Cargo.toml`:

| Identifier | Where it appears | Applies to | License text |
|---|---|---|---|
| `AGPL-3.0-or-later` | Source SPDX headers & open `Cargo.toml` manifests | The open-core engine | [`LICENSE`](./LICENSE) |
| `LicenseRef-NanoSIEM-Enterprise` | Source SPDX headers (canonical enterprise source marker enforced by `tools/check-mirror-enterprise-strip.py`) | Proprietary enterprise source files (whole enterprise crates and enterprise-gated modules inside open crates) | not redistributable |
| `LicenseRef-NanoProprietary` | Legacy source SPDX headers on select MSSP/enclave modules | Proprietary enterprise/MSSP source files | not redistributable |
| `LicenseRef-nano-proprietary` | Cargo package manifests (`Cargo.toml`) & release SBOMs | Proprietary enterprise crates (`nanosiem-enterprise`, `nanosiem-cases`, `nanosiem-hunts`, `nanosiem-soar`, `nanosiem-risk`, `nanosiem-melod`) | not redistributable |

## What's AGPL-3.0-or-later

The default for this repository. Everything under `nanosiem-query/`,
`nanosiem-core/`, `nanosiem-behavior/`, `nanosiem-rules/`, `nanosiem-parsers/`,
`nanosiem-api-lib/`, `nanosiem-search/`, `nanosiem-api/`,
`nanosiem-web/src/` (except `enterprise/` and `mssp/`), and the open-source
tools — excluding the proprietary enterprise-gated files listed below — is
licensed under the GNU Affero General Public License v3.0 or later. The full
text is in [`LICENSE`](./LICENSE).

If you contribute to AGPL portions, your contribution is accepted under
AGPL-3.0-or-later via the [contributor license agreement](./.github/ICLA.md).

## What's proprietary

Proprietary code owned by nano, LLC is **not** licensed under AGPL-3.0. It is
conditionally compiled — only included in the enterprise build
(`cargo build --features enterprise`, `VITE_EDITION=enterprise`) — and stripped
in full before publishing the open-core mirror (`tools/sync-to-nano-mirror.sh`,
verified by `tools/check-mirror-enterprise-strip.py`):

**Whole proprietary directories:**

- `nanosiem-enterprise/` — the enterprise extensions & handlers crate
- `nanosiem-cases/` — the case management domain crate
- `nanosiem-hunts/` — the Active Hunter threat hunts domain crate
- `nanosiem-soar/` — the enterprise SOAR engine crate
- `nanosiem-risk/` — the enterprise risk analytics crate
- `nanosiem-melod/` — the enterprise meloD/pivt AI engine & Agent Lane crate
- `nano-mssp/` — the MSSP control-plane crate
- `nanosiem-web/src/enterprise/`, `nanosiem-web/src/mssp/`, `nanosiem-web/dev/hunts-mock/` — enterprise and MSSP frontend code
- `migrations/postgres-enterprise/`, `clickhouse-enterprise/` — enterprise schema overlays

**Proprietary enterprise-gated files embedded in otherwise open crates:**

A small number of `#[cfg(feature = "enterprise")]` adapter and feature modules
live inside otherwise AGPL crates (for example `nanosiem-api-lib/src/case_error_impls.rs`,
`nanosiem-api-lib/src/hunt_error_impls.rs`, and `nanosiem-api-lib/src/soar_error_impls.rs`,
which exist in `nanosiem-api-lib` due to Rust's orphan rule, as well as
enterprise-gated modules under `nanosiem-core/`, `nanosiem-rules/`,
`nanosiem-api/`, and `nanosiem-search/`). Each carries
`// SPDX-License-Identifier: LicenseRef-NanoSIEM-Enterprise` in its header and
is stripped by `tools/sync-to-nano-mirror.sh`;
`tools/check-mirror-enterprise-strip.py` fails the mirror build if any
enterprise-gated or `LicenseRef-NanoSIEM-Enterprise`-marked file survives.

The six proprietary enterprise crates (`nanosiem-enterprise`,
`nanosiem-cases`, `nanosiem-hunts`, `nanosiem-soar`, `nanosiem-risk`,
`nanosiem-melod`) declare
`license = "LicenseRef-nano-proprietary"` in `Cargo.toml` (manifest/SBOM
identifier), while their source files carry
`SPDX-License-Identifier: LicenseRef-NanoSIEM-Enterprise` (or legacy
`LicenseRef-NanoProprietary`). `tools/apply-spdx-headers.py` excludes the whole
enterprise crate and frontend directories from the AGPL-header sweep and skips
any file that already carries an SPDX header.

The presence of proprietary code in this repository **does not** affect the
AGPL licensing of the rest of the codebase. AGPL permits other code in the
same source tree under different licenses, provided the AGPL portions
themselves remain AGPL-licensed. The proprietary paths above are excluded
from the open-core distribution by the sync-mirror workflow that publishes
the AGPL portions to the public `nano-rs/nano` repository.

## Commercial licensing

If AGPL doesn't fit your deployment (for example, you ship the engine as
part of a closed-source product without distributing source), a commercial
license is available. Contact <hello@nano.rs>.

## Contributions

Community contributions are accepted under the AGPL portions only. The CLA
([`.github/ICLA.md`](./.github/ICLA.md)) grants nano, LLC the right to
sublicense your contribution under the proprietary terms used by the
enterprise build. We commit not to relicense the AGPL portions away from
AGPL-3.0-or-later (or successor at least as permissive). See the CLA for
the full terms.

## Questions

<legal@nano.rs>.
