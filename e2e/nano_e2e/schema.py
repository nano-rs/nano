"""The stack's schema profile, as the scenarios see it (NAN-5593).

OCSF is the default: nano is OCSF-only for new installs, and `scripts/e2e.sh`
brings stacks up with `NANO_SCHEMA_PROFILE=ocsf` unless the caller sets
`NANO_SCHEMA_PROFILE=udm` explicitly. stack.env carries the stack's profile
into the pytest process.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

DEFAULT_PROFILE = "ocsf"

REPO_ROOT = Path(__file__).resolve().parents[2]
OCSF_CONTRACTS_DIR = REPO_ROOT / "nanosiem-query" / "src" / "schema" / "ocsf_contracts"
_CONTRACT_RE = re.compile(r"ocsf-(\d+\.\d+\.\d+)-contract\.json\.gz")


def profile() -> str:
    return os.environ.get("NANO_SCHEMA_PROFILE") or DEFAULT_PROFILE


def is_ocsf() -> bool:
    return profile().startswith("ocsf")


def is_source_checkout(root: Path = REPO_ROOT) -> bool:
    """True when running from a full nano source checkout (open or enterprise)."""
    return (root / "Cargo.toml").is_file() and (root / "nanosiem-query" / "Cargo.toml").is_file()


def ocsf_contract_paths(contracts_dir: Path = OCSF_CONTRACTS_DIR) -> list[tuple[tuple[int, ...], str, Path]]:
    """All embedded OCSF contracts under `contracts_dir`, sorted oldest -> newest."""
    if not contracts_dir.is_dir():
        return []
    return sorted(
        (tuple(int(x) for x in m.group(1).split(".")), m.group(1), p)
        for p in contracts_dir.glob("ocsf-*-contract.json.gz")
        if (m := _CONTRACT_RE.fullmatch(p.name))
    )


def ocsf_contract_version(contracts_dir: Path = OCSF_CONTRACTS_DIR) -> str:
    """Newest embedded OCSF contract version (e.g. '1.10.0'). Fails loudly if absent."""
    found = ocsf_contract_paths(contracts_dir)
    if not found:
        raise FileNotFoundError(f"no embedded OCSF contract under {contracts_dir}")
    return found[-1][1]


def latest_ocsf_contract_path(contracts_dir: Path = OCSF_CONTRACTS_DIR) -> Path:
    """Path to the newest embedded OCSF contract archive. Fails loudly if absent."""
    found = ocsf_contract_paths(contracts_dir)
    if not found:
        raise FileNotFoundError(f"no embedded OCSF contract under {contracts_dir}")
    return found[-1][2]
