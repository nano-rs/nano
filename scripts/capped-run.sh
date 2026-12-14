#!/usr/bin/env bash
# Run a build or test command inside its own systemd scope with a hard memory
# ceiling, so a runaway job cannot take the terminal down with it (NAN-2562).
#
# Why this exists
# ---------------
# Under Hyprland every terminal window is its own systemd scope
# (app-Hyprland-xdg-terminal-exec-<hash>.scope), and everything launched from
# it -- cargo, docker, node, sccache, the agent session itself -- is a child
# inside that one cgroup.
#
# /usr/lib/systemd/user/app.slice.d/10-oomd.conf sets ManagedOOMSwap=kill on
# app.slice. When system-wide swap crosses 90%, systemd-oomd picks the
# descendant cgroup using the most swap and SIGKILLs *the entire cgroup*. That
# is always the terminal running the build, so one runaway takes the shell and
# every sibling process with it -- 250 to 333 pids in the incidents on
# 2026-09-22, including the editor and agent sessions. It leaves no core dump,
# because SIGKILL produces none, which makes it look like the terminal
# "crashed" for no reason.
#
# background.slice has no ManagedOOMSwap=kill, so work placed there is never an
# oomd swap-kill candidate. MemorySwapMax=0 keeps the job out of swap entirely
# so it cannot drive the system toward that 90% threshold in the first place,
# and MemoryMax makes the kernel kill the job inside its own cgroup the moment
# it goes too far. The terminal survives and simply sees a non-zero exit.
#
# Usage
# -----
#   scripts/capped-run.sh cargo test --workspace
#   NANO_CAP_MEM=16G scripts/capped-run.sh npm run build
#
# NANO_CAP_MEM   hard ceiling for the job (default 8G; any systemd size suffix)
# NANO_CAP_NICE  set to 0 to opt out of the idle CPU/IO weighting
#
# On macOS, in CI, and inside container build steps there is no systemd user
# manager, so the command is exec'd directly and the exit code is unchanged.
# The same command line therefore works on every dev box and in a pipeline.

set -euo pipefail

if [ "$#" -eq 0 ]; then
  echo "usage: ${0##*/} <command> [args...]" >&2
  exit 2
fi

mem=${NANO_CAP_MEM:-8G}

# Both systemd clients must exist AND a user manager must be reachable.
# `systemctl --user show-environment` is the cheapest honest probe: it fails
# when there is no user bus, which is exactly the macOS/CI/container case.
# Deliberately not `is-system-running`, which exits non-zero merely for a
# degraded session.
if ! command -v systemd-run >/dev/null 2>&1 \
  || ! command -v systemctl >/dev/null 2>&1 \
  || [ -z "${XDG_RUNTIME_DIR:-}" ] \
  || ! systemctl --user show-environment >/dev/null 2>&1; then
  exec "$@"
fi

# CPUWeight/IOWeight are cgroup properties and apply to a scope. Nice is not:
# it belongs to a unit's exec context, which scopes do not have ("Unknown
# assignment: Nice="), so niceness is applied to the command itself instead.
weights=()
prefix=()
if [ "${NANO_CAP_NICE:-19}" != "0" ]; then
  # Matches the established intent that builds yield to interactive work.
  weights=(-p "CPUWeight=20" -p "IOWeight=20")
  if command -v nice >/dev/null 2>&1; then prefix=(nice -n "${NANO_CAP_NICE:-19}"); fi
  if command -v ionice >/dev/null 2>&1; then prefix+=(ionice -c3); fi
fi

# No MemoryHigh: MemoryHigh only throttles, which turns a runaway into a
# machine that crawls at the ceiling instead of failing. A hard MemoryMax makes
# it die promptly and visibly (exit 137) with a diagnosable cgroup OOM.
#
# --collect reaps the transient unit even when the job fails, so repeated runs
# do not leave failed scopes behind. --scope propagates the command's own exit
# status, so callers and CI see what they would have seen without the wrapper.
# Build one non-empty argv so Bash 3.2's `set -u` behavior cannot reject an
# intentionally empty optional array (for example NANO_CAP_NICE=0).
scope_args=(
  systemd-run --user --scope --quiet --collect
  --slice=background.slice
  --unit="nano-capped-$$-$(date +%s%N).scope"
  -p "MemoryMax=${mem}"
  -p "MemorySwapMax=0"
)
if [ "${#weights[@]}" -gt 0 ]; then scope_args+=("${weights[@]}"); fi
scope_args+=(--)
if [ "${#prefix[@]}" -gt 0 ]; then scope_args+=("${prefix[@]}"); fi
scope_args+=("$@")
exec "${scope_args[@]}"
