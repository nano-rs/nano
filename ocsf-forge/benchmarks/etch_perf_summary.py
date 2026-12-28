#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tables for one `etch-perf.sh` run, or a before/after gate for two.

    python3 -I etch_perf_summary.py RUN
    python3 -I etch_perf_summary.py AFTER BEFORE

The gate exits 1 when a parser allocates over 2% more per event, or when the two
fingerprints differ. Allocations repeat exactly between two runs of one build.
Times do not: the same build differed by up to 1.33x on a shared machine, so time
is reported and never gates.
"""

from __future__ import annotations

import json
import re
import statistics
import sys
from pathlib import Path

MAX_ALLOC_GROWTH = 1.02


def rows(run: Path, pattern: str) -> list[dict]:
    return [
        json.loads(line)
        for path in sorted(run.glob(pattern))
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.startswith("{")
    ]


def hot(run: Path) -> dict[tuple[str, str], dict]:
    return {(r["group"], r["name"]): r for r in rows(run, "hot-*.jsonl") if r["kind"] == "hot"}


def allocs(row: dict) -> int:
    return row["resolve_allocs"] + row["json_allocs"]


def lanes(run: Path) -> dict[str, dict[str, float]]:
    out = {}
    for path in sorted(run.glob("lane/*.txt")):
        steps = {"router": 0.0, "parse": 0.0, "prepare": 0.0, "total": 0.0}
        for name, cost in re.findall(r"^(\S+)\s+([\d.]+)", path.read_text(encoding="utf-8"), re.M):
            if name.startswith("source_router"):
                steps["router"] += float(cost)
            elif name.endswith("_ocsf_parse"):
                steps["parse"] += float(cost)
            elif name.endswith("_ocsf_prepare"):
                steps["prepare"] += float(cost)
            elif name == "total":
                steps["total"] = float(cost)
        out[path.stem] = steps
    return out


def summary(run: Path) -> None:
    print((run / "env.txt").read_text(encoding="utf-8"))
    table = hot(run)
    print("| Group | Parser | Avg bytes | Events/s | MB/s | p50 us | p95 us | p99 us | Allocs | Compile ms |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for (group, name), r in sorted(table.items()):
        print(
            f"| {group} | {name} | {r['avg_bytes']} | {r['eps']:,.0f} | {r['mb_s']:.1f} | {r['us_p50']:.1f} "
            f"| {r['us_p95']:.1f} | {r['us_p99']:.1f} | {allocs(r)} | {r['compile_ms']:.0f} |"
        )
    for group in ("shipped", "etch"):
        members = [r for (g, _), r in table.items() if g == group]
        if members:
            mid = lambda key: statistics.median(r[key] for r in members)  # noqa: E731
            print(
                f"\n{group}: n={len(members)} median events/s={mid('eps'):,.0f} p50={mid('us_p50'):.1f} "
                f"p95={mid('us_p95'):.1f} p99={mid('us_p99'):.1f} "
                f"allocs={statistics.median(map(allocs, members)):.0f} "
                f"compile sum={sum(r['compile_ms'] for r in members):,.0f} ms"
            )
    for r in rows(run, "deploy-*.jsonl"):
        print(f"\ndeploy {r['n']} parsers: cold {r['stage_ms']:,.0f} ms, warm {r['stage_again_ms']:.0f} ms")
    for r in rows(run, "forge-*.jsonl"):
        if not r.get("error"):
            print(f"forge {r['name']}: {r['forge_ms_warm']:,.0f} ms, passed={r['passed']}")
    for name, steps in lanes(run).items():
        print(f"lane {name}: " + " ".join(f"{k}={v:.1f}" for k, v in steps.items()) + " us/event")


def compare(after: Path, before: Path) -> int:
    failures = []
    old, new = hot(before), hot(after)
    missing = sorted(set(old) - set(new))
    if missing or not new:
        failures.append(f"{len(missing)} parsers were not measured: {missing[:5]}")
    print("| Group | Parser | Events/s before | after | Allocs before | after | Compile ms before | after |")
    print("|---|---|---:|---:|---:|---:|---:|---:|")
    for key in sorted(set(old) & set(new)):
        o, n = old[key], new[key]
        print(
            f"| {key[0]} | {key[1]} | {o['eps']:,.0f} | {n['eps']:,.0f} | {allocs(o)} | {allocs(n)} "
            f"| {o['compile_ms']:.0f} | {n['compile_ms']:.0f} |"
        )
        if allocs(n) > allocs(o) * MAX_ALLOC_GROWTH:
            failures.append(f"{key[1]}: {allocs(o)} -> {allocs(n)} allocations per event")
    lane_old, lane_new = lanes(before), lanes(after)
    for name in sorted(set(lane_old) & set(lane_new)):
        cells = " ".join(f"{k} {lane_old[name][k]:.1f}->{lane_new[name][k]:.1f}" for k in lane_old[name])
        print(f"\nlane {name}: {cells} us/event")
    prints = [run / "fingerprint.txt" for run in (before, after)]
    if all(p.is_file() for p in prints):
        a, b = (set(p.read_text(encoding="utf-8").splitlines()) for p in prints)
        print(f"\nfingerprint: {len(a)} lines before, {len(b)} after, {len(a ^ b)} differ")
        if a != b:
            failures.append("fingerprints differ")
    for failure in failures:
        print(f"FAIL: {failure}")
    return 1 if failures else 0


if __name__ == "__main__":
    if len(sys.argv) == 2:
        summary(Path(sys.argv[1]))
    elif len(sys.argv) == 3:
        sys.exit(compare(Path(sys.argv[1]), Path(sys.argv[2])))
    else:
        sys.exit(__doc__)
