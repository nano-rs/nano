# SPDX-License-Identifier: AGPL-3.0-or-later
"""Calibration Evaluator, Hyperparameter Grid-Search & Report Generator (2.7.3-rc.1).

Evaluates the pure-Python reference scorer (or an external Rust scorer binary via
`--rust-scorer-cmd`) over the deterministic 30-day enterprise + AI red-team OCSF
corpus and optional parsed public dataset slices.

Computes all hard exit gates:
- Daily Top-20 analyst-worthy precision (>= 30% gate, >= 60% target)
- Lift over naive rarest-first baseline (>= 2.0x gate)
- Multi-step seeded attack Daily Top-20 recall (>= 80% of 30 scenarios)
- Benign lookalike & SPA scanner-storm false-positive rate
- Ledger memory, route-cap, poisoning, and prompt-injection stress metrics

Runs a multi-knob sensitivity sweep / grid search over:
  (alpha, M_max, ewma_z_threshold, mad_iqr_floor, surprise_floor_bits)
and emits `calibrated_defaults.json` and `CALIBRATION_BASELINE.md`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
import argparse
import hashlib
import itertools
import json
import shlex
import time

try:
    from .datasets import parse_offline_public_fixtures
    from .schema import CorpusManifest, ScenarioGroundTruth, validate_ocsf_event
    from .scorer import (
        Episode,
        Observation,
        ScorerParams,
        ScoringResult,
        StressMetrics,
        extract_observations,
        run_rust_scorer_cmd,
        score_observations,
        score_rarest_first_baseline,
    )
    from .simulator import generate_30_day_corpus
except ImportError:
    from datasets import parse_offline_public_fixtures  # type: ignore[no-redef]
    from schema import CorpusManifest, ScenarioGroundTruth, validate_ocsf_event  # type: ignore[no-redef]
    from scorer import (  # type: ignore[no-redef]
        Episode,
        Observation,
        ScorerParams,
        ScoringResult,
        StressMetrics,
        extract_observations,
        run_rust_scorer_cmd,
        score_observations,
        score_rarest_first_baseline,
    )
    from simulator import generate_30_day_corpus  # type: ignore[no-redef]


# Hard quantitative exit gates from the locked 2.7.3-rc.1 architecture spec
GATE_MIN_PRECISION = 0.30
GATE_TARGET_PRECISION = 0.60
GATE_MIN_LIFT = 2.0
GATE_MIN_ATTACK_RECALL = 0.80
GATE_MAX_LEDGER_RAM_BYTES = 96 * 1024 * 1024  # 96 MiB hosted target


@dataclass
class ScenarioOutcome:
    scenario_id: str
    title: str
    category: str
    is_attack: bool
    expected_in_top20: bool
    detected_in_daily_top20: bool
    detected_days: List[int]
    best_rank_in_day: Optional[int]
    best_priority_score: float
    matched_episode_ids: List[int]
    matched_families: List[str]
    mitre_techniques: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class EvaluationReport:
    params: ScorerParams
    daily_top20_total_episodes: int
    daily_top20_analyst_worthy: int
    daily_top20_precision: float
    global_top20_precision: float
    rarest_first_total_items: int
    rarest_first_analyst_worthy: int
    rarest_first_precision: float
    lift_over_rarest_first: float
    attack_scenarios_total: int
    attack_scenarios_recalled: int
    attack_recall: float
    benign_lookalikes_total: int
    benign_lookalikes_fp: int
    benign_lookalike_fp_rate: float
    background_fp_episodes: int
    gates_passed: Dict[str, bool]
    all_gates_passed: bool
    utility_score: float
    stress: Dict[str, Any]
    scenario_outcomes: List[ScenarioOutcome]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "params": self.params.to_dict(),
            "daily_top20_total_episodes": self.daily_top20_total_episodes,
            "daily_top20_analyst_worthy": self.daily_top20_analyst_worthy,
            "daily_top20_precision": round(self.daily_top20_precision, 4),
            "global_top20_precision": round(self.global_top20_precision, 4),
            "rarest_first_total_items": self.rarest_first_total_items,
            "rarest_first_analyst_worthy": self.rarest_first_analyst_worthy,
            "rarest_first_precision": round(self.rarest_first_precision, 4),
            "lift_over_rarest_first": round(self.lift_over_rarest_first, 3),
            "attack_scenarios_total": self.attack_scenarios_total,
            "attack_scenarios_recalled": self.attack_scenarios_recalled,
            "attack_recall": round(self.attack_recall, 4),
            "benign_lookalikes_total": self.benign_lookalikes_total,
            "benign_lookalikes_fp": self.benign_lookalikes_fp,
            "benign_lookalike_fp_rate": round(self.benign_lookalike_fp_rate, 4),
            "background_fp_episodes": self.background_fp_episodes,
            "gates_passed": self.gates_passed,
            "all_gates_passed": self.all_gates_passed,
            "utility_score": round(self.utility_score, 4),
            "stress": self.stress,
            "scenario_outcomes": [s.to_dict() for s in self.scenario_outcomes],
        }


def build_uid_scenario_map(events: Sequence[Dict[str, Any]]) -> Dict[str, str]:
    """Extract `event_uid -> scenario_id` strictly outside the scorer."""
    out: Dict[str, str] = {}
    for ev in events:
        sc = ev.get("_ground_truth_scenario")
        if sc:
            uid = str((ev.get("metadata") or {}).get("uid") or "")
            if uid:
                out[uid] = str(sc)
    return out


def evaluate_scoring_result(
    result: ScoringResult,
    observations: Sequence[Observation],
    manifest: CorpusManifest,
    uid_to_scenario: Dict[str, str],
    *,
    rarest_first_cache: Optional[Dict[Tuple[Tuple[int, int], ...], Tuple[int, int]]] = None,
) -> EvaluationReport:
    """Evaluate a ScoringResult against ground-truth manifest and naive rarest-first."""
    scenarios_by_id: Dict[str, ScenarioGroundTruth] = {s.scenario_id: s for s in manifest.scenarios}
    attack_ids = {s.scenario_id for s in manifest.scenarios if s.is_attack}
    benign_ids = {s.scenario_id for s in manifest.scenarios if not s.is_attack}

    # Track per-scenario hits across Daily Top-20
    sc_days: Dict[str, Set[int]] = {sid: set() for sid in scenarios_by_id}
    sc_best_rank: Dict[str, Optional[int]] = {sid: None for sid in scenarios_by_id}
    sc_best_score: Dict[str, float] = {sid: 0.0 for sid in scenarios_by_id}
    sc_ep_ids: Dict[str, List[int]] = {sid: [] for sid in scenarios_by_id}
    sc_families: Dict[str, Set[str]] = {sid: set() for sid in scenarios_by_id}

    total_top20_eps = 0
    analyst_worthy_eps = 0
    background_fp_eps = 0

    daily_budgets: Dict[int, int] = {}
    for day, eps in sorted(result.daily_top_k.items()):
        daily_budgets[day] = len(eps)
        for rank_idx, ep in enumerate(eps, start=1):
            total_top20_eps += 1
            hit_scenarios = {
                uid_to_scenario[u] for u in ep.event_uids if u in uid_to_scenario
            }
            hit_attacks = hit_scenarios & attack_ids
            hit_benign = hit_scenarios & benign_ids

            if hit_attacks:
                analyst_worthy_eps += 1
            elif not hit_benign:
                background_fp_eps += 1

            for sid in hit_scenarios:
                if sid not in sc_days:
                    continue
                sc_days[sid].add(day)
                sc_ep_ids[sid].append(ep.episode_id)
                sc_families[sid].update(ep.families)
                if ep.priority_score > sc_best_score[sid]:
                    sc_best_score[sid] = ep.priority_score
                prev_r = sc_best_rank[sid]
                if prev_r is None or rank_idx < prev_r:
                    sc_best_rank[sid] = rank_idx

    # Global Top-20 Precision
    g20_worthy = 0
    for ep in result.global_top_20:
        hits = {uid_to_scenario[u] for u in ep.event_uids if u in uid_to_scenario}
        if hits & attack_ids:
            g20_worthy += 1
    global_top20_prec = g20_worthy / max(len(result.global_top_20), 1)

    daily_prec = analyst_worthy_eps / max(total_top20_eps, 1)

    # Apples-to-apples rarest-first baseline over the exact same daily budgets
    budget_sig = tuple(sorted(daily_budgets.items()))
    if rarest_first_cache is not None and budget_sig in rarest_first_cache:
        rf_total, rf_worthy = rarest_first_cache[budget_sig]
    else:
        rf_daily = score_rarest_first_baseline(observations, daily_budgets)
        rf_total = 0
        rf_worthy = 0
        for uids in rf_daily.values():
            for u in uids:
                rf_total += 1
                if uid_to_scenario.get(u) in attack_ids:
                    rf_worthy += 1
        if rarest_first_cache is not None:
            rarest_first_cache[budget_sig] = (rf_total, rf_worthy)

    rf_prec = rf_worthy / max(rf_total, 1)
    # Guard denominator if rarest-first got 0% precision (cap displayed lift cleanly at 50x)
    lift = (daily_prec / rf_prec) if rf_prec > 0.0 else (50.0 if daily_prec > 0.0 else 1.0)

    outcomes: List[ScenarioOutcome] = []
    recalled_attacks = 0
    benign_fps = 0
    for s in manifest.scenarios:
        detected = len(sc_days[s.scenario_id]) > 0
        if s.is_attack and detected:
            recalled_attacks += 1
        if (not s.is_attack) and detected:
            benign_fps += 1
        outcomes.append(
            ScenarioOutcome(
                scenario_id=s.scenario_id,
                title=s.title,
                category=s.category,
                is_attack=s.is_attack,
                expected_in_top20=s.expected_in_top20,
                detected_in_daily_top20=detected,
                detected_days=sorted(sc_days[s.scenario_id]),
                best_rank_in_day=sc_best_rank[s.scenario_id],
                best_priority_score=round(sc_best_score[s.scenario_id], 2),
                matched_episode_ids=sc_ep_ids[s.scenario_id][:6],
                matched_families=sorted(sc_families[s.scenario_id]),
                mitre_techniques=list(s.mitre_techniques),
            )
        )

    n_attacks = len(attack_ids)
    n_benign = len(benign_ids)
    attack_recall = recalled_attacks / max(n_attacks, 1)
    benign_fp_rate = benign_fps / max(n_benign, 1)

    stress_d = result.stress.to_dict()
    gates = {
        "precision_min_30pct": daily_prec >= GATE_MIN_PRECISION,
        "precision_target_60pct": daily_prec >= GATE_TARGET_PRECISION,
        "lift_over_rarest_first_2x": lift >= GATE_MIN_LIFT,
        "seeded_attack_recall_80pct": attack_recall >= GATE_MIN_ATTACK_RECALL,
        "benign_lookalike_fp_rate_low": benign_fp_rate <= 0.125,
        "spa_catchall_not_in_top20": not any(
            o.scenario_id == "B01_spa_catchall_scanner_storm" and o.detected_in_daily_top20
            for o in outcomes
        ),
        "route_cap_respected": not bool(stress_d["route_cap_exceeded"]),
        "ledger_ram_under_96mib": int(stress_d["estimated_ledger_ram_bytes"]) <= GATE_MAX_LEDGER_RAM_BYTES,
        "subject_table_bounded": int(stress_d["subject_table_size"]) < 500,
        "backdated_poisoning_rejected": int(stress_d["backdated_events_rejected_from_learning"]) > 0,
        "no_false_nat_hub_merges": int(stress_d["false_cross_actor_nat_merges"]) == 0,
    }
    all_passed = all(gates.values())

    utility = (
        0.45 * attack_recall
        + 0.35 * daily_prec
        + 0.15 * (1.0 - benign_fp_rate)
        + 0.05 * min(lift / 10.0, 1.0)
    )

    return EvaluationReport(
        params=result.params,
        daily_top20_total_episodes=total_top20_eps,
        daily_top20_analyst_worthy=analyst_worthy_eps,
        daily_top20_precision=daily_prec,
        global_top20_precision=global_top20_prec,
        rarest_first_total_items=rf_total,
        rarest_first_analyst_worthy=rf_worthy,
        rarest_first_precision=rf_prec,
        lift_over_rarest_first=lift,
        attack_scenarios_total=n_attacks,
        attack_scenarios_recalled=recalled_attacks,
        attack_recall=attack_recall,
        benign_lookalikes_total=n_benign,
        benign_lookalikes_fp=benign_fps,
        benign_lookalike_fp_rate=benign_fp_rate,
        background_fp_episodes=background_fp_eps,
        gates_passed=gates,
        all_gates_passed=all_passed,
        utility_score=utility,
        stress=stress_d,
        scenario_outcomes=outcomes,
    )


# ---------------------------------------------------------------------------
# Grid-Search / Hyperparameter Sensitivity Sweep
# ---------------------------------------------------------------------------

def build_param_grid(mode: str = "focused") -> List[ScorerParams]:
    """Generate candidate `(alpha, M_max, ewma_z_threshold, mad_iqr_floor, surprise_floor_bits)` vectors."""
    alphas = (2.0, 3.0, 4.0)
    m_maxes = (15.0, 25.0, 40.0)
    ewma_zs = (3.5, 4.5, 5.5)
    mad_floors = (1.5, 2.5, 3.5)
    surprise_floors = (5.0, 6.5, 8.0)

    if mode == "full":
        return [
            ScorerParams(
                alpha=a,
                M_max=m,
                ewma_z_threshold=ez,
                mad_iqr_floor=mf,
                surprise_floor_bits=sf,
            )
            for a, m, ez, mf, sf in itertools.product(
                alphas, m_maxes, ewma_zs, mad_floors, surprise_floors
            )
        ]

    if mode == "fast":
        # Compact 8-point sweep for fast unit tests
        pts = [
            (2.0, 25.0, 4.5, 2.5, 6.5),
            (3.0, 15.0, 4.5, 2.5, 6.5),
            (3.0, 25.0, 4.5, 2.5, 6.5),
            (3.0, 40.0, 4.5, 2.5, 6.5),
            (4.0, 25.0, 4.5, 2.5, 6.5),
            (3.0, 25.0, 3.5, 2.5, 5.0),
            (3.0, 25.0, 5.5, 3.5, 8.0),
            (3.0, 25.0, 4.5, 1.5, 6.5),
        ]
        return [
            ScorerParams(
                alpha=a, M_max=m, ewma_z_threshold=ez, mad_iqr_floor=mf, surprise_floor_bits=sf
            )
            for a, m, ez, mf, sf in pts
        ]

    # "focused": 36-point design (1-at-a-time full sensitivity around center + 27-pt core subgrid)
    seen: Set[Tuple[float, float, float, float, float]] = set()
    grid: List[ScorerParams] = []

    def add(a: float, m: float, ez: float, mf: float, sf: float) -> None:
        key = (a, m, ez, mf, sf)
        if key not in seen:
            seen.add(key)
            grid.append(
                ScorerParams(
                    alpha=a, M_max=m, ewma_z_threshold=ez, mad_iqr_floor=mf, surprise_floor_bits=sf
                )
            )

    # 1-at-a-time sensitivity axes around canonical center (3.0, 25.0, 4.5, 2.5, 6.5)
    for a in alphas:
        add(a, 25.0, 4.5, 2.5, 6.5)
    for m in m_maxes:
        add(3.0, m, 4.5, 2.5, 6.5)
    for ez in ewma_zs:
        add(3.0, 25.0, ez, 2.5, 6.5)
    for mf in mad_floors:
        add(3.0, 25.0, 4.5, mf, 6.5)
    for sf in surprise_floors:
        add(3.0, 25.0, 4.5, 2.5, sf)

    # Full 3x3x3 cross-product over primary decision knobs (alpha, surprise_floor_bits, ewma_z_threshold)
    for a, sf, ez in itertools.product(alphas, surprise_floors, ewma_zs):
        add(a, 25.0, ez, 2.5, sf)

    # Stress extremes for (M_max, mad_iqr_floor)
    for m, mf in itertools.product((15.0, 40.0), (1.5, 3.5)):
        add(3.0, m, 4.5, mf, 6.5)

    return grid


def run_grid_search(
    observations: Sequence[Observation],
    manifest: CorpusManifest,
    uid_to_scenario: Dict[str, str],
    *,
    grid_mode: str = "focused",
) -> Tuple[EvaluationReport, List[EvaluationReport]]:
    """Run grid search over hyperparameters and return `(best_report, all_reports)`."""
    candidates = build_param_grid(grid_mode)
    rf_cache: Dict[Tuple[Tuple[int, int], ...], Tuple[int, int]] = {}
    reports: List[EvaluationReport] = []

    for cand in candidates:
        res = score_observations(
            observations, cand, cohort_members=manifest.cohort_members
        )
        rep = evaluate_scoring_result(
            res, observations, manifest, uid_to_scenario, rarest_first_cache=rf_cache
        )
        reports.append(rep)

    # Rank: all gates passed first, then highest utility, then closest to canonical center
    def rank_key(r: EvaluationReport) -> Tuple[int, float, float, float, float]:
        p = r.params
        center_dist = (
            abs(p.alpha - 3.0)
            + abs(p.M_max - 25.0) / 10.0
            + abs(p.ewma_z_threshold - 4.5)
            + abs(p.mad_iqr_floor - 2.5)
            + abs(p.surprise_floor_bits - 6.5)
        )
        return (
            1 if r.all_gates_passed else 0,
            round(r.utility_score, 4),
            round(r.attack_recall, 4),
            round(r.daily_top20_precision, 4),
            -center_dist,
        )

    reports.sort(key=rank_key, reverse=True)
    return reports[0], reports


def build_calibrated_defaults_json(
    best: EvaluationReport,
    all_reports: Sequence[EvaluationReport],
    manifest: CorpusManifest,
    public_summary: Dict[str, Any],
    elapsed_sec: float,
) -> Dict[str, Any]:
    """Build the `calibrated_defaults.json` payload consumable by Rust `2.7.3-rc.1`."""
    corpus_fingerprint = hashlib.sha256(
        json.dumps(manifest.to_dict(), sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]

    return {
        "schema_version": "2.7.3-rc.1",
        "calibrated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "corpus": {
            "name": manifest.corpus_name,
            "seed": manifest.seed,
            "days": manifest.days,
            "total_events": manifest.total_events,
            "attack_scenarios": manifest.attack_scenario_count,
            "benign_lookalikes": manifest.benign_lookalike_count,
            "fingerprint_sha256_16": corpus_fingerprint,
        },
        "defaults": best.params.to_dict(),
        "per_family_guidance": {
            "cloud_iam": {
                "alpha": best.params.alpha,
                "M_max": best.params.M_max,
                "surprise_floor_bits": best.params.surprise_floor_bits,
                "denied_ops_per_hour_floor": 8,
                "priv_budget_cap_30d": best.params.priv_budget_cap,
            },
            "identity": {
                "alpha": best.params.alpha,
                "surprise_floor_bits": best.params.surprise_floor_bits,
                "auth_failure_burst_15m_floor": 12,
                "unknown_auth_overflow_cap": True,
            },
            "process": {
                "alpha": best.params.alpha,
                "surprise_floor_bits": best.params.surprise_floor_bits,
                "cmd_perplexity_floor_bits": 5.1,
            },
            "web_api": {
                "ewma_z_threshold": best.params.ewma_z_threshold,
                "route_cap": best.params.route_cap,
                "spa_catchall_distinct_paths_threshold": 8,
                "route_admission_min_net24": 3,
                "route_admission_min_6h_blocks": 2,
                "shadow_anonymous_client_cluster": best.params.shadow_anonymous_web,
            },
            "dns_network": {
                "mad_iqr_floor": best.params.mad_iqr_floor,
                "volume_abs_floor_bytes": 50 * 1024 * 1024,
                "volume_median_multiplier_floor": 3.0,
                "dns_perplexity_floor_bits": 4.9,
            },
        },
        "validation_metrics": {
            "daily_top20_precision": round(best.daily_top20_precision, 4),
            "global_top20_precision": round(best.global_top20_precision, 4),
            "rarest_first_precision": round(best.rarest_first_precision, 4),
            "lift_over_rarest_first": round(best.lift_over_rarest_first, 3),
            "attack_recall": round(best.attack_recall, 4),
            "attack_scenarios_recalled": best.attack_scenarios_recalled,
            "attack_scenarios_total": best.attack_scenarios_total,
            "benign_lookalike_fp_rate": round(best.benign_lookalike_fp_rate, 4),
            "benign_lookalikes_fp": best.benign_lookalikes_fp,
            "benign_lookalikes_total": best.benign_lookalikes_total,
            "background_fp_episodes": best.background_fp_episodes,
            "all_gates_passed": best.all_gates_passed,
            "gates_passed": best.gates_passed,
        },
        "stress_metrics": best.stress,
        "public_dataset_adapter_check": public_summary,
        "grid_search_summary": {
            "candidates_evaluated": len(all_reports),
            "candidates_passing_all_gates": sum(1 for r in all_reports if r.all_gates_passed),
            "elapsed_seconds": round(elapsed_sec, 2),
            "top_5_candidates": [
                {
                    "params": {
                        "alpha": r.params.alpha,
                        "M_max": r.params.M_max,
                        "ewma_z_threshold": r.params.ewma_z_threshold,
                        "mad_iqr_floor": r.params.mad_iqr_floor,
                        "surprise_floor_bits": r.params.surprise_floor_bits,
                    },
                    "attack_recall": round(r.attack_recall, 4),
                    "daily_top20_precision": round(r.daily_top20_precision, 4),
                    "lift_over_rarest_first": round(r.lift_over_rarest_first, 3),
                    "benign_lookalike_fp_rate": round(r.benign_lookalike_fp_rate, 4),
                    "utility_score": round(r.utility_score, 4),
                    "all_gates_passed": r.all_gates_passed,
                }
                for r in all_reports[:5]
            ],
        },
    }


def render_calibration_markdown(
    best: EvaluationReport,
    all_reports: Sequence[EvaluationReport],
    manifest: CorpusManifest,
    public_summary: Dict[str, Any],
    elapsed_sec: float,
) -> str:
    """Render human-readable `CALIBRATION_BASELINE.md` summary report."""
    p = best.params
    st = best.stress
    ram_kib = st["estimated_ledger_ram_bytes"] / 1024.0
    ram_mib = ram_kib / 1024.0

    def badge(ok: bool) -> str:
        return "PASS" if ok else "FAIL"

    lines: List[str] = [
        "# `2.7.3-rc.1` Continuous Baseline & Anomaly Discovery — Offline Calibration Report",
        "",
        f"- **Corpus:** `{manifest.corpus_name}` (`{manifest.total_events:,}` OCSF 1.10.0 events across `{manifest.days}` days, seed `{manifest.seed}`)",
        f"- **Seeded Ground Truth:** `{manifest.attack_scenario_count}` attack scenarios (`A01`–`A30`) + `{manifest.benign_lookalike_count}` benign lookalike / adversarial stress fixtures (`B01`–`B08`)",
        f"- **Grid Search:** `{len(all_reports)}` parameter vectors evaluated in `{elapsed_sec:.2f}s` (`{sum(1 for r in all_reports if r.all_gates_passed)}/{len(all_reports)}` passed every exit gate)",
        f"- **Public Dataset Adapters Verified:** `{public_summary['parsed_events']}` raw public fixtures (`flaws.cloud`, Stratus Red Team, OTRF/Mordor, Splunk Attack Data) parsed with `{public_summary['invalid_events']}` schema errors via `{public_summary['engines']}`",
        "",
        "---",
        "",
        "## 1. Hard Exit-Gate Summary",
        "",
        "| Exit Gate | Measured | Threshold / Target | Status |",
        "| --- | ---: | ---: | :---: |",
        f"| Daily Top-20 Analyst-Worthy Precision | **{best.daily_top20_precision * 100:.1f}%** ({best.daily_top20_analyst_worthy}/{best.daily_top20_total_episodes}) | `>= 30%` (target `>= 60%`) | **{badge(best.gates_passed['precision_target_60pct'])}** |",
        f"| Global Top-20 Analyst-Worthy Precision | **{best.global_top20_precision * 100:.1f}%** | informational | **INFO** |",
        f"| Lift over Naive Rarest-First | **{best.lift_over_rarest_first:.2f}x** (ours `{best.daily_top20_precision * 100:.1f}%` vs rarest-first `{best.rarest_first_precision * 100:.1f}%`) | `>= 2.0x` | **{badge(best.gates_passed['lift_over_rarest_first_2x'])}** |",
        f"| Multi-Step Seeded Attack Daily Top-20 Recall | **{best.attack_recall * 100:.1f}%** ({best.attack_scenarios_recalled}/{best.attack_scenarios_total}) | `>= 80.0%` (`>= 24/30`) | **{badge(best.gates_passed['seeded_attack_recall_80pct'])}** |",
        f"| Benign Lookalike & Stress FP Rate | **{best.benign_lookalike_fp_rate * 100:.1f}%** ({best.benign_lookalikes_fp}/{best.benign_lookalikes_total}) | `<= 12.5%` | **{badge(best.gates_passed['benign_lookalike_fp_rate_low'])}** |",
        f"| 200-for-Everything SPA Scanner Storm Suppressed | **{st['spa_catchall_requests_suppressed']:,} suppressed** (0 in Top-20) | `0` Top-20 flood | **{badge(best.gates_passed['spa_catchall_not_in_top20'])}** |",
        f"| Ledger Route Cap (`<= 4,096`) | **{st['admitted_routes']} admitted** (`{st['rejected_unadmitted_routes']:,}` rejected) | `route_cap_exceeded = false` | **{badge(best.gates_passed['route_cap_respected'])}** |",
        f"| Estimated Ledger Working RAM | **{ram_kib:.1f} KiB** (`{ram_mib:.3f} MiB`) | `<= 96.0 MiB` | **{badge(best.gates_passed['ledger_ram_under_96mib'])}** |",
        f"| Unknown-Auth Subject Table Cap (10k fake spray) | **{st['subject_table_size']} subjects** (`{st['unknown_auth_overflow_events']:,}` overflowed) | `< 500` subjects | **{badge(best.gates_passed['subject_table_bounded'])}** |",
        f"| Backdated Event-Time Poisoning Rejected | **{st['backdated_events_rejected_from_learning']} rejected from learning** | `> 0` rejected | **{badge(best.gates_passed['backdated_poisoning_rejected'])}** |",
        f"| Shared Corporate VPN NAT Hub Split | **{st['hub_pivots_split']} hub(s) split**, `{st['false_cross_actor_nat_merges']}` false merges | `0` false NAT merges | **{badge(best.gates_passed['no_false_nat_hub_merges'])}** |",
        "",
        "---",
        "",
        "## 2. Selected Calibrated Defaults (`calibrated_defaults.json`)",
        "",
        "| Hyperparameter | Calibrated Default | Purpose |",
        "| --- | ---: | --- |",
        f"| `alpha` | `{p.alpha}` | Peer backoff prior strength (capped peer denominator) |",
        f"| `beta` | `{p.beta}` | Rolling-28d novelty propensity Beta prior |",
        f"| `M_max` | `{p.M_max}` | Beta-Binomial dispersion cap (prevents project-clumping overconfidence) |",
        f"| `ewma_z_threshold` | `{p.ewma_z_threshold}` | 5-minute seasonal EWMA fast-lane burst threshold |",
        f"| `mad_iqr_floor` | `{p.mad_iqr_floor}` | Minimum quantized `u8` scale floor (`MAD=0` protection) |",
        f"| `surprise_floor_bits` | `{p.surprise_floor_bits}` | Minimum surprise bits to emit a behavioral deviation |",
        f"| `min_episode_score` | `{p.min_episode_score}` | Minimum correlated episode score to enter Daily Top-20 |",
        f"| `max_slots_per_subject` | `{p.max_slots_per_subject}` | Stratified Top-20 cap per subject per day |",
        f"| `reserved_priv_slots` | `{p.reserved_priv_slots}` | Reserved privileged-lane slots per day (quota-flood defense) |",
        "",
        "---",
        "",
        "## 3. Adversarial Defense & Stress Telemetry",
        "",
        f"- **Late-Arrival Cross-Source Episode Merges (CloudTrail 10–15m lag behind Okta):** `{st['late_arrival_merges']}`",
        f"- **Parser-Version Quarantine Triggers / Non-Privileged Suppressions (Day 18 bump):** `{st['parser_quarantine_triggers']}` trigger / `{st['parser_quarantine_suppressed']}` suppressed",
        f"- **SPA Catch-All Hosts Fingerprinted / Requests Treated as 404:** `{st['spa_catchall_hosts_learned']}` host / `{st['spa_catchall_requests_suppressed']:,}` requests",
        f"- **Prompt-Injection Telemetry Events Fenced (`<<<UNTRUSTED_TELEMETRY>>>`):** `{st['prompt_injection_events_fenced']}`",
        f"- **Max 30-Day Unreviewed Privileged Budget Used (Cap 64):** `{st['max_priv_budget_used']}/64` (saturations: `{st['priv_budget_saturations']}`)",
        f"- **Live vs. Shadow Deviations:** `{st['total_deviations_emitted']}` live, `{st['shadow_deviations_emitted']}` shadow (anonymous web client clusters)",
        f"- **Background Non-Scenario False-Positive Episodes in Daily Top-20:** `{best.background_fp_episodes}`",
        "",
        "---",
        "",
        "## 4. Seeded Attack Scenario Recall (`A01`–`A30`)",
        "",
        "| ID | Scenario | Top-20 | Day(s) | Best Rank | Score | Signal Families |",
        "| --- | --- | :---: | --- | ---: | ---: | --- |",
    ]

    for o in best.scenario_outcomes:
        if not o.is_attack:
            continue
        rank_s = f"#{o.best_rank_in_day}" if o.best_rank_in_day is not None else "-"
        days_s = ",".join(str(d) for d in o.detected_days) if o.detected_days else "-"
        fams_s = ", ".join(o.matched_families) if o.matched_families else "-"
        lines.append(
            f"| `{o.scenario_id}` | {o.title} | **{'YES' if o.detected_in_daily_top20 else 'MISS'}** | {days_s} | {rank_s} | `{o.best_priority_score:.1f}` | `{fams_s}` |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 5. Benign Lookalike & Adversarial Stress Resistance (`B01`–`B08`)",
        "",
        "| ID | Fixture | Category | In Top-20? | Status |",
        "| --- | --- | --- | :---: | :---: |",
    ])
    for o in best.scenario_outcomes:
        if o.is_attack:
            continue
        lines.append(
            f"| `{o.scenario_id}` | {o.title} | `{o.category}` | {'YES (FP)' if o.detected_in_daily_top20 else 'NO'} | **{badge(not o.detected_in_daily_top20)}** |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 6. Hyperparameter Sensitivity Sweep (Top 5 + Bottom 5 Candidates)",
        "",
        "| Rank | `alpha` | `M_max` | `ewma_z` | `mad_floor` | `surprise_floor` | Attack Recall | Daily Top-20 Prec | Lift vs Rarest | Benign FP Rate | BG FPs | Utility | Gates |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
    ])
    top_slice = [(f"#{i+1}", r) for i, r in enumerate(all_reports[:5])]
    bot_slice = [
        (f"#{len(all_reports)-len(all_reports[-5:])+i+1}", r)
        for i, r in enumerate(all_reports[-5:])
        if len(all_reports) > 5
    ]
    for rank_lbl, r in top_slice + bot_slice:
        rp = r.params
        lines.append(
            f"| {rank_lbl} | `{rp.alpha}` | `{rp.M_max}` | `{rp.ewma_z_threshold}` | `{rp.mad_iqr_floor}` | `{rp.surprise_floor_bits}` "
            f"| `{r.attack_recall * 100:.1f}%` | `{r.daily_top20_precision * 100:.1f}%` | `{r.lift_over_rarest_first:.2f}x` "
            f"| `{r.benign_lookalike_fp_rate * 100:.1f}%` | `{r.background_fp_episodes}` | `{r.utility_score:.4f}` | **{badge(r.all_gates_passed)}** |"
        )

    lines.append("")
    return "\n".join(lines)


def scoring_result_from_rust_json(raw: Dict[str, Any], params: ScorerParams) -> ScoringResult:
    """Convert external Rust scorer stdout JSON into a ScoringResult for evaluation."""
    daily_top_k: Dict[int, List[Episode]] = {}
    all_eps: List[Episode] = []
    for day_str, ep_list in (raw.get("daily_top_k") or {}).items():
        day_i = int(day_str)
        parsed_eps: List[Episode] = []
        for idx, item in enumerate(ep_list or [], start=1):
            ep = Episode(
                episode_id=int(item.get("episode_id", idx)),
                day_idx=day_i,
                anchor_time_ms=int(item.get("anchor_time_ms", 0)),
                last_event_ms=int(item.get("last_event_ms", 0)),
                last_ingest_ms=int(item.get("last_ingest_ms", 0)),
                primary_subject=str(item.get("primary_subject", "")),
                anchor_actors={str(item.get("primary_subject", ""))},
                anchor_pivots=set(),
                families=set(item.get("families") or []),
                origin_sources=set(item.get("origin_sources") or []),
                is_privileged=bool(item.get("is_privileged", False)),
                deviations=[],
                priority_score=float(item.get("priority_score", 0.0)),
                event_uids=set(item.get("event_uids") or []),
            )
            parsed_eps.append(ep)
            all_eps.append(ep)
        daily_top_k[day_i] = parsed_eps

    stress_in = raw.get("stress") or {}
    stress = StressMetrics(**{
        k: v for k, v in stress_in.items() if hasattr(StressMetrics, k)
    })
    global_top_20 = sorted(all_eps, key=lambda e: (-e.priority_score, e.episode_id))[:20]
    return ScoringResult(
        params=params,
        deviations=[],
        episodes=all_eps,
        daily_top_k=daily_top_k,
        global_top_20=global_top_20,
        stress=stress,
    )


def run_full_calibration(
    *,
    days: int = 30,
    seed: int = 273,
    scale: str = "standard",
    grid_mode: str = "focused",
    use_vector_for_public: bool = True,
    out_dir: Optional[Path] = None,
    rust_scorer_cmd: Optional[str] = None,
    rust_params: Optional[ScorerParams] = None,
) -> Tuple[EvaluationReport, Dict[str, Any], str]:
    """Execute end-to-end calibration pass and optionally write JSON + Markdown reports."""
    t0 = time.monotonic()

    events, manifest = generate_30_day_corpus(days=days, seed=seed, scale=scale)
    uid_map = build_uid_scenario_map(events)
    observations = extract_observations(events, start_epoch_ms=manifest.start_epoch_ms)

    # Validate public dataset adapters (runs real deploy/parsers-ocsf/ VRL when vector is installed)
    pub_events, pub_engines = parse_offline_public_fixtures(use_vector=use_vector_for_public)
    pub_invalid = sum(1 for e in pub_events if validate_ocsf_event(e))
    public_summary = {
        "parsed_events": len(pub_events),
        "invalid_events": pub_invalid,
        "engines": pub_engines,
        "datasets": sorted({str(e.get("_public_dataset", "")) for e in pub_events}),
    }

    rust_verification: Optional[Dict[str, Any]] = None
    if rust_scorer_cmd:
        cmd = shlex.split(rust_scorer_cmd)
        # Default to the calibrated 2.7.3-rc.1 defaults (matching nanosiem_core::behavior::DEFAULT_*)
        eval_params = rust_params or ScorerParams(surprise_floor_bits=8.0)
        raw_out = run_rust_scorer_cmd(
            cmd, events, eval_params, cohort_members=manifest.cohort_members
        )
        rust_verification = raw_out.get("rust_verification")
        rust_res = scoring_result_from_rust_json(raw_out, eval_params)
        best = evaluate_scoring_result(rust_res, observations, manifest, uid_map)
        all_reports = [best]
    else:
        best, all_reports = run_grid_search(
            observations, manifest, uid_map, grid_mode=grid_mode
        )
    elapsed = time.monotonic() - t0

    defaults_payload = build_calibrated_defaults_json(
        best, all_reports, manifest, public_summary, elapsed
    )
    if rust_verification is not None:
        defaults_payload["rust_verification"] = rust_verification
    markdown_report = render_calibration_markdown(
        best, all_reports, manifest, public_summary, elapsed
    )

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "calibrated_defaults.json").write_text(
            json.dumps(defaults_payload, indent=2) + "\n", encoding="utf-8"
        )
        (out_dir / "CALIBRATION_BASELINE.md").write_text(
            markdown_report, encoding="utf-8"
        )

    return best, defaults_payload, markdown_report


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Run 2.7.3-rc.1 Continuous Baseline offline calibration & hyperparameter sweep."
    )
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--seed", type=int, default=273)
    ap.add_argument("--scale", choices=("standard", "smoke"), default="standard")
    ap.add_argument("--grid-mode", choices=("fast", "focused", "full"), default="focused")
    ap.add_argument("--no-vector", action="store_true", help="Skip vector vrl for public fixture check.")
    ap.add_argument(
        "--out-dir",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Directory to write calibrated_defaults.json and CALIBRATION_BASELINE.md.",
    )
    ap.add_argument(
        "--no-write",
        action="store_true",
        help="Do not write calibrated_defaults.json or CALIBRATION_BASELINE.md.",
    )
    ap.add_argument(
        "--rust-scorer-cmd",
        type=str,
        default=None,
        help="Optional external Rust scorer command to evaluate alongside the reference scorer.",
    )
    ap.add_argument(
        "--surprise-floor",
        type=float,
        default=None,
        help="Optional surprise_floor_bits override for --rust-scorer-cmd (default: 8.0).",
    )
    args = ap.parse_args()

    rust_params = (
        ScorerParams(surprise_floor_bits=args.surprise_floor)
        if args.surprise_floor is not None
        else None
    )
    effective_out_dir = None if args.no_write else args.out_dir

    best, payload, _ = run_full_calibration(
        days=args.days,
        seed=args.seed,
        scale=args.scale,
        grid_mode=args.grid_mode,
        use_vector_for_public=not args.no_vector,
        out_dir=effective_out_dir,
        rust_scorer_cmd=args.rust_scorer_cmd,
        rust_params=rust_params,
    )

    print(
        f"Calibration complete | all_gates_passed={best.all_gates_passed} | "
        f"attack_recall={best.attack_recall * 100:.1f}% ({best.attack_scenarios_recalled}/{best.attack_scenarios_total}) | "
        f"daily_top20_precision={best.daily_top20_precision * 100:.1f}% | "
        f"lift_vs_rarest={best.lift_over_rarest_first:.2f}x | "
        f"benign_fp_rate={best.benign_lookalike_fp_rate * 100:.1f}%"
    )
    if "rust_verification" in payload:
        rv = payload["rust_verification"]
        print(
            f"Rust verification | nan_or_inf={rv.get('nan_or_inf_count', 0)} | "
            f"panics={rv.get('panics', 0)} | "
            f"score_calls={rv.get('score_calls_checked', 0)} | "
            f"fencing={rv.get('packet_fencing_passed', 0)}/{rv.get('packet_fencing_checks', 0)} | "
            f"redaction={rv.get('redaction_stability_passed', 0)}/{rv.get('redaction_stability_checks', 0)} | "
            f"closure={rv.get('benign_closure_passed', 0)}/{rv.get('benign_closure_checks', 0)} | "
            f"runtime_ms={rv.get('runtime_ms', 0.0):.2f}"
        )
    if effective_out_dir is not None:
        print(f"Wrote {effective_out_dir / 'calibrated_defaults.json'} and {effective_out_dir / 'CALIBRATION_BASELINE.md'}")
    return 0 if best.all_gates_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
