# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure-Python Reference Scorer, Episode Correlator & Rarest-First Comparator.

Implements the exact mathematical primitives and adversarial defenses from the
converged 2.7.3-rc.1 Continuous Baseline & Anomaly Discovery architecture
(Opus 5.6 + Astra 6.3 blueprint, Fable 5.2 review, and Carbon review):
- Day-level Bernoulli occurrence with capped peer backoff & coverage gating
- Rolling-28d padding-resistant Beta-Binomial / Gamma-Poisson novelty propensity
  (exact log-space Lanczos/lgamma + base-2 log_sum_exp, clamped [0, 40] bits)
- 1-byte u8 log-quantized 28-active-day volume ring (`round(6 * log2(1 + x))`)
  with Median/MAD + IQR + sigma_floor + absolute effect-size floor & lagged anchor
- Outcome ratios (Beta-Binomial upper tail)
- Fast lane: 5-minute seasonal EWMA + distinct denied cloud ops/principal/hr +
  auth spray & success-after-N-failures
- 30-day privileged novelty budget (capped at 64/principal) + lagged CUSUM
- Web/API 4 mandatory scanner controls: SPA catch-all fingerprinting, route
  admission gate (route_cap=4096), discarded URL-ID inline-4/spill-16/HLL +
  always-on route CompactHll64, and novel query param detection
- Endpoint LOLBin parent->child + OCSFSKL1 skeletonizer + 3-gram Markov perplexity
- Poisoning defenses: event-time skew bound (reject learning, still score),
  score-before-learn + finding holdback, parser-version novelty quarantine,
  unknown-auth subject-explosion cap, peer-age minimum, stratified Daily Top-20
- Bounded non-transitive hub-safe episode correlator with 30-minute ingest-time
  late-arrival buffer and multi-day hub-degree pivot splitting
- Optional external Rust scorer command adapter (`--rust-scorer-cmd`).

CRITICAL INVARIANT: The scorer NEVER reads `_ground_truth_scenario`.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from typing import Any, Deque, Dict, Iterable, List, Optional, Sequence, Set, Tuple
import json
import math
import subprocess

try:
    from .canon import (
        HIGH_RISK_LOLBIN_PAIRS,
        STATIC_BENIGN_CLOUD_OP_PRIORS,
        STATIC_BENIGN_PARENT_CHILD_PRIORS,
        CompactHll64,
        TieredCardinalityTracker,
        canonicalize_cloud_principal,
        canonicalize_ephemeral_workload,
        char_trigram_perplexity_bits,
        classify_user_agent,
        contains_prompt_injection,
        detect_suspicious_cmdline,
        extract_query_param_names,
        fence_untrusted,
        is_privileged_cloud_op,
        is_privileged_iam_event,
        op_family,
        shannon_entropy_bits,
        skeletonize_cmdline,
        split_registered_domain,
        template_url_path,
    )
    from .schema import (
        CLASS_API_ACTIVITY,
        CLASS_AUTHENTICATION,
        CLASS_AUTHORIZE_SESSION,
        CLASS_DNS,
        CLASS_EMAIL,
        CLASS_GROUP_MANAGEMENT,
        CLASS_HTTP,
        CLASS_NETWORK,
        CLASS_PROCESS,
        CLASS_USER_MANAGEMENT,
    )
except ImportError:
    from canon import (  # type: ignore[no-redef]
        HIGH_RISK_LOLBIN_PAIRS,
        STATIC_BENIGN_CLOUD_OP_PRIORS,
        STATIC_BENIGN_PARENT_CHILD_PRIORS,
        CompactHll64,
        TieredCardinalityTracker,
        canonicalize_cloud_principal,
        canonicalize_ephemeral_workload,
        char_trigram_perplexity_bits,
        classify_user_agent,
        contains_prompt_injection,
        detect_suspicious_cmdline,
        extract_query_param_names,
        fence_untrusted,
        is_privileged_cloud_op,
        is_privileged_iam_event,
        op_family,
        shannon_entropy_bits,
        skeletonize_cmdline,
        split_registered_domain,
        template_url_path,
    )
    from schema import (  # type: ignore[no-redef]
        CLASS_API_ACTIVITY,
        CLASS_AUTHENTICATION,
        CLASS_AUTHORIZE_SESSION,
        CLASS_DNS,
        CLASS_EMAIL,
        CLASS_GROUP_MANAGEMENT,
        CLASS_HTTP,
        CLASS_NETWORK,
        CLASS_PROCESS,
        CLASS_USER_MANAGEMENT,
    )

DAY_MS = 86_400_000
HOUR_MS = 3_600_000
FIVE_MIN_MS = 300_000
FIFTEEN_MIN_MS = 900_000
THIRTY_MIN_MS = 1_800_000
TWO_HOUR_MS = 7_200_000
FIFTY_MIB = 50 * 1024 * 1024
MAX_SURPRISE_BITS = 40.0
LN2 = math.log(2.0)


# ---------------------------------------------------------------------------
# 1. Hyperparameters & Data Structures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ScorerParams:
    """Calibratable hyperparameters for the reference behavioral scorer."""

    alpha: float = 3.0                 # Peer backoff prior weight (Carbon: [2.0, 4.0])
    beta: float = 10.0                 # Novelty propensity Beta prior strength
    M_max: float = 25.0                # Beta-Binomial dispersion cap (prevents overconfidence)
    ewma_z_threshold: float = 4.5      # 5-min seasonal EWMA fast-lane z-threshold
    mad_iqr_floor: float = 2.5         # Minimum scale floor for u8 log-quantized volume
    surprise_floor_bits: float = 6.5   # Minimum surprise bits to emit a deviation
    min_episode_score: float = 9.0     # Minimum episode priority to enter Daily Top-20
    top_k_per_day: int = 20
    max_slots_per_subject: int = 2
    reserved_priv_slots: int = 5
    peer_min_days: int = 10            # Minimum peer age before contributing to peer prior
    parser_quarantine_hours: int = 6   # Quarantine duration on parser_version bump
    route_cap: int = 4096              # Hard ledger route cap (always-on HLL cap)
    priv_budget_cap: int = 64          # Exact unreviewed privileged triples cap per principal
    hub_min_actors: int = 10           # Multi-day historical actor degree threshold for hub split
    hub_min_days: int = 3              # Multi-day span required before pivot loses cross-actor merge
    shadow_anonymous_web: bool = True  # Anonymous client_cluster->route runs in shadow mode

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Deviation:
    """Single-source persisted behavioral measurement (`dataset='deviations'`)."""

    dev_id: int
    time_ms: int
    ingest_ms: int
    day_idx: int
    family: str               # cloud_iam | identity | process | web_api | dns_network
    signal_type: str
    subject: str
    object_key: str
    origin_source: str        # single-source RBAC provenance
    pivot_ip: str
    surprise_bits: float
    observed: float
    expected: float
    peer_expected: float
    active_days: int
    coverage: str             # NoHistory | Thin | Warm
    is_privileged: bool
    shadow: bool = False
    event_uid: str = ""
    contributing_uids: List[str] = field(default_factory=list)
    fenced_exemplar: str = ""
    prompt_injection_detected: bool = False
    details: str = ""


@dataclass
class Episode:
    """Bounded non-transitive hub-safe correlated anomaly episode."""

    episode_id: int
    day_idx: int
    anchor_time_ms: int
    last_event_ms: int
    last_ingest_ms: int
    primary_subject: str
    anchor_actors: Set[str]
    anchor_pivots: Set[str]
    families: Set[str]
    origin_sources: Set[str]
    is_privileged: bool
    deviations: List[Deviation]
    priority_score: float = 0.0
    episode_rev: int = 1
    event_uids: Set[str] = field(default_factory=set)
    prompt_injection_detected: bool = False

    def rank_blind_packet(self) -> Dict[str, Any]:
        """Compact rank-blind evidence packet for Tier-1 triage (score/rank withheld!)."""
        return {
            "episode_id": self.episode_id,
            "primary_subject": self.primary_subject,
            "families": sorted(self.families),
            "origin_sources": sorted(self.origin_sources),
            "is_privileged": self.is_privileged,
            "episode_rev": self.episode_rev,
            "event_count": len(self.deviations),
            "measurements": [
                {
                    "signal_type": d.signal_type,
                    "object_key": d.object_key,
                    "observed": round(d.observed, 3),
                    "expected": round(d.expected, 3),
                    "peer_expected": round(d.peer_expected, 4),
                    "active_days": d.active_days,
                    "coverage": d.coverage,
                    "fenced_exemplar": d.fenced_exemplar,
                }
                for d in self.deviations[:12]
            ],
        }


@dataclass
class StressMetrics:
    """Ledger memory, cap, and adversarial defense telemetry."""

    total_events_processed: int = 0
    total_deviations_emitted: int = 0
    shadow_deviations_emitted: int = 0
    total_episodes: int = 0
    backdated_events_rejected_from_learning: int = 0
    unknown_auth_overflow_events: int = 0
    subject_table_size: int = 0
    spa_catchall_hosts_learned: int = 0
    spa_catchall_requests_suppressed: int = 0
    admitted_routes: int = 0
    rejected_unadmitted_routes: int = 0
    route_cap_exceeded: bool = False
    parser_quarantine_triggers: int = 0
    parser_quarantine_suppressed: int = 0
    hub_pivots_split: int = 0
    false_cross_actor_nat_merges: int = 0
    late_arrival_merges: int = 0
    prompt_injection_events_fenced: int = 0
    max_priv_budget_used: int = 0
    priv_budget_saturations: int = 0
    estimated_ledger_ram_bytes: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScoringResult:
    """Complete deterministic output of a scoring pass."""

    params: ScorerParams
    deviations: List[Deviation]
    episodes: List[Episode]
    daily_top_k: Dict[int, List[Episode]]
    global_top_20: List[Episode]
    stress: StressMetrics


# ---------------------------------------------------------------------------
# 2. Pure Mathematical Functions (Exact Log-Space — Zero f64 Underflow)
# ---------------------------------------------------------------------------

def _clamp_bits(bits: float) -> float:
    if not math.isfinite(bits) or bits < 0.0:
        return 0.0
    return min(bits, MAX_SURPRISE_BITS)


def _log2_sum_exp(terms_log2: Sequence[float]) -> float:
    if not terms_log2:
        return -1e9
    m = max(terms_log2)
    acc = 0.0
    for t in terms_log2:
        diff = t - m
        if diff > -53.0:
            acc += 2.0 ** diff
    return m + math.log2(max(acc, 1e-300))


def bernoulli_surprise_bits(d_sb: float, d_s: float, p_gb: float, alpha: float) -> float:
    """Day-level Bernoulli surprise: `-log2((D_{s,b} + alpha * p_{g,b}) / (D_s + alpha))`."""
    denom = max(d_s + alpha, 1e-9)
    p = (max(0.0, d_sb) + alpha * max(p_gb, 1e-5)) / denom
    p = min(max(p, 1e-12), 1.0)
    return _clamp_bits(-math.log2(p))


def beta_binomial_upper_tail_bits(n: int, x: int, a: float, b: float) -> float:
    """Exact log-space `-log2 P(BetaBinomial(n, a, b) >= x)` clamped to [0, 40] bits."""
    if x <= 0:
        return 0.0
    if x > n or n <= 0:
        return MAX_SURPRISE_BITS
    a = max(a, 1e-4)
    b = max(b, 1e-4)

    lg_n1 = math.lgamma(n + 1)
    lg_ab = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
    lg_nab = math.lgamma(n + a + b)

    terms: List[float] = []
    max_term = -1e18
    for k in range(x, n + 1):
        ln_p = (
            lg_n1
            - math.lgamma(k + 1)
            - math.lgamma(n - k + 1)
            + math.lgamma(k + a)
            + math.lgamma(n - k + b)
            - lg_nab
            + lg_ab
        )
        t_log2 = ln_p / LN2
        if t_log2 > max_term:
            max_term = t_log2
        terms.append(t_log2)
        if k > x and t_log2 < max_term - 53.0:
            break

    log2_tail = min(0.0, _log2_sum_exp(terms))
    return _clamp_bits(-log2_tail)


def gamma_poisson_upper_tail_bits(x: int, shape_r: float, rate_beta: float) -> float:
    """Exact log-space `-log2 P(GammaPoisson(r, beta) >= x)` (Negative Binomial tail).

    Mean = `r / beta`. Defeats padding attacks because it depends on `x` alone, not `n`.
    """
    if x <= 0:
        return 0.0
    r = max(shape_r, 0.25)
    beta = max(rate_beta, 0.25)
    p = beta / (beta + 1.0)
    ln_p = math.log(p)
    ln_q = math.log(1.0 - p)
    lg_r = math.lgamma(r)

    terms: List[float] = []
    max_term = -1e18
    upper = x + 256
    for k in range(x, upper + 1):
        ln_pmf = (
            math.lgamma(k + r)
            - math.lgamma(k + 1)
            - lg_r
            + r * ln_p
            + k * ln_q
        )
        t_log2 = ln_pmf / LN2
        if t_log2 > max_term:
            max_term = t_log2
        terms.append(t_log2)
        if k > x and t_log2 < max_term - 53.0:
            break

    log2_tail = min(0.0, _log2_sum_exp(terms))
    return _clamp_bits(-log2_tail)


def quantize_log_u8(x: float) -> int:
    """Carbon Fix #3: `q = round(6 * log2(1 + x)) as u8` (0 up to 6.2 TiB in 1 byte)."""
    val = int(round(6.0 * math.log2(1.0 + max(0.0, x))))
    return max(0, min(255, val))


def dequantize_log_u8(q: int) -> float:
    return (2.0 ** (q / 6.0)) - 1.0


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = pct * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def volume_mad_iqr_z(
    q_today: int, history_q: Sequence[int], mad_iqr_floor: float
) -> Tuple[float, float, float]:
    """Return `(z_score, median_q, scale)` using `max(1.4826*MAD, 0.7413*IQR, sigma_floor)`."""
    if len(history_q) < 4:
        return 0.0, float(q_today), mad_iqr_floor
    s = sorted(history_q)
    med = _percentile(s, 0.5)
    abs_devs = sorted(abs(v - med) for v in s)
    mad = _percentile(abs_devs, 0.5)
    iqr = _percentile(s, 0.75) - _percentile(s, 0.25)
    scale = max(1.4826 * mad, 0.7413 * iqr, mad_iqr_floor)
    z = max(0.0, (q_today - med) / scale)
    return z, med, scale


# ---------------------------------------------------------------------------
# 3. Pre-Extracted Compact Observation Stream (Blind to Ground Truth!)
# ---------------------------------------------------------------------------

class Observation:
    """Stateless canonicalized view of one OCSF event (zero ground-truth fields)."""

    __slots__ = (
        "uid",
        "class_uid",
        "activity_id",
        "status_id",
        "time_ms",
        "ingest_ms",
        "day_idx",
        "five_min_bucket",
        "hour_of_day",
        "log_source",
        "parser_version",
        "subject",
        "host",
        "src_ip",
        "src_net24",
        "asn_number",
        "country",
        "device_name",
        "service_name",
        "operation",
        "account_uid",
        "resource_name",
        "error_code",
        "is_mfa",
        "logon_type_id",
        "event_code",
        "process_name",
        "parent_name",
        "cmd_skeleton",
        "suspicious_cmd_hits",
        "actual_permissions",
        "http_host",
        "http_method",
        "route_template",
        "raw_path",
        "discarded_ids",
        "param_names",
        "http_status",
        "resp_bytes",
        "content_type",
        "bot_score",
        "waf_blocked",
        "ua_family",
        "ja4",
        "authenticated_web_user",
        "dns_reg_domain",
        "dns_subdomain",
        "dns_perplexity",
        "cmd_perplexity",
        "bytes_out",
        "dst_ip",
        "dst_port",
        "dst_hostname",
        "prompt_injection",
        "fenced_exemplar",
    )

    def __init__(self, **kwargs: Any) -> None:
        for slot in self.__slots__:
            setattr(self, slot, kwargs.get(slot))


def _ip_to_net24(ip: str) -> str:
    parts = (ip or "").split(".")
    return ".".join(parts[:3]) if len(parts) == 4 else (ip or "unknown")


def extract_observations(
    events: Iterable[Dict[str, Any]], *, start_epoch_ms: Optional[int] = None
) -> List[Observation]:
    """Extract canonicalized, ground-truth-blind Observations from raw OCSF events."""
    ev_list = list(events)
    if not ev_list:
        return []
    if start_epoch_ms is None:
        # Derive epoch base from earliest ingest_time (not backdated event_time!)
        start_epoch_ms = min(int(e.get("ingest_time", e.get("time", 0))) for e in ev_list)
        start_epoch_ms = (start_epoch_ms // DAY_MS) * DAY_MS

    obs_list: List[Observation] = []
    for ev in ev_list:
        cid = int(ev.get("class_uid") or 0)
        act_id = int(ev.get("activity_id") or 0)
        status_id = int(ev.get("status_id") or 0)
        t_ms = int(ev.get("time") or 0)
        ing_ms = int(ev.get("ingest_time") or t_ms)
        day_idx = (t_ms - start_epoch_ms) // DAY_MS
        five_min_bucket = t_ms // FIVE_MIN_MS
        hour_of_day = int((t_ms // HOUR_MS) % 24)

        meta = ev.get("metadata") or {}
        uid = str(meta.get("uid") or "")
        log_source = str(meta.get("log_source") or "unknown")
        parser_version = str(meta.get("parser_version") or "1.0.0")
        event_code = str(meta.get("event_code") or "")

        src_ep = ev.get("src_endpoint") or {}
        dst_ep = ev.get("dst_endpoint") or {}
        src_ip = str(src_ep.get("ip") or "")
        asn = int(((src_ep.get("autonomous_system") or {}).get("number")) or 0)
        unmapped = ev.get("unmapped") or {}
        country = str(unmapped.get("geo_country") or "")
        device_name = str(unmapped.get("client_device") or "")

        dev = ev.get("device") or {}
        raw_host = str(dev.get("hostname") or dst_ep.get("hostname") or "")
        host = canonicalize_ephemeral_workload(raw_host) if raw_host else ""

        actor_user = str(((ev.get("actor") or {}).get("user") or {}).get("name") or "").lower()
        actor_uid = str(((ev.get("actor") or {}).get("user") or {}).get("uid") or "")
        subj_user = str((ev.get("user") or {}).get("name") or "").lower()

        http_req = ev.get("http_request") or {}
        http_resp = ev.get("http_response") or {}
        raw_ua = str(http_req.get("user_agent") or "")
        ua_family = classify_user_agent(raw_ua)

        # Prompt-injection detection across untrusted telemetry fields
        proc = ev.get("process") or {}
        raw_cmd = str(proc.get("cmd_line") or "")
        url_obj = http_req.get("url") or {}
        raw_path = str(url_obj.get("path") or "")
        raw_qs = str(url_obj.get("query_string") or "")
        email_subj = str((ev.get("email") or {}).get("subject") or "")

        pi_hit = (
            contains_prompt_injection(raw_ua)
            or contains_prompt_injection(raw_path)
            or contains_prompt_injection(raw_qs)
            or contains_prompt_injection(raw_cmd)
            or contains_prompt_injection(email_subj)
        )

        # Class-specific fields
        subject = ""
        service_name = ""
        operation = ""
        account_uid = ""
        resource_name = ""
        error_code = str(ev.get("status_code") or unmapped.get("error_code") or "")
        is_mfa = bool(ev.get("is_mfa", False))
        logon_type_id = int(ev.get("logon_type_id") or 0)
        process_name = ""
        parent_name = ""
        cmd_skeleton = ""
        suspicious_cmd_hits: Tuple[str, ...] = ()
        actual_permissions = int(ev.get("actual_permissions") or 0)
        http_host = ""
        http_method = ""
        route_template = ""
        discarded_ids: Tuple[str, ...] = ()
        param_names: Tuple[str, ...] = ()
        http_status = int(http_resp.get("code") or 0)
        resp_bytes = int(http_resp.get("length") or 0)
        content_type = str(http_resp.get("content_type") or "").lower()
        bot_score = int(unmapped.get("bot_score") or 50)
        waf_blocked = int(ev.get("disposition_id") or 0) in (2, 23, 25)
        ja4 = str(unmapped.get("ja4") or unmapped.get("ja3hash") or "")
        authenticated_web_user = ""
        dns_reg_domain = ""
        dns_subdomain = ""
        dns_perplexity = 0.0
        cmd_perplexity = 0.0
        bytes_out = int((ev.get("traffic") or {}).get("bytes_out") or 0)
        dst_ip = str(dst_ep.get("ip") or "")
        dst_port = int(dst_ep.get("port") or 0)
        dst_hostname = str(dst_ep.get("hostname") or "")
        fenced_ex = ""

        if cid == CLASS_API_ACTIVITY:
            cloud = ev.get("cloud") or {}
            account_uid = str((cloud.get("account") or {}).get("uid") or "")
            subject = canonicalize_cloud_principal(actor_user, actor_uid, account_uid)
            api = ev.get("api") or {}
            service_name = str((api.get("service") or {}).get("name") or "").lower()
            operation = str(api.get("operation") or "")
            resources = ev.get("resources") or []
            if resources and isinstance(resources, list) and isinstance(resources[0], dict):
                resource_name = str(resources[0].get("name") or resources[0].get("uid") or "")
            fenced_ex = fence_untrusted(f"{service_name}:{operation} ua={raw_ua}")

        elif cid == CLASS_AUTHENTICATION:
            subject = subj_user
            service_name = str((ev.get("service") or {}).get("name") or "")
            fenced_ex = fence_untrusted(f"auth {service_name} src={src_ip} ua={raw_ua}")

        elif cid in (CLASS_AUTHORIZE_SESSION, CLASS_GROUP_MANAGEMENT, CLASS_USER_MANAGEMENT):
            subject = actor_user or subj_user
            service_name = str((ev.get("group") or {}).get("name") or event_code)
            fenced_ex = fence_untrusted(f"iam {event_code} target={subj_user} group={service_name}")

        elif cid == CLASS_PROCESS:
            subject = actor_user or host
            process_name = str(proc.get("name") or "").lower()
            parent_proc = proc.get("parent_process") or (ev.get("actor") or {}).get("process") or {}
            parent_name = str(parent_proc.get("name") or "").lower()
            cmd_skeleton = skeletonize_cmdline(raw_cmd)
            suspicious_cmd_hits = tuple(detect_suspicious_cmdline(raw_cmd))
            cmd_perplexity = char_trigram_perplexity_bits(raw_cmd) if len(raw_cmd) >= 24 else 0.0
            fenced_ex = fence_untrusted(f"{parent_name} -> {process_name} | {raw_cmd}")

        elif cid == CLASS_HTTP:
            http_host = str(url_obj.get("hostname") or dst_ep.get("hostname") or "").lower()
            http_method = str(http_req.get("http_method") or "GET").upper()
            route_template, disc = template_url_path(raw_path)
            discarded_ids = tuple(disc)
            param_names = tuple(extract_query_param_names(raw_qs))
            authenticated_web_user = actor_user
            subject = authenticated_web_user or f"{http_host}:{route_template}"
            fenced_ex = fence_untrusted(f"{http_method} {http_host}{raw_path}?{raw_qs} ua={raw_ua}")

        elif cid == CLASS_DNS:
            subject = actor_user or host
            qname = str((ev.get("query") or {}).get("hostname") or "").lower()
            dns_subdomain, dns_reg_domain = split_registered_domain(qname)
            dns_perplexity = char_trigram_perplexity_bits(dns_subdomain) if dns_subdomain else 0.0
            fenced_ex = fence_untrusted(f"dns {qname}")

        elif cid == CLASS_NETWORK:
            subject = actor_user or host
            fenced_ex = fence_untrusted(f"net {dst_ip}:{dst_port} host={dst_hostname} bytes_out={bytes_out}")

        elif cid == CLASS_EMAIL:
            subject = actor_user
            fenced_ex = fence_untrusted(f"email subj={email_subj}")

        obs_list.append(
            Observation(
                uid=uid,
                class_uid=cid,
                activity_id=act_id,
                status_id=status_id,
                time_ms=t_ms,
                ingest_ms=ing_ms,
                day_idx=day_idx,
                five_min_bucket=five_min_bucket,
                hour_of_day=hour_of_day,
                log_source=log_source,
                parser_version=parser_version,
                subject=subject,
                host=host,
                src_ip=src_ip,
                src_net24=_ip_to_net24(src_ip),
                asn_number=asn,
                country=country,
                device_name=device_name,
                service_name=service_name,
                operation=operation,
                account_uid=account_uid,
                resource_name=resource_name,
                error_code=error_code,
                is_mfa=is_mfa,
                logon_type_id=logon_type_id,
                event_code=event_code,
                process_name=process_name,
                parent_name=parent_name,
                cmd_skeleton=cmd_skeleton,
                suspicious_cmd_hits=suspicious_cmd_hits,
                actual_permissions=actual_permissions,
                http_host=http_host,
                http_method=http_method,
                route_template=route_template,
                raw_path=raw_path,
                discarded_ids=discarded_ids,
                param_names=param_names,
                http_status=http_status,
                resp_bytes=resp_bytes,
                content_type=content_type,
                bot_score=bot_score,
                waf_blocked=waf_blocked,
                ua_family=ua_family,
                ja4=ja4,
                authenticated_web_user=authenticated_web_user,
                dns_reg_domain=dns_reg_domain,
                dns_subdomain=dns_subdomain,
                dns_perplexity=dns_perplexity,
                cmd_perplexity=cmd_perplexity,
                bytes_out=bytes_out,
                dst_ip=dst_ip,
                dst_port=dst_port,
                dst_hostname=dst_hostname,
                prompt_injection=pi_hit,
                fenced_exemplar=fenced_ex,
            )
        )
    return obs_list


# ---------------------------------------------------------------------------
# 4. Stateful Streaming Ledger & Reference Scorer
# ---------------------------------------------------------------------------

class _SeasonalEwma:
    """5-minute seasonal EWMA keyed by hour-of-day (0..23) for fast-lane bursts."""

    __slots__ = ("mu", "var", "n")

    def __init__(self) -> None:
        self.mu = [0.0] * 24
        self.var = [1.0] * 24
        self.n = [0] * 24

    def score_and_update(self, hour: int, count: float, *, learn: bool, floor_sigma: float = 1.5) -> Tuple[float, float]:
        mu = self.mu[hour]
        sd = max(math.sqrt(max(self.var[hour], 0.0)), floor_sigma)
        z = (count - mu) / sd if self.n[hour] >= 3 else 0.0
        if learn:
            a = 0.2 if self.n[hour] >= 3 else (1.0 / (self.n[hour] + 1))
            diff = count - mu
            self.mu[hour] = mu + a * diff
            self.var[hour] = (1.0 - a) * (self.var[hour] + a * diff * diff)
            self.n[hour] += 1
        return max(0.0, z), mu


class _SubjectState:
    """Per-subject bounded behavioral state in the ledger."""

    __slots__ = (
        "active_days",
        "edge_days",
        "volume_ring_q",
        "volume_ring_day",
        "daily_bytes_accum",
        "rolling_edge_history",
        "daily_edges_today",
        "daily_new_edges_today",
        "current_day",
        "priv_budget_unreviewed",
        "priv_budget_saturated",
        "cusum_stat",
        "ewma_rate",
        "denied_ops_window",
        "auth_fail_times",
        "auth_fail_recent_count",
        "dns_domain_hlls",
        "dns_domain_perplexity_hits",
        "last_asn_country",
        "last_asn_time_ms",
        "unreviewed_matured_count",
    )

    def __init__(self) -> None:
        self.active_days: Set[int] = set()
        self.edge_days: Dict[str, Set[int]] = defaultdict(set)
        self.volume_ring_q: Deque[int] = deque(maxlen=28)
        self.volume_ring_day: int = -999
        self.daily_bytes_accum: int = 0
        # Rolling 28-active-day novelty propensity (excluding first 7 burn-in active days!)
        self.rolling_edge_history: Deque[Tuple[int, int]] = deque(maxlen=28)  # (total_edges, new_edges)
        self.daily_edges_today: Set[str] = set()
        self.daily_new_edges_today: Set[str] = set()
        self.current_day: int = -999
        # 30-day privileged novelty budget (exact up to 64, never auto-ages!)
        self.priv_budget_unreviewed: Dict[Tuple[str, str, str], int] = {}
        self.priv_budget_saturated: bool = False
        self.cusum_stat: float = 0.0
        self.ewma_rate = _SeasonalEwma()
        self.denied_ops_window: Deque[Tuple[int, str]] = deque()
        self.auth_fail_times: Deque[int] = deque()
        self.auth_fail_recent_count: int = 0
        self.dns_domain_hlls: Dict[str, CompactHll64] = {}
        self.dns_domain_perplexity_hits: Dict[str, int] = defaultdict(int)
        self.last_asn_country: Tuple[int, str] = (0, "")
        self.last_asn_time_ms: int = 0
        self.unreviewed_matured_count: int = 0


class _RouteState:
    """Victim-side per-route baseline state (admitted routes only, capped at route_cap)."""

    __slots__ = (
        "admitted",
        "admission_nets",
        "admission_blocks",
        "admitted_params",
        "id_hll_day",
        "id_hll",
        "id_card_history",
        "client_id_trackers",
        "ewma_rate",
        "method_counts",
        "error_window",
        "bot_window",
        "login_fail_window",
        "last_alert_bucket",
    )

    def __init__(self) -> None:
        self.admitted: bool = False
        self.admission_nets: Set[str] = set()
        self.admission_blocks: Set[int] = set()
        self.admitted_params: Set[str] = set()
        self.id_hll_day: int = -999
        self.id_hll = CompactHll64(seed=273)
        self.id_card_history: Deque[float] = deque(maxlen=28)
        self.client_id_trackers: Dict[str, TieredCardinalityTracker] = {}
        self.ewma_rate = _SeasonalEwma()
        self.method_counts: Dict[str, int] = defaultdict(int)
        self.error_window: Deque[Tuple[int, int]] = deque()  # (time_ms, is_err)
        self.bot_window: Deque[Tuple[int, int]] = deque()    # (time_ms, is_low_bot)
        self.login_fail_window: Deque[Tuple[int, int]] = deque()
        self.last_alert_bucket: Dict[str, int] = {}


def _build_subject_to_cohort(cohort_members: Optional[Dict[str, List[str]]]) -> Dict[str, str]:
    mapping: Dict[str, str] = {}
    if not cohort_members:
        return mapping
    for cohort, members in cohort_members.items():
        for m in members:
            mapping[m.lower()] = cohort
    return mapping


def _coverage_label(active_days: int) -> str:
    if active_days <= 0:
        return "NoHistory"
    if active_days < 3:
        return "Thin"
    return "Warm"


def score_observations(
    observations: Sequence[Observation],
    params: Optional[ScorerParams] = None,
    *,
    cohort_members: Optional[Dict[str, List[str]]] = None,
) -> ScoringResult:
    """Run the full deterministic streaming reference scorer & episode correlator."""
    cfg = params or ScorerParams()
    stress = StressMetrics(total_events_processed=len(observations))
    subj_cohort = _build_subject_to_cohort(cohort_members)

    subjects: Dict[str, _SubjectState] = {}
    # Peer edge-day tracking: cohort -> edge_key -> subject -> active_days_count
    peer_edge_counts: Dict[str, Dict[str, Dict[str, int]]] = defaultdict(
        lambda: defaultdict(dict)
    )
    cohort_subject_days: Dict[str, Dict[str, int]] = defaultdict(dict)

    # SPA catch-all fingerprinting: host -> (size_bucket, content_type) -> set of distinct paths
    spa_sig_paths: Dict[str, Dict[Tuple[int, str], Set[str]]] = defaultdict(lambda: defaultdict(set))
    spa_catchall_sigs: Dict[str, Set[Tuple[int, str]]] = defaultdict(set)

    # Route admission & victim-side baselines
    routes: Dict[str, _RouteState] = {}
    admitted_route_count = 0

    # Parser-version quarantine: log_source -> (seen_versions, quarantine_until_ingest_ms)
    parser_versions: Dict[str, Tuple[Set[str], int]] = {}

    # Multi-day historical actor degree per pivot IP (Carbon Fix #5: never current-hour burst!)
    # ip -> {actor -> set of days}
    pivot_actor_days: Dict[str, Dict[str, Set[int]]] = defaultdict(lambda: defaultdict(set))
    hub_pivots: Set[str] = set()

    # 5-minute rate bucket counters: (key, five_min_bucket) -> count
    bucket_counts: Dict[Tuple[str, int], int] = defaultdict(int)
    last_bucket_for_key: Dict[str, Tuple[int, int]] = {}  # key -> (bucket, hour)

    deviations: List[Deviation] = []
    next_dev_id = 1

    # Monotonic peak-update guard per (dedup_subject, signal_type, bucket) so growing
    # daily/window signals (e.g. padding attack x=4->22, IAM enum 8->42) update peak
    # surprise in place instead of freezing at the first crossing!
    emitted_window_peak: Dict[Tuple[str, str, int], Deviation] = {}

    def get_subject(name: str, *, create: bool = True) -> Optional[_SubjectState]:
        st = subjects.get(name)
        if st is None and create:
            st = _SubjectState()
            subjects[name] = st
        return st

    def is_parser_quarantined(log_source: str, version: str, ingest_ms: int) -> bool:
        prev = parser_versions.get(log_source)
        if prev is None:
            parser_versions[log_source] = ({version}, -1)
            return False
        seen_vers, until_ms = prev
        if version not in seen_vers:
            seen_vers.add(version)
            until_ms = ingest_ms + cfg.parser_quarantine_hours * HOUR_MS
            parser_versions[log_source] = (seen_vers, until_ms)
            stress.parser_quarantine_triggers += 1
            return True
        return ingest_ms < until_ms

    def peer_prior(subject: str, edge_key: str, *, static_prior: float = 0.0) -> float:
        """Compute capped peer prior p_{g,b} (Carbon Fix #1 + Fable peer-age guard)."""
        cohort = subj_cohort.get(subject, "tenant")
        peers_days = cohort_subject_days.get(cohort)
        if not peers_days:
            return max(static_prior, 1e-4)

        eligible_days = [
            d for u, d in peers_days.items() if u != subject and d >= cfg.peer_min_days
        ]
        if not eligible_days:
            return max(static_prior, 1e-4)

        med_d = _percentile(sorted(eligible_days), 0.5)
        edge_map = peer_edge_counts[cohort].get(edge_key, {})
        num = 0.0
        den = 0.0
        for u, d in peers_days.items():
            if u == subject or d < cfg.peer_min_days:
                continue
            cap_w = min(float(d), med_d)
            den += cap_w
            u_eb = edge_map.get(u, 0)
            if u_eb > 0:
                num += min(float(u_eb), cap_w)
        if den <= 0.0:
            return max(static_prior, 1e-4)
        return max(num / den, static_prior, 1e-4)

    start_epoch_ms = (
        min(int(o.ingest_ms) for o in observations) // DAY_MS * DAY_MS
        if observations
        else 0
    )

    def emit_deviation(
        obs: Observation,
        *,
        family: str,
        signal_type: str,
        subject: str,
        object_key: str,
        surprise_bits: float,
        observed: float,
        expected: float,
        peer_expected: float,
        active_days: int,
        is_privileged: bool,
        shadow: bool = False,
        dedup_bucket: Optional[int] = None,
        dedup_subject: Optional[str] = None,
        backdated: bool = False,
        details: str = "",
    ) -> Optional[Deviation]:
        nonlocal next_dev_id
        s_bits = _clamp_bits(surprise_bits)
        if s_bits < cfg.surprise_floor_bits and not is_privileged:
            return None
        # Backdated poisoning attempts anchor onto ingest day/time so attackers
        # cannot bury alerts inside closed historical days.
        eff_time_ms = obs.ingest_ms if backdated else obs.time_ms
        eff_day_idx = ((obs.ingest_ms - start_epoch_ms) // DAY_MS) if backdated else obs.day_idx
        if dedup_bucket is not None:
            eff_dedup = eff_day_idx if backdated else dedup_bucket
            gk = (dedup_subject or subject, f"{signal_type}:{object_key}", eff_dedup)
            existing_dev = emitted_window_peak.get(gk)
            if existing_dev is not None:
                if obs.uid and len(existing_dev.contributing_uids) < 32 and obs.uid not in existing_dev.contributing_uids:
                    existing_dev.contributing_uids.append(obs.uid)
                if s_bits > existing_dev.surprise_bits:
                    existing_dev.surprise_bits = s_bits
                    existing_dev.observed = observed
                    existing_dev.details = details
                    existing_dev.event_uid = obs.uid
                return existing_dev
        dev = Deviation(
            dev_id=next_dev_id,
            time_ms=eff_time_ms,
            ingest_ms=obs.ingest_ms,
            day_idx=eff_day_idx,
            family=family,
            signal_type=signal_type,
            subject=subject,
            object_key=object_key,
            origin_source=obs.log_source,
            pivot_ip=obs.src_ip,
            surprise_bits=s_bits,
            observed=observed,
            expected=expected,
            peer_expected=peer_expected,
            active_days=active_days,
            coverage=_coverage_label(active_days),
            is_privileged=is_privileged,
            shadow=shadow,
            event_uid=obs.uid,
            contributing_uids=[obs.uid] if obs.uid else [],
            fenced_exemplar=obs.fenced_exemplar,
            prompt_injection_detected=obs.prompt_injection,
            details=details,
        )
        next_dev_id += 1
        if dedup_bucket is not None:
            emitted_window_peak[gk] = dev
        if shadow:
            stress.shadow_deviations_emitted += 1
        else:
            stress.total_deviations_emitted += 1
        deviations.append(dev)
        return dev

    def rollover_subject_day(subj_name: str, st: _SubjectState, new_day: int) -> None:
        """Finalize previous day's volume ring & rolling 28d propensity stats."""
        if st.current_day == new_day:
            return
        if st.current_day != -999:
            # Finalize volume ring (active days only!)
            if st.daily_bytes_accum > 0:
                st.volume_ring_q.append(quantize_log_u8(float(st.daily_bytes_accum)))
            # Finalize rolling 28-active-day novelty propensity (excluding first 7 burn-in days!)
            if len(st.active_days) > 7 and len(st.daily_edges_today) > 0:
                st.rolling_edge_history.append(
                    (len(st.daily_edges_today), len(st.daily_new_edges_today))
                )
            st.daily_bytes_accum = 0
            st.daily_edges_today.clear()
            st.daily_new_edges_today.clear()
        st.current_day = new_day

    def learn_edge(subj_name: str, st: _SubjectState, edge_key: str, day_idx: int, *, holdback: bool) -> None:
        if holdback:
            return
        st.active_days.add(day_idx)
        st.edge_days[edge_key].add(day_idx)
        cohort = subj_cohort.get(subj_name, "tenant")
        cohort_subject_days[cohort][subj_name] = len(st.active_days)
        peer_edge_counts[cohort][edge_key][subj_name] = len(st.edge_days[edge_key])

    def update_pivot_hub(ip: str, actor: str, day_idx: int) -> None:
        if not ip or not actor or ip == "0.0.0.0":
            return
        amap = pivot_actor_days[ip]
        amap[actor].add(day_idx)
        if ip not in hub_pivots and len(amap) >= cfg.hub_min_actors:
            # Require multi-day historical breadth (Carbon Fix #5: never current-hour burst!)
            distinct_days: Set[int] = set()
            for days_set in amap.values():
                distinct_days.update(days_set)
            if len(distinct_days) >= cfg.hub_min_days:
                hub_pivots.add(ip)
                stress.hub_pivots_split += 1

    def check_volume_spike(obs: Observation, subj_name: str, st: _SubjectState, add_bytes: int, family: str) -> bool:
        """Score cumulative daily egress/transfer bytes using Median/MAD + IQR + 50 MiB / 3x floor."""
        if add_bytes <= 0:
            return False
        st.daily_bytes_accum += add_bytes
        if len(st.volume_ring_q) < 4:
            return False
        q_today = quantize_log_u8(float(st.daily_bytes_accum))
        z, med_q, scale = volume_mad_iqr_z(q_today, st.volume_ring_q, cfg.mad_iqr_floor)
        med_bytes = dequantize_log_u8(int(round(med_q)))
        abs_floor = max(float(FIFTY_MIB), 3.0 * med_bytes)
        if z >= 3.2 and st.daily_bytes_accum >= abs_floor:
            # Convert robust z into surprise-bit scale cleanly
            surprise = min(MAX_SURPRISE_BITS, 3.0 + 2.0 * z)
            emit_deviation(
                obs,
                family=family,
                signal_type="volume_mad_iqr_spike",
                subject=subj_name,
                object_key="daily_bytes_out",
                surprise_bits=surprise,
                observed=float(st.daily_bytes_accum),
                expected=med_bytes,
                peer_expected=scale,
                active_days=len(st.active_days),
                is_privileged=False,
                dedup_bucket=obs.day_idx,
                details=f"z={z:.2f}, q={q_today}, med_q={med_q:.1f}, scale={scale:.2f}",
            )
            return True
        return False

    # -----------------------------------------------------------------------
    # Main Streaming Pass (strictly in ingest order!)
    # -----------------------------------------------------------------------
    for obs in observations:
        if obs.prompt_injection:
            stress.prompt_injection_events_fenced += 1

        # 1. Event-time skew bound (Fable Poisoning Defense #3 -> defeats A09!)
        skew_bound = 2 * HOUR_MS if obs.class_uid == CLASS_API_ACTIVITY else FIFTEEN_MIN_MS
        skew_ms = abs(obs.ingest_ms - obs.time_ms)
        backdated = skew_ms > skew_bound
        learn_allowed = not backdated
        if backdated:
            stress.backdated_events_rejected_from_learning += 1

        # 2. Parser-version novelty quarantine (Fable + Carbon -> defeats B07!)
        quarantined = is_parser_quarantined(obs.log_source, obs.parser_version, obs.ingest_ms)

        # -------------------------------------------------------------------
        # CLASS 6003: Cloud / IAM API Activity
        # -------------------------------------------------------------------
        if obs.class_uid == CLASS_API_ACTIVITY:
            subj = obs.subject
            st = get_subject(subj, create=True)
            assert st is not None
            if learn_allowed:
                rollover_subject_day(subj, st, obs.day_idx)
                update_pivot_hub(obs.src_ip, subj, obs.day_idx)

            d_s = len(st.active_days)
            op_l = obs.operation.lower()
            is_priv = is_privileged_cloud_op(op_l)
            edge_op = f"cloud_op:{obs.service_name}:{op_l}"
            edge_res = f"cloud_res:{obs.account_uid}:{obs.resource_name}" if obs.resource_name else ""

            holdback = False

            # A. Distinct Denied Ops / Principal / Hr (Fable + Carbon -> catches A06!)
            if obs.status_id == 2 and obs.error_code.lower() in ("accessdenied", "unauthorizedoperation", "client.unauthorizedoperation"):
                st.denied_ops_window.append((obs.time_ms, f"{obs.service_name}:{op_l}"))
                cutoff = obs.time_ms - HOUR_MS
                while st.denied_ops_window and st.denied_ops_window[0][0] < cutoff:
                    st.denied_ops_window.popleft()
                distinct_denied = len({op for _, op in st.denied_ops_window})
                if distinct_denied >= 8:
                    surprise = min(MAX_SURPRISE_BITS, 6.0 + 3.2 * math.log2(distinct_denied))
                    emit_deviation(
                        obs,
                        family="cloud_iam",
                        signal_type="distinct_denied_ops_per_hour",
                        subject=subj,
                        object_key="cloud_access_denied_enum",
                        surprise_bits=surprise,
                        observed=float(distinct_denied),
                        expected=0.5,
                        peer_expected=0.1,
                        active_days=d_s,
                        is_privileged=False,
                        dedup_bucket=obs.time_ms // HOUR_MS,
                        details=f"{distinct_denied} distinct denied AWS ops in 1h",
                    )
                    holdback = True

            # B. Privileged Edge Lane + 30-Day Privileged Novelty Budget + Lagged CUSUM (catches A01, A03, A09, A10, A11, A14, A16, A20, A21, A24, A28!)
            if is_priv:
                d_sb = len(st.edge_days.get(edge_op, set()))
                p_gb = peer_prior(subj, edge_op, static_prior=0.0)
                s_bits = bernoulli_surprise_bits(d_sb, max(d_s, 1), p_gb, cfg.alpha)

                # Unreviewed privileged triples NEVER auto-age into trusted!
                fam = op_family(obs.service_name, op_l)
                scope = obs.resource_name[:48] if obs.resource_name else "account"
                triple = (fam, obs.account_uid, scope)
                if d_sb == 0 and triple not in st.priv_budget_unreviewed:
                    if len(st.priv_budget_unreviewed) < cfg.priv_budget_cap:
                        st.priv_budget_unreviewed[triple] = obs.day_idx
                    elif not st.priv_budget_saturated:
                        st.priv_budget_saturated = True
                        stress.priv_budget_saturations += 1
                    stress.max_priv_budget_used = max(
                        stress.max_priv_budget_used, len(st.priv_budget_unreviewed)
                    )
                # Prune triples older than 30d ONLY for budget counting (they stay unmatured!)
                recent_priv = sum(
                    1 for d0 in st.priv_budget_unreviewed.values() if obs.day_idx - d0 <= 30
                )
                # Lagged CUSUM with capped step contribution
                step = min(3.5, max(0.0, s_bits - 4.0) * 0.5)
                st.cusum_stat = max(0.0, st.cusum_stat + step - 0.5)

                if d_sb == 0 or recent_priv >= 1:
                    # Boost reflects both first-time privileged op surprise and cumulative 30d novelty budget
                    eff_bits = max(
                        s_bits,
                        9.5 + 2.2 * math.log2(1 + recent_priv) + min(4.0, 0.5 * st.cusum_stat),
                    )
                    if backdated:
                        eff_bits = max(eff_bits, 11.0)
                    emit_deviation(
                        obs,
                        family="cloud_iam",
                        signal_type="privileged_capability_expansion",
                        subject=subj,
                        object_key=f"{fam}:{op_l}",
                        surprise_bits=eff_bits,
                        observed=float(recent_priv),
                        expected=0.0,
                        peer_expected=p_gb,
                        active_days=d_s,
                        is_privileged=True,
                        dedup_bucket=obs.day_idx,
                        backdated=backdated,
                        details=f"30d_priv_budget={recent_priv}, cusum={st.cusum_stat:.1f}, backdated={backdated}",
                    )
                    holdback = True  # Unreviewed privileged edges NEVER mature automatically!

            # C. Non-privileged resource/edge novelty + Padding-Resistant Beta-Binomial/Gamma-Poisson (catches A08, absorbs B02/B03/B06/B07!)
            elif obs.status_id == 1:
                static_p = STATIC_BENIGN_CLOUD_OP_PRIORS.get(op_l, 0.0)
                if quarantined:
                    stress.parser_quarantine_suppressed += 1
                elif edge_res:
                    is_new_res = len(st.edge_days.get(edge_res, set())) == 0
                    st.daily_edges_today.add(edge_res)
                    if is_new_res:
                        st.daily_new_edges_today.add(edge_res)
                    n_today = len(st.daily_edges_today)
                    x_today = len(st.daily_new_edges_today)

                    # Only evaluate propensity after burn-in (Warm coverage)
                    if d_s >= 7 and x_today >= 4:
                        k_28 = sum(t_e for t_e, _ in st.rolling_edge_history)
                        n_28 = sum(n_e for _, n_e in st.rolling_edge_history)
                        days_28 = max(len(st.rolling_edge_history), 1)
                        q_g = 0.25 if subj_cohort.get(subj) == "developers" else 0.08
                        q_s = (n_28 + cfg.beta * q_g) / (k_28 + cfg.beta)
                        q_s = min(max(q_s, 0.01), 0.85)
                        m_cap = min(k_28 + cfg.beta, cfg.M_max)
                        bb_bits = beta_binomial_upper_tail_bits(
                            n_today, x_today, m_cap * q_s, m_cap * (1.0 - q_s)
                        )
                        # Gamma-Poisson on x_today alone defeats padding attacks (A08)!
                        mean_new = (n_28 + 1.5) / (days_28 + 1.0)
                        gp_bits = gamma_poisson_upper_tail_bits(
                            x_today, shape_r=max(1.0, mean_new * 2.0), rate_beta=2.0
                        )
                        prop_bits = max(bb_bits, gp_bits)
                        if prop_bits >= cfg.surprise_floor_bits:
                            emit_deviation(
                                obs,
                                family="cloud_iam",
                                signal_type="novelty_propensity_burst",
                                subject=subj,
                                object_key="cloud_new_resources",
                                surprise_bits=prop_bits,
                                observed=float(x_today),
                                expected=mean_new,
                                peer_expected=q_g,
                                active_days=d_s,
                                is_privileged=False,
                                dedup_bucket=obs.day_idx,
                                details=f"n={n_today}, x={x_today}, bb={bb_bits:.1f}b, gp={gp_bits:.1f}b",
                            )
                            holdback = True

                # Single-edge non-privileged cloud op surprise (only if Warm coverage & not static prior)
                if not quarantined and d_s >= 3 and static_p == 0.0:
                    d_sb = len(st.edge_days.get(edge_op, set()))
                    p_gb = peer_prior(subj, edge_op, static_prior=0.0)
                    s_bits = bernoulli_surprise_bits(d_sb, d_s, p_gb, cfg.alpha)
                    if d_sb == 0 and s_bits >= cfg.surprise_floor_bits:
                        emit_deviation(
                            obs,
                            family="cloud_iam",
                            signal_type="bernoulli_cloud_op_novel",
                            subject=subj,
                            object_key=edge_op,
                            surprise_bits=s_bits,
                            observed=1.0,
                            expected=p_gb,
                            peer_expected=p_gb,
                            active_days=d_s,
                            is_privileged=False,
                            dedup_bucket=obs.day_idx,
                        )

            # D. S3/Cloud bulk bytes_out spike (e.g. A03 2.4 GiB S3 exfil!)
            if obs.bytes_out > 0:
                if check_volume_spike(obs, subj, st, obs.bytes_out, "cloud_iam"):
                    holdback = True

            # Score-Before-Learn: learn only after scoring, if allowed and not held back
            if learn_allowed and not holdback and not is_priv:
                learn_edge(subj, st, edge_op, obs.day_idx, holdback=False)
                if edge_res:
                    learn_edge(subj, st, edge_res, obs.day_idx, holdback=False)

        # -------------------------------------------------------------------
        # CLASS 3002: Authentication (Okta / Entra / Windows Security)
        # -------------------------------------------------------------------
        elif obs.class_uid == CLASS_AUTHENTICATION:
            subj = obs.subject
            existing = get_subject(subj, create=False)

            # Fable Poisoning Defense #6: Failed-login usernames for unknown principals
            # MUST NOT create ledger subjects (defeats A03 10,000-fake-username explosion!).
            if obs.status_id == 2 and existing is None:
                stress.unknown_auth_overflow_events += 1
                bkey = f"auth_spray_unknown:{obs.src_net24}"
                if len(bucket_counts) > 4096:
                    # Prune expired 5m buckets to keep unknown-auth tracking strictly bounded
                    stale_cutoff = obs.five_min_bucket - 12
                    for k_old in [k for k in bucket_counts if k[1] < stale_cutoff]:
                        del bucket_counts[k_old]
                bucket_counts[(bkey, obs.five_min_bucket)] += 1
                cnt = bucket_counts[(bkey, obs.five_min_bucket)]
                if cnt == 50:
                    emit_deviation(
                        obs,
                        family="identity",
                        signal_type="credential_stuffing_overflow",
                        subject=f"net:{obs.src_net24}",
                        object_key="unknown_user_auth_spray",
                        surprise_bits=12.5,
                        observed=float(cnt),
                        expected=1.0,
                        peer_expected=0.01,
                        active_days=14,
                        is_privileged=False,
                        dedup_bucket=obs.five_min_bucket,
                        details="unknown-username spray captured in bounded overflow counter",
                    )
                continue

            st = get_subject(subj, create=True)
            assert st is not None
            if learn_allowed:
                rollover_subject_day(subj, st, obs.day_idx)
                if obs.status_id == 1:
                    update_pivot_hub(obs.src_ip, subj, obs.day_idx)

            d_s = len(st.active_days)
            holdback = False

            if obs.status_id == 2:
                # Track auth failure burst for known principal (catches A22, A25!)
                st.auth_fail_times.append(obs.time_ms)
                cutoff = obs.time_ms - FIFTEEN_MIN_MS
                while st.auth_fail_times and st.auth_fail_times[0] < cutoff:
                    st.auth_fail_times.popleft()
                st.auth_fail_recent_count = len(st.auth_fail_times)
                if st.auth_fail_recent_count >= 12:
                    s_bits = min(MAX_SURPRISE_BITS, 8.0 + 2.5 * math.log2(st.auth_fail_recent_count))
                    emit_deviation(
                        obs,
                        family="identity",
                        signal_type="mfa_or_auth_failure_burst",
                        subject=subj,
                        object_key="mfa_fatigue" if obs.is_mfa else "auth_spray",
                        surprise_bits=s_bits,
                        observed=float(st.auth_fail_recent_count),
                        expected=0.2,
                        peer_expected=0.05,
                        active_days=d_s,
                        is_privileged=obs.is_mfa,
                        dedup_bucket=obs.time_ms // FIFTEEN_MIN_MS,
                        details=f"{st.auth_fail_recent_count} failures in 15m (mfa={obs.is_mfa})",
                    )
                    holdback = True
            elif obs.status_id == 1 and obs.activity_id == 1:
                # 1. Success-after-N-failures (A22, A25!)
                if st.auth_fail_recent_count >= 10:
                    emit_deviation(
                        obs,
                        family="identity",
                        signal_type="auth_success_after_n_failures",
                        subject=subj,
                        object_key=obs.service_name or obs.host or "logon",
                        surprise_bits=16.5,
                        observed=float(st.auth_fail_recent_count),
                        expected=0.0,
                        peer_expected=0.005,
                        active_days=d_s,
                        is_privileged=True,
                        dedup_bucket=obs.day_idx,
                        details=f"success after {st.auth_fail_recent_count} recent failures",
                    )
                    st.auth_fail_recent_count = 0
                    st.auth_fail_times.clear()
                    holdback = True

                # 2. Novel ASN + country / unmanaged device for Warm user (catches A03, A15, A25!)
                asn_edge = f"auth_asn:{obs.asn_number}:{obs.country}"
                dev_edge = f"auth_dev:{obs.device_name}" if obs.device_name else ""
                if d_s >= 3:
                    d_asn = len(st.edge_days.get(asn_edge, set()))
                    p_asn = peer_prior(subj, asn_edge, static_prior=0.0)
                    s_asn = bernoulli_surprise_bits(d_asn, d_s, p_asn, cfg.alpha)
                    d_dev = len(st.edge_days.get(dev_edge, set())) if dev_edge else 1

                    # Impossible travel check (country switch within 2 hours)
                    prev_asn, prev_cc = st.last_asn_country
                    impossible_travel = (
                        bool(prev_cc)
                        and bool(obs.country)
                        and prev_cc != obs.country
                        and 0 < (obs.time_ms - st.last_asn_time_ms) <= TWO_HOUR_MS
                    )

                    if d_asn == 0 and (s_asn >= cfg.surprise_floor_bits or impossible_travel):
                        boost = 4.5 if (d_dev == 0 or impossible_travel) else 0.0
                        emit_deviation(
                            obs,
                            family="identity",
                            signal_type="impossible_travel_or_novel_asn" if impossible_travel else "novel_auth_asn_device",
                            subject=subj,
                            object_key=asn_edge,
                            surprise_bits=s_asn + boost,
                            observed=1.0,
                            expected=p_asn,
                            peer_expected=p_asn,
                            active_days=d_s,
                            is_privileged=impossible_travel,
                            dedup_bucket=obs.day_idx,
                            details=f"asn={obs.asn_number}, cc={obs.country}, new_dev={d_dev == 0}",
                        )
                        holdback = True

                # 3. Lateral network logon breadth (`logon_type_id == 3` across novel hosts -> catches A18!)
                if obs.logon_type_id == 3 and obs.host:
                    lat_edge = f"net_logon_host:{obs.host}"
                    if len(st.edge_days.get(lat_edge, set())) == 0:
                        st.daily_new_edges_today.add(lat_edge)
                        novel_hosts_today = sum(
                            1 for e in st.daily_new_edges_today if e.startswith("net_logon_host:")
                        )
                        if novel_hosts_today >= 3:
                            emit_deviation(
                                obs,
                                family="identity",
                                signal_type="lateral_network_logon_spread",
                                subject=subj,
                                object_key="novel_smb_winrm_hosts",
                                surprise_bits=11.0 + 2.0 * math.log2(novel_hosts_today),
                                observed=float(novel_hosts_today),
                                expected=0.1,
                                peer_expected=0.05,
                                active_days=d_s,
                                is_privileged=True,
                                dedup_bucket=obs.day_idx,
                                details=f"{novel_hosts_today} novel hosts via logon_type=3",
                            )
                            holdback = True

                if learn_allowed and not holdback:
                    learn_edge(subj, st, asn_edge, obs.day_idx, holdback=False)
                    if dev_edge:
                        learn_edge(subj, st, dev_edge, obs.day_idx, holdback=False)
                    st.last_asn_country = (obs.asn_number, obs.country)
                    st.last_asn_time_ms = obs.time_ms

        # -------------------------------------------------------------------
        # CLASS 3003 / 3006 / 3007: Privileged IAM Management (MFA enroll, Group add, Special Privs)
        # -------------------------------------------------------------------
        elif obs.class_uid in (CLASS_AUTHORIZE_SESSION, CLASS_GROUP_MANAGEMENT, CLASS_USER_MANAGEMENT):
            subj = obs.subject
            st = get_subject(subj, create=True)
            assert st is not None
            d_s = len(st.active_days)
            edge_iam = f"iam_mgmt:{obs.event_code}:{obs.service_name}"
            is_priv = is_privileged_iam_event(obs.event_code) or obs.class_uid in (
                CLASS_AUTHORIZE_SESSION,
                CLASS_GROUP_MANAGEMENT,
            )
            d_sb = len(st.edge_days.get(edge_iam, set()))
            if is_priv and d_sb == 0:
                p_gb = peer_prior(subj, edge_iam, static_prior=0.0)
                s_bits = max(bernoulli_surprise_bits(d_sb, max(d_s, 1), p_gb, cfg.alpha), 13.5)
                emit_deviation(
                    obs,
                    family="identity",
                    signal_type="privileged_iam_change",
                    subject=subj,
                    object_key=edge_iam,
                    surprise_bits=s_bits,
                    observed=1.0,
                    expected=0.0,
                    peer_expected=p_gb,
                    active_days=d_s,
                    is_privileged=True,
                    dedup_bucket=obs.day_idx,
                )

        # -------------------------------------------------------------------
        # CLASS 1007: Process Activity (parent->child, OCSFSKL1, LOLBin, LSASS access)
        # -------------------------------------------------------------------
        elif obs.class_uid == CLASS_PROCESS:
            subj = obs.subject
            st = get_subject(subj, create=True)
            assert st is not None
            if learn_allowed:
                rollover_subject_day(subj, st, obs.day_idx)
            d_s = len(st.active_days)
            holdback = False

            pair = (obs.parent_name, obs.process_name)
            edge_pair = f"proc_pair:{obs.parent_name}->{obs.process_name}"
            edge_skel = f"proc_skel:{obs.process_name}:{obs.cmd_skeleton}"

            # 1. LSASS credential access (EID 10 / 1007 Open with high access mask -> catches A12!)
            if obs.activity_id == 3 and obs.process_name == "lsass.exe" and (obs.actual_permissions & 0x1010) != 0:
                emit_deviation(
                    obs,
                    family="process",
                    signal_type="lsass_credential_access",
                    subject=subj,
                    object_key=f"{obs.parent_name}->lsass.exe",
                    surprise_bits=20.0,
                    observed=float(obs.actual_permissions),
                    expected=0.0,
                    peer_expected=0.0001,
                    active_days=d_s,
                    is_privileged=True,
                    dedup_bucket=obs.day_idx,
                    details=f"granted_access=0x{obs.actual_permissions:x}",
                )
                holdback = True

            # 2. High-risk LOLBin parent->child OR deterministic OCSFSKL1 suspicious cmdline (catches A04, A11, A13, A18, A20, A23, A24, A26, A27, A30!)
            is_lolbin = pair in HIGH_RISK_LOLBIN_PAIRS
            has_susp_cmd = len(obs.suspicious_cmd_hits) > 0
            high_cmd_perp = obs.cmd_perplexity >= 5.1 and len(obs.cmd_skeleton) >= 16

            if is_lolbin or has_susp_cmd or high_cmd_perp:
                d_pair = len(st.edge_days.get(edge_pair, set()))
                p_gb = peer_prior(subj, edge_pair, static_prior=0.0)
                base_bits = bernoulli_surprise_bits(d_pair, max(d_s, 1), p_gb, cfg.alpha)
                bonus = (6.0 if is_lolbin else 0.0) + (6.5 if has_susp_cmd else 0.0) + (3.0 if high_cmd_perp else 0.0)
                emit_deviation(
                    obs,
                    family="process",
                    signal_type="lolbin_or_obfuscated_process",
                    subject=subj,
                    object_key=edge_pair,
                    surprise_bits=max(base_bits + bonus, 12.5),
                    observed=1.0,
                    expected=p_gb,
                    peer_expected=p_gb,
                    active_days=d_s,
                    is_privileged=is_lolbin or has_susp_cmd,
                    dedup_bucket=obs.day_idx,
                    details=f"lolbin={is_lolbin}, hits={','.join(obs.suspicious_cmd_hits)}, perp={obs.cmd_perplexity:.2f}",
                )
                holdback = True
            else:
                # Normal Bernoulli parent->child novelty (protected by static prior pack + Warm coverage!)
                static_p = STATIC_BENIGN_PARENT_CHILD_PRIORS.get(pair, 0.0)
                if d_s >= 3 and static_p == 0.0 and not quarantined:
                    d_pair = len(st.edge_days.get(edge_pair, set()))
                    p_gb = peer_prior(subj, edge_pair, static_prior=0.0)
                    s_bits = bernoulli_surprise_bits(d_pair, d_s, p_gb, cfg.alpha)
                    if d_pair == 0 and s_bits >= max(cfg.surprise_floor_bits + 3.0, 10.0):
                        emit_deviation(
                            obs,
                            family="process",
                            signal_type="novel_parent_child_process",
                            subject=subj,
                            object_key=edge_pair,
                            surprise_bits=s_bits,
                            observed=1.0,
                            expected=p_gb,
                            peer_expected=p_gb,
                            active_days=d_s,
                            is_privileged=False,
                            dedup_bucket=obs.day_idx,
                        )

            if learn_allowed and not holdback:
                learn_edge(subj, st, edge_pair, obs.day_idx, holdback=False)
                learn_edge(subj, st, edge_skel, obs.day_idx, holdback=False)

        # -------------------------------------------------------------------
        # CLASS 4002: Web / API / Cloudflare (4 Mandatory Scanner Controls!)
        # -------------------------------------------------------------------
        elif obs.class_uid == CLASS_HTTP:
            route_key = f"{obs.http_host}:{obs.route_template}"

            # Control 1: SPA Catch-All Fingerprinting (defeats B01 5,000-path get.acme.rs storm!)
            size_bucket = (obs.resp_bytes // 64) * 64
            sig = (size_bucket, obs.content_type)
            eff_status = obs.http_status
            if obs.http_status == 200 and obs.content_type:
                if sig in spa_catchall_sigs[obs.http_host]:
                    # Only suppress unadmitted paths matching the catch-all signature
                    if not (route_key in routes and routes[route_key].admitted):
                        eff_status = 404
                        stress.spa_catchall_requests_suppressed += 1
                else:
                    if not (route_key in routes and routes[route_key].admitted):
                        seen_paths = spa_sig_paths[obs.http_host][sig]
                        if len(seen_paths) < 16:
                            seen_paths.add(obs.raw_path)
                        if len(seen_paths) >= 8:
                            spa_catchall_sigs[obs.http_host].add(sig)
                            stress.spa_catchall_hosts_learned += 1
                            eff_status = 404
                            stress.spa_catchall_requests_suppressed += 1

            # Control 2: Route Admission Gate + Hard route_cap (4,096)
            rt = routes.get(route_key)
            if rt is None:
                if eff_status < 200 or eff_status >= 400:
                    stress.rejected_unadmitted_routes += 1
                    continue
                if len(routes) >= cfg.route_cap:
                    stress.route_cap_exceeded = True
                    stress.rejected_unadmitted_routes += 1
                    continue
                rt = _RouteState()
                routes[route_key] = rt

            if not rt.admitted:
                if 200 <= eff_status < 400:
                    rt.admission_nets.add(obs.src_net24)
                    rt.admission_blocks.add(obs.time_ms // (6 * HOUR_MS))
                    if len(rt.admission_nets) >= 3 and len(rt.admission_blocks) >= 2:
                        rt.admitted = True
                        admitted_route_count += 1
                        rt.admitted_params.update(obs.param_names)
                else:
                    stress.rejected_unadmitted_routes += 1
                # Also still allow authenticated prompt-injection / param tampering on known prefix
                if not rt.admitted:
                    continue

            # Route is ADMITTED -> run Victim-Side + Authenticated Web/API Detectors!
            route_subj = obs.authenticated_web_user or route_key

            # Day rollover on route's always-on CompactHll64
            if rt.id_hll_day != obs.day_idx:
                if rt.id_hll_day != -999:
                    rt.id_card_history.append(rt.id_hll.estimate())
                rt.id_hll = CompactHll64(seed=273)
                rt.client_id_trackers.clear()
                rt.id_hll_day = obs.day_idx

            # Control 3: Discarded URL-ID Cardinality (always-on Route HLL + per-client Tiered Set -> catches A02 & A17!)
            if obs.discarded_ids:
                for did in obs.discarded_ids:
                    rt.id_hll.add(did)
                    ckey = obs.authenticated_web_user or f"{obs.asn_number}:{obs.ua_family}"
                    trk = rt.client_id_trackers.get(ckey)
                    if trk is None:
                        if len(rt.client_id_trackers) < 256:
                            trk = TieredCardinalityTracker(seed=273)
                            rt.client_id_trackers[ckey] = trk
                    if trk is not None:
                        trk.add(did)

                est_route_ids = rt.id_hll.estimate()
                # Require >= 3 warm baseline days before alerting on route discarded-ID cardinality
                if len(rt.id_card_history) >= 3:
                    hist_med = _percentile(sorted(rt.id_card_history), 0.5)
                    if est_route_ids >= max(60.0, 5.0 * hist_med):
                        ratio = est_route_ids / max(hist_med, 1.0)
                        s_bits = min(MAX_SURPRISE_BITS, 8.0 + 3.0 * math.log2(max(ratio, 1.0)))
                        emit_deviation(
                            obs,
                            family="web_api",
                            signal_type="route_discarded_id_enumeration",
                            subject=route_subj,
                            object_key=route_key,
                            surprise_bits=s_bits,
                            observed=est_route_ids,
                            expected=hist_med,
                            peer_expected=0.05,
                            active_days=len(rt.id_card_history),
                            is_privileged=bool(obs.authenticated_web_user),
                            dedup_bucket=obs.day_idx,
                            dedup_subject=route_key,
                            details=f"route_hll_est={est_route_ids:.0f} vs med={hist_med:.1f}",
                        )

            # Control 4: Novel Query Parameter Names on Established Route (catches A07, A11, A17, A23!)
            if obs.param_names:
                if len(rt.id_card_history) < 3:
                    # Learn legitimate query parameter vocabulary during route burn-in
                    if learn_allowed and eff_status < 400 and obs.bot_score >= 40:
                        rt.admitted_params.update(obs.param_names)
                else:
                    novel_params = [p for p in obs.param_names if p not in rt.admitted_params]
                    if novel_params:
                        low_bot = obs.bot_score <= 25
                        s_bits = 8.5 + 2.5 * len(novel_params) + (3.5 if low_bot else 0.0)
                        emit_deviation(
                            obs,
                            family="web_api",
                            signal_type="novel_query_param_names",
                            subject=route_subj,
                            object_key=f"{route_key}?{','.join(novel_params)}",
                            surprise_bits=s_bits,
                            observed=float(len(novel_params)),
                            expected=0.0,
                            peer_expected=0.01,
                            active_days=len(rt.id_card_history),
                            is_privileged=False,
                            dedup_bucket=obs.day_idx,
                            details=f"novel_params={novel_params}, bot_score={obs.bot_score}",
                        )

            # Control 5: Continuous 5m Seasonal EWMA update + Victim-Side Error/Bot Burst (catches A07, A29!)
            rb_key = f"route:{route_key}"
            prev_b = last_bucket_for_key.get(rb_key)
            if prev_b is not None and prev_b[0] != obs.five_min_bucket:
                prev_cnt = bucket_counts.pop((rb_key, prev_b[0]), 0)
                rt.ewma_rate.score_and_update(
                    prev_b[1], float(prev_cnt), learn=learn_allowed, floor_sigma=3.5
                )
            last_bucket_for_key[rb_key] = (obs.five_min_bucket, obs.hour_of_day)
            bucket_counts[(rb_key, obs.five_min_bucket)] += 1
            cur_cnt = bucket_counts[(rb_key, obs.five_min_bucket)]

            is_err = 1 if eff_status >= 400 else 0
            is_low_bot = 1 if obs.bot_score <= 20 else 0
            rt.error_window.append((obs.time_ms, is_err))
            rt.bot_window.append((obs.time_ms, is_low_bot))
            cutoff_15 = obs.time_ms - FIFTEEN_MIN_MS
            while rt.error_window and rt.error_window[0][0] < cutoff_15:
                rt.error_window.popleft()
            while rt.bot_window and rt.bot_window[0][0] < cutoff_15:
                rt.bot_window.popleft()

            n_win = len(rt.error_window)
            if n_win >= 20:
                n_err = sum(v for _, v in rt.error_window)
                n_bot = sum(v for _, v in rt.bot_window)
                err_bits = beta_binomial_upper_tail_bits(n_win, n_err, 1.0, 19.0)
                bot_bits = beta_binomial_upper_tail_bits(n_win, n_bot, 1.0, 19.0)
                ewma_z, ewma_mu = rt.ewma_rate.score_and_update(
                    obs.hour_of_day, float(cur_cnt), learn=False, floor_sigma=3.5
                )

                if (err_bits >= 8.0 or bot_bits >= 8.0) and (ewma_z >= cfg.ewma_z_threshold or n_bot >= 15):
                    emit_deviation(
                        obs,
                        family="web_api",
                        signal_type="web_error_and_bot_burst",
                        subject=route_subj,
                        object_key=route_key,
                        surprise_bits=max(err_bits, bot_bits, 5.0 + 1.4 * ewma_z),
                        observed=float(max(n_err, n_bot)),
                        expected=max(ewma_mu, 1.0),
                        peer_expected=0.05,
                        active_days=len(rt.id_card_history),
                        is_privileged=False,
                        dedup_bucket=obs.five_min_bucket,
                        details=f"err={n_err}/{n_win}, low_bot={n_bot}/{n_win}, ewma_z={ewma_z:.1f}",
                    )

            # Login route 401 -> 200 success-after-N-failures (catches A29!)
            if "login" in obs.route_template or "auth" in obs.route_template:
                if eff_status == 401:
                    rt.login_fail_window.append((obs.time_ms, 1))
                while rt.login_fail_window and rt.login_fail_window[0][0] < cutoff_15:
                    rt.login_fail_window.popleft()
                if eff_status == 200 and len(rt.login_fail_window) >= 30:
                    emit_deviation(
                        obs,
                        family="web_api",
                        signal_type="web_login_success_after_spray",
                        subject=route_key,
                        object_key=route_key,
                        surprise_bits=18.0,
                        observed=float(len(rt.login_fail_window)),
                        expected=0.5,
                        peer_expected=0.01,
                        active_days=len(rt.id_card_history),
                        is_privileged=True,
                        dedup_bucket=obs.day_idx,
                        details=f"200 OK after {len(rt.login_fail_window)} 401s in 15m",
                    )

            # Authenticated method shift (e.g. GET -> DELETE in A17)
            if obs.authenticated_web_user:
                st = get_subject(obs.authenticated_web_user, create=True)
                assert st is not None
                m_edge = f"web_method:{route_key}:{obs.http_method}"
                if len(st.active_days) >= 3 and obs.http_method in ("DELETE", "PUT", "PATCH"):
                    if len(st.edge_days.get(m_edge, set())) == 0:
                        emit_deviation(
                            obs,
                            family="web_api",
                            signal_type="authenticated_http_method_shift",
                            subject=obs.authenticated_web_user,
                            object_key=m_edge,
                            surprise_bits=11.5,
                            observed=1.0,
                            expected=0.0,
                            peer_expected=0.01,
                            active_days=len(st.active_days),
                            is_privileged=False,
                            dedup_bucket=obs.day_idx,
                        )
            elif cfg.shadow_anonymous_web:
                # Anonymous client_cluster -> route explicitly tagged shadow=True (Section 8.2!)
                ckey = f"cluster:{obs.asn_number}:{obs.ua_family}"
                if eff_status == 200 and obs.bot_score <= 15:
                    emit_deviation(
                        obs,
                        family="web_api",
                        signal_type="shadow_anon_client_cluster_route",
                        subject=ckey,
                        object_key=route_key,
                        surprise_bits=8.0,
                        observed=1.0,
                        expected=0.05,
                        peer_expected=0.05,
                        active_days=len(rt.id_card_history),
                        is_privileged=False,
                        shadow=True,
                        dedup_bucket=obs.day_idx,
                    )

        # -------------------------------------------------------------------
        # CLASS 4003: DNS Activity (3-Gram Markov Perplexity + Subdomain HLL -> catches A05, A19, A30!)
        # -------------------------------------------------------------------
        elif obs.class_uid == CLASS_DNS:
            subj = obs.subject
            st = get_subject(subj, create=True)
            assert st is not None
            if learn_allowed:
                rollover_subject_day(subj, st, obs.day_idx)
            d_s = len(st.active_days)
            reg = obs.dns_reg_domain
            edge_dom = f"dns_dom:{reg}"
            holdback = False

            if obs.dns_subdomain and reg:
                hll = st.dns_domain_hlls.get(reg)
                if hll is None:
                    hll = CompactHll64(seed=273)
                    st.dns_domain_hlls[reg] = hll
                hll.add(obs.dns_subdomain)
                est_subs = hll.estimate()
                ent = shannon_entropy_bits(obs.dns_subdomain)
                if obs.dns_perplexity >= 4.9 or ent >= 3.7:
                    st.dns_domain_perplexity_hits[reg] += 1

                if est_subs >= 25.0 and st.dns_domain_perplexity_hits[reg] >= 15:
                    s_bits = min(MAX_SURPRISE_BITS, 10.0 + 2.5 * math.log2(est_subs))
                    emit_deviation(
                        obs,
                        family="dns_network",
                        signal_type="dga_dns_tunneling_perplexity_hll",
                        subject=subj,
                        object_key=reg,
                        surprise_bits=s_bits,
                        observed=est_subs,
                        expected=1.0,
                        peer_expected=0.001,
                        active_days=d_s,
                        is_privileged=False,
                        dedup_bucket=obs.day_idx,
                        details=f"sub_hll={est_subs:.0f}, perp={obs.dns_perplexity:.2f}, ent={ent:.2f}",
                    )
                    holdback = True

            if learn_allowed and not holdback:
                learn_edge(subj, st, edge_dom, obs.day_idx, holdback=False)

        # -------------------------------------------------------------------
        # CLASS 4001: Network Egress Volume (Median/MAD + IQR + 50 MiB/3x Floor -> catches A16, A19, A27, A30; ignores B05, B08!)
        # -------------------------------------------------------------------
        elif obs.class_uid == CLASS_NETWORK:
            subj = obs.subject
            st = get_subject(subj, create=True)
            assert st is not None
            if learn_allowed:
                rollover_subject_day(subj, st, obs.day_idx)
            holdback = check_volume_spike(obs, subj, st, obs.bytes_out, "dns_network")
            if learn_allowed and not holdback:
                st.active_days.add(obs.day_idx)
                if obs.dst_hostname:
                    learn_edge(subj, st, f"net_dst:{obs.dst_hostname}", obs.day_idx, holdback=False)

    # Flush final day states for accurate metrics
    stress.subject_table_size = len(subjects)
    stress.admitted_routes = admitted_route_count

    # Estimate bounded ledger RAM (matching Section 4.2 byte sizes)
    total_edges = sum(len(s.edge_days) for s in subjects.values())
    route_hll_bytes = admitted_route_count * 48
    client_tracker_bytes = sum(
        sum(t.memory_bytes() for t in r.client_id_trackers.values()) for r in routes.values()
    )
    stress.estimated_ledger_ram_bytes = (
        len(subjects) * 256
        + total_edges * 48
        + route_hll_bytes
        + client_tracker_bytes
        + len(pivot_actor_days) * 64
    )

    # -----------------------------------------------------------------------
    # 5. Bounded Non-Transitive Hub-Safe Episode Correlator (with 30m late-arrival buffer!)
    # -----------------------------------------------------------------------
    live_deviations = [d for d in deviations if not d.shadow]
    episodes, late_merges, false_nat_merges = _correlate_episodes(
        live_deviations, hub_pivots=hub_pivots
    )
    stress.total_episodes = len(episodes)
    stress.late_arrival_merges = late_merges
    stress.false_cross_actor_nat_merges = false_nat_merges

    # -----------------------------------------------------------------------
    # 6. Stratified Daily Top-K Queue (reserved privileged slots + per-subject cap!)
    # -----------------------------------------------------------------------
    # Effective episode floor tracks surprise_floor_bits so sensitivity sweeps shape the PR curve.
    eff_episode_floor = max(cfg.surprise_floor_bits + 1.5, cfg.min_episode_score - (6.5 - cfg.surprise_floor_bits))
    daily_top_k = _build_stratified_daily_top_k(episodes, cfg, eff_episode_floor)
    all_ranked = sorted(
        (ep for ep in episodes if ep.priority_score >= eff_episode_floor),
        key=lambda e: (-e.priority_score, e.episode_id),
    )
    global_top_20 = all_ranked[:20]

    return ScoringResult(
        params=cfg,
        deviations=deviations,
        episodes=episodes,
        daily_top_k=daily_top_k,
        global_top_20=global_top_20,
        stress=stress,
    )


def _score_episode(ep: Episode) -> float:
    """Compute bounded episode priority score from its constituent independent signal families.

    Never naively sums correlated objects inside one family: takes the peak
    signal per family plus a controlled multi-family correlation bonus and
    privileged-lane lift.
    """
    best_per_family: Dict[str, float] = {}
    for d in ep.deviations:
        prev = best_per_family.get(d.family, 0.0)
        if d.surprise_bits > prev:
            best_per_family[d.family] = d.surprise_bits

    if not best_per_family:
        return 0.0

    # Combine top family with diminishing weight for each additional independent family
    vals = sorted(best_per_family.values(), reverse=True)
    score = vals[0]
    for extra in vals[1:]:
        score += 0.55 * extra
    if len(vals) >= 2:
        score += 3.0 * (len(vals) - 1)
    if ep.is_privileged:
        score += 3.5

    # Coverage gating (Carbon Fix #1): Thin/NoHistory single-family non-privileged deviation cannot enter Top-K alone!
    max_active_days = max((d.active_days for d in ep.deviations), default=0)
    has_lexical_or_fast = any(
        d.signal_type in (
            "lolbin_or_obfuscated_process",
            "lsass_credential_access",
            "dga_dns_tunneling_perplexity_hll",
            "distinct_denied_ops_per_hour",
            "route_discarded_id_enumeration",
            "novel_query_param_names",
            "web_error_and_bot_burst",
            "web_login_success_after_spray",
            "credential_stuffing_overflow",
        )
        for d in ep.deviations
    )
    if max_active_days < 3 and not ep.is_privileged and len(vals) < 2 and not has_lexical_or_fast:
        score *= 0.45

    return round(min(score, 80.0), 4)


def _correlate_episodes(
    deviations: Sequence[Deviation], *, hub_pivots: Set[str]
) -> Tuple[List[Episode], int, int]:
    """Non-transitive, hub-safe episode correlator with 30m ingest-time late-arrival buffer."""
    open_episodes: List[Episode] = []
    closed_episodes: List[Episode] = []
    next_ep_id = 1
    late_merges = 0
    false_nat_merges = 0

    for dev in deviations:
        # Retire episodes whose ingest-time late-arrival buffer (30m) has elapsed
        still_open: List[Episode] = []
        for ep in open_episodes:
            if dev.ingest_ms - ep.last_ingest_ms > THIRTY_MIN_MS:
                closed_episodes.append(ep)
            else:
                still_open.append(ep)
        open_episodes = still_open

        # Determine eligible non-hub pivot for cross-actor correlation
        pivot = dev.pivot_ip if (dev.pivot_ip and dev.pivot_ip not in hub_pivots and dev.pivot_ip != "0.0.0.0") else ""

        matched: Optional[Episode] = None
        for ep in reversed(open_episodes):
            # Event-time proximity against ORIGINAL anchor (non-transitive, max 2h span!)
            if abs(dev.time_ms - ep.anchor_time_ms) > TWO_HOUR_MS:
                continue
            if abs(dev.time_ms - ep.last_event_ms) > FIFTEEN_MIN_MS and abs(dev.time_ms - ep.anchor_time_ms) > FIFTEEN_MIN_MS:
                continue
            # Actor-side DimScope::Actor NEVER loses self-merge rights!
            actor_match = dev.subject in ep.anchor_actors
            # Shared pivot only merges if NOT a multi-day hub
            pivot_match = bool(pivot) and (pivot in ep.anchor_pivots)
            if actor_match or pivot_match:
                matched = ep
                break

        if matched is not None:
            # Check if this was a late-arriving cross-source segment (e.g. CloudTrail after Okta)
            if dev.origin_source not in matched.origin_sources and (dev.ingest_ms - dev.time_ms) >= 5 * 60_000:
                late_merges += 1
            if dev.pivot_ip in hub_pivots and dev.subject not in matched.anchor_actors:
                false_nat_merges += 1
            matched.deviations.append(dev)
            matched.families.add(dev.family)
            matched.origin_sources.add(dev.origin_source)
            matched.is_privileged = matched.is_privileged or dev.is_privileged
            matched.last_event_ms = max(matched.last_event_ms, dev.time_ms)
            matched.last_ingest_ms = max(matched.last_ingest_ms, dev.ingest_ms)
            matched.event_uids.add(dev.event_uid)
            matched.event_uids.update(dev.contributing_uids)
            matched.prompt_injection_detected = matched.prompt_injection_detected or dev.prompt_injection_detected
            matched.episode_rev += 1
            matched.priority_score = _score_episode(matched)
        else:
            anchors = {dev.subject}
            pivots = {pivot} if pivot else set()
            ep = Episode(
                episode_id=next_ep_id,
                day_idx=dev.day_idx,
                anchor_time_ms=dev.time_ms,
                last_event_ms=dev.time_ms,
                last_ingest_ms=dev.ingest_ms,
                primary_subject=dev.subject,
                anchor_actors=anchors,
                anchor_pivots=pivots,
                families={dev.family},
                origin_sources={dev.origin_source},
                is_privileged=dev.is_privileged,
                deviations=[dev],
                event_uids={dev.event_uid, *dev.contributing_uids} - {""},
                prompt_injection_detected=dev.prompt_injection_detected,
            )
            ep.priority_score = _score_episode(ep)
            next_ep_id += 1
            open_episodes.append(ep)

    all_eps = closed_episodes + open_episodes
    return all_eps, late_merges, false_nat_merges


def _build_stratified_daily_top_k(
    episodes: Sequence[Episode], cfg: ScorerParams, eff_episode_floor: Optional[float] = None
) -> Dict[int, List[Episode]]:
    """Build Daily Top-K queue with reserved privileged lane, family stratification, and per-subject cap."""
    floor = cfg.min_episode_score if eff_episode_floor is None else eff_episode_floor
    by_day: Dict[int, List[Episode]] = defaultdict(list)
    for ep in episodes:
        if ep.priority_score >= floor:
            by_day[ep.day_idx].append(ep)

    daily_out: Dict[int, List[Episode]] = {}
    for day, eps in sorted(by_day.items()):
        eps.sort(key=lambda e: (-e.priority_score, e.episode_id))
        chosen: List[Episode] = []
        chosen_ids: Set[int] = set()
        subj_counts: Dict[str, int] = defaultdict(int)

        def try_add(ep: Episode) -> bool:
            if ep.episode_id in chosen_ids:
                return False
            if subj_counts[ep.primary_subject] >= cfg.max_slots_per_subject:
                return False
            chosen.append(ep)
            chosen_ids.add(ep.episode_id)
            subj_counts[ep.primary_subject] += 1
            return True

        # 1. Reserved privileged lane slots (prevents disposable-identity quota flood A10!)
        priv_added = 0
        for ep in eps:
            if ep.is_privileged and priv_added < cfg.reserved_priv_slots:
                if try_add(ep):
                    priv_added += 1

        # 2. Stratify at least 1 top slot per active signal family
        for fam in ("cloud_iam", "identity", "process", "web_api", "dns_network"):
            if len(chosen) >= cfg.top_k_per_day:
                break
            for ep in eps:
                if fam in ep.families:
                    if try_add(ep):
                        break

        # 3. Fill remaining slots by priority score up to top_k_per_day
        for ep in eps:
            if len(chosen) >= cfg.top_k_per_day:
                break
            try_add(ep)

        chosen.sort(key=lambda e: (-e.priority_score, e.episode_id))
        daily_out[day] = chosen

    return daily_out


# ---------------------------------------------------------------------------
# 5. Naive Rarest-First Comparator (For Apples-to-Apples Lift Calculation)
# ---------------------------------------------------------------------------

def score_rarest_first_baseline(
    observations: Sequence[Observation],
    daily_slot_budgets: Dict[int, int],
) -> Dict[int, List[str]]:
    """Naive rarest-first comparator (no peer backoff, SPA filter, coverage gate, or episodes).

    Selects the exact same number of daily items (`daily_slot_budgets[day]`) as
    the reference scorer on every day so Precision Lift is strictly apples-to-apples.
    Returns `day_idx -> list of top event_uids`.
    """
    global_counts: Dict[Tuple[int, str, str], int] = defaultdict(int)
    by_day_items: Dict[int, List[Tuple[str, Tuple[int, str, str]]]] = defaultdict(list)

    for obs in observations:
        if obs.class_uid == CLASS_HTTP:
            obj = f"{obs.http_host}:{obs.raw_path}"
        elif obs.class_uid == CLASS_PROCESS:
            obj = f"{obs.parent_name}->{obs.process_name}:{obs.cmd_skeleton[:32]}"
        elif obs.class_uid == CLASS_API_ACTIVITY:
            obj = f"{obs.service_name}:{obs.operation}:{obs.resource_name}"
        elif obs.class_uid == CLASS_DNS:
            obj = f"{obs.dns_subdomain}.{obs.dns_reg_domain}"
        elif obs.class_uid == CLASS_AUTHENTICATION:
            obj = f"{obs.subject}:{obs.src_ip}"
        else:
            obj = f"{obs.dst_ip}:{obs.dst_port}:{obs.bytes_out // 10000}"

        key = (obs.class_uid, obs.subject, obj)
        global_counts[key] += 1
        by_day_items[obs.day_idx].append((obs.uid, key))

    selected: Dict[int, List[str]] = {}
    for day, budget in sorted(daily_slot_budgets.items()):
        if budget <= 0:
            continue
        items = by_day_items.get(day, [])
        # Rarest first = lowest global frequency (breaking ties deterministically by event uid)
        seen_keys: Set[Tuple[int, str, str]] = set()
        unique_items: List[Tuple[int, str]] = []
        for uid, k in items:
            if k in seen_keys:
                continue
            seen_keys.add(k)
            unique_items.append((global_counts[k], uid))
        unique_items.sort(key=lambda x: (x[0], x[1]))
        selected[day] = [uid for _, uid in unique_items[:budget]]
    return selected


# ---------------------------------------------------------------------------
# 6. Optional External Rust Scorer Binary Adapter (Post WS-A + WS-B Merge)
# ---------------------------------------------------------------------------

def run_rust_scorer_cmd(
    cmd: Sequence[str],
    events: Sequence[Dict[str, Any]],
    params: ScorerParams,
    *,
    cohort_members: Optional[Dict[str, List[str]]] = None,
) -> Dict[str, Any]:
    """Pipe OCSF NDJSON + ScorerParams JSON into an external Rust scorer binary.

    Protocol:
      stdin:  line 1 = `{"params": {...}, "cohort_members": {...}}`, lines 2..N = OCSF JSON events
      stdout: single JSON summary `{ "daily_top_k": { "<day>": [ { "episode_id": ..., "event_uids": [...] } ] }, "stress": {...} }`
    """
    header: Dict[str, Any] = {"params": params.to_dict()}
    if cohort_members is not None:
        header["cohort_members"] = cohort_members
    payload_lines = [json.dumps(header, separators=(",", ":"))]
    for ev in events:
        # Strip ground-truth tag before sending to external Rust binary!
        clean = {k: v for k, v in ev.items() if k != "_ground_truth_scenario"}
        payload_lines.append(json.dumps(clean, separators=(",", ":")))

    proc = subprocess.run(
        list(cmd),
        input="\n".join(payload_lines) + "\n",
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Rust scorer command failed (rc={proc.returncode}): {proc.stderr.strip()}")
    return json.loads(proc.stdout)
