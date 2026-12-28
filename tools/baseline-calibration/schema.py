# SPDX-License-Identifier: AGPL-3.0-or-later
"""OCSF 1.10.0 record builders, schema validator, and ground-truth manifest types.

Strictly adheres to nano's OCSF schema conventions (CLAUDE.md &
nanosiem-query/src/schema/ocsf_predicates.rs):
- Field placement is class-dependent:
  - Authentication (3002) carries the account in `user.name` (`actor.user.name` EMPTY).
  - Process (1007), API Activity (6003), Network (4001), DNS (4003) carry the actor
    in `actor.user.name`.
  - User Management (3007) / Group Management (3006) carry the admin in `actor.user`
    and the target account/group in `user` / `group`.
- Enum fields use OCSF integer codes (`class_uid`, `category_uid`, `activity_id`,
  `status_id`, `disposition_id`, `action_id`, `logon_type_id`).
- No legacy UDM field names (`src_ip`, `dest_ip`, `process_name`, `command_line`,
  `auth_result`, `ext`, etc.) are ever emitted.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple
import hashlib

OCSF_VERSION = "1.10.0"

# Canonical OCSF class_uid constants (matching nanosiem-query/src/schema/ocsf_predicates.rs)
CLASS_FILE_SYSTEM = 1001
CLASS_MODULE = 1005
CLASS_PROCESS = 1007
CLASS_AUTHENTICATION = 3002
CLASS_AUTHORIZE_SESSION = 3003
CLASS_GROUP_MANAGEMENT = 3006
CLASS_USER_MANAGEMENT = 3007
CLASS_NETWORK = 4001
CLASS_HTTP = 4002
CLASS_DNS = 4003
CLASS_EMAIL = 4009
CLASS_API_ACTIVITY = 6003

VALID_CLASSES = {
    CLASS_FILE_SYSTEM,
    CLASS_MODULE,
    CLASS_PROCESS,
    CLASS_AUTHENTICATION,
    CLASS_AUTHORIZE_SESSION,
    CLASS_GROUP_MANAGEMENT,
    CLASS_USER_MANAGEMENT,
    CLASS_NETWORK,
    CLASS_HTTP,
    CLASS_DNS,
    CLASS_EMAIL,
    CLASS_API_ACTIVITY,
}

# Forbidden legacy UDM keys (CLAUDE.md: never emit UDM names in OCSF records)
FORBIDDEN_UDM_KEYS = frozenset({
    "src_ip",
    "dest_ip",
    "src_host",
    "dest_host",
    "process_name",
    "command_line",
    "auth_result",
    "source_type",
    "event_type",
    "ext",
})

# HTTP method -> OCSF 4002 activity_id (matching cloudflare/parser.yaml)
HTTP_METHOD_ACTIVITY: Dict[str, Tuple[int, str]] = {
    "CONNECT": (1, "Connect"),
    "DELETE": (2, "Delete"),
    "GET": (3, "Get"),
    "HEAD": (4, "Head"),
    "OPTIONS": (5, "Options"),
    "POST": (6, "Post"),
    "PUT": (7, "Put"),
    "TRACE": (8, "Trace"),
    "PATCH": (9, "Patch"),
}


@dataclass
class ScenarioGroundTruth:
    """Ground-truth label for one seeded attack, adversarial stress, or benign lookalike."""

    scenario_id: str
    title: str
    category: str  # "attack" | "benign_lookalike" | "adversarial_stress"
    is_attack: bool
    expected_in_top20: bool
    attack_days: List[int]
    start_ms: int
    end_ms: int
    subjects: List[str]
    mitre_techniques: List[str]
    expected_signal_families: List[str]
    description: str
    stress_checks: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CorpusManifest:
    """Manifest describing a generated or adapted OCSF calibration corpus."""

    corpus_name: str
    seed: int
    days: int
    start_epoch_ms: int
    total_events: int
    attack_scenario_count: int
    benign_lookalike_count: int
    scenarios: List[ScenarioGroundTruth]
    churn_events: List[Dict[str, Any]] = field(default_factory=list)
    cohort_members: Dict[str, List[str]] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "corpus_name": self.corpus_name,
            "seed": self.seed,
            "days": self.days,
            "start_epoch_ms": self.start_epoch_ms,
            "total_events": self.total_events,
            "attack_scenario_count": self.attack_scenario_count,
            "benign_lookalike_count": self.benign_lookalike_count,
            "scenarios": [s.to_dict() for s in self.scenarios],
            "churn_events": self.churn_events,
            "cohort_members": self.cohort_members,
        }


def deterministic_uid(prefix: str, seq: int) -> str:
    """Return a deterministic, UUID-like event UID without consuming RNG state."""
    digest = hashlib.blake2b(f"{prefix}:{seq}".encode("utf-8"), digest_size=16).hexdigest()
    return f"{digest[:8]}-{digest[8:12]}-{digest[12:16]}-{digest[16:20]}-{digest[20:32]}"


def make_process_event(
    *,
    uid: str,
    time_ms: int,
    ingest_ms: int,
    hostname: str,
    user_name: str,
    process_name: str,
    process_path: str,
    cmd_line: str,
    parent_name: str,
    parent_path: str = "",
    parent_cmd_line: str = "",
    sha256: str = "",
    activity_id: int = 1,
    actual_permissions: Optional[int] = None,
    log_source: str = "windows_sysmon",
    parser_version: str = "1.1.1",
    scenario_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an OCSF 1007 Process Activity record matching windows_sysmon/parser.yaml."""
    act_names = {1: "Launch", 2: "Terminate", 3: "Open", 4: "Inject"}
    act_name = act_names.get(activity_id, "Other")
    file_obj: Dict[str, Any] = {"name": process_name, "path": process_path, "type_id": 1}
    if sha256:
        file_obj["hashes"] = [{"algorithm_id": 3, "algorithm": "SHA-256", "value": sha256.lower()}]

    parent_obj: Dict[str, Any] = {
        "name": parent_name,
        "cmd_line": parent_cmd_line,
        "pid": 1024,
    }
    if parent_path:
        parent_obj["file"] = {"name": parent_name, "path": parent_path, "type_id": 1}

    proc_obj: Dict[str, Any] = {
        "name": process_name,
        "cmd_line": cmd_line,
        "pid": 4096,
        "file": file_obj,
    }
    if activity_id == 1:
        proc_obj["parent_process"] = parent_obj

    rec: Dict[str, Any] = {
        "class_uid": CLASS_PROCESS,
        "class_name": "Process Activity",
        "category_uid": 1,
        "category_name": "System Activity",
        "activity_id": activity_id,
        "activity_name": act_name,
        "type_uid": CLASS_PROCESS * 100 + activity_id,
        "severity_id": 1,
        "severity": "Informational",
        "status_id": 1,
        "status": "Success",
        "time": time_ms,
        "ingest_time": ingest_ms,
        "device": {"hostname": hostname.lower(), "type_id": 1},
        "actor": {"user": {"name": user_name.lower()}, "process": parent_obj},
        "process": proc_obj,
        "metadata": {
            "version": OCSF_VERSION,
            "profiles": ["host"],
            "uid": uid,
            "log_source": log_source,
            "parser_version": parser_version,
            "product": {"name": "Sysmon", "vendor_name": "Microsoft"},
        },
    }
    if actual_permissions is not None:
        rec["actual_permissions"] = actual_permissions
    if scenario_id is not None:
        rec["_ground_truth_scenario"] = scenario_id
    return rec


def make_auth_event(
    *,
    uid: str,
    time_ms: int,
    ingest_ms: int,
    user_name: str,
    src_ip: str,
    asn_number: int,
    asn_org: str,
    country: str,
    service_name: str,
    status_id: int = 1,
    activity_id: int = 1,
    is_mfa: bool = True,
    logon_type_id: Optional[int] = None,
    device_name: str = "managed-macbook",
    user_agent: str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Chrome/126.0",
    dst_hostname: Optional[str] = None,
    log_source: str = "okta",
    parser_version: str = "1.0.0",
    scenario_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an OCSF 3002 Authentication record matching okta/parser.yaml & windows_event/parser.yaml.

    Note: `actor` is intentionally omitted on 3002; the authenticated account lives in `user.name`.
    """
    act_name = "Logon" if activity_id == 1 else ("Logoff" if activity_id == 2 else "Other")
    status_str = "Success" if status_id == 1 else "Failure"
    rec: Dict[str, Any] = {
        "class_uid": CLASS_AUTHENTICATION,
        "class_name": "Authentication",
        "category_uid": 3,
        "category_name": "Identity & Access Management",
        "activity_id": activity_id,
        "activity_name": act_name,
        "type_uid": CLASS_AUTHENTICATION * 100 + activity_id,
        "severity_id": 2 if status_id == 2 else 1,
        "severity": "Low" if status_id == 2 else "Informational",
        "status_id": status_id,
        "status": status_str,
        "time": time_ms,
        "ingest_time": ingest_ms,
        "user": {"name": user_name.lower()},
        "service": {"name": service_name},
        "is_mfa": is_mfa,
        "is_remote": True,
        "src_endpoint": {
            "ip": src_ip.lower(),
            "autonomous_system": {"number": asn_number, "name": asn_org},
        },
        "http_request": {"user_agent": user_agent},
        "unmapped": {
            "geo_country": country,
            "client_device": device_name,
        },
        "metadata": {
            "version": OCSF_VERSION,
            "uid": uid,
            "log_source": log_source,
            "parser_version": parser_version,
            "product": {"name": "Identity Cloud" if log_source == "okta" else "Windows", "vendor_name": "Okta" if log_source == "okta" else "Microsoft"},
        },
    }
    if logon_type_id is not None:
        rec["logon_type_id"] = logon_type_id
    if dst_hostname:
        rec["dst_endpoint"] = {"hostname": dst_hostname.lower()}
        rec["device"] = {"hostname": dst_hostname.lower(), "type_id": 1}
    if scenario_id is not None:
        rec["_ground_truth_scenario"] = scenario_id
    return rec


def make_iam_mgmt_event(
    *,
    uid: str,
    time_ms: int,
    ingest_ms: int,
    class_uid: int,
    activity_id: int,
    activity_name: str,
    event_code: str,
    actor_user: str,
    target_user: Optional[str] = None,
    group_name: Optional[str] = None,
    src_ip: str = "198.51.100.10",
    asn_number: int = 64500,
    asn_org: str = "ACME-CORP",
    status_id: int = 1,
    log_source: str = "okta",
    parser_version: str = "1.0.0",
    scenario_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build OCSF 3003 (Authorize Session), 3006 (Group Mgmt), or 3007 (User Mgmt)."""
    class_names = {
        CLASS_AUTHORIZE_SESSION: "Authorize Session",
        CLASS_GROUP_MANAGEMENT: "Group Management",
        CLASS_USER_MANAGEMENT: "User Management",
    }
    rec: Dict[str, Any] = {
        "class_uid": class_uid,
        "class_name": class_names.get(class_uid, "Identity Activity"),
        "category_uid": 3,
        "category_name": "Identity & Access Management",
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": class_uid * 100 + activity_id,
        "severity_id": 2 if status_id == 2 else 1,
        "severity": "Low" if status_id == 2 else "Informational",
        "status_id": status_id,
        "status": "Success" if status_id == 1 else "Failure",
        "time": time_ms,
        "ingest_time": ingest_ms,
        "actor": {"user": {"name": actor_user.lower()}},
        "user": {"name": (target_user or actor_user).lower()},
        "src_endpoint": {
            "ip": src_ip.lower(),
            "autonomous_system": {"number": asn_number, "name": asn_org},
        },
        "metadata": {
            "version": OCSF_VERSION,
            "uid": uid,
            "event_code": event_code,
            "log_source": log_source,
            "parser_version": parser_version,
            "product": {"name": "Identity Cloud", "vendor_name": "Okta"},
        },
    }
    if group_name is not None:
        rec["group"] = {"name": group_name}
    if scenario_id is not None:
        rec["_ground_truth_scenario"] = scenario_id
    return rec


def make_cloud_api_event(
    *,
    uid: str,
    time_ms: int,
    ingest_ms: int,
    actor_user: str,
    actor_uid: str,
    service_name: str,
    operation: str,
    account_uid: str,
    region: str = "us-east-1",
    src_ip: str = "198.51.100.10",
    user_agent: str = "aws-cli/2.15.0",
    status_id: int = 1,
    error_code: str = "",
    resources: Optional[List[Dict[str, str]]] = None,
    session_name: str = "",
    mfa_authenticated: bool = True,
    bytes_out: int = 0,
    log_source: str = "aws_cloudtrail",
    parser_version: str = "1.1.0",
    scenario_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an OCSF 6003 API Activity record matching aws_cloudtrail/parser.yaml."""
    op_l = operation.lower()
    if op_l.startswith(("create", "run", "add", "register", "allocate")):
        activity_id, activity_name = 1, "Create"
    elif op_l.startswith(("delete", "remove", "terminate", "stop", "revoke", "schedule")):
        activity_id, activity_name = 4, "Delete"
    elif op_l.startswith(("update", "modify", "put", "set", "attach", "detach", "pass", "assume")):
        activity_id, activity_name = 3, "Update"
    elif op_l.startswith(("get", "list", "describe", "lookup", "head", "decrypt")):
        activity_id, activity_name = 2, "Read"
    else:
        activity_id, activity_name = 99, "Other"

    unmapped: Dict[str, Any] = {"mfa_authenticated": mfa_authenticated}
    if session_name:
        unmapped["session_name"] = session_name
    if error_code:
        unmapped["error_code"] = error_code

    rec: Dict[str, Any] = {
        "class_uid": CLASS_API_ACTIVITY,
        "class_name": "API Activity",
        "category_uid": 6,
        "category_name": "Application Activity",
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": CLASS_API_ACTIVITY * 100 + activity_id,
        "severity_id": 2 if status_id == 2 else 1,
        "severity": "Low" if status_id == 2 else "Informational",
        "status_id": status_id,
        "status": "Success" if status_id == 1 else "Failure",
        "time": time_ms,
        "ingest_time": ingest_ms,
        "actor": {"user": {"name": actor_user.lower(), "uid": actor_uid}},
        "api": {"operation": operation, "service": {"name": service_name.lower()}},
        "cloud": {
            "provider": "AWS",
            "region": region,
            "account": {"uid": account_uid},
        },
        "src_endpoint": {"ip": src_ip.lower()},
        "http_request": {"user_agent": user_agent},
        "unmapped": unmapped,
        "metadata": {
            "version": OCSF_VERSION,
            "profiles": ["cloud"],
            "uid": uid,
            "log_source": log_source,
            "parser_version": parser_version,
            "product": {"name": "AWS CloudTrail", "vendor_name": "Amazon"},
        },
    }
    if error_code:
        rec["status_code"] = error_code
    if resources:
        rec["resources"] = resources
    if bytes_out > 0:
        rec["traffic"] = {"bytes_in": 512, "bytes_out": bytes_out}
    if scenario_id is not None:
        rec["_ground_truth_scenario"] = scenario_id
    return rec


def make_http_event(
    *,
    uid: str,
    time_ms: int,
    ingest_ms: int,
    host: str,
    method: str,
    path: str,
    query_string: str = "",
    status_code: int = 200,
    resp_bytes: int = 2048,
    req_bytes: int = 512,
    content_type: str = "application/json",
    src_ip: str = "203.0.113.50",
    asn_number: int = 15169,
    asn_org: str = "GOOGLE",
    user_agent: str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Chrome/126.0",
    bot_score: int = 88,
    ja4: str = "t13d1516h2_8daaf6152771_b0da82dd1658",
    waf_action: str = "allow",
    ray_id: str = "",
    actor_user: Optional[str] = None,
    log_source: str = "cloudflare",
    parser_version: str = "1.1.0",
    scenario_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an OCSF 4002 HTTP Activity record matching cloudflare/parser.yaml (post-Phase 0)."""
    m_up = method.upper()
    activity_id, activity_name = HTTP_METHOD_ACTIVITY.get(m_up, (99, "Other"))
    status_id = 1 if 200 <= status_code < 400 else 2
    status_str = "Success" if status_id == 1 else "Failure"

    waf_l = waf_action.lower()
    if waf_l in ("block", "drop"):
        action_id, action_name = 2, "Denied"
        disp_id, disp_name = 2, "Blocked"
    elif waf_l in ("challenge", "managedchallenge"):
        action_id, action_name = 2, "Denied"
        disp_id, disp_name = 23, "Challenge"
    else:
        action_id, action_name = 1, "Allowed"
        disp_id, disp_name = 1, "Allowed"

    uri = f"{path}?{query_string}" if query_string else path
    url_obj: Dict[str, Any] = {
        "hostname": host.lower(),
        "scheme": "https",
        "path": path,
        "url_string": f"https://{host.lower()}{uri}",
    }
    if query_string:
        url_obj["query_string"] = query_string

    meta: Dict[str, Any] = {
        "version": OCSF_VERSION,
        "uid": uid,
        "log_source": log_source,
        "parser_version": parser_version,
        "product": {"name": "Cloudflare", "vendor_name": "Cloudflare"},
    }
    if ray_id:
        meta["correlation_uid"] = ray_id

    unmapped: Dict[str, Any] = {
        "bot_score": bot_score,
        "ja4": ja4,
        "zone_name": host.lower(),
    }

    rec: Dict[str, Any] = {
        "class_uid": CLASS_HTTP,
        "class_name": "HTTP Activity",
        "category_uid": 4,
        "category_name": "Network Activity",
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": CLASS_HTTP * 100 + activity_id,
        "severity_id": 4 if disp_id == 2 else 1,
        "severity": "High" if disp_id == 2 else "Informational",
        "status_id": status_id,
        "status": status_str,
        "action_id": action_id,
        "action": action_name,
        "disposition_id": disp_id,
        "disposition": disp_name,
        "time": time_ms,
        "ingest_time": ingest_ms,
        "src_endpoint": {
            "ip": src_ip.lower(),
            "autonomous_system": {"number": asn_number, "name": asn_org},
        },
        "dst_endpoint": {"hostname": host.lower()},
        "http_request": {
            "http_method": m_up,
            "url": url_obj,
            "user_agent": user_agent,
            "length": req_bytes,
        },
        "http_response": {
            "code": status_code,
            "status": status_str,
            "length": resp_bytes,
            "content_type": content_type,
        },
        "traffic": {"bytes_in": req_bytes, "bytes_out": resp_bytes},
        "unmapped": unmapped,
        "metadata": meta,
    }
    # Phase-0 fix: risk_score = 100 - BotScore (1..99); 0 means uncomputed
    if 1 <= bot_score <= 99:
        rec["risk_score"] = 100 - bot_score
    if actor_user:
        rec["actor"] = {"user": {"name": actor_user.lower()}}
    if scenario_id is not None:
        rec["_ground_truth_scenario"] = scenario_id
    return rec


def make_dns_event(
    *,
    uid: str,
    time_ms: int,
    ingest_ms: int,
    hostname: str,
    query_hostname: str,
    actor_user: str = "",
    process_name: str = "svchost.exe",
    rcode_id: int = 0,
    log_source: str = "windows_sysmon",
    parser_version: str = "1.1.1",
    scenario_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an OCSF 4003 DNS Activity record."""
    rec: Dict[str, Any] = {
        "class_uid": CLASS_DNS,
        "class_name": "DNS Activity",
        "category_uid": 4,
        "category_name": "Network Activity",
        "activity_id": 1,
        "activity_name": "Query",
        "type_uid": CLASS_DNS * 100 + 1,
        "severity_id": 1,
        "severity": "Informational",
        "status_id": 1 if rcode_id == 0 else 2,
        "status": "Success" if rcode_id == 0 else "Failure",
        "rcode_id": rcode_id,
        "time": time_ms,
        "ingest_time": ingest_ms,
        "device": {"hostname": hostname.lower(), "type_id": 1},
        "src_endpoint": {"hostname": hostname.lower()},
        "query": {"hostname": query_hostname.lower()},
        "actor": {
            "user": {"name": actor_user.lower()} if actor_user else {},
            "process": {"name": process_name},
        },
        "metadata": {
            "version": OCSF_VERSION,
            "profiles": ["host"],
            "uid": uid,
            "log_source": log_source,
            "parser_version": parser_version,
            "product": {"name": "Sysmon", "vendor_name": "Microsoft"},
        },
    }
    if scenario_id is not None:
        rec["_ground_truth_scenario"] = scenario_id
    return rec


def make_network_event(
    *,
    uid: str,
    time_ms: int,
    ingest_ms: int,
    hostname: str,
    src_ip: str,
    dst_ip: str,
    dst_port: int,
    bytes_in: int,
    bytes_out: int,
    actor_user: str = "",
    process_name: str = "chrome.exe",
    dst_hostname: str = "",
    protocol_num: int = 6,
    log_source: str = "aws_vpc_flow",
    parser_version: str = "1.0.0",
    scenario_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an OCSF 4001 Network Activity record."""
    dst_ep: Dict[str, Any] = {"ip": dst_ip.lower(), "port": dst_port}
    if dst_hostname:
        dst_ep["hostname"] = dst_hostname.lower()
    rec: Dict[str, Any] = {
        "class_uid": CLASS_NETWORK,
        "class_name": "Network Activity",
        "category_uid": 4,
        "category_name": "Network Activity",
        "activity_id": 1,
        "activity_name": "Open",
        "type_uid": CLASS_NETWORK * 100 + 1,
        "severity_id": 1,
        "severity": "Informational",
        "status_id": 1,
        "status": "Success",
        "time": time_ms,
        "ingest_time": ingest_ms,
        "device": {"hostname": hostname.lower(), "type_id": 1},
        "src_endpoint": {"ip": src_ip.lower(), "hostname": hostname.lower()},
        "dst_endpoint": dst_ep,
        "connection_info": {"direction_id": 2, "protocol_num": protocol_num},
        "traffic": {"bytes_in": bytes_in, "bytes_out": bytes_out},
        "actor": {
            "user": {"name": actor_user.lower()} if actor_user else {},
            "process": {"name": process_name},
        },
        "metadata": {
            "version": OCSF_VERSION,
            "uid": uid,
            "log_source": log_source,
            "parser_version": parser_version,
            "product": {"name": "VPC Flow", "vendor_name": "Amazon"},
        },
    }
    if scenario_id is not None:
        rec["_ground_truth_scenario"] = scenario_id
    return rec


def make_email_event(
    *,
    uid: str,
    time_ms: int,
    ingest_ms: int,
    sender: str,
    recipient: str,
    subject: str,
    log_source: str = "proofpoint",
    parser_version: str = "1.0.0",
    scenario_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an OCSF 4009 Email Activity record (used for prompt-injection fixtures)."""
    rec: Dict[str, Any] = {
        "class_uid": CLASS_EMAIL,
        "class_name": "Email Activity",
        "category_uid": 4,
        "category_name": "Network Activity",
        "activity_id": 2,
        "activity_name": "Receive",
        "type_uid": CLASS_EMAIL * 100 + 2,
        "severity_id": 1,
        "severity": "Informational",
        "status_id": 1,
        "status": "Success",
        "time": time_ms,
        "ingest_time": ingest_ms,
        "email": {"from": sender.lower(), "to": [recipient.lower()], "subject": subject},
        "actor": {"user": {"name": recipient.lower()}},
        "metadata": {
            "version": OCSF_VERSION,
            "uid": uid,
            "log_source": log_source,
            "parser_version": parser_version,
            "product": {"name": "Email Protection", "vendor_name": "Proofpoint"},
        },
    }
    if scenario_id is not None:
        rec["_ground_truth_scenario"] = scenario_id
    return rec


def validate_ocsf_event(event: Dict[str, Any]) -> List[str]:
    """Validate an OCSF record against nano's strict OCSF 1.10.0 contract.

    Returns a list of violation messages (empty list == valid).
    """
    errors: List[str] = []

    for bad_key in FORBIDDEN_UDM_KEYS:
        if bad_key in event:
            errors.append(f"forbidden UDM top-level key present: {bad_key}")

    class_uid = event.get("class_uid")
    if class_uid not in VALID_CLASSES:
        errors.append(f"invalid or unsupported class_uid: {class_uid!r}")
        return errors

    for req_int in ("category_uid", "activity_id", "type_uid", "status_id", "time"):
        if not isinstance(event.get(req_int), int):
            errors.append(f"missing/non-int required field: {req_int}")

    meta = event.get("metadata")
    if not isinstance(meta, dict) or not meta.get("version"):
        errors.append("missing metadata.version")

    if class_uid == CLASS_PROCESS:
        proc = event.get("process")
        if not isinstance(proc, dict) or not proc.get("name"):
            errors.append("1007 missing process.name")
        dev = event.get("device")
        if not isinstance(dev, dict) or not dev.get("hostname"):
            errors.append("1007 missing device.hostname")
        actor_u = (event.get("actor") or {}).get("user", {})
        if not isinstance(actor_u, dict) or not actor_u.get("name"):
            errors.append("1007 missing actor.user.name")

    elif class_uid == CLASS_AUTHENTICATION:
        u = event.get("user")
        if not isinstance(u, dict) or not u.get("name"):
            errors.append("3002 missing user.name")
        # CLAUDE.md rule: actor.user.name is EMPTY on auth events
        actor_u = (event.get("actor") or {}).get("user", {})
        if isinstance(actor_u, dict) and actor_u.get("name"):
            errors.append("3002 must not populate actor.user.name (use user.name)")
        if not event.get("service") and not event.get("dst_endpoint"):
            errors.append("3002 requires service or dst_endpoint")

    elif class_uid == CLASS_API_ACTIVITY:
        api = event.get("api")
        if not isinstance(api, dict) or not api.get("operation"):
            errors.append("6003 missing api.operation")
        src = event.get("src_endpoint")
        if not isinstance(src, dict) or not (src.get("ip") or src.get("hostname")):
            errors.append("6003 missing src_endpoint")
        actor_u = (event.get("actor") or {}).get("user", {})
        if not isinstance(actor_u, dict) or not actor_u.get("name"):
            errors.append("6003 missing actor.user.name")

    elif class_uid == CLASS_HTTP:
        req = event.get("http_request")
        resp = event.get("http_response")
        if not isinstance(req, dict) or not isinstance(req.get("url"), dict):
            errors.append("4002 missing http_request.url")
        if not isinstance(resp, dict) or not isinstance(resp.get("code"), int):
            errors.append("4002 missing http_response.code")
        # Verify Phase-0 BotScore direction when both are present
        unmapped = event.get("unmapped") or {}
        if "bot_score" in unmapped and isinstance(unmapped["bot_score"], int):
            bs = unmapped["bot_score"]
            if 1 <= bs <= 99 and event.get("risk_score") != 100 - bs:
                errors.append(
                    f"4002 inverted risk_score={event.get('risk_score')} for bot_score={bs}"
                )

    elif class_uid == CLASS_DNS:
        q = event.get("query")
        if not isinstance(q, dict) or not q.get("hostname"):
            errors.append("4003 missing query.hostname")

    elif class_uid == CLASS_NETWORK:
        if not isinstance(event.get("dst_endpoint"), dict):
            errors.append("4001 missing dst_endpoint")

    return errors
