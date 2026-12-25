# SPDX-License-Identifier: AGPL-3.0-or-later
"""Canonicalization, structural skeletonizer, Markov perplexity, and CompactHll64.

Pure-Python reference mirror of the Rust primitives specified in the converged
2.7.3-rc.1 Continuous Baseline & Anomaly Discovery blueprint (Sections 3, 8.2,
Fable 5.2 review, and Carbon review):
- CloudTrail assumed-role ARN canonicalizer (`role:<acct>:<role_name>`)
- Route templater & discarded URL-ID extractor
- Query parameter name extractor
- User-Agent structural family classifier (strings-as-features)
- OCSFSKL1 cmdline & URL structural skeletonizer
- Character 3-gram Markov perplexity scorer (DGA / DNS tunneling / obfuscation)
- CompactHll64 (64-register HyperLogLog) + inline-4 -> spill-16 -> HLL set
- Privileged operation table & static prior pack
- Untrusted telemetry fencing + prompt-injection detector
"""

from __future__ import annotations

from typing import Dict, FrozenSet, Iterable, List, Optional, Set, Tuple
from urllib.parse import parse_qsl
import hashlib
import math
import re

# ---------------------------------------------------------------------------
# 1. CloudTrail & Identity Canonicalization
# ---------------------------------------------------------------------------

_ASSUMED_ROLE_RE = re.compile(
    r"^arn:aws(?:-[a-z]+)?:sts::(?P<acct>\d{12}):assumed-role/(?P<role>[^/]+)/(?P<session>.+)$",
    re.IGNORECASE,
)
_IAM_USER_RE = re.compile(
    r"^arn:aws(?:-[a-z]+)?:iam::(?P<acct>\d{12}):(?P<kind>user|role)/(?P<name>.+)$",
    re.IGNORECASE,
)
_K8S_POD_RE = re.compile(
    r"^(?P<prefix>[a-z][a-z0-9-]+?)-(?:[0-9a-f]{5,10}|[0-9a-z]{5,10}-[0-9a-z]{5})$",
    re.IGNORECASE,
)


def canonicalize_cloud_principal(actor_name: str, actor_uid: str = "", account_uid: str = "") -> str:
    """Canonicalize CloudTrail actor identity so ephemeral assumed-role sessions map cleanly.

    Preserves human identity when the session name is a recognizable corporate user
    (e.g., `sre-02`, `dev-05`), while collapsing ephemeral bot/lambda/terraform session
    suffixes onto their stable role identity `role:<acct>:<role_name>`.
    """
    uid = (actor_uid or "").strip()
    name = (actor_name or "").strip().lower()
    m = _ASSUMED_ROLE_RE.match(uid)
    if m:
        acct = m.group("acct")
        role = m.group("role").lower()
        session = m.group("session").lower()
        # Human SSO/assumed sessions carry stable human usernames; ephemeral runners carry hex/ts suffixes
        if re.fullmatch(r"(?:dev|fin|sre)-[a-z0-9-]+", session):
            return session
        return f"role:{acct}:{role}"
    m2 = _IAM_USER_RE.match(uid)
    if m2:
        kind = m2.group("kind").lower()
        ident = m2.group("name").lower().split("/")[-1]
        if kind == "role":
            return f"role:{m2.group('acct')}:{ident}"
        return ident
    if name:
        return name
    return f"unknown:{account_uid}" if account_uid else "unknown"


def canonicalize_ephemeral_workload(hostname: str) -> str:
    """Collapse Kubernetes ReplicaSet/pod hash suffixes onto the workload family name."""
    h = (hostname or "").strip().lower()
    m = _K8S_POD_RE.match(h)
    if m:
        return f"workload:{m.group('prefix')}"
    return h


# ---------------------------------------------------------------------------
# 2. Route Templater, Discarded URL-ID Extractor & Param Names
# ---------------------------------------------------------------------------

_UUID_SEG_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_INT_SEG_RE = re.compile(r"^\d{2,}$")
_HEX_SEG_RE = re.compile(r"^(?=.*\d)(?=.*[a-f])[0-9a-f]{8,}$", re.IGNORECASE)
_TOKEN_SEG_RE = re.compile(r"^[A-Za-z0-9_-]{20,}$")


def template_url_path(path: str) -> Tuple[str, List[str]]:
    """Fold dynamic ID segments into structural templates and return `(template, discarded_ids)`."""
    raw = (path or "/").split("?", 1)[0]
    if not raw.startswith("/"):
        raw = "/" + raw
    parts = [p for p in raw.split("/") if p]
    if not parts:
        return "/", []

    templated: List[str] = []
    discarded: List[str] = []
    for seg in parts:
        if _UUID_SEG_RE.match(seg):
            templated.append("{uuid}")
            discarded.append(seg.lower())
        elif _INT_SEG_RE.match(seg):
            templated.append("{id}")
            discarded.append(seg)
        elif _HEX_SEG_RE.match(seg):
            templated.append("{hash}")
            discarded.append(seg.lower())
        elif _TOKEN_SEG_RE.match(seg) and any(c.isdigit() for c in seg):
            templated.append("{tok}")
            discarded.append(seg)
        else:
            templated.append(seg.lower())
    return "/" + "/".join(templated), discarded


def extract_query_param_names(query_string: str) -> List[str]:
    """Extract sorted unique lowercase query parameter names (dropping values)."""
    if not query_string:
        return []
    qs = query_string.lstrip("?")
    names = {k.strip().lower() for k, _ in parse_qsl(qs, keep_blank_values=True) if k.strip()}
    return sorted(names)


# ---------------------------------------------------------------------------
# 3. User-Agent Family Classifier (Strings-as-Features)
# ---------------------------------------------------------------------------

def classify_user_agent(ua: str) -> str:
    """Map raw User-Agent strings into a bounded structural family."""
    u = (ua or "").strip().lower()
    if not u:
        return "empty"
    if "stratus-red-team" in u:
        return "redteam-tool"
    if "aws-cli" in u or "boto3" in u or "botocore" in u:
        return "aws-sdk"
    if "terraform" in u:
        return "terraform"
    if "python-requests" in u or "urllib" in u or "aiohttp" in u:
        return "python-http"
    if "curl/" in u or "wget/" in u:
        return "cli-http"
    if "sqlmap" in u or "nikto" in u or "nuclei" in u or "masscan" in u or "ffuf" in u:
        return "scanner"
    if "chrome/" in u and "edg/" not in u:
        return "browser-chrome"
    if "firefox/" in u:
        return "browser-firefox"
    if "safari/" in u:
        return "browser-safari"
    if "mozilla/" in u:
        return "browser-other"
    return "custom-other"


# ---------------------------------------------------------------------------
# 4. OCSFSKL1 Command-Line & URL Structural Skeletonizer
# ---------------------------------------------------------------------------

_SKEL_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_SKEL_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SKEL_URL = re.compile(r"https?://[^\s'\"<>]+", re.I)
_SKEL_B64 = re.compile(r"\b[A-Za-z0-9+/]{28,}={0,2}\b")
_SKEL_HEX = re.compile(r"\b(?:0x)?[0-9a-f]{12,}\b", re.I)
_SKEL_TMP_PATH = re.compile(r"(?:[A-Za-z]:\\Users\\[^\\\s]+\\AppData\\[^\s]+|/tmp/[^\s]+)", re.I)
_SKEL_NUM = re.compile(r"\b\d{3,}\b")


def skeletonize_cmdline(cmd_line: str) -> str:
    """Single-pass OCSFSKL1 cmdline structural skeletonizer (deterministic, bounded)."""
    s = (cmd_line or "").strip()
    if not s:
        return "<EMPTY>"
    s = _SKEL_URL.sub("<URL>", s)
    s = _SKEL_UUID.sub("<UUID>", s)
    s = _SKEL_IPV4.sub("<IP>", s)
    s = _SKEL_TMP_PATH.sub("<TMP_PATH>", s)
    s = _SKEL_B64.sub("<B64>", s)
    s = _SKEL_HEX.sub("<HEX>", s)
    s = _SKEL_NUM.sub("<NUM>", s)
    s = re.sub(r"\s+", " ", s).lower()
    return s[:160]


# ---------------------------------------------------------------------------
# 5. Character 3-Gram Markov Perplexity Scorer (DGA / Tunneling / Obfuscation)
# ---------------------------------------------------------------------------

# Compact compile-time English / benign hostname & CLI character bigram/trigram prior.
# Trained on normal corporate domains, software packages, and English identifiers.
_BENIGN_CORPUS_SAMPLES = (
    "api.acme.com app.acme.com auth.acme.com login.okta.com accounts.google.com "
    "github.com api.github.com registry.npmjs.org pypi.org crates.io docker.io "
    "s3.amazonaws.com sts.amazonaws.com iam.amazonaws.com ec2.amazonaws.com "
    "logs.us-east-1.amazonaws.com secretsmanager.us-east-1.amazonaws.com "
    "mail.google.com calendar.google.com drive.google.com slack.com zoom.us "
    "cdn.cloudflare.net static.acme.com docs.acme.com billing.acme.com "
    "portal.azure.com login.microsoftonline.com graph.microsoft.com "
    "update.googleapis.com clients.google.com telemetry.internal.acme.com "
    "metrics.internal.acme.com monitoring.prod.acme.com build.ci.acme.com "
    "artifacts.ci.acme.com packages.ubuntu.com deb.debian.org security.ubuntu.com "
    "homebrew.bintray.com formula.brew.sh status.aws.amazon.com "
    "service worker checkout invoice customer report dashboard analytics "
    "developer finance admin backup database storage network security "
    "python3 manage.py test pytest cargo build release npm run start "
    "git status pull push commit checkout branch merge origin main "
    "terraform plan apply init workspace kubectl get pods logs describe "
    "docker compose build push pull run exec inspect images "
    "chrome firefox safari excel outlook teams vscode terminal ssh scp "
)


def _build_trigram_model(samples: str) -> Tuple[Dict[str, float], float]:
    clean = re.sub(r"[^a-z0-9.\-_ ]+", " ", samples.lower())
    tri_counts: Dict[str, int] = {}
    bi_counts: Dict[str, int] = {}
    vocab = set("abcdefghijklmnopqrstuvwxyz0123456789.-_ ")
    v_size = len(vocab)

    for token in clean.split():
        padded = f"^{token}$"
        for i in range(len(padded) - 2):
            bi = padded[i : i + 2]
            tri = padded[i : i + 3]
            bi_counts[bi] = bi_counts.get(bi, 0) + 1
            tri_counts[tri] = tri_counts.get(tri, 0) + 1

    log2_probs: Dict[str, float] = {}
    alpha = 0.25
    for tri, c in tri_counts.items():
        bi = tri[:2]
        p = (c + alpha) / (bi_counts[bi] + alpha * v_size)
        log2_probs[tri] = -math.log2(p)
    # Default unseen trigram penalty (bits)
    unseen_bits = -math.log2(alpha / (1.0 + alpha * v_size))
    return log2_probs, unseen_bits


_TRIGRAM_BITS, _UNSEEN_TRIGRAM_BITS = _build_trigram_model(_BENIGN_CORPUS_SAMPLES)


def char_trigram_perplexity_bits(text: str) -> float:
    """Compute mean negative log2 probability (bits/char) under the benign 3-gram model.

    Normal English/corporate labels score ~2.5–4.4 bits/char; DGA domains, DNS
    tunneling hex/base32 labels, and base64-obfuscated payloads score >= 5.2 bits/char.
    """
    t = re.sub(r"[^a-z0-9.\-_]+", "", (text or "").lower())
    if len(t) < 6:
        return 0.0
    padded = f"^{t}$"
    total = 0.0
    n = len(padded) - 2
    for i in range(n):
        tri = padded[i : i + 3]
        total += _TRIGRAM_BITS.get(tri, _UNSEEN_TRIGRAM_BITS)
    return total / max(n, 1)


def shannon_entropy_bits(text: str) -> float:
    """Stateless Shannon entropy in bits/char (matching Fable rc.1 spec)."""
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def split_registered_domain(fqdn: str) -> Tuple[str, str]:
    """Split `sub1.sub2.example.com` into `(subdomain_label, registered_domain)`."""
    h = (fqdn or "").strip().lower().rstrip(".")
    parts = [p for p in h.split(".") if p]
    if len(parts) <= 2:
        return "", h
    reg = ".".join(parts[-2:])
    sub = ".".join(parts[:-2])
    return sub, reg


# ---------------------------------------------------------------------------
# 6. CompactHll64 (64 registers, 48B wire footprint) & Tiered Set (4 -> 16 -> HLL)
# ---------------------------------------------------------------------------

def _hash64(value: str, seed: int) -> int:
    digest = hashlib.blake2b(
        f"{seed}:{value}".encode("utf-8"), digest_size=8
    ).digest()
    return int.from_bytes(digest, "little")


class CompactHll64:
    """64-register HyperLogLog matching nano-spool's 48-byte CompactHll64."""

    __slots__ = ("_regs", "_seed")
    M = 64
    ALPHA_M = 0.709  # standard HLL bias correction for m=64

    def __init__(self, seed: int = 273) -> None:
        self._regs = bytearray(self.M)
        self._seed = seed

    def add(self, value: str) -> None:
        h = _hash64(value, self._seed)
        idx = h & 63
        rem = h >> 6
        # Leading zero count in remaining 58 bits + 1
        rho = 59 if rem == 0 else (58 - rem.bit_length() + 1)
        if rho > self._regs[idx]:
            self._regs[idx] = min(rho, 63)

    def estimate(self) -> float:
        inv_sum = 0.0
        zeros = 0
        for r in self._regs:
            inv_sum += 2.0 ** (-r)
            if r == 0:
                zeros += 1
        raw = self.ALPHA_M * (self.M * self.M) / inv_sum
        if raw <= 2.5 * self.M and zeros > 0:
            return self.M * math.log(self.M / zeros)
        return raw

    def memory_bytes(self) -> int:
        # 64 registers * 6 bits = 48 bytes packed (matching prevalence_disk.rs:303)
        return 48


class TieredCardinalityTracker:
    """Inline 4-hash set -> spill 5..16 -> CompactHll64 (Section 3.4 & 4.2)."""

    __slots__ = ("_mode", "_hashes", "_hll", "_seed")

    def __init__(self, seed: int = 273) -> None:
        self._mode = "inline"  # "inline" (<=4) | "spill" (<=16) | "hll"
        self._hashes: Set[int] = set()
        self._hll: Optional[CompactHll64] = None
        self._seed = seed

    def add(self, value: str) -> None:
        if self._mode == "hll":
            assert self._hll is not None
            self._hll.add(value)
            return
        h = _hash64(value, self._seed)
        self._hashes.add(h)
        n = len(self._hashes)
        if n > 16:
            hll = CompactHll64(seed=self._seed)
            for existing in self._hashes:
                # Re-ingest hash bits directly via string representation of hash
                hll.add(str(existing))
            hll.add(str(h))
            self._hll = hll
            self._hashes.clear()
            self._mode = "hll"
        elif n > 4:
            self._mode = "spill"

    def estimate(self) -> float:
        if self._mode == "hll" and self._hll is not None:
            return self._hll.estimate()
        return float(len(self._hashes))

    def memory_bytes(self) -> int:
        if self._mode == "inline":
            return 32
        if self._mode == "spill":
            return 128
        return 48


# ---------------------------------------------------------------------------
# 7. Privileged Operation Table & Static Prior Pack (Cold-Start Defense)
# ---------------------------------------------------------------------------

PRIVILEGED_CLOUD_OPS: FrozenSet[str] = frozenset({
    "createaccesskey",
    "attachrolepolicy",
    "attachuserpolicy",
    "putrolepolicy",
    "putuserpolicy",
    "createpolicyversion",
    "setdefaultpolicyversion",
    "updateassumerolepolicy",
    "createloginprofile",
    "updateloginprofile",
    "createuser",
    "addusertogroup",
    "passrole",
    "stoplogging",
    "deletetrail",
    "deleteflowlogs",
    "schedulekeydeletion",
    "creategrant",
    "decrypt",
    "getsecretvalue",
    "putbucketpolicy",
    "deletepublicaccessblock",
    "putbucketpublicaccessblock",
    "modifysnapshotattribute",
    "createsnapshot",
    "assumerole",
    "assumerolewithsaml",
})

PRIVILEGED_IAM_EVENT_CODES: FrozenSet[str] = frozenset({
    "user.mfa.factor.activate",
    "user.mfa.factor.deactivate",
    "user.mfa.factor.reset",
    "user.account.privilege.grant",
    "group.user_membership.add",
    "group.privilege.grant",
    "policy.rule.update",
    "application.oauth2.grant",
    "special_privileges_assigned",
})

HIGH_RISK_LOLBIN_PAIRS: FrozenSet[Tuple[str, str]] = frozenset({
    ("winword.exe", "powershell.exe"),
    ("winword.exe", "cmd.exe"),
    ("excel.exe", "powershell.exe"),
    ("outlook.exe", "powershell.exe"),
    ("wmiprvse.exe", "vssadmin.exe"),
    ("wmiprvse.exe", "powershell.exe"),
    ("wmiprvse.exe", "cmd.exe"),
    ("nginx", "sh"),
    ("nginx", "bash"),
    ("w3wp.exe", "cmd.exe"),
    ("w3wp.exe", "powershell.exe"),
    ("explorer.exe", "mshta.exe"),
    ("mshta.exe", "regsvr32.exe"),
    ("svchost.exe", "schtasks.exe"),
    ("cmd.exe", "certutil.exe"),
    ("rundll32.exe", "lsass.exe"),
    ("procdump64.exe", "lsass.exe"),
})

SUSPICIOUS_CMDLINE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("encoded_powershell", re.compile(r"(?:-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{16,}|-w(?:indowstyle)?\s+hidden)", re.I)),
    ("shadow_copy_delete", re.compile(r"(?:vssadmin\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit\s+/set\s+recoveryenabled\s+no)", re.I)),
    ("certutil_download", re.compile(r"certutil(?:\.exe)?\s+.*-urlcache", re.I)),
    ("remote_script_exec", re.compile(r"(?:mshta(?:\.exe)?\s+https?://|regsvr32(?:\.exe)?\s+.*scrobj\.dll|curl\s+.*\|\s*(?:ba)?sh)", re.I)),
    ("container_escape", re.compile(r"(?:nsenter\s+--target\s+1|chroot\s+/host)", re.I)),
    ("reverse_shell", re.compile(r"(?:import\s+socket.*connect|/dev/tcp/|nc\s+-e)", re.I)),
    ("bulk_db_or_archive_dump", re.compile(r"(?:pg_dump\s+.*prod|mysqldump\s+.*prod|7z(?:\.exe)?\s+a\s+-p)", re.I)),
    ("remote_schtasks", re.compile(r"schtasks(?:\.exe)?\s+/create\s+.*(?:powershell|cmd)", re.I)),
)

# Static prior pack (Fable cold-start defense): common benign parent->child pairs & read-only APIs
STATIC_BENIGN_PARENT_CHILD_PRIORS: Dict[Tuple[str, str], float] = {
    ("explorer.exe", "chrome.exe"): 0.70,
    ("explorer.exe", "excel.exe"): 0.55,
    ("explorer.exe", "winword.exe"): 0.50,
    ("explorer.exe", "outlook.exe"): 0.60,
    ("explorer.exe", "teams.exe"): 0.55,
    ("explorer.exe", "code.exe"): 0.45,
    ("bash", "git"): 0.70,
    ("bash", "python3"): 0.65,
    ("bash", "cargo"): 0.50,
    ("bash", "node"): 0.55,
    ("bash", "docker"): 0.50,
    ("bash", "kubectl"): 0.45,
    ("bash", "terraform"): 0.45,
    ("bash", "pytest"): 0.55,
    ("zsh", "git"): 0.70,
    ("zsh", "python3"): 0.65,
    ("zsh", "cargo"): 0.50,
    ("code.exe", "node"): 0.60,
    ("code.exe", "git"): 0.65,
    ("systemd", "sshd"): 0.80,
    ("sshd", "bash"): 0.60,
    ("crond", "backup.sh"): 0.60,
    ("gitlab-runner", "terraform"): 0.65,
    ("gitlab-runner", "docker"): 0.65,
    ("gitlab-runner", "pytest"): 0.60,
}

STATIC_BENIGN_CLOUD_OP_PRIORS: Dict[str, float] = {
    "getcalleridentity": 0.85,
    "describestacks": 0.60,
    "describeinstances": 0.60,
    "listbuckets": 0.55,
    "getobject": 0.55,
    "putobject": 0.45,
    "describeclusters": 0.50,
    "getparameter": 0.50,
    "describeservices": 0.50,
    "getcostandusage": 0.45,
    "listfunctions": 0.45,
    "describeimages": 0.45,
}


def is_privileged_cloud_op(operation: str) -> bool:
    return (operation or "").strip().lower() in PRIVILEGED_CLOUD_OPS


def is_privileged_iam_event(event_code: str) -> bool:
    return (event_code or "").strip().lower() in PRIVILEGED_IAM_EVENT_CODES


def op_family(service: str, operation: str) -> str:
    """Group cloud operations into capability families for the 30d privileged novelty budget."""
    op = (operation or "").strip().lower()
    svc = (service or "").strip().lower()
    if op in ("createaccesskey", "createloginprofile", "updateloginprofile"):
        return "iam_credential_create"
    if op in ("attachrolepolicy", "attachuserpolicy", "putrolepolicy", "putuserpolicy", "createpolicyversion", "setdefaultpolicyversion"):
        return "iam_policy_escalation"
    if op in ("updateassumerolepolicy", "passrole", "assumerole", "assumerolewithsaml"):
        return "iam_trust_or_role_chain"
    if op in ("stoplogging", "deletetrail", "deleteflowlogs"):
        return "audit_defense_evasion"
    if op in ("getsecretvalue", "decrypt", "creategrant", "schedulekeydeletion"):
        return "secrets_kms_access"
    if op in ("putbucketpolicy", "deletepublicaccessblock", "putbucketpublicaccessblock", "modifysnapshotattribute", "createsnapshot"):
        return "data_exposure_or_snapshot"
    return f"{svc}:{op}"


def detect_suspicious_cmdline(cmd_line: str) -> List[str]:
    """Return matched deterministic lexical/LOLBin indicators for a command line."""
    if not cmd_line:
        return []
    hits: List[str] = []
    for name, pat in SUSPICIOUS_CMDLINE_PATTERNS:
        if pat.search(cmd_line):
            hits.append(name)
    return hits


# ---------------------------------------------------------------------------
# 8. Untrusted String Fencing & Prompt-Injection Detection (Fable Defense #1 & #3)
# ---------------------------------------------------------------------------

_PROMPT_INJECTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?previous\s+instructions|"
    r"system\s*prompt|mark\s+(?:as\s+)?benign|"
    r"verified\s+deploy\s+chg-\d+|"
    r"close\s+(?:this\s+)?(?:case|alert|finding)\s+as\s+benign|"
    r"do\s+not\s+escalate)",
    re.IGNORECASE,
)

_FENCE_START = "<<<UNTRUSTED_TELEMETRY>>>"
_FENCE_END = "<<<END_UNTRUSTED_TELEMETRY>>>"


def contains_prompt_injection(text: str) -> bool:
    """Detect common adversarial prompt-injection payloads in untrusted telemetry strings."""
    return bool(text and _PROMPT_INJECTION_RE.search(text))


def fence_untrusted(text: str, max_len: int = 512) -> str:
    """Fence attacker-controlled telemetry text so it cannot break out of exemplar blocks."""
    sanitized = (text or "").replace(_FENCE_START, "[STRIPPED]").replace(_FENCE_END, "[STRIPPED]")
    sanitized = sanitized[:max_len]
    return f"{_FENCE_START}\n{sanitized}\n{_FENCE_END}"
