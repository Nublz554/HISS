#!/usr/bin/env python3
"""Deterministic scope enforcement for HISS / HISS.

DERIVE WITH AI, ENFORCE WITH CODE.

This module is the enforcement half. It is deliberately dumb: no LLM, no network, no
side effects beyond reading and writing the frozen artifact. Nothing here can be
persuaded, prompted, or argued with. If a decision is wrong, the fix is to correct the
frozen artifact and re-approve it -- never to ask a model.

Rules that are load-bearing and must not be relaxed:

  * DENY beats ALLOW. Real programs authorise `*.acme.com` and exclude
    `*.dev.acme.com`. Matching order is deny first, then allow.
  * UNKNOWN is not ALLOW. Anything not explicitly authorised is refused.
  * Fail closed. Missing, unparseable, unapproved, or expired scope refuses
    everything. There is no permissive fallback.
  * The technique backstop is monotonic. Restrictions accumulate; nothing but a
    source change can remove one.

See docs/HISS_SCOPE_AND_INJECTION_SPEC.md.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Iterable, Sequence

# ── Constants ────────────────────────────────────────────────────────────────

#: Lab scope is the sandboxed network used for authorized training/lab work.
#: Overridable via HISS_LAB_NET (comma-separated CIDRs) so deployments can point
#: it at their own lab range while the shipped default stays a harmless TEST-NET
#: placeholder (private ranges are user configuration, not source code).
import os as _os
_LAB_NET_ENV: str = _os.environ.get("HISS_LAB_NET", "").strip()
LAB_CIDRS: tuple[str, ...] = tuple(
    c.strip() for c in _LAB_NET_ENV.split(",") if c.strip()
) or ("192.0.2.0/24",)   # TEST-NET-1 documentation range; lab-only in the release


#: Fixed in code, and monotonic: engagements may ADD restrictions, never remove one.
#: These are not "the program would prefer not" -- they are "this is how you end up
#: in a legal problem", so no engagement may authorise them away.
TECHNIQUE_BACKSTOP: frozenset[str] = frozenset({
    "dos", "ddos", "social-engineering", "phishing", "physical",
    "destructive", "data-exfiltration", "ransomware",
    "supply-chain", "third-party-systems",
})

#: Hard host backstop (ported from Decepticon's machine-enforced RoE). A pentest tool that
#: reaches a cloud metadata service has tunnelled off its target into the host's own IAM, which
#: is never in scope. Link-local (169.254.0.0/16) is never routable to the attacker's target, so
#: a request to it is a mistake, not a finding. Refuse both unconditionally -- no engagement may
#: authorise them away, exactly like TECHNIQUE_BACKSTOP. `deny` rows are checked, but this runs
#: FIRST so a scope authorising 169.254.0.0/16 cannot silently widen the boundary.
HOST_BACKSTOP: tuple[str, ...] = ("169.254.169.254", "169.254.0.0/16", "100.100.100.200")

#: Sensitive TLDs a web-pentest agent must not touch by default: these are real legal/firm/gov
#: surfaces and landing on one is an incident even inside an allow-list. OFF by default. An
#: engagement with written authorisation for one may relax this ONLY by naming the exact FQDN in
#: `allow` -- a bare `*.gov`-style wildcard is still refused (see _SAFE_TLD_RE below).
SENSITIVE_TLDS: tuple[str, ...] = (".gov", ".mil", ".edu", ".int", ".gouv.fr")

def _is_host_backstopped(host: str) -> Decision | None:
    """None if not backstopped, else the Decision refusing it."""
    net = _as_network(host)
    for pattern in HOST_BACKSTOP:
        pnet = _as_network(pattern)
        if pnet is not None:
            try:
                if net is not None and net.subnet_of(pnet):
                    return _deny(f"{host} is a host-backstop network ({pattern}); cloud metadata "
                                 f"and link-local are never in scope", "host-backstop")
                if net is None:
                    if ipaddress.ip_address(host) in pnet:
                        return _deny(f"{host} is a host-backstop network ({pattern}); cloud "
                                     f"metadata and link-local are never in scope", "host-backstop")
            except ValueError:
                pass
        elif (pattern == "169.254.169.254" and host == "169.254.169.254") or \
                (pattern == "100.100.100.200" and host == "100.100.100.200"):
            return _deny(f"{host} is a host-backstop address (cloud metadata); never in scope",
                         "host-backstop")
    return None

_SAFE_TLD_RE = re.compile(r"(?i)^(?=.{1,}$)(?!\*\.)\*?[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})*$")



DEFAULT_EXPIRY_DAYS = 30

VALID_MODES = ("lab", "program")

#: Where the frozen artifact lives for program mode. Lab mode never reads it.
ARTIFACT_PATH = Path(r"{REPO_ROOT}/HISS/scope_active.json")

#: Fields that constitute the authorisation. The approval hash covers exactly these,
#: so that editing the scope after approval is detectable.
AUTHORISING_FIELDS = ("engagement", "mode", "expires", "allow", "deny", "techniques",
                      "capability_boundaries")


# ── Result types ─────────────────────────────────────────────────────────────

class Verdict(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Decision:
    """A single enforcement decision, with the reason and the rule that produced it."""
    verdict: Verdict
    reason: str
    rule: str | None = None

    @property
    def allowed(self) -> bool:
        return self.verdict is Verdict.ALLOW

    def __str__(self) -> str:
        tag = f" [{self.rule}]" if self.rule else ""
        return f"{self.verdict.value.upper()}{tag}: {self.reason}"


def _allow(reason: str, rule: str | None = None) -> Decision:
    return Decision(Verdict.ALLOW, reason, rule)


def _deny(reason: str, rule: str | None = None) -> Decision:
    return Decision(Verdict.DENY, reason, rule)


def _unknown(reason: str) -> Decision:
    return Decision(Verdict.UNKNOWN, reason)


# ── Host normalisation and matching ──────────────────────────────────────────

_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.I)
_PORT_RE = re.compile(r":\d+$")


def normalize_host(raw: str) -> str:
    """Reduce a URL, host:port, or bare host to a comparable hostname.

    Returns "" if nothing usable remains -- callers must treat that as a refusal.
    """
    if not raw:
        return ""
    host = str(raw).strip()
    host = _SCHEME_RE.sub("", host)          # strip scheme
    host = host.split("/", 1)[0]             # strip path
    host = host.split("?", 1)[0]             # strip query
    host = host.split("@")[-1]               # strip userinfo
    if host.startswith("["):
        # Bracketed IPv6 form, e.g. [::1] or [::1]:8080 -- take the address
        # inside the brackets and drop any port that follows.
        close = host.find("]")
        if close != -1:
            addr = host[1:close]
            rest = host[close + 1:]
            host = addr if rest.startswith(":") else addr + rest
        else:
            host = host.strip("[]")
    else:
        host = host.strip("[]")              # strip stray IPv6 brackets
        if not host.startswith("::") and host.count(":") == 1:
            host = _PORT_RE.sub("", host)    # strip port (but not IPv6 colons)
    return host.rstrip(".").lower()


def _as_network(pattern: str):
    """Return an ip_network if the pattern is a CIDR/address, else None."""
    try:
        return ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return None


def _match_pattern(host: str, pattern: str) -> bool:
    """Does `host` match a single allow/deny pattern?

    Supports CIDR (`192.0.2.0/24`), wildcard subdomain (`*.acme.com`), and exact
    hostnames. A bare `*` is refused -- it is too broad to be a legitimate entry.
    """
    pattern = (pattern or "").strip().lower()
    if not pattern or pattern == "*":
        return False

    net = _as_network(pattern)
    if net is not None:
        try:
            return ipaddress.ip_address(host) in net
        except ValueError:
            return False

    if pattern.startswith("*."):
        # `*.acme.com` matches `a.acme.com` and `a.b.acme.com`, but NOT the apex
        # `acme.com`, and NOT `xacme.com` -- the leading dot enforces a label boundary.
        return host.endswith(pattern[1:])

    if "*" in pattern:
        # Mid-label wildcard, e.g. `bugcrowd-*.cloud.{CLIENT}.com`. Bugcrowd briefs
        # write per-researcher instances this way. Each `*` matches within a SINGLE
        # DNS label ([^.]*), so it cannot widen across a label boundary; and unlike
        # the bare form it can no longer masquerade as an exact hostname that silently
        # matches nothing while looking correct in the artifact.
        rx = "^" + re.escape(pattern).replace(r"\*", "[^.]*") + "$"
        return re.fullmatch(rx, host) is not None

    return host == pattern


def _match_any(host: str, patterns: Sequence[str]) -> str | None:
    """Return the first matching pattern, or None."""
    for p in patterns or ():
        if _match_pattern(host, p):
            return p
    return None


def _on_sensitive_tld(host: str) -> bool:
    """True when a normalized host ends in one of the sensitive TLDs."""
    return any(str(host).lower().endswith(tld) for tld in SENSITIVE_TLDS)


def _is_wildcard(pattern: str) -> bool:
    """True when an allow pattern is a wildcard form (so cannot authorise a sensitive TLD)."""
    p = (pattern or "").strip().lower()
    return p.startswith("*.") or p.startswith("*")


# ── Artifact loading and validation ──────────────────────────────────────────

def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value) -> datetime | None:
    if not value:
        return None
    try:
        text = str(value).replace("Z", "+00:00")
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def validate_scope(scope: dict) -> list[str]:
    """Return a list of problems. Empty list means the artifact is structurally usable."""
    problems: list[str] = []
    if not isinstance(scope, dict):
        return ["scope is not an object"]

    if scope.get("mode") not in VALID_MODES:
        problems.append(f"mode must be one of {VALID_MODES}, got {scope.get('mode')!r}")

    for key in ("allow", "deny"):
        if not isinstance(scope.get(key), list):
            problems.append(f"{key} must be a list")

    tech = scope.get("techniques")
    if tech is not None and not isinstance(tech, dict):
        problems.append("techniques must be an object")
    elif isinstance(tech, dict):
        for key in ("allowed", "denied"):
            if key in tech and not isinstance(tech[key], list):
                problems.append(f"techniques.{key} must be a list")

    if scope.get("mode") == "program" and not scope.get("allow"):
        problems.append("program scope declares no allowed targets")

    if scope.get("expires") and _parse_time(scope["expires"]) is None:
        problems.append(f"expires is not a valid timestamp: {scope.get('expires')!r}")

    for pattern in list(scope.get("allow", [])) + list(scope.get("deny", [])):
        if pattern == "*":
            problems.append("bare '*' is not a valid pattern (too broad)")
    return problems


def load_scope(path: str | Path) -> tuple[dict | None, str]:
    """Load the frozen artifact. Returns (scope, error). On any problem: (None, why).

    Fail-closed: every failure path returns None, and callers must refuse.
    """
    p = Path(path)
    if not p.exists():
        return None, f"scope artifact not found: {p}"
    try:
        scope = json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        return None, f"scope artifact unreadable: {exc}"
    problems = validate_scope(scope)
    if problems:
        return None, "scope artifact invalid: " + "; ".join(problems)
    return scope, ""


# ── Authorisation hash (tamper evidence) ─────────────────────────────────────

def scope_hash(scope: dict) -> str:
    """Stable hash over the authorising fields only.

    Deliberately excludes approval metadata: approval writes into the same file, and the
    hash must not change just because it was approved. It must change if the scope itself
    is edited afterwards -- that is the whole point.
    """
    body = {k: scope.get(k) for k in AUTHORISING_FIELDS}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def approve_scope(path: str | Path, approver: str) -> dict:
    """Record human approval, including the hash of what was approved."""
    p = Path(path)
    scope, err = load_scope(p)
    if scope is None:
        raise ValueError(err)
    if not approver or not str(approver).strip():
        raise ValueError("approver must be a non-empty identity")
    scope["approved"] = True
    scope["approved_by"] = str(approver).strip()
    scope["approved_at"] = _now().isoformat()
    scope["approved_hash"] = scope_hash(scope)
    p.write_text(json.dumps(scope, indent=2), encoding="utf-8")
    return scope


def approval_is_valid(scope: dict) -> tuple[bool, str]:
    """Is this artifact approved, unmodified since approval, and unexpired?"""
    if not scope.get("approved"):
        return False, "scope is not approved"
    recorded = scope.get("approved_hash")
    if not recorded:
        return False, "approval recorded no hash"
    if recorded != scope_hash(scope):
        return False, "scope changed after approval (hash mismatch)"
    expires = _parse_time(scope.get("expires"))
    if expires and expires < _now():
        return False, f"scope expired at {expires.isoformat()}"
    return True, ""


# ── Target enforcement ───────────────────────────────────────────────────────

def is_target_allowed(host: str, mode: str = "lab", scope: dict | None = None) -> Decision:
    """THE enforcement function. Deterministic, no I/O, no model.

    Deny beats allow. Unmatched is UNKNOWN, and UNKNOWN is not ALLOW.
    """
    if mode not in VALID_MODES:
        return _deny(f"unknown mode {mode!r}", "mode")

    normalized = normalize_host(host)
    if not normalized:
        return _deny("no usable host in target", "normalize")

    # ── Hard host backstop FIRST, before lab/program, so no scope can widen it. ──
    backstop = _is_host_backstopped(normalized)
    if backstop is not None:
        return backstop

    # ── Lab: hardcoded, static, we own everything on it ──
    if mode == "lab":
        matched = _match_any(normalized, LAB_CIDRS)
        if matched:
            return _allow(f"{normalized} is on the lab network", matched)
        return _deny(f"{normalized} is outside the lab network {LAB_CIDRS}", "lab-scope")

    # ── Program: frozen artifact decides, and only if properly authorised ──
    if scope is None:
        return _deny("no scope artifact loaded", "fail-closed")

    ok, why = approval_is_valid(scope)
    if not ok:
        return _deny(why, "approval")

    # DENY FIRST. A wildcard allow must never override an explicit exclusion.
    denied = _match_any(normalized, scope.get("deny", []))
    if denied:
        return _deny(f"{normalized} matches exclusion", denied)

    allowed = _match_any(normalized, scope.get("allow", []))
    if allowed:
        # Sensitive-TLD guard: an exact FQDN in `allow` (written authorisation for one specific
        # gov/mil/edu surface) is honoured; a WILDCARD over a sensitive TLD is refused even if it
        # matched, because `*.gov` could carry the agent anywhere on the highest-risk infrastructure
        # and is not an authorisation anyone should sign. Safety over convenience.
        if _on_sensitive_tld(normalized) and _is_wildcard(allowed):
            return _deny(f"{normalized} is on a sensitive TLD and matched only the wildcard "
                         f"'{allowed}'; a wildcard does not authorise gov/mil/edu surfaces -- name "
                         f"the exact host", "sensitive-tld")
        return _allow(f"{normalized} is authorised", allowed)

    return _unknown(f"{normalized} is not named in the scope")


# ── Technique enforcement ────────────────────────────────────────────────────

def effective_denied_techniques(scope: dict | None = None) -> frozenset[str]:
    """The backstop UNION whatever the engagement added. Monotonic by construction.

    There is deliberately no way to subtract from TECHNIQUE_BACKSTOP here. Removal
    requires editing this module's source, which is deliberate and reviewable.
    """
    extra: set[str] = set()
    if isinstance(scope, dict):
        tech = scope.get("techniques")
        if isinstance(tech, dict):
            extra = {str(t).strip().lower() for t in tech.get("denied", []) if str(t).strip()}
    return frozenset(TECHNIQUE_BACKSTOP | extra)


def is_technique_allowed(technique: str, scope: dict | None = None) -> Decision:
    name = str(technique or "").strip().lower()
    if not name:
        return _deny("no technique named", "technique")
    denied = effective_denied_techniques(scope)
    if name in denied:
        origin = "backstop" if name in TECHNIQUE_BACKSTOP else "engagement"
        return _deny(f"{name} is restricted ({origin})", name)
    return _allow(f"{name} is not restricted", name)


def allowed_techniques(scope: dict | None = None) -> frozenset[str]:
    """Declared techniques minus everything denied. Unknown names are not implied allowed."""
    declared: set[str] = set()
    if isinstance(scope, dict):
        tech = scope.get("techniques")
        if isinstance(tech, dict):
            declared = {str(t).strip().lower() for t in tech.get("allowed", []) if str(t).strip()}
    return frozenset(declared - effective_denied_techniques(scope))


# ── Artifact construction ────────────────────────────────────────────────────

def build_scope(
    engagement: str,
    allow: Iterable[str],
    deny: Iterable[str] = (),
    techniques_allowed: Iterable[str] = (),
    techniques_denied: Iterable[str] = (),
    source: dict | None = None,
    expires_days: int = DEFAULT_EXPIRY_DAYS,
    mode: str = "program",
    capability_boundaries: Iterable[str] = (),
) -> dict:
    """Build an UNAPPROVED artifact. Derivation output lands here; approval is separate."""
    if mode not in VALID_MODES:
        raise ValueError(f"mode must be one of {VALID_MODES}")
    return {
        "engagement": engagement,
        "mode": mode,
        "source": source or {},
        "frozen_at": _now().isoformat(),
        "approved": False,
        "approved_by": None,
        "approved_at": None,
        "approved_hash": None,
        "expires": (_now() + timedelta(days=expires_days)).isoformat(),
        "allow": sorted({str(a).strip() for a in allow if str(a).strip()}),
        "deny": sorted({str(d).strip() for d in deny if str(d).strip()}),
        "techniques": {
            "allowed": sorted({str(t).strip().lower() for t in techniques_allowed if str(t).strip()}),
            "denied": sorted({str(t).strip().lower() for t in techniques_denied if str(t).strip()}),
        },
        # Coarse capability boundaries -- the only thing the tool layer can enforce.
        # Distinct from `techniques.denied`, which is enforced at dispatch.
        "capability_boundaries": sorted({str(c).strip().lower() for c in capability_boundaries if str(c).strip()}),
    }


def summarize_scope(scope: dict) -> str:
    """Human-readable rendering, for the approval step. You must SEE it before blessing it."""
    ok, why = approval_is_valid(scope)
    lines = [
        f"engagement : {scope.get('engagement')}",
        f"mode       : {scope.get('mode')}",
        f"source     : {(scope.get('source') or {}).get('url', '(none)')}",
        f"expires    : {scope.get('expires')}",
        f"approval   : {'VALID' if ok else 'NOT VALID - ' + why}",
        "",
        f"ALLOW ({len(scope.get('allow', []))}):",
    ]
    lines += [f"  + {p}" for p in scope.get("allow", [])] or ["  (none)"]
    lines.append(f"DENY ({len(scope.get('deny', []))})  [wins over allow]:")
    lines += [f"  - {p}" for p in scope.get("deny", [])] or ["  (none)"]
    denied = sorted(effective_denied_techniques(scope))
    lines.append(f"TECHNIQUES DENIED ({len(denied)})  [backstop + engagement]:")
    lines += [f"  x {t}" for t in denied]
    return "\n".join(lines)