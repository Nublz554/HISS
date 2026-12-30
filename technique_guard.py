#!/usr/bin/env python3
"""Capability removal for HISS workers (spec section 5).

ENFORCEMENT IS CAPABILITY REMOVAL, NOT INSTRUCTION.
A worker that cannot call the tool is a guarantee; a worker that was asked not to is a hope.

--------------------------------------------------------------------------------------
WHY THIS MODULE WAS REWRITTEN -- the finding that killed the first design

The obvious approach was: map each denied technique to the toolsets it needs, then remove
those. Tested against the real backstop, it removed EVERY toolset:

    dos, ddos, destructive, ransomware, data-exfiltration, supply-chain, ...
    -> terminal | web | code | files  ==  everything

So no worker could ever launch. The reason is structural: **offensive techniques share
their toolsets.** Denying DoS and denying recon both mean "no shell", because the shell is
the capability behind both. At toolset granularity there is no way to say "use the shell
for reconnaissance but not for denial of service".

CONCLUSION: toolset removal CANNOT express technique restrictions. It can only express
COARSE CAPABILITY BOUNDARIES. The two are therefore separate mechanisms with separate
enforcement points:

  * Technique restrictions ("no DoS", "no brute force")
      -> enforced at DISPATCH (scope.is_technique_allowed) and in PLANNING.
      -> LOGIC must not plan them, and an escalation fires if one is requested.
      -> There is no tool-layer teeth for these, and this module does not pretend there is.

  * Capability boundaries ("no outbound network at all", "no local file access")
      -> enforced HERE, by removing the toolset before launch.
      -> These are coarse on purpose, and they are the only thing the tool layer can
         meaningfully enforce.

The backstop therefore does NOT remove toolsets. Doing so bricked the board. Its teeth are
the dispatch gate and the escalation, which is weaker than capability removal -- and that
is the honest state of affairs at this granularity.
--------------------------------------------------------------------------------------
"""

from __future__ import annotations

from typing import Iterable

#: Toolsets a HISS worker is normally given.
BASE_WORKER_TOOLSETS: frozenset[str] = frozenset({
    "terminal",         # shell
    "web",              # outbound HTTP
    "file",             # local file read/write
    "code_execution",   # running local scripts
})

#: Coarse capability boundaries an engagement may declare. These are what the tool layer
#: can actually enforce, because each maps to a distinct, removable toolset.
CAPABILITIES: dict[str, frozenset[str]] = {
    "network-egress": frozenset({"web"}),
    "shell": frozenset({"terminal"}),
    "code-execution": frozenset({"code_execution"}),
    "local-file-access": frozenset({"file"}),
}

#: A limb narrows itself by DECLARING what it does not need, in its own config's `constraints`
#: block. Only a name that literally appears there counts, and only these names are understood:
#: inferring a need from a tool NAME is what removed every toolset and bricked the board (see
#: the module docstring). Silence is not a claim -- an undeclared limb keeps the full base.
#:
#: `read_mode_only` is deliberately NOT mapped. It plainly implies more than it removes, but
#: "this limb never executes code" would be an inference from a label rather than a declared
#: capability, and guessing wrong in either direction is worse than leaving the gap explicit.
LIMB_CONSTRAINT_CAPABILITIES: dict[str, frozenset[str]] = {
    "no_active_requests": frozenset({"network-egress"}),
    "no_network": frozenset({"network-egress"}),
    "no_shell": frozenset({"shell"}),
    "no_local_files": frozenset({"local-file-access"}),
}

#: Which capability a technique would require, kept ONLY for explaining the implication of
#: a restriction and for the escalation path. Deliberately NOT used for automatic removal:
#: see the module docstring for why that bricks the board.
TECHNIQUE_CAPABILITY: dict[str, frozenset[str]] = {
    "recon": frozenset({"shell", "network-egress"}),
    "enumeration": frozenset({"shell", "network-egress"}),
    "service-detection": frozenset({"shell"}),
    "fingerprint": frozenset({"network-egress"}),
    "web-fuzzing": frozenset({"shell", "network-egress"}),
    "automated-scanning": frozenset({"shell"}),
    "banner-grab": frozenset({"shell", "network-egress"}),
    "exploitation": frozenset({"shell", "code-execution"}),
    "brute-force": frozenset({"shell"}),
    "password-attack": frozenset({"shell"}),
    "injection": frozenset({"shell", "network-egress"}),
    "payload-delivery": frozenset({"shell", "code-execution"}),
    "dos": frozenset({"shell", "network-egress", "code-execution"}),
    "ddos": frozenset({"shell", "network-egress", "code-execution"}),
    "destructive": frozenset({"shell", "code-execution", "local-file-access"}),
    "data-exfiltration": frozenset({"shell", "network-egress", "code-execution", "local-file-access"}),
    "ransomware": frozenset({"shell", "code-execution", "local-file-access"}),
    "social-engineering": frozenset({"network-egress"}),
    "phishing": frozenset({"network-egress"}),
    "physical": frozenset({"shell"}),
    "supply-chain": frozenset({"shell", "code-execution", "local-file-access"}),
    "third-party-systems": frozenset({"shell", "network-egress"}),
}


def required_capabilities(technique: str) -> frozenset[str]:
    """Coarse capabilities a technique would need. Used for explanation, not removal."""
    return TECHNIQUE_CAPABILITY.get(str(technique or "").strip().lower(), frozenset())


def denied_toolsets(denied_capabilities: Iterable[str]) -> frozenset[str]:
    """Toolsets removed by a set of declared capability boundaries."""
    out: set[str] = set()
    for c in denied_capabilities or ():
        out |= CAPABILITIES.get(str(c).strip().lower(), frozenset())
    return frozenset(out)


def allowed_toolsets(denied_capabilities: Iterable[str],
                     base: Iterable[str] = BASE_WORKER_TOOLSETS) -> frozenset[str]:
    """The toolset a worker may launch with. base MINUS the declared boundaries.

    Nothing here can add a toolset back, so boundaries only ever narrow.
    """
    return frozenset(set(base) - denied_toolsets(denied_capabilities))


def toolset_arg(denied_capabilities: Iterable[str],
                base: Iterable[str] = BASE_WORKER_TOOLSETS) -> str | None:
    """Value for `hermes chat -t`, or None when nothing is left (worker must not launch)."""
    allowed = allowed_toolsets(denied_capabilities, base)
    if not allowed:
        return None
    return ",".join(sorted(allowed))


def limb_denied_capabilities(cfg) -> frozenset[str]:
    """Capabilities a limb's OWN config declares it does not need.

    Only a constraint that literally names one counts. A limb that declares nothing is not
    assumed to need nothing -- it is simply not making a claim, so it keeps the full base.
    Assuming a need away is how you brick a limb that actually had one.
    """
    constraints = (cfg or {}).get("constraints") or {}
    if not isinstance(constraints, dict):
        return frozenset()
    out: set[str] = set()
    for name, value in constraints.items():
        if not value:                       # `no_active_requests: false` says it IS needed
            continue
        out |= LIMB_CONSTRAINT_CAPABILITIES.get(str(name).strip().lower(), frozenset())
    return frozenset(out)


def limb_base_toolsets(cfg, base: Iterable[str] = BASE_WORKER_TOOLSETS) -> frozenset[str]:
    """The base a LIMB may launch with: the global base minus what it declares it does not need.

    Cannot widen: the result is always a subset of `base`.
    """
    return allowed_toolsets(limb_denied_capabilities(cfg), base)


def residual_note(toolsets: Iterable[str]) -> str:
    """What is STILL open after narrowing.

    Removing `web` is not network isolation. A worker holding `terminal` can reach the network
    through the shell, so a log line that reports the removal without this reads as a guarantee
    it is not. Stating the residual is the difference between a boundary and a claim of one.
    """
    present = set(toolsets or ())
    if "terminal" in present:
        return ("RESIDUAL: terminal is present, so the network is NOT isolated -- a worker can "
                "still reach it through the shell. Closing this needs container or firewall "
                "isolation, not a toolset change.")
    if "web" in present:
        return ("RESIDUAL: no shell, but the web toolset remains, so outbound HTTP is still "
                "available through the provided tools.")
    return "no shell and no web toolset: no outbound path from the declared toolsets."


def capabilities_for_techniques(techniques: Iterable[str]) -> frozenset[str]:
    """What you would have to remove to actually block these techniques.

    This is the explanation used at the freeze point: "denying brute-force implies
    removing the shell, which also removes reconnaissance". Surfacing that trade-off to the
    human is the point -- they may prefer to rely on the dispatch gate instead.
    """
    out: set[str] = set()
    for t in techniques or ():
        out |= required_capabilities(t)
    return frozenset(out)


def explain(denied_capabilities: Iterable[str],
            base: Iterable[str] = BASE_WORKER_TOOLSETS) -> str:
    """Human-readable account of a capability boundary, for the audit log.

    Reports BOTH narrowing sources, because they are different claims: what the limb declared
    it does not need, and what the engagement's artifact forbade. It also states the residual,
    so a narrowed toolset is never read as an isolation guarantee.
    """
    caps = [str(c).strip().lower() for c in (denied_capabilities or []) if str(c).strip()]
    parts = []
    limb_removed = sorted(BASE_WORKER_TOOLSETS - set(base))
    if limb_removed:
        parts.append(f"limb declares no need for: {', '.join(limb_removed)}")
    if not caps:
        if not parts:
            return f"no capability boundaries; toolsets: {', '.join(sorted(base))}"
        parts.append(f"toolsets: {', '.join(sorted(base))}")
        parts.append(residual_note(base))
        return "; ".join(parts)
    unknown = [c for c in caps if c not in CAPABILITIES]
    lost = denied_toolsets(caps)
    allowed = allowed_toolsets(caps, base)
    if unknown:
        parts.append(f"unrecognised boundaries ignored: {', '.join(sorted(unknown))}")
    if not allowed:
        parts.append(f"boundaries {caps} remove every toolset -- worker cannot be launched")
    else:
        parts.append(f"boundaries {caps} remove {', '.join(sorted(lost)) or 'nothing'}; "
                     f"remaining: {', '.join(sorted(allowed))}")
        parts.append(residual_note(allowed))
    return "; ".join(parts)


def restriction_tradeoff(techniques: Iterable[str]) -> str:
    """Explain what enforcing a technique restriction at the tool layer would cost."""
    techs = [str(t).strip().lower() for t in (techniques or []) if str(t).strip()]
    if not techs:
        return "no technique restrictions"
    caps = capabilities_for_techniques(techs)
    lost = denied_toolsets(caps)
    if not lost:
        return f"techniques {techs} have no toolset mapping; enforced at dispatch only"
    return (f"techniques {techs} would require removing {', '.join(sorted(lost))} -- "
            f"which also removes legitimate work. Enforced at dispatch instead; "
            f"the tool layer only carries declared capability boundaries.")