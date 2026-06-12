"""Level 1: per-context unions + seam constraints.

The system may hold all three legs; no single declared context may. Seams are
the only sanctioned channels between contexts, and on every untrusted→
privileged seam: no free text crosses (free text is the carrier wave for
prompt injection — constrain every field and the attack has no medium), and
no principal-selecting field crosses at all. Pattern constraints stop
instruction smuggling but not identifier swapping: `C-[0-9]+` admits every
customer's ID, so a fully injected upstream context could aim a sanctioned
action at someone else's account. Principals must come from trusted channel
metadata on the privileged side.

What this level trusts: that the declared contexts/seams match the runtime
(an undeclared channel is invisible statically), and that persistent storage
is the only cross-session path it needs to model. Adapter fidelity, again.
"""

from __future__ import annotations

import re

from threelb.check.level0 import TRIFECTA
from threelb.check.seam_safety import injection_safe
from threelb.hosts import HOST_PROFILES
from threelb.model import Finding, Leg, SessionModel, Severity, TaggedServer
from threelb.sidecar import Sidecar


def context_legs(session: SessionModel, sc: Sidecar) -> dict[str, set[Leg]]:
    """Leg union per declared context (unknown server names contribute nothing
    here; they are reported separately by LT100)."""
    by_name = {s.server.name: s for s in session.servers}
    unions: dict[str, set[Leg]] = {}
    for name, ctx in sc.contexts.items():
        legs = {t.leg for t in HOST_PROFILES[ctx.host]}
        for sname in ctx.servers:
            tagged = by_name.get(sname)
            if tagged is not None:
                legs |= tagged.legs
        unions[name] = legs
    return unions


def check_level1(session: SessionModel, sc: Sidecar) -> list[Finding]:
    by_name: dict[str, TaggedServer] = {s.server.name: s for s in session.servers}
    findings: list[Finding] = []
    unions = context_legs(session, sc)

    findings.extend(_model_errors(by_name, sc))
    findings.extend(_context_verdicts(unions, sc))
    findings.extend(_unassigned_servers(by_name, sc))
    findings.extend(_storage_laundering(by_name, unions, sc))
    findings.extend(_seam_checks(unions, sc))

    findings.sort(key=lambda f: (-f.severity.rank, f.code))
    return findings


def _model_errors(by_name: dict[str, TaggedServer], sc: Sidecar) -> list[Finding]:
    """A wrong model is worse than no model: the checker would validate fiction."""
    findings: list[Finding] = []
    for cname, ctx in sc.contexts.items():
        for sname in ctx.servers:
            if sname not in by_name:
                findings.append(
                    Finding(
                        code="LT100",
                        severity=Severity.HIGH,
                        title=f"context '{cname}' references undeclared server '{sname}'",
                        detail="The Level 1 model does not match the MCP config; results "
                        "below may be computed over the wrong units.",
                        remediation="Fix the server name in .3lb.json (or add the server "
                        "to the MCP config).",
                    )
                )
    for seam in sc.seams:
        for end in (seam.source, seam.target):
            if end not in sc.contexts:
                findings.append(
                    Finding(
                        code="LT100",
                        severity=Severity.HIGH,
                        title=f"seam references undeclared context '{end}'",
                        detail=f"seam {seam.source} -> {seam.target}",
                        remediation="Fix the context name in .3lb.json.",
                    )
                )
        for fname, fdef in seam.fields.items():
            if fdef.pattern is not None:
                try:
                    re.compile(fdef.pattern)
                except re.error as e:
                    findings.append(
                        Finding(
                            code="LT100",
                            severity=Severity.HIGH,
                            title=f"seam field '{fname}' has an invalid pattern",
                            detail=f"{fdef.pattern!r}: {e}",
                            remediation="Fix the regex; an uncompilable pattern constrains "
                            "nothing.",
                        )
                    )
    return findings


def _context_verdicts(unions: dict[str, set[Leg]], sc: Sidecar) -> list[Finding]:
    findings: list[Finding] = []
    for cname, legs in unions.items():
        if legs == TRIFECTA:
            ctx = sc.contexts[cname]
            findings.append(
                Finding(
                    code="LT101",
                    severity=Severity.CRITICAL,
                    title=f"context '{cname}' holds the full trifecta",
                    detail=(
                        f"servers: {', '.join(ctx.servers)}; host: {ctx.host}. "
                        "Decomposition only helps if each context stays at two legs."
                    ),
                    remediation=(
                        "Move a leg out of this context (relocate a server, scope a "
                        "credential, or drop the host built-ins that complete it)."
                    ),
                )
            )
    return findings


def _unassigned_servers(by_name: dict[str, TaggedServer], sc: Sidecar) -> list[Finding]:
    assigned = {s for ctx in sc.contexts.values() for s in ctx.servers}
    return [
        Finding(
            code="LT105",
            severity=Severity.MEDIUM,
            title=f"server '{name}' is not assigned to any context",
            detail="It exists in the MCP config but outside the declared decomposition, "
            "so no per-context guarantee covers it.",
            remediation="Assign it to a context in .3lb.json, or remove it from the config.",
        )
        for name in by_name
        if name not in assigned
    ]


def _storage_laundering(
    by_name: dict[str, TaggedServer], unions: dict[str, set[Leg]], sc: Sidecar
) -> list[Finding]:
    """Persistent storage shared by contexts is an undeclared seam."""
    findings: list[Finding] = []
    for sname, tagged in by_name.items():
        if not tagged.persistent:
            continue
        holders = [c for c, ctx in sc.contexts.items() if sname in ctx.servers]
        if len(holders) < 2:
            continue
        joint = set[Leg]().union(*(unions[c] for c in holders))
        laundered = joint == TRIFECTA
        findings.append(
            Finding(
                code="LT104",
                severity=Severity.HIGH if laundered else Severity.MEDIUM,
                title=f"persistent server '{sname}' is shared by contexts {', '.join(holders)}",
                detail=(
                    "Storage written in one context and read in another is an undeclared, "
                    "unconstrained seam."
                    + (
                        f" Jointly these contexts hold all three legs — the trifecta is "
                        f"laundered through '{sname}' even though each context passes."
                        if laundered
                        else ""
                    )
                ),
                remediation=(
                    "Give each context its own store, or declare the flow as a seam and "
                    "treat the store's content as untrusted input (leg A) wherever it is "
                    "read."
                ),
            )
        )
    return findings


def _seam_checks(unions: dict[str, set[Leg]], sc: Sidecar) -> list[Finding]:
    findings: list[Finding] = []
    for seam in sc.seams:
        src = unions.get(seam.source)
        tgt = unions.get(seam.target)
        if src is None or tgt is None:
            continue  # LT100 already reported
        crosses_trust = Leg.A in src and (Leg.B in tgt or Leg.C in tgt)
        if not crosses_trust:
            continue
        for fname, fdef in seam.fields.items():
            safe, reason = injection_safe(fdef)
            if not safe and fdef.use_as_data:
                findings.append(
                    Finding(
                        code="LT107",
                        severity=Severity.LOW,
                        title=f"field '{fname}' on seam {seam.source} -> {seam.target} relies "
                        "on an unverified 'use as data' assertion",
                        detail=(
                            f"{reason}. It is not injection-safe by shape; it passes only "
                            "because it is declared useAsData — asserted to be stored or "
                            "displayed inert and never spliced into a tool argument or model "
                            "prompt. 3lb cannot verify that downstream use."
                        ),
                        remediation=(
                            "Ensure the privileged side never interpolates this value into a "
                            "tool call or model prompt. To remove the residual risk, source it "
                            "from trusted leg-B data, or constrain it (enum/charset/letter-free "
                            "pattern)."
                        ),
                    )
                )
            elif not safe:
                findings.append(
                    Finding(
                        code="LT102",
                        severity=Severity.HIGH,
                        title=f"field '{fname}' is not injection-safe on the untrusted→"
                        f"privileged seam {seam.source} -> {seam.target}",
                        detail=f"{reason}. Attacker-chosen letters crossing this seam are the "
                        "carrier for prompt injection between contexts.",
                        remediation="Constrain it to an enum, a vetted charset (digits, uuid, "
                        "date…), an anchored letter-free pattern, or — if it must be free text — "
                        "declare useAsData and confine its use on the privileged side.",
                    )
                )
            if fdef.selects_principal:
                findings.append(
                    Finding(
                        code="LT103",
                        severity=Severity.HIGH,
                        title=f"principal-selecting field '{fname}' crosses from the "
                        f"untrusted side ({seam.source} -> {seam.target})",
                        detail=(
                            "A pattern constraint stops instruction smuggling but not "
                            "identifier swapping: an injected upstream context can emit a "
                            "valid-but-wrong ID and aim a sanctioned action at another "
                            "account."
                        ),
                        remediation=(
                            f"Remove '{fname}' from the seam. The privileged context must "
                            "source the principal from trusted channel metadata (e.g. the "
                            "authenticated submitter) or from leg-B data keyed by it."
                        ),
                    )
                )
    return findings
