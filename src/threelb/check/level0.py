"""Level 0: manifest union check, severity-scoped.

The naive boolean ("session holds all three legs") fires on nearly every real
agent — the reason the incumbent scanners declined to ship it. So the verdict
is scoped: a trifecta assembled from MCP servers with confident tags is
CRITICAL; one that exists only because un-inferable servers default to all
legs is HIGH with a different fix (tag, don't restructure); one completed only
by the host's own built-ins is MEDIUM (inherent to the host, mitigated by
permission gating); and a weak leg C (side-channel exfiltration only)
downgrades one notch.
"""

from __future__ import annotations

from threelb.common import legs_str
from threelb.model import (
    LEG_NAMES,
    Confidence,
    Finding,
    Leg,
    SessionModel,
    Severity,
    TaggedServer,
)

TRIFECTA = {Leg.A, Leg.B, Leg.C}


def check_session(session: SessionModel) -> list[Finding]:
    findings = [*_verdict(session), *server_notes(session)]
    findings.sort(key=lambda f: (-f.severity.rank, f.code))
    return findings


def _contributors(session: SessionModel, leg: Leg) -> list[TaggedServer]:
    return [s for s in session.servers if leg in s.legs]


def _best_confidence(session: SessionModel, leg: Leg) -> Confidence:
    tags = [t for s in _contributors(session, leg) for t in s.tags if t.leg == leg]
    return max((t.confidence for t in tags), key=lambda c: c.rank)


def _legs_detail(session: SessionModel) -> str:
    lines: list[str] = []
    for leg in Leg:
        names: list[str] = []
        for s in _contributors(session, leg):
            marks = "".join(" (side-channel)" for t in s.tags if t.leg == leg and t.side_channel)
            names.append(f"{s.server.name}{marks}")
        if names:
            lines.append(f"  {leg} ({LEG_NAMES[leg]}): {', '.join(names)}")
    return "\n".join(lines)


def _verdict(session: SessionModel) -> list[Finding]:
    server_legs = session.server_legs

    if server_legs == TRIFECTA:
        return [_trifecta_verdict(session)]

    if session.all_legs == TRIFECTA:
        supplied = sorted(TRIFECTA - server_legs)
        return [
            Finding(
                code="LT002",
                severity=Severity.MEDIUM,
                title="host built-ins complete the trifecta",
                detail=(
                    f"MCP servers hold {{{legs_str(server_legs, sep=', ')}}}; host "
                    f"'{session.host}' built-ins supply {{{', '.join(supplied)}}}.\n"
                    + _legs_detail(session)
                ),
                remediation=(
                    "Inherent to running these servers inside this host. Mitigate with the "
                    "host's permission gating/sandboxing, or move this toolset to a session "
                    "without the built-ins that complete the trifecta."
                ),
            )
        ]

    if len(server_legs) == 2:
        missing = next(iter(TRIFECTA - server_legs))
        return [
            Finding(
                code="LT020",
                severity=Severity.INFO,
                title=f"two legs present; adding {missing} would complete the trifecta",
                detail=(
                    f"Session holds {{{legs_str(server_legs, sep=', ')}}}. Any tool that "
                    f"{LEG_NAMES[missing]} would assemble the full trifecta.\n"
                    + _legs_detail(session)
                ),
                remediation="Nothing to fix. Treat this as the session's capability budget: "
                f"adding leg {missing} requires restructuring first.",
            )
        ]

    return []


def _trifecta_verdict(session: SessionModel) -> Finding:
    default_legs = [leg for leg in Leg if _best_confidence(session, leg) == Confidence.DEFAULT]
    if default_legs:
        unknown = [s.server.name for s in session.servers if s.matched == "unknown"]
        return Finding(
            code="LT003",
            severity=Severity.HIGH,
            title="trifecta contingent on untagged servers",
            detail=(
                f"Legs {{{legs_str(default_legs, sep=', ')}}} are present only because "
                f"un-inferable servers default to all legs: {', '.join(sorted(unknown))}.\n"
                + _legs_detail(session)
            ),
            remediation=(
                "Tag or remove the unknown servers. If their real capabilities don't supply "
                "the defaulted legs, the trifecta disappears without restructuring."
            ),
        )

    c_tags = [t for s in session.servers for t in s.tags if t.leg == Leg.C]
    side_channel_only = all(t.side_channel for t in c_tags)
    return Finding(
        code="LT001",
        severity=Severity.HIGH if side_channel_only else Severity.CRITICAL,
        title="session holds the full trifecta",
        detail=(
            "Untrusted input, sensitive data access, and external state change can all "
            "co-occur in one context window — a prompt injection in any leg-A tool's output "
            "can exfiltrate or act."
            + (
                "\nLeg C is side-channel only (data encoded into outbound requests), which "
                "raises attack difficulty but does not remove the channel."
                if side_channel_only
                else ""
            )
            + "\n"
            + _legs_detail(session)
        ),
        remediation=(
            "Split into contexts so no single context holds all three legs: a reader context "
            "that processes untrusted content (A, no C) and an actor context with the "
            "privileged tools (B+C, no A), joined by a seam that passes only enum- or "
            "pattern-constrained fields — never free text, never a principal-selecting field "
            "sourced from the untrusted side."
        ),
    )


def server_notes(session: SessionModel) -> list[Finding]:
    findings: list[Finding] = []
    for s in session.servers:
        name = s.server.name
        if s.matched == "unknown":
            findings.append(
                Finding(
                    code="LT010",
                    severity=Severity.MEDIUM,
                    title=f"un-inferable server '{name}' assumed to hold all three legs",
                    detail=(
                        f"identity '{s.server.identity}' is not in the known-tools DB and "
                        "yields no deterministic or heuristic signal."
                    ),
                    remediation=(
                        "Declare its legs in .3lb.json (servers.<name>.legs, with a rationale "
                        "per leg), or remove it."
                    ),
                )
            )
        elif s.legs == TRIFECTA:
            findings.append(
                Finding(
                    code="LT004",
                    severity=Severity.HIGH,
                    title=f"server '{name}' is itself a full trifecta",
                    detail=(
                        f"'{s.server.identity}' holds A, B and C on its own; session-level "
                        "decomposition cannot fix this."
                    ),
                    remediation=(
                        "Scope the server down (read-only token, restricted account) or split "
                        "it into narrower servers before decomposing the session."
                    ),
                )
            )
        if s.matched == "scoped":
            findings.append(
                Finding(
                    code="LT013",
                    severity=Severity.LOW,
                    title=f"server '{name}' legs derived from declared scopes — unverified",
                    detail="; ".join(f"{t.leg}: {t.rationale}" for t in s.tags) or "no legs",
                    remediation=(
                        "Declared scopes are a claim about the live credential, not an "
                        "observation — they silently drift if the token is rotated or "
                        "re-scoped. Keep .3lb.json in sync with the credential."
                    ),
                )
            )
        if s.matched == "heuristic":
            findings.append(
                Finding(
                    code="LT011",
                    severity=Severity.LOW,
                    title=f"server '{name}' tagged heuristically — verify",
                    detail="; ".join(f"{t.leg}: {t.rationale}" for t in s.tags) or "no legs",
                    remediation=(
                        "Heuristic tags are cautious guesses. Confirm them (or add the server "
                        "to the known-tools DB) — a missed leg silently weakens the check."
                    ),
                )
            )
        if s.persistent:
            findings.append(
                Finding(
                    code="LT012",
                    severity=Severity.MEDIUM,
                    title=f"server '{name}' persists state across sessions",
                    detail=(
                        "Storage written in one session and read in another is an undeclared "
                        "seam: a trifecta can be laundered through it even when every "
                        "individual session passes."
                    ),
                    remediation=(
                        "Treat the store as untrusted input (leg A) in every session that "
                        "reads it, or scope it per-session."
                    ),
                )
            )
    return findings
