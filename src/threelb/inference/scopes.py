"""OAuth scope -> leg mapping: the deterministic signal of HANDOFF §7.

A scope names a capability the credential grants, so the scope->leg mapping
is mechanical. Each provider function maps one scope to the leg tags it
grants, or returns None for a scope it doesn't recognize — the caller then
assumes the server's worst case for that scope (refinement may subtract legs,
never silently add safety).
"""

from __future__ import annotations

import re
from collections.abc import Callable

from threelb.model import Confidence, Leg, LegTag

_SLACK_WRITE_RE = re.compile(r"write|manage|admin|invite|create|publish|post|call")


def _slack(scope: str) -> list[LegTag] | None:
    if _SLACK_WRITE_RE.search(scope):
        return [
            LegTag(
                Leg.C,
                Confidence.DETERMINISTIC,
                f"scope '{scope}' permits posting/changing workspace state",
            )
        ]
    if scope.endswith(":history") or scope == "search:read":
        return [
            LegTag(
                Leg.A,
                Confidence.DETERMINISTIC,
                f"scope '{scope}' reads content authored by other accounts",
            ),
            LegTag(
                Leg.B,
                Confidence.DETERMINISTIC,
                f"scope '{scope}' reads workspace conversations",
            ),
        ]
    if scope.endswith(":read"):
        return [LegTag(Leg.B, Confidence.DETERMINISTIC, f"scope '{scope}' reads workspace data")]
    return None


SCOPE_PROVIDERS: dict[str, Callable[[str], list[LegTag] | None]] = {
    "slack": _slack,
}
