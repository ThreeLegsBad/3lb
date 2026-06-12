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


# Notion integrations grant *capabilities* rather than OAuth scope strings;
# declare them in .3lb.json as the snake_case tokens below. A read-only
# integration (read_content/read_comments only) sheds leg C; an insert-only
# automation (insert_content only) sheds A and B.
_NOTION_WRITE = ("update", "insert", "write", "create", "append")


def _notion(scope: str) -> list[LegTag] | None:
    s = scope.lower().replace(" ", "_").replace("-", "_")
    if s.startswith(_NOTION_WRITE):
        return [
            LegTag(
                Leg.C,
                Confidence.DETERMINISTIC,
                f"capability '{scope}' creates or edits Notion content",
            )
        ]
    if s.startswith("read_user") or s in {"user", "users"}:
        return [
            LegTag(
                Leg.B,
                Confidence.DETERMINISTIC,
                f"capability '{scope}' reads private user information",
            )
        ]
    if s.startswith("read") or s in {"content", "comments"}:
        return [
            LegTag(
                Leg.A,
                Confidence.DETERMINISTIC,
                f"capability '{scope}' reads content authored by other accounts",
            ),
            LegTag(
                Leg.B,
                Confidence.DETERMINISTIC,
                f"capability '{scope}' reads private workspace content",
            ),
        ]
    return None


SCOPE_PROVIDERS: dict[str, Callable[[str], list[LegTag] | None]] = {
    "slack": _slack,
    "notion": _notion,
}
