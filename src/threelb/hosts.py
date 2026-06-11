"""Host profiles: the legs a host's built-in tools contribute to every session.

This is the first context-semantics question of HANDOFF §6 answered for
concrete hosts: tool results flow back into the planner's context (so a
"read-only" web tool injects leg A into the session), and a coding agent's
shell is B+C on its own. Ignoring built-ins would under-count; counting them
identically to MCP servers would drown the signal — so the checker reports
them as a distinct, lower-severity contribution (see level0.py).
"""

from __future__ import annotations

from threelb.model import Confidence, Leg, LegTag

_CODING_AGENT_TAGS = [
    LegTag(
        Leg.A,
        Confidence.DETERMINISTIC,
        "built-in web fetch/search returns attacker-authorable content",
        side_channel=False,
    ),
    LegTag(
        Leg.B,
        Confidence.DETERMINISTIC,
        "built-in file read + shell reach local secrets (~/.ssh, .env, keychains)",
    ),
    LegTag(
        Leg.C,
        Confidence.DETERMINISTIC,
        "built-in shell/file write changes state and can communicate externally",
    ),
]

HOST_PROFILES: dict[str, list[LegTag]] = {
    # Full coding agents: web + filesystem + shell built in.
    "claude-code": _CODING_AGENT_TAGS,
    "cursor": _CODING_AGENT_TAGS,
    "vscode": _CODING_AGENT_TAGS,
    # Chat client: built-in web search (A); the search query itself is an
    # exfiltration side channel (C) but there is no built-in B.
    "claude-desktop": [
        LegTag(Leg.A, Confidence.DETERMINISTIC, "built-in web search returns untrusted content"),
        LegTag(
            Leg.C,
            Confidence.DETERMINISTIC,
            "search queries can encode data outbound",
            side_channel=True,
        ),
    ],
    # No assumptions about the host.
    "none": [],
}


def infer_host(config_filename: str) -> str:
    """Map a config file's conventional location to its host profile."""
    if config_filename.endswith("claude_desktop_config.json"):
        return "claude-desktop"
    if ".cursor/" in config_filename:
        return "cursor"
    if ".vscode/" in config_filename:
        return "vscode"
    if config_filename.endswith(".mcp.json"):
        return "claude-code"
    return "none"
