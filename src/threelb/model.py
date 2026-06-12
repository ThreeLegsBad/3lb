"""Core data model: legs, tags, servers, sessions, findings.

The unit of analysis is the *session* (Meta's scoping): the set of capabilities
a single context window can ever hold, derived from its tool manifest. We never
trace data flow — possession of a capability is presence of the leg.

The three legs are Meta's Agents Rule of Two properties
(https://ai.meta.com/blog/practical-ai-agent-security/), which formalize Simon
Willison's "lethal trifecta"
(https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class Leg(StrEnum):
    A = "A"  # processes untrustworthy inputs
    B = "B"  # accesses sensitive systems or private data
    C = "C"  # changes state or communicates externally


LEG_NAMES = {
    Leg.A: "processes untrustworthy inputs",
    Leg.B: "accesses sensitive systems or private data",
    Leg.C: "changes state or communicates externally",
}


class Confidence(StrEnum):
    DEFAULT = "default"  # unknown server: all legs assumed (unknown means dangerous)
    HEURISTIC = "heuristic"  # inferred from names, env vars, endpoint shapes
    DETERMINISTIC = "deterministic"  # known-tools DB, connection strings, scopes

    @property
    def rank(self) -> int:
        return ("default", "heuristic", "deterministic").index(self.value)


@dataclass(frozen=True)
class LegTag:
    leg: Leg
    confidence: Confidence
    rationale: str
    # C reachable only indirectly (e.g. data encoded into a GET query string)
    # rather than via a first-class send/write. Still a real exfiltration
    # channel, but distinguishing it lets severity reflect attack difficulty.
    side_channel: bool = False


@dataclass
class Server:
    """One MCP server entry as declared in a config file."""

    name: str
    transport: str  # "stdio" | "http"
    identity: str  # npm/pypi package, URL host, or command basename
    config_path: str
    command: str | None = None
    args: list[str] = field(default_factory=list[str])
    env: dict[str, str] = field(default_factory=dict[str, str])
    url: str | None = None


@dataclass
class TaggedServer:
    server: Server
    tags: list[LegTag]
    matched: str  # "known-db" | "heuristic" | "unknown"
    # Stores state across sessions: a write in one session read in another is
    # an undeclared seam (trifecta laundered through storage).
    persistent: bool = False

    @property
    def legs(self) -> set[Leg]:
        return {t.leg for t in self.tags}


@dataclass
class SessionModel:
    """Everything one context window can hold: host built-ins plus MCP servers."""

    host: str
    host_tags: list[LegTag]
    servers: list[TaggedServer]

    @property
    def server_legs(self) -> set[Leg]:
        return {t.leg for s in self.servers for t in s.tags}

    @property
    def all_legs(self) -> set[Leg]:
        return self.server_legs | {t.leg for t in self.host_tags}


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return ("info", "low", "medium", "high", "critical").index(self.value)


@dataclass
class Finding:
    code: str
    severity: Severity
    title: str
    detail: str
    remediation: str
