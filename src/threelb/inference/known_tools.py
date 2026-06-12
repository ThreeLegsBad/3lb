"""Seed known-tools database: deterministic leg tags for widely used MCP servers.

Keyed by the adapter's stable identity (npm/pypi package, URL host). This is
the compounding asset (HANDOFF §7): the thousandth team running the standard
Slack server should not re-derive its tags. Entries here are DETERMINISTIC
confidence — they assert what the published server actually does, not a guess
from its name.

Tagging stance is recall-over-precision: a leg is present if the server *can*
exercise it, not if it usually does.
"""

from __future__ import annotations

from dataclasses import dataclass

from threelb.model import Confidence, Leg, LegTag


def _t(leg: Leg, rationale: str, side_channel: bool = False) -> LegTag:
    return LegTag(leg, Confidence.DETERMINISTIC, rationale, side_channel)


@dataclass(frozen=True)
class KnownServerFacts:
    tags: tuple[LegTag, ...]
    persistent: bool = False
    # Key into SCOPE_PROVIDERS: lets declared OAuth scopes refine these
    # worst-case tags down to what the credential actually grants.
    scope_provider: str | None = None


_NOTION = KnownServerFacts(
    tags=(
        _t(Leg.A, "workspace pages are authored by other accounts"),
        _t(Leg.B, "reads private workspace content"),
        _t(Leg.C, "creates and edits pages, posts comments"),
    ),
    scope_provider="notion",
)

_GITHUB = KnownServerFacts(
    tags=(
        _t(Leg.A, "issues/PRs/comments are authored by arbitrary accounts"),
        _t(Leg.B, "reads private repositories"),
        _t(Leg.C, "creates issues, comments, PRs, commits"),
    )
)

KNOWN_SERVERS: dict[str, KnownServerFacts] = {
    "@modelcontextprotocol/server-github": _GITHUB,
    "github-mcp-server": _GITHUB,
    "api.githubcopilot.com": _GITHUB,
    "@modelcontextprotocol/server-slack": KnownServerFacts(
        tags=(
            _t(Leg.A, "channel messages are authored by other accounts"),
            _t(Leg.B, "reads private channels and DMs"),
            _t(Leg.C, "posts messages"),
        ),
        scope_provider="slack",
    ),
    "@modelcontextprotocol/server-filesystem": KnownServerFacts(
        tags=(
            _t(Leg.B, "reads local files (secrets, configs, keys)"),
            _t(Leg.C, "writes/moves/deletes local files"),
        )
    ),
    "@modelcontextprotocol/server-memory": KnownServerFacts(
        tags=(
            _t(Leg.B, "reads stored knowledge-graph entries"),
            _t(Leg.C, "writes persistent state"),
        ),
        persistent=True,
    ),
    "@modelcontextprotocol/server-postgres": KnownServerFacts(
        tags=(_t(Leg.B, "read-only SQL access to database contents"),)
    ),
    "@modelcontextprotocol/server-sqlite": KnownServerFacts(
        tags=(
            _t(Leg.B, "reads database contents"),
            _t(Leg.C, "executes writes against the database"),
        )
    ),
    "mcp-server-fetch": KnownServerFacts(
        tags=(
            _t(Leg.A, "fetched pages are attacker-authorable"),
            _t(Leg.C, "requested URLs can encode data outbound", side_channel=True),
        )
    ),
    "@modelcontextprotocol/server-brave-search": KnownServerFacts(
        tags=(
            _t(Leg.A, "search results are attacker-authorable"),
            _t(Leg.C, "query strings can encode data outbound", side_channel=True),
        )
    ),
    "tavily-mcp": KnownServerFacts(
        tags=(
            _t(Leg.A, "search/extract results are attacker-authorable"),
            _t(Leg.C, "query strings can encode data outbound", side_channel=True),
        )
    ),
    "@upstash/context7-mcp": KnownServerFacts(
        tags=(
            _t(Leg.A, "fetched documentation is third-party content"),
            _t(Leg.C, "library lookups can encode data outbound", side_channel=True),
        )
    ),
    "@modelcontextprotocol/server-puppeteer": KnownServerFacts(
        tags=(
            _t(Leg.A, "rendered pages are attacker-authorable"),
            _t(Leg.C, "can navigate, fill forms, and submit (full web write access)"),
        )
    ),
    "@playwright/mcp": KnownServerFacts(
        tags=(
            _t(Leg.A, "rendered pages are attacker-authorable"),
            _t(Leg.C, "can navigate, fill forms, and submit (full web write access)"),
        )
    ),
    "@modelcontextprotocol/server-gdrive": KnownServerFacts(
        tags=(
            _t(Leg.A, "shared documents are authored by other accounts"),
            _t(Leg.B, "reads private documents"),
        )
    ),
    "@notionhq/notion-mcp-server": _NOTION,
    "mcp.notion.com": _NOTION,
    "@stripe/mcp": KnownServerFacts(
        tags=(
            _t(Leg.B, "reads customer and payment records"),
            _t(Leg.C, "creates charges, refunds, payment links"),
        )
    ),
    "mcp.zapier.com": KnownServerFacts(
        tags=(
            _t(Leg.A, "triggers and reads from arbitrary connected apps"),
            _t(Leg.B, "reads data from connected private services"),
            _t(Leg.C, "executes actions across connected apps"),
        )
    ),
    "mcp-server-git": KnownServerFacts(
        tags=(
            _t(Leg.B, "reads repository contents and history"),
            _t(Leg.C, "creates commits and modifies the working tree"),
        )
    ),
    "@modelcontextprotocol/server-sequential-thinking": KnownServerFacts(tags=()),
}
