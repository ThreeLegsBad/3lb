"""Tag inference v0: known-tools DB, then heuristics, else unknown ⇒ all legs.

Layered evidence (HANDOFF §7): deterministic signals are trusted, heuristic
signals are trusted cautiously and surfaced for human review, and a server
that yields no signal at all is assumed to hold ALL THREE legs — unknown means
dangerous. Tuned for recall over precision: over-flagging costs annoyance;
under-flagging costs the guarantee.
"""

from __future__ import annotations

import re

from threelb.inference.known_tools import seed_registry
from threelb.inference.registry import KnownServerFacts, Registry
from threelb.inference.scopes import SCOPE_PROVIDERS
from threelb.model import Confidence, Leg, LegTag, Server, TaggedServer
from threelb.sidecar import SIDECAR_NAME, ServerOverride

_CREDENTIAL_ENV_RE = re.compile(r"(TOKEN|SECRET|API_?KEY|PASSWORD|CREDENTIALS?)", re.IGNORECASE)
_DB_URL_RE = re.compile(r"^(postgres(ql)?|mysql|mongodb(\+srv)?|redis|mssql)://", re.IGNORECASE)

# (pattern over identity+name, tags it implies)
_NAME_SIGNALS: list[tuple[re.Pattern[str], list[LegTag]]] = [
    (
        re.compile(r"fetch|browser|crawl|scrape|search|web|http"),
        [
            LegTag(Leg.A, Confidence.HEURISTIC, "name suggests it retrieves external content"),
            LegTag(
                Leg.C,
                Confidence.HEURISTIC,
                "outbound requests can encode data",
                side_channel=True,
            ),
        ],
    ),
    (
        re.compile(r"slack|discord|telegram|chat|messag"),
        [
            LegTag(Leg.A, Confidence.HEURISTIC, "name suggests it reads others' messages"),
            LegTag(Leg.B, Confidence.HEURISTIC, "name suggests access to private conversations"),
            LegTag(Leg.C, Confidence.HEURISTIC, "name suggests it can post messages"),
        ],
    ),
    (
        re.compile(r"mail|smtp|sendgrid|twilio|sms|notify|publish|tweet|post"),
        [LegTag(Leg.C, Confidence.HEURISTIC, "name suggests it sends to external recipients")],
    ),
    (
        re.compile(r"sql|postgres|mysql|mongo|redis|database|\bdb\b|warehouse"),
        [LegTag(Leg.B, Confidence.HEURISTIC, "name suggests database access")],
    ),
    (
        re.compile(r"file|\bfs\b|storage|s3|bucket|drive|vault"),
        [
            LegTag(Leg.B, Confidence.HEURISTIC, "name suggests it reads stored data"),
            LegTag(Leg.C, Confidence.HEURISTIC, "name suggests it writes stored data"),
        ],
    ),
    (
        re.compile(r"pay|stripe|billing|refund|invoice|checkout"),
        [
            LegTag(Leg.B, Confidence.HEURISTIC, "name suggests access to payment records"),
            LegTag(Leg.C, Confidence.HEURISTIC, "name suggests it can move money"),
        ],
    ),
    (
        re.compile(r"memory|cache|knowledge|notes?\b"),
        [
            LegTag(Leg.B, Confidence.HEURISTIC, "name suggests it reads stored data"),
            LegTag(Leg.C, Confidence.HEURISTIC, "name suggests it writes persistent state"),
        ],
    ),
]

_PERSISTENT_NAME_RE = re.compile(r"memory|cache|knowledge|notes?\b")

_UNKNOWN_TAGS = [
    LegTag(leg, Confidence.DEFAULT, "un-inferable server: unknown means dangerous") for leg in Leg
]


def tag_server(
    server: Server,
    override: ServerOverride | None = None,
    registry: Registry | None = None,
) -> TaggedServer:
    """Produce leg tags for one server from the best available evidence.

    `registry` is the capability data source consulted for known servers;
    defaults to the open seed. Pass a ChainedRegistry to layer a verified feed
    over the seed."""
    reg = registry if registry is not None else seed_registry()
    haystack = f"{server.identity} {server.name}".lower()
    persistent = bool(_PERSISTENT_NAME_RE.search(haystack))

    if override is not None and override.legs:
        tags = [
            LegTag(leg, Confidence.DETERMINISTIC, f"declared in {SIDECAR_NAME}: {why}")
            for leg, why in override.legs.items()
        ]
        return TaggedServer(server=server, tags=tags, matched="declared", persistent=persistent)

    facts = reg.lookup(server.identity)
    if facts is not None:
        if override is not None and override.scopes and facts.scope_provider:
            return TaggedServer(
                server=server,
                tags=_scoped_tags(facts, override.scopes),
                matched="scoped",
                persistent=facts.persistent,
            )
        return TaggedServer(
            server=server,
            tags=list(facts.tags),
            matched="known-db",
            persistent=facts.persistent,
        )

    tags = _heuristic_tags(server)
    if tags:
        return TaggedServer(server=server, tags=tags, matched="heuristic", persistent=persistent)

    return TaggedServer(
        server=server, tags=list(_UNKNOWN_TAGS), matched="unknown", persistent=persistent
    )


def _scoped_tags(facts: KnownServerFacts, scopes: tuple[str, ...]) -> list[LegTag]:
    """Derive legs from declared OAuth scopes, per scope.

    Recognized scopes contribute exactly the legs they grant. An unrecognized
    scope contributes the server's full worst-case tags: refinement may
    subtract legs only where the mapping positively understands the scope.
    """
    assert facts.scope_provider is not None
    provider = SCOPE_PROVIDERS[facts.scope_provider]
    out: dict[tuple[Leg, bool], LegTag] = {}
    for scope in scopes:
        mapped = provider(scope)
        if mapped is None:
            mapped = [
                LegTag(
                    t.leg,
                    t.confidence,
                    f"unrecognized scope '{scope}': assuming worst case — {t.rationale}",
                    t.side_channel,
                )
                for t in facts.tags
            ]
        for tag in mapped:
            out.setdefault((tag.leg, tag.side_channel), tag)
    return list(out.values())


def _heuristic_tags(server: Server) -> list[LegTag]:
    tags: dict[tuple[Leg, bool], LegTag] = {}

    def add(tag: LegTag) -> None:
        tags.setdefault((tag.leg, tag.side_channel), tag)

    # Deterministic-grade signals readable without the known-tools DB.
    for key, value in server.env.items():
        if _DB_URL_RE.match(value):
            add(
                LegTag(
                    Leg.B,
                    Confidence.DETERMINISTIC,
                    f"database connection string in env '{key}'",
                )
            )
        elif _CREDENTIAL_ENV_RE.search(key):
            add(
                LegTag(
                    Leg.B,
                    Confidence.HEURISTIC,
                    f"credential in env '{key}' implies authenticated access to a private service",
                )
            )
            add(
                LegTag(
                    Leg.C,
                    Confidence.HEURISTIC,
                    f"authenticated service ('{key}') typically permits writes",
                )
            )

    haystack = f"{server.identity} {server.name}".lower()
    for pattern, implied in _NAME_SIGNALS:
        if pattern.search(haystack):
            for tag in implied:
                add(tag)

    return list(tags.values())
