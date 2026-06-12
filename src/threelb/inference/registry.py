"""The known-tools registry: a pluggable capability data source.

The registry maps a server's stable identity (npm/pypi package, URL host) to the
legs it holds. This is the compounding asset (HANDOFF §7) — and it is deliberately
a *swappable data source*, not data hardcoded into the inference engine, because
it will split along the open/paid seam:

- the OPEN seed (``known_tools.seed_registry()``) ships in this package;
- a curated/verified FEED can be loaded from JSON (``load_registry_file``) and
  layered *over* the seed with ``ChainedRegistry`` (first hit wins).

Both satisfy the same ``Registry`` interface, so the engine never knows or cares
which source answered. Open seed today, verified feed tomorrow, no untangling.

SECURITY: a feed is trusted input that can *downgrade* a server's legs (declare a
dangerous server B-only), which turns a violation into a silent pass. So a feed is
as security-sensitive as the code it vouches for — review and pin/sign it; do not
layer an unaudited third-party feed. This is the same trust footing as the
``.3lb.json`` sidecar's own ``legs``/``scopes`` declarations.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, cast, runtime_checkable

from threelb.common import deterministic_tag, load_json_mapping
from threelb.model import Leg, LegTag


class RegistryError(Exception):
    pass


@dataclass(frozen=True)
class KnownServerFacts:
    tags: tuple[LegTag, ...]
    persistent: bool = False
    # Key into SCOPE_PROVIDERS: lets declared OAuth scopes refine these
    # worst-case tags down to what the credential actually grants.
    scope_provider: str | None = None


@runtime_checkable
class Registry(Protocol):
    def lookup(self, identity: str) -> KnownServerFacts | None: ...


@dataclass(frozen=True)
class MappingRegistry:
    """A registry backed by an in-memory dict (the seed, or a parsed feed)."""

    entries: dict[str, KnownServerFacts]

    def lookup(self, identity: str) -> KnownServerFacts | None:
        return self.entries.get(identity)


@dataclass(frozen=True)
class ChainedRegistry:
    """Consults sources in order; the first to know an identity wins. Put a
    verified feed before the seed to let it override seed entries."""

    sources: tuple[Registry, ...]

    def lookup(self, identity: str) -> KnownServerFacts | None:
        for source in self.sources:
            facts = source.lookup(identity)
            if facts is not None:
                return facts
        return None


def load_registry_file(path: Path) -> MappingRegistry:
    """Parse a JSON capability feed into a registry.

    Shape::

        {
          "servers": {
            "<identity>": {
              "tags": [{"leg": "A", "rationale": "...", "side_channel": false}],
              "persistent": false,
              "scope_provider": "slack"
            }
          }
        }
    """
    servers = load_json_mapping(path, RegistryError).get("servers", {})
    if not isinstance(servers, dict):
        raise RegistryError(f"{path}: 'servers' is not an object")

    entries: dict[str, KnownServerFacts] = {}
    for identity, spec in cast(dict[str, Any], servers).items():
        if not isinstance(spec, dict):
            raise RegistryError(f"{path}: server '{identity}' is not an object")
        entries[identity] = _parse_facts(identity, cast(dict[str, Any], spec), path)
    return MappingRegistry(entries)


def _parse_facts(identity: str, spec: dict[str, Any], path: Path) -> KnownServerFacts:
    tags_raw = spec.get("tags", [])
    if not isinstance(tags_raw, list):
        raise RegistryError(f"{path}: '{identity}.tags' is not a list")
    tags: list[LegTag] = []
    for t in cast(list[Any], tags_raw):
        if not isinstance(t, dict):
            raise RegistryError(f"{path}: a tag of '{identity}' is not an object")
        td = cast(dict[str, Any], t)
        try:
            leg = Leg(str(td["leg"]))
        except (KeyError, ValueError) as e:
            raise RegistryError(f"{path}: '{identity}' tag has a bad/missing 'leg'") from e
        tags.append(  # a curated feed asserts facts -> deterministic
            deterministic_tag(
                leg,
                str(td.get("rationale", f"declared in feed for {identity}")),
                bool(td.get("side_channel", False)),
            )
        )
    scope_provider = spec.get("scope_provider")
    return KnownServerFacts(
        tags=tuple(tags),
        persistent=bool(spec.get("persistent", False)),
        scope_provider=str(scope_provider) if scope_provider is not None else None,
    )
