"""Shared conformance result model, language-agnostic.

Both the Python (`python_scan`) and JS/TS (`js_scan`) scanners produce a
ScanResult so Level 2 can consume them uniformly. The honesty contract lives
here: a scan's capability set is a LOWER BOUND unless `complete` is true, and
every import it didn't follow is counted in unfollowed_local / unfollowed_external.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from threelb.model import Leg


@dataclass(frozen=True)
class FoundCapability:
    leg: Leg
    what: str
    line: int


@dataclass
class ScanResult:
    path: Path
    capabilities: list[FoundCapability] = field(default_factory=list[FoundCapability])
    opaque: list[tuple[int, str]] = field(default_factory=list[tuple[int, str]])  # (line, what)
    # Imports the scan did not follow — the honest denominator. (module, line)
    unfollowed_local: list[tuple[str, int]] = field(default_factory=list[tuple[str, int]])
    unfollowed_external: list[tuple[str, int]] = field(default_factory=list[tuple[str, int]])
    calls_inspected: int = 0
    parse_error: str | None = None

    @property
    def found_legs(self) -> set[Leg]:
        return {c.leg for c in self.capabilities}

    @property
    def complete(self) -> bool:
        """True only if nothing was left unverified: the capability set is then
        exact, not a lower bound."""
        return not (self.opaque or self.unfollowed_local or self.unfollowed_external)
