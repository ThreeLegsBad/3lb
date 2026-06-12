"""Small shared helpers, kept in one place so the rules stay consistent.

Centralising these removes three classes of duplication the review flagged: two
divergent "looks like a secret" regexes, JSON-object loading boilerplate repeated
across every adapter, and ad-hoc leg-set formatting.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, cast

from threelb.model import Confidence, Leg, LegTag

# Single source of truth for "this env var name looks like a secret", used by
# both leg-B inference and sandbox env scrubbing so they never disagree.
SECRET_ENV_RE = re.compile(
    r"TOKEN|SECRET|API_?KEY|PASSWORD|CREDENTIALS?|PRIVATE|_KEY$", re.IGNORECASE
)


def legs_str(legs: Iterable[Leg], *, sep: str = ",", empty: str = "-") -> str:
    """Sorted, joined leg labels: {C,A} -> 'A,C'; empty -> the `empty` marker."""
    return sep.join(sorted(legs)) or empty


def deterministic_tag(leg: Leg, rationale: str, side_channel: bool = False) -> LegTag:
    """A LegTag asserted as a deterministic fact (known DB, feed, scope mapping)."""
    return LegTag(leg, Confidence.DETERMINISTIC, rationale, side_channel)


def load_json_mapping(path: Path, error: Callable[[str], Exception]) -> dict[str, Any]:
    """Read a JSON file that must be a top-level object, raising `error(msg)`."""
    try:
        raw: Any = json.loads(path.read_text())
    except OSError as e:
        raise error(f"cannot read {path}: {e}") from e
    except json.JSONDecodeError as e:
        raise error(f"{path} is not valid JSON: {e}") from e
    if not isinstance(raw, dict):
        raise error(f"{path}: top level is not an object")
    return cast(dict[str, Any], raw)
