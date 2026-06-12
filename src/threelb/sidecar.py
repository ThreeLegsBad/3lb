"""Sidecar declarations: ``.3lb.json`` next to the MCP config.

Per-server declarations (Level 0):

- ``servers.<name>.scopes``: the OAuth scopes the server's credential actually
  holds. Legs are then derived per scope (deterministic mapping) instead of
  assuming the server's worst case — how a read-only Slack token sheds leg C.
- ``servers.<name>.legs``: explicit leg tags for servers inference can't
  classify, with a rationale per leg. The remediation path for LT010.

System decomposition (Level 1):

- ``contexts``: named context windows, each listing the servers it may hold
  (and optionally its host profile). No single context may union to all three
  legs, even though the system as a whole may.
- ``seams``: declared channels between contexts. Every field crossing an
  untrusted→privileged seam must be enum- or pattern-constrained, and a field
  that selects the principal/target of an action may not cross from the
  untrusted side at all.

Declarations are claims, not observations (the scope list can drift from the
live token; an undeclared channel can't be seen). The checker trusts them at
the same level as the config itself and reports the residual trust gap.

Shape::

    {
      "servers": {
        "helpdesk": { "scopes": ["channels:history", "channels:read"] },
        "acme-internal": { "legs": { "B": "reads internal inventory" } }
      },
      "contexts": {
        "triage": { "servers": ["helpdesk"] },
        "resolve": { "servers": ["crm", "billing"] }
      },
      "seams": [
        {
          "from": "triage",
          "to": "resolve",
          "fields": {
            "category": { "enum": ["refund", "replacement", "escalate", "info"] },
            "ticket_id": { "pattern": "^TKT-[0-9]+$" }
          }
        }
      ]
    }
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from threelb.hosts import HOST_PROFILES
from threelb.model import Leg

SIDECAR_NAME = ".3lb.json"


class SidecarError(Exception):
    pass


@dataclass(frozen=True)
class ServerOverride:
    scopes: tuple[str, ...] = ()
    legs: dict[Leg, str] = field(default_factory=dict[Leg, str])  # leg -> rationale


@dataclass(frozen=True)
class SeamField:
    enum: tuple[str, ...] = ()
    pattern: str | None = None
    charset: str | None = None  # a named vetted alphabet (see check.seam_safety)
    max_length: int | None = None
    selects_principal: bool = False
    # Escape hatch for genuinely free-form fields: an asserted (unverifiable)
    # promise that the privileged side treats this value as inert data and never
    # splices it into a tool argument or model prompt. Passes the seam *labelled*
    # (LT107), never *certified*.
    use_as_data: bool = False


@dataclass(frozen=True)
class Seam:
    source: str  # "from" in JSON
    target: str  # "to" in JSON
    fields: dict[str, SeamField]


@dataclass(frozen=True)
class ContextDecl:
    servers: tuple[str, ...]
    host: str = "none"


@dataclass(frozen=True)
class Sidecar:
    overrides: dict[str, ServerOverride] = field(default_factory=dict[str, ServerOverride])
    contexts: dict[str, ContextDecl] = field(default_factory=dict[str, ContextDecl])
    seams: tuple[Seam, ...] = ()


def load(directory: Path) -> Sidecar:
    """Load ``<directory>/.3lb.json``; an empty Sidecar if absent."""
    path = directory / SIDECAR_NAME
    if not path.is_file():
        return Sidecar()
    return load_file(path)


def load_file(path: Path) -> Sidecar:
    """Load a sidecar from an explicit path (a file, or a directory holding the
    default ``.3lb.json``). Unlike ``load``, a missing explicit path is an error."""
    if path.is_dir():
        path = path / SIDECAR_NAME
    if not path.is_file():
        raise SidecarError(f"{path}: sidecar not found")
    try:
        raw: Any = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as e:
        raise SidecarError(f"{path}: {e}") from e
    if not isinstance(raw, dict):
        raise SidecarError(f"{path}: top level is not an object")
    data = cast(dict[str, Any], raw)

    return Sidecar(
        overrides=_parse_servers(data.get("servers", {}), path),
        contexts=_parse_contexts(data.get("contexts", {}), path),
        seams=_parse_seams(data.get("seams", []), path),
    )


def _parse_servers(raw: Any, path: Path) -> dict[str, ServerOverride]:
    if not isinstance(raw, dict):
        raise SidecarError(f"{path}: 'servers' is not an object")
    overrides: dict[str, ServerOverride] = {}
    for name, spec in cast(dict[str, Any], raw).items():
        if not isinstance(spec, dict):
            raise SidecarError(f"{path}: server '{name}' is not an object")
        overrides[name] = _parse_override(name, cast(dict[str, Any], spec), path)
    return overrides


def _parse_override(name: str, spec: dict[str, Any], path: Path) -> ServerOverride:
    scopes_raw = spec.get("scopes", [])
    if not isinstance(scopes_raw, list):
        raise SidecarError(f"{path}: '{name}.scopes' is not a list")
    scopes = tuple(str(s) for s in cast(list[Any], scopes_raw))

    legs_raw = spec.get("legs", {})
    if not isinstance(legs_raw, dict):
        raise SidecarError(f"{path}: '{name}.legs' is not an object")
    legs: dict[Leg, str] = {}
    for letter, rationale in cast(dict[Any, Any], legs_raw).items():
        try:
            leg = Leg(str(letter))
        except ValueError as e:
            raise SidecarError(f"{path}: '{name}.legs' key '{letter}' is not one of A, B, C") from e
        legs[leg] = str(rationale)

    return ServerOverride(scopes=scopes, legs=legs)


def _parse_contexts(raw: Any, path: Path) -> dict[str, ContextDecl]:
    if not isinstance(raw, dict):
        raise SidecarError(f"{path}: 'contexts' is not an object")
    contexts: dict[str, ContextDecl] = {}
    for name, spec in cast(dict[str, Any], raw).items():
        if not isinstance(spec, dict):
            raise SidecarError(f"{path}: context '{name}' is not an object")
        spec_d = cast(dict[str, Any], spec)
        servers_raw = spec_d.get("servers", [])
        if not isinstance(servers_raw, list):
            raise SidecarError(f"{path}: '{name}.servers' is not a list")
        host = str(spec_d.get("host", "none"))
        if host not in HOST_PROFILES:
            raise SidecarError(
                f"{path}: context '{name}' host '{host}' is not one of "
                f"{', '.join(sorted(HOST_PROFILES))}"
            )
        contexts[name] = ContextDecl(
            servers=tuple(str(s) for s in cast(list[Any], servers_raw)), host=host
        )
    return contexts


def _parse_seams(raw: Any, path: Path) -> tuple[Seam, ...]:
    if not isinstance(raw, list):
        raise SidecarError(f"{path}: 'seams' is not a list")
    seams: list[Seam] = []
    for i, spec in enumerate(cast(list[Any], raw)):
        if not isinstance(spec, dict):
            raise SidecarError(f"{path}: seams[{i}] is not an object")
        spec_d = cast(dict[str, Any], spec)
        source = spec_d.get("from")
        target = spec_d.get("to")
        if not isinstance(source, str) or not isinstance(target, str):
            raise SidecarError(f"{path}: seams[{i}] needs string 'from' and 'to'")
        fields_raw = spec_d.get("fields", {})
        if not isinstance(fields_raw, dict):
            raise SidecarError(f"{path}: seams[{i}].fields is not an object")
        fields: dict[str, SeamField] = {}
        for fname, fspec in cast(dict[str, Any], fields_raw).items():
            if not isinstance(fspec, dict):
                raise SidecarError(f"{path}: seams[{i}].fields.{fname} is not an object")
            fields[fname] = _parse_seam_field(cast(dict[str, Any], fspec), f"seams[{i}]", path)
        seams.append(Seam(source=source, target=target, fields=fields))
    return tuple(seams)


def _parse_seam_field(fspec: dict[str, Any], where: str, path: Path) -> SeamField:
    enum_raw = fspec.get("enum", [])
    if not isinstance(enum_raw, list):
        raise SidecarError(f"{path}: {where} 'enum' is not a list")
    pattern = fspec.get("pattern")
    if pattern is not None and not isinstance(pattern, str):
        raise SidecarError(f"{path}: {where} 'pattern' is not a string")
    charset = fspec.get("charset")
    if charset is not None and not isinstance(charset, str):
        raise SidecarError(f"{path}: {where} 'charset' is not a string")
    max_length = fspec.get("maxLength")
    if max_length is not None and not isinstance(max_length, int):
        raise SidecarError(f"{path}: {where} 'maxLength' is not an integer")
    return SeamField(
        enum=tuple(str(v) for v in cast(list[Any], enum_raw)),
        pattern=pattern,
        charset=charset,
        max_length=max_length,
        selects_principal=bool(fspec.get("selectsPrincipal", False)),
        use_as_data=bool(fspec.get("useAsData", False)),
    )
