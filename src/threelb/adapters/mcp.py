"""MCP config adapter: native config files -> Server records.

Adapter fidelity is a load-bearing assumption (HANDOFF §6): get the units wrong
and the checker validates a fiction. This adapter handles the manifest formats;
context semantics (what shares a window with what) live in hosts.py.

Supported shapes:
- ``mcpServers`` key: Claude Code ``.mcp.json``, Claude Desktop
  ``claude_desktop_config.json``, Cursor ``.cursor/mcp.json``
- ``servers`` key: VS Code ``.vscode/mcp.json``
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlparse

from threelb.model import Server

# Filenames probed by discover(), relative to the project root.
DISCOVERY_PATHS = [
    ".mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
]

# Launchers whose first real argument is the thing actually being run.
_RUNNERS = {"npx", "uvx", "pipx", "bunx"}
# Flags (with no value) that may sit between a runner and its package.
_RUNNER_FLAGS = {"-y", "--yes", "-q", "--quiet", "--no-install", "run"}

_NPM_PACKAGE_RE = re.compile(r"^(@[\w.-]+/)?[\w.-]+$")


class AdapterError(Exception):
    pass


def parse_config(path: str | Path) -> list[Server]:
    """Parse one MCP config file into Server records."""
    path = Path(path)
    try:
        raw: Any = json.loads(path.read_text())
    except OSError as e:
        raise AdapterError(f"cannot read {path}: {e}") from e
    except json.JSONDecodeError as e:
        raise AdapterError(f"{path} is not valid JSON: {e}") from e

    if not isinstance(raw, dict):
        raise AdapterError(f"{path}: top level is not an object")
    data = cast(dict[str, Any], raw)
    entries = data.get("mcpServers") or data.get("servers")
    if not isinstance(entries, dict):
        raise AdapterError(f"{path}: no 'mcpServers' (or 'servers') object found")

    servers: list[Server] = []
    for name, spec in cast(dict[str, Any], entries).items():
        if not isinstance(spec, dict):
            raise AdapterError(f"{path}: server '{name}' is not an object")
        servers.append(_parse_entry(name, cast(dict[str, Any], spec), str(path)))
    return servers


def discover(root: str | Path) -> list[Path]:
    """Find MCP config files under a project root."""
    root = Path(root)
    return [p for rel in DISCOVERY_PATHS if (p := root / rel).is_file()]


def _parse_entry(name: str, spec: dict[str, Any], config_path: str) -> Server:
    url = spec.get("url")
    if url or spec.get("type") in ("http", "sse", "streamable-http"):
        url = str(url) if url is not None else None
        host = urlparse(url).hostname if url else None
        return Server(
            name=name,
            transport="http",
            identity=host or name,
            config_path=config_path,
            url=url,
        )

    command = str(spec.get("command", ""))
    args = [str(a) for a in spec.get("args", [])]
    env = {str(k): str(v) for k, v in cast(dict[Any, Any], spec.get("env", {})).items()}
    return Server(
        name=name,
        transport="stdio",
        identity=_stdio_identity(command, args),
        config_path=config_path,
        command=command,
        args=args,
        env=env,
    )


def _stdio_identity(command: str, args: list[str]) -> str:
    """Best mechanical identity for a stdio server.

    Preference order: the package a runner launches (npx/uvx), a python -m
    module, then the command basename. The identity is the known-tools DB key,
    so it must be stable across installs (never a local filesystem path).
    """
    cmd = Path(command).name

    if cmd in _RUNNERS:
        for a in args:
            if a in _RUNNER_FLAGS or a.startswith("--"):
                continue
            # Strip a version qualifier: @scope/pkg@1.2.3 -> @scope/pkg
            bare = re.sub(r"(?<=.)@[\w.^~-]+$", "", a)
            if _NPM_PACKAGE_RE.match(bare):
                return bare
            break
        return cmd

    if cmd.startswith("python"):
        for i, a in enumerate(args):
            if a == "-m" and i + 1 < len(args):
                return args[i + 1]
            if a.endswith(".py"):
                return Path(a).name

    if cmd in ("node", "deno", "bun") and args:
        return Path(args[0]).name

    return cmd or "<empty>"
