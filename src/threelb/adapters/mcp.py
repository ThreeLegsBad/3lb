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
import shlex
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

# Package runners: the first non-flag argument is the package being launched.
_RUNNERS = {"npx", "uvx", "pipx", "bunx", "pnpx"}
# Valueless flags that may sit between a runner and its package.
_RUNNER_FLAGS = {"-y", "--yes", "-q", "--quiet", "--no-install", "--silent"}

# Transport bridges: pure wrappers whose real server is a URL or an inner
# command, so the identity must be unwrapped one level further.
_BRIDGES = {"mcp-remote", "supergateway", "mcp-proxy", "mcp-superassistant-proxy"}

# Value-taking flags, used to find the first positional (image/target) past the
# options of a launcher. Anything else starting with '-' is treated valueless.
_DOCKER_VALUE_FLAGS = {
    "-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "--network",
    "-w", "--workdir", "-u", "--user", "--entrypoint", "-l", "--label",
    "--mount", "--add-host", "--env-file", "--platform",
}  # fmt: skip
_UV_RUN_VALUE_FLAGS = {
    "--directory", "-C", "--with", "--with-requirements", "--python", "-p",
    "--project", "--index", "--index-url", "--refresh-package", "--cache-dir",
    "--config-file", "--with-editable",
}  # fmt: skip

_MAX_UNWRAP_DEPTH = 6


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
        identity=stdio_identity(command, args),
        config_path=config_path,
        command=command,
        args=args,
        env=env,
    )


def stdio_identity(command: str, args: list[str]) -> str:
    """Best mechanical identity for a stdio server, unwrapping launchers.

    Real configs rarely invoke the server directly: they wrap it in `uv run`,
    `bash -c "..."`, `docker run`, `wsl.exe`, or a transport bridge. Each layer
    hides the actual tool, so the corpus saw "bash"/"uv"/"docker" where the real
    identity (the known-tools DB key) was one or more levels down. This resolves
    recursively until it reaches the launched package, module, image, or script.
    """
    return _resolve_identity([command, *args], 0)


def _resolve_identity(argv: list[str], depth: int) -> str:
    if not argv:
        return "<empty>"
    cmd = Path(argv[0]).name
    if cmd.endswith(".exe"):
        cmd = cmd[:-4]
    rest = argv[1:]
    if depth > _MAX_UNWRAP_DEPTH:
        return cmd

    if cmd in ("bash", "sh", "zsh", "dash"):
        inner = _shell_c_argv(rest)
        return _resolve_identity(inner, depth + 1) if inner else cmd

    if cmd == "wsl":
        sub = _after_wsl(rest)
        return _resolve_identity(sub, depth + 1) if sub else cmd

    if cmd == "env":  # `env VAR=v real-command ...`
        first = next(
            (i for i, a in enumerate(rest) if "=" not in a and not a.startswith("-")), None
        )
        return _resolve_identity(rest[first:], depth + 1) if first is not None else cmd

    if cmd == "docker":
        return _docker_image(rest) or cmd

    if cmd == "uv":
        return _uv_identity(rest, depth) or cmd

    if cmd in _RUNNERS or cmd == "uvx":
        pkg = _runner_package(rest)
        return _maybe_unwrap_bridge(pkg, rest, depth) if pkg else cmd

    if cmd.startswith("python"):
        return _python_identity(rest) or cmd

    if cmd in ("node", "deno", "bun"):
        target = _first_positional(rest, set())
        return Path(target).name if target else cmd

    return cmd or "<empty>"


def _first_positional(args: list[str], value_flags: set[str]) -> str | None:
    """First non-flag argument, skipping flags and the values of value-flags."""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return args[i + 1] if i + 1 < len(args) else None
        if a.startswith("-"):
            if "=" not in a and a in value_flags:
                i += 2
            else:
                i += 1
            continue
        return a
    return None


def _runner_package(args: list[str]) -> str | None:
    for a in args:
        if a in _RUNNER_FLAGS or a.startswith("-"):
            continue
        # Strip a version qualifier: @scope/pkg@1.2.3 -> @scope/pkg
        return re.sub(r"(?<=.)@[\w.^~-]+$", "", a)
    return None


def _maybe_unwrap_bridge(pkg: str, rest: list[str], depth: int) -> str:
    """A transport bridge (mcp-remote, supergateway…) hides the real server in a
    URL or an inner `--stdio "..."` command."""
    if pkg.rsplit("/", 1)[-1] not in _BRIDGES:
        return pkg
    for i, a in enumerate(rest):
        if a in ("--stdio", "--sse", "--command", "--sse-url", "--streamableHttp") and i + 1 < len(
            rest
        ):
            value = rest[i + 1]
            host = urlparse(value).hostname
            if host:
                return host
            inner = _safe_split(value)
            if inner:
                return _resolve_identity(inner, depth + 1)
        if a.startswith(("http://", "https://")):
            host = urlparse(a).hostname
            if host:
                return host
    return pkg


def _python_identity(args: list[str]) -> str | None:
    for i, a in enumerate(args):
        if a == "-m" and i + 1 < len(args):
            return args[i + 1]
        if a.endswith(".py"):
            return Path(a).name
    return None


def _uv_identity(rest: list[str], depth: int) -> str | None:
    # uv global options can precede the subcommand: `uv --directory X run …`.
    i = 0
    while i < len(rest) and rest[i].startswith("-"):
        i += 2 if ("=" not in rest[i] and rest[i] in _UV_RUN_VALUE_FLAGS) else 1
    sub = rest[i:]
    if sub[:2] == ["tool", "run"]:
        return _runner_package(sub[2:])
    if sub[:1] == ["run"]:
        target = _positional_slice(sub[1:], _UV_RUN_VALUE_FLAGS)
        return _resolve_identity(target, depth + 1) if target else None
    return None


def _docker_image(rest: list[str]) -> str | None:
    if rest[:1] != ["run"]:
        return None  # docker compose / exec are not server launches we model
    image = _first_positional(rest[1:], _DOCKER_VALUE_FLAGS)
    return _strip_image_tag(image) if image else None


def _strip_image_tag(image: str) -> str:
    """`ghcr.io/owner/img:tag` -> `ghcr.io/owner/img` (a registry :port is kept)."""
    if "/" in image:
        head, last = image.rsplit("/", 1)
        return f"{head}/{last.split(':', 1)[0]}"
    return image.split(":", 1)[0]


def _shell_c_argv(rest: list[str]) -> list[str] | None:
    """The argv of the command inside `bash -c "..."`, taking the last pipeline
    segment (the actual launch, past any `cd x && …`)."""
    for i, a in enumerate(rest):
        if a.startswith("-") and a.endswith("c") and i + 1 < len(rest):
            segment = re.split(r"&&|\|\||;|\|", rest[i + 1])[-1].strip()
            return _safe_split(segment) or None
    return None


def _after_wsl(rest: list[str]) -> list[str] | None:
    value_flags = {"-d", "--distribution", "-u", "--user", "--cd"}
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "--":
            return rest[i + 1 :] or None
        if a == "-e":
            i += 1
            continue
        if a in value_flags:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return rest[i:]
    return None


def _positional_slice(args: list[str], value_flags: set[str]) -> list[str] | None:
    """The argv from the first positional onward, skipping leading options."""
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-"):
            i += 2 if ("=" not in a and a in value_flags) else 1
            continue
        return args[i:]
    return None


def _safe_split(s: str) -> list[str]:
    try:
        return shlex.split(s)
    except ValueError:
        return s.split()
