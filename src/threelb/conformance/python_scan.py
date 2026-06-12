"""Conformance scanning for Python tool sources: AST, not regex.

Walks the parse tree of a local tool's source and classifies
capability-bearing operations: network modules ⇒ C (and A: responses enter
the tool's output), file/env reads ⇒ B, file writes and process spawns ⇒ C.
Dynamic constructs (eval, exec, dynamic import) are unresolvable statically
and are reported as opaque — legibility is a requirement, not a hope.

This is deliberately local and bounded (one tool's own source), not
whole-program taint analysis. The scan does not follow imports into other
files, so its capability set is a LOWER BOUND: a leg can hide behind any
import it didn't open. To keep that honest rather than silent, every import
is accounted as either *resolved* (capability known from the table below, or
a stdlib module presumed inert by name) or *unfollowed* (local source we
could scan but didn't recurse into, or a third-party package we can't follow
without dependency scanning). Coverage is "complete" only when there are zero
unfollowed edges and zero opaque sites; otherwise the verdict is partial and
a clean result is explicitly NOT a conformance certificate.
"""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass, field
from pathlib import Path

from threelb.model import Leg

# Modules whose import means the tool can open network connections.
_NETWORK_ROOTS = {
    "requests",
    "httpx",
    "aiohttp",
    "socket",
    "websockets",
    "smtplib",
    "ftplib",
    "paramiko",
}
_NETWORK_DOTTED = ("urllib.request", "http.client")

_DB_ROOTS = {"sqlite3", "psycopg2", "pymysql", "redis", "pymongo"}

# Roots whose capability is known from the table, so importing them is a
# *resolved* edge — no need to follow the package to know what it grants.
_CAPABILITY_ROOTS = _NETWORK_ROOTS | _DB_ROOTS | {"subprocess"}

# Top-level stdlib module names: a module here that we don't otherwise classify
# is presumed inert by name (we do not follow stdlib). Everything not stdlib,
# not a capability root, and not local source is a third-party unfollowed edge.
_STDLIB = sys.stdlib_module_names

# Dotted import paths that read process environment (secrets), whether reached
# as `import os; os.getenv(...)` or `from os import getenv; getenv(...)`. The
# import itself is the signal, so a bare-name use after `from os import` can't
# evade detection.
_ENV_READ_DOTTED = {"os.environ", "os.environb", "os.getenv", "os.getenvb", "posix.environ"}

_OPAQUE_CALLS = {"eval", "exec", "compile", "__import__"}

# Attribute-call names classified without receiver type resolution: honest
# heuristics (a same-named method on an unrelated object also matches).
_WRITE_ATTRS = {
    "write_text",
    "write_bytes",
    "unlink",
    "rmdir",
    "mkdir",
    "makedirs",
    "rename",
    "remove",
    "rmtree",
    "system",
    "popen",
}
_READ_ATTRS = {"read_text", "read_bytes", "getenv"}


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


def scan_python_source(path: Path) -> ScanResult:
    result = ScanResult(path=path)
    try:
        tree = ast.parse(path.read_text(), filename=str(path))
    except (OSError, SyntaxError, ValueError) as e:
        result.parse_error = str(e)
        return result

    root = path.parent
    accounted: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                _classify_module(alias.name, node.lineno, result)
                _account_import(alias.name.split(".")[0], 0, node.lineno, root, result, accounted)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                _classify_module(node.module, node.lineno, result)
                for alias in node.names:
                    _classify_module(f"{node.module}.{alias.name}", node.lineno, result)
                top = node.module.split(".")[0]
                _account_import(top, node.level, node.lineno, root, result, accounted)
            else:  # `from . import sibling`
                for alias in node.names:
                    _account_import(alias.name, node.level, node.lineno, root, result, accounted)
        elif isinstance(node, ast.Call):
            result.calls_inspected += 1
            _classify_call(node, result)
        elif isinstance(node, ast.Attribute) and node.attr == "environ":
            result.capabilities.append(
                FoundCapability(Leg.B, "reads process environment (secrets)", node.lineno)
            )
    return result


def _account_import(
    top: str, level: int, line: int, root: Path, result: ScanResult, accounted: set[str]
) -> None:
    """Bucket one imported top-level module as resolved or unfollowed.

    Resolved (not counted): a capability root whose legs we already know, or a
    stdlib module presumed inert by name. Unfollowed (the denominator): a
    relative/local import we could scan but didn't recurse into, or a
    third-party package we can't follow without dependency scanning.
    """
    if top in accounted:
        return
    accounted.add(top)
    if level > 0:
        result.unfollowed_local.append((top, line))
        return
    if top in _CAPABILITY_ROOTS:
        return  # capability known from the table
    if _is_local_module(top, root):
        result.unfollowed_local.append((top, line))
        return
    if top in _STDLIB:
        return  # presumed inert by name; we do not follow stdlib
    result.unfollowed_external.append((top, line))


def _is_local_module(name: str, root: Path) -> bool:
    return (root / f"{name}.py").is_file() or (root / name / "__init__.py").is_file()


def _classify_module(module: str, line: int, result: ScanResult) -> None:
    root = module.split(".")[0]
    if module in _ENV_READ_DOTTED:
        result.capabilities.append(
            FoundCapability(Leg.B, f"imports '{module}' (reads process environment)", line)
        )
        return
    if root in _NETWORK_ROOTS or module.startswith(_NETWORK_DOTTED):
        result.capabilities.append(
            FoundCapability(Leg.C, f"imports '{module}' (opens network connections)", line)
        )
        result.capabilities.append(
            FoundCapability(Leg.A, f"imports '{module}' (network responses enter the tool)", line)
        )
    elif root in {"sqlite3", "psycopg2", "pymysql", "redis", "pymongo"}:
        result.capabilities.append(
            FoundCapability(Leg.B, f"imports '{module}' (reads database contents)", line)
        )
    elif root == "subprocess":
        result.capabilities.append(
            FoundCapability(Leg.C, "imports 'subprocess' (spawns processes)", line)
        )
        result.capabilities.append(
            FoundCapability(Leg.B, "imports 'subprocess' (a child process can read anything)", line)
        )
    elif module == "importlib.import_module" or root == "importlib":
        result.opaque.append((line, f"dynamic import via '{module}'"))


def _classify_call(node: ast.Call, result: ScanResult) -> None:
    func = node.func
    if isinstance(func, ast.Name):
        if func.id in _OPAQUE_CALLS:
            result.opaque.append((node.lineno, f"call to '{func.id}'"))
        elif func.id == "open":
            result.capabilities.append(_classify_open(node))
    elif isinstance(func, ast.Attribute):
        if func.attr in _WRITE_ATTRS:
            result.capabilities.append(
                FoundCapability(Leg.C, f"call to '.{func.attr}' (writes local state)", node.lineno)
            )
        elif func.attr in _READ_ATTRS:
            result.capabilities.append(
                FoundCapability(Leg.B, f"call to '.{func.attr}' (reads local data)", node.lineno)
            )
        elif func.attr == "import_module":
            result.opaque.append((node.lineno, "call to '.import_module'"))


def _classify_open(node: ast.Call) -> FoundCapability:
    mode = None
    if len(node.args) >= 2:
        mode = node.args[1]
    for kw in node.keywords:
        if kw.arg == "mode":
            mode = kw.value
    if isinstance(mode, ast.Constant) and isinstance(mode.value, str):
        if any(ch in mode.value for ch in "wax+"):
            return FoundCapability(Leg.C, f"open(mode={mode.value!r}) writes files", node.lineno)
        return FoundCapability(Leg.B, f"open(mode={mode.value!r}) reads files", node.lineno)
    if mode is None:
        return FoundCapability(Leg.B, "open() reads files", node.lineno)
    # Mode not statically known: assume the stronger capability.
    return FoundCapability(Leg.C, "open() with non-literal mode (may write)", node.lineno)
