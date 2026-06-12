"""Conformance scanning for Python tool sources: AST, not regex.

Walks the parse tree of a tool's source and classifies capability-bearing
operations: network modules ⇒ C (and A: responses enter the tool's output),
file/env reads ⇒ B, file writes and process spawns ⇒ C. Dynamic constructs
(eval, exec, dynamic import) are unresolvable statically and are reported as
opaque — legibility is a requirement, not a hope.

The scan follows LOCAL (intra-repo) imports — real servers wire tools in an
entry file and put the capability in helper modules one import away, so the
entry file alone often shows nothing. Following local imports surfaces that
hidden capability. THIRD-PARTY imports are still not followed (that needs
dependency/sandbox analysis); they are counted as unfollowed edges. So the
capability set is exact only when `complete` is true — no opaque sites, no
third-party imports, and every local import resolved and followed. Otherwise
it is a LOWER BOUND and a clean result is explicitly NOT a certificate.
"""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass, field
from pathlib import Path

from threelb.conformance.result import FoundCapability, ScanResult
from threelb.model import Leg

# Bounds on the local-import crawl: a cycle guard plus runaway backstops.
_MAX_FILES = 80
_MAX_DEPTH = 20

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


@dataclass
class _ImportRec:
    module: str | None  # dotted module, or None for `from . import x`
    level: int  # 0 absolute, >0 relative dots
    names: tuple[str, ...]  # imported names (for submodule resolution)
    line: int


@dataclass
class _FileScan:
    capabilities: list[FoundCapability] = field(default_factory=list[FoundCapability])
    opaque: list[tuple[int, str]] = field(default_factory=list[tuple[int, str]])
    imports: list[_ImportRec] = field(default_factory=list[_ImportRec])
    calls: int = 0
    parse_error: str | None = None


def scan_python_source(path: Path, root: Path | None = None) -> ScanResult:
    """Scan a tool's source, following local imports across the repo.

    `root` is the import root for resolving absolute intra-repo imports; if
    omitted it is detected by walking up out of the package the file sits in.
    """
    path = path.resolve()
    root = (root or _detect_root(path)).resolve()
    result = ScanResult(path=path)

    first = _scan_one(path)
    if first.parse_error is not None:
        result.parse_error = first.parse_error
        return result

    visited: set[Path] = {path}
    # stack items: (file, file_scan, depth, label) — label names the file in
    # evidence/edges for any followed (non-entry) file.
    stack: list[tuple[Path, _FileScan, int]] = [(path, first, 0)]
    while stack:
        fpath, fscan, depth = stack.pop()
        rel = None if fpath == path else _relname(fpath, root)
        result.calls_inspected += fscan.calls
        result.capabilities.extend(_rebase(fscan.capabilities, rel))
        result.opaque.extend((ln, _prefix(rel, what)) for ln, what in fscan.opaque)

        for imp in fscan.imports:
            kind, targets, label = _bucket(imp, fpath, root)
            if kind == "inert":
                continue
            if kind == "external":
                result.unfollowed_external.append((label, imp.line))
                continue
            # local: follow each resolved target file
            followed_any = False
            for tgt in targets:
                tgt = tgt.resolve()
                if not _within(tgt, root):
                    # A deep relative import (`from ...... import x`) can resolve
                    # above the repo root; never read outside the tree we were
                    # pointed at — count it as unfollowed instead.
                    result.unfollowed_local.append((f"{label} (outside repo root)", imp.line))
                    continue
                if tgt in visited:
                    followed_any = True
                    continue
                if len(visited) >= _MAX_FILES or depth >= _MAX_DEPTH:
                    result.unfollowed_local.append((f"{label} (crawl bound reached)", imp.line))
                    continue
                visited.add(tgt)
                sub = _scan_one(tgt)
                if sub.parse_error is not None:
                    result.unfollowed_local.append(
                        (f"{_relname(tgt, root)} (unparseable)", imp.line)
                    )
                    continue
                stack.append((tgt, sub, depth + 1))
                followed_any = True
            if not followed_any and not targets:
                # looked local but no file resolved (namespace pkg, generated, …)
                result.unfollowed_local.append((label, imp.line))
    return result


def _scan_one(path: Path) -> _FileScan:
    fs = _FileScan()
    try:
        tree = ast.parse(path.read_text(), filename=str(path))
    except (OSError, SyntaxError, ValueError) as e:
        fs.parse_error = str(e)
        return fs

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                _classify_into(alias.name, node.lineno, fs)
                fs.imports.append(_ImportRec(alias.name, 0, (), node.lineno))
        elif isinstance(node, ast.ImportFrom):
            names = tuple(a.name for a in node.names)
            if node.module:
                _classify_into(node.module, node.lineno, fs)
                for n in names:
                    _classify_into(f"{node.module}.{n}", node.lineno, fs)
            fs.imports.append(_ImportRec(node.module, node.level, names, node.lineno))
        elif isinstance(node, ast.Call):
            fs.calls += 1
            _classify_call_into(node, fs)
        elif isinstance(node, ast.Attribute) and node.attr == "environ":
            fs.capabilities.append(
                FoundCapability(Leg.B, "reads process environment (secrets)", node.lineno)
            )
    return fs


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _detect_root(path: Path) -> Path:
    """The import root: walk up out of the package the file lives in."""
    d = path.parent
    while d.parent != d and (d / "__init__.py").is_file():
        d = d.parent
    return d


def _bucket(imp: _ImportRec, importer: Path, root: Path) -> tuple[str, list[Path], str]:
    """Classify one import as inert / external / local, and for local return the
    repo files it resolves to (to follow)."""
    if imp.level > 0:
        return ("local", _resolve_relative(imp, importer), _rel_label(imp))
    if imp.module is None:
        return ("inert", [], "")
    top = imp.module.split(".")[0]
    if top in _CAPABILITY_ROOTS:
        return ("inert", [], top)  # capability known from the table
    targets = _resolve_absolute(imp, importer, root)
    if targets:
        return ("local", targets, top)
    if top in _STDLIB:
        return ("inert", [], top)  # presumed inert by name; stdlib not followed
    return ("external", [], top)


def _module_to_files(base: Path, dotted: str) -> list[Path]:
    p = base.joinpath(*dotted.split("."))
    if (mod := p.with_suffix(".py")).is_file():
        return [mod]
    if (pkg := p / "__init__.py").is_file():
        return [pkg]
    return []


def _resolve_relative(imp: _ImportRec, importer: Path) -> list[Path]:
    base = importer.parent
    for _ in range(imp.level - 1):
        base = base.parent
    out: list[Path] = []
    if imp.module:
        out += _module_to_files(base, imp.module)
    # `from .pkg import sub` / `from . import sib` → also try submodule files
    for n in imp.names:
        dotted = f"{imp.module}.{n}" if imp.module else n
        out += _module_to_files(base, dotted)
    return _dedupe(out)


def _resolve_absolute(imp: _ImportRec, importer: Path, root: Path) -> list[Path]:
    assert imp.module is not None
    out: list[Path] = []
    for base in _dedupe([root, importer.parent]):
        out += _module_to_files(base, imp.module)
        for n in imp.names:
            out += _module_to_files(base, f"{imp.module}.{n}")
    return _dedupe(out)


def _dedupe(paths: list[Path]) -> list[Path]:
    seen: set[Path] = set()
    out: list[Path] = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def _rel_label(imp: _ImportRec) -> str:
    return "." * imp.level + (imp.module or ", ".join(imp.names))


def _relname(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return path.name


def _prefix(rel: str | None, what: str) -> str:
    return f"{rel}: {what}" if rel else what


def _rebase(caps: list[FoundCapability], rel: str | None) -> list[FoundCapability]:
    if rel is None:
        return caps
    return [FoundCapability(c.leg, f"{rel}: {c.what}", c.line) for c in caps]


def _classify_into(module: str, line: int, fs: _FileScan) -> None:
    root = module.split(".")[0]
    if module in _ENV_READ_DOTTED:
        fs.capabilities.append(
            FoundCapability(Leg.B, f"imports '{module}' (reads process environment)", line)
        )
        return
    if root in _NETWORK_ROOTS or module.startswith(_NETWORK_DOTTED):
        fs.capabilities.append(
            FoundCapability(Leg.C, f"imports '{module}' (opens network connections)", line)
        )
        fs.capabilities.append(
            FoundCapability(Leg.A, f"imports '{module}' (network responses enter the tool)", line)
        )
    elif root in _DB_ROOTS:
        fs.capabilities.append(
            FoundCapability(Leg.B, f"imports '{module}' (reads database contents)", line)
        )
    elif root == "subprocess":
        fs.capabilities.append(
            FoundCapability(Leg.C, "imports 'subprocess' (spawns processes)", line)
        )
        fs.capabilities.append(
            FoundCapability(Leg.B, "imports 'subprocess' (a child process can read anything)", line)
        )
    elif module == "importlib.import_module" or root == "importlib":
        fs.opaque.append((line, f"dynamic import via '{module}'"))


def _classify_call_into(node: ast.Call, fs: _FileScan) -> None:
    func = node.func
    if isinstance(func, ast.Name):
        if func.id in _OPAQUE_CALLS:
            fs.opaque.append((node.lineno, f"call to '{func.id}'"))
        elif func.id == "open":
            fs.capabilities.append(_classify_open(node))
    elif isinstance(func, ast.Attribute):
        if func.attr in _WRITE_ATTRS:
            fs.capabilities.append(
                FoundCapability(Leg.C, f"call to '.{func.attr}' (writes local state)", node.lineno)
            )
        elif func.attr in _READ_ATTRS:
            fs.capabilities.append(
                FoundCapability(Leg.B, f"call to '.{func.attr}' (reads local data)", node.lineno)
            )
        elif func.attr == "import_module":
            fs.opaque.append((node.lineno, "call to '.import_module'"))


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
