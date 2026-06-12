"""Conformance scanning for JavaScript / TypeScript tool sources via tree-sitter.

This is the strategic surface (HANDOFF §6): most MCP servers are npm packages,
so JS/TS is where conformance actually earns its keep. The capability model
mirrors the Python scanner — network imports/`fetch` ⇒ C+A, `fs` ⇒ B+C,
`child_process` ⇒ C+B, `process.env` ⇒ B — and the same honesty contract holds:
imports that aren't followed are counted (relative paths as local, npm packages
as external), `eval`/`new Function`/dynamic `require`/`import` are opaque, and a
scan is `complete` only with zero unfollowed edges and zero opaque sites.

tree-sitter is an optional dependency (`threelb[js]`). When it is absent,
`AVAILABLE` is False and Level 2 falls back to reporting the source unverified
rather than crashing.
"""

from __future__ import annotations

from importlib.util import find_spec
from pathlib import Path
from typing import Any

from threelb.conformance.result import FoundCapability, ScanResult
from threelb.model import Leg

AVAILABLE = all(
    find_spec(m) is not None
    for m in ("tree_sitter", "tree_sitter_javascript", "tree_sitter_typescript")
)

# npm packages / node builtins whose import opens network connections.
_NET_ROOTS = {
    "http",
    "https",
    "http2",
    "net",
    "dgram",
    "dns",
    "tls",
    "node-fetch",
    "axios",
    "got",
    "undici",
    "superagent",
    "needle",
    "ws",
}
_FS_ROOTS = {"fs"}
_PROC_ROOTS = {"child_process"}

# Specifiers whose capability is known from the table ⇒ a resolved edge.
_CAPABILITY_SPECIFIERS = _NET_ROOTS | _FS_ROOTS | _PROC_ROOTS

# Common node builtins presumed inert by name (the JS analogue of stdlib): an
# import of one of these that we don't otherwise classify is not an unfollowed
# edge. Anything not here, not a capability specifier, and not relative is a
# third-party npm package we can't follow.
_NODE_BUILTINS = {
    "assert",
    "buffer",
    "console",
    "constants",
    "crypto",
    "events",
    "os",
    "path",
    "process",
    "punycode",
    "querystring",
    "readline",
    "stream",
    "string_decoder",
    "timers",
    "url",
    "util",
    "v8",
    "vm",
    "zlib",
}

_OPAQUE_CALLEES = {"eval"}
_LANG_BY_SUFFIX = {
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
}

_parsers: dict[str, Any] = {}


def _parser_for(kind: str) -> Any:
    if kind not in _parsers:
        import tree_sitter_javascript as tsjs
        import tree_sitter_typescript as tsts
        from tree_sitter import Language, Parser

        if kind == "typescript":
            grammar = tsts.language_typescript()
        elif kind == "tsx":
            grammar = tsts.language_tsx()
        else:
            grammar = tsjs.language()
        _parsers[kind] = Parser(Language(grammar))
    return _parsers[kind]


def scan_js_source(path: Path) -> ScanResult:
    result = ScanResult(path=path)
    if not AVAILABLE:  # pragma: no cover
        result.parse_error = "tree-sitter not installed (pip install 'threelb[js]')"
        return result

    kind = _LANG_BY_SUFFIX.get(path.suffix, "javascript")
    try:
        src = path.read_bytes()
    except OSError as e:
        result.parse_error = str(e)
        return result

    tree = _parser_for(kind).parse(src)
    root_dir = path.parent
    accounted: set[str] = set()
    _walk(tree.root_node, src, root_dir, result, accounted)
    return result


# tree-sitter Node objects are typed as Any throughout: the binding's API is
# dynamic and its shipped stubs vary by version — strict-typing it buys noise.


def _text(node: Any, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _string_value(node: Any, src: bytes) -> str | None:
    """The literal value of a `string` node, or None if it isn't a plain string."""
    if node.type != "string":
        return None
    for child in node.named_children:
        if child.type == "string_fragment":
            return _text(child, src)
    return ""  # empty string literal


def _walk(node: Any, src: bytes, root_dir: Path, result: ScanResult, accounted: set[str]) -> None:
    t = node.type
    if t == "import_statement":
        _handle_import_statement(node, src, node.start_point[0] + 1, root_dir, result, accounted)
    elif t == "call_expression":
        result.calls_inspected += 1
        _handle_call(node, src, root_dir, result, accounted)
    elif t == "new_expression":
        _handle_new(node, src, result)
    elif t == "member_expression":
        _handle_member(node, src, result)

    for child in node.children:
        _walk(child, src, root_dir, result, accounted)


def _handle_import_statement(
    node: Any,
    src: bytes,
    line: int,
    root_dir: Path,
    result: ScanResult,
    accounted: set[str],
) -> None:
    source = node.child_by_field_name("source")
    if source is None:
        return
    spec = _string_value(source, src)
    if spec is not None:
        _classify_specifier(spec, line, result)
        _account_specifier(spec, line, root_dir, result, accounted)


def _handle_call(
    node: Any, src: bytes, root_dir: Path, result: ScanResult, accounted: set[str]
) -> None:
    func = node.child_by_field_name("function")
    if func is None:
        return
    line = node.start_point[0] + 1

    if func.type == "import":
        _handle_module_arg(node, src, line, root_dir, result, accounted, "dynamic import()")
        return
    if func.type == "identifier":
        name = _text(func, src)
        if name == "require":
            _handle_module_arg(node, src, line, root_dir, result, accounted, "require()")
        elif name in _OPAQUE_CALLEES:
            result.opaque.append((line, f"call to '{name}'"))
        elif name == "fetch":
            _add_network(result, line, "global fetch()")


def _handle_module_arg(
    node: Any,
    src: bytes,
    line: int,
    root_dir: Path,
    result: ScanResult,
    accounted: set[str],
    what: str,
) -> None:
    """A require()/import() whose argument is a string is a normal edge; a
    non-literal argument is a dynamic, unresolvable import ⇒ opaque."""
    args = node.child_by_field_name("arguments")
    string_arg: Any = None
    if args is not None:
        for child in args.named_children:
            if child.type == "string":
                string_arg = child
                break
    spec = _string_value(string_arg, src) if string_arg is not None else None
    if spec is None:
        result.opaque.append((line, f"{what} with non-literal argument"))
        return
    _classify_specifier(spec, line, result)
    _account_specifier(spec, line, root_dir, result, accounted)


def _handle_new(node: Any, src: bytes, result: ScanResult) -> None:
    ctor = node.child_by_field_name("constructor")
    target = ctor if ctor is not None else (node.named_children[0] if node.named_children else None)
    if target is not None and target.type == "identifier" and _text(target, src) == "Function":
        result.opaque.append((node.start_point[0] + 1, "new Function(...)"))


def _handle_member(node: Any, src: bytes, result: ScanResult) -> None:
    obj = node.child_by_field_name("object")
    prop = node.child_by_field_name("property")
    if (
        obj is not None
        and prop is not None
        and obj.type == "identifier"
        and _text(obj, src) == "process"
        and _text(prop, src) == "env"
    ):
        result.capabilities.append(
            FoundCapability(Leg.B, "reads process.env (secrets)", node.start_point[0] + 1)
        )


def _add_network(result: ScanResult, line: int, what: str) -> None:
    result.capabilities.append(FoundCapability(Leg.C, f"{what} opens network connections", line))
    result.capabilities.append(
        FoundCapability(Leg.A, f"{what} network responses enter the tool", line)
    )


def _classify_specifier(spec: str, line: int, result: ScanResult) -> None:
    s = spec[5:] if spec.startswith("node:") else spec
    root = s.split("/")[0]
    if root in _NET_ROOTS:
        _add_network(result, line, f"imports '{spec}' —")
    elif root in _FS_ROOTS:
        result.capabilities.append(FoundCapability(Leg.B, f"imports '{spec}' (reads files)", line))
        result.capabilities.append(FoundCapability(Leg.C, f"imports '{spec}' (writes files)", line))
    elif root in _PROC_ROOTS:
        result.capabilities.append(
            FoundCapability(Leg.C, f"imports '{spec}' (spawns processes)", line)
        )
        result.capabilities.append(
            FoundCapability(Leg.B, f"imports '{spec}' (a child process can read anything)", line)
        )


def _account_specifier(
    spec: str, line: int, root_dir: Path, result: ScanResult, accounted: set[str]
) -> None:
    if spec in accounted:
        return
    accounted.add(spec)
    if spec.startswith("."):
        result.unfollowed_local.append((spec, line))
        return
    s = spec[5:] if spec.startswith("node:") else spec
    root = s.split("/")[0]
    if root in _CAPABILITY_SPECIFIERS:
        return  # capability known from the table
    if root in _NODE_BUILTINS:
        return  # presumed inert by name; we do not follow builtins
    result.unfollowed_external.append((root, line))
