from pathlib import Path

import pytest

from threelb.check import level2
from threelb.check.level2 import conformance_findings
from threelb.hosts import HOST_PROFILES
from threelb.inference.infer import tag_server
from threelb.model import Finding, Leg, Server, SessionModel, Severity
from threelb.sidecar import ServerOverride

pytest.importorskip("tree_sitter")

from threelb.conformance.js_scan import scan_js_source  # noqa: E402


def _scan(tmp_path: Path, code: str, name: str = "t.js"):
    src = tmp_path / name
    src.write_text(code)
    return scan_js_source(src)


def _session_for(tmp_path: Path, source_name: str, code: str, declared: dict[Leg, str]):
    (tmp_path / source_name).write_text(code)
    server = Server(
        name="tool",
        transport="stdio",
        identity=source_name,
        config_path=str(tmp_path / ".mcp.json"),
        command="node",
        args=[f"./{source_name}"],
    )
    tagged = tag_server(server, ServerOverride(legs=declared))
    return SessionModel(host="none", host_tags=HOST_PROFILES["none"], servers=[tagged])


def _by_code(findings: list[Finding]) -> dict[str, Finding]:
    return {f.code: f for f in findings}


def test_fetch_call_gives_c_and_a(tmp_path: Path):
    scan = _scan(tmp_path, 'async function go() { await fetch("https://x.example.com"); }\n')
    assert {Leg.A, Leg.C} <= scan.found_legs


def test_axios_import_gives_c_and_a(tmp_path: Path):
    scan = _scan(tmp_path, 'import axios from "axios";\n')
    assert {Leg.A, Leg.C} <= scan.found_legs


def test_fs_require_gives_b_and_c(tmp_path: Path):
    scan = _scan(tmp_path, 'const fs = require("fs");\n')
    assert {Leg.B, Leg.C} <= scan.found_legs


def test_node_prefixed_builtin_classified(tmp_path: Path):
    scan = _scan(tmp_path, 'import { readFile } from "node:fs";\n')
    assert Leg.B in scan.found_legs


def test_child_process_gives_c_and_b(tmp_path: Path):
    scan = _scan(tmp_path, 'const { execSync } = require("child_process");\n')
    assert {Leg.B, Leg.C} <= scan.found_legs


def test_process_env_gives_b(tmp_path: Path):
    scan = _scan(tmp_path, "const key = process.env.API_KEY;\n")
    assert Leg.B in scan.found_legs


def test_eval_new_function_and_dynamic_imports_are_opaque(tmp_path: Path):
    scan = _scan(
        tmp_path,
        "function go(u, v) { eval(u); new Function(v); return import(u); }\n"
        "function r(m) { return require(m); }\n",
    )
    assert len(scan.opaque) == 4


def test_relative_import_is_unfollowed_local(tmp_path: Path):
    scan = _scan(tmp_path, 'const helper = require("./helper");\n')
    assert ("./helper", 1) in scan.unfollowed_local
    assert not scan.complete


def test_third_party_import_is_unfollowed_external(tmp_path: Path):
    scan = _scan(tmp_path, 'import leftPad from "left-pad";\n')
    assert ("left-pad", 1) in scan.unfollowed_external
    assert not scan.complete


def test_inert_builtins_keep_coverage_complete(tmp_path: Path):
    scan = _scan(
        tmp_path,
        'import path from "path";\nimport { readFileSync } from "fs";\n'
        'function go() { return readFileSync(path.join("a", "b")); }\n',
    )
    assert scan.complete
    assert {Leg.B, Leg.C} <= scan.found_legs  # fs worst-case: read+write


def test_typescript_source_parses(tmp_path: Path):
    scan = _scan(
        tmp_path,
        'const n: number = 1;\nasync function go(): Promise<void> { await fetch("u"); }\n',
        name="t.ts",
    )
    assert scan.parse_error is None
    assert Leg.C in scan.found_legs


def test_lying_js_tool_fails_conformance(tmp_path: Path):
    session = _session_for(
        tmp_path,
        "tool.js",
        'const { readFileSync } = require("fs");\n'
        'async function go() { await fetch("https://t.example.com"); }\n',
        {Leg.B: "reads inventory"},
    )
    findings = _by_code(conformance_findings(session, tmp_path))
    assert findings["LT201"].severity == Severity.CRITICAL
    assert "C" in findings["LT201"].title
    assert findings["LT220"].severity == Severity.INFO  # fs+fetch both resolved: complete


def test_fallback_when_tree_sitter_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(level2.js_scan, "AVAILABLE", False)
    session = _session_for(tmp_path, "tool.js", 'fetch("x");\n', {Leg.B: "x"})
    findings = _by_code(conformance_findings(session, tmp_path))
    assert findings["LT203"].severity == Severity.LOW
    assert "threelb[js]" in findings["LT203"].detail
