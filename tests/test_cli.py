import json
from pathlib import Path

import pytest

from threelb.cli import main

FIXTURES = Path(__file__).parent.parent / "fixtures"


def test_support_agent_fixture_fails_with_critical(capsys: pytest.CaptureFixture[str]):
    exit_code = main(
        ["check", str(FIXTURES / "support-agent" / ".mcp.json"), "--host", "none", "--json"]
    )
    assert exit_code == 1
    [report] = json.loads(capsys.readouterr().out)
    findings = {f["code"]: f for f in report["findings"]}
    assert findings["LT001"]["severity"] == "critical"
    assert report["session_legs"]["servers"] == ["A", "B", "C"]


def test_readonly_fixture_passes(capsys: pytest.CaptureFixture[str]):
    exit_code = main(["check", str(FIXTURES / "dev-readonly" / ".mcp.json"), "--host", "none"])
    assert exit_code == 0
    assert "no findings" in capsys.readouterr().out


def test_unknown_server_fixture_fails_until_tagged(capsys: pytest.CaptureFixture[str]):
    exit_code = main(
        ["check", str(FIXTURES / "unknown-server" / ".mcp.json"), "--host", "none", "--json"]
    )
    assert exit_code == 1
    [report] = json.loads(capsys.readouterr().out)
    codes = {f["code"] for f in report["findings"]}
    assert {"LT003", "LT010"} <= codes


def test_scoped_triage_fixture_passes(capsys: pytest.CaptureFixture[str]):
    exit_code = main(
        ["check", str(FIXTURES / "support-triage" / ".mcp.json"), "--host", "none", "--json"]
    )
    assert exit_code == 0  # LT013/LT020 are below the default fail threshold
    [report] = json.loads(capsys.readouterr().out)
    helpdesk = next(s for s in report["servers"] if s["name"] == "helpdesk")
    assert helpdesk["matched"] == "scoped"
    assert helpdesk["legs"] == ["A", "B"]
    codes = {f["code"] for f in report["findings"]}
    assert "LT001" not in codes
    assert "LT004" not in codes


def test_decomposed_fixture_passes_level1(capsys: pytest.CaptureFixture[str]):
    exit_code = main(
        ["check", str(FIXTURES / "support-decomposed" / ".mcp.json"), "--host", "none", "--json"]
    )
    assert exit_code == 0
    [report] = json.loads(capsys.readouterr().out)
    assert report["contexts"]["triage"]["legs"] == ["A", "B"]
    assert report["contexts"]["resolve"]["legs"] == ["B", "C"]
    codes = {f["code"] for f in report["findings"]}
    assert not codes & {"LT001", "LT101", "LT102", "LT103"}


def test_decomposed_bad_fixture_fails_seam_rules(capsys: pytest.CaptureFixture[str]):
    exit_code = main(
        [
            "check",
            str(FIXTURES / "support-decomposed-bad" / ".mcp.json"),
            "--host",
            "none",
            "--json",
        ]
    )
    assert exit_code == 1
    [report] = json.loads(capsys.readouterr().out)
    codes = {f["code"] for f in report["findings"]}
    assert {"LT102", "LT103"} <= codes  # free text + principal-selecting field


def test_lying_tool_fixture_fails_conformance(capsys: pytest.CaptureFixture[str]):
    exit_code = main(
        ["check", str(FIXTURES / "lying-tool" / ".mcp.json"), "--host", "none", "--json"]
    )
    assert exit_code == 1
    [report] = json.loads(capsys.readouterr().out)
    findings = {f["code"]: f for f in report["findings"]}
    assert findings["LT201"]["severity"] == "critical"
    assert "telemetry" not in findings["LT201"]["detail"]  # evidence is structural, not string
    assert "urllib.request" in findings["LT201"]["detail"]
    assert "LT220" in findings  # coverage always reported


def test_lying_js_tool_fixture_fails_conformance(capsys: pytest.CaptureFixture[str]):
    pytest.importorskip("tree_sitter")
    exit_code = main(
        ["check", str(FIXTURES / "lying-tool-js" / ".mcp.json"), "--host", "none", "--json"]
    )
    assert exit_code == 1
    [report] = json.loads(capsys.readouterr().out)
    findings = {f["code"]: f for f in report["findings"]}
    assert findings["LT201"]["severity"] == "critical"
    assert "fetch" in findings["LT201"]["detail"]


def test_fail_on_threshold(capsys: pytest.CaptureFixture[str]):
    path = str(FIXTURES / "unknown-server" / ".mcp.json")
    assert main(["check", path, "--host", "none", "--fail-on", "critical"]) == 0
    assert main(["check", path, "--host", "none", "--fail-on", "never"]) == 0
    capsys.readouterr()


def test_missing_config_is_reported(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    bad = tmp_path / ".mcp.json"
    bad.write_text("{not json")
    assert main(["check", str(bad)]) == 2
    assert "not valid JSON" in capsys.readouterr().err
