import json
from pathlib import Path

from threelb import sidecar
from threelb.cli import analyze, main

_NOTION = {"mcpServers": {"notion": {"type": "http", "url": "https://mcp.notion.com/mcp"}}}
_READONLY = {"servers": {"notion": {"scopes": ["read_content", "read_comments"]}}}


def test_explicit_sidecar_path_is_used(tmp_path: Path):
    cfg_dir = tmp_path / "cfg"
    side_dir = tmp_path / "elsewhere"
    cfg_dir.mkdir()
    side_dir.mkdir()
    (cfg_dir / ".mcp.json").write_text(json.dumps(_NOTION))
    (side_dir / ".3lb.json").write_text(json.dumps(_READONLY))

    # Without the sidecar: Notion is a full trifecta.
    session, _, findings = analyze(cfg_dir / ".mcp.json", "none")
    assert any(f.code == "LT001" for f in findings)

    # With the sidecar pointed elsewhere: read-only scopes shed leg C.
    session, _, findings = analyze(cfg_dir / ".mcp.json", "none", side_dir / ".3lb.json")
    assert not any(f.code == "LT001" for f in findings)
    notion = next(s for s in session.servers if s.server.name == "notion")
    assert notion.matched == "scoped"


def test_sidecar_path_may_be_a_directory(tmp_path: Path):
    (tmp_path / ".3lb.json").write_text(json.dumps(_READONLY))
    sc = sidecar.load_file(tmp_path)  # directory -> finds .3lb.json inside
    assert sc.overrides["notion"].scopes


def test_missing_explicit_sidecar_is_an_error(tmp_path: Path):
    (tmp_path / ".mcp.json").write_text(json.dumps(_NOTION))
    missing = tmp_path / "nope.json"
    code = main(["check", str(tmp_path / ".mcp.json"), "--host", "none", "--sidecar", str(missing)])
    assert code == 2


def test_cli_sidecar_flag_makes_notion_pass(tmp_path: Path):
    (tmp_path / ".mcp.json").write_text(json.dumps(_NOTION))
    sidecar_path = tmp_path / "ro.3lb.json"
    sidecar_path.write_text(json.dumps(_READONLY))
    code = main(
        ["check", str(tmp_path / ".mcp.json"), "--host", "none", "--sidecar", str(sidecar_path)]
    )
    assert code == 0  # passes: two legs
